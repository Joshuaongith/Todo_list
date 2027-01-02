# Copyright (C) 2026 Uzochukwu Joshua
# SPDX-License-Identifier: GPL-3.0-or-later

"""
Utility Components Module
Abstracts mathematical, cryptographic, security, database, calendar, and email helpers.
"""

import calendar
import hmac
import logging
import os
import re
import secrets
import smtplib
import threading
import time
import uuid
from datetime import datetime, timedelta, timezone
from email.message import EmailMessage
from urllib.parse import urljoin, urlparse
from zoneinfo import ZoneInfo

import bleach
from flask import request, session
from flask_login import current_user
from sqlalchemy import create_engine, text
from werkzeug.security import check_password_hash, generate_password_hash

logger = logging.getLogger(__name__)

PROJECT_ALLOWED_TAGS = [
    "a",
    "abbr",
    "acronym",
    "b",
    "blockquote",
    "code",
    "em",
    "i",
    "li",
    "ol",
    "pre",
    "strong",
    "ul",
    "h1",
    "h2",
    "h3",
    "h4",
    "p",
    "br",
    "span",
]

PROJECT_ALLOWED_ATTRIBUTES = {
    "a": ["href", "title", "target", "rel"],
}

ALLOWED_PROTOCOLS = ["http", "https", "mailto"]

HEX_COLOR_RE = re.compile(r"^#[0-9a-fA-F]{6}$")
EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")
PASSWORD_POLICY_RE = re.compile(r"^(?=.*[A-Z])(?=.*[\W_]).{8,}$")

def _set_link_rel(attrs, new=False):
    """Ensure links carry safe relationship attributes."""
    attrs[(None, "rel")] = "noopener noreferrer"
    return attrs


def clean_html(
    html,
    allowed_tags=PROJECT_ALLOWED_TAGS,
    allowed_attributes=PROJECT_ALLOWED_ATTRIBUTES,
    allowed_protocols=ALLOWED_PROTOCOLS,
    linkify=False,
):
    """Strip markup outside the allowlist and enforce safe protocols and link attributes."""
    if not html:
        return ""

    cleaned = bleach.clean(
        str(html),
        tags=allowed_tags,
        attributes=allowed_attributes,
        protocols=allowed_protocols,
        strip=True,
    )

    if linkify:
        cleaned = bleach.linkify(
            cleaned,
            callbacks=[_set_link_rel],
            skip_tags=["pre", "code"],
        )

    return cleaned


def clean_project_body(html):
    """Strip anything outside the allowlist from rich-text project content."""
    return clean_html(
        html,
        allowed_tags=PROJECT_ALLOWED_TAGS,
        allowed_attributes=PROJECT_ALLOWED_ATTRIBUTES,
        allowed_protocols=ALLOWED_PROTOCOLS,
        linkify=False,
    )


def is_safe_url(target):
    """
    Evaluate absolute location properties to stop unauthorised third-party redirects.
    Validates redirect metrics exclusively within the safe host platform boundary.
    """
    if not target:
        return False

    ref_url = urlparse(request.host_url)
    test_url = urlparse(urljoin(request.host_url, target))
    return (
        test_url.scheme in ("http", "https")
        and ref_url.netloc == test_url.netloc
    )


def zone(name):
    """Return the named time zone, or UTC if it is missing or invalid."""
    try:
        return ZoneInfo(name) if name else timezone.utc
    except (KeyError, ValueError, OSError):
        return timezone.utc


def user_zone():
    """Return the browser's time zone, then the saved one, then UTC."""
    name = request.cookies.get("tz")
    if not name and current_user.is_authenticated:
        name = current_user.tz_name
    return zone(name)


def to_utc(dt, tz):
    """Convert a naive local datetime to naive UTC for storage."""
    return dt and dt.replace(tzinfo=tz).astimezone(timezone.utc).replace(tzinfo=None)


def to_local(dt, tz):
    """Convert a naive UTC datetime to naive local time for display."""
    return dt and dt.replace(tzinfo=timezone.utc).astimezone(tz).replace(tzinfo=None)


def today_in(tz):
    """Return today's date in the given time zone."""
    return datetime.now(tz).date()


class SecurityManager:
    """Handles password hashing, CSRF tokens, UUID/email checks, and text sanitisation."""

    @staticmethod
    def sanitize_text(value):
        """Strip all HTML tags and whitespace from plain-text inputs using Bleach."""
        if value is None:
            return ""
        cleaned = bleach.clean(
            str(value),
            tags=[],
            attributes={},
            protocols=[],
            strip=True,
        )
        # Jinja escapes on output, so store these characters unescaped.
        for entity, char in (("&lt;", "<"), ("&gt;", ">"), ("&amp;", "&")):
            cleaned = cleaned.replace(entity, char)
        return cleaned.strip()

    @staticmethod
    def sanitize_rich_text(value):
        """Sanitise rich-text content while preserving allowed formatting tags."""
        if value is None:
            return ""
        return clean_project_body(str(value))

    @staticmethod
    def is_valid_email(value):
        if not value or not isinstance(value, str):
            return False
        return bool(EMAIL_RE.match(value.strip()))

    @staticmethod
    def is_valid_uuid(value):
        if not value or not isinstance(value, str):
            return False
        try:
            parsed = uuid.UUID(value.strip())
            return str(parsed) == value.strip().lower()
        except ValueError:
            return False

    @staticmethod
    def is_valid_password(raw_password):
        if not raw_password or not isinstance(raw_password, str):
            return False
        return bool(PASSWORD_POLICY_RE.match(raw_password))

    @staticmethod
    def sanitize_hex_color(value, default="#0073ea"):
        cleaned = SecurityManager.sanitize_text(value)
        if HEX_COLOR_RE.match(cleaned):
            return cleaned.lower()
        return default

    @staticmethod
    def hash_password(raw_password):
        """Hash password using scrypt with a 20-byte salt."""
        return generate_password_hash(
            raw_password,
            method="scrypt",
            salt_length=20,
        )

    @staticmethod
    def verify_password(password_hash, typed_password):
        if not password_hash or not typed_password:
            return False
        return check_password_hash(password_hash, typed_password)

    @staticmethod
    def generate_csrf_token():
        token = session.get("_csrf_token")
        if not token:
            token = secrets.token_urlsafe(32)
            session["_csrf_token"] = token
        return token

    @staticmethod
    def validate_csrf_token(token):
        expected = session.get("_csrf_token")
        if not expected or not token or not isinstance(token, str):
            return False
        return hmac.compare_digest(expected, token)


class DatabaseResilience:
    """Provides resilient SQLAlchemy engine options and startup retry logic."""

    @staticmethod
    def build_engine_options(database_url):
        options = {
            "pool_pre_ping": True,
        }
        if database_url.startswith("sqlite"):
            options["connect_args"] = {"timeout": 30}
        else:
            options["pool_recycle"] = 300
        return options

    @staticmethod
    def connect_and_init_with_retry(app, db, max_attempts=5, base_delay=0.5):
        last_exc = None

        for attempt in range(1, max_attempts + 1):
            try:
                with app.app_context():
                    db.session.execute(text("SELECT 1"))
                    db.create_all()
                    db.session.commit()
                return
            except Exception as exc:
                last_exc = exc
                logger.warning(
                    "Database initialisation attempt %d/%d failed: %s",
                    attempt,
                    max_attempts,
                    exc,
                )
                if attempt < max_attempts:
                    time.sleep(base_delay * attempt)

        if last_exc is not None:
            raise last_exc

    @staticmethod
    def ping_url(database_url):
        engine = create_engine(
            database_url,
            **DatabaseResilience.build_engine_options(database_url),
        )
        try:
            with engine.connect() as conn:
                conn.execute(text("SELECT 1"))
            return True
        finally:
            engine.dispose()


class CalendarBuilder:
    """Builds day, week, month, and year calendar views and computes recurring dates."""

    @staticmethod
    def advance_due_date(current_dt, repeat_type, repeat_interval=1, repeat_unit="days"):
        interval = max(1, int(repeat_interval or 1))
        kind = (repeat_type or "none").lower()

        if kind == "hourly":
            return current_dt + timedelta(hours=interval)
        if kind == "daily":
            return current_dt + timedelta(days=interval)
        if kind == "weekly":
            return current_dt + timedelta(weeks=interval)
        if kind == "monthly":
            return CalendarBuilder._add_months(current_dt, interval)
        if kind == "yearly":
            return CalendarBuilder._add_months(current_dt, 12 * interval)
        if kind == "custom":
            unit = (repeat_unit or "days").lower()
            if unit == "hours":
                return current_dt + timedelta(hours=interval)
            if unit == "weeks":
                return current_dt + timedelta(weeks=interval)
            if unit == "months":
                return CalendarBuilder._add_months(current_dt, interval)
            return current_dt + timedelta(days=interval)

        return current_dt

    @staticmethod
    def _add_months(dt, months):
        month_zero_index = (dt.month - 1) + months
        target_year = dt.year + (month_zero_index // 12)
        target_month = (month_zero_index % 12) + 1
        max_day = calendar.monthrange(target_year, target_month)[1]
        target_day = min(dt.day, max_day)
        return dt.replace(year=target_year, month=target_month, day=target_day)

    @staticmethod
    def build_view(tasks, view_mode, anchor_date, tz):
        """Group tasks into calendar cells using the user's local dates."""
        today = today_in(tz)
        by_date = {}
        for task in tasks:
            if getattr(task, "due_at", None):
                d = to_local(task.due_at, tz).date()
                by_date.setdefault(d, []).append(task)

        if view_mode == "day":
            return {
                "mode": "day",
                "anchor_date": anchor_date,
                "tasks": by_date.get(anchor_date, []),
            }

        if view_mode == "week":
            start_of_week = anchor_date - timedelta(days=anchor_date.weekday())
            days = []
            for offset in range(7):
                day_obj = start_of_week + timedelta(days=offset)
                days.append(
                    {
                        "date": day_obj,
                        "is_today": day_obj == today,
                        "tasks": by_date.get(day_obj, []),
                    }
                )
            return {
                "mode": "week",
                "anchor_date": anchor_date,
                "start_date": start_of_week,
                "end_date": start_of_week + timedelta(days=6),
                "days": days,
            }

        if view_mode == "year":
            months = []
            for month_num in range(1, 13):
                month_tasks = [
                    t
                    for d, t_list in by_date.items()
                    if d.year == anchor_date.year and d.month == month_num
                    for t in t_list
                ]
                months.append(
                    {
                        "month": month_num,
                        "name": calendar.month_name[month_num],
                        "task_count": len(month_tasks),
                        "tasks": month_tasks,
                    }
                )
            return {
                "mode": "year",
                "anchor_date": anchor_date,
                "year": anchor_date.year,
                "months": months,
            }

        cal = calendar.Calendar(firstweekday=0)
        weeks = []
        for week_dates in cal.monthdatescalendar(anchor_date.year, anchor_date.month):
            week_cells = []
            for day_obj in week_dates:
                week_cells.append(
                    {
                        "date": day_obj,
                        "in_month": day_obj.month == anchor_date.month,
                        "is_today": day_obj == today,
                        "tasks": by_date.get(day_obj, []),
                    }
                )
            weeks.append(week_cells)

        return {
            "mode": "month",
            "anchor_date": anchor_date,
            "year": anchor_date.year,
            "month": anchor_date.month,
            "month_name": calendar.month_name[anchor_date.month],
            "weeks": weeks,
        }


def advance_repeat(task):
    """Move a completed repeating task to its next occurrence."""

    def next_occurrence(utc_dt):
        hourly = task.repeat_type == "hourly" or (
            task.repeat_type == "custom" and task.repeat_unit == "hours"
        )
        # Calendar repeats follow local time; hourly repeats stay in UTC.
        tz = timezone.utc if hourly else user_zone()
        moved = CalendarBuilder.advance_due_date(
            to_local(utc_dt, tz),
            task.repeat_type,
            task.repeat_interval,
            task.repeat_unit,
        )
        return to_utc(moved, tz)

    if task.due_at:
        next_due = next_occurrence(task.due_at)
        # Keep the same gap between the reminder and the due time.
        if task.reminder_at:
            task.reminder_at += next_due - task.due_at
        task.due_at = next_due
    elif task.reminder_at:
        task.reminder_at = next_occurrence(task.reminder_at)
    task.state = "Not Started"
    task.reminder_sent = False


class EmailNotifier:
    """Sends due-date reminder emails via SMTP and optionally runs a background check."""

    _scheduler_started = False
    _lock = threading.Lock()

    @staticmethod
    def send_reminder_email(
        recipient_email,
        task_title,
        due_at,
        group_name,
        state,
        description="",
        tz_name=None,
    ):
        """Email a reminder, showing the due time in the owner's time zone."""
        smtp_host = os.getenv("SMTP_HOST", "").strip()
        smtp_port = int(os.getenv("SMTP_PORT", "587"))
        smtp_user = os.getenv("SMTP_USER", "").strip()
        smtp_password = os.getenv("SMTP_PASSWORD", "").strip()
        sender_email = (
            os.getenv("SMTP_FROM", "").strip()
            or smtp_user
            or "noreply@taskmanager.local"
        )

        safe_title = SecurityManager.sanitize_text(task_title)
        safe_group = SecurityManager.sanitize_text(group_name or "General")
        safe_state = SecurityManager.sanitize_text(state)
        safe_desc = SecurityManager.sanitize_text(description)
        due_text = "No due date set"
        if due_at:
            local_due = due_at.replace(tzinfo=timezone.utc).astimezone(zone(tz_name))
            due_text = local_due.strftime("%Y-%m-%d %H:%M %Z")

        msg = EmailMessage()
        msg["Subject"] = f"Task Reminder: {safe_title}"
        msg["From"] = sender_email
        msg["To"] = recipient_email
        msg.set_content(
            f"Task: {safe_title}\n"
            f"Group: {safe_group}\n"
            f"Status: {safe_state}\n"
            f"Due: {due_text}\n"
            f"Details: {safe_desc or 'None'}\n"
        )

        if not smtp_host:
            logger.warning("SMTP_HOST not configured; reminder not sent (%s)", safe_title)
            return False, "Email isn't set up on the server, so nothing was sent."

        try:
            with smtplib.SMTP(smtp_host, smtp_port, timeout=10) as server:
                server.starttls()
                if smtp_user and smtp_password:
                    server.login(smtp_user, smtp_password)
                server.send_message(msg)
            return True, f"Reminder sent to {recipient_email}."
        except Exception as exc:
            logger.warning("Failed to send reminder email to %s: %s", recipient_email, exc)
            return False, "Unable to send reminder email right now."

    @classmethod
    def start_scheduler(cls, app, db, interval_seconds=60):
        if os.getenv("ENABLE_REMINDER_SCHEDULER", "false").lower() != "true":
            return
        with cls._lock:
            if cls._scheduler_started:
                return
            cls._scheduler_started = True

        def _worker():
            from models import Task

            while True:
                time.sleep(interval_seconds)
                try:
                    with app.app_context():
                        now = datetime.now(timezone.utc).replace(tzinfo=None)
                        due_tasks = Task.query.filter(
                            Task.reminder_at.isnot(None),
                            Task.reminder_at <= now,
                            Task.reminder_sent.is_(False),
                            Task.state != "Complete",
                        ).all()
                        for task in due_tasks:
                            target = task.reminder_email or task.owner.email
                            ok, _ = cls.send_reminder_email(
                                recipient_email=target,
                                task_title=task.title,
                                due_at=task.due_at,
                                group_name=task.group.name if task.group else None,
                                state=task.state,
                                description=task.description,
                                tz_name=task.owner.tz_name,
                            )
                            if ok:
                                task.reminder_sent = True
                        if due_tasks:
                            db.session.commit()
                except Exception as exc:
                    logger.warning("Reminder scheduler loop error: %s", exc)

        thread = threading.Thread(target=_worker, daemon=True)
        thread.start()
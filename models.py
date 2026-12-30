# Copyright (C) 2026 Uzochukwu Joshua
# SPDX-License-Identifier: GPL-3.0-or-later

"""SQLAlchemy ORM models for the Task Manager application."""

import sqlite3
import uuid
from datetime import datetime, timezone

from flask_login import UserMixin
from sqlalchemy import event, func
from sqlalchemy.engine import Engine

from extensions import db, login_manager
from utility import SecurityManager

TASK_STATES = ("Not Started", "Ongoing", "Stuck", "Complete")
STATE_CSS_CLASSES = {
    "Not Started": "state-not-started",
    "Ongoing": "state-ongoing",
    "Stuck": "state-stuck",
    "Complete": "state-complete",
}
STATE_COLORS = {
    "Not Started": "#c4c4c4",
    "Ongoing": "#0073ea",
    "Stuck": "#e2445c",
    "Complete": "#00c875",
}
REPEAT_TYPES = ("none", "hourly", "daily", "weekly", "monthly", "yearly", "custom")
CUSTOM_REPEAT_UNITS = ("hours", "days", "weeks", "months")
LINK_TYPES = ("related", "blocks", "blocked_by")
DEFAULT_GROUPS = (
    ("Home", "#0073ea"),
    ("Work", "#784bd1"),
    ("Family", "#00c875"),
)


def utc_now_naive():
    """Return current UTC time as a naive datetime for consistent DB storage."""
    return datetime.now(timezone.utc).replace(tzinfo=None)


@event.listens_for(Engine, "connect")
def _enable_sqlite_foreign_keys(dbapi_connection, _connection_record):
    """Ensure ON DELETE CASCADE and SET NULL work in SQLite."""
    if isinstance(dbapi_connection, sqlite3.Connection):
        cursor = dbapi_connection.cursor()
        cursor.execute("PRAGMA foreign_keys=ON")
        cursor.close()


def seed_default_groups():
    """Ensure shared default groups (Home, Work, Family) exist once globally."""
    existing = {
        g.name.lower()
        for g in TaskGroup.query.filter(TaskGroup.user_id.is_(None)).all()
    }
    for name, color in DEFAULT_GROUPS:
        if name.lower() not in existing:
            db.session.add(
                TaskGroup(
                    user_id=None,
                    name=name,
                    color=color,
                    is_default=True,
                )
            )


class User(UserMixin, db.Model):
    """Application user account (regular user or administrator)."""

    __tablename__ = "users"

    id = db.Column(db.Integer, primary_key=True)
    username = db.Column(db.String(80), unique=True, nullable=False, index=True)
    email = db.Column(db.String(255), unique=True, nullable=False, index=True)
    password_hash = db.Column(db.String(255), nullable=False)
    is_admin = db.Column(db.Boolean, nullable=False, default=False)
    tz_name = db.Column(db.String(64), nullable=True)
    created_at = db.Column(db.DateTime, nullable=False, default=utc_now_naive)

    tasks = db.relationship(
        "Task",
        back_populates="owner",
        foreign_keys="Task.user_id",
        cascade="all, delete-orphan",
        passive_deletes=True,
    )
    custom_groups = db.relationship(
        "TaskGroup",
        back_populates="owner",
        foreign_keys="TaskGroup.user_id",
        cascade="all, delete-orphan",
        passive_deletes=True,
    )

    def set_password(self, raw_password):
        """Hash and store password using scrypt with a 20-byte salt."""
        self.password_hash = SecurityManager.hash_password(raw_password)

    def check_password(self, typed_password):
        """Verify typed password against stored scrypt hash."""
        return SecurityManager.verify_password(self.password_hash, typed_password)


@login_manager.user_loader
def load_user(user_id):
    """Flask-Login callback: reload the User for a session's stored id."""
    try:
        return db.session.get(User, int(user_id))
    except (TypeError, ValueError):
        return None


class TaskGroup(db.Model):
    """Shared default group (user_id is None) or user-owned custom group."""

    __tablename__ = "task_groups"
    __table_args__ = (
        db.Index(
            "uq_custom_group_user_name_ci",
            "user_id",
            func.lower(db.column("name")),
            unique=True,
            sqlite_where=db.column("user_id").isnot(None),
            postgresql_where=db.column("user_id").isnot(None),
        ),
        db.Index(
            "uq_default_group_name_ci",
            func.lower(db.column("name")),
            unique=True,
            sqlite_where=db.column("user_id").is_(None),
            postgresql_where=db.column("user_id").is_(None),
        ),
    )

    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(
        db.Integer,
        db.ForeignKey("users.id", ondelete="CASCADE"),
        nullable=True,
        index=True,
    )
    name = db.Column(db.String(60), nullable=False)
    color = db.Column(db.String(20), nullable=False, default="#0073ea")
    is_default = db.Column(db.Boolean, nullable=False, default=False)
    created_at = db.Column(db.DateTime, nullable=False, default=utc_now_naive)

    owner = db.relationship(
        "User", back_populates="custom_groups", foreign_keys=[user_id]
    )
    tasks = db.relationship("Task", back_populates="group")


class Task(db.Model):
    """Task item identified by a UUIDv4 primary key and owned by a user_id."""

    __tablename__ = "tasks"

    id = db.Column(
        db.String(36),
        primary_key=True,
        default=lambda: str(uuid.uuid4()),
    )
    user_id = db.Column(
        db.Integer,
        db.ForeignKey("users.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    group_id = db.Column(
        db.Integer,
        db.ForeignKey("task_groups.id", ondelete="SET NULL"),
        nullable=True,
        index=True,
    )
    title = db.Column(db.String(160), nullable=False)
    description = db.Column(db.Text, nullable=False, default="")
    state = db.Column(db.String(30), nullable=False, default="Not Started")
    due_at = db.Column(db.DateTime, nullable=True, index=True)
    reminder_at = db.Column(db.DateTime, nullable=True, index=True)
    reminder_email = db.Column(db.String(255), nullable=True)
    reminder_sent = db.Column(db.Boolean, nullable=False, default=False)
    repeat_type = db.Column(db.String(20), nullable=False, default="none")
    repeat_interval = db.Column(db.Integer, nullable=False, default=1)
    repeat_unit = db.Column(db.String(20), nullable=False, default="days")
    created_at = db.Column(db.DateTime, nullable=False, default=utc_now_naive)
    updated_at = db.Column(
        db.DateTime, nullable=False, default=utc_now_naive, onupdate=utc_now_naive
    )

    owner = db.relationship("User", back_populates="tasks", foreign_keys=[user_id])
    group = db.relationship("TaskGroup", back_populates="tasks")
    subtasks = db.relationship(
        "Subtask",
        back_populates="task",
        order_by="Subtask.position, Subtask.id",
        cascade="all, delete-orphan",
        passive_deletes=True,
    )
    outgoing_links = db.relationship(
        "TaskLink",
        foreign_keys="TaskLink.source_task_id",
        back_populates="source_task",
        cascade="all, delete-orphan",
        passive_deletes=True,
    )
    incoming_links = db.relationship(
        "TaskLink",
        foreign_keys="TaskLink.target_task_id",
        back_populates="target_task",
        cascade="all, delete-orphan",
        passive_deletes=True,
    )

    @property
    def state_css_class(self):
        return STATE_CSS_CLASSES.get(self.state, "state-not-started")

    @property
    def state_color(self):
        return STATE_COLORS.get(self.state, "#c4c4c4")

    @property
    def total_subtasks_count(self):
        return len(self.subtasks)

    @property
    def completed_subtasks_count(self):
        return sum(1 for s in self.subtasks if s.is_completed)

    @property
    def repeat_label(self):
        if self.repeat_type == "none":
            return "Does not repeat"
        if self.repeat_type == "custom":
            return f"Every {self.repeat_interval} {self.repeat_unit}"
        return self.repeat_type.capitalize()

    @property
    def all_links(self):
        """Return unified outgoing and incoming task links for display."""
        items = []
        for link in self.outgoing_links:
            items.append(
                {
                    "id": link.id,
                    "link_type": link.link_type,
                    "other_task": link.target_task,
                    "direction": "outgoing",
                }
            )
        for link in self.incoming_links:
            inverse = {
                "blocks": "blocked_by",
                "blocked_by": "blocks",
                "related": "related",
            }.get(link.link_type, "related")
            items.append(
                {
                    "id": link.id,
                    "link_type": inverse,
                    "other_task": link.source_task,
                    "direction": "incoming",
                }
            )
        return items


class Subtask(db.Model):
    """Checklist subtask belonging to a Task."""

    __tablename__ = "subtasks"

    id = db.Column(db.Integer, primary_key=True)
    task_id = db.Column(
        db.String(36),
        db.ForeignKey("tasks.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    title = db.Column(db.String(160), nullable=False)
    is_completed = db.Column(db.Boolean, nullable=False, default=False)
    position = db.Column(db.Integer, nullable=False, default=0)

    task = db.relationship("Task", back_populates="subtasks")


class TaskLink(db.Model):
    """Directed or related link connecting two tasks."""

    __tablename__ = "task_links"
    __table_args__ = (
        db.UniqueConstraint(
            "source_task_id",
            "target_task_id",
            "link_type",
            name="uq_task_link_pair",
        ),
    )

    id = db.Column(db.Integer, primary_key=True)
    source_task_id = db.Column(
        db.String(36),
        db.ForeignKey("tasks.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    target_task_id = db.Column(
        db.String(36),
        db.ForeignKey("tasks.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    link_type = db.Column(db.String(20), nullable=False, default="related")

    source_task = db.relationship(
        "Task", foreign_keys=[source_task_id], back_populates="outgoing_links"
    )
    target_task = db.relationship(
        "Task", foreign_keys=[target_task_id], back_populates="incoming_links"
    )
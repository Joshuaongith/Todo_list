# Copyright (C) 2026 Uzochukwu Joshua
# SPDX-License-Identifier: GPL-3.0-or-later

"""OOP Form classes with Bleach XSS sanitisation and CSRF validation."""

from datetime import datetime

from flask import request
from flask_wtf import FlaskForm
from wtforms import PasswordField, StringField, SubmitField
from wtforms.fields import EmailField
from wtforms.validators import DataRequired, Email, EqualTo, Length, Regexp

from models import (
    CUSTOM_REPEAT_UNITS,
    LINK_TYPES,
    REPEAT_TYPES,
    TASK_STATES,
)
from utility import SecurityManager, to_utc, user_zone

# One rule shared by the server check and the browser's pattern attribute.
PASSWORD_PATTERN = r"(?=.*[A-Z])(?=.*[\W_]).+"
PASSWORD_HELP = "Use at least 8 characters, with a capital letter and a symbol."


def clean_email(value):
    """Sanitise an email address and make it lowercase."""
    return SecurityManager.sanitize_text(value).lower()


class BaseForm:
    """Base OOP form handling CSRF protection, Bleach sanitisation, and validation."""

    def __init__(self, formdata=None):
        self.formdata = formdata if formdata is not None else request.form
        self.errors = []

    def clean_str(self, field_name, default=""):
        """Read and Bleach-sanitise a plain-text form field."""
        raw = self.formdata.get(field_name, default)
        return SecurityManager.sanitize_text(raw)

    def clean_rich_str(self, field_name, default=""):
        """Read and Bleach-sanitise a rich-text form field."""
        raw = self.formdata.get(field_name, default)
        return SecurityManager.sanitize_rich_text(raw)

    def raw_str(self, field_name, default=""):
        """Read raw string (used strictly for passwords so characters aren't altered)."""
        value = self.formdata.get(field_name, default)
        return str(value) if value is not None else ""

    def clean_int(self, field_name, default=None):
        raw = self.clean_str(field_name)
        if not raw:
            return default
        try:
            return int(raw)
        except ValueError:
            return default

    def clean_bool(self, field_name):
        val = self.clean_str(field_name).lower()
        return val in ("1", "true", "on", "yes")

    def clean_datetime(self, field_name):
        """Parse a local date/time field and return it as naive UTC."""
        raw = self.clean_str(field_name)
        if not raw:
            return None
        for fmt in ("%Y-%m-%dT%H:%M", "%Y-%m-%d %H:%M", "%Y-%m-%d"):
            try:
                return to_utc(datetime.strptime(raw, fmt), user_zone())
            except ValueError:
                continue
        self.errors.append(
            f"Invalid date/time format for {field_name.replace('_', ' ')}."
        )
        return None

    def validate(self):
        """Validate CSRF token and subclass field rules."""
        self.errors = []
        csrf_token = self.formdata.get("csrf_token")
        if not SecurityManager.validate_csrf_token(csrf_token):
            self.errors.append("Invalid or missing security token. Please try again.")
            return False
        self._validate_fields()
        return len(self.errors) == 0

    def _validate_fields(self):
        """Override in subclasses to populate fields and errors."""


class CSRFForm(BaseForm):
    """Minimal form for state-changing POST actions that only need CSRF validation."""

    def _validate_fields(self):
        return


class RegisterForm(FlaskForm):
    """Registration form with server-side and browser validation."""

    username = StringField(
        "Username",
        validators=[DataRequired(), Length(min=3, max=80)],
        filters=[SecurityManager.sanitize_text],
    )
    email = EmailField(
        "Email Address",
        validators=[DataRequired(), Email(), Length(max=255)],
        filters=[clean_email],
    )
    # Passwords are never filtered, so their characters stay unchanged.
    password = PasswordField(
        "Password",
        validators=[
            DataRequired(),
            Length(min=8),
            Regexp(f"^{PASSWORD_PATTERN}$", message=PASSWORD_HELP),
        ],
        render_kw={"pattern": PASSWORD_PATTERN, "title": PASSWORD_HELP},
        description=PASSWORD_HELP,
    )
    confirm_password = PasswordField(
        "Confirm Password",
        validators=[
            DataRequired(),
            EqualTo("password", message="Passwords must match."),
        ],
    )
    submit = SubmitField("Create Account")


class LoginForm(FlaskForm):
    """Sign-in form accepting a username or an email address."""

    identifier = StringField(
        "Username or Email",
        validators=[DataRequired()],
        filters=[SecurityManager.sanitize_text],
    )
    password = PasswordField("Password", validators=[DataRequired()])
    submit = SubmitField("Sign In")


class TaskForm(BaseForm):
    """Form for creating or updating tasks with repeat, reminder email, subtasks, and links."""

    def _validate_fields(self):
        self.title = self.clean_str("title")
        self.description = self.clean_rich_str("description")
        self.group_id = self.clean_int("group_id")
        self.state = self.clean_str("state", "Not Started")
        self.due_at = self.clean_datetime("due_at")
        self.reminder_at = self.clean_datetime("reminder_at")
        self.reminder_email = self.clean_str("reminder_email").lower()
        self.repeat_type = self.clean_str("repeat_type", "none").lower()
        self.repeat_interval = self.clean_int("repeat_interval", 1) or 1
        self.repeat_unit = self.clean_str("repeat_unit", "days").lower()
        self.link_task_id = self.clean_str("link_task_id")
        self.link_type = self.clean_str("link_type", "related").lower()

        raw_subtasks = (
            self.formdata.getlist("subtask_titles")
            if hasattr(self.formdata, "getlist")
            else []
        )
        self.subtask_titles = [
            cleaned
            for item in raw_subtasks
            if (cleaned := SecurityManager.sanitize_text(item))
        ]

        if not self.title or len(self.title) > 160:
            self.errors.append("Task title is required (max 160 characters).")
        if self.state not in TASK_STATES:
            self.errors.append("Invalid task state selected.")
        if self.repeat_type not in REPEAT_TYPES:
            self.errors.append("Invalid repeat type selected.")
        if self.repeat_interval < 1:
            self.errors.append("Repeat interval must be at least 1.")
        if self.repeat_unit not in CUSTOM_REPEAT_UNITS:
            self.repeat_unit = "days"
        if self.reminder_email and not SecurityManager.is_valid_email(
            self.reminder_email
        ):
            self.errors.append("Reminder email address is invalid.")
        if self.link_type not in LINK_TYPES:
            self.link_type = "related"


class TaskStateForm(BaseForm):
    """Quick status update form."""

    def _validate_fields(self):
        self.state = self.clean_str("state")
        if self.state not in TASK_STATES:
            self.errors.append("Invalid task state.")


class SubtaskForm(BaseForm):
    """Form for adding a subtask."""

    def _validate_fields(self):
        self.title = self.clean_str("title")
        if not self.title or len(self.title) > 160:
            self.errors.append("Subtask title is required (max 160 characters).")


class TaskLinkForm(BaseForm):
    """Form for linking an existing task or creating a new linked task."""

    def _validate_fields(self):
        self.link_mode = self.clean_str("link_mode", "existing")
        self.target_task_id = self.clean_str("target_task_id")
        self.new_task_title = self.clean_str("new_task_title")
        self.link_type = self.clean_str("link_type", "related").lower()
        if self.link_type not in LINK_TYPES:
            self.link_type = "related"

        if self.link_mode == "new":
            if not self.new_task_title or len(self.new_task_title) > 160:
                self.errors.append(
                    "New linked task title is required (max 160 characters)."
                )
        else:
            if not SecurityManager.is_valid_uuid(self.target_task_id):
                self.errors.append("Please select a valid task to link.")


class GroupForm(BaseForm):
    """Form for creating a custom task group with its own colour."""

    def _validate_fields(self):
        self.name = self.clean_str("name")
        self.color = SecurityManager.sanitize_hex_color(
            self.clean_str("color"), default="#0073ea"
        )
        if not self.name or len(self.name) > 60:
            self.errors.append("Group name is required (max 60 characters).")


class DeleteGroupForm(BaseForm):
    """Form for deleting a custom group, optionally deleting tasks in that group."""

    def _validate_fields(self):
        self.delete_tasks = self.clean_bool("delete_tasks")


class DeleteTaskConfirmForm(BaseForm):
    """GitHub-style deletion confirmation requiring exact task title match."""

    def __init__(self, expected_title, formdata=None):
        super().__init__(formdata=formdata)
        self.expected_title = expected_title

    def _validate_fields(self):
        self.confirm_name = self.clean_str("confirm_name")
        if self.confirm_name != self.expected_title:
            self.errors.append(
                "Confirmation text does not match the exact task name."
            )


class DeleteAccountForm(BaseForm):
    """Self-service account deletion form requiring the user's own password."""

    def _validate_fields(self):
        self.password = self.raw_str("password")
        if not self.password:
            self.errors.append(
                "Please enter your password to confirm account deletion."
            )


class AdminCreateUserForm(BaseForm):
    """Administrator form to create a new user account."""

    def _validate_fields(self):
        self.username = self.clean_str("username")
        self.email = self.clean_str("email").lower()
        self.password = self.raw_str("password")

        if not self.username or len(self.username) < 3 or len(self.username) > 80:
            self.errors.append("Username must be between 3 and 80 characters.")
        if not SecurityManager.is_valid_email(self.email):
            self.errors.append("Please enter a valid email address.")
        if not SecurityManager.is_valid_password(self.password):
            self.errors.append(PASSWORD_HELP)


class AdminDeleteUserForm(BaseForm):
    """Administrator form to delete a user using only the admin's own password."""

    def _validate_fields(self):
        self.admin_password = self.raw_str("admin_password")
        if not self.admin_password:
            self.errors.append(
                "Your admin password is required to delete this user."
            )
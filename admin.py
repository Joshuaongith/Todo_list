# Copyright (C) 2026 Uzochukwu Joshua
# SPDX-License-Identifier: GPL-3.0-or-later

"""Administration blueprint for user management, creation, and deletion."""

import os
from functools import wraps

from flask import (
    Blueprint,
    abort,
    flash,
    redirect,
    render_template,
    url_for,
)
from flask_login import current_user, login_required
from sqlalchemy import func

from extensions import db
from forms import AdminCreateUserForm, AdminDeleteUserForm, PASSWORD_HELP, PASSWORD_PATTERN
from models import Task, User, seed_default_groups
from utility import SecurityManager


admin_bp = Blueprint("admin", __name__, url_prefix="/admin")


def admin_only(view_func):
    """Require a logged-in administrator (Flask-Login handles the anonymous case)."""
    @wraps(view_func)
    def wrapped(*args, **kwargs):
        if not current_user.is_admin:
            abort(403)
        return view_func(*args, **kwargs)

    return login_required(wrapped)


def seed_default_admin(app):
    """Seed the single admin from environment variables, only if no admin exists yet."""
    admin_email = SecurityManager.sanitize_text(os.getenv("ADMIN_EMAIL")).lower()
    admin_username = SecurityManager.sanitize_text(
        os.getenv("ADMIN_USERNAME", "admin")
    )
    admin_password = os.getenv("ADMIN_PASSWORD")

    if not admin_email or not admin_password:
        return
    if not SecurityManager.is_valid_email(admin_email):
        return
    if not SecurityManager.is_valid_password(admin_password):
        return

    with app.app_context():
        seed_default_groups()
        if User.query.filter_by(is_admin=True).first():
            db.session.commit()
            return
        existing = User.query.filter(
            (User.email == admin_email) | (User.username == admin_username)
        ).first()
        if existing:
            db.session.commit()
            return
        admin_user = User(
            username=admin_username or "admin",
            email=admin_email,
            is_admin=True,
        )
        admin_user.set_password(admin_password)
        db.session.add(admin_user)
        db.session.commit()


@admin_bp.route("/", methods=["GET"])
@admin_only
def dashboard():
    """Render the admin portal with user list and per-user task counts."""
    users = User.query.order_by(User.created_at.desc()).all()
    task_counts_rows = (
        db.session.query(Task.user_id, func.count(Task.id))
        .group_by(Task.user_id)
        .all()
    )
    task_counts = {uid: count for uid, count in task_counts_rows}
    return render_template(
        "admin/dashboard.html",
        users=users,
        task_counts=task_counts,
        password_pattern=PASSWORD_PATTERN,
        password_help=PASSWORD_HELP,
    )


@admin_bp.route("/users/add", methods=["POST"])
@admin_only
def add_user():
    """Create a new user account from the admin portal."""
    form = AdminCreateUserForm()
    if not form.validate():
        for err in form.errors:
            flash(err, "error")
        return redirect(url_for("admin.dashboard"))

    conflict = User.query.filter(
        (User.email == form.email) | (User.username == form.username)
    ).first()
    if conflict:
        flash("A user with that username or email already exists.", "error")
        return redirect(url_for("admin.dashboard"))

    new_user = User(
        username=form.username,
        email=form.email,
        is_admin=False,
    )
    new_user.set_password(form.password)
    db.session.add(new_user)
    db.session.commit()
    flash(f"User '{new_user.username}' created successfully.", "success")
    return redirect(url_for("admin.dashboard"))


@admin_bp.route("/users/<int:user_id>/delete", methods=["POST"])
@admin_only
def delete_user(user_id):
    """Delete a user account after verifying the admin's password."""
    target_user = db.session.get(User, user_id)
    if not target_user:
        flash("User not found.", "error")
        return redirect(url_for("admin.dashboard"))

    if target_user.id == current_user.id:
        flash("Administrators cannot delete their own account.", "error")
        return redirect(url_for("admin.dashboard"))

    form = AdminDeleteUserForm()
    if not form.validate():
        for err in form.errors:
            flash(err, "error")
        return redirect(url_for("admin.dashboard"))

    if not current_user.check_password(form.admin_password):
        flash("Incorrect admin password. User was not deleted.", "error")
        return redirect(url_for("admin.dashboard"))

    deleted_email = target_user.email
    deleted_username = target_user.username

    db.session.delete(target_user)
    db.session.commit()
    flash(
        f"User '{deleted_username}' ({deleted_email}) and all of their tasks were deleted.",
        "success",
    )
    return redirect(url_for("admin.dashboard"))
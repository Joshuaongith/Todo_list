# Copyright (C) 2026 Uzochukwu Joshua
# SPDX-License-Identifier: GPL-3.0-or-later

"""Flask server entrypoint orchestrating routes, models, forms, and helper classes."""

import os
from datetime import datetime
from zoneinfo import available_timezones

from dotenv import load_dotenv
from flask import (
    Flask,
    abort,
    flash,
    redirect,
    render_template,
    request,
    session,
    url_for,
)
from flask_login import current_user, login_required, login_user, logout_user
from flask_migrate import Migrate

from admin import admin_bp, seed_default_admin
from extensions import db, login_manager
from forms import (
    CSRFForm,
    DeleteAccountForm,
    DeleteGroupForm,
    DeleteTaskConfirmForm,
    GroupForm,
    LoginForm,
    RegisterForm,
    SubtaskForm,
    TaskForm,
    TaskLinkForm,
    TaskStateForm,
)
from models import (
    CUSTOM_REPEAT_UNITS,
    LINK_TYPES,
    REPEAT_TYPES,
    STATE_CSS_CLASSES,
    TASK_STATES,
    Subtask,
    Task,
    TaskGroup,
    TaskLink,
    User,
    seed_default_groups,
)
from utility import (
    CalendarBuilder,
    DatabaseResilience,
    EmailNotifier,
    SecurityManager,
    advance_repeat,
    is_safe_url,
    to_local,
    today_in,
    user_zone,
)

# Load .env for local development; hosted values come from the environment.
load_dotenv()

app = Flask(__name__, static_folder="public/static")

database_url = os.getenv("DATABASE_URL")
app.config["SECRET_KEY"] = os.getenv("SECRET_KEY")
app.config["SQLALCHEMY_DATABASE_URI"] = database_url
app.config["SQLALCHEMY_TRACK_MODIFICATIONS"] = False
app.config["SQLALCHEMY_ENGINE_OPTIONS"] = DatabaseResilience.build_engine_options(
    database_url
)
app.config["SESSION_COOKIE_HTTPONLY"] = True
app.config["SESSION_COOKIE_SAMESITE"] = "Lax"

db.init_app(app)
migrate = Migrate(app, db)

login_manager.init_app(app)
login_manager.login_view = "login"
login_manager.login_message = "Please log in to access your tasks."
login_manager.login_message_category = "error"

app.register_blueprint(admin_bp)


def _get_accessible_groups(user):
    """Return shared default groups plus custom groups belonging to user."""
    return (
        TaskGroup.query.filter(
            (TaskGroup.user_id.is_(None)) | (TaskGroup.user_id == user.id)
        )
        .order_by(TaskGroup.is_default.desc(), TaskGroup.id.asc())
        .all()
    )


def _get_user_task_or_404(task_id):
    """Return the current user's task, or abort with 404."""
    if not SecurityManager.is_valid_uuid(task_id):
        abort(404)
    task = Task.query.filter_by(id=task_id, user_id=current_user.id).first()
    if not task:
        abort(404)
    return task


def _get_reminder_email_options(user):
    """List the user's email and previously used reminder emails."""
    emails = [user.email]
    existing = (
        db.session.query(Task.reminder_email)
        .filter(
            Task.user_id == user.id,
            Task.reminder_email.isnot(None),
            Task.reminder_email != "",
        )
        .distinct()
        .all()
    )
    for (addr,) in existing:
        if addr and addr not in emails:
            emails.append(addr)
    return emails


def _home_endpoint_for(user):
    """Landing endpoint after sign-in: admin portal for admins, dashboard otherwise."""
    return "admin.dashboard" if user.is_admin else "dashboard"


def _redirect_after_login(user):
    """Honour a safe ?next= target (set by Flask-Login), else go to the role's home."""
    next_url = request.args.get("next", "")
    if (
        next_url.startswith("/")
        and "\\" not in next_url
        and is_safe_url(next_url)
    ):
        return redirect(next_url)
    return redirect(url_for(_home_endpoint_for(user)))


@app.before_request
def remember_timezone():
    """Save the browser's time zone for use by the reminder thread."""
    name = request.cookies.get("tz")
    if not name or not current_user.is_authenticated:
        return
    # Only write when the zone has changed and is a real IANA name.
    if name != current_user.tz_name and name in available_timezones():
        current_user.tz_name = name
        db.session.commit()


@app.template_filter("local")
def local_filter(dt):
    """Convert a stored UTC datetime to the user's local time."""
    return to_local(dt, user_zone())


@app.context_processor
def inject_globals():
    """Provide shared template variables and helper callables.

    `current_user` is injected automatically by Flask-Login.
    """
    sidebar_groups = []
    sidebar_group_counts = {}
    sidebar_state_counts = {s: 0 for s in TASK_STATES}

    if current_user.is_authenticated:
        sidebar_groups = _get_accessible_groups(current_user)
        for task in Task.query.filter_by(user_id=current_user.id).all():
            sidebar_group_counts[task.group_id] = (
                sidebar_group_counts.get(task.group_id, 0) + 1
            )
            if task.state in sidebar_state_counts:
                sidebar_state_counts[task.state] += 1

    return {
        "sidebar_group_counts": sidebar_group_counts,
        "csrf_token": SecurityManager.generate_csrf_token,
        "TASK_STATES": TASK_STATES,
        "STATE_CSS_CLASSES": STATE_CSS_CLASSES,
        "REPEAT_TYPES": REPEAT_TYPES,
        "CUSTOM_REPEAT_UNITS": CUSTOM_REPEAT_UNITS,
        "LINK_TYPES": LINK_TYPES,
        "sidebar_groups": sidebar_groups,
        "sidebar_state_counts": sidebar_state_counts,
        "current_year": today_in(user_zone()).year,
    }


# =====================================================================
# AUTHENTICATION ROUTES
# =====================================================================

@app.route("/register", methods=["GET", "POST"])
def register():
    """Create a new user account and sign it in."""
    if current_user.is_authenticated:
        return redirect(url_for("dashboard"))

    form = RegisterForm()
    next_url = request.args.get("next")

    if form.validate_on_submit():
        existing = User.query.filter(
            (User.email == form.email.data)
            | (User.username == form.username.data)
        ).first()

        if existing and existing.email == form.email.data:
            # Carry the email across so it isn't typed again.
            session["prefill_email"] = form.email.data
            flash("You've already signed up with that email. Log in instead.", "error")
            return redirect(url_for("login", next=next_url))

        if existing:
            flash("That username is already taken. Please choose another.", "error")
        else:
            user = User(
                username=form.username.data,
                email=form.email.data,
                is_admin=False,
            )
            user.set_password(form.password.data)
            db.session.add(user)
            db.session.commit()
            login_user(user)
            flash("Account created! Welcome to Task Manager.", "success")
            return _redirect_after_login(user)

    return render_template("register.html", form=form, next_url=next_url)


@app.route("/login", methods=["GET", "POST"])
def login():
    """Sign in with a username or email address."""
    if current_user.is_authenticated:
        return redirect(url_for(_home_endpoint_for(current_user)))

    form = LoginForm()
    if request.method == "GET":
        form.identifier.data = session.pop("prefill_email", "")

    if form.validate_on_submit():
        identifier = form.identifier.data
        user = User.query.filter(
            (User.email == identifier.lower()) | (User.username == identifier)
        ).first()

        # One message for both failures, so it doesn't reveal which was wrong.
        if user and user.check_password(form.password.data):
            login_user(user)
            flash(f"Welcome back, {user.username}!", "success")
            return _redirect_after_login(user)
        flash("Invalid username/email or password.", "error")

    return render_template(
        "login.html", form=form, next_url=request.args.get("next")
    )


@app.route("/logout", methods=["POST"])
@login_required
def logout():
    """Sign out the current user."""
    form = CSRFForm()
    if not form.validate():
        flash("Invalid security token.", "error")
        return redirect(url_for("dashboard"))
    logout_user()
    flash("You have been logged out.", "info")
    return redirect(url_for("login"))


# =====================================================================
# CORE ROUTES
# =====================================================================

@app.route("/", methods=["GET"])
def landing():
    """Show the public landing page."""
    if current_user.is_authenticated:
        return redirect(url_for(_home_endpoint_for(current_user)))
    return render_template("landing.html")


@app.route("/dashboard", methods=["GET"])
@login_required
def dashboard():
    """Show the calendar and grouped task board."""
    view_mode = SecurityManager.sanitize_text(request.args.get("view", "month")).lower()
    if view_mode not in ("day", "week", "month", "year"):
        view_mode = "month"

    # "Today" depends on where the user is, not where the server is.
    tz = user_zone()
    date_param = SecurityManager.sanitize_text(request.args.get("date", ""))
    try:
        anchor_date = (
            datetime.strptime(date_param, "%Y-%m-%d").date()
            if date_param
            else today_in(tz)
        )
    except ValueError:
        anchor_date = today_in(tz)

    group_filter = SecurityManager.sanitize_text(request.args.get("group", "all"))
    state_filter = SecurityManager.sanitize_text(request.args.get("state", "all"))
    search_query = SecurityManager.sanitize_text(request.args.get("q", ""))

    # Single task query for this user; sorted and grouped in memory to minimise DB calls.
    all_tasks = (
        Task.query.filter_by(user_id=current_user.id)
        .order_by(Task.due_at.asc().nulls_last(), Task.created_at.desc())
        .all()
    )
    groups = _get_accessible_groups(current_user)
    valid_group_ids = {g.id for g in groups}

    filtered_tasks = []
    for t in all_tasks:
        if group_filter == "none" and t.group_id is not None:
            continue
        if group_filter not in ("all", "none"):
            try:
                gid = int(group_filter)
                if t.group_id != gid:
                    continue
            except ValueError:
                group_filter = "all"

        if state_filter in TASK_STATES and t.state != state_filter:
            continue
        elif state_filter not in TASK_STATES:
            state_filter = "all"

        if search_query:
            q_lower = search_query.lower()
            title_match = q_lower in (t.title or "").lower()
            desc_match = q_lower in (t.description or "").lower()
            if not (title_match or desc_match):
                continue

        filtered_tasks.append(t)

    stats = {
        "total": len(all_tasks),
        "not_started": sum(1 for t in all_tasks if t.state == "Not Started"),
        "ongoing": sum(1 for t in all_tasks if t.state == "Ongoing"),
        "stuck": sum(1 for t in all_tasks if t.state == "Stuck"),
        "complete": sum(1 for t in all_tasks if t.state == "Complete"),
    }

    calendar_data = CalendarBuilder.build_view(
        filtered_tasks, view_mode, anchor_date, tz
    )

    group_map = {g.id: [] for g in groups}
    ungrouped = []
    for task in filtered_tasks:
        if task.group_id and task.group_id in valid_group_ids:
            group_map[task.group_id].append(task)
        else:
            ungrouped.append(task)

    grouped_sections = []
    for group in groups:
        if group_filter in ("all", str(group.id)) or group_map[group.id]:
            grouped_sections.append({"group": group, "tasks": group_map[group.id]})
    if ungrouped and group_filter in ("all", "none"):
        grouped_sections.append({"group": None, "tasks": ungrouped})

    return render_template(
        "dashboard.html",
        groups=groups,
        all_tasks=all_tasks,
        filtered_tasks=filtered_tasks,
        grouped_sections=grouped_sections,
        stats=stats,
        calendar_data=calendar_data,
        view_mode=view_mode,
        group_filter=group_filter,
        state_filter=state_filter,
        search_query=search_query,
        reminder_emails=_get_reminder_email_options(current_user),
    )


@app.route("/tasks/create", methods=["POST"])
@login_required
def create_task():
    """Create a task with optional subtasks and a link."""
    form = TaskForm()
    if not form.validate():
        for err in form.errors:
            flash(err, "error")
        return redirect(url_for("dashboard"))

    group = None
    if form.group_id is not None:
        group = TaskGroup.query.filter(
            TaskGroup.id == form.group_id,
            (TaskGroup.user_id.is_(None)) | (TaskGroup.user_id == current_user.id),
        ).first()

    task = Task(
        user_id=current_user.id,
        group_id=group.id if group else None,
        title=form.title,
        description=form.description,
        state=form.state,
        due_at=form.due_at,
        reminder_at=form.reminder_at,
        reminder_email=form.reminder_email or current_user.email,
        reminder_sent=False,
        repeat_type=form.repeat_type,
        repeat_interval=form.repeat_interval,
        repeat_unit=form.repeat_unit,
    )
    db.session.add(task)
    db.session.flush()

    for idx, sub_title in enumerate(form.subtask_titles):
        db.session.add(Subtask(task_id=task.id, title=sub_title, position=idx))

    if form.link_task_id and SecurityManager.is_valid_uuid(form.link_task_id):
        target = Task.query.filter_by(id=form.link_task_id, user_id=current_user.id).first()
        if target and target.id != task.id:
            db.session.add(
                TaskLink(
                    source_task_id=task.id,
                    target_task_id=target.id,
                    link_type=form.link_type,
                )
            )

    db.session.commit()
    flash(f"Task '{task.title}' created.", "success")
    return redirect(url_for("dashboard"))


@app.route("/tasks/<string:task_id>", methods=["GET"])
@login_required
def task_detail(task_id):
    """Show a single task with its subtasks and links."""
    task = _get_user_task_or_404(task_id)
    groups = _get_accessible_groups(current_user)
    other_tasks = (
        Task.query.filter(
            Task.user_id == current_user.id,
            Task.id != task.id,
        )
        .order_by(Task.created_at.desc())
        .all()
    )
    return render_template(
        "task_detail.html",
        task=task,
        groups=groups,
        other_tasks=other_tasks,
        reminder_emails=_get_reminder_email_options(current_user),
    )


@app.route("/tasks/<string:task_id>/update", methods=["POST"])
@login_required
def update_task(task_id):
    """Save changes made to a task."""
    task = _get_user_task_or_404(task_id)
    form = TaskForm()
    if not form.validate():
        for err in form.errors:
            flash(err, "error")
        return redirect(url_for("task_detail", task_id=task.id))

    group = None
    if form.group_id is not None:
        group = TaskGroup.query.filter(
            TaskGroup.id == form.group_id,
            (TaskGroup.user_id.is_(None)) | (TaskGroup.user_id == current_user.id),
        ).first()

    if form.reminder_at != task.reminder_at:
        task.reminder_sent = False

    task.title = form.title
    task.description = form.description
    task.group_id = group.id if group else None
    task.state = form.state
    task.due_at = form.due_at
    task.reminder_at = form.reminder_at
    task.reminder_email = form.reminder_email or current_user.email
    task.repeat_type = form.repeat_type
    task.repeat_interval = form.repeat_interval
    task.repeat_unit = form.repeat_unit

    # Completing a repeating task from the edit form rolls it forward too.
    if task.state == "Complete" and task.repeat_type != "none":
        advance_repeat(task)

    db.session.commit()
    flash("Task updated.", "success")
    return redirect(url_for("task_detail", task_id=task.id))


@app.route("/tasks/<string:task_id>/state", methods=["POST"])
@login_required
def update_task_state(task_id):
    """Change a task's state, rolling repeating tasks forward."""
    task = _get_user_task_or_404(task_id)
    form = TaskStateForm()
    next_url = SecurityManager.sanitize_text(request.form.get("next", ""))
    redirect_target = (
        next_url
        if next_url.startswith("/") and is_safe_url(next_url)
        else url_for("dashboard")
    )

    if not form.validate():
        for err in form.errors:
            flash(err, "error")
        return redirect(redirect_target)

    if form.state == "Complete" and task.repeat_type != "none":
        advance_repeat(task)
        db.session.commit()
        flash(
            f"Completed '{task.title}' — repeating schedule advanced to next occurrence.",
            "success",
        )
    else:
        task.state = form.state
        db.session.commit()
        flash(f"Updated '{task.title}' to {task.state}.", "success")

    return redirect(redirect_target)


@app.route("/tasks/<string:task_id>/delete", methods=["GET", "POST"])
@login_required
def delete_task(task_id):
    """Confirm and permanently delete a task."""
    task = _get_user_task_or_404(task_id)

    if request.method == "POST":
        form = DeleteTaskConfirmForm(expected_title=task.title)
        if not form.validate():
            for err in form.errors:
                flash(err, "error")
            return render_template("confirm_delete.html", task=task), 400

        title = task.title
        db.session.delete(task)
        db.session.commit()
        flash(f"Task '{title}' has been permanently deleted.", "info")
        return redirect(url_for("dashboard"))

    return render_template("confirm_delete.html", task=task)


@app.route("/tasks/<string:task_id>/send-reminder", methods=["POST"])
@login_required
def send_reminder_now(task_id):
    """Email a task reminder immediately."""
    task = _get_user_task_or_404(task_id)
    form = CSRFForm()
    if not form.validate():
        flash("Invalid security token.", "error")
        return redirect(url_for("task_detail", task_id=task.id))

    target_email = task.reminder_email or current_user.email
    ok, msg = EmailNotifier.send_reminder_email(
        recipient_email=target_email,
        task_title=task.title,
        due_at=task.due_at,
        group_name=task.group.name if task.group else None,
        state=task.state,
        description=task.description,
        tz_name=task.owner.tz_name,
    )
    # A manual send leaves the scheduled reminder pending.
    flash(msg, "success" if ok else "error")
    return redirect(url_for("task_detail", task_id=task.id))


@app.route("/tasks/<string:task_id>/subtasks/add", methods=["POST"])
@login_required
def add_subtask(task_id):
    """Add a subtask to a task."""
    task = _get_user_task_or_404(task_id)
    form = SubtaskForm()
    if not form.validate():
        for err in form.errors:
            flash(err, "error")
        return redirect(url_for("task_detail", task_id=task.id))

    next_pos = len(task.subtasks)
    db.session.add(Subtask(task_id=task.id, title=form.title, position=next_pos))
    db.session.commit()
    flash("Subtask added.", "success")
    return redirect(url_for("task_detail", task_id=task.id))


@app.route("/subtasks/<int:subtask_id>/toggle", methods=["POST"])
@login_required
def toggle_subtask(subtask_id):
    """Mark a subtask as done or not done."""
    form = CSRFForm()
    subtask = db.session.get(Subtask, subtask_id)
    if not subtask or subtask.task.user_id != current_user.id:
        abort(404)
    if not form.validate():
        flash("Invalid security token.", "error")
        return redirect(url_for("task_detail", task_id=subtask.task_id))

    subtask.is_completed = not subtask.is_completed
    db.session.commit()
    return redirect(url_for("task_detail", task_id=subtask.task_id))


@app.route("/subtasks/<int:subtask_id>/delete", methods=["POST"])
@login_required
def delete_subtask(subtask_id):
    """Remove a subtask."""
    form = CSRFForm()
    subtask = db.session.get(Subtask, subtask_id)
    if not subtask or subtask.task.user_id != current_user.id:
        abort(404)
    task_id = subtask.task_id
    if not form.validate():
        flash("Invalid security token.", "error")
        return redirect(url_for("task_detail", task_id=task_id))

    db.session.delete(subtask)
    db.session.commit()
    flash("Subtask removed.", "info")
    return redirect(url_for("task_detail", task_id=task_id))


@app.route("/tasks/<string:task_id>/links/add", methods=["POST"])
@login_required
def add_task_link(task_id):
    """Link a task to an existing or new task."""
    task = _get_user_task_or_404(task_id)
    form = TaskLinkForm()
    if not form.validate():
        for err in form.errors:
            flash(err, "error")
        return redirect(url_for("task_detail", task_id=task.id))

    if form.link_mode == "new":
        target_task = Task(
            user_id=current_user.id,
            group_id=task.group_id,
            title=form.new_task_title,
            state="Not Started",
            reminder_email=task.reminder_email or current_user.email,
        )
        db.session.add(target_task)
        db.session.flush()
    else:
        target_task = Task.query.filter_by(
            id=form.target_task_id, user_id=current_user.id
        ).first()
        if not target_task:
            flash("Selected target task not found.", "error")
            return redirect(url_for("task_detail", task_id=task.id))

    if target_task.id == task.id:
        flash("A task cannot be linked to itself.", "error")
        return redirect(url_for("task_detail", task_id=task.id))

    duplicate = TaskLink.query.filter_by(
        source_task_id=task.id,
        target_task_id=target_task.id,
        link_type=form.link_type,
    ).first()
    if duplicate:
        flash("Those tasks are already linked with that relationship.", "info")
        return redirect(url_for("task_detail", task_id=task.id))

    db.session.add(
        TaskLink(
            source_task_id=task.id,
            target_task_id=target_task.id,
            link_type=form.link_type,
        )
    )
    db.session.commit()
    flash(f"Linked with '{target_task.title}'.", "success")
    return redirect(url_for("task_detail", task_id=task.id))


@app.route("/links/<int:link_id>/delete", methods=["POST"])
@login_required
def delete_task_link(link_id):
    """Remove a link between two tasks."""
    form = CSRFForm()
    link = db.session.get(TaskLink, link_id)
    if not link or (
        link.source_task.user_id != current_user.id and link.target_task.user_id != current_user.id
    ):
        abort(404)

    next_task_id = SecurityManager.sanitize_text(request.form.get("task_id", ""))
    redirect_id = (
        next_task_id
        if SecurityManager.is_valid_uuid(next_task_id)
        else link.source_task_id
    )
    if not form.validate():
        flash("Invalid security token.", "error")
        return redirect(url_for("task_detail", task_id=redirect_id))

    db.session.delete(link)
    db.session.commit()
    flash("Task link removed.", "info")
    return redirect(url_for("task_detail", task_id=redirect_id))


@app.route("/groups/create", methods=["POST"])
@login_required
def create_group():
    """Create a custom task group."""
    form = GroupForm()
    if not form.validate():
        for err in form.errors:
            flash(err, "error")
        return redirect(url_for("dashboard"))

    default_names = {
        g.name.lower() for g in TaskGroup.query.filter(TaskGroup.user_id.is_(None)).all()
    }
    if form.name.lower() in default_names:
        flash(
            f"'{form.name}' matches a shared default group name.",
            "error",
        )
        return redirect(url_for("dashboard"))

    existing = TaskGroup.query.filter(
        TaskGroup.user_id == current_user.id,
        db.func.lower(TaskGroup.name) == form.name.lower(),
    ).first()
    if existing:
        flash(f"Group '{form.name}' already exists.", "error")
        return redirect(url_for("dashboard"))

    db.session.add(
        TaskGroup(
            user_id=current_user.id,
            name=form.name,
            color=form.color,
            is_default=False,
        )
    )
    db.session.commit()
    flash(f"Custom group '{form.name}' created.", "success")
    return redirect(url_for("dashboard"))


@app.route("/groups/<int:group_id>/delete", methods=["POST"])
@login_required
def delete_group(group_id):
    """Delete a custom group and optionally its tasks."""
    form = DeleteGroupForm()
    if not form.validate():
        for err in form.errors:
            flash(err, "error")
        return redirect(url_for("dashboard"))

    # Only user-owned custom groups can be deleted; shared defaults are protected.
    group = TaskGroup.query.filter_by(
        id=group_id, user_id=current_user.id, is_default=False
    ).first()
    if not group:
        flash("Default groups cannot be deleted.", "error")
        return redirect(url_for("dashboard"))

    name = group.name
    linked_tasks = Task.query.filter_by(user_id=current_user.id, group_id=group.id).all()
    deleted_count = 0

    if form.delete_tasks:
        for t in linked_tasks:
            db.session.delete(t)
            deleted_count += 1
    else:
        for t in linked_tasks:
            t.group_id = None

    db.session.delete(group)
    db.session.commit()

    if form.delete_tasks:
        flash(
            f"Custom group '{name}' and {deleted_count} linked task(s) deleted.",
            "info",
        )
    else:
        flash(
            f"Custom group '{name}' deleted; {len(linked_tasks)} task(s) moved to Ungrouped.",
            "info",
        )
    return redirect(url_for("dashboard"))


@app.route("/account", methods=["GET"])
@login_required
def account():
    """Show the current user's account settings."""
    return render_template("account.html")


@app.route("/account/clear-tasks", methods=["POST"])
@login_required
def clear_tasks():
    """Delete all of the current user's tasks after a password check."""
    form = CSRFForm()
    if not form.validate():
        flash("Invalid security token.", "error")
        return redirect(url_for("account"))
    if not current_user.check_password(form.raw_str("password")):
        flash("Incorrect password. No tasks were deleted.", "error")
        return redirect(url_for("account"))

    tasks = Task.query.filter_by(user_id=current_user.id).all()
    for task in tasks:
        db.session.delete(task)
    db.session.commit()
    flash(f"{len(tasks)} task(s) deleted.", "info")
    return redirect(url_for("account"))


@app.route("/account/delete", methods=["GET", "POST"])
@login_required
def delete_account():
    """Delete the current user's account."""
    if request.method == "POST":
        if current_user.is_admin:
            flash("Administrator accounts cannot delete themselves.", "error")
            return render_template("account_delete.html"), 403

        form = DeleteAccountForm()
        if not form.validate():
            for err in form.errors:
                flash(err, "error")
            return render_template("account_delete.html"), 400

        if not current_user.check_password(form.password):
            flash("Incorrect password. Account was not deleted.", "error")
            return render_template("account_delete.html"), 403

        user = current_user._get_current_object()
        logout_user()
        db.session.delete(user)
        db.session.commit()
        flash("Your account and all associated tasks have been deleted.", "info")
        return redirect(url_for("login"))

    return render_template("account_delete.html")

# Create tables and seed defaults only when INIT_DB=true.
if os.getenv("INIT_DB", "").lower() == "true":
    DatabaseResilience.connect_and_init_with_retry(app, db)
    with app.app_context():
        seed_default_groups()
        db.session.commit()
    seed_default_admin(app)

# Does nothing unless ENABLE_REMINDER_SCHEDULER=true.
EmailNotifier.start_scheduler(app, db)

if __name__ == "__main__":
    app.run(debug=True, port=5000)
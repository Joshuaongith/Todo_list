# Task Manager

A Flask app for organising tasks across groups, with calendar views and email reminders.

## Features

- User accounts with an admin portal
- Shared and custom task groups
- Task states, subtasks and linked tasks
- Repeating tasks
- Day, week, month and year calendar views
- Email reminders
- Times stored in UTC and shown in the user's time zone

## Tech stack

Python 3.14, Flask, Flask-Login, SQLAlchemy, PostgreSQL or SQLite, Gunicorn, Docker.

## Run locally

```bash
python -m venv .venv
source .venv/bin/activate        # Windows: .venv\Scripts\activate
pip install -r requirements.txt
```

Create a `.env` file in the project root:

```text
DATABASE_URL=sqlite:///todo.db
SECRET_KEY=replace-with-a-long-random-string
INIT_DB=true
ADMIN_EMAIL=admin@example.com
ADMIN_USERNAME=admin
ADMIN_PASSWORD=choose-a-strong-password
```

Then start the app and open http://127.0.0.1:5000:

```bash
python main.py
```

## Environment variables

| Variable | Purpose |
|---|---|
| `DATABASE_URL` | Database connection string (required) |
| `SECRET_KEY` | Signs session cookies (required) |
| `INIT_DB` | `true` creates the tables, default groups and admin |
| `ADMIN_EMAIL`, `ADMIN_USERNAME`, `ADMIN_PASSWORD` | First admin account |
| `ENABLE_REMINDER_SCHEDULER` | `true` sends reminders in the background |
| `SMTP_HOST`, `SMTP_PORT`, `SMTP_USER`, `SMTP_PASSWORD`, `SMTP_FROM` | Email settings |

Without `SMTP_HOST`, reminders are only logged, not sent.


## Deploy on Northflank

1. Create a PostgreSQL addon.
2. Create a secret group, link `POSTGRES_URI` as `DATABASE_URL`, and add the other variables.
3. Create a combined service from this repository using the `Dockerfile`, with public HTTP port 8000.
4. Set `INIT_DB=true` and the `ADMIN_*` variables for the first deploy, then remove them.

Run a single instance with one Gunicorn worker to avoid duplicate reminder emails.

## License

Released under the GNU license in the [LICENSE](LICENSE) file.
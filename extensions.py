# Copyright (C) 2026 Uzochukwu Joshua
# SPDX-License-Identifier: GPL-3.0-or-later

"""Shared Flask extension instances."""
 
from flask_login import LoginManager
from flask_sqlalchemy import SQLAlchemy
 
db = SQLAlchemy()
login_manager = LoginManager()
 
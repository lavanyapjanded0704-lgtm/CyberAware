from __future__ import annotations

import hmac
import re
import secrets
from functools import wraps
from typing import Callable

from flask import (
    Blueprint,
    current_app,
    jsonify,
    redirect,
    render_template,
    request,
    session,
    url_for,
)
from werkzeug.security import check_password_hash, generate_password_hash

from backend.database import create_user, get_user_by_id, get_user_for_login
from backend.errors import UserAlreadyExistsError
from backend.learning_translations import validate_language
from backend.rate_limiting import limiter
from backend.ui_translations import get_app_ui

auth_blueprint = Blueprint("auth", __name__)

EMAIL_RE = re.compile(r"^[^\s@]+@[^\s@]+\.[^\s@]+$")


def _auth_language() -> str:
    requested_language = (
        request.form.get("language")
        or request.args.get("language")
        or "en"
    )
    try:
        return validate_language(requested_language)
    except ValueError:
        return "en"


def _render_auth_template(
    template: str,
    error: str | None = None,
    status: int = 200,
):
    language = _auth_language()
    response = render_template(
        template,
        error=error,
        language=language,
        auth_ui=get_app_ui(language)["auth"],
        next_url=request.args.get("next"),
    )
    return (response, status) if status != 200 else response


def get_csrf_token() -> str:
    token = session.get("csrf_token")
    if not token:
        token = secrets.token_hex(32)
        session["csrf_token"] = token
    return token


def validate_csrf() -> bool:
    from flask import current_app

    if current_app.config.get("TESTING"):
        return True
    submitted = request.headers.get("X-CSRF-Token") or request.form.get("csrf_token")
    expected = session.get("csrf_token")
    return bool(
        submitted
        and expected
        and hmac.compare_digest(str(submitted), str(expected))
    )


def csrf_required(view: Callable):
    @wraps(view)
    def wrapped(*args, **kwargs):
        if request.method in {"POST", "PUT", "PATCH", "DELETE"} and not validate_csrf():
            if request.path.startswith("/api/"):
                return jsonify(
                    {
                        "ok": False,
                        "error": {
                            "code": "csrf_validation_failed",
                            "message": "Your session expired or the request failed validation. Refresh and try again.",
                        },
                    }
                ), 403
            return _render_auth_template("login.html", error="csrf_error", status=403)
        return view(*args, **kwargs)

    return wrapped


def login_required(view: Callable):
    @wraps(view)
    def wrapped(*args, **kwargs):
        user_id = session.get("user_id")
        if type(user_id) is not int or user_id < 1:
            session.pop("user_id", None)
            if request.path.startswith("/api/"):
                return jsonify(
                    {
                        "ok": False,
                        "error": {
                            "code": "authentication_required",
                            "message": "Please log in to continue.",
                        },
                    }
                ), 401
            return redirect(url_for("auth.login", next=request.path))
        return view(*args, **kwargs)

    return wrapped


def get_current_user() -> dict[str, object] | None:
    user_id = session.get("user_id")
    if type(user_id) is not int or user_id < 1:
        return None
    return get_user_by_id(user_id)


@auth_blueprint.route("/register", methods=["GET", "POST"])
@limiter.limit(
    lambda: current_app.config["REGISTER_RATE_LIMIT_PER_HOUR"],
    methods=["POST"],
)
def register():
    if "user_id" in session:
        return redirect(url_for("index"))

    error = None
    if request.method == "POST":
        if not validate_csrf():
            error = "csrf_error"
        else:
            name = request.form.get("name", "").strip()
            email = request.form.get("email", "").strip().lower()
            password = request.form.get("password", "")

            if len(name) < 2 or len(name) > 80:
                error = "name_length"
            elif len(email) > 254 or not EMAIL_RE.fullmatch(email):
                error = "invalid_email"
            elif len(password) < 8 or len(password) > 128:
                error = "password_length"
            else:
                try:
                    user_id = create_user(
                        name,
                        email,
                        generate_password_hash(password, method="scrypt"),
                    )
                except UserAlreadyExistsError:
                    error = "registration_failed"
                else:
                    session.clear()
                    session["user_id"] = user_id
                    session["csrf_token"] = secrets.token_hex(32)
                    session.permanent = False
                    return redirect(url_for("index"))

    return _render_auth_template("register.html", error=error)


@auth_blueprint.route("/login", methods=["GET", "POST"])
@limiter.limit(
    lambda: current_app.config["LOGIN_RATE_LIMIT_15_MINUTES"],
    methods=["POST"],
)
def login():
    if "user_id" in session:
        return redirect(url_for("index"))

    error = None
    if request.method == "POST":
        if not validate_csrf():
            error = "csrf_error"
        else:
            email = request.form.get("email", "").strip().lower()
            password = request.form.get("password", "")
            if not email or not password:
                error = "missing_credentials"
            else:
                row = get_user_for_login(email)
                if row is None or not check_password_hash(row["password_hash"], password):
                    error = "invalid_credentials"
                else:
                    session.clear()
                    session["user_id"] = int(row["id"])
                    session["csrf_token"] = secrets.token_hex(32)
                    session.permanent = False
                    next_url = request.args.get("next")
                    if next_url and next_url.startswith("/") and not next_url.startswith("//"):
                        return redirect(next_url)
                    return redirect(url_for("index"))

    return _render_auth_template("login.html", error=error)


@auth_blueprint.route("/logout", methods=["POST"])
@csrf_required
def logout():
    session.clear()
    return redirect(url_for("auth.login"))

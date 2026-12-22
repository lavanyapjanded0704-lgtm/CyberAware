from __future__ import annotations

import logging
import os
import secrets
import tempfile
import weakref
from pathlib import Path
from urllib.parse import urlsplit

from dotenv import load_dotenv
from flask import Flask, jsonify, render_template, request
from limits.errors import StorageError
from werkzeug.exceptions import HTTPException
from werkzeug.middleware.proxy_fix import ProxyFix

from backend.api import api_blueprint, error_response
from backend.database import close_db, init_db, validate_database_config
from backend.dashboard_api import dashboard_blueprint
from backend.errors import DatabaseUnavailableError
from backend.learning_api import learning_blueprint
from backend.logging_config import configure_app_logging
from backend.auth import auth_blueprint, get_csrf_token, get_current_user, validate_csrf
from backend.rate_limiting import limiter

load_dotenv()

logger = logging.getLogger(__name__)


def _max_content_length() -> int:
    value = os.environ.get("CYBERAWARE_MAX_CONTENT_LENGTH", "").strip()
    if not value:
        return 6 * 1024 * 1024
    try:
        content_length = int(value)
    except ValueError as error:
        raise RuntimeError(
            "CYBERAWARE_MAX_CONTENT_LENGTH must be a positive integer."
        ) from error
    if content_length <= 0:
        raise RuntimeError(
            "CYBERAWARE_MAX_CONTENT_LENGTH must be a positive integer."
        )
    return content_length


def _rate_limit_storage_uri(app_environment: str) -> str:
    raw_storage_uri = os.environ.get(
        "CYBERAWARE_RATE_LIMIT_STORAGE_URL",
    )
    storage_uri = (raw_storage_uri or "").strip()
    surrounding_whitespace = bool(
        raw_storage_uri and raw_storage_uri != raw_storage_uri.strip()
    )
    quote_candidate = (raw_storage_uri or "").strip()
    surrounding_quotes = (
        len(quote_candidate) >= 2
        and quote_candidate[0] == quote_candidate[-1]
        and quote_candidate[0] in {"'", '"'}
    )

    try:
        parsed_uri = urlsplit(storage_uri) if storage_uri else None
        parsed_scheme = parsed_uri.scheme if parsed_uri else "none"
        hostname_present = bool(parsed_uri and parsed_uri.hostname)
    except ValueError:
        parsed_uri = None
        parsed_scheme = "unparseable"
        hostname_present = False

    logger.warning(
        "Rate-limit storage URL diagnostic: present=%s scheme=%s "
        "hostname_present=%s surrounding_quotes=%s surrounding_whitespace=%s",
        raw_storage_uri is not None,
        parsed_scheme,
        hostname_present,
        surrounding_quotes,
        surrounding_whitespace,
    )

    if not storage_uri:
        if app_environment == "production":
            raise RuntimeError(
                "CYBERAWARE_RATE_LIMIT_STORAGE_URL must point to Redis in production."
            )
        return "memory://"

    if storage_uri == "memory://":
        if app_environment == "production":
            raise RuntimeError(
                "Production requires Redis rate-limit storage; in-memory storage is not allowed."
            )
        return storage_uri

    if parsed_uri is None:
        raise RuntimeError(
            "CYBERAWARE_RATE_LIMIT_STORAGE_URL must be a valid Redis URL."
        )
    if parsed_uri.scheme not in {"redis", "rediss"} or not parsed_uri.hostname:
        raise RuntimeError(
            "CYBERAWARE_RATE_LIMIT_STORAGE_URL must be a valid Redis URL."
        )
    return storage_uri


def _positive_limit(env_name: str, default: int, period: str) -> str:
    value = os.environ.get(env_name, str(default)).strip()
    try:
        count = int(value)
    except ValueError as error:
        raise RuntimeError(f"{env_name} must be a positive integer.") from error
    if count <= 0:
        raise RuntimeError(f"{env_name} must be a positive integer.")
    return f"{count} per {period}"


def _trusted_proxy_hops() -> int:
    value = os.environ.get("CYBERAWARE_TRUSTED_PROXY_HOPS", "0").strip()
    try:
        hops = int(value)
    except ValueError as error:
        raise RuntimeError(
            "CYBERAWARE_TRUSTED_PROXY_HOPS must be a non-negative integer."
        ) from error
    if hops < 0:
        raise RuntimeError(
            "CYBERAWARE_TRUSTED_PROXY_HOPS must be a non-negative integer."
        )
    return hops


def create_app(test_config: dict[str, object] | None = None) -> Flask:
    app = Flask(__name__, template_folder="templates", static_folder="static")
    app_environment = os.environ.get("APP_ENV", "development").strip().lower()
    if app_environment not in {"development", "production"}:
        raise RuntimeError(
            "APP_ENV must be either 'development' or 'production'."
        )
    configured_secret = os.environ.get("APP_SECRET_KEY", "").strip()
    if app_environment == "production" and not configured_secret:
        raise RuntimeError(
            "APP_SECRET_KEY must be configured when APP_ENV=production."
        )
    app.config.from_mapping(
        APP_ENV=app_environment,
        SECRET_KEY=configured_secret or secrets.token_hex(32),
        SESSION_COOKIE_HTTPONLY=True,
        SESSION_COOKIE_SAMESITE="Lax",
        SESSION_COOKIE_SECURE=app_environment == "production",
        MAX_CONTENT_LENGTH=_max_content_length(),
        MODEL_DIR=os.environ.get("CYBERAWARE_MODEL_DIR") or None,
        DATABASE=os.environ.get(
            "CYBERAWARE_DATABASE",
            str(Path(app.instance_path) / "cyberaware.sqlite3"),
        ),
        DATABASE_URL=os.environ.get("CYBERAWARE_DATABASE_URL", "").strip()
        or None,
        AUTO_INIT_DATABASE=True,
        RATELIMIT_STORAGE_URI=_rate_limit_storage_uri(app_environment),
        RATELIMIT_STRATEGY="sliding-window-counter",
        RATELIMIT_SWALLOW_ERRORS=False,
        RATELIMIT_IN_MEMORY_FALLBACK_ENABLED=False,
        RATELIMIT_HEADERS_ENABLED=False,
        RATELIMIT_KEY_PREFIX=os.environ.get(
            "CYBERAWARE_RATE_LIMIT_KEY_PREFIX",
            "cyberaware",
        ).strip()
        or "cyberaware",
        TRUSTED_PROXY_HOPS=_trusted_proxy_hops(),
        LOGIN_RATE_LIMIT_15_MINUTES=_positive_limit(
            "CYBERAWARE_LOGIN_LIMIT_PER_15_MINUTES",
            10,
            "15 minutes",
        ),
        REGISTER_RATE_LIMIT_PER_HOUR=_positive_limit(
            "CYBERAWARE_REGISTER_LIMIT_PER_HOUR",
            5,
            "hour",
        ),
        PHISHING_RATE_LIMIT_PER_MINUTE=_positive_limit(
            "CYBERAWARE_PHISHING_LIMIT_PER_MINUTE",
            30,
            "minute",
        ),
        DIGITAL_ARREST_RATE_LIMIT_PER_MINUTE=_positive_limit(
            "CYBERAWARE_DIGITAL_ARREST_LIMIT_PER_MINUTE",
            10,
            "minute",
        ),
        APK_RATE_LIMIT_PER_MINUTE=_positive_limit(
            "CYBERAWARE_APK_LIMIT_PER_MINUTE",
            5,
            "minute",
        ),
        RATE_LIMIT_QR_PER_MINUTE=_positive_limit(
            "CYBERAWARE_QR_LIMIT_PER_MINUTE",
            10,
            "minute",
        ),
    )
    if test_config:
        app.config.update(test_config)
        if "DATABASE_URL" not in test_config:
            app.config["DATABASE_URL"] = None
        if (
            test_config.get("TESTING")
            and app.config["APP_ENV"] != "production"
            and "RATELIMIT_STORAGE_URI" not in test_config
        ):
            app.config["RATELIMIT_STORAGE_URI"] = "memory://"
        if (
            test_config.get("TESTING")
            and "DATABASE" not in test_config
            and not app.config["DATABASE_URL"]
            and app.config["AUTO_INIT_DATABASE"]
            and app.config["APP_ENV"] != "production"
        ):
            test_database_directory = tempfile.TemporaryDirectory(
                prefix="cyberaware-test-"
            )
            app.config["DATABASE"] = str(
                Path(test_database_directory.name) / "cyberaware.sqlite3"
            )
            app.extensions["cyberaware_test_database_directory"] = (
                test_database_directory
            )
            weakref.finalize(app, test_database_directory.cleanup)

    if app.config["APP_ENV"] == "production":
        configured_storage_uri = app.config["RATELIMIT_STORAGE_URI"]
        try:
            parsed_storage_uri = urlsplit(str(configured_storage_uri))
        except ValueError as error:
            raise RuntimeError(
                "Production rate-limit storage must use a Redis URL."
            ) from error
        if (
            parsed_storage_uri.scheme not in {"redis", "rediss"}
            or not parsed_storage_uri.hostname
        ):
            raise RuntimeError(
                "Production rate-limit storage must use a Redis URL."
            )

    trusted_proxy_hops = app.config["TRUSTED_PROXY_HOPS"]
    if not isinstance(trusted_proxy_hops, int) or trusted_proxy_hops < 0:
        raise RuntimeError(
            "TRUSTED_PROXY_HOPS must be a non-negative integer."
        )
    if trusted_proxy_hops:
        app.wsgi_app = ProxyFix(
            app.wsgi_app,
            x_for=trusted_proxy_hops,
        )

    configure_app_logging(app)
    limiter.init_app(app)
    app.register_blueprint(auth_blueprint)
    app.register_blueprint(api_blueprint)
    app.register_blueprint(dashboard_blueprint)
    app.register_blueprint(learning_blueprint)
    app.teardown_appcontext(close_db)

    app.jinja_env.globals["csrf_token"] = get_csrf_token

    @app.context_processor
    def inject_current_user():
        return {"current_user": get_current_user()}

    @app.before_request
    def protect_api_mutations():
        if (
            request.method in {"POST", "PUT", "PATCH", "DELETE"}
            and request.path.startswith("/api/")
            and not validate_csrf()
        ):
            return jsonify(
                {
                    "ok": False,
                    "error": {
                        "code": "csrf_validation_failed",
                        "message": "Your session expired or the request failed validation. Refresh and try again.",
                    },
                }
            ), 403

    @app.cli.command("init-db")
    def initialize_sqlite_database() -> None:
        """Create or safely upgrade the local SQLite schema."""
        with app.app_context():
            init_db()

    with app.app_context():
        if app.config["DATABASE_URL"]:
            validate_database_config()
        elif (
            app.config["AUTO_INIT_DATABASE"]
            and app.config["APP_ENV"] != "production"
                ):
            init_db()

    @app.get("/")
    def index():
        return render_template("index.html")

    @app.get("/government-help")
    def government_help():
        return render_template("government_help.html")

    @app.get("/health")
    def health():
        return jsonify({"status": "ok"})

    @app.errorhandler(HTTPException)
    def handle_http_error(error: HTTPException):
        if request.path.startswith("/api/"):
            return error_response(
                error.code or 500,
                "http_error",
                error.description,
            )
        return error

    @app.errorhandler(429)
    def handle_rate_limit_error(error: HTTPException):
        if request.path.startswith("/api/"):
            return error_response(
                429,
                "rate_limit_exceeded",
                "Too many requests. Please try again later.",
            )
        return error

    @app.errorhandler(StorageError)
    def handle_rate_limit_storage_error(_error: StorageError):
        app.logger.error("Rate-limit storage is unavailable.")
        if request.path.startswith("/api/"):
            return error_response(
                503,
                "rate_limit_storage_unavailable",
                "Rate-limit protection is temporarily unavailable.",
            )
        return "Rate-limit protection is temporarily unavailable.", 503

    @app.errorhandler(DatabaseUnavailableError)
    def handle_database_unavailable(_error: DatabaseUnavailableError):
        app.logger.error("Configured database is unavailable.")
        if request.path.startswith("/api/"):
            return error_response(
                503,
                "database_unavailable",
                "The database is temporarily unavailable.",
            )
        return render_template("500.html"), 503

    @app.errorhandler(Exception)
    def handle_unexpected_error(_error: Exception):
        app.logger.exception("Unhandled application error.")
        if request.path.startswith("/api/"):
            return error_response(
                500,
                "internal_server_error",
                "An unexpected server error occurred.",
            )
        return render_template("500.html"), 500

    return app


app = create_app()


if __name__ == "__main__":
    debug_enabled = (
        app.config["APP_ENV"] == "development"
        and os.environ.get("FLASK_DEBUG", "").strip().lower()
        in {"1", "true", "yes"}
    )
    app.run(
        host="127.0.0.1",
        port=int(os.environ.get("PORT", "5000")),
        debug=debug_enabled,
    )

from __future__ import annotations

import json
import sqlite3
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Generator, Iterator, Mapping
from urllib.parse import urlsplit

from flask import current_app, g

from backend.errors import DatabaseUnavailableError, UserAlreadyExistsError
from backend.language_support import LEARNING_LANGUAGES

try:
    from sqlalchemy import create_engine, text
    from sqlalchemy.engine import Engine, URL, make_url
    from sqlalchemy.exc import IntegrityError as SQLAlchemyIntegrityError
    from sqlalchemy.exc import SQLAlchemyError
    from sqlalchemy.pool import NullPool
except ImportError:
    create_engine = None
    text = None
    Engine = Any
    URL = Any
    make_url = None
    SQLAlchemyIntegrityError = ()
    SQLAlchemyError = ()
    NullPool = None

_SQLALCHEMY_ERRORS = (
    (SQLAlchemyError,)
    if isinstance(SQLAlchemyError, type)
    else ()
)
_SQLALCHEMY_INTEGRITY_ERRORS = (
    (SQLAlchemyIntegrityError,)
    if isinstance(SQLAlchemyIntegrityError, type)
    else ()
)

SCAN_CATEGORY_LABELS = {
    "phishing": "Phishing & QR",
    "digital_arrest": "Digital arrest",
    "malicious_application": "Android app permissions",
}

LEARNING_CATEGORY_LABELS = {
    "phishing": "Phishing awareness",
    "digital-arrest": "Digital arrest awareness",
    "malicious-application": "Malicious application awareness",
}

_SCHEMA = """
CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL,
    email TEXT NOT NULL UNIQUE COLLATE NOCASE,
    password_hash TEXT NOT NULL,
    preferred_language TEXT NOT NULL DEFAULT 'en',
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS quiz_attempts (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    learner_id TEXT NOT NULL,
    category TEXT NOT NULL,
    score INTEGER NOT NULL CHECK (score >= 0),
    total INTEGER NOT NULL CHECK (total > 0),
    percentage INTEGER NOT NULL CHECK (percentage BETWEEN 0 AND 100),
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS learning_progress (
    learner_id TEXT NOT NULL,
    category TEXT NOT NULL,
    article_viewed INTEGER NOT NULL DEFAULT 0 CHECK (article_viewed IN (0, 1)),
    quiz_attempts INTEGER NOT NULL DEFAULT 0 CHECK (quiz_attempts >= 0),
    best_percentage INTEGER CHECK (best_percentage BETWEEN 0 AND 100),
    latest_percentage INTEGER CHECK (latest_percentage BETWEEN 0 AND 100),
    updated_at TEXT NOT NULL,
    PRIMARY KEY (learner_id, category)
);

CREATE TABLE IF NOT EXISTS scan_history (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    category TEXT NOT NULL CHECK (
        category IN ('phishing', 'digital_arrest', 'malicious_application')
    ),
    scan_type TEXT NOT NULL DEFAULT 'legacy' CHECK (
        scan_type IN ('url', 'qr', 'digital_arrest', 'malicious_application', 'legacy')
    ),
    risk_level TEXT NOT NULL CHECK (
        risk_level IN ('low', 'medium', 'high', 'critical', 'unknown', 'not_assessed')
    ),
    risk_group TEXT NOT NULL CHECK (
        risk_group IN ('safe', 'suspicious', 'high_risk', 'unclassified')
    ),
    result_summary TEXT NOT NULL DEFAULT 'Historical scan; report unavailable.',
    report_json TEXT,
    created_at TEXT NOT NULL,
    user_id INTEGER
);

CREATE INDEX IF NOT EXISTS quiz_attempts_learner_category_idx
    ON quiz_attempts (learner_id, category, created_at);

CREATE INDEX IF NOT EXISTS scan_history_created_idx
    ON scan_history (created_at DESC, id DESC);

CREATE INDEX IF NOT EXISTS users_email_idx
    ON users (email);
"""


class _DatabaseResult:
    def __init__(self, result: Any) -> None:
        self._result = result

    def __iter__(self) -> Iterator[Mapping[str, object]]:
        return iter(self._result.mappings())

    @property
    def rowcount(self) -> int:
        return int(self._result.rowcount)

    def fetchone(self) -> Mapping[str, object] | None:
        row = self._result.mappings().fetchone()
        return row

    def fetchall(self) -> list[Mapping[str, object]]:
        return list(self._result.mappings().fetchall())


class _SQLAlchemyConnection:
    def __init__(self, connection: Any) -> None:
        self._connection = connection
        self._transaction: Any | None = None

    def execute(
        self,
        statement: str,
        parameters: tuple[object, ...] | list[object] | None = None,
    ) -> _DatabaseResult:
        values = tuple(parameters or ())
        placeholders = statement.count("?")
        if placeholders != len(values):
            raise ValueError("Database query parameter count does not match.")
        if values:
            parts = statement.split("?")
            named_statement = parts[0]
            bindings: dict[str, object] = {}
            for index, value in enumerate(values):
                name = f"p{index}"
                named_statement += f":{name}" + parts[index + 1]
                bindings[name] = value
            result = self._connection.execute(text(named_statement), bindings)
        else:
            result = self._connection.execute(text(statement))
        return _DatabaseResult(result)

    def commit(self) -> None:
        if self._transaction is not None and self._transaction.is_active:
            self._transaction.commit()
        elif self._connection.in_transaction():
            self._connection.commit()
        self._transaction = None

    def rollback(self) -> None:
        if self._transaction is not None and self._transaction.is_active:
            self._transaction.rollback()
        elif self._connection.in_transaction():
            self._connection.rollback()
        self._transaction = None

    def close(self) -> None:
        self._connection.close()

    def __enter__(self) -> _SQLAlchemyConnection:
        if self._transaction is not None and self._transaction.is_active:
            raise RuntimeError("Nested database transactions are not supported.")
        if self._connection.in_transaction():
            self._transaction = self._connection.get_transaction()
        else:
            self._transaction = self._connection.begin()
        return self

    def __exit__(self, exception_type, _exception, _traceback) -> None:
        if exception_type is None:
            self.commit()
        else:
            self.rollback()


def _postgres_url() -> str | None:
    configured_url = current_app.config.get("DATABASE_URL")
    if not configured_url:
        return None
    if not isinstance(configured_url, str):
        raise RuntimeError("CYBERAWARE_DATABASE_URL must be a PostgreSQL URL.")
    try:
        parsed_url = urlsplit(configured_url)
    except ValueError as error:
        current_app.logger.error(
            "Configured PostgreSQL URL could not be parsed "
            "(failure_stage=url_parsing, exception_class=%s).",
            type(error).__name__,
        )
        raise RuntimeError(
            "CYBERAWARE_DATABASE_URL must be a valid PostgreSQL URL."
        ) from error
    if parsed_url.scheme not in {
        "postgres",
        "postgresql",
        "postgresql+psycopg",
    } or not parsed_url.hostname:
        raise RuntimeError(
            "CYBERAWARE_DATABASE_URL must be a valid PostgreSQL URL."
        )
    return configured_url


def validate_database_config() -> None:
    _postgres_url()


def _postgres_engine() -> Engine:
    engine = current_app.extensions.get("cyberaware_postgres_engine")
    if engine is not None:
        return engine
    if create_engine is None or make_url is None:
        raise DatabaseUnavailableError(
            "PostgreSQL support dependencies are not installed."
        )
    configured_url = _postgres_url()
    if configured_url is None:
        raise RuntimeError("A PostgreSQL database URL is required.")
    failure_stage = "url_parsing"
    try:
        try:
            url = make_url(configured_url)
        except ValueError:
            try:
                urlsplit(configured_url).port
            except ValueError:
                failure_stage = "port_parsing"
            raise
        failure_stage = "driver_setup"
        if url.drivername in {"postgres", "postgresql"}:
            url = url.set(drivername="postgresql+psycopg")
        url = url.set(query={**url.query, "sslmode": "require"})
        failure_stage = "sqlalchemy_engine_creation"
        engine = create_engine(
            url,
            pool_pre_ping=True,
            pool_size=5,
            max_overflow=10,
            pool_timeout=10,
            pool_recycle=1800,
            connect_args={"connect_timeout": 5},
        )
    except (ImportError, ValueError) + _SQLALCHEMY_ERRORS as error:
        if isinstance(error, ImportError):
            error_category = "dependency_import"
            failure_stage = "driver_setup"
        elif isinstance(error, ValueError):
            error_category = "invalid_configuration"
        else:
            error_category = "sqlalchemy_engine_setup"
        current_app.logger.error(
            "Configured PostgreSQL engine could not be created "
            "(failure_stage=%s, exception_class=%s, error_category=%s).",
            failure_stage,
            type(error).__name__,
            error_category,
        )
        raise DatabaseUnavailableError(
            "The configured PostgreSQL database is unavailable."
        ) from error
    current_app.extensions["cyberaware_postgres_engine"] = engine
    return engine


def _sqlite_engine() -> Engine:
    engine = current_app.extensions.get("cyberaware_sqlite_engine")
    if engine is not None:
        return engine
    if create_engine is None or NullPool is None or make_url is None:
        raise DatabaseUnavailableError(
            "SQLAlchemy support dependencies are not installed."
        )
    database_path = str(current_app.config["DATABASE"])
    if database_path != ":memory:":
        Path(database_path).parent.mkdir(parents=True, exist_ok=True)
    engine = create_engine(
        URL.create("sqlite", database=database_path),
        poolclass=NullPool,
        connect_args={"timeout": 5},
    )
    current_app.extensions["cyberaware_sqlite_engine"] = engine
    return engine


def _connect_sqlite() -> sqlite3.Connection:
    database_path = str(current_app.config["DATABASE"])
    if database_path != ":memory:":
        Path(database_path).parent.mkdir(parents=True, exist_ok=True)
    connection = sqlite3.connect(database_path, timeout=5)
    connection.row_factory = sqlite3.Row
    connection.execute("PRAGMA foreign_keys = ON")
    return connection


def _connect() -> sqlite3.Connection | _SQLAlchemyConnection:
    if _postgres_url() is not None:
        try:
            return _SQLAlchemyConnection(_postgres_engine().connect())
        except DatabaseUnavailableError:
            raise
        except _SQLALCHEMY_ERRORS as error:
            current_app.logger.error("Configured PostgreSQL database connection failed.")
            raise DatabaseUnavailableError(
                "The configured PostgreSQL database is unavailable."
            ) from error
    if create_engine is not None and text is not None and NullPool is not None:
        try:
            return _SQLAlchemyConnection(_sqlite_engine().connect())
        except _SQLALCHEMY_ERRORS as error:
            current_app.logger.error("Configured SQLite database connection failed.")
            raise DatabaseUnavailableError(
                "The configured SQLite database is unavailable."
            ) from error
    return _connect_sqlite()


def init_db() -> None:
    if _postgres_url() is not None:
        raise RuntimeError(
            "PostgreSQL schema changes must be applied explicitly with Alembic."
        )
    connection: sqlite3.Connection | None = None
    try:
        connection = _connect_sqlite()
        connection.executescript(_SCHEMA)
        user_columns = {
            row["name"]
            for row in connection.execute("PRAGMA table_info(users)")
        }
        if "preferred_language" not in user_columns:
            connection.execute(
                "ALTER TABLE users ADD COLUMN "
                "preferred_language TEXT NOT NULL DEFAULT 'en'"
            )
        for table in ("quiz_attempts", "learning_progress", "scan_history"):
            columns = {
                row["name"]
                for row in connection.execute(f"PRAGMA table_info({table})")
            }
            if "user_id" not in columns:
                connection.execute(
                    f"ALTER TABLE {table} ADD COLUMN user_id INTEGER"
                )
        scan_columns = {
            row["name"]
            for row in connection.execute("PRAGMA table_info(scan_history)")
        }
        if "scan_type" not in scan_columns:
            connection.execute(
                "ALTER TABLE scan_history ADD COLUMN "
                "scan_type TEXT NOT NULL DEFAULT 'legacy'"
            )
        if "result_summary" not in scan_columns:
            connection.execute(
                "ALTER TABLE scan_history ADD COLUMN "
                "result_summary TEXT NOT NULL "
                "DEFAULT 'Historical scan; report unavailable.'"
            )
        if "report_json" not in scan_columns:
            connection.execute(
                "ALTER TABLE scan_history ADD COLUMN report_json TEXT"
            )
        connection.execute(
            "CREATE INDEX IF NOT EXISTS quiz_attempts_user_idx "
            "ON quiz_attempts (user_id, created_at)"
        )
        connection.execute(
            "CREATE INDEX IF NOT EXISTS learning_progress_user_idx "
            "ON learning_progress (user_id, category)"
        )
        connection.execute(
            "CREATE INDEX IF NOT EXISTS scan_history_user_idx "
            "ON scan_history (user_id, created_at)"
        )
        connection.execute(
            "CREATE INDEX IF NOT EXISTS scan_history_user_type_idx "
            "ON scan_history (user_id, scan_type, created_at DESC, id DESC)"
        )
        connection.execute(
            "CREATE INDEX IF NOT EXISTS scan_history_user_created_idx "
            "ON scan_history (user_id, created_at DESC, id DESC)"
        )
        connection.commit()
    except (sqlite3.Error, OSError) as error:
        current_app.logger.error("CyberAware SQLite initialization failed.")
        raise DatabaseUnavailableError(
            "The local SQLite database could not be initialized."
        ) from error
    finally:
        if connection is not None:
            connection.close()


def get_db() -> sqlite3.Connection | _SQLAlchemyConnection:
    if "db" not in g:
        try:
            g.db = _connect()
        except (sqlite3.Error, OSError) + _SQLALCHEMY_ERRORS as error:
            current_app.logger.error("CyberAware database connection failed.")
            raise DatabaseUnavailableError(
                "The configured database is unavailable."
            ) from error
    return g.db


@contextmanager
def _database_operation(
    operation: str,
) -> Generator[sqlite3.Connection | _SQLAlchemyConnection, None, None]:
    try:
        yield get_db()
    except (sqlite3.Error, OSError) + _SQLALCHEMY_ERRORS as error:
        current_app.logger.error(
            "CyberAware database operation failed: %s.",
            operation,
        )
        raise DatabaseUnavailableError(
            "The configured database is temporarily unavailable."
        ) from error


def close_db(_error: BaseException | None = None) -> None:
    connection = g.pop("db", None)
    if connection is not None:
        if _error is not None:
            connection.rollback()
        connection.close()


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def create_user(
    name: str,
    email: str,
    password_hash: str,
) -> int:
    timestamp = _utc_now()
    with _database_operation("create user account") as connection:
        try:
            with connection:
                cursor = connection.execute(
                    """
                    INSERT INTO users (name, email, password_hash, created_at, updated_at)
                    VALUES (?, ?, ?, ?, ?)
                    RETURNING id
                    """,
                    (name, email, password_hash, timestamp, timestamp),
                )
                row = cursor.fetchone()
        except (sqlite3.IntegrityError,) + _SQLALCHEMY_INTEGRITY_ERRORS as error:
            raise UserAlreadyExistsError(
                "An account already exists with that email address."
            ) from error
    if row is None:
        raise DatabaseUnavailableError(
            "The database did not return the new account identifier."
        )
    return int(row["id"])


def get_user_by_id(user_id: int) -> dict[str, object] | None:
    if type(user_id) is not int or user_id < 1:
        return None
    with _database_operation("read user account") as connection:
        row = connection.execute(
            """
            SELECT id, name, email, created_at, preferred_language
            FROM users
            WHERE id = ?
            """,
            (user_id,),
        ).fetchone()
    return dict(row) if row is not None else None


def get_user_for_login(email: str) -> dict[str, object] | None:
    with _database_operation("read login account") as connection:
        row = connection.execute(
            """
            SELECT id, name, email, password_hash
            FROM users
            WHERE lower(email) = lower(?)
            """,
            (email,),
        ).fetchone()
    return dict(row) if row is not None else None


def get_preferred_language(user_id: int | None) -> str:
    if type(user_id) is not int or user_id < 1:
        return "en"
    with _database_operation("read learning language preference") as connection:
        row = connection.execute(
            "SELECT preferred_language FROM users WHERE id = ?",
            (user_id,),
        ).fetchone()
    language = row["preferred_language"] if row is not None else "en"
    return language if language in LEARNING_LANGUAGES else "en"


def set_preferred_language(user_id: int, language: str) -> bool:
    if type(user_id) is not int or user_id < 1:
        raise ValueError("A valid authenticated user is required.")
    if language not in LEARNING_LANGUAGES:
        raise ValueError("The learning language is not supported.")
    with _database_operation("save learning language preference") as connection:
        with connection:
            cursor = connection.execute(
                """
                UPDATE users
                SET preferred_language = ?, updated_at = ?
                WHERE id = ?
                """,
                (language, _utc_now(), user_id),
            )
    return cursor.rowcount == 1


def get_learning_progress(learner_id: str) -> dict[str, dict[str, object]]:
    with _database_operation("read learning progress") as connection:
        rows = connection.execute(
            """
            SELECT category, article_viewed, quiz_attempts,
                   best_percentage, latest_percentage, updated_at
            FROM learning_progress
            WHERE learner_id = ?
            """,
            (learner_id,),
        ).fetchall()
    return {
        row["category"]: {
            "article_viewed": bool(row["article_viewed"]),
            "quiz_attempts": int(row["quiz_attempts"]),
            "best_percentage": row["best_percentage"],
            "latest_percentage": row["latest_percentage"],
            "updated_at": row["updated_at"],
        }
        for row in rows
    }


def mark_article_viewed(learner_id: str, category: str) -> dict[str, object]:
    updated_at = _utc_now()
    with _database_operation("save article progress") as connection:
        with connection:
            connection.execute(
                """
                INSERT INTO learning_progress (
                    learner_id, category, article_viewed, quiz_attempts, updated_at
                )
                VALUES (?, ?, TRUE, 0, ?)
                ON CONFLICT (learner_id, category) DO UPDATE SET
                    article_viewed = TRUE,
                    updated_at = excluded.updated_at
                """,
                (learner_id, category, updated_at),
            )
    return get_learning_progress(learner_id)[category]


def record_quiz_attempt(
    learner_id: str,
    category: str,
    score: int,
    total: int,
    percentage: int,
) -> dict[str, object]:
    updated_at = _utc_now()
    with _database_operation("save quiz result") as connection:
        with connection:
            current = connection.execute(
                """
                SELECT article_viewed, quiz_attempts, best_percentage
                FROM learning_progress
                WHERE learner_id = ? AND category = ?
                """,
                (learner_id, category),
            ).fetchone()
            connection.execute(
                """
                INSERT INTO quiz_attempts (
                    learner_id, category, score, total, percentage, created_at
                )
                VALUES (?, ?, ?, ?, ?, ?)
                """,
                (learner_id, category, score, total, percentage, updated_at),
            )
            if current is None:
                connection.execute(
                    """
                    INSERT INTO learning_progress (
                        learner_id, category, article_viewed, quiz_attempts,
                        best_percentage, latest_percentage, updated_at
                    )
                    VALUES (?, ?, FALSE, 1, ?, ?, ?)
                    """,
                    (learner_id, category, percentage, percentage, updated_at),
                )
                best_percentage = percentage
                attempts = 1
                article_viewed = False
            else:
                existing_best = current["best_percentage"]
                best_percentage = max(
                    percentage,
                    int(existing_best) if existing_best is not None else percentage,
                )
                attempts = int(current["quiz_attempts"]) + 1
                article_viewed = bool(current["article_viewed"])
                connection.execute(
                    """
                    UPDATE learning_progress
                    SET quiz_attempts = ?, best_percentage = ?,
                        latest_percentage = ?, updated_at = ?
                    WHERE learner_id = ? AND category = ?
                    """,
                    (
                        attempts,
                        best_percentage,
                        percentage,
                        updated_at,
                        learner_id,
                        category,
                    ),
                )
    return {
        "article_viewed": article_viewed,
        "quiz_attempts": attempts,
        "best_percentage": best_percentage,
        "latest_percentage": percentage,
        "updated_at": updated_at,
    }


def record_scans(
    user_id: int,
    scans: list[tuple[str, str, str, dict[str, object]]],
) -> list[int]:
    if type(user_id) is not int or user_id < 1:
        raise ValueError("A valid authenticated user is required to record a scan.")
    expected_category = {
        "url": "phishing",
        "qr": "phishing",
        "digital_arrest": "digital_arrest",
        "malicious_application": "malicious_application",
    }
    risk_groups = {
        "low": "safe",
        "medium": "suspicious",
        "high": "high_risk",
        "critical": "high_risk",
        "unknown": "unclassified",
        "not_assessed": "unclassified",
    }
    prepared_scans: list[tuple[str, str, str, str, str, str]] = []
    for category, risk_level, scan_type, report in scans:
        if category not in SCAN_CATEGORY_LABELS:
            raise ValueError("Unsupported scan category.")
        if expected_category.get(scan_type) != category:
            raise ValueError("Scan type does not match the scan category.")
        if risk_level not in risk_groups:
            raise ValueError("Unsupported scan risk level.")
        summary = report.get("summary")
        if not isinstance(summary, str) or not summary:
            raise ValueError("A non-empty scan result summary is required.")
        report_json = json.dumps(report, ensure_ascii=False, separators=(",", ":"))
        prepared_scans.append(
            (
                category,
                scan_type,
                risk_level,
                risk_groups[risk_level],
                summary,
                report_json,
            )
        )
    if not prepared_scans:
        return []

    created_at = _utc_now()
    scan_ids = []
    with _database_operation("record scan metadata") as connection:
        with connection:
            for (
                category,
                scan_type,
                risk_level,
                risk_group,
                summary,
                report_json,
            ) in prepared_scans:
                cursor = connection.execute(
                    """
                    INSERT INTO scan_history (
                        category, scan_type, risk_level, risk_group,
                        result_summary, report_json, created_at, user_id
                    )
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                    RETURNING id
                    """,
                    (
                        category,
                        scan_type,
                        risk_level,
                        risk_group,
                        summary,
                        report_json,
                        created_at,
                        user_id,
                    ),
                )
                row = cursor.fetchone()
                if row is None:
                    raise DatabaseUnavailableError(
                        "The database did not return the new scan identifier."
                    )
                scan_ids.append(int(row["id"]))
    return scan_ids


def record_scan(
    category: str,
    risk_level: str,
    user_id: int,
    scan_type: str,
    report: dict[str, object],
) -> int:
    return record_scans(
        user_id,
        [(category, risk_level, scan_type, report)],
    )[0]


def get_dashboard_data(
    learner_id: str | None,
    user_id: int,
) -> dict[str, object]:
    if type(user_id) is not int or user_id < 1:
        raise ValueError("A valid authenticated user is required.")
    with _database_operation("read dashboard data") as connection:
        scan_filter = " WHERE user_id = ?"
        scan_parameters = (user_id,)
        user_row = connection.execute(
            """
            SELECT id, name, email, created_at
            FROM users
            WHERE id = ?
            """,
            (user_id,),
        ).fetchone()
        totals = connection.execute(
            """
            SELECT COUNT(*) AS total_scans,
                   SUM(CASE WHEN scan_type = 'url' THEN 1 ELSE 0 END) AS total_url_scans,
                   SUM(CASE WHEN scan_type = 'qr' THEN 1 ELSE 0 END) AS total_qr_scans,
                   SUM(CASE WHEN risk_group = 'safe' THEN 1 ELSE 0 END) AS safe_scans,
                   SUM(CASE WHEN risk_group = 'suspicious' THEN 1 ELSE 0 END) AS suspicious_scans,
                   SUM(CASE WHEN risk_group = 'high_risk' THEN 1 ELSE 0 END) AS high_risk_scans,
                   SUM(CASE WHEN risk_group = 'unclassified' THEN 1 ELSE 0 END) AS unclassified_scans
            FROM scan_history
            """
            + scan_filter,
            scan_parameters,
        ).fetchone()
        grouped_categories = connection.execute(
            """
            SELECT category, COUNT(*) AS total_scans,
                   SUM(CASE WHEN risk_group = 'safe' THEN 1 ELSE 0 END) AS safe_scans,
                   SUM(CASE WHEN risk_group = 'suspicious' THEN 1 ELSE 0 END) AS suspicious_scans,
                   SUM(CASE WHEN risk_group = 'high_risk' THEN 1 ELSE 0 END) AS high_risk_scans
            FROM scan_history
            """
            + scan_filter
            + """
            GROUP BY category
            """,
            scan_parameters,
        ).fetchall()
        recent_rows = connection.execute(
            """
            SELECT id, category, scan_type, risk_level, risk_group,
                   result_summary, report_json IS NOT NULL AS has_report, created_at
            FROM scan_history
            """
            + scan_filter
            + """
            ORDER BY created_at DESC, id DESC
            LIMIT 10
            """,
            scan_parameters,
        ).fetchall()
        quiz_rows = (
            connection.execute(
                """
                SELECT category, score, total, percentage, created_at
                FROM quiz_attempts
                WHERE learner_id = ?
                ORDER BY created_at DESC, id DESC
                LIMIT 5
                """,
                (learner_id,),
            ).fetchall()
            if learner_id is not None
            else []
        )

    category_counts = {
        row["category"]: {
            "total_scans": int(row["total_scans"]),
            "safe_scans": int(row["safe_scans"] or 0),
            "suspicious_scans": int(row["suspicious_scans"] or 0),
            "high_risk_scans": int(row["high_risk_scans"] or 0),
        }
        for row in grouped_categories
    }
    categories = [
        {
            "id": category,
            "label": label,
            **category_counts.get(
                category,
                {
                    "total_scans": 0,
                    "safe_scans": 0,
                    "suspicious_scans": 0,
                    "high_risk_scans": 0,
                },
            ),
        }
        for category, label in SCAN_CATEGORY_LABELS.items()
    ]
    progress_by_category = (
        get_learning_progress(learner_id)
        if learner_id is not None
        else {}
    )
    learning_progress = [
        {
            "id": category,
            "label": label,
            **progress_by_category.get(
                category,
                {
                    "article_viewed": False,
                    "quiz_attempts": 0,
                    "best_percentage": None,
                    "latest_percentage": None,
                    "updated_at": None,
                },
            ),
        }
        for category, label in LEARNING_CATEGORY_LABELS.items()
    ]
    return {
        "summary": {
            "total_scans": int(totals["total_scans"]),
            "total_url_scans": int(totals["total_url_scans"] or 0),
            "total_qr_scans": int(totals["total_qr_scans"] or 0),
            "safe_scans": int(totals["safe_scans"] or 0),
            "suspicious_scans": int(totals["suspicious_scans"] or 0),
            "high_risk_scans": int(totals["high_risk_scans"] or 0),
            "unclassified_scans": int(totals["unclassified_scans"] or 0),
        },
        "user": dict(user_row) if user_row is not None else None,
        "categories": categories,
        "recent_scans": [
            {
                **dict(row),
                "has_report": bool(row["has_report"]),
            }
            for row in recent_rows
        ],
        "quiz_scores": [dict(row) for row in quiz_rows],
        "learning_progress": learning_progress,
    }


def get_dashboard_history_page(
    user_id: int,
    limit: int,
    offset: int,
) -> tuple[list[dict[str, object]], int]:
    if type(user_id) is not int or user_id < 1:
        raise ValueError("A valid authenticated user is required.")
    if type(limit) is not int or not 1 <= limit <= 50:
        raise ValueError("History page limit must be between 1 and 50.")
    if type(offset) is not int or offset < 0:
        raise ValueError("History page offset must be zero or greater.")

    with _database_operation("read paginated scan history") as connection:
        total = connection.execute(
            "SELECT COUNT(*) AS total FROM scan_history WHERE user_id = ?",
            (user_id,),
        ).fetchone()["total"]
        rows = connection.execute(
            """
            SELECT id, category, scan_type, risk_level, risk_group,
                   result_summary, report_json IS NOT NULL AS has_report, created_at
            FROM scan_history
            WHERE user_id = ?
            ORDER BY created_at DESC, id DESC
            LIMIT ? OFFSET ?
            """,
            (user_id, limit, offset),
        ).fetchall()
    scans: list[dict[str, object]] = []
    for row in rows:
        scan = dict(row)
        scan["has_report"] = bool(row["has_report"])
        scans.append(scan)
    return scans, int(total)


def get_scan_report(scan_id: int, user_id: int) -> dict[str, object] | None:
    if type(scan_id) is not int or scan_id < 1:
        return None
    if type(user_id) is not int or user_id < 1:
        raise ValueError("A valid authenticated user is required.")
    with _database_operation("read individual scan report") as connection:
        row = connection.execute(
            """
            SELECT id, category, scan_type, risk_level, risk_group,
                   result_summary, report_json, created_at
            FROM scan_history
            WHERE id = ? AND user_id = ?
            """,
            (scan_id, user_id),
        ).fetchone()
    if row is None:
        return None
    report_data = (
        json.loads(row["report_json"])
        if row["report_json"] is not None
        else None
    )
    return {
        "id": int(row["id"]),
        "category": row["category"],
        "scan_type": row["scan_type"],
        "risk_level": row["risk_level"],
        "risk_group": row["risk_group"],
        "result_summary": row["result_summary"],
        "report": report_data,
        "created_at": row["created_at"],
    }

def close_db(_error: BaseException | None = None) -> None:
    connection = g.pop("db", None)
    if connection is not None:
        if _error is not None:
            connection.rollback()
        connection.close()


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def create_user(
    name: str,
    email: str,
    password_hash: str,
) -> int:
    timestamp = _utc_now()
    with _database_operation("create user account") as connection:
        try:
            with connection:
                cursor = connection.execute(
                    """
                    INSERT INTO users (name, email, password_hash, created_at, updated_at)
                    VALUES (?, ?, ?, ?, ?)
                    RETURNING id
                    """,
                    (name, email, password_hash, timestamp, timestamp),
                )
                row = cursor.fetchone()
        except (sqlite3.IntegrityError,) + _SQLALCHEMY_INTEGRITY_ERRORS as error:
            raise UserAlreadyExistsError(
                "An account already exists with that email address."
            ) from error
    if row is None:
        raise DatabaseUnavailableError(
            "The database did not return the new account identifier."
        )
    return int(row["id"])


def get_user_by_id(user_id: int) -> dict[str, object] | None:
    if type(user_id) is not int or user_id < 1:
        return None
    with _database_operation("read user account") as connection:
        row = connection.execute(
            """
            SELECT id, name, email, created_at, preferred_language
            FROM users
            WHERE id = ?
            """,
            (user_id,),
        ).fetchone()
    return dict(row) if row is not None else None


def get_user_for_login(email: str) -> dict[str, object] | None:
    with _database_operation("read login account") as connection:
        row = connection.execute(
            """
            SELECT id, name, email, password_hash
            FROM users
            WHERE lower(email) = lower(?)
            """,
            (email,),
        ).fetchone()
    return dict(row) if row is not None else None


def get_preferred_language(user_id: int | None) -> str:
    if type(user_id) is not int or user_id < 1:
        return "en"
    with _database_operation("read learning language preference") as connection:
        row = connection.execute(
            "SELECT preferred_language FROM users WHERE id = ?",
            (user_id,),
        ).fetchone()
    language = row["preferred_language"] if row is not None else "en"
    return language if language in LEARNING_LANGUAGES else "en"


def set_preferred_language(user_id: int, language: str) -> bool:
    if type(user_id) is not int or user_id < 1:
        raise ValueError("A valid authenticated user is required.")
    if language not in LEARNING_LANGUAGES:
        raise ValueError("The learning language is not supported.")
    with _database_operation("save learning language preference") as connection:
        with connection:
            cursor = connection.execute(
                """
                UPDATE users
                SET preferred_language = ?, updated_at = ?
                WHERE id = ?
                """,
                (language, _utc_now(), user_id),
            )
    return cursor.rowcount == 1


def get_learning_progress(learner_id: str) -> dict[str, dict[str, object]]:
    with _database_operation("read learning progress") as connection:
        rows = connection.execute(
            """
            SELECT category, article_viewed, quiz_attempts,
                   best_percentage, latest_percentage, updated_at
            FROM learning_progress
            WHERE learner_id = ?
            """,
            (learner_id,),
        ).fetchall()
    return {
        row["category"]: {
            "article_viewed": bool(row["article_viewed"]),
            "quiz_attempts": int(row["quiz_attempts"]),
            "best_percentage": row["best_percentage"],
            "latest_percentage": row["latest_percentage"],
            "updated_at": row["updated_at"],
        }
        for row in rows
    }


def mark_article_viewed(learner_id: str, category: str) -> dict[str, object]:
    updated_at = _utc_now()
    with _database_operation("save article progress") as connection:
        with connection:
            connection.execute(
                """
                INSERT INTO learning_progress (
                    learner_id, category, article_viewed, quiz_attempts, updated_at
                )
                VALUES (?, ?, TRUE, 0, ?)
                ON CONFLICT (learner_id, category) DO UPDATE SET
                    article_viewed = TRUE,
                    updated_at = excluded.updated_at
                """,
                (learner_id, category, updated_at),
            )
    return get_learning_progress(learner_id)[category]


def record_quiz_attempt(
    learner_id: str,
    category: str,
    score: int,
    total: int,
    percentage: int,
) -> dict[str, object]:
    updated_at = _utc_now()
    with _database_operation("save quiz result") as connection:
        with connection:
            current = connection.execute(
                """
                SELECT article_viewed, quiz_attempts, best_percentage
                FROM learning_progress
                WHERE learner_id = ? AND category = ?
                """,
                (learner_id, category),
            ).fetchone()
            connection.execute(
                """
                INSERT INTO quiz_attempts (
                    learner_id, category, score, total, percentage, created_at
                )
                VALUES (?, ?, ?, ?, ?, ?)
                """,
                (learner_id, category, score, total, percentage, updated_at),
            )
            if current is None:
                connection.execute(
                    """
                    INSERT INTO learning_progress (
                        learner_id, category, article_viewed, quiz_attempts,
                        best_percentage, latest_percentage, updated_at
                    )
                    VALUES (?, ?, FALSE, 1, ?, ?, ?)
                    """,
                    (learner_id, category, percentage, percentage, updated_at),
                )
                best_percentage = percentage
                attempts = 1
                article_viewed = False
            else:
                existing_best = current["best_percentage"]
                best_percentage = max(
                    percentage,
                    int(existing_best) if existing_best is not None else percentage,
                )
                attempts = int(current["quiz_attempts"]) + 1
                article_viewed = bool(current["article_viewed"])
                connection.execute(
                    """
                    UPDATE learning_progress
                    SET quiz_attempts = ?, best_percentage = ?,
                        latest_percentage = ?, updated_at = ?
                    WHERE learner_id = ? AND category = ?
                    """,
                    (
                        attempts,
                        best_percentage,
                        percentage,
                        updated_at,
                        learner_id,
                        category,
                    ),
                )
    return {
        "article_viewed": article_viewed,
        "quiz_attempts": attempts,
        "best_percentage": best_percentage,
        "latest_percentage": percentage,
        "updated_at": updated_at,
    }


def record_scans(
    user_id: int,
    scans: list[tuple[str, str, str, dict[str, object]]],
) -> list[int]:
    if type(user_id) is not int or user_id < 1:
        raise ValueError("A valid authenticated user is required to record a scan.")
    expected_category = {
        "url": "phishing",
        "qr": "phishing",
        "digital_arrest": "digital_arrest",
        "malicious_application": "malicious_application",
    }
    risk_groups = {
        "low": "safe",
        "medium": "suspicious",
        "high": "high_risk",
        "critical": "high_risk",
        "unknown": "unclassified",
        "not_assessed": "unclassified",
    }
    prepared_scans: list[tuple[str, str, str, str, str, str]] = []
    for category, risk_level, scan_type, report in scans:
        if category not in SCAN_CATEGORY_LABELS:
            raise ValueError("Unsupported scan category.")
        if expected_category.get(scan_type) != category:
            raise ValueError("Scan type does not match the scan category.")
        if risk_level not in risk_groups:
            raise ValueError("Unsupported scan risk level.")
        summary = report.get("summary")
        if not isinstance(summary, str) or not summary:
            raise ValueError("A non-empty scan result summary is required.")
        report_json = json.dumps(report, ensure_ascii=False, separators=(",", ":"))
        prepared_scans.append(
            (
                category,
                scan_type,
                risk_level,
                risk_groups[risk_level],
                summary,
                report_json,
            )
        )
    if not prepared_scans:
        return []

    created_at = _utc_now()
    scan_ids = []
    with _database_operation("record scan metadata") as connection:
        with connection:
            for (
                category,
                scan_type,
                risk_level,
                risk_group,
                summary,
                report_json,
            ) in prepared_scans:
                cursor = connection.execute(
                    """
                    INSERT INTO scan_history (
                        category, scan_type, risk_level, risk_group,
                        result_summary, report_json, created_at, user_id
                    )
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                    RETURNING id
                    """,
                    (
                        category,
                        scan_type,
                        risk_level,
                        risk_group,
                        summary,
                        report_json,
                        created_at,
                        user_id,
                    ),
                )
                row = cursor.fetchone()
                if row is None:
                    raise DatabaseUnavailableError(
                        "The database did not return the new scan identifier."
                    )
                scan_ids.append(int(row["id"]))
    return scan_ids


def record_scan(
    category: str,
    risk_level: str,
    user_id: int,
    scan_type: str,
    report: dict[str, object],
) -> int:
    return record_scans(
        user_id,
        [(category, risk_level, scan_type, report)],
    )[0]


def get_dashboard_data(
    learner_id: str | None,
    user_id: int,
) -> dict[str, object]:
    if type(user_id) is not int or user_id < 1:
        raise ValueError("A valid authenticated user is required.")
    with _database_operation("read dashboard data") as connection:
        scan_filter = " WHERE user_id = ?"
        scan_parameters = (user_id,)
        user_row = connection.execute(
            """
            SELECT id, name, email, created_at
            FROM users
            WHERE id = ?
            """,
            (user_id,),
        ).fetchone()
        totals = connection.execute(
            """
            SELECT COUNT(*) AS total_scans,
                   SUM(CASE WHEN scan_type = 'url' THEN 1 ELSE 0 END) AS total_url_scans,
                   SUM(CASE WHEN scan_type = 'qr' THEN 1 ELSE 0 END) AS total_qr_scans,
                   SUM(CASE WHEN risk_group = 'safe' THEN 1 ELSE 0 END) AS safe_scans,
                   SUM(CASE WHEN risk_group = 'suspicious' THEN 1 ELSE 0 END) AS suspicious_scans,
                   SUM(CASE WHEN risk_group = 'high_risk' THEN 1 ELSE 0 END) AS high_risk_scans,
                   SUM(CASE WHEN risk_group = 'unclassified' THEN 1 ELSE 0 END) AS unclassified_scans
            FROM scan_history
            """
            + scan_filter,
            scan_parameters,
        ).fetchone()
        grouped_categories = connection.execute(
            """
            SELECT category, COUNT(*) AS total_scans,
                   SUM(CASE WHEN risk_group = 'safe' THEN 1 ELSE 0 END) AS safe_scans,
                   SUM(CASE WHEN risk_group = 'suspicious' THEN 1 ELSE 0 END) AS suspicious_scans,
                   SUM(CASE WHEN risk_group = 'high_risk' THEN 1 ELSE 0 END) AS high_risk_scans
            FROM scan_history
            """
            + scan_filter
            + """
            GROUP BY category
            """,
            scan_parameters,
        ).fetchall()
        recent_rows = connection.execute(
            """
            SELECT id, category, scan_type, risk_level, risk_group,
                   result_summary, report_json IS NOT NULL AS has_report, created_at
            FROM scan_history
            """
            + scan_filter
            + """
            ORDER BY created_at DESC, id DESC
            LIMIT 10
            """,
            scan_parameters,
        ).fetchall()
        quiz_rows = (
            connection.execute(
                """
                SELECT category, score, total, percentage, created_at
                FROM quiz_attempts
                WHERE learner_id = ?
                ORDER BY created_at DESC, id DESC
                LIMIT 5
                """,
                (learner_id,),
            ).fetchall()
            if learner_id is not None
            else []
        )

    category_counts = {
        row["category"]: {
            "total_scans": int(row["total_scans"]),
            "safe_scans": int(row["safe_scans"] or 0),
            "suspicious_scans": int(row["suspicious_scans"] or 0),
            "high_risk_scans": int(row["high_risk_scans"] or 0),
        }
        for row in grouped_categories
    }
    categories = [
        {
            "id": category,
            "label": label,
            **category_counts.get(
                category,
                {
                    "total_scans": 0,
                    "safe_scans": 0,
                    "suspicious_scans": 0,
                    "high_risk_scans": 0,
                },
            ),
        }
        for category, label in SCAN_CATEGORY_LABELS.items()
    ]
    progress_by_category = (
        get_learning_progress(learner_id)
        if learner_id is not None
        else {}
    )
    learning_progress = [
        {
            "id": category,
            "label": label,
            **progress_by_category.get(
                category,
                {
                    "article_viewed": False,
                    "quiz_attempts": 0,
                    "best_percentage": None,
                    "latest_percentage": None,
                    "updated_at": None,
                },
            ),
        }
        for category, label in LEARNING_CATEGORY_LABELS.items()
    ]
    return {
        "summary": {
            "total_scans": int(totals["total_scans"]),
            "total_url_scans": int(totals["total_url_scans"] or 0),
            "total_qr_scans": int(totals["total_qr_scans"] or 0),
            "safe_scans": int(totals["safe_scans"] or 0),
            "suspicious_scans": int(totals["suspicious_scans"] or 0),
            "high_risk_scans": int(totals["high_risk_scans"] or 0),
            "unclassified_scans": int(totals["unclassified_scans"] or 0),
        },
        "user": dict(user_row) if user_row is not None else None,
        "categories": categories,
        "recent_scans": [
            {
                **dict(row),
                "has_report": bool(row["has_report"]),
            }
            for row in recent_rows
        ],
        "quiz_scores": [dict(row) for row in quiz_rows],
        "learning_progress": learning_progress,
    }


def get_dashboard_history_page(
    user_id: int,
    limit: int,
    offset: int,
) -> tuple[list[dict[str, object]], int]:
    if type(user_id) is not int or user_id < 1:
        raise ValueError("A valid authenticated user is required.")
    if type(limit) is not int or not 1 <= limit <= 50:
        raise ValueError("History page limit must be between 1 and 50.")
    if type(offset) is not int or offset < 0:
        raise ValueError("History page offset must be zero or greater.")

    with _database_operation("read paginated scan history") as connection:
        total = connection.execute(
            "SELECT COUNT(*) AS total FROM scan_history WHERE user_id = ?",
            (user_id,),
        ).fetchone()["total"]
        rows = connection.execute(
            """
            SELECT id, category, scan_type, risk_level, risk_group,
                   result_summary, report_json IS NOT NULL AS has_report, created_at
            FROM scan_history
            WHERE user_id = ?
            ORDER BY created_at DESC, id DESC
            LIMIT ? OFFSET ?
            """,
            (user_id, limit, offset),
        ).fetchall()
    scans: list[dict[str, object]] = []
    for row in rows:
        scan = dict(row)
        scan["has_report"] = bool(row["has_report"])
        scans.append(scan)
    return scans, int(total)


def get_scan_report(scan_id: int, user_id: int) -> dict[str, object] | None:
    if type(scan_id) is not int or scan_id < 1:
        return None
    if type(user_id) is not int or user_id < 1:
        raise ValueError("A valid authenticated user is required.")
    with _database_operation("read individual scan report") as connection:
        row = connection.execute(
            """
            SELECT id, category, scan_type, risk_level, risk_group,
                   result_summary, report_json, created_at
            FROM scan_history
            WHERE id = ? AND user_id = ?
            """,
            (scan_id, user_id),
        ).fetchone()
    if row is None:
        return None
    report_data = (
        json.loads(row["report_json"])
        if row["report_json"] is not None
        else None
    )
    return {
        "id": int(row["id"]),
        "category": row["category"],
        "scan_type": row["scan_type"],
        "risk_level": row["risk_level"],
        "risk_group": row["risk_group"],
        "result_summary": row["result_summary"],
        "report": report_data,
        "created_at": row["created_at"],
    }

from __future__ import annotations

import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from sqlalchemy.exc import SQLAlchemyError

from app import create_app
from backend.database import _postgres_engine, get_db, init_db
from backend.errors import DatabaseUnavailableError


class DatabaseBackendConfigurationTests(unittest.TestCase):
    def test_postgresql_engine_setup_logs_only_exception_class_and_category(
        self,
    ) -> None:
        secret_details = (
            "postgresql://synthetic-user:synthetic-password@"
            "synthetic-host.example/synthetic-db?connect_timeout=5 "
            "sslkey=synthetic-key"
        )

        class SyntheticEngineSetupError(SQLAlchemyError):
            pass

        engine_error = SyntheticEngineSetupError(secret_details)
        app = create_app(
            {
                "TESTING": True,
                "DATABASE_URL": (
                    "postgresql://synthetic-user:synthetic-password@"
                    "synthetic-host.example/synthetic-db"
                ),
            }
        )
        with patch(
            "backend.database.create_engine",
            side_effect=engine_error,
        ):
            with app.app_context():
                with self.assertLogs("app", level="ERROR") as logged:
                    with self.assertRaisesRegex(
                        DatabaseUnavailableError,
                        "configured PostgreSQL database is unavailable",
                    ):
                        _postgres_engine()

        log_output = " ".join(logged.output)
        self.assertIn("exception_class=SyntheticEngineSetupError", log_output)
        self.assertIn("error_category=sqlalchemy_engine_setup", log_output)
        self.assertIn("failure_stage=sqlalchemy_engine_creation", log_output)
        for sensitive_detail in (
            "synthetic-user",
            "synthetic-password",
            "synthetic-host.example",
            "synthetic-db",
            "connect_timeout",
            "synthetic-key",
        ):
            self.assertNotIn(sensitive_detail, log_output)

    def test_postgresql_url_parse_failure_logs_only_safe_diagnostics(self) -> None:
        with self.assertLogs("app", level="ERROR") as logged:
            with self.assertRaisesRegex(RuntimeError, "valid PostgreSQL URL"):
                create_app(
                    {
                        "TESTING": True,
                        "DATABASE_URL": (
                            "postgresql://synthetic-user:synthetic-password@"
                            "[synthetic-host.example/cyberaware"
                        ),
                    }
                )

        log_output = " ".join(logged.output)
        self.assertIn("failure_stage=url_parsing", log_output)
        self.assertIn("exception_class=ValueError", log_output)
        for sensitive_detail in (
            "synthetic-user",
            "synthetic-password",
            "synthetic-host.example",
            "cyberaware",
        ):
            self.assertNotIn(sensitive_detail, log_output)

    def test_postgresql_invalid_port_logs_port_parsing_stage(self) -> None:
        app = create_app(
            {
                "TESTING": True,
                "DATABASE_URL": (
                    "postgresql://synthetic-user:synthetic-password@"
                    "synthetic-host.example:not-a-port/cyberaware"
                ),
            }
        )
        with app.app_context():
            with self.assertLogs("app", level="ERROR") as logged:
                with self.assertRaisesRegex(
                    DatabaseUnavailableError,
                    "configured PostgreSQL database is unavailable",
                ):
                    _postgres_engine()

        log_output = " ".join(logged.output)
        self.assertIn("failure_stage=port_parsing", log_output)
        self.assertIn("exception_class=ValueError", log_output)
        self.assertIn("error_category=invalid_configuration", log_output)
        for sensitive_detail in (
            "synthetic-user",
            "synthetic-password",
            "synthetic-host.example",
            "cyberaware",
        ):
            self.assertNotIn(sensitive_detail, log_output)

    def test_postgresql_sqlalchemy_url_parse_failure_logs_safe_diagnostics(
        self,
    ) -> None:
        app = create_app(
            {
                "TESTING": True,
                "DATABASE_URL": (
                    "postgresql://synthetic-user:synthetic-password@"
                    "synthetic-host.example/cyberaware"
                ),
            }
        )
        with patch(
            "backend.database.make_url",
            side_effect=ValueError("synthetic URL parse detail"),
        ):
            with app.app_context():
                with self.assertLogs("app", level="ERROR") as logged:
                    with self.assertRaisesRegex(
                        DatabaseUnavailableError,
                        "configured PostgreSQL database is unavailable",
                    ):
                        _postgres_engine()

        log_output = " ".join(logged.output)
        self.assertIn("failure_stage=url_parsing", log_output)
        self.assertIn("error_category=invalid_configuration", log_output)
        self.assertNotIn("synthetic URL parse detail", log_output)

    def test_postgresql_driver_import_failure_logs_driver_setup_stage(self) -> None:
        app = create_app(
            {
                "TESTING": True,
                "DATABASE_URL": (
                    "postgresql://synthetic-user:synthetic-password@"
                    "synthetic-host.example/cyberaware"
                ),
            }
        )
        with patch(
            "backend.database.create_engine",
            side_effect=ImportError("synthetic driver setup detail"),
        ):
            with app.app_context():
                with self.assertLogs("app", level="ERROR") as logged:
                    with self.assertRaisesRegex(
                        DatabaseUnavailableError,
                        "configured PostgreSQL database is unavailable",
                    ):
                        _postgres_engine()

        log_output = " ".join(logged.output)
        self.assertIn("failure_stage=driver_setup", log_output)
        self.assertIn("error_category=dependency_import", log_output)
        self.assertNotIn("synthetic driver setup detail", log_output)

    def test_postgresql_driver_configuration_value_error_logs_safe_stage(
        self,
    ) -> None:
        class SyntheticURL:
            drivername = "postgresql"

            def set(self, **_kwargs: object) -> SyntheticURL:
                raise ValueError("synthetic driver configuration detail")

        app = create_app(
            {
                "TESTING": True,
                "DATABASE_URL": (
                    "postgresql://synthetic-user:synthetic-password@"
                    "synthetic-host.example/cyberaware"
                ),
            }
        )
        with patch("backend.database.make_url", return_value=SyntheticURL()):
            with app.app_context():
                with self.assertLogs("app", level="ERROR") as logged:
                    with self.assertRaisesRegex(
                        DatabaseUnavailableError,
                        "configured PostgreSQL database is unavailable",
                    ):
                        _postgres_engine()

        log_output = " ".join(logged.output)
        self.assertIn("failure_stage=driver_setup", log_output)
        self.assertIn("error_category=invalid_configuration", log_output)
        self.assertNotIn("synthetic driver configuration detail", log_output)

    def test_postgresql_engine_value_error_logs_engine_creation_stage(self) -> None:
        app = create_app(
            {
                "TESTING": True,
                "DATABASE_URL": (
                    "postgresql://synthetic-user:synthetic-password@"
                    "synthetic-host.example/cyberaware"
                ),
            }
        )
        with patch(
            "backend.database.create_engine",
            side_effect=ValueError("synthetic engine setup detail"),
        ):
            with app.app_context():
                with self.assertLogs("app", level="ERROR") as logged:
                    with self.assertRaisesRegex(
                        DatabaseUnavailableError,
                        "configured PostgreSQL database is unavailable",
                    ):
                        _postgres_engine()

        log_output = " ".join(logged.output)
        self.assertIn(
            "failure_stage=sqlalchemy_engine_creation",
            log_output,
        )
        self.assertIn("error_category=invalid_configuration", log_output)
        self.assertNotIn("synthetic engine setup detail", log_output)

    def test_test_apps_ignore_environment_postgresql_url_and_use_clean_sqlite(
        self,
    ) -> None:
        database_url = (
            "postgresql://synthetic-user:synthetic-password@"
            "db.example.test/cyberaware"
        )
        with patch.dict(os.environ, {"CYBERAWARE_DATABASE_URL": database_url}):
            first_app = create_app({"TESTING": True})
            second_app = create_app({"TESTING": True})

        first_path = Path(first_app.config["DATABASE"])
        second_path = Path(second_app.config["DATABASE"])
        self.assertIsNone(first_app.config["DATABASE_URL"])
        self.assertIsNone(second_app.config["DATABASE_URL"])
        self.assertNotEqual(first_path, second_path)
        self.assertTrue(first_path.parent.name.startswith("cyberaware-test-"))
        self.assertTrue(second_path.parent.name.startswith("cyberaware-test-"))
        for app in (first_app, second_app):
            with app.app_context():
                user_count = get_db().execute(
                    "SELECT COUNT(*) AS count FROM users"
                ).fetchone()["count"]
            self.assertEqual(user_count, 0)

    def test_postgresql_configuration_never_falls_back_to_sqlite(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            sqlite_path = Path(directory) / "must-not-be-created.sqlite3"
            app = create_app(
                {
                    "TESTING": True,
                    "DATABASE": str(sqlite_path),
                    "DATABASE_URL": (
                        "postgresql://synthetic-user:synthetic-password@"
                        "db.example.test/cyberaware"
                    ),
                }
            )
            with patch(
                "backend.database._postgres_engine",
                side_effect=DatabaseUnavailableError(
                    "The configured PostgreSQL database is unavailable."
                ),
            ):
                response = app.test_client().get(
                    "/api/awareness?learner_id="
                    "813e66b4-b670-4a2d-a93a-e84279a95d19"
                )

        self.assertEqual(response.status_code, 503)
        self.assertEqual(
            response.json["error"]["code"],
            "database_unavailable",
        )
        self.assertNotIn("synthetic-password", response.get_data(as_text=True))
        self.assertFalse(sqlite_path.exists())

    def test_postgresql_schema_requires_an_explicit_alembic_upgrade(self) -> None:
        app = create_app(
            {
                "TESTING": True,
                "DATABASE_URL": "postgresql://synthetic@db.example.test/cyberaware",
            }
        )
        with app.app_context():
            with self.assertRaisesRegex(RuntimeError, "Alembic"):
                init_db()

    def test_non_postgresql_database_url_is_rejected(self) -> None:
        with self.assertRaisesRegex(RuntimeError, "PostgreSQL URL"):
            create_app(
                {
                    "TESTING": True,
                    "DATABASE_URL": "sqlite:///unexpected-fallback.sqlite3",
                }
            )

    def test_production_worker_does_not_initialize_schema_on_startup(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            database_path = Path(directory) / "production.sqlite3"
            environment = {
                "APP_ENV": "production",
                "APP_SECRET_KEY": "synthetic-production-secret",
                "CYBERAWARE_RATE_LIMIT_STORAGE_URL": "redis://localhost:6379/0",
            }
            with patch.dict(os.environ, environment):
                create_app(
                    {
                        "APP_ENV": "production",
                        "TESTING": True,
                        "DATABASE": str(database_path),
                        "AUTO_INIT_DATABASE": True,
                    }
                )

        self.assertFalse(database_path.exists())


if __name__ == "__main__":
    unittest.main()

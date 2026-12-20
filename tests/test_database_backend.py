from __future__ import annotations

import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from app import create_app
from backend.database import get_db, init_db
from backend.errors import DatabaseUnavailableError


class DatabaseBackendConfigurationTests(unittest.TestCase):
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

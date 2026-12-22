from __future__ import annotations

import logging
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from app import _rate_limit_storage_uri, create_app


class DeploymentConfigurationTests(unittest.TestCase):
    def test_rate_limit_storage_diagnostic_logs_only_redacted_metadata(self) -> None:
        storage_uri = (
            "rediss://diagnostic-user:diagnostic-password@"
            "diagnostic-host.example:6379/0?token=diagnostic-token"
        )
        with patch.dict(
            os.environ,
            {"CYBERAWARE_RATE_LIMIT_STORAGE_URL": storage_uri},
        ):
            with self.assertLogs("app", level="WARNING") as diagnostics:
                self.assertEqual(
                    _rate_limit_storage_uri("production"),
                    storage_uri,
                )

        diagnostic = " ".join(diagnostics.output)
        self.assertIn("present=True", diagnostic)
        self.assertIn("scheme=rediss", diagnostic)
        self.assertIn("hostname_present=True", diagnostic)
        self.assertIn("surrounding_quotes=False", diagnostic)
        self.assertIn("surrounding_whitespace=False", diagnostic)
        for sensitive_part in (
            "diagnostic-user",
            "diagnostic-password",
            "diagnostic-host.example",
            "diagnostic-token",
        ):
            self.assertNotIn(sensitive_part, diagnostic)

    def test_rate_limit_storage_diagnostic_detects_quotes_and_whitespace(self) -> None:
        storage_uri = '  "rediss://diagnostic-host.example:6379/0"  '
        with patch.dict(
            os.environ,
            {"CYBERAWARE_RATE_LIMIT_STORAGE_URL": storage_uri},
        ):
            with self.assertLogs("app", level="WARNING") as diagnostics:
                with self.assertRaisesRegex(RuntimeError, "valid Redis URL"):
                    _rate_limit_storage_uri("production")

        diagnostic = " ".join(diagnostics.output)
        self.assertIn("present=True", diagnostic)
        self.assertIn("surrounding_quotes=True", diagnostic)
        self.assertIn("surrounding_whitespace=True", diagnostic)
        self.assertNotIn("diagnostic-host.example", diagnostic)

    def test_supported_app_environment_values_preserve_configuration(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            for value, expected, secure_cookie in (
                ("development", "development", False),
                (" Production ", "production", True),
            ):
                with self.subTest(value=value):
                    database_path = Path(directory) / f"{expected}.sqlite3"
                    with patch.dict(
                        os.environ,
                        {
                            "APP_ENV": value,
                            "APP_SECRET_KEY": "test-only-app-secret",
                            "CYBERAWARE_DATABASE": str(database_path),
                            "CYBERAWARE_RATE_LIMIT_STORAGE_URL": (
                                "redis://localhost:6379/0"
                            ),
                        },
                    ):
                        app = create_app({"TESTING": True})

                    self.assertEqual(app.config["APP_ENV"], expected)
                    self.assertEqual(
                        app.config["SESSION_COOKIE_SECURE"],
                        secure_cookie,
                    )

    def test_unsupported_app_environment_values_fail_fast(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            for value in ("prod", "staging", ""):
                with self.subTest(value=value):
                    database_path = (
                        Path(directory) / "must-not-be-created.sqlite3"
                    )
                    with patch.dict(
                        os.environ,
                        {
                            "APP_ENV": value,
                            "CYBERAWARE_DATABASE": str(database_path),
                        },
                    ):
                        with self.assertRaisesRegex(RuntimeError, "APP_ENV"):
                            create_app({"TESTING": True})
                    self.assertFalse(database_path.exists())

    def test_environment_configures_database_upload_limit_and_logging(self) -> None:
        logger = logging.getLogger("app")
        previous_log_level = logger.level
        self.addCleanup(logger.setLevel, previous_log_level)
        with tempfile.TemporaryDirectory() as directory:
            database_path = Path(directory) / "production.sqlite3"
            environment = {
                "APP_ENV": "production",
                "APP_SECRET_KEY": "test-production-secret",
                "CYBERAWARE_DATABASE": str(database_path),
                "CYBERAWARE_MODEL_DIR": str(Path(directory) / "models"),
                "CYBERAWARE_RATE_LIMIT_STORAGE_URL": (
                    "redis://localhost:6379/0"
                ),
                "CYBERAWARE_MAX_CONTENT_LENGTH": "4096",
                "LOG_LEVEL": "WARNING",
            }
            with patch.dict(os.environ, environment):
                app = create_app({"TESTING": True})
                self.assertFalse(database_path.exists())

        self.assertEqual(app.config["APP_ENV"], "production")
        self.assertEqual(app.config["DATABASE"], str(database_path))
        self.assertEqual(
            app.config["MODEL_DIR"],
            str(Path(database_path).parent / "models"),
        )
        self.assertEqual(app.config["MAX_CONTENT_LENGTH"], 4096)
        self.assertEqual(app.logger.level, logging.WARNING)

    def test_invalid_upload_limit_fails_fast(self) -> None:
        with patch.dict(
            os.environ,
            {"CYBERAWARE_MAX_CONTENT_LENGTH": "0"},
        ):
            with self.assertRaisesRegex(
                RuntimeError,
                "CYBERAWARE_MAX_CONTENT_LENGTH",
            ):
                create_app({"TESTING": True})

    def test_oversized_api_request_returns_structured_413(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            app = create_app(
                {
                    "TESTING": True,
                    "DATABASE": str(Path(directory) / "cyberaware.sqlite3"),
                    "MAX_CONTENT_LENGTH": 128,
                }
            )
            client = app.test_client()
            with client.session_transaction() as session:
                session["user_id"] = 1
            response = client.post(
                "/api/detect/phishing",
                data=b"x" * 256,
                content_type="application/json",
            )

        self.assertEqual(response.status_code, 413)
        self.assertEqual(response.json["error"]["code"], "http_error")

    def test_unexpected_errors_are_logged_and_hidden_from_responses(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            app = create_app(
                {
                    "DATABASE": str(Path(directory) / "cyberaware.sqlite3"),
                    "TESTING": False,
                    "PROPAGATE_EXCEPTIONS": False,
                }
            )

            def fail_request():
                raise RuntimeError("private internal detail")

            app.add_url_rule(
                "/api/internal-error",
                endpoint="test_api_internal_error",
                view_func=fail_request,
            )
            app.add_url_rule(
                "/internal-error",
                endpoint="test_page_internal_error",
                view_func=fail_request,
            )
            client = app.test_client()
            with self.assertLogs("app", level="ERROR") as logged_errors:
                api_response = client.get("/api/internal-error")
                page_response = client.get("/internal-error")

        self.assertEqual(api_response.status_code, 500)
        self.assertEqual(
            api_response.json["error"]["code"],
            "internal_server_error",
        )
        self.assertNotIn(
            "private internal detail",
            api_response.get_data(as_text=True),
        )
        self.assertEqual(page_response.status_code, 500)
        self.assertIn(b"We couldn't complete that request.", page_response.data)
        self.assertNotIn(b"private internal detail", page_response.data)
        self.assertTrue(
            all(
                "Unhandled application error." in message
                for message in logged_errors.output
            )
        )


if __name__ == "__main__":
    unittest.main()

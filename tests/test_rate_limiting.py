from __future__ import annotations

import io
import logging
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from limits.errors import StorageError

from app import create_app
from backend.rate_limiting import limiter


class RateLimitingTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary_directory = tempfile.TemporaryDirectory()
        database_path = Path(self.temporary_directory.name) / "rate-limits.sqlite3"
        self.app = create_app(self._test_config(database_path))
        self.client = self.app.test_client()
        with self.client.session_transaction() as session:
            session["user_id"] = 1
            session["csrf_token"] = "test-csrf"

    def tearDown(self) -> None:
        self.temporary_directory.cleanup()

    @staticmethod
    def _test_config(database_path: Path, **overrides: object) -> dict[str, object]:
        config: dict[str, object] = {
            "TESTING": True,
            "DATABASE": str(database_path),
            "SECRET_KEY": "test-only-secret",
            "RATELIMIT_STORAGE_URI": "memory://",
            "TRUSTED_PROXY_HOPS": 0,
            "LOGIN_RATE_LIMIT_15_MINUTES": "1 per minute",
            "REGISTER_RATE_LIMIT_PER_HOUR": "1 per minute",
            "PHISHING_RATE_LIMIT_PER_MINUTE": "1 per minute",
            "DIGITAL_ARREST_RATE_LIMIT_PER_MINUTE": "1 per minute",
            "APK_RATE_LIMIT_PER_MINUTE": "1 per minute",
            "RATE_LIMIT_QR_PER_MINUTE": "1 per minute",
        }
        config.update(overrides)
        return config

    def _post_api(self, path: str, **kwargs: object):
        headers = dict(kwargs.pop("headers", {}))
        headers["X-CSRF-Token"] = "test-csrf"
        environ_overrides = dict(
            kwargs.pop("environ_overrides", {})
        )
        environ_overrides.setdefault("REMOTE_ADDR", "192.0.2.10")
        return self.client.post(
            path,
            headers=headers,
            environ_overrides=environ_overrides,
            **kwargs,
        )

    def _assert_rate_limited_api_response(self, response) -> None:
        self.assertEqual(response.status_code, 429)
        self.assertEqual(
            response.get_json(),
            {
                "ok": False,
                "error": {
                    "code": "rate_limit_exceeded",
                    "message": "Too many requests. Please try again later.",
                },
            },
        )

    def test_login_and_registration_limits_only_apply_to_post_attempts(self) -> None:
        for path in ("/login", "/register"):
            with self.subTest(path=path):
                client = self.app.test_client()
                self.assertEqual(client.get(path).status_code, 200)
                self.assertEqual(client.post(path, data={}).status_code, 200)
                self.assertEqual(client.post(path, data={}).status_code, 429)
                self.assertEqual(client.get(path).status_code, 200)

    def test_test_apps_do_not_share_rate_limit_state(self) -> None:
        remote_address = "192.0.2.5"
        first_client = self.app.test_client()

        self.assertEqual(
            first_client.post(
                "/login",
                data={},
                environ_overrides={"REMOTE_ADDR": remote_address},
            ).status_code,
            200,
        )
        self.assertEqual(
            first_client.post(
                "/login",
                data={},
                environ_overrides={"REMOTE_ADDR": remote_address},
            ).status_code,
            429,
        )

        second_database = Path(self.temporary_directory.name) / "second.sqlite3"
        second_app = create_app(self._test_config(second_database))
        second_client = second_app.test_client()
        self.assertEqual(second_app.config["RATELIMIT_STORAGE_URI"], "memory://")
        self.assertEqual(
            second_client.post(
                "/login",
                data={},
                environ_overrides={"REMOTE_ADDR": remote_address},
            ).status_code,
            200,
        )

    def test_expensive_detection_endpoints_are_rate_limited(self) -> None:
        requests = (
            ("/api/detect/phishing", {"json": {}}),
            ("/api/detect/digital-arrest", {"json": {}}),
            (
                "/api/detect/malicious-application",
                {"data": {}, "content_type": "multipart/form-data"},
            ),
            (
                "/api/detect/qr",
                {"data": {}, "content_type": "multipart/form-data"},
            ),
            ("/api/detect/qr/content", {"json": {}}),
        )
        for index, (path, request_kwargs) in enumerate(requests, start=10):
            with self.subTest(path=path):
                remote_address = f"192.0.2.{index}"
                for expected_status in (400, 429):
                    response = self.client.post(
                        path,
                        headers={"X-CSRF-Token": "test-csrf"},
                        environ_overrides={"REMOTE_ADDR": remote_address},
                        **request_kwargs,
                    )
                    self.assertEqual(response.status_code, expected_status)
                response = self.client.post(
                    path,
                    headers={"X-CSRF-Token": "test-csrf"},
                    environ_overrides={"REMOTE_ADDR": remote_address},
                    **request_kwargs,
                )
                self._assert_rate_limited_api_response(response)

    def test_qr_image_limit_is_shared_and_url_only_phishing_does_not_consume_it(self) -> None:
        remote_address = "192.0.2.40"
        csrf_headers = {"X-CSRF-Token": "test-csrf"}

        url_only = self.client.post(
            "/api/detect/phishing",
            json={},
            headers=csrf_headers,
            environ_overrides={"REMOTE_ADDR": remote_address},
        )
        self.assertEqual(url_only.status_code, 400)

        qr_without_image = self.client.post(
            "/api/detect/qr",
            data={},
            content_type="multipart/form-data",
            headers=csrf_headers,
            environ_overrides={"REMOTE_ADDR": remote_address},
        )
        self.assertEqual(qr_without_image.status_code, 400)

        qr_without_image_again = self.client.post(
            "/api/detect/qr",
            data={},
            content_type="multipart/form-data",
            headers=csrf_headers,
            environ_overrides={"REMOTE_ADDR": remote_address},
        )
        self._assert_rate_limited_api_response(qr_without_image_again)

        upload_address = "192.0.2.41"
        phishing_qr_upload = self.client.post(
            "/api/detect/phishing",
            data={"qr-image": (io.BytesIO(b"not-an-image"), "sample.png")},
            headers=csrf_headers,
            environ_overrides={"REMOTE_ADDR": upload_address},
        )
        self.assertEqual(phishing_qr_upload.status_code, 400)
        shared_qr_limit = self.client.post(
            "/api/detect/qr",
            data={},
            content_type="multipart/form-data",
            headers=csrf_headers,
            environ_overrides={"REMOTE_ADDR": upload_address},
        )
        self._assert_rate_limited_api_response(shared_qr_limit)

    def test_authentication_rate_limit_logs_and_responses_exclude_submitted_values(self) -> None:
        private_email = "private-user@example.test"
        private_password = "private-password-marker"
        captured_records: list[str] = []
        client = self.app.test_client()

        class CaptureHandler(logging.Handler):
            def emit(self, record: logging.LogRecord) -> None:
                captured_records.append(record.getMessage())

        root_logger = logging.getLogger()
        handler = CaptureHandler()
        root_logger.addHandler(handler)
        try:
            first = client.post(
                "/login",
                data={"email": private_email, "password": private_password},
                environ_overrides={"REMOTE_ADDR": "192.0.2.50"},
            )
            limited = client.post(
                "/login",
                data={"email": private_email, "password": private_password},
                environ_overrides={"REMOTE_ADDR": "192.0.2.50"},
            )
        finally:
            root_logger.removeHandler(handler)

        self.assertEqual(first.status_code, 200)
        self.assertEqual(limited.status_code, 429)
        self.assertNotIn(private_email, limited.get_data(as_text=True))
        self.assertNotIn(private_password, limited.get_data(as_text=True))
        captured_text = "\n".join(captured_records)
        self.assertNotIn(private_email, captured_text)
        self.assertNotIn(private_password, captured_text)

    def test_rate_limit_logs_exclude_submitted_messages_and_uploaded_content(self) -> None:
        private_message = "private-submitted-message-marker"
        private_apk_content = b"private-apk-content-marker"
        private_qr_content = b"private-qr-content-marker"
        captured_records: list[str] = []

        class CaptureHandler(logging.Handler):
            def emit(self, record: logging.LogRecord) -> None:
                captured_records.append(record.getMessage())

        root_logger = logging.getLogger()
        handler = CaptureHandler()
        root_logger.addHandler(handler)
        try:
            message_first = self._post_api(
                "/api/detect/digital-arrest",
                json={},
                environ_overrides={"REMOTE_ADDR": "192.0.2.51"},
            )
            message_limited = self._post_api(
                "/api/detect/digital-arrest",
                json={"message": private_message},
                environ_overrides={"REMOTE_ADDR": "192.0.2.51"},
            )
            apk_first = self.client.post(
                "/api/detect/malicious-application",
                data={},
                content_type="multipart/form-data",
                headers={"X-CSRF-Token": "test-csrf"},
                environ_overrides={"REMOTE_ADDR": "192.0.2.52"},
            )
            apk_limited = self.client.post(
                "/api/detect/malicious-application",
                data={
                    "apk": (
                        io.BytesIO(private_apk_content),
                        "private.apk",
                    )
                },
                headers={"X-CSRF-Token": "test-csrf"},
                environ_overrides={"REMOTE_ADDR": "192.0.2.52"},
            )
            qr_first = self.client.post(
                "/api/detect/qr",
                data={},
                content_type="multipart/form-data",
                headers={"X-CSRF-Token": "test-csrf"},
                environ_overrides={"REMOTE_ADDR": "192.0.2.53"},
            )
            qr_limited = self.client.post(
                "/api/detect/qr",
                data={
                    "qr-image": (
                        io.BytesIO(private_qr_content),
                        "private.png",
                    )
                },
                headers={"X-CSRF-Token": "test-csrf"},
                environ_overrides={"REMOTE_ADDR": "192.0.2.53"},
            )
        finally:
            root_logger.removeHandler(handler)

        self.assertEqual(message_first.status_code, 400)
        self.assertEqual(apk_first.status_code, 400)
        self.assertEqual(qr_first.status_code, 400)
        for response, private_value in (
            (message_limited, private_message),
            (apk_limited, private_apk_content.decode()),
            (qr_limited, private_qr_content.decode()),
        ):
            with self.subTest(private_value=private_value):
                self.assertEqual(response.status_code, 429)
                self.assertNotIn(private_value, response.get_data(as_text=True))

        captured_text = "\n".join(captured_records)
        self.assertNotIn(private_message, captured_text)
        self.assertNotIn(private_apk_content.decode(), captured_text)
        self.assertNotIn(private_qr_content.decode(), captured_text)

    def test_rate_limit_storage_failure_fails_closed_without_logging_backend_details(self) -> None:
        backend_detail = "redis://private-user:private-password@private-host"
        with patch.object(
            limiter._storage,
            "acquire_sliding_window_entry",
            side_effect=StorageError(backend_detail),
        ):
            with self.assertLogs("app", level="ERROR") as captured:
                response = self._post_api(
                    "/api/detect/phishing",
                    json={},
                )

        self.assertEqual(response.status_code, 503)
        self.assertEqual(
            response.get_json(),
            {
                "ok": False,
                "error": {
                    "code": "rate_limit_storage_unavailable",
                    "message": "Rate-limit protection is temporarily unavailable.",
                },
            },
        )
        self.assertNotIn(backend_detail, "\n".join(captured.output))

    def test_production_rejects_missing_or_in_memory_rate_limit_storage(self) -> None:
        production_environment = {
            "APP_ENV": "production",
            "APP_SECRET_KEY": "test-only-production-secret",
        }
        with patch.dict(os.environ, production_environment):
            for storage_uri in ("", "memory://"):
                with self.subTest(storage_uri=storage_uri):
                    with patch.dict(
                        os.environ,
                        {"CYBERAWARE_RATE_LIMIT_STORAGE_URL": storage_uri},
                    ):
                        with self.assertRaisesRegex(RuntimeError, "Redis"):
                            create_app({"TESTING": True})

    def test_rate_limits_can_be_configured_through_environment(self) -> None:
        database_path = Path(self.temporary_directory.name) / "configured.sqlite3"
        environment = {
            "APP_ENV": "development",
            "CYBERAWARE_LOGIN_LIMIT_PER_15_MINUTES": "2",
            "CYBERAWARE_QR_LIMIT_PER_MINUTE": "3",
        }
        with patch.dict(os.environ, environment):
            app = create_app(
                {
                    "TESTING": True,
                    "DATABASE": str(database_path),
                    "RATELIMIT_STORAGE_URI": "memory://",
                }
            )

        self.assertEqual(
            app.config["LOGIN_RATE_LIMIT_15_MINUTES"],
            "2 per 15 minutes",
        )
        self.assertEqual(
            app.config["RATE_LIMIT_QR_PER_MINUTE"],
            "3 per minute",
        )

    def test_configured_proxy_hops_separate_client_rate_limit_keys(self) -> None:
        proxy_directory = tempfile.TemporaryDirectory()
        self.addCleanup(proxy_directory.cleanup)
        database_path = Path(proxy_directory.name) / "proxy.sqlite3"
        proxy_app = create_app(
            self._test_config(database_path, TRUSTED_PROXY_HOPS=1)
        )
        client = proxy_app.test_client()

        def post_with_forwarded_ip(forwarded_ip: str):
            return client.post(
                "/login",
                data={},
                environ_overrides={
                    "REMOTE_ADDR": "10.0.0.10",
                    "HTTP_X_FORWARDED_FOR": forwarded_ip,
                },
            )

        self.assertEqual(post_with_forwarded_ip("192.0.2.60").status_code, 200)
        self.assertEqual(post_with_forwarded_ip("192.0.2.61").status_code, 200)
        self.assertEqual(post_with_forwarded_ip("192.0.2.60").status_code, 429)


if __name__ == "__main__":
    unittest.main()

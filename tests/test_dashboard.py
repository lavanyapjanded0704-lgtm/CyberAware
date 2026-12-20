from __future__ import annotations

import io
import sqlite3
import tempfile
import unittest
import uuid
from pathlib import Path
from unittest.mock import patch

from app import create_app
from backend.database import (
    get_db,
    mark_article_viewed,
    record_quiz_attempt,
    record_scan,
)
from backend.errors import DatabaseUnavailableError
from backend.services.scan_reports import build_scan_report


class DashboardApiTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary_directory = tempfile.TemporaryDirectory()
        database_path = Path(self.temporary_directory.name) / "dashboard.sqlite3"
        self.app = create_app(
            {
                "TESTING": True,
                "DATABASE": str(database_path),
            }
        )
        self.client = self.app.test_client()
        with self.client.session_transaction() as session:
            session["user_id"] = 1
            session["csrf_token"] = "test-csrf"
        with self.app.app_context():
            with get_db() as connection:
                for user_id, name, email in (
                    (1, "Dashboard User", "dashboard@example.test"),
                    (2, "Other User", "other@example.test"),
                ):
                    connection.execute(
                        """
                        INSERT INTO users (id, name, email, password_hash, created_at, updated_at)
                        VALUES (?, ?, ?, 'test-hash', '2026-01-01T00:00:00+00:00', '2026-01-01T00:00:00+00:00')
                        """,
                        (user_id, name, email),
                    )
        self.learner_id = str(uuid.uuid4())

    def tearDown(self) -> None:
        self.temporary_directory.cleanup()

    def test_homepage_renders_dashboard_navigation_and_four_detection_tools(self) -> None:
        response = self.client.get("/")
        page = response.get_data(as_text=True)
        stylesheet = self.client.get("/static/css/style.css")
        script = self.client.get("/static/js/main.js")
        stylesheet_data = stylesheet.get_data()
        script_data = script.get_data()
        stylesheet.close()
        script.close()

        self.assertEqual(response.status_code, 200)
        self.assertEqual(stylesheet.status_code, 200)
        self.assertEqual(script.status_code, 200)
        self.assertIn("Stay alert. Think before", page)
        self.assertIn("you click.", page)
        self.assertIn('data-nav-section="home"', page)
        self.assertIn('data-nav-section="detection"', page)
        self.assertIn('data-nav-section="awareness"', page)
        self.assertIn('data-nav-section="quiz"', page)
        self.assertIn('data-nav-section="history"', page)
        for module in (
            "Phishing Detection",
            "Digital Arrest",
            "APK Analysis",
            "QR Scanner",
        ):
            self.assertIn(module, page)
        for target in (
            'href="#phishing-tool"',
            'href="#arrest-tool"',
            'href="#app-tool"',
            'href="#qr-tool"',
        ):
            self.assertIn(target, page)
        self.assertIn('id="dashboard-history-dialog"', page)
        self.assertIn('id="dashboard-total-scans"', page)
        self.assertIn(b"@media (max-width: 700px)", stylesheet_data)
        self.assertIn(b"/api/dashboard/history", script_data)

    def test_paginated_history_is_user_scoped_and_excludes_report_contents(self) -> None:
        with self.app.app_context():
            for index in range(23):
                record_scan(
                    "phishing",
                    "low",
                    1,
                    "url",
                    build_scan_report(
                        "url",
                        {
                            "prediction": "legitimate",
                            "risk_level": "low",
                            "url": f"https://private-{index}.example.test",
                        },
                    ),
                )
            record_scan(
                "phishing",
                "high",
                2,
                "url",
                build_scan_report(
                    "url",
                    {
                        "prediction": "phishing",
                        "risk_level": "high",
                        "url": "https://other-user.example.test/private",
                    },
                ),
            )

        first_page = self.client.get(
            "/api/dashboard/history",
            query_string={"limit": 20, "offset": 0},
        )
        second_page = self.client.get(
            "/api/dashboard/history",
            query_string={"limit": 20, "offset": 20},
        )

        self.assertEqual(first_page.status_code, 200)
        self.assertEqual(first_page.json["total"], 23)
        self.assertEqual(len(first_page.json["scans"]), 20)
        self.assertTrue(first_page.json["has_more"])
        self.assertEqual(first_page.json["next_offset"], 20)
        self.assertEqual(second_page.status_code, 200)
        self.assertEqual(len(second_page.json["scans"]), 3)
        self.assertFalse(second_page.json["has_more"])
        self.assertIsNone(second_page.json["next_offset"])
        combined = first_page.json["scans"] + second_page.json["scans"]
        self.assertTrue(all(scan["scan_type"] == "url" for scan in combined))
        self.assertTrue(all(scan["has_report"] for scan in combined))
        self.assertNotIn("private-0.example.test", str(combined))
        self.assertNotIn("other-user.example.test", str(combined))
        self.assertTrue(all("report_json" not in scan for scan in combined))

    def test_history_rejects_invalid_pagination_and_requires_authentication(self) -> None:
        invalid_page = self.client.get(
            "/api/dashboard/history",
            query_string={"limit": 51},
        )
        unauthenticated_client = self.app.test_client()
        unauthenticated = unauthenticated_client.get("/api/dashboard/history")

        self.assertEqual(invalid_page.status_code, 400)
        self.assertEqual(invalid_page.json["error"]["field"], "limit")
        self.assertEqual(unauthenticated.status_code, 401)
        self.assertEqual(
            unauthenticated.json["error"]["code"],
            "authentication_required",
        )

    def test_dashboard_aggregates_stored_scans_and_category_counts(self) -> None:
        with self.app.app_context():
            record_scan(
                "phishing",
                "low",
                1,
                "url",
                build_scan_report("url", {"prediction": "legitimate", "risk_level": "low"}),
            )
            record_scan(
                "phishing",
                "medium",
                1,
                "qr",
                build_scan_report("qr", {"prediction": "phishing", "risk_level": "medium"}),
            )
            record_scan(
                "digital_arrest",
                "high",
                1,
                "digital_arrest",
                build_scan_report(
                    "digital_arrest",
                    {"prediction": "scam_like_pattern", "risk_level": "high"},
                ),
            )
            record_scan(
                "malicious_application",
                "unknown",
                1,
                "malicious_application",
                build_scan_report(
                    "malicious_application",
                    {"prediction": "not_assessed", "risk_level": "unknown"},
                ),
            )

        response = self.client.get(
            "/api/dashboard",
            query_string={"learner_id": self.learner_id},
        )

        self.assertEqual(response.status_code, 200)
        self.assertEqual(
            response.json["summary"],
            {
                "total_scans": 4,
                "total_url_scans": 1,
                "total_qr_scans": 1,
                "safe_scans": 1,
                "suspicious_scans": 1,
                "high_risk_scans": 1,
                "unclassified_scans": 1,
            },
        )
        categories = {
            category["id"]: category
            for category in response.json["categories"]
        }
        self.assertEqual(categories["phishing"]["total_scans"], 2)
        self.assertEqual(categories["digital_arrest"]["high_risk_scans"], 1)
        self.assertEqual(categories["malicious_application"]["total_scans"], 1)
        self.assertEqual(len(response.json["recent_scans"]), 4)
        self.assertEqual(response.json["recent_scans"][0]["category"], "malicious_application")
        self.assertEqual(response.json["user"]["name"], "Dashboard User")
        self.assertEqual(response.json["user"]["email"], "dashboard@example.test")
        self.assertTrue(all(scan["has_report"] for scan in response.json["recent_scans"]))
        for scan in response.json["recent_scans"]:
            self.assertNotIn("message", scan)
            self.assertNotIn("url", scan)
            self.assertNotIn("permissions", scan)

        with self.app.app_context():
            columns = {
                row["name"]
                for row in get_db().execute("PRAGMA table_info(scan_history)")
            }
        self.assertTrue({"category", "risk_level", "risk_group", "created_at"} <= columns)
        self.assertTrue(
            {"scan_type", "result_summary", "report_json", "user_id"} <= columns
        )
        self.assertFalse(
            {"url", "message", "application_name", "permissions"} & columns
        )

    def test_empty_database_returns_actual_zero_counts_and_empty_history(self) -> None:
        response = self.client.get("/api/dashboard")

        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.json["summary"]["total_scans"], 0)
        self.assertEqual(response.json["summary"]["safe_scans"], 0)
        self.assertEqual(response.json["summary"]["suspicious_scans"], 0)
        self.assertEqual(response.json["summary"]["high_risk_scans"], 0)
        self.assertEqual(response.json["recent_scans"], [])
        self.assertEqual(
            [category["total_scans"] for category in response.json["categories"]],
            [0, 0, 0],
        )

    def test_dashboard_includes_only_the_requested_learners_quiz_progress(self) -> None:
        other_learner_id = str(uuid.uuid4())
        with self.app.app_context():
            record_quiz_attempt(self.learner_id, "phishing", 2, 3, 67)
            mark_article_viewed(self.learner_id, "digital-arrest")
            record_quiz_attempt(other_learner_id, "phishing", 3, 3, 100)

        response = self.client.get(
            "/api/dashboard",
            query_string={"learner_id": self.learner_id},
        )

        self.assertEqual(response.status_code, 200)
        self.assertEqual(len(response.json["quiz_scores"]), 1)
        self.assertEqual(response.json["quiz_scores"][0]["percentage"], 67)
        progress = {
            item["id"]: item
            for item in response.json["learning_progress"]
        }
        self.assertTrue(progress["digital-arrest"]["article_viewed"])
        self.assertEqual(progress["phishing"]["best_percentage"], 67)

    def test_detection_route_persists_only_scan_metadata(self) -> None:
        with patch(
            "backend.api.digital_arrest_detection_result",
            return_value={"risk_level": "high"},
        ):
            response = self.client.post(
                "/api/detect/digital-arrest",
                json={
                    "message": "A private example message that should not be stored.",
                },
            )

        self.assertEqual(response.status_code, 200)
        dashboard = self.client.get("/api/dashboard")
        self.assertEqual(dashboard.json["summary"]["total_scans"], 1)
        recent_scan = dashboard.json["recent_scans"][0]
        self.assertEqual(recent_scan["category"], "digital_arrest")
        self.assertEqual(recent_scan["scan_type"], "digital_arrest")
        self.assertEqual(recent_scan["risk_group"], "high_risk")
        self.assertNotIn("private example", str(recent_scan))

    def test_dashboard_and_individual_report_are_scoped_to_authenticated_user(self) -> None:
        with self.app.app_context():
            own_report = build_scan_report(
                "url",
                {
                    "prediction": "phishing",
                    "risk_level": "high",
                    "reasons": ["Suspicious wording found."],
                    "safety_recommendations": ["Do not open the URL."],
                },
            )
            own_scan_id = record_scan("phishing", "high", 1, "url", own_report)
            record_scan(
                "phishing",
                "low",
                2,
                "qr",
                build_scan_report(
                    "qr",
                    {
                        "prediction": "legitimate",
                        "risk_level": "low",
                        "content_type": "http_url",
                    },
                ),
            )

        own_dashboard = self.client.get("/api/dashboard")
        own_report_response = self.client.get(
            f"/api/dashboard/scans/{own_scan_id}"
        )
        other_client = self.app.test_client()
        with other_client.session_transaction() as session:
            session["user_id"] = 2
            session["csrf_token"] = "other-csrf"
        other_dashboard = other_client.get("/api/dashboard")
        other_report_response = other_client.get(
            f"/api/dashboard/scans/{own_scan_id}"
        )

        self.assertEqual(own_dashboard.json["summary"]["total_url_scans"], 1)
        self.assertEqual(own_dashboard.json["summary"]["total_qr_scans"], 0)
        self.assertEqual(other_dashboard.json["summary"]["total_url_scans"], 0)
        self.assertEqual(other_dashboard.json["summary"]["total_qr_scans"], 1)
        self.assertEqual(own_report_response.status_code, 200)
        self.assertEqual(
            own_report_response.json["scan"]["report"]["prediction"],
            "phishing",
        )
        self.assertEqual(other_report_response.status_code, 404)

    def test_saved_url_report_omits_raw_url_and_feature_data(self) -> None:
        private_url = "https://private.example.test/path?token=must-not-persist"
        result = {
            "risk_level": "medium",
            "prediction": "phishing",
            "analyses": [
                {
                    "url": private_url,
                    "source": "url",
                    "prediction": "phishing",
                    "risk_level": "medium",
                    "model_risk_level": "low",
                    "rule_risk_level": "medium",
                    "reasons": ["A URL rule matched."],
                    "features": {"url_length": 47},
                }
            ],
            "reasons": ["A URL rule matched."],
            "safety_recommendations": ["Do not open this URL."],
            "disclaimer": "URL was not opened.",
        }
        with patch("backend.api.phishing_detection_result", return_value=result):
            response = self.client.post(
                "/api/detect/phishing",
                json={"url": private_url},
            )

        self.assertEqual(response.status_code, 200)
        with self.app.app_context():
            saved = get_db().execute(
                "SELECT report_json FROM scan_history WHERE user_id = 1"
            ).fetchone()
        self.assertIsNotNone(saved)
        self.assertNotIn(private_url, saved["report_json"])
        self.assertNotIn("must-not-persist", saved["report_json"])
        self.assertNotIn("features", saved["report_json"])

    def test_qr_scan_is_saved_as_a_redacted_user_report(self) -> None:
        qr_result = {
            "content_type": "http_url",
            "decoded_text": "https://private.example.test/encoded?secret=qr",
            "risk_level": "high",
            "prediction": "phishing",
            "indicators": ["The URL contains suspicious wording."],
            "safety_recommendations": ["Do not open the URL."],
            "disclaimer": "The QR URL was not opened.",
        }
        with patch(
            "backend.api.qr_content_detection_result",
            return_value=qr_result,
        ):
            response = self.client.post(
                "/api/detect/qr",
                data={"qr-image": (io.BytesIO(b"image-bytes-not-persisted"), "code.png")},
                content_type="multipart/form-data",
            )

        self.assertEqual(response.status_code, 200)
        dashboard = self.client.get("/api/dashboard")
        scan = dashboard.json["recent_scans"][0]
        self.assertEqual(scan["scan_type"], "qr")
        self.assertEqual(scan["result_summary"], "QR scan (URL): phishing.")
        report_response = self.client.get(
            f"/api/dashboard/scans/{response.json['scan_id']}"
        )
        self.assertEqual(report_response.status_code, 200)
        report_text = str(report_response.json["scan"]["report"])
        self.assertNotIn("private.example.test", report_text)
        self.assertNotIn("secret=qr", report_text)

    def test_combined_url_and_qr_inputs_record_both_scan_types(self) -> None:
        url = "https://same.example.test/login"
        result = {
            "risk_level": "medium",
            "prediction": "phishing",
            "model_risk_level": "low",
            "risk_basis": "rules_elevated_model_risk",
            "reasons": ["Suspicious wording found."],
            "safety_recommendations": ["Do not open the URL."],
            "qr_destination_url": url,
            "analyses": [
                {
                    "url": url,
                    "source": "url",
                    "prediction": "phishing",
                    "risk_level": "medium",
                    "model_risk_level": "low",
                    "rule_risk_level": "medium",
                    "reasons": ["Suspicious wording found."],
                    "features": {"url_length": 36},
                }
            ],
        }
        with (
            patch("backend.api.phishing_detection_result", return_value=result),
            patch(
                "backend.api.combine_reputation_with_local_result",
                return_value=result,
            ),
        ):
            response = self.client.post(
                "/api/detect/phishing",
                data={
                    "url": url,
                    "qr-image": (io.BytesIO(b"temporary qr bytes"), "code.png"),
                },
                content_type="multipart/form-data",
            )

        self.assertEqual(response.status_code, 200)
        self.assertEqual(set(response.json["scan_ids"]), {"url", "qr"})
        dashboard = self.client.get("/api/dashboard")
        self.assertEqual(dashboard.json["summary"]["total_url_scans"], 1)
        self.assertEqual(dashboard.json["summary"]["total_qr_scans"], 1)
        self.assertEqual(dashboard.json["summary"]["total_scans"], 2)

    def test_legacy_scan_rows_migrate_without_exposing_them_to_users(self) -> None:
        legacy_path = Path(self.temporary_directory.name) / "legacy.sqlite3"
        connection = sqlite3.connect(legacy_path)
        try:
            with connection:
                connection.execute(
                    """
                    CREATE TABLE scan_history (
                        id INTEGER PRIMARY KEY,
                        category TEXT NOT NULL,
                        risk_level TEXT NOT NULL,
                        risk_group TEXT NOT NULL,
                        created_at TEXT NOT NULL
                    )
                    """
                )
                connection.execute(
                    """
                    INSERT INTO scan_history (
                        id, category, risk_level, risk_group, created_at
                    )
                    VALUES (1, 'phishing', 'low', 'safe', '2026-01-01T00:00:00+00:00')
                    """
                )
        finally:
            connection.close()

        migrated_app = create_app(
            {
                "TESTING": True,
                "DATABASE": str(legacy_path),
            }
        )
        with migrated_app.app_context():
            row = get_db().execute(
                "SELECT scan_type, result_summary, report_json FROM scan_history WHERE id = 1"
            ).fetchone()

        self.assertEqual(row["scan_type"], "legacy")
        self.assertEqual(row["result_summary"], "Historical scan; report unavailable.")
        self.assertIsNone(row["report_json"])
        with migrated_app.app_context():
            scan_columns = {
                row["name"]
                for row in get_db().execute("PRAGMA table_info(scan_history)")
            }
            scan_indexes = {
                row["name"]
                for row in get_db().execute("PRAGMA index_list(scan_history)")
            }
        self.assertIn("user_id", scan_columns)
        self.assertIn("scan_history_user_created_idx", scan_indexes)

    def test_all_detection_routes_contribute_to_dashboard_totals(self) -> None:
        with (
            patch(
                "backend.api.phishing_detection_result",
                return_value={"risk_level": "low", "analyses": []},
            ),
            patch(
                "backend.api.check_external_reputation",
                return_value={"risk_level": "unknown"},
            ),
            patch(
                "backend.api.combine_reputation_with_local_result",
                return_value={"risk_level": "low"},
            ),
            patch(
                "backend.api.digital_arrest_detection_result",
                return_value={"risk_level": "medium"},
            ),
            patch(
                "backend.api.malicious_application_result",
                return_value={"risk_level": "high"},
            ),
        ):
            phishing_response = self.client.post(
                "/api/detect/phishing",
                json={"url": "https://example.test"},
            )
            arrest_response = self.client.post(
                "/api/detect/digital-arrest",
                json={"message": "A message long enough to analyze."},
            )
            application_response = self.client.post(
                "/api/detect/malicious-application",
                json={"application_name": "Sample app", "permissions": []},
            )

        self.assertEqual(phishing_response.status_code, 200)
        self.assertEqual(arrest_response.status_code, 200)
        self.assertEqual(application_response.status_code, 200)
        dashboard = self.client.get("/api/dashboard")
        self.assertEqual(dashboard.json["summary"]["total_scans"], 3)
        self.assertEqual(dashboard.json["summary"]["safe_scans"], 1)
        self.assertEqual(dashboard.json["summary"]["suspicious_scans"], 1)
        self.assertEqual(dashboard.json["summary"]["high_risk_scans"], 1)
        self.assertEqual(
            {item["id"]: item["total_scans"] for item in dashboard.json["categories"]},
            {
                "phishing": 1,
                "digital_arrest": 1,
                "malicious_application": 1,
            },
        )

    def test_database_failures_return_structured_service_unavailable_errors(self) -> None:
        with patch(
            "backend.database._connect",
            side_effect=sqlite3.OperationalError("database is locked"),
        ):
            dashboard_response = self.client.get("/api/dashboard")

        with (
            patch(
                "backend.api.digital_arrest_detection_result",
                return_value={"risk_level": "medium"},
            ),
            patch(
                "backend.api.record_scan",
                side_effect=DatabaseUnavailableError("The local database is temporarily unavailable."),
            ),
        ):
            scan_response = self.client.post(
                "/api/detect/digital-arrest",
                json={"message": "A message long enough to analyze."},
            )

        for response in (dashboard_response, scan_response):
            self.assertEqual(response.status_code, 503)
            self.assertFalse(response.json["ok"])
            self.assertEqual(response.json["error"]["code"], "database_unavailable")

    def test_dashboard_rejects_malformed_learner_ids(self) -> None:
        response = self.client.get(
            "/api/dashboard",
            query_string={"learner_id": "not-a-uuid"},
        )

        self.assertEqual(response.status_code, 400)
        self.assertEqual(response.json["error"]["field"], "learner_id")


if __name__ == "__main__":
    unittest.main()

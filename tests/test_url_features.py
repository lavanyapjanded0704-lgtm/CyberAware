from __future__ import annotations

import unittest
from unittest.mock import Mock, patch

from backend.errors import InputValidationError
from backend.services.url_features import (
    FEATURE_NAMES,
    extract_url_features,
    normalize_url,
    rule_based_reasons,
)
from ml.train_phishing_model import make_pipeline
from sklearn.linear_model import LogisticRegression


class UrlFeatureTests(unittest.TestCase):
    def test_extracts_expected_url_signals(self) -> None:
        features = extract_url_features(
            "http://192.0.2.10.login-secure.invalid/a?next=1&confirm=2"
        )

        self.assertEqual(features["uses_https"], 0)
        self.assertEqual(features["has_ip_address"], 0)
        self.assertGreaterEqual(features["dot_count"], 3)
        self.assertGreater(features["hyphen_count"], 0)
        self.assertEqual(features["has_suspicious_token"], 1)
        self.assertEqual(features["ampersand_count"], 1)

    def test_recognizes_ip_literal_and_ipv6_host(self) -> None:
        ipv4 = extract_url_features("http://192.0.2.10/path")
        ipv6 = extract_url_features("https://[2001:db8::1]/path")

        self.assertEqual(ipv4["has_ip_address"], 1)
        self.assertEqual(ipv6["has_ip_address"], 1)

    def test_url_validation_rejects_non_web_schemes_and_credentials(self) -> None:
        for value in ("javascript:alert(1)", "https://user:pass@example.com/"):
            with self.subTest(value=value), self.assertRaises(InputValidationError):
                normalize_url(value)

    def test_rule_engine_explains_common_warning_signals(self) -> None:
        reasons = rule_based_reasons(
            "http://192.0.2.10/account-login/verify"
        )

        self.assertTrue(any("IP address" in reason for reason in reasons))
        self.assertTrue(any("HTTPS" in reason for reason in reasons))
        self.assertTrue(any("login" in reason for reason in reasons))

    def test_rule_risk_can_elevate_a_model_false_negative(self) -> None:
        from app import create_app

        model = Mock()
        model.predict_proba.return_value = [[0.9, 0.1]]
        bundle = {
            "model": model,
            "feature_names": list(FEATURE_NAMES),
            "threshold": 0.5,
            "probability_calibrated": False,
            "model_name": "test-model",
        }
        client = create_app({"TESTING": True}).test_client()
        with client.session_transaction() as session:
            session["user_id"] = 1
        with patch(
            "backend.services.url_detection._load_model_bundle",
            return_value=bundle,
        ):
            response = client.post(
                "/api/detect/phishing",
                json={"url": "http://192.0.2.10/account-login/verify"},
            )

        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.json["result"]["prediction"], "legitimate")
        self.assertEqual(response.json["result"]["risk_level"], "high")
        self.assertEqual(
            response.json["result"]["risk_basis"],
            "rules_elevated_model_risk",
        )

    def test_inference_uses_the_saved_raw_url_pipeline(self) -> None:
        from backend.services.url_detection import detect_url

        training_urls = [
            "https://safe-one.example/",
            "https://safe-two.example/",
            "https://login-one.evil/",
            "https://login-two.evil/",
        ]
        pipeline = make_pipeline(LogisticRegression(max_iter=200))
        pipeline.fit(training_urls, [0, 0, 1, 1])
        bundle = {
            "pipeline": pipeline,
            "feature_names": list(FEATURE_NAMES),
            "threshold": 0.5,
            "probability_calibrated": False,
            "model_version": "test-version",
            "model_name": "logistic_regression",
        }

        with patch(
            "backend.services.url_detection._load_model_bundle",
            return_value=bundle,
        ):
            result = detect_url("https://new-site.example/login", "url")

        self.assertEqual(result["url"], "https://new-site.example/login")
        self.assertIn(result["prediction"], {"phishing", "legitimate"})
        self.assertEqual(result["model_version"], "test-version")
        self.assertIsNone(result["confidence"])


if __name__ == "__main__":
    unittest.main()

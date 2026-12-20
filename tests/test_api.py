from __future__ import annotations

import io
import pickle
from pathlib import Path
import tempfile
import unittest
from unittest.mock import call, patch
import zipfile

import numpy as np
import zxingcpp
from PIL import Image

from app import create_app
from backend.errors import ModelUnavailableError
from backend.services.digital_arrest import _load_model_bundle as load_digital_arrest_model
from backend.services.phishing import MAX_QR_IMAGE_BYTES
from backend.services.url_features import FEATURE_NAMES
from backend.services.url_detection import (
    _load_model_bundle,
    detect_url,
)


def create_qr_image(text: str) -> io.BytesIO:
    qr_bitmap = zxingcpp.write_barcode(zxingcpp.BarcodeFormat.QRCode, text)
    qr_image = Image.fromarray(np.asarray(qr_bitmap))
    image_buffer = io.BytesIO()
    qr_image.save(image_buffer, format="PNG")
    image_buffer.seek(0)
    return image_buffer


def create_qr_jpeg(text: str) -> io.BytesIO:
    qr_bitmap = zxingcpp.write_barcode(zxingcpp.BarcodeFormat.QRCode, text)
    qr_image = Image.fromarray(np.asarray(qr_bitmap)).convert("RGB")
    image_buffer = io.BytesIO()
    qr_image.save(image_buffer, format="JPEG", quality=100)
    image_buffer.seek(0)
    return image_buffer


def create_synthetic_apk() -> bytes:
    buffer = io.BytesIO()
    manifest = b"""<manifest xmlns:android="http://schemas.android.com/apk/res/android"
        package="com.example.api" android:versionName="1.0">
        <uses-permission android:name="android.permission.READ_SMS" />
        <application android:label="Synthetic API App" />
    </manifest>"""
    with zipfile.ZipFile(buffer, "w", compression=zipfile.ZIP_DEFLATED) as archive:
        archive.writestr("AndroidManifest.xml", manifest)
        archive.writestr("classes.dex", b"synthetic-dex-placeholder")
    return buffer.getvalue()


class DetectionApiTests(unittest.TestCase):
    def setUp(self) -> None:
        _load_model_bundle.cache_clear()
        load_digital_arrest_model.cache_clear()
        self._database_directory = tempfile.TemporaryDirectory()
        database_path = Path(self._database_directory.name) / "cyberaware.sqlite3"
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

    def tearDown(self) -> None:
        self._database_directory.cleanup()

    def test_homepage_and_health_route(self) -> None:
        homepage = self.client.get("/")
        self.assertEqual(homepage.status_code, 200)
        self.assertIn(b"Phishing URL Checker", homepage.data)
        self.assertIn(b'id="app-apk"', homepage.data)
        self.assertIn(b"Maximum 5 MiB", homepage.data)
        self.assertEqual(self.client.get("/health").json, {"status": "ok"})

    def test_phishing_requires_at_least_one_input(self) -> None:
        response = self.client.post("/api/detect/phishing", json={})

        self.assertEqual(response.status_code, 400)
        self.assertEqual(response.json["error"]["code"], "missing_input")
        self.assertEqual(response.json["error"]["field"], "input")

    def test_phishing_rejects_invalid_url(self) -> None:
        response = self.client.post(
            "/api/detect/phishing",
            json={"url": "javascript:alert(1)"},
        )

        self.assertEqual(response.status_code, 400)
        self.assertEqual(response.json["error"]["field"], "url")

    def test_unknown_unseen_url_is_analyzed_without_fixed_allowlist(self) -> None:
        response = self.client.post(
            "/api/detect/phishing",
            json={"url": "https://previously-unseen.example.test/account/verify"},
        )

        self.assertEqual(response.status_code, 200)
        analysis = response.json["result"]["analyses"][0]
        self.assertEqual(
            analysis["url"],
            "https://previously-unseen.example.test/account/verify",
        )
        self.assertIn(analysis["prediction"], {"phishing", "legitimate"})

    def test_private_url_and_shortener_return_safe_unknown_assessment(self) -> None:
        private_response = self.client.post(
            "/api/detect/phishing",
            json={"url": "http://127.0.0.1/private"},
        )
        shortener_response = self.client.post(
            "/api/detect/phishing",
            json={"url": "https://bit.ly/example"},
        )

        self.assertEqual(private_response.status_code, 200)
        self.assertEqual(private_response.json["result"]["risk_level"], "unknown")
        self.assertEqual(shortener_response.status_code, 200)
        self.assertEqual(shortener_response.json["result"]["risk_level"], "unknown")
        self.assertIsNone(shortener_response.json["result"]["confidence"])

    def test_phishing_returns_model_json_for_valid_url(self) -> None:
        response = self.client.post(
            "/api/detect/phishing",
            json={"url": "https://example.test"},
        )

        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.json["module"], "phishing")
        self.assertEqual(response.json["mode"], "model")
        self.assertIn(response.json["result"]["prediction"], {"phishing", "legitimate"})
        self.assertIn(response.json["result"]["risk_level"], {"low", "medium", "high"})
        self.assertGreaterEqual(response.json["result"]["phishing_probability"], 0)
        self.assertLessEqual(response.json["result"]["phishing_probability"], 1)
        self.assertEqual(response.json["result"]["analyses"][0]["url"], "https://example.test")
        self.assertTrue(response.json["result"]["reasons"])
        self.assertEqual(
            {provider["status"] for provider in response.json["result"]["external_reputation"]["providers"]},
            {"not_requested"},
        )

    def test_phishing_reports_missing_model_as_service_unavailable(self) -> None:
        with patch(
            "backend.services.url_detection.MODEL_PATH",
            Path("missing-phishing-model.joblib"),
        ):
            _load_model_bundle.cache_clear()
            response = self.client.post(
                "/api/detect/phishing",
                json={"url": "https://example.test"},
            )

        self.assertEqual(response.status_code, 503)
        self.assertEqual(response.json["error"]["code"], "model_unavailable")
        _load_model_bundle.cache_clear()

    def test_corrupt_phishing_model_artifact_returns_service_unavailable(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            model_path = Path(directory) / "corrupt-model.joblib"
            model_path.write_bytes(b"corrupt")
            with (
                patch("backend.services.url_detection.MODEL_PATH", model_path),
                patch(
                    "backend.services.url_detection.joblib.load",
                    side_effect=pickle.UnpicklingError("private pickle detail"),
                ),
            ):
                _load_model_bundle.cache_clear()
                response = self.client.post(
                    "/api/detect/phishing",
                    json={"url": "https://example.test"},
                )

        self.assertEqual(response.status_code, 503)
        self.assertEqual(response.json["error"]["code"], "model_unavailable")
        self.assertNotIn("private pickle detail", response.get_data(as_text=True))
        _load_model_bundle.cache_clear()

    def test_phishing_prediction_failure_is_reported_without_internal_details(self) -> None:
        class FailingPipeline:
            def predict_proba(self, _urls):
                raise ValueError("private model failure")

        model_bundle = {
            "pipeline": FailingPipeline(),
            "feature_names": list(FEATURE_NAMES),
            "threshold": 0.5,
        }
        with patch(
            "backend.services.url_detection._load_model_bundle",
            return_value=model_bundle,
        ):
            response = self.client.post(
                "/api/detect/phishing",
                json={"url": "https://example.test"},
            )

        self.assertEqual(response.status_code, 503)
        self.assertEqual(response.json["error"]["code"], "model_unavailable")
        self.assertNotIn("private model failure", response.get_data(as_text=True))

    def test_external_reputation_receives_only_the_direct_url_field(self) -> None:
        external_result = {
            "requested": True,
            "scope": "public_origin_only",
            "privacy_notice": "Only public origin checked.",
            "providers": [
                {
                    "source": "Google Safe Browsing",
                    "status": "flagged",
                    "summary": "Potential match.",
                }
            ],
            "risk_level": "high",
        }
        with patch(
            "backend.api.check_external_reputation",
            return_value=external_result,
        ) as check_external:
            response = self.client.post(
                "/api/detect/phishing",
                json={
                    "url": "https://example.com/private/path?token=private",
                    "message": "My message contains https://message.example/secret",
                    "check_external_reputation": True,
                },
            )

        self.assertEqual(response.status_code, 200)
        check_external.assert_called_once_with(
            "https://example.com/private/path?token=private",
            True,
        )
        self.assertEqual(response.json["result"]["risk_level"], "high")
        self.assertEqual(
            response.json["result"]["local_risk_level"],
            response.json["result"]["analyses"][0]["risk_level"],
        )

    def test_external_reputation_rejects_non_boolean_option(self) -> None:
        response = self.client.post(
            "/api/detect/phishing",
            json={
                "url": "https://example.com",
                "check_external_reputation": [],
            },
        )

        self.assertEqual(response.status_code, 400)
        self.assertEqual(
            response.json["error"]["field"],
            "check_external_reputation",
        )

    def test_external_checks_do_not_submit_message_extracted_urls(self) -> None:
        response = self.client.post(
            "/api/detect/phishing",
            json={
                "message": "Review this link https://example.com/private",
                "check_external_reputation": True,
            },
        )

        self.assertEqual(response.status_code, 200)
        external = response.json["result"]["external_reputation"]
        self.assertEqual(external["scope"], None)
        self.assertEqual(
            {provider["status"] for provider in external["providers"]},
            {"not_eligible"},
        )

    def test_phishing_rejects_invalid_qr_image(self) -> None:
        png_bytes = b"\x89PNG\r\n\x1a\n" + b"\x00" * 8
        response = self.client.post(
            "/api/detect/phishing",
            data={"qr-image": (io.BytesIO(png_bytes), "sample.png")},
            content_type="multipart/form-data",
        )

        self.assertEqual(response.status_code, 400)
        self.assertEqual(response.json["error"]["field"], "qr-image")

    def test_phishing_rejects_non_image_qr_upload(self) -> None:
        response = self.client.post(
            "/api/detect/phishing",
            data={"qr-image": (io.BytesIO(b"not an image"), "sample.png")},
            content_type="multipart/form-data",
        )

        self.assertEqual(response.status_code, 400)
        self.assertEqual(response.json["error"]["field"], "qr-image")

    def test_phishing_rejects_qr_upload_over_size_limit(self) -> None:
        oversized_image = b"\x89PNG\r\n\x1a\n" + (b"x" * MAX_QR_IMAGE_BYTES)
        boundary = b"cyberaware-upload-boundary"
        body = (
            b"--"
            + boundary
            + b"\r\nContent-Disposition: form-data; name=\"qr-image\"; "
            + b"filename=\"oversized.png\"\r\nContent-Type: image/png\r\n\r\n"
            + oversized_image
            + b"\r\n--"
            + boundary
            + b"--\r\n"
        )
        response = self.client.post(
            "/api/detect/phishing",
            data=body,
            content_type=(
                f"multipart/form-data; boundary={boundary.decode('ascii')}"
            ),
        )

        self.assertEqual(response.status_code, 400)
        self.assertEqual(response.json["error"]["field"], "qr-image")
        self.assertIn("5 MB", response.json["error"]["message"])

    def test_phishing_rejects_qr_without_a_code_and_non_web_destination(self) -> None:
        image_buffer = io.BytesIO()
        Image.new("RGB", (32, 32), "white").save(image_buffer, format="PNG")
        image_buffer.seek(0)
        no_code = self.client.post(
            "/api/detect/phishing",
            data={"qr-image": (image_buffer, "blank.png")},
            content_type="multipart/form-data",
        )
        non_web = self.client.post(
            "/api/detect/qr",
            data={
                "qr-image": (
                    create_qr_image("javascript:alert(1)"),
                    "non-web.png",
                )
            },
            content_type="multipart/form-data",
        )

        self.assertEqual(no_code.status_code, 400)
        self.assertEqual(no_code.json["error"]["field"], "qr-image")
        self.assertEqual(non_web.status_code, 200)
        self.assertEqual(non_web.json["module"], "qr")
        self.assertEqual(non_web.json["result"]["content_type"], "plain_text")

    def test_qr_url_is_sent_to_dynamic_url_detection(self) -> None:
        response = self.client.post(
            "/api/detect/qr",
            data={
                "qr-image": (
                    create_qr_image(
                        "https://previously-unseen.example.test/account/verify"
                    ),
                    "url.png",
                )
            },
            content_type="multipart/form-data",
        )

        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.json["result"]["content_type"], "http_url")
        self.assertEqual(
            response.json["result"]["decoded_text"],
            "https://previously-unseen.example.test/account/verify",
        )
        self.assertIn(
            response.json["result"]["risk_level"],
            {"low", "medium", "high", "unknown"},
        )

    def test_jpeg_qr_upload_decodes_and_analyzes_its_url(self) -> None:
        response = self.client.post(
            "/api/detect/qr",
            data={
                "qr-image": (
                    create_qr_jpeg("https://jpeg-qr.example.test/account"),
                    "camera-roll.jpg",
                )
            },
            content_type="multipart/form-data",
        )

        self.assertEqual(response.status_code, 200)
        self.assertEqual(
            response.json["result"]["decoded_text"],
            "https://jpeg-qr.example.test/account",
        )
        self.assertEqual(response.json["result"]["content_type"], "http_url")

    def test_camera_decoded_url_uses_shared_url_engine_and_is_saved_as_qr_scan(self) -> None:
        url = "https://camera-qr.example.test/account/verify"
        with patch(
            "backend.services.url_detection.detect_url",
            wraps=detect_url,
        ) as shared_engine:
            response = self.client.post(
                "/api/detect/qr/content",
                json={"decoded_text": url},
            )

        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.json["module"], "qr")
        self.assertEqual(response.json["result"]["decoded_text"], url)
        shared_engine.assert_called_once_with(url, "qr")
        with self.app.app_context():
            from backend.database import get_db

            stored = get_db().execute(
                "SELECT scan_type, user_id FROM scan_history WHERE id = ?",
                (response.json["scan_id"],),
            ).fetchone()
        self.assertEqual(stored["scan_type"], "qr")
        self.assertEqual(stored["user_id"], 1)

    def test_camera_decoded_non_url_is_classified_without_opening_it(self) -> None:
        response = self.client.post(
            "/api/detect/qr/content",
            json={"decoded_text": "WIFI:T:nopass;S:Guest;;"},
        )

        self.assertEqual(response.status_code, 200)
        self.assertEqual(
            response.json["result"]["content_type"],
            "wifi_configuration",
        )
        self.assertEqual(response.json["result"]["risk_level"], "low")

    def test_camera_decoded_content_is_validated(self) -> None:
        invalid_type = self.client.post(
            "/api/detect/qr/content",
            json={"decoded_text": ["not", "text"]},
        )
        too_long = self.client.post(
            "/api/detect/qr/content",
            json={"decoded_text": "x" * 3001},
        )

        self.assertEqual(invalid_type.status_code, 400)
        self.assertEqual(invalid_type.json["error"]["field"], "decoded_text")
        self.assertEqual(too_long.status_code, 400)
        self.assertIn("too long", too_long.json["error"]["message"])

    def test_direct_and_qr_workflows_share_one_url_engine(self) -> None:
        url = "https://previously-unseen.example.test/account/verify"
        with patch(
            "backend.services.url_detection.detect_url",
            wraps=detect_url,
        ) as shared_engine:
            direct_response = self.client.post(
                "/api/detect/phishing",
                json={"url": url},
            )
            qr_response = self.client.post(
                "/api/detect/qr",
                data={"qr-image": (create_qr_image(url), "url.png")},
                content_type="multipart/form-data",
            )
            combined_response = self.client.post(
                "/api/detect/phishing",
                data={
                    "url": url,
                    "qr-image": (create_qr_image(url), "url.png"),
                },
                content_type="multipart/form-data",
            )

        self.assertEqual(direct_response.status_code, 200)
        self.assertEqual(qr_response.status_code, 200)
        self.assertEqual(combined_response.status_code, 200)
        direct_analysis = direct_response.json["result"]["analyses"][0]
        qr_analysis = qr_response.json["result"]
        combined_result = combined_response.json["result"]
        self.assertEqual(direct_analysis["risk_level"], qr_analysis["risk_level"])
        self.assertEqual(direct_analysis["prediction"], qr_analysis["prediction"])
        self.assertEqual(len(combined_result["analyses"]), 1)
        self.assertEqual(combined_result["qr_destination_url"], url)
        self.assertEqual(
            shared_engine.call_args_list,
            [
                call(url, "url"),
                call(url, "qr"),
                call(url, "url"),
            ],
        )

    def test_uncalibrated_qr_image_prediction_does_not_override_url_risk(self) -> None:
        image_prediction = {
            "status": "available",
            "prediction": "phishing_qr",
            "model_name": "test image classifier",
            "confidence": "not_calibrated",
        }
        url_assessment = {
            "source": "qr",
            "url": "https://example.test/account",
            "prediction": "legitimate",
            "risk_level": "low",
            "model_risk_level": "low",
            "rule_risk_level": "low",
            "phishing_probability": 0.1,
            "confidence": None,
            "reasons": [],
            "features": {},
        }
        with (
            patch(
                "backend.services.phishing.predict_qr_image",
                return_value=image_prediction,
            ),
            patch(
                "backend.services.url_detection.detect_url",
                return_value=url_assessment,
            ),
        ):
            response = self.client.post(
                "/api/detect/qr",
                data={
                    "qr-image": (
                        create_qr_image("https://example.test/account"),
                        "url.png",
                    )
                },
                content_type="multipart/form-data",
            )

        self.assertEqual(response.status_code, 200)
        result = response.json["result"]
        self.assertEqual(result["risk_level"], result["model_risk_level"])
        self.assertEqual(result["qr_image_model"], image_prediction)
        self.assertTrue(
            any(
                "did not change the URL-based risk rating" in indicator
                for indicator in result["indicators"]
            )
        )

    def test_unavailable_optional_qr_image_model_does_not_block_url_analysis(self) -> None:
        with patch(
            "backend.services.phishing.predict_qr_image",
            side_effect=ModelUnavailableError("invalid QR model artifact"),
        ):
            response = self.client.post(
                "/api/detect/qr",
                data={
                    "qr-image": (
                        create_qr_image("https://example.test/account"),
                        "url.png",
                    )
                },
                content_type="multipart/form-data",
            )

        self.assertEqual(response.status_code, 200)
        result = response.json["result"]
        self.assertEqual(result["content_type"], "http_url")
        self.assertEqual(result["qr_image_model"]["status"], "unavailable")
        self.assertIn("URL-based analysis completed", result["qr_image_model"]["message"])

    def test_qr_image_prediction_failure_does_not_block_url_analysis(self) -> None:
        class FailingImageModel:
            def predict(self, _features):
                raise ValueError("private image model failure")

        with tempfile.TemporaryDirectory() as directory:
            model_path = Path(directory) / "qr-model.joblib"
            model_path.write_bytes(b"test placeholder")
            with (
                patch("backend.services.qr_image_model.MODEL_PATH", model_path),
                patch(
                    "backend.services.qr_image_model._load_model",
                    return_value={
                        "model": FailingImageModel(),
                        "feature_version": "qr-hog-v1",
                        "image_size": 64,
                    },
                ),
            ):
                response = self.client.post(
                    "/api/detect/qr",
                    data={
                        "qr-image": (
                            create_qr_image(
                                "https://paypal-account-verify.invalid/login"
                            ),
                            "suspicious.png",
                        )
                    },
                    content_type="multipart/form-data",
                )

        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.json["result"]["prediction"], "phishing")
        self.assertEqual(
            response.json["result"]["qr_image_model"]["status"],
            "unavailable",
        )
        self.assertNotIn(
            "private image model failure",
            response.get_data(as_text=True),
        )

    def test_qr_plain_text_is_classified_without_assuming_malicious_intent(self) -> None:
        response = self.client.post(
            "/api/detect/qr",
            data={
                "qr-image": (
                    create_qr_image("Welcome to our conference"),
                    "text.png",
                )
            },
            content_type="multipart/form-data",
        )

        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.json["result"]["content_type"], "plain_text")
        self.assertEqual(response.json["result"]["risk_level"], "low")
        self.assertIsNone(response.json["result"]["confidence"])

    def test_phishing_decodes_qr_and_analyzes_destination_without_opening_it(self) -> None:
        with patch("backend.services.external_reputation.urlopen") as urlopen_mock:
            response = self.client.post(
                "/api/detect/phishing",
                data={
                    "qr-image": (
                        create_qr_image("https://example.test/qr-destination"),
                        "destination.png",
                    )
                },
                content_type="multipart/form-data",
            )

        self.assertEqual(response.status_code, 200)
        self.assertEqual(
            response.json["result"]["qr_destination_url"],
            "https://example.test/qr-destination",
        )
        self.assertEqual(
            response.json["result"]["analyses"][0]["source"],
            "qr",
        )
        urlopen_mock.assert_not_called()

    def test_phishing_extracts_url_from_message_text(self) -> None:
        response = self.client.post(
            "/api/detect/phishing",
            data={"message": "Please review https://example.test/account."},
            content_type="multipart/form-data",
        )

        self.assertEqual(response.status_code, 200)
        self.assertEqual(
            response.json["result"]["analyses"][0]["url"],
            "https://example.test/account",
        )

    def test_phishing_rejects_message_without_a_url(self) -> None:
        response = self.client.post(
            "/api/detect/phishing",
            json={"message": "Please verify your account immediately."},
        )

        self.assertEqual(response.status_code, 400)
        self.assertEqual(response.json["error"]["code"], "url_not_found")

    def test_digital_arrest_requires_valid_message(self) -> None:
        missing = self.client.post("/api/detect/digital-arrest", json={})
        too_short = self.client.post(
            "/api/detect/digital-arrest",
            json={"message": "short"},
        )

        self.assertEqual(missing.status_code, 400)
        self.assertEqual(missing.json["error"]["field"], "message")
        self.assertEqual(too_short.status_code, 400)
        self.assertEqual(too_short.json["error"]["code"], "input_too_short")

    def test_digital_arrest_returns_nlp_model_response(self) -> None:
        response = self.client.post(
            "/api/detect/digital-arrest",
            json={
                "message": (
                    "This is the cyber police calling. Your bank account is linked to a "
                    "criminal case. Stay on the call and transfer the verification fee now."
                )
            },
        )

        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.json["module"], "digital_arrest")
        self.assertEqual(response.json["mode"], "model")
        result = response.json["result"]
        self.assertIn(result["prediction"], {"scam_like_pattern", "ordinary_message_pattern"})
        self.assertIn(result["risk_level"], {"low", "medium", "high"})
        self.assertGreaterEqual(result["scam_pattern_score"], 0)
        self.assertLessEqual(result["scam_pattern_score"], 1)
        self.assertEqual(result["probability_status"], "uncalibrated")
        self.assertIn(
            "urgent_payment_demand",
            {indicator["category"] for indicator in result["indicators"]},
        )
        self.assertTrue(result["safety_recommendations"])
        self.assertIn("does not", result["limitations"])
        self.assertIn("synthetic", result["limitations"])

    def test_digital_arrest_rejects_oversized_message(self) -> None:
        response = self.client.post(
            "/api/detect/digital-arrest",
            json={"message": "x" * 5001},
        )

        self.assertEqual(response.status_code, 400)
        self.assertEqual(response.json["error"]["code"], "input_too_long")

    def test_digital_arrest_result_is_not_a_crime_finding(self) -> None:
        response = self.client.post(
            "/api/detect/digital-arrest",
            json={
                "message": (
                    "The police website says never send money to callers and report fake "
                    "arrest scams."
                )
            },
        )

        self.assertEqual(response.status_code, 200)
        self.assertEqual(
            response.json["result"]["summary"],
            "This is a pattern-based screening result, not a finding that a crime occurred.",
        )
        self.assertIn("cannot verify the sender", response.json["result"]["limitations"])

    def test_digital_arrest_reports_missing_model_as_service_unavailable(self) -> None:
        from pathlib import Path
        from unittest.mock import patch

        with patch(
            "backend.services.digital_arrest.MODEL_PATH",
            Path("missing-digital-arrest-model.joblib"),
        ):
            load_digital_arrest_model.cache_clear()
            response = self.client.post(
                "/api/detect/digital-arrest",
                json={"message": "A caller says there is a criminal case against me."},
            )

        self.assertEqual(response.status_code, 503)
        self.assertEqual(response.json["error"]["code"], "model_unavailable")

    def test_digital_arrest_prediction_failure_is_reported_as_unavailable(self) -> None:
        class FailingVectorizer:
            def transform(self, _messages):
                return [[]]

        class FailingModel:
            def predict_proba(self, _features):
                raise ValueError("private message model failure")

        with patch(
            "backend.services.digital_arrest._load_model_bundle",
            return_value={
                "vectorizer": FailingVectorizer(),
                "model": FailingModel(),
                "preprocessing_version": 1,
            },
        ):
            response = self.client.post(
                "/api/detect/digital-arrest",
                json={"message": "A test message to trigger a prediction failure"},
            )

        self.assertEqual(response.status_code, 503)
        self.assertEqual(response.json["error"]["code"], "model_unavailable")
        self.assertNotIn(
            "private message model failure",
            response.get_data(as_text=True),
        )

    def test_malicious_application_validates_permissions(self) -> None:
        missing_permissions = self.client.post(
            "/api/detect/malicious-application",
            json={"application_name": "Sample App"},
        )
        unsupported_permission = self.client.post(
            "/api/detect/malicious-application",
            json={"application_name": "Sample App", "permissions": ["Root access"]},
        )

        self.assertEqual(missing_permissions.status_code, 400)
        self.assertEqual(missing_permissions.json["error"]["field"], "permissions")
        self.assertEqual(unsupported_permission.status_code, 400)
        self.assertEqual(
            unsupported_permission.json["error"]["code"],
            "unsupported_permission",
        )

    def test_malicious_application_returns_rule_based_risk(self) -> None:
        response = self.client.post(
            "/api/detect/malicious-application",
            json={
                "application_name": "Sample Notes",
                "permissions": [
                    "android.permission.READ_SMS",
                    "android.permission.READ_CONTACTS",
                ],
            },
        )

        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.json["module"], "malicious_application")
        self.assertEqual(response.json["mode"], "rules")
        self.assertEqual(response.json["result"]["risk_level"], "medium")
        self.assertEqual(response.json["result"]["risk_score"], 31)
        self.assertEqual(
            response.json["result"]["permissions"],
            [
                "android.permission.READ_CONTACTS",
                "android.permission.READ_SMS",
            ],
        )
        self.assertEqual(
            response.json["result"]["suspicious_combinations"][0]["code"],
            "messages_and_contacts",
        )

    def test_malicious_application_upload_accepts_apk_and_saves_redacted_report(self) -> None:
        apk_bytes = create_synthetic_apk()
        response = self.client.post(
            "/api/detect/malicious-application",
            data={"apk": (io.BytesIO(apk_bytes), "sample.apk")},
            content_type="multipart/form-data",
        )

        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.json["mode"], "static_analysis")
        self.assertEqual(response.json["result"]["assessment_type"], "apk_static")
        self.assertEqual(response.json["result"]["apk_metadata"]["package_name"], "com.example.api")
        self.assertEqual(response.json["result"]["risk_level"], "low")
        self.assertEqual(len(response.json["result"]["apk_sha256"]), 64)
        self.assertNotIn("malware", response.json["result"]["title"].lower())

        report_response = self.client.get(
            f"/api/dashboard/scans/{response.json['scan_id']}"
        )
        self.assertEqual(report_response.status_code, 200)
        report = report_response.json["scan"]["report"]
        self.assertEqual(report["assessment_type"], "apk_static")
        self.assertEqual(report["apk_sha256"], response.json["result"]["apk_sha256"])
        self.assertNotIn("manifest", report)
        self.assertNotIn("apk_bytes", report)
        self.assertNotIn("Synthetic API App", report.get("raw_manifest", ""))

    def test_malicious_application_upload_rejects_bad_type_missing_file_and_oversize(self) -> None:
        invalid_type = self.client.post(
            "/api/detect/malicious-application",
            data={"apk": (io.BytesIO(b"not an apk"), "sample.apk")},
            content_type="multipart/form-data",
        )
        missing_file = self.client.post(
            "/api/detect/malicious-application",
            data={"application_name": "Sample App"},
            content_type="multipart/form-data",
        )
        with patch("backend.api.MAX_APK_SIZE_BYTES", 16):
            oversized = self.client.post(
                "/api/detect/malicious-application",
                data={"apk": (io.BytesIO(b"x" * 17), "large.apk")},
                content_type="multipart/form-data",
            )

        self.assertEqual(invalid_type.status_code, 400)
        self.assertEqual(invalid_type.json["error"]["code"], "invalid_file_type")
        self.assertEqual(missing_file.status_code, 400)
        self.assertEqual(missing_file.json["error"]["code"], "missing_input")
        self.assertEqual(oversized.status_code, 413)

    def test_malicious_application_upload_requires_authentication(self) -> None:
        client = self.app.test_client()

        response = client.post(
            "/api/detect/malicious-application",
            json={},
        )

        self.assertEqual(response.status_code, 401)
        self.assertEqual(response.json["error"]["code"], "authentication_required")

    def test_malicious_application_upload_rejects_missing_csrf_token(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            app = create_app(
                {
                    "DATABASE": str(Path(directory) / "csrf.sqlite3"),
                    "TESTING": False,
                }
            )
            client = app.test_client()
            with client.session_transaction() as session:
                session["user_id"] = 1

            response = client.post(
                "/api/detect/malicious-application",
                data={"apk": (io.BytesIO(create_synthetic_apk()), "sample.apk")},
                content_type="multipart/form-data",
            )

        self.assertEqual(response.status_code, 403)
        self.assertEqual(response.json["error"]["code"], "csrf_validation_failed")

    def test_api_errors_use_json(self) -> None:
        response = self.client.get("/api/detect/phishing")

        self.assertEqual(response.status_code, 405)
        self.assertFalse(response.json["ok"])
        self.assertEqual(response.json["error"]["code"], "http_error")


if __name__ == "__main__":
    unittest.main()

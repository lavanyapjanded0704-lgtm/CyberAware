from __future__ import annotations

import base64
import json
import os
import unittest
from email.message import Message
from unittest.mock import patch
from urllib.error import HTTPError
from urllib.parse import parse_qs, urlsplit

from backend.services.external_reputation import (
    MAX_RESPONSE_BYTES,
    _google_safe_browsing,
    _origin_for_external_lookup,
    _urlscan_search,
    _virus_total,
    check_external_reputation,
    combine_reputation_with_local_result,
)


class FakeHTTPResponse:
    def __init__(self, payload: dict[str, object], status: int = 200) -> None:
        self.payload = payload
        self.status = status

    def __enter__(self) -> "FakeHTTPResponse":
        return self

    def __exit__(
        self,
        _exc_type: object,
        _exc_value: object,
        _traceback: object,
    ) -> bool:
        return _exc_type is None and _exc_value is None and _traceback is None

    def read(self, size: int = -1) -> bytes:
        body = json.dumps(self.payload).encode("utf-8")
        return body if size < 0 else body[:size]


class FakeRawHTTPResponse:
    status = 200

    def __init__(self, body: bytes) -> None:
        self.body = body

    def __enter__(self) -> "FakeRawHTTPResponse":
        return self

    def __exit__(
        self,
        _exc_type: object,
        _exc_value: object,
        _traceback: object,
    ) -> bool:
        return False

    def read(self, size: int = -1) -> bytes:
        return self.body if size < 0 else self.body[:size]


class ExternalReputationTests(unittest.TestCase):
    def test_external_origin_drops_path_query_and_fragment(self) -> None:
        origin = _origin_for_external_lookup(
            "https://example.com/account/reset/token?secret=hidden#fragment"
        )

        self.assertEqual(origin, ("https://example.com/", "example.com"))

    def test_private_hosts_are_not_eligible_for_external_lookup(self) -> None:
        for url in (
            "http://localhost/private",
            "http://192.168.1.10/account",
            "https://app.internal/dashboard",
            "https://example.test/",
        ):
            with self.subTest(url=url):
                self.assertIsNone(_origin_for_external_lookup(url))

    def test_google_safe_browsing_lookup_uses_root_origin_and_returns_attribution(self) -> None:
        response_body = {
            "matches": [
                {
                    "threatType": "SOCIAL_ENGINEERING",
                    "threat": {"url": "https://example.com/"},
                }
            ]
        }
        with patch(
            "backend.services.external_reputation.urlopen",
            return_value=FakeHTTPResponse(response_body),
        ) as urlopen_mock:
            result = _google_safe_browsing(
                "https://example.com/",
                "test-google-key",
            )

        request = urlopen_mock.call_args.args[0]
        request_body = json.loads(request.data.decode("utf-8"))
        self.assertEqual(request.method, "POST")
        self.assertIn("test-google-key", request.full_url)
        self.assertEqual(
            request_body["threatInfo"]["threatEntries"],
            [{"url": "https://example.com/"}],
        )
        self.assertEqual(result["status"], "flagged")
        self.assertEqual(result["attribution"], "Advisory provided by Google,")

    def test_virustotal_gets_existing_report_without_submitting_url(self) -> None:
        response_body = {
            "data": {
                "attributes": {
                    "last_analysis_stats": {
                        "malicious": 1,
                        "suspicious": 0,
                        "harmless": 12,
                    }
                }
            }
        }
        with patch(
            "backend.services.external_reputation.urlopen",
            return_value=FakeHTTPResponse(response_body),
        ) as urlopen_mock:
            result = _virus_total(
                "https://example.com/",
                "test-vt-key",
            )

        request = urlopen_mock.call_args.args[0]
        url_id = urlsplit(request.full_url).path.rsplit("/", 1)[-1]
        decoded_origin = base64.urlsafe_b64decode(url_id + "==").decode("utf-8")
        self.assertEqual(request.method, "GET")
        self.assertEqual(request.get_header("X-apikey"), "test-vt-key")
        self.assertEqual(decoded_origin, "https://example.com/")
        self.assertEqual(result["status"], "flagged")
        self.assertEqual(result["counts"]["malicious"], 1)

    def test_urlscan_search_uses_hostname_query_without_scan_submission(self) -> None:
        response_body = {
            "results": [
                {
                    "verdicts": {
                        "malicious": True,
                        "urlscan": {"malicious": True},
                    }
                }
            ]
        }
        with patch(
            "backend.services.external_reputation.urlopen",
            return_value=FakeHTTPResponse(response_body),
        ) as urlopen_mock:
            result = _urlscan_search("example.com", "test-urlscan-key")

        request = urlopen_mock.call_args.args[0]
        self.assertEqual(request.method, "GET")
        self.assertIn("/api/v1/search/", request.full_url)
        self.assertNotIn("/scan/", request.full_url)
        self.assertEqual(request.get_header("Api-key"), "test-urlscan-key")
        query = parse_qs(urlsplit(request.full_url).query)
        self.assertEqual(query["q"], ["page.domain:example.com"])
        self.assertEqual(result["status"], "flagged")

    def test_rate_limit_status_and_retry_after_are_returned(self) -> None:
        headers = Message()
        headers["Retry-After"] = "27"
        error = HTTPError(
            "https://safebrowsing.googleapis.com/",
            429,
            "Rate limited",
            headers,
            None,
        )
        with patch(
            "backend.services.external_reputation.urlopen",
            side_effect=error,
        ):
            result = _google_safe_browsing(
                "https://example.com/",
                "test-google-key",
            )

        self.assertEqual(result["status"], "rate_limited")
        self.assertEqual(result["retry_after_seconds"], 27)

    def test_provider_http_timeout_and_invalid_response_failures_are_mapped(self) -> None:
        failures = (
            (
                HTTPError("https://provider.test/", 401, "Unauthorized", None, None),
                "unauthorized",
            ),
            (
                HTTPError("https://provider.test/", 503, "Unavailable", None, None),
                "unavailable",
            ),
            (TimeoutError("provider timed out"), "unavailable"),
            (FakeRawHTTPResponse(b"not-json"), "invalid_response"),
            (
                FakeRawHTTPResponse(b"x" * (MAX_RESPONSE_BYTES + 1)),
                "invalid_response",
            ),
        )
        request_url = "https://example.com/"

        for failure, expected_status in failures:
            with self.subTest(expected_status=expected_status):
                if isinstance(failure, BaseException):
                    response_patch = patch(
                        "backend.services.external_reputation.urlopen",
                        side_effect=failure,
                    )
                else:
                    response_patch = patch(
                        "backend.services.external_reputation.urlopen",
                        return_value=failure,
                    )
                with response_patch:
                    result = _google_safe_browsing(request_url, "test-google-key")

                self.assertEqual(result["status"], expected_status)

    def test_checks_are_opt_in_and_missing_keys_are_reported_without_network_calls(self) -> None:
        with patch.dict(os.environ, {}, clear=True), patch(
            "backend.services.external_reputation.urlopen"
        ) as urlopen_mock:
            not_requested = check_external_reputation("https://example.com/", False)
            requested = check_external_reputation("https://example.com/private?x=1", True)

        self.assertEqual(not_requested["providers"][0]["status"], "not_requested")
        self.assertEqual(
            {provider["status"] for provider in requested["providers"]},
            {"not_configured"},
        )
        self.assertEqual(requested["scope"], "public_origin_only")
        self.assertNotIn("private", requested["privacy_notice"])
        urlopen_mock.assert_not_called()

    def test_external_flags_raise_combined_risk_without_lowering_local_risk(self) -> None:
        local_result = {"risk_level": "low", "prediction": "legitimate"}
        external_result = {
            "risk_level": "high",
            "providers": [{"source": "Google Safe Browsing", "status": "flagged"}],
        }
        combined = combine_reputation_with_local_result(local_result, external_result)

        self.assertEqual(combined["local_risk_level"], "low")
        self.assertEqual(combined["risk_level"], "high")
        self.assertEqual(
            combined["risk_basis"],
            "external_reputation_elevated_local_risk",
        )


if __name__ == "__main__":
    unittest.main()

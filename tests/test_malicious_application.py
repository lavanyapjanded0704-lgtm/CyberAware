from __future__ import annotations

import csv
import hashlib
import io
import struct
import unittest
from pathlib import Path
from unittest.mock import patch
import zipfile

from backend.errors import InputValidationError
from backend.services.android_apk import analyze_android_apk
from backend.services.malicious_application import malicious_application_result

DATASET_PATH = (
    Path(__file__).resolve().parents[1]
    / "ml"
    / "data"
    / "android_permission_profiles.csv"
)


def _string_pool(strings: list[str]) -> bytes:
    encoded_strings = bytearray()
    offsets = []
    for value in strings:
        encoded = value.encode("utf-8")
        offsets.append(len(encoded_strings))
        encoded_strings.extend((len(value), len(encoded)))
        encoded_strings.extend(encoded)
        encoded_strings.append(0)
    header_size = 28
    strings_start = header_size + 4 * len(strings)
    chunk_size = strings_start + len(encoded_strings)
    return (
        struct.pack(
            "<HHIIIIII",
            1,
            header_size,
            chunk_size,
            len(strings),
            0,
            0x100,
            strings_start,
            0,
        )
        + b"".join(struct.pack("<I", offset) for offset in offsets)
        + encoded_strings
    )


def _start_element(
    strings: list[str],
    name: str,
    attributes: list[tuple[str | None, str, str | int | bool]],
) -> bytes:
    def index(value: str | None) -> int:
        return 0xFFFFFFFF if value is None else strings.index(value)

    encoded_attributes = bytearray()
    for namespace, attribute_name, value in attributes:
        if isinstance(value, str):
            raw_value = strings.index(value)
            data_type = 3
            data_value = raw_value
        elif isinstance(value, bool):
            raw_value = 0xFFFFFFFF
            data_type = 0x12
            data_value = int(value)
        else:
            raw_value = 0xFFFFFFFF
            data_type = 0x10
            data_value = value
        encoded_attributes.extend(
            struct.pack(
                "<IIIHBBI",
                index(namespace),
                index(attribute_name),
                raw_value,
                8,
                0,
                data_type,
                data_value,
            )
        )
    header_size = 16
    extension_size = 20
    chunk_size = header_size + extension_size + len(encoded_attributes)
    return (
        struct.pack("<HHIII", 0x0102, header_size, chunk_size, 1, 0xFFFFFFFF)
        + struct.pack(
            "<IIHHHHHH",
            0xFFFFFFFF,
            index(name),
            extension_size,
            20,
            len(attributes),
            0,
            0,
            0,
        )
        + encoded_attributes
    )


def _end_element(strings: list[str], name: str) -> bytes:
    return (
        struct.pack("<HHIII", 0x0103, 16, 24, 1, 0xFFFFFFFF)
        + struct.pack("<II", 0xFFFFFFFF, strings.index(name))
    )


def _binary_manifest() -> bytes:
    android_namespace = "http://schemas.android.com/apk/res/android"
    strings = [
        "manifest",
        "package",
        "com.example.synthetic",
        "uses-permission",
        android_namespace,
        "name",
        "android.permission.READ_SMS",
        "application",
        "label",
        "Synthetic Binary App",
        "debuggable",
        "usesCleartextTraffic",
        "activity",
        "exported",
        "MainActivity",
    ]
    chunks = [
        _string_pool(strings),
        _start_element(strings, "manifest", [(None, "package", "com.example.synthetic")]),
        _start_element(
            strings,
            "uses-permission",
            [(android_namespace, "name", "android.permission.READ_SMS")],
        ),
        _end_element(strings, "uses-permission"),
        _start_element(
            strings,
            "application",
            [
                (android_namespace, "label", "Synthetic Binary App"),
                (android_namespace, "debuggable", True),
                (android_namespace, "usesCleartextTraffic", True),
            ],
        ),
        _start_element(
            strings,
            "activity",
            [
                (android_namespace, "name", "MainActivity"),
                (android_namespace, "exported", True),
            ],
        ),
        _end_element(strings, "activity"),
        _end_element(strings, "application"),
        _end_element(strings, "manifest"),
    ]
    document_size = 8 + sum(map(len, chunks))
    return struct.pack("<HHI", 3, 8, document_size) + b"".join(chunks)


def _apk(manifest: bytes, extra_entries: dict[str, bytes] | None = None) -> bytes:
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", compression=zipfile.ZIP_DEFLATED) as archive:
        archive.writestr("AndroidManifest.xml", manifest)
        for name, value in (extra_entries or {}).items():
            archive.writestr(name, value)
    return buffer.getvalue()


class MaliciousApplicationRiskTests(unittest.TestCase):
    def test_single_sensitive_permission_is_not_a_malware_verdict(self) -> None:
        result = malicious_application_result(
            "SMS Helper",
            ["android.permission.READ_SMS"],
        )

        self.assertEqual(result["risk_level"], "low")
        self.assertEqual(result["risk_score"], 8)
        self.assertEqual(result["suspicious_combinations"], [])
        self.assertIn("not a malware verdict", result["summary"])

    def test_permission_combination_explains_elevated_score(self) -> None:
        result = malicious_application_result(
            "Message Utility",
            [
                "android.permission.READ_SMS",
                "android.permission.READ_CONTACTS",
            ],
        )

        self.assertEqual(result["risk_level"], "medium")
        self.assertEqual(result["risk_score"], 31)
        self.assertEqual(
            result["suspicious_combinations"][0]["code"],
            "messages_and_contacts",
        )

    def test_multiple_permission_combinations_can_raise_high_risk(self) -> None:
        result = malicious_application_result(
            "Unknown Utility",
            [
                "android.permission.READ_SMS",
                "android.permission.READ_CONTACTS",
                "android.permission.BIND_ACCESSIBILITY_SERVICE",
                "android.permission.SYSTEM_ALERT_WINDOW",
                "android.permission.REQUEST_INSTALL_PACKAGES",
            ],
        )

        self.assertEqual(result["risk_level"], "high")
        self.assertGreaterEqual(result["risk_score"], 50)
        self.assertGreaterEqual(len(result["suspicious_combinations"]), 3)

    def test_empty_permissions_are_valid_and_score_zero(self) -> None:
        result = malicious_application_result("Calculator", [])

        self.assertEqual(result["risk_level"], "low")
        self.assertEqual(result["risk_score"], 0)
        self.assertEqual(result["permissions"], [])

    def test_duplicate_permissions_are_counted_once(self) -> None:
        result = malicious_application_result(
            "SMS Helper",
            ["android.permission.READ_SMS", "android.permission.READ_SMS"],
        )

        self.assertEqual(result["risk_score"], 8)
        self.assertEqual(result["permissions"], ["android.permission.READ_SMS"])

    def test_unknown_permission_is_rejected(self) -> None:
        with self.assertRaises(InputValidationError) as context:
            malicious_application_result("Unknown App", ["android.permission.UNKNOWN"])

        self.assertEqual(context.exception.code, "unsupported_permission")

    def test_labeled_synthetic_profiles_match_rule_engine_bands(self) -> None:
        with DATASET_PATH.open(encoding="utf-8", newline="") as dataset_file:
            profiles = list(csv.DictReader(dataset_file))

        self.assertEqual(len(profiles), 30)
        for profile in profiles:
            permissions = profile["permissions"].split(";") if profile["permissions"] else []
            with self.subTest(profile=profile["profile_id"]):
                result = malicious_application_result(profile["scenario"], permissions)
                self.assertEqual(result["risk_level"], profile["risk_label"])

    def test_text_manifest_apk_returns_hash_metadata_and_review_evidence(self) -> None:
        manifest = b"""<manifest xmlns:android="http://schemas.android.com/apk/res/android"
            package="com.example.notes" android:versionName="1.2">
            <uses-permission android:name="android.permission.READ_SMS" />
            <application android:label="Synthetic Notes" android:allowBackup="true" />
        </manifest>"""
        apk_bytes = _apk(manifest, {"classes.dex": b"synthetic"})

        result = analyze_android_apk(apk_bytes, "notes.apk")

        self.assertEqual(result["apk_sha256"], hashlib.sha256(apk_bytes).hexdigest())
        self.assertEqual(result["apk_metadata"]["package_name"], "com.example.notes")
        self.assertEqual(result["application_name"], "Synthetic Notes")
        self.assertEqual(result["declared_permissions"], ["android.permission.READ_SMS"])
        self.assertEqual(result["risk_level"], "low")
        self.assertEqual(result["static_findings"][0]["code"], "backup_allowed")
        self.assertIn("not a malware verdict", result["limitations"])

    def test_binary_manifest_extracts_permissions_and_static_indicators(self) -> None:
        result = analyze_android_apk(_apk(_binary_manifest()), "sample.apk")

        self.assertEqual(result["apk_metadata"]["package_name"], "com.example.synthetic")
        self.assertEqual(result["application_name"], "Synthetic Binary App")
        self.assertEqual(result["permissions"], ["android.permission.READ_SMS"])
        self.assertEqual(
            {finding["code"] for finding in result["static_findings"]},
            {"debuggable_build", "cleartext_traffic", "unprotected_exported_components"},
        )
        self.assertEqual(result["risk_level"], "medium")

    def test_apk_rejects_traversal_and_bounded_uncompressed_size(self) -> None:
        manifest = b'<manifest package="com.example.test"></manifest>'
        with self.assertRaises(InputValidationError) as traversal:
            analyze_android_apk(
                _apk(manifest, {"../outside.txt": b"synthetic"}),
                "sample.apk",
            )
        self.assertEqual(traversal.exception.code, "unsafe_archive_path")

        with patch("backend.services.android_apk.MAX_ARCHIVE_UNCOMPRESSED_BYTES", 100):
            with self.assertRaises(InputValidationError) as oversized:
                analyze_android_apk(
                    _apk(manifest, {"assets/payload.bin": b"x" * 101}),
                    "sample.apk",
                )
        self.assertEqual(oversized.exception.code, "archive_limits_exceeded")

    def test_apk_rejects_invalid_file_type_and_malformed_manifest(self) -> None:
        with self.assertRaises(InputValidationError) as wrong_type:
            analyze_android_apk(b"not a zip", "sample.apk")
        self.assertEqual(wrong_type.exception.code, "invalid_file_type")

        with self.assertRaises(InputValidationError) as wrong_extension:
            analyze_android_apk(
                _apk(b'<manifest package="com.example.test"></manifest>'),
                "sample.zip",
            )
        self.assertEqual(wrong_extension.exception.code, "invalid_file_type")

        with self.assertRaises(InputValidationError) as malformed:
            analyze_android_apk(_apk(b"<manifest"), "sample.apk")
        self.assertEqual(malformed.exception.code, "invalid_apk")


if __name__ == "__main__":
    unittest.main()

from __future__ import annotations

import hashlib
import io
import re
import stat
import struct
import zipfile
import zlib
from pathlib import PurePosixPath
from typing import Any
from xml.etree import ElementTree

from backend.errors import InputValidationError
from backend.services.malicious_application import (
    PERMISSION_CATALOG,
    malicious_application_result,
)

MAX_APK_SIZE_BYTES = 5 * 1024 * 1024
MAX_ARCHIVE_ENTRIES = 10_000
MAX_ARCHIVE_UNCOMPRESSED_BYTES = 128 * 1024 * 1024
MAX_MANIFEST_SIZE_BYTES = 1024 * 1024
MAX_MANIFEST_ELEMENTS = 20_000
MAX_DECLARED_PERMISSIONS = 256
ANDROID_NAMESPACE = "http://schemas.android.com/apk/res/android"

_COMPONENT_TAGS = frozenset({"activity", "activity-alias", "receiver", "service", "provider"})
_PACKAGE_RE = re.compile(r"^[A-Za-z0-9_]+(?:\.[A-Za-z0-9_]+)+$")


def _invalid_apk(message: str, code: str = "invalid_apk") -> InputValidationError:
    return InputValidationError(message, "apk", code)


def _u16(data: bytes, offset: int) -> int:
    if offset < 0 or offset + 2 > len(data):
        raise ValueError("Truncated Android binary XML.")
    return struct.unpack_from("<H", data, offset)[0]


def _u32(data: bytes, offset: int) -> int:
    if offset < 0 or offset + 4 > len(data):
        raise ValueError("Truncated Android binary XML.")
    return struct.unpack_from("<I", data, offset)[0]


def _string_index(strings: list[str], index: int) -> str | None:
    if index == 0xFFFFFFFF:
        return None
    if index >= len(strings):
        raise ValueError("Android binary XML contains an invalid string index.")
    return strings[index]


def _length8(data: bytes, offset: int) -> tuple[int, int]:
    if offset >= len(data):
        raise ValueError("Truncated Android string pool.")
    first = data[offset]
    if first & 0x80:
        if offset + 1 >= len(data):
            raise ValueError("Truncated Android string pool.")
        return ((first & 0x7F) << 8) | data[offset + 1], offset + 2
    return first, offset + 1


def _length16(data: bytes, offset: int) -> tuple[int, int]:
    first = _u16(data, offset)
    if first & 0x8000:
        return ((first & 0x7FFF) << 16) | _u16(data, offset + 2), offset + 4
    return first, offset + 2


def _parse_string_pool(data: bytes, offset: int, header_size: int, size: int) -> list[str]:
    end = offset + size
    if header_size < 28 or size < header_size:
        raise ValueError("Invalid Android binary XML string pool.")
    string_count = _u32(data, offset + 8)
    style_count = _u32(data, offset + 12)
    flags = _u32(data, offset + 16)
    strings_start = _u32(data, offset + 20)
    if string_count > MAX_MANIFEST_ELEMENTS * 8:
        raise ValueError("Android manifest string pool is too large.")
    offsets_start = offset + header_size
    strings_offsets_end = offsets_start + string_count * 4
    styles_offsets_end = strings_offsets_end + style_count * 4
    if (
        styles_offsets_end > end
        or strings_start > size
        or strings_start < header_size + (string_count + style_count) * 4
    ):
        raise ValueError("Invalid Android binary XML string offsets.")

    strings: list[str] = []
    for index in range(string_count):
        relative = _u32(data, offsets_start + index * 4)
        cursor = offset + strings_start + relative
        if cursor < offset or cursor >= end:
            raise ValueError("Invalid Android binary XML string offset.")
        if flags & 0x100:
            character_count, cursor = _length8(data, cursor)
            byte_count, cursor = _length8(data, cursor)
            string_end = cursor + byte_count
            if string_end >= end or data[string_end] != 0:
                raise ValueError("Invalid UTF-8 string in Android manifest.")
            value = data[cursor:string_end].decode("utf-8", errors="strict")
            if len(value.encode("utf-16le")) // 2 != character_count:
                raise ValueError("Invalid UTF-8 string length in Android manifest.")
        else:
            character_count, cursor = _length16(data, cursor)
            byte_count = character_count * 2
            string_end = cursor + byte_count
            if string_end + 2 > end or data[string_end:string_end + 2] != b"\x00\x00":
                raise ValueError("Invalid UTF-16 string in Android manifest.")
            value = data[cursor:string_end].decode("utf-16le", errors="strict")
        strings.append(value)
    return strings


def _typed_value(data: bytes, offset: int, strings: list[str]) -> str | int | bool | None:
    value_size = _u16(data, offset)
    if value_size < 8 or offset + value_size > len(data):
        raise ValueError("Invalid Android binary XML attribute value.")
    data_type = data[offset + 3]
    raw_data = _u32(data, offset + 4)
    if data_type == 0x03:
        value = _string_index(strings, raw_data)
        if value is None:
            raise ValueError("Invalid Android string attribute.")
        return value
    if data_type == 0x12:
        return raw_data != 0
    if data_type in {0x10, 0x11}:
        return raw_data
    if data_type == 0x01:
        return f"@0x{raw_data:08x}"
    if data_type == 0x02:
        return f"?0x{raw_data:08x}"
    return None


def _binary_manifest_events(data: bytes) -> list[tuple[str, dict[tuple[str | None, str], object]]]:
    if len(data) < 8 or _u16(data, 0) != 0x0003:
        raise ValueError("Android manifest is not binary XML.")
    document_header_size = _u16(data, 2)
    document_size = _u32(data, 4)
    if document_header_size < 8 or document_size != len(data):
        raise ValueError("Invalid Android binary XML document header.")

    strings: list[str] | None = None
    events: list[tuple[str, dict[tuple[str | None, str], object]]] = []
    element_stack: list[str] = []
    offset = document_header_size
    chunk_count = 0
    while offset < document_size:
        chunk_count += 1
        if chunk_count > MAX_MANIFEST_ELEMENTS * 2:
            raise ValueError("Android manifest contains too many XML chunks.")
        if offset + 8 > document_size:
            raise ValueError("Truncated Android binary XML chunk.")
        chunk_type = _u16(data, offset)
        header_size = _u16(data, offset + 2)
        chunk_size = _u32(data, offset + 4)
        if header_size < 8 or chunk_size < header_size or offset + chunk_size > document_size:
            raise ValueError("Invalid Android binary XML chunk size.")

        if chunk_type == 0x0001:
            strings = _parse_string_pool(data, offset, header_size, chunk_size)
        elif chunk_type == 0x0102:
            if strings is None or header_size < 16:
                raise ValueError("Android manifest has an invalid start-element chunk.")
            extension = offset + header_size
            _string_index(strings, _u32(data, extension))
            element_name = _string_index(strings, _u32(data, extension + 4))
            attribute_start = _u16(data, extension + 8)
            attribute_size = _u16(data, extension + 10)
            attribute_count = _u16(data, extension + 12)
            if (
                element_name is None
                or attribute_start < 20
                or attribute_size < 20
                or attribute_count > 256
            ):
                raise ValueError("Android manifest element attributes are invalid.")
            if not element_stack and events:
                raise ValueError("Android manifest contains multiple root elements.")
            attributes_offset = extension + attribute_start
            if attributes_offset < extension or (
                attributes_offset + attribute_size * attribute_count > offset + chunk_size
            ):
                raise ValueError("Android manifest attributes exceed their chunk.")
            attributes: dict[tuple[str | None, str], object] = {}
            for index in range(attribute_count):
                attribute_offset = attributes_offset + index * attribute_size
                attribute_namespace = _string_index(strings, _u32(data, attribute_offset))
                attribute_name = _string_index(strings, _u32(data, attribute_offset + 4))
                raw_value = _u32(data, attribute_offset + 8)
                if attribute_name is None:
                    raise ValueError("Android manifest contains an unnamed attribute.")
                value = (
                    _string_index(strings, raw_value)
                    if raw_value != 0xFFFFFFFF
                    else _typed_value(data, attribute_offset + 12, strings)
                )
                attributes[(attribute_namespace, attribute_name)] = value
            events.append((element_name, attributes))
            element_stack.append(element_name)
            if len(events) > MAX_MANIFEST_ELEMENTS:
                raise ValueError("Android manifest contains too many elements.")
        elif chunk_type == 0x0103:
            if strings is None or header_size < 16 or chunk_size < header_size + 8:
                raise ValueError("Android manifest has an invalid end-element chunk.")
            extension = offset + header_size
            element_name = _string_index(strings, _u32(data, extension + 4))
            if not element_stack or element_name != element_stack.pop():
                raise ValueError("Android manifest elements are not properly nested.")
        offset += chunk_size

    if offset != document_size or not events or element_stack:
        raise ValueError("Android manifest contains no XML elements.")
    return events


def _xml_manifest_events(data: bytes) -> list[tuple[str, dict[tuple[str | None, str], object]]]:
    xml_text = data.decode("utf-8-sig", errors="strict")
    upper_text = xml_text.upper()
    if "<!DOCTYPE" in upper_text or "<!ENTITY" in upper_text:
        raise ValueError("XML declarations with entities are not accepted.")
    events: list[tuple[str, dict[tuple[str | None, str], object]]] = []
    for _, element in ElementTree.iterparse(io.BytesIO(data), events=("start",)):
        if not isinstance(element.tag, str):
            continue
        if element.tag.startswith("{"):
            namespace, local_name = element.tag[1:].split("}", 1)
        else:
            namespace, local_name = None, element.tag
        attributes: dict[tuple[str | None, str], object] = {}
        for key, value in element.attrib.items():
            if key.startswith("{"):
                attribute_namespace, attribute_name = key[1:].split("}", 1)
            else:
                attribute_namespace, attribute_name = None, key
            attributes[(attribute_namespace, attribute_name)] = value
        events.append((local_name, attributes))
        element.clear()
        if len(events) > MAX_MANIFEST_ELEMENTS:
            raise ValueError("Android manifest contains too many elements.")
    if not events:
        raise ValueError("Android manifest contains no XML elements.")
    return events


def _parse_manifest(data: bytes) -> dict[str, Any]:
    if not data or len(data) > MAX_MANIFEST_SIZE_BYTES:
        raise _invalid_apk("The Android manifest is empty or exceeds the inspection limit.")
    try:
        if len(data) < 8:
            raise ValueError("Truncated Android manifest.")
        if _u16(data, 0) == 0x0003:
            events = _binary_manifest_events(data)
        else:
            events = _xml_manifest_events(data)
    except (
        ElementTree.ParseError,
        UnicodeDecodeError,
        ValueError,
        struct.error,
    ) as error:
        raise _invalid_apk("The Android manifest is malformed or unsupported.") from error

    if events[0][0] != "manifest":
        raise _invalid_apk("The APK does not contain a valid Android manifest.")
    manifest_attributes = events[0][1]
    package_name = manifest_attributes.get((None, "package"))
    if (
        not isinstance(package_name, str)
        or len(package_name) > 255
        or not _PACKAGE_RE.fullmatch(package_name)
    ):
        raise _invalid_apk("The Android manifest has no valid package name.")

    application_attributes: dict[tuple[str | None, str], object] = {}
    permissions: set[str] = set()
    target_sdk: int | None = None
    component_entries: list[tuple[bool, object]] = []
    for element_name, attributes in events[1:]:
        if element_name == "application":
            application_attributes = attributes
        elif element_name.startswith("uses-permission"):
            permission = attributes.get((ANDROID_NAMESPACE, "name"))
            if isinstance(permission, str) and permission:
                if len(permission) > 256:
                    raise _invalid_apk("An Android permission name exceeds the inspection limit.")
                permissions.add(permission)
                if len(permissions) > MAX_DECLARED_PERMISSIONS:
                    raise _invalid_apk(
                        "The Android manifest declares more permissions than the inspection limit.",
                        "too_many_permissions",
                    )
        elif element_name == "uses-sdk":
            value = attributes.get((ANDROID_NAMESPACE, "targetSdkVersion"))
            if isinstance(value, int):
                target_sdk = value
            elif isinstance(value, str) and value.isdigit():
                target_sdk = int(value)
        elif element_name in _COMPONENT_TAGS:
            exported = attributes.get((ANDROID_NAMESPACE, "exported"))
            permission = attributes.get((ANDROID_NAMESPACE, "permission"))
            component_entries.append(
                (exported is True or exported == "true", permission)
            )

    label = application_attributes.get((ANDROID_NAMESPACE, "label"))
    application_permission = application_attributes.get((ANDROID_NAMESPACE, "permission"))
    version_name = manifest_attributes.get((ANDROID_NAMESPACE, "versionName"))
    version_code = manifest_attributes.get((ANDROID_NAMESPACE, "versionCode"))
    debuggable = application_attributes.get((ANDROID_NAMESPACE, "debuggable"))
    allow_backup = application_attributes.get((ANDROID_NAMESPACE, "allowBackup"))
    cleartext = application_attributes.get((ANDROID_NAMESPACE, "usesCleartextTraffic"))
    return {
        "package_name": package_name,
        "application_label": label[:256] if isinstance(label, str) else None,
        "version_name": version_name[:128] if isinstance(version_name, str) else None,
        "version_code": version_code if isinstance(version_code, (str, int)) else None,
        "permissions": sorted(permissions),
        "target_sdk": target_sdk,
        "debuggable": debuggable is True or debuggable == "true",
        "allow_backup": allow_backup is True or allow_backup == "true",
        "uses_cleartext_traffic": cleartext is True or cleartext == "true",
        "components": [
            {
                "exported": exported,
                "permission_protected": (
                    isinstance(permission, str) and bool(permission)
                )
                or (
                    isinstance(application_permission, str)
                    and bool(application_permission)
                ),
            }
            for exported, permission in component_entries
        ],
    }


def _validate_archive_name(name: str) -> None:
    if not name or "\x00" in name or "\\" in name:
        raise _invalid_apk("The APK contains an unsafe archive path.", "unsafe_archive_path")
    path = PurePosixPath(name)
    parts = path.parts
    if path.is_absolute() or not parts or any(part in {"", ".", ".."} for part in parts):
        raise _invalid_apk("The APK contains an unsafe archive path.", "unsafe_archive_path")
    if ":" in parts[0]:
        raise _invalid_apk("The APK contains an unsafe archive path.", "unsafe_archive_path")


def _archive_manifest(apk_bytes: bytes) -> tuple[dict[str, Any], dict[str, int]]:
    try:
        archive = zipfile.ZipFile(io.BytesIO(apk_bytes), "r")
    except (zipfile.BadZipFile, OSError) as error:
        raise _invalid_apk("The uploaded file is not a valid APK ZIP archive.") from error

    with archive:
        entries = archive.infolist()
        if len(entries) > MAX_ARCHIVE_ENTRIES:
            raise _invalid_apk("The APK contains too many ZIP entries.", "archive_limits_exceeded")
        names: set[str] = set()
        total_uncompressed = 0
        dex_count = 0
        native_library_count = 0
        assets_dex_present = False
        signature_metadata_count = 0
        manifest_info: zipfile.ZipInfo | None = None
        for entry in entries:
            name = entry.filename
            _validate_archive_name(name)
            if name in names:
                raise _invalid_apk("The APK contains duplicate ZIP entry names.")
            names.add(name)
            if entry.flag_bits & 0x1:
                raise _invalid_apk("Encrypted APK entries are not supported.")
            mode = (entry.external_attr >> 16) & 0xFFFF
            if stat.S_ISLNK(mode):
                raise _invalid_apk("The APK contains a symbolic-link ZIP entry.")
            if entry.file_size < 0 or entry.compress_size < 0:
                raise _invalid_apk("The APK contains invalid ZIP size metadata.")
            total_uncompressed += entry.file_size
            if total_uncompressed > MAX_ARCHIVE_UNCOMPRESSED_BYTES:
                raise _invalid_apk(
                    "The APK declares more uncompressed data than the inspection limit.",
                    "archive_limits_exceeded",
                )
            if entry.filename == "AndroidManifest.xml":
                manifest_info = entry
            if re.fullmatch(r"classes(?:[2-9][0-9]*|[1-9][0-9]+)?\.dex", name):
                dex_count += 1
            if name.startswith("lib/") and name.endswith(".so"):
                native_library_count += 1
            if name.startswith("assets/") and name.lower().endswith(".dex"):
                assets_dex_present = True
            if name.upper().startswith("META-INF/") and name.upper().endswith((".RSA", ".DSA", ".EC")):
                signature_metadata_count += 1

        if manifest_info is None:
            raise _invalid_apk("The APK is missing AndroidManifest.xml.", "missing_manifest")
        if manifest_info.file_size > MAX_MANIFEST_SIZE_BYTES:
            raise _invalid_apk("The Android manifest exceeds the inspection limit.")
        if manifest_info.compress_type not in {zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED}:
            raise _invalid_apk("The Android manifest uses an unsupported compression method.")
        try:
            with archive.open(manifest_info, "r") as manifest_file:
                manifest_bytes = manifest_file.read(MAX_MANIFEST_SIZE_BYTES + 1)
        except (
            zipfile.BadZipFile,
            RuntimeError,
            EOFError,
            NotImplementedError,
            zlib.error,
        ) as error:
            raise _invalid_apk("The Android manifest could not be read safely.") from error
        if len(manifest_bytes) > MAX_MANIFEST_SIZE_BYTES:
            raise _invalid_apk("The Android manifest exceeds the inspection limit.")

    manifest = _parse_manifest(manifest_bytes)
    inventory = {
        "archive_entry_count": len(entries),
        "declared_uncompressed_bytes": total_uncompressed,
        "dex_file_count": dex_count,
        "native_library_count": native_library_count,
        "assets_dex_present": int(assets_dex_present),
        "signature_metadata_file_count": signature_metadata_count,
    }
    return manifest, inventory


def analyze_android_apk(
    apk_bytes: bytes,
    filename: str,
    fallback_application_name: object = "",
) -> dict[str, object]:
    if not isinstance(apk_bytes, bytes) or not apk_bytes:
        raise _invalid_apk("Upload a non-empty Android APK.")
    if len(apk_bytes) > MAX_APK_SIZE_BYTES:
        raise _invalid_apk(
            f"The APK must be no larger than {MAX_APK_SIZE_BYTES // (1024 * 1024)} MiB.",
            "file_too_large",
        )
    if not isinstance(filename, str) or not filename.lower().endswith(".apk"):
        raise InputValidationError("Upload a file with the .apk extension.", "apk", "invalid_file_type")
    if not apk_bytes.startswith(b"PK\x03\x04"):
        raise _invalid_apk("The uploaded file does not have an APK ZIP signature.", "invalid_file_type")

    manifest, inventory = _archive_manifest(apk_bytes)
    package_name = str(manifest["package_name"])
    label = manifest["application_label"]
    if isinstance(label, str) and label.strip() and not label.startswith(("@", "?")):
        application_name = label.strip()[:80]
    elif isinstance(fallback_application_name, str) and fallback_application_name.strip():
        application_name = fallback_application_name.strip()
    else:
        application_name = package_name[:80]

    declared_permissions = list(manifest["permissions"])
    supported_permissions = [
        permission for permission in declared_permissions if permission in PERMISSION_CATALOG
    ]
    base_result = malicious_application_result(application_name, supported_permissions)

    static_findings: list[dict[str, object]] = []

    def add_finding(code: str, title: str, points: int, explanation: str) -> None:
        static_findings.append(
            {
                "code": code,
                "title": title,
                "points": points,
                "explanation": explanation,
            }
        )

    if manifest["debuggable"]:
        add_finding(
            "debuggable_build",
            "Debuggable application",
            20,
            "The manifest marks this build as debuggable. This can expose debugging capabilities and should be expected only for development builds.",
        )
    if manifest["uses_cleartext_traffic"]:
        add_finding(
            "cleartext_traffic",
            "Cleartext network traffic permitted",
            10,
            "The manifest permits unencrypted network traffic. This setting does not prove that the app sends sensitive data without protection.",
        )
    unprotected_exported_count = sum(
        1
        for component in manifest["components"]
        if component["exported"] and not component["permission_protected"]
    )
    if unprotected_exported_count:
        add_finding(
            "unprotected_exported_components",
            "Exported components without a declared permission",
            min(16, 8 * unprotected_exported_count),
            f"{unprotected_exported_count} component(s) are explicitly exported without a manifest permission. Review their intent filters and access controls.",
        )
    if inventory["assets_dex_present"]:
        add_finding(
            "dex_in_assets",
            "DEX file stored under assets",
            8,
            "A DEX file is stored in the assets directory rather than the standard application code location. This can have legitimate uses but merits review.",
        )
    if manifest["allow_backup"]:
        static_findings.append(
            {
                "code": "backup_allowed",
                "title": "Application backup is enabled",
                "points": 0,
                "explanation": "The manifest allows application backup. The practical exposure depends on Android version, backup policy and app configuration.",
            }
        )

    static_points = sum(int(finding["points"]) for finding in static_findings)
    risk_score = min(100, int(base_result["risk_score"]) + static_points)
    risk_level = "high" if risk_score >= 50 else "medium" if risk_score >= 25 else "low"
    title = {
        "low": "No elevated static indicators identified",
        "medium": "Static indicators warrant review",
        "high": "Multiple elevated static indicators",
    }[risk_level]
    unscored_permissions = [
        permission for permission in declared_permissions if permission not in PERMISSION_CATALOG
    ]
    if len(unscored_permissions) > MAX_DECLARED_PERMISSIONS:
        raise _invalid_apk("The Android manifest declares too many permissions.", "too_many_permissions")

    return {
        **base_result,
        "application_name": application_name,
        "risk_score": risk_score,
        "risk_level": risk_level,
        "title": title,
        "summary": (
            f"Static APK review score: {risk_score}/100 ({risk_level} review priority). "
            "This is not a malware verdict and does not establish that the app is safe."
        ),
        "assessment_type": "apk_static",
        "risk_basis": "apk_manifest_and_permission_rules",
        "apk_sha256": hashlib.sha256(apk_bytes).hexdigest(),
        "file_size_bytes": len(apk_bytes),
        "apk_metadata": {
            "package_name": package_name,
            "application_label": manifest["application_label"],
            "version_name": manifest["version_name"],
            "version_code": manifest["version_code"],
            "target_sdk": manifest["target_sdk"],
        },
        "declared_permissions": declared_permissions,
        "unscored_permissions": unscored_permissions,
        "permission_assessments": base_result["permission_assessments"],
        "suspicious_combinations": base_result["suspicious_combinations"],
        "static_findings": static_findings,
        "archive_inventory": inventory,
        "scoring": {
            **base_result["scoring"],
            "static_indicator_points": static_points,
            "total_score": risk_score,
        },
        "combination_summary": (
            base_result["combination_summary"]
            if base_result["suspicious_combinations"]
            else "No listed permission combination was identified; this is not a safety guarantee."
        ),
        "guidance": (
            "Review the package identity, developer source, declared permissions and static findings against the app's purpose. "
            "Use a trusted app store or official developer source when possible."
        ),
        "limitations": (
            "This analysis reads ZIP metadata and AndroidManifest.xml only; no APK code is installed, executed or sent to an external service. "
            "It does not analyze runtime behavior, inspect every code/resource file, verify APK signatures or certificate trust, "
            "resolve all manifest resource references, or determine intent. Unknown permissions are listed but not scored. "
            "A low score is not a safety guarantee, and findings are not a malware verdict."
        ),
    }

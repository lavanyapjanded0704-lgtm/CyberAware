from __future__ import annotations

from typing import Any


_ANALYSIS_REPORT_FIELDS = (
    "source",
    "prediction",
    "risk_level",
    "model_risk_level",
    "rule_risk_level",
    "reasons",
)


def _strings(value: object) -> list[str]:
    if not isinstance(value, list):
        return []
    return [item for item in value if isinstance(item, str)]


def _analysis_summary(value: object) -> dict[str, Any]:
    if not isinstance(value, dict):
        return {}
    summary = {
        key: value[key]
        for key in _ANALYSIS_REPORT_FIELDS
        if isinstance(value.get(key), str)
    }
    confidence = value.get("confidence")
    if (
        isinstance(confidence, dict)
        and confidence.get("label") == "calibrated"
        and isinstance(confidence.get("phishing_probability"), (int, float))
    ):
        summary["confidence"] = {
            "label": "calibrated",
            "phishing_probability": confidence["phishing_probability"],
        }
    summary["reasons"] = _strings(value.get("reasons"))
    return summary


def build_scan_report(
    scan_type: str,
    result: dict[str, object],
) -> dict[str, object]:
    risk_level = result.get("risk_level")
    report: dict[str, object] = {
        "scan_type": scan_type,
        "risk_level": risk_level if isinstance(risk_level, str) else "unknown",
    }

    prediction = result.get("prediction")
    if isinstance(prediction, str):
        report["prediction"] = prediction

    for key in ("model_risk_level", "rule_risk_level", "risk_basis"):
        value = result.get(key)
        if isinstance(value, str):
            report[key] = value

    reasons = _strings(result.get("reasons"))
    indicators = _strings(result.get("indicators"))
    if reasons:
        report["reasons"] = reasons
    if indicators:
        report["indicators"] = indicators

    recommendations = _strings(result.get("safety_recommendations"))
    if recommendations:
        report["safety_recommendations"] = recommendations
    disclaimer = result.get("disclaimer")
    if isinstance(disclaimer, str):
        report["disclaimer"] = disclaimer

    if scan_type == "url":
        analyses = result.get("analyses")
        if isinstance(analyses, list):
            report["analyses"] = [
                summary
                for analysis in analyses
                if (summary := _analysis_summary(analysis))
            ]
        report["summary"] = f"URL scan: {prediction or 'assessment saved'}."
    elif scan_type == "qr":
        content_type = result.get("content_type")
        if isinstance(content_type, str):
            report["content_type"] = content_type
        image_model = result.get("qr_image_model")
        if isinstance(image_model, dict):
            report["qr_image_model"] = {
                key: value
                for key, value in image_model.items()
                if key in {"status", "prediction", "model_name", "confidence"}
                and isinstance(value, str)
            }
        content_label = (
            "URL"
            if content_type == "http_url"
            else str(content_type or "unclassified content").replace("_", " ")
        )
        report["summary"] = (
            f"QR scan ({content_label}): {prediction or 'assessment saved'}."
        )
    elif scan_type == "malicious_application":
        assessment_type = result.get("assessment_type")
        if assessment_type == "apk_static":
            report["assessment_type"] = "apk_static"
            for key in ("application_name", "apk_sha256"):
                value = result.get(key)
                if isinstance(value, str):
                    report[key] = value[:128]
            file_size = result.get("file_size_bytes")
            if isinstance(file_size, int) and not isinstance(file_size, bool):
                report["file_size_bytes"] = file_size
            metadata = result.get("apk_metadata")
            if isinstance(metadata, dict):
                report["apk_metadata"] = {
                    key: value[:256] if isinstance(value, str) else value
                    for key, value in metadata.items()
                    if key
                    in {
                        "package_name",
                        "application_label",
                        "version_name",
                        "version_code",
                        "target_sdk",
                    }
                    and (
                        isinstance(value, str)
                        or (isinstance(value, int) and not isinstance(value, bool))
                    )
                }
            for key in ("declared_permissions", "unscored_permissions"):
                values = _strings(result.get(key))
                if values:
                    report[key] = values[:256]
            for key in ("static_findings", "permission_assessments", "suspicious_combinations"):
                values = result.get(key)
                if isinstance(values, list):
                    report[key] = [
                        {
                            field: item[field][:512]
                            if isinstance(item.get(field), str)
                            else item[field]
                            for field in (
                                "code",
                                "title",
                                "points",
                                "explanation",
                                "permission",
                                "label",
                                "category",
                            )
                            if field in item
                            and (
                                isinstance(item[field], (str, int))
                                and not isinstance(item[field], bool)
                            )
                        }
                        for item in values[:64]
                        if isinstance(item, dict)
                    ]
                    if key == "suspicious_combinations":
                        for item, saved_item in zip(
                            (value for value in values[:64] if isinstance(value, dict)),
                            report[key],
                        ):
                            permissions = _strings(item.get("permissions"))
                            if permissions:
                                saved_item["permissions"] = permissions[:64]
            inventory = result.get("archive_inventory")
            if isinstance(inventory, dict):
                report["archive_inventory"] = {
                    key: value
                    for key, value in inventory.items()
                    if isinstance(value, int) and not isinstance(value, bool)
                }
            risk_score = result.get("risk_score")
            if isinstance(risk_score, int) and not isinstance(risk_score, bool):
                report["risk_score"] = risk_score
            report["summary"] = str(
                result.get(
                    "summary",
                    f"Static APK scan: {prediction or 'assessment saved'}.",
                )
            )[:512]
        else:
            report["summary"] = (
                f"{scan_type.replace('_', ' ').title()} scan: "
                f"{prediction or 'assessment saved'}."
            )
    else:
        report["summary"] = (
            f"{scan_type.replace('_', ' ').title()} scan: "
            f"{prediction or 'assessment saved'}."
        )

    return report

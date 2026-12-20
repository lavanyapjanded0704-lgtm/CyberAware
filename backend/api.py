from __future__ import annotations

from typing import Any

from flask import Blueprint, current_app, jsonify, request, session
from werkzeug.exceptions import (
    BadRequest,
    HTTPException,
    RequestEntityTooLarge,
    UnsupportedMediaType,
)
from werkzeug.datastructures import FileStorage

from backend.database import record_scan, record_scans
from backend.errors import (
    DatabaseUnavailableError,
    InputValidationError,
    ModelUnavailableError,
)
from backend.services.digital_arrest import digital_arrest_detection_result
from backend.services.android_apk import MAX_APK_SIZE_BYTES, analyze_android_apk
from backend.services.external_reputation import (
    check_external_reputation,
    combine_reputation_with_local_result,
)
from backend.services.malicious_application import malicious_application_result
from backend.services.phishing import (
    phishing_detection_result,
    qr_content_detection_result,
    qr_decoded_content_detection_result,
)
from backend.services.scan_reports import build_scan_report
from backend.auth import login_required
from backend.rate_limiting import (
    limiter,
    qr_image_rate_limit,
    qr_image_upload_rate_limit,
)

api_blueprint = Blueprint("api", __name__, url_prefix="/api")


def error_response(
    status_code: int,
    code: str,
    message: str,
    field: str | None = None,
):
    error: dict[str, Any] = {"code": code, "message": message}
    if field:
        error["field"] = field
    return jsonify({"ok": False, "error": error}), status_code


def _json_object() -> dict[str, Any]:
    if not request.is_json:
        raise UnsupportedMediaType(description="Send this request as application/json.")
    try:
        payload = request.get_json()
    except BadRequest as error:
        raise InputValidationError("Request body must contain valid JSON.", "body", "invalid_json") from error
    if not isinstance(payload, dict):
        raise InputValidationError("Request body must be a JSON object.", "body")
    return payload


@api_blueprint.errorhandler(InputValidationError)
def handle_validation_error(error: InputValidationError):
    return error_response(400, error.code, str(error), error.field)


@api_blueprint.errorhandler(ModelUnavailableError)
def handle_model_unavailable(error: ModelUnavailableError):
    return error_response(503, "model_unavailable", str(error))


@api_blueprint.errorhandler(DatabaseUnavailableError)
def handle_database_unavailable(error: DatabaseUnavailableError):
    return error_response(503, "database_unavailable", str(error))


@api_blueprint.errorhandler(HTTPException)
def handle_api_http_error(error: HTTPException):
    return error_response(
        error.code or 500,
        "http_error",
        error.description,
    )


def _phishing_scan_records(
    url: object,
    result: dict[str, object],
    qr_image: FileStorage | None,
) -> list[tuple[str, str, str, dict[str, object]]]:
    records: list[tuple[str, str, str, dict[str, object]]] = []
    analyses_value = result.get("analyses")
    analyses = analyses_value if isinstance(analyses_value, list) else []
    has_url_scan = (
        isinstance(url, str)
        and bool(url.strip())
    ) or any(
        isinstance(analysis, dict)
        and analysis.get("source") in {"url", "message"}
        for analysis in analyses
    )
    qr_destination = result.get("qr_destination_url")
    has_qr_scan = qr_image is not None and isinstance(qr_destination, str)

    if has_url_scan:
        records.append(
            (
                "phishing",
                str(result["risk_level"]),
                "url",
                build_scan_report("url", result),
            )
        )
    if has_qr_scan:
        qr_analysis = next(
            (
                analysis
                for analysis in analyses
                if isinstance(analysis, dict)
                and analysis.get("url") == qr_destination
            ),
            None,
        )
        if qr_analysis is None:
            raise RuntimeError("The QR destination has no corresponding URL analysis.")
        qr_report_source: dict[str, object] = {
            "prediction": qr_analysis.get("prediction"),
            "risk_level": qr_analysis.get("risk_level"),
            "model_risk_level": qr_analysis.get("model_risk_level"),
            "rule_risk_level": qr_analysis.get("rule_risk_level"),
            "reasons": qr_analysis.get("reasons", []),
            "safety_recommendations": [
                "Do not open or visit this decoded URL automatically.",
                "Verify the organization and destination through a trusted bookmark or official app.",
                "Avoid entering passwords, payment details or one-time codes.",
            ],
            "disclaimer": "A QR URL is analyzed as text only and is never opened.",
        }
        qr_report = build_scan_report("qr", qr_report_source)
        records.append(
            (
                "phishing",
                str(qr_analysis["risk_level"]),
                "qr",
                qr_report,
            )
        )
    if not records:
        records.append(
            (
                "phishing",
                str(result["risk_level"]),
                "url",
                build_scan_report("url", result),
            )
        )
    return records


def _qr_detection_response(result: dict[str, object]):
    scan_id = record_scan(
        "phishing",
        str(result["risk_level"]),
        session["user_id"],
        "qr",
        build_scan_report("qr", result),
    )
    return jsonify(
        {
            "ok": True,
            "mode": "model_or_rules",
            "module": "qr",
            "scan_id": scan_id,
            "result": result,
        }
    )


@api_blueprint.post("/detect/qr")
@qr_image_rate_limit
@login_required
def detect_qr():
    qr_image = request.files.get("qr-image")
    if qr_image is None:
        raise InputValidationError(
            "Upload a PNG, JPG, JPEG, or WebP QR image.",
            "qr-image",
            "missing_input",
        )
    result = qr_content_detection_result(qr_image)
    return _qr_detection_response(result)


@api_blueprint.post("/detect/qr/content")
@qr_image_rate_limit
@login_required
def detect_qr_content():
    payload = _json_object()
    result = qr_decoded_content_detection_result(payload.get("decoded_text"))
    return _qr_detection_response(result)


@api_blueprint.post("/detect/phishing")
@qr_image_upload_rate_limit
@limiter.limit(
    lambda: current_app.config["PHISHING_RATE_LIMIT_PER_MINUTE"],
)
@login_required
def detect_phishing():
    qr_image: FileStorage | None = None

    if request.is_json:
        payload = _json_object()
        url = payload.get("url", "")
        message = payload.get("message", "")
        external_check_value = payload.get("check_external_reputation", False)
    elif request.mimetype == "multipart/form-data":
        url = request.form.get("url", "")
        message = request.form.get("message", "")
        qr_image = request.files.get("qr-image")
        external_check_value = request.form.get("check_external_reputation", "")
    else:
        raise UnsupportedMediaType(
            description="Send phishing checks as JSON or multipart/form-data."
        )

    if isinstance(external_check_value, bool):
        check_external = external_check_value
    elif isinstance(external_check_value, str) and external_check_value.lower() in {
        "true",
        "1",
        "on",
    }:
        check_external = True
    elif isinstance(external_check_value, str) and external_check_value.lower() in {
        "",
        "false",
        "0",
        "off",
    }:
        check_external = False
    else:
        raise InputValidationError(
            "check_external_reputation must be a boolean.",
            "check_external_reputation",
        )

    result = phishing_detection_result(url, message, qr_image)
    direct_url = next(
        (
            str(analysis["url"])
            for analysis in result["analyses"]
            if analysis["source"] == "url"
        ),
        None,
    )
    external_result = check_external_reputation(direct_url, check_external)
    result = combine_reputation_with_local_result(result, external_result)
    scan_records = _phishing_scan_records(url, result, qr_image)
    scan_ids = record_scans(session["user_id"], scan_records)
    return jsonify(
        {
            "ok": True,
            "mode": "model",
            "module": "phishing",
            "scan_ids": {
                scan_type: scan_id
                for (_, _, scan_type, _), scan_id in zip(scan_records, scan_ids)
            },
            "result": result,
        }
    )


@api_blueprint.post("/detect/digital-arrest")
@limiter.limit(
    lambda: current_app.config["DIGITAL_ARREST_RATE_LIMIT_PER_MINUTE"],
)
@login_required
def detect_digital_arrest():
    payload = _json_object()
    result = digital_arrest_detection_result(payload.get("message"))
    record_scan(
        "digital_arrest",
        str(result["risk_level"]),
        session["user_id"],
        "digital_arrest",
        build_scan_report("digital_arrest", result),
    )
    return jsonify(
        {
            "ok": True,
            "mode": "model",
            "module": "digital_arrest",
            "result": result,
        }
    )


@api_blueprint.post("/detect/malicious-application")
@limiter.limit(
    lambda: current_app.config["APK_RATE_LIMIT_PER_MINUTE"],
)
@login_required
def detect_malicious_application():
    if request.is_json:
        payload = _json_object()
        result = malicious_application_result(
            payload.get("application_name"),
            payload.get("permissions"),
        )
        response_mode = "rules"
    elif request.mimetype == "multipart/form-data":
        apk_file = request.files.get("apk")
        if apk_file is None:
            raise InputValidationError(
                "Upload an Android APK file to run static analysis.",
                "apk",
                "missing_input",
            )
        apk_bytes = apk_file.stream.read(MAX_APK_SIZE_BYTES + 1)
        if len(apk_bytes) > MAX_APK_SIZE_BYTES:
            raise RequestEntityTooLarge(
                description=f"The APK must be no larger than {MAX_APK_SIZE_BYTES // (1024 * 1024)} MiB."
            )
        result = analyze_android_apk(
            apk_bytes,
            apk_file.filename or "",
            request.form.get("application_name", ""),
        )
        response_mode = "static_analysis"
    else:
        raise UnsupportedMediaType(
            description="Send a permission assessment as JSON or upload an APK as multipart/form-data."
        )

    scan_id = record_scan(
        "malicious_application",
        str(result["risk_level"]),
        session["user_id"],
        "malicious_application",
        build_scan_report("malicious_application", result),
    )
    return jsonify(
        {
            "ok": True,
            "mode": response_mode,
            "module": "malicious_application",
            "scan_id": scan_id,
            "result": result,
        }
    )

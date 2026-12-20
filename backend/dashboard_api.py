from __future__ import annotations

from flask import Blueprint, jsonify, request, session
from werkzeug.exceptions import HTTPException

from backend.api import error_response
from backend.database import (
    get_dashboard_data,
    get_dashboard_history_page,
    get_scan_report,
)
from backend.errors import DatabaseUnavailableError, InputValidationError
from backend.identifiers import validate_learner_id
from backend.auth import login_required

dashboard_blueprint = Blueprint(
    "dashboard",
    __name__,
    url_prefix="/api/dashboard",
)


def _query_integer(
    name: str,
    default: int,
    minimum: int,
    maximum: int,
) -> int:
    value = request.args.get(name)
    if value is None:
        return default
    try:
        parsed = int(value)
    except ValueError as error:
        raise InputValidationError(
            f"{name} must be an integer.",
            name,
        ) from error
    if not minimum <= parsed <= maximum:
        raise InputValidationError(
            f"{name} must be between {minimum} and {maximum}.",
            name,
        )
    return parsed


@dashboard_blueprint.errorhandler(InputValidationError)
def handle_validation_error(error: InputValidationError):
    return error_response(400, error.code, str(error), error.field)


@dashboard_blueprint.errorhandler(DatabaseUnavailableError)
def handle_database_error(error: DatabaseUnavailableError):
    return error_response(503, "database_unavailable", str(error))


@dashboard_blueprint.errorhandler(HTTPException)
def handle_dashboard_http_error(error: HTTPException):
    return error_response(
        error.code or 500,
        "http_error",
        error.description,
    )


@dashboard_blueprint.get("")
@login_required
def get_dashboard():
    learner_value = request.args.get("learner_id")
    learner_id = (
        validate_learner_id(learner_value)
        if learner_value is not None
        else None
    )
    return jsonify(
        {
            "ok": True,
            **get_dashboard_data(
                learner_id,
                user_id=session["user_id"],
            ),
        }
    )


@dashboard_blueprint.get("/history")
@login_required
def get_dashboard_history():
    limit = _query_integer("limit", 20, 1, 50)
    offset = _query_integer("offset", 0, 0, 1_000_000)
    scans, total = get_dashboard_history_page(
        session["user_id"],
        limit,
        offset,
    )
    next_offset = offset + len(scans)
    has_more = next_offset < total
    return jsonify(
        {
            "ok": True,
            "scans": scans,
            "total": total,
            "next_offset": next_offset if has_more else None,
            "has_more": has_more,
        }
    )


@dashboard_blueprint.get("/scans/<int:scan_id>")
@login_required
def get_dashboard_scan_report(scan_id: int):
    report = get_scan_report(scan_id, session["user_id"])
    if report is None:
        return error_response(
            404,
            "scan_not_found",
            "That scan report is not available.",
        )
    return jsonify({"ok": True, "scan": report})

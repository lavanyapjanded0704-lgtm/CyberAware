from __future__ import annotations

from typing import Any

from flask import Blueprint, jsonify, request, session
from werkzeug.exceptions import BadRequest, HTTPException, UnsupportedMediaType

from backend.api import error_response
from backend.awareness_content import (
    LEARNING_MODULES,
    grade_quiz,
    get_learning_module,
)
from backend.database import (
    get_preferred_language,
    get_learning_progress,
    mark_article_viewed,
    record_quiz_attempt,
    set_preferred_language,
)
from backend.errors import DatabaseUnavailableError, InputValidationError
from backend.identifiers import validate_learner_id
from backend.auth import login_required
from backend.language_support import LEARNING_LANGUAGES
from backend.learning_translations import (
    learning_ui,
    public_localized_module,
    validate_language,
)
from backend.ui_translations import get_app_ui

learning_blueprint = Blueprint(
    "learning",
    __name__,
    url_prefix="/api/awareness",
)


def _json_object() -> dict[str, Any]:
    if not request.is_json:
        raise UnsupportedMediaType(
            description="Send this request as application/json."
        )
    try:
        payload = request.get_json()
    except BadRequest as error:
        raise InputValidationError(
            "Request body must contain valid JSON.",
            "body",
            "invalid_json",
        ) from error
    if not isinstance(payload, dict):
        raise InputValidationError("Request body must be a JSON object.", "body")
    return payload


@learning_blueprint.errorhandler(InputValidationError)
def handle_validation_error(error: InputValidationError):
    return error_response(400, error.code, str(error), error.field)


@learning_blueprint.errorhandler(DatabaseUnavailableError)
def handle_database_error(error: DatabaseUnavailableError):
    return error_response(503, "database_unavailable", str(error))


@learning_blueprint.errorhandler(HTTPException)
def handle_learning_http_error(error: HTTPException):
    return error_response(
        error.code or 500,
        "http_error",
        error.description,
    )


@learning_blueprint.get("")
def get_awareness_modules():
    learner_value = request.args.get("learner_id")
    language_value = request.args.get("language")
    language = (
        validate_language(language_value)
        if language_value is not None
        else get_preferred_language(session.get("user_id"))
    )
    progress_by_category = (
        get_learning_progress(validate_learner_id(learner_value))
        if learner_value is not None
        else {}
    )
    modules = []
    for category in LEARNING_MODULES:
        module = public_localized_module(category, language)
        module["progress"] = progress_by_category.get(
            category,
            {
                "article_viewed": False,
                "quiz_attempts": 0,
                "best_percentage": None,
                "latest_percentage": None,
                "updated_at": None,
            },
        )
        modules.append(module)
    return jsonify(
        {
            "ok": True,
            "language": language,
            "languages": LEARNING_LANGUAGES,
            "ui": learning_ui(language),
            "app_ui": get_app_ui(language),
            "modules": modules,
        }
    )


@learning_blueprint.post("/language")
@login_required
def update_learning_language():
    payload = _json_object()
    language = validate_language(payload.get("language"))
    if not set_preferred_language(session["user_id"], language):
        return error_response(
            401,
            "authentication_required",
            "Please log in to continue.",
        )
    return jsonify(
        {
            "ok": True,
            "language": language,
            "app_ui": get_app_ui(language),
        }
    )


@learning_blueprint.post("/<category>/viewed")
def mark_awareness_article_viewed(category: str):
    get_learning_module(category)
    payload = _json_object()
    learner_id = validate_learner_id(payload.get("learner_id"))
    progress = mark_article_viewed(learner_id, category)
    return jsonify({"ok": True, "category": category, "progress": progress})


@learning_blueprint.post("/<category>/quiz")
def submit_awareness_quiz(category: str):
    payload = _json_object()
    learner_id = validate_learner_id(payload.get("learner_id"))
    language = (
        validate_language(payload["language"])
        if "language" in payload
        else get_preferred_language(session.get("user_id"))
    )
    result = grade_quiz(category, payload.get("answers"), language)
    progress = record_quiz_attempt(
        learner_id,
        category,
        int(result["score"]),
        int(result["total"]),
        int(result["percentage"]),
    )
    return jsonify(
        {
            "ok": True,
            "category": category,
            "language": language,
            "ui": learning_ui(language),
            "app_ui": get_app_ui(language),
            "result": result,
            "progress": progress,
        }
    )

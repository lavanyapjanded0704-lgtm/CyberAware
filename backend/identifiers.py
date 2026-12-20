from __future__ import annotations

import uuid

from backend.errors import InputValidationError


def validate_learner_id(value: object) -> str:
    if not isinstance(value, str):
        raise InputValidationError(
            "learner_id must be a browser-generated UUID.",
            "learner_id",
        )
    try:
        parsed = uuid.UUID(value)
    except (ValueError, AttributeError) as error:
        raise InputValidationError(
            "learner_id must be a browser-generated UUID.",
            "learner_id",
        ) from error
    if parsed.version != 4 or str(parsed) != value.lower():
        raise InputValidationError(
            "learner_id must be a browser-generated UUID.",
            "learner_id",
        )
    return str(parsed)

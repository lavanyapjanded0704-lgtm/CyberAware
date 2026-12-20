from __future__ import annotations

import json
import os
from datetime import datetime
from pathlib import Path
from typing import Any

from flask import current_app, has_app_context

MODEL_ARTIFACTS = {
    "url_phishing": "phishing_url_model.joblib",
    "digital_arrest_text": "digital_arrest_text_model.joblib",
    "qr_image": "qr_code_image_model.joblib",
}
TRAINING_PIPELINE_VERSION = "1"
DEFAULT_MODEL_DIRECTORY = Path(__file__).resolve().parent / "models"


def model_directory() -> Path:
    if has_app_context():
        configured_directory = current_app.config.get("MODEL_DIR")
    else:
        configured_directory = os.environ.get("CYBERAWARE_MODEL_DIR")
    if configured_directory:
        return Path(str(configured_directory)).expanduser().resolve()
    return DEFAULT_MODEL_DIRECTORY


def model_artifact_path(model_id: str, directory: Path | None = None) -> Path:
    try:
        filename = MODEL_ARTIFACTS[model_id]
    except KeyError as error:
        raise ValueError(f"Unknown model ID: {model_id}") from error
    return (directory or model_directory()) / filename


def active_model_path(model_id: str, fallback_path: Path) -> Path:
    if has_app_context() and current_app.config.get("MODEL_DIR"):
        return model_artifact_path(model_id, model_directory())
    return fallback_path


def create_model_version(
    model_id: str,
    created_at: datetime,
    dataset_sha256: str,
    pipeline_version: str = TRAINING_PIPELINE_VERSION,
) -> str:
    if model_id not in MODEL_ARTIFACTS:
        raise ValueError(f"Unknown model ID: {model_id}")
    if len(dataset_sha256) != 64:
        raise ValueError("A full SHA-256 dataset digest is required.")
    if not pipeline_version.strip():
        raise ValueError("A training pipeline version is required.")
    timestamp = created_at.strftime("%Y%m%dT%H%M%S%fZ")
    return (
        f"{model_id}-v{pipeline_version}-"
        f"{timestamp}-{dataset_sha256[:12]}"
    )


def write_training_report(
    report: dict[str, Any],
    report_directory: Path,
    latest_filename: str,
) -> tuple[Path, Path]:
    model_version = report.get("model_version")
    if not isinstance(model_version, str) or not model_version:
        raise ValueError("Training reports must include a model version.")
    report_directory.mkdir(parents=True, exist_ok=True)
    versioned_path = report_directory / f"{model_version}.json"
    latest_path = report_directory / latest_filename
    report["report_path"] = str(versioned_path)
    report["latest_report_path"] = str(latest_path)
    serialized_report = json.dumps(report, indent=2) + "\n"
    versioned_path.write_text(serialized_report, encoding="utf-8")
    latest_path.write_text(serialized_report, encoding="utf-8")
    return versioned_path, latest_path

from __future__ import annotations

import json
import os
import tempfile
import unittest
from datetime import datetime, timezone
from pathlib import Path
from unittest.mock import patch

from flask import Flask

from backend.model_registry import (
    active_model_path,
    create_model_version,
    model_artifact_path,
    model_directory,
    write_training_report,
)


class ModelRegistryTests(unittest.TestCase):
    def test_artifact_names_are_stable_and_support_a_configured_directory(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            path = model_artifact_path("url_phishing", Path(directory))

        self.assertEqual(path.name, "phishing_url_model.joblib")
        self.assertEqual(path.parent, Path(directory))

    def test_training_uses_the_configured_model_directory(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            with patch.dict(os.environ, {"CYBERAWARE_MODEL_DIR": directory}):
                configured_directory = model_directory()

        self.assertEqual(configured_directory, Path(directory).resolve())

    def test_active_model_path_uses_app_configuration(self) -> None:
        app = Flask(__name__)
        with tempfile.TemporaryDirectory() as directory:
            app.config["MODEL_DIR"] = directory
            with app.app_context():
                path = active_model_path(
                    "digital_arrest_text",
                    Path("fallback.joblib"),
                )

        self.assertEqual(
            path,
            Path(directory).resolve() / "digital_arrest_text_model.joblib",
        )

    def test_training_report_keeps_versioned_metrics_and_latest_alias(self) -> None:
        dataset_digest = "a" * 64
        version = create_model_version(
            "url_phishing",
            datetime(2026, 1, 2, tzinfo=timezone.utc),
            dataset_digest,
        )
        report = {
            "model_version": version,
            "independent_test_results": {"f1_score": 0.75},
        }
        with tempfile.TemporaryDirectory() as directory:
            versioned_path, latest_path = write_training_report(
                report,
                Path(directory),
                "phishing_metrics.json",
            )
            versioned = json.loads(versioned_path.read_text(encoding="utf-8"))
            latest = json.loads(latest_path.read_text(encoding="utf-8"))

        self.assertEqual(versioned["model_version"], version)
        self.assertEqual(latest["independent_test_results"]["f1_score"], 0.75)
        self.assertNotEqual(versioned_path, latest_path)

    def test_model_version_records_a_model_specific_training_pipeline(self) -> None:
        version = create_model_version(
            "url_phishing",
            datetime(2026, 1, 2, tzinfo=timezone.utc),
            "b" * 64,
            pipeline_version="2",
        )

        self.assertIn("-v2-", version)


if __name__ == "__main__":
    unittest.main()

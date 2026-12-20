from __future__ import annotations

import csv
import hashlib
import json
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import numpy as np
import xgboost
from dotenv import load_dotenv
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.metrics import (
    accuracy_score,
    confusion_matrix,
    f1_score,
    precision_score,
    recall_score,
)
from sklearn.model_selection import train_test_split
from xgboost import XGBClassifier
import joblib

PROJECT_ROOT = Path(__file__).resolve().parents[1]
load_dotenv(PROJECT_ROOT / ".env")
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from backend.services.text_preprocessing import preprocess_text
from backend.model_registry import (
    TRAINING_PIPELINE_VERSION,
    create_model_version,
    model_artifact_path,
    write_training_report,
)

DATASET_PATH = PROJECT_ROOT / "ml" / "data" / "digital_arrest_messages.csv"
MODEL_PATH = model_artifact_path("digital_arrest_text")
REPORT_DIRECTORY = PROJECT_ROOT / "ml" / "reports"
RANDOM_STATE = 42


def load_dataset(dataset_path: Path = DATASET_PATH) -> tuple[list[str], np.ndarray]:
    with dataset_path.open(encoding="utf-8", newline="") as dataset_file:
        reader = csv.DictReader(dataset_file)
        if not {"message", "label"}.issubset(reader.fieldnames or set()):
            raise ValueError("Dataset must contain 'message' and 'label' columns.")
        rows = list(reader)

    if not rows:
        raise ValueError("Dataset must contain at least one message.")
    if any(not row["message"].strip() or not row["label"].strip() for row in rows):
        raise ValueError("Dataset must not contain empty messages or labels.")
    messages = [row["message"].strip() for row in rows]
    if len(set(messages)) != len(messages):
        raise ValueError("Dataset contains duplicate messages; deduplicate before training.")
    try:
        labels = np.asarray([int(row["label"]) for row in rows], dtype=np.int64)
    except ValueError as error:
        raise ValueError("Labels must be integers 0 (ordinary) or 1 (scam-like pattern).") from error
    if set(labels.tolist()) != {0, 1}:
        raise ValueError("Dataset must include both classes with labels 0 or 1.")
    if min(np.bincount(labels, minlength=2)) < 4:
        raise ValueError("At least four examples per class are needed for a stratified split.")
    return messages, labels


def _sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as dataset_file:
        for block in iter(lambda: dataset_file.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def train_and_evaluate() -> dict[str, Any]:
    messages, labels = load_dataset()
    X_train, X_test, y_train, y_test = train_test_split(
        messages,
        labels,
        test_size=0.25,
        random_state=RANDOM_STATE,
        stratify=labels,
    )

    vectorizer = TfidfVectorizer(
        preprocessor=preprocess_text,
        lowercase=False,
        token_pattern=r"(?u)\b\w+\b",
        ngram_range=(1, 2),
        min_df=1,
        max_features=5000,
        sublinear_tf=True,
        dtype=np.float32,
    )
    train_matrix = vectorizer.fit_transform(X_train)
    test_matrix = vectorizer.transform(X_test)
    model = XGBClassifier(
        n_estimators=100,
        max_depth=3,
        learning_rate=0.05,
        subsample=0.9,
        colsample_bytree=0.9,
        reg_lambda=1.0,
        objective="binary:logistic",
        eval_metric="logloss",
        random_state=RANDOM_STATE,
        n_jobs=1,
        tree_method="hist",
    )
    model.fit(train_matrix, y_train)
    predictions = model.predict(test_matrix)
    matrix = confusion_matrix(y_test, predictions, labels=[0, 1])

    created_at = datetime.now(timezone.utc)
    created_at_utc = created_at.isoformat()
    dataset_digest = _sha256_file(DATASET_PATH)
    model_version = create_model_version(
        "digital_arrest_text",
        created_at,
        dataset_digest,
    )
    test_metrics = {
        "accuracy": float(accuracy_score(y_test, predictions)),
        "precision": float(precision_score(y_test, predictions, zero_division=0)),
        "recall": float(recall_score(y_test, predictions, zero_division=0)),
        "f1_score": float(f1_score(y_test, predictions, zero_division=0)),
        "confusion_matrix": {
            "labels": ["ordinary", "scam_like_pattern"],
            "rows_actual_columns_predicted": matrix.tolist(),
        },
    }
    metrics: dict[str, Any] = {
        "model_id": "digital_arrest_text",
        "model_version": model_version,
        "training_pipeline_version": TRAINING_PIPELINE_VERSION,
        "dataset": str(DATASET_PATH.relative_to(PROJECT_ROOT)),
        "dataset_sha256": dataset_digest,
        "dataset_citation": "Project synthetic educational starter dataset.",
        "dataset_license": "Project-owned synthetic data; not a real-world dataset.",
        "dataset_note": (
            "Synthetic English-language examples; random-split metrics are workflow checks, "
            "not real-world performance estimates."
        ),
        "sample_count": len(messages),
        "class_counts": {
            "ordinary": int(np.count_nonzero(labels == 0)),
            "scam_like_pattern": int(np.count_nonzero(labels == 1)),
        },
        "split": {
            "method": "stratified random row split",
            "random_state": RANDOM_STATE,
            "train_count": len(X_train),
            "test_count": len(X_test),
        },
        "metrics": test_metrics,
        "independent_test_results": test_metrics,
        "created_at_utc": created_at_utc,
        "xgboost_version": xgboost.__version__,
        "tfidf": {
            "ngram_range": [1, 2],
            "vocabulary_size": len(vectorizer.vocabulary_),
            "max_features": 5000,
        },
    }

    MODEL_PATH.parent.mkdir(parents=True, exist_ok=True)
    joblib.dump(
        {
            "model": model,
            "vectorizer": vectorizer,
            "preprocessing_version": 1,
            "dataset_note": metrics["dataset_note"],
            "dataset_sha256": dataset_digest,
            "model_id": "digital_arrest_text",
            "model_version": model_version,
            "training_pipeline_version": TRAINING_PIPELINE_VERSION,
            "created_at_utc": created_at_utc,
            "independent_test_results": test_metrics,
            "xgboost_version": xgboost.__version__,
        },
        MODEL_PATH,
    )
    metrics["model_path"] = str(MODEL_PATH)
    write_training_report(
        metrics,
        REPORT_DIRECTORY,
        "digital_arrest_metrics.json",
    )
    return metrics


if __name__ == "__main__":
    print(json.dumps(train_and_evaluate(), indent=2))

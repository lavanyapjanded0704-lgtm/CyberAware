from __future__ import annotations

import argparse
import csv
import hashlib
import json
import os
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Iterable

import joblib
import numpy as np
import sklearn
import tldextract
import xgboost
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import (
    accuracy_score,
    confusion_matrix,
    f1_score,
    precision_score,
    recall_score,
)
from sklearn.pipeline import FeatureUnion, Pipeline
from sklearn.ensemble import RandomForestClassifier
from sklearn.preprocessing import StandardScaler
from sklearn.model_selection import GroupShuffleSplit
from xgboost import XGBClassifier

from dotenv import load_dotenv

PROJECT_ROOT = Path(__file__).resolve().parents[1]
load_dotenv(PROJECT_ROOT / ".env")
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from backend.errors import InputValidationError
from backend.model_registry import (
    create_model_version,
    model_artifact_path,
    write_training_report,
)
from backend.services.url_features import (
    FEATURE_NAMES,
    RawUrlFeatureTransformer,
    normalize_url,
)

RANDOM_STATE = 42
TRAINING_N_JOBS = min(4, os.cpu_count() or 1)
CHAR_FEATURE_LIMIT = 30000
TRAINING_PIPELINE_VERSION = "2"
DATASET_PROFILES = {"phiusiil", "generic"}
PHIUSIIL_CITATION = (
    "Prasad, A. & Chandra, S. (2024). PhiUSIIL Phishing URL (Website) "
    "[Dataset]. UCI Machine Learning Repository. "
    "https://doi.org/10.1016/j.cose.2023.103545"
)
PHIUSIIL_LICENSE = "CC BY 4.0"
_TLD_EXTRACTOR = tldextract.TLDExtract(
    suffix_list_urls=(),
    include_psl_private_domains=True,
)


def _sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as file:
        for block in iter(lambda: file.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def _find_column(fieldnames: Iterable[str], candidates: Iterable[str]) -> str:
    names = {name.strip().lower(): name for name in fieldnames if name}
    for candidate in candidates:
        if candidate.lower() in names:
            return names[candidate.lower()]
    raise ValueError(
        "Dataset must contain a raw URL column and label column. "
        f"Available columns: {sorted(names.values())}"
    )


def _normalize_label(value: object, dataset_profile: str) -> int:
    text = str(value).strip().lower()
    phishing_labels = {"phishing", "phish", "malicious", "malware"}
    legitimate_labels = {"legitimate", "benign", "safe"}
    if dataset_profile == "phiusiil":
        if text in phishing_labels | {"0"}:
            return 1
        if text in legitimate_labels | {"1"}:
            return 0
    elif dataset_profile == "generic":
        if text in phishing_labels | {"1"}:
            return 1
        if text in legitimate_labels | {"0"}:
            return 0
    else:
        raise ValueError(f"Unsupported dataset profile: {dataset_profile}")
    raise ValueError(f"Unsupported label: {value!r}")


def _domain_group(url: str) -> str:
    try:
        parsed = normalize_url(url)
        from urllib.parse import urlsplit

        hostname = (urlsplit(parsed).hostname or "").lower().rstrip(".")
    except InputValidationError:
        return "invalid"
    if not hostname:
        return "invalid"
    extracted = _TLD_EXTRACTOR(hostname)
    registrable_domain = extracted.top_domain_under_public_suffix
    if registrable_domain:
        return registrable_domain.lower()
    return hostname or "invalid"


def load_raw_url_dataset(
    dataset_path: Path,
    dataset_profile: str = "phiusiil",
) -> tuple[list[str], np.ndarray, dict[str, object]]:
    if dataset_profile not in DATASET_PROFILES:
        raise ValueError(f"Unsupported dataset profile: {dataset_profile}")
    if not dataset_path.is_file():
        raise FileNotFoundError(
            f"Raw-URL dataset not found: {dataset_path}. "
            "Pass --dataset to a CSV containing raw URL and label columns."
        )

    deduplicated: dict[str, int] = {}
    rejected = 0
    conflicting = 0
    source_rows = 0
    with dataset_path.open("r", encoding="utf-8-sig", newline="") as file:
        reader = csv.DictReader(file)
        if not reader.fieldnames:
            raise ValueError("Dataset has no CSV header.")
        source_columns = list(reader.fieldnames)
        available_columns = {
            name.strip().lower()
            for name in source_columns
            if name
        }
        if dataset_profile == "phiusiil" and not {
            "filename",
            "url",
            "urllength",
            "label",
        }.issubset(available_columns):
            raise ValueError(
                "The PhiUSIIL profile requires its official CSV schema "
                "including FILENAME, URL, URLLength, and label columns."
            )
        url_column = _find_column(reader.fieldnames, ("url", "URL"))
        label_column = _find_column(
            reader.fieldnames,
            ("label", "class", "category", "result", "target"),
        )
        for row_number, row in enumerate(reader, start=2):
            source_rows += 1
            raw_url = str(row.get(url_column, "")).strip()
            if not raw_url:
                rejected += 1
                continue
            try:
                url = normalize_url(raw_url)
            except InputValidationError:
                rejected += 1
                continue
            try:
                label = _normalize_label(
                    row.get(label_column),
                    dataset_profile,
                )
            except ValueError as error:
                raise ValueError(
                    f"Invalid label at CSV row {row_number}: {error}"
                ) from error
            if url in deduplicated:
                if deduplicated[url] != label:
                    conflicting += 1
                continue
            deduplicated[url] = label

    if conflicting:
        raise ValueError(
            f"{conflicting} duplicate normalized URLs have conflicting labels; "
            "resolve labels before training."
        )
    urls = list(deduplicated)
    labels = np.asarray([deduplicated[url] for url in urls], dtype=np.int64)
    if set(labels.tolist()) != {0, 1}:
        raise ValueError("Dataset must contain both legitimate and phishing labels.")

    metadata = {
        "source_rows": source_rows,
        "rejected_rows": rejected,
        "exact_duplicate_urls_removed": source_rows - rejected - len(urls),
        "final_rows": len(urls),
        "dataset_profile": dataset_profile,
        "columns_used": [url_column, label_column],
        "ignored_columns": [
            name
            for name in source_columns
            if name not in {url_column, label_column}
        ],
        "source_label_mapping": (
            {"0": "phishing", "1": "legitimate"}
            if dataset_profile == "phiusiil"
            else {"0": "legitimate", "1": "phishing"}
        ),
        "class_counts": {
            "legitimate": int(np.count_nonzero(labels == 0)),
            "phishing": int(np.count_nonzero(labels == 1)),
        },
    }
    return urls, labels, metadata


def domain_aware_split(
    urls: list[str],
    labels: np.ndarray,
) -> tuple[list[str], list[str], list[str], np.ndarray, np.ndarray, np.ndarray]:
    labels = np.asarray(labels, dtype=np.int64)
    groups = np.asarray([_domain_group(url) for url in urls])
    indices = np.arange(len(urls))

    for attempt in range(100):
        seed = RANDOM_STATE + attempt
        remaining_split = GroupShuffleSplit(
            n_splits=1,
            test_size=0.30,
            random_state=seed,
        )
        train_indices, holdout_indices = next(
            remaining_split.split(indices, labels, groups=groups)
        )

        validation_split = GroupShuffleSplit(
            n_splits=1,
            test_size=0.50,
            random_state=seed + 100,
        )
        relative_validation, relative_test = next(
            validation_split.split(
                np.arange(len(holdout_indices)),
                labels[holdout_indices],
                groups=groups[holdout_indices],
            )
        )
        validation_indices = holdout_indices[relative_validation]
        test_indices = holdout_indices[relative_test]
        split_indices = (train_indices, validation_indices, test_indices)
        if all(set(labels[split].tolist()) == {0, 1} for split in split_indices):
            break
    else:
        raise ValueError(
            "Could not create train, validation, and independent test splits "
            "that each contain both classes while keeping domains separate."
        )

    split_groups = [set(groups[split].tolist()) for split in split_indices]
    if (
        split_groups[0] & split_groups[1]
        or split_groups[0] & split_groups[2]
        or split_groups[1] & split_groups[2]
    ):
        raise ValueError("Domain leakage detected between data splits.")

    train_urls = [urls[index] for index in train_indices]
    validation_urls = [urls[index] for index in validation_indices]
    test_urls = [urls[index] for index in test_indices]
    return (
        train_urls,
        validation_urls,
        test_urls,
        labels[train_indices],
        labels[validation_indices],
        labels[test_indices],
    )


def make_pipeline(model) -> Pipeline:
    return Pipeline(
        [
            (
                "features",
                FeatureUnion(
                    [
                        (
                            "char",
                            TfidfVectorizer(
                                analyzer="char",
                                ngram_range=(3, 5),
                                min_df=2,
                                max_features=CHAR_FEATURE_LIMIT,
                                sublinear_tf=True,
                            ),
                        ),
                        (
                            "structural",
                            Pipeline(
                                [
                                    ("extract", RawUrlFeatureTransformer()),
                                    ("scale", StandardScaler(with_mean=False)),
                                ]
                            ),
                        ),
                    ]
                ),
            ),
            ("classifier", model),
        ]
    )


def evaluate(model, urls: list[str], labels: np.ndarray) -> dict[str, object]:
    predictions = model.predict(urls)
    matrix = confusion_matrix(labels, predictions, labels=[0, 1])
    return {
        "accuracy": float(accuracy_score(labels, predictions)),
        "precision": float(precision_score(labels, predictions, zero_division=0)),
        "recall": float(recall_score(labels, predictions, zero_division=0)),
        "f1_score": float(f1_score(labels, predictions, zero_division=0)),
        "confusion_matrix": {
            "labels": ["legitimate", "phishing"],
            "rows_actual_columns_predicted": matrix.tolist(),
        },
    }


def train_and_compare(
    dataset_path: Path,
    output_dir: Path,
    report_dir: Path = PROJECT_ROOT / "ml" / "reports" / "candidates",
    dataset_citation: str | None = None,
    dataset_license: str | None = None,
    dataset_profile: str = "phiusiil",
) -> dict[str, object]:
    urls, labels, data_metadata = load_raw_url_dataset(
        dataset_path,
        dataset_profile,
    )
    train_urls, validation_urls, test_urls, y_train, y_validation, y_test = (
        domain_aware_split(urls, labels)
    )

    positive_count = int(np.count_nonzero(y_train == 1))
    negative_count = int(np.count_nonzero(y_train == 0))
    if positive_count == 0 or negative_count == 0:
        raise ValueError("Training split must contain both legitimate and phishing URLs.")

    models = {
        "logistic_regression": make_pipeline(
            LogisticRegression(
                class_weight="balanced",
                max_iter=2000,
                random_state=RANDOM_STATE,
            )
        ),
        "random_forest": make_pipeline(
            RandomForestClassifier(
                n_estimators=100,
                max_depth=30,
                min_samples_leaf=2,
                class_weight="balanced_subsample",
                random_state=RANDOM_STATE,
                n_jobs=TRAINING_N_JOBS,
            )
        ),
        "xgboost": make_pipeline(
            XGBClassifier(
                n_estimators=150,
                max_depth=5,
                learning_rate=0.05,
                subsample=0.9,
                colsample_bytree=0.9,
                reg_lambda=1.0,
                objective="binary:logistic",
                eval_metric="logloss",
                scale_pos_weight=negative_count / positive_count,
                random_state=RANDOM_STATE,
                n_jobs=TRAINING_N_JOBS,
                tree_method="hist",
            )
        ),
    }

    validation_results = {}
    for name, model in models.items():
        print(f"Fitting {name}...", flush=True)
        model.fit(train_urls, y_train)
        validation_results[name] = evaluate(model, validation_urls, y_validation)
        print(
            f"Completed {name}: validation F1="
            f"{validation_results[name]['f1_score']:.4f}",
            flush=True,
        )

    best_name = max(
        validation_results,
        key=lambda name: (
            validation_results[name]["f1_score"],
            validation_results[name]["precision"],
            validation_results[name]["recall"],
        ),
    )
    best_model = models[best_name]
    test_results_by_model = {
        name: evaluate(model, test_urls, y_test)
        for name, model in models.items()
    }
    test_results = test_results_by_model[best_name]

    created_at = datetime.now(timezone.utc)
    created_at_utc = created_at.isoformat()
    dataset_sha256 = _sha256(dataset_path)
    model_version = create_model_version(
        "url_phishing",
        created_at,
        dataset_sha256,
        TRAINING_PIPELINE_VERSION,
    )
    model_path = model_artifact_path("url_phishing", output_dir)

    report = {
        "created_at_utc": created_at_utc,
        "model_id": "url_phishing",
        "model_version": model_version,
        "training_pipeline_version": TRAINING_PIPELINE_VERSION,
        "dataset": str(dataset_path),
        "dataset_sha256": dataset_sha256,
        "dataset_profile": dataset_profile,
        "dataset_citation": dataset_citation
        or (
            PHIUSIIL_CITATION
            if dataset_profile == "phiusiil"
            else "Not provided."
        ),
        "dataset_license": dataset_license
        or (
            PHIUSIIL_LICENSE
            if dataset_profile == "phiusiil"
            else "Not provided; verify dataset terms."
        ),
        "data": data_metadata,
        "random_state": RANDOM_STATE,
        "split": {
            "method": (
                "registrable-domain-grouped holdout: approximately 70% train / "
                "15% validation / 15% independent test; deterministic retries "
                "ensure both classes appear in every split"
            ),
            "train_count": len(train_urls),
            "validation_count": len(validation_urls),
            "test_count": len(test_urls),
            "train_domains": len({_domain_group(url) for url in train_urls}),
            "validation_domains": len({_domain_group(url) for url in validation_urls}),
            "test_domains": len({_domain_group(url) for url in test_urls}),
            "train_class_counts": {
                "legitimate": int(np.count_nonzero(y_train == 0)),
                "phishing": int(np.count_nonzero(y_train == 1)),
            },
            "validation_class_counts": {
                "legitimate": int(np.count_nonzero(y_validation == 0)),
                "phishing": int(np.count_nonzero(y_validation == 1)),
            },
            "test_class_counts": {
                "legitimate": int(np.count_nonzero(y_test == 0)),
                "phishing": int(np.count_nonzero(y_test == 1)),
            },
        },
        "preprocessing": {
            "url_validation": "HTTP(S), no credentials, no whitespace",
            "training_columns": ["URL", "label"],
            "ignored_webpage_derived_columns": True,
            "deduplication": "exact normalized URL; conflicting duplicate labels fail",
            "character_features": (
                f"raw URL char 3-5 gram TF-IDF; "
                f"max_features={CHAR_FEATURE_LIMIT}"
            ),
            "structural_features": list(FEATURE_NAMES),
            "class_imbalance": "balanced class weights; XGBoost scale_pos_weight",
            "domain_grouping": (
                "Public Suffix List registrable domain, including private suffixes; "
                "suffix data bundled with tldextract, no network lookup"
            ),
            "temporal_split": (
                "not available: PhiUSIIL does not provide per-URL collection timestamps"
            ),
        },
        "library_versions": {
            "numpy": np.__version__,
            "scikit_learn": sklearn.__version__,
            "xgboost": xgboost.__version__,
            "tldextract": tldextract.__version__,
        },
        "training_configuration": {
            "random_state": RANDOM_STATE,
            "parallel_jobs": TRAINING_N_JOBS,
            "random_forest_n_estimators": 100,
            "random_forest_max_depth": 30,
            "xgboost_n_estimators": 150,
            "character_feature_limit": CHAR_FEATURE_LIMIT,
        },
        "validation_results": validation_results,
        "best_model": best_name,
        "independent_test_results": test_results,
        "independent_test_results_by_model": test_results_by_model,
        "model_path": str(model_path),
        "limitations": [
            "Lexical features cannot verify live page behavior or sender identity.",
            "The test is domain-disjoint but not time-separated because the dataset has no collection timestamps.",
            "The independent test is not a guarantee of future or real-world performance.",
            "No probability threshold should be interpreted as proof of malicious intent.",
        ],
    }
    output_dir.mkdir(parents=True, exist_ok=True)
    joblib.dump(
        {
            "pipeline": best_model,
            "feature_names": list(FEATURE_NAMES),
            "threshold": 0.5,
            "label_mapping": {"legitimate": 0, "phishing": 1},
            "source_label_mapping": data_metadata["source_label_mapping"],
            "model_name": best_name,
            "probability_calibrated": False,
            "dataset_sha256": dataset_sha256,
            "dataset_profile": dataset_profile,
            "model_id": "url_phishing",
            "model_version": model_version,
            "training_pipeline_version": TRAINING_PIPELINE_VERSION,
            "created_at_utc": created_at_utc,
            "dataset_citation": report["dataset_citation"],
            "dataset_license": report["dataset_license"],
            "independent_test_results": test_results,
        },
        model_path,
    )
    report["model_path"] = str(model_path)
    write_training_report(report, report_dir, "phishing_metrics.json")
    return report


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Train and compare raw-URL phishing classifiers."
    )
    parser.add_argument(
        "--dataset",
        type=Path,
        required=True,
        help="CSV containing raw URL and label columns.",
    )
    parser.add_argument(
        "--output",
        type=Path,
        default=PROJECT_ROOT / "ml" / "candidate_models" / "phiusiil",
        help="Candidate model output directory; does not overwrite the active model.",
    )
    parser.add_argument(
        "--reports",
        type=Path,
        default=PROJECT_ROOT / "ml" / "reports" / "candidates",
        help="Candidate report directory; keeps the active report unchanged.",
    )
    parser.add_argument(
        "--dataset-profile",
        choices=sorted(DATASET_PROFILES),
        default="phiusiil",
        help=(
            "Label convention to apply. PhiUSIIL is the default: "
            "0=phishing, 1=legitimate."
        ),
    )
    parser.add_argument("--dataset-citation")
    parser.add_argument("--dataset-license")
    args = parser.parse_args()
    report = train_and_compare(
        args.dataset.resolve(),
        args.output.resolve(),
        args.reports.resolve(),
        args.dataset_citation,
        args.dataset_license,
        args.dataset_profile,
    )
    print(json.dumps(report, indent=2))


if __name__ == "__main__":
    main()

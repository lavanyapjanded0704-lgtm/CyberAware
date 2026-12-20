from __future__ import annotations

import argparse
import csv
import hashlib
import json
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

import joblib
import numpy as np
import zxingcpp
from PIL import Image, ImageOps, UnidentifiedImageError
from dotenv import load_dotenv
from sklearn.ensemble import RandomForestClassifier
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import (
    accuracy_score,
    confusion_matrix,
    f1_score,
    precision_score,
    recall_score,
)
from sklearn.model_selection import GroupShuffleSplit

PROJECT_ROOT = Path(__file__).resolve().parents[1]
load_dotenv(PROJECT_ROOT / ".env")
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from backend.errors import InputValidationError
from backend.model_registry import (
    TRAINING_PIPELINE_VERSION,
    create_model_version,
    model_artifact_path,
    model_directory,
    write_training_report,
)
from backend.services.phishing import MAX_QR_IMAGE_BYTES, MAX_QR_IMAGE_PIXELS
from backend.services.qr_image_model import (
    IMAGE_SIZE,
    extract_qr_image_features,
)
from backend.services.url_features import normalize_url

RANDOM_STATE = 42
MANIFEST_COLUMNS = {"path", "label", "decoded_url"}


def _host_group(url: str) -> str:
    hostname = (urlsplit(url).hostname or "").lower().rstrip(".")
    labels = [label for label in hostname.split(".") if label]
    if len(labels) >= 2:
        return ".".join(labels[-2:])
    return hostname


def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _dataset_sha256(
    manifest_path: Path,
    paths: list[Path],
    labels: np.ndarray,
) -> str:
    manifest_root = manifest_path.resolve().parent
    digest = hashlib.sha256()
    digest.update(_sha256(manifest_path.resolve().read_bytes()).encode("ascii"))
    samples = sorted(
        zip(paths, labels.tolist()),
        key=lambda sample: str(sample[0].relative_to(manifest_root)),
    )
    for image_path, label in samples:
        relative_path = str(image_path.relative_to(manifest_root))
        digest.update(relative_path.encode("utf-8"))
        digest.update(str(label).encode("ascii"))
        digest.update(_sha256(image_path.read_bytes()).encode("ascii"))
    return digest.hexdigest()


def _load_samples(manifest_path: Path) -> tuple[list[Path], np.ndarray, np.ndarray, dict[str, Any]]:
    root = manifest_path.parent.resolve()
    samples: dict[str, tuple[Path, int, str]] = {}
    seen_hashes: dict[str, tuple[int, str]] = {}
    rejected = 0
    duplicate_images = 0
    duplicate_urls = 0

    with manifest_path.open("r", encoding="utf-8-sig", newline="") as manifest:
        reader = csv.DictReader(manifest)
        if not reader.fieldnames or not MANIFEST_COLUMNS.issubset(
            {name.strip().lower() for name in reader.fieldnames if name}
        ):
            raise ValueError(
                "Manifest must have path,label,decoded_url columns. "
                "The decoded URL is required for URL/domain leakage grouping."
            )
        columns = {
            name.strip().lower(): name
            for name in reader.fieldnames
            if name
        }
        for row in reader:
            path_text = row.get(columns["path"])
            label_text = row.get(columns["label"])
            url_text = row.get(columns["decoded_url"])
            if not all(
                isinstance(value, str) and value.strip()
                for value in (path_text, label_text, url_text)
            ):
                rejected += 1
                continue
            relative_path = Path(path_text.strip())
            image_path = (root / relative_path).resolve()
            if root not in image_path.parents:
                raise ValueError("Manifest path escapes its dataset directory.")

            label_text = label_text.strip().lower()
            if label_text in {"phishing", "malicious", "1"}:
                label = 1
            elif label_text in {"benign", "legitimate", "0"}:
                label = 0
            else:
                rejected += 1
                continue

            try:
                if image_path.stat().st_size > MAX_QR_IMAGE_BYTES:
                    rejected += 1
                    continue
                decoded_url = normalize_url(url_text.strip())
                image_data = image_path.read_bytes()
                with Image.open(image_path) as source_image:
                    if source_image.format not in {"PNG", "JPEG", "WEBP"}:
                        rejected += 1
                        continue
                    width, height = source_image.size
                    if (
                        width <= 0
                        or height <= 0
                        or width * height > MAX_QR_IMAGE_PIXELS
                    ):
                        raise ValueError("QR image dimensions exceed the safe limit.")
                    image = ImageOps.exif_transpose(source_image).convert("L")
                    pixels = np.asarray(image)
                barcode = zxingcpp.read_barcode(
                    pixels,
                    formats=zxingcpp.BarcodeFormat.QRCode,
                )
                if barcode is None:
                    rejected += 1
                    continue
                actual_url = normalize_url(barcode.text.strip())
                if actual_url != decoded_url:
                    raise ValueError(
                        f"Decoded URL does not match manifest for {relative_path}."
                    )
            except InputValidationError:
                rejected += 1
                continue
            except (OSError, UnidentifiedImageError, Image.DecompressionBombError):
                rejected += 1
                continue

            image_hash = _sha256(image_data)
            group = _host_group(actual_url)
            if image_hash in seen_hashes:
                existing_label, existing_url = seen_hashes[image_hash]
                if existing_label != label or existing_url != actual_url:
                    raise ValueError(
                        "Identical image bytes have conflicting labels or decoded URLs."
                    )
                duplicate_images += 1
                continue
            seen_hashes[image_hash] = (label, actual_url)

            if actual_url in samples:
                prior_path, prior_label, _ = samples[actual_url]
                if prior_label != label:
                    raise ValueError(
                        "One decoded URL has conflicting labels: "
                        f"{prior_path} and {relative_path}."
                    )
                duplicate_urls += 1
                continue
            samples[actual_url] = (image_path, label, group)

    if not samples:
        raise ValueError("No valid, uniquely decoded QR URL images found.")
    labels = np.asarray([sample[1] for sample in samples.values()], dtype=np.int64)
    if set(labels.tolist()) != {0, 1}:
        raise ValueError("QR image dataset must contain benign and phishing labels.")

    paths = [sample[0] for sample in samples.values()]
    groups = np.asarray([sample[2] for sample in samples.values()])
    return paths, labels, groups, {
        "samples": len(paths),
        "rejected_rows": rejected,
        "duplicate_image_files_removed": duplicate_images,
        "duplicate_decoded_urls_removed": duplicate_urls,
        "class_counts": {
            "benign": int(np.count_nonzero(labels == 0)),
            "phishing": int(np.count_nonzero(labels == 1)),
        },
        "unique_domain_groups": int(len(set(groups.tolist()))),
    }


def _grouped_split(
    labels: np.ndarray,
    groups: np.ndarray,
) -> tuple[np.ndarray, np.ndarray, np.ndarray]:
    indices = np.arange(len(labels))
    outer = GroupShuffleSplit(
        n_splits=1,
        test_size=0.20,
        random_state=RANDOM_STATE,
    )
    train_validation, test = next(outer.split(indices, labels, groups))
    inner = GroupShuffleSplit(
        n_splits=1,
        test_size=0.25,
        random_state=RANDOM_STATE,
    )
    relative_train, relative_validation = next(
        inner.split(
            train_validation,
            labels[train_validation],
            groups=groups[train_validation],
        )
    )
    train = train_validation[relative_train]
    validation = train_validation[relative_validation]

    split_groups = [
        set(groups[train]),
        set(groups[validation]),
        set(groups[test]),
    ]
    if (
        split_groups[0] & split_groups[1]
        or split_groups[0] & split_groups[2]
        or split_groups[1] & split_groups[2]
    ):
        raise RuntimeError("Domain-group leakage detected between splits.")
    for name, split in (
        ("training", train),
        ("validation", validation),
        ("independent test", test),
    ):
        if set(labels[split].tolist()) != {0, 1}:
            raise ValueError(
                f"The {name} split does not contain both classes. "
                "Provide more independent domains."
            )
    return train, validation, test


def _feature_matrix(paths: list[Path], indices: np.ndarray) -> np.ndarray:
    rows = []
    for index in indices:
        with Image.open(paths[int(index)]) as image:
            rows.append(extract_qr_image_features(image))
    return np.asarray(rows, dtype=np.float32)


def _metrics(model, features: np.ndarray, labels: np.ndarray) -> dict[str, Any]:
    predicted = model.predict(features)
    matrix = confusion_matrix(labels, predicted, labels=[0, 1])
    return {
        "accuracy": float(accuracy_score(labels, predicted)),
        "precision": float(precision_score(labels, predicted, zero_division=0)),
        "recall": float(recall_score(labels, predicted, zero_division=0)),
        "f1_score": float(f1_score(labels, predicted, zero_division=0)),
        "confusion_matrix": {
            "labels": ["benign", "phishing_qr"],
            "rows_actual_columns_predicted": matrix.tolist(),
        },
    }


def audit_dataset(
    manifest_path: Path,
    dataset_citation: str | None = None,
    dataset_license: str | None = None,
) -> dict[str, Any]:
    _, _, _, metadata = _load_samples(manifest_path)
    return {
        "audit_only": True,
        "manifest": str(manifest_path),
        "dataset_citation": dataset_citation or "Not provided; verify the dataset source.",
        "dataset_license": dataset_license or "Not provided; verify dataset terms before training.",
        "file_validation": "every image opened and its decoded URL matched manifest",
        "data": metadata,
        "training_performed": False,
    }


def train(
    manifest_path: Path,
    output_dir: Path,
    dataset_citation: str,
    dataset_license: str,
    report_dir: Path = PROJECT_ROOT / "ml" / "reports",
) -> dict[str, Any]:
    paths, labels, groups, data_metadata = _load_samples(manifest_path)
    train_idx, validation_idx, test_idx = _grouped_split(labels, groups)

    X_train = _feature_matrix(paths, train_idx)
    X_validation = _feature_matrix(paths, validation_idx)
    X_test = _feature_matrix(paths, test_idx)
    y_train = labels[train_idx]
    y_validation = labels[validation_idx]
    y_test = labels[test_idx]

    models = {
        "logistic_regression": LogisticRegression(
            class_weight="balanced",
            max_iter=2000,
            random_state=RANDOM_STATE,
        ),
        "random_forest": RandomForestClassifier(
            n_estimators=300,
            min_samples_leaf=2,
            class_weight="balanced_subsample",
            random_state=RANDOM_STATE,
            n_jobs=-1,
        ),
    }
    validation_metrics: dict[str, Any] = {}
    for model in models.values():
        model.fit(X_train, y_train)
    for name, model in models.items():
        validation_metrics[name] = _metrics(model, X_validation, y_validation)

    best_name = max(
        validation_metrics,
        key=lambda name: (
            validation_metrics[name]["f1_score"],
            validation_metrics[name]["precision"],
            validation_metrics[name]["recall"],
        ),
    )
    best_model = models[best_name]
    best_model.fit(
        np.concatenate((X_train, X_validation)),
        np.concatenate((y_train, y_validation)),
    )
    test_metrics = _metrics(best_model, X_test, y_test)

    created_at = datetime.now(timezone.utc)
    created_at_utc = created_at.isoformat()
    dataset_sha256 = _dataset_sha256(manifest_path, paths, labels)
    model_version = create_model_version(
        "qr_image",
        created_at,
        dataset_sha256,
    )
    model_path = model_artifact_path("qr_image", output_dir)

    result = {
        "created_at_utc": created_at_utc,
        "model_id": "qr_image",
        "model_version": model_version,
        "training_pipeline_version": TRAINING_PIPELINE_VERSION,
        "dataset_citation": dataset_citation,
        "dataset_license": dataset_license,
        "dataset_sha256": dataset_sha256,
        "manifest": str(manifest_path),
        "data": data_metadata,
        "preprocessing": {
            "image": "EXIF-corrected grayscale, 64x64",
            "feature_version": "qr-hog-v1",
            "feature_description": "cell-normalized 9-bin orientation histograms",
            "required_decoded_url": True,
            "deduplication": "SHA-256 image bytes and normalized decoded URL",
            "split": "domain-grouped train/validation/independent test (60/20/20)",
        },
        "random_state": RANDOM_STATE,
        "split_counts": {
            "train": int(len(train_idx)),
            "validation": int(len(validation_idx)),
            "test": int(len(test_idx)),
            "train_domains": int(len(set(groups[train_idx]))),
            "validation_domains": int(len(set(groups[validation_idx]))),
            "test_domains": int(len(set(groups[test_idx]))),
        },
        "validation_results": validation_metrics,
        "best_model": best_name,
        "independent_test_results": test_metrics,
        "probabilities_calibrated": False,
        "model_path": str(model_path),
        "limitations": [
            "Image classification can learn QR rendering or dataset-generator artifacts rather than phishing behavior.",
            "Host-grouped splits reduce same-domain leakage but do not replace temporal, campaign, or source-separated testing.",
            "Benign domains sourced from popular-domain lists may not represent the live web.",
            "The decoded URL classifier remains the primary detection path for newly generated QR codes.",
            "Predicted labels are not proof that a URL or QR code is malicious.",
        ],
    }
    output_dir.mkdir(parents=True, exist_ok=True)
    joblib.dump(
        {
            "model": best_model,
            "model_name": best_name,
            "feature_version": "qr-hog-v1",
            "image_size": IMAGE_SIZE,
            "label_mapping": {"benign": 0, "phishing_qr": 1},
            "probability_calibrated": False,
            "dataset_citation": dataset_citation,
            "dataset_license": dataset_license,
            "dataset_sha256": dataset_sha256,
            "model_id": "qr_image",
            "model_version": model_version,
            "training_pipeline_version": TRAINING_PIPELINE_VERSION,
            "created_at_utc": created_at_utc,
            "independent_test_results": test_metrics,
            "manifest_path": str(manifest_path),
        },
        model_path,
    )
    result["model_path"] = str(model_path)
    write_training_report(result, report_dir, "qr_image_metrics.json")
    return result


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Audit or train the optional QR image classifier."
    )
    parser.add_argument(
        "--manifest",
        type=Path,
        required=True,
        help="CSV with path,label,decoded_url columns.",
    )
    parser.add_argument(
        "--output",
        type=Path,
        default=model_directory(),
        help="Runtime model artifact directory.",
    )
    parser.add_argument(
        "--reports",
        type=Path,
        default=PROJECT_ROOT / "ml" / "reports",
        help="Directory for versioned and latest training reports.",
    )
    parser.add_argument(
        "--audit-only",
        action="store_true",
        help="Validate images, labels and decoded URLs without training.",
    )
    parser.add_argument(
        "--dataset-citation",
        help="Dataset citation or source identifier to record in model metadata.",
    )
    parser.add_argument(
        "--dataset-license",
        help="Verified dataset license/terms to record in model metadata.",
    )
    args = parser.parse_args()
    manifest_path = args.manifest.resolve()
    if args.audit_only:
        result = audit_dataset(
            manifest_path,
            args.dataset_citation,
            args.dataset_license,
        )
    else:
        if not args.dataset_citation or not args.dataset_license:
            parser.error(
                "training requires --dataset-citation and --dataset-license "
                "after verifying the dataset source and terms"
            )
        result = train(
            manifest_path,
            args.output.resolve(),
            args.dataset_citation,
            args.dataset_license,
        )
    print(json.dumps(result, indent=2))


if __name__ == "__main__":
    main()

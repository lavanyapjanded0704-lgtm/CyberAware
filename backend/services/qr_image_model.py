from __future__ import annotations

import pickle
from functools import lru_cache
from pathlib import Path

import joblib
import numpy as np
from PIL import Image, ImageOps, UnidentifiedImageError
from werkzeug.datastructures import FileStorage

from backend.errors import ModelUnavailableError
from backend.model_registry import active_model_path, model_artifact_path

IMAGE_SIZE = 64
MODEL_PATH = model_artifact_path("qr_image")


def extract_qr_image_features(image: Image.Image) -> np.ndarray:
    grayscale = ImageOps.fit(
        ImageOps.exif_transpose(image).convert("L"),
        (IMAGE_SIZE, IMAGE_SIZE),
        method=Image.Resampling.LANCZOS,
    )
    pixels = np.asarray(grayscale, dtype=np.float32) / 255.0
    gradient_y, gradient_x = np.gradient(pixels)
    magnitude = np.hypot(gradient_x, gradient_y)
    angle = np.mod(np.arctan2(gradient_y, gradient_x), np.pi)

    cell_size = 8
    orientation_bins = 9
    bin_width = np.pi / orientation_bins
    histograms = np.zeros(
        (IMAGE_SIZE // cell_size, IMAGE_SIZE // cell_size, orientation_bins),
        dtype=np.float32,
    )
    bin_indices = np.floor(angle / bin_width).astype(np.int32) % orientation_bins

    for cell_y in range(histograms.shape[0]):
        for cell_x in range(histograms.shape[1]):
            y_start = cell_y * cell_size
            x_start = cell_x * cell_size
            cell_bins = bin_indices[
                y_start : y_start + cell_size,
                x_start : x_start + cell_size,
            ].ravel()
            cell_magnitudes = magnitude[
                y_start : y_start + cell_size,
                x_start : x_start + cell_size,
            ].ravel()
            histograms[cell_y, cell_x] = np.bincount(
                cell_bins,
                weights=cell_magnitudes,
                minlength=orientation_bins,
            )

    cell_norms = np.linalg.norm(histograms, axis=2, keepdims=True)
    histograms /= np.maximum(cell_norms, 1e-6)
    return histograms.ravel()


@lru_cache(maxsize=1)
def _load_model(model_path: str | None = None) -> dict[str, object]:
    artifact_path = Path(model_path) if model_path else MODEL_PATH
    if not artifact_path.is_file():
        raise ModelUnavailableError("No QR image classifier is installed.")
    try:
        bundle = joblib.load(artifact_path)
    except (
        OSError,
        EOFError,
        ValueError,
        ImportError,
        pickle.UnpicklingError,
        AttributeError,
        TypeError,
    ) as error:
        raise ModelUnavailableError(
            "The QR image classifier artifact could not be loaded."
        ) from error
    if (
        not isinstance(bundle, dict)
        or bundle.get("feature_version") != "qr-hog-v1"
        or bundle.get("image_size") != IMAGE_SIZE
        or "model" not in bundle
    ):
        raise ModelUnavailableError(
            "The QR image classifier artifact has an incompatible feature schema."
        )
    return bundle


def predict_qr_image(image: FileStorage) -> dict[str, str] | None:
    artifact_path = active_model_path("qr_image", MODEL_PATH)
    if not artifact_path.is_file():
        return None
    image.stream.seek(0)
    try:
        with Image.open(image.stream) as image_file:
            features = extract_qr_image_features(image_file)
    except (UnidentifiedImageError, OSError, Image.DecompressionBombError):
        return None
    finally:
        image.stream.seek(0)

    bundle = _load_model(str(artifact_path))
    try:
        predictions = np.asarray(
            bundle["model"].predict(features.reshape(1, -1))
        )
    except (AttributeError, IndexError, TypeError, ValueError, RuntimeError) as error:
        raise ModelUnavailableError(
            "The QR image classifier could not evaluate this image."
        ) from error
    if predictions.shape != (1,) or predictions[0] not in (0, 1):
        raise ModelUnavailableError(
            "The QR image classifier returned an invalid prediction."
        )
    prediction = int(predictions[0])
    return {
        "status": "available",
        "prediction": "phishing_qr" if prediction == 1 else "benign_qr",
        "model_name": str(bundle.get("model_name", "QR image classifier")),
        "model_version": str(bundle.get("model_version", "legacy")),
        "confidence": "not_calibrated",
    }

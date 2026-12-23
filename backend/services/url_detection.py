from __future__ import annotations
import base64
import binascii


import ipaddress
import pickle
from functools import lru_cache
from pathlib import Path
from urllib.parse import urlsplit

import joblib
import numpy as np
from xgboost.core import XGBoostError

from backend.errors import ModelUnavailableError
from backend.model_registry import active_model_path, model_artifact_path
from backend.services.url_features import (
    FEATURE_NAMES,
    SHORTENED_HOSTS,
    extract_url_features,
    normalize_url,
    rule_based_reasons,
    rule_based_risk_level,
)

MAX_URL_LENGTH = 2048
MODEL_PATH = model_artifact_path("url_phishing")


@lru_cache(maxsize=1)
def _load_model_bundle(model_path: str | None = None) -> dict[str, object]:
    artifact_path = Path(model_path) if model_path else MODEL_PATH

    if not artifact_path.is_file():
        encoded_path = artifact_path.with_name(artifact_path.name + ".b64")

        if not encoded_path.is_file():
            raise ModelUnavailableError(
                "Phishing model is not available."
            )

        try:
            encoded_text = b"".join(encoded_path.read_bytes().split())
            model_bytes = base64.b64decode(encoded_text, validate=True)

            decoded_directory = Path("/tmp/cyberaware-models")
            decoded_directory.mkdir(parents=True, exist_ok=True)

            artifact_path = decoded_directory / artifact_path.name
            artifact_path.write_bytes(model_bytes)

        except (OSError, ValueError, binascii.Error) as error:
            raise ModelUnavailableError(
                "The encoded phishing model could not be decoded."
            ) from error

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
        KeyError,
    ) as error:
        raise ModelUnavailableError(
            "The phishing model artifact could not be loaded."
        ) from error

    if not isinstance(bundle, dict):
        raise ModelUnavailableError("The phishing model artifact is invalid.")

    if "pipeline" in bundle:
        model = bundle.get("pipeline")
    else:
        model = bundle.get("model")

    if (
        bundle.get("feature_names") != list(FEATURE_NAMES)
        or not callable(getattr(model, "predict_proba", None))
    ):
        raise ModelUnavailableError(
            "The phishing model artifact has an incompatible feature schema; retrain it."
        )

    try:
        threshold = float(bundle["threshold"])
    except (KeyError, TypeError, ValueError) as error:
        raise ModelUnavailableError(
            "The phishing model artifact has an invalid decision threshold."
        ) from error

    if not np.isfinite(threshold) or not 0 <= threshold <= 1:
        raise ModelUnavailableError(
            "The phishing model artifact has an invalid decision threshold."
        )

    return bundle

def detect_url(url_value: object, source: str) -> dict[str, object]:
    normalized_url = normalize_url(url_value)
    features = extract_url_features(normalized_url)
    vector = np.asarray(
        [[features[name] for name in FEATURE_NAMES]],
        dtype=np.float32,
    )
    model_bundle = _load_model_bundle(
        str(active_model_path("url_phishing", MODEL_PATH))
    )
    try:
        if "pipeline" in model_bundle:
            pipeline = model_bundle["pipeline"]
            raw_probabilities = pipeline.predict_proba([normalized_url])[0]
        else:
            model = model_bundle["model"]
            raw_probabilities = model.predict_proba(vector)[0]
        probabilities = np.asarray(raw_probabilities, dtype=np.float64)
    except (AttributeError, TypeError, ValueError, RuntimeError, XGBoostError) as error:
        raise ModelUnavailableError(
            "The phishing model could not evaluate this URL."
        ) from error
    if (
        probabilities.shape != (2,)
        or not np.isfinite(probabilities).all()
        or np.any(probabilities < 0)
        or np.any(probabilities > 1)
    ):
        raise ModelUnavailableError(
            "The phishing model returned an invalid prediction."
        )
    probability_calibrated = bool(
        model_bundle.get("probability_calibrated", False)
    )
    phishing_probability = float(probabilities[1])
    prediction = (
        "phishing"
        if phishing_probability >= float(model_bundle["threshold"])
        else "legitimate"
    )
    if phishing_probability >= 0.75:
        model_risk_level = "high"
    elif phishing_probability >= 0.45:
        model_risk_level = "medium"
    else:
        model_risk_level = "low"
    rule_risk_level = rule_based_risk_level(normalized_url)
    hostname = (urlsplit(normalized_url).hostname or "").lower().rstrip(".")
    is_local_or_private = hostname == "localhost" or hostname.endswith(".localhost")
    try:
        address = ipaddress.ip_address(hostname.strip("[]"))
        private_networks = (
            ipaddress.ip_network("10.0.0.0/8"),
            ipaddress.ip_network("172.16.0.0/12"),
            ipaddress.ip_network("192.168.0.0/16"),
            ipaddress.ip_network("127.0.0.0/8"),
            ipaddress.ip_network("::1/128"),
            ipaddress.ip_network("fc00::/7"),
        )
        is_local_or_private = (
            is_local_or_private
            or address.is_loopback
            or any(address in network for network in private_networks)
        )
    except ValueError:
        pass

    if is_local_or_private:
        risk_level = "unknown"
    else:
        risk_rank = {"low": 0, "medium": 1, "high": 2}
        risk_level = max(
            (model_risk_level, rule_risk_level),
            key=risk_rank.__getitem__,
        )

    if hostname in SHORTENED_HOSTS:
        risk_level = "unknown" if risk_level == "low" else risk_level

    confidence = None
    if probability_calibrated:
        confidence = {
            "phishing_probability": round(phishing_probability, 4),
            "label": "calibrated",
        }

    return {
        "source": source,
        "url": normalized_url,
        "prediction": prediction,
        "risk_level": risk_level,
        "model_risk_level": model_risk_level,
        "rule_risk_level": rule_risk_level,
        "phishing_probability": round(phishing_probability, 4),
        "confidence": confidence,
        "model_version": str(model_bundle.get("model_version", "legacy")),
        "reasons": rule_based_reasons(normalized_url),
        "features": features,
    }

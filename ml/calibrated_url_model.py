from __future__ import annotations

from typing import Sequence

import numpy as np

from backend.services.url_features import normalize_url


class CalibratedUrlPipeline:
    def __init__(
        self,
        base_pipeline,
        calibrator,
        threshold: float,
    ) -> None:
        self.base_pipeline = base_pipeline
        self.calibrator = calibrator
        self.threshold = float(threshold)

    def predict_proba(self, urls: Sequence[str]) -> np.ndarray:
        normalized_urls = [normalize_url(url) for url in urls]
        decision_scores = np.asarray(
            self.base_pipeline.decision_function(normalized_urls),
            dtype=np.float64,
        ).reshape(-1, 1)
        probabilities = np.asarray(
            self.calibrator.predict_proba(decision_scores),
            dtype=np.float64,
        )
        if (
            probabilities.shape != (len(normalized_urls), 2)
            or not np.isfinite(probabilities).all()
            or np.any(probabilities < 0)
            or np.any(probabilities > 1)
        ):
            raise ValueError("Calibrator returned invalid probabilities.")
        return probabilities

    def predict(self, urls: Sequence[str]) -> np.ndarray:
        phishing_probabilities = self.predict_proba(urls)[:, 1]
        return (phishing_probabilities >= self.threshold).astype(np.int64)

from __future__ import annotations

from flask import current_app, request
from flask_limiter import Limiter
from flask_limiter.util import get_remote_address

limiter = Limiter(
    key_func=get_remote_address,
    default_limits=[],
)

qr_image_rate_limit = limiter.shared_limit(
    lambda: current_app.config["RATE_LIMIT_QR_PER_MINUTE"],
    scope="qr_image_analysis",
)

qr_image_upload_rate_limit = limiter.shared_limit(
    lambda: current_app.config["RATE_LIMIT_QR_PER_MINUTE"],
    scope="qr_image_analysis",
    exempt_when=lambda: "qr-image" not in request.files,
)

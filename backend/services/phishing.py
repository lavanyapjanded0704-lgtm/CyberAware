from __future__ import annotations

import io
import re

import numpy as np
import zxingcpp
from PIL import Image, UnidentifiedImageError
from werkzeug.datastructures import FileStorage

from backend.errors import InputValidationError, ModelUnavailableError
from backend.services.qr_image_model import predict_qr_image
from backend.services import url_detection
from backend.services.url_features import normalize_url

MAX_MESSAGE_LENGTH = 3000
MAX_QR_IMAGE_BYTES = 5 * 1024 * 1024
MAX_QR_IMAGE_PIXELS = 20_000_000
MAX_URLS_PER_REQUEST = 5
_URL_IN_TEXT_RE = re.compile(r"https?://[^\s<>\"']+", re.IGNORECASE)
_TRAILING_URL_PUNCTUATION = ".,;:!?)]}"


def _extract_message_urls(message_value: object) -> list[str]:
    if message_value is None:
        return []
    if not isinstance(message_value, str):
        raise InputValidationError("message must be a string.", "message")
    if len(message_value) > MAX_MESSAGE_LENGTH:
        raise InputValidationError(
            f"message must be no longer than {MAX_MESSAGE_LENGTH} characters.",
            "message",
        )
    urls: list[str] = []
    for match in _URL_IN_TEXT_RE.findall(message_value):
        candidate = match.rstrip(_TRAILING_URL_PUNCTUATION)
        if candidate and candidate not in urls:
            urls.append(candidate)
    return urls


def decode_qr_content(image: FileStorage | None) -> str | None:
    if image is None or not image.filename:
        return None

    image_data = image.stream.read(MAX_QR_IMAGE_BYTES + 1)
    if len(image_data) > MAX_QR_IMAGE_BYTES:
        raise InputValidationError("QR image must be 5 MB or smaller.", "qr-image")
    if not image_data:
        raise InputValidationError("The uploaded QR image is empty.", "qr-image")

    try:
        with Image.open(io.BytesIO(image_data)) as image_file:
            if image_file.format not in {"PNG", "JPEG", "WEBP"}:
                raise InputValidationError(
                    "QR image must be a PNG, JPG, JPEG, or WebP image.",
                    "qr-image",
                )
            width, height = image_file.size
            if width <= 0 or height <= 0 or width * height > MAX_QR_IMAGE_PIXELS:
                raise InputValidationError(
                    "QR image dimensions are invalid or exceed the safe processing limit.",
                    "qr-image",
                )
            image_file.verify()
        with Image.open(io.BytesIO(image_data)) as image_file:
            pixels = np.asarray(image_file.convert("L"))
    except InputValidationError:
        raise
    except (UnidentifiedImageError, OSError, Image.DecompressionBombError) as error:
        raise InputValidationError("The uploaded QR image is invalid or unreadable.", "qr-image") from error

    barcode = zxingcpp.read_barcode(
        pixels,
        formats=zxingcpp.BarcodeFormat.QRCode,
    )
    if barcode is None:
        raise InputValidationError("No QR code was found in the uploaded image.", "qr-image")

    decoded_text = barcode.text.strip()
    if not decoded_text:
        raise InputValidationError("The QR code does not contain readable text.", "qr-image")
    if len(decoded_text) > 3000:
        raise InputValidationError(
            "The decoded QR text is too long to analyze safely.",
            "qr-image",
        )
    return decoded_text


def _decode_qr_destination(image: FileStorage | None) -> str | None:
    destination = decode_qr_content(image)
    if destination is None:
        return None
    try:
        return normalize_url(destination)
    except InputValidationError:
        return None


def qr_decoded_content_detection_result(
    decoded_text_value: object,
    image: FileStorage | None = None,
) -> dict[str, object]:
    if not isinstance(decoded_text_value, str):
        raise InputValidationError("decoded_text must be a string.", "decoded_text")
    decoded_text = decoded_text_value.strip()
    if not decoded_text:
        raise InputValidationError(
            "The QR code does not contain readable text.",
            "decoded_text",
        )
    if len(decoded_text) > 3000:
        raise InputValidationError(
            "The decoded QR text is too long to analyze safely.",
            "decoded_text",
        )
    try:
        destination = normalize_url(decoded_text)
    except InputValidationError:
        destination = None

    if destination is not None:
        analysis = url_detection.detect_url(destination, "qr")
        indicators = list(analysis["reasons"])
        image_model = None
        if image is not None:
            try:
                image_model = predict_qr_image(image)
            except ModelUnavailableError:
                image_model = {
                    "status": "unavailable",
                    "message": (
                        "The optional QR-image classifier is unavailable; "
                        "URL-based analysis completed."
                    ),
                }
                indicators.append(image_model["message"])
        if image_model is not None and image_model["status"] == "available":
            indicators.append(
                "The optional QR-image classifier labeled the image "
                f"{image_model['prediction']} (uncalibrated); this did not change "
                "the URL-based risk rating."
            )
        return {
            "content_type": "http_url",
            "decoded_text": destination,
            "risk_level": analysis["risk_level"],
            "prediction": analysis["prediction"],
            "model_risk_level": analysis["model_risk_level"],
            "rule_risk_level": analysis["rule_risk_level"],
            "phishing_probability": analysis["phishing_probability"],
            "confidence": analysis["confidence"],
            "qr_image_model": image_model,
            "indicators": indicators,
            "safety_recommendations": [
                "Do not open or visit this decoded URL automatically.",
                "Verify the organization and destination through a trusted bookmark or official app.",
                "Avoid entering passwords, payment details or one-time codes.",
            ],
            "disclaimer": "A QR URL is analyzed as text only and is never opened.",
        }

    lowered = decoded_text.lower()
    indicators: list[str] = []
    if lowered.startswith(("wifi:", "wificonnect")):
        content_type = "wifi_configuration"
        indicators.append("This QR code contains a Wi-Fi configuration.")
    elif lowered.startswith(("mailto:", "mailto")):
        content_type = "email_action"
        indicators.append("This QR code contains an email action.")
    elif lowered.startswith(("tel:", "sms:", "smsto:", "mms:", "mmsto:")):
        content_type = "phone_or_sms_action"
        indicators.append("This QR code contains a phone or SMS action.")
    elif lowered.startswith(("vcard:", "begin:vcard", "begin:mecard")):
        content_type = "contact_card"
        indicators.append("This QR code contains contact information.")
    elif lowered.startswith(("geo:", "google.streetview:", "maps:")):
        content_type = "location"
        indicators.append("This QR code contains a location or map action.")
    else:
        content_type = "plain_text"

    suspicious_keywords = (
        "password",
        "otp",
        "bank",
        "payment",
        "crypto",
        "wallet",
        "urgent",
        "verify",
        "arrest",
        "login",
    )
    matched_keywords = [word for word in suspicious_keywords if word in lowered]
    if matched_keywords:
        indicators.append(
            "The text contains sensitive or urgency-related wording: "
            + ", ".join(matched_keywords[:5])
            + "."
        )
        risk_level = "medium"
    else:
        risk_level = "low" if content_type in {"plain_text", "contact_card", "wifi_configuration"} else "unknown"

    return {
        "content_type": content_type,
        "decoded_text": decoded_text,
        "risk_level": risk_level,
        "prediction": "not_applicable",
        "model_risk_level": "not_assessed",
        "rule_risk_level": risk_level,
        "phishing_probability": None,
        "confidence": None,
        "indicators": indicators or ["No obvious malicious indicators were found in the decoded text."],
        "safety_recommendations": [
            "Review the decoded text before performing any action.",
            "Do not share passwords, OTPs or payment information.",
            "Connect to a Wi-Fi network or open a contact/location action only after verification.",
        ],
        "disclaimer": "Plain text and non-URL QR content is not evidence of malicious activity.",
    }


def qr_content_detection_result(image: FileStorage) -> dict[str, object]:
    decoded_text = decode_qr_content(image)
    if decoded_text is None:
        raise InputValidationError(
            "The QR code does not contain readable text.",
            "qr-image",
        )
    return qr_decoded_content_detection_result(decoded_text, image)


def phishing_detection_result(
    url_value: object,
    message_value: object,
    qr_image: FileStorage | None = None,
) -> dict[str, object]:
    urls_to_analyze: list[tuple[str, str]] = []
    direct_url = ""
    if url_value is not None:
        if not isinstance(url_value, str):
            raise InputValidationError("url must be a string.", "url")
        direct_url = url_value.strip()
    if len(direct_url) > url_detection.MAX_URL_LENGTH:
        raise InputValidationError(
            f"url must be no longer than {url_detection.MAX_URL_LENGTH} characters.",
            "url",
        )
    if direct_url:
        urls_to_analyze.append((normalize_url(direct_url), "url"))

    for extracted_url in _extract_message_urls(message_value):
        urls_to_analyze.append((normalize_url(extracted_url), "message"))

    qr_destination = _decode_qr_destination(qr_image)
    if qr_destination:
        urls_to_analyze.append((qr_destination, "qr"))

    unique_urls: list[tuple[str, str]] = []
    seen_urls: set[str] = set()
    for candidate, source in urls_to_analyze:
        if candidate not in seen_urls:
            unique_urls.append((candidate, source))
            seen_urls.add(candidate)
    if not unique_urls:
        if message_value and isinstance(message_value, str) and message_value.strip():
            raise InputValidationError(
                "No web URL was found in the message. This module analyzes URLs, not message text.",
                "message",
                "url_not_found",
            )
        raise InputValidationError(
            "Provide a URL, a message containing a web URL, or a QR code containing a web URL.",
            "input",
            "missing_input",
        )
    if len(unique_urls) > MAX_URLS_PER_REQUEST:
        raise InputValidationError(
            f"Analyze no more than {MAX_URLS_PER_REQUEST} unique URLs per request.",
            "input",
            "too_many_urls",
        )

    analyses = [
        url_detection.detect_url(candidate, source)
        for candidate, source in unique_urls
    ]
    highest_risk = max(
        analyses,
        key=lambda analysis: {
            "unknown": -1,
            "low": 0,
            "medium": 1,
            "high": 2,
        }[analysis["risk_level"]],
    )
    if all(analysis["risk_level"] == "unknown" for analysis in analyses):
        overall_risk_level = "unknown"
    else:
        assessed_analyses = [
            analysis
            for analysis in analyses
            if analysis["risk_level"] != "unknown"
        ]
        highest_risk = max(
            assessed_analyses,
            key=lambda analysis: {
                "low": 0,
                "medium": 1,
                "high": 2,
            }[analysis["risk_level"]],
        )
        overall_risk_level = highest_risk["risk_level"]
    highest_model_score = max(
        analyses,
        key=lambda analysis: analysis["phishing_probability"],
    )
    highest_rule_risk = max(
        analyses,
        key=lambda analysis: {"low": 0, "medium": 1, "high": 2}[analysis["rule_risk_level"]],
    )
    rule_checks_elevated_risk = (
        {"low": 0, "medium": 1, "high": 2}[highest_rule_risk["rule_risk_level"]]
        > {"low": 0, "medium": 1, "high": 2}[highest_model_score["model_risk_level"]]
    )
    safety_recommendations = [
        "Do not open or visit the URL; analyse the address from this page only.",
        "Verify the destination through the organization's official app or website.",
    ]
    if overall_risk_level == "high":
        safety_recommendations.append(
            "Treat this URL as suspicious and avoid entering credentials or payment details."
        )
    elif overall_risk_level == "medium":
        safety_recommendations.append(
            "Pause and independently verify the sender and destination before proceeding."
        )
    elif overall_risk_level == "unknown":
        safety_recommendations.append(
            "The destination cannot be assessed safely from this URL; do not expand or follow it without independent verification."
        )
    else:
        safety_recommendations.append(
            "A low-risk result is not a guarantee of safety."
        )
    return {
        "prediction": highest_model_score["prediction"],
        "risk_level": overall_risk_level,
        "model_risk_level": highest_model_score["model_risk_level"],
        "risk_basis": "rules_elevated_model_risk" if rule_checks_elevated_risk else "model_score",
        "phishing_probability": highest_model_score["phishing_probability"],
        "confidence": highest_model_score["confidence"],
        "safety_recommendations": safety_recommendations,
        "title": (
            "Risk could not be assessed"
            if overall_risk_level == "unknown"
            else f"Model prediction: {highest_model_score['prediction'].title()}"
        ),
        "summary": (
            f"The URL-only machine-learning model assessed {len(analyses)} URL(s). "
            "The displayed risk uses the higher of model and rule-based risk. "
            "Predictions may be wrong and cannot guarantee detection of new threats."
        ),
        "reasons": highest_rule_risk["reasons"],
        "analyses": analyses,
        "qr_destination_url": qr_destination,
        "disclaimer": (
            "URLs are analyzed as text only and are never opened. "
            "This model may be inaccurate and cannot guarantee detection of phishing."
        ),
    }

from __future__ import annotations

import ipaddress
import re
from urllib.parse import unquote, urlsplit
import numpy as np
from sklearn.base import BaseEstimator, TransformerMixin

from backend.errors import InputValidationError

FEATURE_NAMES = (
    "url_length",
    "hostname_length",
    "path_length",
    "query_length",
    "dot_count",
    "subdomain_count",
    "hyphen_count",
    "at_count",
    "question_mark_count",
    "ampersand_count",
    "percent_count",
    "digit_count",
    "has_ip_address",
    "uses_https",
    "has_punycode",
    "has_suspicious_token",
    "has_encoded_character",
    "uses_nonstandard_port",
    "has_fragment",
    "host_has_hyphen",
)


class RawUrlFeatureTransformer(BaseEstimator, TransformerMixin):
    """Sklearn-compatible structural URL features for raw-URL pipelines."""

    def fit(self, urls: list[str], _labels=None):
        return self

    def transform(self, urls: list[str]) -> np.ndarray:
        rows = []
        for url in urls:
            try:
                rows.append([extract_url_features(url)[name] for name in FEATURE_NAMES])
            except InputValidationError:
                rows.append([0 for _ in FEATURE_NAMES])
        return np.asarray(rows, dtype=np.float32)

SUSPICIOUS_TOKENS = (
    "account",
    "auth",
    "billing",
    "confirm",
    "credential",
    "crypto",
    "identity",
    "login",
    "password",
    "paypal",
    "recover",
    "refund",
    "secure",
    "signin",
    "suspended",
    "update",
    "validate",
    "verification",
    "verify",
    "wallet",
)

SHORTENED_HOSTS = {
    "bit.ly",
    "tinyurl.com",
    "t.co",
    "goo.gl",
    "ow.ly",
    "is.gd",
    "buff.ly",
    "cutt.ly",
    "rebrand.ly",
}

_IPV4_URL_RE = re.compile(r"^(?:https?://)?(?:\d{1,3}\.){3}\d{1,3}(?::\d+)?(?:/|$)", re.IGNORECASE)


def normalize_url(value: object) -> str:
    if not isinstance(value, str):
        raise InputValidationError("url must be a string.", "url")
    normalized = value.strip()
    if not normalized:
        raise InputValidationError("Provide a URL to analyze.", "url", "missing_input")
    if len(normalized) > 2048:
        raise InputValidationError("URL must be no longer than 2048 characters.", "url")
    if any(character.isspace() for character in normalized):
        raise InputValidationError("URL must not contain whitespace.", "url")

    try:
        parsed = urlsplit(normalized)
        hostname = parsed.hostname
        parsed.port
    except ValueError as error:
        raise InputValidationError("Enter a valid URL.", "url") from error

    if (
        parsed.scheme.lower() not in {"http", "https"}
        or not hostname
        or parsed.username is not None
        or parsed.password is not None
    ):
        raise InputValidationError(
            "Enter a full http:// or https:// URL without embedded credentials.",
            "url",
        )

    return normalized


def extract_url_features(value: str) -> dict[str, int]:
    url = normalize_url(value)
    parsed = urlsplit(url)
    hostname = (parsed.hostname or "").lower().rstrip(".")

    try:
        ipaddress.ip_address(hostname.strip("[]"))
        has_ip_address = 1
    except ValueError:
        has_ip_address = 1 if _IPV4_URL_RE.match(url) else 0

    decoded_url = unquote(url).lower()
    host_parts = [part for part in hostname.split(".") if part]
    query = parsed.query
    return {
        "url_length": len(url),
        "hostname_length": len(hostname),
        "path_length": len(parsed.path),
        "query_length": len(query),
        "dot_count": url.count("."),
        "subdomain_count": max(0, len(host_parts) - 2),
        "hyphen_count": url.count("-"),
        "at_count": url.count("@"),
        "question_mark_count": url.count("?"),
        "ampersand_count": url.count("&"),
        "percent_count": url.count("%"),
        "digit_count": sum(character.isdigit() for character in url),
        "has_ip_address": has_ip_address,
        "uses_https": int(parsed.scheme.lower() == "https"),
        "has_punycode": int("xn--" in hostname),
        "has_suspicious_token": int(
            any(token in decoded_url for token in SUSPICIOUS_TOKENS)
        ),
        "has_encoded_character": int("%" in url),
        "uses_nonstandard_port": int(
            parsed.port is not None
            and parsed.port
            not in ({443} if parsed.scheme.lower() == "https" else {80})
        ),
        "has_fragment": int(bool(parsed.fragment)),
        "host_has_hyphen": int("-" in hostname),
    }


def rule_based_reasons(url: str) -> list[str]:
    features = extract_url_features(url)
    parsed = urlsplit(url)
    hostname = (parsed.hostname or "").lower()
    decoded = unquote(url).lower()
    reasons: list[str] = []

    if features["has_ip_address"]:
        reasons.append("The URL uses an IP address instead of a domain name.")
    if not features["uses_https"]:
        reasons.append("The URL does not use HTTPS.")
    if features["has_punycode"]:
        reasons.append("The domain contains punycode, which can disguise character lookalikes.")
    if hostname in SHORTENED_HOSTS:
        reasons.append(
            "The URL uses a shortening service, so the final destination is not visible."
        )
    if features["uses_nonstandard_port"]:
        reasons.append("The URL uses a non-standard web port.")
    if features["at_count"]:
        reasons.append("The URL contains an @ character, which can obscure the actual host.")
    if features["subdomain_count"] >= 4:
        reasons.append("The hostname has an unusually large number of subdomains.")
    if features["url_length"] >= 100:
        reasons.append("The URL is unusually long.")
    matching_tokens = [token for token in SUSPICIOUS_TOKENS if token in decoded]
    if matching_tokens:
        reasons.append(
            "The URL contains wording often used in credential or payment lures: "
            + ", ".join(matching_tokens[:5])
            + "."
        )
    if hostname.count("-") >= 3:
        reasons.append("The hostname contains several hyphens.")
    if features["percent_count"] >= 3:
        reasons.append("The URL contains repeated percent-encoded characters.")
    if not reasons:
        reasons.append("The rule checks did not find these common suspicious URL patterns.")
    return reasons


def rule_based_risk_level(url: str) -> str:
    features = extract_url_features(url)
    parsed = urlsplit(url)
    hostname = (parsed.hostname or "").lower()
    score = 0
    score += 2 * features["has_ip_address"]
    score += 2 * features["has_punycode"]
    score += 2 * int(features["at_count"] > 0)
    score += features["uses_nonstandard_port"]
    score += int(not features["uses_https"])
    score += features["has_suspicious_token"]
    score += int(hostname.count("-") >= 3)
    score += int(features["subdomain_count"] >= 4)
    score += int(features["url_length"] >= 100)
    score += int(features["percent_count"] >= 3)
    score += int(hostname in SHORTENED_HOSTS)
    if score >= 4:
        return "high"
    if score >= 2:
        return "medium"
    return "low"

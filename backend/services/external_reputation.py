from __future__ import annotations

import base64
import ipaddress
import json
import os
from typing import Any
from urllib.error import HTTPError, URLError
from urllib.parse import urlencode, urlsplit
from urllib.request import Request, urlopen

REQUEST_TIMEOUT_SECONDS = 6
MAX_RESPONSE_BYTES = 1_000_000
SAFE_BROWSING_ADVISORY_URL = "https://developers.google.com/safe-browsing/v4/advisory"
_PRIVATE_HOST_SUFFIXES = (
    ".localhost",
    ".local",
    ".internal",
    ".test",
    ".invalid",
    ".example",
    ".onion",
)


def _result(
    source: str,
    status: str,
    summary: str,
    **details: object,
) -> dict[str, object]:
    return {
        "source": source,
        "status": status,
        "summary": summary,
        **details,
    }


def _rate_limit_delay(error: HTTPError) -> int | None:
    if error.headers is None:
        return None
    raw_delay = error.headers.get("Retry-After")
    if not raw_delay or not raw_delay.isdigit():
        return None
    return min(int(raw_delay), 3600)


def _request_json(
    request: Request,
) -> tuple[dict[str, Any] | None, dict[str, object] | None]:
    try:
        with urlopen(request, timeout=REQUEST_TIMEOUT_SECONDS) as response:
            if response.status < 200 or response.status >= 300:
                status = (
                    "rate_limited"
                    if response.status == 429
                    else "unavailable"
                )
                return None, {
                    "status": status,
                    "summary": f"Provider returned HTTP {response.status}.",
                }
            raw_body = response.read(MAX_RESPONSE_BYTES + 1)
    except HTTPError as error:
        if error.code == 429:
            details: dict[str, object] = {
                "status": "rate_limited",
                "summary": "Provider rate limit reached; try again later.",
                "http_status": error.code,
            }
            retry_after = _rate_limit_delay(error)
            if retry_after is not None:
                details["retry_after_seconds"] = retry_after
            return None, details
        if error.code in {401, 403}:
            return None, {
                "status": "unauthorized",
                "summary": "Provider rejected the configured API key or account quota.",
                "http_status": error.code,
            }
        if error.code >= 500:
            return None, {
                "status": "unavailable",
                "summary": "Provider is temporarily unavailable.",
                "http_status": error.code,
            }
        return None, {
            "status": "error",
            "summary": f"Provider returned HTTP {error.code}.",
            "http_status": error.code,
        }
    except (URLError, TimeoutError, OSError):
        return None, {
            "status": "unavailable",
            "summary": "Provider could not be reached before the request timed out.",
        }

    if len(raw_body) > MAX_RESPONSE_BYTES:
        return None, {
            "status": "invalid_response",
            "summary": "Provider response exceeded the size limit.",
        }
    try:
        payload = json.loads(raw_body)
    except (json.JSONDecodeError, UnicodeDecodeError):
        return None, {
            "status": "invalid_response",
            "summary": "Provider returned invalid JSON.",
        }
    if not isinstance(payload, dict):
        return None, {
            "status": "invalid_response",
            "summary": "Provider returned an unexpected response shape.",
        }
    return payload, None


def _origin_for_external_lookup(url: str) -> tuple[str, str] | None:
    try:
        parsed = urlsplit(url)
        hostname = parsed.hostname
        port = parsed.port
    except ValueError:
        return None
    if parsed.scheme not in {"http", "https"} or not hostname:
        return None

    try:
        address = ipaddress.ip_address(hostname)
    except ValueError:
        try:
            hostname = hostname.encode("idna").decode("ascii").lower().rstrip(".")
        except UnicodeError:
            return None
        if (
            "." not in hostname
            or hostname == "localhost"
            or hostname.endswith(_PRIVATE_HOST_SUFFIXES)
        ):
            return None
    else:
        if not address.is_global:
            return None
        hostname = f"[{hostname}]" if address.version == 6 else hostname

    netloc = hostname
    if port is not None and port != (443 if parsed.scheme == "https" else 80):
        netloc = f"{netloc}:{port}"
    return f"{parsed.scheme}://{netloc}/", hostname.strip("[]")


def _not_configured(source: str) -> dict[str, object]:
    return _result(
        source,
        "not_configured",
        "API key is not configured on the Flask server.",
    )


def _google_safe_browsing(origin: str, api_key: str) -> dict[str, object]:
    endpoint = "https://safebrowsing.googleapis.com/v4/threatMatches:find"
    endpoint = f"{endpoint}?{urlencode({'key': api_key})}"
    body = {
        "client": {"clientId": "cyberaware", "clientVersion": "1.0"},
        "threatInfo": {
            "threatTypes": [
                "MALWARE",
                "SOCIAL_ENGINEERING",
                "UNWANTED_SOFTWARE",
                "POTENTIALLY_HARMFUL_APPLICATION",
            ],
            "platformTypes": ["ANY_PLATFORM"],
            "threatEntryTypes": ["URL"],
            "threatEntries": [{"url": origin}],
        },
    }
    request = Request(
        endpoint,
        data=json.dumps(body).encode("utf-8"),
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    payload, error = _request_json(request)
    if error is not None:
        return _result("Google Safe Browsing", str(error["status"]), str(error["summary"]), **{
            key: value
            for key, value in error.items()
            if key not in {"status", "summary"}
        })
    matches_value = payload.get("matches", [])
    if not isinstance(matches_value, list):
        return _result(
            "Google Safe Browsing",
            "invalid_response",
            "Provider returned an unexpected matches field.",
        )
    matches = [
        match
        for match in matches_value
        if isinstance(match, dict) and isinstance(match.get("threatType"), str)
    ]
    threat_types = sorted(
        {
            str(match["threatType"])
            for match in matches
            if isinstance(match, dict) and isinstance(match.get("threatType"), str)
        }
    )
    if matches:
        return _result(
            "Google Safe Browsing",
            "flagged",
            "Google returned a potential threat-list match for the checked origin.",
            threat_types=threat_types,
            attribution="Advisory provided by Google,",
            advisory_url=SAFE_BROWSING_ADVISORY_URL,
        )
    return _result(
        "Google Safe Browsing",
        "no_match",
        "No matching threat-list entry was returned for the checked origin.",
        threat_types=[],
    )


def _virus_total(origin: str, api_key: str) -> dict[str, object]:
    url_id = base64.urlsafe_b64encode(origin.encode("utf-8")).decode("ascii").rstrip("=")
    request = Request(
        f"https://www.virustotal.com/api/v3/urls/{url_id}",
        headers={"x-apikey": api_key},
        method="GET",
    )
    payload, error = _request_json(request)
    if error is not None:
        if error.get("http_status") == 404:
            return _result(
                "VirusTotal",
                "no_report",
                "VirusTotal has no existing report for the checked origin.",
            )
        return _result(
            "VirusTotal",
            str(error["status"]),
            str(error["summary"]),
            **{
                key: value
                for key, value in error.items()
                if key not in {"status", "summary"}
            },
        )
    data = payload.get("data")
    attributes = data.get("attributes") if isinstance(data, dict) else None
    stats = attributes.get("last_analysis_stats") if isinstance(attributes, dict) else None
    if not isinstance(stats, dict):
        return _result(
            "VirusTotal",
            "no_report",
            "VirusTotal has no completed analysis for the checked origin.",
        )
    try:
        malicious = int(stats.get("malicious", 0))
        suspicious = int(stats.get("suspicious", 0))
        harmless = int(stats.get("harmless", 0))
    except (TypeError, ValueError):
        return _result(
            "VirusTotal",
            "invalid_response",
            "VirusTotal returned invalid analysis statistics.",
        )
    if malicious > 0:
        status = "flagged"
        summary = f"{malicious} engine(s) reported a malicious verdict."
    elif suspicious > 0:
        status = "suspicious"
        summary = f"{suspicious} engine(s) reported a suspicious verdict."
    else:
        status = "no_detections"
        summary = "No malicious or suspicious detections were reported in the available analysis."
    return _result(
        "VirusTotal",
        status,
        summary,
        counts={
            "malicious": malicious,
            "suspicious": suspicious,
            "harmless": harmless,
        },
    )


def _urlscan_search(hostname: str, api_key: str) -> dict[str, object]:
    query = urlencode({"q": f"page.domain:{hostname}", "size": "5"})
    request = Request(
        f"https://urlscan.io/api/v1/search/?{query}",
        headers={"API-Key": api_key},
        method="GET",
    )
    payload, error = _request_json(request)
    if error is not None:
        return _result(
            "URLScan.io",
            str(error["status"]),
            str(error["summary"]),
            **{
                key: value
                for key, value in error.items()
                if key not in {"status", "summary"}
            },
        )
    results = payload.get("results", [])
    if not isinstance(results, list):
        return _result(
            "URLScan.io",
            "invalid_response",
            "Provider returned an unexpected results field.",
        )
    matches: list[dict[str, object]] = []
    for item in results:
        if not isinstance(item, dict):
            continue
        verdicts = item.get("verdicts")
        if not isinstance(verdicts, dict):
            continue
        urlscan_verdict = verdicts.get("urlscan")
        malicious = verdicts.get("malicious") is True
        if isinstance(urlscan_verdict, dict):
            malicious = malicious or urlscan_verdict.get("malicious") is True
        if malicious:
            matches.append(item)
    if matches:
        return _result(
            "URLScan.io",
            "flagged",
            f"{len(matches)} existing scan(s) for this hostname have a malicious verdict.",
            malicious_scan_count=len(matches),
            matching_scan_count=len(results),
        )
    if results:
        return _result(
            "URLScan.io",
            "results_found",
            f"{len(results)} existing scan(s) were found; none returned a malicious verdict.",
            malicious_scan_count=0,
            matching_scan_count=len(results),
        )
    return _result(
        "URLScan.io",
        "no_results",
        "No existing scan results were found for this hostname.",
        malicious_scan_count=0,
        matching_scan_count=0,
    )


def _provider_statuses(status: str, summary: str) -> list[dict[str, object]]:
    return [
        _result(source, status, summary)
        for source in ("Google Safe Browsing", "VirusTotal", "URLScan.io")
    ]


def check_external_reputation(
    direct_url: str | None,
    requested: bool,
) -> dict[str, object]:
    if not requested:
        return {
            "requested": False,
            "scope": None,
            "privacy_notice": (
                "External checks were not requested. No URL or message was sent to external providers."
            ),
            "providers": _provider_statuses(
                "not_requested",
                "External lookup was not enabled for this request.",
            ),
            "risk_level": "unknown",
        }
    if not direct_url:
        return {
            "requested": True,
            "scope": None,
            "privacy_notice": (
                "External checks use only a directly entered website URL; message text, embedded links, and QR destinations are not sent."
            ),
            "providers": _provider_statuses(
                "not_eligible",
                "Enter a URL in the Website URL field to use external checks.",
            ),
            "risk_level": "unknown",
        }

    origin_info = _origin_for_external_lookup(direct_url)
    if origin_info is None:
        return {
            "requested": True,
            "scope": None,
            "privacy_notice": (
                "External checks were skipped because the URL does not identify a public hostname."
            ),
            "providers": _provider_statuses(
                "skipped_non_public_host",
                "Only public hostnames are eligible for external reputation lookups.",
            ),
            "risk_level": "unknown",
        }
    origin, hostname = origin_info
    providers = []

    google_key = os.environ.get("GOOGLE_SAFE_BROWSING_API_KEY", "").strip()
    providers.append(
        _google_safe_browsing(origin, google_key)
        if google_key
        else _not_configured("Google Safe Browsing")
    )

    virus_total_key = os.environ.get("VIRUSTOTAL_API_KEY", "").strip()
    providers.append(
        _virus_total(origin, virus_total_key)
        if virus_total_key
        else _not_configured("VirusTotal")
    )

    urlscan_key = os.environ.get("URLSCAN_API_KEY", "").strip()
    providers.append(
        _urlscan_search(hostname, urlscan_key)
        if urlscan_key
        else _not_configured("URLScan.io")
    )

    statuses = {str(provider["status"]) for provider in providers}
    if "flagged" in statuses:
        external_risk = "high"
    elif "suspicious" in statuses:
        external_risk = "medium"
    elif statuses and statuses.issubset(
        {"no_match", "no_detections"}
    ):
        external_risk = "low"
    else:
        external_risk = "unknown"
    return {
        "requested": True,
        "scope": "public_origin_only",
        "privacy_notice": (
            "Only the public origin (scheme, hostname, and non-default port) was checked. "
            "URL paths, query parameters, fragments, message text, embedded links, and QR destinations were not sent. "
            "VirusTotal documents that API-queried indicators may be added to its dataset."
        ),
        "providers": providers,
        "risk_level": external_risk,
    }


def combine_reputation_with_local_result(
    local_result: dict[str, object],
    external_result: dict[str, object],
) -> dict[str, object]:
    local_risk = str(local_result["risk_level"])
    external_risk = str(external_result["risk_level"])
    risk_rank = {"low": 0, "medium": 1, "high": 2, "unknown": -1}
    combined_risk = (
        external_risk
        if risk_rank.get(external_risk, -1) > risk_rank[local_risk]
        else local_risk
    )
    local_result["local_risk_level"] = local_risk
    local_result["risk_level"] = combined_risk
    local_result["external_reputation"] = external_result
    if risk_rank[combined_risk] > risk_rank[local_risk]:
        local_result["risk_basis"] = "external_reputation_elevated_local_risk"
        local_result["title"] = "Potential external reputation risk reported"
    return local_result

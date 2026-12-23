from __future__ import annotations

import base64
import binascii
import re
import pickle
from functools import lru_cache
from pathlib import Path

import joblib
import numpy as np
from xgboost.core import XGBoostError

from backend.errors import InputValidationError, ModelUnavailableError
from backend.model_registry import active_model_path, model_artifact_path
from backend.services.text_preprocessing import preprocess_text

MIN_MESSAGE_LENGTH = 10
MAX_MESSAGE_LENGTH = 5000
MODEL_PATH = model_artifact_path("digital_arrest_text")
RISK_RANK = {"low": 0, "medium": 1, "high": 2}

_OFFICIAL_TERMS = (
    r"police",
    r"cbi",
    r"enforcement directorate",
    r"\bed\b",
    r"cyber cell",
    r"crime branch",
    r"court",
    r"customs",
    r"investigation bureau",
)

_RULES: tuple[tuple[str, str, int, re.Pattern[str]], ...] = (
    (
        "official_impersonation",
        "The message presents itself as coming from police or another authority.",
        2,
        re.compile(
            r"\b(?:this is|i am|we are|calling from|speaking from|from the|"
            r"representing|your call is from)\b.{0,70}\b(?:"
            + "|".join(_OFFICIAL_TERMS)
            + r")\b|\b(?:"
            + "|".join(_OFFICIAL_TERMS)
            + r")\b.{0,55}\b(?:officer|calling|called|case|arrest|investigation|"
            r"warrant|summons)\b",
            re.IGNORECASE,
        ),
    ),
    (
        "arrest_or_legal_threat",
        "The message includes arrest, detention, warrant, or prosecution language.",
        2,
        re.compile(
            r"\b(?:arrest warrant|warrant for your arrest|"
            r"(?:you will|you are going to|will|can) be arrested|"
            r"arrest you|threaten(?:s|ed|ing)? .{0,25}arrest|"
            r"face .{0,20}arrest|avoid arrest|detain you|detained unless|"
            r"taken into custody|face prosecution|sent to jail|go to jail|"
            r"legal action against you|arrested .{0,35}(?:unless|or else|if you))\b",
            re.IGNORECASE,
        ),
    ),
    (
        "urgent_payment_demand",
        "A money/payment request is paired with urgency or a threatened consequence.",
        2,
        re.compile(
            r"\b(?:pay|payment|transfer|send money|deposit|fine|bail|fee|"
            r"gift cards?|upi|bank details|funds)\b.{0,100}\b(?:"
            r"immediately|urgent|right now|now|today|within \w+|or else|"
            r"before you are|avoid arrest|avoid custody|otherwise)\b|"
            r"\b(?:immediately|urgent|right now|now|today|within \w+|or else|"
            r"avoid arrest|avoid custody)\b.{0,100}\b(?:pay|payment|transfer|"
            r"send money|deposit|fine|bail|fee|gift cards?|upi|funds)\b",
            re.IGNORECASE,
        ),
    ),
    (
        "legal_case_claim",
        "The message claims a case, FIR, warrant, or investigation is filed against the recipient.",
        1,
        re.compile(
            r"\b(?:fir|criminal case|case number|case no|case has been filed|"
            r"case is registered|case registered|investigation against you|"
            r"charges filed against you|court summons|legal notice)\b",
            re.IGNORECASE,
        ),
    ),
    (
        "secrecy_or_isolation",
        "The message discourages contacting family, ending the call, or discussing the claim.",
        2,
        re.compile(
            r"\b(?:do not|not) (?:to )?(?:tell|inform|contact|call|discuss|speak to) "
            r"(?:anyone|(?:your|my|the) family|your bank|anybody)|"
            r"\bkeep (?:this|the case|the matter) confidential\b|"
            r"\bstay on (?:the )?call\b|\bdo not hang up\b|\bdo not disconnect\b|"
            r"\bsecret investigation\b|\bkeep this secret\b",
            re.IGNORECASE,
        ),
    ),
    (
        "credential_or_code_request",
        "The message asks for a password, OTP, one-time code, or bank credentials.",
        2,
        re.compile(
            r"\b(?:share|send|tell|provide|read out|give me)\b.{0,45}\b"
            r"(?:otp|one time (?:password|code)|password|bank details|"
            r"account credentials|pin)\b|\b(?:otp|one time (?:password|code)|"
            r"password|bank details|account credentials|pin)\b.{0,45}\b"
            r"(?:share|send|tell|provide|read out|give me)\b",
            re.IGNORECASE,
        ),
    ),
    (
        "remote_access_request",
        "The message asks the recipient to install software, share a screen, or grant remote access.",
        2,
        re.compile(
            r"\b(?:install|download)\b.{0,50}\b(?:app|application|software|"
            r"remote access|screen share)\b|\b(?:share your screen|"
            r"screen sharing|remote access software|install anydesk|"
            r"install teamviewer)\b",
            re.IGNORECASE,
        ),
    ),
)

SAFETY_RECOMMENDATIONS = [
    "Do not transfer money or share OTPs, passwords, PINs, or banking details in response to an unexpected contact.",
    "End the call or chat if pressured; do not install apps or share your screen at a caller's request.",
    "Verify claims independently using contact details from an official website or document you locate yourself.",
    "Discuss the message with someone you trust and preserve the original message and call details.",
    "If money or account access was shared, contact your bank and local cybercrime reporting service promptly.",
]


@lru_cache(maxsize=1)
def _load_model_bundle(model_path: str | None = None) -> dict[str, object]:
    artifact_path = Path(model_path) if model_path else MODEL_PATH

    if not artifact_path.is_file():
        encoded_path = artifact_path.with_name(artifact_path.name + ".b64")
        if not encoded_path.is_file():
            raise ModelUnavailableError(
                "Digital-arrest text model is not available."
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
                "The encoded digital-arrest model could not be decoded."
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
            "The digital-arrest text model artifact could not be loaded."
        ) from error

    if (
        not isinstance(bundle, dict)
        or "vectorizer" not in bundle
        or "model" not in bundle
        or bundle.get("preprocessing_version") != 1
    ):
        raise ModelUnavailableError(
            "The digital-arrest model artifact is incompatible; retrain it."
        )

    return bundle
  

def _split_rule_clauses(message: str) -> list[str]:
    """Split text at sentence, conjunction and label boundaries."""
    parts = re.split(
        r"(?:[.!?;]+|\b(?:and|but|however|whereas)\b|\:\s*)",
        message,
        flags=re.IGNORECASE,
    )
    return [
        part.strip()
        for part in parts
        if part and part.strip()
    ]


def _is_education_or_negated_clause(clause: str) -> bool:
    lowered = clause.lower()
    education_markers = (
        "cybersecurity awareness",
        "cyber awareness",
        "scammers may",
        "fraudsters may",
        "learn how",
        "awareness article",
        "safety guidance",
        "guidance says",
        "website says",
        "police website",
        "bank guidance",
        "no bank",
        "no police",
    )
    negation_markers = (
        "never ",
        "must not ",
        "should not ",
        "never pay",
        "never share",
    )
    return (
        any(marker in lowered for marker in education_markers)
        or any(marker in lowered for marker in negation_markers)
    )


def _clause_has_direct_context(category: str, clause: str) -> bool:
    lowered = clause.lower()
    education_or_negation = _is_education_or_negated_clause(clause)

    if category == "official_impersonation":
        if education_or_negation:
            return False
        direct_claim = re.search(
            r"\b(?:this is|i am|we are|calling from|speaking from|"
            r"representing|your call is from)\b.{0,70}\b(?:"
            + "|".join(_OFFICIAL_TERMS)
            + r")\b",
            lowered,
        )
        direct_command = re.search(
            r"\b(?:pay|transfer|send|share|install|download|deposit|bail)\b"
            r"|(?:or face|avoid arrest|do not tell)",
            lowered,
        )
        authority_with_action = (
            re.search(
                r"\b(?:police|cbi|enforcement directorate|ed|cyber cell|"
                r"crime branch|court|customs|investigation bureau)\b",
                lowered,
            )
            and direct_command
        )
        return bool(direct_claim or authority_with_action)

    if category == "arrest_or_legal_threat":
        if education_or_negation:
            return False
        news_context = re.search(
            r"\b(?:police|court|officer|agency)\b.{0,30}\b"
            r"(?:have |has |was |were )?(?:arrested|investigation|charged)\b",
            lowered,
        )
        direct_threat = re.search(
            r"\b(?:you will|you are going to|will|can) be arrested\b"
            r"|\b(?:warrant against you|arrest warrant|face arrest|"
            r"avoid arrest|detain you|taken into custody|go to jail|"
            r"face prosecution|threatens? arrest|threatened arrest)\b",
            lowered,
        )
        return bool(direct_threat and not news_context)

    if category == "urgent_payment_demand":
        if education_or_negation:
            return False
        negated_payment = re.search(
            r"\b(?:do not|don't|never|must not|should not)\b.{0,25}"
            r"\b(?:pay|transfer|send|deposit|settle|clear)\b",
            lowered,
        )
        if negated_payment:
            return False
        direct_payment = re.search(
            r"\b(?:pay|payment|transfer|send money|deposit|send|settle|clear|"
            r"upi|fine|bail|fee|funds)\b",
            lowered,
        )
        urgency_or_consequence = re.search(
            r"\b(?:immediately|urgent|right now|now|today|within \w+|"
            r"or else|avoid arrest|face arrest|otherwise|unless)\b",
            lowered,
        )
        ordinary_reminder = re.search(
            r"\b(?:emi|bill|invoice|scheduled payment|payment is due|"
            r"official portal|official app)\b",
            lowered,
        )
        return bool(
            direct_payment
            and urgency_or_consequence
            and not ordinary_reminder
        )

    if category == "legal_case_claim":
        if education_or_negation:
            return False
        direct_claim = re.search(
            r"\b(?:your|against you|in your name|your name|filed against|"
            r"fir|criminal case|court summons)\b",
            lowered,
        )
        direct_action = re.search(
            r"\b(?:pay|payment|transfer|send|fee|fine|bail|otp|password|"
            r"upi|funds)\b",
            lowered,
        )
        return bool(direct_claim and direct_action)

    if category == "secrecy_or_isolation":
        if education_or_negation:
            return False
        direct_secrecy = re.search(
            r"\b(?:do not tell|not tell|keep .* confidential|"
            r"stay on (?:the )?call|do not hang up|do not disconnect|"
            r"secret investigation)\b",
            lowered,
        )
        direct_demand = re.search(
            r"\b(?:pay|transfer|send|share|otp|password|bail|fee|"
            r"install|download|remote|arrest)\b",
            lowered,
        )
        return bool(direct_secrecy and direct_demand)

    if category == "credential_or_code_request":
        if education_or_negation:
            return False
        negated_request = re.search(
            r"\b(?:never|do not|don't|must not|should not)\b.{0,25}"
            r"\b(?:share|send|tell|provide|read out|give)\b",
            lowered,
        )
        if negated_request:
            return False
        return bool(
            re.search(
                r"\b(?:share|send|tell|provide|read out|give)\b.{0,45}"
                r"\b(?:otp|one time password|one time code|password|"
                r"bank details|pin|mpin|cvv)\b",
                lowered,
            )
            or re.search(
                r"\b(?:otp|one time password|one time code|password|"
                r"bank details|pin|mpin|cvv)\b.{0,45}"
                r"\b(?:share|send|tell|provide|read out|give)\b",
                lowered,
            )
        )

    if category == "remote_access_request":
        if education_or_negation:
            return False
        return bool(
            re.search(
                r"\b(?:install|download)\b.{0,50}\b(?:app|application|software|"
                r"remote access|screen share)\b",
                lowered,
            )
            or re.search(
                r"\b(?:share your screen|screen sharing|remote access software|"
                r"install anydesk|install teamviewer)\b",
                lowered,
            )
        )

    return False


def _rule_indicators(message: str) -> tuple[list[dict[str, object]], int]:
    """Legacy public name retained; contextual filtering is a compatibility layer."""
    legacy_indicators, legacy_score = _legacy_rule_indicators(message)
    clauses = _split_rule_clauses(message)

    contextual_categories: set[str] = set()
    for indicator in legacy_indicators:
        category = str(indicator["category"])
        if any(
            _clause_has_direct_context(category, clause)
            for clause in clauses
        ):
            contextual_categories.add(category)

    whole_lowered = message.lower()
    direct_payment_or_arrest = (
        "urgent_payment_demand" in contextual_categories
        or "arrest_or_legal_threat" in contextual_categories
        or "credential_or_code_request" in contextual_categories
    )
    if (
        "official_impersonation" in {
            str(indicator["category"])
            for indicator in legacy_indicators
        }
        and direct_payment_or_arrest
        and re.search(
            r"\b(?:police|cbi|enforcement directorate|ed|cyber cell|"
            r"crime branch|court|customs|investigation bureau)\b",
            whole_lowered,
        )
    ):
        contextual_categories.add("official_impersonation")

    if (
        "secrecy_or_isolation" in {
            str(indicator["category"])
            for indicator in legacy_indicators
        }
        and direct_payment_or_arrest
    ):
        contextual_categories.add("secrecy_or_isolation")

    contextual_indicators = [
        indicator
        for indicator in legacy_indicators
        if indicator["category"] in contextual_categories
    ]
    score = sum(
        weight
        for category, _explanation, weight, _pattern in _RULES
        if category in contextual_categories
    )
    return contextual_indicators, score


def _legacy_rule_indicators(message: str) -> tuple[list[dict[str, object]], int]:
    """Original regex implementation retained for comparison and rollback."""
    indicators: list[dict[str, object]] = []
    score = 0
    for category, explanation, weight, pattern in _RULES:
        if pattern.search(message):
            indicators.append(
                {
                    "category": category,
                    "explanation": explanation,
                }
            )
            score += weight
    return indicators, score


def _risk_level(score: float | int) -> str:
    if score >= 5:
        return "high"
    if score >= 2:
        return "medium"
    return "low"


def _model_risk_level(scam_probability: float) -> str:
    if scam_probability >= 0.75:
        return "high"
    if scam_probability >= 0.5:
        return "medium"
    return "low"


def digital_arrest_detection_result(message_value: object) -> dict[str, object]:
    if not isinstance(message_value, str):
        raise InputValidationError("message must be a string.", "message")

    message = message_value.strip()
    if len(message) < MIN_MESSAGE_LENGTH:
        raise InputValidationError(
            f"message must contain at least {MIN_MESSAGE_LENGTH} non-space characters.",
            "message",
            "input_too_short",
        )
    if len(message) > MAX_MESSAGE_LENGTH:
        raise InputValidationError(
            f"message must be no longer than {MAX_MESSAGE_LENGTH} characters.",
            "message",
            "input_too_long",
        )

    preprocessed = preprocess_text(message)
    if not preprocessed:
        raise InputValidationError(
            "Message must contain letters or numbers that can be analyzed.",
            "message",
        )

    model_bundle = _load_model_bundle(
        str(active_model_path("digital_arrest_text", MODEL_PATH))
    )
    vectorizer = model_bundle["vectorizer"]
    model = model_bundle["model"]
    try:
        features = vectorizer.transform([message])
        probabilities = np.asarray(
            model.predict_proba(features)[0],
            dtype=np.float64,
        )
    except (AttributeError, TypeError, ValueError, RuntimeError, XGBoostError) as error:
        raise ModelUnavailableError(
            "The digital-arrest model could not evaluate this message."
        ) from error
    if (
        probabilities.shape != (2,)
        or not np.isfinite(probabilities).all()
        or np.any(probabilities < 0)
        or np.any(probabilities > 1)
    ):
        raise ModelUnavailableError(
            "The digital-arrest model returned an invalid prediction."
        )
    scam_probability = float(probabilities[1])
    model_prediction = "scam_like_pattern" if scam_probability >= 0.5 else "ordinary_message_pattern"
    model_risk_level = _model_risk_level(scam_probability)

    indicators, rule_score = _rule_indicators(message)
    rule_risk_level = _risk_level(rule_score)
    risk_level = max(
        (model_risk_level, rule_risk_level),
        key=RISK_RANK.__getitem__,
    )
    possible_scam = model_prediction == "scam_like_pattern" or rule_risk_level != "low"

    return {
        "prediction": model_prediction,
        "classification": (
            "possible_scam_indicators"
            if possible_scam
            else "no_strong_indicators_detected"
        ),
        "risk_level": risk_level,
        "model_risk_level": model_risk_level,
        "rule_risk_level": rule_risk_level,
        "risk_basis": (
            "rule_checks_elevated_model_risk"
            if RISK_RANK[rule_risk_level] > RISK_RANK[model_risk_level]
            else "model_and_rules"
        ),
        "scam_pattern_score": round(scam_probability, 4),
        "probability_status": "uncalibrated",
        "model_version": str(model_bundle.get("model_version", "legacy")),
        "title": (
            "Potential scam indicators found"
            if possible_scam
            else "No strong scam indicators detected"
        ),
        "summary": (
            "This is a pattern-based screening result, not a finding that a crime occurred."
        ),
        "indicators": indicators,
        "safety_recommendations": SAFETY_RECOMMENDATIONS,
        "limitations": (
            "The model uses a small synthetic English-language dataset. It can miss scams or "
            "flag benign discussion of police, courts, payments, or security education. "
            "A score cannot verify the sender, prove intent, or establish that a crime occurred; "
            "a low score does not prove a message is safe."
        ),
    }

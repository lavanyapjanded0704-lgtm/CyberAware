from __future__ import annotations

import re
import unicodedata

_URL_RE = re.compile(r"\b(?:https?://|www\.)\S+", re.IGNORECASE)
_EMAIL_RE = re.compile(r"\b[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}\b", re.IGNORECASE)
_PHONE_RE = re.compile(r"(?<!\w)\+?\d[\d\s().-]{6,}\d(?!\w)")
_CONTRACTION_REPLACEMENTS = (
    (re.compile(r"\bcan't\b|\bcannot\b", re.IGNORECASE), " can not "),
    (re.compile(r"\bdon't\b|\bdont\b", re.IGNORECASE), " do not "),
    (re.compile(r"\bwon't\b|\bwont\b", re.IGNORECASE), " will not "),
    (re.compile(r"\bisn't\b", re.IGNORECASE), " is not "),
    (re.compile(r"\baren't\b", re.IGNORECASE), " are not "),
    (re.compile(r"\bdoesn't\b", re.IGNORECASE), " does not "),
    (re.compile(r"\bdidn't\b", re.IGNORECASE), " did not "),
    (re.compile(r"\bshouldn't\b", re.IGNORECASE), " should not "),
    (re.compile(r"\bwouldn't\b", re.IGNORECASE), " would not "),
    (re.compile(r"\bcouldn't\b", re.IGNORECASE), " could not "),
    (re.compile(r"\bmustn't\b", re.IGNORECASE), " must not "),
)
_NON_WORD_RE = re.compile(r"[^\w\s]", re.UNICODE)
_WHITESPACE_RE = re.compile(r"\s+")


def preprocess_text(value: str) -> str:
    """Normalize text consistently for training and inference without removing negation."""
    text = unicodedata.normalize("NFKC", value).casefold()
    text = _URL_RE.sub(" urltoken ", text)
    text = _EMAIL_RE.sub(" emailtoken ", text)
    text = _PHONE_RE.sub(" phonetoken ", text)
    for pattern, replacement in _CONTRACTION_REPLACEMENTS:
        text = pattern.sub(replacement, text)
    text = _NON_WORD_RE.sub(" ", text)
    return _WHITESPACE_RE.sub(" ", text).strip()

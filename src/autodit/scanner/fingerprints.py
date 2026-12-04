"""Sensitive-data regex patterns and heuristic detection."""

import json
import math
import re
from collections import Counter

PATTERNS: dict[str, re.Pattern[str]] = {
    "ssn": re.compile(r"\b\d{3}-\d{2}-\d{4}\b"),
    "password_hash": re.compile(r"\$2[abxy]?\$\d{2}\$[A-Za-z0-9./]{20,60}"),
    "internal_db_id": re.compile(r"\busr_sec_[0-9a-fA-F]{6,}\b"),
    "jwt_token": re.compile(r"\beyJ[A-Za-z0-9-_]+\.eyJ[A-Za-z0-9-_]+\.[A-Za-z0-9-_]+\b"),
    "email": re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b"),
    "phone": re.compile(
        r"(?:\+\d{1,3}[-.\s]?)?(?:\(\d{3}\)[-.\s]?\d{3}[-.\s]?\d{4}|\b\d{3}[-.\s]\d{3}[-.\s]\d{4}\b)"
    ),
    "api_key": re.compile(
        r"\b(?:sk_live_[A-Za-z0-9]{16,}|sk_test_[A-Za-z0-9]{16,}|"
        r"pk_live_[A-Za-z0-9]{16,}|AKIA[0-9A-Z]{16}|"
        r"ghp_[A-Za-z0-9]{20,}|xox[baprs]-[A-Za-z0-9-]{10,}|"
        r"AIza[0-9A-Za-z_-]{35})\b"
    ),
}

CARD_CANDIDATE_PATTERN = re.compile(r"\b(?:\d[ -]*?){13,19}\b")
_CARD_CANDIDATE_PATTERN = CARD_CANDIDATE_PATTERN
_SENSITIVE_KEYS = {
    "password_hash",
    "password",
    "ssn",
    "internal_db_id",
    "api_key",
    "secret",
    "private_key",
    "access_token",
    "refresh_token",
}
_ENTROPY_TOKEN_PATTERN = re.compile(
    r"(?<![A-Za-z0-9+/=_-])[A-Za-z0-9+/=_-]{20,}(?![A-Za-z0-9+/=_-])"
)


def is_valid_luhn(number_str: str) -> bool:
    """Validate a payment-card digit sequence using ISO/IEC 7812 prefix and Luhn checksum."""
    digits = [int(ch) for ch in number_str if ch.isdigit()]
    if not 13 <= len(digits) <= 19:
        return False
    if digits[0] not in (3, 4, 5, 6):
        return False
    if len(set(digits)) == 1:
        return False

    checksum = 0
    parity = len(digits) % 2
    for idx, digit in enumerate(digits):
        if idx % 2 == parity:
            doubled = digit * 2
            checksum += doubled - 9 if doubled > 9 else doubled
        else:
            checksum += digit
    return checksum % 10 == 0


def shannon_entropy(value: str) -> float:
    """Compute deterministic Shannon entropy (bits per character) of a string."""
    if not value:
        return 0.0
    counts = Counter(value)
    length = len(value)
    return -sum((count / length) * math.log2(count / length) for count in counts.values())


_HEX_CHARS = frozenset("0123456789abcdefABCDEF")


def find_high_entropy_strings(
    data: str,
    min_length: int = 20,
    threshold: float = 4.2,
) -> list[str]:
    """Detect high-entropy secret-like string tokens deterministically."""
    for candidate in _ENTROPY_TOKEN_PATTERN.findall(data):
        if len(candidate) < min_length:
            continue
        # Ignore bcrypt hashes or JWT fragments handled by explicit regexes
        if candidate.startswith(("eyJ", "$2")):
            continue

        has_upper = any(c.isupper() for c in candidate)
        has_lower = any(c.islower() for c in candidate)
        has_digit = any(c.isdigit() for c in candidate)

        if has_digit and has_upper and has_lower and shannon_entropy(candidate) >= threshold:
            return ["high_entropy_secret"]

        # Detect long hex secrets (32+ chars) whose max theoretical entropy is 4.0 bits/char
        if (
            len(candidate) >= 32
            and all(c in _HEX_CHARS for c in candidate)
            and has_digit
            and (has_upper or has_lower)
            and len(set(candidate.lower())) >= 12
            and shannon_entropy(candidate) >= 3.6
        ):
            return ["high_entropy_secret"]
    return []


def find_sensitive_matches(data: str) -> list[str]:
    """Scan string data for known sensitive regex matches and Luhn-valid cards."""
    matches = set()
    for name, pattern in PATTERNS.items():
        if pattern.search(data):
            matches.add(name)

    for candidate in _CARD_CANDIDATE_PATTERN.findall(data):
        digits_only = "".join(ch for ch in candidate if ch.isdigit())
        if len(digits_only) >= 13 and is_valid_luhn(digits_only):
            matches.add("credit_card")
            break

    return sorted(matches)


def _collect_json_keys(obj: object, keys: set[str]) -> None:
    if isinstance(obj, dict):
        for k, v in obj.items():
            keys.add(str(k).lower())
            _collect_json_keys(v, keys)
    elif isinstance(obj, list):
        for item in obj:
            _collect_json_keys(item, keys)


def inspect_payload_for_sensitive_keys(data: str) -> list[str]:
    """Check for sensitive property keys commonly leaked in JSON payloads."""
    detected: set[str] = set()
    try:
        parsed = json.loads(data)
    except ValueError:
        parsed = None

    if parsed is not None:
        json_keys: set[str] = set()
        _collect_json_keys(parsed, json_keys)
        for key in _SENSITIVE_KEYS:
            if key in json_keys:
                detected.add(key)
        return sorted(detected)

    lowered = data.lower()
    for key in _SENSITIVE_KEYS:
        if re.search(rf"""(?:["']{re.escape(key)}["']|\b{re.escape(key)}\b)\s*[:=]""", lowered):
            detected.add(key)
    return sorted(detected)

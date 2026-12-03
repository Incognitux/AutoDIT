"""Safe HTTP client with timeouts, secret redaction, and host restrictions."""

import ipaddress
import re
from typing import Any
from urllib.parse import urlparse

import requests

DEFAULT_TIMEOUT = 5.0
DEFAULT_UUID_PLACEHOLDER = "00000000-0000-4000-8000-000000000001"
ALLOWED_LOCAL_HOSTNAMES = {"localhost", "127.0.0.1", "::1"}
_PATH_PARAM_PATTERN = re.compile(r"\{([^}]+)\}")

REDACT_HEADER_KEYS = {
    "authorization",
    "proxy-authorization",
    "token",
    "x-api-key",
    "x-auth-token",
    "x-access-token",
    "cookie",
    "set-cookie",
    "api-key",
}
_SENSITIVE_HEADER_SUBSTRINGS = ("token", "secret", "auth", "cookie", "api-key", "apikey")
REDACT_PATTERNS = [
    re.compile(r"(Bearer\s+)[A-Za-z0-9\-._~+/]+=*", re.IGNORECASE),
    re.compile(
        r'("(?:password|password_hash|token|access_token|refresh_token|secret|api_key|private_key)"\s*:\s*")[^"]+(")',
        re.IGNORECASE,
    ),
    re.compile(r"\beyJ[A-Za-z0-9-_]+\.eyJ[A-Za-z0-9-_]+\.[A-Za-z0-9-_]+\b"),
    re.compile(
        r"\b(?:sk_live_[A-Za-z0-9]{16,}|sk_test_[A-Za-z0-9]{16,}|"
        r"pk_live_[A-Za-z0-9]{16,}|AKIA[0-9A-Z]{16}|"
        r"ghp_[A-Za-z0-9]{20,}|xox[baprs]-[A-Za-z0-9-]{10,}|"
        r"AIza[0-9A-Za-z_-]{35})\b"
    ),
]


def is_local_or_private_target(url: str) -> bool:
    """Validate whether target URL points to localhost or private RFC1918/RFC4193 addresses."""
    parsed = urlparse(url)
    hostname = parsed.hostname or ""

    if hostname in ALLOWED_LOCAL_HOSTNAMES or hostname.endswith((".local", ".localhost")):
        return True

    try:
        ip = ipaddress.ip_address(hostname)
        return ip.is_loopback or ip.is_private
    except ValueError:
        return False


def redact_secrets(text: str) -> str:
    """Redact sensitive credentials and tokens from text excerpts."""
    redacted = text
    for pattern in REDACT_PATTERNS:
        if r"\2" in pattern.pattern:
            redacted = pattern.sub(r"\1[REDACTED]\2", redacted)
        elif pattern.groups >= 1:
            redacted = pattern.sub(r"\1[REDACTED]", redacted)
        else:
            redacted = pattern.sub("[REDACTED]", redacted)
    return redacted


def sanitize_headers(headers: dict[str, str]) -> dict[str, str]:
    """Sanitize sensitive headers prior to logging or reporting."""
    sanitized = {}
    for key, value in headers.items():
        lowered = key.lower()
        if lowered in REDACT_HEADER_KEYS or any(
            sub in lowered for sub in _SENSITIVE_HEADER_SUBSTRINGS
        ):
            sanitized[key] = "[REDACTED]"
        else:
            sanitized[key] = value
    return sanitized


def resolve_path_params(path: str, parameters: list[dict[str, Any]] | None = None) -> str:
    """Resolve OpenAPI path template parameters deterministically using schema types."""
    param_lookup: dict[str, dict[str, Any]] = {}
    for param in parameters or []:
        name = param.get("name")
        if name and (param.get("in") == "path" or name not in param_lookup):
            param_lookup[str(name)] = param

    def _replace(match: re.Match[str]) -> str:
        name = match.group(1)
        param = param_lookup.get(name, {})
        schema = param.get("schema", {}) if isinstance(param.get("schema"), dict) else {}
        param_type = str(schema.get("type", "")).lower()
        param_format = str(schema.get("format", "")).lower()

        if param_format == "uuid":
            return DEFAULT_UUID_PLACEHOLDER
        if param_type in ("integer", "number"):
            return "1"
        if param_type == "boolean":
            return "true"
        if param_type == "string":
            return "test"
        return "1" if name == "id" or name.endswith("_id") else "test"

    return _PATH_PARAM_PATTERN.sub(_replace, path)


class SafeHttpClient:
    """HTTP client enforcing timeouts, private network defaults, and credential safety."""

    def __init__(self, allow_remote: bool = False, timeout: float = DEFAULT_TIMEOUT) -> None:
        self.allow_remote = allow_remote
        self.timeout = timeout
        self.session = requests.Session()

    def request(
        self,
        method: str,
        url: str,
        **kwargs: Any,
    ) -> requests.Response:
        """Execute HTTP request with safety checks and explicit timeouts."""
        if not self.allow_remote and not is_local_or_private_target(url):
            raise ValueError(
                f"Target '{url}' is external. Scanning remote targets requires --allow-remote."
            )

        kwargs.setdefault("timeout", self.timeout)
        return self.session.request(method, url, **kwargs)

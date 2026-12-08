"""Safe HTTP client with timeouts, secret redaction, and host restrictions."""

import ipaddress
import re
from collections.abc import Iterator
from contextlib import contextmanager
from typing import Any, Self
from urllib.parse import urljoin, urlparse

import requests

from autodit.models import ScanConfig
from autodit.scanner.fingerprints import CARD_CANDIDATE_PATTERN, PATTERNS, is_valid_luhn

DEFAULT_TIMEOUT = 5.0
MAX_REDIRECTS = 5
DEFAULT_UUID_PLACEHOLDER = "00000000-0000-4000-8000-000000000001"
ALLOWED_LOCAL_HOSTNAMES = {"localhost", "127.0.0.1", "::1"}
ALLOWED_SCHEMES = {"http", "https"}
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
    re.compile(
        r"((?:Bearer|Basic|Token|ApiKey|Api-Key)\s+)[A-Za-z0-9\-._~+/]+=*",
        re.IGNORECASE,
    ),
    re.compile(
        r'("(?:password|password_hash|token|access_token|refresh_token|secret|secret_key|'
        r'api_key|private_key|client_secret|auth_token|session_id|csrf_token|access_key)"\s*:\s*")[^"]+(")',
        re.IGNORECASE,
    ),
    PATTERNS["jwt_token"],
    PATTERNS["api_key"],
    PATTERNS["password_hash"],
    PATTERNS["ssn"],
    PATTERNS["internal_db_id"],
]


def validate_target_url(url: str) -> None:
    """Validate that url uses http/https and includes a non-empty hostname."""
    parsed = urlparse(url)
    if parsed.scheme.lower() not in ALLOWED_SCHEMES or not parsed.hostname:
        raise ValueError(
            f"Invalid target URL '{url}': expected an http:// or https:// URL with a hostname."
        )


def is_local_or_private_target(url: str) -> bool:
    """Validate whether target URL points to localhost or private RFC1918/RFC4193 addresses."""
    parsed = urlparse(url)
    if parsed.scheme.lower() not in ALLOWED_SCHEMES:
        return False
    hostname = (parsed.hostname or "").lower()
    if not hostname:
        return False

    if hostname in ALLOWED_LOCAL_HOSTNAMES or hostname.endswith((".local", ".localhost")):
        return True

    try:
        ip = ipaddress.ip_address(hostname)
    except ValueError:
        return False

    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        ip = ip.ipv4_mapped

    # Reject link-local (e.g. 169.254.169.254 cloud metadata), multicast, and unspecified (0.0.0.0)
    if ip.is_link_local or ip.is_multicast or ip.is_unspecified:
        return False
    return ip.is_loopback or ip.is_private


def redact_secrets(text: str) -> str:
    """Redact sensitive credentials, tokens, hashes, and PII from text excerpts."""
    redacted = text
    for pattern in REDACT_PATTERNS:
        if pattern.groups >= 2:
            redacted = pattern.sub(r"\1[REDACTED]\2", redacted)
        elif pattern.groups >= 1:
            redacted = pattern.sub(r"\1[REDACTED]", redacted)
        else:
            redacted = pattern.sub("[REDACTED]", redacted)

    def _redact_card(match: re.Match[str]) -> str:
        candidate = match.group(0)
        digits = "".join(ch for ch in candidate if ch.isdigit())
        return "[REDACTED]" if is_valid_luhn(digits) else candidate

    return CARD_CANDIDATE_PATTERN.sub(_redact_card, redacted)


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
        self.observed_statuses: list[int] = []
        self.requests_sent = 0
        self.session = requests.Session()
        # Prevent ambient HTTP_PROXY/.netrc from redirecting local scans or leaking credentials
        self.session.trust_env = False

    def close(self) -> None:
        """Close the underlying HTTP session."""
        self.session.close()

    def __enter__(self) -> Self:
        return self

    def __exit__(self, *_: object) -> None:
        self.close()

    def _check_target_allowed(self, url: str) -> None:
        validate_target_url(url)
        if not self.allow_remote and not is_local_or_private_target(url):
            raise ValueError(
                f"Target '{url}' is external. Scanning remote targets requires --allow-remote."
            )

    def request(
        self,
        method: str,
        url: str,
        **kwargs: Any,
    ) -> requests.Response:
        """Execute HTTP request with safety checks, explicit timeouts, and safe redirects."""
        self._check_target_allowed(url)
        kwargs.setdefault("timeout", self.timeout)

        # Keep each top-level request stateless across role simulations while reusing TCP pools
        self.session.cookies.clear()
        follow_redirects = bool(kwargs.pop("allow_redirects", True))
        current_method = method.upper()
        current_url = url
        current_kwargs = dict(kwargs)

        for _ in range(MAX_REDIRECTS + 1):
            self.requests_sent += 1
            response = self.session.request(
                current_method, current_url, allow_redirects=False, **current_kwargs
            )
            if not follow_redirects or response.status_code not in (301, 302, 303, 307, 308):
                self.observed_statuses.append(response.status_code)
                return response

            location = response.headers.get("Location")
            if not location:
                self.observed_statuses.append(response.status_code)
                return response

            next_url = urljoin(current_url, location)
            self._check_target_allowed(next_url)

            # Strip auth/cookie headers if redirecting across origins (scheme, host, or port)
            orig_parsed = urlparse(current_url)
            next_parsed = urlparse(next_url)
            if (orig_parsed.scheme.lower(), orig_parsed.netloc.lower()) != (
                next_parsed.scheme.lower(),
                next_parsed.netloc.lower(),
            ):
                self.session.cookies.clear()
                if isinstance(current_kwargs.get("headers"), dict):
                    current_kwargs["headers"] = {
                        k: v
                        for k, v in current_kwargs["headers"].items()
                        if k.lower() not in REDACT_HEADER_KEYS
                        and not any(sub in k.lower() for sub in _SENSITIVE_HEADER_SUBSTRINGS)
                    }

            if response.status_code in (301, 302, 303) and current_method not in ("GET", "HEAD"):
                current_method = "GET"
                current_kwargs.pop("data", None)
                current_kwargs.pop("json", None)

            current_url = next_url

        raise requests.TooManyRedirects(
            f"Exceeded maximum redirects ({MAX_REDIRECTS}) for '{url}'."
        )


@contextmanager
def use_http_client(
    config: ScanConfig, client: SafeHttpClient | None = None
) -> Iterator[SafeHttpClient]:
    """Yield a shared SafeHttpClient or manage a scoped one for a single check."""
    if client is not None:
        yield client
        return
    with SafeHttpClient(allow_remote=config.allow_remote, timeout=config.timeout) as local_client:
        yield local_client

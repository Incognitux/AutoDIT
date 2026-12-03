"""RATE-001: Rate-Limit Probing check."""

from collections.abc import Mapping
from typing import ClassVar

import requests

from autodit.models import Endpoint, Evidence, Finding, ScanConfig, Severity
from autodit.scanner.base_check import BaseCheck, CheckRegistry
from autodit.scanner.http_client import SafeHttpClient, redact_secrets, resolve_path_params

BURST_LIMIT = 50
STATE_CHANGING_METHODS = {"POST", "PUT", "PATCH", "DELETE"}
RATE_LIMIT_HEADERS = {
    "retry-after",
    "x-ratelimit-limit",
    "x-ratelimit-remaining",
    "x-ratelimit-reset",
    "ratelimit-limit",
    "ratelimit-remaining",
    "ratelimit-reset",
}
_BENIGN_SUFFIXES = (
    "/health",
    "/healthz",
    "/livez",
    "/ready",
    "/readyz",
    "/ping",
    "/status",
    "/metrics",
    "/favicon.ico",
    "/robots.txt",
)
_BENIGN_SEGMENTS = ("/static/", "/assets/")


def _is_benign_endpoint(path: str) -> bool:
    lowered = path.lower().rstrip("/") or "/"
    if any(lowered.endswith(suffix) for suffix in _BENIGN_SUFFIXES):
        return True
    return any(segment in lowered for segment in _BENIGN_SEGMENTS)


def _has_rate_limit_headers(response: requests.Response) -> bool:
    headers = getattr(response, "headers", None)
    if not isinstance(headers, Mapping):
        return False
    return any(
        str(k).lower() in RATE_LIMIT_HEADERS and bool(str(v).strip()) for k, v in headers.items()
    )


@CheckRegistry.register
class RateLimitCheck(BaseCheck):
    """RATE-001: Tests for missing rate limiting with a bounded request burst."""

    check_id: ClassVar[str] = "RATE-001"
    name: ClassVar[str] = "Rate-Limit Probing"
    description: ClassVar[str] = (
        "Sends a bounded burst of requests to verify enforcement of rate limits "
        "(HTTP 429 or Retry-After / X-RateLimit-* headers)."
    )
    remediation: ClassVar[str] = (
        "Implement rate limiting on sensitive routes using token bucket or sliding window algorithms."
    )

    def is_applicable(self, endpoint: Endpoint, config: ScanConfig) -> bool:
        """Skip state-changing routes unless opted in, and skip benign health/static routes."""
        if not config.allow_state_changing and endpoint.method.upper() in STATE_CHANGING_METHODS:
            return False
        return not _is_benign_endpoint(endpoint.path)

    def run(self, endpoint: Endpoint, config: ScanConfig) -> list[Finding]:
        """Send a bounded burst of requests to test for rate-limit throttling."""
        findings: list[Finding] = []
        if not config.allow_state_changing and endpoint.method.upper() in STATE_CHANGING_METHODS:
            return findings
        if _is_benign_endpoint(endpoint.path):
            return findings

        burst_size = min(max(1, config.rate_limit_burst), BURST_LIMIT)
        client = SafeHttpClient(allow_remote=config.allow_remote, timeout=config.timeout)
        resolved_path = resolve_path_params(endpoint.path, endpoint.parameters)
        url = f"{config.target_url.rstrip('/')}/{resolved_path.lstrip('/')}"

        rate_limit_enforced = False
        last_status = 0
        last_body = ""

        for _ in range(burst_size):
            response = client.request(endpoint.method, url)
            last_status = response.status_code
            last_body = response.text
            if response.status_code == 429 or _has_rate_limit_headers(response):
                rate_limit_enforced = True
                break

        if not rate_limit_enforced and (200 <= last_status < 300 or last_status in (401, 403)):
            findings.append(
                Finding(
                    check_id=self.check_id,
                    endpoint=f"{endpoint.method} {endpoint.path}",
                    severity=Severity.HIGH,
                    title="Missing Rate Limiting Detected",
                    description=(
                        f"Server accepted {burst_size} rapid requests without HTTP 429 "
                        "or rate-limit headers."
                    ),
                    evidence=Evidence(
                        request_method=endpoint.method,
                        request_url=url,
                        response_status=last_status,
                        response_body_excerpt=redact_secrets(last_body[:200]),
                    ),
                    remediation=self.remediation,
                )
            )

        return findings

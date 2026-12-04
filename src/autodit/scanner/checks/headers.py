"""HEADERS-001: Missing Security Headers check."""

from collections.abc import Mapping
from typing import ClassVar

from autodit.models import Endpoint, Evidence, Finding, ScanConfig, Severity
from autodit.scanner.base_check import BaseCheck, CheckRegistry
from autodit.scanner.http_client import (
    SafeHttpClient,
    redact_secrets,
    resolve_path_params,
    sanitize_headers,
    use_http_client,
)
from autodit.scanner.roles import PRIVILEGE_RANK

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


def _is_benign_route(path: str) -> bool:
    lowered = path.lower().rstrip("/") or "/"
    return any(lowered.endswith(s) for s in _BENIGN_SUFFIXES) or any(
        seg in lowered for seg in _BENIGN_SEGMENTS
    )


@CheckRegistry.register
class SecurityHeadersCheck(BaseCheck):
    """HEADERS-001: Verifies baseline HTTP security headers on API responses."""

    check_id: ClassVar[str] = "HEADERS-001"
    name: ClassVar[str] = "Missing Security Headers"
    description: ClassVar[str] = (
        "Inspects API responses for missing baseline security headers such as "
        "X-Content-Type-Options, Cache-Control on protected routes, and HSTS on HTTPS (OWASP API8:2023)."
    )
    remediation: ClassVar[str] = (
        "Add 'X-Content-Type-Options: nosniff' to all API responses, 'Cache-Control: no-store' "
        "on authenticated/sensitive responses, and 'Strict-Transport-Security' over HTTPS."
    )

    def is_applicable(self, endpoint: Endpoint, config: ScanConfig) -> bool:
        """Skip benign health/static routes."""
        return not _is_benign_route(endpoint.path)

    def run(
        self,
        endpoint: Endpoint,
        config: ScanConfig,
        client: SafeHttpClient | None = None,
    ) -> list[Finding]:
        """Inspect 2xx response headers for missing baseline security headers."""
        findings: list[Finding] = []
        if not self.is_applicable(endpoint, config):
            return findings

        resolved_path = resolve_path_params(endpoint.path, endpoint.parameters)
        url = f"{config.target_url.rstrip('/')}/{resolved_path.lstrip('/')}"
        req_headers: dict[str, str] = {}

        with use_http_client(config, client) as http_client:
            response = http_client.request(endpoint.method, url)
            if response.status_code in (401, 403) and config.roles:
                auth_roles = sorted(
                    (
                        r
                        for r in config.roles
                        if r.privilege != "anonymous" and (bool(r.token) or bool(r.headers))
                    ),
                    key=lambda r: (-PRIVILEGE_RANK.get(r.privilege, 0), r.name),
                )
                for role in auth_roles:
                    candidate_headers = role.get_headers()
                    candidate_resp = http_client.request(
                        endpoint.method, url, headers=candidate_headers
                    )
                    if 200 <= candidate_resp.status_code < 300:
                        response = candidate_resp
                        req_headers = candidate_headers
                        break

        if not (200 <= response.status_code < 300):
            return findings

        raw_headers = getattr(response, "headers", None)
        if not isinstance(raw_headers, Mapping):
            return findings

        lowered_headers = {str(k).lower(): str(v).strip().lower() for k, v in raw_headers.items()}
        missing: list[str] = []

        if lowered_headers.get("x-content-type-options") != "nosniff":
            missing.append("X-Content-Type-Options: nosniff")

        if endpoint.auth_required:
            cache_control = lowered_headers.get("cache-control", "")
            if "no-store" not in cache_control:
                missing.append("Cache-Control: no-store")

        if (
            config.target_url.lower().startswith("https://")
            and "strict-transport-security" not in lowered_headers
        ):
            missing.append("Strict-Transport-Security")

        if missing:
            present_summary = ", ".join(sorted(lowered_headers.keys())) or "(none)"
            findings.append(
                Finding(
                    check_id=self.check_id,
                    endpoint=f"{endpoint.method} {endpoint.path}",
                    severity=Severity.LOW,
                    title="Missing Security Headers Detected",
                    description=f"Response omits recommended security header(s): {', '.join(missing)}.",
                    evidence=Evidence(
                        request_method=endpoint.method,
                        request_url=url,
                        request_headers=sanitize_headers(req_headers),
                        response_status=response.status_code,
                        response_body_excerpt=redact_secrets(
                            f"Present headers: {present_summary}"[:200]
                        ),
                    ),
                    remediation=self.remediation,
                )
            )

        return findings

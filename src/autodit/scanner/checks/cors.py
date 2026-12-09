"""CORS-001: Permissive CORS Policy check."""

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

UNTRUSTED_ORIGIN = "https://untrusted.autodit.example"


@CheckRegistry.register
class CorsCheck(BaseCheck):
    """CORS-001: Detects wildcard-with-credentials, null, or reflected CORS origins."""

    check_id: ClassVar[str] = "CORS-001"
    name: ClassVar[str] = "Permissive CORS Policy"
    description: ClassVar[str] = (
        "Probes endpoints with an untrusted Origin header to detect wildcard origins with "
        "credentials, trusted null origins, or arbitrary origin reflection (OWASP API8:2023)."
    )
    remediation: ClassVar[str] = (
        "Configure an explicit allowlist of trusted origins, never reflect arbitrary Origin "
        "headers, avoid trusting the 'null' origin, and never combine '*' with credentials."
    )

    def run(
        self,
        endpoint: Endpoint,
        config: ScanConfig,
        client: SafeHttpClient | None = None,
    ) -> list[Finding]:
        """Probe endpoint with an untrusted Origin header and inspect CORS response headers."""
        findings: list[Finding] = []
        resolved_path = resolve_path_params(endpoint.path, endpoint.parameters)
        url = f"{config.target_url.rstrip('/')}/{resolved_path.lstrip('/')}"
        req_headers = {"Origin": UNTRUSTED_ORIGIN}

        with use_http_client(config, client) as http_client:
            response = http_client.request(endpoint.method, url, headers=req_headers)

        raw_headers = getattr(response, "headers", None)
        if not isinstance(raw_headers, Mapping):
            return findings

        # A 404 means the route does not exist, so its CORS headers are irrelevant.
        if response.status_code == 404:
            return findings

        lowered_headers = {str(k).lower(): str(v).strip() for k, v in raw_headers.items()}
        acao = lowered_headers.get("access-control-allow-origin", "")
        acac = lowered_headers.get("access-control-allow-credentials", "").lower()

        issue_detail: str | None = None
        severity = Severity.MEDIUM

        if acao == "*" and acac == "true":
            issue_detail = (
                "Access-Control-Allow-Origin: * combined with "
                "Access-Control-Allow-Credentials: true"
            )
            severity = Severity.HIGH
        elif acao == UNTRUSTED_ORIGIN:
            if acac == "true":
                issue_detail = (
                    f"Arbitrary Origin '{UNTRUSTED_ORIGIN}' reflected with "
                    "Access-Control-Allow-Credentials: true"
                )
                severity = Severity.HIGH
            else:
                issue_detail = f"Arbitrary untrusted Origin '{UNTRUSTED_ORIGIN}' reflected"
                severity = Severity.MEDIUM
        elif acao.lower() == "null":
            issue_detail = "Access-Control-Allow-Origin trusts the 'null' origin"
            severity = Severity.MEDIUM

        if issue_detail is not None:
            excerpt = f"ACAO={acao!r}; ACAC={acac!r}"
            findings.append(
                Finding(
                    check_id=self.check_id,
                    endpoint=f"{endpoint.method} {endpoint.path}",
                    severity=severity,
                    title="Permissive CORS Policy Detected",
                    description=f"{issue_detail}.",
                    evidence=Evidence(
                        request_method=endpoint.method,
                        request_url=url,
                        request_headers=sanitize_headers(req_headers),
                        response_status=response.status_code,
                        response_body_excerpt=redact_secrets(excerpt[:200]),
                    ),
                    remediation=self.remediation,
                )
            )

        return findings

"""AUTH-001: Multi-Role State Simulation check."""

from typing import ClassVar

import requests

from autodit.models import (
    STATE_CHANGING_METHODS,
    Endpoint,
    Evidence,
    Finding,
    RoleContext,
    ScanConfig,
    Severity,
)
from autodit.scanner.base_check import BaseCheck, CheckRegistry
from autodit.scanner.http_client import (
    SafeHttpClient,
    redact_secrets,
    resolve_path_params,
    sanitize_headers,
    use_http_client,
)
from autodit.scanner.roles import PRIVILEGE_RANK

_PRIVILEGED_KEYWORDS = (
    "admin",
    "manage",
    "internal",
    "system",
    "staff",
    "superuser",
    "config",
    "role",
    "permission",
)


def _is_success(status_code: int) -> bool:
    return 200 <= status_code < 300


def _is_privileged_endpoint(endpoint: Endpoint) -> bool:
    haystack = f"{endpoint.path} {endpoint.summary}".lower()
    return any(keyword in haystack for keyword in _PRIVILEGED_KEYWORDS)


@CheckRegistry.register
class AuthCheck(BaseCheck):
    """AUTH-001: Validates enforcement of authentication and role isolation across endpoints."""

    check_id: ClassVar[str] = "AUTH-001"
    name: ClassVar[str] = "Multi-Role State Simulation"
    description: ClassVar[str] = (
        "Replays endpoints across unauthenticated and multi-role contexts to detect broken "
        "authentication, privilege escalation (BFLA), and cross-tenant access (BOLA/IDOR)."
    )
    remediation: ClassVar[str] = (
        "Enforce strict authentication middleware, role-based access control, and per-object "
        "ownership checks on all protected routes."
    )

    def is_applicable(self, endpoint: Endpoint, config: ScanConfig) -> bool:
        """Auth check applies only to endpoints marked as requiring authentication."""
        return endpoint.auth_required

    def run(
        self,
        endpoint: Endpoint,
        config: ScanConfig,
        client: SafeHttpClient | None = None,
    ) -> list[Finding]:
        """Check unauthenticated access and multi-role authorization boundaries."""
        findings: list[Finding] = []
        if not self.is_applicable(endpoint, config):
            return findings

        resolved_path = resolve_path_params(endpoint.path, endpoint.parameters)
        url = f"{config.target_url.rstrip('/')}/{resolved_path.lstrip('/')}"

        with use_http_client(config, client) as http_client:
            # 1. Test unauthenticated access first
            unauth_resp = http_client.request(endpoint.method, url)
            if _is_success(unauth_resp.status_code):
                findings.append(
                    Finding(
                        check_id=self.check_id,
                        endpoint=f"{endpoint.method} {endpoint.path}",
                        severity=Severity.HIGH,
                        title="Broken Authentication Detected",
                        description="Protected endpoint accessible without authorization credentials.",
                        evidence=Evidence(
                            request_method=endpoint.method,
                            request_url=url,
                            request_headers=sanitize_headers({}),
                            response_status=unauth_resp.status_code,
                            response_body_excerpt=redact_secrets(unauth_resp.text[:200]),
                        ),
                        remediation=self.remediation,
                    )
                )
                return findings

            # 2. Multi-role state simulation when authenticated roles are provided
            auth_roles = sorted(
                (
                    r
                    for r in config.roles
                    if r.privilege != "anonymous" and (bool(r.token) or bool(r.headers))
                ),
                key=lambda r: (PRIVILEGE_RANK.get(r.privilege, 99), r.name),
            )
            if not auth_roles:
                return findings

            results: list[tuple[RoleContext, dict[str, str], requests.Response]] = []
            for role in auth_roles:
                req_headers = role.get_headers()
                resp = http_client.request(endpoint.method, url, headers=req_headers)
                results.append((role, req_headers, resp))

        findings.extend(self._detect_bfla(endpoint, url, results))
        findings.extend(self._detect_bola(endpoint, url, results))

        return findings

    def _detect_bfla(
        self,
        endpoint: Endpoint,
        url: str,
        results: list[tuple[RoleContext, dict[str, str], requests.Response]],
    ) -> list[Finding]:
        """Detect Broken Function Level Authorization / privilege escalation across roles."""
        findings: list[Finding] = []
        privileged_route = _is_privileged_endpoint(endpoint)
        has_high_role = any(r.privilege in {"high", "admin"} for r, _, _ in results)
        highest_denied_rank = max(
            (
                PRIVILEGE_RANK.get(r.privilege, 0)
                for r, _, resp in results
                if resp.status_code == 403
            ),
            default=-1,
        )

        for role, req_headers, resp in results:
            if not _is_success(resp.status_code):
                continue

            role_rank = PRIVILEGE_RANK.get(role.privilege, 2)
            is_lower_role = role.privilege in {"low", "user", "alt_user"}
            privileged_escalation = (
                privileged_route and is_lower_role and (role.privilege == "low" or has_high_role)
            )
            low_write_escalation = (
                role.privilege == "low" and endpoint.method.upper() in STATE_CHANGING_METHODS
            )
            inverted_escalation = highest_denied_rank > role_rank

            if privileged_escalation or low_write_escalation or inverted_escalation:
                findings.append(
                    Finding(
                        check_id=self.check_id,
                        endpoint=f"{endpoint.method} {endpoint.path}",
                        severity=Severity.HIGH,
                        title="Privilege Escalation (BFLA) Detected",
                        description=(
                            f"Lower-privilege role '{role.name}' ({role.privilege}) received "
                            f"HTTP {resp.status_code} on protected endpoint."
                        ),
                        evidence=Evidence(
                            request_method=endpoint.method,
                            request_url=url,
                            request_headers=sanitize_headers(req_headers),
                            response_status=resp.status_code,
                            response_body_excerpt=redact_secrets(resp.text[:200]),
                        ),
                        remediation=(
                            "Enforce role-based authorization checks (RBAC) verifying that the "
                            "authenticated subject holds sufficient privileges for this action."
                        ),
                    )
                )
        return findings

    def _detect_bola(
        self,
        endpoint: Endpoint,
        url: str,
        results: list[tuple[RoleContext, dict[str, str], requests.Response]],
    ) -> list[Finding]:
        """Detect Broken Object Level Authorization (BOLA/IDOR) across user roles."""
        if "{" not in endpoint.path:
            return []

        primary_users = [
            (r, h, resp)
            for r, h, resp in results
            if r.privilege == "user" and _is_success(resp.status_code)
        ]
        alt_users = [
            (r, h, resp)
            for r, h, resp in results
            if r.privilege == "alt_user" and _is_success(resp.status_code)
        ]

        if not primary_users or not alt_users:
            return []

        primary_role = primary_users[0][0]
        findings: list[Finding] = []
        for alt_role, alt_headers, alt_resp in alt_users:
            findings.append(
                Finding(
                    check_id=self.check_id,
                    endpoint=f"{endpoint.method} {endpoint.path}",
                    severity=Severity.HIGH,
                    title="Broken Object Level Authorization (BOLA/IDOR) Detected",
                    description=(
                        f"Alternate user role '{alt_role.name}' accessed parameterized resource "
                        f"also accessible to '{primary_role.name}' (HTTP {alt_resp.status_code})."
                    ),
                    evidence=Evidence(
                        request_method=endpoint.method,
                        request_url=url,
                        request_headers=sanitize_headers(alt_headers),
                        response_status=alt_resp.status_code,
                        response_body_excerpt=redact_secrets(alt_resp.text[:200]),
                    ),
                    remediation=(
                        "Enforce per-object ownership and tenant isolation checks so users can "
                        "only access resources they own."
                    ),
                )
            )
        return findings

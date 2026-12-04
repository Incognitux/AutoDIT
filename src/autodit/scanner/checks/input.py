"""INPUT-001: OpenAPI Parameter Input Validation check."""

import json
from typing import Any, ClassVar

from autodit.models import Endpoint, Evidence, Finding, ScanConfig, Severity
from autodit.scanner.base_check import BaseCheck, CheckRegistry
from autodit.scanner.http_client import SafeHttpClient, redact_secrets

_DANGEROUS_PARAM_TOKENS = (
    "redirect",
    "redirect_uri",
    "return_to",
    "next",
    "callback",
    "url",
    "uri",
    "file",
    "filepath",
    "path",
    "cmd",
    "command",
    "exec",
    "query",
    "sql",
    "template",
)
_VALIDATION_CONSTRAINTS = ("enum", "pattern", "format", "maxLength")


def _matches_dangerous_name(name: str) -> bool:
    lowered = name.lower()
    tokens = {part for part in lowered.replace("-", "_").split("_") if part}
    return lowered in _DANGEROUS_PARAM_TOKENS or bool(tokens & set(_DANGEROUS_PARAM_TOKENS))


def _audit_parameter(param: dict[str, Any]) -> tuple[str, Severity] | None:
    name = str(param.get("name", "<unnamed>"))
    location = str(param.get("in", "unknown"))
    schema = param.get("schema")

    if not isinstance(schema, dict) or (
        not schema.get("type") and not any(k in schema for k in ("anyOf", "oneOf", "allOf"))
    ):
        return (
            f"Parameter '{name}' (in={location}) lacks a typed OpenAPI schema",
            Severity.MEDIUM,
        )

    param_type = str(schema.get("type", "")).lower()
    if (
        param_type == "string"
        and _matches_dangerous_name(name)
        and not any(key in schema for key in _VALIDATION_CONSTRAINTS)
    ):
        return (
            (
                f"Sensitive string parameter '{name}' (in={location}) lacks "
                "enum/pattern/format/maxLength constraints"
            ),
            Severity.MEDIUM,
        )

    if param_type == "array" and ("items" not in schema or "maxItems" not in schema):
        return (
            f"Array parameter '{name}' (in={location}) lacks bounded items/maxItems constraints",
            Severity.LOW,
        )

    if param.get("allowReserved") is True:
        return (
            f"Parameter '{name}' (in={location}) sets allowReserved=true",
            Severity.LOW,
        )

    return None


@CheckRegistry.register
class InputValidationCheck(BaseCheck):
    """INPUT-001: Audits OpenAPI parameter definitions for missing or dangerous constraints."""

    check_id: ClassVar[str] = "INPUT-001"
    name: ClassVar[str] = "OpenAPI Input Validation Audit"
    description: ClassVar[str] = (
        "Statically audits OpenAPI parameter schemas for untyped inputs, unbounded arrays, "
        "and unconstrained security-sensitive parameters (OWASP API8:2023 / API10:2023)."
    )
    remediation: ClassVar[str] = (
        "Define strict OpenAPI parameter schemas with explicit types, formats, regex patterns, "
        "enums, and length/item bounds, and enforce them server-side."
    )

    def is_applicable(self, endpoint: Endpoint, config: ScanConfig) -> bool:
        """Apply only when the endpoint declares OpenAPI parameters."""
        return bool(endpoint.parameters)

    def run(
        self,
        endpoint: Endpoint,
        config: ScanConfig,
        client: SafeHttpClient | None = None,
    ) -> list[Finding]:
        """Audit declared OpenAPI parameters deterministically without sending payloads."""
        del client  # Static spec check requires no HTTP requests
        if not endpoint.parameters:
            return []

        issues: list[str] = []
        highest_severity = Severity.LOW
        offending_params: list[dict[str, Any]] = []

        for param in sorted(
            (p for p in endpoint.parameters if isinstance(p, dict)),
            key=lambda p: (str(p.get("in", "")), str(p.get("name", ""))),
        ):
            audited = _audit_parameter(param)
            if audited is None:
                continue
            reason, sev = audited
            issues.append(reason)
            offending_params.append(param)
            if sev == Severity.MEDIUM:
                highest_severity = Severity.MEDIUM

        if not issues:
            return []

        url = f"{config.target_url.rstrip('/')}/{endpoint.path.lstrip('/')}"
        excerpt = json.dumps(offending_params, sort_keys=True)[:200]
        return [
            Finding(
                check_id=self.check_id,
                endpoint=f"{endpoint.method} {endpoint.path}",
                severity=highest_severity,
                title="Unvalidated OpenAPI Parameter Definition Detected",
                description="; ".join(issues) + ".",
                evidence=Evidence(
                    request_method=endpoint.method,
                    request_url=url,
                    request_headers={},
                    response_status=0,
                    response_body_excerpt=redact_secrets(excerpt),
                ),
                remediation=self.remediation,
            )
        ]

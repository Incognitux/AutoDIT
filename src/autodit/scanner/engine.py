"""Scan orchestrator module."""

import requests

import autodit.scanner.checks  # noqa: F401 - ensure checks register
from autodit.models import (
    STATE_CHANGING_METHODS,
    Endpoint,
    Finding,
    ScanConfig,
    ScanError,
    ScanResult,
)
from autodit.scanner.base_check import CheckRegistry
from autodit.scanner.http_client import SafeHttpClient, redact_secrets


def execute_scan(endpoints: list[Endpoint], config: ScanConfig) -> ScanResult:
    """Execute all registered checks deterministically and record any check errors."""
    all_findings: list[Finding] = []
    all_errors: list[ScanError] = []
    checks = [check_cls() for check_cls in CheckRegistry.get_all()]
    checks_attempted = 0
    checks_succeeded = 0

    # Sort endpoints deterministically by path and HTTP method
    sorted_endpoints = sorted(endpoints, key=lambda ep: (ep.path, ep.method))

    warnings: list[str] = []
    with SafeHttpClient(allow_remote=config.allow_remote, timeout=config.timeout) as client:
        for endpoint in sorted_endpoints:
            if (
                not config.allow_state_changing
                and endpoint.method.upper() in STATE_CHANGING_METHODS
            ):
                continue
            for check in checks:
                if (
                    config.enabled_checks is not None
                    and check.check_id not in config.enabled_checks
                ):
                    continue
                if not check.is_applicable(endpoint, config):
                    continue
                checks_attempted += 1
                try:
                    findings = check.run(endpoint, config, client=client)
                except (requests.RequestException, ValueError, TypeError, KeyError) as exc:
                    all_errors.append(
                        ScanError(
                            endpoint=f"{endpoint.method} {endpoint.path}",
                            check_id=check.check_id,
                            message=redact_secrets(str(exc)),
                        )
                    )
                else:
                    checks_succeeded += 1
                    all_findings.extend(findings)

        if client.observed_statuses and all(code == 404 for code in client.observed_statuses):
            warnings.append(
                "Loaded OpenAPI spec does not match target: all probed endpoints returned HTTP 404."
            )

    return ScanResult(
        findings=sorted(all_findings, key=lambda f: (f.endpoint, f.check_id, f.title)),
        errors=sorted(all_errors, key=lambda e: (e.endpoint, e.check_id, e.message)),
        warnings=warnings,
        checks_attempted=checks_attempted,
        checks_succeeded=checks_succeeded,
        requests_sent=client.requests_sent,
    )


def run_scan(endpoints: list[Endpoint], config: ScanConfig) -> list[Finding]:
    """Execute all registered checks against the parsed endpoints deterministically."""
    return execute_scan(endpoints, config).findings

"""JSON, Markdown, and SARIF v2.1.0 report formatters."""

import json
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from autodit import __version__
from autodit.models import Finding, ScanError, Severity

_SARIF_SCHEMA = (
    "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/main/"
    "sarif-2.1/schema/sarif-schema-2.1.0.json"
)
_SARIF_LEVEL_MAP = {
    Severity.CRITICAL: "error",
    Severity.HIGH: "error",
    Severity.MEDIUM: "warning",
    Severity.LOW: "note",
}


def summarize_findings(findings: list[Finding]) -> dict[str, int]:
    """Return deterministic finding counts ordered from CRITICAL to LOW."""
    counts = {
        Severity.CRITICAL.value: 0,
        Severity.HIGH.value: 0,
        Severity.MEDIUM.value: 0,
        Severity.LOW.value: 0,
    }
    for finding in findings:
        key = finding.severity.value
        counts[key] = counts.get(key, 0) + 1
    return counts


def render_json(
    findings: list[Finding],
    *,
    errors: list[ScanError] | None = None,
    scan_status: str = "completed",
    include_timestamp: bool = False,
) -> str:
    """Render findings, scan status, and severity summary as deterministic formatted JSON."""
    error_list = errors or []
    summary: dict[str, Any] = {
        "status": scan_status,
        "total": len(findings),
        "by_severity": summarize_findings(findings),
        "error_count": len(error_list),
    }
    if include_timestamp:
        summary["generated_at"] = datetime.now(tz=UTC).isoformat()

    payload: dict[str, Any] = {
        "summary": summary,
        "findings": [
            {
                "check_id": f.check_id,
                "endpoint": f.endpoint,
                "severity": f.severity.value,
                "title": f.title,
                "description": f.description,
                "evidence": {
                    "request_method": f.evidence.request_method,
                    "request_url": f.evidence.request_url,
                    "request_headers": f.evidence.request_headers,
                    "response_status": f.evidence.response_status,
                    "response_body_excerpt": f.evidence.response_body_excerpt,
                },
                "remediation": f.remediation,
            }
            for f in findings
        ],
    }
    if error_list:
        payload["errors"] = [
            {
                "endpoint": err.endpoint,
                "check_id": err.check_id,
                "message": err.message,
            }
            for err in error_list
        ]
    return json.dumps(payload, indent=2)


def render_markdown(
    findings: list[Finding],
    *,
    errors: list[ScanError] | None = None,
    scan_status: str = "completed",
    include_timestamp: bool = False,
) -> str:
    """Render findings, scan status, and severity summary as deterministic Markdown."""
    error_list = errors or []
    counts = summarize_findings(findings)
    breakdown = " | ".join(f"{sev}: {counts[sev]}" for sev in ("CRITICAL", "HIGH", "MEDIUM", "LOW"))
    lines = [
        "# AutoDIT Security Audit Report",
        "",
        f"Scan Status: {scan_status.upper()}",
        f"Total Findings: {len(findings)}",
        f"Severity Breakdown: {breakdown}",
    ]
    if error_list:
        lines.append(f"Errors: {len(error_list)}")
    if include_timestamp:
        lines.append(f"Generated At: {datetime.now(tz=UTC).isoformat()}")
    lines.append("")

    if not findings and not error_list:
        lines.append("No security vulnerabilities detected.")
        return "\n".join(lines)

    if not findings and error_list:
        lines.append(
            "Scan did not complete cleanly; zero findings does not indicate absence of vulnerabilities."
        )
        lines.append("")

    for f in findings:
        lines.extend(
            [
                f"### [{f.severity.value}] {f.title} (`{f.check_id}`)",
                "",
                f"- **Endpoint**: `{f.endpoint}`",
                f"- **Description**: {f.description}",
                f"- **Evidence**: HTTP {f.evidence.response_status} from `{f.evidence.request_method} {f.evidence.request_url}`",
            ]
        )
        if f.evidence.response_body_excerpt:
            lines.append(f"  > `{f.evidence.response_body_excerpt.strip()}`")
        lines.extend(
            [
                f"- **Remediation**: {f.remediation}",
                "",
            ]
        )

    if error_list:
        lines.extend(["## Scan Errors", ""])
        for err in error_list:
            lines.append(f"- `{err.endpoint}` ({err.check_id}): {err.message}")

    return "\n".join(lines)


def _normalize_artifact_uri(spec_path: Path | str | None) -> str:
    if spec_path is None:
        return "openapi.yaml"
    path_obj = Path(spec_path)
    return path_obj.name if path_obj.is_absolute() else path_obj.as_posix()


def render_sarif(
    findings: list[Finding],
    *,
    errors: list[ScanError] | None = None,
    scan_status: str = "completed",
    include_timestamp: bool = False,
    spec_path: Path | str | None = None,
) -> str:
    """Render findings and scan status as deterministic SARIF v2.1.0 JSON."""
    error_list = errors or []
    artifact_uri = _normalize_artifact_uri(spec_path)

    rules_by_id: dict[str, dict[str, Any]] = {}
    for f in findings:
        if f.check_id not in rules_by_id:
            rules_by_id[f.check_id] = {
                "id": f.check_id,
                "name": f.title,
                "shortDescription": {"text": f.title},
                "help": {"text": f.remediation},
                "properties": {"tags": ["security", "api"]},
            }

    results: list[dict[str, Any]] = []
    for f in findings:
        results.append(
            {
                "ruleId": f.check_id,
                "level": _SARIF_LEVEL_MAP.get(f.severity, "warning"),
                "message": {
                    "text": (
                        f"[{f.severity.value}] {f.title} on {f.endpoint}: {f.description} "
                        f"Evidence: HTTP {f.evidence.response_status} "
                        f"({f.evidence.request_method} {f.evidence.request_url}). "
                        f"Remediation: {f.remediation}"
                    )
                },
                "locations": [
                    {
                        "physicalLocation": {"artifactLocation": {"uri": artifact_uri}},
                        "logicalLocations": [
                            {"fullyQualifiedName": f.endpoint, "kind": "endpoint"}
                        ],
                    }
                ],
                "properties": {
                    "severity": f.severity.value,
                    "endpoint": f.endpoint,
                    "response_status": f.evidence.response_status,
                    "request_headers": f.evidence.request_headers,
                    "response_body_excerpt": f.evidence.response_body_excerpt,
                },
            }
        )

    invocation: dict[str, Any] = {
        "executionSuccessful": len(error_list) == 0,
        "properties": {
            "scan_status": scan_status,
            "summary": summarize_findings(findings),
            "error_count": len(error_list),
        },
    }
    if include_timestamp:
        invocation["endTimeUtc"] = datetime.now(tz=UTC).isoformat()
    if error_list:
        invocation["toolExecutionNotifications"] = [
            {
                "level": "error",
                "message": {"text": f"{err.endpoint} ({err.check_id}): {err.message}"},
            }
            for err in error_list
        ]

    sarif_payload: dict[str, Any] = {
        "$schema": _SARIF_SCHEMA,
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "AutoDIT",
                        "version": __version__,
                        "informationUri": "https://github.com/Incognitux/AutoDIT",
                        "rules": [rules_by_id[k] for k in sorted(rules_by_id)],
                    }
                },
                "invocations": [invocation],
                "results": results,
            }
        ],
    }
    return json.dumps(sarif_payload, indent=2)

"""JSON and Markdown report formatters."""

import json
from datetime import UTC, datetime
from typing import Any

from autodit.models import Finding, Severity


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


def render_json(findings: list[Finding], *, include_timestamp: bool = False) -> str:
    """Render findings and severity summary as deterministic formatted JSON."""
    summary: dict[str, Any] = {
        "total": len(findings),
        "by_severity": summarize_findings(findings),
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
    return json.dumps(payload, indent=2)


def render_markdown(findings: list[Finding], *, include_timestamp: bool = False) -> str:
    """Render findings and severity summary as deterministic Markdown."""
    counts = summarize_findings(findings)
    breakdown = " | ".join(f"{sev}: {counts[sev]}" for sev in ("CRITICAL", "HIGH", "MEDIUM", "LOW"))
    lines = [
        "# AutoDIT Security Audit Report",
        "",
        f"Total Findings: {len(findings)}",
        f"Severity Breakdown: {breakdown}",
    ]
    if include_timestamp:
        lines.append(f"Generated At: {datetime.now(tz=UTC).isoformat()}")
    lines.append("")

    if not findings:
        lines.append("No security vulnerabilities detected.")
        return "\n".join(lines)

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

    return "\n".join(lines)

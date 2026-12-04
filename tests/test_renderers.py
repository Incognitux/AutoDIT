"""Unit tests for deterministic JSON/Markdown renderers and severity summaries."""

import json

from autodit.models import Evidence, Finding, ScanError, Severity
from autodit.reporting.renderers import (
    render_json,
    render_markdown,
    render_sarif,
    summarize_findings,
)


def _make_finding(severity: Severity, check_id: str = "AUTH-001") -> Finding:
    return Finding(
        check_id=check_id,
        endpoint="GET /api/v1/items",
        severity=severity,
        title=f"{severity.value} Finding",
        description="Finding description.",
        evidence=Evidence(
            request_method="GET",
            request_url="http://127.0.0.1:5050/api/v1/items",
            response_status=200,
            response_body_excerpt='{"ok": true}',
        ),
        remediation="Fix issue.",
    )


def test_summarize_findings_counts_all_severities() -> None:
    findings = [
        _make_finding(Severity.CRITICAL),
        _make_finding(Severity.HIGH),
        _make_finding(Severity.HIGH, check_id="DATA-001"),
        _make_finding(Severity.LOW, check_id="RATE-001"),
    ]
    assert summarize_findings(findings) == {
        "CRITICAL": 1,
        "HIGH": 2,
        "MEDIUM": 0,
        "LOW": 1,
    }


def test_render_json_and_markdown_deterministic_by_default() -> None:
    findings = [_make_finding(Severity.CRITICAL), _make_finding(Severity.MEDIUM, "DATA-001")]

    json_one = render_json(findings)
    json_two = render_json(findings)
    assert json_one == json_two

    parsed = json.loads(json_one)
    assert "generated_at" not in parsed["summary"]
    assert parsed["summary"]["total"] == 2
    assert parsed["summary"]["by_severity"] == {
        "CRITICAL": 1,
        "HIGH": 0,
        "MEDIUM": 1,
        "LOW": 0,
    }

    md_one = render_markdown(findings)
    md_two = render_markdown(findings)
    assert md_one == md_two
    assert "Severity Breakdown: CRITICAL: 1 | HIGH: 0 | MEDIUM: 1 | LOW: 0" in md_one
    assert "Generated At:" not in md_one


def test_renderers_include_timestamp_only_when_requested() -> None:
    findings = [_make_finding(Severity.LOW)]

    parsed = json.loads(render_json(findings, include_timestamp=True))
    assert "generated_at" in parsed["summary"]

    md = render_markdown(findings, include_timestamp=True)
    assert "Generated At:" in md


def test_renderers_explicit_error_status_never_reports_clean() -> None:
    err = ScanError(endpoint="GET /api/v1/items", check_id="DATA-001", message="Connection refused")

    parsed = json.loads(render_json([], errors=[err], scan_status="failed"))
    assert parsed["summary"]["status"] == "failed"
    assert parsed["summary"]["error_count"] == 1
    assert parsed["errors"][0]["check_id"] == "DATA-001"

    md = render_markdown([], errors=[err], scan_status="failed")
    assert "Scan Status: FAILED" in md
    assert "No security vulnerabilities detected." not in md
    assert "## Scan Errors" in md


def test_render_sarif_schema_levels_determinism_and_errors() -> None:
    findings = [
        _make_finding(Severity.CRITICAL, check_id="AUTH-001"),
        _make_finding(Severity.MEDIUM, check_id="DATA-001"),
        _make_finding(Severity.LOW, check_id="HEADERS-001"),
    ]
    sarif_one = render_sarif(findings, spec_path="vuln_api/openapi.yaml")
    sarif_two = render_sarif(findings, spec_path="vuln_api/openapi.yaml")
    assert sarif_one == sarif_two

    parsed = json.loads(sarif_one)
    assert parsed["version"] == "2.1.0"
    run = parsed["runs"][0]
    assert run["tool"]["driver"]["name"] == "AutoDIT"
    assert [r["id"] for r in run["tool"]["driver"]["rules"]] == [
        "AUTH-001",
        "DATA-001",
        "HEADERS-001",
    ]
    assert [res["level"] for res in run["results"]] == ["error", "warning", "note"]
    assert run["results"][0]["locations"][0]["physicalLocation"]["artifactLocation"]["uri"] == (
        "vuln_api/openapi.yaml"
    )
    assert "endTimeUtc" not in run["invocations"][0]

    err = ScanError(endpoint="GET /api/v1/items", check_id="RATE-001", message="Timed out")
    err_sarif = json.loads(
        render_sarif([], errors=[err], scan_status="failed", include_timestamp=True)
    )
    inv = err_sarif["runs"][0]["invocations"][0]
    assert inv["executionSuccessful"] is False
    assert "endTimeUtc" in inv
    assert inv["toolExecutionNotifications"][0]["level"] == "error"

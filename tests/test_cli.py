"""Tests for the AutoDIT Click CLI."""

import json
from pathlib import Path
from unittest.mock import patch

from click.testing import CliRunner

from autodit.cli import cli
from autodit.models import Evidence, Finding, ScanResult, Severity


def _sample_spec(tmp_path: Path) -> Path:
    spec = tmp_path / "openapi.yaml"
    spec.write_text(
        """
openapi: 3.0.3
info:
  title: Sample API
  version: 1.0.0
paths:
  /api/v1/items:
    get:
      summary: List items
      responses:
        '200':
          description: OK
""".strip(),
        encoding="utf-8",
    )
    return spec


def _sample_finding(severity: Severity = Severity.HIGH) -> Finding:
    return Finding(
        check_id="AUTH-001",
        endpoint="GET /api/v1/items",
        severity=severity,
        title="Broken Authentication Detected",
        description="Protected endpoint accessible without authorization credentials.",
        evidence=Evidence(
            request_method="GET",
            request_url="http://127.0.0.1:5050/api/v1/items",
            response_status=200,
            response_body_excerpt='{"ok": true}',
        ),
        remediation="Enforce strict authentication middleware.",
    )


def test_cli_scan_markdown_stdout(tmp_path: Path) -> None:
    spec = _sample_spec(tmp_path)
    runner = CliRunner()

    with patch("autodit.cli.execute_scan", return_value=ScanResult(findings=[_sample_finding()])):
        result = runner.invoke(cli, ["scan", str(spec), "--target", "http://127.0.0.1:5050"])

    assert result.exit_code == 0
    assert "# AutoDIT Security Audit Report" in result.output
    assert "AUTH-001" in result.output


def test_cli_scan_json_stdout(tmp_path: Path) -> None:
    spec = _sample_spec(tmp_path)
    runner = CliRunner()

    with patch("autodit.cli.execute_scan", return_value=ScanResult(findings=[_sample_finding()])):
        result = runner.invoke(
            cli,
            ["scan", str(spec), "--target", "http://127.0.0.1:5050", "--format", "json"],
        )

    assert result.exit_code == 0
    payload = json.loads(result.output)
    assert payload["summary"] == {
        "status": "completed",
        "total": 1,
        "by_severity": {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 0, "LOW": 0},
        "error_count": 0,
    }
    assert len(payload["findings"]) == 1
    assert payload["findings"][0]["check_id"] == "AUTH-001"
    assert payload["findings"][0]["severity"] == "HIGH"


def test_cli_scan_output_file(tmp_path: Path) -> None:
    spec = _sample_spec(tmp_path)
    out_file = tmp_path / "reports" / "audit.json"
    runner = CliRunner()

    with patch("autodit.cli.execute_scan", return_value=ScanResult(findings=[])):
        result = runner.invoke(
            cli,
            [
                "scan",
                str(spec),
                "--target",
                "http://localhost:5050",
                "--format",
                "json",
                "--output",
                str(out_file),
            ],
        )

    assert result.exit_code == 0
    assert out_file.exists()
    assert json.loads(out_file.read_text(encoding="utf-8")) == {
        "summary": {
            "status": "completed",
            "total": 0,
            "by_severity": {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0},
            "error_count": 0,
        },
        "findings": [],
    }


def test_cli_scan_fail_on_threshold(tmp_path: Path) -> None:
    spec = _sample_spec(tmp_path)
    runner = CliRunner()

    with patch(
        "autodit.cli.execute_scan",
        return_value=ScanResult(findings=[_sample_finding(Severity.HIGH)]),
    ):
        fail_result = runner.invoke(
            cli,
            ["scan", str(spec), "--target", "http://127.0.0.1:5050", "--fail-on", "medium"],
        )
        pass_result = runner.invoke(
            cli,
            ["scan", str(spec), "--target", "http://127.0.0.1:5050", "--fail-on", "critical"],
        )

    assert fail_result.exit_code == 1
    assert pass_result.exit_code == 0


def test_cli_scan_rejects_remote_without_flag(tmp_path: Path) -> None:
    spec = _sample_spec(tmp_path)
    runner = CliRunner()

    result = runner.invoke(cli, ["scan", str(spec), "--target", "https://example.com"])

    assert result.exit_code != 0
    assert "--allow-remote" in result.output


def test_cli_scan_allows_remote_with_flag(tmp_path: Path) -> None:
    spec = _sample_spec(tmp_path)
    runner = CliRunner()

    with patch("autodit.cli.execute_scan", return_value=ScanResult(findings=[])):
        result = runner.invoke(
            cli,
            ["scan", str(spec), "--target", "https://example.com", "--allow-remote"],
        )

    assert result.exit_code == 0
    assert "No security vulnerabilities detected." in result.output


def test_cli_scan_invalid_spec_exits_nonzero(tmp_path: Path) -> None:
    bad_spec = tmp_path / "bad.yaml"
    bad_spec.write_text("not: [valid: openapi", encoding="utf-8")
    runner = CliRunner()

    result = runner.invoke(cli, ["scan", str(bad_spec), "--target", "http://127.0.0.1:5050"])

    assert result.exit_code != 0
    assert "Failed to parse OpenAPI spec" in result.output


def test_cli_scan_passes_role_tokens_and_roles_file(tmp_path: Path) -> None:
    spec = _sample_spec(tmp_path)
    roles_file = tmp_path / "roles.json"
    roles_file.write_text('[{"name": "extra", "token": "ext-tok", "privilege": "low"}]')
    runner = CliRunner()
    captured_configs = []

    def _fake_execute_scan(_endpoints: list[object], config: object) -> ScanResult:
        captured_configs.append(config)
        return ScanResult(findings=[])

    with patch("autodit.cli.execute_scan", side_effect=_fake_execute_scan):
        result = runner.invoke(
            cli,
            [
                "scan",
                str(spec),
                "--target",
                "http://127.0.0.1:5050",
                "--token",
                "tok-user",
                "--low-priv-token",
                "tok-low",
                "--alt-user-token",
                "tok-alt",
                "--admin-token",
                "tok-admin",
                "--roles-file",
                str(roles_file),
            ],
        )

    assert result.exit_code == 0
    assert len(captured_configs) == 1
    roles = captured_configs[0].roles
    assert [(r.name, r.privilege) for r in roles] == [
        ("extra", "low"),
        ("user", "user"),
        ("low_priv", "low"),
        ("alt_user", "alt_user"),
        ("admin", "admin"),
    ]


def test_cli_scan_invalid_roles_file_exits_nonzero(tmp_path: Path) -> None:
    spec = _sample_spec(tmp_path)
    bad_roles = tmp_path / "bad_roles.json"
    bad_roles.write_text('{"not": "a list"}', encoding="utf-8")
    runner = CliRunner()

    result = runner.invoke(
        cli,
        [
            "scan",
            str(spec),
            "--target",
            "http://127.0.0.1:5050",
            "--roles-file",
            str(bad_roles),
        ],
    )

    assert result.exit_code != 0
    assert "Failed to load roles file" in result.output


def test_cli_scan_state_changing_and_rate_burst_flags(tmp_path: Path) -> None:
    spec = _sample_spec(tmp_path)
    runner = CliRunner()
    captured_configs = []

    def _fake_execute_scan(_endpoints: list[object], config: object) -> ScanResult:
        captured_configs.append(config)
        return ScanResult(findings=[])

    with patch("autodit.cli.execute_scan", side_effect=_fake_execute_scan):
        result = runner.invoke(
            cli,
            [
                "scan",
                str(spec),
                "--target",
                "http://127.0.0.1:5050",
                "--allow-state-changing",
                "--rate-burst",
                "15",
            ],
        )

    assert result.exit_code == 0
    assert captured_configs[0].allow_state_changing is True
    assert captured_configs[0].rate_limit_burst == 15


def test_cli_scan_include_timestamp_flag(tmp_path: Path) -> None:
    spec = _sample_spec(tmp_path)
    runner = CliRunner()

    with patch("autodit.cli.execute_scan", return_value=ScanResult(findings=[_sample_finding()])):
        result = runner.invoke(
            cli,
            [
                "scan",
                str(spec),
                "--target",
                "http://127.0.0.1:5050",
                "--format",
                "json",
                "--include-timestamp",
            ],
        )

    assert result.exit_code == 0
    payload = json.loads(result.output)
    assert "generated_at" in payload["summary"]


def test_cli_scan_sarif_stdout(tmp_path: Path) -> None:
    spec = _sample_spec(tmp_path)
    runner = CliRunner()

    with patch(
        "autodit.cli.execute_scan",
        return_value=ScanResult(findings=[_sample_finding(Severity.HIGH)]),
    ):
        result = runner.invoke(
            cli,
            ["scan", str(spec), "--target", "http://127.0.0.1:5050", "--format", "sarif"],
        )

    assert result.exit_code == 0
    sarif = json.loads(result.output)
    assert sarif["version"] == "2.1.0"
    assert sarif["runs"][0]["results"][0]["ruleId"] == "AUTH-001"
    assert sarif["runs"][0]["results"][0]["level"] == "error"


def test_cli_scan_html_and_pdf_export_and_ui_validation(tmp_path: Path) -> None:
    spec = _sample_spec(tmp_path)
    runner = CliRunner()

    with patch(
        "autodit.cli.execute_scan",
        return_value=ScanResult(findings=[_sample_finding(Severity.HIGH)]),
    ):
        html_res = runner.invoke(
            cli,
            ["scan", str(spec), "--target", "http://127.0.0.1:5050", "--format", "html"],
        )
        assert html_res.exit_code == 0
        assert "<!DOCTYPE html>" in html_res.output
        assert "AUTH-001" in html_res.output

        pdf_no_out = runner.invoke(
            cli,
            ["scan", str(spec), "--target", "http://127.0.0.1:5050", "--format", "pdf"],
        )
        assert pdf_no_out.exit_code != 0
        assert "PDF format requires --output" in pdf_no_out.output

        pdf_path = tmp_path / "out" / "report.pdf"
        pdf_res = runner.invoke(
            cli,
            [
                "scan",
                str(spec),
                "--target",
                "http://127.0.0.1:5050",
                "--format",
                "pdf",
                "--output",
                str(pdf_path),
            ],
        )
        assert pdf_res.exit_code == 0
        assert pdf_path.exists()
        assert pdf_path.read_bytes().startswith(b"%PDF-1.4\n")

    ui_help = runner.invoke(cli, ["ui", "--help"])
    assert ui_help.exit_code == 0
    assert "--no-browser" in ui_help.output

    with patch("autodit.ui.server.serve_ui") as serve_ui_mock:
        ui_wildcard = runner.invoke(
            cli, ["ui", "--host", "0.0.0.0", "--port", "8099", "--no-browser"]
        )
    assert ui_wildcard.exit_code == 0
    assert "WARNING" in ui_wildcard.output
    assert "0.0.0.0" in ui_wildcard.output
    serve_ui_mock.assert_called_once_with(host="0.0.0.0", port=8099)

    ui_remote_host = runner.invoke(cli, ["ui", "--host", "10.0.0.5", "--no-browser"])
    assert ui_remote_host.exit_code != 0
    assert "Refusing to bind" in ui_remote_host.output


def test_cli_scan_prints_spec_mismatch_warning_to_stderr(tmp_path: Path) -> None:
    spec = _sample_spec(tmp_path)
    runner = CliRunner()

    warning_result = ScanResult(
        findings=[],
        warnings=[
            "Loaded OpenAPI spec does not match target: all probed endpoints returned HTTP 404."
        ],
    )
    with patch("autodit.cli.execute_scan", return_value=warning_result):
        result = runner.invoke(
            cli,
            ["scan", str(spec), "--target", "http://127.0.0.1:5050", "--format", "json"],
        )

    assert result.exit_code == 0
    assert "Warning: Loaded OpenAPI spec does not match target" in result.stderr
    assert json.loads(result.stdout)["findings"] == []

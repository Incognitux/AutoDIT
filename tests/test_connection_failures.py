"""Regression tests for unreachable hosts, connection refusal, timeouts, and malformed responses."""

import json
import socket
import threading
import time
from collections.abc import Iterator
from pathlib import Path

import pytest
import requests
import uvicorn
from click.testing import CliRunner
from fastapi import FastAPI
from fastapi.responses import JSONResponse, Response

from autodit.cli import cli
from autodit.models import Endpoint, ScanConfig
from autodit.scanner.engine import execute_scan


def _unused_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


def _write_spec(tmp_path: Path, paths_yaml: str) -> Path:
    spec = tmp_path / "openapi.yaml"
    spec.write_text(
        f"openapi: 3.0.3\ninfo:\n  title: Failure Test API\n  version: '1.0'\npaths:\n{paths_yaml}",
        encoding="utf-8",
    )
    return spec


def test_cli_connection_refused_returns_failed_status_and_nonzero_exit(tmp_path: Path) -> None:
    port = _unused_port()
    spec = _write_spec(
        tmp_path,
        """  /api/v1/items:
    get:
      summary: Items
      responses:
        '200':
          description: OK
""",
    )
    runner = CliRunner()
    result = runner.invoke(
        cli,
        ["scan", str(spec), "--target", f"http://127.0.0.1:{port}", "--format", "json"],
    )

    assert result.exit_code == 2
    payload = json.loads(result.stdout)
    assert payload["summary"]["status"] == "failed"
    assert payload["summary"]["error_count"] > 0
    assert payload["findings"] == []
    assert len(payload["errors"]) > 0
    assert "Scan failed:" in result.stderr

    md_result = runner.invoke(
        cli,
        ["scan", str(spec), "--target", f"http://127.0.0.1:{port}", "--format", "markdown"],
    )
    assert md_result.exit_code == 2
    assert "Scan Status: FAILED" in md_result.output
    assert "No security vulnerabilities detected." not in md_result.output


@pytest.fixture
def flaky_api_url() -> Iterator[str]:
    app = FastAPI(title="Flaky Test API")

    @app.get("/api/v1/ok")
    def ok_route() -> JSONResponse:
        return JSONResponse(
            status_code=200,
            content={"ok": True},
            headers={
                "X-RateLimit-Limit": "100",
                "X-RateLimit-Remaining": "99",
                "X-Content-Type-Options": "nosniff",
                "Cache-Control": "no-store",
            },
        )

    @app.get("/api/v1/vuln-admin")
    def vuln_admin_route() -> JSONResponse:
        return JSONResponse(
            status_code=200,
            content={"admin": True},
            headers={
                "X-RateLimit-Limit": "100",
                "X-RateLimit-Remaining": "99",
                "X-Content-Type-Options": "nosniff",
                "Cache-Control": "no-store",
            },
        )

    @app.get("/api/v1/timeout")
    def timeout_route() -> JSONResponse:
        time.sleep(0.35)
        return JSONResponse(status_code=200, content={"ok": True})

    @app.get("/api/v1/bad-json")
    def bad_json_route() -> Response:
        return Response(
            content="{broken-json",
            status_code=200,
            media_type="application/json",
            headers={
                "X-RateLimit-Limit": "100",
                "X-RateLimit-Remaining": "99",
                "X-Content-Type-Options": "nosniff",
                "Cache-Control": "no-store",
            },
        )

    port = _unused_port()
    config = uvicorn.Config(app, host="127.0.0.1", port=port, log_level="error")
    server = uvicorn.Server(config)
    thread = threading.Thread(target=server.run, daemon=True)
    thread.start()

    base_url = f"http://127.0.0.1:{port}"
    deadline = time.monotonic() + 5.0
    while time.monotonic() < deadline:
        try:
            requests.get(f"{base_url}/api/v1/ok", timeout=0.5)
            break
        except requests.RequestException:
            time.sleep(0.05)
    else:
        server.should_exit = True
        thread.join(timeout=2.0)
        raise RuntimeError("flaky test server failed to start")

    try:
        yield base_url
    finally:
        server.should_exit = True
        thread.join(timeout=5.0)


def test_partial_timeout_and_malformed_json_produce_incomplete_status(
    flaky_api_url: str,
    tmp_path: Path,
) -> None:
    endpoints = [
        Endpoint(method="GET", path="/api/v1/ok"),
        Endpoint(method="GET", path="/api/v1/timeout"),
        Endpoint(method="GET", path="/api/v1/bad-json"),
    ]
    result = execute_scan(
        endpoints,
        ScanConfig(target_url=flaky_api_url, timeout=0.05),
    )

    assert result.status == "incomplete"
    assert result.checks_succeeded > 0
    assert any(e.endpoint == "GET /api/v1/timeout" for e in result.errors)
    assert any(
        e.endpoint == "GET /api/v1/bad-json" and e.check_id == "DATA-001" for e in result.errors
    )

    spec = _write_spec(
        tmp_path,
        """  /api/v1/ok:
    get:
      summary: OK
      responses:
        '200':
          description: OK
  /api/v1/bad-json:
    get:
      summary: Bad JSON
      responses:
        '200':
          description: OK
""",
    )
    cli_result = CliRunner().invoke(
        cli,
        ["scan", str(spec), "--target", flaky_api_url, "--format", "json"],
    )
    assert cli_result.exit_code == 2
    payload = json.loads(cli_result.stdout)
    assert payload["summary"]["status"] == "incomplete"
    assert any(err["check_id"] == "DATA-001" for err in payload["errors"])
    assert "Scan incomplete:" in cli_result.stderr


def test_malformed_wire_http_response_produces_failed_status() -> None:
    port = _unused_port()
    server_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    server_sock.bind(("127.0.0.1", port))
    server_sock.listen(5)

    stop_event = threading.Event()

    def _serve_garbage() -> None:
        server_sock.settimeout(0.2)
        while not stop_event.is_set():
            try:
                conn, _ = server_sock.accept()
            except TimeoutError:
                continue
            with conn:
                conn.recv(1024)
                conn.sendall(b"NOT_VALID_HTTP\r\n\r\n")

    thread = threading.Thread(target=_serve_garbage, daemon=True)
    thread.start()
    try:
        result = execute_scan(
            [Endpoint(method="GET", path="/api/v1/items")],
            ScanConfig(target_url=f"http://127.0.0.1:{port}", timeout=1.0),
        )
    finally:
        stop_event.set()
        thread.join(timeout=2.0)
        server_sock.close()

    assert result.status == "failed"
    assert len(result.errors) >= 1


def test_incomplete_scan_retains_findings_from_successful_checks(
    flaky_api_url: str,
    tmp_path: Path,
) -> None:
    spec = _write_spec(
        tmp_path,
        """  /api/v1/vuln-admin:
    get:
      summary: Vulnerable Admin
      security:
        - BearerAuth: []
      responses:
        '200':
          description: OK
  /api/v1/bad-json:
    get:
      summary: Bad JSON
      responses:
        '200':
          description: OK
""",
    )
    cli_result = CliRunner().invoke(
        cli,
        ["scan", str(spec), "--target", flaky_api_url, "--format", "json"],
    )
    assert cli_result.exit_code == 2
    payload = json.loads(cli_result.stdout)
    assert payload["summary"]["status"] == "incomplete"
    assert payload["summary"]["total"] == 1
    assert payload["summary"]["error_count"] == 1
    assert payload["findings"][0]["check_id"] == "AUTH-001"
    assert payload["findings"][0]["endpoint"] == "GET /api/v1/vuln-admin"

    md_result = CliRunner().invoke(
        cli,
        ["scan", str(spec), "--target", flaky_api_url, "--format", "markdown"],
    )
    assert md_result.exit_code == 2
    assert "Scan Status: INCOMPLETE" in md_result.stdout
    assert "Total Findings: 1" in md_result.stdout
    assert "AUTH-001" in md_result.stdout
    assert "## Scan Errors" in md_result.stdout


def test_execute_scan_isolates_unexpected_schema_type_error() -> None:
    from unittest.mock import MagicMock, patch

    malformed_ep = Endpoint(
        method="GET",
        path="/api/v1/broken",
        response_schemas={"200": {"content": {"application/json": {"schema": "bad"}}}},
    )
    ok_resp = MagicMock()
    ok_resp.status_code = 200
    ok_resp.text = '{"ok": true}'
    ok_resp.headers = {"X-RateLimit-Limit": "10"}

    with (
        patch("autodit.scanner.http_client.requests.Session.request", return_value=ok_resp),
        patch(
            "autodit.scanner.checks.data.extract_declared_properties",
            side_effect=TypeError("unexpected schema node"),
        ),
    ):
        result = execute_scan([malformed_ep], ScanConfig(target_url="http://127.0.0.1:5050"))

    assert result.status == "incomplete"
    assert result.checks_succeeded >= 1
    assert any(
        err.check_id == "DATA-001" and "unexpected schema node" in err.message
        for err in result.errors
    )

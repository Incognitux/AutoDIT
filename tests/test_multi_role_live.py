"""Live HTTP multi-role BFLA and BOLA/IDOR validation tests."""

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
from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse

from autodit.cli import cli
from autodit.models import Endpoint, RoleContext, ScanConfig
from autodit.reporting.prioritizer import prioritize_findings
from autodit.reporting.renderers import render_json, render_markdown
from autodit.scanner.engine import run_scan

TOKENS = {
    "tok-low-secret": {"user": "intern", "privilege": "low"},
    "tok-user-a-secret": {"user": "alice", "privilege": "user"},
    "tok-user-b-secret": {"user": "bob", "privilege": "alt_user"},
    "tok-admin-secret": {"user": "root_admin", "privilege": "admin"},
}

ACCOUNTS = {
    1: {"id": 1, "owner": "alice", "balance": 1000},
    2: {"id": 2, "owner": "bob", "balance": 250},
}


def _build_multi_role_app() -> FastAPI:
    app = FastAPI(title="Multi-Role Live Test API")

    def _authenticate(request: Request) -> dict[str, str] | None:
        auth = request.headers.get("Authorization", "")
        if not auth.startswith("Bearer "):
            return None
        return TOKENS.get(auth.removeprefix("Bearer ").strip())

    # Vulnerable BFLA: enforces authentication (401 without token), but allows any role
    @app.get("/api/v1/admin/settings")
    def admin_settings(request: Request) -> JSONResponse:
        ident = _authenticate(request)
        if not ident:
            return JSONResponse(status_code=401, content={"error": "Unauthorized"})
        return JSONResponse(
            status_code=200,
            content={"feature_flags": {"debug_mode": True}},
            headers={"X-RateLimit-Limit": "100", "X-RateLimit-Remaining": "99"},
        )

    # Hardened BFLA: enforces admin privilege (403 for non-admin) and rate-limit headers
    @app.get("/api/v1/hardened/admin/settings")
    def hardened_admin_settings(request: Request) -> JSONResponse:
        rl_headers = {
            "X-RateLimit-Limit": "100",
            "X-RateLimit-Remaining": "99",
            "X-Content-Type-Options": "nosniff",
            "Cache-Control": "no-store",
        }
        ident = _authenticate(request)
        if not ident:
            return JSONResponse(
                status_code=401, content={"error": "Unauthorized"}, headers=rl_headers
            )
        if ident["privilege"] != "admin":
            return JSONResponse(status_code=403, content={"error": "Forbidden"}, headers=rl_headers)
        return JSONResponse(
            status_code=200,
            content={"feature_flags": {"debug_mode": False}},
            headers=rl_headers,
        )

    # Vulnerable BOLA: enforces auth, but any authenticated user can read any account ID
    @app.get("/api/v1/accounts/{account_id}")
    def get_account(account_id: int, request: Request) -> JSONResponse:
        ident = _authenticate(request)
        if not ident:
            return JSONResponse(status_code=401, content={"error": "Unauthorized"})
        acct = ACCOUNTS.get(account_id)
        if not acct:
            return JSONResponse(status_code=404, content={"error": "Not found"})
        return JSONResponse(
            status_code=200,
            content=acct,
            headers={"X-RateLimit-Limit": "100", "X-RateLimit-Remaining": "99"},
        )

    # Hardened BOLA: enforces object ownership (or admin) and rate-limit headers
    @app.get("/api/v1/hardened/accounts/{account_id}")
    def get_hardened_account(account_id: int, request: Request) -> JSONResponse:
        rl_headers = {
            "X-RateLimit-Limit": "100",
            "X-RateLimit-Remaining": "99",
            "X-Content-Type-Options": "nosniff",
            "Cache-Control": "no-store",
        }
        ident = _authenticate(request)
        if not ident:
            return JSONResponse(
                status_code=401, content={"error": "Unauthorized"}, headers=rl_headers
            )
        acct = ACCOUNTS.get(account_id)
        if not acct:
            return JSONResponse(status_code=404, content={"error": "Not found"}, headers=rl_headers)
        if acct["owner"] != ident["user"] and ident["privilege"] != "admin":
            return JSONResponse(status_code=403, content={"error": "Forbidden"}, headers=rl_headers)
        return JSONResponse(
            status_code=200,
            content=acct,
            headers=rl_headers,
        )

    return app


@pytest.fixture
def multi_role_api_url() -> Iterator[str]:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        port = int(sock.getsockname()[1])

    config = uvicorn.Config(_build_multi_role_app(), host="127.0.0.1", port=port, log_level="error")
    server = uvicorn.Server(config)
    thread = threading.Thread(target=server.run, daemon=True)
    thread.start()

    base_url = f"http://127.0.0.1:{port}"
    deadline = time.monotonic() + 5.0
    while time.monotonic() < deadline:
        try:
            requests.get(f"{base_url}/api/v1/admin/settings", timeout=0.5)
            break
        except requests.RequestException:
            time.sleep(0.05)
    else:
        server.should_exit = True
        thread.join(timeout=2.0)
        raise RuntimeError("multi-role test server failed to become ready")

    try:
        yield base_url
    finally:
        server.should_exit = True
        thread.join(timeout=5.0)


def test_live_multi_role_bfla_and_bola_detection_and_redaction(multi_role_api_url: str) -> None:
    endpoints = [
        Endpoint(method="GET", path="/api/v1/admin/settings", auth_required=True),
        Endpoint(method="GET", path="/api/v1/hardened/admin/settings", auth_required=True),
        Endpoint(
            method="GET",
            path="/api/v1/accounts/{account_id}",
            auth_required=True,
            parameters=[{"name": "account_id", "in": "path", "schema": {"type": "integer"}}],
        ),
        Endpoint(
            method="GET",
            path="/api/v1/hardened/accounts/{account_id}",
            auth_required=True,
            parameters=[{"name": "account_id", "in": "path", "schema": {"type": "integer"}}],
        ),
    ]
    roles = [
        RoleContext(
            name="low_priv",
            token="tok-low-secret",
            headers={"Cookie": "session=low-cookie-secret"},
            privilege="low",
        ),
        RoleContext(name="user_a", token="tok-user-a-secret", privilege="user"),
        RoleContext(name="user_b", token="tok-user-b-secret", privilege="alt_user"),
        RoleContext(name="admin", token="tok-admin-secret", privilege="admin"),
    ]
    config = ScanConfig(target_url=multi_role_api_url, roles=roles)

    findings = prioritize_findings(run_scan(endpoints, config))

    observed = {(f.endpoint, f.title) for f in findings}
    assert ("GET /api/v1/admin/settings", "Privilege Escalation (BFLA) Detected") in observed
    assert (
        "GET /api/v1/accounts/{account_id}",
        "Broken Object Level Authorization (BOLA/IDOR) Detected",
    ) in observed

    # Hardened multi-role endpoints must produce zero findings
    assert [f for f in findings if "/hardened/" in f.endpoint] == []

    # Credentials and cookies must never appear in findings or rendered reports
    rendered_json = render_json(findings)
    rendered_md = render_markdown(findings)
    for secret in (*TOKENS.keys(), "low-cookie-secret"):
        assert secret not in rendered_json
        assert secret not in rendered_md


def test_cli_live_multi_role_scan_via_flags(multi_role_api_url: str, tmp_path: Path) -> None:
    spec = tmp_path / "multi_role_openapi.yaml"
    spec.write_text(
        """
openapi: 3.0.3
info:
  title: Multi-Role API
  version: 1.0.0
components:
  securitySchemes:
    BearerAuth:
      type: http
      scheme: bearer
paths:
  /api/v1/admin/settings:
    get:
      summary: Admin Settings
      security:
        - BearerAuth: []
      responses:
        '200':
          description: OK
  /api/v1/hardened/accounts/{account_id}:
    get:
      summary: Hardened Account
      security:
        - BearerAuth: []
      parameters:
        - name: account_id
          in: path
          required: true
          schema:
            type: integer
      responses:
        '200':
          description: OK
""".strip(),
        encoding="utf-8",
    )

    runner = CliRunner()
    result = runner.invoke(
        cli,
        [
            "scan",
            str(spec),
            "--target",
            multi_role_api_url,
            "--format",
            "json",
            "--token",
            "tok-user-a-secret",
            "--low-priv-token",
            "tok-low-secret",
            "--alt-user-token",
            "tok-user-b-secret",
            "--admin-token",
            "tok-admin-secret",
        ],
    )
    assert result.exit_code == 0
    payload = json.loads(result.output)
    assert any(
        f["endpoint"] == "GET /api/v1/admin/settings" and "BFLA" in f["title"]
        for f in payload["findings"]
    )
    assert all("/hardened/" not in f["endpoint"] for f in payload["findings"])
    for secret in TOKENS:
        assert secret not in result.output

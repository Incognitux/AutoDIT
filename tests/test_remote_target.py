"""Validation tests for remote target scanning, URL validation, redirects, and timeouts."""

import json
import socket
import threading
import time
from collections.abc import Iterator
from pathlib import Path
from typing import Any
from unittest.mock import patch

import pytest
import requests
import urllib3.util.connection
import uvicorn
from click.testing import CliRunner
from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse, RedirectResponse

from autodit.cli import cli
from autodit.scanner.http_client import (
    SafeHttpClient,
    is_local_or_private_target,
    validate_target_url,
)


def _build_remote_test_app() -> FastAPI:
    app = FastAPI(title="Controlled Remote Validation Server")

    @app.get("/api/v1/items")
    def list_items(request: Request) -> JSONResponse:
        return JSONResponse(
            status_code=200,
            content={"items": ["ok"], "auth_seen": "Authorization" in request.headers},
            headers={"X-RateLimit-Limit": "100", "X-RateLimit-Remaining": "99"},
        )

    @app.get("/api/v1/redirect-external")
    def redirect_external(target: str) -> RedirectResponse:
        return RedirectResponse(url=target, status_code=302)

    @app.get("/api/v1/redirect-loop")
    def redirect_loop() -> RedirectResponse:
        return RedirectResponse(url="/api/v1/redirect-loop", status_code=302)

    @app.get("/api/v1/slow")
    def slow_endpoint() -> JSONResponse:
        time.sleep(0.35)
        return JSONResponse(status_code=200, content={"ok": True})

    return app


@pytest.fixture
def controlled_server_port() -> Iterator[int]:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        port = int(sock.getsockname()[1])

    config = uvicorn.Config(
        _build_remote_test_app(), host="127.0.0.1", port=port, log_level="error"
    )
    server = uvicorn.Server(config)
    thread = threading.Thread(target=server.run, daemon=True)
    thread.start()

    deadline = time.monotonic() + 5.0
    while time.monotonic() < deadline:
        try:
            requests.get(f"http://127.0.0.1:{port}/api/v1/items", timeout=0.5)
            break
        except requests.RequestException:
            time.sleep(0.05)
    else:
        server.should_exit = True
        thread.join(timeout=2.0)
        raise RuntimeError("controlled server failed to start")

    try:
        yield port
    finally:
        server.should_exit = True
        thread.join(timeout=5.0)


def test_url_scheme_and_local_target_validation() -> None:
    assert is_local_or_private_target("http://127.0.0.1:5050")
    assert is_local_or_private_target("http://localhost:5050")
    assert is_local_or_private_target("http://10.0.0.5:8080")
    assert not is_local_or_private_target("ftp://localhost:5050")
    assert not is_local_or_private_target("http://remote-audit.example:5050")
    assert not is_local_or_private_target("http://93.184.216.34:5050")

    validate_target_url("https://remote-audit.example:8443")
    with pytest.raises(ValueError, match="Invalid target URL"):
        validate_target_url("ftp://localhost:5050")
    with pytest.raises(ValueError, match="Invalid target URL"):
        validate_target_url("not-a-url")


def test_cli_rejects_invalid_scheme_even_with_allow_remote(tmp_path: Path) -> None:
    spec = tmp_path / "openapi.yaml"
    spec.write_text(
        "openapi: 3.0.3\ninfo:\n  title: T\n  version: '1.0'\npaths: {}\n",
        encoding="utf-8",
    )
    runner = CliRunner()
    result = runner.invoke(
        cli,
        ["scan", str(spec), "--target", "ftp://localhost:5050", "--allow-remote"],
    )
    assert result.exit_code != 0
    assert "Invalid target URL" in result.output


def test_allow_remote_against_controlled_non_localhost_server(
    controlled_server_port: int,
    tmp_path: Path,
) -> None:
    spec = tmp_path / "openapi.yaml"
    spec.write_text(
        """
openapi: 3.0.3
info:
  title: Remote Test API
  version: 1.0.0
paths:
  /api/v1/items:
    get:
      summary: Items
      responses:
        '200':
          description: OK
""".strip(),
        encoding="utf-8",
    )
    remote_url = f"http://remote-audit.example:{controlled_server_port}"
    orig_create_connection = urllib3.util.connection.create_connection

    def _route_test_domain(address: tuple[str, int], *args: Any, **kwargs: Any) -> socket.socket:
        host, port = address
        if host == "remote-audit.example":
            return orig_create_connection(("127.0.0.1", port), *args, **kwargs)
        return orig_create_connection(address, *args, **kwargs)

    runner = CliRunner()
    with patch("urllib3.util.connection.create_connection", side_effect=_route_test_domain):
        blocked = runner.invoke(cli, ["scan", str(spec), "--target", remote_url])
        assert blocked.exit_code != 0
        assert "--allow-remote" in blocked.output

        allowed = runner.invoke(
            cli,
            ["scan", str(spec), "--target", remote_url, "--allow-remote", "--format", "json"],
        )

    assert allowed.exit_code == 0
    payload = json.loads(allowed.output)
    assert payload["findings"] == []


def test_redirect_safety_blocks_external_and_strips_auth_on_cross_origin(
    controlled_server_port: int,
) -> None:
    local_base = f"http://127.0.0.1:{controlled_server_port}"
    remote_target = f"http://remote-audit.example:{controlled_server_port}/api/v1/items"
    orig_create_connection = urllib3.util.connection.create_connection

    def _route_test_domain(address: tuple[str, int], *args: Any, **kwargs: Any) -> socket.socket:
        host, port = address
        if host == "remote-audit.example":
            return orig_create_connection(("127.0.0.1", port), *args, **kwargs)
        return orig_create_connection(address, *args, **kwargs)

    with patch("urllib3.util.connection.create_connection", side_effect=_route_test_domain):
        local_client = SafeHttpClient(allow_remote=False)
        with pytest.raises(ValueError, match="--allow-remote"):
            local_client.request(
                "GET", f"{local_base}/api/v1/redirect-external?target={remote_target}"
            )

        remote_client = SafeHttpClient(allow_remote=True)
        resp = remote_client.request(
            "GET",
            f"{local_base}/api/v1/redirect-external?target={remote_target}",
            headers={"Authorization": "Bearer secret-token"},
        )
        assert resp.status_code == 200
        assert resp.json()["auth_seen"] is False

        with pytest.raises(requests.TooManyRedirects):
            local_client.request("GET", f"{local_base}/api/v1/redirect-loop")


def test_http_client_enforces_explicit_timeout(controlled_server_port: int) -> None:
    client = SafeHttpClient(allow_remote=False, timeout=0.05)
    with pytest.raises(requests.Timeout):
        client.request("GET", f"http://127.0.0.1:{controlled_server_port}/api/v1/slow")

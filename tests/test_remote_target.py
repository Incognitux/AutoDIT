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
            content={
                "items": ["ok"],
                "auth_seen": "Authorization" in request.headers,
                "cookie_seen": "Cookie" in request.headers,
                "token_header_seen": "X-Auth-Token" in request.headers,
                "custom_seen": request.headers.get("X-Custom"),
            },
            headers={
                "X-RateLimit-Limit": "100",
                "X-RateLimit-Remaining": "99",
                "X-Content-Type-Options": "nosniff",
            },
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
    assert is_local_or_private_target("http://[::1]:5050")
    assert is_local_or_private_target("http://[::ffff:127.0.0.1]:5050")
    assert is_local_or_private_target("http://10.0.0.5:8080")
    assert is_local_or_private_target("http://api.local:8080")
    assert not is_local_or_private_target("http://169.254.169.254/latest/meta-data/")
    assert not is_local_or_private_target("http://[fe80::1]:8080")
    assert not is_local_or_private_target("http://[::ffff:169.254.169.254]/")
    assert not is_local_or_private_target("http://0.0.0.0:5050")
    assert not is_local_or_private_target("http://[::]:5050")
    assert not is_local_or_private_target("ftp://localhost:5050")
    assert not is_local_or_private_target("http://remote-audit.example:5050")
    assert not is_local_or_private_target("http://93.184.216.34:5050")

    with SafeHttpClient() as client:
        assert client.session.trust_env is False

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


def test_cross_origin_redirects_strip_sensitive_headers_across_host_port_and_scheme(
    controlled_server_port: int,
) -> None:
    local_base = f"http://127.0.0.1:{controlled_server_port}"
    sensitive_headers = {
        "Authorization": "Bearer secret-jwt",
        "Cookie": "session=secret-cookie",
        "X-Auth-Token": "secret-x-auth",
        "X-Custom": "keep-me",
    }

    # 1. Hostname change (127.0.0.1 -> localhost) strips sensitive headers
    client = SafeHttpClient(allow_remote=False)
    host_target = f"http://localhost:{controlled_server_port}/api/v1/items"
    resp_host = client.request(
        "GET",
        f"{local_base}/api/v1/redirect-external?target={host_target}",
        headers=sensitive_headers,
    )
    assert resp_host.status_code == 200
    body = resp_host.json()
    assert body["auth_seen"] is False
    assert body["cookie_seen"] is False
    assert body["token_header_seen"] is False
    assert body["custom_seen"] == "keep-me"

    # 2. Port change strips sensitive headers (verified with second live uvicorn port)
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        second_port = int(sock.getsockname()[1])
    cfg2 = uvicorn.Config(
        _build_remote_test_app(), host="127.0.0.1", port=second_port, log_level="error"
    )
    srv2 = uvicorn.Server(cfg2)
    t2 = threading.Thread(target=srv2.run, daemon=True)
    t2.start()
    try:
        for _ in range(50):
            try:
                requests.get(f"http://127.0.0.1:{second_port}/api/v1/items", timeout=0.5)
                break
            except requests.RequestException:
                time.sleep(0.05)

        port_target = f"http://127.0.0.1:{second_port}/api/v1/items"
        resp_port = client.request(
            "GET",
            f"{local_base}/api/v1/redirect-external?target={port_target}",
            headers=sensitive_headers,
        )
        assert resp_port.status_code == 200
        port_body = resp_port.json()
        assert port_body["auth_seen"] is False
        assert port_body["cookie_seen"] is False
        assert port_body["token_header_seen"] is False
        assert port_body["custom_seen"] == "keep-me"
    finally:
        srv2.should_exit = True
        t2.join(timeout=5.0)

    # 3. Scheme change (http -> https) strips sensitive headers
    hop1 = requests.Response()
    hop1.status_code = 302
    hop1.headers["Location"] = f"https://127.0.0.1:{controlled_server_port}/api/v1/items"
    hop2 = requests.Response()
    hop2.status_code = 200
    hop2._content = b'{"ok": true}'

    seen_headers: list[dict[str, str]] = []

    def _mock_session_req(
        _self: object, _method: str, _url: str, **kwargs: Any
    ) -> requests.Response:
        seen_headers.append(dict(kwargs.get("headers") or {}))
        return hop1 if len(seen_headers) == 1 else hop2

    with patch("autodit.scanner.http_client.requests.Session.request", new=_mock_session_req):
        scheme_resp = client.request("GET", f"{local_base}/start", headers=sensitive_headers)
    assert scheme_resp.status_code == 200
    assert seen_headers[1] == {"X-Custom": "keep-me"}

    # 4. --allow-remote still rejects non-http(s) schemes on redirect
    remote_client = SafeHttpClient(allow_remote=True)
    with pytest.raises(ValueError, match="Invalid target URL"):
        remote_client.request(
            "GET",
            f"{local_base}/api/v1/redirect-external?target=ftp://127.0.0.1:{controlled_server_port}/x",
        )

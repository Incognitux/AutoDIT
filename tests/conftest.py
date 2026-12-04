"""Pytest fixtures and shared configuration."""

import socket
import threading
import time
from collections.abc import Iterator
from pathlib import Path

import pytest
import requests
import uvicorn

from autodit.models import Endpoint, Evidence, Finding, ScanConfig, Severity
from vuln_api import app as vuln_app_module


@pytest.fixture
def repo_root() -> Path:
    """Return the repository root path."""
    return Path(__file__).parent.parent


@pytest.fixture
def sample_spec_path(repo_root: Path) -> Path:
    """Return path to vuln_api openapi.yaml."""
    return repo_root / "vuln_api" / "openapi.yaml"


@pytest.fixture
def sample_endpoint() -> Endpoint:
    """Return a sample Endpoint object."""
    return Endpoint(
        method="GET",
        path="/api/v1/users/{user_id}",
        summary="Get user profile",
        auth_required=False,
    )


@pytest.fixture
def sample_finding() -> Finding:
    """Return a sample Finding object."""
    return Finding(
        check_id="DATA-001",
        endpoint="GET /api/v1/users/{user_id}",
        severity=Severity.HIGH,
        title="Excessive Data Exposure Detected",
        description="Sensitive data patterns found in payload.",
        evidence=Evidence(
            request_method="GET",
            request_url="http://localhost:5050/api/v1/users/1",
            response_status=200,
            response_body_excerpt='{"ssn": "123-45-6789"}',
        ),
        remediation="Omit internal fields and PII.",
    )


@pytest.fixture
def scan_config() -> ScanConfig:
    """Return default ScanConfig."""
    return ScanConfig(target_url="http://127.0.0.1:5050", allow_remote=False)


def _find_free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


@pytest.fixture
def vuln_api_url() -> Iterator[str]:
    """Run vuln_api in a local background uvicorn server on an ephemeral port."""
    vuln_app_module._HARDENED_LOGIN_HITS.clear()
    port = _find_free_port()
    config = uvicorn.Config(
        vuln_app_module.app,
        host="127.0.0.1",
        port=port,
        log_level="error",
    )
    server = uvicorn.Server(config)
    thread = threading.Thread(target=server.run, daemon=True)
    thread.start()

    base_url = f"http://127.0.0.1:{port}"
    session = requests.Session()
    session.trust_env = False
    deadline = time.monotonic() + 5.0
    while time.monotonic() < deadline:
        try:
            resp = session.get(f"{base_url}/api/v1/health", timeout=0.5)
            if resp.status_code == 200:
                break
        except requests.RequestException:
            time.sleep(0.05)
    else:
        session.close()
        server.should_exit = True
        thread.join(timeout=2.0)
        raise RuntimeError("vuln_api test server failed to become ready within 5s")

    try:
        yield base_url
    finally:
        session.close()
        server.should_exit = True
        thread.join(timeout=5.0)
        vuln_app_module._HARDENED_LOGIN_HITS.clear()

"""Unit tests for RATE-001 header detection, benign routes, and read-only safety."""

from unittest.mock import MagicMock, patch

import pytest

from autodit.models import Endpoint, ScanConfig
from autodit.scanner.checks.rate import RateLimitCheck
from autodit.scanner.engine import run_scan


def test_rate_limit_detects_rate_limit_headers_without_429() -> None:
    endpoint = Endpoint(method="GET", path="/api/v1/items")
    config = ScanConfig(target_url="http://127.0.0.1:5050")

    mock_resp = MagicMock()
    mock_resp.status_code = 200
    mock_resp.text = '{"items": []}'
    mock_resp.headers = {"X-RateLimit-Limit": "100", "X-RateLimit-Remaining": "99"}

    with patch(
        "autodit.scanner.http_client.requests.Session.request",
        return_value=mock_resp,
    ) as mock_req:
        findings = RateLimitCheck().run(endpoint, config)

    assert findings == []
    assert mock_req.call_count == 1


def test_rate_limit_detects_retry_after_header() -> None:
    endpoint = Endpoint(method="GET", path="/api/v1/items")
    config = ScanConfig(target_url="http://127.0.0.1:5050")

    mock_resp = MagicMock()
    mock_resp.status_code = 200
    mock_resp.text = '{"items": []}'
    mock_resp.headers = {"Retry-After": "30"}

    with patch("autodit.scanner.http_client.requests.Session.request", return_value=mock_resp):
        findings = RateLimitCheck().run(endpoint, config)

    assert findings == []


@pytest.mark.parametrize("path", ["/api/v1/health", "/healthz", "/metrics", "/static/main.js"])
def test_rate_limit_skips_benign_endpoints(path: str) -> None:
    endpoint = Endpoint(method="GET", path=path)
    config = ScanConfig(target_url="http://127.0.0.1:5050")

    with patch("autodit.scanner.http_client.requests.Session.request") as mock_req:
        findings = RateLimitCheck().run(endpoint, config)

    assert findings == []
    mock_req.assert_not_called()


@pytest.mark.parametrize("method", ["POST", "PUT", "PATCH", "DELETE"])
def test_state_changing_methods_skipped_by_default(method: str) -> None:
    endpoint = Endpoint(method=method, path="/api/v1/items")
    config = ScanConfig(target_url="http://127.0.0.1:5050")

    with patch("autodit.scanner.http_client.requests.Session.request") as mock_req:
        assert RateLimitCheck().run(endpoint, config) == []
        assert run_scan([endpoint], config) == []

    mock_req.assert_not_called()


def test_rate_limit_respects_configured_burst_size() -> None:
    endpoint = Endpoint(method="GET", path="/api/v1/items")
    config = ScanConfig(target_url="http://127.0.0.1:5050", rate_limit_burst=5)

    mock_resp = MagicMock()
    mock_resp.status_code = 200
    mock_resp.text = '{"items": []}'
    mock_resp.headers = {}

    with patch(
        "autodit.scanner.http_client.requests.Session.request",
        return_value=mock_resp,
    ) as mock_req:
        findings = RateLimitCheck().run(endpoint, config)

    assert len(findings) == 1
    assert mock_req.call_count == 5
    assert "5 rapid requests" in findings[0].description
    assert "weak evidence" in findings[0].description


def test_rate_limit_ignores_empty_headers_and_flags_201_on_state_changing() -> None:
    endpoint = Endpoint(method="POST", path="/api/v1/items")
    config = ScanConfig(
        target_url="http://127.0.0.1:5050",
        allow_state_changing=True,
        rate_limit_burst=3,
    )

    mock_resp = MagicMock()
    mock_resp.status_code = 201
    mock_resp.text = '{"id": 1}'
    mock_resp.headers = {
        "X-RateLimit-Limit": "   ",
        "X-Content-Type-Options": "nosniff",
    }

    with patch(
        "autodit.scanner.http_client.requests.Session.request",
        return_value=mock_resp,
    ) as mock_req:
        findings = run_scan([endpoint], config)

    assert len(findings) == 1
    assert findings[0].check_id == "RATE-001"
    # 1 CORS-001 + 1 DATA-001 + 1 HEADERS-001 + 3 RATE-001 burst requests
    assert mock_req.call_count == 6

"""Unit tests for HEADERS-001 baseline security header detection."""

from unittest.mock import MagicMock, patch

from autodit.models import Endpoint, RoleContext, ScanConfig, Severity
from autodit.scanner.checks.headers import SecurityHeadersCheck


def _mock_response(status_code: int, headers: dict[str, str]) -> MagicMock:
    resp = MagicMock()
    resp.status_code = status_code
    resp.headers = headers
    resp.text = '{"ok": true}'
    return resp


def test_headers_flags_missing_nosniff_and_cache_control_on_protected_route() -> None:
    endpoint = Endpoint(method="GET", path="/api/v1/admin/settings", auth_required=True)
    config = ScanConfig(
        target_url="http://127.0.0.1:5050",
        roles=[RoleContext(name="admin", token="secret-admin-tok", privilege="admin")],
    )

    def _fake_req(_self: object, _method: str, _url: str, **kwargs: object) -> MagicMock:
        headers = kwargs.get("headers") or {}
        if not headers:
            return _mock_response(401, {})
        return _mock_response(200, {"Content-Type": "application/json"})

    with patch("autodit.scanner.http_client.requests.Session.request", new=_fake_req):
        findings = SecurityHeadersCheck().run(endpoint, config)

    assert len(findings) == 1
    assert findings[0].check_id == "HEADERS-001"
    assert findings[0].severity == Severity.LOW
    assert "X-Content-Type-Options: nosniff" in findings[0].description
    assert "Cache-Control: no-store" in findings[0].description
    assert findings[0].evidence.request_headers == {"Authorization": "[REDACTED]"}


def test_headers_requires_hsts_only_on_https_targets() -> None:
    endpoint = Endpoint(method="GET", path="/api/v1/items")
    https_cfg = ScanConfig(target_url="https://api.example.com", allow_remote=True)
    http_cfg = ScanConfig(target_url="http://127.0.0.1:5050")
    resp = _mock_response(200, {"X-Content-Type-Options": "nosniff"})

    with patch("autodit.scanner.http_client.requests.Session.request", return_value=resp):
        assert SecurityHeadersCheck().run(endpoint, http_cfg) == []
        https_findings = SecurityHeadersCheck().run(endpoint, https_cfg)

    assert len(https_findings) == 1
    assert "Strict-Transport-Security" in https_findings[0].description


def test_headers_skips_benign_routes_and_passes_when_hardened() -> None:
    health_ep = Endpoint(method="GET", path="/api/v1/health")
    protected_ep = Endpoint(method="GET", path="/api/v1/account", auth_required=True)
    config = ScanConfig(target_url="http://127.0.0.1:5050")

    hardened_resp = _mock_response(
        200,
        {"X-Content-Type-Options": "nosniff", "Cache-Control": "no-store, max-age=0"},
    )
    with patch("autodit.scanner.http_client.requests.Session.request", return_value=hardened_resp):
        assert SecurityHeadersCheck().run(health_ep, config) == []
        assert SecurityHeadersCheck().run(protected_ep, config) == []

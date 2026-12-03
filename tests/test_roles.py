"""Unit tests for role contexts and multi-role state simulation."""

from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest

from autodit.models import Endpoint, RoleContext, ScanConfig
from autodit.scanner.checks.auth import AuthCheck
from autodit.scanner.http_client import redact_secrets, sanitize_headers
from autodit.scanner.roles import load_roles_file


def _mock_response(status_code: int, text: str = '{"ok": true}') -> MagicMock:
    resp = MagicMock()
    resp.status_code = status_code
    resp.text = text
    return resp


def test_role_context_unauthenticated() -> None:
    role = RoleContext(name="anonymous")
    headers = role.get_headers()
    assert "Authorization" not in headers
    assert role.privilege == "user"


def test_role_context_with_token() -> None:
    role = RoleContext(name="user", token="jwt-token-xyz")
    headers = role.get_headers()
    assert headers.get("Authorization") == "Bearer jwt-token-xyz"


def test_role_context_merged_headers() -> None:
    role = RoleContext(
        name="admin",
        token="admin-token",
        headers={"X-Custom": "val"},
        privilege="admin",
    )
    headers = role.get_headers()
    assert headers.get("Authorization") == "Bearer admin-token"
    assert headers.get("X-Custom") == "val"
    assert role.privilege == "admin"


def test_load_roles_file_json_and_yaml(tmp_path: Path) -> None:
    json_file = tmp_path / "roles.json"
    json_file.write_text(
        '[{"name": "low_priv", "token": "low-tok", "privilege": "low", "headers": {"X-Api-Key": "secret"}}]',
        encoding="utf-8",
    )
    roles = load_roles_file(json_file)
    assert len(roles) == 1
    assert roles[0].name == "low_priv"
    assert roles[0].privilege == "low"
    assert roles[0].headers == {"X-Api-Key": "secret"}

    yaml_file = tmp_path / "roles.yaml"
    yaml_file.write_text(
        "roles:\n  - name: admin\n    token: adm-tok\n    privilege: admin\n",
        encoding="utf-8",
    )
    yaml_roles = load_roles_file(yaml_file)
    assert len(yaml_roles) == 1
    assert yaml_roles[0].name == "admin"
    assert yaml_roles[0].privilege == "admin"


def test_load_roles_file_invalid_privilege(tmp_path: Path) -> None:
    bad_file = tmp_path / "bad_roles.json"
    bad_file.write_text('[{"name": "x", "privilege": "superroot"}]', encoding="utf-8")
    with pytest.raises(ValueError, match="Invalid privilege"):
        load_roles_file(bad_file)


@pytest.mark.parametrize("status_code", [200, 201, 204])
def test_auth_check_flags_unauthenticated_2xx(status_code: int) -> None:
    endpoint = Endpoint(method="POST", path="/api/v1/admin/items", auth_required=True)
    config = ScanConfig(target_url="http://127.0.0.1:5050")

    with patch(
        "autodit.scanner.http_client.requests.Session.request",
        return_value=_mock_response(status_code, '{"created": true}'),
    ):
        findings = AuthCheck().run(endpoint, config)

    assert len(findings) == 1
    assert findings[0].title == "Broken Authentication Detected"
    assert findings[0].evidence.response_status == status_code


def test_auth_check_bfla_detected_and_headers_redacted() -> None:
    endpoint = Endpoint(method="GET", path="/api/v1/admin/dashboard", auth_required=True)
    config = ScanConfig(
        target_url="http://127.0.0.1:5050",
        roles=[
            RoleContext(
                name="low_priv",
                token="secret-low-token",
                headers={"X-Api-Key": "secret-key"},
                privilege="low",
            ),
            RoleContext(name="admin", token="secret-admin-token", privilege="admin"),
        ],
    )

    def _fake_request(_self: object, _method: str, _url: str, **kwargs: object) -> MagicMock:
        headers = kwargs.get("headers") or {}
        if not headers:
            return _mock_response(401, '{"error": "Unauthorized"}')
        if isinstance(headers, dict) and headers.get("Authorization") == "Bearer secret-low-token":
            return _mock_response(200, '{"dashboard": "admin-only"}')
        return _mock_response(200, '{"dashboard": "admin-only"}')

    with patch("autodit.scanner.http_client.requests.Session.request", new=_fake_request):
        findings = AuthCheck().run(endpoint, config)

    assert len(findings) == 1
    assert "BFLA" in findings[0].title
    assert findings[0].evidence.request_headers["Authorization"] == "[REDACTED]"
    assert findings[0].evidence.request_headers["X-Api-Key"] == "[REDACTED]"


def test_auth_check_bfla_negative_when_low_priv_denied() -> None:
    endpoint = Endpoint(method="GET", path="/api/v1/admin/dashboard", auth_required=True)
    config = ScanConfig(
        target_url="http://127.0.0.1:5050",
        roles=[
            RoleContext(name="low_priv", token="low-tok", privilege="low"),
            RoleContext(name="admin", token="adm-tok", privilege="admin"),
        ],
    )

    def _fake_request(_self: object, _method: str, _url: str, **kwargs: object) -> MagicMock:
        headers = kwargs.get("headers") or {}
        if not headers:
            return _mock_response(401, '{"error": "Unauthorized"}')
        if isinstance(headers, dict) and headers.get("Authorization") == "Bearer low-tok":
            return _mock_response(403, '{"error": "Forbidden"}')
        return _mock_response(200, '{"dashboard": "admin-only"}')

    with patch("autodit.scanner.http_client.requests.Session.request", new=_fake_request):
        findings = AuthCheck().run(endpoint, config)

    assert findings == []


def test_auth_check_bola_detected_on_parameterized_endpoint() -> None:
    endpoint = Endpoint(
        method="GET",
        path="/api/v1/orders/{order_id}",
        auth_required=True,
        parameters=[{"name": "order_id", "in": "path", "schema": {"type": "integer"}}],
    )
    config = ScanConfig(
        target_url="http://127.0.0.1:5050",
        roles=[
            RoleContext(name="user_a", token="token-a", privilege="user"),
            RoleContext(name="user_b", token="token-b", privilege="alt_user"),
        ],
    )

    def _fake_request(_self: object, _method: str, url: str, **kwargs: object) -> MagicMock:
        assert url.endswith("/api/v1/orders/1")
        headers = kwargs.get("headers") or {}
        if not headers:
            return _mock_response(401, '{"error": "Unauthorized"}')
        return _mock_response(200, '{"order_id": 1, "owner": "user_a"}')

    with patch("autodit.scanner.http_client.requests.Session.request", new=_fake_request):
        findings = AuthCheck().run(endpoint, config)

    assert len(findings) == 1
    assert "BOLA/IDOR" in findings[0].title
    assert findings[0].evidence.request_headers["Authorization"] == "[REDACTED]"


def test_auth_check_bola_negative_when_alt_user_denied() -> None:
    endpoint = Endpoint(
        method="GET",
        path="/api/v1/orders/{order_id}",
        auth_required=True,
        parameters=[{"name": "order_id", "in": "path", "schema": {"type": "integer"}}],
    )
    config = ScanConfig(
        target_url="http://127.0.0.1:5050",
        roles=[
            RoleContext(name="user_a", token="token-a", privilege="user"),
            RoleContext(name="user_b", token="token-b", privilege="alt_user"),
        ],
    )

    def _fake_request(_self: object, _method: str, _url: str, **kwargs: object) -> MagicMock:
        headers = kwargs.get("headers") or {}
        if not headers:
            return _mock_response(401, '{"error": "Unauthorized"}')
        if isinstance(headers, dict) and headers.get("Authorization") == "Bearer token-b":
            return _mock_response(403, '{"error": "Forbidden"}')
        return _mock_response(200, '{"order_id": 1, "owner": "user_a"}')

    with patch("autodit.scanner.http_client.requests.Session.request", new=_fake_request):
        findings = AuthCheck().run(endpoint, config)

    assert findings == []


def test_sanitize_headers_and_redact_secrets_cover_auth_tokens() -> None:
    sanitized = sanitize_headers(
        {
            "Authorization": "Bearer secret",
            "Cookie": "session=abc123",
            "X-Auth-Token": "tok-123",
            "X-Secret-Key": "sec-456",
            "X-Custom": "safe-value",
        }
    )
    assert sanitized == {
        "Authorization": "[REDACTED]",
        "Cookie": "[REDACTED]",
        "X-Auth-Token": "[REDACTED]",
        "X-Secret-Key": "[REDACTED]",
        "X-Custom": "safe-value",
    }

    excerpt = (
        '{"token": "abc", "password_hash": "$2b$12$hash", '
        '"api_key": "sk_live_1234567890abcdef1234", '
        '"jwt": "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.sig123"}'
    )
    redacted = redact_secrets(excerpt)
    assert "abc" not in redacted
    assert "$2b$12$hash" not in redacted
    assert "sk_live_1234567890abcdef1234" not in redacted
    assert "eyJhbGciOiJIUzI1NiJ9" not in redacted


def test_auth_check_ignores_empty_token_role_and_rejects_blank_role_name(tmp_path: Path) -> None:
    endpoint = Endpoint(method="GET", path="/api/v1/admin/dashboard", auth_required=True)
    config = ScanConfig(
        target_url="http://127.0.0.1:5050",
        roles=[RoleContext(name="blank", token="", privilege="low")],
    )

    with patch(
        "autodit.scanner.http_client.requests.Session.request",
        return_value=_mock_response(401, '{"error": "Unauthorized"}'),
    ) as mock_req:
        findings = AuthCheck().run(endpoint, config)

    assert findings == []
    assert mock_req.call_count == 1

    blank_name_file = tmp_path / "blank.json"
    blank_name_file.write_text('[{"name": "   ", "token": "x"}]', encoding="utf-8")
    with pytest.raises(ValueError, match="non-empty 'name'"):
        load_roles_file(blank_name_file)

    empty_yaml = tmp_path / "empty.yaml"
    empty_yaml.write_text("", encoding="utf-8")
    with pytest.raises(ValueError, match="must contain a list"):
        load_roles_file(empty_yaml)


def test_redact_secrets_preserves_json_closing_quote() -> None:
    from autodit.scanner.http_client import redact_secrets

    payload = '{"email": "a@b.com", "password": "secret123", "username": "name1"}'
    redacted = redact_secrets(payload)
    assert redacted == '{"email": "a@b.com", "password": "[REDACTED]", "username": "name1"}'

"""Unit tests for INPUT-001 OpenAPI parameter validation auditing."""

from autodit.models import Endpoint, ScanConfig, Severity
from autodit.scanner.checks.input import InputValidationCheck


def test_input_flags_untyped_and_unconstrained_sensitive_params() -> None:
    endpoint = Endpoint(
        method="GET",
        path="/api/v1/proxy",
        parameters=[
            {"name": "redirect_url", "in": "query", "schema": {"type": "string"}},
            {"name": "raw_arg", "in": "query"},
        ],
    )
    config = ScanConfig(target_url="http://127.0.0.1:5050")

    findings = InputValidationCheck().run(endpoint, config)
    assert len(findings) == 1
    assert findings[0].check_id == "INPUT-001"
    assert findings[0].severity == Severity.MEDIUM
    assert "redirect_url" in findings[0].description
    assert "raw_arg" in findings[0].description
    assert findings[0].evidence.response_status == 0


def test_input_flags_unbounded_array_and_allow_reserved() -> None:
    endpoint = Endpoint(
        method="GET",
        path="/api/v1/search",
        parameters=[
            {"name": "tags", "in": "query", "schema": {"type": "array"}},
            {
                "name": "filter",
                "in": "query",
                "allowReserved": True,
                "schema": {"type": "string", "maxLength": 64},
            },
        ],
    )
    config = ScanConfig(target_url="http://127.0.0.1:5050")

    findings = InputValidationCheck().run(endpoint, config)
    assert len(findings) == 1
    assert findings[0].severity == Severity.LOW
    assert "tags" in findings[0].description
    assert "allowReserved=true" in findings[0].description


def test_input_negative_on_constrained_and_standard_params() -> None:
    endpoint = Endpoint(
        method="GET",
        path="/api/v1/users/{user_id}",
        parameters=[
            {"name": "user_id", "in": "path", "required": True, "schema": {"type": "integer"}},
            {
                "name": "redirect_url",
                "in": "query",
                "schema": {"type": "string", "format": "uri", "maxLength": 200},
            },
            {
                "name": "ids",
                "in": "query",
                "schema": {"type": "array", "items": {"type": "integer"}, "maxItems": 20},
            },
        ],
    )
    config = ScanConfig(target_url="http://127.0.0.1:5050")

    assert InputValidationCheck().run(endpoint, config) == []

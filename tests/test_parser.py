"""Tests for OpenAPI spec validation and parsing."""

from pathlib import Path

from autodit.ingestion.parser import parse_openapi_spec
from autodit.scanner.checks.data import extract_declared_properties


def test_parse_openapi_spec(sample_spec_path: Path) -> None:
    endpoints = parse_openapi_spec(sample_spec_path)
    assert len(endpoints) >= 4

    paths = [e.path for e in endpoints]
    assert "/api/v1/health" in paths
    assert "/api/v1/users/{user_id}" in paths
    assert "/api/v1/login" in paths
    assert "/api/v1/admin/dashboard" in paths

    # Verify deterministic sorting (path, method)
    sorted_tuples = [(e.path, e.method) for e in endpoints]
    assert sorted_tuples == sorted(sorted_tuples)


def test_parse_auth_requirement(sample_spec_path: Path) -> None:
    endpoints = parse_openapi_spec(sample_spec_path)
    dashboard_ep = next(e for e in endpoints if e.path == "/api/v1/admin/dashboard")
    assert dashboard_ep.auth_required is True

    health_ep = next(e for e in endpoints if e.path == "/api/v1/health")
    assert health_ep.auth_required is False


def test_parse_openapi_spec_resolves_component_refs(tmp_path: Path) -> None:
    spec_file = tmp_path / "ref_spec.yaml"
    spec_file.write_text(
        """
openapi: 3.0.3
info:
  title: Ref API
  version: 1.0.0
paths:
  /api/v1/profile:
    get:
      summary: Get Profile
      responses:
        '200':
          description: OK
          content:
            application/json:
              schema:
                $ref: '#/components/schemas/Profile'
components:
  schemas:
    Profile:
      type: object
      properties:
        id:
          type: integer
        username:
          type: string
""".strip(),
        encoding="utf-8",
    )
    endpoints = parse_openapi_spec(spec_file)
    assert len(endpoints) == 1
    assert extract_declared_properties(endpoints[0].response_schemas, 200) == {"id", "username"}

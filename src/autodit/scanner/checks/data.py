"""DATA-001: Heuristic Data Fingerprinting check."""

import json
from collections.abc import Mapping
from typing import Any, ClassVar

from autodit.models import Endpoint, Evidence, Finding, ScanConfig, Severity
from autodit.scanner.base_check import BaseCheck, CheckRegistry
from autodit.scanner.fingerprints import (
    find_high_entropy_strings,
    find_sensitive_matches,
    inspect_payload_for_sensitive_keys,
)
from autodit.scanner.http_client import (
    SafeHttpClient,
    redact_secrets,
    resolve_path_params,
    sanitize_headers,
    use_http_client,
)
from autodit.scanner.roles import PRIVILEGE_RANK

MAX_INSPECT_CHARS = 1_000_000


def _collect_schema_properties(schema: Any) -> set[str]:
    """Extract declared property names from an OpenAPI schema object."""
    if not isinstance(schema, dict):
        return set()

    props: set[str] = set()
    raw_props = schema.get("properties")
    if isinstance(raw_props, dict):
        props.update(str(k) for k in raw_props)

    for keyword in ("allOf", "oneOf", "anyOf"):
        variants = schema.get(keyword)
        if isinstance(variants, list):
            for sub in variants:
                props.update(_collect_schema_properties(sub))

    if "items" in schema:
        props.update(_collect_schema_properties(schema["items"]))

    return props


def extract_declared_properties(response_schemas: dict[str, Any], status_code: int) -> set[str]:
    """Return declared JSON property names for the given HTTP status code."""
    if not response_schemas:
        return set()

    resp_spec = response_schemas.get(str(status_code)) or response_schemas.get("200")
    if not isinstance(resp_spec, dict):
        return set()

    content = resp_spec.get("content")
    if not isinstance(content, dict):
        return set()

    json_media = content.get("application/json")
    if not isinstance(json_media, dict):
        for media_type, media_spec in content.items():
            if "json" in str(media_type).lower() and isinstance(media_spec, dict):
                json_media = media_spec
                break
    if not isinstance(json_media, dict):
        return set()

    return _collect_schema_properties(json_media.get("schema"))


def find_undeclared_fields(payload_text: str, declared_properties: set[str]) -> list[str]:
    """Compare JSON response keys against declared OpenAPI schema properties."""
    if not declared_properties:
        return []

    try:
        parsed = json.loads(payload_text)
    except ValueError:
        return []

    observed_keys: set[str] = set()
    if isinstance(parsed, dict):
        observed_keys.update(str(k) for k in parsed)
    elif isinstance(parsed, list):
        for item in parsed:
            if isinstance(item, dict):
                observed_keys.update(str(k) for k in item)

    undeclared = sorted(observed_keys - declared_properties)
    return [f"undeclared_field:{key}" for key in undeclared]


@CheckRegistry.register
class DataExposureCheck(BaseCheck):
    """DATA-001: Inspects responses for excessive data exposure."""

    check_id: ClassVar[str] = "DATA-001"
    name: ClassVar[str] = "Heuristic Data Fingerprinting"
    description: ClassVar[str] = (
        "Inspects JSON response bodies for sensitive fields, tokens, or PII leaking beyond declared schemas."
    )
    remediation: ClassVar[str] = (
        "Filter and serialize response models strictly to omit internal fields, hashes, and PII."
    )

    def run(
        self,
        endpoint: Endpoint,
        config: ScanConfig,
        client: SafeHttpClient | None = None,
    ) -> list[Finding]:
        """Perform heuristic data fingerprinting and schema diffing on endpoint responses."""
        findings: list[Finding] = []
        resolved_path = resolve_path_params(endpoint.path, endpoint.parameters)
        url = f"{config.target_url.rstrip('/')}/{resolved_path.lstrip('/')}"

        req_headers: dict[str, str] = {}
        with use_http_client(config, client) as http_client:
            response = http_client.request(endpoint.method, url)
            if response.status_code in (401, 403) and config.roles:
                auth_roles = sorted(
                    (
                        r
                        for r in config.roles
                        if r.privilege != "anonymous" and (bool(r.token) or bool(r.headers))
                    ),
                    key=lambda r: (-PRIVILEGE_RANK.get(r.privilege, 0), r.name),
                )
                for role in auth_roles:
                    candidate_headers = role.get_headers()
                    candidate_resp = http_client.request(
                        endpoint.method, url, headers=candidate_headers
                    )
                    if 200 <= candidate_resp.status_code < 300:
                        response = candidate_resp
                        req_headers = candidate_headers
                        break

        if 200 <= response.status_code < 300:
            declared_props = extract_declared_properties(
                endpoint.response_schemas, response.status_code
            )
            resp_headers = getattr(response, "headers", None)
            expects_json = bool(declared_props) or (
                isinstance(resp_headers, Mapping)
                and "json" in str(resp_headers.get("content-type", "")).lower()
            )
            looks_like_json_container = response.text.lstrip().startswith(("{", "["))
            if expects_json and response.status_code != 204 and looks_like_json_container:
                try:
                    json.loads(response.text)
                except ValueError as exc:
                    raise ValueError(f"Malformed JSON response from '{url}': {exc}") from exc

            inspected_text = response.text[:MAX_INSPECT_CHARS]
            pattern_matches = find_sensitive_matches(inspected_text)
            if "email" in pattern_matches and "email" in {p.lower() for p in declared_props}:
                pattern_matches = [m for m in pattern_matches if m != "email"]

            key_matches = inspect_payload_for_sensitive_keys(inspected_text)
            entropy_matches = find_high_entropy_strings(inspected_text)
            schema_diffs = find_undeclared_fields(inspected_text, declared_props)
            all_matches = sorted(
                set(pattern_matches + key_matches + entropy_matches + schema_diffs)
            )

            if all_matches:
                findings.append(
                    Finding(
                        check_id=self.check_id,
                        endpoint=f"{endpoint.method} {endpoint.path}",
                        severity=Severity.MEDIUM,
                        title="Excessive Data Exposure Detected",
                        description=(
                            f"Sensitive data patterns/keys ({', '.join(all_matches)}) detected in response payload."
                        ),
                        evidence=Evidence(
                            request_method=endpoint.method,
                            request_url=url,
                            request_headers=sanitize_headers(req_headers),
                            response_status=response.status_code,
                            response_body_excerpt=redact_secrets(response.text[:200]),
                        ),
                        remediation=self.remediation,
                    )
                )

        return findings

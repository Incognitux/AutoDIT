"""Pydantic request models, cache records, and spec/serialization helpers for AutoDIT UI."""

from __future__ import annotations

import tempfile
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import yaml
from fastapi import HTTPException
from pydantic import BaseModel, Field

from autodit.ingestion.parser import parse_openapi_spec
from autodit.models import Endpoint, Finding, ScanError

MAX_SPEC_BYTES = 2 * 1024 * 1024


@dataclass(frozen=True)
class StoredReport:
    """Immutable server-held scan snapshot for deterministic multi-format exports."""

    findings: list[Finding]
    errors: list[ScanError]
    scan_status: str
    include_timestamp: bool
    target_url: str
    spec_filename: str


class RoleInput(BaseModel):
    name: str = Field(min_length=1, max_length=64)
    privilege: str = Field(default="user")
    token: str | None = None
    headers: dict[str, str] = Field(default_factory=dict)


class InspectSpecRequest(BaseModel):
    spec_content: str = Field(min_length=1)
    spec_filename: str = Field(default="openapi.yaml", max_length=128)


class ScanRequest(BaseModel):
    spec_content: str = Field(min_length=1)
    spec_filename: str = Field(default="openapi.yaml", max_length=128)
    target_url: str = Field(default="http://127.0.0.1:5050")
    allow_remote: bool = False
    allow_state_changing: bool = False
    rate_burst: int = Field(default=50, ge=1, le=50)
    timeout: float = Field(default=5.0, ge=0.2, le=30.0)
    enabled_checks: list[str] | None = None
    selected_endpoints: list[str] | None = None
    roles: list[RoleInput] = Field(default_factory=list)
    include_timestamp: bool = False


def parse_spec_content(spec_content: str, spec_filename: str) -> list[Endpoint]:
    """Validate byte size and parse uploaded OpenAPI YAML/JSON content."""
    raw_bytes = spec_content.encode("utf-8")
    if len(raw_bytes) > MAX_SPEC_BYTES:
        raise HTTPException(status_code=413, detail="OpenAPI specification exceeds 2 MB limit.")

    suffix = ".json" if spec_filename.lower().endswith(".json") else ".yaml"
    tmp_path: Path | None = None
    try:
        with tempfile.NamedTemporaryFile(
            mode="w", suffix=suffix, encoding="utf-8", delete=False
        ) as handle:
            handle.write(spec_content)
            tmp_path = Path(handle.name)
        return parse_openapi_spec(tmp_path)
    except HTTPException:
        raise
    except Exception as exc:
        raise HTTPException(status_code=400, detail=f"Invalid OpenAPI spec: {exc}") from exc
    finally:
        if tmp_path is not None:
            tmp_path.unlink(missing_ok=True)


def serialize_endpoint(ep: Endpoint) -> dict[str, Any]:
    """Serialize an Endpoint model for UI attack-surface rendering."""
    return {
        "key": f"{ep.method} {ep.path}",
        "method": ep.method,
        "path": ep.path,
        "summary": ep.summary,
        "auth_required": ep.auth_required,
        "param_count": len(ep.parameters),
    }


def serialize_finding(f: Finding) -> dict[str, Any]:
    """Serialize a Finding model with sanitized evidence for UI rendering."""
    return {
        "check_id": f.check_id,
        "endpoint": f.endpoint,
        "severity": f.severity.value,
        "title": f.title,
        "description": f.description,
        "evidence": {
            "request_method": f.evidence.request_method,
            "request_url": f.evidence.request_url,
            "request_headers": f.evidence.request_headers,
            "response_status": f.evidence.response_status,
            "response_body_excerpt": f.evidence.response_body_excerpt,
        },
        "remediation": f.remediation,
    }


def extract_spec_metadata(spec_content: str) -> tuple[str, list[str]]:
    """Extract OpenAPI info.title and servers[].url from YAML/JSON content."""
    try:
        raw = yaml.safe_load(spec_content)
    except yaml.YAMLError:
        return "", []
    if not isinstance(raw, dict):
        return "", []

    info = raw.get("info")
    api_title = ""
    if isinstance(info, dict):
        raw_title = info.get("title")
        if isinstance(raw_title, str):
            api_title = raw_title.strip()

    servers: list[str] = []
    raw_servers = raw.get("servers")
    if isinstance(raw_servers, list):
        for entry in raw_servers:
            if not isinstance(entry, dict):
                continue
            url = entry.get("url")
            if isinstance(url, str):
                cleaned = url.strip().rstrip("/")
                if cleaned and cleaned not in servers:
                    servers.append(cleaned)
    return api_title, servers


def find_demo_spec() -> Path | None:
    """Locate the bundled vuln_api OpenAPI specification if present locally."""
    candidate = Path.cwd() / "vuln_api" / "openapi.yaml"
    if candidate.is_file():
        return candidate
    repo_rel = Path(__file__).resolve().parents[3] / "vuln_api" / "openapi.yaml"
    return repo_rel if repo_rel.is_file() else None

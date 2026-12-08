"""Core typed data models for AutoDIT."""

from dataclasses import dataclass, field
from enum import Enum
from pathlib import Path
from typing import Any

STATE_CHANGING_METHODS: frozenset[str] = frozenset({"POST", "PUT", "PATCH", "DELETE"})


class Severity(str, Enum):
    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"
    CRITICAL = "CRITICAL"


@dataclass
class Endpoint:
    method: str
    path: str
    summary: str = ""
    parameters: list[dict[str, Any]] = field(default_factory=list)
    auth_required: bool = False
    response_schemas: dict[str, Any] = field(default_factory=dict)


@dataclass
class Evidence:
    request_method: str
    request_url: str
    request_headers: dict[str, str] = field(default_factory=dict)
    response_status: int = 0
    response_body_excerpt: str = ""


@dataclass
class Finding:
    check_id: str
    endpoint: str
    severity: Severity
    title: str
    description: str
    evidence: Evidence
    remediation: str


@dataclass
class RoleContext:
    """Authentication and identity context for role simulation."""

    name: str
    token: str | None = None
    headers: dict[str, str] = field(default_factory=dict)
    privilege: str = "user"

    def get_headers(self) -> dict[str, str]:
        """Generate headers including Authorization if token exists."""
        merged = dict(self.headers)
        if self.token:
            merged["Authorization"] = f"Bearer {self.token}"
        return merged


@dataclass
class ScanError:
    endpoint: str
    check_id: str
    message: str


@dataclass
class ScanResult:
    findings: list[Finding] = field(default_factory=list)
    errors: list[ScanError] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)
    checks_attempted: int = 0
    checks_succeeded: int = 0
    requests_sent: int = 0

    @property
    def status(self) -> str:
        """Return deterministic scan completion status: completed, incomplete, or failed."""
        if not self.errors:
            return "completed"
        return "failed" if self.checks_succeeded == 0 else "incomplete"


@dataclass
class ScanConfig:
    target_url: str
    spec_path: Path | None = None
    allow_remote: bool = False
    allow_state_changing: bool = False
    rate_limit_burst: int = 50
    timeout: float = 5.0
    roles: list[RoleContext] = field(default_factory=list)
    enabled_checks: frozenset[str] | None = None

---
last_mapped_commit: f7b4eeee6ff24c05b39cde6399242ba6e869bba4
last_mapped_at: 2026-12-03
---
# Coding Conventions

**Analysis Date:** 2026-12-03

## Naming Patterns

**Files:**
- Use lowercase `snake_case.py` for all Python modules (`src/autodit/models.py`, `src/autodit/scanner/base_check.py`, `src/autodit/scanner/http_client.py`, `src/autodit/reporting/prioritizer.py`).
- Use lowercase package directory names (`src/autodit/ingestion/`, `src/autodit/scanner/`, `src/autodit/scanner/checks/`, `src/autodit/reporting/`, `vuln_api/`).
- Name test files `test_<module_or_feature>.py` under `tests/` (`tests/test_fingerprints.py`, `tests/test_scan_vulnerable.py`, `tests/test_connection_failures.py`).

**Functions:**
- Use `snake_case` for all functions and methods (`parse_openapi_spec`, `execute_scan`, `prioritize_findings`, `compute_compound_severity`, `sanitize_headers`, `redact_secrets`).
- Prefix module-private or class-private helpers with a single leading underscore (`_resolve_refs`, `_is_success`, `_is_privileged_endpoint`, `_detect_bfla`, `_detect_bola`, `_collect_schema_properties`, `_collect_json_keys`, `_is_benign_endpoint`, `_has_rate_limit_headers`, `_check_target_allowed`).

**Variables:**
- Use `snake_case` for local variables, parameters, and dataclass fields (`target_url`, `allow_remote`, `rate_limit_burst`, `response_body_excerpt`).
- Use `UPPER_SNAKE_CASE` for public module constants (`SEVERITY_ORDER`, `DEFAULT_TIMEOUT`, `MAX_REDIRECTS`, `DEFAULT_UUID_PLACEHOLDER`, `ALLOWED_LOCAL_HOSTNAMES`, `ALLOWED_SCHEMES`, `REDACT_HEADER_KEYS`, `REDACT_PATTERNS`, `STATE_CHANGING_METHODS`, `BURST_LIMIT`, `RATE_LIMIT_HEADERS`, `PRIVILEGE_RANK`, `PATTERNS`).
- Use `_UPPER_SNAKE_CASE` for private module constants (`_PATH_PARAM_PATTERN`, `_SENSITIVE_HEADER_SUBSTRINGS`, `_PRIVILEGED_KEYWORDS`, `_STATE_CHANGING_METHODS`, `_CARD_CANDIDATE_PATTERN`, `_SENSITIVE_KEYS`, `_ENTROPY_TOKEN_PATTERN`, `_BENIGN_SUFFIXES`, `_BENIGN_SEGMENTS`).

**Types:**
- Use `PascalCase` for classes, dataclasses, and enums (`Severity`, `Endpoint`, `Evidence`, `Finding`, `RoleContext`, `ScanError`, `ScanResult`, `ScanConfig`, `BaseCheck`, `CheckRegistry`, `SafeHttpClient`, `AuthCheck`, `DataExposureCheck`, `RateLimitCheck`).
- Inherit string enums from `(str, Enum)` with `UPPER_SNAKE_CASE` member names (`Severity.LOW`, `Severity.MEDIUM`, `Severity.HIGH`, `Severity.CRITICAL` in `src/autodit/models.py`).
- Assign stable uppercase hyphenated string IDs to check classes via `ClassVar[str]` (`AUTH-001`, `DATA-001`, `RATE-001`).

## Code Style

**Formatting:**
- Format code with `ruff format` configured in `pyproject.toml`:
  - `line-length = 100`
  - `target-version = "py311"`
- Use double quotes (`"..."`) for strings, 4-space indentation, and trailing commas in multi-line calls, parameters, and collections.
- Enforce formatting in CI via `ruff format --check .` (`.github/workflows/ci.yml`).

**Linting:**
- Lint with `ruff check .` using Ruff's default rule set (configured in `pyproject.toml` and enforced in `.github/workflows/ci.yml`).
- Annotate intentional side-effect imports with explicit `# noqa` comments and rationale, as in `src/autodit/scanner/engine.py`:
  ```python
  import autodit.scanner.checks  # noqa: F401 - ensure checks register
  ```

**Type Checking:**
- Run `mypy src` (enforced in `.github/workflows/ci.yml`).
- Use Python 3.11+ native typing syntax throughout: `X | Y` unions (not `Optional` or `Union`), built-in generics (`list[...]`, `dict[...]`, `set[...]`, `frozenset[...]`), `collections.abc` (`Mapping`, `Iterator`), and `ClassVar[...]` on base/registry class attributes (`src/autodit/scanner/base_check.py`).
- Annotate every function and method signature, including `-> None` on CLI commands and void helpers.
- Configure third-party missing stubs in `pyproject.toml` (`[[tool.mypy.overrides]]` for `yaml` and `yaml.*`) rather than scattering `# type: ignore`. The sole inline suppression is `# type: ignore[assignment]` for the optional `openapi_spec_validator` import fallback in `src/autodit/ingestion/parser.py`.

**File & Directory Thresholds:**
- Keep modules focused and under ~300 lines (per `AGENTS.md`). Split or extract subdirectories when a directory accumulates 4+ related modules (e.g., `src/autodit/scanner/checks/`).

## Import Organization

**Order:**
1. Standard library imports, sorted alphabetically (`collections`, `dataclasses`, `datetime`, `enum`, `ipaddress`, `json`, `math`, `pathlib`, `re`, `typing`, `urllib.parse`).
2. Third-party imports, sorted alphabetically (`click`, `requests`, `yaml`, `openapi_spec_validator`).
3. First-party absolute imports from `autodit.*`, sorted alphabetically (`from autodit.models import ...`, `from autodit.scanner.http_client import ...`).

Example from `src/autodit/scanner/checks/auth.py`:
```python
from typing import ClassVar

import requests

from autodit.models import Endpoint, Evidence, Finding, RoleContext, ScanConfig, Severity
from autodit.scanner.base_check import BaseCheck, CheckRegistry
from autodit.scanner.http_client import (
    SafeHttpClient,
    redact_secrets,
    resolve_path_params,
    sanitize_headers,
)
from autodit.scanner.roles import PRIVILEGE_RANK
```

**Path Aliases:**
- Use absolute imports anchored at `autodit.*` in all `src/autodit/` and `tests/` modules. Do not use relative imports (`from .models import ...`).
- `pyproject.toml` sets `pythonpath = ["src"]` under `[tool.pytest.ini_options]` and `where = ["src"]` under `[tool.setuptools.packages.find]`.

## Error Handling

**Patterns:**
- **CLI validation boundary (`src/autodit/cli.py`):** Catch `ValueError` or `Exception` during target validation, spec parsing, and roles loading, and re-raise as `click.ClickException(...) from exc` so Click formats errors cleanly and exits non-zero.
- **Scan execution boundary (`src/autodit/scanner/engine.py`):** Catch `(requests.RequestException, ValueError)` per `(endpoint, check)` pair inside `execute_scan()`, record a `ScanError` with `redact_secrets(str(exc))`, and continue executing remaining checks so partial results are preserved:
  ```python
  checks_attempted += 1
  try:
      findings = check.run(endpoint, config)
  except (requests.RequestException, ValueError) as exc:
      all_errors.append(
          ScanError(
              endpoint=f"{endpoint.method} {endpoint.path}",
              check_id=check.check_id,
              message=redact_secrets(str(exc)),
          )
      )
  else:
      checks_succeeded += 1
      all_findings.extend(findings)
  ```
- **Exit code semantics (`src/autodit/cli.py`):**
  - Exit `2` when `scan_result.errors` is non-empty (distinguishes `incomplete`/`failed` scans from clean runs).
  - Exit `1` when `--fail-on` severity threshold is met or exceeded.
  - Exit `0` when scan completes cleanly below the `--fail-on` threshold.
- **Domain validation (`src/autodit/scanner/http_client.py`, `src/autodit/scanner/roles.py`, `src/autodit/scanner/checks/data.py`):** Raise `ValueError` or `TypeError` with explicit contextual messages for invalid URLs, unpermitted external hosts, malformed JSON/YAML roles, or invalid JSON responses; preserve tracebacks with `raise ... from exc`.
- Never report a `Finding` without concrete `Evidence`.

## Logging & Secret Safety

**Framework:** `click.echo` (no `logging` module or third-party logger is used).

**Patterns:**
- Write reports and summary confirmations to stdout via `click.echo(...)` and error status notices to stderr via `click.echo(..., err=True)` in `src/autodit/cli.py`.
- Always sanitize request headers with `sanitize_headers()` and redact response body excerpts (`response.text[:200]`) and exception strings with `redact_secrets()` (`src/autodit/scanner/http_client.py`) before populating `Evidence` or `ScanError`.
- On cross-origin redirects in `SafeHttpClient.request()` (`src/autodit/scanner/http_client.py`), clear session cookies (`self.session.cookies.clear()`) and strip sensitive headers matching `REDACT_HEADER_KEYS` or `_SENSITIVE_HEADER_SUBSTRINGS`.

## Comments

**When to Comment:**
- Place inline comments only where *why* or non-obvious invariants matter, such as security boundaries, regex exclusions, or sort keys (`# Strip auth/cookie headers if redirecting across origins` in `src/autodit/scanner/http_client.py`, `# Ignore bcrypt hashes or JWT fragments handled by explicit regexes` in `src/autodit/scanner/fingerprints.py`).

**Docstrings:**
- Begin every module with a single-line docstring describing its responsibility (`"""Algorithmic compound threat prioritization matrix."""`).
- Write concise one-line PEP 257 docstrings on all public classes, methods, and functions. Use multi-line docstrings with tabular rules where domain matrices need documentation, as in `compute_compound_severity()` (`src/autodit/reporting/prioritizer.py`).

## Function & Data Design

**Typed Models over Dicts:**
- Pass typed `@dataclass` instances defined in `src/autodit/models.py` (`Endpoint`, `Evidence`, `Finding`, `RoleContext`, `ScanError`, `ScanResult`, `ScanConfig`) across module boundaries (`ingestion` -> `scanner` -> `reporting`).

**Determinism & Purity:**
- Keep parsing (`src/autodit/ingestion/parser.py`), fingerprinting (`src/autodit/scanner/fingerprints.py`), prioritization (`src/autodit/reporting/prioritizer.py`), and rendering (`src/autodit/reporting/renderers.py`) as pure, deterministic functions without randomness, LLMs, or implicit timestamps (timestamps require `--include-timestamp` / `include_timestamp=True`).
- Sort all output collections deterministically before returning (`sorted(endpoints, key=lambda e: (e.path, e.method))`, `sorted(all_findings, key=lambda f: (f.endpoint, f.check_id, f.title))`, `sorted(prioritized, key=lambda f: (SEVERITY_ORDER.get(f.severity, 99), f.endpoint, f.check_id, f.title))`).

**Parameters & Safety Defaults:**
- Use keyword-only arguments (`*`) for optional rendering flags (`errors`, `scan_status`, `include_timestamp` in `src/autodit/reporting/renderers.py`).
- Enforce explicit timeouts (`DEFAULT_TIMEOUT = 5.0`), redirect limits (`MAX_REDIRECTS = 5`), localhost/private-range defaults (`allow_remote=False`), read-only method defaults (`allow_state_changing=False`), and bounded bursts (`BURST_LIMIT = 50`) in `ScanConfig` and `SafeHttpClient`.

## Module Design

**Exports & Check Registration:**
- Subclass `BaseCheck` (`src/autodit/scanner/base_check.py`) and decorate each check class with `@CheckRegistry.register` (`AuthCheck` in `src/autodit/scanner/checks/auth.py`, `DataExposureCheck` in `src/autodit/scanner/checks/data.py`, `RateLimitCheck` in `src/autodit/scanner/checks/rate.py`).
- Import all check classes in `src/autodit/scanner/checks/__init__.py` and list them in `__all__` so `import autodit.scanner.checks` guarantees registration before `CheckRegistry.get_all()` runs.

**Barrel Files (`__init__.py`):**
- Define explicit `__all__` lists in public package entrypoints (`src/autodit/ingestion/__init__.py`, `src/autodit/reporting/__init__.py`, `src/autodit/scanner/checks/__init__.py`, `src/autodit/scanner/roles.py`). Keep `src/autodit/scanner/__init__.py` minimal with a module docstring only.

---

*Convention analysis: 2026-12-03*

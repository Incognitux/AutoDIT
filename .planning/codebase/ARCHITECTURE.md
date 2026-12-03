---
last_mapped_commit: f7b4eeee6ff24c05b39cde6399242ba6e869bba4
last_mapped_at: 2026-12-03
---
<!-- refreshed: 2026-12-03 -->
# Architecture

**Analysis Date:** 2026-12-03

## System Overview

```text
┌─────────────────────────────────────────────────────────────┐
│                   CLI & Entry Layer                         │
│        `src/autodit/cli.py`, `src/autodit/__main__.py`      │
├──────────────────┬──────────────────┬───────────────────────┤
│    Ingestion     │     Scanner      │       Reporting       │
│  `src/autodit/   │  `src/autodit/   │    `src/autodit/      │
│   ingestion/`    │    scanner/`     │     reporting/`       │
└────────┬─────────┴────────┬─────────┴──────────┬────────────┘
         │                  │                     │
         ▼                  ▼                     ▼
┌─────────────────────────────────────────────────────────────┐
│                 Typed Domain Data Contract                  │
│                  `src/autodit/models.py`                    │
└─────────────────────────────────────────────────────────────┘
         │                                        │
         ▼                                        ▼
┌──────────────────────┐              ┌───────────────────────┐
│   Target HTTP API    │              │   JSON / Markdown     │
│  `vuln_api/app.py`   │              │   Audit Reports       │
└──────────────────────┘              └───────────────────────┘
```

## Component Responsibilities

| Component | Responsibility | File |
|-----------|----------------|------|
| CLI Interface | Parses flags, validates target URL and local/remote policy, builds `ScanConfig`, invokes pipeline, sets exit codes (`0`, `1`, `2`) | `src/autodit/cli.py` |
| Domain Models | Defines immutable/typed dataclasses (`Endpoint`, `Evidence`, `Finding`, `RoleContext`, `ScanError`, `ScanResult`, `ScanConfig`) and `Severity` enum | `src/autodit/models.py` |
| OpenAPI Ingestion | Validates OpenAPI 3.x YAML/JSON, resolves local JSON Pointer `$ref`s with cycle protection, emits sorted `Endpoint` models | `src/autodit/ingestion/parser.py` |
| Scan Orchestrator | Instantiates registered `BaseCheck` plugins, filters read-only vs state-changing methods, isolates check errors into `ScanResult` | `src/autodit/scanner/engine.py` |
| Check Plugin Registry | Defines `BaseCheck` ABC (`is_applicable`, `run`) and `CheckRegistry` deterministic sorted registry | `src/autodit/scanner/base_check.py` |
| Safe HTTP Transport | Enforces scheme/host validation, RFC1918/localhost default, explicit timeouts, redirect origin stripping, path param resolution, secret redaction | `src/autodit/scanner/http_client.py` |
| Role Context Loader | Maps privilege tiers (`PRIVILEGE_RANK`) and parses JSON/YAML `--roles-file` definitions into `RoleContext` objects | `src/autodit/scanner/roles.py` |
| Data Fingerprinting | Pure regex, Luhn checksum, Shannon entropy, and JSON key inspection functions for PII/secret detection | `src/autodit/scanner/fingerprints.py` |
| Security Check Plugins | Self-contained check implementations: `AUTH-001` (`auth.py`), `DATA-001` (`data.py`), `RATE-001` (`rate.py`) | `src/autodit/scanner/checks/` |
| Threat Prioritizer | Groups findings per endpoint, computes compound severity via pure matrix function, sorts deterministically | `src/autodit/reporting/prioritizer.py` |
| Report Renderers | Summarizes severity counts and renders deterministic JSON or Markdown reports (with opt-in UTC timestamps) | `src/autodit/reporting/renderers.py` |
| Local Test Target | Isolated FastAPI app with deliberately vulnerable and hardened routes plus matching OpenAPI 3.0.3 spec | `vuln_api/app.py`, `vuln_api/openapi.yaml` |

## Pattern Overview

**Overall:** Deterministic Pipeline with Plugin Registry (`Ingestion → Scanner → Reporting`)

**Key Characteristics:**
- **Strict module decoupling via typed models:** `ingestion/`, `scanner/`, and `reporting/` communicate exclusively through dataclasses in `src/autodit/models.py` rather than shared mutable state or raw dicts.
- **Decorator-driven check registration:** Security checks subclass `BaseCheck` and register via `@CheckRegistry.register` (`src/autodit/scanner/base_check.py`); importing `autodit.scanner.checks` in `src/autodit/scanner/engine.py` populates the registry.
- **Deterministic execution and output:** OpenAPI paths/methods, registered checks, role evaluation order, findings, and errors are sorted explicitly at every stage; wall-clock timestamps are omitted from reports unless `--include-timestamp` is passed.
- **Guardrail-enforced HTTP boundary:** All outbound target traffic flows through `SafeHttpClient` (`src/autodit/scanner/http_client.py`), enforcing localhost/private network defaults, bounded timeouts, and cross-origin header stripping.

## Layers

**CLI & Entry Layer:**
- Purpose: Accept CLI arguments, enforce pre-flight safety checks, wire pipeline stages, write output, and translate scan status/severity thresholds into process exit codes.
- Location: `src/autodit/cli.py`, `src/autodit/__main__.py`
- Contains: Click command group `cli`, `scan` command, `main()` entrypoint.
- Depends on: `src/autodit/models.py`, `src/autodit/ingestion/parser.py`, `src/autodit/scanner/engine.py`, `src/autodit/scanner/http_client.py`, `src/autodit/scanner/roles.py`, `src/autodit/reporting/prioritizer.py`, `src/autodit/reporting/renderers.py`.
- Used by: End-user CLI (`autodit`), `python -m autodit`, pre-commit hooks (`.pre-commit-hooks.yaml`), CI/CD workflows.

**Domain Contract Layer:**
- Purpose: Provide shared typed data structures passed across pipeline boundaries.
- Location: `src/autodit/models.py`
- Contains: `Severity`, `Endpoint`, `Evidence`, `Finding`, `RoleContext`, `ScanError`, `ScanResult`, `ScanConfig`.
- Depends on: Python standard library only (`dataclasses`, `enum`, `pathlib`, `typing`).
- Used by: All layers (`cli.py`, `ingestion/`, `scanner/`, `reporting/`).

**Ingestion Layer:**
- Purpose: Load, validate, dereference, and normalize OpenAPI 3.x specifications into `Endpoint` models.
- Location: `src/autodit/ingestion/parser.py`
- Contains: `parse_openapi_spec()` and local JSON Pointer `$ref` resolver `_resolve_refs()`.
- Depends on: `PyYAML`, `openapi-spec-validator`, `src/autodit/models.py`.
- Used by: `src/autodit/cli.py`, integration tests.

**Scanner Orchestration & Check Layer:**
- Purpose: Execute applicable checks deterministically against target endpoints, capture HTTP evidence, and isolate per-check transport/parsing errors.
- Location: `src/autodit/scanner/engine.py`, `src/autodit/scanner/base_check.py`, `src/autodit/scanner/http_client.py`, `src/autodit/scanner/roles.py`, `src/autodit/scanner/fingerprints.py`, `src/autodit/scanner/checks/`
- Contains: `execute_scan()`, `run_scan()`, `BaseCheck`, `CheckRegistry`, `SafeHttpClient`, role loader, fingerprinting detectors, and check plugins (`AuthCheck`, `DataExposureCheck`, `RateLimitCheck`).
- Depends on: `requests`, `PyYAML`, `src/autodit/models.py`.
- Used by: `src/autodit/cli.py`, `tests/`.

**Reporting Layer:**
- Purpose: Correlate per-endpoint findings into compound severities and format deterministic output.
- Location: `src/autodit/reporting/prioritizer.py`, `src/autodit/reporting/renderers.py`
- Contains: `SEVERITY_ORDER`, `compute_compound_severity()`, `prioritize_findings()`, `summarize_findings()`, `render_json()`, `render_markdown()`.
- Depends on: `src/autodit/models.py`.
- Used by: `src/autodit/cli.py`, `tests/`.

**Isolated Test Target Layer:**
- Purpose: Provide a local, non-packaged FastAPI target with vulnerable and hardened endpoints for regression testing and demos.
- Location: `vuln_api/app.py`, `vuln_api/__main__.py`, `vuln_api/openapi.yaml`
- Contains: FastAPI routes, mock `USERS_DB`, sliding-window rate limiter on `/api/v1/hardened/login`, Uvicorn launcher bound strictly to `127.0.0.1:5050`.
- Depends on: `fastapi`, `uvicorn`, `pydantic`.
- Used by: `tests/conftest.py` (`vuln_api_url` fixture) and manual CLI verification.

## Data Flow

### Primary Request Path (`autodit scan`)

1. **CLI pre-flight & config assembly** (`src/autodit/cli.py:119-156`): `scan()` validates `target` via `validate_target_url()`, blocks non-local targets unless `--allow-remote` is set (`is_local_or_private_target()`), loads optional `--roles-file` and inline token flags into `list[RoleContext]`, and constructs `ScanConfig`.
2. **Specification ingestion** (`src/autodit/cli.py:130`, `src/autodit/ingestion/parser.py:45-80`): `parse_openapi_spec()` parses YAML/JSON, validates via `openapi_spec_validator.validate()`, resolves `#/` `$ref` pointers with cycle tracking, detects auth requirements (`"security" in op or "security" in spec`), and returns `list[Endpoint]` sorted by `(path, method)`.
3. **Deterministic check orchestration** (`src/autodit/scanner/engine.py:13-50`): `execute_scan()` retrieves check classes sorted by `check_id` from `CheckRegistry.get_all()`. For each sorted `Endpoint`, it skips `POST`/`PUT`/`PATCH`/`DELETE` unless `config.allow_state_changing` is true, checks `check.is_applicable(endpoint, config)`, and invokes `check.run(endpoint, config)`.
4. **Check execution & safe HTTP transport** (`src/autodit/scanner/checks/*.py`, `src/autodit/scanner/http_client.py:128-197`):
   - `AuthCheck` (`AUTH-001`) probes endpoints where `endpoint.auth_required` is true: first unauthenticated, then sorted authenticated `RoleContext` entries to detect broken auth, BFLA, and BOLA/IDOR.
   - `DataExposureCheck` (`DATA-001`) sends an unauthenticated request (falling back to highest-privilege `RoleContext` on `401`/`403`), validates JSON when expected, and runs `find_sensitive_matches()`, `inspect_payload_for_sensitive_keys()`, `find_high_entropy_strings()`, and OpenAPI `find_undeclared_fields()`.
   - `RateLimitCheck` (`RATE-001`) skips benign routes (`/health`, `/metrics`, `/static/`, etc.) and sends up to `min(config.rate_limit_burst, 50)` requests checking for HTTP `429` or `Retry-After` / `X-RateLimit-*` / `RateLimit-*` headers.
   - Every finding wraps sanitized headers (`sanitize_headers()`) and redacted body excerpts (`redact_secrets(text[:200])`) inside `Evidence`.
5. **Threat prioritization & rendering** (`src/autodit/cli.py:159-189`, `src/autodit/reporting/prioritizer.py:42-80`, `src/autodit/reporting/renderers.py:24-133`): `prioritize_findings()` groups findings by `endpoint`, upgrades severities using `compute_compound_severity()`, and sorts by `(SEVERITY_ORDER, endpoint, check_id, title)`. `render_json()` or `render_markdown()` formats summary counts, findings, and any `ScanError` entries.
6. **Exit code resolution** (`src/autodit/cli.py:190-200`): Exits with code `2` if `scan_result.errors` is non-empty (`failed` or `incomplete` scan), code `1` if any finding meets or exceeds `--fail-on`, or code `0` otherwise.

### Secondary Flow: Compound Severity Calculation

1. `prioritize_findings()` (`src/autodit/reporting/prioritizer.py:48-56`) collects all `check_id` values present per unique `"METHOD /path"` endpoint string.
2. `compute_compound_severity()` (`src/autodit/reporting/prioritizer.py:16-39`) maps combinations:
   - `AUTH-001` + `DATA-001` + `RATE-001` → `Severity.CRITICAL`
   - `AUTH-001` (without both `DATA-001` and `RATE-001`) → `Severity.HIGH`
   - `DATA-001` (without `AUTH-001`) → `Severity.MEDIUM`
   - `RATE-001` only → `Severity.LOW`
3. Individual findings are never downgraded: `final_severity` upgrades a finding's initial severity (`HIGH` from checks) only if `compound` has a higher priority order (`SEVERITY_ORDER[compound] < SEVERITY_ORDER[finding.severity]`), meaning single-check findings keep `HIGH` while multi-check endpoints with all three checks elevate to `CRITICAL`.

**State Management:**
- AutoDIT core (`src/autodit/`) holds zero cross-scan mutable state; each `BaseCheck.run()` instantiates its own `SafeHttpClient` (`requests.Session()`), and `ScanConfig` / `ScanResult` are scoped to a single invocation.
- The only global state in `src/autodit/` is the class-level plugin dictionary `CheckRegistry._registry` (`src/autodit/scanner/base_check.py:29`), populated once at import time.
- `vuln_api/app.py` stores in-memory `USERS_DB` (`vuln_api/app.py:16-27`) and `_HARDENED_LOGIN_HITS` (`vuln_api/app.py:79`) for test simulation; `tests/conftest.py:74,105` clears `_HARDENED_LOGIN_HITS` around each test server lifecycle.

## Key Abstractions

**`BaseCheck` & `CheckRegistry`:**
- Purpose: Uniform plugin contract for deterministic security checks.
- Examples: `src/autodit/scanner/base_check.py`, `src/autodit/scanner/checks/auth.py`, `src/autodit/scanner/checks/data.py`, `src/autodit/scanner/checks/rate.py`
- Pattern: Abstract Base Class (`check_id`, `name`, `description`, `remediation`, `is_applicable()`, `run()`) paired with class-decorator registration (`@CheckRegistry.register`) and lexicographical ordering by `check_id`.

**`SafeHttpClient`:**
- Purpose: Guardrail-enforced HTTP transport wrapper used by all active checks.
- Examples: `src/autodit/scanner/http_client.py:128-197`
- Pattern: Wraps `requests.Session` with manual redirect loop (`allow_redirects=False` up to `MAX_REDIRECTS = 5`), validating every hop with `_check_target_allowed()`, stripping cookies and auth headers on cross-origin redirects, and defaulting `timeout=5.0`.

**Typed Audit Pipeline Models:**
- Purpose: Enforce clean module boundaries between ingestion, scanning, prioritization, and rendering.
- Examples: `src/autodit/models.py:9-93`
- Pattern: Standard library `@dataclass` records and `str` `Enum` (`Severity`).

## Entry Points

**CLI Command (`autodit` / `python -m autodit`):**
- Location: `pyproject.toml:30` (`autodit = "autodit.cli:main"`), `src/autodit/__main__.py`, `src/autodit/cli.py:22-205`
- Triggers: Direct shell invocation, CI pipelines, `.pre-commit-hooks.yaml` (`entry: autodit scan`).
- Responsibilities: Argument parsing, URL/host policy enforcement, role loading, invoking `parse_openapi_spec` → `execute_scan` → `prioritize_findings` → `render_json`/`render_markdown`, writing files, and setting exit codes.

**Programmatic Scan API (`execute_scan` / `run_scan`):**
- Location: `src/autodit/scanner/engine.py:13-55`
- Triggers: Direct Python imports in `src/autodit/cli.py` and `tests/`.
- Responsibilities: Orchestrate registered checks over `list[Endpoint]` and return `ScanResult` (or `list[Finding]` via `run_scan`).

**Vulnerable/Hardened Target Server (`python -m vuln_api`):**
- Location: `vuln_api/__main__.py`, `vuln_api/app.py`
- Triggers: Manual local execution or `tests/conftest.py:72-105` background Uvicorn thread.
- Responsibilities: Serve local FastAPI endpoints on `127.0.0.1` for integration testing and demos.

## Architectural Constraints

- **Threading:** Synchronous single-threaded execution in `src/autodit/`; concurrency is avoided to preserve deterministic request ordering and rate-limit behavior. `tests/conftest.py:83` spawns a single daemon `threading.Thread` solely to host `uvicorn.Server` during integration tests.
- **Global state:** `CheckRegistry._registry` (`src/autodit/scanner/base_check.py:29`) is a module-level registry dictionary mutated only by `@CheckRegistry.register` during module import. `vuln_api/app.py:79` uses module-level `_HARDENED_LOGIN_HITS` list for sliding-window rate-limiting state.
- **Circular imports:** Avoided by keeping `src/autodit/models.py` dependency-free within the package and importing `autodit.scanner.checks` at top-level only in `src/autodit/scanner/engine.py:5`.
- **Packaging isolation:** `pyproject.toml:32-33` sets `where = ["src"]` so `vuln_api/` and `tests/` are excluded from built wheels.
- **Safety & determinism boundaries:** Never introduce LLM/probabilistic calls, unrequested crawling, destructive payloads, or implicit remote scanning; keep every check bounded (`BURST_LIMIT = 50` in `src/autodit/scanner/checks/rate.py:12`) and every collection sorted.

## Anti-Patterns

### Calling `requests` directly from checks

**What happens:** Making HTTP calls via `requests.get()` / `requests.request()` directly inside a check plugin.
**Why it's wrong:** Bypasses target URL validation (`--allow-remote` guard), explicit timeout defaults, manual redirect host checks, and cross-origin auth/cookie stripping.
**Do this instead:** Instantiate `SafeHttpClient(allow_remote=config.allow_remote, timeout=config.timeout)` and call `client.request(...)` as done in `src/autodit/scanner/checks/auth.py:65-70`.

### Passing unredacted headers or raw response bodies into `Finding.evidence`

**What happens:** Assigning `role.get_headers()` or `response.text` directly onto `Evidence`.
**Why it's wrong:** Leaks bearer tokens, API keys, cookies, or raw secrets into Markdown/JSON reports and CI logs.
**Do this instead:** Wrap headers with `sanitize_headers()` and excerpts with `redact_secrets(response.text[:200])` from `src/autodit/scanner/http_client.py:73-97`, matching `src/autodit/scanner/checks/data.py:170-172`.

### Returning non-deterministic ordering or embedding wall-clock timestamps by default

**What happens:** Iterating unordered sets/dicts directly into `Finding` descriptions or emitting `datetime.now()` unconditionally in reports.
**Why it's wrong:** Breaks byte-identical report reproducibility across repeated runs in pre-commit and CI gates.
**Do this instead:** Sort endpoints (`(ep.path, ep.method)`), matches (`sorted(...)`), errors, and prioritized findings deterministically, and gate timestamps behind `include_timestamp: bool = False` (`src/autodit/reporting/renderers.py:29,39-40`).

## Error Handling

**Strategy:** Fail fast on invalid CLI inputs/specs/policy violations (`click.ClickException`, exit code `1`); isolate per-endpoint transport and payload errors during scanning into `ScanError` records so partial results remain visible while still signaling failure (`SystemExit(2)`).

**Patterns:**
- **Pre-scan validation (`src/autodit/cli.py:119-140`):** Catch `ValueError` from `validate_target_url()` and exceptions from `parse_openapi_spec()` or `load_roles_file()`, converting them into `click.ClickException` (exit `1`).
- **Check-level error isolation (`src/autodit/scanner/engine.py:31-43`):** Catch `(requests.RequestException, ValueError)` per `(endpoint, check)` pair, redact secrets from the error string via `redact_secrets(str(exc))`, and append `ScanError` to `ScanResult.errors` instead of aborting remaining checks.
- **Scan status propagation (`src/autodit/models.py:77-82`, `src/autodit/cli.py:190-195`):** `ScanResult.status` evaluates to `"completed"` (0 errors), `"incomplete"` (`checks_succeeded > 0` with errors), or `"failed"` (`checks_succeeded == 0` with errors). Any errors trigger exit code `2` after writing the report.

## Cross-Cutting Concerns

**Logging:** No logging framework is used; CLI status, rendered output, and error counts write directly to stdout/stderr via `click.echo()` (`src/autodit/cli.py:184-194`).
**Validation:** OpenAPI schemas are validated via `openapi_spec_validator.validate()` (`src/autodit/ingestion/parser.py:51-52`); target URLs and local/private IP ranges are validated via `urllib.parse` and `ipaddress` (`src/autodit/scanner/http_client.py:45-70`); role files are schema-checked in `load_roles_file()` (`src/autodit/scanner/roles.py:20-60`).
**Authentication:** Managed exclusively as stateless `RoleContext` bearer tokens and custom header maps (`src/autodit/models.py:47-60`, `src/autodit/scanner/roles.py:10-60`), injected per request in `AuthCheck` and `DataExposureCheck` and scrubbed by `sanitize_headers()` before storage in `Evidence`.

---

*Architecture analysis: 2026-12-03*

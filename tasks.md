# AutoDIT — Tasks & Implementation Roadmap

> **Purpose**: Single source of truth for implementation status, prioritized backlog, and multi-agent task coordination.
> **Rules**: Follow [AGENTS.md](AGENTS.md) for architecture, safety guardrails, and definition of done. Claim tasks in [HANDOFF.md](HANDOFF.md) before editing shared files.

---

## Current Baseline (Verified)

| Area | Status | Details |
|---|---|---|
| **Data Models** | Done | `src/autodit/models.py` (`Severity`, `Endpoint`, `Evidence`, `Finding`, `ScanConfig`) |
| **OpenAPI / GraphQL Ingestion** | Done | `src/autodit/ingestion/parser.py` parses & validates OpenAPI 3.x; `src/autodit/ingestion/graphql.py` provides GraphQL foundation-only scaffolding |
| **Scanner Engine** | Done | `src/autodit/scanner/engine.py`, `base_check.py`, `http_client.py` (timeout, localhost/scheme/redirect guard, redaction) |
| **Checks** | Done | `AUTH-001`, `DATA-001`, `RATE-001`, `CORS-001`, `HEADERS-001`, `INPUT-001` |
| **Reporting** | Done | `src/autodit/reporting/prioritizer.py` & `renderers.py` (deterministic JSON, Markdown, and SARIF) |
| **CLI** | Done | `src/autodit/cli.py` wired to `parse_openapi_spec` -> `run_scan` -> `prioritize_findings` -> `render_json`/`render_markdown`/`render_sarif`, with `--fail-on`, `--allow-remote`, `--allow-state-changing`, `--rate-burst`, role flags, and `--include-timestamp` |
| **Test Suite** | Passing (119 tests) | `119 passed` via `.venv/bin/pytest` (unit + live `vuln_api` integration, multi-role, SARIF, GraphQL, and determinism tests) |
| **Linter / Typecheck** | Clean | `ruff check .` passes; `ruff format --check .` passes (52 files); `mypy src` passes (`0` errors across 23 source files) |

---

## Priority 0 — MVP Blockers (Do First)

### `[P0-1]` Wire CLI `scan` command to the full audit pipeline
- **Status**: `[x]` Done
- **Files**: `src/autodit/cli.py`, `tests/test_cli.py` (new)
- **Dependencies**: None
- **Scope**:
  - Construct `ScanConfig(target_url=target, spec_path=spec, allow_remote=allow_remote)` in `cli.scan`.
  - Execute `parse_openapi_spec(spec)` -> `run_scan(endpoints, config)` -> `prioritize_findings(findings)`.
  - Render output via `render_json` or `render_markdown` based on `--format`; write to `--output` if provided, else stdout.
  - Add `--fail-on` option (`low`, `medium`, `high`, `critical`, `none`; default `none` or documented CI behavior) to return non-zero exit code when findings meet/exceed threshold.
  - Handle invalid OpenAPI specs, unreachable targets, and external-target `ValueError` with clean Click error messages and non-zero exit codes.
- **Acceptance Criteria**:
  - `autodit scan vuln_api/openapi.yaml --target http://127.0.0.1:5050` outputs a prioritized report.
  - `tests/test_cli.py` covers `markdown` output, `json` output, `--output` file writing, `--fail-on` exit codes, and `--allow-remote` rejection.

### `[P0-2]` Fix `mypy src` type-checking errors
- **Status**: `[x]` Done
- **Files**: `src/autodit/scanner/http_client.py`, `src/autodit/ingestion/parser.py`, `pyproject.toml`
- **Dependencies**: None
- **Scope**:
  - Fix `http_client.py:76` where `**kwargs: object` triggers 14 `arg-type` errors against `requests.Session.request` (type parameters explicitly or use `TypedDict`/`Unpack` or explicit parameters like `headers`, `json`, `params`, `data`, `timeout`).
  - Fix `parser.py:6` (`import yaml` missing stubs) by adding `types-PyYAML` to `[project.optional-dependencies].dev` in `pyproject.toml` (and/or configuring `mypy` if offline).
- **Acceptance Criteria**:
  - `.venv/bin/python -m mypy src` exits with code `0` and zero errors.

### `[P0-3]` Reconcile `vuln_api/app.py` uncommitted changes
- **Status**: `[x]` Done
- **Files**: `vuln_api/app.py`, `vuln_api/openapi.yaml`
- **Dependencies**: None
- **Scope**:
  - Review and commit or revert the 4-line uncommitted diff in `vuln_api/app.py` (`response_model=None` removal).
  - Verify `python -m vuln_api` starts cleanly on `127.0.0.1:5050` and matches `vuln_api/openapi.yaml`.
  - Add a hardened rate-limited route (e.g., `/api/v1/hardened/login`) if `test_scan_hardened.py` is to run live against `vuln_api`.

---

## Priority 1 — Core Detection Depth, Safety & Verification

### `[P1-1]` Implement true Multi-Role State Simulation in `AUTH-001`
- **Status**: `[x]` Done
- **Files**: `src/autodit/models.py`, `src/autodit/scanner/roles.py`, `src/autodit/scanner/checks/auth.py`, `src/autodit/cli.py`, `tests/test_roles.py`
- **Dependencies**: `P0-1`
- **Scope**:
  - Add optional `roles: list[RoleContext]` to `ScanConfig` (defaulting to unauthenticated + any user-provided roles so zero-config still works).
  - Support optional CLI token/role flags (e.g., `--token`, `--low-priv-token`, `--alt-user-token` or `--roles-file`) without making config mandatory.
  - Upgrade `AuthCheck.run()` to:
    - Flag `2xx` responses (`200`, `201`, `204`) on `auth_required=True` endpoints without credentials.
    - Compare responses across `RoleContext` identities (e.g., low-privilege vs high-privilege for BFLA, User A vs User B for BOLA/IDOR) when multiple roles are supplied.
    - Redact all tokens/headers in `Evidence.request_headers` via `sanitize_headers()`.

### `[P1-2]` Upgrade `DATA-001` with OpenAPI schema diffing, expanded fingerprints & path-param resolution
- **Status**: `[x]` Done
- **Files**: `src/autodit/scanner/fingerprints.py`, `src/autodit/scanner/checks/data.py`, `tests/test_fingerprints.py`
- **Dependencies**: None
- **Scope**:
  - Expand `fingerprints.py` to cover: emails, phone numbers, credit-card-like patterns (Luhn-validated to avoid false positives), API keys/secrets, and deterministic Shannon entropy checks on string values.
  - Add positive **and** negative unit tests for every new pattern in `tests/test_fingerprints.py`.
  - In `DATA-001`, resolve path parameters dynamically from `endpoint.parameters` (by schema type: integer -> `1`, string -> `test`, uuid -> fixed deterministic UUID) instead of only `{user_id}` / `{id}`.
  - Compare returned JSON keys against `endpoint.response_schemas` (200/201 schema properties) to flag undeclared/excessive fields leaking beyond the spec.

### `[P1-3]` Upgrade `RATE-001` header detection & enforce read-only default safety guardrail
- **Status**: `[x]` Done
- **Files**: `src/autodit/models.py`, `src/autodit/scanner/engine.py`, `src/autodit/scanner/checks/rate.py`, `src/autodit/cli.py`
- **Dependencies**: `P0-1`
- **Scope**:
  - Update `RATE-001` to inspect `Retry-After` and `X-RateLimit-*` (`X-RateLimit-Limit`, `X-RateLimit-Remaining`, `X-RateLimit-Reset`) headers in addition to `HTTP 429`.
  - Avoid false positives on benign health/static endpoints or make burst sensitivity configurable/documented.
  - Enforce `AGENTS.md` safety rule: skip state-changing methods (`POST`, `PUT`, `PATCH`, `DELETE`) by default unless an explicit opt-in flag (e.g., `--allow-state-changing` on CLI / `ScanConfig.allow_state_changing: bool = False`) is set.

### `[P1-4]` Add live-server integration tests against `vuln_api`
- **Status**: `[x]` Done
- **Files**: `tests/conftest.py`, `tests/test_scan_vulnerable.py`, `tests/test_scan_hardened.py`
- **Dependencies**: `P0-1`, `P0-3`
- **Scope**:
  - Keep fast mocked unit tests, and add live integration tests (using `uvicorn` background fixture or `httpx`/`FastAPI` test harness on `127.0.0.1`) parsing `vuln_api/openapi.yaml` and running `run_scan` + `prioritize_findings`.
  - Assert the exact expected finding set on vulnerable routes and **zero** findings on `/api/v1/hardened/*` routes.
  - Add a determinism test verifying two consecutive runs produce byte-identical JSON/Markdown output.

### `[P1-5]` Align documentation with current codebase & `AGENTS.md`
- **Status**: `[x]` Done
- **Files**: `README.md`, `AGENTS.md`, `HOW_IT_WORKS.md`
- **Dependencies**: `P0-1`
- **Scope**:
  - Update `README.md` Quickstart (replace legacy `testApp.py` / `scanner.py` / `config.json` references with `python -m vuln_api` and `autodit scan ...`, and fix the MIT license badge to `GPL-3.0-or-later` matching `pyproject.toml`).
  - Reconcile severity levels between `AGENTS.md` (`High / Medium / Low`) and `models.py` / `prioritizer.py` / `README.md` (`CRITICAL / HIGH / MEDIUM / LOW`).

---

## Priority 2 — Developer Experience & CI/CD Gate

### `[P2-1]` Pre-commit hook & GitHub Actions CI
- **Status**: `[x]` Done
- **Files**: `.pre-commit-hooks.yaml` (new), `.github/workflows/ci.yml` (new)
- **Dependencies**: `P0-1`, `P0-2`, `P1-4`
- **Scope**:
  - Add `.github/workflows/ci.yml` running `pytest`, `ruff check .`, `ruff format --check .`, and `mypy src`.
  - Add `.pre-commit-hooks.yaml` exposing `autodit` as a pre-commit hook.

### `[P2-2]` Report polish & exit-code ergonomics
- **Status**: `[x]` Done
- **Files**: `src/autodit/reporting/renderers.py`, `src/autodit/cli.py`
- **Dependencies**: `P0-1`
- **Scope**:
  - Include deterministic scan summary counts by severity (`CRITICAL`, `HIGH`, `MEDIUM`, `LOW`) in Markdown and JSON outputs.
  - Ensure no non-deterministic fields (e.g., wall-clock timestamps) break byte-identical determinism unless explicitly requested.

---

## Future Scope (Post-MVP)

### `[FUT-1]` GraphQL foundation-only scaffolding
- **Status**: `[x]` Done
- **Files**: `src/autodit/ingestion/graphql.py`, `tests/test_graphql.py`
- **Notes**: Per `AGENTS.md`, provides `GraphQLOperation`, `GraphQLParser`, and `GraphQLSchemaStub` foundation interfaces; full GraphQL checks remain out of scope.

### `[FUT-2]` Additional deterministic checks
- **Status**: `[x]` Done
- **Files**: `src/autodit/scanner/checks/cors.py` (`CORS-001`), `src/autodit/scanner/checks/headers.py` (`HEADERS-001`), `src/autodit/scanner/checks/input.py` (`INPUT-001`), `tests/test_cors.py`, `tests/test_headers.py`, `tests/test_input.py`
- **Notes**: Registered via `@CheckRegistry.register`, integrated into `compute_compound_severity()`, with positive and negative tests, evidence, and remediation.

### `[FUT-3]` SARIF output formatter
- **Status**: `[x]` Done
- **Files**: `src/autodit/reporting/renderers.py` (`render_sarif`), `src/autodit/cli.py` (`--format sarif`), `tests/test_renderers.py`, `tests/test_cli.py`
- **Notes**: Emits SARIF 2.1.0 output for GitHub Code Scanning / CI integration.

---

## Standard Verification Commands

Run these before marking any task complete:

```bash
.venv/bin/python -m pytest -v
.venv/bin/ruff check .
.venv/bin/ruff format --check .
.venv/bin/python -m mypy src
```

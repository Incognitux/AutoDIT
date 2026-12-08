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
| **Reporting** | Done | `src/autodit/reporting/prioritizer.py`, `renderers.py`, `html_renderer.py`, `pdf_renderer.py` (deterministic JSON, Markdown, SARIF v2.1.0, HTML, and PDF 1.4) |
| **CLI** | Done | `src/autodit/cli.py` wired to `parse_openapi_spec` -> `execute_scan` -> `prioritize_findings` -> `render_*`, plus `autodit ui` web console |
| **Web Console (UI)** | Done | `src/autodit/ui/` (localhost-guarded FastAPI server + offline console; `P3-1`..`P3-6` and `P4-1`..`P4-14` complete, including theme toggle, command palette, shareable filters, drag-reorder roles, and live target dot) |
| **Test Suite** | Passing (125 tests) | `125 passed` via `.venv/Scripts/pytest.exe` (unit + live `vuln_api` integration, UI/export, multi-role, SARIF, GraphQL, and determinism tests) |
| **Linter / Typecheck** | Clean | `ruff check .` passes; `ruff format --check .` passes (58 files); `mypy src` passes (`0` errors across 28 source files) |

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

## Priority 3 — Web Console Polish (UI/UX)

### `[P3-1]` Style number input spinners (increase/decrease arrows)
- **Status**: `[x]` Done
- **Files**: `src/autodit/ui/static/index.html`, `src/autodit/ui/static/styles.css`, `src/autodit/ui/static/app.js`
- **Scope**: The native `<input type="number">` spinners look inconsistent/ugly across browsers. Add custom styling to hide native spinners and optionally add custom +/- buttons, or at minimum style them consistently.
- **Acceptance Criteria**: Number inputs (rate burst, timeout) have clean, consistent appearance without native browser spinners.

### `[P3-2]` Fix multi-role token input overflow
- **Status**: `[x]` Done
- **Files**: `src/autodit/ui/static/styles.css`, `src/autodit/ui/static/app.js`
- **Scope**: The `.role-row` grid layout (`grid-template-columns: 1fr 84px 1fr 28px`) causes the token input to overflow the sidebar on narrower widths. Make the row responsive — allow wrapping or use flex with min-widths so inputs don't overflow.
- **Acceptance Criteria**: Role rows render cleanly at minimum sidebar width (≈300px) without horizontal scroll or clipped inputs.

### `[P3-3]` Add resizable panes (sidebar & detail pane)
- **Status**: `[x]` Done
- **Files**: `src/autodit/ui/static/index.html`, `src/autodit/ui/static/styles.css`, `src/autodit/ui/static/app.js`
- **Scope**: Add drag handles between sidebar/main and between findings table/detail pane. Use CSS `resize` or a JS drag handler with `grid-template-columns` / `grid-template-rows` adjustment. Persist sizes in `localStorage`.
- **Acceptance Criteria**: User can drag to resize sidebar and detail pane; sizes persist across reloads.

### `[P3-4]` Improve Target & Spec section UX
- **Status**: `[x]` Done
- **Files**: `src/autodit/ui/static/index.html`, `src/autodit/ui/static/styles.css`, `src/autodit/ui/static/app.js`
- **Scope**: The current section feels basic. Add visual grouping, better labels, and inline validation feedback (e.g., green check when spec parses, red when target unreachable). Consider a compact "card" style.
- **Acceptance Criteria**: Section looks polished with clear visual hierarchy and immediate feedback.

### `[P3-5]` Replace spec textarea with edit-in-modal button
- **Status**: `[x]` Done
- **Files**: `src/autodit/ui/static/index.html`, `src/autodit/ui/static/styles.css`, `src/autodit/ui/static/app.js`
- **Scope**: Remove the always-visible `<textarea id="spec-content">`. Add an "Edit spec" button that opens a modal with a full-screen editor (CodeMirror/Monaco or native `<textarea>` with monospace font). On save, update the hidden spec content and re-parse.
- **Acceptance Criteria**: Spec content is not visible by default; "Edit spec" opens a modal editor; saving updates the internal state and triggers re-parse.

### `[P3-6]` Make target base URL a combobox (dropdown + typable)
- **Status**: `[x]` Done
- **Files**: `src/autodit/ui/static/index.html`, `src/autodit/ui/static/styles.css`, `src/autodit/ui/static/app.js`
- **Scope**: Replace `<input id="target-url" type="url">` with a `<datalist>`-backed combobox or a custom dropdown. Pre-populate with common localhost ports (5050, 8000, 3000, 8080) and the current value. Allow free typing for arbitrary URLs.
- **Acceptance Criteria**: User can select from dropdown or type custom URL; recent/preset targets appear as suggestions.

---

## Priority 4 — Web Console UX Enhancements (Post-P3 Polish)

### `[P4-1]` Keyboard shortcut for "Run Audit" (Cmd/Ctrl+Enter)
- **Status**: `[x]` Done
- **Files**: `src/autodit/ui/static/app.js`
- **Scope**: Add global keydown listener for `metaKey/ctrlKey + Enter` to trigger audit when Run button is enabled.
- **Acceptance Criteria**: Pressing Cmd/Ctrl+Enter runs audit; does nothing if button disabled or modal open.

### `[P4-2]` Persist "Advanced options" panel open/closed state
- **Status**: `[x]` Done
- **Files**: `src/autodit/ui/static/app.js`, `src/autodit/ui/static/index.html`
- **Scope**: Store `autodit.ui.advancedOpen` in localStorage; restore on init; update on toggle.
- **Acceptance Criteria**: Panel state persists across reloads.

### `[P4-3]` Show check descriptions as tooltips on checks list
- **Status**: `[x]` Done
- **Files**: `src/autodit/ui/static/styles.css`, `src/autodit/ui/static/app.js`
- **Scope**: Body-level fixed `.tooltip` driven by `.check-row[data-tip]`, shown on hover and keyboard focus, positioned within the viewport so it is not clipped by the scrollable sidebar. Descriptions are also exposed to screen readers via per-row `sr-only` text + `aria-describedby` (replaces the native `title` attribute to avoid double tooltips).
- **Acceptance Criteria**: Hovering or focusing a check row shows the full description; tooltip stays inside the viewport at any sidebar width; no native browser tooltip.

### `[P4-4]` Copy finding to clipboard button in detail pane
- **Status**: `[x]` Done
- **Files**: `src/autodit/ui/static/app.js`, `src/autodit/ui/static/styles.css`
- **Scope**: Add "Copy" button next to check ID in finding detail header; copies a formatted finding summary (ID, severity, endpoint, title, description, remediation, redacted evidence). Cmd/Ctrl+C copies the selected finding when the Findings tab is active, no text is selected, and focus is not in a text field. Button shows a green check confirmation briefly.
- **Acceptance Criteria**: Click or shortcut copies the finding summary; button shows green "copied" feedback; native text copy is not intercepted when a selection exists.

### `[P4-5]` Severity filter counts on chips (e.g., "Critical (3)")
- **Status**: `[x]` Done
- **Files**: `src/autodit/ui/static/app.js`
- **Notes**: `updateSeverityCounts()` runs inside `renderFindingsTable`; counts reflect the active check/search filters but ignore the severity chip itself, so every chip stays accurate.

### `[P4-6]` Show total requests sent in KPI strip
- **Status**: `[x]` Done
- **Files**: `src/autodit/models.py`, `src/autodit/scanner/http_client.py`, `src/autodit/scanner/engine.py`, `src/autodit/ui/server.py`, `src/autodit/ui/static/index.html`, `src/autodit/ui/static/app.js`
- **Notes**: `SafeHttpClient.requests_sent` counts every wire request (including redirects) and is surfaced as `ScanResult.requests_sent` -> `telemetry.requests_sent` -> `#kpi-requests`.

### `[P4-7]` Inline validation on target URL (live reachability dot)
- **Status**: `[x]` Done
- **Files**: `src/autodit/ui/static/index.html`, `src/autodit/ui/static/app.js`, `src/autodit/ui/static/styles.css`
- **Notes**: A 500 ms debounced probe hits `/api/targets/probe?target=…`; the dot shows green when the URL comes back live and red on failure/timeout/refused. Stale responses are discarded via a sequence counter, and the result is mirrored in a `role="status"` live region.

### `[P4-8]` Empty state illustrations for findings/surface tabs
- **Status**: `[x]` Done
- **Files**: `src/autodit/ui/static/index.html`, `src/autodit/ui/static/styles.css`, `src/autodit/ui/static/app.js`
- **Notes**: `buildEmptyState()` renders inline SVG + guidance for the findings table ("No audit run yet" / "No findings match this filter"), the empty detail pane, and a spec-less attack surface. Both panes render their empty state on load via `init()`.

### `[P4-9]` Focus trap in spec modal (accessibility)
- **Status**: `[x]` Done
- **Files**: `src/autodit/ui/static/app.js`
- **Notes**: `trapModalFocus` cycles Tab/Shift+Tab within the dialog, Esc closes it, and the element that opened the modal is restored on close (`state.modalTrigger`).

### `[P4-10]` Dark/Light theme toggle (persist in localStorage)
- **Status**: `[x]` Done
- **Files**: `src/autodit/ui/static/index.html`, `src/autodit/ui/static/styles.css`, `src/autodit/ui/static/app.js`
- **Notes**: Topbar toggle swaps a `:root[data-theme="light"]` palette, persists `autodit.ui.theme`, and defaults to the OS `prefers-color-scheme` when nothing is stored. An inline head script applies the theme before first paint to avoid a flash.

### `[P4-11]` Drag-to-reorder roles in multi-role list
- **Status**: `[x]` Done
- **Files**: `src/autodit/ui/static/app.js`, `src/autodit/ui/static/styles.css`
- **Notes**: Grip handle per role drives native HTML5 drag-and-drop with before/after drop indicators; `collectRoles()` already reads DOM order, so the sequence flows through to BFLA/BOLA checks. Keyboard alternative: focus the handle and press Alt+↑/↓.

### `[P4-12]` Export current filter state as shareable URL
- **Status**: `[x]` Done
- **Files**: `src/autodit/ui/static/index.html`, `src/autodit/ui/static/app.js`, `src/autodit/ui/static/styles.css`
- **Notes**: "Share view" copies `?sev=…&check=…&q=…` and keeps the address bar in sync via `history.replaceState`. URL params are restored on load (including the check dropdown once `/api/meta` populates it).

### `[P4-13]` Command palette (Cmd/Ctrl+K) for quick actions
- **Status**: `[x]` Done
- **Files**: `src/autodit/ui/static/index.html`, `src/autodit/ui/static/styles.css`, `src/autodit/ui/static/app.js`
- **Notes**: Searchable palette with arrow-key navigation, Enter to run, Esc to close. Actions include run/inspect spec, edit spec, load preset, switch tabs, share view, theme toggle, advanced-panel toggle, and the five export formats (disabled until a scan exists).

### `[P4-14]` Allow `--host 0.0.0.0` flag for UI server (with warning)
- **Status**: `[x]` Done
- **Files**: `src/autodit/ui/server.py`, `src/autodit/cli.py`, `tests/test_cli.py`
- **Notes**: `--host` defaults to `127.0.0.1`; `0.0.0.0` is the only accepted non-local bind and prints a security warning. In that mode the Host guard stops enumerating localhost and instead enforces same-origin POSTs by comparing the `Origin` host to the request `Host`; any other host is still refused. The browser auto-opens `127.0.0.1` rather than the wildcard address.

---

## Standard Verification Commands

Run these before marking any task complete:

```bash
.venv/bin/python -m pytest -v
.venv/bin/ruff check .
.venv/bin/ruff format --check .
.venv/bin/python -m mypy src
```

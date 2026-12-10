# Agent Coordination & Handoff Log

Use this file to coordinate work across multiple AI agents or sessions without stepping on each other's edits.

## Coordination Rules

1. **Check before editing**: Read [tasks.md](tasks.md) and the **Active Claims** table below before modifying any file.
2. **Claim your scope**: Add a row to **Active Claims** with your task ID, target files, and timestamp. Never edit files claimed by another active agent.
3. **Respect module boundaries**: Follow [AGENTS.md](AGENTS.md) — modules communicate via typed dataclasses in `src/autodit/models.py`, not shared mutable state.
4. **Verify before handoff**: Run `pytest`, `ruff check .`, and `mypy src` after your final edit and record the exact result in **Handoff Notes** below.
5. **Release claim**: Remove your row from **Active Claims** and update the task status in [tasks.md](tasks.md) when done or blocked.

---

## Active Claims

| Agent / Session | Task ID | Claimed Files | Started At | Notes |
|---|---|---|---|---|
| *(none)* | — | — | — | — |

---

## Handoff Notes

### 2026-12-10 — Documented the limits of `RATE-001` evidence
- Added `docs/rate-limit-testing.md` explaining why no `429` after a bounded burst is weak evidence: per-identity limits, higher thresholds, upstream gateways, adaptive throttling, and proxied responses.
- Updated `RATE-001` descriptions and remediation to state the uncertainty explicitly; findings remain `LOW` on their own.
- Clarified that `--rate-burst` is capped at 50 and that role tokens currently affect `AUTH-001` only, not the rate probe.
- Added a regression assertion that the finding text calls the result weak evidence.

### 2026-12-10 — Live scan feedback in the console
- Added a busy state to the Run button (spinner, animated label, `aria-busy`) and a pulsing `Running · MM:SS` KPI status with an elapsed timer.
- Added an indeterminate activity bar under the summary strip, plus an `Auditing N endpoints…` overlay that dims the results area while a scan is in flight.
- Feedback is driven entirely by the existing blocking `/api/scan` call; no scanner behavior or determinism changed.
- Browser tab title switches to `Scanning… · AutoDIT` during a run and restores afterward.
- Verified in headless Chromium (start/mid-run/stop states) and `tests/test_ui_server.py` passes.

### 2026-12-09 — Pre-scan spec/target compatibility notice
- **Why**: users could parse a spec, select endpoints, and only discover a spec/target mismatch after paying for a full scan.
- **Backend**: `probe_local_targets()` now returns the target's advertised `advertised_title` and `advertised_paths` (from `/openapi.json`) alongside `name`/`live`; targets that do not advertise a spec still fall back to root-name detection.
- **UI**: when a target probe matches the entered URL, `app.js` compares the advertised title/path set with the loaded spec. It shows an inline caution in the spec card (`#spec-target-notice`) if titles differ or fewer than 50% of spec paths exist in the target's advertised spec. The notice clears when the target/spec matches and for targets without an advertised spec.
- **Fallback**: the post-scan 404-ratio warning from the previous fix remains for targets that do not serve an OpenAPI document.
- **Verified with Chromium**: vuln_api spec + `:6940` shows `Target advertises "Vulnerable E-Commerce API", loaded spec is "AutoDIT Vulnerable & Hardened Test API". 3 of 7 spec paths (43%) match...`; switching the target to `:5050` hides it.
- **Checks**: `pytest tests/test_ui_server.py -q` passed; scoped `ruff`/`mypy` clean.

### 2026-12-09 — Fixed partial spec-mismatch false positives
- **Symptom**: loading `vuln_api/openapi.yaml` while targeting the e-commerce demo on `:6940` produced 10 findings and no mismatch warning, because the two APIs share `/api/v1/health`, `/api/v1/users/{user_id}`, and `/api/v1/admin/dashboard`.
- **Root causes & fixes**:
  - `CORS-001` evaluated CORS headers on HTTP 404 responses, so nonexistent routes still reported findings. It now returns no finding for 404 (a missing route has no CORS policy).
  - `engine.execute_scan()` only warned when **every** observed status was 404. It now classifies each endpoint as missing when all of its requests returned 404 and warns when **at least half** of probed endpoints are missing, including the ratio in the message; wording flags overlapping-route findings as unreliable.
  - UI spec status now reads "Spec mismatch · some routes did not respond" instead of assuming all routes 404'd.
- **Reproduction result after fix** (vuln_api spec vs e-commerce on `:6940`): warning `3 of 5 probed endpoints returned HTTP 404`; CORS findings for the nonexistent hardened routes are gone (10 -> 7 findings).
- **Checks observed**:
  - `pytest tests/test_cors.py tests/test_scan_hardened.py tests/test_scan_vulnerable.py tests/test_ui_server.py -q`: **16 passed**.
  - `ruff check` + `format --check` on touched files: clean; `mypy src`: clean.
  - New regression tests: CORS ignores 404; partial mismatch (1 of 2) raises the warning.

### 2026-12-08 — Completed `P4-5`..`P4-14` and `P4-7` (Web Console UX backlog)
- **Completed**:
  - **P4-5/6**: severity chips show live counts; `SafeHttpClient.requests_sent` (wire requests incl. redirects) flows through `ScanResult` -> `telemetry.requests_sent` -> `#kpi-requests`.
  - **P4-8/9/10**: SVG empty states for findings/detail/attack surface; Tab/Shift+Tab focus trap + Esc + trigger focus restore in the spec modal; dark/light theme toggle with `:root[data-theme="light"]` palette, `localStorage` persistence, OS `prefers-color-scheme` default, and a pre-paint inline head script.
  - **P4-12/13**: "Share view" copies/restores `?sev=&check=&q=` filter URLs and keeps history in sync; Cmd/Ctrl+K command palette with search, arrow navigation, Enter/Esc, and run/spec/tab/export/theme/share actions.
  - **P4-11**: drag-to-reorder role rows via a grip handle (native HTML5 DnD) with before/after indicators; Alt+↑/↓ keyboard fallback. `collectRoles()` reads DOM order unchanged.
  - **P4-14**: `autodit ui --host 0.0.0.0` is now accepted with a loud stderr warning; host guard switches to same-origin POST validation in that mode, browser opens `127.0.0.1`, and other non-local hosts are still refused. `tests/test_cli.py` updated accordingly.
  - **P4-7**: 500 ms debounced target reachability probe with green/red dot + `role="status"` live region, stale-response guard, and no per-keystroke probes.
- **Checks observed** (scoped to touched paths; pytest intentionally not run — manual testing requested):
  - `.venv/bin/ruff check src tests` & `format --check src tests`: **All checks passed**, **48 files already formatted**.
  - `.venv/bin/python -m mypy src`: **Success: no issues found in 28 source files**.
  - `node --check src/autodit/ui/static/app.js`: **OK**.
- **Environment gotchas**:
  - `ruff check .` still fails only on the untracked/committed `examples/` directory (36 pre-existing errors); tracked paths are clean.
- **Recommended next tasks**: none in `tasks.md`; optionally clean up `examples/` lint debt.

### 2026-12-07 — Fixed `P4-3`/`P4-4` bugs (undefined token, clipped tooltip, missing copy shortcut)
- **Completed**:
  - `styles.css`: replaced undefined `var(--success)` with `var(--pass)` in `.copy-finding-btn.copied` (3 uses), so the copy confirmation is actually green. Removed the sidebar-clipped `.check-row::after` tooltip and added a body-level `.tooltip` (fixed positioning, viewport-clamped) plus a `.sr-only` utility.
  - `app.js`: `renderChecks()` now sets `data-tip` and per-row hidden description + `aria-describedby` instead of `title` (no more double tooltip). New `initCheckTooltips()` shows the tooltip on hover **and** keyboard focus, hides on scroll/resize/blur. New Cmd/Ctrl+C handler copies the selected finding when the Findings tab is active, focus is not in a text field, and no text is selected; `state.selectedFinding`/`state.detailCopyBtn` track the detail pane. `Cmd/Ctrl+Enter` behavior extracted behind `isTextEntry()`/`isModalOpen()` and unchanged.
  - `tasks.md`: marked `P4-3` and `P4-4` done, scope/acceptance updated to match implemented behavior (formatted summary + shortcut rather than raw JSON).
- **Checks observed**:
  - `.venv/bin/python -m pytest -q`: **127 passed**.
  - `.venv/bin/ruff check src tests vuln_api`: **All checks passed**; `format --check`: **51 files already formatted**.
  - `.venv/bin/python -m mypy src`: **Success: no issues found in 28 source files**.
  - `node --check src/autodit/ui/static/app.js`: **OK**.
  - Headless Chromium (CDP) against live `autodit ui` + `vuln_api`: tooltip shows on hover/focus with full text, stays inside the viewport, hides on blur; no `title` attributes remain; all checkboxes have `aria-describedby`; Cmd/Ctrl+C copied a finding summary including redacted evidence; copied-state color computes to `rgb(76, 195, 138)` (`--pass`); Cmd/Ctrl+Enter still re-runs the audit.
- **Environment gotchas**:
  - `ruff check .` currently fails only on the untracked `examples/` directory (36 pre-existing errors); tracked paths are clean.
- **Recommended next tasks**: `P4-5`..`P4-13` as listed in `tasks.md`.
### 2026-12-05 — Completed `P3-1`..`P3-6` (Web Console UI/UX Polish via Gravitas Multi-Agent Waves)
- **Completed**:
  - **`[P3-1]` Number Steppers (`src/autodit/ui/static/{index.html,styles.css,app.js}`)**: Hidden native browser number spinners; added accessible `-`/`+` `.number-control` steppers for `#rate-burst` and `#req-timeout` with precision-safe float stepping and live `input` dispatch to `#guard-burst`.
  - **`[P3-2]` Multi-Role Row Overflow (`src/autodit/ui/static/{styles.css,app.js}`)**: Converted `.role-row` to a 2-row compact card layout with `min-width: 0` on inputs/selects and preserved `collectRoles()` ordering so rows never clip or scroll horizontally at `300px` sidebar width.
  - **`[P3-3]` Resizable Panes (`src/autodit/ui/static/{index.html,styles.css,app.js}`)**: Added accessible `#resizer-sidebar` and `#resizer-detail` drag handles (`role="separator"`, `requestAnimationFrame`-throttled pointer drag, `ArrowLeft`/`ArrowRight`/`Home` keyboard support, double-click reset) persisting `--sidebar-width` (`280–540px`) and `--findings-split` (`30–70%`) in `localStorage`.
  - **`[P3-4]` Target & Spec UX (`src/autodit/ui/static/{index.html,styles.css,app.js}`)**: Grouped Target & Spec inside `.target-spec-card` with `.spec-summary-card` and `#spec-status` live parse/error feedback, plus fixed `#kpi-status` `.metric-val` / `.status-*` styling.
  - **`[P3-5]` Modal Spec Editor (`src/autodit/ui/static/{index.html,styles.css,app.js}`)**: Replaced the inline sidebar `<textarea>` with `#btn-edit-spec` opening `<dialog id="spec-modal">` containing `#spec-content`, inline `#spec-modal-error`, Escape/Cancel draft restoration, and Save & inspect re-parsing (strictly offline, zero external CDNs).
  - **`[P3-6]` Target URL Combobox (`src/autodit/ui/static/{index.html,styles.css,app.js}`)**: Replaced bare `#target-url` with an accessible custom dark-themed combobox (`#target-combobox`, `#btn-target-toggle`, `#target-url-menu`) pre-populated with local ports (`5050`, `localhost:5050`, `8000`, `3000`, `8080`) plus `localStorage` recent targets and keyboard navigation.
- **Checks observed**:
  - `D:\AutoDIT\.venv\Scripts\python.exe .agents/skills/gravitas/scripts/verify.py --lang python --cmd "pytest -q"`: **125 passed** (`VERDICT: PASS`).
  - `D:\AutoDIT\.venv\Scripts\ruff.exe check .` & `format --check .`: **All checks passed**; **58 files already formatted**.
  - `D:\AutoDIT\.venv\Scripts\mypy.exe src`: **Success: no issues found in 28 source files**.
  - `node --check src/autodit/ui/static/app.js` & live headless Chromium Playwright verification (`verify_p3_ui.mjs`): **PASS** (`0` console errors, `0` page errors, `0` CSP violations).

### 2026-12-04 — Merged `review-hardening-checks-sarif` into `master` (`FUT-1`–`FUT-3` Done)
- **Completed**:
  - Merged `review-hardening-checks-sarif` into `master` (`f07aeb3`) while preserving `CLAUDE.md`, `HANDOFF.md`, and `tasks.md` and resolving additive conflicts in `.gitignore`, `tests/test_fingerprints.py`, `tests/test_prioritizer.py`, and `tests/test_roles.py`.
  - Marked `FUT-1` (GraphQL foundation scaffolding in `src/autodit/ingestion/graphql.py`), `FUT-2` (`CORS-001`, `HEADERS-001`, `INPUT-001`), and `FUT-3` (`render_sarif` / `--format sarif`) as `[x] Done` in `tasks.md`.
  - Preserved `master` fixes: base severities (`RATE-001` = `LOW`, `DATA-001` = `MEDIUM`), `redact_secrets()` `pattern.groups >= 2` closing-quote preservation, and plain-text response handling in `DATA-001`.
- **Checks observed**:
  - `.venv/bin/pytest -q`: **119 passed** in 5.45s.
  - `.venv/bin/ruff check .`: **All checks passed**.
  - `.venv/bin/ruff format --check .`: **52 files already formatted**.
  - `.venv/bin/mypy src`: **Success: no issues found in 23 source files**.
- **Recommended next tasks**: All P0, P1, P2, and FUT-1–FUT-3 items are complete. Push `master` to `origin` when ready.

### 2026-12-03 — Completed `P2-2` (Report Summary Polish & Determinism)
- **Completed**:
  - Added `summarize_findings()` in `src/autodit/reporting/renderers.py` and included deterministic `CRITICAL`/`HIGH`/`MEDIUM`/`LOW` severity counts in both `render_json()` (`summary.total`, `summary.by_severity`) and `render_markdown()` (`Severity Breakdown`).
  - Kept wall-clock timestamps opt-in only via `include_timestamp` / `--include-timestamp` in `src/autodit/cli.py`, preserving byte-identical determinism by default; included severity breakdown in CLI `--output` status message.
  - Updated `tests/test_cli.py` and added `tests/test_renderers.py` verifying severity counts, default determinism, and opt-in timestamp behavior.
- **Checks observed**:
  - `.venv/bin/python -m pytest -v`: **78 passed** in 1.23s.
  - `.venv/bin/ruff check .`: **All checks passed**.
  - `.venv/bin/ruff format --check .`: **40 files already formatted**.
  - `.venv/bin/python -m mypy src`: **Success: no issues found in 19 source files**.
- **Recommended next tasks**: All P1 and P2 tasks are complete. Future scope items (`FUT-1`, `FUT-2`, `FUT-3`) await explicit user direction.

### 2026-12-03 — Completed `P2-1` (Pre-Commit Hook & GitHub Actions CI)
- **Completed**:
  - Added `.pre-commit-hooks.yaml` exposing `autodit` (`autodit scan`) for OpenAPI/Swagger specs.
  - Added `.github/workflows/ci.yml` running `ruff check .`, `ruff format --check .`, `mypy src`, and `pytest -v` on Python 3.11 and 3.12.
- **Checks observed**:
  - `yaml.safe_load` validation on `.pre-commit-hooks.yaml` and `.github/workflows/ci.yml`: **YAML valid**.
  - `.venv/bin/python -m pytest -q`: **75 passed** in 1.11s.
  - `.venv/bin/ruff check .`: **All checks passed**.
  - `.venv/bin/ruff format --check .`: **39 files already formatted**.
  - `.venv/bin/python -m mypy src`: **Success: no issues found in 19 source files**.
- **Recommended next tasks**: `P2-2` (deterministic severity summary counts in JSON and Markdown reports).

### 2026-12-03 — Completed `P1-5` (Documentation Alignment)
- **Completed**:
  - Updated `README.md` Quickstart and Architecture sections to use `python -m vuln_api` and `autodit scan` CLI options (including multi-role and `--allow-state-changing` flags), and fixed the license badge/text to `GPL-3.0-or-later`.
  - Reconciled severity levels in `AGENTS.md` to `CRITICAL / HIGH / MEDIUM / LOW`.
  - Updated `HOW_IT_WORKS.md` with current `ScanConfig` fields, check behavior, and code-block formatting so `ruff format --check .` passes across all 39 files.
- **Checks observed**:
  - `.venv/bin/python -m pytest -q`: **75 passed** in 1.10s.
  - `.venv/bin/ruff check .`: **All checks passed**.
  - `.venv/bin/ruff format --check .`: **39 files already formatted**.
  - `.venv/bin/python -m mypy src`: **Success: no issues found in 19 source files**.
- **Recommended next tasks**: `P2-1` (`.pre-commit-hooks.yaml` & `.github/workflows/ci.yml`) and `P2-2` (deterministic severity summary counts in reports).

### 2026-12-03 — Completed `P1-4` (Live-Server Integration Tests Against `vuln_api`)
- **Completed**:
  - Added background `uvicorn` live-server fixture `vuln_api_url` on an ephemeral `127.0.0.1` port in `tests/conftest.py`.
  - Added `X-RateLimit-Limit` / `X-RateLimit-Remaining` headers to `/api/v1/hardened/users/{user_id}` and `/api/v1/hardened/admin/dashboard` in `vuln_api/app.py`, and declared the `200` schema on `/api/v1/hardened/users/{user_id}` in `vuln_api/openapi.yaml`.
  - Added `test_live_scan_vulnerable_routes_exact_findings_and_determinism` in `tests/test_scan_vulnerable.py` (asserting exact 5 findings + byte-identical JSON/Markdown output across consecutive runs) and `test_live_scan_hardened_routes_produce_zero_findings` in `tests/test_scan_hardened.py` (asserting 0 findings on all 3 hardened routes).
- **Checks observed**:
  - `.venv/bin/python -m pytest -v`: **75 passed** in 1.07s.
  - `.venv/bin/ruff check .`: **All checks passed**.
  - `.venv/bin/ruff format --check src tests vuln_api`: **33 files already formatted**.
  - `.venv/bin/python -m mypy src`: **Success: no issues found in 19 source files**.
- **Recommended next tasks**: `P1-5` (align documentation in `README.md`, `AGENTS.md`, and `HOW_IT_WORKS.md` with current codebase).

### 2026-12-03 — Completed `P1-3` (`RATE-001` Header Detection & Read-Only Safety Guardrail)
- **Completed**:
  - Added `allow_state_changing: bool = False` and `rate_limit_burst: int = 50` to `ScanConfig` in `src/autodit/models.py`.
  - Updated `run_scan()` in `src/autodit/scanner/engine.py` and `RateLimitCheck.run()` in `src/autodit/scanner/checks/rate.py` to skip state-changing methods (`POST`, `PUT`, `PATCH`, `DELETE`) unless `allow_state_changing=True`.
  - Upgraded `RATE-001` to recognize `Retry-After`, `X-RateLimit-*`, and `RateLimit-*` headers, skip benign health/static endpoints (`/health`, `/metrics`, `/static/...`), resolve path params, and cap configurable bursts at 50 requests.
  - Added `--allow-state-changing` and `--rate-burst` CLI flags in `src/autodit/cli.py`.
  - Added unit tests in `tests/test_rate_limit.py`, updated `tests/test_models.py`, `tests/test_cli.py`, `tests/test_scan_vulnerable.py`, and `tests/test_scan_hardened.py`.
- **Checks observed**:
  - `.venv/bin/python -m pytest -q`: **73 passed** in 0.54s.
  - `.venv/bin/ruff check .`: **All checks passed**.
  - `.venv/bin/ruff format --check src tests vuln_api`: **33 files already formatted**.
  - `.venv/bin/python -m mypy src`: **Success: no issues found in 19 source files**.
- **Recommended next tasks**: `P1-4` (live-server integration tests against `vuln_api` and determinism verification).

### 2026-12-03 — Completed `P1-2` (`DATA-001` Schema Diffing, Fingerprints & Path-Param Resolution)
- **Completed**:
  - Expanded `src/autodit/scanner/fingerprints.py` with `email`, `phone`, `api_key`, Luhn-validated `credit_card` (`is_valid_luhn`), deterministic `shannon_entropy` + `find_high_entropy_strings`, and JSON-aware `inspect_payload_for_sensitive_keys`.
  - Upgraded `src/autodit/scanner/checks/data.py` (`DATA-001`) to resolve path parameters dynamically via `resolve_path_params()`, extract declared OpenAPI `200`/`201` schema properties (`extract_declared_properties`), and flag undeclared JSON keys (`find_undeclared_fields`) plus high-entropy/pattern leaks.
  - Added positive and negative unit tests for all new patterns, Luhn validation, Shannon entropy, path resolution, and schema diffing in `tests/test_fingerprints.py`.
- **Checks observed**:
  - `.venv/bin/python -m pytest -q`: **61 passed** in 0.53s.
  - `.venv/bin/ruff check .`: **All checks passed**.
  - `.venv/bin/ruff format --check src tests vuln_api`: **32 files already formatted**.
  - `.venv/bin/python -m mypy src`: **Success: no issues found in 19 source files**.
- **Recommended next tasks**: `P1-3` (`RATE-001` header detection & read-only default safety guardrail).

### 2026-12-03 — Completed `P1-1` (Multi-Role State Simulation in `AUTH-001`)
- **Completed**:
  - Moved `RoleContext` (with `privilege` field) and added `roles: list[RoleContext]` on `ScanConfig` in `src/autodit/models.py`; re-exported `RoleContext` and added `PRIVILEGE_RANK` + `load_roles_file()` in `src/autodit/scanner/roles.py`.
  - Added deterministic `resolve_path_params()` helper in `src/autodit/scanner/http_client.py`.
  - Upgraded `AuthCheck.run()` in `src/autodit/scanner/checks/auth.py` to flag unauthenticated `2xx` responses, simulate multi-role BFLA/privilege escalation and BOLA/IDOR cross-tenant access, and redact `Evidence.request_headers` via `sanitize_headers()`.
  - Added optional `--token`, `--low-priv-token`, `--alt-user-token`, `--admin-token`, and `--roles-file` CLI flags in `src/autodit/cli.py`.
  - Added positive/negative multi-role and CLI role tests in `tests/test_roles.py`, `tests/test_models.py`, and `tests/test_cli.py`.
- **Checks observed**:
  - `.venv/bin/python -m pytest -q`: **49 passed** in 0.51s.
  - `.venv/bin/ruff check .`: **All checks passed**.
  - `.venv/bin/ruff format --check src tests vuln_api`: **32 files already formatted**.
  - `.venv/bin/python -m mypy src`: **Success: no issues found in 19 source files**.
- **Recommended next tasks**: `P1-2` (`DATA-001` schema diffing, expanded fingerprints & path-param resolution).

### 2026-12-01 — Completed `P0-3` (Reconcile `vuln_api/app.py` & Add Hardened Login)
- **Completed**:
  - Restored `response_model=None` on the 4 `JSONResponse | dict` routes in `vuln_api/app.py` (fixing `FastAPIError` on startup).
  - Added rate-limited `POST /api/v1/hardened/login` (returns `429` with `Retry-After` and `X-RateLimit-*` headers after 10 requests/60s) to `vuln_api/app.py` and `vuln_api/openapi.yaml`.
- **Checks observed**:
  - `vuln_api.app` import & `parse_openapi_spec('vuln_api/openapi.yaml')`: **7 endpoints** parsed cleanly.
  - `.venv/bin/pytest -q`: **38 passed** in 0.30s.
  - `.venv/bin/ruff check .`: **All checks passed**.
  - `.venv/bin/ruff format --check src tests vuln_api`: **32 files already formatted**.
  - `.venv/bin/mypy src`: **Success: no issues found in 19 source files**.
- **Recommended next tasks**: `P1-1` (Multi-Role State Simulation in `AUTH-001`), `P1-2` (`DATA-001` schema diffing & expanded fingerprints).

### 2026-12-01 — Completed `P0-2` (`mypy src` Type-Checking Fixes)
- **Completed**:
  - Typed `SafeHttpClient.request` `**kwargs: Any` in `src/autodit/scanner/http_client.py` (resolving 14 `arg-type` errors against `requests.Session.request` and removing the stale `# type: ignore[no-any-return]`).
  - Added `[[tool.mypy.overrides]]` for `yaml` / `yaml.*` (`ignore_missing_imports = true`) in `pyproject.toml`.
- **Checks observed**:
  - `.venv/bin/mypy src`: **Success: no issues found in 19 source files**.
  - `.venv/bin/pytest -q`: **38 passed** in 0.24s.
  - `.venv/bin/ruff check .`: **All checks passed**.
  - `.venv/bin/ruff format --check src tests`: **29 files already formatted**.
- **Recommended next tasks**: `P0-3` (reconcile `vuln_api/app.py`), then `P1-1` (Multi-Role State Simulation in `AUTH-001`).

### 2026-12-01 — Refreshed `.venv` & Updated Default Port (`5050`)
- **Completed**:
  - Changed CLI default `--target` port (and docs/test references) from `8000` to `5050` to avoid local port conflicts and align with `vuln_api`.
  - Recreated `.venv` in `/home/incognitux/Projects/devStuff/autodit/.venv` and reinstalled `.[dev]` in editable mode (`--clear` + `pip install -e ".[dev]"`). All `.venv/bin/*` shebangs now point to the current workspace.
- **Checks observed**:
  - `.venv/bin/autodit --help`: works directly without `PYTHONPATH`.
  - `.venv/bin/pytest -q`: **38 passed** in 0.31s.
  - `.venv/bin/ruff check .`: **All checks passed**.
- **Recommended next tasks**: `P0-2` (fix `mypy src` errors in `http_client.py` and `parser.py`) and `P0-3` (reconcile `vuln_api/app.py`).

### 2026-11-29 — Completed `P0-1` (CLI Scan Pipeline)
- **Completed**: Wired `src/autodit/cli.py` `scan` command to `parse_openapi_spec` -> `run_scan` -> `prioritize_findings` -> `render_json` / `render_markdown`, added `--fail-on` threshold exit codes, upfront `--allow-remote` / `is_local_or_private_target` validation, and `tests/test_cli.py` (7 tests).
- **Checks observed**:
  - `.venv/bin/python -m pytest -v`: **38 passed** in 0.34s.
  - `.venv/bin/ruff check .`: **All checks passed**.
  - `.venv/bin/ruff format --check src tests`: **All files formatted**.
  - `.venv/bin/python -m mypy --follow-imports=silent src/autodit/cli.py tests/test_cli.py`: **Success: no issues found**.
- **Recommended next tasks**: `P0-2` (fix `mypy src` errors in `http_client.py` and `parser.py`) and `P0-3` (reconcile `vuln_api/app.py`).

### 2026-11-29 — Initial Status Audit & Coordination Setup
- **Completed**: Audited full repository against `AGENTS.md`, `README.md`, and `HOW_IT_WORKS.md`; created `tasks.md`, `HANDOFF.md`, and `CLAUDE.md`.
- **Checks observed**:
  - `.venv/bin/python -m pytest -v`: **31 passed** in 0.22s (note: `test_scan_vulnerable.py` and `test_scan_hardened.py` currently mock `requests.Session.request`).
  - `.venv/bin/ruff check .`: **All checks passed**.
  - `.venv/bin/python -m mypy src`: **Failed (15 errors)** in `src/autodit/scanner/http_client.py:76` (`arg-type` from `**kwargs: object`) and `src/autodit/ingestion/parser.py:6` (missing `types-PyYAML` stubs).
- **Environment gotchas**:
  - `.venv/bin/*` script shebangs still reference `/home/incognitux/Documents/Git/autodit/.venv/bin/python` (old repo location). Invoke tools via `.venv/bin/python -m <tool>` or recreate `.venv`.
  - `vuln_api/app.py` has uncommitted local edits removing `response_model=None` on 4 route decorators.
- **Recommended next tasks**: `P0-1` (wire `src/autodit/cli.py`), `P0-2` (fix `mypy src`), and `P0-3` (reconcile `vuln_api/app.py`).

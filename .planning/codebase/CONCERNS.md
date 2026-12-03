---
last_mapped_commit: f7b4eeee6ff24c05b39cde6399242ba6e869bba4
last_mapped_at: 2026-12-03
---
# Codebase Concerns

**Analysis Date:** 2026-12-03

## Tech Debt

**Severity Matrix vs Check Emission Mismatch:**
- Issue: `DataExposureCheck` (`src/autodit/scanner/checks/data.py:162`) and `RateLimitCheck` (`src/autodit/scanner/checks/rate.py:104`) both emit `Severity.HIGH`, while `compute_compound_severity()` (`src/autodit/reporting/prioritizer.py:16-39`) specifies `MEDIUM` for standalone `DATA-001` and `LOW` for standalone `RATE-001`. Because `prioritize_findings()` (`src/autodit/reporting/prioritizer.py:62`) only upgrades severity when `compound_order < current_order`, standalone `DATA-001` and `RATE-001` findings remain `HIGH` and never resolve to `MEDIUM` or `LOW`. Additionally, when `AUTH-001`, `DATA-001`, and `RATE-001` co-occur on one endpoint, all three findings are individually upgraded to `CRITICAL`, inflating the `CRITICAL` count to 3 for a single endpoint.
- Files: `src/autodit/reporting/prioritizer.py`, `src/autodit/scanner/checks/data.py`, `src/autodit/scanner/checks/rate.py`
- Impact: Contradicts the documented prioritization matrix in `src/autodit/reporting/prioritizer.py:19-24` and `README.md:276-285`; `--fail-on high` triggers even on standalone `RATE-001` findings.
- Fix approach: Align initial check severities (`DATA-001` -> `MEDIUM`, `RATE-001` -> `LOW`) or let `compute_compound_severity()` be authoritative for per-endpoint findings without inflating unrelated findings.

**Duplicate Guardrails and Regex Definitions:**
- Issue: `STATE_CHANGING_METHODS` is defined separately in `src/autodit/scanner/engine.py:10`, `src/autodit/scanner/checks/rate.py:13`, and `src/autodit/scanner/checks/auth.py:28`, and state-changing/auth-required applicability checks are duplicated across `is_applicable()` and `run()` in `src/autodit/scanner/checks/auth.py:55-63` and `src/autodit/scanner/checks/rate.py:68-80`. Separately, JWT and API-key regexes in `REDACT_PATTERNS` (`src/autodit/scanner/http_client.py:29-42`) duplicate `PATTERNS` in `src/autodit/scanner/fingerprints.py:8-23`.
- Files: `src/autodit/scanner/engine.py`, `src/autodit/scanner/checks/auth.py`, `src/autodit/scanner/checks/rate.py`, `src/autodit/scanner/http_client.py`, `src/autodit/scanner/fingerprints.py`
- Impact: Pattern updates (e.g., adding a new API-key prefix or HTTP method) require synchronized edits across multiple modules and risk silent drift.
- Fix approach: Centralize `STATE_CHANGING_METHODS` in `src/autodit/models.py` (or a shared scanner constants module) and reuse shared token/key regex constants between `fingerprints.py` and `http_client.py`.

**Documentation and Packaging Drift:**
- Issue: `README.md:205-212` documents only exit codes `0` and `1`, omitting exit code `2` raised by `src/autodit/cli.py:195` on scan errors. `HOW_IT_WORKS.md:96-106` lists only 7 test files and omits 6 existing suites (`test_cli.py`, `test_connection_failures.py`, `test_multi_role_live.py`, `test_rate_limit.py`, `test_remote_target.py`, `test_renderers.py`). Root `requirements.txt` maintains a separate 3-package subset (`fastapi`, `uvicorn`, `requests`) outside `pyproject.toml`.
- Files: `README.md`, `HOW_IT_WORKS.md`, `src/autodit/cli.py`, `requirements.txt`, `pyproject.toml`
- Impact: CI users expecting exit code `1` on connection failures see exit code `2`; contributors reading `HOW_IT_WORKS.md` get an incomplete test map.
- Fix approach: Document exit code `2` in `README.md`, update the tree in `HOW_IT_WORKS.md`, and remove `requirements.txt` or document it explicitly as `vuln_api`-only.

**Per-Check HTTP Session Creation:**
- Issue: `AuthCheck.run()` (`src/autodit/scanner/checks/auth.py:65`), `DataExposureCheck.run()` (`src/autodit/scanner/checks/data.py:105`), and `RateLimitCheck.run()` (`src/autodit/scanner/checks/rate.py:83`) each instantiate a fresh `SafeHttpClient` (creating a new `requests.Session()`), and `SafeHttpClient` provides no `close()` or context-manager cleanup.
- Files: `src/autodit/scanner/http_client.py`, `src/autodit/scanner/checks/auth.py`, `src/autodit/scanner/checks/data.py`, `src/autodit/scanner/checks/rate.py`, `src/autodit/scanner/engine.py`
- Impact: Prevents TCP/TLS connection reuse across checks/endpoints and can leave open socket pools on large specs.
- Fix approach: Instantiate one `SafeHttpClient` per scan in `execute_scan()` (with `__enter__`/`__exit__` closing `self.session`) or reuse a scoped session safely per role/unauthenticated context.

## Known Bugs

**OpenAPI `security: []` Override Treated as Auth Required:**
- Issue: `parse_openapi_spec()` (`src/autodit/ingestion/parser.py:66`) computes `auth_required = "security" in op or "security" in spec`. In OpenAPI 3.x, an operation sets `security: []` to explicitly mark a route public when top-level `security` is defined; checking key membership instead of non-empty list marks that public route as `auth_required=True`.
- Files: `src/autodit/ingestion/parser.py`
- Trigger: Any OpenAPI spec with top-level `security:` and a public route (such as `/health` or `/login`) declaring `security: []`.
- Workaround: Omit top-level `security:` and specify `security:` per protected operation (as done in `vuln_api/openapi.yaml`).

**Path-Level Parameters Ignored During Spec Parsing:**
- Issue: `parse_openapi_spec()` (`src/autodit/ingestion/parser.py:67`) reads `op.get("parameters", [])` and ignores `path_item.get("parameters", [])`.
- Files: `src/autodit/ingestion/parser.py`, `src/autodit/scanner/http_client.py`
- Trigger: OpenAPI specs declaring path parameters on the path item rather than each HTTP operation.
- Workaround: Duplicate `parameters:` under every HTTP method block in the spec.

**Silent No-Op When `openapi-spec-validator` Is Missing:**
- Issue: `src/autodit/ingestion/parser.py:10-13,51-52` catches `ImportError` on `from openapi_spec_validator import validate` and sets `validate = None`, silently skipping OpenAPI schema validation.
- Files: `src/autodit/ingestion/parser.py`
- Trigger: Running `autodit` in an environment where `openapi-spec-validator` is not installed (e.g., an incomplete venv).
- Workaround: Ensure `pip install -e ".[dev]"` or package installation completes with all dependencies in `pyproject.toml`.

**Email Leak Detection Suppressed on Unspecified Object Schemas:**
- Issue: In `src/autodit/scanner/checks/data.py:145-148`, `email` matches are discarded whenever `not declared_props`. Endpoints whose OpenAPI `200` schema is `type: object` without explicit `properties` (such as `/api/v1/users/{user_id}` in `vuln_api/openapi.yaml:35`) have `declared_props == set()`, so leaked email addresses are suppressed.
- Files: `src/autodit/scanner/checks/data.py`, `vuln_api/openapi.yaml`
- Trigger: Any endpoint returning an email address while its OpenAPI response schema omits `properties`.
- Workaround: Explicitly declare response `properties` in OpenAPI schemas so `declared_props` is populated.

**Unexpected Non-HTTP Exceptions Crash Full Scan:**
- Issue: `execute_scan()` (`src/autodit/scanner/engine.py:33`) catches only `(requests.RequestException, ValueError)`. Any `TypeError`, `KeyError`, or other unexpected exception raised inside a check aborts the entire scan instead of being recorded in `ScanResult.errors`.
- Files: `src/autodit/scanner/engine.py`
- Trigger: Malformed OpenAPI parameter/schema structures (e.g., non-dict `items` or unexpected types in `response_schemas`).
- Workaround: None.

## Security Considerations

**Link-Local / Metadata SSRF Gap in `is_local_or_private_target`:**
- Risk: `is_local_or_private_target()` (`src/autodit/scanner/http_client.py:54-70`) treats `ip.is_private` as safe to scan without `--allow-remote`. In Python's `ipaddress` module, `169.254.169.254` (cloud instance metadata endpoint) has `is_private == True` (`is_link_local == True`), allowing SSRF against cloud metadata services in CI runners without `--allow-remote`. Conversely, `0.0.0.0` (`is_unspecified == True`) returns `False`. Hostnames are also not DNS-resolved before checking, allowing DNS records pointing to internal or unexpected IPs (or redirects to link-local IPs) to bypass IP-range assumptions.
- Files: `src/autodit/scanner/http_client.py`
- Current mitigation: Scheme restriction (`http`/`https` only), `MAX_REDIRECTS = 5`, and cross-origin sensitive header/cookie stripping (`src/autodit/scanner/http_client.py:136-197`).
- Recommendations: Explicitly reject link-local (`ip.is_link_local`), multicast, and unspecified (`0.0.0.0`) addresses unless explicitly permitted, and validate resolved socket IPs for non-literal hostnames.

**Incomplete Secret & PII Redaction in Evidence Excerpts:**
- Risk: `redact_secrets()` (`src/autodit/scanner/http_client.py:73-83`) only redacts `Bearer <token>` (missing `Basic`, `Token`, and `ApiKey` auth schemes), JWTs, 7 specific API-key prefixes, and JSON string values for 8 hardcoded keys (`password`, `password_hash`, `token`, `access_token`, `refresh_token`, `secret`, `api_key`, `private_key`). Detected PII (`ssn`, `credit_card`, `phone`, `email`), bcrypt hashes under non-matching key names, `client_secret`/`auth_token` fields, and high-entropy secrets caught by `DATA-001` can appear verbatim inside `Evidence.response_body_excerpt` (`auth.py:84,163,215`, `data.py:172`, `rate.py:114`) and emitted JSON/Markdown reports.
- Files: `src/autodit/scanner/http_client.py`, `src/autodit/scanner/checks/auth.py`, `src/autodit/scanner/checks/data.py`, `src/autodit/scanner/checks/rate.py`
- Current mitigation: `sanitize_headers()` redacts sensitive request headers (`Authorization`, `Cookie`, `X-Api-Key`, etc.) and `redact_secrets()` strips the patterns above from `response_body_excerpt` and `ScanError.message`.
- Recommendations: Extend `REDACT_PATTERNS` to redact SSNs, Luhn-valid card numbers, bcrypt hashes, `Basic`/`Token` auth schemes, and additional secret key names (`client_secret`, `auth_token`, `session_id`) before storing `response_body_excerpt`.

## Performance Bottlenecks

**Sequential Synchronous HTTP Execution:**
- Problem: `execute_scan()` (`src/autodit/scanner/engine.py:24-43`), `AuthCheck.run()` (`src/autodit/scanner/checks/auth.py:104-107`), and `RateLimitCheck.run()` (`src/autodit/scanner/checks/rate.py:91-97`) execute all endpoints, roles, and rate-limit bursts strictly sequentially in one thread without connection reuse.
- Files: `src/autodit/scanner/engine.py`, `src/autodit/scanner/checks/auth.py`, `src/autodit/scanner/checks/rate.py`
- Cause: Synchronous `requests.Session` calls inside nested loops (`endpoints -> checks -> roles/burst`), defaulting to `rate_limit_burst=50` and `timeout=5.0`.
- Improvement path: Reuse a shared HTTP session pool, short-circuit early on repeated timeouts for an unreachable host, and optionally bound per-endpoint burst concurrency while keeping result sorting deterministic.

**Unbounded Payload Scanning in `DATA-001`:**
- Problem: `DataExposureCheck.run()` (`src/autodit/scanner/checks/data.py:140-152`) parses and runs multiple regex passes plus character-level Shannon entropy scanning over the entire `response.text` without a byte-size limit.
- Files: `src/autodit/scanner/checks/data.py`, `src/autodit/scanner/fingerprints.py`
- Cause: No max-body-size guard before `json.loads()` and `find_sensitive_matches()` / `find_high_entropy_strings()`.
- Improvement path: Enforce a configurable maximum response body inspection cap (e.g., 1 MB) or stream-truncate oversized payloads deterministically.

## Fragile Areas

**BOLA/IDOR Heuristic in `AUTH-001`:**
- Files: `src/autodit/scanner/checks/auth.py:173-223`
- Why fragile: `_detect_bola()` flags any parameterized path (`"{" in endpoint.path`) whenever both a `user` role and an `alt_user` role receive HTTP `2xx` on the single hardcoded placeholder (`1`, `test`, or `00000000-0000-4000-8000-000000000001`). Shared/catalog parameterized endpoints (e.g., `/api/v1/products/{product_id}`) or tenant-scoped IDs where `1` belongs to each caller independently trigger false-positive BOLA findings.
- Safe modification: Pair `AUTH-001` changes with negative tests for shared parameterized endpoints and explicit ownership-comparison fixtures before altering `_detect_bola()`.
- Test coverage: `tests/test_roles.py` and `tests/test_multi_role_live.py` test single-owner vs `403` denial, not legitimately shared parameterized routes.

**BFLA Keyword Heuristic in `AUTH-001`:**
- Files: `src/autodit/scanner/checks/auth.py:17-37,114-171`
- Why fragile: `_is_privileged_endpoint()` matches substrings (`admin`, `manage`, `internal`, `system`, `staff`, `superuser`, `config`, `role`, `permission`) anywhere in `endpoint.path` or `endpoint.summary`. User-accessible endpoints containing words like `manage` or `permission` trigger BFLA false positives when an admin role is also supplied, whereas admin endpoints without those keywords (e.g., `/api/v1/audit-logs`) are only flagged if a higher-ranked role is explicitly `403`-denied (`inverted_escalation`).
- Safe modification: Keep `tests/test_roles.py` and `tests/test_multi_role_live.py` green and add explicit negative cases for benign endpoints containing `manage`/`config`/`permission`.
- Test coverage: `inverted_escalation` and `low_write_escalation` branches (`auth.py:142-145`) have no dedicated unit tests.

**Shallow Schema Diffing and Static Path Placeholders in `DATA-001`:**
- Files: `src/autodit/scanner/checks/data.py:23-86`, `src/autodit/scanner/http_client.py:100-125`
- Why fragile: `find_undeclared_fields()` compares only top-level object keys against declared properties; nested leaked keys (e.g., `data.user.password_hash`) are not schema-diffed, and `oneOf`/`anyOf` schemas are ignored. `resolve_path_params()` maps every integer param to `1` and string param to `"test"`, which causes `DATA-001` and `RATE-001` to see `404` on APIs where ID `1` or `"test"` does not exist.
- Safe modification: Update `tests/test_fingerprints.py` whenever extending `_collect_schema_properties()` or `find_undeclared_fields()`.
- Test coverage: No unit tests cover nested schema diffing, `allOf`, `items`, `oneOf`, or `201` responses in `DATA-001`.

**Unauthenticated `RATE-001` Probing on Protected Routes:**
- Files: `src/autodit/scanner/checks/rate.py:87-99`
- Why fragile: `RateLimitCheck.run()` never attaches `config.roles` credentials and treats HTTP `401`/`403` without rate-limit headers as missing rate limiting. APIs that apply rate limiting after authentication or return unthrottled `401` on missing tokens produce false positives or miss post-auth throttling behavior.
- Safe modification: Preserve read-only safety and burst cap (`BURST_LIMIT = 50`) and update `tests/test_rate_limit.py` and `tests/test_scan_vulnerable.py` together.
- Test coverage: `tests/test_rate_limit.py` tests `200`/`201` mocks; authenticated rate-limit probing is untested.

**Stateful Rate-Limit Tracking in `vuln_api/app.py`:**
- Files: `vuln_api/app.py:79,134,147`, `tests/conftest.py:74,105`
- Why fragile: `_HARDENED_LOGIN_HITS` is a module-level mutable list updated without thread locking and manually cleared by `tests/conftest.py`. Concurrent requests or repeated test runs without resetting it leak rate-limit state across runs.
- Safe modification: Keep `vuln_app_module._HARDENED_LOGIN_HITS.clear()` in `vuln_api_url` fixture setup/teardown or guard with a `threading.Lock`.
- Test coverage: Tested serially via `tests/test_scan_hardened.py`; concurrent access is untested.

## Scaling Limits

**Large OpenAPI Specs with `RATE-001` Default Burst:**
- Current capacity: `BURST_LIMIT = 50` requests per non-benign endpoint (`src/autodit/scanner/checks/rate.py:12`), `timeout = 5.0` (`src/autodit/models.py:92`).
- Limit: At 50+ endpoints, default `autodit scan` issues `2,500+` sequential HTTP requests (exceeding pre-commit latency budgets of a few seconds and risking multi-minute CI runs if any route stalls).
- Scaling path: Lower pre-commit burst defaults via `--rate-burst`, add a fail-fast unreachable-host circuit breaker across checks, and parallelize non-rate-limit endpoint scans safely.

**Missing Request Body Generation for State-Changing Routes:**
- Current capacity: `Endpoint` (`src/autodit/models.py:16-24`) stores `parameters` and `response_schemas`, not `requestBody`.
- Limit: With `--allow-state-changing`, `POST`/`PUT`/`PATCH` routes with required JSON bodies receive empty payloads and return `400`/`422`, causing `DATA-001` (`2xx` only) and `RATE-001` (`2xx`, `401`, `403` only) to silently skip them.
- Scaling path: Parse OpenAPI `requestBody` schemas/examples onto `Endpoint` for deterministic placeholder body generation (only when `--allow-state-changing` is enabled).

## Dependencies at Risk

**Local Windows `.venv` Toolchain Drift:**
- Risk: `D:\AutoDIT\.venv` (Python `3.14.3`) currently has only runtime/demo packages (`fastapi`, `uvicorn`, `requests`, `click`, `pydantic`) installed and lacks `pytest`, `ruff`, `mypy`, `PyYAML`, `openapi-spec-validator`, and editable `autodit`. Meanwhile `HANDOFF.md` and `tasks.md` reference `.venv/bin/python` (POSIX layout) and `pyproject.toml` targets Python `>=3.11` with CI pinned to `3.11` and `3.12` (`.github/workflows/ci.yml:14`).
- Impact: Running `.venv\Scripts\python.exe -m pytest` fails immediately locally (`No module named pytest`), and `parse_openapi_spec()` cannot run without `PyYAML`.
- Migration plan: Re-run `pip install -e ".[dev]"` in `.venv` (preferably Python 3.11/3.12 matching CI) and document cross-platform activation/commands.

**Pre-Commit Hook Requires Running Target Server:**
- Risk: `.pre-commit-hooks.yaml:4-6` configures `entry: autodit scan` on `(^|/)(openapi|swagger)\.(ya?ml|json)$` with default `--target http://localhost:5050`.
- Impact: Any developer committing an OpenAPI spec change without a live server listening on `127.0.0.1:5050` hits connection refused and exit code `2`, blocking commits.
- Migration plan: Document target startup/args for pre-commit users or add a spec-only validation subcommand/flag for offline pre-commit gates.

## Missing Critical Features

**Post-MVP Security Checks and Formats (`FUT-1`, `FUT-2`, `FUT-3`):**
- Problem: Only `AUTH-001`, `DATA-001`, and `RATE-001` are implemented; GraphQL ingestion scaffolding (`src/autodit/ingestion/graphql.py`), additional deterministic checks (`CORS-001`, `HEADERS-001`, `INPUT-001`), and SARIF output (`--format sarif`) tracked in `tasks.md:132-145` do not exist yet. `find_high_entropy_strings()` (`src/autodit/scanner/fingerprints.py:72-92`) also ignores single-case/hex secrets (e.g., 64-char hex keys) due to requiring upper + lower + digit characters.
- Blocks: GitHub Code Scanning integration (SARIF), baseline HTTP security header/CORS auditing, and GraphQL foundation interfaces.

## Test Coverage Gaps

**`AUTH-001` Secondary BFLA Branches and Shared-Resource BOLA:**
- What's not tested: `low_write_escalation` (`low` role on `POST`/`PUT`/`PATCH`/`DELETE`), `inverted_escalation` (`highest_denied_rank > role_rank`), and negative BOLA cases where two users legitimately access the same parameterized public/shared resource.
- Files: `src/autodit/scanner/checks/auth.py`, `tests/test_roles.py`, `tests/test_multi_role_live.py`
- Risk: Regressions or false positives in role-hierarchy and BOLA logic go undetected.
- Priority: High

**`prioritize_findings()` Compound Matrix Alignment:**
- What's not tested: End-to-end `prioritize_findings()` severity outcomes for standalone `DATA-001` (`HIGH` vs `MEDIUM`), standalone `RATE-001` (`HIGH` vs `LOW`), and compound `AUTH-001` + `DATA-001` + `RATE-001` grouping (`tests/test_prioritizer.py` only tests `compute_compound_severity()` directly and a 2-item sort).
- Files: `src/autodit/reporting/prioritizer.py`, `tests/test_prioritizer.py`
- Risk: Allows the `DATA-001`/`RATE-001` severity mismatch described under Tech Debt to pass CI undetected.
- Priority: High

**`SafeHttpClient` IPv6, Link-Local, and `0.0.0.0` Edge Cases:**
- What's not tested: `is_local_or_private_target()` behavior on `http://[::1]:5050`, `http://169.254.169.254/`, `http://0.0.0.0:5050`, `.local`/`.localhost` subdomains, and IPv4-mapped IPv6 addresses.
- Files: `src/autodit/scanner/http_client.py`, `tests/test_remote_target.py`
- Risk: SSRF/host-restriction regressions on cloud metadata or non-IPv4 targets.
- Priority: High

**OpenAPI Parser Edge Cases & `DATA-001` Complex Schemas:**
- What's not tested: `security: []` overrides, path-level `parameters`, cyclic `$ref` resolution, `allOf`/`items`/`oneOf` schema extraction, `201` response schema diffing, and `204 No Content` responses.
- Files: `src/autodit/ingestion/parser.py`, `src/autodit/scanner/checks/data.py`, `tests/test_parser.py`, `tests/test_fingerprints.py`
- Risk: Real-world OpenAPI 3.x specs trigger misclassified auth requirements, unhandled exceptions, or missed schema diffs.
- Priority: Medium

**Module Entrypoints (`__main__.py`):**
- What's not tested: `python -m autodit` (`src/autodit/__main__.py`) and `python -m vuln_api` (`vuln_api/__main__.py`).
- Files: `src/autodit/__main__.py`, `vuln_api/__main__.py`
- Risk: Entrypoint import/wiring regressions would not be caught by `pytest`.
- Priority: Low

---

*Concerns audit: 2026-12-03*

---
last_mapped_commit: f7b4eeee6ff24c05b39cde6399242ba6e869bba4
last_mapped_at: 2026-12-03
---
# Testing Patterns

**Analysis Date:** 2026-12-03

## Test Framework

**Runner:**
- `pytest>=8.0.0`
- Config: `pyproject.toml` (`[tool.pytest.ini_options]`: `testpaths = ["tests"]`, `pythonpath = ["src"]`)
- Supporting test dependencies in `[project.optional-dependencies].dev` (`pyproject.toml`): `pytest-httpserver>=1.0.8`, `fastapi>=0.110.0`, `uvicorn>=0.28.0`, `ruff>=0.3.0`, `mypy>=1.9.0`.

**Assertion Library:**
- Native Python `assert` statements with pytest introspection and `pytest.raises(..., match=...)` for expected errors.
- Click CLI testing via `click.testing.CliRunner` (`tests/test_cli.py`, `tests/test_connection_failures.py`, `tests/test_multi_role_live.py`, `tests/test_remote_target.py`).

**Run Commands:**
```bash
pytest -v                       # Run full test suite (CI command)
pytest -k test_fingerprints -q  # Run targeted tests by expression
ruff check . && ruff format --check . && mypy src  # Lint, format, and type check
```
- Watch mode and coverage runners are not configured in `pyproject.toml` or `.github/workflows/ci.yml`.

## Test File Organization

**Location:**
- Flat `tests/` directory at the repository root, separate from `src/autodit/`.
- Isolated local vulnerable/hardened test target service under `vuln_api/` (`vuln_api/app.py`, `vuln_api/openapi.yaml`, `vuln_api/__main__.py`).

**Naming:**
- `test_<module_or_scenario>.py`:
  - Unit & component suites: `tests/test_models.py`, `tests/test_parser.py`, `tests/test_fingerprints.py`, `tests/test_prioritizer.py`, `tests/test_renderers.py`, `tests/test_roles.py`, `tests/test_rate_limit.py`, `tests/test_cli.py`
  - Integration & regression suites: `tests/test_scan_vulnerable.py`, `tests/test_scan_hardened.py`, `tests/test_multi_role_live.py`, `tests/test_remote_target.py`, `tests/test_connection_failures.py`

**Structure:**
```text
tests/
├── __init__.py
├── conftest.py                    # Shared fixtures & live vuln_api_url server
├── test_cli.py                    # Click CLI invocation, flags, exit codes
├── test_connection_failures.py    # Refused connections, timeouts, malformed wire HTTP/JSON
├── test_fingerprints.py           # Positive/negative regex, Luhn, entropy, schema diffing
├── test_models.py                 # Typed dataclass defaults and enum values
├── test_multi_role_live.py        # Live FastAPI BFLA/BOLA & secret redaction tests
├── test_parser.py                 # OpenAPI parsing, sorting, auth flags, $ref resolution
├── test_prioritizer.py            # Table-driven compound severity matrix & sorting
├── test_rate_limit.py             # RATE-001 headers, benign route skips, burst caps
├── test_remote_target.py          # --allow-remote, URL validation, cross-origin redirects
├── test_renderers.py              # JSON/Markdown determinism, timestamps, error status
├── test_roles.py                  # RoleContext, roles JSON/YAML loading, BFLA/BOLA mocks
├── test_scan_hardened.py          # Mocked + live zero-finding assertions
└── test_scan_vulnerable.py        # Mocked + live exact finding set & determinism
```

## Test Structure

**Suite Organization:**
Use top-level `def test_*() -> None:` functions (no `unittest.TestCase` classes) with `@pytest.mark.parametrize` for table-driven cases, as in `tests/test_fingerprints.py` and `tests/test_prioritizer.py`:
```python
@pytest.mark.parametrize(
    ("check_ids", "expected_severity"),
    [
        ({"AUTH-001", "DATA-001", "RATE-001"}, Severity.CRITICAL),
        ({"AUTH-001"}, Severity.HIGH),
        ({"AUTH-001", "RATE-001"}, Severity.HIGH),
        ({"DATA-001"}, Severity.MEDIUM),
        ({"DATA-001", "RATE-001"}, Severity.MEDIUM),
        ({"RATE-001"}, Severity.LOW),
        (set(), Severity.LOW),
    ],
)
def test_compound_severity_matrix(check_ids: set[str], expected_severity: Severity) -> None:
    severity = compute_compound_severity(check_ids)
    assert severity == expected_severity
```

**Patterns:**
- **Type annotations on tests:** Annotate all test functions (`-> None`), fixtures (`-> Iterator[str]`, `-> Path`), and local test helpers (`tests/conftest.py`, `tests/test_roles.py`).
- **Paired positive and negative coverage:** Test both true detections and non-findings on benign/hardened inputs (`test_fingerprints_positive_matches` + `test_fingerprints_negative_matches` in `tests/test_fingerprints.py`; `test_auth_check_bfla_detected_and_headers_redacted` + `test_auth_check_bfla_negative_when_low_priv_denied` in `tests/test_roles.py`; `tests/test_scan_vulnerable.py` + `tests/test_scan_hardened.py`).
- **Exact set & determinism assertions:** Assert exact `(check_id, endpoint)` sets and byte-identical consecutive outputs across live runs (`tests/test_scan_vulnerable.py`):
  ```python
  first_run = prioritize_findings(run_scan(endpoints, config))
  second_run = prioritize_findings(run_scan(endpoints, config))
  assert {(f.check_id, f.endpoint) for f in first_run} == expected_pairs
  assert render_json(first_run) == render_json(second_run)
  assert render_markdown(first_run) == render_markdown(second_run)
  ```
- **Secret redaction checks:** Assert that test tokens, cookies, and API keys never appear in `Evidence.request_headers` or rendered JSON/Markdown reports (`tests/test_roles.py`, `tests/test_multi_role_live.py`).

## Mocking

**Framework:** `unittest.mock.patch` and `unittest.mock.MagicMock`.

**Patterns:**
Patch `autodit.scanner.http_client.requests.Session.request` to simulate HTTP status codes, headers, and payloads for unit tests (`tests/test_roles.py`, `tests/test_fingerprints.py`, `tests/test_rate_limit.py`):
```python
def _fake_request(_self: object, _method: str, _url: str, **kwargs: object) -> MagicMock:
    headers = kwargs.get("headers") or {}
    if not headers:
        return _mock_response(401, '{"error": "Unauthorized"}')
    if isinstance(headers, dict) and headers.get("Authorization") == "Bearer low-tok":
        return _mock_response(403, '{"error": "Forbidden"}')
    return _mock_response(200, '{"dashboard": "admin-only"}')

with patch("autodit.scanner.http_client.requests.Session.request", new=_fake_request):
    findings = AuthCheck().run(endpoint, config)
```
In `tests/test_cli.py`, patch `autodit.cli.execute_scan` to isolate CLI flag parsing, output formatting, and exit codes from HTTP scanning. In `tests/test_remote_target.py`, patch `urllib3.util.connection.create_connection` to map a synthetic non-localhost hostname (`remote-audit.example`) to `127.0.0.1` without external network calls.

**What to Mock:**
- `autodit.scanner.http_client.requests.Session.request` in unit tests for `AuthCheck`, `DataExposureCheck`, `RateLimitCheck`, and scheme-change redirects.
- `autodit.cli.execute_scan` in unit tests for Click CLI options (`--format`, `--output`, `--fail-on`, role flags).
- `urllib3.util.connection.create_connection` when simulating non-localhost domain names locally.

**What NOT to Mock:**
- Pure domain functions (`parse_openapi_spec`, `compute_compound_severity`, `prioritize_findings`, `render_json`, `render_markdown`, `find_sensitive_matches`, `is_valid_luhn`, `redact_secrets`, `sanitize_headers`).
- End-to-end live integration flows against `vuln_api/app.py` (`tests/test_scan_vulnerable.py`, `tests/test_scan_hardened.py`), dedicated FastAPI fixtures (`tests/test_multi_role_live.py`, `tests/test_remote_target.py`, `tests/test_connection_failures.py`), and malformed wire HTTP socket tests (`tests/test_connection_failures.py`).

## Fixtures and Factories

**Test Data:**
Use shared fixtures in `tests/conftest.py` (`repo_root`, `sample_spec_path`, `sample_endpoint`, `sample_finding`, `scan_config`, `vuln_api_url`), file-local helper factories (`_make_finding` in `tests/test_renderers.py`, `_sample_spec` / `_sample_finding` in `tests/test_cli.py`, `_mock_response` in `tests/test_roles.py`), and pytest's `tmp_path: Path` for ephemeral OpenAPI/roles/output files.

Live FastAPI server fixture pattern from `tests/conftest.py` (also used in `tests/test_multi_role_live.py`, `tests/test_remote_target.py`, `tests/test_connection_failures.py`):
```python
@pytest.fixture
def vuln_api_url() -> Iterator[str]:
    vuln_app_module._HARDENED_LOGIN_HITS.clear()
    port = _find_free_port()
    config = uvicorn.Config(vuln_app_module.app, host="127.0.0.1", port=port, log_level="error")
    server = uvicorn.Server(config)
    thread = threading.Thread(target=server.run, daemon=True)
    thread.start()
    # Poll readiness up to 5.0s, yield base_url, then shut down in finally:
    try:
        yield f"http://127.0.0.1:{port}"
    finally:
        server.should_exit = True
        thread.join(timeout=5.0)
        vuln_app_module._HARDENED_LOGIN_HITS.clear()
```

**Location:**
- Shared fixtures live in `tests/conftest.py`.
- Scenario-specific FastAPI apps and helper builders live inline in their respective test modules (`tests/test_multi_role_live.py`, `tests/test_remote_target.py`, `tests/test_connection_failures.py`).
- Shared integration test target lives in `vuln_api/app.py` and `vuln_api/openapi.yaml`.

## Coverage

**Requirements:** None enforced (no `pytest-cov` plugin or minimum percentage gate in `pyproject.toml` or `.github/workflows/ci.yml`).

**CI Enforcement:**
`.github/workflows/ci.yml` runs on Python `3.11` and `3.12` across:
```bash
ruff check .
ruff format --check .
mypy src
pytest -v
```

## Test Types

**Unit Tests:**
- Pure model, parser, fingerprint, prioritizer, renderer, role-loader, and mocked check behavior (`tests/test_models.py`, `tests/test_parser.py`, `tests/test_fingerprints.py`, `tests/test_prioritizer.py`, `tests/test_renderers.py`, `tests/test_roles.py`, `tests/test_rate_limit.py`).
- CLI option/exit-code tests via `CliRunner` with mocked `execute_scan` (`tests/test_cli.py`).

**Integration Tests:**
- Live HTTP scans over ephemeral `uvicorn` servers on `127.0.0.1:<free_port>`:
  - `tests/test_scan_vulnerable.py` asserts exact finding pairs against `vuln_api/app.py` and deterministic output.
  - `tests/test_scan_hardened.py` asserts zero findings against `/api/v1/hardened/*` routes.
  - `tests/test_multi_role_live.py` tests live BFLA/BOLA detection and credential redaction end-to-end via both `run_scan` and `CliRunner`.
  - `tests/test_remote_target.py` verifies `--allow-remote`, cross-origin redirect auth/cookie stripping (hostname, port, and scheme changes), redirect loop caps, and explicit timeouts.
  - `tests/test_connection_failures.py` tests refused ports, slow timeout endpoints, malformed JSON payloads, and raw socket invalid HTTP responses.

**E2E Tests:**
- Not used (no browser/UI surface; CLI + live local HTTP tests serve as end-to-end coverage).

## Common Patterns

**Async / Concurrency Testing:**
- AutoDIT's scanner is synchronous (`requests.Session`); no `pytest-asyncio` is used. Concurrency in tests is limited to running ephemeral `uvicorn.Server` instances or raw `socket.socket` servers in daemon `threading.Thread` fixtures with explicit join timeouts (`tests/conftest.py`, `tests/test_connection_failures.py`).

**Error & Failure Testing:**
Use `pytest.raises(..., match=...)` for unit exceptions, and real socket/HTTP fault fixtures for scan-status regressions (`tests/test_connection_failures.py`):
```python
def test_load_roles_file_invalid_privilege(tmp_path: Path) -> None:
    bad_file = tmp_path / "bad_roles.json"
    bad_file.write_text('[{"name": "x", "privilege": "superroot"}]', encoding="utf-8")
    with pytest.raises(ValueError, match="Invalid privilege"):
        load_roles_file(bad_file)
```
Assert CLI exit code `2`, `ScanResult.status` (`"failed"` / `"incomplete"`), error list contents, and absence of false `"No security vulnerabilities detected."` messaging when errors occur (`tests/test_connection_failures.py`, `tests/test_renderers.py`).

---

*Testing analysis: 2026-12-03*

---
last_mapped_commit: f7b4eeee6ff24c05b39cde6399242ba6e869bba4
last_mapped_at: 2026-12-03
---
</Technology Stack>
<External Integrations>
**Analysis Date:** 2026-12-03

## APIs & External Services

**Target HTTP/HTTPS APIs (User-Specified Audit Targets):**
- Audited REST APIs - AutoDIT sends deterministic HTTP probes to the target base URL specified via `--target` (defaults to `http://localhost:5050`) in `src/autodit/cli.py`.
  - SDK/Client: `requests.Session` wrapped by `SafeHttpClient` (`src/autodit/scanner/http_client.py`).
  - Auth: Optional bearer tokens (`--token`, `--low-priv-token`, `--alt-user-token`, `--admin-token`) or custom headers (`--roles-file`) injected per request in `RoleContext.get_headers()` (`src/autodit/models.py`).
  - Guardrails: Enforces `http`/`https` schemes, explicit `5.0s` timeouts, `MAX_REDIRECTS = 5`, cross-origin credential stripping on redirects, and blocks non-localhost/non-private RFC1918/RFC4193 targets unless `--allow-remote` is explicitly passed (`src/autodit/scanner/http_client.py`).

**Local Test Target (`vuln_api`):**
- Bundled FastAPI service (`vuln_api/app.py`, `vuln_api/__main__.py`) - Exposes deliberately vulnerable and hardened routes on `http://127.0.0.1:5050` (and ephemeral `127.0.0.1` ports in `tests/conftest.py`) for local demonstrations and integration testing.
  - SDK/Client: `FastAPI` + `uvicorn`.
  - Auth: In-route mock header inspection (`Authorization` / `Authentication` Bearer check on `/api/v1/hardened/admin/dashboard`) and mock login route (`/api/v1/login`, `/api/v1/hardened/login`).

**External SaaS / AI / Cloud APIs:**
- None. AutoDIT makes no LLM calls, no telemetry calls, and no external vulnerability feed requests.

## Data Storage

**Databases:**
- None in `src/autodit/`.
- `vuln_api/app.py` maintains an in-memory mock dictionary (`USERS_DB`) and in-memory rate-limit timestamp list (`_HARDENED_LOGIN_HITS`) solely for local test routes.

**File Storage:**
- Local filesystem only:
  - Reads OpenAPI 3.x YAML/JSON specification files (`src/autodit/ingestion/parser.py`).
  - Reads optional JSON/YAML multi-role context files (`src/autodit/scanner/roles.py`).
  - Writes optional Markdown or JSON audit reports when `--output` is specified (`src/autodit/cli.py`).

**Caching:**
- None. Scans execute statelessly per run; `SafeHttpClient` (`src/autodit/scanner/http_client.py`) clears session cookies whenever a redirect crosses origins.

## Authentication & Identity

**Auth Provider:**
- None / Caller-supplied simulation credentials only.
  - Implementation: `RoleContext` (`src/autodit/models.py`) and `load_roles_file()` (`src/autodit/scanner/roles.py`) model `anonymous`, `low`, `user`, `alt_user`, `high`, and `admin` privilege tiers. `AuthCheck` (`src/autodit/scanner/checks/auth.py`) replays protected endpoints across these caller-provided tokens/headers to detect broken authentication, BFLA, and BOLA/IDOR.
  - Secret Handling: `sanitize_headers()` and `redact_secrets()` in `src/autodit/scanner/http_client.py` strip sensitive headers (`Authorization`, cookies, API-key headers) and redact JWTs, Bearer tokens, and provider key patterns (`sk_live_`, `AKIA`, `ghp_`, `xox*`, `AIza`) from `Evidence` and error messages.

## Monitoring & Observability

**Error Tracking:**
- None. Request and validation exceptions (`requests.RequestException`, `ValueError`) are caught per check in `execute_scan()` (`src/autodit/scanner/engine.py`), redacted via `redact_secrets()`, recorded as `ScanError` entries in `ScanResult`, and surfaced in rendered reports (`src/autodit/reporting/renderers.py`) and stderr (`src/autodit/cli.py` exits with code `2` on scan errors).

**Logs:**
- Standard output and standard error via `click.echo()` in `src/autodit/cli.py`. No external log sink or APM SDK is used by `src/autodit/` (`opentelemetry-api` in `.venv` is a transitive dependency, unused by `autodit` or `vuln_api`).

## CI/CD & Deployment

**Hosting:**
- Local CLI and pre-commit / CI runner execution (`autodit` entrypoint defined in `pyproject.toml`). Not hosted as a web service or SaaS backend.

**CI Pipeline:**
- GitHub Actions (`.github/workflows/ci.yml`):
  - Triggers on `push` to `master` and `srisha`, and `pull_request` to `master`.
  - Runs on `ubuntu-latest` across Python `"3.11"` and `"3.12"`.
  - Executes `pip install -e ".[dev]"`, `ruff check .`, `ruff format --check .`, `mypy src`, and `pytest -v`.
- Pre-commit Hook (`.pre-commit-hooks.yaml`):
  - Exposes hook id `autodit` (`entry: autodit scan`, `language: python`, `require_serial: true`) targeting `(^|/)(openapi|swagger)\.(ya?ml|json)$` files.

## Environment Configuration

**Required env vars:**
- None. Zero-configuration operation requires no environment variables.

**Secrets location:**
- No `.env` files are present in the repository (`.gitignore` excludes `.env` and `.env.local`).
- Target API authentication tokens for multi-role simulation are provided ephemerally at runtime via CLI flags (`--token`, `--low-priv-token`, `--alt-user-token`, `--admin-token`) or a user-supplied `--roles-file` (`src/autodit/cli.py`).

## Webhooks & Callbacks

**Incoming:**
- None.

**Outgoing:**
- None (only synchronous outbound HTTP probes to the explicitly targeted API base URL in `src/autodit/scanner/http_client.py`).

---

*Integration audit: 2026-12-03*

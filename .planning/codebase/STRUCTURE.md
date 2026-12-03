---
last_mapped_commit: f7b4eeee6ff24c05b39cde6399242ba6e869bba4
last_mapped_at: 2026-12-03
---
# Codebase Structure

**Analysis Date:** 2026-12-03

## Directory Layout

```text
AutoDIT/
├── .github/
│   └── workflows/
│       └── ci.yml                  # GitHub Actions CI (ruff, mypy, pytest on Python 3.11 & 3.12)
├── .planning/
│   └── codebase/                   # Codebase analysis documents (ARCHITECTURE.md, STRUCTURE.md, etc.)
├── .pre-commit-hooks.yaml          # Pre-commit hook definition running `autodit scan` on OpenAPI files
├── AGENTS.md                       # Authoritative agent rules, architecture boundaries, safety guardrails
├── CLAUDE.md                       # Agent onboarding pointer to AGENTS.md, tasks.md, HANDOFF.md
├── HANDOFF.md                      # Multi-agent task claim and verification log
├── HOW_IT_WORKS.md                 # Detailed technical guide for AutoDIT internals
├── README.md                       # User documentation, quickstart, CLI reference, safety rules
├── lingoBingo.txt                  # Domain terminology glossary
├── pyproject.toml                  # Build config (setuptools src-layout), dependencies, tool config, CLI entrypoint
├── requirements.txt                # Minimal dependency list (fastapi, uvicorn, requests)
├── tasks.md                        # Implementation roadmap and task status tracker
├── src/
│   └── autodit/                    # Packaged library and CLI source root
│       ├── __init__.py             # Package metadata (__version__)
│       ├── __main__.py             # `python -m autodit` entrypoint
│       ├── cli.py                  # Click CLI group, `scan` command, exit codes
│       ├── models.py               # Typed domain dataclasses and Severity enum
│       ├── ingestion/              # OpenAPI 3.x spec validation and parsing
│       │   ├── __init__.py
│       │   └── parser.py
│       ├── scanner/                # Scan orchestrator, HTTP client, roles, fingerprints, check plugins
│       │   ├── __init__.py
│       │   ├── base_check.py       # BaseCheck ABC and CheckRegistry
│       │   ├── engine.py           # execute_scan() and run_scan()
│       │   ├── fingerprints.py     # Regex, Luhn, Shannon entropy, sensitive key detectors
│       │   ├── http_client.py      # SafeHttpClient, URL/host guards, header/secret redaction
│       │   ├── roles.py            # PRIVILEGE_RANK and load_roles_file()
│       │   └── checks/             # Self-contained security check plugins
│       │       ├── __init__.py     # Imports all checks so @CheckRegistry.register executes
│       │       ├── auth.py         # AUTH-001 Multi-Role State Simulation
│       │       ├── data.py         # DATA-001 Heuristic Data Fingerprinting
│       │       └── rate.py         # RATE-001 Rate-Limit Probing
│       └── reporting/              # Threat prioritization and report formatters
│           ├── __init__.py
│           ├── prioritizer.py      # Compound severity matrix and deterministic sorting
│           └── renderers.py        # JSON and Markdown report renderers
├── vuln_api/                       # Isolated local test target (not packaged into wheel)
│   ├── __init__.py
│   ├── __main__.py                 # Uvicorn runner bound to 127.0.0.1:5050
│   ├── app.py                      # FastAPI app with vulnerable and hardened routes
│   └── openapi.yaml                # OpenAPI 3.0.3 spec matching vuln_api/app.py
└── tests/                          # Flat pytest unit and integration suite
    ├── __init__.py
    ├── conftest.py                 # Shared fixtures and live uvicorn `vuln_api_url` harness
    ├── test_cli.py                 # CLI option, output file, exit code, and determinism tests
    ├── test_connection_failures.py # Network error isolation and ScanResult status tests
    ├── test_fingerprints.py        # Positive/negative regex, Luhn, entropy, and schema-diff tests
    ├── test_models.py              # Dataclass, RoleContext, and ScanResult status tests
    ├── test_multi_role_live.py     # Live HTTP server BFLA/BOLA multi-role simulation tests
    ├── test_parser.py              # OpenAPI validation, $ref resolution, and sorting tests
    ├── test_prioritizer.py         # Table-driven compound severity matrix tests
    ├── test_rate_limit.py          # Rate-limit header, benign route, and burst tests
    ├── test_remote_target.py       # Localhost vs --allow-remote and redirect guardrail tests
    ├── test_renderers.py           # JSON/Markdown rendering, severity counts, and timestamp tests
    ├── test_roles.py               # RoleContext, roles-file loading, and AuthCheck unit tests
    ├── test_scan_hardened.py       # Integration test asserting zero findings on hardened routes
    └── test_scan_vulnerable.py     # Integration test asserting exact findings & determinism on vuln_api
```

## Directory Purposes

**`src/autodit/`:**
- Purpose: Core installable Python package (`src` layout configured in `pyproject.toml`).
- Contains: CLI entrypoint, shared domain models, and the three pipeline subpackages (`ingestion/`, `scanner/`, `reporting/`).
- Key files: `src/autodit/cli.py`, `src/autodit/models.py`, `src/autodit/__main__.py`.

**`src/autodit/ingestion/`:**
- Purpose: Parse and validate OpenAPI 3.x YAML/JSON files into sorted `Endpoint` instances.
- Contains: Spec validation, `$ref` resolution, and operation extraction logic.
- Key files: `src/autodit/ingestion/parser.py`, `src/autodit/ingestion/__init__.py`.

**`src/autodit/scanner/`:**
- Purpose: Orchestrate security checks, enforce HTTP safety policies, manage role contexts, and provide reusable fingerprinting utilities.
- Contains: Scan engine, abstract check base/registry, safe HTTP client, role parser, and fingerprinting module.
- Key files: `src/autodit/scanner/engine.py`, `src/autodit/scanner/base_check.py`, `src/autodit/scanner/http_client.py`, `src/autodit/scanner/roles.py`, `src/autodit/scanner/fingerprints.py`.

**`src/autodit/scanner/checks/`:**
- Purpose: House self-contained security check plugins registered with `CheckRegistry`.
- Contains: One module per check family (`AUTH-001`, `DATA-001`, `RATE-001`) plus package `__init__.py` re-exports.
- Key files: `src/autodit/scanner/checks/__init__.py`, `src/autodit/scanner/checks/auth.py`, `src/autodit/scanner/checks/data.py`, `src/autodit/scanner/checks/rate.py`.

**`src/autodit/reporting/`:**
- Purpose: Compute compound threat severity per endpoint and format audit reports.
- Contains: Pure prioritization matrix functions and JSON/Markdown renderers.
- Key files: `src/autodit/reporting/prioritizer.py`, `src/autodit/reporting/renderers.py`.

**`vuln_api/`:**
- Purpose: Provide a deliberately vulnerable and hardened local FastAPI server for integration testing and demonstrations; excluded from wheel packaging.
- Contains: FastAPI routes, mock user store, Uvicorn entrypoint, and OpenAPI 3.0.3 spec.
- Key files: `vuln_api/app.py`, `vuln_api/openapi.yaml`, `vuln_api/__main__.py`.

**`tests/`:**
- Purpose: Verify unit behavior, safety guardrails, determinism, and end-to-end scanner accuracy against live `vuln_api` and `pytest-httpserver` mocks.
- Contains: Flat `test_*.py` modules and shared fixtures in `tests/conftest.py`.
- Key files: `tests/conftest.py`, `tests/test_scan_vulnerable.py`, `tests/test_scan_hardened.py`, `tests/test_prioritizer.py`, `tests/test_fingerprints.py`.

## Key File Locations

**Entry Points:**
- `src/autodit/cli.py`: Primary Click CLI (`cli`, `scan`, `main`), registered as `autodit` console script in `pyproject.toml`.
- `src/autodit/__main__.py`: Enables `python -m autodit`.
- `vuln_api/__main__.py`: Enables `python -m vuln_api` to launch the test target on `127.0.0.1:5050`.
- `.pre-commit-hooks.yaml`: Defines the pre-commit hook entry (`autodit scan`).

**Configuration:**
- `pyproject.toml`: Package metadata, dependencies, `setuptools` `src/` package discovery, `ruff` (`line-length = 100`, `py311`), `pytest`, and `mypy` overrides.
- `.github/workflows/ci.yml`: CI matrix running `ruff check .`, `ruff format --check .`, `mypy src`, and `pytest -v`.
- `requirements.txt`: Standalone minimal requirement spec (`fastapi`, `uvicorn`, `requests`).

**Core Logic:**
- `src/autodit/models.py`: Typed data contracts (`Endpoint`, `Evidence`, `Finding`, `RoleContext`, `ScanError`, `ScanResult`, `ScanConfig`, `Severity`).
- `src/autodit/ingestion/parser.py`: `parse_openapi_spec()` OpenAPI 3.x parser and local `$ref` resolver.
- `src/autodit/scanner/engine.py`: `execute_scan()` and `run_scan()` orchestrator.
- `src/autodit/scanner/http_client.py`: `SafeHttpClient`, `validate_target_url()`, `is_local_or_private_target()`, `redact_secrets()`, `sanitize_headers()`, `resolve_path_params()`.
- `src/autodit/reporting/prioritizer.py`: `compute_compound_severity()` and `prioritize_findings()`.
- `src/autodit/reporting/renderers.py`: `summarize_findings()`, `render_json()`, `render_markdown()`.

**Testing:**
- `tests/conftest.py`: Shared dataclasses fixtures and ephemeral-port live `vuln_api_url` fixture.
- `tests/test_scan_vulnerable.py` & `tests/test_scan_hardened.py`: End-to-end exact finding assertions against `vuln_api/app.py`.
- `tests/test_multi_role_live.py` & `tests/test_remote_target.py`: Live `pytest-httpserver` tests for BFLA/BOLA and remote/redirect safety guards.

## Naming Conventions

**Files:**
- Snake-case lowercase Python modules matching their primary concern: `http_client.py`, `base_check.py`, `prioritizer.py`.
- Single short noun per check module under `src/autodit/scanner/checks/`: `auth.py`, `data.py`, `rate.py`.
- Flat test files prefixed with `test_`: `tests/test_fingerprints.py`, `tests/test_scan_vulnerable.py`.
- Split any module approaching ~300 lines into cohesive submodules per `AGENTS.md`.

**Directories:**
- Snake-case lowercase package directories under `src/autodit/`: `ingestion/`, `scanner/`, `checks/`, `reporting/`.
- Create a subdirectory when holding 4+ related files per `AGENTS.md`.

## Where to Add New Code

**New Security Check Plugin (e.g., `BOLA-001` or new check category):**
- Implementation: Create `src/autodit/scanner/checks/<check_slug>.py` subclassing `BaseCheck` and decorated with `@CheckRegistry.register`.
- Registration: Import and export the new check class in `src/autodit/scanner/checks/__init__.py` so `src/autodit/scanner/engine.py` discovers it automatically.
- Prioritization: Update `compute_compound_severity()` in `src/autodit/reporting/prioritizer.py` if the new `check_id` participates in compound severity escalation.
- Tests: Add unit tests (positive + negative cases) in `tests/test_<check_slug>.py` and update `vuln_api/app.py` / `vuln_api/openapi.yaml` / `tests/test_scan_vulnerable.py` if covered by the default target.

**New Report Output Format (e.g., SARIF or HTML):**
- Implementation: Add `render_<format>()` in `src/autodit/reporting/renderers.py` and re-export in `src/autodit/reporting/__init__.py`.
- CLI wiring: Add the format choice to `--format` in `src/autodit/cli.py`.
- Tests: Add formatting and determinism assertions in `tests/test_renderers.py` and `tests/test_cli.py`.

**New Spec Ingestion Format (e.g., GraphQL foundation):**
- Implementation: Add parser module in `src/autodit/ingestion/<format>_parser.py` emitting `list[Endpoint]` (`src/autodit/models.py`), and expose via `src/autodit/ingestion/__init__.py`.
- Tests: Add parser validation and sorting tests in `tests/test_<format>_parser.py`.

**New Shared Data Model or Scanner Utility:**
- Shared contracts: Add dataclasses/enums to `src/autodit/models.py`.
- HTTP/redaction helpers: Add to `src/autodit/scanner/http_client.py`.
- Fingerprint detectors: Add pure pattern/entropy helpers to `src/autodit/scanner/fingerprints.py` with positive and negative tests in `tests/test_fingerprints.py`.

## Special Directories

**`vuln_api/`:**
- Purpose: Isolated local FastAPI target containing vulnerable and hardened routes for testing and demos.
- Generated: No
- Committed: Yes (never packaged into distribution wheel; excluded by `where = ["src"]` in `pyproject.toml`)

**`.planning/`:**
- Purpose: GSD planning and codebase mapping artifacts (`ARCHITECTURE.md`, `STRUCTURE.md`, etc.).
- Generated: Yes (by GSD mapping/planning workflows)
- Committed: Optional / workflow-managed

**`.venv/`, `.pytest_cache/`, `.ruff_cache/`, `.mypy_cache/`, `*.egg-info/`:**
- Purpose: Local virtual environment, tool caches, and build metadata.
- Generated: Yes
- Committed: No (excluded in `.gitignore`)

---

*Structure analysis: 2026-12-03*

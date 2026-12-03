---
last_mapped_commit: f7b4eeee6ff24c05b39cde6399242ba6e869bba4
last_mapped_at: 2026-12-03
---
</System Prompt>
<Technology Stack>
**Analysis Date:** 2026-12-03

## Languages

**Primary:**
- Python >=3.11 - Used across all package source (`src/autodit/`), test suite (`tests/`), and isolated vulnerable test target (`vuln_api/`). Configured with `requires-python = ">=3.11"` in `pyproject.toml`; CI matrix validates `3.11` and `3.12` in `.github/workflows/ci.yml`; local `.venv` runs `Python 3.14.3`.

**Secondary:**
- YAML - OpenAPI 3.x specifications (`vuln_api/openapi.yaml`), multi-role simulation configs (`--roles-file`), pre-commit hook definition (`.pre-commit-hooks.yaml`), and GitHub Actions workflow (`.github/workflows/ci.yml`).
- JSON - Supported for OpenAPI specifications, `--roles-file` definitions (`src/autodit/scanner/roles.py`), and structured scan report output (`src/autodit/reporting/renderers.py`).
- Markdown - Rendered human-readable security audit reports (`src/autodit/reporting/renderers.py`) and project documentation (`README.md`, `AGENTS.md`).

## Runtime

**Environment:**
- CPython (`>=3.11` required in `pyproject.toml`; `.github/workflows/ci.yml` targets `3.11` and `3.12`; local Windows environment `.venv\Scripts\python.exe` is `Python 3.14.3`).

**Package Manager:**
- `pip` (`26.3` in local `.venv`), installing from `pyproject.toml` via `pip install -e ".[dev]"` (`README.md`, `.github/workflows/ci.yml`), with `requirements.txt` listing minimal target/HTTP dependencies (`fastapi`, `uvicorn`, `requests`).
- Build backend: `setuptools>=61.0` (`setuptools.build_meta` in `pyproject.toml`).
- Lockfile: Missing (no `uv.lock`, `poetry.lock`, or pinned `requirements.lock` present).

## Frameworks

**Core:**
- `click` `>=8.1.0` (`8.5.1` in `.venv`) - CLI command group, option parsing, path validation, and exit-code handling in `src/autodit/cli.py`.
- `requests` `>=2.31.0` (`2.34.2` in `.venv`) - HTTP session management and request execution wrapped by `SafeHttpClient` in `src/autodit/scanner/http_client.py`.
- `openapi-spec-validator` `>=0.7.0` - OpenAPI 3.x specification validation in `src/autodit/ingestion/parser.py` (with graceful `ImportError` fallback guard).
- `PyYAML` `>=6.0` - YAML parsing for OpenAPI specifications (`src/autodit/ingestion/parser.py`) and role configuration files (`src/autodit/scanner/roles.py`).

**Testing:**
- `pytest` `>=8.0.0` - Test runner configured in `pyproject.toml` (`testpaths = ["tests"]`, `pythonpath = ["src"]`) executing unit and live integration tests in `tests/`.
- `pytest-httpserver` `>=1.0.8` - Declared in `pyproject.toml` `[project.optional-dependencies].dev` for HTTP server mocking (current tests in `tests/` primarily use `unittest.mock` and ephemeral `uvicorn` servers).
- `FastAPI` `>=0.110.0` (`0.165.1` in `.venv`) + `uvicorn` `>=0.28.0` (`0.55.0` in `.venv`) + `pydantic` (`2.14.4` in `.venv`) - Powers the isolated `vuln_api/` test target (`vuln_api/app.py`, `vuln_api/__main__.py`) and ephemeral live test servers in `tests/conftest.py`, `tests/test_connection_failures.py`, `tests/test_multi_role_live.py`, and `tests/test_remote_target.py`.

**Build/Dev:**
- `setuptools` `>=61.0` - Wheel/editable packaging (`[tool.setuptools.packages.find] where = ["src"]` in `pyproject.toml`, excluding `vuln_api/` from distribution).
- `ruff` `>=0.3.0` - Linter and formatter configured in `pyproject.toml` (`line-length = 100`, `target-version = "py311"`).
- `mypy` `>=1.9.0` - Static type checker run against `src/` (`mypy src` in `.github/workflows/ci.yml`), with `yaml` / `yaml.*` `ignore_missing_imports = true` in `pyproject.toml`.

## Key Dependencies

**Critical:**
- `click>=8.1.0` - Provides the `autodit` console entrypoint (`autodit = "autodit.cli:main"` in `pyproject.toml`) and strict option validation (`--rate-burst` clamped to `1..50`, `--format`, `--fail-on`).
- `requests>=2.31.0` - Executes all HTTP probes; wrapped in `SafeHttpClient` (`src/autodit/scanner/http_client.py`) to enforce 5.0s timeouts, `MAX_REDIRECTS = 5`, private/localhost default target restrictions, and cross-origin credential stripping.
- `openapi-spec-validator>=0.7.0` - Validates OpenAPI 3.x specs before parsing endpoints in `src/autodit/ingestion/parser.py`.
- `PyYAML>=6.0` - Parses YAML OpenAPI specifications (`src/autodit/ingestion/parser.py`) and YAML role files (`src/autodit/scanner/roles.py`).

**Infrastructure:**
- Python standard library (`dataclasses`, `enum`, `ipaddress`, `urllib.parse`, `re`, `json`, `math`, `collections`, `pathlib`, `datetime`, `abc`) - Implements typed domain models (`src/autodit/models.py`), deterministic Shannon entropy & Luhn card checks (`src/autodit/scanner/fingerprints.py`), IPv4/IPv6 loopback and private-range enforcement (`src/autodit/scanner/http_client.py`), check plugin registry (`src/autodit/scanner/base_check.py`), compound threat prioritization (`src/autodit/reporting/prioritizer.py`), and JSON/Markdown rendering (`src/autodit/reporting/renderers.py`).
- Note on local `.venv` state: `.venv` currently contains `requirements.txt` packages (`fastapi`, `uvicorn`, `requests`) plus `click` (`pip list`), whereas full dev/spec dependencies (`PyYAML`, `openapi-spec-validator`, `pytest`, `pytest-httpserver`, `ruff`, `mypy`) are specified in `pyproject.toml` and installed in CI via `pip install -e ".[dev]"`.

## Configuration

**Environment:**
- Zero-configuration by design; no `.env` files exist in the repository and no environment variables are read by `src/autodit/` or `vuln_api/`.
- All scan behavior is configured via CLI arguments and flags in `src/autodit/cli.py` mapped to `ScanConfig` in `src/autodit/models.py`, plus optional `--roles-file` JSON/YAML definitions parsed by `load_roles_file()` in `src/autodit/scanner/roles.py`.

**Build:**
- `pyproject.toml` - Build system (`setuptools`), runtime/dev dependencies, `autodit` script entrypoint, and `ruff` / `pytest` / `mypy` tool settings.
- `requirements.txt` - Minimal dependency list (`fastapi>=0.110.0`, `uvicorn>=0.28.0`, `requests>=2.31.0`).
- `.pre-commit-hooks.yaml` - Pre-commit hook configuration running `autodit scan` against OpenAPI/Swagger files.
- `.github/workflows/ci.yml` - GitHub Actions pipeline configuration.

## Platform Requirements

**Development:**
- Python `>=3.11` with virtual environment support and `pip install -e ".[dev]"`.
- Tested on Linux (`ubuntu-latest` in `.github/workflows/ci.yml`) and developed on Windows (`D:\AutoDIT\.venv`).

**Production:**
- Distributed as a lightweight CLI package (`autodit` binary or `python -m autodit` via `src/autodit/__main__.py`) for developer pre-commit hooks (`.pre-commit-hooks.yaml`) and CI/CD security gates (`.github/workflows/ci.yml`).
- `vuln_api/` (`vuln_api/__main__.py`) is strictly an isolated local test/demo target bound to `127.0.0.1:5050` and is excluded from the built package.

---

*Stack analysis: 2026-12-03*

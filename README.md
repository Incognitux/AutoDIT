# AutoDIT – Budget-Optimized API Vulnerability Detection for Zero-Configuration Developer Workflows

[![Python](https://img.shields.io/badge/Python-3.11%2B-blue.svg)](https://www.python.org/)
[![License](https://img.shields.io/badge/License-GPL--3.0--or--later-green.svg)](#license)
[![Security](https://img.shields.io/badge/OWASP-API%20Security%20Top%2010-orange.svg)](https://api-security.owasp.org/editions/2023/en/0x11-t10/)
[![Design](https://img.shields.io/badge/Detection-Deterministic%20%26%20Zero--Config-brightgreen.svg)](#core-principles)

**AutoDIT** is a deterministic, zero-configuration API security auditing engine built for developers and engineering teams. Designed to integrate natively into pre-commit hooks and CI/CD pipelines, AutoDIT verifies API endpoints against real-world vulnerabilities—producing reproducible, evidence-backed security reports without requiring complex enterprise configuration or costly manual penetration tests.

---

## Table of Contents

- [Core Principles](#core-principles)
- [Key Features & Detection Capabilities](#key-features--detection-capabilities)
- [Detection Architecture & Terminology](#detection-architecture--terminology)
- [Quickstart: Running AutoDIT](#quickstart-running-autodit)
- [How to Use](#how-to-use)
- [Architecture & CLI Workflow](#architecture--cli-workflow)
- [Algorithmic Threat Prioritization](#algorithmic-threat-prioritization)
- [Safety, Ethics & Security Guardrails](#safety-ethics--security-guardrails)
- [Project Structure](#project-structure)
- [License](#license)

---

## Core Principles

Traditional API scanners frequently suffer from slow crawl cycles, high costs, and alert fatigue caused by false positives. AutoDIT operates under four strict engineering tenets:

1. **100% Deterministic Detection**: Given the same target, schema, and parameters, AutoDIT always outputs the identical findings. No probabilistic crawlers, no non-deterministic fuzzing heuristics, and no LLMs in the detection path.
2. **Zero-Configuration by Default**: Commands run out-of-the-box with sensible defaults (`autodit scan openapi.yaml --target http://localhost:5050`). Configuration files are completely optional.
3. **Evidence-Based Reporting (Zero Alert Fatigue)**: Every reported vulnerability includes concrete proof (sanitized request/response excerpts). If a flaw cannot be proven definitively, it is not reported.
4. **Lightweight & Shift-Left**: Engineered to be fast and lightweight enough to execute on every developer commit and pull request gate.

---

## Key Features & Detection Capabilities

AutoDIT maps detected vulnerabilities directly to the [OWASP API Security Top 10 (2023)](https://api-security.owasp.org/editions/2023/en/0x11-t10/) standard ([GitHub repository](https://github.com/OWASP/API-Security)):

| Check Category | OWASP Mapping | Detection Mechanism |
|---|---|---|
| **Multi-Role State Simulation (`AUTH-001`)** | API1:2023 (BOLA) & API2:2023 (Broken Authentication) | Automatically replays endpoints with varying credential states (unauthenticated, low-privilege, cross-tenant) to identify broken access controls and privilege escalation. |
| **Heuristic Data Fingerprinting (`DATA-001`)** | API3:2023 (Broken Object Property Level Authorization / Excessive Data Exposure) | Inspects JSON payloads for sensitive keys, high-entropy tokens (mixed-case and hex), password hashes, PII (SSN, emails, Luhn-valid cards), and internal database identifiers leaking beyond declared schemas. |
| **Rate-Limit Probing (`RATE-001`)** | API4:2023 (Unrestricted Resource Consumption) | Sends tightly bounded bursts to look for `429 Too Many Requests`, `Retry-After`, and `X-RateLimit-*` headers. A missing `429` is [weak evidence](docs/rate-limit-testing.md), not proof of an unlimited endpoint. |
| **Permissive CORS Policy (`CORS-001`)** | API8:2023 (Security Misconfiguration) | Probes endpoints with an untrusted `Origin` header to flag wildcard + credentials, trusted `null` origins, and arbitrary origin reflection. |
| **Missing Security Headers (`HEADERS-001`)** | API8:2023 (Security Misconfiguration) | Verifies baseline API security headers (`X-Content-Type-Options: nosniff`, `Cache-Control: no-store` on authenticated routes, and HSTS on HTTPS). |
| **OpenAPI Input Validation (`INPUT-001`)** | API8:2023 / API10:2023 | Statically audits OpenAPI parameter schemas for untyped inputs, unbounded arrays, `allowReserved=true`, and unconstrained sensitive parameters. |

---

## Detection Architecture & Terminology

- **Deterministic API Security Auditing Engine**: Evaluates vulnerabilities using exact, predefined rules and structural maps (OpenAPI schemas) to produce repeatable, predictable results.
- **Automated Multi-Role State Simulation**: Programmatically sequences HTTP requests across distinct authentication contexts (e.g., swapping User A's token for User B's token) to detect BOLA/IDOR flaws.
- **Heuristic Data Fingerprinting**: Algorithmic inspection of response payloads for unintended structural data exposure (e.g., cryptographic hashes, database internal keys, PII).
- **Algorithmic Threat Prioritization Matrix**: Evaluates compounded API flaws on an endpoint (e.g., missing authentication combined with unthrottled access and sensitive data exposure elevates severity to **CRITICAL**).
- **Pre-Commit CI/CD Testing Gate**: Blocks code from being merged if structural API vulnerabilities are introduced, shifting security to the earliest point in development.

---

## Quickstart: Running AutoDIT

The repository includes the `autodit` CLI package alongside an isolated local test service (`vuln_api`) containing both deliberately vulnerable and hardened routes.

### 1. Prerequisites

- Python 3.11+
- Virtual environment (`venv`)

### 2. Setup

```bash
# Clone the repository
git clone https://github.com/Incognitux/AutoDIT.git
cd AutoDIT

# Create and activate virtual environment
python3 -m venv .venv
source .venv/bin/activate  # On Windows: .venv\Scripts\activate

# Install AutoDIT with development and test-target dependencies
pip install -e ".[dev]"
```

### 3. Run the Vulnerable Test API (`vuln_api`)

In a dedicated terminal window, start the local FastAPI test server:

```bash
python -m vuln_api
```
*The server listens on `http://127.0.0.1:5050`.*

### 4. Run the Security Scanner

In another terminal window, run AutoDIT against the bundled OpenAPI specification:

```bash
# Zero-configuration read-only scan
autodit scan vuln_api/openapi.yaml --target http://127.0.0.1:5050

# Include state-changing methods (e.g. POST /api/v1/login) and export JSON, SARIF, HTML, or PDF
autodit scan vuln_api/openapi.yaml --target http://127.0.0.1:5050 --allow-state-changing --format json --output report.json
autodit scan vuln_api/openapi.yaml --target http://127.0.0.1:5050 --allow-state-changing --format sarif --output report.sarif
autodit scan vuln_api/openapi.yaml --target http://127.0.0.1:5050 --allow-state-changing --format pdf --output report.pdf

# Launch the local dark-themed FastAPI Web Console (with downloadable PDF/MD/JSON/SARIF/HTML reports)
autodit ui --port 8080

# Optional multi-role simulation (BFLA / BOLA)
autodit scan openapi.yaml --target http://127.0.0.1:5050 \
  --token "<user-jwt>" \
  --low-priv-token "<low-priv-jwt>" \
  --alt-user-token "<other-user-jwt>" \
  --admin-token "<admin-jwt>"
```

### Sample Output (`--allow-state-changing`)

```text
# AutoDIT Security Audit Report

Scan Status: COMPLETED
Total Findings: 7
Severity Breakdown: CRITICAL: 0 | HIGH: 3 | MEDIUM: 3 | LOW: 1

### [HIGH] Broken Authentication Detected (`AUTH-001`)
- **Endpoint**: `GET /api/v1/admin/dashboard`
...
### [MEDIUM] Excessive Data Exposure Detected (`DATA-001`)
- **Endpoint**: `GET /api/v1/users/{user_id}`
...
### [LOW] Missing Rate Limiting Detected (`RATE-001`)
- **Endpoint**: `POST /api/v1/login`
```

---

## How to Use

### Command Syntax

```bash
autodit scan <SPEC> [OPTIONS]
```

`<SPEC>` is the path to an OpenAPI 3.x YAML or JSON file.

### CLI Options

| Option | Default | Description |
|---|---|---|
| `--target TEXT` | `http://localhost:5050` | Base URL of the API to audit. |
| `--allow-remote` | `false` | Permit scanning non-localhost / non-private targets. |
| `--allow-state-changing` | `false` | Permit probing `POST`, `PUT`, `PATCH`, and `DELETE` endpoints. |
| `--rate-burst INTEGER` | `50` | Bounded burst size for `RATE-001` (`1`–`50`). |
| `--format [markdown\|json\|sarif\|html\|pdf]` | `markdown` | Report output format (`pdf` requires `--output`). |
| `--output FILE` | stdout | Write the rendered report to a file. |
| `--fail-on [none\|low\|medium\|high\|critical]` | `none` | Exit with code `1` if any finding meets or exceeds this severity. |
| `--token TEXT` | — | Bearer token for primary user role simulation. |
| `--low-priv-token TEXT` | — | Bearer token for low-privilege role (BFLA detection). |
| `--alt-user-token TEXT` | — | Bearer token for alternate user role (BOLA/IDOR detection). |
| `--admin-token TEXT` | — | Bearer token for admin/high-privilege role. |
| `--roles-file FILE` | — | JSON or YAML file defining custom multi-role contexts. |
| `--include-timestamp` | `false` | Include a UTC timestamp (disables byte-identical determinism). |

### Common Workflows

1. **Zero-configuration local audit (read-only):**
   ```bash
   autodit scan openapi.yaml --target http://127.0.0.1:5050
   ```

2. **Full audit including `POST`/`PUT`/`PATCH`/`DELETE` routes:**
   ```bash
   autodit scan openapi.yaml --target http://127.0.0.1:5050 --allow-state-changing
   ```

3. **Multi-role BFLA / BOLA testing with `--roles-file`:**
   Create a `roles.yaml` (or `.json`) file:
   ```yaml
   - name: low_priv
     privilege: low
     token: "<low-priv-jwt>"
   - name: alt_user
     privilege: alt_user
     token: "<other-user-jwt>"
   - name: admin
     privilege: high
     token: "<admin-jwt>"
   ```
   Then run:
   ```bash
   autodit scan openapi.yaml --target http://127.0.0.1:5050 --roles-file roles.yaml
   ```

   See [docs/multi-role-testing.md](docs/multi-role-testing.md) for how each role is used and which
   findings it drives.

4. **CI/CD or pre-commit gate:**
   ```bash
   autodit scan openapi.yaml \
     --target http://127.0.0.1:5050 \
     --format json \
     --output report.json \
     --fail-on high
   ```

5. **Scanning a staging/remote environment:**
   ```bash
   autodit scan openapi.yaml --target https://staging.example.com --allow-remote
   ```

### Scan Status & Exit Codes

- **Exit `0`**: Scan completed (`COMPLETED`) and no findings met `--fail-on`.
- **Exit `1`**:
  - Findings met or exceeded `--fail-on`.
  - Invalid OpenAPI spec, invalid `--roles-file`, or remote target used without `--allow-remote`.
- **Exit `2`**:
  - Scan could not complete cleanly (`FAILED` on connection/response failure, or `INCOMPLETE` on partial check errors). Report is still written before exiting.

---

## Architecture & CLI Workflow

AutoDIT uses a lean, modular `src/` layout built for zero-configuration pre-commit and CI usage:

```text
AutoDIT/
  pyproject.toml           # Build system, dependencies, Click CLI entrypoint
  src/
    autodit/
      __init__.py          # Package version
      __main__.py          # python -m autodit entrypoint
      cli.py               # Click CLI (zero business logic)
      models.py            # Typed dataclasses: Endpoint, Finding, Evidence, RoleContext, Severity, ScanConfig
      ingestion/
        parser.py          # OpenAPI 3.x validation & parsing (openapi-spec-validator)
        graphql.py         # Foundation-only GraphQL SDL parser interface/stub
      scanner/
        engine.py          # Scan orchestrator
        base_check.py      # BaseCheck ABC + CheckRegistry
        http_client.py     # Safe requests client (timeouts, redaction, localhost/SSRF guard)
        roles.py           # Multi-role identity/token handling & roles-file loader
        fingerprints.py    # Sensitive pattern matching, Luhn & Shannon entropy detectors
        checks/            # Self-contained check plugins (AUTH-001, CORS-001, DATA-001, HEADERS-001, INPUT-001, RATE-001)
      reporting/
        prioritizer.py     # Threat prioritization matrix (pure function)
        renderers.py       # JSON, Markdown, and SARIF v2.1.0 report formatters
        html_renderer.py   # Self-contained print-ready HTML report renderer
        pdf_renderer.py    # Zero-dependency deterministic PDF 1.4 report renderer
      ui/                  # Local FastAPI dark security console & export endpoints
        schemas.py         # Request models and OpenAPI upload validation
        server.py          # Localhost-guarded FastAPI server (CSRF/Host/size checks)
        static/            # Offline dark/light engineering UI (modal spec editor, URL combobox, resizable panes)
  vuln_api/                # Isolated test target (not packaged into wheel)
    __main__.py            # python -m vuln_api
    app.py                 # FastAPI app with vulnerable and hardened routes
    openapi.yaml           # Spec matching vuln_api routes
  tests/                   # Flat test suite (pytest + live uvicorn fixtures)
    conftest.py            # Fixtures & live vuln_api server harness
    test_cli.py            # CLI flags, output files, SARIF, exit codes
    test_connection_failures.py # Network fault isolation & scan status tests
    test_cors.py           # CORS-001 positive & negative tests
    test_fingerprints.py   # Positive & negative pattern, Luhn, entropy, schema-diff tests
    test_graphql.py        # GraphQL foundation stub tests
    test_headers.py        # HEADERS-001 positive & negative tests
    test_input.py          # INPUT-001 positive & negative tests
    test_models.py         # Typed dataclass & enum tests
    test_multi_role_live.py# Live FastAPI BFLA/BOLA & redaction tests
    test_parser.py         # OpenAPI validation, overrides, path params, $ref tests
    test_prioritizer.py    # Table-driven compound severity tests
    test_rate_limit.py     # Header detection, benign routes, read-only guardrail tests
    test_remote_target.py  # --allow-remote, SSRF/link-local, redirect safety tests
    test_renderers.py      # JSON, Markdown, and SARIF rendering & determinism tests
    test_roles.py          # Multi-role BFLA/BOLA & header redaction tests
    test_scan_vulnerable.py# Asserts exact expected finding set + determinism against vuln_api
    test_scan_hardened.py  # Asserts zero findings against hardened routes
    test_ui_server.py      # Live FastAPI UI routes, CSRF/host guards, and PDF/MD/JSON/SARIF/HTML exports
```

### CLI Workflow

```bash
# Standard zero-configuration scan against an OpenAPI specification
autodit scan openapi.yaml --target http://localhost:5050

# Export structured report for CI/CD gates
autodit scan openapi.yaml --target http://localhost:5050 --output report.json --format json

# Fail pipeline on findings above a severity threshold
autodit scan openapi.yaml --target http://localhost:5050 --fail-on medium
```

---

## Algorithmic Threat Prioritization

Rather than assigning static severity ratings, AutoDIT correlates findings per endpoint using a compound risk matrix:

```
+------------------------------------------------------------------------+
|                          Compound Severity Matrix                      |
+------------------------------------------------------------------------+
|  Missing Auth  +  Sensitive Data Exposure  +  No Rate Limit  =>  CRITICAL|
|  Missing Auth  +  Standard Endpoint                          =>  HIGH    |
|  Authenticated +  Sensitive Data Exposure                    =>  MEDIUM  |
|  CORS / Unvalidated OpenAPI Input                           =>  MEDIUM  |
|  Authenticated +  No Rate Limit / Missing Security Headers   =>  LOW     |
+------------------------------------------------------------------------+
```

Every finding is output with:
- **Check ID**: Stable identifier (`AUTH-001`, `CORS-001`, `DATA-001`, `HEADERS-001`, `INPUT-001`, `RATE-001`)
- **Endpoint**: HTTP Method and Path
- **Severity**: Calculated rating based on compounded impact
- **Evidence**: Concrete request/response excerpts with secrets redacted
- **Remediation**: Actionable guidance for developers to fix the flaw immediately

---

## Safety, Ethics & Security Guardrails

AutoDIT is strictly a **vulnerability detection tool**, not an offensive exploitation framework:

- **Localhost Default & SSRF Guard**: Scans default to `localhost` and private RFC 1918/RFC 4193 ranges, explicitly reject link-local (`169.254.0.0/16`, `fe80::/10`), multicast, and unspecified (`0.0.0.0`, `::`) addresses, and ignore ambient proxy/`.netrc` environment settings (`trust_env = False`). Scanning external endpoints requires `--allow-remote`.
- **Non-Destructive Execution**: AutoDIT prioritizes safe, read-only requests. State-changing methods (`POST`, `PUT`, `DELETE`) require explicit flags and never execute destructive payloads.
- **Bounded Rate Testing**: Rate-limit probing operates under strict burst limits (capped at 50 requests) to prevent inadvertent denial of service (DoS).
- **Automated Secret Redaction**: Tokens, authorization headers, passwords, and detected keys are automatically sanitized prior to rendering reports or writing logs.
- **Vulnerable API Isolation**: The bundled `vuln_api` test server is strictly intended for local regression testing and must never be bound to public interfaces.

---

## Project Structure

```text
autodit/
├── AGENTS.md               # Agent instructions and architectural specifications
├── BENCHMARKS_AND_COMPARISON.md # Measured performance, efficiency & paid-tool comparison
├── DEVELOPER_GUIDE_AND_VALUE.md # Workflow integration, paid-tool friction, SDLC & limitations
├── HOW_IT_WORKS.md         # Internal architecture and check extension guide
├── PROJECT_WALKTHROUGH.md  # Technical walkthrough, benchmarks & tool comparison
├── README.md               # Project documentation and usage guide
├── examples/               # Sample OpenAPI YAML/JSON specs, roles YAML, GraphQL stub & usage guide
├── lingoBingo.txt          # Domain terminology and security concepts
├── pyproject.toml          # Build metadata, Click CLI entrypoint, dependencies
├── src/                    # Main package (src layout)
│   └── autodit/
│       ├── __init__.py
│       ├── __main__.py     # python -m autodit entrypoint
│       ├── cli.py          # Click CLI commands
│       ├── models.py       # Endpoint, Finding, Evidence, Severity models
│       ├── ingestion/      # OpenAPI 3.x parser & GraphQL SDL stub
│       ├── scanner/        # Multi-role, fingerprinting, and check plugins
│       │   └── checks/     # AUTH-001, CORS-001, DATA-001, HEADERS-001, INPUT-001, RATE-001
│       ├── reporting/      # Threat prioritizer matrix & MD/JSON/SARIF/HTML/PDF renderers
│       └── ui/             # Localhost-guarded FastAPI web console (`autodit ui`)
├── vuln_api/               # Isolated test API server & OpenAPI specification
└── tests/                  # Unit and integration test suite (128 tests)
```

For a full judge/architecture walkthrough, workflow integration guide, sample inputs, measured benchmark numbers, and comparison against commercial API security and DAST tools, see [examples/README.md](examples/README.md), [DEVELOPER_GUIDE_AND_VALUE.md](DEVELOPER_GUIDE_AND_VALUE.md), [BENCHMARKS_AND_COMPARISON.md](BENCHMARKS_AND_COMPARISON.md), [PROJECT_WALKTHROUGH.md](PROJECT_WALKTHROUGH.md), and [HOW_IT_WORKS.md](HOW_IT_WORKS.md).

---

## License

This project is licensed under the GPL-3.0-or-later License.

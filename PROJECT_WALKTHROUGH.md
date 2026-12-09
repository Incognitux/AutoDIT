# AutoDIT — Technical Walkthrough, Benchmarks & Tool Comparison

> **Project**: AutoDIT — Deterministic, Zero-Configuration API Security Auditing Engine  
> **Context**: Academic Mini Project (BMSIT&M, CSE, 2026–27) — aligned with **SDG 9** (Industry, Innovation and Infrastructure) and **SDG 16** (Peace, Justice and Strong Institutions)  
> **Primary Standards**: OWASP API Security Top 10 (2023), OpenAPI Specification (3.x), RFC 9110, SARIF v2.1.0

---

## 1. Overview & Design Goals

Modern software teams ship REST APIs multiple times a day, yet API security testing usually happens **too late** (manual pentests or heavy nightly DAST scans) or produces **noisy, non-reproducible alerts** that developers ignore.

**AutoDIT** solves this by bringing deterministic, evidence-backed API security auditing directly into a developer's **local workflow, pre-commit hook, and CI/CD pull-request gate**:

- **Zero-configuration by default**: Point it at an OpenAPI 3.x spec and a local target (`autodit scan openapi.yaml --target http://127.0.0.1:5050`)—no config files, spiders, or agents required.
- **100% deterministic**: Same spec + same target + same flags = **byte-identical** findings and reports every single run. No LLMs, no random seeds, and no probabilistic crawling in the detection path.
- **Evidence-first (low false positives)**: AutoDIT never reports "maybe" vulnerabilities. Every finding includes concrete, redacted HTTP request/response (or spec) evidence and actionable developer remediation.
- **Compound threat prioritization**: Instead of flooding teams with flat alerts, AutoDIT correlates co-occurring flaws per endpoint (for example, broken authentication + sensitive data exposure + missing rate limiting compounds to `CRITICAL`).

---

## 2. End-to-End Architecture & Codebase Walkthrough

AutoDIT is organized as a clean `src/` Python 3.11+ package (`src/autodit/`) split into **three decoupled pipeline stages** plus an isolated local test bench (`vuln_api/`) and automated test suite (`tests/`). Modules communicate strictly through typed `@dataclass` contracts in [models.py](src/autodit/models.py), never shared mutable global state.

```text
  OpenAPI 3.x Spec (YAML/JSON)
               │
               ▼
  ┌─────────────────────────┐
  │  ingestion/parser.py    │  Validates OpenAPI 3.x, resolves local $ref pointers,
  │  (graphql.py stub)      │  merges path+op params, parses security overrides
  └────────────┬────────────┘
               │ sorted list[Endpoint]
               ▼
  ┌─────────────────────────┐
  │  scanner/engine.py      │  Runs CheckRegistry plugins deterministically via
  │  + SafeHttpClient       │  shared SafeHttpClient (timeouts, SSRF guard, redaction)
  └────────────┬────────────┘
               │ ScanResult (sorted Findings + isolated ScanErrors)
               ▼
  ┌─────────────────────────┐
  │  reporting/             │  prioritizer.py: Compound threat matrix per endpoint
  │  prioritizer + renderers│  renderers: Markdown, JSON, SARIF v2.1.0, HTML, PDF 1.4
  └────────────┬────────────┘
               │
               ▼
  CLI Exit Codes: 0 (clean) | 1 (--fail-on threshold / invalid input) | 2 (scan errors)
  Optional Web Console (`autodit ui`): Localhost-guarded FastAPI UI + live exports
```

### Stage-by-Stage Code Walkthrough

1. **Core Data Contracts ([src/autodit/models.py](src/autodit/models.py))**
   - Defines `Severity` (`LOW`, `MEDIUM`, `HIGH`, `CRITICAL`), `Endpoint`, `Evidence`, `Finding`, `RoleContext`, `ScanError`, `ScanResult`, `ScanConfig`, and `STATE_CHANGING_METHODS`.
   - `ScanResult.status` computes `"completed"`, `"incomplete"`, or `"failed"` deterministically from `errors` and `checks_succeeded`.

2. **Specification Ingestion ([src/autodit/ingestion/](src/autodit/ingestion/__init__.py))**
   - **[parser.py](src/autodit/ingestion/parser.py)**: Validates OpenAPI 3.x specs using `openapi-spec-validator` and `PyYAML`, dereferences local JSON Pointer `#/...` `$ref`s with cycle protection (`seen` set), merges path-level and operation-level `parameters`, handles operation `security: []` / `[{}]` public overrides accurately, and emits `list[Endpoint]` sorted by `(path, method)`.
   - **[graphql.py](src/autodit/ingestion/graphql.py)**: Provides **foundation-only** typed scaffolding (`GraphQLOperation`, `GraphQLParser`, `GraphQLSchemaStub`) for parsing GraphQL SDL `Query`/`Mutation`/`Subscription` operations into sorted `Endpoint` descriptors. Full GraphQL security checks are intentionally kept out of scope per [AGENTS.md](AGENTS.md).

3. **Safe HTTP Transport & Helpers ([src/autodit/scanner/](src/autodit/scanner/__init__.py))**
   - **[http_client.py](src/autodit/scanner/http_client.py)**:
     - Enforces `http`/`https` schemes and restricts scanning to loopback/private RFC 1918/RFC 4193 ranges unless `--allow-remote` is passed.
     - Explicitly blocks SSRF edge cases: link-local (`169.254.0.0/16` cloud metadata, `fe80::/10`), multicast, and unspecified (`0.0.0.0`, `::`) addresses, including IPv4-mapped IPv6 unwrapping.
     - Sets `session.trust_env = False` so ambient `HTTP_PROXY`/`.netrc` cannot hijack local scans or inject credentials.
     - Enforces explicit timeouts (`5.0s` default), caps redirects (`MAX_REDIRECTS = 5`), clears cookies between top-level requests, strips sensitive headers/cookies on cross-origin redirects, resolves OpenAPI path parameters deterministically (`resolve_path_params()`), and sanitizes/redacts secrets (`sanitize_headers()`, `redact_secrets()`).
   - **[roles.py](src/autodit/scanner/roles.py)**: Defines `PRIVILEGE_RANK` (`anonymous` → `low` → `user`/`alt_user` → `high` → `admin`) and `load_roles_file()` for JSON/YAML multi-role identity definitions.
   - **[fingerprints.py](src/autodit/scanner/fingerprints.py)**: Pure deterministic detectors for SSNs, bcrypt hashes, internal IDs (`usr_sec_*`), JWTs, emails, formatted phone numbers, provider API keys, ISO/IEC 7812 + Luhn-validated credit cards (`is_valid_luhn()`), sensitive JSON keys, and Shannon entropy (`shannon_entropy()`, `find_high_entropy_strings()` for both mixed-case and 32+ char hex secrets).
   - **[base_check.py](src/autodit/scanner/base_check.py) & [engine.py](src/autodit/scanner/engine.py)**: `BaseCheck` ABC + `@CheckRegistry.register` plugin system. `execute_scan()` sorts endpoints, skips state-changing methods unless `--allow-state-changing` is enabled, reuses one scoped `SafeHttpClient`, and isolates per-check exceptions into redacted `ScanError` records.

4. **Six Deterministic Check Plugins ([src/autodit/scanner/checks/](src/autodit/scanner/checks/__init__.py))**

   | Check ID | File | OWASP API Top 10 (2023) | What It Detects & How | Base Severity |
   |---|---|---|---|---|
   | **`AUTH-001`** | [auth.py](src/autodit/scanner/checks/auth.py) | API1 (BOLA) & API2 (Broken Auth) & API5 (BFLA) | Replays `auth_required` endpoints unauthenticated (flags `2xx`) and across `RoleContext` identities to catch privilege escalation (BFLA) and cross-tenant access (BOLA/IDOR) on parameterized routes. | `HIGH` |
   | **`CORS-001`** | [cors.py](src/autodit/scanner/checks/cors.py) | API8 (Security Misconfiguration) | Probes with untrusted `Origin: https://untrusted.autodit.example` to flag `*` + `Allow-Credentials: true`, reflected arbitrary origin, or `null` origin trust. | `HIGH` / `MEDIUM` |
   | **`DATA-001`** | [data.py](src/autodit/scanner/checks/data.py), [fingerprints.py](src/autodit/scanner/fingerprints.py) | API3 (Broken Object Property Level Auth) | Resolves path params, checks `2xx` payloads (capped at `1,000,000` chars) against `PATTERNS`, Luhn cards, Shannon entropy, sensitive JSON keys, and OpenAPI `200`/`201` schema properties (including `allOf`/`oneOf`/`anyOf`). | `MEDIUM` |
   | **`HEADERS-001`** | [headers.py](src/autodit/scanner/checks/headers.py) | API8 (Security Misconfiguration) | Inspects `2xx` responses (skipping health/static routes) for `X-Content-Type-Options: nosniff`, `Cache-Control: no-store` on authenticated routes, and `Strict-Transport-Security` on HTTPS targets. | `LOW` |
   | **`INPUT-001`** | [input.py](src/autodit/scanner/checks/input.py) | API8 / API10 | Statically audits OpenAPI parameters (zero HTTP calls) for untyped parameters, unconstrained sensitive string names (`redirect_url`, `path`, `cmd`, `sql`, etc.), unbounded arrays, and `allowReserved: true`. | `MEDIUM` / `LOW` |
   | **`RATE-001`** | [rate.py](src/autodit/scanner/checks/rate.py) | API4 (Unrestricted Resource Consumption) | Skips benign health/static routes and state-changing methods (unless opted in), sends a bounded burst (`1..50`) looking for `429` or `Retry-After` / `X-RateLimit-*` / `RateLimit-*` headers. | `LOW` |

5. **Compound Threat Prioritization & Reporting ([src/autodit/reporting/](src/autodit/reporting/__init__.py))**
   - **[prioritizer.py](src/autodit/reporting/prioritizer.py)**: Groups findings per endpoint (`METHOD /path`) and applies `compute_compound_severity()`:
     - `AUTH-001` + `DATA-001` + `RATE-001` → **`CRITICAL`**
     - `AUTH-001` present → **`HIGH`**
     - `DATA-001`, `CORS-001`, or `INPUT-001` present → **`MEDIUM`**
     - `RATE-001` or `HEADERS-001` only → **`LOW`**
     - Sorts deterministically by `(Severity, endpoint, check_id, title)`.
   - **[renderers.py](src/autodit/reporting/renderers.py), [html_renderer.py](src/autodit/reporting/html_renderer.py), & [pdf_renderer.py](src/autodit/reporting/pdf_renderer.py)**:
     - `render_markdown()`: Human-readable audit report with severity breakdown, redacted evidence, remediation, and scan error section.
     - `render_json()`: Machine-readable JSON with `summary.status`, `summary.total`, `summary.by_severity`, `summary.error_count`, `findings`, and `errors`.
     - `render_sarif()`: **SARIF v2.1.0** output mapping `CRITICAL`/`HIGH` → `error`, `MEDIUM` → `warning`, `LOW` → `note` for GitHub Code Scanning.
     - `render_html()`: Self-contained, print-ready HTML report with proportional severity posture bar, structured wire-trace evidence, and strict HTML escaping.
     - `render_pdf()`: Zero-dependency deterministic PDF 1.4 generator with multi-page pagination, severity posture bar, and wire-trace evidence cards.
     - Timestamps are omitted by default (`include_timestamp=False`) so consecutive runs are byte-identical across all 5 formats.

6. **CLI, Web Console & CI/CD Integration ([src/autodit/cli.py](src/autodit/cli.py) & [src/autodit/ui/](src/autodit/ui/server.py))**
   - Click commands `autodit scan <SPEC>` and `autodit ui` (also `python -m autodit`) with `--target`, `--allow-remote`, `--allow-state-changing`, `--rate-burst`, `--format [markdown|json|sarif|html|pdf]`, `--output`, `--fail-on [none|low|medium|high|critical]`, role flags (`--token`, `--low-priv-token`, `--alt-user-token`, `--admin-token`, `--roles-file`), and `--include-timestamp`.
   - `autodit ui` launches a localhost-bound FastAPI console with `Host` allowlist, `Origin` CSRF guard, `2 MB` spec cap, security headers (`nosniff`, `DENY`, `CSP`, `no-store`), modal spec editor, target URL combobox, resizable panes, live endpoint selection, and deterministic 5-format downloads.
   - Exit codes: **`0`** (clean/below threshold), **`1`** (`--fail-on` met or pre-flight validation failure), **`2`** (`failed` or `incomplete` scan errors).

7. **Isolated Vulnerable & Hardened Test Bench ([vuln_api/](vuln_api/app.py))**
   - Excluded from built distribution wheels (`where = ["src"]` in [pyproject.toml](pyproject.toml)), bound strictly to `127.0.0.1:5050`.
   - Exposes `7` routes (`1` health, `3` vulnerable, `3` hardened `/api/v1/hardened/*`) so integration tests prove both **exact expected detections** (`6` findings read-only; `7` findings with `--allow-state-changing`) and **zero false positives** (`0` findings on hardened and health routes).

---

## 3. How AutoDIT Benefits Developers

1. **Zero Learning Curve & Immediate Local Feedback**: Developers do not need security expertise, Docker stacks, or YAML policy files. One command against `openapi.yaml` catches broken auth, leaked PII/hashes, permissive CORS, missing security headers, unconstrained parameters, and missing rate limits before code is even pushed.
2. **No Alert Fatigue**: Every finding includes the exact redacted HTTP request/response excerpt or OpenAPI parameter snippet that proved the flaw, plus specific remediation guidance.
3. **CI/CD & GitHub Code Scanning Ready**:
   - `--fail-on` turns security checks into deterministic PR gates (`exit 1`).
   - Explicit `exit 2` prevents connection failures or timeouts from silently passing as "0 vulnerabilities found."
   - `--format sarif` integrates directly with GitHub Security tab / SARIF uploaders.
   - Byte-identical outputs (without `--include-timestamp`) allow clean diffs and regression checks in CI.
4. **Safe Against Production Accidents**: Localhost/private defaults (`--allow-remote` required for external hosts), read-only defaults (`--allow-state-changing` required for `POST`/`PUT`/`PATCH`/`DELETE`), bounded rate bursts (`<= 50`), and automatic secret redaction protect both target systems and CI logs.
5. **Extensible Plugin Architecture**: Adding a new check requires one file under `src/autodit/scanner/checks/` decorated with `@CheckRegistry.register` and one export in `__init__.py`.

---

## 4. Comparison: AutoDIT (Measured) vs Existing DAST Scanners vs REST Fuzzers

> **Verification note**: All AutoDIT numbers below were measured directly in this environment against the 7-endpoint `vuln_api` target (see [BENCHMARKS_AND_COMPARISON.md](BENCHMARKS_AND_COMPARISON.md) for the full commercial tool comparison and memory/request breakdown). Third-party tools (OWASP ZAP, Burp Suite DAST, Nuclei, Schemathesis, EvoMaster, RESTler) were **not** executed locally; their columns describe documented architectural properties rather than local benchmark timings.

| Dimension | **AutoDIT (Measured)** | **Traditional DAST Scanners** *(e.g., OWASP ZAP, Burp Suite DAST, Nuclei)* | **OpenAPI REST Fuzzers** *(e.g., Schemathesis, EvoMaster, Microsoft RESTler)* |
|---|---|---|---|
| **Core Mechanism** | 6 deterministic rule plugins + OpenAPI 3.x mapping + multi-role replay | Spidering/crawling + active attack-payload signatures (XSS, SQLi, etc.) | Property-based / evolutionary / stateful fuzzing with randomized or grammar payloads |
| **Determinism & Reproducibility** | **100% deterministic**: identical findings & byte-identical MD/JSON/SARIF/HTML/PDF outputs | Architectural: varies with crawl order, timing, and dynamic heuristics | Architectural: varies across runs unless fixed RNG seeds & state resets are enforced |
| **Configuration Overhead** | **0 required config files** (`4` core runtime PyPI deps + optional `[ui]` FastAPI/Uvicorn) | Medium–High (contexts, auth scripts, spider/proxy/exclusion policies) | Low–Medium (OpenAPI spec + fuzzing budgets, auth hooks, stateful tuning) |
| **Measured Speed & Request Budget** | **1.26–1.71 s** CLI wall-clock (**120.9–358.2 ms** scan engine; **374.7 ms** UI `/api/scan`; **70–175** HTTP requests on 7 routes) | Architectural: broad active crawls typically run minutes to hours (staging/nightly) | Architectural: fuzzing campaigns typically send hundreds to 10,000+ generated requests |
| **Codebase Footprint** | **28 Python files / 3,971 LOC** (`src/autodit/`) + **4 UI assets / 4,076 lines** | Heavy desktop/JVM/Docker runtimes or large template ecosystems | Dedicated fuzzing engines + test-generation harnesses |
| **Broken Auth / BFLA / BOLA** | **Built-in (`AUTH-001`)**: replays unauth + `low`/`user`/`alt_user`/`admin` roles cleanly | Possible via manual auth scripts/extensions, rarely automatic out-of-the-box | Limited (primarily targets 500 crashes/schema violations unless custom stateful checks are written) |
| **Excessive Data Exposure & Schema Diffing** | **Built-in (`DATA-001`)**: diffs JSON against OpenAPI schemas + Luhn, regex, Shannon entropy | Weak (mainly generic regexes; rarely diffs response keys against OpenAPI `properties`) | Checks response schema conformance (`status` / types), rarely detects PII/secrets inside valid strings |
| **Input / Injection Fuzzing** | Static OpenAPI parameter validation (`INPUT-001`); **does not** send destructive/exploit payloads | **Strong**: sends active SQLi, XSS, SSRF, RCE, path-traversal exploit payloads | **Strong**: mutates inputs to trigger `500 Internal Server Error`, crashes, or state-machine bugs |
| **Safety & DoS Risk** | **Strict**: read-only default, localhost/SSRF guard, bounded burst `<= 50`, no crawling | Higher risk: aggressive active scans & high concurrency can mutate data or overload targets | Higher risk: `POST`/`DELETE` fuzzing mutates state and can fill DBs or crash services |
| **Secret Redaction in Reports** | **Built-in**: redacts Bearer/Basic/API keys, JWTs, bcrypt, SSNs, Luhn cards in reports & errors | Varies by tool; raw HTTP captures often retain auth headers or PII unless configured | Varies; crash reproducers often log raw headers/bodies unless scrubbed |
| **Primary Audience & Stage** | Developers & small teams at **commit / PR gate** | AppSec engineers on **staging / pre-release** | QA / security engineers hunting **edge-case crashes & 500s** |

### Honest Takeaway: Complementary, Not Mutually Exclusive
- **Where AutoDIT wins**: Sub-2-second CLI execution (`1.26–1.71 s` end-to-end on 7 routes), sub-400ms warm UI scan (`374.7 ms` HTTP round-trip), zero config, byte-identical MD/JSON/SARIF/HTML/PDF outputs, and zero-false-positive verification (`0` findings on hardened routes).
- **Where traditional DAST & REST fuzzers still complement AutoDIT**: AutoDIT intentionally does not send destructive SQLi/XSS payloads, crawl browser DOMs, or run randomized state-machine fuzzing. Mature pipelines can run **AutoDIT on every PR** and schedule **Schemathesis / OWASP ZAP** in dedicated staging environments.

### Paid-Tier Capabilities Delivered at Zero License Cost

Many free/community scanners restrict users to manual GUI runs, unauthenticated single-role probing, or noisy raw logs—gating CI/CD automation, authenticated BOLA/BFLA replay, OpenAPI schema drift detection, and SARIF export behind paid/enterprise plans. AutoDIT ships those core developer-workflow capabilities locally under `GPL-3.0-or-later`:

| Capability | Free / Community DAST & OSS Fuzzers *(Typical)* | Commercial / Paid API & Enterprise DAST Tiers *(Typical)* | **AutoDIT (Verified & Measured)** |
|---|---|---|---|
| **CI/CD Gate & Exit Codes** | Often manual CLI scripting or lacking partial-failure distinction | Built-in pipeline gating & pass/fail thresholds | **Built-in**: `--fail-on`, `.pre-commit-hooks.yaml`, `.github/workflows/ci.yml`, and distinct exit codes **`0`** (clean), **`1`** (threshold/input), **`2`** (scan fault) |
| **GitHub Code Scanning (`SARIF`)** | Often requires paid tier or custom converters | Native SARIF / SIEM / PR annotation export | **Built-in**: deterministic **`--format sarif`** (SARIF v2.1.0, `1.363 s` CLI runtime on `vuln_api`) |
| **Multi-Role Auth (BFLA / BOLA)** | Usually unauthenticated or requires brittle manual auth scripts | Automated multi-user / role-based access testing | **Built-in (`AUTH-001`)**: replays `anonymous`, `low`, `user`, `alt_user`, `high`, `admin` via CLI flags or `--roles-file` |
| **OpenAPI Schema-vs-Response Diffing** | Rarely compares actual JSON keys against OpenAPI `200`/`201` schemas | API posture & sensitive-data leak detection | **Built-in (`DATA-001`)**: diffs JSON against `allOf`/`oneOf`/`anyOf` schemas + Luhn cards, SSN, bcrypt, API keys, mixed/hex Shannon entropy |
| **Determinism & Alert Noise** | Stochastic crawl/fuzz ordering; high triage overhead | Policy tuning & deduplication dashboards | **100% deterministic**: byte-identical Markdown/JSON/SARIF/HTML/PDF outputs; **`0` findings** on `/api/v1/hardened/*` |
| **Secret & PII Redaction** | Raw HTTP dumps often retain tokens/PII | Enterprise log scrubbing & compliance masking | **Built-in**: `sanitize_headers()` + `redact_secrets()` mask Bearer/Basic/Token/ApiKey, JWTs, bcrypt, SSNs, Luhn cards, and secret JSON keys |
| **Cost & Infrastructure Footprint** | Free, but heavy JVM/Docker runtimes or slow crawls | Paid per-seat / per-endpoint SaaS or enterprise license | **`0` license cost**, **`4` core PyPI deps**, **`3,971` Python LOC**, **`1.26–1.71 s`** CLI runtime (`120.9–358.2 ms` engine) |

> **Summary**: *AutoDIT provides small dev teams with automated, multi-role, schema-aware, SARIF/HTML/PDF-ready CI security gating and a local security console in a lightweight Python engine that runs deterministically in ~1 second with zero configuration.*

**Honest scope boundaries**: Paid commercial tools were not installed or benchmarked locally in this workspace (commercial comparisons reflect documented capability categories rather than measured runtime numbers). By design ([AGENTS.md](AGENTS.md)), AutoDIT focuses on 6 deterministic shift-left checks (`AUTH-001`, `CORS-001`, `DATA-001`, `HEADERS-001`, `INPUT-001`, `RATE-001`) plus GraphQL SDL scaffolding, intentionally omitting a SaaS web dashboard, continuous eBPF traffic monitoring, and destructive active exploit fuzzing.

---

## 5. Measured Performance & Quality Numbers (Fact-Checked)

All metrics below were directly observed in this session on `D:\AutoDIT` (Windows, Python `3.11.9` in `.venv`):

### A. Live `autodit` CLI, UI & Engine Benchmarks (`vuln_api/openapi.yaml` — 7 endpoints)

| Benchmark Scenario | CLI / HTTP Wall-Clock | Scan Engine Time | Checks Run | Findings (`CRIT/HIGH/MED/LOW`) | Output Size |
|---|---|---|---|---|---|
| **Read-Only Default** (`--rate-burst 50`, Markdown) | `1.690 s` | `181.68 ms` | `22 / 22` | `6` (`0 / 3 / 3 / 0`) | `3,341 B` |
| **Full Scan** (`--allow-state-changing`, burst `50`, JSON) | `1.258 s` | `358.20 ms` | `30 / 30` | `7` (`0 / 3 / 3 / 1`) | `5,408 B` |
| **Full Scan** (`--allow-state-changing`, burst `50`, SARIF v2.1.0) | `1.363 s` | `358.20 ms` | `30 / 30` | `7` (`4` rules, `7` results) | `11,645 B` |
| **Full Scan** (`--allow-state-changing`, burst `50`, HTML) | `1.706 s` | `358.20 ms` | `30 / 30` | `7` (`0 / 3 / 3 / 1`) | `14,361 B` |
| **Full Scan** (`--allow-state-changing`, `--rate-burst 15`, JSON) | `1.390 s` | `120.86 ms` | `30 / 30` | `7` (`0 / 3 / 3 / 1`) | `5,408 B` |
| **UI `/api/scan`** (`--allow-state-changing`, burst `50`) | `374.73 ms` *(warm round-trip)* | `340.68 ms` *(total `361.16 ms`)* | `30 / 30` | `7` (`0 / 3 / 3 / 1`) | JSON payload |

- **OpenAPI parsing**: `60.21 ms` via `parse_openapi_spec` (`20.42 ms` inside warm UI `parse_spec_content`) for `7` endpoints.
- **Report rendering (7 findings)**: Markdown `0.03 ms` (`3,749 B`), HTML `0.09 ms` (`14,360 B`), JSON `0.13 ms` (`5,407 B`), SARIF `0.41 ms` (`11,644 B`), PDF 1.4 `0.55 ms` (`12,690 B`).
- **Scaling note (honest limit)**: Because `RATE-001` runs synchronously up to `rate_limit_burst` requests per unthrottled endpoint (`50` max), lowering `--rate-burst` (e.g. `15`) cuts scan engine time by **66%** (`358.20 ms` -> `120.86 ms`) with identical findings on `vuln_api`.

### B. Automated Verification & Codebase Footprint
- **Full Suite (`pytest -q`, unit + live `uvicorn` / socket / UI suites)**: **128 passed in `33.65 s`**
- **Type Safety (`mypy src`)**: **0 errors across 28 source files**
- **Lint & Format (`ruff check .` & `ruff format --check .`)**: **All checks passed**; **65 files already formatted**
- **Repository Size**:
  - `src/autodit/`: `28` `.py` files (`3,971` lines) + `4` UI static assets (`4,076` lines)
  - `tests/`: `20` `.py` files (`3,366` lines)
  - `vuln_api/`: `3` `.py` files (`171` lines)

---

## 6. Technical Design FAQ

- **Why not use an LLM for vulnerability detection?**  
  LLMs are non-deterministic, slow, costly, and hallucinate findings. Pre-commit and CI gates require repeatable, exact, zero-cost checks backed by concrete HTTP/spec proof.
- **How do you prevent false positives on credit cards or emails?**  
  Candidate card digits must pass ISO/IEC 7812 prefix checks (`3`, `4`, `5`, `6`), length bounds (`13–19`), non-repeating digits, and Luhn checksum (`is_valid_luhn()`) so Unix timestamps are ignored. Emails declared in the OpenAPI `200`/`201` schema (`properties`) are permitted; undeclared or schema-less email leaks are flagged.
- **How do you prevent AutoDIT from being misused as a DoS or attack tool?**  
  Remote hosts are blocked without `--allow-remote`, link-local metadata IPs (`169.254.169.254`) are blocked, state-changing methods (`POST`/`PUT`/`PATCH`/`DELETE`) are skipped without `--allow-state-changing`, rate probing is hard-capped at `50` requests, and no destructive payloads are ever sent.
- **Why does the Compound Threat Prioritization Matrix matter?**  
  A missing rate limit on a public endpoint is `LOW`, whereas missing authentication + sensitive data exposure + missing rate limiting on the same endpoint is an unthrottled public data breach (`CRITICAL`). Grouping per endpoint surfaces real business risk immediately.

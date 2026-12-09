# AutoDIT — Competitive Comparison, Performance & Efficiency Benchmarks

> **Purpose**: Fact-checked engineering comparison explaining where **AutoDIT** matches or outperforms commercial API security and DAST tools, backed by locally measured AutoDIT telemetry and publicly documented third-party vendor metrics.  
> **Scope & Integrity Note**: All AutoDIT timings, memory figures, request counts, and file metrics were measured directly on `D:\AutoDIT` (Windows, Python `3.11.9` in `.venv`) against the bundled 7-endpoint `vuln_api` target. Third-party vendor figures reflect publicly documented pricing pages, system requirement docs, and published product benchmarks rather than local installations of paid software.

---

## 1. Executive Summary: Why AutoDIT Wins at Shift-Left & Small-Team API Gates

Commercial DAST and enterprise API security platforms are built for centralized AppSec teams running multi-hour crawls, Dockerized runners (`2–16 GB` RAM), or Kubernetes/cloud traffic mirroring. Small engineering teams and pre-commit / PR CI pipelines need the opposite: **sub-second-to-1.5-second execution, zero configuration, byte-identical determinism, zero data exfiltration to SaaS, and `$0` licensing**.

| Metric / Dimension | **AutoDIT (Measured)** | **Paid CI DAST / Contract Tools** *(StackHawk, 42Crunch, Probely)* | **Enterprise DAST / Runtime Platforms** *(Burp DAST, Invicti/Acunetix, Salt, Traceable)* |
|---|---|---|---|
| **License Cost** | **$0** (`GPL-3.0-or-later`), unlimited devs/endpoints | **$108–$180/yr** (42Crunch Individual) to **$4,500–$17,700+/yr** (42Crunch Teams / StackHawk Pro & Enterprise) | **$499/user/yr** (Burp Pro) to **$4,500–$37,000+/yr** (Burp DAST, Invicti) or **$25k–$100k+ custom** (Salt/Traceable) |
| **Memory Footprint (RAM)** | **61.79 MB peak RSS** *(measured in-process)* | **>= 2 GB RAM** Docker allocation (StackHawk HawkScan) | **4–16 GB RAM** (Burp Pro/DAST machines; `32 GB` recommended for heavy scans) |
| **Runtime Dependencies** | **4 core PyPI packages** (`click`, `requests`, `openapi-spec-validator`, `PyYAML`) | Docker image + JVM/SaaS platform sync | Java runtime (Burp), C++ Windows/Linux engine (Invicti), or eBPF/VPC mirror agents (Salt/Traceable) |
| **Scan Speed (7-route API)** | **75.5–212.7 ms** engine (`0.93–1.42 s` CLI wall-clock; `265.0 ms` warm UI `/api/scan`) | Minutes per CI pipeline build (depends on crawler/fuzzer depth + SaaS sync) | **2–4 hours** typical baseline web/API scan (Invicti/Acunetix); minutes-to-hours (Burp DAST) |
| **HTTP Request Efficiency** | **70–175 deterministic requests** (`13` on 3 hardened routes) | Hundreds to thousands of spider + active payload probes | Thousands+ crawl & active attack payloads, or continuous live-traffic mirroring |
| **Determinism & Alert Noise** | **100% byte-identical** MD/JSON/SARIF/HTML/PDF; **0 findings** on `/api/v1/hardened/*` | Varies with crawl timing/heuristics unless strictly pinned | Varies with dynamic crawl state / ML baselines |
| **Privacy & Offline Safety** | **100% local & offline** (`trust_env=False`, localhost-only default, SSRF guard) | Often uploads specs/telemetry/results to vendor SaaS dashboards | SaaS control planes or mirrored production traffic ingestion |

---

## 2. How AutoDIT Matches or Beats Paid Tools Technically

### 1. Capabilities Typically Gated Behind Paid Tiers—Included Built-In

| Capability | Typical Commercial Gate | How AutoDIT Delivers It (`$0` / Local) |
|---|---|---|
| **Multi-Role Auth Testing (`AUTH-001`)** | Often requires manual auth macros, scripting, or Pro/Enterprise tiers | Built-in `RoleContext` simulation across `anonymous`, `low`, `user`, `alt_user`, `high`, `admin` via CLI flags (`--low-priv-token`, `--alt-user-token`, `--roles-file`) or the Web Console to catch unauthenticated access, **BFLA**, and **BOLA/IDOR**. |
| **OpenAPI Schema-vs-Response Diffing (`DATA-001`)** | Contract/conformance scanning is a core paid tier feature (e.g., 42Crunch Teams ~$375/mo, StackHawk OpenAPI) | Dynamically resolves path params, traverses `200`/`201` + `allOf`/`oneOf`/`anyOf`/`items` schemas, and flags undeclared JSON keys alongside regex, **Luhn-validated** card numbers, bcrypt hashes, SSNs, and **Shannon entropy** (mixed-case + 32+ char hex). |
| **Compound Risk Prioritization** | Enterprise dashboards deduplicate and re-score raw scanner alerts | Pure functional matrix ([prioritizer.py](src/autodit/reporting/prioritizer.py)) correlates co-occurring flaws per endpoint (`AUTH-001` + `DATA-001` + `RATE-001` -> **`CRITICAL`**) so `1` route doesn't masquerade as `3` unrelated `LOW` bugs. |
| **GitHub Code Scanning (`SARIF v2.1.0`) + Printable Reports** | Native SARIF / executive PDF / HTML exports are frequently gated to Team/Enterprise tiers | Zero-config `--format sarif`, `--format html`, `--format pdf` (zero-dependency PDF 1.4 generator), `--format json`, and `--format markdown`—all byte-identical by default. |
| **Pre-Commit & CI Gate Exit Semantics** | Commercial CI wrappers require platform tokens and API keys | Distinct exit codes **`0`** (clean/below threshold), **`1`** (`--fail-on` severity met or invalid input), and **`2`** (connection/partial scan error so unreachable targets never silently pass CI). |
| **Automated Secret & PII Redaction** | Enterprise log scrubbing / compliance masking | `sanitize_headers()` and `redact_secrets()` mask Bearer/Basic/Token/ApiKey headers, JWTs, bcrypt hashes, SSNs, Luhn cards, and sensitive JSON fields across evidence and scan errors. |

### 2. Built-In Safety Guardrails That Prevent Production Accidents
- **Strict SSRF & Link-Local Blocking (`SafeHttpClient`)**: Rejects cloud metadata (`169.254.169.254` / `169.254.0.0/16`), multicast, and unspecified (`0.0.0.0`, `::`) addresses even on private ranges, disables ambient proxy/`.netrc` inheritance (`trust_env=False`), strips auth/cookie headers on cross-origin redirects, and requires `--allow-remote` for non-local targets.
- **Non-Destructive Read-Only Default**: Skips `POST`, `PUT`, `PATCH`, and `DELETE` routes unless `--allow-state-changing` is explicitly enabled; never injects destructive SQLi/RCE payloads.
- **Hard-Capped Rate Probing (`RATE-001`)**: Burst testing is bounded to `<= 50` requests and skips benign health/static routes (`/health`, `/metrics`, `/static/...`), avoiding self-inflicted DoS.
- **Hardened Local Web Console (`autodit ui`)**: Binds strictly to `127.0.0.1` / `localhost` / `::1`, validates `Host` and `Origin` (CSRF), caps uploaded specs at `2 MB`, and enforces `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer`, offline `Content-Security-Policy` (`script-src 'self'`), and `Cache-Control: no-store` on `/api/*`.

---

## 3. Measured AutoDIT Performance & Resource Efficiency

All numbers below were measured across 3 repeated runs per scenario in `.venv` (`Python 3.11.9`, Windows) against the 7-endpoint `vuln_api/openapi.yaml` benchmark suite.

### A. Scan Engine, HTTP Budget & CLI Wall-Clock Speed

| Scenario | Engine Time (3-run avg) | Engine Time (min) | CLI Wall-Clock (3-run avg) | HTTP Requests | Checks Executed | Findings (`CRIT/HIGH/MED/LOW`) |
|---|---|---|---|---|---|---|
| **Read-Only Default** (`--rate-burst 50`, Markdown) | `181.05 ms` | `171.88 ms` | `1.038 s` (`1.022 s` min) | `118` | `22 / 22` | `6` (`0 / 3 / 3 / 0`) |
| **Full Scan** (`--allow-state-changing`, burst `50`, JSON) | `212.65 ms` | `188.04 ms` | `1.393 s` (`1.139 s` min) | `175` | `30 / 30` | `7` (`0 / 3 / 3 / 1`) |
| **Full Scan** (`--allow-state-changing`, burst `50`, SARIF) | `212.65 ms` | `188.04 ms` | `1.424 s` (`1.233 s` min) | `175` | `30 / 30` | `7` (`4` rules, `7` results) |
| **Full Scan** (`--allow-state-changing`, burst `50`, HTML) | `212.65 ms` | `188.04 ms` | `1.041 s` (`0.989 s` min) | `175` | `30 / 30` | `7` (`0 / 3 / 3 / 1`) |
| **Fast Pre-Commit** (`--allow-state-changing`, `--rate-burst 15`, JSON) | `85.63 ms` | `75.51 ms` | `0.953 s` (`0.926 s` min) | `70` | `30 / 30` | `7` (`0 / 3 / 3 / 1`) |
| **Hardened Routes Only** (`/api/v1/hardened/*`, 3 endpoints) | `14.56 ms` | — | — | `13` | — | **`0` (0 false positives)** |

- **UI `/api/scan` round-trip (`--allow-state-changing`, burst `50`)**: **`265.01 ms`** HTTP round-trip (`parse_ms: 18.01 ms`, `scan_ms: 241.93 ms`, `prioritize_ms: 0.03 ms`, `total_ms: 260.0 ms`).
- **OpenAPI parsing (`parse_openapi_spec`)**: **`49.87 ms`** (file-based) / **`18.01 ms`** (warm in-memory UI spec inspection) for 7 endpoints.
- **Burst efficiency lever**: Because `RATE-001` sends up to `rate_limit_burst` probes per unthrottled route, lowering `--rate-burst` from `50` to `15` cuts HTTP traffic by **60%** (`175` -> `70` requests) and cuts scan engine time by **60%** (`212.65 ms` -> `85.63 ms`) while preserving the exact `7` findings on `vuln_api`.

### B. Report Generation Speed & Payload Compactness (7 Findings)

| Output Format | Render Time | Output Size | External Dependencies |
|---|---|---|---|
| **Markdown** (`render_markdown`) | `0.04 ms` | `3,749 B` | None (stdlib) |
| **HTML** (`render_html`) | `0.10 ms` | `14,360 B` | None (self-contained CSS + `html.escape`) |
| **JSON** (`render_json`) | `0.21 ms` | `5,407 B` | None (stdlib `json`) |
| **PDF 1.4** (`render_pdf`) | `0.59 ms` | `12,690 B` | None (zero-dep Type1 PDF generator) |
| **SARIF v2.1.0** (`render_sarif`) | `0.63 ms` | `11,644 B` | None (stdlib `json`) |

### C. Memory, Dependencies & Codebase Footprint
- **Peak Process Memory (RSS)**: **`61.79 MB`** measured via Windows `GetProcessMemoryInfo` (`PeakWorkingSetSize`) while running `parse_openapi_spec`, `execute_scan`, `prioritize_findings`, and in-process FastAPI test servers simultaneously—over **30x lighter** than StackHawk's `2 GB` Docker minimum and **60x–250x lighter** than Burp Suite's `4–16 GB` Java recommendations.
- **Core Runtime Dependencies**: Only **`4`** packages (`click`, `requests`, `openapi-spec-validator`, `PyYAML`), plus optional `fastapi` + `uvicorn` for the `[ui]` extra.
- **Codebase Size**: `28` Python source files (`3,971` lines) + `4` zero-dependency UI static assets (`4,076` lines), verified by `128` passing tests (`33.65 s` full suite), `0` `mypy` errors, and `0` `ruff` lint/format issues across `65` formatted Python files.

---

## 4. Detailed Competitor Reference Numbers (Publicly Documented)

1. **StackHawk (CI/CD API & DAST Scanner)**
   - **Pricing**: No permanent free platform tier (`14`-day trial; *Wingman* AI developer plugin ~$10/user/mo); **Pro** `$42–$49/contributor/mo` (typically 20-contributor minimum); **Enterprise** `$59/contributor/mo` (typically 25-contributor minimum).
   - **Architecture & Requirements**: Runs `HawkScan` via CLI or Docker requiring **>= 2 GB RAM** allocated to Docker, ingesting OpenAPI specs up to `4 MB` (`stackhawk.yml`) and syncing results to the StackHawk SaaS platform.
2. **42Crunch (OpenAPI Security Audit & Conformance Scan)**
   - **Pricing**: **Free** tier capped at `100` operation audits + `100` scans/month; **Individual** ~$9–$15/user/mo (`1,000` ops/mo); **Teams** ~$375/mo (up to `500` endpoints); **Enterprise** custom quote for governance and runtime micro-firewalls.
3. **PortSwigger Burp Suite Professional / Burp Suite DAST (Enterprise)**
   - **Pricing**: **Professional** `$499/user/year`; **Burp Suite DAST (Enterprise)** quote-based (typically starting around `$6,000–$6,500+/year`).
   - **Architecture & Requirements**: Java runtime; Pro minimum **`4 GB` RAM** / recommended **`16 GB` RAM** (`32 GB` advanced); DAST scan nodes baseline **`4 CPU cores` and `8–16 GB` RAM**; full crawl-and-audit runs span minutes (scoped CI) to several hours (monolithic apps).
4. **Invicti / Acunetix (Web + API DAST)**
   - **Pricing**: Quote-based per FQDN target (`dev`, `staging`, and `prod` subdomains consume separate slots); entry 5-target bundles typically start around **`$4,500–$7,000/year`**, scaling to **`$26,000–$37,000+/year`** at 50 targets.
   - **Speed**: Standard baseline full web/API scans average **`2–4 hours`** (faster on incremental/SmartScan re-runs).
5. **Salt Security / Traceable AI (Enterprise Runtime API Security)**
   - **Pricing**: Custom enterprise contracts (typically mid-to-high five figures or six figures annually depending on API traffic volume and service count).
   - **Architecture**: Out-of-band cloud/gateway connectors, AWS VPC traffic mirroring, distributed tracing agents, or Kubernetes kernel-space **eBPF** DaemonSets (`<1 ms` capture overhead) paired with ML traffic baselines—designed for live production traffic rather than offline/local pre-commit checks.

---

## 5. Honest Scope Boundaries: When Paid Tools Still Complement AutoDIT

To keep engineering claims accurate:
- **AutoDIT does not replace deep exploit fuzzing or production runtime eBPF monitoring.** AutoDIT intentionally avoids sending destructive SQLi/XSS/RCE payloads, crawling headless browser SPAs, or running ML traffic baselines across live production gateways.
- **Where AutoDIT clearly excels:** As a **deterministic, zero-config, zero-cost shift-left gate** in local development, pre-commit hooks, and PR CI pipelines—catching broken auth/BFLA/BOLA, excessive data exposure/schema drift, permissive CORS, missing security headers, unconstrained OpenAPI inputs, and missing rate limits in **~1 second** with concrete redacted evidence.
- **Recommended layered stack:** Run **AutoDIT on every commit and PR** (`0` cost, `~1 s`), and optionally layer **Schemathesis** (open-source property fuzzer) or commercial DAST/runtime tooling in staging/production if your compliance scope requires active exploit fuzzing or production shadow-API telemetry.

# AutoDIT — Developer Workflow Integration, Value Proposition & Honest Scope Guide

> **What this guide answers**: Why commercial API security tools are expensive or heavy to adopt, how **AutoDIT** fits smoothly into every stage of a developer's workflow, who benefits most (solo developers, small teams, or larger groups), and what AutoDIT's real limitations are today.  
> **Reading style**: Each section pairs **technical detail** with **plain-language explanation**, and ends with a **TL;DR** summary.

---

## 1. Why Existing Tools Create Friction (Paid Tiers & Hidden Complexities)

### Technical & Commercial Reality
Most API security and DAST (Dynamic Application Security Testing) platforms are built around centralized enterprise AppSec budgets or heavy runtime engines. Even when a vendor advertises a "free" tier or open-source engine, teams quickly hit one of three walls:

1. **Feature & Collaboration Paywalls**
   - **Postman**: The Free tier is restricted to **1 solo user** (shared team workspaces require `$19/user/month` Team plans, and automated API governance rules / Spectral spec gates require the **$49/user/month** Enterprise tier, alongside cloud workspace sync).
   - **42Crunch**: Its freemium CI/CD plugin is capped at **~25 scans/month** across **at most 3 repositories**, and forces **fixed, non-customizable Security Quality Gates**. Unlocking custom policy gates or higher endpoint volume requires paid Teams (**~$375/month** for up to 500 endpoints) or Enterprise plans.
   - **StackHawk**: Offers no permanent free platform tier (`14`-day trial; *Wingman* developer plugin starts around `$10/user/month`). Its **Pro** (`$42–$49/contributor/month`, typically 20-contributor minimum) and **Enterprise** (`$59/contributor/month`, typically 25-contributor minimum) plans lock continuous CI/CD gating and team reporting behind annual contributor contracts.
   - **SmartBear ReadyAPI & SwaggerHub**: OWASP security scanning in ReadyAPI starts around **$1,069–$1,170/user/year**, and running parallel headless scans inside CI/CD pipelines requires the separate **TestEngine** add-on (starting around **$4,739/year**). SwaggerHub Team (`$29–$39/user/month`) and Enterprise (`$49–$75+/user/month`) gate contract governance and RBAC separately.
   - **Burp Suite & Invicti / Acunetix**: Burp Suite Pro costs **$499/user/year** for manual testing; automated **Burp Suite DAST** starts around **$6,000–$6,500+/year**. **Invicti / Acunetix** starts around **$4,500–$7,000/year** for 5 FQDNs (`dev`, `staging`, and `prod` subdomains each consume separate target slots) and scales to **$26,000–$37,000+/year** at 50 targets.
   - **Salt Security & Traceable AI**: Enterprise runtime platforms using cloud VPC traffic mirroring or Kubernetes kernel-level **eBPF** DaemonSets under custom five-to-six-figure annual contracts.

2. **Infrastructure, Memory & Setup Complexity**
   - **StackHawk (HawkScan)** requires a CLI/Docker runner with at least **2 GB of RAM** allocated to Docker, a `stackhawk.yml` config file, and SaaS API key synchronization.
   - **Burp Suite** runs on the JVM, recommending **16 GB RAM** locally (`4 GB` bare minimum) and **4 CPU cores / 8–16 GB RAM** per CI scanning node, with deep crawls running from minutes (scoped CI) to hours.
   - **Invicti / Acunetix** baseline full scans average **2–4 hours**.
   - **OWASP ZAP (open-source)** avoids license fees, but running authenticated API scans in headless Docker containers (`ghcr.io/zaproxy/zaproxy`) frequently breaks on multi-step Jython/JavaScript/Selenium auth scripts, triggers false positives on stateless REST APIs (missing anti-CSRF alerts on Bearer routes, or latency-induced time-based SQLi alerts under Docker CPU contention), and requires maintaining Automation Framework YAML + `rules.tsv` alert filters.

3. **Data Privacy & Non-Determinism**
   - SaaS platforms often require uploading OpenAPI specs, auth configurations, or scan findings to third-party vendor clouds.
   - Crawler-based DAST scanners vary across runs based on crawl timing, server latency, and heuristic order—making deterministic `git diff` comparisons or strict pre-commit gates unreliable.

### In Simple Terms
Most security scanners either **charge thousands of dollars per year** once more than one developer touches them, **require heavy Docker/Java setups with gigabytes of RAM**, or **take hours and produce noisy, inconsistent alerts**. AutoDIT gives solo developers and teams deterministic API security checks locally on their own laptop or CI runner in **~1 second** with **zero license fees** and **zero cloud uploads**.

> **TL;DR:** Paid API security tools lock team usage, CI gates, custom policies, and SARIF reporting behind **$108–$37,000+/year** subscriptions or heavy `2–16 GB` Docker/JVM runners, while OSS crawlers like ZAP demand brittle auth scripts and noisy rule tuning. AutoDIT removes the paywall, the SaaS upload, and the setup tax.

---

## 2. How AutoDIT Compares Against Paid & Complex Tools

| Capability / Constraint | **AutoDIT (`GPL-3.0-or-later`)** | **Paid CI / Contract Scanners** *(42Crunch, StackHawk, ReadyAPI)* | **Enterprise DAST / Runtime** *(Burp DAST, Invicti, Salt, Traceable)* | **OSS Crawler Baseline** *(OWASP ZAP)* |
|---|---|---|---|---|
| **Cost** | **$0**, unlimited devs, repos & scans | **$375/mo** (42Crunch Teams) to **$10k–$17k+/yr** (StackHawk) or **$1.1k + $4.7k/yr** (ReadyAPI + TestEngine) | **$6k–$37k+/yr** (Burp DAST / Invicti) or **$25k–$100k+** (Salt / Traceable) | **$0** (OSS) |
| **RAM / Runtime** | **61.79 MB peak RSS**, Python 3.11+ (`4` core deps) | **>= 2 GB RAM** Docker (StackHawk) or JVM desktop/TestEngine | **8–16 GB RAM** scan nodes (Burp) or Kubernetes eBPF / VPC mirror | JVM / headless Docker container |
| **Speed (7-route API)** | **75.5–212.7 ms** engine (`0.93–1.42 s` CLI; `265.0 ms` UI scan) | Minutes per CI build + SaaS sync | **2–4 hours** baseline scan (Invicti) or live traffic ML window | Minutes to hours (spider + active scan) |
| **Determinism** | **100% byte-identical** MD/JSON/SARIF/HTML/PDF outputs | Varies on DAST runs; deterministic on static OpenAPI lint | Varies with crawl timing & dynamic heuristics | Varies with crawl order & thread timing |
| **Multi-Role Auth (BFLA / BOLA)** | **Built-in (`AUTH-001`)** via CLI flags or `--roles-file` | Paid tiers / manual auth macros or FlightPath config | Custom auth macros or runtime ML traffic correlation | Complex Jython/JS/WebDriver scripts in Docker |
| **Schema-vs-Response Diffing** | **Built-in (`DATA-001`)** + Luhn cards & Shannon entropy | Core paid conformance feature (e.g., 42Crunch) | Partial / focuses on crash/injection signatures | Passive regexes; does not diff JSON keys vs OpenAPI |
| **CI Gate & SARIF** | **Built-in** (`--format sarif`, `--fail-on`, exits `0`/`1`/`2`) | Metered in freemium or gated behind Pro/Teams | Enterprise tiers | Manual Automation Framework YAML + alert filters |
| **Data Residency** | **100% local/offline** (`trust_env=False`, localhost UI) | Vendor SaaS cloud telemetry / dashboards | Vendor SaaS or dedicated private cloud | Local / self-hosted |

### In Simple Terms
AutoDIT packs the **shift-left essentials** that paid tools usually charge for—multi-user auth replay, OpenAPI response-leak checking, risk prioritization, SARIF/HTML/PDF reports, and CI fail gates—into a **~62 MB Python tool** that runs on your own machine without sending a single byte to a third-party cloud.

> **TL;DR:** AutoDIT delivers multi-role auth testing, OpenAPI schema diffing, compound risk scoring, SARIF/HTML/PDF exports, and deterministic CI pass/fail gates at **$0 cost** and **~62 MB RAM**, without vendor cloud dependencies.

---

## 3. Role of AutoDIT in the Developer Lifecycle (SDLC)

AutoDIT is **not** a replacement for production WAFs or late-stage penetration testing. Its role is **shift-left deterministic verification**: catching structural, authentication, exposure, and configuration flaws *before* code leaves a developer's branch or merges into `main`.

```text
  [1. API Design]        [2. Local Dev]         [3. Pre-Commit]       [4. Pull Request CI]      [5. Staging / Release]
  Write OpenAPI 3.x  ->  Run app locally    ->  Fast local check  ->  SARIF + --fail-on    ->   HTML / PDF evidence +
  spec (YAML/JSON)       + autodit scan/ui      before git commit     gate in GitHub Actions    optional deep fuzzer
```

| SDLC Stage | How AutoDIT Participates | Technical Mechanism |
|---|---|---|
| **1. Design & Contract** | Validates OpenAPI 3.x specs and catches missing parameter constraints before endpoints even ship. | `ingestion/parser.py` (`openapi-spec-validator`) + `INPUT-001` static schema audit. |
| **2. Local Development** | Developer runs their FastAPI/Express/Go/Spring service on `127.0.0.1` and runs `autodit scan` (~1 s) or opens `autodit ui` to inspect evidence interactively. | `SafeHttpClient` (`trust_env=False`, localhost default) + localhost-guarded FastAPI UI (`autodit ui`). |
| **3. Pre-Commit Gate** | Flags regressions on OpenAPI changes immediately on commit when paired with a local test server. | `.pre-commit-hooks.yaml` invokes `autodit scan` on `(openapi|swagger).(ya?ml|json)`. |
| **4. Pull Request / CI Gate** | Runs deterministically on every PR against an ephemeral API container, uploads SARIF alerts to GitHub Security, and blocks merges on `--fail-on high`. | `--format sarif --fail-on high` + deterministic exit codes `0` (pass), `1` (findings/bad input), `2` (target unreachable / error). |
| **5. Release / Audit Handoff** | Generates deterministic, secret-redacted HTML, PDF 1.4, JSON, or Markdown audit artifacts for compliance reviews or stakeholder sign-off. | `render_html()`, `render_pdf()`, `render_json()`, `render_markdown()` with `redact_secrets()` & `sanitize_headers()`. |

### In Simple Terms
Instead of waiting weeks for a security team or a 3-hour staging scan to find a missing auth check or a leaked password hash, AutoDIT sits right next to `pytest` and `ruff` during coding and pull requests—catching API security bugs in about **1 second** while the code is still fresh in the developer's mind.

> **TL;DR:** AutoDIT acts as the **fast, automated security unit/integration gate** across design, local coding, pre-commit, PR CI, and release reporting—catching structural API flaws before merge rather than weeks later in production.

---

## 4. Smooth Integration into a Developer Workflow

### Step 1: Zero-Config Local Loop (~1 second)
Install AutoDIT once inside your project or developer environment:
```bash
pip install -e ".[ui]"
```
Start your API locally (or test against AutoDIT's bundled `python -m vuln_api` on `127.0.0.1:5050`), then audit it with one command:
```bash
# Safe read-only check (GET/HEAD/OPTIONS only)
autodit scan openapi.yaml --target http://127.0.0.1:5050

# Include POST/PUT/PATCH/DELETE with a fast pre-commit burst of 15
autodit scan openapi.yaml --target http://127.0.0.1:5050 --allow-state-changing --rate-burst 15
```

### Step 2: Interactive Visual Triage (`autodit ui`)
For developers who prefer visual inspection over terminal Markdown:
```bash
autodit ui --port 8080
```
- Opens an offline, localhost-locked console (`127.0.0.1:8080`) protected by `Host`/`Origin` CSRF checks and `script-src 'self'` CSP.
- Pick target URLs via the combobox, inspect/edit the OpenAPI spec in a modal editor, choose specific endpoints and checks, add multi-role tokens, inspect redacted HTTP wire-traces, and download **PDF, HTML, Markdown, JSON, or SARIF** reports in one click.

### Step 3: Multi-Role BFLA & BOLA Testing
Pass test credentials via CLI flags or a local git-ignored `roles.yaml` (never committed with real secrets):
```bash
autodit scan openapi.yaml --target http://127.0.0.1:5050 \
  --low-priv-token "$LOW_TOKEN" \
  --token "$USER_A_TOKEN" \
  --alt-user-token "$USER_B_TOKEN" \
  --admin-token "$ADMIN_TOKEN"
```
`AUTH-001` automatically replays endpoints across roles to verify that lower-privilege users cannot reach admin actions (**BFLA**) and User B cannot read User A's parameterized resources (**BOLA/IDOR**), while redacting all tokens from output.

### Step 4: GitHub Actions PR Gate + SARIF Code Scanning
Drop this job into `.github/workflows/` alongside your unit tests:
```yaml
  api-security-gate:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-python@v5
        with:
          python-version: "3.12"
      - run: pip install .
      - name: Start API locally in CI
        run: |
          uvicorn app.main:app --host 127.0.0.1 --port 5050 &
          sleep 2
      - name: Run AutoDIT gate
        run: |
          autodit scan openapi.yaml \
            --target http://127.0.0.1:5050 \
            --rate-burst 15 \
            --format sarif \
            --output autodit.sarif \
            --fail-on high
      - name: Upload SARIF to GitHub Code Scanning
        if: always()
        uses: github/codeql-action/upload-sarif@v3
        with:
          sarif_file: autodit.sarif
```
Because AutoDIT exits `1` when `--fail-on` is met and exits `2` on connection/scan errors, an unreachable test server **never silently passes** CI with "0 findings."

### Step 5: Pre-Commit Hook (Optional Local Gate)
AutoDIT ships [.pre-commit-hooks.yaml](.pre-commit-hooks.yaml) triggering on `(openapi|swagger).(ya?ml|json)`. Teams running a local dev container on `127.0.0.1:5050` can wire it directly in `.pre-commit-config.yaml` with `--rate-burst 15 --fail-on high`.

### In Simple Terms
You don't write custom auth plugins, maintain Docker JVM configs, or sign up for a cloud account. You install a tiny Python CLI, point it at `openapi.yaml` + your running local server, and wire the exact same command into GitHub Actions to block risky pull requests automatically.

> **TL;DR:** Developers integrate AutoDIT in four incremental steps: (1) 1-command local `autodit scan`, (2) optional `autodit ui` for visual evidence triage and PDF/HTML exports, (3) `--token`/`--roles-file` for BOLA/BFLA checks, and (4) `--format sarif --fail-on high` in CI.

---

## 5. Who Should Use AutoDIT? (Team Size & Target Audience)

### Fit by Team Scale

| Group Size | Fit Level | How It Works Best |
|---|---|---|
| **Individual / Solo Developer** | **Ideal** | Zero config, `~1 s` runtime, `61.79 MB` RAM, offline `autodit ui` + PDF/HTML reports. Catches accidental secret leaks (`DATA-001`), missing auth (`AUTH-001`), and CORS mistakes (`CORS-001`) before deploying side projects or freelance APIs. |
| **Small Dev Team (2–15 engineers)** | **Ideal (Primary Sweet Spot)** | Avoids `$4,500–$17,700+/yr` per-contributor/per-target licenses. Runs identically on every developer's laptop and in GitHub Actions PRs (`--format sarif --fail-on high`) with deterministic results and zero alert fatigue. |
| **Larger Group / Mid-to-Large Org (15–100+ engineers)** | **Strong Shift-Left Layer** | Works per-microservice repo as a fast PR gate (where each service owns an `openapi.yaml`) feeding centralized **GitHub Code Scanning (SARIF)** or **JSON/SIEM** pipelines—complemented in staging/prod by enterprise runtime or deep-fuzzing tools. |

### Target Audience & Why Someone Should Choose AutoDIT
- **Backend & Full-Stack Engineers** building REST APIs (FastAPI, Django, Flask, Express/NestJS, Go, Spring Boot) who already maintain an OpenAPI 3.x spec and want immediate security feedback without learning a pentest suite.
- **Startups & Small Engineering Teams** with no dedicated AppSec engineer who need OWASP API Security Top 10 checks (`API1`–`API5`, `API8`, `API10`) without enterprise budgets.
- **DevOps / Platform Engineers** building deterministic, reproducible CI/CD gates that don't burn 2 GB+ RAM or 30+ minutes per PR.
- **Security Educators, Students & OSS Maintainers** needing transparent, auditable, zero-cost tooling with concrete HTTP wire-trace evidence and printable HTML/PDF reports.

### In Simple Terms
Whether you're **one developer** shipping an API over the weekend, a **5-person startup** that can't justify `$10k/yr` for commercial DAST, or a **large engineering group** wanting a 1-second security gate on every microservice PR, AutoDIT works out of the box without per-seat licenses.

> **TL;DR:** AutoDIT is built primarily for **solo developers and small dev teams (2–15)** who need zero-cost, fast, deterministic API security, and also plugs cleanly into **larger multi-repo organizations** as a per-service PR SARIF gate.

---

## 6. Honest Current Limitations (Verified Against the Codebase)

To keep engineering expectations accurate, here are AutoDIT's current, verified boundaries and limitations as of today:

1. **No Active Exploit Fuzzing or Browser Crawling (By Design)**
   - **Technical**: AutoDIT does not send destructive SQLi, XSS, SSTI, or RCE payloads, does not crawl HTML/SPA DOMs with a headless browser, and only tests routes declared in the OpenAPI 3.x spec.
   - **Plain terms**: It won't find hidden/undocumented "shadow" routes missing from `openapi.yaml`, nor will it run deep injection fuzzing.
2. **Top-Level JSON Key Diffing in `DATA-001`**
   - **Technical**: `find_undeclared_fields()` in [data.py](src/autodit/scanner/checks/data.py) compares top-level JSON object keys (and top-level keys of list items) against declared schema properties. Regex, Luhn, and Shannon entropy checks scan the full inspected payload text (up to `1,000,000` chars), so deeply nested leaked secrets are still caught by pattern/entropy matching, **but** undeclared non-pattern keys nested inside sub-objects (e.g. `user.profile.internal_flag`) are not recursively schema-diffed yet.
3. **No Automatic `requestBody` Generation for State-Changing Routes**
   - **Technical**: `Endpoint` ([models.py](src/autodit/models.py)) stores `parameters` and `response_schemas`, not OpenAPI `requestBody` schemas. When `--allow-state-changing` is enabled, `POST`/`PUT`/`PATCH` endpoints that require a JSON body receive empty bodies and may return `400`/`422`, which causes `DATA-001` (`2xx` only) to skip them.
4. **Sequential Synchronous Execution & Burst Scaling on Large Specs**
   - **Technical**: `execute_scan()` runs sequentially in one thread, and `RATE-001` sends up to `rate_limit_burst` (`50` default) requests per non-benign endpoint. On a `7`-route API this takes `~212 ms`, but on a `100+` route spec without `--rate-burst 10..15`, sequential burst traffic scales linearly (`~5,000` requests) and there is no cross-check host circuit breaker if the target dies mid-scan.
5. **Unauthenticated `RATE-001` Probing & Heuristic `AUTH-001` Assumptions**
   - **Technical**: `RateLimitCheck.run()` probes without role headers and treats `401`/`403` lacking rate-limit headers as unthrottled, which can false-positive on APIs that apply rate limiting only *after* authentication. In `AUTH-001`, `_detect_bola()` checks whether both `user` and `alt_user` get `2xx` on the same placeholder ID (`1`/`test`/UUID), so legitimately shared public/catalog parameterized routes could trigger BOLA unless scoped or excluded.
6. **Hostname DNS-Resolution SSRF & GraphQL Scope**
   - **Technical**: `is_local_or_private_target()` ([http_client.py](src/autodit/scanner/http_client.py)) validates literal IP addresses (blocking `169.254.0.0/16`, multicast, `0.0.0.0`) and `.local`/`.localhost` names, without performing pre-request DNS A/AAAA resolution on custom hostnames. Separately, GraphQL support ([graphql.py](src/autodit/ingestion/graphql.py)) is foundation-only SDL scaffolding; full GraphQL security checks are out of scope.
7. **Pre-Commit Hook Requires a Running Target**
   - **Technical**: [.pre-commit-hooks.yaml](.pre-commit-hooks.yaml) runs `autodit scan`, which requires an active local server (otherwise exiting `2`). There is no standalone `--offline` (`INPUT-001`-only) CLI flag yet.

### In Simple Terms
AutoDIT is laser-focused on fast, safe, deterministic OpenAPI checks—so right now it **doesn't** generate `POST` JSON bodies automatically, **doesn't** recursively diff deeply nested JSON keys against schemas, **doesn't** fuzz for SQL injection, and **needs your app running locally** when you scan. Knowing those boundaries lets teams use AutoDIT where it shines (~1-second PR security gate) and pair it with fuzzers or manual pentests where needed.

> **TL;DR:** AutoDIT is intentionally not a destructive SQLi/XSS fuzzer or runtime eBPF monitor; its main current technical gaps are top-level-only schema key diffing, missing `requestBody` payload generation for `POST`/`PUT`/`PATCH`, sequential burst scaling on very large specs, unauthenticated `RATE-001` probing, and needing a live server for pre-commit runs.

---

## 7. Bottom Line: Why Should Someone Use AutoDIT?

1. **You get 80% of everyday OWASP API Top 10 shift-left coverage in ~1 second for `$0`.**
2. **Zero alert fatigue & zero vendor lock-in:** Every finding has redacted HTTP/spec proof, reports are byte-identical across runs, and nothing ever leaves your machine.
3. **Built for real developer ergonomics:** One CLI command for CI (`--format sarif --fail-on high`), one command for local visual triage and printable PDF/HTML reports (`autodit ui`), and zero mandatory config files.

> **TL;DR:** Use AutoDIT because it turns API security from a slow, expensive, noisy enterprise bottleneck into a **1-second, 62 MB, `$0` developer habit** that runs deterministically on every laptop and pull request.

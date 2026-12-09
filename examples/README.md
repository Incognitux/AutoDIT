# AutoDIT Sample Inputs & Usage Guide

This directory contains ready-to-use **OpenAPI 3.0.3** specifications (YAML and JSON), a **multi-role identity YAML**, and a **GraphQL SDL stub** so you can test every AutoDIT check, CLI flag, and Web Console workflow without writing specs from scratch.

> **Important**: AutoDIT is an active HTTP + spec auditor. Even for static schema checks (`INPUT-001`), `autodit scan` validates your target URL and runs live HTTP checks (`AUTH-001`, `CORS-001`, `DATA-001`, `HEADERS-001`, `RATE-001`) against a running local server (such as `python -m vuln_api` on `http://127.0.0.1:5050` or your own local app).

---

## Inventory of Sample Input Files

| File | Format | Endpoints / Entries | What It Exercises |
|---|---|---|---|
| [01_minimal_public_api.yaml](01_minimal_public_api.yaml) | OpenAPI 3.0.3 YAML | `3` public `GET` routes | Baseline zero-config read-only scanning (`/health` benign skip, query + integer path param `{item_id}`, response schema properties) |
| [02_ecommerce_rbac_api.yaml](02_ecommerce_rbac_api.yaml) | OpenAPI 3.0.3 YAML | `7` routes (`GET`, `POST`, `PUT`, `DELETE`) | Root `security`, `security: []` public overrides, `$ref` schemas, UUID & path-level params, **BOLA/IDOR**, **BFLA**, and `--allow-state-changing` |
| [roles_rbac.yaml](roles_rbac.yaml) | Multi-Role YAML | `5` synthetic identities | `low`, `user`, `alt_user`, `high`, and `admin` roles (plus custom `X-Tenant-Scope` header) for `--roles-file` |
| [03_input_validation_audit.yaml](03_input_validation_audit.yaml) | OpenAPI 3.0.3 YAML | `2` `GET` routes | `INPUT-001` parameter flaws (`schema: {}`, unconstrained `redirect_url`, unbounded `tags` array, `allowReserved: true`) vs. a clean `/safe-search` route |
| [04_fintech_pii_exposure.yaml](04_fintech_pii_exposure.yaml) | OpenAPI 3.0.3 YAML | `2` authenticated routes | `allOf` + `$ref` and `oneOf` response schemas for `DATA-001` schema-vs-response diffing + `HEADERS-001` (`Cache-Control: no-store`) |
| [05_openapi_json_spec.json](05_openapi_json_spec.json) | OpenAPI 3.0.3 JSON | `2` routes (`public` + `BearerAuth`) | Proves AutoDIT parses `.json` OpenAPI specs identically to `.yaml` / `.yml` |
| [06_graphql_stub.graphql](06_graphql_stub.graphql) | GraphQL SDL | `5` root operations (`Query`, `Mutation`, `Subscription`) | Foundation-only `GraphQLSchemaStub` parsing in Python (`src/autodit/ingestion/graphql.py`) |
| [vulnerable_ecommerce/](vulnerable_ecommerce/openapi.yaml) | Runnable FastAPI + YAML | `14` vulnerable endpoints | Full runnable e-commerce API (`python examples/vulnerable_ecommerce/app.py` on `:6940`) triggering `AUTH-001`, `CORS-001`, `DATA-001`, `HEADERS-001`, `INPUT-001`, and `RATE-001` |
| [hardened_ecommerce/](hardened_ecommerce/openapi.yaml) | Runnable FastAPI + YAML | `15` hardened endpoints | Companion secured e-commerce API (`python examples/hardened_ecommerce/app.py`) demonstrating RBAC, sanitized schemas, rate limits, and strict headers |

---

## How to Run AutoDIT on Each Input

### 0. Quick Demo Using the Bundled Test Target (`vuln_api`)
If you do not have your own API running yet, start AutoDIT's local test server in Terminal 1:
```bash
python -m vuln_api
# Listens on http://127.0.0.1:5050
```

Then run any of the commands below in Terminal 2.

---

### 1. Minimal Public API (`01_minimal_public_api.yaml`)
Use this when testing a simple read-only service or verifying your local target responds cleanly:
```bash
autodit scan examples/01_minimal_public_api.yaml --target http://127.0.0.1:5050
```
- **What happens**: Parses 3 `GET` routes (`/health`, `/api/v1/catalog/items`, `/api/v1/catalog/items/{item_id}`). `RATE-001` automatically skips `/health` as a benign route and probes the catalog endpoints with up to `50` requests.
- **Faster pre-commit burst**:
  ```bash
  autodit scan examples/01_minimal_public_api.yaml --target http://127.0.0.1:5050 --rate-burst 15
  ```

---

### 2. Multi-Role RBAC / BFLA / BOLA Testing (`02_ecommerce_rbac_api.yaml` + `roles_rbac.yaml`)
Use this against an API that has public routes, user-owned parameterized resources, and admin endpoints:
```bash
# Read-only multi-role scan (skips POST/PUT/DELETE safely)
autodit scan examples/02_ecommerce_rbac_api.yaml \
  --target http://127.0.0.1:5050 \
  --roles-file examples/roles_rbac.yaml

# Full scan including POST/PUT/DELETE routes + JSON & SARIF output
autodit scan examples/02_ecommerce_rbac_api.yaml \
  --target http://127.0.0.1:5050 \
  --roles-file examples/roles_rbac.yaml \
  --allow-state-changing \
  --rate-burst 15 \
  --format sarif \
  --output report.sarif \
  --fail-on high
```
- **What happens**:
  - `/api/v1/health` and `/api/v1/auth/login` declare `security: []` (treated as public even though root `security` requires `BearerAuth`).
  - `GET /api/v1/orders/{order_id}` and `GET /api/v1/tenants/{tenant_uuid}/invoices` test **unauthenticated access**, **BOLA/IDOR** (`alice_primary` vs. `bob_other_tenant`), and **UUID/integer** path resolution.
  - `GET /api/v1/admin/users` and `PUT /api/v1/admin/config` test **BFLA** privilege escalation (`readonly_guest` / `alice_primary` vs. `org_operator` / `platform_admin`).
  - All tokens in `roles_rbac.yaml` are redacted to `[REDACTED]` in findings and reports.

*(Replace the placeholder tokens in a local copy of `roles_rbac.yaml` before scanning your real local API—never commit real secrets.)*

---

### 3. OpenAPI Input Validation Audit (`03_input_validation_audit.yaml`)
Use this to see how `INPUT-001` distinguishes poorly constrained OpenAPI parameters from strictly typed parameters:
```bash
autodit scan examples/03_input_validation_audit.yaml \
  --target http://127.0.0.1:5050 \
  --format markdown
```
- **What happens**:
  - `GET /api/v1/search` triggers `INPUT-001` (`Unvalidated OpenAPI Parameter Definition Detected`) because `raw_filter` uses an untyped `schema: {}` (and `redirect_url`, `tags`, `path_override` also violate parameter constraints).
  - `GET /api/v1/safe-search` produces **zero** `INPUT-001` findings because `category` (`enum`), `limit` (`integer` with bounds), and `q` (`maxLength` + `pattern`) are properly constrained.

---

### 4. Fintech `allOf` / `oneOf` Schema Diffing (`04_fintech_pii_exposure.yaml`)
Use this when your API uses `$ref` composition (`allOf` / `oneOf`) and returns authenticated JSON payloads:
```bash
autodit scan examples/04_fintech_pii_exposure.yaml \
  --target http://127.0.0.1:5050 \
  --token "example-bearer-token" \
  --allow-state-changing \
  --format html \
  --output fintech-report.html
```
- **What happens**: `DATA-001` expands `allOf` (`AccountBase` + `tier`) and `oneOf` (`InstantTransfer` | `ScheduledTransfer`) to verify whether your API leaks undeclared fields, SSNs, Luhn-valid cards, bcrypt hashes, or high-entropy keys; `HEADERS-001` checks for `Cache-Control: no-store` on authenticated routes; `--format html` exports a printable HTML report.

---

### 5. JSON-Formatted OpenAPI Spec (`05_openapi_json_spec.json`)
```bash
autodit scan examples/05_openapi_json_spec.json \
  --target http://127.0.0.1:5050 \
  --format pdf \
  --output json-spec-report.pdf
```
- **What happens**: AutoDIT parses `.json` OpenAPI 3.0.3 specs seamlessly and exports a deterministic PDF 1.4 audit report.

---

### 6. Using Any of These Inputs in the Web Console (`autodit ui`)
1. Launch the local console:
   ```bash
   autodit ui --port 8080
   ```
2. In the **Target & spec** card:
   - Use the **Target base URL** combobox to pick `http://127.0.0.1:5050` (or type your local port).
   - Click **Upload** to select any `.yaml` or `.json` file from `examples/`, **or** click **Edit spec** to paste/modify YAML/JSON in the modal editor and click **Save & inspect**.
3. Open **Advanced options** to:
   - Adjust **Rate burst** (`1–50`) and **Timeout** with the `-`/`+` steppers.
   - Toggle **Allow state-changing** if testing `POST`/`PUT`/`DELETE` routes in `02_ecommerce_rbac_api.yaml` or `04_fintech_pii_exposure.yaml`.
   - Add role rows under **Multi-role tokens** matching `roles_rbac.yaml`.
4. Switch to the **Attack surface** tab to inspect parsed endpoints (or uncheck specific routes), click **Run security audit**, triage findings in the wire-trace inspector, and export **PDF / MD / JSON / SARIF / HTML**.

---

## 7. GraphQL SDL Foundation Stub (`06_graphql_stub.graphql`)
Full GraphQL security checks are intentionally out of scope per `AGENTS.md`, so `autodit scan` only accepts OpenAPI 3.x YAML/JSON files. You can inspect the foundation-only GraphQL parser directly via Python:
```bash
python -c "from pathlib import Path; from autodit.ingestion.graphql import GraphQLSchemaStub; print(GraphQLSchemaStub().parse(Path('examples/06_graphql_stub.graphql')))"
```

---

## Understanding Exit Codes When Testing Examples
- **Exit `0`**: Scan completed cleanly (`COMPLETED`) and no findings triggered `--fail-on`.
- **Exit `1`**: Findings met/exceeded `--fail-on`, or pre-flight validation failed (invalid spec, missing `--allow-remote` for non-local URL).
- **Exit `2`**: Target server was unreachable or returned partial check errors (`FAILED` / `INCOMPLETE`). Make sure your local target API is running on `--target` before scanning.

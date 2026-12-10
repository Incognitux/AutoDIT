# Rate-Limit Testing (`RATE-001`)

AutoDIT's `RATE-001` check probes for missing rate limiting. This is a **bounded, read-only
probe**, not a load test. A finding means "no throttling was observed during this probe," not
"this endpoint has no limit."

## Why rate limits matter

Missing rate limits on sensitive or expensive routes enable:

- **Brute force** — password, OTP, coupon, and token-guessing attacks.
- **Scraping** — bulk extraction of catalog, user, or business data.
- **Cost attacks** — runaway use of paid APIs, SMS/email senders, AI inference, or storage.
- **Resource exhaustion** — unbounded work that degrades availability for legitimate users.

Mapped to [OWASP API4:2023 — Unrestricted Resource Consumption](https://owasp.org/API-Security/editions/2023/en/0xa4-unrestricted-resource-consumption/).

## How AutoDIT probes

For each applicable endpoint, `RATE-001`:

1. Skips benign routes (`/health`, `/metrics`, `/static/`, etc.).
2. Skips state-changing methods (`POST`, `PUT`, `PATCH`, `DELETE`) unless
   `--allow-state-changing` is set.
3. Sends a bounded burst of up to **50 requests** (configurable with `--rate-burst`).
4. Stops early on the first evidence of throttling:
   - HTTP `429 Too Many Requests`, or
   - a populated `Retry-After`, `X-RateLimit-*`, or `RateLimit-*` header.
5. Emits a **LOW** finding if the burst completes without either signal and the final response
   is `2xx`, `401`, or `403`.

The burst is intentionally small. AutoDIT never performs sustained load, distributed floods, or
denial-of-service testing.

## Why a missing 429 is weak evidence

Absence of a `429` after a short burst is **not proof** that rate limiting is missing. Common
reasons a correctly limited API still shows no throttling:

### 1. Limits are per identity

Many APIs limit per token, user, tenant, API key, or session. AutoDIT's rate probe does not
currently replay the burst under configured role tokens, so a per-token limit may never be hit.

### 2. The threshold is higher than the burst

A limit of 100, 500, or 1,000 requests per minute will not trigger after 50 requests. The burst
may also finish inside a sliding window before the counter matters.

### 3. Limits live upstream

A gateway, WAF, CDN, load balancer, or API management layer may enforce limits before requests
reach the application. The probe may never traverse that layer, or the layer may not be reachable
from the scanner's network position.

### 4. The endpoint is protected behind authentication

For `401`/`403` responses, the real limit may apply after authentication, or only to the
authenticated identity. The current probe treats those statuses as eligible for a finding because
there is still no visible throttle, but the result is weaker evidence.

### 5. Enforcement is adaptive or delayed

Some systems use leaky buckets, adaptive throttling, or delayed counters. A short burst may
complete before any decision is applied, or the limit may appear only after a longer window.

### 6. Proxies absorb or rewrite the signal

A reverse proxy may queue, retry, or strip rate-limit headers. The scanner can only report what it
observes on the wire.

## Interpreting the finding

| Observation | Meaning |
|---|---|
| `429` or rate-limit headers observed | Throttling is enforced at this layer for this identity |
| No signal after the burst | **Weak evidence** of missing throttling — not proof |

A `RATE-001` finding should be treated as a prompt to verify, not as a confirmed vulnerability.
It carries **LOW** severity on its own and compounds only when paired with other findings on the
same endpoint.

## How to verify a finding

1. Re-run with a representative authenticated identity, if the endpoint is protected.
2. Check response headers from the real client path, not just the scanner's path.
3. Inspect gateway/WAF/CDN configuration and logs for limits the probe cannot see.
4. In an authorized test environment, run a controlled load test that exceeds the likely
   threshold and observe the first `429` or quota response.
5. Confirm whether the limit is per IP, token, user, tenant, or route.

## Related CLI options

```bash
autodit scan openapi.yaml \
  --target http://127.0.0.1:5050 \
  --rate-burst 20
```

`--rate-burst` is capped at `50` by design. Higher values are rejected to keep the check safe
and deterministic.

`--token` and the other role flags currently affect `AUTH-001` only. `RATE-001` does not replay
its burst under configured roles, so per-token limits must be verified separately.

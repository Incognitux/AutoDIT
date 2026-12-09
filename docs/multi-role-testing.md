# Multi-Role Token Testing

AutoDIT's `AUTH-001` check replays each authenticated endpoint under several identities and
compares the responses. The goal is to answer a simple question:

> Same request, different identity — does the server actually enforce authorization?

The tokens you provide are **test identities**, not credentials AutoDIT creates. They must already
be valid for the target API. AutoDIT does not log in, mint tokens, or refresh sessions.

## What a role is

A role is a `RoleContext` (`src/autodit/models.py`) with four fields:

| Field | Meaning |
|---|---|
| `name` | Human-readable label used in findings and evidence |
| `privilege` | Role rank: `anonymous`, `low`, `user`, `alt_user`, `high`, `admin` |
| `token` | Sent automatically as `Authorization: Bearer <token>` |
| `headers` | Optional extra headers, for example `X-API-Key` |

Roles are processed in a deterministic order: privilege rank first, then role name.

## Supplying roles

### CLI flags

```bash
autodit scan openapi.yaml \
  --target http://127.0.0.1:5050 \
  --token "<normal-user-jwt>" \
  --low-priv-token "<low-privilege-jwt>" \
  --alt-user-token "<second-user-jwt>" \
  --admin-token "<admin-jwt>"
```

| Flag | Role created | Typical use |
|---|---|---|
| `--token` | `user` | Baseline authenticated user |
| `--low-priv-token` | `low` | Weakest authenticated identity, used for BFLA |
| `--alt-user-token` | `alt_user` | Second ordinary user, used for BOLA/IDOR |
| `--admin-token` | `admin` or `high` | Trusted privileged identity |

### Roles file

`--roles-file` accepts JSON or YAML, either as a list or under a top-level `roles` key.

```yaml
- name: low_priv
  privilege: low
  token: "<low-priv-jwt>"

- name: alice
  privilege: user
  token: "<alice-jwt>"

- name: bob
  privilege: alt_user
  token: "<bob-jwt>"

- name: admin
  privilege: high
  token: "<admin-jwt>"
```

```bash
autodit scan openapi.yaml --target http://127.0.0.1:5050 --roles-file roles.yaml
```

Custom headers are supported for APIs that do not use bearer authentication:

```yaml
- name: tenant_admin
  privilege: admin
  headers:
    X-API-Key: "<fake-api-key>"
```

A role with both `token` and `headers` sends both. The token always becomes
`Authorization: Bearer <token>`.

### Web Console

In the **Target & spec** sidebar, add a row for each identity under the roles section and enter:

1. a name,
2. a privilege level,
3. a token.

Rows without both a name and a token are ignored.

> **Important:** the alternate user's privilege must be `alt_user`, not `user`. AutoDIT uses the
> `alt_user` label to decide whether a second identity is available for BOLA/IDOR comparison.
> A second `user` role is still replayed, but it does not trigger BOLA findings.

## What each identity is for

`AUTH-001` runs only on endpoints the OpenAPI spec marks as requiring authentication.

### 1. Anonymous baseline

The check first sends the request with no credentials.

- `2xx` response → **Broken Authentication (HIGH)**.
- The check then stops for that endpoint. There is no point testing role boundaries once the route
  is open to everyone.

### 2. Low-privilege identity (`low`)

The weakest authenticated identity. It is used to detect function-level escalation:

- `low` succeeds on an admin-looking route (`admin`, `manage`, `internal`, `system`, `staff`,
  `superuser`, `config`, `role`, `permission`).
- `low` succeeds on a state-changing method while a higher role exists.
- A higher role is denied (`403`) but `low` succeeds.

These produce **Privilege Escalation / BFLA (HIGH)**.

### 3. Normal user (`user`)

An ordinary authenticated user. This establishes the baseline "a valid user can access this" and
is the primary side of the BOLA/IDOR comparison.

### 4. Alternate user (`alt_user`)

A second ordinary user at the same privilege rank as `user`, but with a different identity.

For parameterized routes such as `/api/v1/users/{user_id}`:

- If both `user` and `alt_user` get `2xx`, AutoDIT reports **BOLA/IDOR (HIGH)**.
- The assumption is that the alternate user is accessing an object that belongs to the primary
  user.

This is why `alt_user` exists separately from `user`: same privilege, different person.

### 5. High / admin (`high` or `admin`)

The trusted privileged identity. Its presence lets the scanner distinguish "this route is supposed
to be admin-only" from "everyone can access it." It also enables inverted-escalation detection: if
a higher role is denied but a lower role succeeds, that is reported as BFLA.

## Detection summary

| Observation | Finding |
|---|---|
| No token gets `2xx` on an auth-required route | Broken Authentication |
| Low user gets `2xx` on an admin-looking route while higher roles exist | Privilege Escalation (BFLA) |
| Low user gets `2xx` on a write method | Privilege Escalation (BFLA) |
| Higher role gets `403`, lower role gets `2xx` | Privilege Escalation (BFLA) |
| `user` and `alt_user` both get `2xx` on a parameterized route | BOLA/IDOR |

## Example: vulnerable and hardened services

The repository ships a deliberately vulnerable demo API:

```bash
python -m vuln_api
autodit scan vuln_api/openapi.yaml --target http://127.0.0.1:5050
```

The vulnerable routes intentionally allow anonymous access, low-privilege escalation, and
cross-user object access. The hardened routes are expected to produce no AUTH-001 findings.

For role-specific runs you need real tokens for that environment. The demo API exposes login
routes you can use to obtain them, or you can supply fixture tokens from your own test setup.

## Limitations and safety

- **Tokens must be valid for the target.** Expired or foreign tokens produce authentication
  failures, not meaningful authorization findings.
- **Not every role is required.** With only one user token you still get anonymous-access checks,
  but no BOLA comparison.
- **Tokens are redacted.** Request headers in evidence pass through `sanitize_headers` and
  `redact_secrets`.
- **Read-only by default.** State-changing methods (`POST`, `PUT`, `PATCH`, `DELETE`) are skipped
  unless `--allow-state-changing` is set.
- **No automatic account creation.** AutoDIT never registers users or changes target data.
- **Never commit real credentials.** Use fixture tokens and local-only targets.

## Troubleshooting

| Symptom | Likely cause |
|---|---|
| No BOLA findings on a parameterized route | Alternate user is missing, denied, or labelled `user` instead of `alt_user` |
| No BFLA findings | No `low` role, no high role for comparison, or the route does not look privileged |
| All role requests fail with `401` | Tokens are expired, malformed, or from a different environment |
| No AUTH-001 findings at all | Endpoints are not marked `security`/auth-required in the OpenAPI spec |

# LONEWOLF SERVER — OSINT Security (S2S, RBAC, Anti-Replay)

**Status:** CONTRACT DOCUMENTATION — approved D-4b + D-7. No code changes included.
**Server baseline:** `main` @ `950f059367c05b4139dbc27743678c7703323b09` (v2.8.1)
**Companion docs:** `docs/API_OSINT_CONTRACT.md` (this repo); OSINT repo
`docs/S2S_AUTH_CONTRACT.md`, `docs/OSINT_GATEWAY_INTEGRATION.md`.

---

## 1. Scope and trust model

LONEWOLF SERVER is the **only** component allowed to talk to LONEWOLF OSINT, and the
**only** holder of the S2S signing key. The browser and LONEWOLF AI never see the S2S
token. FastAPI accepts requests exclusively with a valid S2S JWT and treats every request
as untrusted until proven otherwise.

Trust anchors:

1. User identity → established by SERVER (session / API key, existing middleware).
2. S2S token → minted per-request by SERVER, verified by FastAPI (Ed25519 public key).
3. Data ownership → enforced by FastAPI from the propagated user identity, never from
   free-form client input.

**Never trusted:** any `user_id`, `role`, or `scope` sent by the browser, and any identity
header not produced by the S2S minter.

## 2. Service-to-service authentication — EdDSA Ed25519 (primary)

RS256 (RSA) is the documented fallback if Ed25519 is unavailable in a deployment; it uses
the identical claim set. HS256 is **rejected** for this ecosystem: symmetric keys shared
between two services prevent key separation, complicate rotation, and turn any OSINT-side
secret leak into a SERVER-impersonation capability.

Key material:

- Private key (Ed25519): SERVER only, provided via environment variable, never in the
  repository, never in the frontend bundle, never logged.
- Public key: FastAPI configuration (env), per `kid`.
- `kid` header: identifies the verifying key; **rotation** = publish the new public key
  while keeping the old one valid for a window ≥ max token lifetime (120 s) + clock skew;
  SERVER switches `kid` only after the new key is deployed upstream. No out-of-band
  revocation list is required because token lifetime is ≤ 120 s.

## 3. JWT claim contract (normative)

| Claim | Required | Value | Validation |
| --- | --- | --- | --- |
| `iss` | yes | `lonewolf-server` | exact match, else reject |
| `aud` | yes | `lonewolf-osint` | exact match (string audience), else reject |
| `sub` | yes | SERVER user id | must resolve to an active user; basis for ownership |
| `role` | yes | `viewer` \| `analyst` \| `admin` | see RBAC mapping §5 |
| `scope` | yes | space-separated subset of `osint.read osint.collect` | route-specific check |
| `iat` | yes | epoch seconds | `now >= iat - skew` |
| `exp` | yes | `iat + ≤120` | reject if expired; max lifetime 120 s is a hard limit |
| `nbf` | yes | `iat - 30` | reject if `now < nbf` |
| `jti` | yes | UUID | required on mutations; replay check §4 |
| `sid` | optional | SERVER session id | audit correlation only |

Clock skew allowance: **±30 s**, symmetric. Algorithm allowlist on verification: `EdDSA`
(fallback `RS256`); `alg=none` and HS* are always rejected even if a symmetric secret
exists in configuration.

Error handling on verification failure: HTTP `401` with a coarse reason
(`invalid_token`); the reason string never contains the token, key material, or detailed
crypto diagnostics. Failures are logged server-side with redacted detail (no token values).

## 4. Redis anti-replay — D-4b policy (normative)

> **This is an intentional security policy, not a permissive fallback.**

- For every **mutative** operation (POST/PATCH, and any future DELETE), FastAPI requires a
  JTI anti-replay check: `SET jti NX EX <remaining-ttl>` in Redis. If the key exists → the
  token was replayed → reject with `409 CONFLICT` (`jti_replayed`).
- **If Redis is unavailable, all mutations are rejected** (`503 UPSTREAM_UNAVAILABLE`,
  reason `replay_store_unavailable`). A mutation is never processed without anti-replay
  verification. There is no bypass flag, no "degraded mode", no in-memory substitute.
- Read-only operations (`scope: osint.read`, GET) may proceed when Redis is unavailable
  **only if** signature, issuer, audience, expiry, nbf and scope have all been verified.
  Residual replay exposure on reads is bounded by the 120-second token lifetime and the
  read-only nature of the operation; this trade-off is documented and accepted.
- Redis timeouts are explicit (default 500 ms) with fail-closed handling; Redis errors are
  logged **without** token or claim values.

## 5. RBAC mapping (central → OSINT)

OSINT roles (verified: `UserRole.admin`, `analyst`, `viewer` in
`backend/app/auth/dependencies.py`) are mapped from the central SERVER role. The effective
privilege is `min(central role, S2S claims)`; it can never exceed the initiating user's
central privilege.

| SERVER role | OSINT `role` claim | Scopes granted | Effective capability |
| --- | --- | --- | --- |
| viewer | `viewer` | none | **no OSINT data access.** Upstream data reads are gated by `require_roles(admin, analyst)` (`AnalystUser`); viewer requests are denied `403` at the gateway before any upstream call. |
| operator | `analyst` | `osint.read osint.collect` | GET (reads) + create/patch investigations, collections (searches), tracer mutations, assistant analyze. The jobs router (`/jobs`, `/jobs/stats`, `/{id}/replay`) is upstream **admin-only** (`AdminUser`) and stays out of operator reach; operators follow progress via analyst-gated `GET .../collections` and evidence. |
| admin | `admin` | `osint.read osint.collect` | same data-plane capabilities + admin-only jobs router; OSINT administration (`/users/*`) stays **out of the gateway** |

Additional invariants:

- `require_investigation_access` (OSINT) enforces investigation membership per user;
  admin bypasses membership but not the gateway allowlist.
- Viewer has **no** OSINT data access: upstream reads require analyst/admin; writes
  additionally require write membership. The gateway mints no scopes for viewer.
- Agents / MCP tools inherit the initiating user's role and scope, never more.

## 6. Isolation guarantees

- Cross-user investigation access returns upstream `403` with `Insufficient role.` /
  membership error; the gateway maps identity-related access failures to `404 NOT_FOUND`
  so existence is not disclosed (see `API_OSINT_CONTRACT.md` §6).
- Evidence is reachable only inside an owned investigation → collection chain.
- Audit trail (`record_audit`) already records actor + action + resource; S2S propagation
  keeps actor identity correct for gateway-originated actions.

## 7. Secret handling

- S2S private key, Google API key/CSE ID, GitHub PAT: environment-only, never committed,
  never returned by any API, never rendered in the frontend.
- Logs: tokens, keys, connector credentials and Authorization headers are redacted.
- Gitleaks runs in CI on both repos (AI pattern already enforced; OSINT CI includes
  secret scanning).

## 8. Local emergency identity (OSINT `/auth/*`)

The FastAPI local auth (Argon2id, refresh rotation, CSRF, admin bootstrap) remains for
break-glass bootstrap only. In production the gateway never proxies it, the `/users/*`
admin surface stays internal, and deployment must keep FastAPI unreachable from outside
the internal Docker network. Local login never grants access via the gateway: it cannot
produce S2S tokens.

## 9. Security test matrix (acceptance criteria for S2S implementation)

| # | Scenario | Expected |
| --- | --- | --- |
| 1 | Valid S2S token, allowed route | 200/201 |
| 2 | Invalid signature | 401 `invalid_token` |
| 3 | Wrong audience / issuer | 401 |
| 4 | Expired token | 401 |
| 5 | `nbf` in future | 401 |
| 6 | Missing scope for route | 403 `FORBIDDEN` |
| 7 | Replay of same JTI on mutation | 409 `jti_replayed` |
| 8 | Mutation with Redis down | 503 `replay_store_unavailable` (fail-closed) |
| 9 | Read with Redis down, otherwise valid token | allowed |
| 10 | Viewer attempts collection creation | 403 |
| 11 | Operator attempts OSINT admin endpoint | 404 (not allowlisted) |
| 12 | User A reads user B investigation | 404 |
| 13 | User A reads user B evidence | 404 |
| 14 | Token > 120 s lifetime | rejected at mint time (SERVER refuses to issue) |
| 15 | `alg` downgrade attempt (none/HS256) | 401 |
| 16 | Token/claims in logs | absent (redaction test) |

## 10. Threat model summary (S2S surface)

| Threat | Mitigation | Residual risk |
| --- | --- | --- |
| Browser forges identity | S2S token never leaves SERVER; identity only from central auth | LOW |
| Token theft from network | internal network only, TLS/mTLS-eligible, ≤120 s lifetime | LOW |
| Replay of mutations | JTI + Redis, fail-closed | LOW (reads accepted, bounded) |
| Privilege escalation via role claim | role minted only by SERVER from central auth; min() rule | LOW |
| Cross-investigation leakage | membership + `404` mapping | LOW |
| OSINT compromise → SERVER impersonation | asymmetric keys; OSINT holds public key only | LOW |
| Redis outage DoS on mutations | intentional fail-closed (D-4b) | accepted, documented |

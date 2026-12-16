# LONEWOLF SERVER — OSINT API Gateway Contract

**Status:** PROPOSED — NOT YET IMPLEMENTED (contract only, approved D-7)
**Server baseline:** `main` @ `950f059367c05b4139dbc27743678c7703323b09` (v2.8.1)
**OSINT baseline:** `main` @ `608355671ed704afa826f7ad5050921136391a05`
**Companion docs:** `docs/OSINT_SECURITY.md` (this repo), OSINT repo `docs/S2S_AUTH_CONTRACT.md`, `docs/OSINT_GATEWAY_INTEGRATION.md`

Every route, method, prefix and schema name referenced below was verified against the OSINT
source at the baseline commit (`backend/app/api/v1/*.py`). Nothing in this document invents
endpoints; gaps are listed explicitly in §7.

---

## 1. Architecture and service responsibilities

| Component | Responsibility | Owns |
| --- | --- | --- |
| LONEWOLF AI | Single frontend (React 18 + TypeScript + Vite). Talks **only** to LONEWOLF SERVER. | UI/UX, no auth logic, no secrets |
| LONEWOLF SERVER | Central backend (Express). Authentication, RBAC, AI Manager, Agent System, ToolPlus, SSE, persistence (JSON + HMAC). **New:** OSINT gateway under `/api/osint/*`. | User identity, RBAC, S2S key (private), gateway policy |
| LONEWOLF OSINT | Internal FastAPI service. Investigations, collections, evidence, connectors (Google/GitHub), tracer, workspace, assistant, ARQ workers. | OSINT domain data (PostgreSQL 16), queue/cache/jti (Redis 7) |

LONEWOLF OSINT is never exposed to the browser or the internet. The browser never sees the
S2S token. FastAPI is reachable only from the SERVER inside the internal Docker network.

## 2. Mandatory call flow

```
Browser ──> LONEWOLF AI ──> LONEWOLF SERVER (/api/osint/*) ──[S2S JWT, Ed25519]──> LONEWOLF OSINT (/api/v1/*)
```

- The frontend calls `/api/osint/*` on the SERVER. It never calls FastAPI directly.
- The SERVER authenticates the user with its existing session/API-key mechanism, applies
  RBAC and rate limits, then mints a short-lived S2S JWT (≤ 120 s) and forwards the request
  to FastAPI over the internal network.
- FastAPI validates signature, issuer, audience, expiry, scope, and (for mutations) JTI
  anti-replay; it resolves ownership from the propagated user identity.

## 3. Gateway design (PROPOSED — `src/routes/osint.js`)

The gateway is **not** a generic proxy. It is an explicit allowlist router mounted in
`src/app.js` after the existing routers (`app.use('/api/osint', osintRouter)`), inheriting
the existing helmet / CORS / CSRF / guard / request-tracking middleware. CSRF is already
satisfied for the AI dashboard because existing custom `x-lonewolf-*` headers are exempt
from the CSRF check (`src/app.js`).

Controls, per route:

- Explicit method allowlist (anything else → `404 NOT_FOUND`, not proxied).
- Request validation: body size limit (default 256 KB), header forwarding limited to
  `X-Request-Id`, `Content-Type`, `Accept`.
- Upstream: connection pooling (HTTP keep-alive), per-route timeout (default 10 s;
  assistant 30 s), no automatic retries on non-idempotent methods.
- Circuit breaker on `GET /api/v1/health/ready` failures → open state returns
  `503 UPSTREAM_UNAVAILABLE` without upstream calls.
- Rate limiting per authenticated identity (mirrors existing mutation limiter patterns).
- Audit event per request (action, actor, investigation scope, outcome, latency).
- Request ID: generated or propagated as `X-Request-Id`, returned in responses and logs.

## 4. Route allowlist — verified mapping

Status legend:
**EXISTING** = endpoint already implemented in FastAPI (verified at `6083556`).
**TO-INTEGRATE** = endpoint exists, gateway wiring required.
**PROPOSED** = does not exist upstream; must not be implemented without new authorization.

Scope note: `osint.read` / `osint.collect` are granted only to analyst- and admin-level
identities. Viewer identities receive **no** OSINT scopes: every upstream data read is
gated by `require_roles(admin, analyst)` (`AnalystUser`), so the gateway must reject
viewer requests with `403` before any upstream call.

### 4.1 Health and catalog

| Gateway route | Method | Upstream (prefix `/api/v1`) | Status | Scope | Notes |
| --- | --- | --- | --- | --- | --- |
| `/api/osint/health` | GET | `/health/live`, `/health/ready` | EXISTING / TO-INTEGRATE | — (gateway internal) | Circuit-breaker source. Not exposed to browser. |
| `/api/osint/connectors` | GET | `/investigations/{id}/collections/connectors` | EXISTING / TO-INTEGRATE | `osint.read` | Connector catalog is investigation-scoped upstream. |

### 4.2 Investigations

| Gateway route | Method | Upstream | Status | Scope | Notes |
| --- | --- | --- | --- | --- | --- |
| `/api/osint/investigations` | GET | `/investigations` | EXISTING / TO-INTEGRATE | `osint.read` | Paginated (`PageOfInvestigationsOut`). |
| `/api/osint/investigations` | POST | `/investigations` | EXISTING / TO-INTEGRATE | `osint.collect` | 201 on success. |
| `/api/osint/investigations/{id}` | GET | `/investigations/{id}` | EXISTING / TO-INTEGRATE | `osint.read` | Cross-user access → upstream `403`; mapped to `404` (§6). |
| `/api/osint/investigations/{id}` | PATCH | `/investigations/{id}` | EXISTING / TO-INTEGRATE | `osint.collect` | Partial update. |

### 4.3 Collections and evidence (search execution)

Searches in LONEWOLF OSINT are **not** standalone endpoints. They are executed by creating
a collection with a connector, which enqueues an ARQ job; results become evidence.

| Gateway route | Method | Upstream | Status | Scope | Notes |
| --- | --- | --- | --- | --- | --- |
| `/api/osint/investigations/{id}/collections` | GET | `/investigations/{id}/collections` | EXISTING / TO-INTEGRATE | `osint.read` | |
| `/api/osint/investigations/{id}/collections` | POST | `/investigations/{id}/collections` | EXISTING / TO-INTEGRATE | `osint.collect` | Body: `{connector_id, capability, input}`; `extra="forbid"`. |
| `/api/osint/investigations/{id}/collections/{cid}/evidence` | GET | `/investigations/{id}/collections/{cid}/evidence` | EXISTING / TO-INTEGRATE | `osint.read` | Evidence access is collection-scoped. |

### 4.4 Google OSINT and GitHub OSINT

There are **no dedicated `/search` endpoints** upstream (verified gap, §7). The gateway
exposes the connector flow instead:

| Gateway route | Method | Upstream | Status | Scope | Notes |
| --- | --- | --- | --- | --- | --- |
| `/api/osint/investigations/{id}/collections` (connector `google-search`) | POST | same as §4.3 POST | EXISTING / TO-INTEGRATE | `osint.collect` | capability `search.web`; input `{query (1..512), start≥1, num 1..10}`. Without `LONEWOLF_GOOGLE_API_KEY` + `LONEWOLF_GOOGLE_CSE_ID` the POST still returns **201**; the connector runs later in the ARQ worker and raises `ConnectorError` with `error_kind=BLOCKED` (`backend/app/osint/google.py`), visible asynchronously in the collection/job status. Never fabricates results. |
| `/api/osint/investigations/{id}/collections` (connector `github-public`) | POST | same as §4.3 POST | EXISTING / TO-INTEGRATE | `osint.collect` | capabilities `user.profile`, `user.repos`, `repo.commits`; input `{login, repo (owner/name), page≥1, per_page 1..100}`. Official api.github.com, optional read-only PAT. |
The entire upstream jobs router is **admin-only** (`AdminUser` = `require_roles(admin)`,
verified in `backend/app/api/v1/jobs.py: list_jobs, job_stats, replay_job`). It is **not**
exposed to operator or viewer through the gateway, and no alternative job endpoints exist
or are proposed. Operators follow collection progress through the analyst-gated
`GET .../collections` (status, `error_kind`) and `GET .../collections/{cid}/evidence`.

| Gateway route | Method | Upstream | Status | Scope | Notes |
| --- | --- | --- | --- | --- | --- |
| `/api/osint/jobs` | GET | `/jobs` (paginated) | EXISTING / TO-INTEGRATE | admin identity only | Upstream `AdminUser`-gated. |
| `/api/osint/jobs/stats` | GET | `/jobs/stats` | EXISTING / TO-INTEGRATE | admin identity only | Upstream `AdminUser`-gated. |
| `/api/osint/jobs/{jid}/replay` | POST | `/jobs/{job_id}/replay` | EXISTING / TO-INTEGRATE | admin identity only | Upstream `AdminUser`-gated. Mutation → JTI anti-replay applies. |

There is **no** `GET /jobs/{id}` upstream; a single-job detail gateway route is therefore
not defined in this contract.

### 4.5 Assistant

| Gateway route | Method | Upstream | Status | Scope | Notes |
| --- | --- | --- | --- | --- | --- |
| `/api/osint/investigations/{id}/assistant` | POST | `/investigations/{id}/assistant` | EXISTING / TO-INTEGRATE | `osint.collect` | Body: `{task: summarize\|missing_information\|suggest_queries\|analyze, question?≤2000}`. Response: `{kind, text, citations[], invalid_citations[], provider}`. Timeout 30 s. AI provider resolved by AI Manager (see OSINT doc §AI). |
| `/api/osint/investigations/{id}/assistant/status` | GET | `/investigations/{id}/assistant/status` | EXISTING / TO-INTEGRATE | `osint.read` | |

### 4.6 Tracer and workspace (read-first exposure)

| Gateway route | Method | Upstream | Status | Scope | Notes |
| --- | --- | --- | --- | --- | --- |
| `/api/osint/investigations/{id}/tracer/entities` | GET | GET `/investigations/{id}/tracer/entities` | EXISTING / TO-INTEGRATE | `osint.read` | |
| `/api/osint/investigations/{id}/tracer/entities` | POST | POST same | EXISTING / TO-INTEGRATE | `osint.collect` | |
| `/api/osint/investigations/{id}/tracer/relationships` | POST | POST `/investigations/{id}/tracer/relationships` | EXISTING / TO-INTEGRATE | `osint.collect` | |
| `/api/osint/investigations/{id}/tracer/relationships/{eid}/verify` | POST | same | EXISTING / TO-INTEGRATE | `osint.collect` | |
| `/api/osint/investigations/{id}/tracer/graph` | GET | `/investigations/{id}/tracer/graph` | EXISTING / TO-INTEGRATE | `osint.read` | Response-size cap applies. |
| `/api/osint/investigations/{id}/workspace/notes` | GET | same | EXISTING / TO-INTEGRATE | `osint.read` | |
| `/api/osint/investigations/{id}/workspace/notes` | POST | same | EXISTING / TO-INTEGRATE | `osint.collect` | |
| `/api/osint/investigations/{id}/workspace/timeline` | GET | same | EXISTING / TO-INTEGRATE | `osint.read` | |
| `/api/osint/investigations/{id}/workspace/activity` | GET | same | EXISTING / TO-INTEGRATE | `osint.read` | |

### 4.7 Explicitly excluded from the gateway

| Upstream area | Reason |
| --- | --- |
| `/auth/*` (login, refresh, csrf, logout, me) | Local emergency identity only; production access is disabled (see `docs/S2S_AUTH_CONTRACT.md` §8). |
| `/users/*` (create, list, deactivate) | Admin bootstrap only; never reachable via gateway. |
| `/investigations/{id}/workspace/attachments*` (upload/download) | Binary transfer with multipart streaming; requires a dedicated decision (size limits, storage path, streaming) before exposure. **PROPOSED — NOT ALLOWLISTED in v1.** |
| `/investigations/{id}/workspace/export` | Large-response export; deferred pending response-size policy decision. |

## 5. Request / response contract

- Envelope: the gateway preserves upstream JSON bodies; it does not wrap or rewrite
  successful payloads. Errors are normalized to the table in §6.
- The gateway validates and strips unknown query parameters for allowlisted routes where a
  schema exists; upstream Pydantic models (`extra="forbid"`) are the second line of defense.
- Response size cap: 2 MB (matches the connector contract cap in `backend/app/osint/contract.py`).

## 6. Error mapping (normative)

| Upstream condition | Gateway response | Code |
| --- | --- | --- |
| Malformed gateway request / unknown route param | 400 | `INVALID_INPUT` |
| Caller not authenticated to SERVER | 401 | `UNAUTHENTICATED` |
| Caller role/scope insufficient — including viewer identities, which receive **no OSINT scopes** (upstream data reads are gated by `require_roles(admin, analyst)`) | 403 | `FORBIDDEN` |
| Not found **or** cross-ownership access | 404 | `NOT_FOUND` |
| Connector credentials missing | 201 accepted; failure surfaces **asynchronously** as collection/job `error_kind=BLOCKED` (upstream `ErrorKind` has no synchronous configuration error). Translating this into a frontend *configuration-required state* is **gateway responsibility**, not an upstream HTTP response. | `BLOCKED` (async) |
| State conflict (duplicate, stale) | 409 | `CONFLICT` |
| Body over limit | 413 | `PAYLOAD_TOO_LARGE` |
| Upstream Pydantic validation failure | 422 | `VALIDATION_ERROR` |
| Upstream quota/rate limit | 429 | `RATE_LIMITED` / `QUOTA` (+ `retryAfterMs`) |
| Upstream response malformed / violates schema | 502 | `UPSTREAM_INVALID_RESPONSE` |
| Upstream unreachable or circuit open | 503 | `UPSTREAM_UNAVAILABLE` |
| Upstream timeout | 504 | `UPSTREAM_TIMEOUT` |

Rules: authentication failures are never converted into generic `502`. No stack traces,
tokens, keys or internal topology details are ever forwarded to the client. Canceled
requests (client abort) are logged as `client_aborted` and the upstream request is aborted
via `AbortSignal` (same pattern as `src/tools/runner.js`).

## 7. Verified gaps (do not invent)

1. **No dedicated Google/GitHub search endpoints** exist upstream. Search = collection + ARQ
   job + evidence. The gateway therefore maps "search" onto `POST .../collections` and
   result reads via the analyst-gated collections/evidence endpoints (the jobs router is
   admin-only). A future dedicated search endpoint would be a new FastAPI route requiring
   separate authorization.
2. **No direct evidence query endpoint** (e.g. `GET /evidence?q=`) exists. Evidence is only
   reachable via `GET .../collections/{cid}/evidence`. `osint.evidence.query` MCP tool design
   must rely on this, or a new upstream endpoint must be authorized.
3. **No bulk/batch endpoints** exist anywhere upstream.
4. Assistant provider is currently OSINT-local (`get_provider` in `backend/app/services/assistant.py`).
   Moving it behind the central AI Manager is a **TO-INTEGRATE** change requiring code
   authorization in both repos.

## 8. Acceptance criteria for future gateway implementation

- Every allowlisted route has a unit test (happy path + 405 + 404 + upstream failure).
- Error mapping table (§6) covered by integration tests.
- No route outside §4 is reachable (negative test with random paths under `/api/osint/`).
- Circuit breaker opens/closes on health checks (test with simulated outage).
- Rate limit exceeded → 429 with `retryAfterMs`.
- Audit log entry per request with actor, action, investigation id, outcome.
- Existing SERVER suites stay green; no changes to unrelated routers.

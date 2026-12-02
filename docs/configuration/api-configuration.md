# API & Proxy Gateway Configuration

This reference covers ClareOS control-plane REST conventions, CORS, CSRF headers, rate limits, and standalone Proxy Gateway configuration.

---

## 1. Control-Plane HTTP Security & Headers (`src/worker/index.ts`, `security.ts`)

### CORS (`/api/*`)
ClareOS allows cross-origin API requests with `credentials: true` **only** from:
1. Exact same-origin requests (`origin === request.origin`)
2. Configured `APP_URL` origin
3. Localhost origins (`localhost` or `127.0.0.1`)

Allowed methods: `GET`, `POST`, `PATCH`, `PUT`, `DELETE`, `OPTIONS`.
Allowed headers: `Content-Type`, `Authorization`, `X-CSRF-Token`, `X-Requested-With`.

### Session & CSRF Authentication
- Browser clients authenticate via `HttpOnly` cookie `wm_session` (plus Bearer tokens for programmatic callers).
- Cookie-authenticated mutating requests (`POST`, `PUT`, `PATCH`, `DELETE`) require **either**:
  - Matching `X-CSRF-Token` header matching the session's `csrfToken` (which `src/lib/api.ts` holds strictly in JS memory), **or**
  - Matching same-origin `Origin` + `Host` AND `X-Requested-With: ClareOS` (or legacy `WorkerManager`).

### Control-Plane Rate Limits (D1-Backed `rate_limits` Table)
| Route / Action | Limit | Window | Notes |
| --- | --- | --- | --- |
| `POST /api/auth/register` | `10` requests | `300s` | Per client IP |
| `POST /api/auth/login` | `20` requests | `300s` | Per client IP |
| `POST /api/auth/login` (per email) | `12` requests | `300s` | Per SHA-256 hashed email; account locks `15m` after `5` wrong passwords |
| `POST /api/accounts/token` | `20` requests | `60s` | Per organization |
| `POST /api/deployments` | `30` requests | `60s` | Per organization |
| `POST /api/proxy/mappings` | `25` requests | `60s` | Per organization |
| `POST /api/proxy/mappings/:id/test` | `20` requests | `60s` | Per organization + mapping ID |
| `POST /api/ai/*` | `30` requests | `60s` | Per organization + user ID |

When rate-limit storage (`DB` / `APP_KV`) is unreachable, `checkRateLimit` returns `unavailable: true` and protected endpoints fail closed with HTTP `503`.

---

## 2. Key Control-Plane API Route Groups

| Route Prefix | Module | Purpose |
| --- | --- | --- |
| `GET /api/health` | `src/worker/index.ts` | Health probe returning `{ ok: true, service: "clareos" }` |
| `/api/auth/*`, `/api/team/*`, `/api/organization*` | `src/worker/routes/auth.ts` | Registration, login, MFA/TOTP, WebAuthn Passkeys, Social SSO, org switching, RBAC team management |
| `/api/accounts/*` | `src/worker/routes/accounts.ts` | API Token connect, bulk CSV/JSON import, Cloudflare OAuth PKCE, health checks, rotation |
| `/api/workers/*` | `src/worker/routes/workers.ts` | Worker inventory listing, manual sync, script inspection, remote import/delete |
| `/api/projects/*` | `src/worker/routes/projects.ts` | Project CRUD, file upsert, `.zip` upload, bindings, encrypted secrets, revisions |
| `/api/deployments/*` | `src/worker/routes/deployments.ts` | Bulk deployment dispatch, job/batch listing, cancel, retry, rollback, CSV/JSON export |
| `/api/canary/*` | `src/worker/routes/canary.ts` | Gradual canary percentage rollouts, traffic splitting, health evaluation, promote/rollback |
| `/api/git/*`, `POST /api/webhooks/git/:token` | `src/worker/routes/git.ts` | GitHub repository zipball import, auto-deploy triggers, HMAC webhook receiver |
| `/api/resources/*` | `src/worker/routes/resources.ts` | D1, R2, KV, Queues, Durable Objects, Zone Routes, D1 SQL console, KV & R2 browsers |
| `/api/proxy/*`, `/_proxy-gateway/*` | `src/worker/routes/proxy.ts` | Proxy mappings, zone route checks, DNS creation, tests, logs, embedded proxy gateway |
| `/api/monitoring/*`, `/api/observability/*` | `monitoring.ts`, `observability.ts` | Overview KPIs, activity/audit logs, notifications, GraphQL analytics, Live Tail, alert webhooks |
| `/api/ai/*` | `src/worker/routes/ai.ts` | AI Code Assist, AI Failure Diagnosis, AI SQL Assist (`GEMINI_API_KEY`) |

---

## 3. Standalone Proxy Worker Manifest (`GET /api/proxy/deployment-config`)

Inspect the exact generated bundle manifest for a Primary Proxy script:

```bash
curl -s -b cookies.txt "http://localhost:3000/api/proxy/deployment-config?scriptName=clareos-proxy"
```

Returns Durable Object bindings (`RATE_LIMITER_DO` -> `RateLimiterDurableObject`), migration tag, and recommended `PROXY_KV` + strict rate-limit vars.

---

## Related Documentation

- [Complete Settings Reference](./complete-settings-reference.md)
- [Worker Proxy Management](../user-guide/proxy-management.md)
- [Security Hardening](../administration/security-hardening.md)

# Settings Overview

ClareOS settings live across **four configuration layers**, depending on whether a setting controls the server runtime, Cloudflare infrastructure, organization/UI behavior, or individual resources (Projects & Proxy Mappings).

---

## 1. The Four Configuration Layers

| Layer | Where Configured | Scope | Restart / Redeploy Required? |
| --- | --- | --- | --- |
| **1. Server Environment Variables & Secrets** | `.env` (Node.js) or `wrangler.toml` `[vars]` + `wrangler secret put` (Cloudflare) | Whole ClareOS instance | Yes (restart `server.ts` or redeploy Worker) |
| **2. Cloudflare Bindings (`wrangler.toml`)** | `wrangler.toml` (or local `src/runtime/*` for Node.js) | Whole ClareOS instance / Primary Proxy Worker | Yes (`wrangler deploy`) |
| **3. UI, Organization & Account Settings** | Dashboard **Settings**, **Security & Identity**, and browser `localStorage` | Active organization, user account, or browser | Immediate (saved to D1 / browser) |
| **4. Per-Project & Per-Proxy Policy Settings** | **Projects**, **Deployments & Canary**, **Git Auto-Deploy**, **Worker Proxy** | Single Project, Rollout, Trigger, or Hostname Mapping | Immediate (Proxy KV cache refreshes within `30s`) |

---

## 2. Which Settings Matter Most First?

1. **Must configure before production**: `ENVIRONMENT`, `APP_URL`, `ENCRYPTION_KEY`, `SESSION_SECRET`. See [First-Time Setup](../getting-started/first-setup.md).
2. **Must configure for team workflows**: Transactional email (`RESEND_API_KEY` + `EMAIL_FROM` or `EMAIL_WEBHOOK_URL` + `EMAIL_WEBHOOK_SECRET`), plus **Organization Sync Interval** under **Settings**.
3. **Must configure if using Worker Proxy in production**: `RATE_LIMIT_STRICT` / `PROXY_STRICT_RATE_LIMIT`, Primary Proxy Worker `RATE_LIMITER_DO` & `PROXY_KV` bindings, and per-mapping `headerPolicy` / `gatewayPolicy`.
4. **Optional integrations**: `CLOUDFLARE_OAUTH_*`, `AUTH_GOOGLE_*` / `AUTH_GITHUB_*` / `AUTH_MICROSOFT_*`, `GITHUB_INTEGRATION_*`, `GEMINI_API_KEY`, `DEPLOY_QUEUE`.

---

## Next Steps

- Look up any single variable, binding, header toggle, or limit in the [Complete Settings Reference](./complete-settings-reference.md).
- Inspect deployment-specific environment variables in [Environment Variables](./environment-variables.md).

# Production Deployment Guide (Cloudflare Workers)

**ClareOS** runs natively on **Cloudflare Workers** backed by **D1**, **R2**, **KV**, **Cron Triggers**, **Worker Secrets**, and optional **Cloudflare Queues**.

---

## Option A: One-Click Deploy (`npm run deploy`) (Recommended)

`wrangler.toml` omits static resource IDs (`database_id` and KV `id`) and uses default resource names (`clareos-db` and `clareos-source-bucket`) so Cloudflare automatically creates, reuses, provisions, and binds:
- **D1 Database** (`DB`) — with automatic runtime schema bootstrap on the first request/cron/queue invocation (`src/worker/d1-bootstrap.ts`), so no manual `wrangler d1 create` or `migrations apply` is needed before first launch.
- **R2 Bucket** (`SOURCE_BUCKET`) — automatically provisioned and bound for Worker source bundles and revision snapshots.
- **KV Namespace** (`APP_KV`) — automatically provisioned and bound for temporary OAuth/proxy state caching and local development key coordination.
- **SPA + API Routing** — `[assets]` serves the React dashboard with `run_worker_first = ["/api/*", "/_proxy-gateway/*"]` so API routes and proxy health checks always execute in the Worker before SPA fallback, and `src/worker/cloudflare-entry.ts` injects per-request CSP nonces on HTML responses and enforces CSP/HSTS/clickjacking headers across static and API responses.
- **Workers Free & Paid Compatible** — `[[queues]]` are disabled by default in `wrangler.toml`; when `DEPLOY_QUEUE` is unbound, ClareOS executes deployments cleanly via `ctx.waitUntil` / inline tasks.

### 1. One-Click CLI Deploy (Checks & Provisions All Requirements)

ClareOS pins **`wrangler`** directly in `package.json` (`devDependencies`) and includes `scripts/one-click-deploy.ts` to verify all build/schema requirements and provision missing production secrets automatically:

```bash
# 1. Install dependencies (including pinned wrangler)
bun install --frozen-lockfile   # or: npm install

# 2. Authenticate with Cloudflare once (using pinned local wrangler)
bunx --no-install wrangler login   # or: ./node_modules/.bin/wrangler login

# 3. Optional: verify all requirements without deploying
npm run deploy:check

# 4. Run full check + build + deploy + secret provisioning in one command
npm run deploy
```

### 2. Deploy via Cloudflare Dashboard Button

Click **Deploy to Cloudflare** from your Git repository:

```markdown
[![Deploy to Cloudflare](https://deploy.workers.cloudflare.com/button)](https://deploy.workers.cloudflare.com/?url=https://github.com/ClareOS/ClareOS)
```

Cloudflare builds the project (`npm run build`), provisions D1 (`DB`), R2 (`SOURCE_BUCKET`), and KV (`APP_KV`), assigns all bindings, and deploys `clareos`.

---

## Option B: Production Hardening & Pre-Release Checklist

### 1. Pre-Release Git History Secret Scan

Before cutting a release or pushing to a shared repository, scan **all branches, tags, and reachable commits** (deleting a secret from `HEAD` does not remove it from Git history):

```bash
# Built-in cross-branch/tag object & artifact scan (also invokes gitleaks if installed)
bun run security:scan-history

# Or run standalone external scanners directly across all refs:
gitleaks detect --source . --log-opts="--all"
trufflehog git file://.
```

If any secret, token, private key, or internal artifact is found in history:
1. **Immediately rotate/revoke all exposed credentials first** (Cloudflare API tokens, OAuth client secrets, `ENCRYPTION_KEY` via `ENCRYPTION_KEY_PREVIOUS`, `SESSION_SECRET`, webhook secrets).
2. Rewrite history only after rotation (`git filter-repo`), force-push protected refs after team coordination, and instruct all collaborators to re-clone (or rebase) because commit SHAs change.

### 2. Configure Required Production Secrets & Key Rotation

Production Workers (`ENVIRONMENT = "production"` in `wrangler.toml` or HTTPS non-local `APP_URL`) **fail closed** if `ENCRYPTION_KEY` is unset:

```bash
openssl rand -base64 32 | bunx --no-install wrangler secret put ENCRYPTION_KEY
openssl rand -base64 32 | bunx --no-install wrangler secret put SESSION_SECRET
echo "https://clareos.your-domain.com" | bunx --no-install wrangler secret put APP_URL
```

Note on KV-only environments: automatic key bootstrap in KV-only environments (without `DB` D1 `_wm_system_secrets`) is **not atomic** due to Cloudflare KV's eventual consistency. Production deployments must always configure an explicit `ENCRYPTION_KEY` Worker Secret (and never run production without `ENCRYPTION_KEY`).

To rotate `ENCRYPTION_KEY` without breaking existing encrypted credentials or TOTP secrets:
1. Move the current `ENCRYPTION_KEY` into `ENCRYPTION_KEY_PREVIOUS` (comma-separated if multiple legacy keys are still in use):
   `bunx --no-install wrangler secret put ENCRYPTION_KEY_PREVIOUS`
2. Set the new key via `bunx --no-install wrangler secret put ENCRYPTION_KEY` and bump `ENCRYPTION_KEY_VERSION` (e.g., `v2`).
3. New writes encrypt with `ENCRYPTION_KEY`; reads transparently decrypt with `ENCRYPTION_KEY` first and fall back to `ENCRYPTION_KEY_PREVIOUS`.

To enable password reset and email verification delivery, configure either Resend or an HTTPS webhook:

```bash
bunx --no-install wrangler secret put RESEND_API_KEY
echo "security@your-domain.com" | bunx --no-install wrangler secret put EMAIL_FROM
# Or configure EMAIL_WEBHOOK_URL (and optional EMAIL_WEBHOOK_SECRET)
```

### 3. Dedicated Cloudflare Queues, Durable Outbox & DLQ Replay

For high-concurrency bulk deployments across 50–100+ accounts with dead-letter queues and automatic delayed retries:

1. Create the queues:
```bash
bunx --no-install wrangler queues create clareos-deploy-dlq
bunx --no-install wrangler queues create clareos-deploy-queue
```
2. Uncomment the `[[queues.producers]]` and `[[queues.consumers]]` sections in `wrangler.toml`.
3. Re-deploy with `bun run deploy`.

- **Production Fail-Closed Outbox (`ALLOW_NON_DURABLE_QUEUE`)**: In production (`ENVIRONMENT=production`), when `DEPLOY_QUEUE` is unbound and `ALLOW_NON_DURABLE_QUEUE` is not `"true"`, deployment batches fail closed into the durable `Queued` outbox (`outbox_status = 'pending_queue'`) rather than relying on best-effort `ctx.waitUntil()` isolate execution. Once `DEPLOY_QUEUE` is bound (or `ALLOW_NON_DURABLE_QUEUE="true"` is set intentionally for single-isolate/Free-plan deployments), pending jobs execute safely.
- **Leases & Dead-Letter Replay**: Queue consumers acquire single-active fencing leases (`lease_token`), expire stale leases on scheduled cleanup, move exhausted jobs to `dlq`, and support operator replay via `POST /api/deployments/:id/replay`.

### 4. Apply Manual D1 Migrations & Fail-Closed Migration Gate (`DISABLE_RUNTIME_MIGRATIONS`)

Runtime bootstrap keeps auto-assigned D1 databases up to date automatically unless disabled. For strict production rollouts where schema changes are managed in CI/CD:

```bash
# Apply SQL migrations (0001_initial.sql through 0012_security_and_reliability_hardening.sql)
bun run deploy:migrate
# Or check parity directly with scripts/migrate-d1.ts
```

When `DISABLE_RUNTIME_MIGRATIONS="true"` is configured in `[vars]`, `ensureD1SchemaBootstrapped()` skips runtime DDL mutations and **fails closed** with an error if any required migration from `migrations/` has not yet been applied.

### 4a. AI Quotas & Operational Retention Variables

Optional `[vars]` controls available for production governance:
- `AI_DAILY_ORG_REQUEST_LIMIT` (default `250`) and `AI_DAILY_ORG_CHAR_LIMIT` (default `500000`): Daily per-organization quotas enforced alongside the organization `aiEnabled` toggle.
- `OPERATIONAL_RETENTION_DAYS` (default `30`), `WEBHOOK_RETENTION_DAYS` (default `14`), `PROXY_LOG_RETENTION_DAYS` (default `30`): Bounded cron cleanup windows for deployment batches/outbox, `github_webhook_deliveries`, `worker_proxy_logs`, `ai_usage_daily`, `worker_tail_sessions`, and read `notifications`.
- `INCIDENT_RETENTION_HOLD="true"`: Pauses operational record pruning during active security or reliability incident investigations.

### 5. Register Cloudflare OAuth 2.0 Application (Optional for OAuth Account Connections)

1. Open your Cloudflare Dashboard -> **Manage Account** -> **OAuth clients** (or register your OAuth 2.0 application).
2. Register the exact Authorized Redirect URI(s) for your environment:
   - **Development Preview**: `https://ais-dev-5mac5joeoapolngtt7iwvo-228018365095.asia-east1.run.app/api/accounts/oauth/callback`
   - **Shared Preview**: `https://ais-pre-5mac5joeoapolngtt7iwvo-228018365095.asia-east1.run.app/api/accounts/oauth/callback`
   - **Your Cloudflare Production Domain**: `https://clareos.your-domain.com/api/accounts/oauth/callback`
3. Configure requested scopes:
   `openid profile email offline_access workers-platform.read workers-platform.write account:read`
4. Store OAuth credentials as Worker Secrets:
```bash
bunx --no-install wrangler secret put CLOUDFLARE_OAUTH_CLIENT_ID
bunx --no-install wrangler secret put CLOUDFLARE_OAUTH_CLIENT_SECRET
```

### 6. API Token Permissions for Target Cloudflare Accounts

When connecting independent Cloudflare accounts via the API Token Wizard, create a scoped token in the target account's Cloudflare Dashboard with:
- **Account -> Account Settings -> Read**
- **Account -> Workers Scripts -> Edit**
- *(Optional)* **Account -> Workers KV Storage / R2 / D1 -> Edit** if managing remote resources

For the **Primary Gateway Account** (hosting the centralized Proxy Worker and public zones/routes), additionally include:
- **Zone -> Zone -> Read**
- **Zone -> Workers Routes -> Edit**

### 7. Centralized Worker Proxy: Wildcard Worker Routes vs Custom Domains & DNS

- **Wildcard Worker Routes (Supported)**: Cloudflare supports wildcard Worker Routes on zones (for example, `*.sub.example.com/*`) routed to your Primary Proxy Worker. Multiple secondary Workers (from Accounts B, C, D) can share a single wildcard Worker Route in Account A cleanly.
- **DNS Setup Required**: Creating a Worker Route does **not** automatically create Cloudflare DNS records. In Account A's DNS dashboard for the target zone, add proxied (orange-cloud) `A`, `AAAA`, or `CNAME` records (e.g., `api.sub` or `*.sub` if your zone plan supports wildcard proxy DNS) so requests resolve through Cloudflare's edge before hitting the Worker Route.
- **Custom Domains Limitation**: Cloudflare Workers **Custom Domains** do **not** support wildcard hostnames (`*.sub.example.com`). If you prefer Custom Domains instead of Worker Routes, each hostname must be configured explicitly as its own Custom Domain with DNS managed by Cloudflare.
- **Secondary Worker Origins**: Secondary Workers must have their `workers.dev` route enabled (or specify an explicit verified custom HTTPS origin) so Account A's Primary Proxy Worker can forward traffic over HTTPS.

### 8. Custom Domain Setup

Add routes or a custom domain in `wrangler.toml` or Cloudflare Dashboard -> **Workers & Pages** -> **clareos** -> **Settings** -> **Domains & Routes**. Update the `APP_URL` secret to match your custom domain.


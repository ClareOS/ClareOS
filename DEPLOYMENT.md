# Production Deployment Guide (Cloudflare Workers & Self-Hosted)

**ClareOS** runs natively on **Cloudflare Workers** backed by **D1**, **R2**, **KV**, **Cron Triggers**, **Worker Secrets**, and optional **Cloudflare Queues**, as well as **self-hosted Node.js** (`server.ts`). Every deployment automatically detects or configures its own `APP_URL`, generates missing cryptographic secrets safely without overwriting existing keys, and operates independently of any maintainer-hosted services.

---

## Option A: One-Click Cloudflare Deploy (`bun run deploy`) (Recommended)

`wrangler.toml` omits static resource IDs (`account_id`, `database_id`, and KV `id`) and uses environment-scoped resource names (`clareos-db`, `clareos-db-staging`, `clareos-db-preview`) so the guarded deployment controller resolves and isolates bindings per target environment:
- **D1 Database** (`DB`) — `bun run deploy -- --approve-migrations` runs source/migration checks, builds the bundle, verifies target Cloudflare account & D1 identity/UUID (refusing to auto-create or replace `production` D1 databases), checks pending migrations, applies `migrations/0001_initial.sql` through `0037_phaseE_integrity_closeout.sql`, verifies complete post-migration schema & `d1_migrations` history, and deploys the Worker **only after schema verification passes** (`DISABLE_RUNTIME_MIGRATIONS = "true"` in `wrangler.toml` prevents concurrent runtime DDL mutations).
- **R2 Bucket** (`SOURCE_BUCKET`) — automatically provisioned (when `--auto-create` is passed) and bound for Worker source bundles and revision snapshots.
- **KV Namespace** (`APP_KV`) — bound for temporary OAuth/proxy state caching and rate limiting.
- **SPA + API Routing** — `[assets]` serves the React dashboard with `run_worker_first = ["/api/*", "/_proxy-gateway/*", "/.well-known/*"]` so API routes, proxy health checks, and domain verification endpoints always execute in the Worker before SPA fallback, and `src/worker/cloudflare-entry.ts` enforces nonce-based CSP/HSTS/clickjacking headers across static and API responses.
- **Workers Free & Paid Compatible** — `[[queues]]` are disabled by default in `wrangler.toml`; when `DEPLOY_QUEUE` is unbound, ClareOS executes deployments cleanly via `ctx.waitUntil` / inline tasks.
- **Environment Isolation** — deploy independently to production (`bun run deploy -- --approve-migrations`), staging (`bun run deploy -- --env=staging --approve-migrations`), or preview (`bun run deploy -- --env=preview --approve-migrations`).

### 1. One-Click CLI Deploy (Checks, Migrates, Verifies Schema & Health)

ClareOS pins **`wrangler`** directly in `package.json` (`devDependencies`) and `bun.lock`, and includes `scripts/one-click-deploy.ts` (plus `scripts/cloudflare-deploy.ts`) to enforce the 7-stage deploy sequence, provision **only missing** `ENCRYPTION_KEY`, `SESSION_SECRET`, and `APP_URL` secrets (never overwriting existing secrets), and verify `GET /api/health` (`status: "healthy"`, `database: "ready"`, `missingCount: 0`):

```bash
# 1. Install dependencies (including pinned wrangler)
bun install --frozen-lockfile

# 2. Authenticate with Cloudflare once (or export CLOUDFLARE_API_TOKEN + CLOUDFLARE_ACCOUNT_ID in CI)
bunx --no-install wrangler login

# 3. Optional: verify preflight checks, migrations, and wrangler dry-run without deploying
bun run deploy:check

# 4. Run 7-stage guarded deploy (source/migration validation -> env & D1 identity -> pending check -> apply migrations -> post-migration schema verification -> Worker deploy -> live /api/health check)
bun run deploy -- --approve-migrations
```

### Deployment concurrency and lock recovery

The deployment controller acquires an exclusive local lock before making Cloudflare API calls. It prevents overlapping deployments launched from the same working directory on the same host, and it verifies lock ownership before release. Cross-runner production serialization is enforced by `.github/workflows/deploy.yml` via `concurrency: { group: clareos-deploy-production, cancel-in-progress: false }`.

If a process is forcibly terminated, the local lock may remain. Do not delete it merely because it is old. First confirm that no deployment process is active, inspect the PID and creation time in the lock file under the operating system temporary directory, and then remove only that confirmed stale lock. Corrupt locks intentionally fail closed and require operator inspection.

### 2. Automated Production Workflow (`.github/workflows/deploy.yml`)

Pushes to `main` automatically start `.github/workflows/deploy.yml` (manual `workflow_dispatch` is also retained for `main` only and requires `approve_migrations=true`). Staging and preview targets are excluded from `.github/workflows/deploy.yml`:

- **Two-Stage Gate (`preflight` -> `deploy_production`)**: `preflight` validates `refs/heads/main`, `wrangler.toml` production bindings (`clareos` / `clareos-db`), TypeScript, all 37 D1 migrations, unit tests, and the Vite bundle without any deployment secrets.
- **Server-Side Migration Approval Enforcement**: `deploy_production` targets the GitHub **`production` Protected Environment**. A `push` to `main` pauses at the GitHub Environment gate until a Required Reviewer approves it on GitHub's server; inside the job, the workflow additionally queries `GET /repos/${{ github.repository }}/actions/runs/${{ github.run_id }}/approvals` and verifies an `approved` record for `production` before exporting `CLAREOS_SERVER_APPROVAL_VERIFIED=true`.
- **Workflow & Branch Restriction**: Both `deploy.yml` and `validateProductionWorkflowAuthorization()` in `scripts/cloudflare-deploy.ts` reject GitHub Actions production deployments from any branch other than `refs/heads/main`, any workflow other than `.github/workflows/deploy.yml@refs/heads/main`, or any run without `CLAREOS_SERVER_APPROVAL_VERIFIED=true`. Production secrets (`CLOUDFLARE_API_TOKEN`, `CLOUDFLARE_ACCOUNT_ID`, `ENCRYPTION_KEY`, `SESSION_SECRET`) must live strictly in the GitHub `production` Protected Environment restricted to `main`.

### 3. Cloudflare Dashboard Git Builds & Direct `wrangler deploy` Bypass Prevention

Direct `wrangler deploy` invocations and Cloudflare Dashboard **Workers Builds** (Git Builds) do not execute `migrations/` or verify post-migration D1 schema parity:

1. **Technical Fail-Closed Build Guard (`scripts/wrangler-build-guard.ts`)**: `wrangler.toml` configures `[build] command = "npm run build:wrangler"`. Before bundling or uploading, `wrangler-build-guard.ts`:
   - **Blocks Cloudflare Dashboard Git Builds (`WORKERS_CI=1`, `CF_WORKERS_CI=1`, `CF_PAGES=1`)** unconditionally.
   - **Blocks raw `wrangler deploy` / `bunx --no-install wrangler deploy`** unless invoked by `scripts/cloudflare-deploy.ts` with a fresh ephemeral Stage 5 proof file and token (`CLAREOS_STAGE5_PROOF_FILE` + `CLAREOS_STAGE5_PROOF_TOKEN` proving >= 37 migrations applied in D1) or an active `wrangler deploy --dry-run` invocation (`CLAREOS_WRANGLER_DRY_RUN=1`).
2. **Operational Dashboard Configuration (Disable Independent Builds)**:
   - In **Cloudflare Dashboard -> Workers & Pages -> `clareos` -> Settings -> Builds & Deployments**, ensure **Git Integration / Workers Builds** is **Disconnected / Disabled** so pushes to `main` never trigger unapproved independent Cloudflare Dashboard builds alongside GitHub Actions.
   - Keep `DISABLE_RUNTIME_MIGRATIONS = "true"` in `wrangler.toml` and store production `CLOUDFLARE_API_TOKEN` exclusively inside the GitHub **`production` Protected Environment** (deployment branch policy: `main` only, Required Reviewers enabled).

### 4. Deploy via Cloudflare Dashboard Button (Template Forks)

Fork this repository and point the **Deploy to Cloudflare** button at your own Git repository URL:

```markdown
[![Deploy to Cloudflare](https://deploy.workers.cloudflare.com/button)](https://deploy.workers.cloudflare.com/?url=https://github.com/<your-org>/<your-fork>)
```

Because `wrangler.toml` enables `npm run build:wrangler` and `DISABLE_RUNTIME_MIGRATIONS = "true"`, automated Workers Builds are blocked from silently shipping an unmigrated Worker. Configure GitHub Protected Environment (`production`) with Required Reviewers + secrets and deploy via `.github/workflows/deploy.yml` (or run `bun run deploy -- --approve-migrations` locally). Never temporarily enable first-request runtime DDL on a live Worker, and configure `ENCRYPTION_KEY`, `SESSION_SECRET`, and `APP_URL` before accepting production traffic.

---

## Option B: Self-Hosted Node.js Deployment (`server.ts`)

ClareOS can also run on any Linux VM, container, or PaaS using Node.js 22+ with persistent local SQLite/storage under `./.data`:

```bash
# 1. Install dependencies & build the Vite frontend bundle
bun install --frozen-lockfile
bun run build

# 2. Optional: customize .env (do NOT overwrite existing .data/ keys)
# Export APP_URL=https://clareos.your-domain.com when behind a reverse proxy or custom domain.
# ENCRYPTION_KEY and SESSION_SECRET are automatically generated ONCE into .data/ if missing,
# and existing key files are always preserved verbatim across restarts and upgrades.

# 3. Start production server (default port 3000; honors PORT and HOST)
PORT=3000 HOST=127.0.0.1 bun run start
```

When running behind Nginx/Caddy/Cloudflare Tunnel, configure `TRUSTED_PROXIES` (CIDR/IP of your reverse proxy) and `APP_URL=https://clareos.your-domain.com`. Verify readiness with `GET /api/health`.

---

## Option C: Production Hardening & Pre-Release Checklist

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
openssl rand -hex 32 | bunx --no-install wrangler secret put ENCRYPTION_KEY
openssl rand -hex 32 | bunx --no-install wrangler secret put SESSION_SECRET
echo "https://clareos.your-domain.com" | bunx --no-install wrangler secret put APP_URL
```

**Important Secret Preservation Guarantee:** `bun run deploy` checks existing Worker secrets via `wrangler secret list` and **never overwrites** an existing `ENCRYPTION_KEY`, `SESSION_SECRET`, or `APP_URL`. Self-hosted `server.ts` likewise persists `.data/local-encryption.key` and `.data/local-session.secret` (`0600`) only when missing and refuses to overwrite existing keys.

Note on KV-only environments: automatic key bootstrap in KV-only environments (without `DB` D1 `_wm_system_secrets`) is **not atomic** due to Cloudflare KV's eventual consistency. Production deployments must always configure an explicit `ENCRYPTION_KEY` Worker Secret (and never run production without `ENCRYPTION_KEY`).

To rotate `ENCRYPTION_KEY` without breaking existing encrypted credentials or TOTP secrets:
1. Move the current `ENCRYPTION_KEY` into `ENCRYPTION_KEY_PREVIOUS` (comma-separated if multiple legacy keys are still in use):
   `bunx --no-install wrangler secret put ENCRYPTION_KEY_PREVIOUS`
2. Set the new key via `bunx --no-install wrangler secret put ENCRYPTION_KEY` and bump `ENCRYPTION_KEY_VERSION` (e.g., `v2`).
3. New writes encrypt with `ENCRYPTION_KEY`; reads transparently decrypt with `ENCRYPTION_KEY` first and fall back to `ENCRYPTION_KEY_PREVIOUS`.

To enable optional password reset and email verification delivery, configure either Resend or an HTTPS webhook (when unconfigured, user registration and session creation remain fully functional):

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

For strict production rollouts where schema changes are managed in CI/CD (or alongside `bun run deploy`):

```bash
# Apply SQL migrations (0001_initial.sql through 0037_phaseE_integrity_closeout.sql)
bun run deploy:migrate -- --approve-migrations
# This invokes the guarded deployment controller in migration-only mode;
# it verifies environment/D1 identity, checks pending migrations, applies migrations,
# verifies complete post-migration schema & d1_migrations parity, and does not deploy the Worker.
# Verify local migration manifest & SQL safety:
bun run migrations:check
```

When `DISABLE_RUNTIME_MIGRATIONS="true"` is configured in `[vars]`, `ensureD1SchemaBootstrapped()` skips runtime DDL mutations and `cloudflare-entry.ts` / `GET /api/health` fail closed with HTTP `503` (`DATABASE_SCHEMA_NOT_READY` / `D1_MIGRATIONS_PENDING`) until pending migrations from `migrations/` have been applied. Keep this setting enabled in production; never use runtime bootstrap as a production recovery shortcut.

### 4a. AI Quotas & Operational Retention Variables

Optional `[vars]` controls available for production governance:
- `AI_DAILY_ORG_REQUEST_LIMIT` (default `250`) and `AI_DAILY_ORG_CHAR_LIMIT` (default `500000`): Daily per-organization quotas enforced alongside the organization `aiEnabled` toggle.
- `OPERATIONAL_RETENTION_DAYS` (default `30`), `WEBHOOK_RETENTION_DAYS` (default `14`), `PROXY_LOG_RETENTION_DAYS` (default `30`): Bounded cron cleanup windows for deployment batches/outbox, `github_webhook_deliveries`, `worker_proxy_logs`, `ai_usage_daily`, `worker_tail_sessions`, and read `notifications`.
- `INCIDENT_RETENTION_HOLD="true"`: Pauses operational record pruning during active security or reliability incident investigations.

### 5. Register Cloudflare OAuth 2.0 Application (Optional for OAuth Account Connections)

1. Open your Cloudflare Dashboard -> **Manage Account** -> **OAuth clients** (or register your OAuth 2.0 application).
2. Register the exact Authorized Redirect URI(s) for your deployment installation:
   - **Local Development**: `http://localhost:3000/api/integrations/cloudflare/callback`
   - **Cloudflare Workers / Custom Domain**: `<YOUR_APP_URL>/api/integrations/cloudflare/callback` (and `<YOUR_APP_URL>/api/accounts/oauth/callback` if using the legacy callback route)
3. Configure requested scopes:
   `openid profile email offline_access workers-platform.read workers-platform.write account:read`
4. Store OAuth credentials as Worker Secrets:
```bash
bunx --no-install wrangler secret put CLOUDFLARE_OAUTH_CLIENT_ID
# Optional for confidential clients (omitted for public PKCE S256 clients):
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

Add routes or a custom domain in `wrangler.toml` or Cloudflare Dashboard -> **Workers & Pages** -> `<your-worker-name>` -> **Settings** -> **Domains & Routes**. Configure `APP_URL` as a Worker Secret matching your custom domain (`https://clareos.your-domain.com`).


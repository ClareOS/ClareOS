# Production Deployment Guide (Cloudflare Workers & Self-Hosted)

**ClareOS** runs natively on **Cloudflare Workers** backed by **D1**, **R2**, **KV**, **Cron Triggers**, **Worker Secrets**, and optional **Cloudflare Queues**, as well as **self-hosted Node.js** (`server.ts`). Every deployment automatically detects or configures its own `APP_URL`, generates missing cryptographic secrets safely without overwriting existing keys, and operates independently of any maintainer-hosted services.

---

## Two-Command Account-Independent Build & Cloudflare Deployment

ClareOS cleanly separates building and validating the application from authenticating with or mutating a Cloudflare account, exposing only **`npm run build`** and **`npm run deploy`** locally and in **Cloudflare Workers Builds**:

1. **Build & Validation (`npm run build`, 100% Account-Independent)**
   - Requires **zero** Cloudflare credentials (`CLOUDFLARE_API_TOKEN`, `CLOUDFLARE_ACCOUNT_ID`, or Wrangler login are never needed).
   - Runs structural `wrangler.toml` + in-memory local D1 migration execution (`scripts/build-artifacts.ts`), TypeScript strict check (`tsc --noEmit`), Vite production frontend build (`dist/`), offline Worker bundle validation (`wrangler deploy --dry-run` -> `build/worker/cloudflare-entry.js`), and writes `build/artifact-manifest.json`.
   - Verified automatically on every push/PR by `.github/workflows/ci.yml` and `.github/workflows/deploy.yml` with **zero Cloudflare secrets**.
2. **Deployment (`npm run deploy`, Local & Cloudflare Workers Builds)**
   - Verifies production build artifacts exist (`dist/index.html` and `build/worker/cloudflare-entry.js`).
   - Authenticates via Cloudflare Workers Builds native Git integration (`WORKERS_CI=1`), scoped `CLOUDFLARE_API_TOKEN`, or an authorized local Wrangler session (`wrangler login`).
   - Enforces `main`-branch restriction in CI/Workers Builds, verifies account ownership, inspects live Worker bindings, and discovers existing **D1 (`clareos-db`)**, **KV (`clareos-app-kv`)**, and **R2 (`clareos-source-bucket`)** resources. When the Worker does not yet exist OR exists without any live `DB` binding (e.g., dashboard stub or partial setup), missing ClareOS resources are provisioned safely. If the live Worker already binds a `DB` database that cannot be resolved in account inventory, deployment fails closed rather than creating a duplicate production database.
   - Generates a temporary `0600` Wrangler config in `os.tmpdir()` (never mutating `wrangler.toml`), omits `[[r2_buckets]]` automatically in that ephemeral config when R2 is disabled on the account (using D1/KV fallback in `src/worker/source-bucket.ts`), validates bindings, applies ordered D1 migrations (`migrations/0001_initial.sql` .. `0037_phaseE_integrity_closeout.sql`), verifies complete post-migration `d1_migrations` history & schema tables (Stage 5 proof), deploys the Worker, provisions any missing secrets (`ENCRYPTION_KEY`, `SESSION_SECRET`, `APP_URL`) without overwriting existing keys, and probes `GET /api/health`.

---

## Option A: Cloudflare Deployment (`npm run build` & `npm run deploy`)

`wrangler.toml` omits static resource IDs (`account_id`, `database_id`, and KV `id`) and uses environment-scoped resource names (`clareos-db`, `clareos-db-staging`, `clareos-db-preview`) so canonical configuration never hardcodes account secrets or UUIDs. At deployment time, `scripts/deploy.ts` (and `scripts/deployment/*`) discovers and verifies resources automatically:
- **D1 Database** (`DB`) — `npm run deploy` discovers `clareos-db` on the verified Cloudflare account (or safely provisions it on a verified fresh install or unbound Worker stub), checks pending migrations, applies `migrations/0001_initial.sql` through `0037_phaseE_integrity_closeout.sql`, verifies complete post-migration schema & `d1_migrations` history, and deploys the Worker **only after schema verification passes** (`DISABLE_RUNTIME_MIGRATIONS = "true"` in `wrangler.toml`).
- **R2 Bucket** (`SOURCE_BUCKET`) — bound for Worker source bundles and revision snapshots (optional; automatically disabled in ephemeral deployment bindings with D1/KV fallback active if R2 is not enabled on the Cloudflare account).
- **KV Namespace** (`APP_KV`) — bound for temporary OAuth/proxy state caching and rate limiting.
- **SPA + API Routing** — `[assets]` serves the React dashboard with `run_worker_first = ["/api/*", "/_proxy-gateway/*", "/.well-known/*"]` so API routes, proxy health checks, and domain verification endpoints always execute in the Worker before SPA fallback, and `src/worker/cloudflare-entry.ts` enforces nonce-based CSP/HSTS/clickjacking headers across static and API responses.
- **Workers Free & Paid Compatible** — `[[queues]]` are disabled by default in `wrangler.toml`; when `DEPLOY_QUEUE` is unbound, ClareOS executes deployments cleanly via `ctx.waitUntil` / inline tasks.
- **Environment Isolation** — deploy independently to production (`npm run deploy`), staging (`npm run deploy -- --env=staging`), or preview (`npm run deploy -- --env=preview`).

### 1. Cloudflare Workers Builds & Local Deployment Setup

**Local one-step deployment:**

```bash
npm install
npm run build
npm run deploy
```

*(If running locally for the first time without Workers Builds, authenticate once with `wrangler login`.)*

**Cloudflare Workers Builds (Continuous Deployment on `main`):**

1. Open **Cloudflare Dashboard -> Workers & Pages -> `clareos` -> Settings -> Builds & Deployments**.
2. Connect your GitHub repository (`ClareOS/ClareOS` or your fork) and set:
   - **Build command:** `npm run build`
   - **Deploy command:** `npm run deploy`
   - **Production branch:** `main`
3. Ensure the Cloudflare Workers Builds integration has account permissions for **Workers Scripts: Edit**, **D1: Edit** (required to read `d1_migrations` and execute ordered migrations), **Workers KV Storage: Read/Edit**, and **Workers R2 Storage: Read/Edit** (if R2 is enabled).
4. Keep `DISABLE_RUNTIME_MIGRATIONS = "true"` in `wrangler.toml`, and do **not** add `CLOUDFLARE_API_TOKEN` or `CLOUDFLARE_ACCOUNT_ID` to GitHub Actions secrets.

### 2. Local CLI & CI Verification Commands

ClareOS pins **`wrangler`** directly in `package.json` (`devDependencies`) and `bun.lock`:

```bash
# Frozen CI install (used in GitHub Actions)
bun install --frozen-lockfile

# Account-independent build & validation (no Cloudflare credentials required)
npm run build
npm run test

# Full Cloudflare deploy (authenticate once via `wrangler login` if local)
npm run deploy
```

### Deployment concurrency, resumable state, and lock recovery

- **Isolated Environment Locking**: `scripts/deploy.ts` acquires an exclusive atomic local lock scoped by `(environment, databaseName)` before making Cloudflare API calls, blocking concurrent migrations or deployments targeting the same database while allowing isolated `staging` or `preview` runs.
- **Safe Stale Lock Recovery**: Lock files store `{ token, pid, hostname, env, databaseKey, createdAt }`. Stale locks whose owning same-host PID has exited (`ESRCH`) or whose TTL (30 minutes) has expired are recovered automatically after verifying token consistency; live active locks and corrupt unreadable locks fail closed and require manual inspection.
- **Resumable Non-Secret State (`.data/deploy-state-<env>.json`)**: Non-dry-run deployments record milestone progress (`auth_and_discovery`, `migrations`, `verification`, `deploy`, `secrets`, `health`) and non-secret resource identifiers (`accountId`, `databaseId`, `kvNamespaceId`, `deployedUrl`) in `.data/deploy-state-<env>.json` (strictly excluding tokens, `ENCRYPTION_KEY`, and `SESSION_SECRET`) and reconcile saved IDs against live Cloudflare inventory on subsequent runs.

### 3. GitHub Actions Workflows (`ci.yml`, `deploy.yml`)

All GitHub Actions CI workflows run **without** Cloudflare API tokens, Cloudflare account IDs, or GitHub Environment deployment blockers:

- **`.github/workflows/ci.yml`**: Runs `bun install --frozen-lockfile`, `bun run lint`, `bun run migrations:check`, `bun run security:scan-history`, `bun run validate:docs`, `bun run test:coverage`, `bun run validate:wrangler`, `bun run build`, and dry-run isolation checks (`bun run deploy -- --env=production|staging|preview --dry-run`) with **zero Cloudflare credentials**, plus CodeQL analysis.
- **`.github/workflows/deploy.yml`**: Validates `refs/heads/main`, `wrangler.toml` production binding isolation (`clareos` / `clareos-db`), all 37 D1 migrations, unit tests, and `bun run build` without any deployment secrets. Production deployment itself is executed solely by **Cloudflare Workers Builds** (`npm run deploy`) so there are never two competing deployment pipelines.

### 4. Unverified `wrangler deploy`, Cloudflare Dashboard Uploads & Pages Bypass Prevention (`scripts/wrangler-build-guard.ts`)

`wrangler.toml` configures `[build] command = "npm run build:wrangler"`. Before bundling or uploading during a `wrangler deploy` invocation, `scripts/wrangler-build-guard.ts`:
- **Allows** deployments invoked via `npm run deploy` that arrive with a fresh ephemeral Stage 5 schema-verification proof (`CLAREOS_STAGE5_PROOF_FILE` + `CLAREOS_STAGE5_PROOF_TOKEN` generated after all 37 D1 migrations are verified), or an active `wrangler deploy --dry-run` (`CLAREOS_WRANGLER_DRY_RUN=1`).
- **Blocks** direct unverified `wrangler deploy` invocations (including Workers Builds jobs misconfigured with bare `wrangler deploy` instead of `npm run deploy`), Cloudflare Dashboard raw bundle uploads without D1 migrations, and Cloudflare Pages builds (`CF_PAGES=1`) so unmigrated Worker code can never ship ahead of D1 schema updates.

### 5. Deploy via Cloudflare Dashboard Button (Template Forks)

Fork this repository and point the **Deploy to Cloudflare** button at your own Git repository URL:

```markdown
[![Deploy to Cloudflare](https://deploy.workers.cloudflare.com/button)](https://deploy.workers.cloudflare.com/?url=https://github.com/<your-org>/<your-fork>)
```

Set the Workers Builds **Build command** to `npm run build`, set the **Deploy command** to `npm run deploy`, set **Production branch** to `main`, and keep `DISABLE_RUNTIME_MIGRATIONS = "true"` in `wrangler.toml`.

### 6. Configuration Persistence, Source-of-Truth Priority & GitHub Mapping (`scripts/deployment/config-manifest.ts`)

ClareOS uses a single canonical manifest (`CONFIG_MANIFEST` in `scripts/deployment/config-manifest.ts`) and Wrangler's top-level **`keep_vars = true`** flag so rebuilds never wipe Cloudflare Dashboard-managed variables or existing Worker secrets:

- **Dashboard Variable Persistence (`keep_vars = true`)**: `wrangler.toml` enables `keep_vars = true`, telling Wrangler to send `keep_bindings: ["plain_text", "json"]` on every deploy. Dashboard-only variables (such as `ALLOWED_HOSTS`, `APP_URL`, custom variables, or `ENCRYPTION_KEY_VERSION="v2"` rotated in the dashboard) are preserved across rebuilds. Mutable keys like `ENCRYPTION_KEY_VERSION` are intentionally omitted from `wrangler.toml` `[vars]` so repository defaults cannot overwrite rotated dashboard tags.
- **Source-of-Truth & Conflict Priority**:
  1. **Immutable Structural Invariants (`wrangler.toml`)**: `ENVIRONMENT`, `DISABLE_RUNTIME_MIGRATIONS="true"`, `ALLOW_AUTO_ENCRYPTION_KEY="false"`, `CLAREOS_BROKER_ENABLED="false"`, `CLAREOS_ALLOW_ENV_INSTALLATION_FALLBACK="false"`, `RATE_LIMIT_STRICT="true"`.
  2. **Existing Cloudflare Worker Secrets & Live Dashboard Vars (Default: `preserve-cloudflare`)**: Existing secrets (`ENCRYPTION_KEY`, `SESSION_SECRET`, `APP_URL`, OAuth secrets, `APP_PRIVATE_KEY_GITHUB`, `RESEND_API_KEY`) and live Cloudflare variables win by default on rebuilds and upgrades. Setting `CLAREOS_CONFIG_SYNC_POLICY=prefer-github` lets non-immutable variables update from GitHub/CI inputs, while cryptographic/auth keys remain protected unless explicitly rotated.
  3. **Missing-Only Additive Sync (`npm run deploy`)**: Missing Cloudflare secrets/vars supplied cleanly via GitHub/Workers Builds env inputs are validated and provisioned non-destructively. Empty strings, whitespace, and `<placeholder>` values are ignored safely, and invalid inputs fail fast before deployment without logging plaintext secrets.
  4. **Self-Hosted & Cloudflare-Only Operation**: Deployments with zero GitHub Environment variables or secrets run identically using existing Cloudflare bindings or explicit CLI secrets.

**GitHub `production` Environment -> Cloudflare Worker Runtime Mapping:**

| GitHub `production` Name | GitHub Kind | Canonical Worker Binding | Domain / Role |
| --- | --- | --- | --- |
| `ENVIRONMENT` | Variable | `ENVIRONMENT` | Structural target environment (`wrangler.toml`) |
| `CLOUDFLARE_ACCOUNT_ID` | Variable | *(Deployment check only)* | Verifies target 32-char Cloudflare Account ID |
| `ENCRYPTION_KEY_VERSION` | Variable | `ENCRYPTION_KEY_VERSION` (`plain_text`) | Key rotation tag (`v1`, `v2`); omitted from `wrangler.toml` |
| `CLOUDFLARE_OAUTH_CLIENT_ID` | Variable | `CLOUDFLARE_OAUTH_CLIENT_ID` (`plain_text` / `secret_text`) | Cloudflare Account OAuth PKCE client ID |
| `EMAIL_FROM` | Variable | `EMAIL_FROM` (`plain_text` / `secret_text`) | Transactional sender identity |
| `RESEND_API_KEY` | Secret | `RESEND_API_KEY` (`secret_text`) | Transactional email delivery via Resend |
| `AUTH_GOOGLE_CLIENT_ID` / `AUTH_GOOGLE_CLIENT_SECRET` | Var / Secret | `AUTH_GOOGLE_CLIENT_ID` / `AUTH_GOOGLE_CLIENT_SECRET` | **Domain A**: Google SSO user sign-in |
| `AUTH_GITHUB_CLIENT_ID` / `AUTH_GITHUB_CLIENT_SECRET` | Var / Secret | `AUTH_GITHUB_CLIENT_ID` / `AUTH_GITHUB_CLIENT_SECRET` | **Domain A**: GitHub SSO user sign-in (strictly isolated from Domain B) |
| `INTEGRATION_CLIENT_ID_GITHUB` / `INTEGRATION_CLIENT_SECRET_GITHUB` | Var / Secret | `GITHUB_INTEGRATION_CLIENT_ID` / `GITHUB_INTEGRATION_CLIENT_SECRET` | **Domain B**: GitHub App/OAuth repository integration |
| `APP_ID_GITHUB` / `APP_PRIVATE_KEY_GITHUB` | Var / Secret | `APP_ID_GITHUB` (`plain_text`) / `APP_PRIVATE_KEY_GITHUB` (`secret_text`) | **Domain B**: GitHub App numeric ID & PEM signing key |

**Manual Sync Note (Workers Builds):** Because `.github/workflows/deploy.yml` runs account-independent Stage A validation with zero Cloudflare credentials, any runtime values stored in GitHub `production` Environment Variables/Secrets must be configured once in **Cloudflare Dashboard -> Workers & Pages -> `clareos` -> Settings -> Variables and Secrets** (or synced from a maintainer workstation via `npm run deploy` with those env vars exported). Thanks to `keep_vars = true`, configuring them once persists across all subsequent Workers Builds deployments.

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

### 4. Apply D1 Migrations & Fail-Closed Migration Gate (`DISABLE_RUNTIME_MIGRATIONS`)

`npm run deploy` automatically inspects pending D1 migrations, applies them in order (`0001_initial.sql` through `0037_phaseE_integrity_closeout.sql`), verifies complete post-migration schema & `d1_migrations` parity, and deploys the Worker:

```bash
# Full build + guarded deploy (runs migrations and schema checks automatically)
npm run build && npm run deploy

# Verify local migration manifest & SQL safety:
npm run migrations:check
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


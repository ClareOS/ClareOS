# Phase 10 — Deployment Pipeline & D1 Schema Initialization Repair

## 1. Root Cause of the Missing Production D1 Schema

ClareOS Worker deployments could appear to succeed while the production D1 database had **no application tables**:

1. **Runtime migrations are intentionally disabled in production:** `wrangler.toml` configures `DISABLE_RUNTIME_MIGRATIONS = "true"` across `production`, `staging`, and `preview`, so `src/worker/cloudflare-entry.ts` and `ensureD1SchemaBootstrapped()` refuse to execute runtime DDL on incoming requests.
2. **Direct `wrangler deploy` / Dashboard Git Builds do not execute `migrations/`:** `wrangler.toml` sets `[build] command = "npm run build"`, omits static `database_id` values so deployments stay installation-independent, and serves static SPA assets via `[assets]` with `run_worker_first = ["/api/*", "/_proxy-gateway/*", "/.well-known/*"]`. Running raw `wrangler deploy` (for example from Cloudflare Workers Builds Git integration or the Dashboard deploy button) auto-provisions an empty `clareos-db` shell and uploads the Worker + frontend bundle without ever running `wrangler d1 migrations apply`. Static frontend routes return HTTP `200`, making the rollout look successful while `/api/health` and `/api/auth/register` fail closed with HTTP `503` (`DATABASE_SCHEMA_NOT_READY`).
3. **Deployment workflow & post-migration gate gaps:**
   - `.github/workflows/` contained CI/CodeQL workflows (`ci.yml`, `codeql.yml`) with dry-run validation only and no guarded deploy workflow.
   - `scripts/cloudflare-deploy.ts` previously inspected `d1_migrations` *before* `apply-d1-migrations` and ran `deploy-worker` with no post-migration verification step, meaning `--skip-migrate` or a partial/failed migration could leave the Worker deployed against an uninitialized schema.
   - `scripts/cloudflare-deploy.ts` previously allowed `--auto-create` to call `wrangler d1 create` in `production`, lacked explicit cross-environment `--db-name` / `--db-id` binding checks, passed `wrangler d1 migrations apply` without `-y`, and checked only `body.ok === true` on `/api/health`.
   - `scripts/one-click-deploy.ts` passed `--env ''` instead of omitting `--env` during production `--check` dry-runs.

---

## 2. Exact Deployment Workflow & Script Changes

- **`.github/workflows/deploy.yml` (new):** Guarded `workflow_dispatch` workflow targeting `staging`, `preview`, or `production` with `concurrency: clareos-deploy-${{ inputs.environment }}` (`cancel-in-progress: false`), requiring `approve_migrations: true`, verifying `CLOUDFLARE_API_TOKEN` & `CLOUDFLARE_ACCOUNT_ID` without printing secrets, running Stage 1 source/migration/test/build checks, and invoking `bun run deploy -- --mode=upgrade --env=<env> --skip-build --approve-migrations --no-auto-create`. Supports optional `expected_database_id` (`--db-id`) and `app_url` (`--app-url`).
- **`scripts/cloudflare-deploy.ts`:**
  - Added `--db-id=<uuid>` CLI validation (`parseDeployArgs`).
  - Added `validateDatabaseBindingTarget()` rejecting cross-environment database overrides (`--env=staging --db-name=clareos-db`, `--env=production --db-name=clareos-db-staging`), `ENVIRONMENT` mismatches, `DISABLE_RUNTIME_MIGRATIONS !== "true"`, and `--db-id` mismatches.
  - Blocked `production` D1 auto-creation/replacement unconditionally in both `resolveAndVerifyLiveEnvironment()` and `autoCreateMissingCloudflareResources()`.
  - Reordered `buildDeployPlan()` into the strict 7-stage sequence, added `-y` to `apply-d1-migrations`, and introduced `verify-d1-schema-post-migration` (backed by `computePendingMigrations()` and `validatePostMigrationSchemaState()`) before `deploy-worker` even when `--skip-migrate` is used.
  - Added `executeDeployPlan()` and `validateLiveHealthPayload()` verifying `ok === true`, `status === "healthy"`, `database === "ready"`, `migrations.applied >= 37`, and `missingCount === 0`.
  - Wrapped CLI stderr/error reporting in `redactSecrets()`.
- **`scripts/one-click-deploy.ts`:** Fixed `envArgs` for `production` dry-runs (`[]` instead of `['--env', '']`).
- **`wrangler.toml` & `DEPLOYMENT.md`:** Clarified that raw `wrangler deploy` does not apply `migrations/` and documented `npm run deploy -- --approve-migrations`, `npm run deploy:migrate -- --approve-migrations`, and `.github/workflows/deploy.yml`.

---

## 3. Corrected Execution Order

`buildDeployPlan()` + `executeDeployPlan()` enforce the following sequence:

1. **Validate source code & migrations:** `verify-lint` (`tsc --noEmit`) -> `verify-migrations` (`migrations:check` verifying all 37 SQL files + SQL safety) -> `build-bundle` (`vite build`).
2. **Verify target environment & D1 database identity:** `wrangler-whoami` -> `inspect-secrets` (`validateDatabaseBindingTarget`, Cloudflare account ownership, unique D1 name + UUID verification, `production` D1 auto-create refusal, KV/R2/secret inspection) -> `wrangler-dry-run`.
3. **Check pending migrations:** `check-pending-migrations` inspects `sqlite_master` + `d1_migrations`, verifies canonical ordering, and logs `applied/37` and pending count without exposing secrets.
4. **Apply pending migrations:** `apply-d1-migrations` executes `wrangler d1 migrations apply <db> --remote -y` (requires explicit `--approve-migrations`).
5. **Verify schema & migration history:** `verify-d1-schema-post-migration` checks `d1_migrations` exists, zero leftover `_mig*` / `*_new` temp tables remain, all required core application tables exist, and all 37 migrations are applied (`0` pending). **Always executes before `deploy-worker` even if `--skip-migrate` is set.**
6. **Deploy Worker:** `deploy-worker` (`wrangler deploy`) executes only after Stage 5 passes.
7. **Run application health checks:** `verifyLiveHealthEndpoint()` verifies `GET /api/health` returns HTTP `200` with `status: "healthy"`, `database: "ready"`, `migrations.applied >= 37`, and `missingCount: 0`.

---

## 4. Database Binding Verification

| Environment | Worker Name | D1 Binding | Database Name | `ENVIRONMENT` Var | Runtime DDL | Auto-Create Missing D1 |
| --- | --- | --- | --- | --- | --- | --- |
| `production` | `clareos` | `DB` | `clareos-db` | `"production"` | Disabled (`"true"`) | **Blocked (fail closed)** |
| `staging` | `clareos-staging` | `DB` | `clareos-db-staging` | `"staging"` | Disabled (`"true"`) | Allowed only with `--auto-create` |
| `preview` | `clareos-preview` | `DB` | `clareos-db-preview` | `"preview"` | Disabled (`"true"`) | Allowed only with `--auto-create` |

`validateEnvironmentIsolation()` and `validateDatabaseBindingTarget()` ensure `staging`, `preview`, and `production` never share a D1 database name, UUID, KV namespace, or R2 bucket, and never apply staging migrations to production or vice versa.

---

## 5. Disposable Local D1 & Registration Verification Results

Verified against a disposable Wrangler local D1 database (`clareos-db` with `--local --persist-to /tmp/clareos-phase10-db-*`, removed immediately after verification):

- **Uninitialized DB gate:** `wrangler d1 execute --local --json` returned `0` tables; `validatePostMigrationSchemaState()` failed closed (`d1_migrations table is missing`), blocking Worker deployment.
- **Partial DB gate:** Simulating `30/37` applied migrations failed closed (`7 pending migration(s) remain: 0031..0037`), blocking Worker deployment.
- **Full Wrangler migration (`wrangler d1 migrations apply clareos-db --local -y`):** Applied `0001_initial.sql` through `0037_phaseE_integrity_closeout.sql`. `validatePostMigrationSchemaState()` confirmed `{"appliedCount":37,"tableCount":92}` with `0` pending migrations and `0` leftover temp tables.
- **Health & registration compatibility (against the Wrangler-migrated SQLite file, zero external API integrations configured):**
  - `GET /api/health` -> HTTP `200`, `status: "healthy"`, `database: "ready"`, `migrations: { required: 37, applied: 37 }`, `optionalServices: { ai: false, email: false, oauth: false, broker: false }`.
  - `POST /api/auth/register` -> HTTP `201`, persisted user with Argon2id hash (`$argon2id$v=19$...`), created organization & `sessions` row (`1`), issued `wm_session` cookie, and `GET /api/auth/me` returned HTTP `200`.

---

## 6. Evidence of Fail-Closed Deployment Blocking

Covered by automated regression tests in `tests/production-deploy-hardening.test.ts` and `tests/d1-schema-readiness-and-registration.test.ts`:

- `--skip-migrate` against an empty D1 database still invokes `verify-d1-schema-post-migration`, throws `d1_migrations table is missing`, and **never** invokes `wrangler deploy`.
- A failing `apply-d1-migrations` exit status aborts execution immediately, redacts any token material (`cfut_*`) via `redactSecrets()`, and **never** invokes `verify-d1-schema-post-migration` or `wrangler deploy`.
- Cross-environment `--db-name` overrides, missing `--approve-migrations`, or partial migration history (`< 37/37`) fail closed before Worker deployment.

---

## 7. Final Production Deployment Automation Gap Closure

Additional hardening controls close remaining CI/CD, approval-gate, and direct-Wrangler/Dashboard bypass paths:

1. **Controlled Automatic `push` Trigger + Manual Dispatch (`.github/workflows/deploy.yml`):**
   - Triggers on `push` to `branches: [main]` and `workflow_dispatch` (with `approve_migrations` input).
   - `preflight` validates source, `wrangler.toml` isolation, migrations, tests, and bundle with read-only permissions and zero deployment secrets; `deploy_production` targets the GitHub `production` Protected Environment.
2. **Server-Side Migration Approval Gate:**
   - A `push` to `main` pauses at the GitHub `production` Protected Environment Required Reviewers gate rather than auto-approving.
   - `deploy_production` calls `GET /repos/${{ github.repository }}/actions/runs/${{ github.run_id }}/approvals` and verifies an `approved` review for `production` before setting `CLAREOS_SERVER_APPROVAL_VERIFIED=true`; manual `workflow_dispatch` additionally requires `inputs.approve_migrations == 'true'`.
3. **Production-Only Workflow Scope & Permissions:**
   - Staging/preview target options are excluded from `.github/workflows/deploy.yml`.
   - `validateProductionWorkflowAuthorization()` in `scripts/cloudflare-deploy.ts` refuses GitHub Actions production runs from non-`main` refs, unauthorized workflows, or runs missing `CLAREOS_SERVER_APPROVAL_VERIFIED=true`.
   - Top-level `permissions: contents: read` (`actions: read` and `deployments: read` scoped solely to `deploy_production`), with Cloudflare secrets scoped to the `production` GitHub Environment.
4. **Cloudflare Dashboard Git Builds & Raw Wrangler Path Blocking (`scripts/wrangler-build-guard.ts`):**
   - `wrangler.toml` runs `[build] command = "npm run build:wrangler"` (`tsx scripts/wrangler-build-guard.ts`).
   - Fails closed on `WORKERS_CI=1`, `CF_WORKERS_CI=1`, or `CF_PAGES=1` (Cloudflare Dashboard Git Builds / Workers Builds) and refuses any raw `wrangler deploy` without a valid ephemeral Stage 5 schema proof (`CLAREOS_STAGE5_PROOF_FILE` + `CLAREOS_STAGE5_PROOF_TOKEN` issued only after 37/37 D1 verification) or active `wrangler deploy --dry-run` (`CLAREOS_WRANGLER_DRY_RUN=1`).
   - Operationally, Cloudflare Dashboard **Workers Builds** Git integration must remain disconnected so Cloudflare never builds or deploys independently of `.github/workflows/deploy.yml`.
5. **Health-Check Enforcement & Concurrency Serialization:**
   - `executeDeployPlan()` fails deployment whenever `verifyLiveHealthEndpoint()` fails (non-200 or degraded/incomplete migration health payload).
   - Repeated workflow runs serialize cleanly under `concurrency: { group: clareos-deploy-production, cancel-in-progress: false }`, paired with atomic lock acquisition (`acquireDeployLock()`) in `scripts/cloudflare-deploy.ts`.


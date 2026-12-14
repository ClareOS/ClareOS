# ClareOS Phase 1F-B — Pre-T0 Baseline Capture & Certification

**Baseline Timestamp (UTC):** `2026-12-14T16:47:21Z`  
**External Baseline Directory:** `/tmp/clareos-baselines/phase1fb-pre-t0-20261214T164721Z/`  
**Certification Verdict:** **`CERTIFIED`**  
**Authorization Scope:** Baseline capture and verification only. Zero edits were made to application source, `migrations/0001`–`0038`, `tests/`, `scripts/`, configs, deployment scripts, or `T8` (`sites-apps-service.ts:1684`). Migration `0039` was not created or executed. No staging, production, or `ClareOS/auth` / `ClareOS/api` operations were performed.

---

## 1. Baseline Timestamp and Workspace Identity

- **Baseline ID:** `phase1fb-pre-t0-20261214T164721Z`
- **Baseline Capture Timestamp (UTC):** `2026-12-14T16:47:21Z` *(all individual verification checks ran `2026-12-14T16:47:38Z` – `2026-12-14T16:51:35Z`)*
- **Workspace Root:** `/app/applet`
- **Package Identity (`package.json`):** `clareos@1.0.0` (`type: module`, `private: true`)
- **Git Metadata:** **Absent** (`.git` does not exist in `/app/applet`; non-Git SHA-256 baseline established externally)
- **Host / Toolchain Runtime Verified:**
  - OS Execution Identity: `uid=0(root)` (`/app/applet` directory `appuser:appuser 755`, `/tmp` `root:root 1777` writable)
  - Node.js: `v22.23.5` (bundled SQLite `3.54.1` via `node:sqlite`, OpenSSL `3.5.9`)
  - Bun: `1.4.4` (`/usr/local/bin/bun`)
  - Wrangler: `4.169.0`
- **Active Local Runtime Process Detected:** `tsx server.ts --port 3000 --host 0.0.0.0` (`PID 375`, parent `PID 364/363/352`), holding live WAL/SHM handles on `.data/worker-manager.db`, `.data/local-kv.db`, and `.data/local-queue.db`.

---

## 2. Archive Location and Size

- **External Baseline Root:** `/tmp/clareos-baselines/phase1fb-pre-t0-20261214T164721Z/`
- **Source Archive:** `/tmp/clareos-baselines/phase1fb-pre-t0-20261214T164721Z/clareos-pre-t0-source.tar.gz`
  - **Compressed Size:** `4,901,036` bytes (`~4.67 MiB`)
  - **Uncompressed Captured Bytes:** `14,604,086` bytes across `462` files
  - **Archive SHA-256:** `97ff18de51c8794ef2513665771a53ea5c381d2a8a9a64d45709770fab610b51` (`clareos-pre-t0-source.tar.gz.sha256` verified `OK`)
- **Generated External Manifests & Artifacts:**
  - `SHA256SUMS` (`48,611` bytes, `462` entries)
  - `baseline-manifest.json` (`94,629` bytes — relative path, size, SHA-256, category per file + exclusions)
  - `baseline-inventory.md` (`1,380` bytes — category summary + exclusions)
  - `filelist.txt` (`18,119` bytes — sorted `LC_ALL=C` file list)
  - `baseline-exitcodes.json` (`8,073` bytes) & `baseline-exitcodes.txt` (`537` bytes)
  - `logs/` (`13` individual command/batch log files)
  - `sqlite-backups/` (`3` consistent SQLite backups + `sqlite-backup-report.json`)
  - `restore-verify/` (non-destructive extracted verification tree of all `462` files)

---

## 3. File Inventory and SHA-256 Verification Result

### Captured File Breakdown (`462` Files Total)

| Category | File Count | Total Uncompressed Bytes | Representative Coverage |
| :--- | ---: | ---: | :--- |
| `source` | `227` | `6,947,524` | `src/` Worker/runtime/frontend/integration sources + `server.ts` |
| `tests` | `68` | `2,727,342` | All `66` Vitest test specs (`*.test.ts/tsx`) + `test-harness.ts` & `webauthn-test-helper.ts` |
| `migrations` | `38` | `196,146` | `migrations/0001_initial.sql` through `migrations/0038_cloudflare_oauth_permissions.sql` |
| `scripts` | `21` | `358,890` | `scripts/deploy.ts`, `scripts/deployment/*`, `scripts/migrate-d1.ts`, `scripts/build-artifacts.ts`, `scripts/wrangler-build-guard.ts`, etc. |
| `config` | `7` | `16,835` | `wrangler.toml`, `tsconfig.json`, `vite.config.ts`, `vitest.config.ts`, `.gitignore`, `.env.example`, `.dev.vars.example` |
| `ci` | `5` | `17,693` | `.github/` workflows (including `.github/workflows/deploy.yml`) |
| `root_manifest` | `4` | `113,670` | `package.json`, `bun.lock`, `metadata.json`, `index.html` |
| `public` | `6` | `1,888,523` | `public/` static assets |
| `docs` | `74` | `1,329,918` | `docs/` (`57` MD files) + root documentation (`README.md`, `API.md`, `ARCHITECTURE.md`, `DATABASE.md`, `DEPLOYMENT.md`, `PROXY_*.md`, `SECURITY.md`, `CONTRIBUTING.md`, etc.) |
| `audit_reports` | `12` | `1,007,545` | `PHASE_1F_B0*.md` (`1–8`), `PHASE_1F_B_IMPLEMENTATION_READINESS_PLAN.md`, `PHASE_1F_B_GATE_A_CORRECTION_AUDIT.md`, `PHASE_1F_B_GATE_A_B1_FINAL_CORRECTION_AUDIT.md` |
| **Total** | **`462`** | **`14,604,086`** | **100% of tracked project files** |

### Secret Hygiene Check Before Archiving
- Verified `.env` and `.dev.vars` live secret files do **not** exist in `/app/applet`; only empty templates `.env.example` and `.dev.vars.example` are present and archived.
- Verified `0` files matching `*.key`, `*.pem`, `*.secret`, or non-template `.env*` / `.dev.vars*` were included in `SHA256SUMS` or `clareos-pre-t0-source.tar.gz`.

### SHA-256 Verification Result
- Archive checksum check (`sha256sum -c clareos-pre-t0-source.tar.gz.sha256`): **PASSED (`OK`)**
- Extracted archive vs `SHA256SUMS` (`462/462` files): **PASSED (`RESTORE_SHA256_OK`)**
- Live workspace vs `SHA256SUMS` *after* all baseline tests/builds (`462/462` files): **PASSED (`POST_CHECKS_WORKSPACE_SHA256_OK`)**

---

## 4. SQLite Backup Method and Verification Result

### Pre-Backup Live Runtime & Open-Handle Assessment
Procfs FD inspection (`/proc/[0-9]*/fd`) confirmed **active dev server `PID 375` (`node ... tsx server.ts --port 3000 --host 0.0.0.0`)** held open descriptors (`fd 20..28`) across all three local SQLite WAL databases:
- `/app/applet/.data/worker-manager.db` (`4,096 B`) + `-wal` (`3,052,952 B`) + `-shm` (`32,768 B`)
- `/app/applet/.data/local-kv.db` (`4,096 B`) + `-wal` (`20,632 B`) + `-shm` (`32,768 B`)
- `/app/applet/.data/local-queue.db` (`4,096 B`) + `-wal` (`28,872 B`) + `-shm` (`32,768 B`)

Because `99.9%` of `worker-manager.db` resided in live `-wal` pages while `PID 375` was active, raw file copying was **not used**.

### Backup Method & Preservation
- **Method Used:** **SQLite Online Backup API** via Node.js built-in `node:sqlite.backup(srcDb, destPath)` (SQLite `3.54.1`).
- **Original State Preservation:** Zero shutdown/killing of `PID 375`, zero checkpoint truncation, zero deletion (`rm -rf .data` never executed). All original `.data/*.db`, `*-wal`, and `*-shm` files remain completely untouched on disk.
- **Verification Protocol:** Each backed-up file in `${BASELINE_DIR}/sqlite-backups/` was opened independently with `{ readOnly: true }`, checked via `PRAGMA integrity_check;`, checked via `PRAGMA foreign_key_check;`, and queried across every user table (`sqlite-backup-report.json`).

| Database | Live `.db` / `-wal` / `-shm` Bytes | Backup File Size | Pages Copied | Backup SHA-256 | `integrity_check` | `foreign_key_check` | Verification Query Result |
| :--- | :--- | ---: | ---: | :--- | :--- | ---: | :--- |
| `worker-manager.db` | `4,096` / `3,052,952` / `32,768` | `1,933,312` | `472` | `88d65f102d3c8553edd22c7c9ecae0c8d96b927a1c12d46b7be21c71780422ab` | `ok` | `0` violations | `94` tables queried cleanly; `_wm_migrations` = **`38` `'applied'`, `0` failed** (`0001_initial.sql` .. `0038_cloudflare_oauth_permissions.sql`) |
| `local-kv.db` | `4,096` / `20,632` / `32,768` | `16,384` | `4` | `3686c9b40aabad1442f241bd9145b003ac30ef1ce0d841165434d76552cb3a8d` | `ok` | `0` violations | `1` table opened & queried cleanly |
| `local-queue.db` | `4,096` / `28,872` / `32,768` | `20,480` | `5` | `0b1bafaf54064537c5488193a8c166900789a0dba1e217e3b1d97f7395d91641` | `ok` | `0` violations | `1` table opened & queried cleanly |

*(Notice: `local-encryption.key` and `local-session.secret` in `.data/` were intentionally NOT copied or archived as secrets.)*

---

## 5. Individual Baseline Test Results and Exit Codes

Every command executed standalone inside `/app/applet` with explicit start/end timestamps, unmasked exit codes, and dedicated log output in `${BASELINE_DIR}/logs/`:

| Check ID | Exact Command Executed | Start → End (UTC) / Duration | Exit Code | Status | Key Result & External Log Path |
| :--- | :--- | :--- | :---: | :---: | :--- |
| `dep_lockfile_dry_run` | `bun install --frozen-lockfile --dry-run` | `16:47:38.834Z` → `16:47:38.860Z` (`26ms`) | `0` | **PASS** | `bun.lock` consistent with `package.json`; no disk mutations (`logs/dep_lockfile_dry_run.log`) |
| `ts_typecheck_lint` | `npm run lint` (`tsc --noEmit`) | `16:47:38.861Z` → `16:47:45.954Z` (`7,093ms`) | `0` | **PASS** | Zero TypeScript errors; note no standalone ESLint config exists (`logs/ts_typecheck_lint.log`) |
| `migrations_parity_safety` | `npm run migrations:check` | `16:47:45.955Z` → `16:47:46.828Z` (`873ms`) | `0` | **PASS** | `38/38` `migrations/*.sql` match `REQUIRED_MIGRATIONS`; `[]` SQL safety errors (`logs/migrations_parity_safety.log`) |
| `validate_wrangler` | `npm run validate:wrangler` | `16:47:46.828Z` → `16:47:48.790Z` (`1,962ms`) | `0` | **PASS** | `wrangler.toml` (`production, staging, preview`) & `38/38` in-memory D1 (`94` tables) verified (`logs/validate_wrangler.log`) |
| `validate_docs` | `npm run validate:docs` | `16:47:48.791Z` → `16:47:49.563Z` (`772ms`) | `0` | **PASS** | `58` Markdown files verified, `0` broken links/anchors, `0` orphans (`logs/validate_docs.log`) |
| `vitest_run` | `npm run test` (`vitest run`) | `16:47:55.149Z` → `16:50:14.648Z` (`139,498ms`) | `0` | **PASS** | **`65` files passed, `1` skipped (`66`)** (`tests/worker-proxy-live.integration.test.ts` live suite); **`490` tests passed, `1` skipped (`491`)** (`logs/vitest_run.log`) |
| `production_build` | `npm run build` | `16:50:22.949Z` → `16:50:38.911Z` (`15,961ms`) | `0` | **PASS** | Produced `dist/index.html` (`1,469 B`), `build/worker/cloudflare-entry.js` (`7,701,525 B`), `build/artifact-manifest.json` (`305 B`) (`logs/production_build.log`) |
| `deploy_dry_run_production` | `npx tsx scripts/deploy.ts --env=production --dry-run` | `16:50:38.912Z` → `16:51:01.996Z` (`23,084ms`) | `0` | **PASS** | Verified production plan, `clareos-db` binding, `38/38` migrations (`logs/deploy_dry_run_production.log`) |
| `deploy_dry_run_staging` | `npx tsx scripts/deploy.ts --env=staging --dry-run` | `16:51:01.997Z` → `16:51:26.357Z` (`24,360ms`) | `0` | **PASS** | Verified staging plan, `clareos-db-staging` binding, `38/38` migrations (`logs/deploy_dry_run_staging.log`) |
| **Live Local Health Probe** | `curl -sS http://127.0.0.1:3000/api/health` | `16:51:35Z` | `0` | **PASS** | HTTP `200`, `ok: true, status: "healthy", database: "ready", migrations: { required: 38, applied: 38 }` (`logs/local-health-check.json`) |

---

## 6. Migration Inventory, `REQUIRED_MIGRATIONS` Parity, and Preserved `T0` Prerequisites

### 6.1 Migration Inventory (`38` Files) & `REQUIRED_MIGRATIONS` Parity
Verified exact `1:1` ordered parity between `migrations/*.sql` on disk and `REQUIRED_MIGRATIONS` (`src/worker/d1-bootstrap.ts:4-43`):

| # | Filename | Bytes | SHA-256 |
| :-: | :--- | ---: | :--- |
| 01 | `0001_initial.sql` | 14,724 | `65b6af2c3653ad8d2d4041689a8f345313b6a9ee930dac9fc27fc0b685f29689` |
| 02 | `0002_worker_proxy.sql` | 1,355 | `5313c7111532bb00435cfee791dc9f65e1be35c327ea262aa3187466b80965b6` |
| 03 | `0003_proxy_operations_and_metrics.sql` | 2,756 | `89967d96bc250ceb070dd06033260b689aabea660e0fb03646be58ed085f705d` |
| 04 | `0004_platform_extensions.sql` | 4,007 | `f4bf72c20481677b86a3665fea0ec567bbc09209b4ef37d91d87462d4fde676c` |
| 05 | `0005_identity_and_rbac.sql` | 3,906 | `e75425fab2980e7c2b06c0d90ccdc96e6b32e10cfcbb188e9c0d23acea42e1db` |
| 06 | `0006_rate_limits.sql` | 308 | `303e7d2b3e881d2817cea247e67f6b73185af59590120b5f782ce298e6072668` |
| 07 | `0007_jwt_rotation.sql` | 342 | `4143dd841524a807239b3cd1487a63fe9f80b161ca7727196e8188d548306150` |
| 08 | `0008_auth_retention_indexes.sql` | 380 | `16cb03166ba942e0a954901ba9bb74ed0d1195038f9ace884be2f6c1685740f7` |
| 09 | `0009_webauthn_challenge_policy.sql` | 375 | `ba9adc880367a11b0cad64b0c91c63f37884d45358304b6b84af8f49e971c6ec` |
| 10 | `0010_deployment_reliability.sql` | 538 | `39ab5eec2bc717521916ebb3609eb56900332c6008b70e9172a77fbf7c7f5794` |
| 11 | `0011_queue_leases_and_attempts.sql` | 395 | `c6d0fff7ebe39d0ff22836eda1a4fe579601842e2832d9c2e3046e07e12033fa` |
| 12 | `0012_security_and_reliability_hardening.sql` | 1,701 | `2e053ac0df36c0234b085638057abd56dd31f945410154acafaaf457c382cb43` |
| 13 | `0013_platform_integrations.sql` | 2,415 | `e78e8afa2ad108a111b17b417b18b8de63556bca44cfec6fc01764720a2d6642` |
| 14 | `0014_central_broker_integration.sql` | 5,021 | `ff553fcd0e89e274b4fb86babfa2fda8f1794eb4af34002c6c25c93ad66fe9a` |
| 15 | `0015_broker_hardening.sql` | 1,800 | `0e236f029cfc9b4561b45e1c68e82c5a8b3eaea4b11fa76e2a00235e4f410d6e` |
| 16 | `0016_source_blobs.sql` | 647 | `20b4f6e616396923e0991070f45b5d05a29ecc14145c4394119edbf01c467e8c` |
| 17 | `0017_cloudflare_oauth_integrations.sql` | 3,477 | `6f06a1939af40a9e497640b5254377f40eacf77b745944ba05161be6c32970f6` |
| 18 | `0018_phase1_reliability_and_reconciliation.sql` | 3,131 | `1e46091ada0974bb716058cd4325cd65f8ead54394502aeb022bcd23cc471b65` |
| 19 | `0019_phase2a_domain_management.sql` | 4,050 | `c48387be4d1b1e66315aedb821b66c7e9365fc9d7d6d0e34dc3783240afd1ed6` |
| 20 | `0020_phase2b_security_center.sql` | 2,704 | `3b8d831502a9417f169626e01666d170c357d22a8ba706c6681d960dd3554e73` |
| 21 | `0021_phase2c_ai_and_gateway.sql` | 1,923 | `b30aeca64bd470e8193800a005ddc861844afb7207b64badd59814e5d0005fbf` |
| 22 | `0022_phase2d_wrangler_and_provisioning.sql` | 5,093 | `3c13819900a7aceeeec720b49d9b771f39fa86b18154131f5de50320d5eec93e` |
| 23 | `0023_phase2e_sites_apps_onboarding.sql` | 1,291 | `7d4f121156ddd031a1c9946a6c307733b6f63494856f0b4eeab2c6f594814499` |
| 24 | `0024_phase2f_monitoring_incidents_live_tail.sql` | 1,648 | `46996dd3896407c0f2e8660459c063a03a6814a9c2552ff4ecc7d028e9d68900` |
| 25 | `0025_phase2g_agency_multi_client.sql` | 2,337 | `1ea0e0e43a7441a0e4194cf550b70102475e84f113089603e9d4f2a279238cf5` |
| 26 | `0026_phase2h_preview_environments.sql` | 4,370 | `9f3ad49fb9f1b06d1df59fee854cadd6d7bcf21189fe5a689df7bc23aa881323` |
| 27 | `0027_phase2i_application_templates.sql` | 2,718 | `f5a01aeaca8f666b08ed5827a8da1cac0efd125f36e14b00ae83b6eba6bfe539` |
| 28 | `0028_phaseA_catalog_discovery.sql` | 1,246 | `05360a222e7c72985f85e024d9bc422baa4e009f92e8e570b2b05dbe0298d569` |
| 29 | `0029_phaseB_catalog_evaluation.sql` | 3,661 | `2bbe2c7524352fab9761a5041b8e75c4d5e070a878428760d1562bbff88f26d0` |
| 30 | `0030_phaseB_evaluation_security_hardening.sql` | 4,407 | `6944701133c9dfb70f536612a1e57dff3adc3940e6f075194efd14f181bc9989` |
| 31 | `0031_phaseB_evaluation_delete_protection.sql` | 14,686 | `b36ac52d27a9f5f68870db42e650417098b47133d05ce9d42dce24c164d18886` |
| 32 | `0032_phaseC_catalog_curator_verification.sql` | 6,053 | `805496c39974cc9aa0d25d46cf3af40e0c88dda06483307ce1dae5f48cdb1a04` |
| 33 | `0033_phaseC_catalog_verification_eligibility_triggers.sql` | 7,011 | `686c5813ab1a587cc84194eee93c6125ae6f464d501abe3bebb8ea2857cf2498` |
| 34 | `0034_phaseD_catalog_template_promotion.sql` | 30,507 | `8dc1c4a7211af65a4d860de6e82f064ad8987bd834eeb0f2f054d96ab6692961` |
| 35 | `0035_phaseD_integrity_closeout.sql` | 34,511 | `7ee9cfced1bed68dfcfe65816fefd9df8804c6c7c20cba04264a6fb4f497b004` |
| 36 | `0036_phaseE_guided_installations.sql` | 4,804 | `4eb08bf1ad597cfe903a12f6490c7df4628e62fd1355637785d8268361c7a318` |
| 37 | `0037_phaseE_integrity_closeout.sql` | 13,509 | `c06217cdef9d022e29a88172fa94443f07e2b8f3723f4e636eff9ca52a88fef0` |
| 38 | `0038_cloudflare_oauth_permissions.sql` | 2,042 | `07438a824c4e031836f97bed9931df30a9cf4db6fa58cf6f38ce4fce3e476486` |

### 6.2 Preserved `T0` Pre-Implementation State (`38`-Migration Tree)
- **Worker Entrypoints & Cron/Queue Handlers (`[EXISTING]`):**
  - Cloudflare Worker entrypoint (`wrangler.toml:2`): `src/worker/cloudflare-entry.ts` exporting `fetch`, `queue`, and `scheduled`.
  - Express/Local runtime host: `server.ts` bridging `/api/*`, `/_proxy-gateway/*`, `/.well-known/*` to `createWorkerApp()` (`src/worker/index.ts`).
  - Cron trigger (`wrangler.toml:45-46`): `crons = ["*/15 * * * *"]` routed directly to `handleScheduledSync(env)`.
- **Deployment Config Invariants (`wrangler.toml`):**
  - `keep_vars = true` (`wrangler.toml:5`), `DISABLE_RUNTIME_MIGRATIONS = "true"` (`:50, 77, 104`), `ALLOW_AUTO_ENCRYPTION_KEY = "false"`, `CLAREOS_BROKER_ENABLED = "false"`.
  - Target bindings: `production` (`clareos` / `clareos-db`), `staging` (`clareos-staging` / `clareos-db-staging`), `preview` (`clareos-preview` / `clareos-db-preview`).
  - `scripts/wrangler-build-guard.ts` enforces `CLAREOS_STAGE5_PROOF_FILE` + `CLAREOS_STAGE5_PROOF_TOKEN` (`scripts/deploy.ts:520-535`), blocking bare `wrangler deploy`.
- **Current `/api/health` Runtime Behavior (`src/worker/index.ts:167-250` & Live Test):**
  - Live `GET http://127.0.0.1:3000/api/health` returned HTTP `200`:
    `{"ok":true,"service":"clareos","status":"healthy","database":"ready","migrations":{"required":38,"applied":38},"encryption":"ready","sessionSecretConfigured":true,"optionalServices":{"ai":false,"email":false,"oauth":false,"broker":false},"requestId":"f3090fe1-07a4-4e2d-9552-ec67323ba783","timestamp":"2026-12-14T16:51:35.842Z"}`
- **Current Deploy Health-Check Validation Assumptions (`scripts/deployment/health-check.ts:36-70` & `scripts/deploy.ts:655`):**
  - `executeDeployPlan` unconditionally executes `verifyLiveHealthEndpoint()` right after `deploy-worker`.
  - `validateLiveHealthPayload()` hard-requires `res.ok === true` (`2xx`), `payload.ok === true`, `payload.status === 'healthy'`, `payload.database === 'ready'`, and `applied >= REQUIRED_MIGRATIONS.length && missingCount === 0`. Any `T0` maintenance implementation **must** keep `/api/health` compatible with this check while blocking all other API/cron/queue work (`GA-09`).
- **Existing Maintenance-Mode Status:** **Zero** maintenance-mode references exist anywhere today (`grep -rn "MAINTENANCE_MODE" src/ scripts/ wrangler.toml` returned `0` matches).
- **Mandatory `T0` Preservation Rule:** When later authorized, `T0` must be built and archived against this **`38`-migration** baseline *before* `T1` creates Migration `0039` or increments `REQUIRED_MIGRATIONS` to `39`, so `Step 2` of Staging (`Gate B2`) and Production (`Gate C`) can deploy `T0` cleanly onto a `38`-migration D1 database.

---

## 7. Restoration Verification Results

Executed non-destructively inside `/tmp/clareos-baselines/phase1fb-pre-t0-20261214T164721Z/restore-verify/` (never modifying `/app/applet`):
- **Archive Integrity (`tar -tzf` & `.sha256`):** `PASSED` (`462` entries listed, archive SHA-256 verified).
- **Manifest Checksum Match (`sha256sum -c SHA256SUMS --quiet` in `restore-verify/`):** `PASSED` (`462/462` exact matches, `0` mismatches).
- **Required Tree Verification in `restore-verify/`:**
  - `src/` (`227` files), `tests/` (`68` files), `migrations/` (`38` SQL files `0001`–`0038`), `scripts/` (`21` files), `wrangler.toml`, `package.json`, `bun.lock`: **All Verified Present & Intact**.
- **SQLite Backup Read & Query Verification:** All `3` backed-up DBs in `sqlite-backups/` opened read-only cleanly, passed `PRAGMA integrity_check = ok`, `PRAGMA foreign_key_check = 0`, and returned valid query counts (`94` tables + `38/38` `_wm_migrations` in `worker-manager.db`).
- **Original Workspace Unchanged Check (`sha256sum -c SHA256SUMS` + `diff -u filelist.txt` in `/app/applet`):** `PASSED` (`0` modified files, `0` missing files, `0` added source/test/migration/config/script files).

---

## 8. Excluded Files and Reasons

| Excluded Path | Reason for Exclusion | Mitigation / Backup Location |
| :--- | :--- | :--- |
| `./node_modules/` | Installed dependency tree; reproducible from `bun.lock` (`bun install --frozen-lockfile --dry-run` passed). | `bun.lock` + `package.json` archived in baseline. |
| `./.data/` (as raw directory) | Live runtime directory containing WAL-mode SQLite databases open under `PID 375` plus secret key files. | SQLite DBs consistently backed up to `sqlite-backups/`; originals + WAL/SHM preserved intact. |
| `./.data/local-encryption.key`, `./.data/local-session.secret` | Local runtime encryption key (`64 B`) and session HMAC secret (`65 B`) — **excluded to prevent secret leakage**. | Existence/permissions documented only; never copied. |
| `./.data/r2/` | Empty (`0` objects) local R2 object directory. | Recreated automatically on startup. |
| `./dist/`, `./build/` | Transient `.gitignore`d build outputs (absent before baseline checks; generated only on disk when `npm run build` executed during Step 4). | Recorded cleanly; excluded from source `SHA256SUMS`. |
| `./.wrangler/`, `./coverage/` | Transient cache/coverage directories (not present on disk). | Reproducible; excluded. |
| `.env`, `.dev.vars`, `.git` | Not present in `/app/applet`. | Only empty templates `.env.example` and `.dev.vars.example` exist and were archived. |

---

## 9. Failures, Warnings, and Unresolved Limitations

Zero baseline check failures occurred (`0` failed commands). Informational observations and boundaries recorded for complete transparency:
1. **Offline Live-Integration Skip in Vitest:** `tests/worker-proxy-live.integration.test.ts` (`1` test) was skipped by Vitest as expected for live external proxy integration (`65/66` files, `490/491` tests executed & passed; `npm run test` exit `0`).
2. **No Standalone ESLint Binary/Config:** `package.json` `"lint"` runs `tsc --noEmit`; no `.eslintrc*`, `eslint.config*`, or `biome*` exists in the repository.
3. **Concurrent Active Dev Server (`PID 375`):** Local dev server `tsx server.ts` remained running on port `3000`; `node:sqlite.backup` captured transactionally consistent point-in-time WAL pages at `2026-12-14T16:47:21Z`, though any subsequent local HTTP writes to `.data/` after capture time would be newer than the backup snapshot.
4. **Directory Permissions on `.data/`:** `.data/` is `root:root` mode `700`; future baseline operations run under non-root `appuser` cannot read `.data/` without appropriate permissions.
5. **Post-Build Transient Outputs (`dist/`, `build/`):** Running `npm run build` in Step 4 populated `.gitignore`d `dist/` and `build/` artifacts on disk; all `462` captured baseline files remain untouched (`POST_CHECKS_WORKSPACE_SHA256_OK`).
6. **`T8` & Unimplemented Phase 1F-B Scope:** `sites-apps-service.ts:1684` (`T8`) remains untouched and deferred to a separate PR; `T0`–`T7` and Migration `0039` remain unimplemented as required before Gate A/Baseline review.

---

## 10. Non-Mutation Confirmation

Verified programmatically after all baseline capture, backup, check, build, and restoration commands completed:
- **`462 / 462`** files in `SHA256SUMS` match `/app/applet` byte-for-byte (`POST_CHECKS_WORKSPACE_SHA256_OK`).
- **`find ... | diff -u filelist.txt -`** returned **`ZERO_UNTRACKED_WORKSPACE_CHANGES`** across source (`src/`), tests (`tests/`), migrations (`migrations/` `0001`–`0038`), scripts (`scripts/`), configs (`wrangler.toml`, `package.json`, `bun.lock`, `tsconfig.json`, `vite.config.ts`, `vitest.config.ts`, `.env.example`, `.dev.vars.example`), CI (`.github/`), public assets, and documentation.
- **Zero edits** were made to any pre-existing file; **Migration `0039` does not exist**; **`PHASE_1F_B_PRE_T0_BASELINE_CERTIFICATION.md` is the sole new project file created**.

---

## Certification Verdict & Next Gate Boundary

### Verdict: **`CERTIFIED`**

All snapshot, SHA-256 manifest, consistent SQLite Online Backup, non-destructive restoration, `38`-migration parity, TypeScript, Wrangler validation, Vitest regression (`490 passed`), build, and deploy dry-run checks executed cleanly with `0` failures.

**Strict Stop Boundary:** Work stops here. `T0`, `T1` (Migration `0039`), and `T2`–`T7` implementation **have NOT started**. Implementation of `T0`–`T7` (keeping `T8` deferred) may begin **only after** user sign-off on **Pre-T0 Baseline Certification Review**. Staging (`Gate B1` / `Gate B2`) and Production (`Gate C`) remain separately gated and unauthorized.

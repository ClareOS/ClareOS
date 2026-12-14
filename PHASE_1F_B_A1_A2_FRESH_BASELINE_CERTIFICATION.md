# ClareOS Phase 1F-B — A1 & A2 Fresh Baseline & Lockfile Certification

**Operation Mode:** Controlled Maintenance Operation (`A2` Lockfile Restoration & `A1` Fresh Pre-`T0` Baseline Capture Only — **`T0`–`T5` NOT AUTHORIZED**)  
**Timestamp (UTC):** `2026-12-14T19:08:32Z`  
**Local Container Baseline Directory:** `/tmp/clareos-baselines/phase1fb-pre-t0-20261214T190832Z/`  
**Certification Report:** `/PHASE_1F_B_A1_A2_FRESH_BASELINE_CERTIFICATION.md`  

---

## 1. Final Phase Status Summary

| Phase | Scope | Result | Notes |
| :---: | :--- | :---: | :--- |
| **Phase A (`A2`)** | Restore authoritative upstream `bun.lock` (`ClareOS/ClareOS@3cd7100a...`) | **PASS (`A2 RESOLVED`)** | `/app/applet/bun.lock` replaced and verified byte-for-byte (`109,149 B`, `4bc76aff...`); `0` dependency installs run. |
| **Phase B (`A1` Local Capture)** | Fresh Pre-`T0` source tarball, `node:sqlite` online backups, `SHA256SUMS`, & `restore-verify/` | **PASS (Local Only)** | All `474` workspace files archived & checksum-verified; `3/3` SQLite online backups verified `ok` with `0` FK violations. |
| **Phase C (`A1` External Export)** | Export `.tar.gz` source + SQLite archives + manifest + report outside ephemeral `/tmp` via native download | **FAILED (Platform Unavailable)** | Native downloadable binary export of `.tar.gz` files is **unavailable** in this AI Studio runtime; baseline left on ephemeral `/tmp` is **NOT externally preserved**. |
| **Overall `A1` Blocker Status** | Complete `A1` Recovery Safeguard | **STOPPED BEFORE `A1` RESOLVED** | Per Phase C rules: `A2` is resolved on disk and local `/tmp` archives remain intact, **but `A1` is NOT declared resolved** until exported outside ephemeral `/tmp` storage. |

---

## 2. Phase A — Authoritative `bun.lock` Restoration Verification (`A2`)

- **Upstream Repository:** `ClareOS/ClareOS`
- **Immutable Commit:** `3cd7100a213029e2832528fc49e8b6af4cb08a2d` *(also HEAD `0153d1167922e186c6816992eeca1d41405a05f0` on `main`)*
- **Immutable Raw URL:** `https://raw.githubusercontent.com/ClareOS/ClareOS/3cd7100a213029e2832528fc49e8b6af4cb08a2d/bun.lock`
- **HTTP Retrieval:** `HTTP 200`, verified in `/tmp/upstream-bun.lock.verify` **before** replacing `/app/applet/bun.lock`, then re-verified in place afterward.
- **No `bun install`, `npm install`, lockfile regeneration, or `package.json` modification occurred.**

| Verification Point | File Size (Bytes) | SHA-256 Digest | Match Status |
| :--- | ---: | :--- | :---: |
| **Before Replacement** (`/app/applet/bun.lock`, container-regenerated) | `109,452` | `bf8f31a12960e348bbaab368ba20ab208952ee0dad962c078d9121e399bad47f` | Replaced |
| **Downloaded Upstream Payload** (`HTTP 200` pre-swap check) | `109,149` | `4bc76aff36976ef5e6fef4d3243a7240dfc2ace6567f1122c1b733f2eee83231` | **EXACT MATCH** |
| **After Replacement** (`/app/applet/bun.lock`, mode `0644`) | **`109,149`** | **`4bc76aff36976ef5e6fef4d3243a7240dfc2ace6567f1122c1b733f2eee83231`** | **EXACT MATCH** |

*(Confirmed `/app/applet/package.json` remains `2,687` bytes, SHA-256 `cf1fbed86912f38bde86b82a471aa33139153e42a355cb7db2374bc14f1d8666`, identical to upstream `ClareOS/ClareOS@main`.)*

---

## 3. Phase B1 — Fresh Pre-`T0` Source Baseline Archive

- **Baseline Directory:** `/tmp/clareos-baselines/phase1fb-pre-t0-20261214T190832Z/`
- **Source Archive Path:** `/tmp/clareos-baselines/phase1fb-pre-t0-20261214T190832Z/clareos-pre-t0-source.tar.gz`
- **Source Archive Size:** `5,025,328` bytes (`~4.79 MiB`)
- **Source Archive SHA-256:** `30828c8231623c9a4524b22704b515dc1ede0ee96865f5ec2e459ba9ff9eb678` (`sha256sum -c clareos-pre-t0-source.tar.gz.sha256` -> **`OK`**)
- **Archived File Count & Uncompressed Bytes:** **`474`** regular files / **`14,994,977`** uncompressed bytes *(captured immediately prior to writing this certification report `PHASE_1F_B_A1_A2_FRESH_BASELINE_CERTIFICATION.md`)*.
- **Exclusions Verified (`0` secrets in archive):** `node_modules/`, `dist/`, `build/`, `.wrangler/`, `coverage/`, `.data/`, `.git/`, `.env` *(only `.env.example` included)*, `.dev.vars` *(only `.dev.vars.example` included)*, `*.key`, `*.secret`, `*.pem`. (`tar -tzf ... | grep` secret check returned `0` matches.)

### Captured File Breakdown (`474` Files Total)

| Category | File Count | Contents Included |
| :--- | ---: | :--- |
| `source` | **`227`** | `src/` Worker/runtime/frontend/integration files + `server.ts` |
| `tests` | `68` | All `66` Vitest test specs in `tests/` + `test-harness.ts` & `webauthn-test-helper.ts` |
| `migrations` | **`38`** | `migrations/0001_initial.sql` through `migrations/0038_cloudflare_oauth_permissions.sql` |
| `scripts` | `21` | `scripts/deploy.ts`, `scripts/deployment/*`, `scripts/migrate-d1.ts`, etc. |
| `config` | `7` | `wrangler.toml`, `tsconfig.json`, `vite.config.ts`, `vitest.config.ts`, `.gitignore`, `.env.example`, `.dev.vars.example` |
| `ci` | `5` | `.github/workflows/ci.yml`, `deploy.yml`, `ci-build.yml`, `tests-and-migrations.yml`, `codeql.yml` |
| `root_manifest` | `4` | `package.json`, restored authoritative `bun.lock` (`4bc76aff...`), `metadata.json`, `index.html` |
| `public` | `6` | `public/` static assets |
| `docs` | `63` | `docs/` documentation files |
| `root_docs` | `11` | `README.md`, `API.md`, `ARCHITECTURE.md`, `DATABASE.md`, `DEPLOYMENT.md`, `PROXY_*.md`, `SECURITY.md`, `CONTRIBUTING.md` |
| `audit_reports` | `24` | All `PHASE_1F_B0*` (`1–8`), Gate A/readiness/lockfile/addendum/A1-A2 markdown specs & audits present at capture time |
| **Total** | **`474`** | **`100%` match verified in `SHA256SUMS` & `baseline-manifest.json`** |

---

## 4. Phase B2 — SQLite Online Backups & Verification

Backups were created strictly via Node.js **`node:sqlite` `backup()` online backup API** (never raw file copies; original `.data/*.db*` files were opened `{ readOnly: true }` and never altered, and `.data/local-encryption.key` / `.data/local-session.secret` were strictly excluded).

- **SQLite Backup Directory:** `/tmp/clareos-baselines/phase1fb-pre-t0-20261214T190832Z/sqlite-backups/`
- **SQLite Backup Archive:** `/tmp/clareos-baselines/phase1fb-pre-t0-20261214T190832Z/clareos-pre-t0-sqlite-backups.tar.gz`
  - **Size:** `58,250` bytes
  - **SHA-256:** `c4e581e891f37ef774eb194bcefa0cd3d1ce61ed37478b279e6a611bc6203009` (`sha256sum -c clareos-pre-t0-sqlite-backups.tar.gz.sha256` -> **`OK`**)
  - **Contents:** `worker-manager.db`, `local-kv.db`, `local-queue.db`, `sqlite-backup-report.json` (`0` keys or secrets).

| Backup Filename | Size (Bytes) | Pages Copied | SHA-256 Digest | `PRAGMA integrity_check` | `PRAGMA foreign_key_check` | Table Count & State |
| :--- | ---: | ---: | :--- | :---: | :---: | :--- |
| `worker-manager.db` | `1,933,312` | `472` | `da5613646aeb61dbb30dfcec2a4cc88d398e090927381e3b27a9a80d26df46b5` | **`ok`** | **`0` violations** | **`94` tables**; `_wm_migrations` = **`38` `'applied'`, `0` failed**; all remaining `93` tables = `0` rows |
| `local-kv.db` | `16,384` | `4` | `3686c9b40aabad1442f241bd9145b003ac30ef1ce0d841165434d76552cb3a8d` | **`ok`** | **`0` violations** | **`1` table** (`0` rows) |
| `local-queue.db` | `20,480` | `5` | `0b1bafaf54064537c5488193a8c166900789a0dba1e217e3b1d97f7395d91641` | **`ok`** | **`0` violations** | **`1` table** (`0` rows) |

### Explicit Statement on Historical December 14 State
**The historical December 14 (`2026-12-14T16:47:21Z`) SQLite runtime state was NOT recovered.** The `worker-manager.db` backup certified above (`da561364...`) captures the **newly initialized container-boot runtime databases** materialized at `2026-12-14T18:26Z–18:28Z` (hence its `worker-manager.db` digest differs from the lost `16:47:21Z` snapshot `88d65f10...` due to fresh migration timestamps, while holding `38` applied migrations and `0` user/session/encrypted-secret rows).

---

## 5. Phase B3 — Manifest & Restore Verification Results

Executed non-destructively inside `/tmp/clareos-baselines/phase1fb-pre-t0-20261214T190832Z/restore-verify/`:

| Verification Check | Verified Result | Status |
| :--- | :--- | :---: |
| **Manifest Generation** | `SHA256SUMS`, `filelist.txt`, `baseline-manifest.json` (`474` entries, `14,994,977 B`) generated cleanly | **PASS** |
| **Restore Extraction Checksum Verification** | `sha256sum -c SHA256SUMS --quiet` inside `restore-verify/` -> **`474/474` exact matches (`OK`)** | **PASS** |
| **Live Workspace Unchanged Check** | `sha256sum -c SHA256SUMS --quiet` inside `/app/applet` -> **`474/474` exact matches (`OK`)** | **PASS** |
| **Migration Count & Ordering** | **`38`** SQL files (`0001_initial.sql` – `0038_cloudflare_oauth_permissions.sql`) | **PASS** |
| **Migration `0039` Absence** | **`has0039: false`** (Migration `0039` does not exist) | **PASS** |
| **`REQUIRED_MIGRATIONS` Count** | **`38`** entries in `src/worker/d1-bootstrap.ts` | **PASS** |
| **Source File Count** | **`227`** files (`src/` + `server.ts`) | **PASS** |
| **Restored `bun.lock` Verification in Extract** | `4bc76aff36976ef5e6fef4d3243a7240dfc2ace6567f1122c1b733f2eee83231` (`matchesAuthoritativeLock: true`) | **PASS** |
| **SQLite Backups Integrity & FK Verification** | `3/3` backups `integrity_check = ok`, `0` FK violations | **PASS** |

---

## 6. Phase C — External Export Delivery Status (Failed / Unavailable)

- **External Export Status:** **`FAILED — NATIVE BINARY ARTIFACT DELIVERY UNAVAILABLE`**
- **Downloadable Artifact References:** **`None created`** *(the baseline archives remain ONLY in container-ephemeral `/tmp/clareos-baselines/phase1fb-pre-t0-20261214T190832Z/` and are **NOT externally preserved**).*

### Exact Technical Cause Observed
1. **No Container-to-Artifact Mount:** `/.aistudio` is not mounted in the container (`/proc/mounts` contains only container `overlay` and `tmpfs`), so shell/Node tools cannot byte-copy binary `.tar.gz` archives (`clareos-pre-t0-source.tar.gz` `5,025,328 B` and `clareos-pre-t0-sqlite-backups.tar.gz` `58,250 B`) into `/.aistudio/artifacts/...`.
2. **Text-Only Artifact Tool:** `write_to_file` accepts UTF-8 text strings (`CodeContent`) rather than binary streams, and Phase C explicitly prohibits enormous base64 text output as an export workaround.
3. **No External Storage CLIs or Permitted Web Export:** `gsutil`, `aws`, `rclone`, `az`, `gh`, and `scp` are absent from the container (`which` returned none), no persistent external volumes are attached, and modifying `server.ts` or `public/` to expose downloads is forbidden by the strict change boundary.
4. **Local Archives Preserved Intact:** `/tmp/clareos-baselines/phase1fb-pre-t0-20261214T190832Z/` (`clareos-pre-t0-source.tar.gz`, `clareos-pre-t0-sqlite-backups.tar.gz`, `SHA256SUMS`, `baseline-manifest.json`, `sqlite-backups/`, `restore-verify/`) remains completely intact on `/tmp` for direct container-level operator retrieval (`docker cp` / host transfer) or re-verification.

> **Stop Rule Triggered Cleanly:** Because native downloadable export of the binary `.tar.gz` archives is unavailable, the baseline is **NOT externally preserved** and **A1 is NOT declared resolved**.

---

## 7. Explicit Boundary & Non-Implementation Confirmation

- **No `T0`–`T5` implementation occurred:** Zero edits were made to `src/`, `server.ts`, `tests/`, `scripts/`, `migrations/0001`–`0038`, `package.json`, `.github/workflows/`, or `wrangler.toml`.
- **Migration `0039` was not created or executed.**
- **No dependency installation (`bun install`/`npm install`), builds, Vitest suites, mutating SQL, secret/env changes, or Worker deployments were executed.**
- **Stopping cleanly here** pending ChatGPT/user review and separate explicit authorization for external retrieval or **Gate A** approval before `T0`.

# ClareOS Phase 1F-B — A1 Baseline Recovery & A2 Bun Lockfile Reconciliation Report

**Execution Mode:** `STRICTLY READ-ONLY` *(Zero code, migration, test, config, `.data/`, or `bun.lock` mutations; zero baseline archives created; zero builds, tests, SQL, or deployments run)*  
**Audit Date (UTC):** `2026-12-14`  
**Workspace Audited:** `/app/applet`  
**Upstream Repository Inspected:** `https://github.com/ClareOS/ClareOS`  
**Deliverable:** `/PHASE_1F_B_A1_A2_RECOVERY_AND_LOCKFILE_REPORT.md` *(sole file created)*  

---

## 1. Executive Summary & Blocker Resolution Table

| Blocker ID | Objective | Decision | Summary Basis |
| :---: | :--- | :---: | :--- |
| **A1** | Recover lost `2026-12-14T16:47:21Z` Pre-`T0` baseline archives & SQLite backups | **`UNRESOLVED`** | Original `/tmp/clareos-baselines/` and `/tmp/clareos-exports/` archives (`97ff18de...`, `3b9448d9...`) and original `16:47:21Z` SQLite backup files are absent across all container mounts, local directories, and upstream Git history. **Historical runtime SQLite backup state is unrecoverable from accessible sources**; a fresh Pre-`T0` baseline capture + external export is mandatory before `T0` edits begin. |
| **A2** | Establish authoritative `bun.lock` from upstream `ClareOS/ClareOS` | **`RESOLVED`** | Authoritative upstream `bun.lock` was verified directly on `ClareOS/ClareOS@main` (HEAD `0153d1167922e186c6816992eeca1d41405a05f0`, lockfile commit `3cd7100a213029e2832528fc49e8b6af4cb08a2d`): **`109,149` bytes**, SHA-256 **`4bc76aff36976ef5e6fef4d3243a7240dfc2ace6567f1122c1b733f2eee83231`**, with `0` `package.json` diffs. *(Operational next step once authorized: sync `/app/applet/bun.lock` from `bf8f31a1...` to upstream `4bc76aff...` before Pre-`T0` baseline capture.)* |

### Overall Verdict: **`PARTIALLY RESOLVED`**

---

## 2. A1 Findings — Baseline Recovery Investigation

### 2.1 Locations & Storage Mounts Searched
1. **Kernel & Mount Inspection (`/proc/mounts`):**
   - Only ephemeral container `overlay` (`/`, `/dev`, `/tmp`, `/var/log`) and `tmpfs` (`/dev/shm`) exist.
   - Zero persistent volumes, host bind-mounts, cloud buckets, or artifact store mounts exist (`/.aistudio` does not exist on disk).
2. **Container Filesystem Walk (`/app`, `/tmp`, `/var/tmp`, `/workspace`, `/home`, `/root`, excluding `node_modules`):**
   - Searched for `clareos-baselines`, `clareos-exports`, `clareos-pre-t0*`, `phase1fb-pre-t0*`, `clareos-phase1fb*`, `sqlite-backups`, `restore-verify`, `SHA256SUMS`, `*.tar.gz`, `*.zip`, `worker-manager.db*`, `local-kv.db*`, and `local-queue.db*`.
   - Checked `/app` siblings: `/app/.dev.pid`, `/app/control-plane-api`, `/app/cloudsql` (empty), `/app/cloud_sql_proxy`, `/app/start.sh`.
3. **Prior Audit Artifacts & Upstream GitHub History (`ClareOS/ClareOS`):**
   - Reviewed `PHASE_1F_B_PRE_T0_BASELINE_CERTIFICATION.md`, `PHASE_1F_B_PRE_T0_RECOVERY_SAFEGUARD_AUDIT.md`, `PHASE_1F_B_EXTERNAL_BASELINE_EXPORT_REPORT.md`, `PHASE_1F_B_EXPORT_RETRIEVAL_BRIDGE_REPORT.md`, and upstream `ClareOS/ClareOS` commit history up to `0153d1167922e186c6816992eeca1d41405a05f0`.

### 2.2 Original Archive Recovery Status

| Expected Artifact | Target SHA-256 & Size | Search Result | Status |
| :--- | :--- | :--- | :---: |
| `/tmp/clareos-baselines/phase1fb-pre-t0-20261214T164721Z/clareos-pre-t0-source.tar.gz` | `97ff18de51c8794ef2513665771a53ea5c381d2a8a9a64d45709770fab610b51` (`4,901,036 B`) | **Not found** in any mount, workspace dir, `/tmp`, or upstream repo | **UNRECOVERED** |
| `/tmp/clareos-exports/clareos-phase1fb-pre-t0-export-20261214T164721Z.tar.gz` | `3b9448d978f87a5e902089386745cdb4edcd097ab9eb092d36a5a632ab957b7f` (`10,024,301 B`) | **Not found** anywhere accessible (`PHASE_1F_B_EXPORT_RETRIEVAL_BRIDGE_REPORT.md` also recorded `FAILED` retrieval before container reset) | **UNRECOVERED** |
| Host/user-downloaded project `.zip` | N/A | **`0` `.zip` files** exist anywhere inside `/app`, `/tmp`, `/workspace`, `/home`, or `/root`; per prior reports UI ZIP exports contain snapshot sources only and exclude `bun.lock` and `/tmp` baselines | **NO RECOVERY MATERIAL** |

### 2.3 SQLite Backup Recovery Status & `.data/` Isolation

| Historical Backup (`16:47:21Z`) | Expected SHA-256 (`PRE_T0_BASELINE_CERTIFICATION.md`) | Found Anywhere Outside `.data/`? | Status |
| :--- | :--- | :---: | :---: |
| `sqlite-backups/worker-manager.db` (`1,933,312 B`) | `88d65f102d3c8553edd22c7c9ecae0c8d96b927a1c12d46b7be21c71780422ab` | **No** | **UNRECOVERABLE** |
| `sqlite-backups/local-kv.db` (`16,384 B`) | `3686c9b40aabad1442f241bd9145b003ac30ef1ce0d841165434d76552cb3a8d` | **No** | **UNRECOVERABLE** |
| `sqlite-backups/local-queue.db` (`20,480 B`) | `0b1bafaf54064537c5488193a8c166900789a0dba1e217e3b1d97f7395d91641` | **No** | **UNRECOVERABLE** |

**Distinction Against Current Container `.data/` (Untouched, Read-Only Verification):**
- Read-only `node:sqlite` (`{ readOnly: true }`) inspection of live `/app/applet/.data/` confirms those files are **freshly initialized container-boot databases** (`worker-manager.db` mtime `2026-12-14T18:26:05.318Z`, `94` tables with only `_wm_migrations = 38` rows; `local-kv.db` mtime `18:28:46.999Z`, `0` rows; `local-queue.db` mtime `18:28:47.000Z`, `0` rows). They were **not** modified, copied, or treated as historical backups.
- **Explicit Classification:** Because `/tmp` was wiped on container rebuild (`~18:26Z`), the original `2026-12-14T16:47:21Z` SQLite backup files and their historical runtime state are **unrecoverable from currently accessible sources**. *(Historical audit evidence in `PHASE_1F_B_PRE_T0_RECOVERY_SAFEGUARD_AUDIT.md:15` noted that those `16:47:21Z` backup files contained `0` user/session/encrypted-secret rows and `38` `_wm_migrations` rows, though the original binary `.db` snapshots cannot be restored unless an operator copied `/tmp/clareos-exports/` off-container externally.)*

### 2.4 Hash Verification, Recoverability Scope & Need for Fresh Baseline
- **Checksum Verification:** `0` matching files exist on container storage for `97ff18de...`, `3b9448d9...`, or the three historical SQLite SHA-256 digests (`NOT RECOVERABLE`). Conversely, all **`38/38` `migrations/*.sql`** files on disk match the baseline SHA-256 table byte-for-byte, and `package.json` (`2,687 B`, SHA-256 `cf1fbed86912f38bde86b82a471aa33139153e42a355cb7db2374bc14f1d8666`) matches upstream `ClareOS/ClareOS@main` byte-for-byte.
- **What Can Be Recovered:** All tracked application source (`src/`, `server.ts`), `migrations/0001`–`0038`, `scripts/`, `tests/`, `package.json`, workflows, and documentation exist intact on disk and in upstream `ClareOS/ClareOS@main`.
- **What Cannot Be Recovered:** The exact `16:47:21Z` `.tar.gz` bundles, command logs, and `16:47:21Z` SQLite online backup binaries.
- **Is a Fresh Baseline Necessary?** **Yes — mandatory.** Because `.git` is absent and `/tmp` baselines were wiped, a **fresh Pre-`T0` baseline snapshot + `SHA256SUMS` + non-secret SQLite backup** (plus immediate off-container export) **must** be captured *after* reconciling `/app/applet/bun.lock` with upstream and *before* editing any `T0` files (per `Sub-Approval A.1`).

---

## 3. A2 Findings — Authoritative Bun Lockfile Reconciliation

### 3.1 Upstream Repository & Commit Evidence (`ClareOS/ClareOS`)
Direct read-only queries against `https://api.github.com/repos/ClareOS/ClareOS` and `https://raw.githubusercontent.com/ClareOS/ClareOS/...` confirmed:
- **Default Branch:** **`main`** (last pushed `2026-12-14T18:24:46Z`).
- **`main` HEAD Commit:** **`0153d1167922e186c6816992eeca1d41405a05f0`** (`2026-12-14T18:24:45Z`, `"docs: add Phase 1F-B T0-T5 final integrity audit spec"`).
- **Latest `bun.lock` Commit on `main`:** **`3cd7100a213029e2832528fc49e8b6af4cb08a2d`** (`2026-12-03T02:59:00Z`, `"strengthen D1 migration safety and integrity"`).
- **All Active Branches Checked:**
  - `main` (`0153d1167922`) & `new` (`63dff333bd99`): `bun.lock` = `109,149` bytes, SHA-256 `4bc76aff36976ef5e6fef4d3243a7240dfc2ace6567f1122c1b733f2eee83231`
  - `fix/esbuild-vite-peer-dependency` (`6df8248516bf`) & `security/deployment-safety-remediation` (`45d795198408`): `109,133` bytes, SHA-256 `da329267b534ed6ac2d60517139524fa08216718242a016c9314c686c485bc07`
  - `fix/deployment-safety-remediation` / `fix/deployment-safety-verified` (`5b191c482c4b`): `122,603` bytes, SHA-256 `272b9085e42ed192df7b3606a124ac36d2271870712d438c2f1337cb7fcc4e7c`
  - Earliest lockfile commit `b0ef2875d444` (`2026-12-02T07:06:57Z`): `120,508` bytes, SHA-256 `133e08a7908df6e237bb37c295ae47359582f5ea0beb5f33e50beec691e8f7b9`
- **`package.json` Parity:** Upstream `main` `package.json` (`2,687` bytes, SHA-256 `cf1fbed86912f38bde86b82a471aa33139153e42a355cb7db2374bc14f1d8666`) is **100% byte-for-byte identical** to `/app/applet/package.json`, and upstream `bun.lock` `workspaces[""]` + `overrides` (`ws: "^8.23.1"`) have **`0` spec mismatches** against upstream `package.json`.

### 3.2 Lockfile Hash Comparison (Upstream vs Historical vs Current Container)

| Lockfile Source | Size (Bytes) | SHA-256 Digest | Matches Upstream `main`? | Origin / Explanation |
| :--- | ---: | :--- | :---: | :--- |
| **Upstream `ClareOS/ClareOS@main`** *(HEAD `0153d116...`, lock commit `3cd7100a...`)* | **`109,149`** | **`4bc76aff36976ef5e6fef4d3243a7240dfc2ace6567f1122c1b733f2eee83231`** | **YES (Authoritative)** | Committed Git lockfile (`"lockfileVersion": 2`, `configVersion: 1`) matching `package.json` (`cf1fbed8...`) |
| **Historical Container Capture** *(`2026-12-14T16:14:52Z`, `LOCKFILE_VERIFICATION_REPORT.md`)* | `109,452` | `0011ce1978168b4cf00810f5bc806a8b7e8f2f61ff88cf5cc8325caa29b82d90` | **NO** | Container-boot regenerated `bun.lock` created `33s` after snapshot hydration; never committed in `ClareOS/ClareOS` |
| **Current Container `/app/applet/bun.lock`** *(`2026-12-14T18:28:42Z`)* | `109,452` | `bf8f31a12960e348bbaab368ba20ab208952ee0dad962c078d9121e399bad47f` | **NO** | Freshly regenerated by container startup `65s` after `package.json` (`18:27:37Z`) |

**Direct Diff Analysis (Upstream `4bc76aff...` vs Local `bf8f31a1...`):**
- Unified diff produces **`396` diff lines** inside resolved `"packages"` entries only (e.g., `@babel/parser` `7.29.17→7.29.19`, `@codemirror/view` `6.44.2→6.44.3`, `@google/genai` `3.7.0→3.9.0`, `@lezer/html` `1.3.13→1.3.14`, `@noble/hashes` `2.4.0→2.5.0`).
- Neither container lockfile (`0011ce19...` nor `bf8f31a1...`) came from upstream Git; both resulted from the AI Studio host snapshot omitting `bun.lock`, forcing container startup to resolve caret (`^`) ranges freshly from npm.

### 3.3 CI Workflow Compatibility & ZIP Export Omission
- **CI Workflows Verified Byte-for-Byte Identical to Upstream `main`:**
  - `.github/workflows/ci.yml` (`00088501be05`), `deploy.yml` (`87fb4b1b1705`), `ci-build.yml` (`1c2c2b6baac5`), and `tests-and-migrations.yml` (`84b0662d7671`).
  - All four workflows pin **`bun-version: '1.4.4'`** and enforce **`bun install --frozen-lockfile`** (with `ci.yml:172` additionally requiring `test -f bun.lock`).
- **ZIP Export Omission:** Documented and reproduced in `PHASE_1F_B_LOCKFILE_VERIFICATION_REPORT.md` and `PHASE_1F_B_BUN_LOCKFILE_EXPORT_REPORT.md`: `.gitignore` does not ignore `bun.lock`, yet AI Studio's project ZIP/snapshot store excludes the container-generated `bun.lock` (`16:14:52Z` / `18:28:42Z` post-hydration creation confirms this).
- **Recommended Authoritative Lockfile Source:** Use **`https://raw.githubusercontent.com/ClareOS/ClareOS/main/bun.lock`** (commit `3cd7100a213029e2832528fc49e8b6af4cb08a2d` / `main` `0153d1167922e186c6816992eeca1d41405a05f0`, `109,149` bytes, SHA-256 **`4bc76aff36976ef5e6fef4d3243a7240dfc2ace6567f1122c1b733f2eee83231`**) when later authorized to replace the container-generated `/app/applet/bun.lock`.

---

## 4. Final Decision & Strict Stop Boundary

- **A1 Blocker (`Baseline & SQLite Backup Recovery`):** **`UNRESOLVED`** *(Historical `16:47:21Z` `.tar.gz` archives and SQLite backups cannot be recovered from any accessible source; requires an authorized fresh Pre-`T0` baseline capture + off-container export before `T0` edits begin.)*
- **A2 Blocker (`Authoritative Bun Lockfile`):** **`RESOLVED`** *(Authoritative upstream `bun.lock` verified byte-for-byte on `ClareOS/ClareOS@main`: `109,149` bytes, SHA-256 `4bc76aff36976ef5e6fef4d3243a7240dfc2ace6567f1122c1b733f2eee83231`; `/app/applet/bun.lock` remains untouched pending explicit authorization to restore it from upstream before the fresh Pre-`T0` capture.)*
- **Overall Verdict:** **`PARTIALLY RESOLVED`**

### Non-Mutation & Stop Confirmation
- **No `T0`–`T5` code, Migration `0039`, `package.json`, CI workflows, `.data/*`, or `bun.lock` files were modified.**
- **No new baseline archive was created, and no builds, installs, tests, SQL queries, migrations, or deployments were executed.**
- **Stopping cleanly here pending review and explicit authorization.**

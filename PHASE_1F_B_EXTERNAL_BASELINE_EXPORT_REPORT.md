# ClareOS Phase 1F-B — External Baseline Export & Verification Report

**Export Timestamp (UTC):** `2026-12-14T17:04:08Z`  
**Source Baseline Directory:** `/tmp/clareos-baselines/phase1fb-pre-t0-20261214T164721Z/`  
**Created Export Archive:** `/tmp/clareos-exports/clareos-phase1fb-pre-t0-export-20261214T164721Z.tar.gz`  
**Export Archive Checksum File:** `/tmp/clareos-exports/clareos-phase1fb-pre-t0-export-20261214T164721Z.tar.gz.sha256`  
**Verdict:** **`CONDITIONAL`**  

---

## Executive Summary & Verdict Rationale

- **Track A (Source Validation):** Passed `100%`. The original certified baseline in `/tmp/clareos-baselines/phase1fb-pre-t0-20261214T164721Z/` remains intact (`clareos-pre-t0-source.tar.gz`, `462/462` `SHA256SUMS`, all `13` logs, `restore-verify/`, and all `3` SQLite online backups verified unmodified).
- **Track B (Export Package Creation):** Passed `100%`. Created deterministic gzip tarball `clareos-phase1fb-pre-t0-export-20261214T164721Z.tar.gz` (`10,024,301` bytes / `~9.56 MiB`) packaging all `491` regular files (`490` checksummed files + `EXPORT_SHA256SUMS`) with `0` secret files.
- **Track C (Independent Extraction & Verification):** Passed `100%`. Independently extracted the archive into a separate temporary verification tree, verified all `490` files in `EXPORT_SHA256SUMS`, re-verified `clareos-pre-t0-source.tar.gz` and `restore-verify/` (`462/462`), verified all `3` SQLite backups (`PRAGMA integrity_check = ok`, `0` foreign-key violations, `38` applied migrations), and confirmed `0` secret files.
- **Track D / Verdict Reason (`CONDITIONAL`):** While the export package was created and independently verified clean, **the platform does not expose a native binary artifact-download mechanism for `.tar.gz` files from container `/tmp` storage**:
  - `Artifact Directory Path` (`/.aistudio/artifacts/...`) in the agent tool layer accepts UTF-8 text documents via `write_to_file` only, is not mounted inside the Linux container (`/.aistudio` does not exist on `/`), and cannot serialize a `10.0 MB` binary `.tar.gz` directly.
  - No external object-storage mount, artifact upload CLI, or export environment credentials exist inside the container.
  - Publishing the archive through `/app/applet/public/` or `server.ts` is prohibited by strict non-modification boundaries.
  - Because `/tmp/clareos-exports/` sits on container-ephemeral `overlay` storage until retrieved off-container by an operator, this task is rated **`CONDITIONAL`** (`package created and independently verified; direct downloadable artifact delivery remains unresolved in-environment`).

---

## Track A — Source Baseline Validation

Executed read-only against `/tmp/clareos-baselines/phase1fb-pre-t0-20261214T164721Z/` before assembling the export package:

| Source Component | Verification Check | Outcome | SHA-256 Digest |
| :--- | :--- | :---: | :--- |
| `clareos-pre-t0-source.tar.gz` | `sha256sum -c clareos-pre-t0-source.tar.gz.sha256` | **PASS (`OK`)** | `97ff18de51c8794ef2513665771a53ea5c381d2a8a9a64d45709770fab610b51` |
| `restore-verify/` (`462` tracked files) | `sha256sum -c ../SHA256SUMS --quiet` | **PASS (`462/462`)** | Manifest `SHA256SUMS`: `c82e21b4a5eb7c6fc9450ed773b5ee8f1f5cd6c72067399f94ce990611490141` |
| Live `/app/applet/` (`462` tracked files) | `sha256sum -c SHA256SUMS --quiet` | **PASS (`462/462`)** | Matches baseline byte-for-byte |
| `baseline-manifest.json` | File presence & hash | **PASS** | `286ebd885737923fb9479b0681434780fbbdfda274d8e319960e7f7b170ab281` |
| `baseline-inventory.md` | File presence & hash | **PASS** | `b7d7cc63cd485f0ab09d36ba86a3d475bb97bc21f6b84b99f685d2f66a006ef2` |
| `filelist.txt` | File presence & hash | **PASS** | `02f3ae05d17206c1765f7a5293b29f3855928552c31f61e0aed8bd4ffc7f5e1e` |
| `baseline-exitcodes.json` / `.txt` | File presence & hash | **PASS** | `f38f7999...` / `41f2689a...` |
| `logs/` (`13` files) | Directory inventory verified | **PASS (`13/13`)** | All batch JSONs, Vitest, build, dry-run, and health logs present |
| `sqlite-backups/worker-manager.db` | SHA-256 + `PRAGMA integrity_check` | **PASS (`ok`)** | `88d65f102d3c8553edd22c7c9ecae0c8d96b927a1c12d46b7be21c71780422ab` |
| `sqlite-backups/local-kv.db` | SHA-256 + `PRAGMA integrity_check` | **PASS (`ok`)** | `3686c9b40aabad1442f241bd9145b003ac30ef1ce0d841165434d76552cb3a8d` |
| `sqlite-backups/local-queue.db` | SHA-256 + `PRAGMA integrity_check` | **PASS (`ok`)** | `0b1bafaf54064537c5488193a8c166900789a0dba1e217e3b1d97f7395d91641` |
| `sqlite-backups/sqlite-backup-report.json` | File presence & hash | **PASS** | `11b2baa1ed2901658eed5144972e0d14f0597e772ca2c81a0db1bc13736de453` |

---

## Track B — Export Package Details & Contents

- **Archive Filename:** `clareos-phase1fb-pre-t0-export-20261214T164721Z.tar.gz`
- **Container Location:** `/tmp/clareos-exports/clareos-phase1fb-pre-t0-export-20261214T164721Z.tar.gz`
- **Archive Size:** `10,024,301` bytes (`~9.56 MiB`)
- **Archive SHA-256:** `3b9448d978f87a5e902089386745cdb4edcd097ab9eb092d36a5a632ab957b7f`
- **Packaging Command Style:** Deterministic archive (`tar --sort=name --owner=0 --group=0 --numeric-owner -czf`) rooted at `phase1fb-pre-t0-export-20261214T164721Z/`

### Packaged File Breakdown (`491` Regular Files / `558` Total Tar Entries)

| Path Group Inside `phase1fb-pre-t0-export-20261214T164721Z/` | File Count | Contents |
| :--- | ---: | :--- |
| Top-level manifests, source tarball & reports | `11` | `clareos-pre-t0-source.tar.gz`, `clareos-pre-t0-source.tar.gz.sha256`, `SHA256SUMS`, `baseline-manifest.json`, `baseline-inventory.md`, `filelist.txt`, `baseline-exitcodes.json`, `baseline-exitcodes.txt`, `PHASE_1F_B_PRE_T0_BASELINE_CERTIFICATION.md`, `PHASE_1F_B_PRE_T0_RECOVERY_SAFEGUARD_AUDIT.md`, `EXPORT_SHA256SUMS` |
| `logs/` | `13` | `batch1-results.json`, `batch2-test-result.json`, `batch3-results.json`, `dep_lockfile_dry_run.log`, `deploy_dry_run_production.log`, `deploy_dry_run_staging.log`, `local-health-check.json`, `migrations_parity_safety.log`, `production_build.log`, `ts_typecheck_lint.log`, `validate_docs.log`, `validate_wrangler.log`, `vitest_run.log` |
| `sqlite-backups/` | `4` | `worker-manager.db` (`1,933,312 B`), `local-kv.db` (`16,384 B`), `local-queue.db` (`20,480 B`), `sqlite-backup-report.json` *(transient `0`-byte `-wal` & `32K` `-shm` sidecars omitted)* |
| `restore-verify/` | `463` | Extracted `462` verified workspace files + `restore-verify/SHA256SUMS` |
| **Total Regular Files** | **`491`** | **`490` files checksummed in `EXPORT_SHA256SUMS` + `EXPORT_SHA256SUMS` itself** |

---

## Track C — Independent Export Verification Results

Executed against `/tmp/clareos-exports/clareos-phase1fb-pre-t0-export-20261214T164721Z.tar.gz` extracted cleanly into `/tmp/clareos-exports/verify-extract/` (subsequently removed after verification, leaving the original baseline untouched):

| Verification Step | Command / Method | Result |
| :--- | :--- | :--- |
| Export archive SHA-256 check | `sha256sum -c clareos-phase1fb-pre-t0-export-20261214T164721Z.tar.gz.sha256` | **`OK`** (`3b9448d978f87a5e902089386745cdb4edcd097ab9eb092d36a5a632ab957b7f`) |
| Full bundle manifest check | `sha256sum -c EXPORT_SHA256SUMS --quiet` inside extracted dir | **`EXPORT_ALL_FILES_SHA256_OK` (`490/490`)** |
| Embedded source tarball check | `sha256sum -c clareos-pre-t0-source.tar.gz.sha256` inside extracted dir | **`OK`** (`97ff18de...`) |
| Embedded restoration tree check | `sha256sum -c ../SHA256SUMS --quiet` inside extracted `restore-verify/` | **`EXPORT_RESTORE_VERIFY_462_OK` (`462/462`)** |
| Extracted `worker-manager.db` | `node:sqlite` `{ readOnly: true }`: `PRAGMA integrity_check`, `foreign_key_check`, table/migration counts | **`integrity: ok`**, `fkViolations: 0`, `94` tables, `38` applied migrations, SHA-256 `88d65f10...` |
| Extracted `local-kv.db` | `node:sqlite` `{ readOnly: true }`: `PRAGMA integrity_check`, `foreign_key_check` | **`integrity: ok`**, `fkViolations: 0`, SHA-256 `3686c9b4...` |
| Extracted `local-queue.db` | `node:sqlite` `{ readOnly: true }`: `PRAGMA integrity_check`, `foreign_key_check` | **`integrity: ok`**, `fkViolations: 0`, SHA-256 `0b1bafaf...` |
| Secret exclusion scan | `find ... -name '*.key' -o -name '*.secret' -o -name '*.pem' -o -name '.env*' -o -name '.dev.vars*'` | **`0` prohibited secret files** in staging & extracted trees |

---

## Track D — Downloadable Artifact Status & Post-Download Verification

### Platform Artifact Delivery Assessment

- **Current Container Path:** `/tmp/clareos-exports/clareos-phase1fb-pre-t0-export-20261214T164721Z.tar.gz` (plus `.sha256` sidecar).
- **Important Ephemerality Notice:** This archive is **NOT** externally backed up while sitting in `/tmp/clareos-exports/` (container-scoped `overlay` storage). It becomes durable only after you transfer/download it to your host workstation or persistent cloud/object storage.
- **Platform Constraint Observed:** This AI Studio environment does not mount `/.aistudio/artifacts/...` inside the container filesystem and `write_to_file` accepts UTF-8 text artifacts only (not binary `.tar.gz` streams), while no external bucket/upload environment variables or download endpoints exist without modifying workspace files (which is strictly prohibited). Operator retrieval from `/tmp/clareos-exports/` via container/host download or `scp`/session export is therefore required.

### Exact Export Identification Summary

- **Archive Filename:** `clareos-phase1fb-pre-t0-export-20261214T164721Z.tar.gz`
- **Archive Size:** `10,024,301` bytes (`~9.56 MiB`)
- **Archive SHA-256:** `3b9448d978f87a5e902089386745cdb4edcd097ab9eb092d36a5a632ab957b7f`

### Host Verification Instructions (After Saving Locally)

Once `clareos-phase1fb-pre-t0-export-20261214T164721Z.tar.gz` (and optionally `.sha256`) is saved on your host computer:

1. **Verify the archive SHA-256 checksum:**
   - **Linux / WSL:**
     ```bash
     sha256sum clareos-phase1fb-pre-t0-export-20261214T164721Z.tar.gz
     # Expected: 3b9448d978f87a5e902089386745cdb4edcd097ab9eb092d36a5a632ab957b7f
     ```
   - **macOS:**
     ```bash
     shasum -a 256 clareos-phase1fb-pre-t0-export-20261214T164721Z.tar.gz
     # Expected: 3b9448d978f87a5e902089386745cdb4edcd097ab9eb092d36a5a632ab957b7f
     ```
   - **Windows PowerShell:**
     ```powershell
     Get-FileHash .\clareos-phase1fb-pre-t0-export-20261214T164721Z.tar.gz -Algorithm SHA256
     # Expected Hash: 3B9448D978F87A5E902089386745CDB4EDCD097AB9EB092D36A5A632AB957B7F
     ```
2. **Verify the extracted bundle contents cleanly:**
   ```bash
   mkdir verify-clareos-export && tar -xzf clareos-phase1fb-pre-t0-export-20261214T164721Z.tar.gz -C verify-clareos-export
   cd verify-clareos-export/phase1fb-pre-t0-export-20261214T164721Z
   sha256sum -c EXPORT_SHA256SUMS
   sha256sum -c clareos-pre-t0-source.tar.gz.sha256
   (cd restore-verify && sha256sum -c ../SHA256SUMS --quiet)
   ```

---

## Track E — Non-Mutation Confirmation & Final Verdict

- **Original Baseline Unchanged:** Verified `clareos-pre-t0-source.tar.gz: OK` and all source files/logs/backups inside `/tmp/clareos-baselines/phase1fb-pre-t0-20261214T164721Z/` remain intact.
- **Workspace Unchanged:** Verified all `462` tracked files in `/app/applet/` match `SHA256SUMS` byte-for-byte (`WORKSPACE_462_UNCHANGED`).
- **Migrations & Code Untouched:** `38` SQL migrations (`0001`–`0038`) remain unchanged; Migration `0039` was not created or executed; `T0`–`T7` and `T8` were not touched.
- **Secrets Untouched & Excluded:** `.data/local-encryption.key` (`64 B`, mode `600`) and `.data/local-session.secret` (`65 B`, mode `600`) and `.data/*.db*` remain unmodified on disk and absent from the export package.
- **Sole New Workspace File:** `PHASE_1F_B_EXTERNAL_BASELINE_EXPORT_REPORT.md`.

### Verdict: **`CONDITIONAL`**

The export archive `clareos-phase1fb-pre-t0-export-20261214T164721Z.tar.gz` (`10,024,301` bytes, SHA-256 `3b9448d978f87a5e902089386745cdb4edcd097ab9eb092d36a5a632ab957b7f`) is created, complete (`491` regular files), secret-free (`0` prohibited files), and independently verified (`490/490` manifest hashes + `3/3` SQLite integrity checks passed), **but** direct browser/UI binary artifact download from the platform's artifact store is unsupported in this runtime, leaving operator download from `/tmp/clareos-exports/` required before container reset for durable external storage.

**Stop Boundary:** Work stops here. `T0`–`T7` and Migration `0039` remain unstarted.

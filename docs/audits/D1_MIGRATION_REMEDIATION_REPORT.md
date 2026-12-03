# ClareOS D1 Migration Remediation Report

This report documents every code, SQL migration, runtime runner, and regression-test change implemented during the `0001`–`0037` D1 audit and remediation pass.

---

## 1. Summary of Remediated Files

| File | Remediation Summary |
|---|---|
| `migrations/0005_identity_and_rbac.sql` | Removed `IF NOT EXISTS` on `organization_members_new` and `INSERT OR IGNORE`; added `_mig0005_expected` + `_mig0005_verify` `CHECK (actual_count = expected_count)` pre-drop and post-rename integrity checks before cleanup. |
| `migrations/0034_phaseD_catalog_template_promotion.sql` | Removed `IF NOT EXISTS` on `_mig0034_*` backup tables & `application_templates_new`; replaced `INSERT OR IGNORE` with strict `INSERT INTO` + `WHERE NOT EXISTS (SELECT 1 FROM <target> existing WHERE existing.id = b.id)` restore guard; split compound `UNION ALL` checks into single-row `INSERT`s for D1 compatibility; added 7-point `_mig0034_verify_integrity`; strengthened `trg_catalog_promo_validate_insert`, `trg_catalog_promo_validate_update`, and `trg_catalog_promo_events_immutable_delete`. |
| `migrations/0035_phaseD_integrity_closeout.sql` | Synchronized `trg_catalog_promo_validate_insert` and `trg_catalog_promo_validate_update` with the hardened 9-state lifecycle transition matrix, immutable `created_by_snapshot_json`, non-empty `TRIM(...)` checks, `published_at` validation, `target_template_id` consistency, and backed `application_templates` (`organization_id IS NULL`) + `application_template_versions` (`is_published = 1`) checks. |
| `src/worker/d1-bootstrap.ts` | Synced `MIGRATION_0034_REBUILD_APP_TEMPLATES`, `MIGRATION_0034_TABLES`, and `MIGRATION_0035_TABLES` with updated `0034`/`0035` SQL; upgraded runtime `0005` rebuild check to inspect both column presence and `'operator'` `CHECK` constraint, preserve `COALESCE(NULLIF(TRIM(custom_permissions_json), ''), '{}')`, and enforce pre/post count verification. |
| `scripts/migrate-d1.ts` | Hardened `inspectMigrationSqlSafety()` to block `PRAGMA foreign_keys = OFF|0|false`, `CREATE TABLE IF NOT EXISTS _mig\d{4}_*` / `*_new`, and `INSERT OR IGNORE` on staging/rebuild tables; wired safety checks into default CLI run; added `--remote` refusal guard, `--verify-local`, and `verifyLocalDatabaseIntegrity()` (`PRAGMA foreign_key_check` + leftover `_mig*`/`*_new` check). |
| `src/runtime/d1-sqlite.ts` | Updated `SUPERSEDED_MIGRATION_CHECKSUMS` for `0005`, `0034`, and `0035` so existing local `.data` databases upgrade seamlessly while rejecting unknown drift; added post-rebuild assertion rejecting leftover `_mig*` or `*_new` tables. |
| `tests/p0-p1-remediation.test.ts` & `tests/phaseD-security-integrity-closeout.test.ts` | Added regression tests covering hardened `inspectMigrationSqlSafety`, stale `_mig0034_*` backup abort, `0005` raw SQL + bootstrap `custom_permissions_json` preservation, and explicit 9-state promotion candidate transition matrix enforcement. |

---

## 2. Detailed Fixes

### 2.1 `0005_identity_and_rbac.sql` & Runtime Bootstrap Parity
- **Before:**
  - `CREATE TABLE IF NOT EXISTS organization_members_new` could silently reuse stale rows from a half-failed manual run.
  - `INSERT OR IGNORE INTO organization_members_new` could drop duplicate/invalid rows without failing.
  - Runtime bootstrap in `src/worker/d1-bootstrap.ts` checked only `!hasCustomPerms`, blindly initializing `custom_permissions_json` to `'{}'` even if the column already held values while the table still needed the `'operator'` `CHECK` constraint rebuild.
- **After:**
  - `0005` captures `COUNT(*)` in `_mig0005_expected`, creates `organization_members_new` strictly (without `IF NOT EXISTS`), copies all rows with strict `INSERT INTO`, verifies pre-drop and post-rename counts match `_mig0005_expected` via `_mig0005_verify CHECK (actual_count = expected_count)`, and drops `_mig0005_verify` and `_mig0005_expected` only after validation passes.
  - `src/worker/d1-bootstrap.ts` inspects both `hasCustomPerms` and `hasOperatorCheck` on `sqlite_master`, rebuilding whenever either is missing and preserving `COALESCE(NULLIF(TRIM(custom_permissions_json), ''), '{}')` when `hasCustomPerms` is true.

### 2.2 `0034` Retry Safety, Cascade Preservation & D1 Compatibility
- **Stale Backup Detection:** Removed `IF NOT EXISTS` from `_mig0034_template_versions_backup`, `_mig0034_template_proposals_backup`, `_mig0034_project_template_refs_backup`, and `application_templates_new`. Any pre-existing staging/backup table now aborts immediately (`SQLITE_ERROR: table ... already exists`) and rolls back the migration without touching production tables.
- **Strict Restore Without `INSERT OR IGNORE`:** Replaced `INSERT OR IGNORE` on `application_templates_new` with strict `INSERT INTO`. On child restoration (`application_template_versions` and `application_template_update_proposals`), replaced `INSERT OR IGNORE` with strict `INSERT INTO ... SELECT ... FROM _mig0034_*_backup b WHERE NOT EXISTS (SELECT 1 FROM <target> existing WHERE existing.id = b.id)` so:
  - Under `PRAGMA foreign_keys = ON` (Cloudflare D1 & Wrangler), `DROP TABLE application_templates` cascades child tables to 0 rows, so every backed-up row is inserted through full constraint validation.
  - Under `PRAGMA foreign_keys = OFF` (`LocalD1Database` / runtime SQLite outside a tx), existing identical PKs are preserved cleanly without triggering false unique violations.
- **7-Point Post-Restore Verification (`_mig0034_verify_integrity`):** Verifies pre-drop `templates_count`, post-restore `templates_count`, `versions_count`, `proposals_count`, `project_refs_count`, `orphan_versions = 0`, `orphan_proposals = 0`, and `orphan_project_refs = 0` via `CHECK (actual_count = expected_count)` before dropping `_mig0034_*` staging tables.
- **D1 Compound `SELECT` Limit Fix:** Wrangler local D1 testing caught `too many terms in compound SELECT: SQLITE_ERROR` on the 7-branch `UNION ALL` insert into `_mig0034_verify_integrity`. Converted all `UNION ALL` blocks in `0034` and `d1-bootstrap.ts` into separate single-row `INSERT INTO` statements.

### 2.3 `0034` & `0035` Promotion Candidate Trigger Hardening
- **Initial State Enforcement (`trg_catalog_promo_validate_insert`):** Restricted new rows strictly to pre-review states: `'candidate_created'`, `'validation_pending'`, `'validation_failed'`, `'ready_for_review'`. Enforced `create_new` vs `new_version` target template alignment and blocked superseded curator verifications.
- **Explicit 9-State Transition Matrix (`trg_catalog_promo_validate_update`):**
  - Terminal states (`published`, `rejected`, `withdrawn`, `stale`): strictly immutable.
  - `candidate_created` → `{candidate_created, validation_pending, validation_failed, ready_for_review, changes_requested, rejected, withdrawn, stale}`.
  - `validation_pending` → `{validation_pending, validation_failed, ready_for_review, changes_requested, rejected, withdrawn, stale}`.
  - `validation_failed` → `{validation_pending, validation_failed, ready_for_review, changes_requested, rejected, withdrawn, stale}`.
  - `ready_for_review` → `{validation_pending, validation_failed, ready_for_review, changes_requested, rejected, withdrawn, stale, published}`.
  - `changes_requested` → `{validation_pending, validation_failed, ready_for_review, changes_requested, rejected, withdrawn, stale}` (cannot regress to `candidate_created` or jump directly to `published`).
- **Null-Safe Publication Checks:** Verified non-empty `TRIM(...)` on `published_template_id`, `published_template_version_id`, `reviewed_by`, and `published_at`; `published_version_number >= 1`; `published_template_id IS NEW.target_template_id` in `new_version` mode; backed `application_templates` (`source_type = 'platform_catalog'`, `organization_id IS NULL`, `status = 'published'`, exact repository/commit/eval/verification/candidate match) and `application_template_versions` (`is_published = 1`, `organization_id IS NULL`, exact match).
- **Parent Repository Cascade Compatibility (`0034` & `0035`):** Updated `trg_catalog_promo_events_immutable_delete` in `0034` to require `AND EXISTS (SELECT 1 FROM catalog_repositories r WHERE r.id = OLD.catalog_repository_id)` so `DELETE FROM catalog_repositories` cascades cleanly regardless of trigger evaluation order.

### 2.4 Runner & CI Safeguards (`scripts/migrate-d1.ts`, `src/runtime/d1-sqlite.ts`)
- `npm run migrations:check` now enforces static SQL safety rules across all 37 files (blocking raw `PRAGMA foreign_keys = OFF`, unguarded `CREATE TABLE IF NOT EXISTS _mig*/*_new`, `INSERT OR IGNORE` on staging/rebuild tables, and unbacked `DROP TABLE`).
- `scripts/migrate-d1.ts` refuses `--remote` flags explicitly and runs `verifyLocalDatabaseIntegrity()` (`PRAGMA foreign_key_check` + leftover staging table scan) on `--apply-local` and `--verify-local`.
- `LocalD1Database` updates known prior checksums in `SUPERSEDED_MIGRATION_CHECKSUMS` for `0005`, `0034`, and `0035` while failing closed on any unknown checksum modification.

---

## 3. Related Documents
- [D1 Migration Audit](./D1_MIGRATION_AUDIT.md)
- [D1 Migration Dependency Map](./D1_MIGRATION_DEPENDENCY_MAP.md)
- [D1 Production Readiness Report](./D1_PRODUCTION_READINESS.md)

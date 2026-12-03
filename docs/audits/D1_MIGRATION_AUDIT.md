# ClareOS D1 Migration Comprehensive Audit (`0001`–`0037`)

**Scope:** All 37 SQL migrations in `migrations/` (`0001_initial.sql` through `0037_phaseE_integrity_closeout.sql`), runtime/CLI migration runners (`src/worker/d1-bootstrap.ts`, `src/runtime/d1-sqlite.ts`, `scripts/migrate-d1.ts`), Wrangler configuration (`wrangler.toml`), and deployment/CI pipelines (`scripts/cloudflare-deploy.ts`, `.github/workflows/ci.yml`).

**Safety Posture:** All live database tests were executed exclusively against **disposable local Wrangler D1 persistence directories** (`--local --persist-to /tmp/...`) and ephemeral in-memory Node SQLite instances. **No `--remote` or production D1 commands were executed.**

---

## 1. Phase 1 — Repository & Migration Inventory

### 1.1 Migration Manifest Integrity
- **Total migrations:** 37 files (`0001_initial.sql` through `0037_phaseE_integrity_closeout.sql`).
- **Numbering continuity:** Strictly contiguous `0001`–`0037`. Zero gaps, zero duplicate prefixes, zero duplicate filenames.
- **Canonical ordering & bootstrap parity:** `REQUIRED_MIGRATIONS` in `src/worker/d1-bootstrap.ts` matches `migrations/*.sql` 1:1 (verified by `npm run migrations:check` and `tests/d1-schema-readiness-and-registration.test.ts`).
- **Wrangler D1 bindings (`wrangler.toml`):**
  - Default (`production`): `binding = "DB"`, `database_name = "clareos-db"`, `migrations_dir = "migrations"`
  - Staging (`[env.staging]`): `binding = "DB"`, `database_name = "clareos-db-staging"`, `migrations_dir = "migrations"`
  - Preview (`[env.preview]`): `binding = "DB"`, `database_name = "clareos-db-preview"`, `migrations_dir = "migrations"`
  - All three environments enforce `DISABLE_RUNTIME_MIGRATIONS = "true"`, preventing isolate cold-starts from mutating production/staging/preview schemas automatically.
- **Tracking mechanisms & split-brain prevention:**
  - Wrangler CLI records applied filenames in `d1_migrations (id, name, applied_at)`.
  - Local Node SQLite (`LocalD1Database`) and runtime bootstrap record applied filenames, SHA-256 checksums, `status` (`applied` / `failed`), and `error_message` in `_wm_migrations`.
  - `getSchemaMigrationStatus()` in `src/worker/d1-bootstrap.ts` unions `d1_migrations` and `applied` `_wm_migrations` rows while checking for `failed` entries, ensuring `/api/health` and fail-closed middleware accurately detect partial or failed states without split-brain false negatives.

### 1.2 Structural & SQLite/D1 Compatibility Audit Across All 37 Files
- **Forward dependency order:** Every table, column, and index referenced by `FOREIGN KEY` constraints, `ALTER TABLE ... ADD COLUMN`, `CREATE INDEX`, or `CREATE TRIGGER` in migrations `0001`–`0037` is already created in an earlier statement or earlier migration. See [D1 Migration Dependency Map](./D1_MIGRATION_DEPENDENCY_MAP.md) for the full object-by-object map.
- **Cloudflare D1 `PRAGMA foreign_keys` transaction constraint:** Wrangler executes each migration file inside a transaction where `PRAGMA foreign_keys = ON` is enforced and `PRAGMA foreign_keys = OFF` is a silent no-op. Any migration that runs `DROP TABLE` on a parent table referenced by child tables with `ON DELETE CASCADE` or `ON DELETE SET NULL` **will trigger those cascade/set-null actions immediately on `DROP TABLE`**.
- **Cloudflare D1 `SQLITE_MAX_COMPOUND_SELECT` limit (discovered during Wrangler local D1 testing):** Cloudflare D1's local/remote SQLite engine enforces a strict compound `SELECT` (`UNION ALL`) term limit that rejected a 7-branch `INSERT INTO ... SELECT ... UNION ALL ...` verification block in our first revision of `0034` (`too many terms in compound SELECT: SQLITE_ERROR`). Replacing compound `UNION ALL` chains with individual single-row `INSERT INTO` statements eliminated the failure completely.
- **Duplicate/overlapping indexes noted (benign, low-priority):**
  - `0029` created `idx_catalog_eval_running_lock` on `catalog_evaluation_runs(catalog_repository_id, repository_commit_sha) WHERE evaluation_status = 'running'`, and `0030` added `idx_catalog_eval_repo_running_lock` on `catalog_evaluation_runs(catalog_repository_id) WHERE evaluation_status = 'running'`. Both are non-conflicting (`0030` tightens concurrency to one running evaluation per repository).
  - `0034` recreated `idx_app_templates_builtin_slug`, `idx_app_templates_org_slug`, and `idx_app_templates_org_status` after rebuilding `application_templates` (expected, since `DROP TABLE` removed the `0027` indexes).

---

## 2. Phase 2 — Critical Migration `0005_identity_and_rbac.sql` Audit

### 2.1 Why Rebuild Was Required
In `0001_initial.sql`, `organization_members.role` is constrained with:
```sql
role TEXT NOT NULL CHECK (role IN ('super_admin', 'org_admin', 'developer', 'viewer'))
```
Migration `0005` introduces the `'operator'` role and the `custom_permissions_json` column (`TEXT NOT NULL DEFAULT '{}'`). Because SQLite does not support `ALTER TABLE ... DROP CONSTRAINT` or `ALTER TABLE ... ALTER COLUMN` to widen an existing `CHECK` constraint, rebuilding `organization_members` is strictly necessary when upgrading a pre-`0005` schema.

### 2.2 Findings Before Remediation
1. **Inbound FK safety:** Cross-referencing all 37 migrations confirmed **zero tables reference `organization_members` via foreign keys** (all tenant membership relationships use `organizations` and `users` directly). Therefore, dropping and renaming `organization_members` cannot trigger downstream `ON DELETE CASCADE` or `ON DELETE SET NULL` data loss.
2. **Column & constraint parity:** `organization_members_new` preserved all original columns (`id`, `organization_id`, `user_id`, `role`, `invited_by`, `created_at`, `updated_at`), `UNIQUE(organization_id, user_id)`, and original FKs (`organizations(id) ON DELETE CASCADE`, `users(id) ON DELETE CASCADE`, `users(id) ON DELETE SET NULL`), while widening `role` to include `'operator'` and adding `custom_permissions_json`.
3. **Indexes recreated:** `idx_org_members_org` and `idx_org_members_user` are recreated via `CREATE INDEX IF NOT EXISTS`.
4. **SQL retry/masking defects found:**
   - `0005_identity_and_rbac.sql` used `CREATE TABLE IF NOT EXISTS organization_members_new` and `INSERT OR IGNORE INTO organization_members_new`, which could silently restore stale rows from an interrupted table or silently discard rows violating constraints, with no row-count verification before/after `DROP TABLE organization_members`.
   - `src/worker/d1-bootstrap.ts` runtime fallback for `0005` previously checked only whether `custom_permissions_json` was missing and hard-coded `'{}'`, risking loss of custom permissions if a table had `custom_permissions_json` while lacking the `'operator'` role constraint.

---

## 3. Phase 3 — Critical Migration `0034` (+ `0027` & `0035`) Audit

### 3.1 `0027_phase2i_application_templates.sql` Baseline
`0027` is strictly additive: creates `application_templates`, `application_template_versions`, `application_template_update_proposals`, and appends five `template_*` columns onto `worker_projects` (`template_id REFERENCES application_templates(id) ON DELETE SET NULL`, `template_version_id REFERENCES application_template_versions(id) ON DELETE SET NULL`, plus metadata columns).
- **Finding:** `0027` contains no `DROP TABLE` and does not rebuild any existing tables. However, the FK links created in `0027` make `application_templates` a parent table to `application_template_versions` (`ON DELETE CASCADE`), `application_template_update_proposals` (`ON DELETE CASCADE`), and `worker_projects` (`ON DELETE SET NULL`).

### 3.2 `0034_phaseD_catalog_template_promotion.sql` Findings
1. **FK Cascade Preservation (`PRAGMA foreign_keys = ON`):** Because D1 executes migrations in a transaction with `PRAGMA foreign_keys = ON` (ignoring `PRAGMA foreign_keys = OFF`), `DROP TABLE application_templates` immediately fires `ON DELETE CASCADE` on `application_template_versions` and `application_template_update_proposals` and `ON DELETE SET NULL` on `worker_projects.template_id`. `0034`'s backup-and-restore strategy for `_mig0034_template_versions_backup`, `_mig0034_template_proposals_backup`, and `_mig0034_project_template_refs_backup` is sound in architecture—**except** for the safety defects below.
2. **Stale Backup & `INSERT OR IGNORE` Hazard (Remediated):**
   - `0034` previously used `CREATE TABLE IF NOT EXISTS` for `_mig0034_template_versions_backup`, `_mig0034_template_proposals_backup`, `_mig0034_project_template_refs_backup`, and `application_templates_new`. If stale staging tables existed from an interrupted manual attempt, `CREATE TABLE IF NOT EXISTS` would silently skip creating fresh backups and restore stale rows.
   - `0034` previously used `INSERT OR IGNORE` on `application_templates_new`, `application_template_versions`, and `application_template_update_proposals`, masking potential constraint errors and omitting post-restore row-count or orphan FK assertions.
   - Furthermore, when executed via `LocalD1Database` (where `PRAGMA foreign_keys = OFF` is set outside the transaction before `DROP TABLE`), `application_template_versions` and `application_template_update_proposals` are *not* cascade-deleted on `DROP TABLE`. Strict `INSERT INTO` without `WHERE NOT EXISTS` fails on duplicate PKs unless guarded safely by `WHERE NOT EXISTS (SELECT 1 FROM <target> existing WHERE existing.id = b.id)`, which skips only identical already-present PKs without masking constraint errors!
3. **Template Publication & Lifecycle Transition Validation Gaps (`0034` & `0035`, Remediated):**
   - `trg_catalog_promo_validate_insert` allowed candidates to be inserted in non-initial states such as `changes_requested`, `rejected`, `withdrawn`, or `stale`, and lacked explicit `create_new` vs `new_version` structural enforcement in `0034`.
   - `trg_catalog_promo_validate_update` did not enforce an explicit per-source-state transition matrix (e.g., preventing `changes_requested -> candidate_created` backward regression), did not lock `created_by_snapshot_json` immutability, did not check `TRIM(...) != ''` / `published_at` non-empty on publish, and did not reject `published_template_id != target_template_id` when `promotion_mode = 'new_version'`.
   - `trg_catalog_promo_events_immutable_delete` in `0034` only checked `catalog_template_promotion_candidates`, blocking `DELETE FROM catalog_repositories` cascades when SQLite evaluated row deletions before `0035` replaced the trigger.

---

## 4. Phase 4 — Critical Migration `0036` (+ `0037`) Audit

### 4.1 `0036_phaseE_guided_installations.sql`
`0036` creates `application_installations`, `application_installation_secrets`, and `application_installation_events` cleanly with `CREATE TABLE IF NOT EXISTS` and partial unique indexes (`idx_app_installs_org_idem`, `idx_app_installs_active_project_env`).
- **Key dependencies:** References `organizations`, `application_templates` (`ON DELETE SET NULL`), `application_template_versions` (`ON DELETE SET NULL`), `worker_projects` (`ON DELETE SET NULL`), `cloudflare_accounts` (`ON DELETE SET NULL`), and `users` (`ON DELETE SET NULL`).
- **Audit result:** Additive only; zero rebuild hazards; all referenced tables exist prior to `0036`.

### 4.2 `0037_phaseE_integrity_closeout.sql`
`0037` closes DB-level enforcement on Phase E tables with 7 triggers:
- `trg_app_installs_validate_insert`: enforces same-org `project_id` and `cloudflare_account_id`, validates `template_id`/`template_source_type` ownership, matches `template_version_id`/`version_number`/`checksum_sha256`, and blocks direct `INSERT` in `installed` state.
- `trg_app_installs_lifecycle_guard`: preserves SQLite `ON DELETE SET NULL` cascades on `project_id`, `cloudflare_account_id`, `template_id`, `template_version_id`, `confirmed_by`, `created_by`, and `updated_by` while blocking org reassignment, cross-org references, terminal `installed`/`cancelled` mutations, invalid state transitions, and marking `installed` without a `Success` deployment + `succeeded` health check.
- `trg_app_install_secrets_validate_insert` / `_update` & `trg_app_install_events_validate_insert` / `_immutable_update` / `_immutable_delete`: enforce same-org consistency and append-only event protection while still allowing cascading deletes when parent `application_installations` or `organizations` are deleted.
- **Audit result:** Verified cleanly under Wrangler local D1 and Vitest closeout tests; no remediation changes required to `0036` or `0037`.

---

## 5. Related Documents
- [D1 Migration Dependency Map](./D1_MIGRATION_DEPENDENCY_MAP.md)
- [D1 Migration Remediation Report](./D1_MIGRATION_REMEDIATION_REPORT.md)
- [D1 Production Readiness Report](./D1_PRODUCTION_READINESS.md)

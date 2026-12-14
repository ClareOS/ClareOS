# Phase 1F-B.0.1 — Migration 0039 Design Corrections Audit

> **Document Classification:** STRICTLY DESIGN ONLY — **NOT EXECUTED / NOT IMPLEMENTED**  
> **Supersedes / Corrects:** `PHASE_1F_B0_MIGRATION_0039_ARCHITECTURE_DESIGN.md` (which returned `CONDITIONAL PASS` architecture direction and `NO-GO` implementation readiness)  
> **Scope & Repository Boundary:** ClareOS Main Application Repository (`migrations/0001`–`0038`, `src/worker/*`, `src/integrations/cloudflare/oauth/*`, `scripts/migrate-d1.ts`, `wrangler.toml`, `tests/*`)  
> **Compatibility Baseline:** Completed Phase 1F-A (1F-A.2 through 1F-A.9)  
> **Mutation Guard:** Zero application source files, existing SQL migrations (`migrations/0001`–`0038`), `src/worker/d1-bootstrap.ts`, `wrangler.toml`, workflows, secrets, environment variables, or databases were modified, and **zero proposed SQL statements were executed** against any SQLite or D1 database.

---

## Epistemic Labeling Legend

- **`[VERIFIED FACT]`**: Directly observed in repository files, exact line numbers, schemas, or read-only checks.
- **`[STATIC DESIGN ANALYSIS]`**: Deterministic logical/SQLite semantics inferred directly from schema constraints, trigger execution rules, and source inspection without running proposed DDL/DML.
- **`[PROPOSED DESIGN]`**: Corrected Migration 0039 DDL, triggers, backfill/reconciliation, locking protocol, RBAC gates, and Phase 1F-B runtime specifications (**not executed / not implemented**).
- **`[UNVERIFIED ASSUMPTION]`**: Operational, upstream Cloudflare OAuth provider, or external environment assumption requiring runtime validation or staging verification.

---

## 1. Executive Summary

- **`[VERIFIED FACT]`**: `PHASE_1F_B0_MIGRATION_0039_ARCHITECTURE_DESIGN.md` established the right high-level architecture — preserving `cloudflare_accounts` as the organization-scoped canonical anchor (saving all 24 downstream foreign keys across 21 tables), introducing `cloudflare_oauth_connection_accounts` as an N:M junction table, storing first-class provenance/discrepancy columns on connections/accounts/links/pending rows, and deploying a D1 Compare-And-Swap (CAS) distributed refresh lease.
- **`[STATIC DESIGN ANALYSIS]`**: However, re-audit confirms why B.0 previously scored `NO-GO` for implementation readiness — six material design defects (`F-01` through `F-06`) and three unresolved product decisions blocked safe execution:
  1. **`F-01` (Refresh Lease & Timeout Safety):** `CloudflareApiClient.refreshOAuthToken()` (`src/worker/cloudflare-api.ts:537-579`) and sibling OAuth HTTP calls lack `AbortController` timeouts; B.0 used a short `30s` lease, checked `< 5s` TTL only *after* upstream return, lacked explicit renewal abort handling, lacked `EXISTS` + TTL fencing on every statement, and lacked a transport-timeout/ambiguous-rotation failure matrix.
  2. **`F-02` (Scope Metadata & Provenance Backfill Gaps):** B.0 Group F (`PHASE_1F_B0_MIGRATION_0039_ARCHITECTURE_DESIGN.md:364-589`) left `extra_scopes_json`, `rejected_scopes_json`, `lost_scopes_json`, and `cloudflare_oauth_pending` typed columns unbackfilled, used `ORDER BY updated_at DESC LIMIT 1` (`:454, 469`) for multi-account `granted_features_json` / `missing_scopes_json`, dropped `permission_probe_json` checks when setting `workers_read_verified`, omitted discrepancy arrays from `needs_user_attention`, and discarded conflicting evidence.
  3. **`F-03` (Tenant Isolation & SQLite Composite FK `SET NULL` Trap):** B.0 Group D (`:267, 283-284`) added single-column FKs on `oauth_states` and `cloudflare_oauth_pending`, allowing cross-org target references. Naively switching to SQLite composite `FOREIGN KEY (organization_id, target_account_id) ... ON DELETE SET NULL` would **fail at parent delete time** because `organization_id` is `NOT NULL` and SQLite attempts to nullify every column in a composite `SET NULL` FK. The corrected design uses table rebuilds (`*_new` pattern compliant with `scripts/migrate-d1.ts:33-85`) with **`ON DELETE NO ACTION`** composite FKs plus selective **`BEFORE DELETE`** parent triggers that clear only `target_account_id` / `target_connection_id`.
  4. **`F-04` (Primary Pointer & Junction Synchronization Deadlock Avoidance):** B.0 relied on application `DB.batch()` discipline rather than DB-level consistency between `cloudflare_accounts.oauth_connection_id` and `cloudflare_oauth_connection_accounts.is_primary_for_account`. Because SQLite fires triggers per statement (not at `COMMIT`), mutual write triggers deadlock/fail. The corrected design implements an **acyclic, one-way-sync trigger architecture** (`cloudflare_oauth_connection_accounts` `AFTER` triggers sync `cloudflare_accounts.oauth_connection_id`, while `cloudflare_accounts` `BEFORE` triggers perform read-only invariant checks) plus exact 2-step `BEFORE DELETE ON cloudflare_oauth_connections` ordering.
  5. **`F-05` (Historical Secondary Link Reconciliation):** B.0 made secondary `authorized_account_ids_json` backfill optional (`:274, 822`). B.0.1 elevates idempotent, resumable historical reconciliation (`oauth_reconciliation_runs` + `oauth_reconciliation_issues`) to a mandatory Phase 1F-B cutover gate preserving raw source evidence.
  6. **`F-06` (Complete Encryption Inventory & Fail-Closed Retirement):** B.0 prose claimed "15 distinct tables" (`:775`) while listing 18 rows across **17 tables**, left `key_version` unverified on 4 tables, and missed the fail-open SQL catch in `listRowsSafe()` (`src/worker/services/encryption-rotation.ts:118-128`). B.0.1 verifies all **17 encrypted tables (24 column pairs)** plus **2 transient KV ciphertexts** and specifies fail-closed `retireLegacyD1AutoKey()` gating.
- **`[PROPOSED DESIGN]`**: All three B.0 Section 16 product decisions are resolved cleanly (`Decision 1`: explicit admin promotion, no auto-failover; `Decision 2`: unified `/api/accounts/oauth/*` + `cloudflare_oauth_connections` via gradual compatibility migration; `Decision 3`: scoped org-admin sanitized metadata visibility with separate promotion authorization exceeding `accounts.read`).
- **Assessment Preview**: With all `F-01`–`F-06` defects corrected and all 3 decisions applied, **Design Readiness Verdict = `PASS`** for **design completeness** (subject strictly to completing the Section 16 Implementation Prerequisites before production cutover).

---

## 2. Repository Evidence and Inspected File Paths

| Category | Verified File Path | Key Lines / Verified Evidence |
| :--- | :--- | :--- |
| Previous Audit | `/PHASE_1F_B0_MIGRATION_0039_ARCHITECTURE_DESIGN.md` | Lines `1-985` (Groups A–G draft SQL `:196-672`, B.0 lock `:693-768`, encryption table `:775-800`, backfill `:815-835`, Section 16 decisions `:905-940`, verdict `:948`) |
| Schema Migrations | `/migrations/0001_initial.sql` | `cloudflare_accounts` (`:75-107`, `UNIQUE(organization_id, cf_account_id)` `:103`, `created_by` nullable `:100`), `oauth_states` (`:109-123`, `organization_id NOT NULL` `:111`), `users` (`:12-13`), `worker_bindings` (`:206-208`) |
| Schema Migrations | `/migrations/0004_platform_extensions.sql`, `/migrations/0005_identity_and_rbac.sql`, `/migrations/0007_jwt_rotation.sql` | `project_git_triggers` (`0004:19-21`), `alert_webhooks` (`0004:84-86`), `user_oauth_states` (`0005:135-136`), `worker_proxy_mappings` (`0004:4-5`, `0007:1-2`) |
| Schema Migrations | `/migrations/0013_platform_integrations.sql` | `cloudflare_accounts` OAuth/probe cols (`:24-28`), `cloudflare_oauth_pending` (`:30-49`, `organization_id NOT NULL` `:32`) |
| Schema Migrations | `/migrations/0014_central_broker_integration.sql`, `/migrations/0015_broker_hardening.sql` | `broker_installations` (`0014:16-20`, `0015:6-9`), `broker_oauth_states` (`0014:37-41`), `broker_oauth_pending` (`0014:78-82`), unused `refresh_lock_id`/`refresh_lock_until` on `cloudflare_accounts` (`0015:18-19`) |
| Schema Migrations | `/migrations/0017_cloudflare_oauth_integrations.sql`, `/migrations/0018_phase1_reliability_and_reconciliation.sql` | `oauth_states` extensions (`0017:3-7`), `cloudflare_accounts.oauth_connection_id` (`0017:9`), `cloudflare_oauth_connections` (`0017:12-45`, `user_id NOT NULL` `:15`), `project_git_triggers.encrypted_github_token` (`0018:21-22`) |
| Schema Migrations | `/migrations/0020`–`0022`, `/migrations/0036`–`0038` | `cloudflare_turnstile_configs` (`0020:3-19`, PK `organization_id`, `key_version` `:9`), `ai_provider_credentials` (`0021:3-24`, `key_version` `:14`), `project_build_runners` (`0022:26-42`, `key_version` `:37`), `application_installation_secrets` (`0036:85-97`, `key_version` `:92`), `0037` update triggers (`0037:219-232`), `0038` permission profiles (`0038:5-44`) |
| Migration Safety & Bootstrap | `/scripts/migrate-d1.ts`, `/src/worker/d1-bootstrap.ts` | `inspectMigrationSqlSafety()` (`scripts/migrate-d1.ts:12-87`, `_new` rules `:33-83`), 38 `REQUIRED_MIGRATIONS` (`d1-bootstrap.ts:4-43`) |
| OAuth Scope & Credentials | `/src/integrations/cloudflare/oauth/scope-response.ts`, `/src/worker/services/credentials.ts`, `/src/worker/cloudflare-api.ts` | `resolveCloudflareTokenScopeResponse`, `performOAuthTokenRefresh()` (`credentials.ts:237-430`), `exchangeOAuthCode`/`refreshOAuthToken`/`getOAuthUserInfo`/`revokeOAuthToken`/`getAccountWorkersSubdomain` (`cloudflare-api.ts:500-639`, missing timeouts `:510-617`, `listWorkerScripts` `:624` supports `signal`) |
| OAuth Routes & RBAC | `/src/worker/routes/cloudflare-integrations.ts`, `/src/worker/routes/accounts.ts`, `/src/worker/types.ts` | `sanitizeConnectionForClient` (`:481-578`), `/refresh` (`:2548-2906`), `/disconnect` (`:2909-2990`), `/revoke` (`:2993-3127`), `accounts.ts` pending `scopeMetadata` (`:1815-1859`), `[CONSUMED]` pending (`:2332`), `disconnect` (`:3505-3675`), `delete` (`:3677-3721`), RBAC `Role` & `PermissionKey` (`types.ts:1-140`) |
| Encryption, Cleanup & Crypto Consumers | `/src/worker/services/encryption-rotation.ts`, `/src/worker/services/auth-cleanup.ts`, `/src/worker/routes/auth.ts`, `/src/worker/routes/broker.ts`, `/src/worker/services/broker-installation.ts` + 10 service files | `listRowsSafe` fail-open (`encryption-rotation.ts:118-128`), 7 covered vs 10 omitted tables (`:130-535`), `retireLegacyD1AutoKey` (`:544-598`), `auth.ts` KV ciphertexts (`mfa_pending` `:1659-1667`, `oauth_exchange` `:3045, 3071, 3616, 3693`), `broker.ts` (`:1343, 1795`), `broker-installation.ts` (`:694-826` lock precedent, `:1012-1047` `[REVOKED]`) |

---

## 3. Original B.0 Design Assumptions

The table below audits the implicit and explicit assumptions made in `PHASE_1F_B0_MIGRATION_0039_ARCHITECTURE_DESIGN.md`:

| # | Original B.0 Assumption | Location in B.0 | Verification Status | Consequence & Required Correction |
| :--- | :--- | :--- | :--- | :--- |
| A1 | `refreshOAuthToken()` returns or fails promptly well inside a `30s` lock (`WAIT_MAX_MS = 8s`). | `PHASE_1F_B0`:693-768 | **Refuted (`[VERIFIED FACT]`)** | `cloudflare-api.ts:556` passes no `AbortController` timeout. Under Cloudflare Worker CPU/wall wait or hung upstream sockets, a single attempt can exceed `30s` and drop lease ownership before commit. Corrected in **F-01** (`45s` lease, `12s` upstream abort, `15s` proactive renewal, abort on renewal loss). |
| A2 | Pre-0039 accounts hold consistent JSON scope arrays and reliable `status`/`authorized_features_json` per connection. | `PHASE_1F_B0`:447-475, 570 | **Refuted (`[VERIFIED FACT]`)** | B.0 Group F ignores `extra_scopes_json`, `rejected_scopes_json`, `lost_scopes_json`, `cloudflare_oauth_pending.accounts_json.scopeMetadata`, invalid JSON (`json_valid`), and `permission_probe_json`, and picks an arbitrary row via `LIMIT 1`. Corrected in **F-02**. |
| A3 | Nullable `REFERENCES target(id) ON DELETE SET NULL` suffices for `oauth_states` and `cloudflare_oauth_pending`. | `PHASE_1F_B0`:267, 283-284 | **Refuted (`[STATIC DESIGN ANALYSIS]`)** | Single-column FKs permit cross-org target injection. Switching to composite `ON DELETE SET NULL` breaks SQLite deletes because `organization_id` is `NOT NULL`. Corrected in **F-03** via table rebuild + composite `ON DELETE NO ACTION` + selective `BEFORE DELETE` triggers. |
| A4 | Application `DB.batch()` discipline alone will keep `cloudflare_accounts.oauth_connection_id` and `is_primary_for_account` synchronized. | `PHASE_1F_B0`:672 | **Refuted (`[STATIC DESIGN ANALYSIS]`)** | Any route, cleanup job, manual query, or partial path missing the sync update silently diverges the two pointers. Corrected in **F-04** using acyclic DB triggers and deterministic delete ordering. |
| A5 | Historical overwritten links inside `authorized_account_ids_json` can be left to an optional background job. | `PHASE_1F_B0`:274, 822 | **Refuted (`[STATIC DESIGN ANALYSIS]`)** | Leaving secondary links unpopulated violates multi-connection visibility immediately after cutover. Corrected in **F-05** as a mandatory idempotent, resumable cutover gate with quarantine logging. |
| A6 | All encrypted columns live in 15 tables, and verifying those covered in `encryption-rotation.ts` makes key retirement safe. | `PHASE_1F_B0`:775-800 | **Refuted (`[VERIFIED FACT]`)** | Actual inventory is **17 D1 tables (24 column pairs) + 2 KV paths**, and `listRowsSafe()` (`:118-128`) silently returns `[]` on SQL error. Corrected in **F-06** with complete 17-table verification/rotation and fail-closed retirement. |
| A7 | Cloudflare Workers isolates run on independent clocks within standard NTP drift (`< 1s`), and D1 `BEGIN IMMEDIATE` transactions serialize writes reliably. | `PHASE_1F_B0`:52, 693-768 | **`[UNVERIFIED ASSUMPTION]`** | Acceptable operational premise for Cloudflare Workers + D1 provided lease TTL (`45s`) >> clock skew + transaction duration and all multi-statement commits use `DB.batch()` fencing predicates. |

---

## 4. F-01 through F-06 Findings and Corrected Designs

### F-01 — Refresh Lease Expiry, Upstream Timeout Handling, Renewal Failure, Fencing, and Failure Matrix

#### Original Defect
- **`[VERIFIED FACT]`**: `PHASE_1F_B0_MIGRATION_0039_ARCHITECTURE_DESIGN.md:693-768` specified `LOCK_TTL_SECONDS = 30`, `WAIT_MAX_MS = 8_000`, checked `< 5_000` remaining TTL only *after* `cf.refreshOAuthToken()` returned (`:754`), and did not bound upstream fetch calls or define ambiguous-rotation recovery when Cloudflare times out.
- **`[VERIFIED FACT]`**: `CloudflareApiClient.refreshOAuthToken()` (`src/worker/cloudflare-api.ts:537-579`), `exchangeOAuthCode()` (`:510`), `getOAuthUserInfo()` (`:582`), and `revokeOAuthToken()` (`:608`) call `this.fetchFn(...)` directly with **no `AbortController` timeout signal**.

#### Root Cause
- Unbounded upstream HTTP calls against `dash.cloudflare.com/oauth2/token` can outlive a `30s` lease, causing Isolate 2 to acquire a new lease (`refresh_lock_until <= now`) and burn or rotate the single-use Cloudflare refresh token concurrently with Isolate 1. Checking lease TTL *after* `refreshOAuthToken()` also fails to catch stalled pre-commit probes or missing `refresh_lock_until > :now` guards during commit.

#### Corrected Design (`[PROPOSED DESIGN]`)
1. **Explicit Timeout & Lease Budget:**
   - `UPSTREAM_REFRESH_TIMEOUT_MS = 12_000` enforced via `AbortController` inside `refreshOAuthToken()` (plus `12_000` on `exchangeOAuthCode`, `5_000` on `getOAuthUserInfo`, `8_000` on `revokeOAuthToken`). **Zero automatic HTTP retries** on `refreshOAuthToken()` inside a lease so a timed-out `POST` cannot double-spend a rotating refresh token.
   - `OPTIONAL_PROBE_TIMEOUT_MS = 6_000` passed via `{ signal }` to `getAccountWorkersSubdomain()` / `listWorkerScripts()` (`cloudflare-api.ts:624`).
   - `LOCK_TTL_SECONDS = 45` (`>= 2x` worst-case single refresh + D1 commit = `12s + 6s + D1`).
   - `LEASE_RENEWAL_THRESHOLD_MS = 15_000`, `WAIT_MAX_MS = 10_000`.
2. **Mandatory `extendRefreshLease()` with Hard Abort:**
   - Before optional post-refresh probes (`quick-connect`) and again if `remainingTtlMs < 15_000` prior to commit, execute:
     ```sql
     UPDATE <target_table>
        SET refresh_lock_until = :extendedLockUntil,
            updated_at = :nowIso
      WHERE id = :targetId
        AND organization_id = :orgId
        AND refresh_lock_id = :lockId
        AND refresh_lock_until > :nowIso
        AND status NOT IN ('revoked', 'disconnected');
     ```
   - If `res.meta?.changes !== 1`, **immediately abort without writing tokens** (`409 / OAUTH_REFRESH_LEASE_LOST`).
3. **Time-Bounded Pre-Commit Fencing Across Every `DB.batch()` Statement:**
   - Every secondary statement (`cloudflare_accounts`, `cloudflare_oauth_connection_accounts`) MUST require:
     ```sql
     AND EXISTS (
       SELECT 1 FROM <target_table> t
        WHERE t.id = :targetId
          AND t.organization_id = :orgId
          AND t.refresh_lock_id = :lockId
          AND t.refresh_lock_until > :commitNowIso
          AND t.status NOT IN ('revoked', 'disconnected')
     )
     ```
   - The final statement on `<target_table>` MUST enforce `WHERE id = :targetId AND organization_id = :orgId AND refresh_lock_id = :lockId AND refresh_lock_until > :commitNowIso AND status NOT IN ('revoked', 'disconnected')` and clear `refresh_lock_id = NULL, refresh_lock_until = NULL`. Verify `batchResults[last].meta?.changes === 1`.
4. **Upstream Failure Classification:**
   - HTTP `400`/`401`/`403` (`invalid_grant`, revoked client/token): fenced commit `status = 'expired'`, `scope_confirmed_by_provider = 0`, `needs_user_attention = 1`, release lock. Existing encrypted tokens may remain for diagnostic audit or wait for reauth (never treated as active per 1F-A.6).
   - HTTP `429`/`5xx`, `AbortError` timeout, or socket error: upstream token rotation state is **ambiguous**. Fenced commit `status = 'error'`, **preserve** existing `encrypted_access_token`, `encrypted_refresh_token`, `token_expires_at`, and `key_version`, set `needs_user_attention = 1`, release lock, and audit-log `cloudflare_integration.refresh_ambiguous_failure`.

#### Evidence Supporting the Correction
- **`[VERIFIED FACT]`**: `src/worker/cloudflare-api.ts:537-579` confirms zero timeout handling; `src/runtime/d1-sqlite.ts:192-215` (cited in B.0 `:52, 757`) confirms zero-row `UPDATE` does not roll back earlier statements in a `DB.batch()`.

#### Required Tests
- Abort/timeout simulation on `refreshOAuthToken` (> `12s` fake timer) triggers fenced `'error'` preservation without deleting encrypted tokens or releasing lock before abort.
- Renewal failure test (`refresh_lock_id` stolen before `extendRefreshLease`) aborts cleanly with `409 OAUTH_REFRESH_LEASE_LOST` and zero token overwrites.
- Expired-lease fencing test (`refresh_lock_until <= commitNowIso`) ensures `batchResults[last].meta.changes === 0` leaves zero rows mutated across accounts, junction, and connection.

#### Remaining Limitations
- **`[UNVERIFIED ASSUMPTION]`**: Because Cloudflare OAuth `/oauth2/token` and D1 have no distributed 2-phase commit, if Cloudflare rotates a single-use refresh token and then the connection drops or the Worker hits an unrecoverable D1 timeout before Step 7 commits, the old stored refresh token is invalidated upstream. On the next user-triggered or scheduled refresh, Cloudflare returns `400 invalid_grant` and ClareOS deterministically marks the connection `'expired'` for reauthorization.

---

### F-02 — Scope Metadata, Pending Provenance, and Deterministic Aggregated Backfill

#### Original Defect
- **`[VERIFIED FACT]`**: B.0 Group F (`:364-589`):
  - Never backfilled `extra_scopes_json`, `rejected_scopes_json`, or `lost_scopes_json` (leaving all `'[]'`).
  - Never backfilled `cloudflare_oauth_pending` typed columns (`requested_scopes_json`, `scope_grant_status`, `scope_response_provenance`, `scope_confirmed_by_provider`, `needs_user_attention`, `missing_scopes_json`, `extra_scopes_json`, `rejected_scopes_json`) from `accounts_json.scopeMetadata` written by `accounts.ts:1815-1859`.
  - Aggregated connection `granted_features_json` and `missing_scopes_json` via `ORDER BY a.updated_at DESC LIMIT 1` (`:447-475`), silently dropping discrepancies from other linked accounts.
  - Set `workers_read_verified = CASE WHEN a.status = 'connected' THEN 1 ELSE 0 END` (`:570`), ignoring `permission_probe_json`.
  - Computed `needs_user_attention` without checking discrepancy arrays or malformed JSON (`json_valid = 0`), and dropped conflicting evidence.

#### Root Cause
- B.0 treated SQL backfill (`F2`–`F5`) as approximate display caching instead of deterministic provenance preservation across multi-account connections and pending JSON envelopes.

#### Corrected Design (`[PROPOSED DESIGN]`)
1. **Normalize Legacy Status Enums First:** Map `'partial'` -> `'provider_confirmed_partial'` and `'unknown_omitted'` -> `'omitted_identical_inferred'` on `cloudflare_accounts` before computing provenance.
2. **Strict `scope_confirmed_by_provider` Rule:** Set `1` **ONLY** when `scope_response_provenance = 'provider_explicit'` (and for operational accounts/connections/links, **also** `status = 'connected'` / `link_status = 'active'`). Never set `1` for `'omitted_inferred'`, `'explicit_empty'`, `'provider_invalid'`, or `'unknown'`.
3. **Conservative `cloudflare_oauth_pending` Typed Column Backfill:** For pending rows where `json_valid(accounts_json) = 1 AND json_type(accounts_json) = 'object' AND json_type(accounts_json, '$.scopeMetadata') = 'object'`, extract `requestedScopes`, `scopeGrantStatus`, `provenance`, `scopeConfirmedByProvider`, `needsUserAttention`, `missingRequestedScopes`, `extraGrantedScopes`, and `rejectedProviderScopes` into the new typed columns. Rows with `consumed_at IS NOT NULL` remain forced to `needs_user_attention = 0` / non-active; rows with malformed `accounts_json` are quarantined in `oauth_reconciliation_issues` and flagged `scope_response_provenance = 'unknown', needs_user_attention = 1`.
4. **Deterministic Multi-Account Connection Reconciliation (SQL + Mandatory TypeScript Reconciler):**
   - Replace `ORDER BY updated_at DESC LIMIT 1`: SQL `F3` computes `scope_grant_status` by strict conservative minimum rank across linked non-broker OAuth accounts (including `'unknown_unconfirmed'` / `'unknown'` as rank `0` when an account row exists with null/unrecognized status), and leaves complex JSON set unions (`missing_scopes_json`, `extra_scopes_json`, `rejected_scopes_json`, `lost_scopes_json`, and canonical `granted_features_json`) to the mandatory idempotent TypeScript reconciler (**F-05**) calling `evaluateGrantedFeatureAccess()` + `JSON.parse()` with `try/catch`.
5. **Truthful `workers_read_verified` from `permission_probe_json`:**
   - Set `workers_read_verified = 1` **ONLY** when `a.status = 'connected'` AND `json_valid(a.permission_probe_json) = 1` AND `json_extract(a.permission_probe_json, '$.capabilities.workers.state') = 'granted'`. Default to `0` otherwise.
6. **Non-Destructive Conflict & Malformed-JSON Handling:**
   - Force `needs_user_attention = 1` if `status != 'connected'`, `scope_grant_status != 'provider_confirmed_full'`, `scope_confirmed_by_provider = 0`, any `json_valid(...) = 0`, or any of `missing`/`extra`/`rejected`/`lost` arrays has `json_array_length(...) > 0`.
   - When connection-level vs account-level scope metadata conflict (e.g., `c.granted_scopes_json` diverges from `a.granted_scopes_json`), never overwrite without trace: record full before/after evidence in `oauth_reconciliation_issues` and summary metadata in `scope_discrepancy_summary_json` on the connection/link.

#### Evidence Supporting the Correction
- **`[VERIFIED FACT]`**: `src/worker/routes/accounts.ts:1815-1830` proves `cloudflare_oauth_pending.accounts_json` packs `{ accounts, scopeMetadata }` with all 8 fields; `src/integrations/cloudflare/oauth/scope-response.ts` defines canonical `evaluateGrantedFeatureAccess` and `resolveCloudflareTokenScopeResponse`.

#### Required Tests
- Backfill test seeding `'partial'`, `'unknown_omitted'`, invalid JSON in `granted_scopes_json`/`accounts_json`, multi-account connections with mismatched `missing_scopes_json`, `permission_probe_json` both `'granted'` and `'denied'`, and conflicting connection/account scope snapshots. Assert zero silent drops, `workers_read_verified = 0` when probe absent/denied, `needs_user_attention = 1` on any discrepancy or malformed JSON, and issue row created in `oauth_reconciliation_issues`.

#### Remaining Limitations
- Pre-1F-A historical rows where `extra_scopes_json`/`rejected_scopes_json` were never persisted before Migration 0039 cannot recover discarded upstream token strings retroactively; they accurately report `'[]'` + `needs_user_attention = 1` if provenance is `'unknown'` or `'omitted_inferred'`.

---

### F-03 — Tenant Isolation on `oauth_states` and `cloudflare_oauth_pending` + SQLite Composite FK Fix

#### Original Defect
- **`[VERIFIED FACT]`**: B.0 Group D (`:267, 283-284`) specified:
  - `ALTER TABLE oauth_states ADD COLUMN target_account_id TEXT REFERENCES cloudflare_accounts(id) ON DELETE SET NULL;`
  - `ALTER TABLE cloudflare_oauth_pending ADD COLUMN target_account_id TEXT REFERENCES cloudflare_accounts(id) ON DELETE SET NULL;`
  - `ALTER TABLE cloudflare_oauth_pending ADD COLUMN target_connection_id TEXT REFERENCES cloudflare_oauth_connections(id) ON DELETE SET NULL;`
  These single-column FKs check only `id`, permitting Org A's pending/state row to target Org B's `cloudflare_accounts.id` or `cloudflare_oauth_connections.id`.

#### Root Cause & Critical SQLite Constraint (`[STATIC DESIGN ANALYSIS]`)
1. **SQLite `ALTER TABLE ADD COLUMN` cannot declare a table-level composite `FOREIGN KEY (organization_id, target_account_id)`** — adding composite FKs requires an explicit `*_new` table rebuild. (`grep` across all 38 migrations confirms **zero** tables have foreign keys referencing `oauth_states` or `cloudflare_oauth_pending`, so rebuilding both tables touches zero downstream FKs and complies with `scripts/migrate-d1.ts:33-85` without `PRAGMA foreign_keys = OFF`.)
2. **SQLite Composite `ON DELETE SET NULL` Failure Mode:** Both `oauth_states.organization_id` (`0001_initial.sql:111`) and `cloudflare_oauth_pending.organization_id` (`0013_platform_integrations.sql:32`) are **`NOT NULL`**. In SQLite, `FOREIGN KEY (organization_id, target_account_id) REFERENCES cloudflare_accounts(organization_id, id) ON DELETE SET NULL` attempts to set **both** `organization_id = NULL` AND `target_account_id = NULL` whenever the parent `cloudflare_accounts` row is deleted — immediately raising `NOT NULL constraint failed` and **breaking parent account/connection deletion!**

#### Corrected Design (`[PROPOSED DESIGN]`)
1. **Rebuild `oauth_states` (`oauth_states_new`) and `cloudflare_oauth_pending` (`cloudflare_oauth_pending_new`)** using `scripts/migrate-d1.ts`-compliant rules (no `CREATE TABLE IF NOT EXISTS *_new`, strict `INSERT INTO`, explicit pre/post row-count validation in `_mig0039_expected_counts`):
   - Include composite tenant-isolated FKs with **`ON DELETE NO ACTION`** (default `MATCH SIMPLE`: when nullable `target_account_id` or `target_connection_id` is `NULL`, SQLite skips the composite FK check; when non-null, `organization_id` MUST match the parent's `organization_id`!):
     ```sql
     FOREIGN KEY (organization_id, target_account_id)
       REFERENCES cloudflare_accounts(organization_id, id) ON DELETE NO ACTION,
     FOREIGN KEY (organization_id, target_connection_id)
       REFERENCES cloudflare_oauth_connections(organization_id, id) ON DELETE NO ACTION
     ```
   - Add table `CHECK` on `oauth_states`: `CHECK (NOT (flow_source = 'accounts' AND target_connection_id IS NOT NULL))` and `CHECK (NOT (flow_source = 'integrations' AND target_account_id IS NOT NULL))`.
2. **Selective Parent `BEFORE DELETE` Nullification Triggers** (replaces `ON DELETE SET NULL` safely while keeping `organization_id NOT NULL` intact):
   - `BEFORE DELETE ON cloudflare_accounts`: `UPDATE oauth_states SET target_account_id = NULL WHERE target_account_id = OLD.id;` and `UPDATE cloudflare_oauth_pending SET target_account_id = NULL WHERE target_account_id = OLD.id;`
   - `BEFORE DELETE ON cloudflare_oauth_connections`: `UPDATE oauth_states SET target_connection_id = NULL WHERE target_connection_id = OLD.id;` and `UPDATE cloudflare_oauth_pending SET target_connection_id = NULL WHERE target_connection_id = OLD.id;`
3. **Deterministic Legacy Polymorphic `oauth_states` Scrub/Migration During Copy:**
   - For historical `flow_source = 'accounts'` rows carrying a legacy `target_connection_id` (which held an account ID pre-0039):
     - If matching a same-org `cloudflare_accounts.id`: move to `target_account_id`, set `target_connection_id = NULL`.
     - If cross-org or orphaned: log anomaly in `oauth_reconciliation_issues`, clear `target_account_id = NULL, target_connection_id = NULL`, and if `consumed_at IS NULL`, fail-close the unconsumed state (`consumed_at = COALESCE(consumed_at, :migNow), code_verifier_encrypted = '[QUARANTINED]', code_verifier_iv = ''`).
   - For historical `flow_source = 'integrations'` rows carrying `target_connection_id`: preserve only if matching a same-org `cloudflare_oauth_connections.id`; otherwise quarantine and fail-close unconsumed state.
4. **Immutability Triggers:** `BEFORE UPDATE` triggers on both tables forbid mutating `organization_id`, `user_id`, or setting cross-flow targets once created.

#### Evidence Supporting the Correction
- **`[VERIFIED FACT]`**: `migrations/0001_initial.sql:111` and `migrations/0013_platform_integrations.sql:32` confirm `organization_id TEXT NOT NULL`; `scripts/migrate-d1.ts:33-85` documents the exact `*_new` rebuild rules.

#### Required Tests
- Cross-org `oauth_states` and `cloudflare_oauth_pending` insert (`Org A` state + `Org B` `target_account_id` or `target_connection_id`) fails with `FOREIGN KEY constraint failed`.
- Deleting parent `cloudflare_accounts` or `cloudflare_oauth_connections` row with referencing `oauth_states` and `cloudflare_oauth_pending` succeeds cleanly without `NOT NULL constraint failed`, clearing only `target_*_id` while keeping `organization_id` intact.
- Dirty-DB migration test verifying polymorphic `flow_source = 'accounts'` + cross-org legacy `target_connection_id` scrubs/quarantines unconsumed states safely.

#### Remaining Limitations
- None at DB layer; Phase 1F-B handlers in `accounts.ts` and `cloudflare-integrations.ts` must migrate writes to populate `target_account_id` vs `target_connection_id` explicitly (dropping polymorphic `target_connection_id` writes for `flow_source = 'accounts'`).

---

### F-04 — Primary Pointer & Junction Synchronization (`cloudflare_accounts.oauth_connection_id` <-> `is_primary_for_account`)

#### Original Defect
- **`[VERIFIED FACT]`**: B.0 (`:672`) relied strictly on application `DB.batch()` updates to keep `cloudflare_accounts.oauth_connection_id` and `cloudflare_oauth_connection_accounts.is_primary_for_account = 1` aligned, adding no DB-level invariant check or `CHECK` forbidding inactive primary links.

#### Root Cause & SQLite Deadlock Avoidance (`[STATIC DESIGN ANALYSIS]`)
- If `cloudflare_accounts` triggers update `cloudflare_oauth_connection_accounts` **and** `cloudflare_oauth_connection_accounts` triggers update `cloudflare_accounts`, SQLite's statement-level trigger execution creates circular updates or fails mid-statement during parent deletion (`BEFORE DELETE` clearing `oauth_connection_id` before junction flags are cleared).
- Furthermore, in B.0 `G2`, `BEFORE DELETE ON cloudflare_oauth_connections` ran `UPDATE cloudflare_accounts SET oauth_connection_id = NULL` directly; with mutual triggers enabled, clearing `oauth_connection_id` while `is_primary_for_account = 1` still exists on the junction row would raise a `RAISE(ABORT)`!

#### Corrected Design (`[PROPOSED DESIGN]`) — Acyclic One-Way Synchronization
1. **Junction Row Active-Primary `CHECK`:** On `cloudflare_oauth_connection_accounts`:
   ```sql
   CHECK (NOT (is_primary_for_account = 1 AND link_status IN ('disconnected', 'revoked', 'superseded')))
   ```
   Paired with partial unique index `idx_cf_oauth_conn_accts_primary_acct ON cloudflare_oauth_connection_accounts(cloudflare_account_id) WHERE is_primary_for_account = 1`.
2. **Junction -> Account One-Way Synchronization Triggers (Write `cloudflare_accounts.oauth_connection_id` only when changed):**
   - `AFTER INSERT` (`WHEN NEW.is_primary_for_account = 1`): set `cloudflare_accounts.oauth_connection_id = NEW.connection_id` where `id = NEW.cloudflare_account_id AND oauth_connection_id IS NOT NEW.connection_id`.
   - `AFTER UPDATE OF is_primary_for_account, link_status`:
     - When `NEW.is_primary_for_account = 1`: set `cloudflare_accounts.oauth_connection_id = NEW.connection_id` where `IS NOT NEW.connection_id`.
     - When `OLD.is_primary_for_account = 1 AND NEW.is_primary_for_account = 0`: set `cloudflare_accounts.oauth_connection_id = NULL` ONLY if `oauth_connection_id = OLD.connection_id` AND no replacement `is_primary_for_account = 1` row exists for that account.
   - `AFTER DELETE` (`WHEN OLD.is_primary_for_account = 1`): guarded by `AND EXISTS (SELECT 1 FROM cloudflare_accounts a WHERE a.id = OLD.cloudflare_account_id)` (so `ON DELETE CASCADE` from deleting `cloudflare_accounts` itself is a safe no-op!), set `oauth_connection_id = NULL` if still pointing to `OLD.connection_id`.
3. **Read-Only Invariant Triggers on `cloudflare_accounts` (`BEFORE INSERT` & `BEFORE UPDATE OF oauth_connection_id, auth_type, connection_origin, organization_id`) — NEVER Write Back to Junction:**
   - When `NEW.oauth_connection_id IS NOT NULL`: require `auth_type = 'oauth'`, `COALESCE(connection_origin, 'direct') != 'broker'`, same-org connection exists, **AND** `EXISTS (SELECT 1 FROM cloudflare_oauth_connection_accounts j WHERE j.connection_id = NEW.oauth_connection_id AND j.cloudflare_account_id = NEW.id AND j.organization_id = NEW.organization_id AND j.is_primary_for_account = 1 AND j.link_status NOT IN ('disconnected', 'revoked', 'superseded'))`.
   - When `NEW.oauth_connection_id IS NULL`: require `NOT EXISTS (SELECT 1 FROM cloudflare_oauth_connection_accounts j WHERE j.cloudflare_account_id = NEW.id AND j.is_primary_for_account = 1)`.
4. **Deadlock-Free `BEFORE DELETE ON cloudflare_oauth_connections` Ordering:**
   - Step 1: Mark affected `cloudflare_accounts` (`WHERE oauth_connection_id = OLD.id`) `status = 'disconnected'`, scrub token/feature fields, **leaving `oauth_connection_id` untouched for Step 2**.
   - Step 2: Update `cloudflare_oauth_connection_accounts SET is_primary_for_account = 0, link_status = 'revoked' WHERE connection_id = OLD.id AND is_primary_for_account = 1` -> fires the junction `AFTER UPDATE` trigger, which cleanly sets `cloudflare_accounts.oauth_connection_id = NULL` (passing the `cloudflare_accounts` `BEFORE UPDATE` check with zero active `is_primary_for_account = 1` rows!).
   - Step 3: SQLite deletes `cloudflare_oauth_connections` and `ON DELETE CASCADE` drops non-primary junction links cleanly.

#### Evidence Supporting the Correction
- **`[STATIC DESIGN ANALYSIS]`**: Write flow is strictly DAG (`junction -> account`), while `account -> junction` is read-only `RAISE(ABORT)` validation, proving cycle-freedom under SQLite recursive triggers.

#### Required Tests
- Direct SQL `UPDATE cloudflare_accounts SET oauth_connection_id = ...` without a backing `is_primary_for_account = 1` junction row aborts.
- Setting `is_primary_for_account = 1` while `link_status = 'revoked'` aborts via `CHECK`.
- Deleting a connection (directly or via `DELETE FROM users`) cascades cleanly, clears `oauth_connection_id = NULL`, preserves sibling connections' junction rows, and leaves `cloudflare_accounts` + downstream 21 tables intact.
- Deleting a `cloudflare_accounts` row cascades junction rows without re-entering `cloudflare_accounts`.

#### Remaining Limitations
- Application code promoting Connection B over Connection A in one `DB.batch()` must still execute: (1) demote Connection A's junction row (`is_primary_for_account = 0, link_status = 'superseded'` or `'active'` if secondary standby), then (2) promote/upsert Connection B's junction row (`is_primary_for_account = 1, link_status = 'active'`), because partial unique index `WHERE is_primary_for_account = 1` allows at most one primary row per account at every statement boundary.

---

### F-05 — Mandatory, Idempotent, Resumable Historical Secondary Connection Reconciliation

#### Original Defect
- **`[VERIFIED FACT]`**: B.0 (`:274, 822`) deferred reconciliation of overwritten secondary accounts inside `cloudflare_oauth_connections.authorized_account_ids_json` to an optional background TypeScript job without run tracking, quarantine tables, or validation gates.

#### Root Cause
- Prior to Migration 0039, Connection A's `authorized_account_ids_json` could contain `[cf_acct_1, cf_acct_2]` while `cloudflare_accounts.oauth_connection_id` for `cf_acct_2` was overwritten by Connection B. Without deterministic reconciliation at cutover, Connection A remains missing from `cloudflare_oauth_connection_accounts` for `cf_acct_2`.

#### Corrected Design (`[PROPOSED DESIGN]`)
1. **Dedicated Reconciliation Tracking & Quarantine Tables (Added to Migration 0039):**
   - `oauth_reconciliation_runs(id, run_type, status, cursor, processed_connections, created_links, repaired_links, issues_recorded, started_at, completed_at, error_message)`
   - `oauth_reconciliation_issues(id, run_id, organization_id, source_table, source_id, cf_account_id, issue_code, raw_evidence_json, resolution_status, created_at)`
2. **Mandatory Cutover Procedure (Idempotent, Resumable, Non-Destructive):**
   - Never mutates or truncates raw `authorized_account_ids_json` / `authorized_accounts_json`.
   - Cursor-paginates all `cloudflare_oauth_connections` rows by `ORDER BY id ASC`:
     - Parses `authorized_account_ids_json` (and `authorized_accounts_json` for display metadata) with `try/catch JSON.parse`.
     - Validates each `cf_account_id` against `/^[0-9a-f]{32}$/i` and normalizes `LOWER(cf_account_id)`.
     - Looks up `cloudflare_accounts` by `(organization_id, LOWER(cf_account_id))`.
     - If found: inserts missing junction rows with **`is_primary_for_account = 0`** and truthful `link_status` (`c.status` mapped to junction enum, or `'superseded'` if account is currently `api_token`/`broker` or points to another primary connection), using `ON CONFLICT(connection_id, cloudflare_account_id) DO NOTHING`.
     - If malformed JSON, invalid hex ID, duplicate conflicting IDs, or missing `cloudflare_accounts` row: records an idempotent issue row in `oauth_reconciliation_issues` (`'MALFORMED_AUTH_ACCOUNTS_JSON'`, `'INVALID_CF_ACCOUNT_ID'`, `'MISSING_ORG_ACCOUNT_ANCHOR'`, `'PROVENANCE_CONFLICT'`) with raw evidence preserved.
   - Verifies post-run SQL invariant queries (zero active primary pointers lacking junction row; zero primary links on inactive statuses) before marking `oauth_reconciliation_runs.status = 'completed'`.

#### Evidence Supporting the Correction
- **`[VERIFIED FACT]`**: `src/worker/routes/cloudflare-integrations.ts:2159, 2187` confirms prior callbacks wrote `authorized_account_ids_json` across multiple accounts while clobbering `cloudflare_accounts.oauth_connection_id`.

#### Required Tests
- Seed Connection A authorizing `[cf_1, cf_2]` where `cf_2` was later overwritten by Connection B, plus Connection C with malformed JSON `'not-json'` and an unknown `cf_3` ID. Run reconciler **twice** consecutively: verify 1 secondary `is_primary_for_account = 0` row created for `(Connection A, cf_2)`, zero duplicate rows on run 2, raw `authorized_account_ids_json` preserved intact, and 2 deterministic issue rows recorded in `oauth_reconciliation_issues`.

#### Remaining Limitations
- Resumed/historical secondary accounts that no longer have a row in `cloudflare_accounts` (e.g., hard-deleted via `DELETE /api/accounts/:id`) remain quarantined in `oauth_reconciliation_issues` rather than auto-creating empty `cloudflare_accounts` rows without account names/inventory.

---

### F-06 — Complete Encryption Inventory & Fail-Closed Key Retirement

#### Original Defect
- **`[VERIFIED FACT]`**:
  - B.0 prose stated `"15 distinct tables"` (`PHASE_1F_B0_MIGRATION_0039_ARCHITECTURE_DESIGN.md:775`) while listing 18 rows across **17 tables** (`project_git_triggers` split across 2 rows), left 4 `key_version` columns marked `*(check col)*` (`:795-798`), and missed ephemeral KV ciphertexts.
  - `src/worker/services/encryption-rotation.ts:118-128` (`listRowsSafe`) catches **all** D1/SQLite query errors and returns `[]`. Because `retireLegacyD1AutoKey()` (`:544-598`) only checks `report.ok` (`failedRecords.length === 0`), a missing table, schema error, or omitted table causes `retireLegacyD1AutoKey()` to delete `_wm_system_secrets.auto_encryption_key` and `APP_KV` `system:auto_encryption_key` while secrets remain encrypted under the retired key!
  - `project_git_triggers.encrypted_github_token` + 9 other encrypted tables are omitted from `verifyAllEncryptedSecrets()` and `rotateAllEncryptedSecrets()`.

#### Root Cause
- Incomplete schema enumeration across Migrations `0013`–`0036` and fail-open exception swallowing in `listRowsSafe()`.

#### Corrected Design (`[PROPOSED DESIGN]`)
1. **Authoritative Inventory:** All **17 D1 tables (24 encrypted column pairs)** + **2 transient KV keys** verified directly from `migrations/0001`–`0038` and `src/` (full 8-column table in **Section 9**).
2. **Verified `key_version` Columns:** All 4 previously unverified tables (`cloudflare_turnstile_configs`, `ai_provider_credentials`, `project_build_runners`, `application_installation_secrets`) **DO have `key_version TEXT NOT NULL DEFAULT 'v1'`** (`0020:9`, `0021:14`, `0022:37`, `0036:92`). Note also that `cloudflare_turnstile_configs` uses **`organization_id` as its `PRIMARY KEY`** (no `id` column — `0020:4`).
3. **Fail-Closed `verifyAllEncryptedSecrets()` & `retireLegacyD1AutoKey()`:**
   - Replace `listRowsSafe()` silent catch with explicit table-manifest coverage: every expected table in the 17-table registry MUST query cleanly (or if an environment is intentionally pre-migration, report missing/failed table query in `failedRecords` and `tableCoverageComplete: false`).
   - Refuse `retireLegacyD1AutoKey()` unless `report.ok === true` AND `report.verifiedTables.length === 17` AND zero table query failures occurred.
   - Preserve sentinel invariants: skip `[CONSUMED]` / `[REVOKED]` (with explicit sentinel checks for `oauth_states`, `cloudflare_oauth_pending`, `broker_oauth_states`, `broker_oauth_pending`, `broker_installations`, plus `user_oauth_states` where `consumed_at IS NOT NULL`) without crashing on legacy non-null IVs.
   - Note on `application_installation_secrets`: `0037_phaseE_integrity_closeout.sql:219-232` (`trg_app_install_secrets_validate_update`) permits updating `encrypted_value`, `value_iv`, `key_version`, and `updated_at` while blocking `organization_id`/`installation_id`/`secret_name` mutations — `rotateAllEncryptedSecrets()` updates only those allowed columns cleanly.

#### Evidence Supporting the Correction
- **`[VERIFIED FACT]`**: Verified via `migrations/0020:3-9`, `0021:3-14`, `0022:26-37`, `0036:85-97`, `0037:219-232`, `src/worker/services/encryption-rotation.ts:118-598`, `src/worker/routes/auth.ts:1659-1667, 3045-3071`, `src/worker/routes/broker.ts:1343, 1795`, `src/worker/services/broker-installation.ts:1012-1047`, and `src/worker/routes/accounts.ts:2332`.

#### Required Tests
- Rotate + verify + retire test populating every single one of the **17 D1 tables / 24 column pairs**, including `[CONSUMED]` and `[REVOKED]` sentinels with stale IVs, `cloudflare_turnstile_configs` keyed by `organization_id`, and `application_installation_secrets` under `0037` update triggers.
- Negative fail-closed test injecting a SQL failure on one encrypted table and asserting `retireLegacyD1AutoKey()` throws and leaves `_wm_system_secrets` + `APP_KV` untouched.

#### Remaining Limitations
- Ephemeral KV ciphertexts (`mfa_pending:${userId}` 600s TTL; `oauth_exchange:${hash}` 120s TTL) are not listed by D1 rotation; keep `ENCRYPTION_KEY_PREVIOUS` configured across at least `15 minutes` after rotation before retiring previous keys so active logins/exchanges never break.

---

## 5. Corrected Entity Relationship Model

```mermaid
erDiagram
    ORGANIZATIONS ||--o{ CLOUDFLARE_ACCOUNTS : "owns (UNIQUE org_id, cf_account_id)"
    ORGANIZATIONS ||--o{ CLOUDFLARE_OAUTH_CONNECTIONS : "owns"
    ORGANIZATIONS ||--o{ OAUTH_STATES : "owns (NOT NULL org_id)"
    ORGANIZATIONS ||--o{ CLOUDFLARE_OAUTH_PENDING : "owns (NOT NULL org_id)"
    USERS ||--o{ CLOUDFLARE_OAUTH_CONNECTIONS : "user_id (ON DELETE CASCADE)"

    CLOUDFLARE_OAUTH_CONNECTIONS ||--o{ CLOUDFLARE_OAUTH_CONNECTION_ACCOUNTS : "composite FK (org_id, connection_id) CASCADE"
    CLOUDFLARE_ACCOUNTS ||--o{ CLOUDFLARE_OAUTH_CONNECTION_ACCOUNTS : "composite FK (org_id, cf_acct_row_id) CASCADE"
    CLOUDFLARE_OAUTH_CONNECTIONS |o--o{ CLOUDFLARE_ACCOUNTS : "primary oauth_connection_id (acyclic trigger-synced)"

    OAUTH_STATES }o--o| CLOUDFLARE_ACCOUNTS : "composite FK (org_id, target_account_id) NO ACTION + BEFORE DELETE nullify"
    OAUTH_STATES }o--o| CLOUDFLARE_OAUTH_CONNECTIONS : "composite FK (org_id, target_connection_id) NO ACTION + BEFORE DELETE nullify"
    CLOUDFLARE_OAUTH_PENDING }o--o| CLOUDFLARE_ACCOUNTS : "composite FK (org_id, target_account_id) NO ACTION + BEFORE DELETE nullify"
    CLOUDFLARE_OAUTH_PENDING }o--o| CLOUDFLARE_OAUTH_CONNECTIONS : "composite FK (org_id, target_connection_id) NO ACTION + BEFORE DELETE nullify"

    OAUTH_RECONCILIATION_RUNS ||--o{ OAUTH_RECONCILIATION_ISSUES : "tracks anomalies & raw evidence"
    CLOUDFLARE_ACCOUNTS ||--o{ DOWNSTREAM_21_TABLES : "24 FKs preserved untouched"
```

---

## 6. Corrected Migration Sequence

The sequence below preserves 100% of `scripts/migrate-d1.ts` safety invariants (zero `PRAGMA foreign_keys = OFF`, zero `CREATE TABLE IF NOT EXISTS *_new`, zero `INSERT OR IGNORE INTO *_new`, zero `ALTER TABLE ... DROP COLUMN`):

1. **Step 1 — Parent Composite Unique Indexes (Group A):** Create `idx_cf_accounts_org_id(organization_id, id)` and `idx_cf_oauth_conn_org_id(organization_id, id)` so all downstream composite FKs resolve cleanly.
2. **Step 2 — Additive Columns & Indexes on Core/Lock/Cleanup Tables (Groups B & C):**
   - Add provenance, confirmation, attention, discrepancy, `granted_features_json`, `scope_discrepancy_summary_json`, `refresh_lock_id`, `refresh_lock_until`, and `connection_label` to `cloudflare_oauth_connections` + `(id, refresh_lock_until)` and `(organization_id, user_id, subject_id, status, created_at DESC)` indexes.
   - Add provenance, confirmation, attention, discrepancy (`extra_scopes_json`, `rejected_scopes_json`, `lost_scopes_json`), and `scope_discrepancy_summary_json` to `cloudflare_accounts` + `idx_cf_accounts_refresh_lock(id, refresh_lock_until)` + `idx_broker_oauth_pending_cleanup(expires_at, consumed_at)`.
3. **Step 3 — Rebuild `oauth_states` and `cloudflare_oauth_pending` with Composite FKs (Group D):**
   - Create `_mig0039_expected_counts` staging table capturing exact pre-rebuild row counts (`_mig0039_*` naming allowed by `scripts/migrate-d1.ts:63-73`).
   - Create `oauth_states_new` (**no `IF NOT EXISTS`**) with `target_account_id`, `flow_source`/`target_*` `CHECK`s, and composite FKs (`ON DELETE NO ACTION`); copy rows using strict `INSERT INTO` while deterministically splitting legacy polymorphic `target_connection_id` (`accounts` -> same-org `target_account_id`; invalid/cross-org targets nullified, quarantined in `oauth_reconciliation_issues`, and unconsumed invalid states fail-closed as `[QUARANTINED]`); assert `COUNT(*) = expected`; `DROP TABLE oauth_states`; `ALTER TABLE oauth_states_new RENAME TO oauth_states`; recreate indexes.
   - Create `cloudflare_oauth_pending_new` (**no `IF NOT EXISTS`**) with typed scope/provenance/target columns and composite FKs (`ON DELETE NO ACTION`); copy rows via strict `INSERT INTO`, deterministically extracting `accounts_json.scopeMetadata` (when `json_valid` + object) and guarding `consumed_at IS NOT NULL`; assert `COUNT(*) = expected`; `DROP TABLE cloudflare_oauth_pending`; `ALTER TABLE cloudflare_oauth_pending_new RENAME TO cloudflare_oauth_pending`; recreate indexes incl. `(expires_at, consumed_at)`.
4. **Step 4 — Create Junction & Reconciliation Tables (Group E):** Create `cloudflare_oauth_connection_accounts` (with `CHECK (NOT (is_primary_for_account = 1 AND link_status IN ('disconnected', 'revoked', 'superseded')))` + partial unique `idx_cf_oauth_conn_accts_primary_acct`), `oauth_reconciliation_runs`, and `oauth_reconciliation_issues` (dropping `_mig0039_expected_counts` after verification).
5. **Step 5 — Deterministic Scrub & Conservative SQL Backfill (Group F):**
   - `F1`: Scrub stale `oauth_connection_id` on non-oauth, broker, orphan, or cross-org `cloudflare_accounts`.
   - `F2`: Normalize legacy statuses (`'partial'` -> `'provider_confirmed_partial'`, `'unknown_omitted'` -> `'omitted_identical_inferred'`), compute `scope_response_provenance`, strict `scope_confirmed_by_provider` (`provider_explicit` + connected), and strict `needs_user_attention`.
   - `F3`: Compute connection `scope_grant_status` conservatively across linked accounts (`MIN(rank)` with unknown rank `0` for null/unmapped); defer complex JSON array unions & feature recalculation to the mandatory TS reconciler (or mark discrepancies when multi-account values conflict) — **no `LIMIT 1` approximation**.
   - `F4`: Derive connection `scope_response_provenance`, `scope_confirmed_by_provider`, and `needs_user_attention`.
   - `F5`: Populate primary `cloudflare_oauth_connection_accounts` rows (`is_primary_for_account = 1`, `workers_read_verified` strictly gated by `json_valid(permission_probe_json)` + `$.capabilities.workers.state = 'granted'`).
6. **Step 6 — Install Acyclic Triggers (Group G):** Install selective `BEFORE DELETE` target-nullify + immutability triggers on `oauth_states` and `cloudflare_oauth_pending`, `cloudflare_oauth_connection_accounts` validation + one-way `AFTER` sync triggers, read-only `cloudflare_accounts` `BEFORE` invariant triggers, and the ordered 2-step `BEFORE DELETE ON cloudflare_oauth_connections` trigger.
7. **Step 7 — Synchronized Runtime Cutover Gate (Group H — Application/CLI):** Deploy `0039_*.sql` + synchronized `d1-bootstrap.ts`, run the mandatory idempotent TypeScript reconciler (`oauth_reconciliation_runs`), deploy Phase 1F-B Worker routes/services (`encryption-rotation.ts` across all 17 tables, `auth-cleanup.ts`, CAS locks, RBAC gates), and verify invariant queries (`0` primary discrepancies).

---

## 7. Proposed SQL Constraints and Trigger Logic (DESIGN ONLY — NOT EXECUTED)

> **UNEXECUTED SPECIFICATION:** Do **not** save inside `migrations/` or execute against any SQLite/D1 database in Phase 1F-B.0.1.

```sql
-- [DESIGN ONLY - NOT EXECUTED]
-- Phase 1F-B.0.1 Corrected Migration 0039 Critical DDL & Trigger Specification

-- 1. Parent composite unique indexes (Group A)
CREATE UNIQUE INDEX IF NOT EXISTS idx_cf_accounts_org_id
  ON cloudflare_accounts(organization_id, id);
CREATE UNIQUE INDEX IF NOT EXISTS idx_cf_oauth_conn_org_id
  ON cloudflare_oauth_connections(organization_id, id);

-- 2. Staging reconciliation tables (Group E prerequisite for rebuild quarantine logging)
CREATE TABLE IF NOT EXISTS oauth_reconciliation_runs (
  id TEXT PRIMARY KEY,
  run_type TEXT NOT NULL,
  status TEXT NOT NULL CHECK (status IN ('running', 'completed', 'failed')),
  cursor TEXT,
  processed_connections INTEGER NOT NULL DEFAULT 0,
  created_links INTEGER NOT NULL DEFAULT 0,
  repaired_links INTEGER NOT NULL DEFAULT 0,
  issues_recorded INTEGER NOT NULL DEFAULT 0,
  started_at TEXT NOT NULL,
  completed_at TEXT,
  error_message TEXT
);

CREATE TABLE IF NOT EXISTS oauth_reconciliation_issues (
  id TEXT PRIMARY KEY,
  run_id TEXT REFERENCES oauth_reconciliation_runs(id) ON DELETE CASCADE,
  organization_id TEXT,
  source_table TEXT NOT NULL,
  source_id TEXT NOT NULL,
  cf_account_id TEXT,
  issue_code TEXT NOT NULL,
  raw_evidence_json TEXT NOT NULL,
  resolution_status TEXT NOT NULL CHECK (resolution_status IN ('open', 'resolved', 'ignored')) DEFAULT 'open',
  created_at TEXT NOT NULL
);

-- 3. Corrected oauth_states rebuild (Group D — F-03: no IF NOT EXISTS, composite FK ON DELETE NO ACTION)
CREATE TABLE _mig0039_expected_counts (table_name TEXT PRIMARY KEY, row_count INTEGER NOT NULL);
INSERT INTO _mig0039_expected_counts (table_name, row_count) SELECT 'oauth_states', COUNT(*) FROM oauth_states;
INSERT INTO _mig0039_expected_counts (table_name, row_count) SELECT 'cloudflare_oauth_pending', COUNT(*) FROM cloudflare_oauth_pending;

CREATE TABLE oauth_states_new (
  id TEXT PRIMARY KEY,
  organization_id TEXT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
  user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  state_hash TEXT NOT NULL UNIQUE,
  code_verifier_encrypted TEXT NOT NULL,
  code_verifier_iv TEXT NOT NULL,
  redirect_uri TEXT NOT NULL,
  scopes TEXT NOT NULL,
  expires_at TEXT NOT NULL,
  consumed_at TEXT,
  created_at TEXT NOT NULL,
  flow_source TEXT NOT NULL DEFAULT 'accounts' CHECK (flow_source IN ('accounts', 'integrations')),
  requested_features_json TEXT NOT NULL DEFAULT '[]',
  select_accounts INTEGER NOT NULL DEFAULT 0,
  response_mode TEXT NOT NULL DEFAULT 'popup',
  target_connection_id TEXT,
  target_account_id TEXT,
  CHECK (NOT (flow_source = 'accounts' AND target_connection_id IS NOT NULL)),
  CHECK (NOT (flow_source = 'integrations' AND target_account_id IS NOT NULL)),
  FOREIGN KEY (organization_id, target_account_id)
    REFERENCES cloudflare_accounts(organization_id, id) ON DELETE NO ACTION,
  FOREIGN KEY (organization_id, target_connection_id)
    REFERENCES cloudflare_oauth_connections(organization_id, id) ON DELETE NO ACTION
);

-- Quarantine invalid / cross-org legacy oauth_states targets before strict copy, then strict INSERT INTO oauth_states_new ...
-- Verify exact row count parity (ABORT via RAISE if mismatch), then DROP TABLE oauth_states; ALTER TABLE oauth_states_new RENAME TO oauth_states;

-- 4. Corrected cloudflare_oauth_pending rebuild (Group D — F-02 & F-03)
CREATE TABLE cloudflare_oauth_pending_new (
  id TEXT PRIMARY KEY,
  organization_id TEXT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
  user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  token_hash TEXT NOT NULL UNIQUE,
  encrypted_access_token TEXT NOT NULL,
  access_token_iv TEXT NOT NULL,
  encrypted_refresh_token TEXT,
  refresh_token_iv TEXT,
  key_version TEXT NOT NULL DEFAULT 'v1',
  token_expires_at TEXT,
  scopes TEXT NOT NULL,
  oauth_redirect_uri TEXT,
  subject_email TEXT,
  accounts_json TEXT NOT NULL DEFAULT '[]',
  expires_at TEXT NOT NULL,
  consumed_at TEXT,
  created_at TEXT NOT NULL,
  requested_scopes_json TEXT NOT NULL DEFAULT '[]',
  scope_grant_status TEXT,
  scope_response_provenance TEXT CHECK (
    scope_response_provenance IS NULL OR
    scope_response_provenance IN ('provider_explicit', 'omitted_inferred', 'explicit_empty', 'provider_invalid', 'unknown')
  ),
  scope_confirmed_by_provider INTEGER NOT NULL DEFAULT 0 CHECK (scope_confirmed_by_provider IN (0, 1)),
  needs_user_attention INTEGER NOT NULL DEFAULT 0 CHECK (needs_user_attention IN (0, 1)),
  missing_scopes_json TEXT NOT NULL DEFAULT '[]',
  extra_scopes_json TEXT NOT NULL DEFAULT '[]',
  rejected_scopes_json TEXT NOT NULL DEFAULT '[]',
  target_account_id TEXT,
  target_connection_id TEXT,
  FOREIGN KEY (organization_id, target_account_id)
    REFERENCES cloudflare_accounts(organization_id, id) ON DELETE NO ACTION,
  FOREIGN KEY (organization_id, target_connection_id)
    REFERENCES cloudflare_oauth_connections(organization_id, id) ON DELETE NO ACTION
);
-- Strict INSERT INTO cloudflare_oauth_pending_new parsing json_valid(accounts_json) -> $.scopeMetadata (respecting consumed_at IS NOT NULL);
-- Assert exact row count, DROP TABLE cloudflare_oauth_pending, RENAME, recreate indexes (expires_at, consumed_at).

-- 5. Corrected junction table CHECK & partial unique primary index (Group E — F-04)
-- Inside CREATE TABLE IF NOT EXISTS cloudflare_oauth_connection_accounts (...):
--   link_status TEXT NOT NULL CHECK (link_status IN ('active','error','expired','disconnected','revoked','superseded')) DEFAULT 'active',
--   is_primary_for_account INTEGER NOT NULL DEFAULT 0 CHECK (is_primary_for_account IN (0, 1)),
--   scope_discrepancy_summary_json TEXT,
--   CHECK (NOT (is_primary_for_account = 1 AND link_status IN ('disconnected', 'revoked', 'superseded')))
CREATE UNIQUE INDEX IF NOT EXISTS idx_cf_oauth_conn_accts_primary_acct
  ON cloudflare_oauth_connection_accounts(cloudflare_account_id)
  WHERE is_primary_for_account = 1;

-- 6. Selective parent BEFORE DELETE triggers for F-03 & ordered cleanup for F-04 (Group G)
CREATE TRIGGER IF NOT EXISTS trg_cf_accounts_clear_oauth_targets_delete
  BEFORE DELETE ON cloudflare_accounts
  BEGIN
    UPDATE oauth_states SET target_account_id = NULL WHERE target_account_id = OLD.id;
    UPDATE cloudflare_oauth_pending SET target_account_id = NULL WHERE target_account_id = OLD.id;
  END;

CREATE TRIGGER IF NOT EXISTS trg_cf_oauth_conn_clear_targets_and_ptr_delete
  BEFORE DELETE ON cloudflare_oauth_connections
  BEGIN
    UPDATE oauth_states SET target_connection_id = NULL WHERE target_connection_id = OLD.id;
    UPDATE cloudflare_oauth_pending SET target_connection_id = NULL WHERE target_connection_id = OLD.id;
    -- Step 1 (F-04): Disconnected state & scrub WITHOUT altering oauth_connection_id yet
    UPDATE cloudflare_accounts
       SET status = 'disconnected',
           status_message = 'OAuth connection removed',
           encrypted_access_token = NULL,
           access_token_iv = NULL,
           encrypted_refresh_token = NULL,
           refresh_token_iv = NULL,
           token_expires_at = NULL,
           authorized_features_json = '[]',
           granted_capabilities_json = '[]',
           permissions_json = '[]'
     WHERE oauth_connection_id = OLD.id;
    -- Step 2 (F-04): Clear primary flag on junction -> triggers AFTER UPDATE to set oauth_connection_id = NULL safely
    UPDATE cloudflare_oauth_connection_accounts
       SET is_primary_for_account = 0,
           link_status = 'revoked'
     WHERE connection_id = OLD.id
       AND is_primary_for_account = 1;
  END;

-- 7. Acyclic junction -> account one-way synchronization triggers (F-04)
CREATE TRIGGER IF NOT EXISTS trg_cf_oauth_conn_accts_sync_primary_insert
  AFTER INSERT ON cloudflare_oauth_connection_accounts
  WHEN NEW.is_primary_for_account = 1
  BEGIN
    UPDATE cloudflare_accounts
       SET oauth_connection_id = NEW.connection_id
     WHERE id = NEW.cloudflare_account_id
       AND oauth_connection_id IS NOT NEW.connection_id;
  END;

CREATE TRIGGER IF NOT EXISTS trg_cf_oauth_conn_accts_sync_primary_update
  AFTER UPDATE OF is_primary_for_account, link_status ON cloudflare_oauth_connection_accounts
  BEGIN
    UPDATE cloudflare_accounts
       SET oauth_connection_id = CASE
         WHEN NEW.is_primary_for_account = 1 THEN NEW.connection_id
         WHEN OLD.is_primary_for_account = 1 AND NEW.is_primary_for_account = 0
              AND oauth_connection_id = OLD.connection_id
              AND NOT EXISTS (
                SELECT 1 FROM cloudflare_oauth_connection_accounts j
                 WHERE j.cloudflare_account_id = NEW.cloudflare_account_id
                   AND j.is_primary_for_account = 1
              )
         THEN NULL
         ELSE oauth_connection_id
       END
     WHERE id = NEW.cloudflare_account_id
       AND oauth_connection_id IS NOT (
         CASE
           WHEN NEW.is_primary_for_account = 1 THEN NEW.connection_id
           WHEN OLD.is_primary_for_account = 1 AND NEW.is_primary_for_account = 0
                AND oauth_connection_id = OLD.connection_id
                AND NOT EXISTS (
                  SELECT 1 FROM cloudflare_oauth_connection_accounts j
                   WHERE j.cloudflare_account_id = NEW.cloudflare_account_id
                     AND j.is_primary_for_account = 1
                )
           THEN NULL
           ELSE oauth_connection_id
         END
       );
  END;

CREATE TRIGGER IF NOT EXISTS trg_cf_oauth_conn_accts_sync_primary_delete
  AFTER DELETE ON cloudflare_oauth_connection_accounts
  WHEN OLD.is_primary_for_account = 1
    AND EXISTS (SELECT 1 FROM cloudflare_accounts a WHERE a.id = OLD.cloudflare_account_id)
  BEGIN
    UPDATE cloudflare_accounts
       SET oauth_connection_id = NULL
     WHERE id = OLD.cloudflare_account_id
       AND oauth_connection_id = OLD.connection_id
       AND NOT EXISTS (
         SELECT 1 FROM cloudflare_oauth_connection_accounts j
          WHERE j.cloudflare_account_id = OLD.cloudflare_account_id
            AND j.is_primary_for_account = 1
       );
  END;

-- 8. Read-only validation triggers on cloudflare_accounts (never write back to junction -> acyclic)
CREATE TRIGGER IF NOT EXISTS trg_cf_accounts_oauth_ptr_insert
  BEFORE INSERT ON cloudflare_accounts
  BEGIN
    SELECT CASE
      WHEN NEW.oauth_connection_id IS NOT NULL
        AND (NEW.auth_type != 'oauth' OR COALESCE(NEW.connection_origin, 'direct') = 'broker')
      THEN RAISE(ABORT, 'oauth_connection_id is only permitted for direct OAuth cloudflare_accounts')
      WHEN NEW.oauth_connection_id IS NOT NULL
        AND NOT EXISTS (
          SELECT 1 FROM cloudflare_oauth_connections c
           WHERE c.id = NEW.oauth_connection_id AND c.organization_id = NEW.organization_id
        )
      THEN RAISE(ABORT, 'oauth_connection_id must belong to the same organization')
      WHEN NEW.oauth_connection_id IS NOT NULL
        AND NOT EXISTS (
          SELECT 1 FROM cloudflare_oauth_connection_accounts j
           WHERE j.connection_id = NEW.oauth_connection_id
             AND j.cloudflare_account_id = NEW.id
             AND j.organization_id = NEW.organization_id
             AND j.is_primary_for_account = 1
             AND j.link_status NOT IN ('disconnected', 'revoked', 'superseded')
        )
      THEN RAISE(ABORT, 'oauth_connection_id requires an active primary junction link')
      WHEN NEW.oauth_connection_id IS NULL
        AND EXISTS (
          SELECT 1 FROM cloudflare_oauth_connection_accounts j
           WHERE j.cloudflare_account_id = NEW.id AND j.is_primary_for_account = 1
        )
      THEN RAISE(ABORT, 'Cannot clear oauth_connection_id while a primary junction link exists')
    END;
  END;

CREATE TRIGGER IF NOT EXISTS trg_cf_accounts_oauth_ptr_update
  BEFORE UPDATE OF oauth_connection_id, auth_type, connection_origin, organization_id ON cloudflare_accounts
  BEGIN
    SELECT CASE
      WHEN NEW.oauth_connection_id IS NOT NULL
        AND (NEW.auth_type != 'oauth' OR COALESCE(NEW.connection_origin, 'direct') = 'broker')
      THEN RAISE(ABORT, 'oauth_connection_id is only permitted for direct OAuth cloudflare_accounts')
      WHEN NEW.oauth_connection_id IS NOT NULL
        AND NOT EXISTS (
          SELECT 1 FROM cloudflare_oauth_connections c
           WHERE c.id = NEW.oauth_connection_id AND c.organization_id = NEW.organization_id
        )
      THEN RAISE(ABORT, 'oauth_connection_id must belong to the same organization')
      WHEN NEW.oauth_connection_id IS NOT NULL
        AND NOT EXISTS (
          SELECT 1 FROM cloudflare_oauth_connection_accounts j
           WHERE j.connection_id = NEW.oauth_connection_id
             AND j.cloudflare_account_id = NEW.id
             AND j.organization_id = NEW.organization_id
             AND j.is_primary_for_account = 1
             AND j.link_status NOT IN ('disconnected', 'revoked', 'superseded')
        )
      THEN RAISE(ABORT, 'oauth_connection_id requires an active primary junction link')
      WHEN NEW.oauth_connection_id IS NULL
        AND EXISTS (
          SELECT 1 FROM cloudflare_oauth_connection_accounts j
           WHERE j.cloudflare_account_id = NEW.id AND j.is_primary_for_account = 1
        )
      THEN RAISE(ABORT, 'Cannot clear oauth_connection_id while a primary junction link exists')
    END;
  END;

-- 9. Immutability triggers on oauth_states & cloudflare_oauth_pending (F-03)
CREATE TRIGGER IF NOT EXISTS trg_oauth_states_validate_update
  BEFORE UPDATE ON oauth_states
  BEGIN
    SELECT CASE
      WHEN NEW.organization_id != OLD.organization_id OR NEW.user_id != OLD.user_id
      THEN RAISE(ABORT, 'oauth_states ownership is immutable')
    END;
  END;

CREATE TRIGGER IF NOT EXISTS trg_cf_oauth_pending_validate_update
  BEFORE UPDATE ON cloudflare_oauth_pending
  BEGIN
    SELECT CASE
      WHEN NEW.organization_id != OLD.organization_id OR NEW.user_id != OLD.user_id
      THEN RAISE(ABORT, 'cloudflare_oauth_pending ownership is immutable')
    END;
  END;
```

---

## 8. Refresh Lease Lifecycle and Failure Scenarios

### 8.1 Corrected Parameters (`[PROPOSED DESIGN]`)
- `LOCK_TTL_SECONDS = 45`
- `LEASE_RENEWAL_THRESHOLD_MS = 15_000`
- `UPSTREAM_REFRESH_TIMEOUT_MS = 12_000` (`AbortController` inside `refreshOAuthToken()`, single attempt, no auto-retry)
- `OPTIONAL_PROBE_TIMEOUT_MS = 6_000` (optional `listWorkerScripts(..., { signal })` in `quick-connect`)
- `WAIT_MAX_MS = 10_000` (poll schedule `[120, 220, 350, 500, 750, 1000]` + `0..50ms` jitter)
- `PROACTIVE_REFRESH_WINDOW_MS = 120_000`

### 8.2 State Transition Flow & Fencing Guard

```text
1. Fast-Path Pre-Check (lockless read) -> return valid un-expired access token, or abort if revoked/disconnected.
2. Atomic CAS Acquire (WHERE id = :id AND organization_id = :orgId AND status NOT IN ('revoked','disconnected')
   AND (refresh_lock_until IS NULL OR refresh_lock_until <= :nowIso)) with lockUntil = now + 45s.
3. Contention (changes === 0): Waiter polls D1 up to WAIT_MAX_MS = 10s; returns winner's token if refreshed,
   surfaces refresh failure if winner failed, retries CAS if lock expired, else throws 409 OAUTH_REFRESH_IN_PROGRESS.
4. Double-Check Under Lock: Re-read row; if newly refreshed by another worker, release & return; if no refresh_token, mark 'expired' & release.
5. Upstream Call (1 attempt, 12s AbortController timeout):
   -> Evaluate failure matrix below BEFORE touching token ciphertexts.
6. Pre-Commit Probe & Renewal Gate:
   -> Before optional probe (6s timeout) AND before Step 7 batch: if (lockUntilMs - now < 15_000), execute extendRefreshLease().
   -> If extendRefreshLease().meta.changes !== 1 -> ABORT (409 OAUTH_REFRESH_LEASE_LOST); touch zero token rows.
7. Fenced DB.batch() Commit (commitNowIso):
   -> Statements 1..N-1 (accounts, junction links): guarded by
      AND EXISTS (SELECT 1 FROM <target> t WHERE t.id = :id AND t.organization_id = :orgId
                  AND t.refresh_lock_id = :lockId AND t.refresh_lock_until > :commitNowIso
                  AND t.status NOT IN ('revoked', 'disconnected'))
   -> Statement N (LAST — <target>): WHERE id = :id AND organization_id = :orgId
      AND refresh_lock_id = :lockId AND refresh_lock_until > :commitNowIso
      AND status NOT IN ('revoked', 'disconnected'), setting refresh_lock_id = NULL, refresh_lock_until = NULL.
   -> Assert batchResults[N-1].meta.changes === 1; else treat as fenced conflict (zero mutations applied).
8. Best-effort `finally` release: WHERE id = :id AND organization_id = :orgId AND refresh_lock_id = :lockId.
```

### 8.3 Comprehensive Failure Scenario Matrix (`[STATIC DESIGN ANALYSIS]` / `[PROPOSED DESIGN]`)

| Failure / Race Scenario | Token Persistence Behavior | Status & Provenance Update | Lock Release & HTTP / Caller Outcome |
| :--- | :--- | :--- | :--- |
| **Upstream `400`/`401`/`403` (`invalid_grant`, revoked grant)** | Preserve existing ciphertexts (for audit/diagnostics; blocked from use by status) | Fenced update -> `status = 'expired'`, `link_status = 'expired'`, `scope_confirmed_by_provider = 0`, `needs_user_attention = 1` | Release lock cleanly -> `401` / reauth required |
| **Upstream `429` / `5xx` / `AbortError` (> `12s` timeout) / network error** | **Preserve** existing `encrypted_access_token`, `encrypted_refresh_token`, `token_expires_at`, `key_version` | Fenced update -> `status = 'error'`, `needs_user_attention = 1` (ambiguous upstream rotation logged via `refresh_ambiguous_failure`) | Release lock cleanly -> `502` / `504`; **zero auto-retry** inside lock |
| **`scopeResolution.failClosed === true` (Phase 1F-A.4)** | **Preserve** old ciphertexts & expiry; never store rejected tokens | Fenced update -> `status = 'error'`, empty active scopes/features, `scope_confirmed_by_provider = 0`, `needs_user_attention = 1`, store discrepancy | Release lock in last batch statement -> `422 INVALID_REFRESH_SCOPE` |
| **Lease extension fails (`remainingTtlMs < 15s`, `changes === 0`)** | **Zero** writes to accounts, junction, or connection | Untouched (another isolate owns lease or connection was revoked/disconnected) | Best-effort `finally` (no-op) -> `409 OAUTH_REFRESH_LEASE_LOST` |
| **Stalled isolate wakes up after `45s` TTL stolen by Isolate 2** | Isolate 2's fresh tokens stay 100% intact | `refresh_lock_until > :commitNowIso` & `refresh_lock_id = :lockId` fail on all `EXISTS` + final statement -> `0` rows modified | Isolate 1 returns `409` / does not disturb Isolate 2's state |
| **User calls `/disconnect` or `/revoke` mid-refresh** | Disconnect/revoke clears tokens immediately & sets `revoked`/`disconnected` | Fenced Step 7 rejects `status IN ('revoked','disconnected')` -> `0` rows modified (zero resurrection) | `finally` lock clear matches `refresh_lock_id` cleanly |
| **Worker isolate crash / OOM / CPU limit exceeded** | Pre-crash tokens intact | Row status untouched | `refresh_lock_until` expires automatically at `+45s`; next isolate acquires CAS via `refresh_lock_until <= :nowIso` |

---

## 9. Complete Encryption Inventory

**`[VERIFIED FACT]`**: Exhaustive inspection across `migrations/0001`–`0038` and `src/` establishes **17 distinct D1 tables (24 encrypted column pairs)** plus **2 transient KV ciphertexts**:

| Table Name | Encrypted Column (+ IV) | Encryption Format / Version | Encryption / Decryption Code Locations | Rotation Coverage | Legacy-Key Retirement Verification Coverage | Sentinel / Consumed-Record Behavior | Required Test Coverage |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| **`users`** (`0001:12-13`) | `mfa_secret_encrypted` / `mfa_secret_iv` | AES-GCM (`v2` envelope / `v1`); **no `key_version` col** | `auth.ts:1659, 1728, 1797, 1947, 2021` | **Covered** (`encryption-rotation.ts:429-444`) | **Covered** (`:205-212`) | NULL when MFA unset | V1->V2 rotate + verify with primary-only env |
| **`cloudflare_accounts`** (`0001:84-90`) | `encrypted_api_token`/`api_token_iv`, `encrypted_access_token`/`access_token_iv`, `encrypted_refresh_token`/`refresh_token_iv` | AES-GCM (`v2` / `v1`); **`key_version`** | `accounts.ts`, `credentials.ts`, `cloudflare-integrations.ts`, `broker.ts` | **Covered** (`:329-373`) | **Covered** (`:160-176`) | NULL when disconnected; skip NULL cells | Rotate all 3 token types + verify primary-only |
| **`oauth_states`** (`0001:114-115`) | `code_verifier_encrypted` / `code_verifier_iv` | AES-GCM; **no `key_version` col** | `accounts.ts:249,1516`; `cloudflare-integrations.ts:1166,1546` | **Covered** (`:446-480`) | **Covered** (`:214-237`) | **`[CONSUMED]`** when `consumed_at IS NOT NULL` (also `[QUARANTINED]` post-0039); rotation clears stale IV | Active + `[CONSUMED]` + `[QUARANTINED]` rows |
| **`worker_bindings`** (`0001:206-208`) | `encrypted_value` / `value_iv` | AES-GCM; **`key_version`** | `projects.ts:330,420`; `wrangler-config.ts`; `deployment-engine.ts:1449,1868`; `installation-service.ts:537` | **Covered** (`:375-391`) | **Covered** (`:178-185`) | `NOT NULL` when `is_secret = 1` | Rotate secret binding & verify |
| **`project_git_triggers`** (`0004:19-21`, `0018:21-22`) | (1) `encrypted_webhook_secret` / `webhook_secret_iv`<br>(2) **`encrypted_github_token` / `github_token_iv`** | AES-GCM; **`key_version`** | `git-deploy.ts:293,296,404,417,672,1033`; `installation-service.ts:2702`; `templates-service.ts:3237` | **(1) Covered** (`:393-409`)<br>**(2) OMITTED** | **(1) Covered** (`:187-194`)<br>**(2) OMITTED** | Nullable | Verify BOTH `encrypted_webhook_secret` AND `encrypted_github_token` rotate together |
| **`alert_webhooks`** (`0004:84-86`) | `encrypted_signing_secret` / `signing_secret_iv` | AES-GCM; **`key_version`** | `alerts.ts:175, 402` | **Covered** (`:411-427`) | **Covered** (`:196-203`) | Nullable | Rotate webhook signing secret & verify |
| **`user_oauth_states`** (`0005:135-136`) | `code_verifier_encrypted` / `code_verifier_iv` | AES-GCM; **no `key_version` col** | `auth.ts:2928, 3449` (`consumed_at` `:3407, 3423`) | **Covered** (`:482-497`) | **Covered** (`:239-246`) | **No `[CONSUMED]` sentinel**; stays valid ciphertext until purged by `auth-cleanup.ts:176-191` | Unconsumed + consumed `user_oauth_states` |
| **`worker_proxy_mappings`** (`0004:4-5`, `0007:1-2`) | `jwt_secret_encrypted`/`jwt_secret_iv`, `jwt_prev_secret_encrypted`/`jwt_prev_secret_iv` | AES-GCM; **no `key_version` col** | `proxy-service.ts:374,971,988`; `hostname-resolver.ts:326,337,440,451` | **Covered** (`:499-526`) | **Covered** (`:248-261`) | Both current & previous JWT secrets active during rotation | Rotate both primary and previous JWT secrets |
| **`cloudflare_oauth_pending`** (`0013:35-39`) | `encrypted_access_token`/`access_token_iv`, `encrypted_refresh_token`/`refresh_token_iv` | AES-GCM; **`key_version`** | `accounts.ts:1799, 1801, 2278, 2332` | **OMITTED (MUST ADD)** | **OMITTED (MUST ADD)** | **`accounts.ts:2332`** sets `encrypted_access_token = '[CONSUMED]'` & `encrypted_refresh_token = NULL`, leaving IVs non-null; skip when `consumed_at IS NOT NULL` or `[CONSUMED]` | Pending unconsumed AND `[CONSUMED]` with non-null IV |
| **`broker_installations`** (`0014:16-20`, `0015:6-9`) | `installation_secret_encrypted`/`iv`, `verification_token_encrypted`/`iv`, `previous_installation_secret_encrypted`/`iv`, `pending_installation_secret_encrypted`/`iv` | AES-GCM; **`key_version`** | `broker-installation.ts:408,462,574,775,880,930,1012-1013,1091` | **OMITTED (MUST ADD)** | **OMITTED (MUST ADD)** | **`broker-installation.ts:1012-1013`** sets `'[REVOKED]'` on secret & IV when `status = 'revoked'` (`:780` checks `[REVOKED]`); skip `[REVOKED]` | Active + rotating + `status = 'revoked'` `[REVOKED]` rows |
| **`broker_oauth_states`** (`0014:37-41`) | `nonce_encrypted`/`nonce_iv`, `code_verifier_encrypted`/`code_verifier_iv` | AES-GCM; **`key_version`** | `broker.ts:993,994,1337,1338,1343`; `broker-installation.ts:1037-1038` | **OMITTED (MUST ADD)** | **OMITTED (MUST ADD)** | **`broker.ts:1343`** sets `'[CONSUMED]'`; **`broker-installation.ts:1037-1038`** sets `'[REVOKED]'` leaving IVs non-null; skip if `[CONSUMED]`/`[REVOKED]` or `consumed_at IS NOT NULL` | Active + `[CONSUMED]` + `[REVOKED]` rows |
| **`broker_oauth_pending`** (`0014:78-82`) | `encrypted_access_token`/`access_token_iv`, `encrypted_refresh_token`/`refresh_token_iv` | AES-GCM; **`key_version`** | `broker.ts:1411,1412,1789,1795`; `broker-installation.ts:1047` | **OMITTED (MUST ADD)** | **OMITTED (MUST ADD)** | **`broker.ts:1795`** sets `'[CONSUMED]'`; **`broker-installation.ts:1047`** sets `'[REVOKED]'`; skip when `[CONSUMED]`/`[REVOKED]` or `consumed_at IS NOT NULL` | Active + `[CONSUMED]` + `[REVOKED]` rows |
| **`cloudflare_oauth_connections`** (`0017:28-32`) | `encrypted_access_token`/`access_token_iv`, `encrypted_refresh_token`/`refresh_token_iv` | AES-GCM; **`key_version`** | `cloudflare-integrations.ts:1981,1983,2591,2769,2771,3020,3039`; `credentials.ts:153,383,385,550,604` | **OMITTED (MUST ADD)** | **OMITTED (MUST ADD)** | NULL when `status IN ('disconnected','revoked')` | Connected + disconnected + revoked rows |
| **`cloudflare_turnstile_configs`** (`0020:7-9`) | `encrypted_secret_key` / `secret_key_iv` | AES-GCM; **`key_version`** (`0020:9`) | `security-center-service.ts:444`; `integrations/cloudflare/turnstile/index.ts:98` | **OMITTED (MUST ADD)** | **OMITTED (MUST ADD)** | **PK is `organization_id` (no `id` col)** — update must bind `WHERE organization_id = ?` | Rotate & verify Turnstile secret keyed by `organization_id` |
| **`ai_provider_credentials`** (`0021:12-14`) | `encrypted_secret` / `secret_iv` | AES-GCM; **`key_version`** (`0021:14`) | `cloudflare-ai-service.ts:981,1133,1251,1263` | **OMITTED (MUST ADD)** | **OMITTED (MUST ADD)** | `NOT NULL` | Rotate & verify AI provider credential |
| **`project_build_runners`** (`0022:35-37`) | `encrypted_auth_token` / `auth_token_iv` | AES-GCM; **`key_version`** (`0022:37`) | `build-execution.ts:287, 523` | **OMITTED (MUST ADD)** | **OMITTED (MUST ADD)** | Nullable | Rotate & verify build runner token |
| **`application_installation_secrets`** (`0036:90-92`) | `encrypted_value` / `value_iv` | AES-GCM; **`key_version`** (`0036:92`) | `installation-service.ts:520,1968,2803`; `deployment-engine.ts:1886` | **OMITTED (MUST ADD)** | **OMITTED (MUST ADD)** | Protected by `0037:219-232` (`UPDATE` must touch only `encrypted_value`, `value_iv`, `key_version`, `updated_at`) | Rotate with `0037` update triggers active! |
| **KV: `mfa_pending:${userId}`** *(ephemeral)* | JSON `{ ciphertext, iv, createdAt }` | AES-GCM (`v2`/`v1`) | `auth.ts:1659-1667, 1728` | **Not rotated** (`600s` TTL) | Not listed by D1 scan | Ephemeral `10m` login challenge | Document `>= 15m` grace window before removing `ENCRYPTION_KEY_PREVIOUS` |
| **KV: `oauth_exchange:${hash}`** *(ephemeral)* | Encrypted token payload inside KV | AES-GCM (`v2`/`v1`) | `auth.ts:3045,3071,3616,3693` | **Not rotated** (`120s` TTL) | Not listed by D1 scan | Ephemeral `2m` exchange ticket | Document `>= 15m` grace window before removing `ENCRYPTION_KEY_PREVIOUS` |

**Fail-Closed Retirement Rule (`[PROPOSED DESIGN]`):** `retireLegacyD1AutoKey()` (`encryption-rotation.ts:544-598`) must fail closed if `verifyAllEncryptedSecrets()` encounters *any* SQL/query failure across the 17 tables (`listRowsStrict` replacing fail-open `listRowsSafe`), or if `verifiedTables.length !== 17`, before touching `_wm_system_secrets` (`auto_encryption_key`) or `APP_KV` (`system:auto_encryption_key`).

---

## 10. Backfill and Reconciliation Procedures

### 10.1 Deterministic Pre-Trigger Scrub & Backfill Sequence (`[PROPOSED DESIGN]`)
1. **`F1` (Scrub Pre-1F-A.8 Pointers):** Nullify `cloudflare_accounts.oauth_connection_id` when `auth_type != 'oauth'`, `COALESCE(connection_origin, 'direct') = 'broker'`, or parent `(organization_id, oauth_connection_id)` does not exist in `cloudflare_oauth_connections`. Zero rows deleted.
2. **`F2` (Account Provenance Normalization):** Map legacy `'partial'` -> `'provider_confirmed_partial'` and `'unknown_omitted'` -> `'omitted_identical_inferred'`; derive `scope_response_provenance`, set `scope_confirmed_by_provider = 1` **only** when `status = 'connected'` AND `scope_response_provenance = 'provider_explicit'`, and set `needs_user_attention = 1` whenever inactive, non-full, unconfirmed, malformed JSON (`json_valid = 0`), or any discrepancy array is non-empty.
3. **`D_copy` (`oauth_states` & `cloudflare_oauth_pending` Rebuild Copy):** Split polymorphic `oauth_states` targets cleanly into `target_account_id` vs `target_connection_id` and extract `cloudflare_oauth_pending.accounts_json.scopeMetadata` into typed columns while preserving consumed-record guards and logging cross-org/malformed anomalies to `oauth_reconciliation_issues`.
4. **`F3`–`F4` (Conservative Connection Status & Provenance):** Aggregate connection `scope_grant_status` conservatively across linked accounts (`MIN(rank)` with rank `0` for null/unknown statuses when an account exists, never `LIMIT 1`), derive connection `scope_response_provenance` and strict `scope_confirmed_by_provider`, and flag `needs_user_attention = 1` if conflicting or unconfirmed.
5. **`F5` (Primary Junction Materialization):** Populate `cloudflare_oauth_connection_accounts` (`is_primary_for_account = 1`) for all valid `cloudflare_accounts.oauth_connection_id` links, setting `workers_read_verified = 1` **only** when `a.status = 'connected' AND json_valid(a.permission_probe_json) = 1 AND json_extract(a.permission_probe_json, '$.capabilities.workers.state') = 'granted'`.

### 10.2 Mandatory Idempotent Cutover Reconciler (`[PROPOSED DESIGN]`)
- Implemented as a CLI/worker-triggered resumable Phase 1F-B cutover step tracked in `oauth_reconciliation_runs` and `oauth_reconciliation_issues`:
  - **Scope-Union & Feature Recalculation:** Unions canonical `missing_scopes_json`, `extra_scopes_json`, `rejected_scopes_json`, `lost_scopes_json`, and recalculates `granted_features_json` via `evaluateGrantedFeatureAccess()` across linked accounts, preserving conflicting values in `scope_discrepancy_summary_json` + `oauth_reconciliation_issues`.
  - **Historical Secondary Link Restoration:** Scans `cloudflare_oauth_connections.authorized_account_ids_json` (without mutating raw JSON), creates missing `cloudflare_oauth_connection_accounts` rows (`is_primary_for_account = 0`, `link_status` derived truthfully), and quarantines malformed JSON / invalid 32-hex IDs / missing org `cloudflare_accounts` rows.
  - **Post-Run Invariant Checks:** Verifies `0` accounts with non-null `oauth_connection_id` lacking a matching `is_primary_for_account = 1` link, `0` primary links on inactive `link_status`, and `0` rows in `oauth_reconciliation_runs` stuck in `'running'`.

---

## 11. Tenant-Isolation Validation

| Layer | Isolation Mechanism (`[PROPOSED DESIGN]`) | Verified Cross-Tenant Attack Blocked |
| :--- | :--- | :--- |
| **`cloudflare_oauth_connection_accounts`** | Composite FKs `(organization_id, connection_id)` -> `cloudflare_oauth_connections(organization_id, id)` and `(organization_id, cloudflare_account_id)` -> `cloudflare_accounts(organization_id, id)` (`ON DELETE CASCADE`) + `trg_cf_oauth_conn_accts_validate_insert/update` | Rejects pairing Org A's connection with Org B's account (`FOREIGN KEY constraint failed`) and blocks mutating `organization_id`/`connection_id`/`cloudflare_account_id`/`cf_account_id`. |
| **`cloudflare_accounts.oauth_connection_id`** | Read-only `trg_cf_accounts_oauth_ptr_insert/update` | Rejects pointing Org A's account to Org B's connection (`RAISE(ABORT)`), or setting `oauth_connection_id` on `api_token`/`broker` rows. |
| **`oauth_states` & `cloudflare_oauth_pending`** | Table rebuild with composite FKs `(organization_id, target_account_id)` & `(organization_id, target_connection_id)` (`ON DELETE NO ACTION`) + selective `BEFORE DELETE` parent triggers + `BEFORE UPDATE` ownership immutability triggers | Rejects cross-org `target_account_id`/`target_connection_id` on insert/update while safely allowing parent deletion without violating `organization_id NOT NULL`. |
| **Application & Route Layer** | Mandatory `WHERE organization_id = ?` on all queries/CAS locks + `authMiddleware()` + `requireVerifiedEmail('sensitive')` + explicit RBAC/delegation checks (Section 13) | Prevents IDOR access, cross-org token refresh, and cross-org promotion across direct orgs and agency delegations. |

---

## 12. Primary-Connection Consistency Model

- **Designated Primary Pointer (`[PROPOSED DESIGN]`):** Each `cloudflare_accounts` row (`UNIQUE(organization_id, cf_account_id)`) has **zero or one** designated primary OAuth connection (`cloudflare_accounts.oauth_connection_id`), mirrored by **zero or one** row in `cloudflare_oauth_connection_accounts` with `is_primary_for_account = 1` (enforced by partial unique index `WHERE is_primary_for_account = 1` and `CHECK (NOT (is_primary_for_account = 1 AND link_status IN ('disconnected', 'revoked', 'superseded')))`).
- **Acyclic Trigger Invariant:** Mutations to `is_primary_for_account` / `link_status` on `cloudflare_oauth_connection_accounts` automatically sync `cloudflare_accounts.oauth_connection_id` via `AFTER` triggers. Any direct write to `cloudflare_accounts.oauth_connection_id` without first updating the junction link is rejected by `BEFORE INSERT/UPDATE` invariant triggers (`RAISE(ABORT)`).
- **State Transitions:**
  - **Adding Secondary Connection B (same `cf_account_id`, Connection A already primary):** Option/UX determines whether Connection B inserts with `is_primary_for_account = 0, link_status = 'active'` (preserving A) or explicitly demotes A (`is_primary_for_account = 0, link_status = 'active'`) before inserting B (`is_primary_for_account = 1, link_status = 'active'`). Neither connection overwrites the other's `cloudflare_oauth_connections` row (removing `subject_id` silent overwrite at `cloudflare-integrations.ts:1676-1687`).
  - **Switching Account to API Token or Broker:** Demote primary junction link (`is_primary_for_account = 0, link_status = 'superseded'`) -> `AFTER UPDATE` clears `cloudflare_accounts.oauth_connection_id = NULL` -> account updates to `auth_type = 'api_token'` or `connection_origin = 'broker'` cleanly while Connection A stays `status = 'connected'` for any other linked accounts.
  - **Deleting Primary Connection (or Deleting Owning User):** Ordered `BEFORE DELETE ON cloudflare_oauth_connections` marks `cloudflare_accounts` disconnected/tokenless, demotes primary junction rows (`is_primary_for_account = 0, link_status = 'revoked'`), triggers `AFTER UPDATE` to set `oauth_connection_id = NULL`, and preserves sibling connections' active secondary junction links.

---

## 13. Product Decisions and Compatibility Consequences

### Decision 1 — Primary Account Pointer on Disconnect or Revoke: Explicit Admin Promotion (No Auto-Failover)
- **Resolved Specification (`[PROPOSED DESIGN]`):** Disconnecting or revoking primary Connection A marks `cloudflare_accounts.status = 'disconnected'`, sets Connection A's junction row to `is_primary_for_account = 0, link_status = 'disconnected' | 'revoked'` (automatically clearing `cloudflare_accounts.oauth_connection_id = NULL`), leaves sibling Connection B's junction row intact (`link_status = 'active', is_primary_for_account = 0`), and **never** auto-promotes Connection B. An authorized admin must invoke `POST /api/accounts/:id/select-connection` to promote Connection B.
- **Compatibility Consequences:**
  - `POST /api/accounts/:id/disconnect` (`accounts.ts:3505-3675`) currently leaves `oauth_connection_id` populated (`:3611`); in Phase 1F-B it must transition the primary junction link (`is_primary_for_account = 0, link_status = 'disconnected'`) so `oauth_connection_id` clears cleanly.
  - `DELETE /api/accounts/:id` (`accounts.ts:3677-3721`) currently revokes `row.encrypted_access_token` upstream without checking shared connections (`:3691-3703`)! In Phase 1F-B, `DELETE /api/accounts/:id` **must check sibling junction links** on `row.oauth_connection_id` (matching `disconnect`'s `activeSiblingCount` guard) before calling Cloudflare `/oauth2/revoke`, or avoid revoking a shared `cloudflare_oauth_connections` grant used by sibling accounts.

### Decision 2 — Unification of `/api/accounts/oauth/*` and `cloudflare_oauth_connections`
- **Resolved Specification (`[PROPOSED DESIGN]`):** Unify `/api/accounts/oauth/callback`, `/api/accounts/oauth/confirm`, and `/api/integrations/cloudflare/callback` onto `cloudflare_oauth_connections` + `cloudflare_oauth_connection_accounts` whenever an authenticated `user_id` exists, using gradual compatibility migration for pre-0039 `oauth_connection_id IS NULL` rows (including rows where `created_by IS NULL` due to deleted users).
- **Compatibility Consequences:** Multi-account selections created via `/api/accounts/oauth/confirm` share one `cloudflare_oauth_connections` refresh lease instead of suffering per-account lock splitting on a shared Cloudflare refresh token. Legacy `oauth_connection_id IS NULL` accounts continue working via `cloudflare_accounts` lock columns until an operator reconnects.

### Decision 3 — Cross-Member Visibility vs Promotion Authorization (RBAC Impact Verified)
- **`[VERIFIED FACT]` (RBAC Inspection — `src/worker/types.ts:1-130`):**
  - `viewer`: has **`accounts.read`** (`:58`).
  - `operator`: has **`accounts.read`** (`:67`).
  - `developer`: has **`accounts.read` + `accounts.write`** (`:82-83`).
  - `org_admin`: has **`accounts.read` + `accounts.write` + `accounts.delete` + `org.settings` + `security.manage`** (`:104-106, 123, 125`).
  - `super_admin`: `ALL_PERMISSIONS` (`:129`).
- **Resolved Specification & Security Enforcement (`[PROPOSED DESIGN]`):**
  1. **Personal Re-Auth / Upgrade / Local Connection Actions:** Restricted strictly to the owning `user_id` (`WHERE id = ? AND user_id = ? AND organization_id = ?`).
  2. **Sanitized Cross-Member Metadata Visibility:** `org_admin` and `super_admin` (verified via **`hasMinRole(auth.role, 'org_admin')` AND `requirePermission('accounts.read')`** — **never `accounts.read` alone**, because `viewer` and `operator` hold `accounts.read`, and requiring `hasDelegatedAccessLevel(auth, ['admin'])` when acting via agency delegation) may view sanitized sibling connection metadata (`connectionId`, `userId`, `subjectEmail`, `scopeGrantStatus`, `linkStatus`, `grantedScopes`, `connectionLabel`, `workersReadVerified`) in account/admin management DTOs. Tokens, IVs, `key_version`, and raw secrets are **never** exposed (`sanitizeConnectionForClient`).
  3. **Explicit Primary Connection Promotion (`POST /api/accounts/:id/select-connection`):** **MUST NOT** be authorized by `accounts.read` (and should NOT be open to `developer` even though `developer` holds `accounts.write`, because promoting another member's OAuth grant changes which Cloudflare user token drives org deployments/secrets!). Gate promotion on **`requireVerifiedEmail('sensitive')` + `requirePermission('accounts.write')` + `hasMinRole(auth.role, 'org_admin')` + `hasDelegatedAccessLevel(auth, ['admin'])`** (or introduce dedicated `'accounts.promote'` granted only to `org_admin` and `super_admin`), verify the target `(organization_id, connection_id)` is `status = 'connected'` with an eligible junction link (`link_status != 'revoked'`), and write an explicit audit event recording `actorUserId`, `connectionOwnerUserId`, `connectionId`, and `cloudflareAccountId`.

---

## 14. Test Strategy with Concrete Test Cases

1. **Migration Safety & Rebuild Suite (`scripts/migrate-d1.ts` + `LocalD1Database`):**
   - `TC-MIG-01`: Assert `REQUIRED_MIGRATIONS.length === 39`, `inspectMigrationSqlSafety()` returns `[]`, and fresh (`0001`->`0039`) + dirty incremental (`0001`->`0038`->`0039`) migrations leave `0` `_new`/`_mig*` tables and `0` `PRAGMA foreign_key_check` violations.
   - `TC-MIG-02`: Seed dirty `oauth_states` (`flow_source = 'accounts'` with same-org & cross-org `target_connection_id`), malformed `cloudflare_oauth_pending.accounts_json`, stale `api_token`/`broker`/cross-org `oauth_connection_id`, `'partial'`/`'unknown_omitted'`, null `permission_probe_json`, and conflicting account/connection scopes; verify clean scrub, `[QUARANTINED]` unconsumed invalid states, `workers_read_verified = 0`, and `oauth_reconciliation_issues` rows.
2. **Tenant Isolation & Composite Trigger Suite:**
   - `TC-ISO-01`: Attempt `INSERT` into `cloudflare_oauth_connection_accounts`, `oauth_states`, and `cloudflare_oauth_pending` mixing `Org A` with `Org B` targets -> all fail with `FOREIGN KEY constraint failed`.
   - `TC-ISO-02`: `DELETE FROM cloudflare_accounts` and `DELETE FROM cloudflare_oauth_connections` with referencing `oauth_states` and `cloudflare_oauth_pending` rows -> parent deletes succeed cleanly (`target_*_id` cleared, `organization_id` preserved, 0 `NOT NULL` errors).
3. **Acyclic Primary Pointer & Delete-Ordering Suite:**
   - `TC-PRI-01`: Direct `UPDATE cloudflare_accounts SET oauth_connection_id = connB` without junction row -> aborts; `UPDATE cloudflare_oauth_connection_accounts SET is_primary_for_account = 1, link_status = 'revoked'` -> `CHECK` aborts.
   - `TC-PRI-02`: Demote `connA` (`is_primary_for_account = 0, link_status = 'active'`) + promote `connB` (`is_primary_for_account = 1`) -> `cloudflare_accounts.oauth_connection_id` automatically equals `connB`.
   - `TC-PRI-03`: `DELETE FROM users WHERE id = ownerA` -> cascades `connA`, cleanly nulls `cloudflare_accounts.oauth_connection_id`, preserves `cloudflare_accounts`, preserves 21 downstream tables, and keeps `connB` active.
4. **Refresh Lease, Renewal, Timeout & Ambiguous-Failure Suite:**
   - `TC-LCK-01`: Concurrent refreshes across `resolveAccountToken`, `POST /api/integrations/cloudflare/refresh`, and `POST /api/accounts/:id/quick-connect` issue **1** upstream `/oauth2/token` HTTP call; waiters return updated token.
   - `TC-LCK-02`: Mock `refreshOAuthToken` exceeding `UPSTREAM_REFRESH_TIMEOUT_MS` (`12s`) -> aborts with `AbortController`, preserves existing tokens, sets `status = 'error'`, issues zero retries, logs `refresh_ambiguous_failure`.
   - `TC-LCK-03`: Simulate lease theft before `extendRefreshLease()` -> renewal returns `0` changes, aborts `409 OAUTH_REFRESH_LEASE_LOST`, zero token overwrites.
   - `TC-LCK-04`: Simulate expired lease at Step 7 commit (`refresh_lock_until <= commitNowIso`) or concurrent `/revoke` -> `batchResults[last].meta.changes === 0`, zero account/junction/connection mutations.
5. **Decision 1–3, RBAC & Full 17-Table Encryption Rotation Suite:**
   - `TC-RBAC-01`: `viewer`, `operator`, and `developer` calling sibling visibility / `POST /api/accounts/:id/select-connection` receive `403`; `org_admin` (non-restricted delegation) can view sanitized sibling metadata (zero ciphertexts/IVs) and promote `connB` with audit log emitted.
   - `TC-DEL-01`: Primary `connA` disconnect/revoke leaves `cloudflare_accounts.status = 'disconnected'`, `oauth_connection_id = NULL`, and sibling `connB` intact (`link_status = 'active'`); `DELETE /api/accounts/:id` preserves shared connection token if sibling accounts remain active.
   - `TC-ENC-01`: Populate all **17 D1 tables / 24 encrypted column pairs** (including `project_git_triggers.encrypted_github_token`, `cloudflare_turnstile_configs`, `application_installation_secrets` under `0037` triggers, and `[CONSUMED]`/`[REVOKED]` sentinels), run `rotateAllEncryptedSecrets()` + `retireLegacyD1AutoKey()`, verify `17/17` tables pass under primary key alone; inject SQL error on 1 table and confirm `retireLegacyD1AutoKey()` fails closed.

---

## 15. Remaining Risks and Unresolved Questions

- **Resolved Product Questions:** None — all 3 Section 16 product decisions from B.0 are resolved cleanly in Section 13.
- **Residual Operational Risks (`[UNVERIFIED ASSUMPTION]`):**
  1. **Cross-System Atomicity on Timed-Out Token Rotation (`F-01`):** No cross-system 2PC exists between Cloudflare `/oauth2/token` and D1. A `12s` timeout occurring *after* Cloudflare rotated a single-use refresh token preserves old encrypted tokens safely as `'error'`, and the following attempt transitions cleanly to `'expired'` on Cloudflare's `invalid_grant`.
  2. **Ephemeral KV Ciphertexts During Key Rotation (`F-06`):** `mfa_pending` (10m TTL) and `oauth_exchange` (2m TTL) in `APP_KV` are not re-encrypted; operators must keep `ENCRYPTION_KEY_PREVIOUS` active for at least `15 minutes` after rotating keys before removing it.
  3. **D1 Row/Statement Limits During Reconciler Cutover (`F-05`):** Orgs with many connections/accounts require cursor-paginated batches (`LIMIT 50`) in the mandatory Phase 1F-B cutover reconciler so Worker CPU/D1 subrequest quotas are never exceeded.

---

## 16. Implementation Prerequisites

Before beginning Phase 1F-B implementation (`migrations/0039_*.sql` and Worker changes):
1. Author `migrations/0039_*.sql` matching Sections 6 & 7 and implement exact schema parity inside `performBootstrap()` + `REQUIRED_MIGRATIONS` (`src/worker/d1-bootstrap.ts`), verifying `npm run migrations:check` passes.
2. Add `AbortController` timeouts across `CloudflareApiClient` OAuth methods (`src/worker/cloudflare-api.ts:500-617`) and build the shared D1 CAS `refreshOAuthTokenWithLease()` service used by `credentials.ts`, `cloudflare-integrations.ts`, and `accounts.ts`.
3. Update `oauth_states` and `cloudflare_oauth_pending` writers/readers in `accounts.ts` and `cloudflare-integrations.ts` to populate `target_account_id` vs `target_connection_id` without polymorphic overloading, remove `subject_id` silent overwrite (`cloudflare-integrations.ts:1676-1687`), and unify `/api/accounts/oauth/*` onto `cloudflare_oauth_connections`.
4. Fix `DELETE /api/accounts/:id` (`accounts.ts:3677-3721`) shared-connection revocation safety, implement Decision 1 disconnect/revoke behavior, and add Decision 3 RBAC-gated admin metadata endpoints + `POST /api/accounts/:id/select-connection`.
5. Upgrade `src/worker/services/encryption-rotation.ts` to fail-closed scanning/rotation across all **17 D1 tables (24 column pairs)** and upgrade `src/worker/services/auth-cleanup.ts` to purge `cloudflare_oauth_pending`, `broker_oauth_states`, and `broker_oauth_pending`.
6. Execute the mandatory Phase 1F-B cutover reconciler (`oauth_reconciliation_runs`) and pass the full Section 14 Vitest + local D1 test suite before production cutover.

---

## 17. Final Go/No-Go Assessment

- **Design Completeness & Readiness Verdict (`PHASE 1F-B.0.1`):** **`PASS` (Design Ready for Phase 1F-B Implementation)**
- **Rationale:**
  - All six B.0 audit defects (**F-01** through **F-06**) are completely remediated with verified repository citations, acyclic SQLite trigger semantics, `scripts/migrate-d1.ts`-compliant `*_new` table rebuilds (`ON DELETE NO ACTION` + selective `BEFORE DELETE` nullification), explicit lease renewal + upstream timeout failure handling, mandatory resumable secondary-link reconciliation, and complete **17-table (24-column-pair) + 2-KV-key** fail-closed encryption coverage.
  - All three product decisions from B.0 Section 16 (**Decision 1**, **Decision 2**, **Decision 3**) are resolved and translated into concrete schema, runtime compatibility, and RBAC permission boundaries (`src/worker/types.ts`).
  - Implementation & Production Cutover Gate remains governed by completing all items in **Section 16** and passing all **Section 14** tests during Phase 1F-B.

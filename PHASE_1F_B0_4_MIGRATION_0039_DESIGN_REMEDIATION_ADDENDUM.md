# Phase 1F-B.0.4 — Migration 0039 Design Blocker Remediation Addendum

> **Document Classification:** STRICTLY READ-ONLY DESIGN REMEDIATION ADDENDUM — **NOT EXECUTED / NOT IMPLEMENTED**  
> **Remediates:** Every finding (`CRIT-01`–`CRIT-03`, `HIGH-01`–`HIGH-05`, `MED-01`–`MED-03`, `LOW-01`) in `PHASE_1F_B0_3_MIGRATION_0039_FINAL_BLOCKER_AUDIT.md`  
> **Supersedes Conflicting Portions Of:**
> - `PHASE_1F_B0_2_MIGRATION_0039_FINAL_DESIGN_AUDIT.md` (Section 4.2 timeouts, Section 5 Steps 4/6/7 SQL, Section 7 `<target_table>` lease SQL, Section 8 encryption table baseline count, Section 9 `TC-MIG-03`)
> - `PHASE_1F_B0_1_MIGRATION_0039_DESIGN_CORRECTIONS.md` (earlier conflicting drafts)
> - `PHASE_1F_B0_MIGRATION_0039_ARCHITECTURE_DESIGN.md` (baseline design)
>
> **Mutation Guard:** Zero source files, tests, workflows, configs, or existing migrations (`0001`–`0038`) were modified; `migrations/0039_*.sql` was **not** created; zero SQL was executed; zero local/remote D1 databases, KV namespaces, R2 buckets, or Cloudflare resources were queried or modified; and nothing was deployed.

---

## Epistemic Labeling Legend

- **`[VERIFIED FACT]`**: Directly observed in repository files (`migrations/0001`–`0038`, `src/*`, `scripts/*`, `tests/*`, `wrangler.toml`) or prior audit documents with exact paths and line numbers.
- **`[PROPOSED CORRECTION]`**: Authoritative SQL pseudocode, TypeScript contracts, state machines, or test specifications introduced by this addendum to resolve Phase 1F-B.0.3 blockers (**design specification only — not implemented**).
- **`[STATIC DESIGN ANALYSIS]`**: Deterministic SQLite/D1 constraint, trigger-firing, schema, or concurrency behavior derived statically without executing SQL.
- **`[UNVERIFIED ASSUMPTION]`**: Operational or upstream Cloudflare OAuth behavior requiring staging/local execution verification during Phase 1F-B implementation.

---

## 1. Executive Summary and Verdict

### 1.1 Verdict: **`PASS — ready to request Phase 1F-B implementation approval.`**

All design-level Critical, High, Medium, and Low blockers identified in `PHASE_1F_B0_3_MIGRATION_0039_FINAL_BLOCKER_AUDIT.md` are fully resolved in this addendum:

| Blocker Track | Prior B.0.3 Status | B.0.4 Remediation Summary | Post-Remediation Design Status |
| :--- | :--- | :--- | :--- |
| **Track A — Refresh Lease Architecture (Finding 1)** | **`FAIL`** | Eliminated generic `<target_table>` dynamic SQL in favor of three explicit, schema-compatible SQL branches (`cloudflare_oauth_connections`, legacy unlinked `cloudflare_accounts WHERE oauth_connection_id IS NULL`, and `connection_origin = 'broker'` `cloudflare_accounts`), enforcing promotion guards (`NOT EXISTS` primary junction link), `12s`/`5s`/`8s`/`6s` `AbortController` timeouts, ciphertext preservation on ambiguous failures, and `45s`/`15s` checkpoint fencing without 2PC claims. | **`PASS`** |
| **Track B — Scope Provenance Integrity (Finding 2)** | **`FAIL`** | Established one fail-closed provenance specification across 0039 backfill, `scope-response.ts`, `cloudflare-integrations.ts`, `broker.ts`, DTOs, and UI. Stopped fabricating `'omitted_identical_inferred'` from `'unknown_omitted'`, stopped promoting `'partial'` to `'provider_explicit'`, excluded `connection_origin = 'broker'` from direct-OAuth status rewriting, normalized `'full'`/`NULL` conservatively, enforced JSON array/non-empty/element validation, and blocked connection-level upgrades. | **`PASS`** |
| **Track C — Pending OAuth Quarantine (Finding 3)** | **`FAIL`** | Specified a closed 5-state machine (`PENDING`, `QUARANTINED`, `CONSUMED`, `EXPIRED`, `PURGED`) with `quarantined_at` / `quarantine_reason` + `CHECK` constraints for `cloudflare_oauth_pending` and `broker_oauth_pending`, full structural JSON/element/`scopeMetadata` detection, `[QUARANTINED]` token/IV scrubbing, strict Zod validation, fail-closed `409`/`422` API behavior removing `provider_confirmed_full` fabrication, secret-free `raw_evidence_json` allowlist, and rotation/cleanup integration. | **`PASS`** |
| **Track D — Migration & Reconciler Tests (Finding 4)** | **`FAIL`** | Split invalid twice-consecutive `TC-MIG-03` into `TC-MIG-03A` (one-time Steps 1–9 DDL + `_wm_migrations` skip/checksum guard + partial failure check) and `TC-MIG-03B` (resumable Step 10 batch crash/resume + repeatable idempotency + Step 11 invariant gate). | **`PASS`** |
| **Track E — Cross-Cutting Compatibility** | **`FAIL`** | Documented complete implementation prerequisites for all 11 caller paths, junction-first lifecycle, acyclic triggers, composite FKs, `select-connection` & RBAC, all **17 D1 encrypted tables (24 pairs)** + **2 KV prefixes**, strict `listRowsStrict` rotation (fixing B.0.3's baseline count correction from 7/10 to 8/11 scanned in current code), `[QUARANTINED]`/`[CONSUMED]`/`[REVOKED]` sentinels, cleanup cron, and bootstrap `39` parity. | **`PASS`** |

> **Governance Boundary:** This **`PASS`** verdict certifies only that the **design specification** satisfies all acceptance criteria to *request* Phase 1F-B implementation approval. It does **not** authorize writing code, creating `migrations/0039_*.sql`, mutating D1/KV/R2, or deploying.

---

## 2. Source Baseline and Evidence

All design corrections in Tracks A–E are anchored to directly observed repository files:

1. **Migrations & Schema (`[VERIFIED FACT]`):**
   - `migrations/0001_initial.sql` through `migrations/0038_cloudflare_oauth_permissions.sql` (exactly **38** migration files; zero `0039_*.sql` files).
   - `cloudflare_accounts` (`0001:75-104`, `0013:25-28`, `0014:92-104`, `0015:18-19`, `0017:9-10`): already contains `refresh_lock_id TEXT` and `refresh_lock_until TEXT` (`0015:18-19`, verified in `tests/cbiv-broker-hardening.test.ts:65-68` and `src/worker/d1-bootstrap.ts:4245-4246`); `status CHECK ('connected', 'disconnected', 'error', 'expired', 'pending')` (`0001:82`); columns `authorized_features_json`, `oauth_scopes`, `permissions_json`, `granted_capabilities_json`, `last_verified_at`, `last_synced_at` — **no** `granted_features_json`, **no** `last_refreshed_at`, **no** `'revoked'` status.
   - `cloudflare_oauth_connections` (`0017:12-46`): `status CHECK ('connected', 'expired', 'revoked', 'disconnected', 'error')` (`0017:18`); columns `requested_scopes_json`, `granted_scopes_json`, `requested_features_json`, `authorized_account_ids_json`, `authorized_accounts_json`, `last_synced_at`, `last_refreshed_at` — **no** `authorized_features_json`, **no** `oauth_scopes`, **no** `permissions_json`, **no** `last_verified_at`.
   - `oauth_states` (`0001:109-123`, `0008:19-20`, `0017:3-7`): `organization_id TEXT NOT NULL`, `target_connection_id TEXT`, `idx_oauth_states_hash`, `idx_oauth_states_expires`.
   - `cloudflare_oauth_pending` (`0013:30-49`): `organization_id TEXT NOT NULL`, `idx_cf_oauth_pending_org`; lacks typed scope columns, `target_account_id`, `target_connection_id`, `quarantined_at`, `quarantine_reason`.
   - `broker_oauth_pending` (`0014:60-90`, `0015:23`): `scope_grant_status TEXT NOT NULL CHECK (scope_grant_status IN ('full', 'partial', 'unknown_omitted')) DEFAULT 'partial'` (`0014:77`), `idx_broker_oauth_pending_org`, `idx_broker_oauth_pending_inst`.
2. **Migration Runner & Bootstrap (`[VERIFIED FACT]`):**
   - `scripts/migrate-d1.ts:12-87` (`inspectMigrationSqlSafety`) and `:139-148` (enforces 1:1 parity with `REQUIRED_MIGRATIONS` in `src/worker/d1-bootstrap.ts:4-43`, currently length `38`).
   - `src/runtime/d1-sqlite.ts:273-385` (`_wm_migrations` tracks applied status + SHA-256 checksum; runs each applied migration once and throws `Migration checksum drift detected` on drift; runs `PRAGMA foreign_key_check;` and checks for leftover `_mig*`/`*_new` tables).
   - `wrangler.toml:50, 77, 104`: sets `DISABLE_RUNTIME_MIGRATIONS = "true"`.
3. **Runtime Refresh, Scope, Pending, Encryption, Cleanup, and Caller Code (`[VERIFIED FACT]`):**
   - `src/worker/cloudflare-api.ts:485-655`: `exchangeOAuthCode`, `refreshOAuthToken`, `getOAuthUserInfo`, `revokeOAuthToken` lack `AbortController` timeouts (only `getAccountWorkersSubdomain` / `getScriptSubdomain` accept `{ signal }`).
   - `src/integrations/clareos-auth/broker-client.ts:85-118, 470-583`: `BrokerClient` enforces `AbortController` `timeoutMs` (`DEFAULT_BROKER_TIMEOUT_MS`), accepts `{ timeoutMs }` in constructor (`Math.max(1000, Math.min(30_000, ...))`), and parses `brokerRedeemedPayloadSchema` (`scopeGrantStatus: z.enum(['full', 'partial', 'unknown_omitted'])`).
   - `src/worker/services/credentials.ts:19-70, 118-619`: `CloudflareAccountRow` omits `refresh_lock_*` and new provenance columns; `inFlightTokenRefreshes` is an isolate-local `Map`; `performOAuthTokenRefresh` (both broker `:160-235` and direct `:237-533`) runs without D1 CAS lease acquisition.
   - `src/worker/routes/cloudflare-integrations.ts:346-560, 1659-2306, 2550-2730, 2909-3127`: `/refresh` runs unlocked; callback writes `oauth_connection_id` directly and overwrites same `subject_id`; `normalizeScopeGrantStatusForCompare` maps `'partial'` -> `'provider_confirmed_partial'`, `'unknown_omitted'` -> `'omitted_identical_inferred'`, and omits `'full'`.
   - `src/integrations/cloudflare/oauth/scope-response.ts:4-46, 298-433`: `normalizeStoredScopeGrantStatus` maps `'partial'` -> `'provider_explicit'` (`isAuthoritative: true`), `'unknown_omitted'` -> `'omitted_inferred'` (`isAuthoritative: true`), and omits `'full'`.
   - `src/worker/routes/accounts.ts:234-255, 455, 612, 818-847, 994-1205, 2075-2456, 2574-2780, 3338, 3505-3721`: `createOAuthAuthorizationFlow` writes `targetAccountId` into `target_connection_id`; `parsePendingAccountsPayload` swallows parse errors; `GET /oauth/pending/:token` returns `200 OK` with `accounts: []` and defaults missing `scopeMetadata` to `'provider_confirmed_full'` / `'provider_explicit'` / `scopeConfirmedByProvider: true`; `quick-connect` runs unlocked refresh and mutates `oauth_connection_id = NULL` directly; `DELETE /api/accounts/:id` revokes shared tokens without checking sibling links.
   - `src/worker/routes/broker.ts:300-424, 1639-1748`: `upsertBrokerCloudflareAccount` writes `oauth_connection_id = NULL` directly; broker pending endpoints swallow malformed `accounts_json` into `[]` (`200 OK`).
   - `src/worker/services/encryption-rotation.ts:118-598`: uses `listRowsSafe()` fail-open helper and scans **8 of 17 encrypted D1 tables (11 of 24 ciphertext+IV pairs)** (`cloudflare_accounts` x3, `worker_bindings` x1, `project_git_triggers.encrypted_webhook_secret` x1, `alert_webhooks` x1, `users` x1, `oauth_states` x1, `user_oauth_states` x1, `worker_proxy_mappings` x2) — omitting `project_git_triggers.encrypted_github_token` (`0018:21-22`) plus **9 tables** (`cloudflare_oauth_pending`, `broker_installations`, `broker_oauth_states`, `broker_oauth_pending`, `cloudflare_oauth_connections`, `cloudflare_turnstile_configs`, `ai_provider_credentials`, `project_build_runners`, `application_installation_secrets`). *(Correction to `B.0.3`: current code scans 8/17 tables and 11/24 pairs, not 7/10; 9 tables and 13 pairs remain unguarded.)*
   - `src/worker/services/auth-cleanup.ts:87-226`: prunes `oauth_states` and `user_oauth_states` but omits `cloudflare_oauth_pending`, `broker_oauth_states`, and `broker_oauth_pending`.
   - `src/worker/types.ts:1-149`: `accounts.read` is held by `viewer`/`operator`/`developer`, `accounts.write` by `developer`, and admin authority resides in `org_admin`/`super_admin`.
   - `src/components/integrations/CloudflareOAuthPanel.tsx:380-536` and `src/components/AccountsView.tsx`: lack `scopeResponseProvenance` / `scopeConfirmedByProvider` / `needsUserAttention` indicators, sibling connection UI, and primary selection controls.

---

## 3. Track A — Refresh Lease Correction

**Resolves:** Finding 1 (`HIGH-01`, `HIGH-02`, `MED-02`), replacing `B.0.2` Section 7 (`:1098-1170`).

### 3.1 Elimination of Generic `<target_table>` SQL & Explicit Schema-Compatible Branches (`[PROPOSED CORRECTION]`)

`refreshOAuthTokenWithLease()` **MUST NOT** interpolate `<target_table>` dynamically or assume shared columns across tables. Token refresh is statically decomposed into **three explicit, strongly-typed branches**:

1. **Branch 1 (`direct_connection`):** Direct OAuth account with `oauth_connection_id IS NOT NULL` (or connection-level refresh from `/api/integrations/cloudflare/refresh`), locking and persisting on **`cloudflare_oauth_connections`**, plus fan-out fenced updates to linked **`cloudflare_accounts`** (`WHERE oauth_connection_id = :connectionId`) and active **`cloudflare_oauth_connection_accounts`** (`WHERE connection_id = :connectionId`).
2. **Branch 2 (`legacy_unlinked_account`):** Legacy direct OAuth account with `auth_type = 'oauth' AND COALESCE(connection_origin, 'direct') != 'broker' AND oauth_connection_id IS NULL`, locking and persisting solely on **`cloudflare_accounts`**, fenced at every step against concurrent promotion to a connection (`AND oauth_connection_id IS NULL AND NOT EXISTS (SELECT 1 FROM cloudflare_oauth_connection_accounts j WHERE j.cloudflare_account_id = cloudflare_accounts.id AND j.is_primary_for_account = 1)`).
3. **Branch 3 (`broker_account`):** Broker-origin OAuth account (`auth_type = 'oauth' AND connection_origin = 'broker'`), locking and persisting on **`cloudflare_accounts`** (`WHERE connection_origin = 'broker' AND oauth_connection_id IS NULL`), synchronized with `verifyBrokerAccountInstallationActive()` before and after the upstream broker refresh call (`credentials.ts:90-116, 185`).

### 3.2 Authoritative Per-Branch Column & Transition Mapping (`[PROPOSED CORRECTION]`)

| Semantic Attribute | Branch 1: `cloudflare_oauth_connections` (Lock Row) | Branch 1 Linked Accounts: `cloudflare_accounts` + Junction | Branch 2: Legacy Unlinked `cloudflare_accounts` | Branch 3: Broker `cloudflare_accounts` |
| :--- | :--- | :--- | :--- | :--- |
| **Permitted `status` `CHECK` values** | `'connected'`, `'expired'`, `'revoked'`, `'disconnected'`, `'error'` (`0017:18`) | Accounts: `'connected'`, `'disconnected'`, `'error'`, `'expired'`, `'pending'` (`0001:82`). Junction `link_status`: `'active'`, `'error'`, `'expired'`, `'disconnected'`, `'revoked'`, `'superseded'` (`0039` Step 6). | `'connected'`, `'disconnected'`, `'error'`, `'expired'`, `'pending'` (map connection `'revoked'` concepts -> `'disconnected'`/`'expired'`, **never** write `'revoked'`) | `'connected'`, `'disconnected'`, `'error'`, `'expired'`, `'pending'` (**never** write `'revoked'`) |
| **Active Lock Exclusion Predicate** | `status NOT IN ('revoked', 'disconnected')` | Accounts: `status != 'disconnected'`. Junction: `link_status NOT IN ('disconnected', 'revoked', 'superseded')`. | `status != 'disconnected' AND auth_type = 'oauth' AND COALESCE(connection_origin, 'direct') != 'broker' AND oauth_connection_id IS NULL` | `status != 'disconnected' AND auth_type = 'oauth' AND connection_origin = 'broker' AND oauth_connection_id IS NULL` |
| **Failure `status` Mapping (Auth 400/401/403 vs Ambiguous 429/5xx/Abort)** | Auth reject -> `'expired'`; Ambiguous/scope-failClosed -> `'error'` | Accounts: `'expired'` / `'error'`. Junction: `'expired'` / `'error'`. | Auth reject -> `'expired'`; Ambiguous/scope-failClosed -> `'error'` | Auth reject or broker `revoked: true` -> `'expired'` (or `'disconnected'` on explicit broker revocation notice); Ambiguous/502/504/Timeout -> `'error'` |
| **Feature & Scope Metadata Columns** | `requested_scopes_json`, `granted_scopes_json`, `scope_grant_status`, `scope_response_provenance`, `scope_confirmed_by_provider`, `needs_user_attention`, `missing_scopes_json`, `extra_scopes_json`, `rejected_scopes_json`, `lost_scopes_json`, `granted_features_json`, `scope_discrepancy_summary_json` | Accounts: `oauth_scopes`, `requested_scopes_json`, `granted_scopes_json`, `missing_scopes_json`, `extra_scopes_json`, `rejected_scopes_json`, `lost_scopes_json`, `scope_grant_status`, `scope_response_provenance`, `scope_confirmed_by_provider`, `needs_user_attention`, `authorized_features_json`, `permissions_json`, `scope_discrepancy_summary_json`. Junction: matching `scope_*`, `authorized_features_json`, `scope_discrepancy_summary_json`. | `oauth_scopes`, `requested_scopes_json`, `granted_scopes_json`, `missing_scopes_json`, `extra_scopes_json`, `rejected_scopes_json`, `lost_scopes_json`, `scope_grant_status`, `scope_response_provenance`, `scope_confirmed_by_provider`, `needs_user_attention`, `authorized_features_json`, `permissions_json`, `scope_discrepancy_summary_json` (**NO `granted_features_json`**) | `granted_scopes_json = COALESCE(:grantedScopesJson, granted_scopes_json)`, `oauth_scopes = COALESCE(:scopeString, oauth_scopes)`, `permissions_json = COALESCE(:grantedScopesJson, permissions_json)`, `authorized_features_json = '[]'` (preserve broker `scope_grant_status`, `requested_scopes_json`, `missing_scopes_json`, `granted_capabilities_json`) |
| **Timestamp Columns** | `last_refreshed_at = :nowIso`, `last_synced_at` (optional probe), `updated_at = :nowIso` (**NO `last_verified_at`**) | Accounts: `last_verified_at = :nowIso` (if probed), `updated_at = :nowIso` (**NO `last_refreshed_at`**). Junction: `last_verified_at = CASE WHEN :probed = 1 THEN :nowIso ELSE last_verified_at END`, `updated_at = :nowIso`. | `last_verified_at = CASE WHEN :probed = 1 THEN :nowIso ELSE last_verified_at END`, `updated_at = :nowIso` (**NO `last_refreshed_at`**) | `last_verified_at = :nowIso`, `updated_at = :nowIso` (**NO `last_refreshed_at`**) |
| **Lock Columns (Acquire / Renew / Release)** | `cloudflare_oauth_connections.refresh_lock_id`, `refresh_lock_until` | Released ONLY via final statement in Branch 1 `DB.batch()`. | `cloudflare_accounts.refresh_lock_id`, `refresh_lock_until` (`0015:18-19`) | `cloudflare_accounts.refresh_lock_id`, `refresh_lock_until` (`0015:18-19`) |

### 3.3 Upstream HTTP Timeouts, `AbortController` Handling, and Lease Timing Budget (`[PROPOSED CORRECTION]`)

1. **Mandatory `AbortController` Timeouts in `src/worker/cloudflare-api.ts` and `BrokerClient`:**
   - Implement an internal helper `fetchWithTimeout(url, init, timeoutMs, externalSignal?)` using `AbortController`:
     - **`refreshOAuthToken()` (`cloudflare-api.ts:537-579`):** **`12_000 ms`** (`UPSTREAM_REFRESH_TIMEOUT_MS`), **0 automatic HTTP retries**.
     - **`exchangeOAuthCode()` (`cloudflare-api.ts:485-535`):** **`12_000 ms`**, **0 automatic HTTP retries**.
     - **`getOAuthUserInfo()` (`cloudflare-api.ts:581-590`):** **`5_000 ms`**.
     - **`revokeOAuthToken()` (`cloudflare-api.ts:592-617`):** **`8_000 ms`**.
     - **Optional `quick-connect` probe (`listWorkerScripts` / `getAccountWorkersSubdomain` / `probeAccountPermissions`):** **`6_000 ms`** (`OPTIONAL_PROBE_TIMEOUT_MS`) passed via `{ signal }`.
     - **Broker `refreshCloudflareToken()` (`broker-client.ts:475, 510-534`):** Override `createBrokerClient(env, { timeoutMs: 12_000 })` (rather than the `30_000 ms` max cap) inside the broker lease path so the `12s` upstream cap matches direct OAuth inside the `45s` lease!
   - **Cancellation & Cleanup Discipline:**
     - Create `const controller = new AbortController(); const timer = setTimeout(() => controller.abort(), timeoutMs);` (combining with `externalSignal` if provided via abort forwarding/cleanup).
     - Wrap `fetchFn(...)` AND response body read (`response.json()` / `response.text()`) inside `try { ... } finally { clearTimeout(timer); }`, so a slow streaming body cannot outlive the `12s` budget and zero timer handles leak in Worker isolates.
     - On `AbortError` (or any timeout error), consume/cancel any unread `response.body?.cancel().catch(() => undefined)` and classify deterministically as **`AMBIGUOUS_UPSTREAM_TIMEOUT`** (`httpStatus: 504`, `retryableExternally: false` inside lease).
   - **Error Classification Matrix:**
     - **Class A (`DEFINITIVE_AUTH_REJECT`):** Direct HTTP `400`, `401`, `403` (including `invalid_grant` / revoked grant) OR `BrokerClientError` with `revoked === true` or status `400`/`401`/`403` -> transitions lock target + accounts/links to **`'expired'`**, **preserves** existing ciphertexts/expiry (`status = 'expired'`, `scope_confirmed_by_provider = 0`, `needs_user_attention = 1`), returns `401`.
     - **Class B (`AMBIGUOUS_UPSTREAM_FAILURE`):** `AbortError` (`12s` timeout), HTTP `429`/`5xx`, DNS/TLS/socket error, malformed JSON/schema, or `BrokerClientError` (`BROKER_TIMEOUT` / `502` / `504`) -> **preserves 100%** of existing `encrypted_access_token`, `encrypted_refresh_token`, IVs, `key_version`, and `token_expires_at`; transitions to **`'error'`** (`needs_user_attention = 1`), records `refresh_ambiguous_failure` audit event, returns `504` (timeout) or `502`. **Zero automatic retries** inside the lease.
     - **Class C (`FAIL_CLOSED_SCOPE_REJECTION`):** `scopeResolution.failClosed === true` -> **preserves** existing encrypted ciphertexts & expiry (never stores rejected replacement tokens), clears active `oauth_scopes` / `authorized_features_json` / `permissions_json` (`'[]'`), sets `status = 'error'`, `scope_confirmed_by_provider = 0`, `needs_user_attention = 1`, records discrepancy, returns `422 INVALID_REFRESH_SCOPE`.
2. **45-Second Lease Timing Reconciliation & No-2PC Warning (`[STATIC DESIGN ANALYSIS]` & `[UNVERIFIED ASSUMPTION]`):**
   - `LOCK_TTL_SECONDS = 45` (`45_000 ms`), `LEASE_RENEWAL_THRESHOLD_MS = 15_000`, `UPSTREAM_REFRESH_TIMEOUT_MS = 12_000`, `OPTIONAL_PROBE_TIMEOUT_MS = 6_000`, `WAIT_MAX_MS = 10_000` (`[120, 220, 350, 500, 750, 1000] ms + 0..50ms jitter`), `PROACTIVE_REFRESH_WINDOW_MS = 120_000`.
   - Worst-case normal latency: `12_000 ms` (upstream) + `6_000 ms` (optional probe) + `< 2_000 ms` (crypto + D1 I/O) = `<= 20_000 ms`, leaving `>= 25_000 ms` margin inside the `45s` lease.
   - Conditional synchronous `extendRefreshLease()` (NO `setInterval`/background heartbeat) executes ONLY if `lockUntilMs - Date.now() < 15_000` at **Checkpoint A** (pre-probe) and **Checkpoint B** (pre-Step 7 fenced commit), resetting `refresh_lock_until = now + 45s` only if `refresh_lock_id = :lockId AND status NOT IN (...)` (`changes === 1` required, else abort `409 OAUTH_REFRESH_LEASE_LOST`).
   - **CRITICAL NO-2PC GUARANTEE BOUNDARY:** **Exactly-once upstream `/oauth2/token` (or broker refresh) is NOT guaranteed.** Because Cloudflare OAuth / ClareOS Auth Broker and D1 lack distributed two-phase commit (2PC), a single-use rotating refresh token redeemed upstream immediately before a `12s` `AbortError`, Worker isolate kill, or lease expiration before D1 commit will be spent upstream while D1 retains the old ciphertexts (`status = 'error'`). The subsequent refresh receives `invalid_grant` (Class A) and transitions cleanly to `'expired'` for interactive reauthorization.

### 3.4 Table-Specific SQL Pseudocode for All Three Branches (`[PROPOSED CORRECTION]`)

#### Branch 1: `cloudflare_oauth_connections` (`direct_connection`)

```sql
-- B1.1 Acquire CAS Lease on cloudflare_oauth_connections
UPDATE cloudflare_oauth_connections
   SET refresh_lock_id = :lockId,
       refresh_lock_until = :lockUntilIso,
       updated_at = :nowIso
 WHERE id = :connectionId
   AND organization_id = :organizationId
   AND status NOT IN ('revoked', 'disconnected')
   AND (refresh_lock_until IS NULL OR refresh_lock_until <= :nowIso);
-- Check meta.changes === 1 (else enter 10s waiter backoff polling cloudflare_oauth_connections)

-- B1.2 Checkpoint A / Checkpoint B Conditional Renewal (only if lockUntilMs - Date.now() < 15_000)
UPDATE cloudflare_oauth_connections
   SET refresh_lock_until = :extendedLockUntilIso,
       updated_at = :renewNowIso
 WHERE id = :connectionId
   AND organization_id = :organizationId
   AND refresh_lock_id = :lockId
   AND status NOT IN ('revoked', 'disconnected')
   AND refresh_lock_until > :renewNowIso;
-- Check meta.changes === 1 (else throw 409 OAUTH_REFRESH_LEASE_LOST)

-- B1.3 Fenced Atomic DB.batch() Success Commit (Statements 1..3 in one batch)
-- Statement 1: Update primary-linked & matching direct OAuth cloudflare_accounts
UPDATE cloudflare_accounts
   SET encrypted_access_token = :encAccessCipher,
       access_token_iv = :encAccessIv,
       encrypted_refresh_token = COALESCE(:encRefreshCipher, encrypted_refresh_token),
       refresh_token_iv = COALESCE(:encRefreshIv, refresh_token_iv),
       key_version = :keyVersion,
       token_expires_at = :newExpiresAt,
       oauth_scopes = :grantedScopeString,
       requested_scopes_json = :requestedScopesJson,
       granted_scopes_json = :grantedScopesJson,
       missing_scopes_json = :missingScopesJson,
       extra_scopes_json = :extraScopesJson,
       rejected_scopes_json = :rejectedScopesJson,
       lost_scopes_json = :lostScopesJson,
       scope_grant_status = :scopeGrantStatus,
       scope_response_provenance = :scopeResponseProvenance,
       scope_confirmed_by_provider = :scopeConfirmedByProviderInt,
       needs_user_attention = :needsUserAttentionInt,
       scope_discrepancy_summary_json = :scopeDiscrepancySummaryJson,
       authorized_features_json = :authorizedFeaturesJson,
       permissions_json = :grantedScopesJson,
       status = CASE WHEN status = 'error' AND :hasActivePerms = 0 THEN 'error' ELSE 'connected' END,
       status_message = :statusMessage,
       last_verified_at = CASE WHEN :probed = 1 THEN :commitNowIso ELSE last_verified_at END,
       updated_at = :commitNowIso
 WHERE oauth_connection_id = :connectionId
   AND organization_id = :organizationId
   AND auth_type = 'oauth'
   AND COALESCE(connection_origin, 'direct') != 'broker'
   AND status != 'disconnected'
   AND EXISTS (
     SELECT 1 FROM cloudflare_oauth_connections c
      WHERE c.id = :connectionId AND c.organization_id = :organizationId
        AND c.refresh_lock_id = :lockId AND c.refresh_lock_until > :commitNowIso
        AND c.status NOT IN ('revoked', 'disconnected')
   );

-- Statement 2: Update all non-disconnected/revoked/superseded junction links for this connection
UPDATE cloudflare_oauth_connection_accounts
   SET link_status = CASE WHEN link_status IN ('error','expired') THEN 'active' ELSE link_status END,
       scope_grant_status = :scopeGrantStatus,
       requested_scopes_json = :requestedScopesJson,
       granted_scopes_json = :grantedScopesJson,
       missing_scopes_json = :missingScopesJson,
       extra_scopes_json = :extraScopesJson,
       rejected_scopes_json = :rejectedScopesJson,
       lost_scopes_json = :lostScopesJson,
       scope_response_provenance = :scopeResponseProvenance,
       scope_confirmed_by_provider = :scopeConfirmedByProviderInt,
       needs_user_attention = :needsUserAttentionInt,
       authorized_features_json = :authorizedFeaturesJson,
       scope_discrepancy_summary_json = :scopeDiscrepancySummaryJson,
       last_verified_at = CASE WHEN :probed = 1 THEN :commitNowIso ELSE last_verified_at END,
       updated_at = :commitNowIso
 WHERE connection_id = :connectionId
   AND organization_id = :organizationId
   AND link_status NOT IN ('disconnected', 'revoked', 'superseded')
   AND EXISTS (
     SELECT 1 FROM cloudflare_oauth_connections c
      WHERE c.id = :connectionId AND c.organization_id = :organizationId
        AND c.refresh_lock_id = :lockId AND c.refresh_lock_until > :commitNowIso
        AND c.status NOT IN ('revoked', 'disconnected')
   );

-- Statement 3 (LAST — Fencing Gate + Lock Release): Update cloudflare_oauth_connections
UPDATE cloudflare_oauth_connections
   SET encrypted_access_token = :encAccessCipher,
       access_token_iv = :encAccessIv,
       encrypted_refresh_token = COALESCE(:encRefreshCipher, encrypted_refresh_token),
       refresh_token_iv = COALESCE(:encRefreshIv, refresh_token_iv),
       key_version = :keyVersion,
       token_expires_at = :newExpiresAt,
       requested_scopes_json = :requestedScopesJson,
       granted_scopes_json = :grantedScopesJson,
       scope_grant_status = :scopeGrantStatus,
       scope_response_provenance = :scopeResponseProvenance,
       scope_confirmed_by_provider = :scopeConfirmedByProviderInt,
       needs_user_attention = :needsUserAttentionInt,
       missing_scopes_json = :missingScopesJson,
       extra_scopes_json = :extraScopesJson,
       rejected_scopes_json = :rejectedScopesJson,
       lost_scopes_json = :lostScopesJson,
       granted_features_json = :authorizedFeaturesJson,
       scope_discrepancy_summary_json = :scopeDiscrepancySummaryJson,
       status = 'connected',
       status_message = :statusMessage,
       last_refreshed_at = :commitNowIso,
       refresh_lock_id = NULL,
       refresh_lock_until = NULL,
       updated_at = :commitNowIso
 WHERE id = :connectionId
   AND organization_id = :organizationId
   AND refresh_lock_id = :lockId
   AND refresh_lock_until > :commitNowIso
   AND status NOT IN ('revoked', 'disconnected');
-- Check batchResults[2].meta.changes === 1; if 0 -> throw 409 OAUTH_REFRESH_LEASE_LOST

-- B1.4 Failure Fenced Commit (Class A 'expired' or Class B/C 'error' — PRESERVES ciphertexts & expiry!)
-- Same 3-statement EXISTS-fenced DB.batch() setting status/link_status = :failureStatus ('expired'|'error'),
-- status_message = :msg, scope_confirmed_by_provider = 0, needs_user_attention = 1,
-- (if Class C failClosed: oauth_scopes = '', granted_scopes_json = '[]', authorized_features_json/granted_features_json = '[]', permissions_json = '[]'),
-- and releasing refresh_lock_id = NULL, refresh_lock_until = NULL on Statement 3.

-- B1.5 Best-Effort finally Release
UPDATE cloudflare_oauth_connections
   SET refresh_lock_id = NULL,
       refresh_lock_until = NULL
 WHERE id = :connectionId
   AND organization_id = :organizationId
   AND refresh_lock_id = :lockId;
```

#### Branch 2: Legacy Unlinked Direct OAuth `cloudflare_accounts` (`oauth_connection_id IS NULL`)

```sql
-- B2.1 Acquire CAS Lease on unlinked direct OAuth cloudflare_accounts
UPDATE cloudflare_accounts
   SET refresh_lock_id = :lockId,
       refresh_lock_until = :lockUntilIso,
       updated_at = :nowIso
 WHERE id = :accountId
   AND organization_id = :organizationId
   AND auth_type = 'oauth'
   AND COALESCE(connection_origin, 'direct') != 'broker'
   AND oauth_connection_id IS NULL
   AND status != 'disconnected'
   AND NOT EXISTS (
     SELECT 1 FROM cloudflare_oauth_connection_accounts j
      WHERE j.cloudflare_account_id = cloudflare_accounts.id
        AND j.is_primary_for_account = 1
   )
   AND (refresh_lock_until IS NULL OR refresh_lock_until <= :nowIso);
-- Check meta.changes === 1 (else enter 10s waiter backoff; if account now has oauth_connection_id != NULL -> abort & re-route via Branch 1)

-- B2.2 Checkpoint A / B Renewal (if lockUntilMs - Date.now() < 15_000)
UPDATE cloudflare_accounts
   SET refresh_lock_until = :extendedLockUntilIso,
       updated_at = :renewNowIso
 WHERE id = :accountId
   AND organization_id = :organizationId
   AND refresh_lock_id = :lockId
   AND oauth_connection_id IS NULL
   AND status != 'disconnected'
   AND refresh_lock_until > :renewNowIso
   AND NOT EXISTS (
     SELECT 1 FROM cloudflare_oauth_connection_accounts j
      WHERE j.cloudflare_account_id = cloudflare_accounts.id
        AND j.is_primary_for_account = 1
   );
-- Check meta.changes === 1 (else throw 409 OAUTH_REFRESH_LEASE_LOST)

-- B2.3 Fenced Single-Statement Success Commit (Fails closed if account was promoted, converted, or lock stolen!)
UPDATE cloudflare_accounts
   SET encrypted_access_token = :encAccessCipher,
       access_token_iv = :encAccessIv,
       encrypted_refresh_token = COALESCE(:encRefreshCipher, encrypted_refresh_token),
       refresh_token_iv = COALESCE(:encRefreshIv, refresh_token_iv),
       key_version = :keyVersion,
       token_expires_at = :newExpiresAt,
       oauth_scopes = :grantedScopeString,
       requested_scopes_json = :requestedScopesJson,
       granted_scopes_json = :grantedScopesJson,
       missing_scopes_json = :missingScopesJson,
       extra_scopes_json = :extraScopesJson,
       rejected_scopes_json = :rejectedScopesJson,
       lost_scopes_json = :lostScopesJson,
       scope_grant_status = :scopeGrantStatus,
       scope_response_provenance = :scopeResponseProvenance,
       scope_confirmed_by_provider = :scopeConfirmedByProviderInt,
       needs_user_attention = :needsUserAttentionInt,
       scope_discrepancy_summary_json = :scopeDiscrepancySummaryJson,
       authorized_features_json = :authorizedFeaturesJson,
       permissions_json = :grantedScopesJson,
       status = 'connected',
       status_message = :statusMessage,
       last_verified_at = CASE WHEN :probed = 1 THEN :commitNowIso ELSE last_verified_at END,
       refresh_lock_id = NULL,
       refresh_lock_until = NULL,
       updated_at = :commitNowIso
 WHERE id = :accountId
   AND organization_id = :organizationId
   AND auth_type = 'oauth'
   AND COALESCE(connection_origin, 'direct') != 'broker'
   AND oauth_connection_id IS NULL
   AND status != 'disconnected'
   AND refresh_lock_id = :lockId
   AND refresh_lock_until > :commitNowIso
   AND NOT EXISTS (
     SELECT 1 FROM cloudflare_oauth_connection_accounts j
      WHERE j.cloudflare_account_id = cloudflare_accounts.id
        AND j.is_primary_for_account = 1
   );
-- Check meta.changes === 1; if 0 -> 0 mutations occurred -> throw 409 OAUTH_REFRESH_LEASE_LOST (if promoted during refresh, old unlinked token commit is rejected cleanly!)

-- B2.4 Failure Fenced Update (status = 'expired'|'error' — NEVER 'revoked' — preserves ciphertexts & releases lock)
-- B2.5 Best-Effort finally Release
UPDATE cloudflare_accounts
   SET refresh_lock_id = NULL,
       refresh_lock_until = NULL
 WHERE id = :accountId
   AND organization_id = :organizationId
   AND refresh_lock_id = :lockId;
```

#### Branch 3: Broker-Origin `cloudflare_accounts` (`connection_origin = 'broker'`)

```sql
-- B3.1 Acquire CAS Lease on broker cloudflare_accounts (solves multi-isolate broker refresh races!)
UPDATE cloudflare_accounts
   SET refresh_lock_id = :lockId,
       refresh_lock_until = :lockUntilIso,
       updated_at = :nowIso
 WHERE id = :accountId
   AND organization_id = :organizationId
   AND auth_type = 'oauth'
   AND connection_origin = 'broker'
   AND oauth_connection_id IS NULL
   AND status != 'disconnected'
   AND (refresh_lock_until IS NULL OR refresh_lock_until <= :nowIso);
-- Check meta.changes === 1 (else enter 10s waiter backoff polling cloudflare_accounts)

-- B3.2 Execute verifyBrokerAccountInstallationActive() -> brokerClient(timeoutMs: 12_000).refreshCloudflareToken()
--      -> re-run verifyBrokerAccountInstallationActive() -> Checkpoint B renewal check (< 15s)

-- B3.3 Fenced Commit on broker cloudflare_accounts (does NOT overwrite oauth_connection_id unnecessarily; verifies still broker & locked)
UPDATE cloudflare_accounts
   SET encrypted_access_token = :encAccessCipher,
       access_token_iv = :encAccessIv,
       encrypted_refresh_token = COALESCE(:encRefreshCipher, encrypted_refresh_token),
       refresh_token_iv = COALESCE(:encRefreshIv, refresh_token_iv),
       key_version = :keyVersion,
       token_expires_at = :newExpiresAt,
       oauth_scopes = COALESCE(:grantedScopeString, oauth_scopes),
       granted_scopes_json = COALESCE(:grantedScopesJson, granted_scopes_json),
       permissions_json = COALESCE(:grantedScopesJson, permissions_json),
       status = 'connected',
       status_message = 'OAuth token refreshed',
       last_verified_at = :commitNowIso,
       refresh_lock_id = NULL,
       refresh_lock_until = NULL,
       updated_at = :commitNowIso
 WHERE id = :accountId
   AND organization_id = :organizationId
   AND auth_type = 'oauth'
   AND connection_origin = 'broker'
   AND broker_installation_id = :expectedInstallationId
   AND oauth_connection_id IS NULL
   AND status != 'disconnected'
   AND refresh_lock_id = :lockId
   AND refresh_lock_until > :commitNowIso;
-- Check meta.changes === 1; on BrokerClientError, preserve ciphertexts as 'expired' (revoked/400/401/403) or 'error' (504/502/transient) & release lock; finally release by lockId.
```

### 3.5 Track A Failure & Recovery Matrix (`[PROPOSED CORRECTION]`)

| Failure / Race Scenario | Branch(es) | Stored Ciphertexts & Expiry | Database `status` / `link_status` & Provenance | Lock & Caller Outcome |
| :--- | :--- | :--- | :--- | :--- |
| **1. Multi-isolate concurrent refresh** | 1, 2, 3 | Winner writes once; losers decrypt winner's cached token from D1 during `10s` wait | `'connected'` / `'active'` | Waiter returns winner's token; if still locked at `10s`, throws `409 OAUTH_REFRESH_IN_PROGRESS` (never runs unlocked refresh). |
| **2. Legacy account promoted (`oauth_connection_id` set) during Branch 2 refresh** | 2 | Unlinked branch cannot commit (`AND oauth_connection_id IS NULL AND NOT EXISTS primary link` -> `changes === 0`) | Preserves new primary connection's state intact | Throws `409 OAUTH_REFRESH_LEASE_LOST`; next caller reads new `oauth_connection_id` and routes to Branch 1. |
| **3. Account disconnected, connection revoked, or broker installation deactivated mid-flight** | 1, 2, 3 | Revoke/disconnect wipe already persisted; stale holder cannot re-populate tokens | Remains `'disconnected'` or `'revoked'` | `changes === 0` -> zero rows modified -> `409`. |
| **4. Upstream `400`/`401`/`403` (`invalid_grant`) or broker `revoked: true`** | 1, 2, 3 | **Preserved** (for audit/forensics; blocked from execution by status) | Branch 1/2/3 `'expired'` (`link_status = 'expired'`), `scope_confirmed_by_provider = 0`, `needs_user_attention = 1` | Lock cleared in fenced batch -> returns `401`. |
| **5. Upstream `12s` `AbortError` (`TIMEOUT`), `429`/`5xx`, socket/network error** | 1, 2, 3 | **Preserved 100%** (zero token wiping!) | `'error'` (`link_status = 'error'`), `needs_user_attention = 1`, audit `refresh_ambiguous_failure` | Lock cleared -> `504` (`AbortError`) or `502`, **0 retries** inside lock. Next attempt after rotation loss gets Class A `invalid_grant` -> `'expired'`. |
| **6. `scopeResolution.failClosed === true`** | 1, 2 | **Preserved 100%** (rejected tokens never stored) | `'error'`, active scopes/features cleared to `'[]'`, `scope_confirmed_by_provider = 0`, `needs_user_attention = 1` | Lock cleared -> `422 INVALID_REFRESH_SCOPE`. |
| **7. Renewal failure (`extendRefreshLease()` `changes === 0` at Checkpoint A/B) or stalled commit past `45s` TTL** | 1, 2, 3 | Zero writes from stalled holder | Untouched | Immediate `409 OAUTH_REFRESH_LEASE_LOST`; `finally` release only clears matching `refresh_lock_id = :lockId`. |
| **8. Worker isolate OOM / CPU wall-time kill mid-refresh** | 1, 2, 3 | Pre-crash ciphertexts untouched | Untouched; next call sees `refresh_lock_until <= now` after `<= 45s` and wins CAS | Bounded recovery `<= 45s`. |

---

## 4. Track B — Scope Provenance Correction

**Resolves:** Finding 2 (`CRIT-01`, `HIGH-03`, `MED-01`), superseding `B.0.2` Step 7 `F2`–`F4` (`:643-752`) and runtime defects in `scope-response.ts:306-352` and `cloudflare-integrations.ts:346-479`.

### 4.1 Authoritative Cross-Layer Provenance Constitution (`[PROPOSED CORRECTION]`)

One single provenance invariant applies identically across **Migration 0039 Step 7 & Step 10**, **`scope-response.ts`**, **`cloudflare-integrations.ts`**, **`broker.ts`**, **API DTOs**, and **React UI components**:

1. **Direct vs Broker Isolation:** Records with `connection_origin = 'broker'` (`0014:77, 92`) belong to ClareOS Auth Broker's `'full' | 'partial' | 'unknown_omitted'` domain and **MUST BE EXCLUDED** from direct-OAuth status rewriting in Migration 0039 Step 7 `F2` and `F3` (`WHERE auth_type = 'oauth' AND COALESCE(connection_origin, 'direct') != 'broker'`). On `cloudflare_accounts` broker rows, `scope_response_provenance` stays `'unknown'` and `scope_confirmed_by_provider = 0` unless an independently verified broker provenance extension explicitly carries signed token-endpoint scope confirmation; `needs_user_attention` is `0` only when `status = 'connected' AND scope_grant_status = 'full'` and `missing_scopes_json` is a valid empty array `'[]'`, else `1`.
2. **No Legacy Upgrade Without Provider Evidence:** Legacy statuses `'full'`, `'partial'`, `'unknown_omitted'`, and `NULL` on direct OAuth rows **NEVER** possess Cloudflare direct token-endpoint provenance metadata and **MUST NEVER** be converted into `'provider_confirmed_full'`, `'provider_confirmed_partial'`, or `'omitted_identical_inferred'`. All four map deterministically to **`'unknown_unconfirmed'`** (`scope_response_provenance = 'unknown'`, `scope_confirmed_by_provider = 0`, `needs_user_attention = 1`).
3. **Strict Evidence Requirements for `provider_explicit` (`scope_confirmed_by_provider = 1`):**
   - Requires ALL of: (a) `scope_grant_status IN ('provider_confirmed_full', 'provider_confirmed_partial')`, (b) `granted_scopes_json` is valid JSON (`json_valid = 1`), type `'array'`, length `>= 1`, and every element in runtime TS is a valid non-empty trimmed string, (c) `missing_scopes_json`, `extra_scopes_json`, `rejected_scopes_json`, `lost_scopes_json` (when non-null) are valid JSON arrays, and (d) active connection/account `status = 'connected'`.
   - If `scope_grant_status = 'provider_confirmed_full'` **and** validated `missing_scopes_json` has `length > 0`, both SQL `F2` and runtime `normalizeStoredScopeGrantStatus()` **MUST** downgrade `scope_grant_status` to **`'provider_confirmed_partial'`** and set `needs_user_attention = 1`.
   - If `scope_grant_status IN ('provider_confirmed_full', 'provider_confirmed_partial', 'omitted_identical_inferred')` **and** `granted_scopes_json` is `NULL`, invalid JSON, non-array (`'{}'`), or empty (`'[]'`), **FAIL CLOSED**: downgrade `scope_grant_status` to **`'unknown_unconfirmed'`**, `scope_response_provenance = 'unknown'`, `scope_confirmed_by_provider = 0`, `needs_user_attention = 1`.
4. **No Connection-Level Aggregation Upgrades (`F3`/`F4` & `fetchLinkedAccountScopeMetaMap` & Step 10):**
   - Connection `scope_grant_status` equals the **minimum conservative rank** across linked non-broker OAuth rows (`0 = unknown_unconfirmed`, `1 = explicit_empty_unconfirmed`, `2 = invalid_provider_scope`, `3 = omitted_identical_inferred`, `4 = provider_confirmed_partial`, `5 = provider_confirmed_full`).
   - If a connection has **0** linked direct OAuth accounts (`MIN(...) IS NULL`), `F3` sets `scope_grant_status = 'unknown_unconfirmed'`, `scope_response_provenance = 'unknown'`, `scope_confirmed_by_provider = 0`, `needs_user_attention = 1`.
   - Even if all linked accounts report `provider_confirmed_full` (`rank 5`), if connection `granted_scopes_json` is invalid/non-array/`'[]'`, or `status != 'connected'`, or any discrepancy array is non-empty/inconsistent across links, connection `scope_confirmed_by_provider = 0` and `needs_user_attention = 1` (Step 10 records conflict evidence in `scope_discrepancy_summary_json` + `oauth_reconciliation_issues`, never upgrading rank or provenance).
5. **Account/Connection DTOs & Frontend Alignment:**
   - DTO sanitizers (`sanitizeSingleAccountForClient` in `accounts.ts` and `sanitizeConnectionForClient` in `cloudflare-integrations.ts`) **MUST** return `scopeGrantStatus`, `scopeResponseProvenance`, `scopeConfirmedByProvider`, `needsUserAttention`, `missingRequestedScopes`, `extraGrantedScopes`, `rejectedProviderScopes`, and `lostPreviouslyGrantedScopes` directly from validated DB/scope metadata without defaulting `null` to `'provider_confirmed_full'`.
   - Frontend components (`CloudflareOAuthPanel.tsx` and `AccountsView.tsx`) **MUST** render explicit badges/warnings whenever `scopeResponseProvenance !== 'provider_explicit'` or `scopeConfirmedByProvider === false` or `needsUserAttention === true` (and prompt reauthorization for `'unknown_unconfirmed'`, `'omitted_inferred'`, `'explicit_empty'`, and `'provider_invalid'`).

### 4.2 Complete Authoritative Source-to-Target Scope Provenance Mapping Table (`[PROPOSED CORRECTION]`)

| Source `scope_grant_status` | Origin | Precondition / JSON Evidence Check | Target `scope_grant_status` | Target `scope_response_provenance` | `scope_confirmed_by_provider` | `needs_user_attention` | Runtime `isAuthoritative` |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| **`'full'`** | Broker (`0014:77`) | `connection_origin = 'broker'` | `'full'` *(preserved)* | `'unknown'` *(unless broker provenance spec added)* | `0` | `0` iff `connected` & valid `missing='[]'`, else `1` | `false` *(for direct OAuth)* |
| **`'partial'`** | Broker (`0014:77`) | `connection_origin = 'broker'` | `'partial'` *(preserved)* | `'unknown'` | `0` | `1` | `false` |
| **`'unknown_omitted'`** | Broker (`0014:77`) | `connection_origin = 'broker'` | `'unknown_omitted'` *(preserved)* | `'unknown'` | `0` | `1` | `false` |
| **`'full'`** | Direct OAuth (legacy) | No direct provider-explicit metadata | **`'unknown_unconfirmed'`** | `'unknown'` | `0` | `1` | `false` |
| **`'partial'`** | Direct OAuth (legacy) | No direct provider-explicit metadata | **`'unknown_unconfirmed'`** | `'unknown'` | `0` | `1` | `false` |
| **`'unknown_omitted'`** | Direct OAuth (legacy) | Unknown/omitted without identical grant proof | **`'unknown_unconfirmed'`** | `'unknown'` | `0` | `1` | `false` |
| **`NULL`** *(or unrecognized text)* | Direct OAuth (or 0-acct conn) | Any | **`'unknown_unconfirmed'`** | `'unknown'` | `0` | `1` | `false` |
| **`'unknown_unconfirmed'`** | Direct OAuth | Any | `'unknown_unconfirmed'` | `'unknown'` | `0` | `1` | `false` |
| **`'explicit_empty_unconfirmed'`** | Direct OAuth | Provider sent `scope=""` | `'explicit_empty_unconfirmed'` | `'explicit_empty'` | `0` | `1` | `true` *(fail-closed)* |
| **`'invalid_provider_scope'`** | Direct OAuth | Zero valid canonical scopes from provider | `'invalid_provider_scope'` | `'provider_invalid'` | `0` | `1` | `true` *(fail-closed)* |
| **`'omitted_identical_inferred'`** | Direct OAuth | `granted_scopes_json` valid non-empty JSON array (valid strings) | `'omitted_identical_inferred'` | `'omitted_inferred'` | `0` | `1` | `true` *(inferred, unconfirmed)* |
| **`'omitted_identical_inferred'`** | Direct OAuth | `granted_scopes_json` `NULL` / invalid / non-array / `'[]'` | **`'unknown_unconfirmed'`** | `'unknown'` | `0` | `1` | `false` |
| **`'provider_confirmed_partial'`** | Direct OAuth | `granted_scopes_json` valid non-empty JSON array & valid discrepancy arrays | `'provider_confirmed_partial'` | `'provider_explicit'` | `1` iff `status='connected'` else `0` | `1` | `true` |
| **`'provider_confirmed_partial'`** | Direct OAuth | `granted_scopes_json` `NULL` / invalid / non-array / `'[]'` | **`'unknown_unconfirmed'`** | `'unknown'` | `0` | `1` | `false` |
| **`'provider_confirmed_full'`** | Direct OAuth | Valid non-empty `granted_scopes_json` **AND** valid `missing_scopes_json` has `length > 0` | **`'provider_confirmed_partial'`** | `'provider_explicit'` | `1` iff `status='connected'` else `0` | `1` | `true` |
| **`'provider_confirmed_full'`** | Direct OAuth | Valid non-empty `granted_scopes_json` **AND** valid `missing='[]'` | `'provider_confirmed_full'` | `'provider_explicit'` | `1` iff `status='connected'` else `0` | `0` iff `connected` & 0 `missing`/`extra`/`rejected`/`lost` & valid arrays, else `1` | `true` |
| **`'provider_confirmed_full'`** | Direct OAuth | `granted_scopes_json` `NULL` / invalid / non-array / `'[]'` (or invalid discrepancy JSON) | **`'unknown_unconfirmed'`** | `'unknown'` | `0` | `1` | `false` |

### 4.3 Corrected SQL Backfill Rules (`F2`–`F4` Pseudocode) (`[PROPOSED CORRECTION]`)

```sql
-- F2a: Normalize ALL non-broker direct OAuth cloudflare_accounts statuses & contradictory JSON first
UPDATE cloudflare_accounts
SET scope_grant_status = CASE
  WHEN scope_grant_status IS NULL
    OR scope_grant_status NOT IN (
      'provider_confirmed_full', 'provider_confirmed_partial', 'omitted_identical_inferred',
      'explicit_empty_unconfirmed', 'invalid_provider_scope', 'unknown_unconfirmed'
    )
    THEN 'unknown_unconfirmed'
  WHEN scope_grant_status IN ('provider_confirmed_full', 'provider_confirmed_partial', 'omitted_identical_inferred')
    AND (
      COALESCE(json_valid(granted_scopes_json), 0) = 0
      OR json_type(granted_scopes_json) != 'array'
      OR json_array_length(granted_scopes_json) = 0
      OR EXISTS (
        SELECT 1 FROM json_each(granted_scopes_json) e
         WHERE json_type(e.value) != 'text' OR LENGTH(TRIM(e.value)) = 0
      )
    )
    THEN 'unknown_unconfirmed'
  WHEN scope_grant_status = 'provider_confirmed_full'
    AND (
      (missing_scopes_json IS NOT NULL AND (COALESCE(json_valid(missing_scopes_json), 0) = 0 OR json_type(missing_scopes_json) != 'array'))
      OR (extra_scopes_json IS NOT NULL AND (COALESCE(json_valid(extra_scopes_json), 0) = 0 OR json_type(extra_scopes_json) != 'array'))
      OR (rejected_scopes_json IS NOT NULL AND (COALESCE(json_valid(rejected_scopes_json), 0) = 0 OR json_type(rejected_scopes_json) != 'array'))
      OR (lost_scopes_json IS NOT NULL AND (COALESCE(json_valid(lost_scopes_json), 0) = 0 OR json_type(lost_scopes_json) != 'array'))
    )
    THEN 'unknown_unconfirmed'
  WHEN scope_grant_status = 'provider_confirmed_full'
    AND json_valid(missing_scopes_json) = 1
    AND json_type(missing_scopes_json) = 'array'
    AND json_array_length(missing_scopes_json) > 0
    THEN 'provider_confirmed_partial'
  ELSE scope_grant_status
END
WHERE auth_type = 'oauth'
  AND COALESCE(connection_origin, 'direct') != 'broker';

-- F2b: Compute authoritative provenance, confirmation & user-attention for direct OAuth accounts
--      (Always recompute provenance deterministically from normalized scope_grant_status; do not trust stale NULL/non-matching values!)
UPDATE cloudflare_accounts
SET
  scope_response_provenance = CASE scope_grant_status
    WHEN 'provider_confirmed_full' THEN 'provider_explicit'
    WHEN 'provider_confirmed_partial' THEN 'provider_explicit'
    WHEN 'omitted_identical_inferred' THEN 'omitted_inferred'
    WHEN 'explicit_empty_unconfirmed' THEN 'explicit_empty'
    WHEN 'invalid_provider_scope' THEN 'provider_invalid'
    ELSE 'unknown'
  END,
  scope_confirmed_by_provider = CASE
    WHEN status = 'connected'
      AND scope_grant_status IN ('provider_confirmed_full', 'provider_confirmed_partial')
      AND json_valid(granted_scopes_json) = 1
      AND json_type(granted_scopes_json) = 'array'
      AND json_array_length(granted_scopes_json) > 0
    THEN 1 ELSE 0
  END,
  needs_user_attention = CASE
    WHEN status != 'connected'
      OR scope_grant_status != 'provider_confirmed_full'
      OR COALESCE(json_valid(granted_scopes_json), 0) = 0
      OR json_type(granted_scopes_json) != 'array'
      OR json_array_length(granted_scopes_json) = 0
      OR COALESCE(json_valid(missing_scopes_json), 1) = 0
      OR (missing_scopes_json IS NOT NULL AND (json_type(missing_scopes_json) != 'array' OR json_array_length(missing_scopes_json) > 0))
      OR COALESCE(json_valid(extra_scopes_json), 1) = 0
      OR (extra_scopes_json IS NOT NULL AND (json_type(extra_scopes_json) != 'array' OR json_array_length(extra_scopes_json) > 0))
      OR COALESCE(json_valid(rejected_scopes_json), 1) = 0
      OR (rejected_scopes_json IS NOT NULL AND (json_type(rejected_scopes_json) != 'array' OR json_array_length(rejected_scopes_json) > 0))
      OR COALESCE(json_valid(lost_scopes_json), 1) = 0
      OR (lost_scopes_json IS NOT NULL AND (json_type(lost_scopes_json) != 'array' OR json_array_length(lost_scopes_json) > 0))
    THEN 1 ELSE 0
  END
WHERE auth_type = 'oauth'
  AND COALESCE(connection_origin, 'direct') != 'broker';

-- F2c: Conservative provenance defaults on broker accounts WITHOUT rewriting broker scope_grant_status ('full'|'partial'|'unknown_omitted')
UPDATE cloudflare_accounts
SET
  scope_response_provenance = 'unknown',
  scope_confirmed_by_provider = 0,
  needs_user_attention = CASE
    WHEN status = 'connected'
      AND scope_grant_status = 'full'
      AND (missing_scopes_json IS NULL OR (json_valid(missing_scopes_json) = 1 AND json_type(missing_scopes_json) = 'array' AND json_array_length(missing_scopes_json) = 0))
    THEN 0 ELSE 1
  END
WHERE auth_type = 'oauth'
  AND connection_origin = 'broker';

-- F3: Conservative connection scope_grant_status (0-account connections default to 'unknown_unconfirmed'; never upgrades accounts)
UPDATE cloudflare_oauth_connections
SET scope_grant_status = CASE
  WHEN COALESCE(json_valid(granted_scopes_json), 0) = 0
    OR json_type(granted_scopes_json) != 'array'
    OR json_array_length(granted_scopes_json) = 0
    OR EXISTS (SELECT 1 FROM json_each(granted_scopes_json) e WHERE json_type(e.value) != 'text' OR LENGTH(TRIM(e.value)) = 0)
  THEN CASE
    WHEN scope_grant_status IN ('explicit_empty_unconfirmed', 'invalid_provider_scope') THEN scope_grant_status
    ELSE 'unknown_unconfirmed'
  END
  ELSE COALESCE(
    (
      SELECT CASE MIN(
        CASE a.scope_grant_status
          WHEN 'explicit_empty_unconfirmed' THEN 1
          WHEN 'invalid_provider_scope' THEN 2
          WHEN 'omitted_identical_inferred' THEN 3
          WHEN 'provider_confirmed_partial' THEN 4
          WHEN 'provider_confirmed_full' THEN 5
          ELSE 0
        END
      )
        WHEN 0 THEN 'unknown_unconfirmed'
        WHEN 1 THEN 'explicit_empty_unconfirmed'
        WHEN 2 THEN 'invalid_provider_scope'
        WHEN 3 THEN 'omitted_identical_inferred'
        WHEN 4 THEN 'provider_confirmed_partial'
        WHEN 5 THEN 'provider_confirmed_full'
        ELSE 'unknown_unconfirmed'
      END
      FROM cloudflare_accounts a
      WHERE a.oauth_connection_id = cloudflare_oauth_connections.id
        AND a.organization_id = cloudflare_oauth_connections.organization_id
        AND a.auth_type = 'oauth'
        AND COALESCE(a.connection_origin, 'direct') != 'broker'
    ),
    'unknown_unconfirmed'
  )
END;

-- F4: Connection provenance, confirmation & user attention (never upgrades beyond account evidence)
UPDATE cloudflare_oauth_connections
SET
  scope_response_provenance = CASE scope_grant_status
    WHEN 'provider_confirmed_full' THEN 'provider_explicit'
    WHEN 'provider_confirmed_partial' THEN 'provider_explicit'
    WHEN 'omitted_identical_inferred' THEN 'omitted_inferred'
    WHEN 'explicit_empty_unconfirmed' THEN 'explicit_empty'
    WHEN 'invalid_provider_scope' THEN 'provider_invalid'
    ELSE 'unknown'
  END,
  scope_confirmed_by_provider = CASE
    WHEN status = 'connected'
      AND scope_grant_status IN ('provider_confirmed_full', 'provider_confirmed_partial')
      AND json_valid(granted_scopes_json) = 1
      AND json_type(granted_scopes_json) = 'array'
      AND json_array_length(granted_scopes_json) > 0
      AND EXISTS (
        SELECT 1 FROM cloudflare_accounts a
         WHERE a.oauth_connection_id = cloudflare_oauth_connections.id
           AND a.organization_id = cloudflare_oauth_connections.organization_id
           AND a.status = 'connected'
           AND a.scope_confirmed_by_provider = 1
      )
      AND NOT EXISTS (
        SELECT 1 FROM cloudflare_accounts a
         WHERE a.oauth_connection_id = cloudflare_oauth_connections.id
           AND a.organization_id = cloudflare_oauth_connections.organization_id
           AND a.status != 'disconnected'
           AND a.scope_confirmed_by_provider = 0
      )
    THEN 1 ELSE 0
  END,
  needs_user_attention = CASE
    WHEN status != 'connected'
      OR scope_grant_status != 'provider_confirmed_full'
      OR NOT EXISTS (
        SELECT 1 FROM cloudflare_accounts a
         WHERE a.oauth_connection_id = cloudflare_oauth_connections.id
           AND a.organization_id = cloudflare_oauth_connections.organization_id
      )
      OR EXISTS (
        SELECT 1 FROM cloudflare_accounts a
         WHERE a.oauth_connection_id = cloudflare_oauth_connections.id
           AND a.organization_id = cloudflare_oauth_connections.organization_id
           AND a.needs_user_attention = 1
      )
    THEN 1 ELSE 0
  END;
```

### 4.4 Runtime TypeScript Normalization Pseudocode (`[PROPOSED CORRECTION]`)

Replaces `normalizeStoredScopeGrantStatus()` (`scope-response.ts:298-353`) and `normalizeScopeGrantStatusForCompare()` (`cloudflare-integrations.ts:346-351`):

```ts
// [DESIGN ONLY - NOT IMPLEMENTED] Shared canonical normalizer for direct OAuth rows
function normalizeScopeStringArray(raw: unknown): { valid: boolean; items: string[] } {
  if (!Array.isArray(raw)) return { valid: false, items: [] };
  const out: string[] = [];
  const seen = new Set<string>();
  for (const el of raw) {
    if (typeof el !== 'string' || el.trim().length === 0) {
      return { valid: false, items: [] };
    }
    const t = el.trim();
    if (!seen.has(t)) {
      seen.add(t);
      out.push(t);
    }
  }
  return { valid: true, items: out };
}

function normalizeDirectOAuthScopeStatus(params: {
  stored: string | null | undefined;
  grantedScopesValidNonEmpty: boolean;
  discrepancyArraysValid: boolean;
  computedMissingLength: number;
}): { status: CloudflareScopeGrantStatus; provenance: CloudflareScopeResponseProvenance; isAuthoritative: boolean } {
  const { stored, grantedScopesValidNonEmpty, discrepancyArraysValid, computedMissingLength } = params;

  if (stored === 'explicit_empty_unconfirmed') {
    return { status: 'explicit_empty_unconfirmed', provenance: 'explicit_empty', isAuthoritative: true };
  }
  if (stored === 'invalid_provider_scope') {
    return { status: 'invalid_provider_scope', provenance: 'provider_invalid', isAuthoritative: true };
  }
  if (!grantedScopesValidNonEmpty || !discrepancyArraysValid) {
    return { status: 'unknown_unconfirmed', provenance: 'unknown', isAuthoritative: false };
  }
  if (stored === 'provider_confirmed_full') {
    return computedMissingLength > 0
      ? { status: 'provider_confirmed_partial', provenance: 'provider_explicit', isAuthoritative: true }
      : { status: 'provider_confirmed_full', provenance: 'provider_explicit', isAuthoritative: true };
  }
  if (stored === 'provider_confirmed_partial') {
    return { status: 'provider_confirmed_partial', provenance: 'provider_explicit', isAuthoritative: true };
  }
  if (stored === 'omitted_identical_inferred') {
    return { status: 'omitted_identical_inferred', provenance: 'omitted_inferred', isAuthoritative: true };
  }
  // Explicitly covers legacy 'full', 'partial', 'unknown_omitted', NULL, 'unknown_unconfirmed', and unrecognized strings:
  return { status: 'unknown_unconfirmed', provenance: 'unknown', isAuthoritative: false };
}
```

- **Broker Rule:** `cloudflare-integrations.ts:346` shares `normalizeDirectOAuthScopeStatus()` (returning `'unknown_unconfirmed'` for `'full'`, `'partial'`, `'unknown_omitted'`, `NULL`); `broker.ts` handles `connection_origin === 'broker'` separately with `scopeResponseProvenance: 'unknown'`, `scopeConfirmedByProvider: false`, `needsUserAttention: status !== 'connected' || scope_grant_status !== 'full' || missing.length > 0`.

---

## 5. Track C — Pending OAuth Quarantine Correction

**Resolves:** Finding 3 (`CRIT-02`, `CRIT-03`, `MED-03`), superseding `B.0.2` Step 4 (`:361-505`) and runtime `accounts.ts:818-847, 2075-2195` & `broker.ts:1639-1748`.

### 5.1 Complete Pending OAuth 5-State Machine (`[PROPOSED CORRECTION]`)

All five required states apply to **`cloudflare_oauth_pending`** and identically to **`broker_oauth_pending`**:

| State | DB Predicate / Defining Columns | Allowed Outbound Transitions | Redeemable / Decryptable? | Retention & Purge Rule |
| :--- | :--- | :--- | :--- | :--- |
| **`PENDING`** | `consumed_at IS NULL AND quarantined_at IS NULL AND expires_at > :now` | -> `CONSUMED` (valid atomic `/confirm`)<br>-> `QUARANTINED` (Migration 0039 Step 4 OR runtime validation detects malformed payload/corrupt ciphertext)<br>-> `EXPIRED` (clock passes `expires_at`) | **Yes** (only if structural + Zod validation pass) | Preserved until `expires_at` passes |
| **`QUARANTINED`** | `quarantined_at IS NOT NULL AND quarantine_reason IS NOT NULL AND consumed_at IS NOT NULL AND encrypted_access_token = '[QUARANTINED]' AND access_token_iv = '' AND encrypted_refresh_token IS NULL AND refresh_token_iv IS NULL` | -> `PURGED` (retention sweep only) | **NEVER** (scrubbed tokens + `consumed_at` + `quarantined_at`; rejected fail-closed with `409`/`422`) | Retained >= 7 days for ops/issue inspection, then deleted in bounded batches (`auth-cleanup.ts`) |
| **`CONSUMED`** | `consumed_at IS NOT NULL AND quarantined_at IS NULL` | -> `PURGED` (retention sweep only) | **NEVER** (single-use atomic CAS `changes === 1` guard; ciphertext wiped to `'[CONSUMED]'` + `''` upon consumption!) | Retained >= 24 hours (or 7 days), then deleted in bounded batches |
| **`EXPIRED`** | `consumed_at IS NULL AND quarantined_at IS NULL AND expires_at <= :now` | -> `PURGED` (retention sweep) | **NEVER** (all reads/confirms enforce `expires_at > :now`) | Deleted in bounded batches after `expires_at <= :now` (or grace window) |
| **`PURGED`** | Row deleted from `cloudflare_oauth_pending` / `broker_oauth_pending` | *(Terminal — deleted)* | **NEVER** | `oauth_reconciliation_issues` retains secret-free audit record (`source_id`, `issue_code`, `raw_evidence_json`) |

### 5.2 Quarantine Columns, Constraints & SQL Structural Validation (`[PROPOSED CORRECTION]`)

1. **Added Columns & `CHECK` Invariant on `cloudflare_oauth_pending_new` (Step 4) and `broker_oauth_pending` (Step 6):**
   - `quarantined_at TEXT`
   - `quarantine_reason TEXT`
   - Enforced `CHECK` on `cloudflare_oauth_pending_new`:
     ```sql
     CHECK (
       (quarantined_at IS NULL AND quarantine_reason IS NULL)
       OR (
         quarantined_at IS NOT NULL
         AND quarantine_reason IS NOT NULL
         AND consumed_at IS NOT NULL
         AND encrypted_access_token = '[QUARANTINED]'
         AND access_token_iv = ''
         AND encrypted_refresh_token IS NULL
         AND refresh_token_iv IS NULL
         AND scope_grant_status = 'unknown_unconfirmed'
         AND scope_response_provenance = 'unknown'
         AND scope_confirmed_by_provider = 0
         AND needs_user_attention = 1
       )
     )
     ```
2. **Complete Structural Validation Rules in Migration 0039 Step 4:**
   A `cloudflare_oauth_pending` row is classified as **malformed** (`quarantine_reason` prioritized deterministically) if ANY of the following holds:
   - `PENDING_INVALID_JSON`: `json_valid(p.accounts_json) = 0`
   - `PENDING_INVALID_TOP_LEVEL_TYPE`: `json_type(p.accounts_json) NOT IN ('array', 'object')` (catches `'null'`, `'123'`, `'true'`, `'"bad"'`)
   - `PENDING_MISSING_ACCOUNTS_ARRAY`: `json_type(p.accounts_json) = 'object' AND json_type(p.accounts_json, '$.accounts') != 'array'` (catches `'{}'`, `{"accounts":"bad"}`, `{"accounts":{}}`)
   - `PENDING_EMPTY_ACCOUNTS_ARRAY`: `(CASE WHEN json_type(p.accounts_json) = 'array' THEN json_array_length(p.accounts_json) ELSE json_array_length(p.accounts_json, '$.accounts') END) = 0`
   - `PENDING_INVALID_ACCOUNT_ENTRY`: `EXISTS (SELECT 1 FROM json_each(CASE WHEN json_type(p.accounts_json) = 'array' THEN p.accounts_json ELSE json_extract(p.accounts_json, '$.accounts') END) e WHERE json_type(e.value) != 'object' OR json_type(e.value, '$.id') != 'text' OR LENGTH(TRIM(json_extract(e.value, '$.id'))) = 0 OR (json_type(e.value, '$.name') IS NOT NULL AND json_type(e.value, '$.name') NOT IN ('text', 'null')) OR (json_type(e.value, '$.type') IS NOT NULL AND json_type(e.value, '$.type') NOT IN ('text', 'null')))`
   - `PENDING_INVALID_SCOPE_METADATA`: `json_type(p.accounts_json) = 'object' AND json_type(p.accounts_json, '$.scopeMetadata') IS NOT NULL AND (json_type(p.accounts_json, '$.scopeMetadata') != 'object' OR (json_type(p.accounts_json, '$.scopeMetadata.provenance') IS NOT NULL AND json_extract(p.accounts_json, '$.scopeMetadata.provenance') NOT IN ('provider_explicit','omitted_inferred','explicit_empty','provider_invalid','unknown')) OR (json_type(p.accounts_json, '$.scopeMetadata.requestedScopes') IS NOT NULL AND json_type(p.accounts_json, '$.scopeMetadata.requestedScopes') != 'array') OR (json_type(p.accounts_json, '$.scopeMetadata.missingRequestedScopes') IS NOT NULL AND json_type(p.accounts_json, '$.scopeMetadata.missingRequestedScopes') != 'array') OR (json_type(p.accounts_json, '$.scopeMetadata.extraGrantedScopes') IS NOT NULL AND json_type(p.accounts_json, '$.scopeMetadata.extraGrantedScopes') != 'array') OR (json_type(p.accounts_json, '$.scopeMetadata.rejectedProviderScopes') IS NOT NULL AND json_type(p.accounts_json, '$.scopeMetadata.rejectedProviderScopes') != 'array'))`
   - `PENDING_INVALID_LEGACY_TOKEN_STATE`: `(p.consumed_at IS NULL AND (p.encrypted_access_token IS NULL OR LENGTH(TRIM(p.encrypted_access_token)) = 0 OR p.encrypted_access_token = '[QUARANTINED]' OR p.access_token_iv IS NULL OR LENGTH(TRIM(p.access_token_iv)) = 0))`

3. **Secret-Free `raw_evidence_json` Allowlist (`[PROPOSED CORRECTION]`):**
   `oauth_reconciliation_issues.raw_evidence_json` **MUST** be constructed strictly via an explicit allowlist containing **ONLY** these keys:
   - `quarantine_reason` (enum string)
   - `consumed_at_present` (boolean `0|1`)
   - `expired_at_migration` (boolean `0|1`)
   - `accounts_json_valid` (`0|1`)
   - `top_level_json_type` (SQLite `json_type` string or `NULL`)
   - `accounts_field_type` (SQLite `json_type` string or `NULL`)
   - `accounts_array_length` (integer or `NULL`)
   - `scope_metadata_type` (SQLite `json_type` string or `NULL`)
   - **FORBIDDEN KEYS (NEVER INCLUDED):** `encrypted_access_token`, `access_token_iv`, `encrypted_refresh_token`, `refresh_token_iv`, `token_hash`, `subject_email`, `accounts_json`, account names, or raw provider tokens.

### 5.3 Step 4 & Consumption SQL Pseudocode (`[PROPOSED CORRECTION]`)

```sql
-- [DESIGN ONLY] Migration 0039 Step 4 Quarantine Insert (zero secrets in raw_evidence_json)
INSERT INTO oauth_reconciliation_issues (
  id, run_id, organization_id, source_table, source_id, cf_account_id, issue_code, raw_evidence_json, resolution_status, created_at
)
SELECT
  lower(hex(randomblob(4)) || '-' || hex(randomblob(2)) || '-4' || substr(hex(randomblob(2)), 2) || '-' || substr('89ab', abs(random()) % 4 + 1, 1) || substr(hex(randomblob(2)), 2) || '-' || hex(randomblob(6))),
  NULL,
  p.organization_id,
  'cloudflare_oauth_pending',
  p.id,
  NULL,
  /* deterministic quarantine_reason CASE */ ...,
  json_object(
    'quarantine_reason', /* deterministic reason */,
    'consumed_at_present', CASE WHEN p.consumed_at IS NOT NULL THEN 1 ELSE 0 END,
    'accounts_json_valid', COALESCE(json_valid(p.accounts_json), 0),
    'top_level_json_type', CASE WHEN json_valid(p.accounts_json) = 1 THEN json_type(p.accounts_json) ELSE NULL END,
    'accounts_field_type', CASE WHEN json_valid(p.accounts_json) = 1 AND json_type(p.accounts_json) = 'object' THEN json_type(p.accounts_json, '$.accounts') ELSE NULL END,
    'accounts_array_length', CASE
      WHEN json_valid(p.accounts_json) = 1 AND json_type(p.accounts_json) = 'array' THEN json_array_length(p.accounts_json)
      WHEN json_valid(p.accounts_json) = 1 AND json_type(p.accounts_json) = 'object' AND json_type(p.accounts_json, '$.accounts') = 'array' THEN json_array_length(p.accounts_json, '$.accounts')
      ELSE NULL
    END,
    'scope_metadata_type', CASE WHEN json_valid(p.accounts_json) = 1 AND json_type(p.accounts_json) = 'object' THEN json_type(p.accounts_json, '$.scopeMetadata') ELSE NULL END
  ),
  'open',
  COALESCE(p.created_at, CURRENT_TIMESTAMP)
FROM cloudflare_oauth_pending p
WHERE <is_malformed_pending_payload_or_invalid_token_state>;

-- Strict non-IGNORE copy into cloudflare_oauth_pending_new:
-- If malformed -> encrypted_access_token = '[QUARANTINED]', access_token_iv = '',
--   encrypted_refresh_token = NULL, refresh_token_iv = NULL,
--   consumed_at = COALESCE(p.consumed_at, CURRENT_TIMESTAMP),
--   quarantined_at = CURRENT_TIMESTAMP, quarantine_reason = <reason>,
--   scope_grant_status = 'unknown_unconfirmed', scope_response_provenance = 'unknown',
--   scope_confirmed_by_provider = 0, needs_user_attention = 1
-- Else if valid -> extract typed columns via Track B rules (missing scopeMetadata -> 'unknown_unconfirmed'/'unknown'/0/1, NEVER 'provider_confirmed_full'!)

-- Strict Runtime SQL Guards (GET /pending/:token, POST /confirm, pendingGuard):
-- 1) Live lookup / pendingGuard predicate MUST ALWAYS be:
--    WHERE id = ? AND organization_id = ? AND user_id = ?
--      AND consumed_at IS NULL AND quarantined_at IS NULL AND expires_at > ?
--      AND encrypted_access_token NOT IN ('[QUARANTINED]', '[CONSUMED]')
-- 2) Atomic consumption statement inside /confirm DB.batch() scrubs ciphertexts too:
UPDATE cloudflare_oauth_pending
   SET consumed_at = ?,
       encrypted_access_token = '[CONSUMED]',
       access_token_iv = '',
       encrypted_refresh_token = NULL,
       refresh_token_iv = NULL
 WHERE id = ? AND organization_id = ? AND user_id = ?
   AND consumed_at IS NULL AND quarantined_at IS NULL AND expires_at > ?;
-- Check meta.changes === 1; if 0 -> entire batch aborts / rolls back!

-- 3) Runtime Quarantine Transition (when malformed payload or undecryptable ciphertext detected at runtime):
UPDATE cloudflare_oauth_pending
   SET quarantined_at = COALESCE(quarantined_at, ?),
       quarantine_reason = COALESCE(quarantine_reason, ?),
       consumed_at = COALESCE(consumed_at, ?),
       encrypted_access_token = '[QUARANTINED]',
       access_token_iv = '',
       encrypted_refresh_token = NULL,
       refresh_token_iv = NULL,
       scope_grant_status = 'unknown_unconfirmed',
       scope_response_provenance = 'unknown',
       scope_confirmed_by_provider = 0,
       needs_user_attention = 1
 WHERE id = ? AND organization_id = ? AND quarantined_at IS NULL;
```

### 5.4 TypeScript Zod Validation, Endpoint Behavior & Broker Parity (`[PROPOSED CORRECTION]`)

```ts
// [DESIGN ONLY - NOT IMPLEMENTED] Strict Zod schema replacing parsePendingAccountsPayload()
const pendingAccountEntrySchema = z.object({
  id: z.string().trim().min(1),
  name: z.string().nullable().optional(),
  type: z.string().nullable().optional(),
}).passthrough();

const pendingScopeMetadataSchema = z.object({
  requestedScopes: z.array(z.string().trim().min(1)).default([]),
  scopeGrantStatus: z.enum([
    'provider_confirmed_full', 'provider_confirmed_partial', 'omitted_identical_inferred',
    'explicit_empty_unconfirmed', 'invalid_provider_scope', 'unknown_unconfirmed',
  ]),
  provenance: z.enum(['provider_explicit', 'omitted_inferred', 'explicit_empty', 'provider_invalid', 'unknown']),
  scopeConfirmedByProvider: z.boolean(),
  needsUserAttention: z.boolean(),
  missingRequestedScopes: z.array(z.string()).default([]),
  extraGrantedScopes: z.array(z.string()).default([]),
  rejectedProviderScopes: z.array(z.string()).default([]),
}).strict();

const pendingAccountsPayloadSchema = z.union([
  z.array(pendingAccountEntrySchema).min(1),
  z.object({
    accounts: z.array(pendingAccountEntrySchema).min(1),
    scopeMetadata: pendingScopeMetadataSchema.optional(),
  }),
]);
```

- **Endpoint & Concurrency Behavior:**
  1. **`GET /api/accounts/oauth/pending/:token`:**
     - Queries row by `token_hash, organization_id, user_id` (`SELECT *`).
     - If missing -> `404`. If `row.quarantined_at !== null` -> **`409 PENDING_OAUTH_QUARANTINED`** (never `200 OK`). If `row.consumed_at !== null || expired` -> `404`/`410`.
     - Validates `JSON.parse(row.accounts_json)` against `pendingAccountsPayloadSchema`. On failure -> atomically execute quarantine update + insert secret-free `oauth_reconciliation_issues` row + audit log -> return **`422 PENDING_OAUTH_PAYLOAD_INVALID`** (never `200 OK` with `accounts: []`!).
     - When valid legacy array payload lacks `scopeMetadata` (and typed DB columns are `NULL`/`unknown`): **DO NOT** default to `'provider_confirmed_full'`/`'provider_explicit'`/`true`/`false`; return **`scopeGrantStatus: row.scope_grant_status ?? 'unknown_unconfirmed'`**, **`scopeResponseProvenance: row.scope_response_provenance ?? 'unknown'`**, **`scopeConfirmedByProvider: false`**, **`needsUserAttention: true`**.
  2. **`POST /api/accounts/oauth/confirm`:**
     - Same `quarantined_at` (`409`) and `pendingAccountsPayloadSchema` (`422` + runtime quarantine scrub) enforcement before inspecting `selectedCfAccountIds`.
     - If `decryptSecretWithEnv()` fails on `encrypted_access_token` / `encrypted_refresh_token`, quarantine row immediately (`quarantine_reason = 'PENDING_DECRYPT_FAILED'`) and return `422`.
     - Concurrent `/confirm` requests: Step 1 `UPDATE cloudflare_oauth_pending SET consumed_at = ?, encrypted_access_token = '[CONSUMED]', ... WHERE ... AND consumed_at IS NULL AND quarantined_at IS NULL AND expires_at > ?` plus `pendingGuard` on every `DB.batch()` statement ensures strictly one caller wins (`consumeChanges === 1`); loser sees `changes === 0` (`batchResults` check) with zero writes and receives `409 PENDING_OAUTH_ALREADY_CONSUMED`.
  3. **Broker Parity (`broker.ts:1639-1748`):**
     - Apply identical `quarantined_at TEXT`, `quarantine_reason TEXT`, `CHECK` invariant on `broker_oauth_pending` (Step 6 `ALTER TABLE`), strict Zod schema (`z.array(z.object({ id: z.string().trim().min(1), name: z.string() })).min(1)` + valid `granted_scopes_json` / `missing_scopes_json` arrays), fail-closed `409`/`422` quarantine on `GET /api/accounts/broker/oauth/pending/:token` and `POST /api/accounts/broker/oauth/confirm` (replacing `parseArr` fallback `[]`), `[CONSUMED]`/`[QUARANTINED]` token scrubbing, and `WHERE consumed_at IS NULL AND quarantined_at IS NULL AND expires_at > ?` atomic consumption.

### 5.5 Quarantine Sentinel Integration With Encryption Rotation & Retention (`[PROPOSED CORRECTION]`)

- **`encryption-rotation.ts` (`verifyAllEncryptedSecrets` & `rotateAllEncryptedSecrets`):**
  - On `cloudflare_oauth_pending`, `broker_oauth_pending`, `oauth_states`, `broker_oauth_states`, `cloudflare_oauth_connections`, and `cloudflare_accounts`:
    - Skip cell ONLY when ciphertext is explicitly **`'[CONSUMED]'`** (with `consumed_at IS NOT NULL`), **`'[QUARANTINED]'`** (with `quarantined_at IS NOT NULL` on pending tables or `consumed_at IS NOT NULL` on legacy states), or **`'[REVOKED]'`** (with `status = 'revoked'` / `revoked_at IS NOT NULL`).
    - If `ciphertext === '[QUARANTINED]'` while `quarantined_at IS NULL` or `consumed_at IS NULL`, OR if an unconsumed/non-quarantined row has empty/missing ciphertext or IV, **FAIL CLOSED** by pushing to `failedRecords`!
    - Never attempt to decrypt or rotate `[QUARANTINED]`, `[CONSUMED]`, or `[REVOKED]` rows, and normalize sentinel IVs to `''` without treating `''` as an encryption error when paired with a valid terminal sentinel state.
- **`auth-cleanup.ts` Bounded Retention & Purge Rules:**
  - Add bounded (`LIMIT 500`, max `10` batches) cleanup jobs for `cloudflare_oauth_pending`, `broker_oauth_states`, and `broker_oauth_pending`:
    - `EXPIRED` / `CONSUMED`: purge when `expires_at <= nowIso` OR (`consumed_at IS NOT NULL AND quarantined_at IS NULL AND consumed_at <= cutoff24hIso`).
    - `QUARANTINED`: retain for 7-day operational grace (`quarantined_at <= cutoff7dIso`), then purge safely without deleting `oauth_reconciliation_issues` (preserving `source_id` + secret-free `raw_evidence_json`).

---

## 6. Track D — Migration and Reconciler Test Correction

**Resolves:** Finding 4 (`HIGH-04`), replacing `B.0.2` `TC-MIG-03` (`:1198`).

Migration DDL (`Steps 1–9`: `CREATE TABLE _mig0039_*`, `CREATE TABLE *_new`, and `20` `ALTER TABLE ... ADD COLUMN` calls) is strictly one-time forward DDL enforced by `_wm_migrations` (`d1-sqlite.ts:279-320`), whereas Step 10 TypeScript reconciliation and Step 11 invariant checks are repeatable/resumable operations. Track D permanently separates them:

### 6.1 `TC-MIG-03A` — One-Time Forward DDL, Dirty-Data Rebuild & `_wm_migrations` Guard (`[PROPOSED CORRECTION]`)

- **Seed State (`0001`–`0038`):** Dirty `LocalD1Database` seeded with: (a) polymorphic `oauth_states` (`flow_source='accounts'` with valid/cross-org/deleted account in `target_connection_id`; `flow_source='integrations'` with valid/cross-org/deleted connection); (b) `cloudflare_oauth_pending` rows with non-JSON (`'{bad'`), `'null'`, `'{}'`, `'[]'`, `{"accounts":[{"name":"missing"}]}`, valid legacy array without `scopeMetadata`, and valid `scopeMetadata`; (c) disconnected/revoked primary `cloudflare_accounts`; (d) `'full'`, `'partial'`, `'unknown_omitted'`, `NULL`, invalid JSON scope arrays, empty `granted_scopes_json = '[]'` on `'provider_confirmed_full'`, and `'provider_confirmed_full'` with `missing_scopes_json = '["workers:read"]'` across both direct and `connection_origin = 'broker'` accounts; (e) missing/denied `permission_probe_json`; (f) multi-account `authorized_account_ids_json`.
- **Execution & Assertions:**
  1. Run `0039` DDL (`Steps 1–9`) **exactly once** via `LocalD1Database.applyMigrations()`.
  2. Verify all tables rebuilt, all **20** additive columns on `cloudflare_oauth_connections` (13) + `cloudflare_accounts` (7) and `quarantined_at`/`quarantine_reason` on `broker_oauth_pending` exist, all recreated/new indexes (`sqlite_master`), all triggers (`Step 9`), `0` leftover `_mig*`/`*_new` tables, and `0` `PRAGMA foreign_key_check` violations.
  3. Verify data transformations: zero dropped accounts; broker `'full'`/`'partial'`/`'unknown_omitted'` untouched as broker statuses; direct `'partial'`/`'unknown_omitted'`/`'full'`/`NULL`/empty-array normalized to `'unknown_unconfirmed'` (`'unknown'`, `0`, `1`); malformed pending/state rows quarantined (`[QUARANTINED]`, `''`, `NULL`, `consumed_at`, `quarantined_at`, `oauth_reconciliation_issues` recorded with zero secret keys); `workers_read_verified = 0` when denied/missing probe.
  4. Re-invoke `LocalD1Database.applyMigrations()` against the same DB -> `_wm_migrations` recognizes `0039` as `'applied'` with matching SHA-256 checksum and **skips cleanly** (`0` SQL errors, `0` re-executions).
  5. Mutate `0039` SQL checksum in a temp fixture and re-invoke -> throws `Migration checksum drift detected` fail-closed (`d1-sqlite.ts:317`).
  6. Partial migration failure test: inject SQL error between `CREATE TABLE oauth_states_new` and `DROP TABLE oauth_states`; verify transaction rolls back cleanly (`d1-sqlite.ts:360-381`), `_wm_migrations` records `'failed'`, and `inspectMigrationSqlSafety()` rejects any `IF NOT EXISTS` on `_mig*`/`*_new` so partial artifacts cannot be masked.

### 6.2 `TC-MIG-03B` — Resumable Step 10 Reconciliation & Consecutive Idempotency (`[PROPOSED CORRECTION]`)

- **Precondition:** Dirty DB already migrated once through `TC-MIG-03A` (`Steps 1–9` complete).
- **Execution & Assertions:**
  1. **Batch Crash & Resume:** Execute Step 10 TypeScript reconciler (`LIMIT 1` or small batch), inject a deterministic failure after Batch 1 updates `oauth_reconciliation_runs.cursor` (`status = 'running'`); resume Step 10 on the same `run_id` (or new resume run) and verify completion (`status = 'completed'`, accurate `processed_connections`, `created_links`, `repaired_links`, `issues_recorded`).
  2. **Repeated Consecutive Execution (2 additional full runs):** Execute Step 10 reconciler + Step 11 invariant checks **twice more consecutively** (`Run 2` and `Run 3`).
  3. **Verify Stability & No Upgrades/Resurrections:**
     - Row counts in `cloudflare_oauth_connection_accounts` and `oauth_reconciliation_issues` after `Run 2` and `Run 3` are **100% identical** (zero duplicate links, zero duplicate issues).
     - Quarantined `cloudflare_oauth_pending` and `oauth_states` rows remain `consumed_at IS NOT NULL`, `quarantined_at IS NOT NULL`, `[QUARANTINED]`, non-redeemable (`GET`/`POST` fail closed).
     - Zero provenance upgrades (`'unknown_unconfirmed'` / broker rows remain unchanged) and zero dropped `cloudflare_accounts`.
     - Raw `cloudflare_oauth_connections.authorized_account_ids_json` remains untouched; Step 11 passes `100%` of cutover invariant assertions on every run.

---

## 7. Track E — Cross-Cutting Compatibility

Every item in Section 7 of `PHASE_1F_B0_3_MIGRATION_0039_FINAL_BLOCKER_AUDIT.md` requires explicit Phase 1F-B runtime and schema remediation before cutover (`[PROPOSED CORRECTION]` backed by `[VERIFIED FACT]` baselines):

| # | Cross-Cutting Requirement | Verified Current Repository Baseline | Authoritative Phase 1F-B Implementation Prerequisite |
| :--- | :--- | :--- | :--- |
| **1** | **All 11 Account, OAuth, Broker, Disconnect, Revoke, Conversion, Deletion, and Primary-Selection Paths** | **10 existing paths abort or diverge** under `0039` triggers (`accounts.ts:238, 455, 612, 1014, 1184, 2574, 2625, 2753, 3120, 3338, 3611, 3691`; `cf-integrations.ts:1676, 1881, 1918, 2110, 2159, 2210, 2597, 2945, 3077`; `broker.ts:307`), and path `#11` (`select-connection`) does not exist. | Refactor every path strictly onto the 6-step junction-first lifecycle (`B.0.2` §3.2): write `oauth_states.target_account_id` for `flow_source='accounts'`; remove `subject_id` implicit overwrite in `cloudflare-integrations.ts:1676-1687`; route all 3 direct OAuth refresh paths + broker refresh through Track A `refreshOAuthTokenWithLease()`; demote primary link before token/broker conversion; demote junction links on `/disconnect`/`/revoke` so triggers clear `oauth_connection_id`; check sibling links before upstream revoke in `DELETE /api/accounts/:id`. |
| **2** | **Junction-First Lifecycle Operations** | `cloudflare_accounts.oauth_connection_id` is written directly on `INSERT` and `UPDATE`. | All OAuth `INSERT`s into `cloudflare_accounts` MUST pass `oauth_connection_id = NULL`, then create/resolve `cloudflare_oauth_connections`, upsert junction row (`is_primary = 0`), demote prior primary (`is_primary = 0`), and promote target (`is_primary = 1`), letting `AFTER` triggers sync `oauth_connection_id`. |
| **3** | **Primary Pointer Sync & Trigger Compatibility** | Triggers do not exist pre-0039. | Install `9.1`–`9.5` acyclic triggers after Steps 7–8 (`B.0.2:844-1044`); preserve `EXISTS` guard on `trg_cf_oauth_conn_accts_sync_primary_delete`; never fire direct `UPDATE cloudflare_accounts SET oauth_connection_id = ...` from app routes. |
| **4** | **Organization Isolation & Composite FKs** | `oauth_states` and `cloudflare_oauth_pending` have `NOT NULL` `organization_id` (`0001:111`, `0013:32`) and single-column/missing target FKs. | Step 2 creates `idx_cf_accounts_org_id` & `idx_cf_oauth_conn_org_id`; Steps 3–4 & 6 enforce composite FKs `(organization_id, target_account_id)` / `(organization_id, target_connection_id)` / `(organization_id, connection_id)` / `(organization_id, cloudflare_account_id)` with `ON DELETE NO ACTION` on `oauth_states`/`pending` + `9.1` `BEFORE DELETE` target scrubbers (never composite `ON DELETE SET NULL`). |
| **5** | **Sibling Connection Visibility & Admin Permissions** | No endpoint or UI exposes sibling OAuth connections per `cf_account_id`; `AccountsView.tsx` & `CloudflareOAuthPanel.tsx` lack provenance badges (`CLOUDFLARE_OAUTH_PANEL:380-536`). | Expose sanitized sibling connection metadata (`id`, `connectionLabel`, `subjectEmail`, `status`, `linkStatus`, `isPrimaryForAccount`, `scopeGrantStatus`, `scopeResponseProvenance`, `scopeConfirmedByProvider`, `needsUserAttention`, `workersReadVerified` — **0 ciphertexts**) ONLY when `hasMinRole(auth.role, 'org_admin') && requirePermission('accounts.read') && hasDelegatedAccessLevel(auth, ['admin'])`; surface provenance & attention banners in `CloudflareOAuthPanel.tsx` and `AccountsView.tsx`. |
| **6** | **`POST /api/accounts/:id/select-connection` Endpoint & Authorization** | Endpoint does not exist (`0` matches in `src/`). | Enforce `authMiddleware()` + `requireVerifiedEmail('sensitive')` + `requirePermission('accounts.write')` + `hasMinRole(auth.role, 'org_admin')` + `hasDelegatedAccessLevel(auth, ['admin'])`; verify `(orgId, connectionId)` `status = 'connected'` and junction `link_status NOT IN ('revoked','disconnected')`; demote old primary (`active`), promote new primary (`1`, `active`), sync account cache in one atomic `DB.batch()`, and emit audit event. |
| **7** | **All 17 Encrypted D1 Tables & 24 Ciphertext/IV Pairs** | `encryption-rotation.ts:160-535` covers only **8 tables (11 pairs)**, missing `project_git_triggers.encrypted_github_token` (`0018:21-22`) + 9 tables (13 missing pairs). | Expand both `verifyAllEncryptedSecrets()` and `rotateAllEncryptedSecrets()` to scan all **17 tables / 24 pairs**: `users` (`mfa_secret_encrypted`), `cloudflare_accounts` (`api_token`, `access_token`, `refresh_token`), `oauth_states` (`code_verifier`), `worker_bindings` (`value`), `worker_proxy_mappings` (`jwt_secret`, `jwt_prev_secret`), `project_git_triggers` (`webhook_secret`, `github_token`), `alert_webhooks` (`signing_secret`), `user_oauth_states` (`code_verifier`), `cloudflare_oauth_pending` (`access_token`, `refresh_token`), `broker_installations` (`installation_secret`, `verification_token`, `previous_installation_secret`, `pending_installation_secret`), `broker_oauth_states` (`nonce`, `code_verifier`), `broker_oauth_pending` (`access_token`, `refresh_token`), `cloudflare_oauth_connections` (`access_token`, `refresh_token`), `cloudflare_turnstile_configs` (`secret_key` — **PK `organization_id`**, no `id` column `0020:4`), `ai_provider_credentials` (`secret` `0021:12-13`), `project_build_runners` (`auth_token` `0022:35-36`), `application_installation_secrets` (`value` `0036:90-91` — update ONLY `encrypted_value`, `value_iv`, `key_version`, `updated_at` so `trg_app_install_secrets_validate_update` at `0037:219-232` passes). |
| **8** | **Both Transient KV Encryption Use Cases** | `auth.ts:1661-1667` (`mfa_pending:${auth.userId}`, `600s` TTL) & `:3261-3267` (`oauth_exchange:${sha256Hex(exchangeCode)}`, `120s` TTL). | Keep `ENCRYPTION_KEY_PREVIOUS` active for **`>= 15 minutes`** after D1 key rotation & retirement so live short-TTL KV ciphertexts decrypt without invalidating in-flight MFA/OAuth logins; treat KV failure fail-closed on redeem. |
| **9** | **Strict Encryption-Rotation Failure Handling** | `encryption-rotation.ts:118-128` defines `listRowsSafe()` catching SQL errors -> `[]`; `retireLegacyD1AutoKey()` (`:544-598`) could retire legacy keys during query failures! | Replace `listRowsSafe()` with fail-closed `listRowsStrict()` (propagating SQL errors into `verifiedTables` error / throw); `retireLegacyD1AutoKey()` **MUST** refuse retirement unless `verifiedTables.length === 17 && report.ok === true` with primary key alone (`ENCRYPTION_KEY_PREVIOUS` stripped). |
| **10** | **`[QUARANTINED]`, `[CONSUMED]`, `[REVOKED]` Sentinel Behavior** | Only `oauth_states` checks `code_verifier_encrypted === '[CONSUMED]' && consumed_at` (`encryption-rotation.ts:221, 453`). | Require sentinel + state-column pairing in `encryption-rotation.ts`: `[CONSUMED]` requires `consumed_at IS NOT NULL`, `[QUARANTINED]` requires `quarantined_at IS NOT NULL` (pending) / `consumed_at IS NOT NULL` (states), `[REVOKED]` requires `status = 'revoked'` / `revoked_at IS NOT NULL`. Any un-paired sentinel or unconsumed missing ciphertext/IV fails verification. |
| **11** | **Cleanup of Pending OAuth & Broker OAuth Records** | `auth-cleanup.ts:87-226` omits `cloudflare_oauth_pending`, `broker_oauth_states`, and `broker_oauth_pending`. | Add bounded batch delete jobs (`LIMIT 500`, max `10` batches) for all 3 tables using `idx_cf_oauth_pending_cleanup`, `idx_broker_oauth_pending_cleanup`, and `idx_broker_oauth_states_inst` (plus 7-day retention on `quarantined_at`). |
| **12** | **D1 Migration Registry & Bootstrap Parity** | `REQUIRED_MIGRATIONS` (`d1-bootstrap.ts:4-43`) has 38 entries; `scripts/migrate-d1.ts:139-148` enforces 1:1 parity. | Add `0039_*.sql` as entry `39` in `REQUIRED_MIGRATIONS`, mirror full 0039 schema/backfill/triggers cleanly in `performBootstrap()`, and pass `inspectMigrationSqlSafety()` (`0` violations, zero `IF NOT EXISTS` on `_mig0039_*` / `*_new`, zero `INSERT OR IGNORE INTO *_new`). |
| **13** | **Step 10 Reconciliation & Step 11 Cutover Assertions** | `oauth_reconciliation_runs`, `oauth_reconciliation_issues`, and reconciler service do not exist yet. | Implement cursor-paginated (`ORDER BY id ASC LIMIT 50`) resumable TS reconciler writing `oauth_reconciliation_runs` (`running` -> `completed`/`failed`), creating secondary links (`is_primary = 0`) from `authorized_account_ids_json`, unioning discrepancies without upgrading provenance, recording deduplicated `oauth_reconciliation_issues`, and gating cutover on Step 11 SQL + `17/17` encryption assertions. |

---

## 8. Consolidated Corrected Migration 0039 Sequence

> **UNEXECUTED SPECIFICATION (`[PROPOSED CORRECTION]`):** Authoritative 11-step sequence incorporating all Track A–C fixes, compliant with `scripts/migrate-d1.ts:12-87` (`no PRAGMA foreign_keys = OFF`, `no IF NOT EXISTS on _mig0039_* or *_new`, `no INSERT OR IGNORE INTO *_new`, `_mig0039_*` created and dropped in the same file).

1. **Step 1 — Reconciliation & Audit Tables:** `CREATE TABLE IF NOT EXISTS oauth_reconciliation_runs (...)` and `CREATE TABLE IF NOT EXISTS oauth_reconciliation_issues (...)` + `idx_oauth_recon_issues_org_status` + deduplication index `CREATE UNIQUE INDEX IF NOT EXISTS idx_oauth_recon_issues_dedup ON oauth_reconciliation_issues(source_table, source_id, issue_code) WHERE resolution_status = 'open'`.
2. **Step 2 — Ephemeral Staging & Prerequisite Parent Composite Unique Indexes:** `CREATE TABLE _mig0039_expected_counts`, `CREATE TABLE _mig0039_assertions (check_name TEXT PRIMARY KEY, ok INTEGER NOT NULL CHECK (ok = 1))`; snapshot `oauth_states` and `cloudflare_oauth_pending` row counts; create `idx_cf_accounts_org_id ON cloudflare_accounts(organization_id, id)` and `idx_cf_oauth_conn_org_id ON cloudflare_oauth_connections(organization_id, id)`.
3. **Step 3 — Rebuild `oauth_states` (`oauth_states_new`):** Split polymorphic `target_connection_id` into `(target_connection_id, target_account_id)` with `CHECK` constraints + composite `ON DELETE NO ACTION` FKs; log cross-org/invalid targets to `oauth_reconciliation_issues` (0 secrets); scrub unconsumed invalid verifiers to `[QUARANTINED]` / `''` / `consumed_at`; assert row parity via `_mig0039_assertions`; drop/rename; recreate all 4 indexes (`idx_oauth_states_hash`, `idx_oauth_states_expires`, `idx_oauth_states_target_conn`, `idx_oauth_states_target_acct`).
4. **Step 4 — Rebuild `cloudflare_oauth_pending` (`cloudflare_oauth_pending_new`) (Track C Fixed):** Add typed scope columns (`requested_scopes_json`, `scope_grant_status`, `scope_response_provenance`, `scope_confirmed_by_provider`, `needs_user_attention`, `missing_scopes_json`, `extra_scopes_json`, `rejected_scopes_json`), target FKs (`target_account_id`, `target_connection_id`), and **`quarantined_at TEXT`, `quarantine_reason TEXT` + terminal quarantine `CHECK`**. Log all structurally invalid / non-JSON / empty-account / missing-`.id` / invalid-`scopeMetadata` / corrupt-token rows into `oauth_reconciliation_issues` (strict secret-free allowlist); scrub malformed rows (`[QUARANTINED]`, `''`, `NULL`, `consumed_at`, `quarantined_at`, `unknown_unconfirmed`/`unknown`/`0`/`1`); backfill valid rows using Track B conservative defaults (never `provider_confirmed_full` when `scopeMetadata` absent); assert parity; drop/rename; recreate all 5 indexes (`idx_cf_oauth_pending_org`, `idx_cf_oauth_pending_cleanup`, `idx_cf_oauth_pending_quarantined`, `idx_cf_oauth_pending_target_acct`, `idx_cf_oauth_pending_target_conn`).
5. **Step 5 — Parity & FK Verification + Drop `_mig0039_*`:** Assert post-rename counts, zero cross-org targets, and zero missing parents in `_mig0039_assertions`, then `DROP TABLE _mig0039_expected_counts; DROP TABLE _mig0039_assertions;`.
6. **Step 6 — Additive Schema & Junction Table (Track A/C Fixed):**
   - `cloudflare_oauth_connections`: add 13 columns (`scope_grant_status`, `scope_response_provenance`, `scope_confirmed_by_provider`, `needs_user_attention`, `missing_scopes_json`, `extra_scopes_json`, `rejected_scopes_json`, `lost_scopes_json`, `granted_features_json`, `scope_discrepancy_summary_json`, `refresh_lock_id`, `refresh_lock_until`, `connection_label`) + `idx_cf_oauth_conn_org_user_subject`, `idx_cf_oauth_conn_refresh_lock`.
   - `cloudflare_accounts`: add 7 columns (`scope_response_provenance`, `scope_confirmed_by_provider`, `needs_user_attention`, `extra_scopes_json`, `rejected_scopes_json`, `lost_scopes_json`, `scope_discrepancy_summary_json` — `refresh_lock_*` already exist from `0015`) + `idx_cf_accounts_refresh_lock`.
   - `broker_oauth_pending`: add `quarantined_at TEXT`, `quarantine_reason TEXT` + `idx_broker_oauth_pending_cleanup ON broker_oauth_pending(expires_at, consumed_at, quarantined_at)` + `idx_broker_oauth_pending_quarantined`.
   - Create `cloudflare_oauth_connection_accounts` + `idx_cf_oauth_conn_accts_org_conn`, `_org_acct`, `_org_cf_id`, partial unique `_primary_acct`.
7. **Step 7 — Deterministic Scrub & Track B Provenance Backfill (`F1`–`F4` Fixed):**
   - `F1`: scrub invalid/broker/api-token/cross-org `cloudflare_accounts.oauth_connection_id`.
   - `F2a`/`F2b`: normalize **direct non-broker** OAuth accounts cleanly (`full`/`partial`/`unknown_omitted`/`NULL`/invalid-or-empty-JSON -> `'unknown_unconfirmed'`/`'unknown'`/`0`/`1`; `provider_confirmed_full` + `missing > 0` -> `'provider_confirmed_partial'`).
   - `F2c`: preserve broker `'full'`/`'partial'`/`'unknown_omitted'` on `connection_origin = 'broker'` with `provenance = 'unknown'`, `confirmed = 0`.
   - `F3`–`F4`: conservative connection rank `MIN(...)`, defaulting 0-account or empty-scope connections to `'unknown_unconfirmed'`/`'unknown'`/`0`/`1`, never upgrading provenance.
8. **Step 8 — Materialize Primary Junction Links (`F5`):** Scrub `oauth_connection_id = NULL` on disconnected accounts or accounts pointing to `disconnected`/`revoked` connections; insert `is_primary_for_account = 1` junction links (with `workers_read_verified` strictly gated by `permission_probe_json`).
9. **Step 9 — Install Acyclic Triggers (`9.1`–`9.5`):** Parent `BEFORE DELETE` target scrubbers + connection cascade (`9.1`), junction identity/immutability triggers (`9.2`), acyclic `AFTER` primary-pointer sync triggers with `EXISTS` delete guard (`9.3`), read-only `BEFORE` pointer check triggers on `cloudflare_accounts` (`9.4`), and `organization_id`/`user_id` immutability triggers on `oauth_states` and `cloudflare_oauth_pending` (`9.5`).
10. **Step 10 — Mandatory Resumable TypeScript Reconciler:** Cursor-paginated (`LIMIT 50`) execution against `cloudflare_oauth_connections` via `oauth_reconciliation_runs`, restoring non-primary historical links (`is_primary = 0`) from `authorized_account_ids_json`, unioning discrepancies without upgrading provenance, logging deduplicated `oauth_reconciliation_issues` (0 secrets), and recalculating `granted_features_json`.
11. **Step 11 — Cutover Verification Gate:** Assert `0` dangling `oauth_connection_id`, `0` disconnected/revoked/superseded primary links, `0` `'running'` reconciliation runs, `0` leftover `_mig*`/`*_new` tables, `0` `PRAGMA foreign_key_check` rows, and `17/17` encrypted D1 table scan pass.

---

## 9. Complete Test Matrix

| Test ID | Scenario | Preconditions | Action | Expected Result | Failure / Fail-Closed Behavior |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **`TC-LCK-01`** | Direct connection & legacy account refresh lock contention | Expired token; Branch 1 connection & Branch 2 unlinked account | Fire 5 concurrent `resolveAccountToken` / `/refresh` / `quick-connect` calls | Exactly **1** upstream `/oauth2/token` HTTP call; waiters return winner's token from D1 | If lock remains held `> 10s`, waiters throw `409 OAUTH_REFRESH_IN_PROGRESS` (0 unlocked calls). |
| **`TC-LCK-02`** | Lease expiry (`45s`) & Checkpoint A/B renewal (`< 15s`) | Fake timers; slow upstream (`32s` mock) triggers `< 15s` remaining before probe/commit | Run `refreshOAuthTokenWithLease()` with Checkpoint A & B checks | `extendRefreshLease()` extends `refresh_lock_until` by `+45s` synchronously | If connection was stolen/revoked (`changes === 0`), throws `409 OAUTH_REFRESH_LEASE_LOST` with 0 token writes. |
| **`TC-LCK-03`** | Stale holder commit rejection past lease TTL | Holder A stalls past `45s`; Holder B steals lease & rotates tokens | Holder A attempts Step 7 fenced `DB.batch()` commit | Holder A's final statement returns `changes === 0` (`EXISTS` guard fails) | **0 rows mutated** by Holder A; Winner B's tokens stay intact; Holder A receives `409`. |
| **`TC-LCK-04`** | Legacy unlinked account promoted mid-refresh | Branch 2 lease acquired (`oauth_connection_id IS NULL`); concurrent OAuth link promotes `is_primary = 1` | Stale Branch 2 attempts `B2.3` commit | `AND oauth_connection_id IS NULL AND NOT EXISTS primary link` yields `changes === 0` | Rejects `409 OAUTH_REFRESH_LEASE_LOST`; new primary connection tokens untouched. |
| **`TC-LCK-05`** | Broker refresh concurrency (`Branch 3`) | 2 isolates refresh same `connection_origin = 'broker'` account concurrently | Invoke `resolveAccountToken()` concurrently in simulated separate isolates | Only **1** `brokerClient.refreshCloudflareToken` call; D1 `refresh_lock_id` fences commit + installation re-check | Waiter gets winner's token or `409`; revoked installation aborts before commit (`403`). |
| **`TC-LCK-06`** | HTTP timeouts (`12s`/`5s`/`8s`) & ambiguous failure | Upstream hangs (`> 12s`) or returns `502`/`429` or `401 invalid_grant` | Trigger `refreshOAuthToken` / `getOAuthUserInfo` / `revokeOAuthToken` | `AbortController` fires cleanly at `12s`/`5s`/`8s` (`clearTimeout` in `finally`); `0` auto-retries | `401` -> `'expired'` + tokens preserved; `12s`/`5xx` -> `'error'` + **tokens 100% preserved** -> `504`/`502`. |
| **`TC-PRV-01`** | All 10 legacy/current scope statuses (direct vs broker) | Rows with `full`, `partial`, `unknown_omitted`, `NULL`, `unknown_unconfirmed`, `explicit_empty_unconfirmed`, `invalid_provider_scope`, `omitted_identical_inferred`, `provider_confirmed_partial`, `provider_confirmed_full` across direct & broker | Run 0039 Step 7 (`F2`–`F4`) + runtime `normalizeDirectOAuthScopeStatus` + DTO sanitizers | Broker rows keep `'full'`/`'partial'`/`'unknown_omitted'` (`provenance='unknown'`, `confirmed=0`); direct legacy `full`/`partial`/`unknown_omitted`/`NULL` -> `'unknown_unconfirmed'` (`'unknown'`, `0`, `1`) | **0 cases** map `unknown_omitted` -> `omitted_identical_inferred` or legacy `partial` -> `provider_explicit`. |
| **`TC-PRV-02`** | Contradictory JSON, empty arrays, & connection non-upgrade | Direct rows with `granted_scopes_json = '[]'`, `'{}'`, `'[""]'`, `'bad-json'`, `provider_confirmed_full` with `missing = '["x"]'`, and 0-account connection | Run Step 7 `F2`–`F4` & `sanitizeConnectionForClient` | Empty/invalid `granted_scopes_json` -> `'unknown_unconfirmed'` (`0`, `1`); `full` + `missing > 0` -> `'provider_confirmed_partial'` (`1` attention); 0-account conn -> `'unknown_unconfirmed'` | `scope_confirmed_by_provider = 0` & connection aggregation never upgrades beyond lowest-rank linked account. |
| **`TC-QRN-01`** | Malformed pending payload quarantine (0039 + runtime) | Pending rows with `bad-json`, `'null'`, `'{}'`, `'[]'`, `{"accounts":[{"name":"x"}]}`, bad `scopeMetadata`, and invalid token state in `cloudflare_oauth_pending` & `broker_oauth_pending` | Run Migration 0039 Step 4, plus runtime `GET /pending/:token` & `POST /confirm` on un-migrated/corrupt rows | All malformed rows transition to `QUARANTINED` (`quarantined_at`, `quarantine_reason`, `consumed_at`, `[QUARANTINED]`, `''`, `NULL`, `unknown_unconfirmed`/`unknown`/`0`/`1`) | `GET` returns `409`/`422` (never `200 OK` with `accounts: []`); zero `provider_confirmed_full` fabrication. |
| **`TC-QRN-02`** | Pending confirmation after quarantine & concurrent confirms | 1 `QUARANTINED` pending row; 1 valid `PENDING` row hit by 2 concurrent `POST /confirm` calls | Send `POST /oauth/confirm` to quarantined row and 2 concurrent `/confirm` calls to valid row | Quarantined fails `409 PENDING_OAUTH_QUARANTINED`; strictly **1** concurrent valid confirm wins (`consumeChanges === 1`) and scrubs token to `[CONSUMED]` | Quarantined tokens cannot be redeemed; losing concurrent `/confirm` commits **0** rows and returns `409`. |
| **`TC-QRN-03`** | Quarantine secret hygiene (`raw_evidence_json`) | Malformed `cloudflare_oauth_pending` & `oauth_states` rows with real dummy secrets | Run Step 4 + runtime quarantine & inspect `oauth_reconciliation_issues.raw_evidence_json` | Contains ONLY allowlisted keys (`quarantine_reason`, types, lengths, validity flags) | **0 occurrences** of ciphertexts, IVs, `token_hash`, emails, or raw `accounts_json`. |
| **`TC-ENC-01`** | 17-table / 24-pair rotation, sentinels & fail-closed retirement | All 17 encrypted tables (including `turnstile` PK `organization_id`, `installation_secrets`, `git_triggers.github_token`) + `[QUARANTINED]`/`[CONSUMED]`/`[REVOKED]` + invalid un-paired sentinel | Run `verifyAllEncryptedSecrets()`, `rotateAllEncryptedSecrets()`, `retireLegacyD1AutoKey()`, plus SQL error injection on 1 table | All 17 tables rotate cleanly; valid sentinels skipped; invalid un-paired sentinel flagged in `failedRecords` | SQL error on any table throws in `listRowsStrict()` and **aborts `retireLegacyD1AutoKey()`** fail-closed; KV overlap `>= 15m` preserved. |
| **`TC-CLN-01`** | Auth cleanup retention & safe purge | Expired, consumed (`> 24h`), active live, and quarantined (`< 7d` vs `> 7d`) rows across `oauth_states`, `cloudflare_oauth_pending`, `broker_oauth_states`, `broker_oauth_pending` | Run `cleanupExpiredAuthRecords()` | Deletes expired, aged consumed, and `> 7d` quarantined rows in bounded `500`-row batches; preserves live & `< 7d` quarantined rows | `oauth_reconciliation_issues` preserved after pending row purge. |
| **`TC-MIG-03A`** | One-time DDL, `_wm_migrations` guard & partial failure | `0001`–`0038` dirty DB (Section 6.1 fixtures) | Apply `0039` once; re-invoke runner; test checksum drift; inject mid-Step 3 error | Rebuilds, 20 `ALTER` cols, indexes, triggers, FKs valid; re-run skips cleanly; partial failure rolls back | Checksum mismatch throws; `inspectMigrationSqlSafety()` rejects any `IF NOT EXISTS` on `_mig*`/`*_new`. |
| **`TC-MIG-03B`** | Step 10 crash/resume & repeatable idempotency | Migrated dirty DB (`TC-MIG-03A` output) | Run Step 10 with simulated Batch-1 crash -> resume -> run Step 10 + Step 11 twice more | Resumes from persisted `cursor`; `Run 2` & `Run 3` produce identical counts, `0` dupes, `100%` Step 11 pass | Quarantined rows stay locked terminal; zero provenance upgrades or dropped accounts. |
| **`TC-ISO-01`** | Cross-tenant isolation & composite FK enforcement | Org A account/connection + Org B user/state/pending/junction attempts | Attempt cross-org `INSERT`/`UPDATE` on `cloudflare_oauth_connection_accounts`, `oauth_states`, `cloudflare_oauth_pending`, plus cross-flow `oauth_states` | Rejected by composite FKs (`FOREIGN KEY constraint failed`) and `CHECK` constraints | Zero cross-org linkage or `organization_id NOT NULL` error on parent deletes. |
| **`TC-PRI-01`** | Primary pointer, trigger invariants, cascades, RBAC & 11 callers | Primary + secondary links; owner & non-owner users; all roles (`viewer`..`super_admin`) | Direct `oauth_connection_id` writes; all 11 route flows; `DELETE FROM users`; `DELETE /accounts/:id`; `select-connection` | Direct pointer tampering aborts; 6-step callers succeed; `DELETE user` nulls pointer safely; shared-link `DELETE account` skips upstream revoke; non-admin gets `403` | Zero disconnected/revoked rows retain `is_primary = 1` or `oauth_connection_id IS NOT NULL`. |

---

## 10. Remaining Blockers and Unresolved Assumptions

### 10.1 Design Blockers Status

- **Critical Design Blockers Remaining:** **0**
- **High Design Blockers Remaining:** **0**
- Every design blocker from `PHASE_1F_B0_3_MIGRATION_0039_FINAL_BLOCKER_AUDIT.md` (`CRIT-01`–`CRIT-03`, `HIGH-01`–`HIGH-05`, `MED-01`–`MED-03`, `LOW-01`) has an exact, internally consistent remediation specification in Sections 3–9 above.

### 10.2 Remaining Operational Assumptions (`[UNVERIFIED ASSUMPTION]`) — Require Execution Verification During Phase 1F-B

1. **No Cross-System 2PC Between Cloudflare/Broker Refresh and D1:** As formalized in Track A (`§3.3`), if Cloudflare rotates a single-use refresh token upstream immediately before a `12s` socket timeout, isolate kill, or lease expiration, the token is spent upstream and triggers interactive reauth on the next refresh (`401 invalid_grant` -> `'expired'`).
2. **D1 Subrequest / CPU Quotas in Large Orgs:** Step 10 reconciler (`LIMIT 50`) and `auth-cleanup.ts` (`LIMIT 500`, max `10` batches) must be verified against staging D1 row-read/invocation quotas during Phase 1F-B testing.
3. **Production Maintenance Window for Table Rebuilds:** Because `DISABLE_RUNTIME_MIGRATIONS = "true"` (`wrangler.toml:50,77,104`) and D1 transactions govern `*_new` rebuilds (`Steps 3–4`), Migration 0039 cutover must run in a controlled pre-traffic window with Step 11 assertions run before traffic resumes.
4. **KV Key Rotation Overlap Window:** Operators rotating `ENCRYPTION_KEY` must keep `ENCRYPTION_KEY_PREVIOUS` configured for `>= 15 minutes` to drain active `mfa_pending` (`600s`) and `oauth_exchange` (`120s`) KV entries (`auth.ts:1661-1667, 3261-3267`).

---

## 11. Implementation Prerequisites

Once **Phase 1F-B implementation approval** is granted, execution must proceed strictly in this dependency order:

1. **Author `migrations/0039_*.sql` & Sync `d1-bootstrap.ts`:** Implement the corrected 11-step SQL DDL (Steps 1–9 from Section 8), register entry `39` in `REQUIRED_MIGRATIONS` (`d1-bootstrap.ts:4-43`), mirror in `performBootstrap()`, and verify `inspectMigrationSqlSafety()` returns `[]`.
2. **Implement Track B Shared Provenance & Track C Pending Quarantine Schemas:** Update `scope-response.ts`, `cloudflare-integrations.ts`, `accounts.ts`, `broker.ts`, and DTO types; ban `provider_confirmed_full` fallbacks; quarantine/scrub malformed pending rows fail-closed.
3. **Implement Track A HTTP Timeouts & 3-Branch `refreshOAuthTokenWithLease()`:** Add `AbortController` timeouts (`12s`/`5s`/`8s`/`6s`) to `cloudflare-api.ts` and `12s` broker timeout in `broker-client` usage; update `CloudflareAccountRow`; move `resolveAccountToken()`, `/integrations/cloudflare/refresh`, `/accounts/:id/quick-connect`, and broker refresh onto Track A branches.
4. **Refactor All 11 Callers, `select-connection` & Frontend UI:** Apply 6-step junction-first mutations across all existing routes (`accounts.ts`, `cloudflare-integrations.ts`, `broker.ts`); implement admin-gated sibling connection endpoint + `POST /api/accounts/:id/select-connection`; update `CloudflareOAuthPanel.tsx` and `AccountsView.tsx` provenance/primary selection UI.
5. **Implement 17-Table Fail-Closed Encryption Rotation & Auth Cleanup:** Expand `encryption-rotation.ts` with `listRowsStrict()`, all 17 tables / 24 pairs, and strict sentinel checks; expand `auth-cleanup.ts` to cover `cloudflare_oauth_pending`, `broker_oauth_states`, and `broker_oauth_pending`.
6. **Implement Step 10 Resumable Reconciler, Step 11 Gate & Complete Test Matrix:** Build the cursor-resumable reconciler (`oauth_reconciliation_runs`), run Step 11 cutover assertions, and pass every test in Section 9 (`TC-LCK-01`..`06`, `TC-PRV-01`..`02`, `TC-QRN-01`..`03`, `TC-ENC-01`, `TC-CLN-01`, `TC-MIG-01`..`03B`, `TC-ISO-01`, `TC-PRI-01`).

---

## 12. Final Recommendation

- **Verdict:** **`PASS — ready to request Phase 1F-B implementation approval.`**
- Every architectural, SQL, provenance, quarantine, concurrency, encryption, cleanup, and test-methodology defect flagged in `PHASE_1F_B0_3_MIGRATION_0039_FINAL_BLOCKER_AUDIT.md` is cleanly resolved in this addendum, leaving zero open critical or high-severity design blockers.
- Approval of this design authorizes transitioning into Phase 1F-B implementation following the ordered prerequisites in Section 11; no code changes, Migration 0039 file creation, SQL execution, or deployment have occurred or are authorized until Phase 1F-B approval is explicitly granted.

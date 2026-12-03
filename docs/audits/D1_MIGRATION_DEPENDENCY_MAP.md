# ClareOS D1 Migration Dependency Map (`0001`–`0037`)

This document maps all **37 migrations** (`0001`–`0037`) and all **57 persistent tables** in the ClareOS D1 schema, showing creation order, column alterations, table rebuilds, triggers, indexes, and foreign-key `ON DELETE` relationships.

---

## 1. Migration-by-Migration Summary (`0001`–`0037`)

| Migration | Primary Domain | Tables Created | Tables Altered (`ADD COLUMN`) | Tables Rebuilt / Dropped | Triggers Added / Replaced |
|---|---|---|---|---|---|
| `0001` | Core auth, orgs, workers, deployments | 19 (`users`, `organizations`, `organization_members`, `sessions`, `password_resets`, `cloudflare_accounts`, `oauth_states`, `worker_projects`, `project_files`, `project_revisions`, `worker_configurations`, `worker_bindings`, `account_worker_inventory`, `deployment_batches`, `deployments`, `deployment_attempts`, `deployment_versions`, `audit_logs`, `notifications`) | — | — | — |
| `0002` | Worker Proxy core | `worker_proxy_routes`, `worker_proxy_mappings`, `worker_proxy_logs` | `cloudflare_accounts`, `account_worker_inventory`, `deployments` | — | — |
| `0003` | Proxy ops & health checks | `worker_proxy_operations`, `worker_proxy_health_checks` | `worker_proxy_mappings` | — | — |
| `0004` | Git triggers, canary rollouts, alerts, live tail | `project_git_triggers`, `git_webhook_deliveries`, `worker_canary_rollouts`, `alert_webhooks`, `alert_deliveries`, `worker_tail_sessions` | `worker_proxy_mappings` | — | — |
| `0005` | Identity, MFA/WebAuthn, OAuth & RBAC | `email_verifications`, `totp_recovery_codes`, `webauthn_credentials`, `webauthn_challenges`, `user_oauth_accounts`, `user_oauth_states`, `login_history`, `organization_invitations` | `users`, `sessions`, `cloudflare_accounts` | Rebuilds `organization_members` (with `_mig0005_expected`, `organization_members_new`, `_mig0005_verify`) | — |
| `0006` | Persistent rate limiting | `rate_limits` | — | — | — |
| `0007` | Proxy JWT key rotation | — | `worker_proxy_mappings` (2 cols) | — | — |
| `0008` | Auth retention indexes | — | — | — | — |
| `0009` | WebAuthn UV policy | — | `webauthn_challenges` | — | — |
| `0010` | Deploy idempotency & outbox | `deployment_idempotency`, `deployment_outbox` | — | — | — |
| `0011` | Queue leases & DLQ | `deployment_dlq` | `deployments` (5 cols) | — | — |
| `0012` | Security & migration locks | `ai_usage_daily`, `_wm_migration_locks` | `git_webhook_deliveries`, `users`, `organizations`, `deployments`, `deployment_versions`, `cloudflare_accounts` | — | — |
| `0013` | Platform integrations & provisioning | `auth_tokens`, `cloudflare_oauth_pending`, `cloudflare_resources`, `cloudflare_access_configs`, `turnstile_used_tokens`, `deployment_provisioning_runs` | `cloudflare_accounts` (5 cols) | — | — |
| `0014` | Central OAuth broker | `broker_installations`, `broker_oauth_states`, `broker_oauth_pending` | `cloudflare_accounts` (11 cols) | — | — |
| `0015` | Broker hardening | — | `broker_installations` (12 cols) | — | — |
| `0016` | Source package blobs | `_wm_source_blobs` | — | — | — |
| `0017` | Multi-account CF OAuth connections | `cloudflare_oauth_connections` | `oauth_states` (5 cols), `cloudflare_accounts` (2 cols) | — | — |
| `0018` | Phase 1 reconciliation & locks | — | `cloudflare_access_configs`, `project_git_triggers`, `project_files`, `git_webhook_deliveries`, `worker_canary_rollouts`, `worker_proxy_mappings`, `worker_proxy_health_checks` | — | — |
| `0019` | Phase 2A Domain management | `domain_profiles`, `domain_mappings` | — | — | — |
| `0020` | Phase 2B Security Center | `cloudflare_turnstile_configs`, `cloudflare_access_app_states` | — | — | — |
| `0021` | Phase 2C AI & Gateway | `ai_provider_credentials`, `ai_gateway_profiles`, `ai_proposed_changes` | — | — | — |
| `0022` | Phase 2D Wrangler & Build Runners | `project_build_runners`, `project_build_runs` | `worker_configurations` (13 cols), `deployment_provisioning_runs` (3 cols) | — | — |
| `0023` | Phase 2E Sites/Apps Onboarding | `application_onboarding_states`, `application_health_checks` | — | — | — |
| `0024` | Phase 2F Monitoring & Incidents | `application_monitoring_configs`, `monitoring_incidents`, `monitoring_incident_events` | `application_health_checks` (5 cols), `worker_tail_sessions` (8 cols) | — | — |
| `0025` | Phase 2G Agency Multi-Client | `agency_profiles`, `agency_client_relationships`, `agency_client_invitations`, `agency_client_assignments` | `sessions` (2 cols) | — | — |
| `0026` | Phase 2H Preview Environments | `preview_environments`, `preview_environment_resources`, `preview_environment_events` | `application_health_checks` (`preview_environment_id`) | — | — |
| `0027` | Phase 2I Application Templates | `application_templates`, `application_template_versions`, `application_template_update_proposals` | `worker_projects` (5 cols) | — | — |
| `0028` | Phase A Catalog Discovery | `catalog_discovery_cursors`, `catalog_discovery_runs`, `catalog_repositories` | — | — | — |
| `0029` | Phase B Catalog Evaluation | `catalog_evaluation_runs` | — | — | — |
| `0030` | Phase B Evaluation Security Hardening | — | `catalog_evaluation_runs` (`lock_expires_at`) | — | 5 triggers on `catalog_evaluation_runs` & `catalog_repositories` |
| `0031` | Phase B Evaluation Delete Protection | — | — | — | 2 triggers on `catalog_evaluation_runs` |
| `0032` | Phase C Curator Verification | `platform_catalog_curators`, `catalog_curator_verifications`, `catalog_curator_review_claims` | — | — | 3 triggers on `catalog_curator_verifications` |
| `0033` | Phase C Eligibility Triggers | — | — | — | Replaces `trg_catalog_verif_validate_insert` |
| `0034` | Phase D Catalog Template Promotion | `catalog_template_promotion_candidates`, `catalog_template_promotion_events` | `application_template_versions` (9 cols) | Rebuilds `application_templates` (with `_mig0034_*` staging & 7-point verify) | 9 triggers (`application_templates`, `application_template_versions`, `catalog_template_promotion_*`) |
| `0035` | Phase D Integrity Closeout | — | `catalog_template_promotion_candidates` (`publish_idempotency_key`) | — | Replaces 4 & adds 4 triggers across Phase D tables |
| `0036` | Phase E Guided Installations | `application_installations`, `application_installation_secrets`, `application_installation_events` | — | — | — |
| `0037` | Phase E Integrity Closeout | — | — | — | 7 triggers across `application_installations`, `application_installation_secrets`, `application_installation_events` |

---

## 2. Core & High-Sensitivity Table Dependency Graph

### 2.1 Tenant & Identity Spine (`0001`, `0005`, `0025`, `0032`)
- `users` (`0001`; altered `0005`, `0012`) — Root identity table; zero outbound FKs.
- `organizations` (`0001`; altered `0012`) → `users` (`ON DELETE RESTRICT` on `owner_user_id`).
- `organization_members` (`0001`; **rebuilt `0005`**) → `organizations` (`CASCADE`), `users` (`CASCADE`), `users` (`SET NULL` on `invited_by`). **Zero inbound FKs from any table across `0001`–`0037`.**
- `sessions` (`0001`; altered `0005`, `0025`) → `users` (`CASCADE`), `organizations` (`CASCADE`).
- `password_resets`, `email_verifications`, `totp_recovery_codes`, `webauthn_credentials`, `webauthn_challenges`, `user_oauth_accounts`, `user_oauth_states`, `platform_catalog_curators` → `users` (`CASCADE`).
- `login_history`, `auth_tokens` → `users` (`CASCADE`), `organizations` (`SET NULL`).
- `organization_invitations`, `audit_logs` → `organizations` (`CASCADE`), `users` (`SET NULL`).
- `agency_profiles`, `agency_client_relationships`, `agency_client_invitations`, `agency_client_assignments` (`0025`) → `organizations` (`CASCADE`), `users` (`CASCADE`/`SET NULL`).

### 2.2 Cloudflare Accounts, Projects & Deployments (`0001`–`0026`)
- `cloudflare_accounts` (`0001`; altered `0002`, `0005`, `0012`, `0013`, `0014`, `0017`) → `organizations` (`CASCADE`), `users` (`SET NULL`).
- `cloudflare_oauth_connections` (`0017`), `cloudflare_oauth_pending` (`0013`), `oauth_states` (`0001`), `broker_oauth_*` (`0014`) → `organizations` (`CASCADE`), `users` (`CASCADE`).
- `worker_projects` (`0001`; **altered `0027`** with `template_id` & `template_version_id`) → `organizations` (`CASCADE`), `users` (`SET NULL`), `application_templates` (`SET NULL`), `application_template_versions` (`SET NULL`).
- `project_files`, `project_revisions`, `worker_configurations`, `worker_bindings`, `project_git_triggers`, `project_build_runners`, `project_build_runs`, `application_onboarding_states`, `application_health_checks`, `application_monitoring_configs`, `monitoring_incidents`, `preview_environments` → `organizations` (`CASCADE`), `worker_projects` (`CASCADE`).
- `deployment_batches`, `deployments`, `deployment_versions` → `organizations` (`CASCADE`), `worker_projects` (`CASCADE`), `project_revisions` (`RESTRICT`), `cloudflare_accounts` (`CASCADE`).
- `deployment_attempts`, `deployment_idempotency`, `deployment_outbox`, `deployment_dlq` → `deployment_batches`/`deployments` (`CASCADE`).

### 2.3 Application Templates & Catalog Pipeline (`0027`–`0037`)
```
catalog_repositories (0028)
  ├──< catalog_evaluation_runs (0029, altered 0030) [ON DELETE CASCADE]
  │      └──< catalog_curator_verifications (0032) [ON DELETE CASCADE]
  │      └──< catalog_curator_review_claims (0032) [ON DELETE CASCADE]
  ├──< catalog_template_promotion_candidates (0034, altered 0035) [ON DELETE CASCADE]
  │      ├──> catalog_evaluation_runs [ON DELETE CASCADE]
  │      ├──> catalog_curator_verifications [ON DELETE CASCADE]
  │      ├──> application_templates [ON DELETE SET NULL]
  │      ├──> application_template_versions [ON DELETE SET NULL]
  │      └──< catalog_template_promotion_events (0034) [ON DELETE CASCADE]
  ├──> application_templates (0027, rebuilt 0034) [catalog_repository_id ON DELETE SET NULL]
  └──> application_template_versions (0027, altered 0034) [catalog_repository_id ON DELETE SET NULL]

application_templates (0027, rebuilt 0034)
  ├──< application_template_versions (0027, altered 0034) [ON DELETE CASCADE]
  │      ├──< application_template_update_proposals (0027) [from: SET NULL, to: CASCADE]
  │      ├──> worker_projects.template_version_id (0027) [ON DELETE SET NULL]
  │      └──> application_installations.template_version_id (0036) [ON DELETE SET NULL]
  ├──< application_template_update_proposals (0027) [template_id ON DELETE CASCADE]
  ├──> worker_projects.template_id (0027) [ON DELETE SET NULL]
  └──> application_installations.template_id (0036) [ON DELETE SET NULL]

application_installations (0036)
  ├──< application_installation_secrets (0036) [ON DELETE CASCADE]
  └──< application_installation_events (0036) [ON DELETE CASCADE]
```

### 2.4 Critical Rebuild Dependency Notes
1. **`0005` (`organization_members`)**:
   - Outbound FKs: `organizations(id) CASCADE`, `users(id) CASCADE`, `users(id) SET NULL`.
   - Inbound FKs: **None**. Rebuilding inside D1 transactions cannot cascade-delete or null-out other tables.
2. **`0034` (`application_templates`)**:
   - Outbound FKs: `organizations(id) CASCADE`, `worker_projects(id) SET NULL`, `catalog_repositories(id) SET NULL`, `users(id) SET NULL`.
   - Inbound FKs affected on `DROP TABLE application_templates` when `PRAGMA foreign_keys = ON`:
     - `application_template_versions.template_id` (**`ON DELETE CASCADE`**)
     - `application_template_update_proposals.template_id` (**`ON DELETE CASCADE`**) + transitive `from_version_id` (`SET NULL`) / `to_version_id` (`CASCADE`) via `application_template_versions`
     - `worker_projects.template_id` & `worker_projects.template_version_id` (**`ON DELETE SET NULL`**)
   - Note: `catalog_template_promotion_candidates` and `application_installations` are created in `0034` *after* the rebuild and in `0036`, so neither exists when `0034` drops `application_templates`.

---

## 3. Trigger Dependency Matrix (30 Active Triggers)

| Table | Migration(s) | Trigger Name(s) |
|---|---|---|
| `catalog_evaluation_runs` | `0030`, `0031` | `trg_catalog_eval_immutable_update`, `trg_catalog_eval_immutable_identity`, `trg_catalog_eval_valid_transition`, `trg_catalog_eval_immutable_delete`, `trg_catalog_eval_clear_stale_pointer` |
| `catalog_repositories` | `0030` | `trg_catalog_repo_valid_latest_eval_insert`, `trg_catalog_repo_valid_latest_eval_update` |
| `catalog_curator_verifications` | `0032`, `0033` | `trg_catalog_verif_validate_insert` (replaced in `0033`), `trg_catalog_verif_immutable_update`, `trg_catalog_verif_immutable_delete` |
| `application_templates` | `0034`, `0035` | `trg_app_templates_immutable_source_type`, `trg_app_templates_protect_platform_delete`, `trg_app_templates_validate_platform_insert`, `trg_app_templates_protect_platform_update` |
| `application_template_versions` | `0034`, `0035` | `trg_app_template_versions_immutable_update` (replaced in `0035`), `trg_app_template_versions_immutable_delete`, `trg_app_template_versions_validate_platform_insert` |
| `catalog_template_promotion_candidates` | `0034`, `0035` | `trg_catalog_promo_validate_insert` (replaced in `0035`), `trg_catalog_promo_validate_update` (replaced in `0035`), `trg_catalog_promo_immutable_delete` |
| `catalog_template_promotion_events` | `0034`, `0035` | `trg_catalog_promo_events_immutable_update`, `trg_catalog_promo_events_immutable_delete` (replaced in `0035`), `trg_catalog_promo_events_validate_insert` |
| `application_installations` | `0037` | `trg_app_installs_validate_insert`, `trg_app_installs_lifecycle_guard` |
| `application_installation_secrets` | `0037` | `trg_app_install_secrets_validate_insert`, `trg_app_install_secrets_validate_update` |
| `application_installation_events` | `0037` | `trg_app_install_events_validate_insert`, `trg_app_install_events_immutable_update`, `trg_app_install_events_immutable_delete` |

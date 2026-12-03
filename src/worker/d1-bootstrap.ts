import { generateUuid, sha256Hex } from './crypto';
import type { D1DatabaseLike } from './types';

export const REQUIRED_MIGRATIONS = [
  '0001_initial.sql',
  '0002_worker_proxy.sql',
  '0003_proxy_operations_and_metrics.sql',
  '0004_platform_extensions.sql',
  '0005_identity_and_rbac.sql',
  '0006_rate_limits.sql',
  '0007_jwt_rotation.sql',
  '0008_auth_retention_indexes.sql',
  '0009_webauthn_challenge_policy.sql',
  '0010_deployment_reliability.sql',
  '0011_queue_leases_and_attempts.sql',
  '0012_security_and_reliability_hardening.sql',
  '0013_platform_integrations.sql',
  '0014_central_broker_integration.sql',
  '0015_broker_hardening.sql',
  '0016_source_blobs.sql',
  '0017_cloudflare_oauth_integrations.sql',
  '0018_phase1_reliability_and_reconciliation.sql',
  '0019_phase2a_domain_management.sql',
  '0020_phase2b_security_center.sql',
  '0021_phase2c_ai_and_gateway.sql',
  '0022_phase2d_wrangler_and_provisioning.sql',
  '0023_phase2e_sites_apps_onboarding.sql',
  '0024_phase2f_monitoring_incidents_live_tail.sql',
  '0025_phase2g_agency_multi_client.sql',
  '0026_phase2h_preview_environments.sql',
  '0027_phase2i_application_templates.sql',
  '0028_phaseA_catalog_discovery.sql',
  '0029_phaseB_catalog_evaluation.sql',
  '0030_phaseB_evaluation_security_hardening.sql',
  '0031_phaseB_evaluation_delete_protection.sql',
  '0032_phaseC_catalog_curator_verification.sql',
  '0033_phaseC_catalog_verification_eligibility_triggers.sql',
  '0034_phaseD_catalog_template_promotion.sql',
  '0035_phaseD_integrity_closeout.sql',
  '0036_phaseE_guided_installations.sql',
  '0037_phaseE_integrity_closeout.sql',
] as const;

const bootstrapPromises = new WeakMap<object, Promise<void>>();

export class D1SchemaNotReadyError extends Error {
  public readonly migrationStatus: {
    required: readonly string[];
    applied: string[];
    missing: string[];
  };

  constructor(
    message: string,
    migrationStatus: {
      required: readonly string[];
      applied: string[];
      missing: string[];
    }
  ) {
    super(message);
    this.name = 'D1SchemaNotReadyError';
    this.migrationStatus = migrationStatus;
  }
}

async function ensureColumnExists(
  db: D1DatabaseLike,
  tableName: string,
  columnName: string,
  columnDefinitionSql: string
): Promise<void> {
  const info = await db.prepare(`PRAGMA table_info(${tableName})`).all<{ name: string }>();
  const exists = info.results.some((col) => col.name === columnName);
  if (!exists) {
    await db.prepare(`ALTER TABLE ${tableName} ADD COLUMN ${columnDefinitionSql}`).run();
  }
}

async function runStatements(db: D1DatabaseLike, statements: string[]): Promise<void> {
  for (const sql of statements) {
    const trimmed = sql.trim();
    if (!trimmed) continue;
    await db.prepare(trimmed).run();
  }
}

const MIGRATION_0001_STATEMENTS: string[] = [
  `CREATE TABLE IF NOT EXISTS users (
    id TEXT PRIMARY KEY,
    email TEXT NOT NULL UNIQUE,
    full_name TEXT NOT NULL,
    password_hash TEXT NOT NULL,
    mfa_enabled INTEGER NOT NULL DEFAULT 0,
    mfa_secret_encrypted TEXT,
    mfa_secret_iv TEXT,
    email_verified INTEGER NOT NULL DEFAULT 0,
    last_login_at TEXT,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
  )`,
  `CREATE INDEX IF NOT EXISTS idx_users_email ON users(email)`,
  `CREATE TABLE IF NOT EXISTS organizations (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    slug TEXT NOT NULL UNIQUE,
    owner_user_id TEXT NOT NULL REFERENCES users(id) ON DELETE RESTRICT,
    sync_interval_minutes INTEGER NOT NULL DEFAULT 15,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
  )`,
  `CREATE INDEX IF NOT EXISTS idx_organizations_slug ON organizations(slug)`,
  `CREATE TABLE IF NOT EXISTS organization_members (
    id TEXT PRIMARY KEY,
    organization_id TEXT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    role TEXT NOT NULL CHECK (role IN ('super_admin', 'org_admin', 'developer', 'viewer')),
    invited_by TEXT REFERENCES users(id) ON DELETE SET NULL,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    UNIQUE(organization_id, user_id)
  )`,
  `CREATE INDEX IF NOT EXISTS idx_org_members_org ON organization_members(organization_id)`,
  `CREATE INDEX IF NOT EXISTS idx_org_members_user ON organization_members(user_id)`,
  `CREATE TABLE IF NOT EXISTS sessions (
    id TEXT PRIMARY KEY,
    user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    organization_id TEXT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    token_hash TEXT NOT NULL UNIQUE,
    csrf_token TEXT NOT NULL,
    ip_address TEXT,
    user_agent TEXT,
    expires_at TEXT NOT NULL,
    revoked_at TEXT,
    created_at TEXT NOT NULL
  )`,
  `CREATE INDEX IF NOT EXISTS idx_sessions_token_hash ON sessions(token_hash)`,
  `CREATE INDEX IF NOT EXISTS idx_sessions_user ON sessions(user_id)`,
  `CREATE TABLE IF NOT EXISTS password_resets (
    id TEXT PRIMARY KEY,
    user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    token_hash TEXT NOT NULL UNIQUE,
    expires_at TEXT NOT NULL,
    used_at TEXT,
    created_at TEXT NOT NULL
  )`,
  `CREATE INDEX IF NOT EXISTS idx_password_resets_hash ON password_resets(token_hash)`,
  `CREATE TABLE IF NOT EXISTS cloudflare_accounts (
    id TEXT PRIMARY KEY,
    organization_id TEXT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    account_name TEXT NOT NULL,
    cf_account_id TEXT NOT NULL,
    cf_account_type TEXT,
    auth_type TEXT NOT NULL CHECK (auth_type IN ('api_token', 'oauth')),
    status TEXT NOT NULL CHECK (status IN ('connected', 'disconnected', 'error', 'expired', 'pending')) DEFAULT 'pending',
    status_message TEXT,
    encrypted_api_token TEXT,
    api_token_iv TEXT,
    encrypted_access_token TEXT,
    access_token_iv TEXT,
    encrypted_refresh_token TEXT,
    refresh_token_iv TEXT,
    key_version TEXT NOT NULL DEFAULT 'v1',
    token_expires_at TEXT,
    oauth_scopes TEXT,
    oauth_subject_email TEXT,
    permissions_json TEXT,
    last_verified_at TEXT,
    last_synced_at TEXT,
    sync_status TEXT DEFAULT 'idle',
    sync_error TEXT,
    worker_count INTEGER NOT NULL DEFAULT 0,
    created_by TEXT REFERENCES users(id) ON DELETE SET NULL,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    UNIQUE(organization_id, cf_account_id)
  )`,
  `CREATE INDEX IF NOT EXISTS idx_cf_accounts_org ON cloudflare_accounts(organization_id)`,
  `CREATE INDEX IF NOT EXISTS idx_cf_accounts_status ON cloudflare_accounts(organization_id, status)`,
  `CREATE TABLE IF NOT EXISTS oauth_states (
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
    created_at TEXT NOT NULL
  )`,
  `CREATE INDEX IF NOT EXISTS idx_oauth_states_hash ON oauth_states(state_hash)`,
  `CREATE TABLE IF NOT EXISTS worker_projects (
    id TEXT PRIMARY KEY,
    organization_id TEXT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    name TEXT NOT NULL,
    slug TEXT NOT NULL,
    description TEXT DEFAULT '',
    main_module TEXT NOT NULL DEFAULT 'src/index.ts',
    compatibility_date TEXT NOT NULL DEFAULT '2026-01-01',
    compatibility_flags_json TEXT NOT NULL DEFAULT '[]',
    observability_enabled INTEGER NOT NULL DEFAULT 1,
    current_revision_id TEXT,
    created_by TEXT REFERENCES users(id) ON DELETE SET NULL,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    UNIQUE(organization_id, slug)
  )`,
  `CREATE INDEX IF NOT EXISTS idx_worker_projects_org ON worker_projects(organization_id)`,
  `CREATE TABLE IF NOT EXISTS project_files (
    id TEXT PRIMARY KEY,
    organization_id TEXT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    project_id TEXT NOT NULL REFERENCES worker_projects(id) ON DELETE CASCADE,
    file_path TEXT NOT NULL,
    content_type TEXT NOT NULL DEFAULT 'application/javascript+module',
    size_bytes INTEGER NOT NULL DEFAULT 0,
    checksum_sha256 TEXT NOT NULL,
    content_text TEXT,
    r2_key TEXT,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    UNIQUE(project_id, file_path)
  )`,
  `CREATE INDEX IF NOT EXISTS idx_project_files_project ON project_files(project_id)`,
  `CREATE TABLE IF NOT EXISTS project_revisions (
    id TEXT PRIMARY KEY,
    organization_id TEXT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    project_id TEXT NOT NULL REFERENCES worker_projects(id) ON DELETE CASCADE,
    revision_number INTEGER NOT NULL,
    message TEXT DEFAULT '',
    main_module TEXT NOT NULL,
    compatibility_date TEXT NOT NULL,
    compatibility_flags_json TEXT NOT NULL DEFAULT '[]',
    manifest_json TEXT NOT NULL,
    r2_snapshot_key TEXT NOT NULL,
    checksum_sha256 TEXT NOT NULL,
    created_by TEXT REFERENCES users(id) ON DELETE SET NULL,
    created_at TEXT NOT NULL,
    UNIQUE(project_id, revision_number)
  )`,
  `CREATE INDEX IF NOT EXISTS idx_project_revisions_project ON project_revisions(project_id)`,
  `CREATE TABLE IF NOT EXISTS worker_configurations (
    id TEXT PRIMARY KEY,
    organization_id TEXT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    project_id TEXT NOT NULL REFERENCES worker_projects(id) ON DELETE CASCADE,
    environment_name TEXT NOT NULL DEFAULT 'production',
    cloudflare_account_id TEXT REFERENCES cloudflare_accounts(id) ON DELETE CASCADE,
    compatibility_date TEXT,
    compatibility_flags_json TEXT,
    observability_enabled INTEGER,
    routes_json TEXT NOT NULL DEFAULT '[]',
    custom_domains_json TEXT NOT NULL DEFAULT '[]',
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
  )`,
  `CREATE INDEX IF NOT EXISTS idx_worker_configs_project ON worker_configurations(project_id)`,
  `CREATE TABLE IF NOT EXISTS worker_bindings (
    id TEXT PRIMARY KEY,
    organization_id TEXT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    project_id TEXT NOT NULL REFERENCES worker_projects(id) ON DELETE CASCADE,
    environment_name TEXT NOT NULL DEFAULT 'production',
    cloudflare_account_id TEXT REFERENCES cloudflare_accounts(id) ON DELETE CASCADE,
    binding_type TEXT NOT NULL CHECK (binding_type IN ('plain_text', 'secret_text', 'kv_namespace', 'r2_bucket', 'd1', 'durable_object_namespace', 'service', 'queue')),
    binding_name TEXT NOT NULL,
    plain_value TEXT,
    encrypted_value TEXT,
    value_iv TEXT,
    key_version TEXT DEFAULT 'v1',
    resource_id TEXT,
    metadata_json TEXT NOT NULL DEFAULT '{}',
    requires_remote_approval INTEGER NOT NULL DEFAULT 0,
    approved_at TEXT,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
  )`,
  `CREATE INDEX IF NOT EXISTS idx_worker_bindings_project ON worker_bindings(project_id)`,
  `CREATE TABLE IF NOT EXISTS account_worker_inventory (
    id TEXT PRIMARY KEY,
    organization_id TEXT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    cloudflare_account_id TEXT NOT NULL REFERENCES cloudflare_accounts(id) ON DELETE CASCADE,
    script_name TEXT NOT NULL,
    etag TEXT,
    compatibility_date TEXT,
    compatibility_flags_json TEXT NOT NULL DEFAULT '[]',
    usage_model TEXT,
    latest_version_id TEXT,
    latest_deployment_id TEXT,
    bindings_summary_json TEXT NOT NULL DEFAULT '[]',
    handlers_json TEXT NOT NULL DEFAULT '[]',
    modified_on_cf TEXT,
    is_deleted_remote INTEGER NOT NULL DEFAULT 0,
    external_change_detected INTEGER NOT NULL DEFAULT 0,
    managed_project_id TEXT REFERENCES worker_projects(id) ON DELETE SET NULL,
    last_synced_at TEXT NOT NULL,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    UNIQUE(cloudflare_account_id, script_name)
  )`,
  `CREATE INDEX IF NOT EXISTS idx_inventory_org ON account_worker_inventory(organization_id)`,
  `CREATE INDEX IF NOT EXISTS idx_inventory_account ON account_worker_inventory(cloudflare_account_id)`,
  `CREATE TABLE IF NOT EXISTS deployment_batches (
    id TEXT PRIMARY KEY,
    organization_id TEXT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    project_id TEXT NOT NULL REFERENCES worker_projects(id) ON DELETE CASCADE,
    revision_id TEXT NOT NULL REFERENCES project_revisions(id) ON DELETE RESTRICT,
    environment_name TEXT NOT NULL DEFAULT 'production',
    mode TEXT NOT NULL CHECK (mode IN ('create-new', 'update-existing')),
    status TEXT NOT NULL CHECK (status IN ('Draft', 'Queued', 'Validating', 'Running', 'Success', 'Partial', 'Failed', 'Cancelled')),
    is_rollback INTEGER NOT NULL DEFAULT 0,
    rollback_from_batch_id TEXT,
    total_jobs INTEGER NOT NULL DEFAULT 0,
    succeeded_jobs INTEGER NOT NULL DEFAULT 0,
    failed_jobs INTEGER NOT NULL DEFAULT 0,
    cancelled_jobs INTEGER NOT NULL DEFAULT 0,
    initiated_by TEXT REFERENCES users(id) ON DELETE SET NULL,
    started_at TEXT,
    completed_at TEXT,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
  )`,
  `CREATE INDEX IF NOT EXISTS idx_deploy_batches_org ON deployment_batches(organization_id)`,
  `CREATE INDEX IF NOT EXISTS idx_deploy_batches_project ON deployment_batches(project_id)`,
  `CREATE TABLE IF NOT EXISTS deployments (
    id TEXT PRIMARY KEY,
    organization_id TEXT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    batch_id TEXT NOT NULL REFERENCES deployment_batches(id) ON DELETE CASCADE,
    project_id TEXT NOT NULL REFERENCES worker_projects(id) ON DELETE CASCADE,
    revision_id TEXT NOT NULL REFERENCES project_revisions(id) ON DELETE RESTRICT,
    cloudflare_account_id TEXT NOT NULL REFERENCES cloudflare_accounts(id) ON DELETE CASCADE,
    target_script_name TEXT NOT NULL,
    environment_name TEXT NOT NULL DEFAULT 'production',
    mode TEXT NOT NULL CHECK (mode IN ('create-new', 'update-existing')),
    status TEXT NOT NULL CHECK (status IN ('Draft', 'Queued', 'Validating', 'Running', 'Success', 'Failed', 'Cancelled', 'Retrying')),
    idempotency_key TEXT NOT NULL UNIQUE,
    attempt_count INTEGER NOT NULL DEFAULT 0,
    max_attempts INTEGER NOT NULL DEFAULT 3,
    cf_version_id TEXT,
    cf_deployment_id TEXT,
    error_code TEXT,
    error_message TEXT,
    duration_ms INTEGER,
    logs_json TEXT NOT NULL DEFAULT '[]',
    initiated_by TEXT REFERENCES users(id) ON DELETE SET NULL,
    queued_at TEXT,
    started_at TEXT,
    completed_at TEXT,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
  )`,
  `CREATE INDEX IF NOT EXISTS idx_deployments_org ON deployments(organization_id)`,
  `CREATE INDEX IF NOT EXISTS idx_deployments_batch ON deployments(batch_id)`,
  `CREATE INDEX IF NOT EXISTS idx_deployments_account ON deployments(cloudflare_account_id)`,
  `CREATE INDEX IF NOT EXISTS idx_deployments_status ON deployments(organization_id, status)`,
  `CREATE TABLE IF NOT EXISTS deployment_attempts (
    id TEXT PRIMARY KEY,
    organization_id TEXT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    deployment_id TEXT NOT NULL REFERENCES deployments(id) ON DELETE CASCADE,
    attempt_number INTEGER NOT NULL,
    status TEXT NOT NULL CHECK (status IN ('Running', 'Success', 'Failed', 'Retrying')),
    http_status INTEGER,
    cf_ray_id TEXT,
    error_message TEXT,
    duration_ms INTEGER,
    started_at TEXT NOT NULL,
    completed_at TEXT
  )`,
  `CREATE INDEX IF NOT EXISTS idx_deploy_attempts_deployment ON deployment_attempts(deployment_id)`,
  `CREATE TABLE IF NOT EXISTS deployment_versions (
    id TEXT PRIMARY KEY,
    organization_id TEXT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    project_id TEXT NOT NULL REFERENCES worker_projects(id) ON DELETE CASCADE,
    revision_id TEXT NOT NULL REFERENCES project_revisions(id) ON DELETE RESTRICT,
    deployment_id TEXT NOT NULL REFERENCES deployments(id) ON DELETE CASCADE,
    cloudflare_account_id TEXT NOT NULL REFERENCES cloudflare_accounts(id) ON DELETE CASCADE,
    script_name TEXT NOT NULL,
    cf_version_id TEXT,
    cf_deployment_id TEXT,
    r2_snapshot_key TEXT NOT NULL,
    config_snapshot_json TEXT NOT NULL,
    is_active INTEGER NOT NULL DEFAULT 1,
    created_by TEXT REFERENCES users(id) ON DELETE SET NULL,
    created_at TEXT NOT NULL
  )`,
  `CREATE INDEX IF NOT EXISTS idx_deploy_versions_project ON deployment_versions(project_id)`,
  `CREATE INDEX IF NOT EXISTS idx_deploy_versions_account ON deployment_versions(cloudflare_account_id)`,
  `CREATE TABLE IF NOT EXISTS audit_logs (
    id TEXT PRIMARY KEY,
    organization_id TEXT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    actor_user_id TEXT REFERENCES users(id) ON DELETE SET NULL,
    action TEXT NOT NULL,
    resource_type TEXT NOT NULL,
    resource_id TEXT,
    status TEXT NOT NULL CHECK (status IN ('success', 'failure', 'denied')),
    ip_address TEXT,
    details_json TEXT NOT NULL DEFAULT '{}',
    created_at TEXT NOT NULL
  )`,
  `CREATE INDEX IF NOT EXISTS idx_audit_logs_org ON audit_logs(organization_id, created_at DESC)`,
  `CREATE TABLE IF NOT EXISTS notifications (
    id TEXT PRIMARY KEY,
    organization_id TEXT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    user_id TEXT REFERENCES users(id) ON DELETE CASCADE,
    level TEXT NOT NULL CHECK (level IN ('info', 'warning', 'error', 'success')),
    title TEXT NOT NULL,
    message TEXT NOT NULL,
    read_at TEXT,
    created_at TEXT NOT NULL
  )`,
  `CREATE INDEX IF NOT EXISTS idx_notifications_org ON notifications(organization_id, created_at DESC)`,
];

const MIGRATION_0002_TABLES: string[] = [
  `CREATE TABLE IF NOT EXISTS worker_proxy_routes (
    id TEXT PRIMARY KEY,
    organization_id TEXT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    primary_cloudflare_account_id TEXT NOT NULL REFERENCES cloudflare_accounts(id) ON DELETE CASCADE,
    zone_id TEXT NOT NULL,
    zone_name TEXT NOT NULL,
    cf_route_id TEXT NOT NULL,
    pattern TEXT NOT NULL,
    script_name TEXT NOT NULL,
    status TEXT NOT NULL CHECK (status IN ('active', 'error', 'removed')) DEFAULT 'active',
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    UNIQUE(organization_id, zone_id, pattern)
  )`,
  `CREATE INDEX IF NOT EXISTS idx_proxy_routes_org ON worker_proxy_routes(organization_id)`,
  `CREATE INDEX IF NOT EXISTS idx_proxy_routes_zone ON worker_proxy_routes(zone_id)`,
  `CREATE TABLE IF NOT EXISTS worker_proxy_mappings (
    id TEXT PRIMARY KEY,
    organization_id TEXT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    primary_cloudflare_account_id TEXT NOT NULL REFERENCES cloudflare_accounts(id) ON DELETE CASCADE,
    primary_zone_id TEXT NOT NULL,
    primary_zone_name TEXT NOT NULL,
    proxy_worker_script_name TEXT NOT NULL,
    public_hostname TEXT NOT NULL,
    route_pattern TEXT NOT NULL,
    route_id TEXT,
    route_status TEXT NOT NULL CHECK (route_status IN ('active', 'pending', 'error', 'removed')) DEFAULT 'pending',
    secondary_cloudflare_account_id TEXT NOT NULL REFERENCES cloudflare_accounts(id) ON DELETE CASCADE,
    worker_project_id TEXT REFERENCES worker_projects(id) ON DELETE SET NULL,
    secondary_worker_script_name TEXT NOT NULL,
    upstream_worker_url TEXT NOT NULL,
    status TEXT NOT NULL CHECK (status IN ('active', 'disabled', 'pending', 'error')) DEFAULT 'pending',
    health_status TEXT NOT NULL CHECK (health_status IN ('healthy', 'unhealthy', 'unknown')) DEFAULT 'unknown',
    health_check_path TEXT NOT NULL DEFAULT '/',
    last_health_check_at TEXT,
    last_health_latency_ms INTEGER,
    last_health_error TEXT,
    header_policy_json TEXT NOT NULL DEFAULT '{"forwardAuthorization":false,"forwardCookies":false,"addForwardedHost":true}',
    deployment_step_error TEXT,
    created_by TEXT REFERENCES users(id) ON DELETE SET NULL,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    UNIQUE(organization_id, public_hostname)
  )`,
  `CREATE INDEX IF NOT EXISTS idx_proxy_mappings_org ON worker_proxy_mappings(organization_id)`,
  `CREATE INDEX IF NOT EXISTS idx_proxy_mappings_status ON worker_proxy_mappings(organization_id, status)`,
  `CREATE INDEX IF NOT EXISTS idx_proxy_mappings_hostname ON worker_proxy_mappings(public_hostname)`,
  `CREATE INDEX IF NOT EXISTS idx_proxy_mappings_secondary ON worker_proxy_mappings(secondary_cloudflare_account_id)`,
  `CREATE TABLE IF NOT EXISTS worker_proxy_logs (
    id TEXT PRIMARY KEY,
    organization_id TEXT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    mapping_id TEXT REFERENCES worker_proxy_mappings(id) ON DELETE SET NULL,
    correlation_id TEXT NOT NULL,
    public_hostname TEXT NOT NULL,
    http_method TEXT NOT NULL,
    request_path TEXT NOT NULL,
    upstream_hostname TEXT,
    response_status INTEGER NOT NULL,
    latency_ms INTEGER NOT NULL,
    error_category TEXT,
    error_message TEXT,
    created_at TEXT NOT NULL
  )`,
  `CREATE INDEX IF NOT EXISTS idx_proxy_logs_org_time ON worker_proxy_logs(organization_id, created_at DESC)`,
  `CREATE INDEX IF NOT EXISTS idx_proxy_logs_hostname ON worker_proxy_logs(public_hostname, created_at DESC)`,
];

const MIGRATION_0003_TABLES: string[] = [
  `CREATE TABLE IF NOT EXISTS worker_proxy_operations (
    id TEXT PRIMARY KEY,
    organization_id TEXT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    mapping_id TEXT NOT NULL REFERENCES worker_proxy_mappings(id) ON DELETE CASCADE,
    action TEXT NOT NULL CHECK (action IN ('create', 'update', 'retry', 'enable', 'disable', 'cleanup')),
    operation_status TEXT NOT NULL,
    steps_json TEXT NOT NULL DEFAULT '[]',
    created_resources_json TEXT NOT NULL DEFAULT '{}',
    error_message TEXT,
    initiated_by TEXT REFERENCES users(id) ON DELETE SET NULL,
    started_at TEXT NOT NULL,
    completed_at TEXT,
    created_at TEXT NOT NULL
  )`,
  `CREATE INDEX IF NOT EXISTS idx_proxy_ops_mapping ON worker_proxy_operations(mapping_id, created_at DESC)`,
  `CREATE INDEX IF NOT EXISTS idx_proxy_ops_org ON worker_proxy_operations(organization_id, created_at DESC)`,
  `CREATE TABLE IF NOT EXISTS worker_proxy_health_checks (
    id TEXT PRIMARY KEY,
    organization_id TEXT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    mapping_id TEXT NOT NULL REFERENCES worker_proxy_mappings(id) ON DELETE CASCADE,
    health_status TEXT NOT NULL CHECK (health_status IN ('healthy', 'unhealthy', 'unknown', 'disabled')),
    http_status INTEGER,
    latency_ms INTEGER NOT NULL DEFAULT 0,
    error_message TEXT,
    checked_at TEXT NOT NULL
  )`,
  `CREATE INDEX IF NOT EXISTS idx_proxy_health_mapping ON worker_proxy_health_checks(mapping_id, checked_at DESC)`,
];

const MIGRATION_0004_TABLES: string[] = [
  `CREATE TABLE IF NOT EXISTS project_git_triggers (
    id TEXT PRIMARY KEY,
    organization_id TEXT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    project_id TEXT NOT NULL REFERENCES worker_projects(id) ON DELETE CASCADE,
    provider TEXT NOT NULL DEFAULT 'github',
    repo_full_name TEXT NOT NULL,
    branch_pattern TEXT NOT NULL DEFAULT 'main',
    environment_name TEXT NOT NULL DEFAULT 'production',
    deploy_mode TEXT NOT NULL CHECK (deploy_mode IN ('create-new', 'update-existing')) DEFAULT 'update-existing',
    target_account_ids_json TEXT NOT NULL DEFAULT '[]',
    script_name_override TEXT,
    webhook_token TEXT NOT NULL UNIQUE,
    encrypted_webhook_secret TEXT NOT NULL,
    webhook_secret_iv TEXT NOT NULL,
    key_version TEXT NOT NULL DEFAULT 'v1',
    enabled INTEGER NOT NULL DEFAULT 1,
    last_triggered_at TEXT,
    last_commit_sha TEXT,
    last_batch_id TEXT,
    created_by TEXT REFERENCES users(id) ON DELETE SET NULL,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
  )`,
  `CREATE INDEX IF NOT EXISTS idx_git_triggers_org ON project_git_triggers(organization_id)`,
  `CREATE INDEX IF NOT EXISTS idx_git_triggers_project ON project_git_triggers(project_id)`,
  `CREATE INDEX IF NOT EXISTS idx_git_triggers_token ON project_git_triggers(webhook_token)`,
  `CREATE TABLE IF NOT EXISTS git_webhook_deliveries (
    id TEXT PRIMARY KEY,
    organization_id TEXT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    trigger_id TEXT NOT NULL REFERENCES project_git_triggers(id) ON DELETE CASCADE,
    delivery_id TEXT,
    event_type TEXT NOT NULL,
    branch TEXT,
    commit_sha TEXT,
    commit_message TEXT,
    pusher TEXT,
    status TEXT NOT NULL CHECK (status IN ('triggered', 'ignored', 'rejected', 'failed')),
    batch_id TEXT,
    error_message TEXT,
    created_at TEXT NOT NULL
  )`,
  `CREATE INDEX IF NOT EXISTS idx_git_deliveries_trigger ON git_webhook_deliveries(trigger_id, created_at DESC)`,
  `CREATE INDEX IF NOT EXISTS idx_git_deliveries_org ON git_webhook_deliveries(organization_id, created_at DESC)`,
  `CREATE TABLE IF NOT EXISTS worker_canary_rollouts (
    id TEXT PRIMARY KEY,
    organization_id TEXT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    project_id TEXT REFERENCES worker_projects(id) ON DELETE SET NULL,
    cloudflare_account_id TEXT NOT NULL REFERENCES cloudflare_accounts(id) ON DELETE CASCADE,
    script_name TEXT NOT NULL,
    stable_version_id TEXT NOT NULL,
    canary_version_id TEXT NOT NULL,
    canary_percentage INTEGER NOT NULL DEFAULT 10,
    status TEXT NOT NULL CHECK (status IN ('active', 'promoted', 'rolled_back', 'failed')) DEFAULT 'active',
    auto_rollback_enabled INTEGER NOT NULL DEFAULT 1,
    error_threshold_percent REAL NOT NULL DEFAULT 5.0,
    linked_proxy_mapping_id TEXT REFERENCES worker_proxy_mappings(id) ON DELETE SET NULL,
    cf_deployment_id TEXT,
    last_evaluated_at TEXT,
    rollback_reason TEXT,
    created_by TEXT REFERENCES users(id) ON DELETE SET NULL,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
  )`,
  `CREATE INDEX IF NOT EXISTS idx_canary_org ON worker_canary_rollouts(organization_id, created_at DESC)`,
  `CREATE INDEX IF NOT EXISTS idx_canary_account ON worker_canary_rollouts(cloudflare_account_id, script_name)`,
  `CREATE TABLE IF NOT EXISTS alert_webhooks (
    id TEXT PRIMARY KEY,
    organization_id TEXT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    name TEXT NOT NULL,
    provider TEXT NOT NULL CHECK (provider IN ('slack', 'discord', 'webhook')),
    target_url TEXT NOT NULL,
    encrypted_signing_secret TEXT,
    signing_secret_iv TEXT,
    key_version TEXT NOT NULL DEFAULT 'v1',
    events_json TEXT NOT NULL DEFAULT '[]',
    enabled INTEGER NOT NULL DEFAULT 1,
    last_triggered_at TEXT,
    last_status_code INTEGER,
    last_error TEXT,
    created_by TEXT REFERENCES users(id) ON DELETE SET NULL,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
  )`,
  `CREATE INDEX IF NOT EXISTS idx_alert_webhooks_org ON alert_webhooks(organization_id)`,
  `CREATE TABLE IF NOT EXISTS alert_deliveries (
    id TEXT PRIMARY KEY,
    organization_id TEXT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    webhook_id TEXT NOT NULL REFERENCES alert_webhooks(id) ON DELETE CASCADE,
    event_type TEXT NOT NULL,
    title TEXT NOT NULL,
    payload_json TEXT NOT NULL,
    status TEXT NOT NULL CHECK (status IN ('sent', 'failed')),
    http_status INTEGER,
    error_message TEXT,
    created_at TEXT NOT NULL
  )`,
  `CREATE INDEX IF NOT EXISTS idx_alert_deliveries_org ON alert_deliveries(organization_id, created_at DESC)`,
  `CREATE TABLE IF NOT EXISTS worker_tail_sessions (
    id TEXT PRIMARY KEY,
    organization_id TEXT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    cloudflare_account_id TEXT NOT NULL REFERENCES cloudflare_accounts(id) ON DELETE CASCADE,
    script_name TEXT NOT NULL,
    cf_tail_id TEXT NOT NULL,
    tail_url TEXT NOT NULL,
    expires_at TEXT NOT NULL,
    status TEXT NOT NULL CHECK (status IN ('active', 'closed', 'expired')) DEFAULT 'active',
    created_by TEXT REFERENCES users(id) ON DELETE SET NULL,
    created_at TEXT NOT NULL
  )`,
  `CREATE INDEX IF NOT EXISTS idx_tail_sessions_org ON worker_tail_sessions(organization_id, created_at DESC)`,
];

const MIGRATION_0005_TABLES: string[] = [
  `CREATE TABLE IF NOT EXISTS email_verifications (
    id TEXT PRIMARY KEY,
    user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    email TEXT NOT NULL,
    token_hash TEXT NOT NULL UNIQUE,
    expires_at TEXT NOT NULL,
    verified_at TEXT,
    created_at TEXT NOT NULL
  )`,
  `CREATE INDEX IF NOT EXISTS idx_email_verifications_hash ON email_verifications(token_hash)`,
  `CREATE TABLE IF NOT EXISTS totp_recovery_codes (
    id TEXT PRIMARY KEY,
    user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    code_hash TEXT NOT NULL,
    used_at TEXT,
    created_at TEXT NOT NULL
  )`,
  `CREATE INDEX IF NOT EXISTS idx_totp_recovery_user ON totp_recovery_codes(user_id)`,
  `CREATE TABLE IF NOT EXISTS webauthn_credentials (
    id TEXT PRIMARY KEY,
    user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    credential_id TEXT NOT NULL UNIQUE,
    public_key_spki TEXT NOT NULL,
    algorithm INTEGER NOT NULL DEFAULT -7,
    transports_json TEXT NOT NULL DEFAULT '[]',
    device_name TEXT NOT NULL DEFAULT 'Passkey',
    sign_count INTEGER NOT NULL DEFAULT 0,
    last_used_at TEXT,
    created_at TEXT NOT NULL
  )`,
  `CREATE INDEX IF NOT EXISTS idx_webauthn_user ON webauthn_credentials(user_id)`,
  `CREATE TABLE IF NOT EXISTS webauthn_challenges (
    id TEXT PRIMARY KEY,
    user_id TEXT REFERENCES users(id) ON DELETE CASCADE,
    email TEXT,
    challenge TEXT NOT NULL UNIQUE,
    flow_type TEXT NOT NULL CHECK (flow_type IN ('registration', 'authentication')),
    expires_at TEXT NOT NULL,
    consumed_at TEXT,
    created_at TEXT NOT NULL
  )`,
  `CREATE INDEX IF NOT EXISTS idx_webauthn_challenges_val ON webauthn_challenges(challenge)`,
  `CREATE TABLE IF NOT EXISTS user_oauth_accounts (
    id TEXT PRIMARY KEY,
    user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    provider TEXT NOT NULL CHECK (provider IN ('google', 'github', 'microsoft')),
    provider_user_id TEXT NOT NULL,
    email TEXT NOT NULL,
    display_name TEXT,
    avatar_url TEXT,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    UNIQUE(provider, provider_user_id)
  )`,
  `CREATE INDEX IF NOT EXISTS idx_user_oauth_user ON user_oauth_accounts(user_id)`,
  `CREATE TABLE IF NOT EXISTS user_oauth_states (
    id TEXT PRIMARY KEY,
    provider TEXT NOT NULL CHECK (provider IN ('google', 'github', 'microsoft')),
    mode TEXT NOT NULL CHECK (mode IN ('login', 'link')),
    user_id TEXT REFERENCES users(id) ON DELETE CASCADE,
    state_hash TEXT NOT NULL UNIQUE,
    code_verifier_encrypted TEXT NOT NULL,
    code_verifier_iv TEXT NOT NULL,
    redirect_uri TEXT NOT NULL,
    expires_at TEXT NOT NULL,
    consumed_at TEXT,
    created_at TEXT NOT NULL
  )`,
  `CREATE INDEX IF NOT EXISTS idx_user_oauth_states_hash ON user_oauth_states(state_hash)`,
  `CREATE TABLE IF NOT EXISTS login_history (
    id TEXT PRIMARY KEY,
    user_id TEXT REFERENCES users(id) ON DELETE CASCADE,
    organization_id TEXT REFERENCES organizations(id) ON DELETE SET NULL,
    email TEXT NOT NULL,
    method TEXT NOT NULL,
    status TEXT NOT NULL CHECK (status IN ('success', 'failure', 'mfa_pending', 'locked')),
    failure_reason TEXT,
    ip_address TEXT,
    user_agent TEXT,
    is_suspicious INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL
  )`,
  `CREATE INDEX IF NOT EXISTS idx_login_history_user ON login_history(user_id, created_at DESC)`,
  `CREATE TABLE IF NOT EXISTS organization_invitations (
    id TEXT PRIMARY KEY,
    organization_id TEXT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    email TEXT NOT NULL,
    role TEXT NOT NULL CHECK (role IN ('super_admin', 'org_admin', 'developer', 'operator', 'viewer')),
    custom_permissions_json TEXT NOT NULL DEFAULT '{}',
    token_hash TEXT NOT NULL UNIQUE,
    invited_by TEXT REFERENCES users(id) ON DELETE SET NULL,
    expires_at TEXT NOT NULL,
    accepted_at TEXT,
    created_at TEXT NOT NULL
  )`,
  `CREATE INDEX IF NOT EXISTS idx_org_invitations_org ON organization_invitations(organization_id, created_at DESC)`,
];

const MIGRATION_0006_TABLES: string[] = [
  `CREATE TABLE IF NOT EXISTS rate_limits (
    rate_key TEXT NOT NULL,
    bucket INTEGER NOT NULL,
    count INTEGER NOT NULL DEFAULT 0,
    expires_at INTEGER NOT NULL,
    PRIMARY KEY (rate_key, bucket)
  )`,
  `CREATE INDEX IF NOT EXISTS idx_rate_limits_expires_at ON rate_limits(expires_at)`,
];

const MIGRATION_0008_STATEMENTS: string[] = [
  `CREATE INDEX IF NOT EXISTS idx_webauthn_challenges_expires ON webauthn_challenges(expires_at, consumed_at)`,
  `CREATE INDEX IF NOT EXISTS idx_email_verifications_expires ON email_verifications(expires_at, verified_at)`,
  `CREATE INDEX IF NOT EXISTS idx_password_resets_expires ON password_resets(expires_at, used_at)`,
  `CREATE INDEX IF NOT EXISTS idx_login_history_created ON login_history(created_at)`,
  `CREATE INDEX IF NOT EXISTS idx_sessions_expires ON sessions(expires_at, revoked_at)`,
  `CREATE INDEX IF NOT EXISTS idx_oauth_states_expires ON oauth_states(expires_at, consumed_at)`,
  `CREATE INDEX IF NOT EXISTS idx_user_oauth_states_expires ON user_oauth_states(expires_at, consumed_at)`,
];

const MIGRATION_0010_TABLES: string[] = [
  `CREATE TABLE IF NOT EXISTS deployment_idempotency (
    id TEXT PRIMARY KEY,
    organization_id TEXT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    idempotency_key TEXT NOT NULL,
    request_fingerprint TEXT NOT NULL,
    batch_id TEXT NOT NULL REFERENCES deployment_batches(id) ON DELETE CASCADE,
    response_json TEXT NOT NULL,
    created_at TEXT NOT NULL,
    UNIQUE(organization_id, idempotency_key)
  )`,
  `CREATE INDEX IF NOT EXISTS idx_deploy_idempotency_org_key ON deployment_idempotency(organization_id, idempotency_key)`,
  `CREATE TABLE IF NOT EXISTS deployment_outbox (
    id TEXT PRIMARY KEY,
    organization_id TEXT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    batch_id TEXT NOT NULL REFERENCES deployment_batches(id) ON DELETE CASCADE,
    deployment_id TEXT NOT NULL REFERENCES deployments(id) ON DELETE CASCADE,
    payload_json TEXT NOT NULL,
    status TEXT NOT NULL CHECK (status IN ('pending', 'dispatched', 'failed')) DEFAULT 'pending',
    attempts INTEGER NOT NULL DEFAULT 0,
    last_error TEXT,
    created_at TEXT NOT NULL,
    dispatched_at TEXT
  )`,
  `CREATE INDEX IF NOT EXISTS idx_deploy_outbox_status ON deployment_outbox(status, created_at ASC)`,
  `CREATE INDEX IF NOT EXISTS idx_deploy_outbox_batch ON deployment_outbox(batch_id)`,
];

const MIGRATION_0011_TABLES: string[] = [
  `CREATE INDEX IF NOT EXISTS idx_deployments_lease ON deployments(status, lease_expires_at)`,
  `CREATE INDEX IF NOT EXISTS idx_deployments_queue_status ON deployments(organization_id, queue_status)`,
  `CREATE UNIQUE INDEX IF NOT EXISTS idx_deploy_attempts_unique ON deployment_attempts(deployment_id, attempt_number)`,
  `CREATE TABLE IF NOT EXISTS deployment_dlq (
    id TEXT PRIMARY KEY,
    organization_id TEXT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    deployment_id TEXT NOT NULL REFERENCES deployments(id) ON DELETE CASCADE,
    batch_id TEXT NOT NULL REFERENCES deployment_batches(id) ON DELETE CASCADE,
    attempt_count INTEGER NOT NULL DEFAULT 0,
    error_code TEXT,
    error_message TEXT,
    payload_json TEXT NOT NULL,
    status TEXT NOT NULL CHECK (status IN ('dead_lettered', 'replayed')) DEFAULT 'dead_lettered',
    replayed_at TEXT,
    replayed_by TEXT REFERENCES users(id) ON DELETE SET NULL,
    created_at TEXT NOT NULL,
    UNIQUE(deployment_id)
  )`,
  `CREATE INDEX IF NOT EXISTS idx_deploy_dlq_org_status ON deployment_dlq(organization_id, status, created_at DESC)`,
];

const MIGRATION_0012_TABLES: string[] = [
  `CREATE UNIQUE INDEX IF NOT EXISTS idx_git_deliveries_trigger_delivery ON git_webhook_deliveries(trigger_id, delivery_id) WHERE delivery_id IS NOT NULL`,
  `CREATE TABLE IF NOT EXISTS ai_usage_daily (
    organization_id TEXT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    day_utc TEXT NOT NULL,
    request_count INTEGER NOT NULL DEFAULT 0,
    char_count INTEGER NOT NULL DEFAULT 0,
    updated_at TEXT NOT NULL,
    PRIMARY KEY (organization_id, day_utc)
  )`,
  `CREATE INDEX IF NOT EXISTS idx_proxy_logs_created ON worker_proxy_logs(created_at)`,
  `CREATE INDEX IF NOT EXISTS idx_git_deliveries_created ON git_webhook_deliveries(created_at)`,
  `CREATE INDEX IF NOT EXISTS idx_alert_deliveries_created ON alert_deliveries(created_at)`,
  `CREATE INDEX IF NOT EXISTS idx_tail_sessions_expires ON worker_tail_sessions(expires_at, status)`,
  `CREATE INDEX IF NOT EXISTS idx_deploy_attempts_started ON deployment_attempts(started_at)`,
  `CREATE TABLE IF NOT EXISTS _wm_migration_locks (
    id TEXT PRIMARY KEY,
    holder_id TEXT NOT NULL,
    acquired_at TEXT NOT NULL,
    expires_at TEXT NOT NULL
  )`,
];

const MIGRATION_0013_TABLES: string[] = [
  `CREATE TABLE IF NOT EXISTS auth_tokens (
    id TEXT PRIMARY KEY,
    user_id TEXT REFERENCES users(id) ON DELETE CASCADE,
    email TEXT NOT NULL,
    purpose TEXT NOT NULL CHECK (purpose IN ('magic_link', 'email_otp')),
    token_hash TEXT NOT NULL UNIQUE,
    otp_hash TEXT,
    organization_id TEXT REFERENCES organizations(id) ON DELETE SET NULL,
    attempts INTEGER NOT NULL DEFAULT 0,
    max_attempts INTEGER NOT NULL DEFAULT 5,
    expires_at TEXT NOT NULL,
    consumed_at TEXT,
    ip_address TEXT,
    created_at TEXT NOT NULL
  )`,
  `CREATE INDEX IF NOT EXISTS idx_auth_tokens_email ON auth_tokens(email, purpose, created_at DESC)`,
  `CREATE INDEX IF NOT EXISTS idx_auth_tokens_expires ON auth_tokens(expires_at, consumed_at)`,
  `CREATE TABLE IF NOT EXISTS cloudflare_oauth_pending (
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
    created_at TEXT NOT NULL
  )`,
  `CREATE INDEX IF NOT EXISTS idx_cf_oauth_pending_org ON cloudflare_oauth_pending(organization_id, expires_at)`,
  `CREATE TABLE IF NOT EXISTS cloudflare_resources (
    id TEXT PRIMARY KEY,
    organization_id TEXT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    cloudflare_account_id TEXT NOT NULL REFERENCES cloudflare_accounts(id) ON DELETE CASCADE,
    resource_type TEXT NOT NULL,
    resource_id TEXT NOT NULL,
    resource_name TEXT NOT NULL,
    environment_name TEXT NOT NULL DEFAULT 'production',
    managed_by_clareos INTEGER NOT NULL DEFAULT 1,
    metadata_json TEXT NOT NULL DEFAULT '{}',
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    UNIQUE(organization_id, cloudflare_account_id, resource_type, resource_id)
  )`,
  `CREATE INDEX IF NOT EXISTS idx_cf_resources_org_acct ON cloudflare_resources(organization_id, cloudflare_account_id, resource_type)`,
  `CREATE TABLE IF NOT EXISTS cloudflare_access_configs (
    organization_id TEXT PRIMARY KEY REFERENCES organizations(id) ON DELETE CASCADE,
    enabled INTEGER NOT NULL DEFAULT 0,
    team_domain TEXT,
    audience_tag TEXT,
    allowed_idp_ids_json TEXT NOT NULL DEFAULT '[]',
    auto_provision_role TEXT NOT NULL DEFAULT 'viewer',
    updated_by TEXT REFERENCES users(id) ON DELETE SET NULL,
    updated_at TEXT NOT NULL
  )`,
  `CREATE TABLE IF NOT EXISTS turnstile_used_tokens (
    token_hash TEXT PRIMARY KEY,
    action TEXT,
    hostname TEXT,
    expires_at TEXT NOT NULL,
    created_at TEXT NOT NULL
  )`,
  `CREATE INDEX IF NOT EXISTS idx_turnstile_used_expires ON turnstile_used_tokens(expires_at)`,
  `CREATE TABLE IF NOT EXISTS deployment_provisioning_runs (
    id TEXT PRIMARY KEY,
    organization_id TEXT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    project_id TEXT NOT NULL REFERENCES worker_projects(id) ON DELETE CASCADE,
    cloudflare_account_id TEXT NOT NULL REFERENCES cloudflare_accounts(id) ON DELETE CASCADE,
    environment_name TEXT NOT NULL DEFAULT 'production',
    plan_json TEXT NOT NULL DEFAULT '{}',
    results_json TEXT NOT NULL DEFAULT '{}',
    status TEXT NOT NULL CHECK (status IN ('planned', 'running', 'completed', 'failed')) DEFAULT 'planned',
    created_by TEXT REFERENCES users(id) ON DELETE SET NULL,
    created_at TEXT NOT NULL,
    completed_at TEXT
  )`,
  `CREATE INDEX IF NOT EXISTS idx_deploy_prov_runs_org ON deployment_provisioning_runs(organization_id, project_id, created_at DESC)`,
];

const MIGRATION_0014_TABLES: string[] = [
  `CREATE TABLE IF NOT EXISTS broker_installations (
    id TEXT PRIMARY KEY,
    installation_id TEXT NOT NULL UNIQUE,
    origin TEXT NOT NULL,
    callback_url TEXT NOT NULL,
    broker_base_url TEXT NOT NULL,
    domain TEXT NOT NULL,
    label TEXT,
    status TEXT NOT NULL CHECK (status IN ('unregistered', 'pending_verification', 'verified', 'revoked', 'migrated')) DEFAULT 'pending_verification',
    verification_method TEXT CHECK (verification_method IN ('http_well_known', 'dns_txt')),
    installation_secret_encrypted TEXT NOT NULL,
    installation_secret_iv TEXT NOT NULL,
    key_version TEXT NOT NULL DEFAULT 'v1',
    verification_token_encrypted TEXT,
    verification_token_iv TEXT,
    challenge_expires_at TEXT,
    verified_at TEXT,
    last_secret_rotated_at TEXT,
    updated_by TEXT REFERENCES users(id) ON DELETE SET NULL,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
  )`,
  `CREATE INDEX IF NOT EXISTS idx_broker_installations_status ON broker_installations(status, updated_at DESC)`,
  `CREATE TABLE IF NOT EXISTS broker_oauth_states (
    id TEXT PRIMARY KEY,
    organization_id TEXT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    installation_id TEXT NOT NULL,
    state_hash TEXT NOT NULL UNIQUE,
    nonce_encrypted TEXT NOT NULL,
    nonce_iv TEXT NOT NULL,
    code_verifier_encrypted TEXT NOT NULL,
    code_verifier_iv TEXT NOT NULL,
    key_version TEXT NOT NULL DEFAULT 'v1',
    browser_binding_hash TEXT NOT NULL,
    callback_url TEXT NOT NULL,
    purpose TEXT NOT NULL CHECK (purpose IN ('connect_account', 'reconnect', 'upgrade_scopes')),
    authorization_mode TEXT NOT NULL CHECK (authorization_mode IN ('connect_account', 'reconnect', 'upgrade_scopes')),
    target_account_id TEXT REFERENCES cloudflare_accounts(id) ON DELETE SET NULL,
    requested_scopes_json TEXT NOT NULL DEFAULT '[]',
    requested_capabilities_json TEXT NOT NULL DEFAULT '[]',
    confirm_high_risk INTEGER NOT NULL DEFAULT 0,
    select_accounts INTEGER NOT NULL DEFAULT 0,
    redirect_after TEXT,
    expires_at TEXT NOT NULL,
    consumed_at TEXT,
    created_at TEXT NOT NULL
  )`,
  `CREATE INDEX IF NOT EXISTS idx_broker_oauth_states_expires ON broker_oauth_states(expires_at, consumed_at)`,
  `CREATE INDEX IF NOT EXISTS idx_broker_oauth_states_org ON broker_oauth_states(organization_id, created_at DESC)`,
  `CREATE TABLE IF NOT EXISTS broker_oauth_pending (
    id TEXT PRIMARY KEY,
    organization_id TEXT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    installation_id TEXT NOT NULL,
    token_hash TEXT NOT NULL UNIQUE,
    purpose TEXT NOT NULL CHECK (purpose IN ('connect_account', 'reconnect', 'upgrade_scopes')),
    authorization_mode TEXT NOT NULL CHECK (authorization_mode IN ('connect_account', 'reconnect', 'upgrade_scopes')),
    target_account_id TEXT REFERENCES cloudflare_accounts(id) ON DELETE SET NULL,
    cloudflare_sub TEXT NOT NULL,
    email TEXT,
    name TEXT,
    two_factor_enabled INTEGER NOT NULL DEFAULT 0,
    requested_scopes_json TEXT NOT NULL DEFAULT '[]',
    requested_capabilities_json TEXT NOT NULL DEFAULT '[]',
    granted_scopes_json TEXT NOT NULL DEFAULT '[]',
    missing_scopes_json TEXT NOT NULL DEFAULT '[]',
    scope_grant_status TEXT NOT NULL CHECK (scope_grant_status IN ('full', 'partial', 'unknown_omitted')) DEFAULT 'partial',
    encrypted_access_token TEXT NOT NULL,
    access_token_iv TEXT NOT NULL,
    encrypted_refresh_token TEXT,
    refresh_token_iv TEXT,
    key_version TEXT NOT NULL DEFAULT 'v1',
    token_expires_at TEXT,
    accounts_json TEXT NOT NULL DEFAULT '[]',
    expires_at TEXT NOT NULL,
    consumed_at TEXT,
    created_at TEXT NOT NULL
  )`,
  `CREATE INDEX IF NOT EXISTS idx_broker_oauth_pending_org ON broker_oauth_pending(organization_id, expires_at)`,
];

const MIGRATION_0015_TABLES: string[] = [
  `CREATE INDEX IF NOT EXISTS idx_broker_installations_origin ON broker_installations(origin, status, updated_at DESC)`,
  `CREATE INDEX IF NOT EXISTS idx_broker_oauth_states_inst ON broker_oauth_states(installation_id, consumed_at, expires_at)`,
  `CREATE INDEX IF NOT EXISTS idx_broker_oauth_pending_inst ON broker_oauth_pending(installation_id, consumed_at, expires_at)`,
  `CREATE INDEX IF NOT EXISTS idx_cf_accounts_broker_inst ON cloudflare_accounts(organization_id, broker_installation_id)`,
];

const MIGRATION_0016_TABLES: string[] = [
  `CREATE TABLE IF NOT EXISTS _wm_source_blobs (
    key TEXT PRIMARY KEY,
    body TEXT NOT NULL,
    encoding TEXT NOT NULL DEFAULT 'utf8',
    content_type TEXT,
    size_bytes INTEGER NOT NULL DEFAULT 0,
    updated_at TEXT NOT NULL
  )`,
  `CREATE INDEX IF NOT EXISTS idx_wm_source_blobs_updated ON _wm_source_blobs(updated_at)`,
];

const MIGRATION_0017_TABLES: string[] = [
  `CREATE TABLE IF NOT EXISTS cloudflare_oauth_connections (
    id TEXT PRIMARY KEY,
    organization_id TEXT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    provider TEXT NOT NULL DEFAULT 'cloudflare',
    auth_method TEXT NOT NULL DEFAULT 'pkce_public',
    status TEXT NOT NULL CHECK (status IN ('connected', 'expired', 'revoked', 'disconnected', 'error')) DEFAULT 'connected',
    status_message TEXT,
    subject_id TEXT,
    subject_email TEXT,
    subject_name TEXT,
    requested_scopes_json TEXT NOT NULL DEFAULT '[]',
    granted_scopes_json TEXT NOT NULL DEFAULT '[]',
    requested_features_json TEXT NOT NULL DEFAULT '[]',
    authorized_account_ids_json TEXT NOT NULL DEFAULT '[]',
    authorized_accounts_json TEXT NOT NULL DEFAULT '[]',
    encrypted_access_token TEXT,
    access_token_iv TEXT,
    encrypted_refresh_token TEXT,
    refresh_token_iv TEXT,
    key_version TEXT NOT NULL DEFAULT 'v1',
    token_expires_at TEXT,
    redirect_uri TEXT,
    connected_at TEXT NOT NULL,
    last_synced_at TEXT,
    last_refreshed_at TEXT,
    revoked_at TEXT,
    disconnected_at TEXT,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
  )`,
  `CREATE INDEX IF NOT EXISTS idx_cf_oauth_conn_user_org ON cloudflare_oauth_connections(user_id, organization_id, status)`,
  `CREATE INDEX IF NOT EXISTS idx_cf_oauth_conn_org ON cloudflare_oauth_connections(organization_id, created_at DESC)`,
  `CREATE INDEX IF NOT EXISTS idx_cf_accounts_oauth_conn ON cloudflare_accounts(oauth_connection_id)`,
];

const MIGRATION_0018_TABLES: string[] = [
  `UPDATE cloudflare_access_configs SET id = COALESCE(id, organization_id), created_at = COALESCE(created_at, updated_at) WHERE id IS NULL OR created_at IS NULL`,
  `CREATE INDEX IF NOT EXISTS idx_canary_rollouts_status_eval ON worker_canary_rollouts(status, last_evaluated_at, evaluation_lock_until)`,
  `CREATE INDEX IF NOT EXISTS idx_proxy_mappings_status_health ON worker_proxy_mappings(status, last_health_check_at, health_check_lock_until)`,
];

const MIGRATION_0019_TABLES: string[] = [
  `CREATE TABLE IF NOT EXISTS domain_profiles (
    id TEXT PRIMARY KEY,
    organization_id TEXT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    cloudflare_account_id TEXT NOT NULL REFERENCES cloudflare_accounts(id) ON DELETE CASCADE,
    cf_zone_id TEXT NOT NULL,
    domain_name TEXT NOT NULL,
    zone_status TEXT NOT NULL DEFAULT 'pending',
    zone_type TEXT DEFAULT 'full',
    paused INTEGER NOT NULL DEFAULT 0,
    nameservers_json TEXT NOT NULL DEFAULT '[]',
    original_nameservers_json TEXT NOT NULL DEFAULT '[]',
    ssl_status TEXT DEFAULT 'unavailable',
    ssl_mode TEXT,
    ssl_available INTEGER NOT NULL DEFAULT 0,
    last_checked_at TEXT,
    last_diagnostics_json TEXT,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    UNIQUE(organization_id, cf_zone_id)
  )`,
  `CREATE INDEX IF NOT EXISTS idx_domain_profiles_org ON domain_profiles(organization_id, domain_name)`,
  `CREATE INDEX IF NOT EXISTS idx_domain_profiles_acct ON domain_profiles(cloudflare_account_id, cf_zone_id)`,
  `CREATE TABLE IF NOT EXISTS domain_mappings (
    id TEXT PRIMARY KEY,
    organization_id TEXT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    cloudflare_account_id TEXT NOT NULL REFERENCES cloudflare_accounts(id) ON DELETE CASCADE,
    cf_zone_id TEXT NOT NULL,
    zone_name TEXT NOT NULL,
    hostname TEXT NOT NULL,
    route_pattern TEXT NOT NULL DEFAULT '',
    destination_type TEXT NOT NULL CHECK (destination_type IN ('clareos_app', 'external_origin', 'dns_only')),
    project_id TEXT REFERENCES worker_projects(id) ON DELETE SET NULL,
    target_account_id TEXT REFERENCES cloudflare_accounts(id) ON DELETE SET NULL,
    target_script_name TEXT,
    proxy_mapping_id TEXT REFERENCES worker_proxy_mappings(id) ON DELETE SET NULL,
    cf_custom_domain_id TEXT,
    cf_route_id TEXT,
    dns_record_id TEXT,
    dns_record_type TEXT,
    dns_record_content TEXT,
    proxied INTEGER NOT NULL DEFAULT 0,
    expected_dns_json TEXT NOT NULL DEFAULT '[]',
    status TEXT NOT NULL CHECK (status IN ('active', 'pending', 'warning', 'error', 'disabled')) DEFAULT 'pending',
    last_verified_at TEXT,
    last_diagnostics_json TEXT,
    created_by TEXT REFERENCES users(id) ON DELETE SET NULL,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    UNIQUE(organization_id, hostname, route_pattern)
  )`,
  `CREATE INDEX IF NOT EXISTS idx_domain_mappings_org ON domain_mappings(organization_id, hostname)`,
  `CREATE INDEX IF NOT EXISTS idx_domain_mappings_zone ON domain_mappings(organization_id, cf_zone_id)`,
  `CREATE INDEX IF NOT EXISTS idx_domain_mappings_project ON domain_mappings(organization_id, project_id)`,
];

const MIGRATION_0020_TABLES: string[] = [
  `CREATE TABLE IF NOT EXISTS cloudflare_turnstile_configs (
    organization_id TEXT PRIMARY KEY REFERENCES organizations(id) ON DELETE CASCADE,
    enabled INTEGER NOT NULL DEFAULT 0,
    site_key TEXT NOT NULL DEFAULT '',
    encrypted_secret_key TEXT,
    secret_key_iv TEXT,
    key_version TEXT NOT NULL DEFAULT 'v1',
    allowed_hostnames_json TEXT NOT NULL DEFAULT '[]',
    enforce_on_login INTEGER NOT NULL DEFAULT 0,
    enforce_on_register INTEGER NOT NULL DEFAULT 0,
    last_verified_at TEXT,
    last_verify_status TEXT,
    last_verify_message TEXT,
    updated_by TEXT REFERENCES users(id) ON DELETE SET NULL,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
  )`,
  `CREATE INDEX IF NOT EXISTS idx_turnstile_configs_enabled ON cloudflare_turnstile_configs(enabled)`,
  `CREATE TABLE IF NOT EXISTS cloudflare_access_app_states (
    id TEXT PRIMARY KEY,
    organization_id TEXT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    cloudflare_account_id TEXT NOT NULL REFERENCES cloudflare_accounts(id) ON DELETE CASCADE,
    cf_app_id TEXT NOT NULL,
    app_name TEXT NOT NULL DEFAULT '',
    app_domain TEXT NOT NULL DEFAULT '',
    verification_status TEXT NOT NULL CHECK (
      verification_status IN ('protected', 'partially_configured', 'not_configured', 'configuration_error', 'unavailable')
    ) DEFAULT 'not_configured',
    policy_count INTEGER NOT NULL DEFAULT 0,
    issues_json TEXT NOT NULL DEFAULT '[]',
    last_verified_at TEXT,
    verified_by TEXT REFERENCES users(id) ON DELETE SET NULL,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    UNIQUE(organization_id, cloudflare_account_id, cf_app_id)
  )`,
  `CREATE INDEX IF NOT EXISTS idx_access_app_states_org ON cloudflare_access_app_states(organization_id, cloudflare_account_id)`,
];

const MIGRATION_0021_TABLES: string[] = [
  `CREATE TABLE IF NOT EXISTS ai_provider_credentials (
    id TEXT PRIMARY KEY,
    organization_id TEXT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    cloudflare_account_id TEXT NOT NULL REFERENCES cloudflare_accounts(id) ON DELETE CASCADE,
    gateway_id TEXT,
    provider TEXT NOT NULL,
    label TEXT NOT NULL,
    auth_method TEXT NOT NULL DEFAULT 'api_key',
    base_url TEXT,
    encrypted_secret TEXT NOT NULL,
    secret_iv TEXT NOT NULL,
    key_version TEXT NOT NULL DEFAULT 'v1',
    last_verified_at TEXT,
    last_verify_status TEXT NOT NULL CHECK (
      last_verify_status IN ('verified', 'failed', 'unverified', 'unsupported')
    ) DEFAULT 'unverified',
    last_verify_message TEXT,
    created_by TEXT REFERENCES users(id) ON DELETE SET NULL,
    updated_by TEXT REFERENCES users(id) ON DELETE SET NULL,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    UNIQUE(organization_id, cloudflare_account_id, provider, label)
  )`,
  `CREATE INDEX IF NOT EXISTS idx_ai_provider_creds_org_acct
    ON ai_provider_credentials(organization_id, cloudflare_account_id, provider)`,
  `CREATE TABLE IF NOT EXISTS ai_gateway_profiles (
    id TEXT PRIMARY KEY,
    organization_id TEXT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    cloudflare_account_id TEXT NOT NULL REFERENCES cloudflare_accounts(id) ON DELETE CASCADE,
    gateway_id TEXT NOT NULL,
    desired_config_json TEXT NOT NULL DEFAULT '{}',
    applied_config_json TEXT,
    sync_status TEXT NOT NULL CHECK (
      sync_status IN ('saved_only', 'applied', 'drift', 'error')
    ) DEFAULT 'saved_only',
    last_applied_at TEXT,
    last_verified_at TEXT,
    last_error TEXT,
    updated_by TEXT REFERENCES users(id) ON DELETE SET NULL,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    UNIQUE(organization_id, cloudflare_account_id, gateway_id)
  )`,
  `CREATE INDEX IF NOT EXISTS idx_ai_gateway_profiles_org_acct
    ON ai_gateway_profiles(organization_id, cloudflare_account_id, gateway_id)`,
  `CREATE TABLE IF NOT EXISTS ai_proposed_changes (
    id TEXT PRIMARY KEY,
    organization_id TEXT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    cloudflare_account_id TEXT REFERENCES cloudflare_accounts(id) ON DELETE SET NULL,
    actor_user_id TEXT REFERENCES users(id) ON DELETE SET NULL,
    domain TEXT NOT NULL CHECK (
      domain IN ('dns', 'proxy', 'security', 'worker', 'deployment', 'ai_gateway')
    ),
    title TEXT NOT NULL,
    summary TEXT NOT NULL,
    action_type TEXT NOT NULL,
    target_json TEXT NOT NULL DEFAULT '{}',
    proposal_json TEXT NOT NULL DEFAULT '{}',
    validation_status TEXT NOT NULL CHECK (
      validation_status IN ('valid', 'invalid')
    ),
    validation_errors_json TEXT NOT NULL DEFAULT '[]',
    status TEXT NOT NULL CHECK (
      status IN ('proposed', 'executed', 'rejected', 'failed')
    ) DEFAULT 'proposed',
    executed_result_json TEXT,
    created_at TEXT NOT NULL,
    confirmed_at TEXT,
    executed_at TEXT
  )`,
  `CREATE INDEX IF NOT EXISTS idx_ai_proposed_changes_org_time
    ON ai_proposed_changes(organization_id, created_at DESC)`,
];

const MIGRATION_0022_TABLES: string[] = [
  `CREATE UNIQUE INDEX IF NOT EXISTS idx_deploy_prov_runs_idem
    ON deployment_provisioning_runs(organization_id, idempotency_key)
    WHERE idempotency_key IS NOT NULL`,
  `CREATE TABLE IF NOT EXISTS project_build_runners (
    id TEXT PRIMARY KEY,
    organization_id TEXT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    project_id TEXT NOT NULL REFERENCES worker_projects(id) ON DELETE CASCADE,
    runner_type TEXT NOT NULL CHECK (runner_type IN ('external_webhook', 'github_actions')),
    webhook_url TEXT,
    github_repo TEXT,
    github_workflow_id TEXT,
    github_ref TEXT,
    encrypted_auth_token TEXT,
    auth_token_iv TEXT,
    key_version TEXT NOT NULL DEFAULT 'v1',
    created_by TEXT REFERENCES users(id) ON DELETE SET NULL,
    updated_at TEXT NOT NULL,
    created_at TEXT NOT NULL,
    UNIQUE(organization_id, project_id)
  )`,
  `CREATE INDEX IF NOT EXISTS idx_build_runners_org_proj
    ON project_build_runners(organization_id, project_id)`,
  `CREATE TABLE IF NOT EXISTS project_build_runs (
    id TEXT PRIMARY KEY,
    organization_id TEXT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    project_id TEXT NOT NULL REFERENCES worker_projects(id) ON DELETE CASCADE,
    environment_name TEXT NOT NULL DEFAULT 'production',
    runner_type TEXT NOT NULL CHECK (runner_type IN ('external_webhook', 'github_actions', 'none')),
    status TEXT NOT NULL CHECK (
      status IN ('planned', 'approved', 'queued', 'running', 'succeeded', 'failed', 'cancelled', 'runner_unavailable')
    ) DEFAULT 'planned',
    package_manager TEXT,
    build_command TEXT,
    output_directory TEXT,
    detected_scripts_json TEXT NOT NULL DEFAULT '{}',
    plan_json TEXT NOT NULL DEFAULT '{}',
    logs_json TEXT NOT NULL DEFAULT '[]',
    external_run_id TEXT,
    external_run_url TEXT,
    error_message TEXT,
    idempotency_key TEXT,
    approved_by TEXT REFERENCES users(id) ON DELETE SET NULL,
    approved_at TEXT,
    started_at TEXT,
    completed_at TEXT,
    timeout_at TEXT,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
  )`,
  `CREATE INDEX IF NOT EXISTS idx_build_runs_org_proj
    ON project_build_runs(organization_id, project_id, created_at DESC)`,
  `CREATE UNIQUE INDEX IF NOT EXISTS idx_build_runs_idem
    ON project_build_runs(organization_id, idempotency_key)
    WHERE idempotency_key IS NOT NULL`,
];

const MIGRATION_0023_TABLES: string[] = [
  `CREATE TABLE IF NOT EXISTS application_onboarding_states (
    id TEXT PRIMARY KEY,
    organization_id TEXT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    project_id TEXT REFERENCES worker_projects(id) ON DELETE CASCADE,
    app_name TEXT,
    status TEXT NOT NULL CHECK (status IN ('in_progress', 'completed', 'paused')) DEFAULT 'in_progress',
    current_step INTEGER NOT NULL DEFAULT 1,
    skipped_steps_json TEXT NOT NULL DEFAULT '[]',
    step_data_json TEXT NOT NULL DEFAULT '{}',
    last_error TEXT,
    created_by TEXT REFERENCES users(id) ON DELETE SET NULL,
    updated_by TEXT REFERENCES users(id) ON DELETE SET NULL,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    completed_at TEXT
  )`,
  `CREATE INDEX IF NOT EXISTS idx_app_onboarding_org
    ON application_onboarding_states(organization_id, updated_at DESC)`,
  `CREATE UNIQUE INDEX IF NOT EXISTS idx_app_onboarding_proj
    ON application_onboarding_states(organization_id, project_id)
    WHERE project_id IS NOT NULL`,
  `CREATE TABLE IF NOT EXISTS application_health_checks (
    id TEXT PRIMARY KEY,
    organization_id TEXT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    project_id TEXT NOT NULL REFERENCES worker_projects(id) ON DELETE CASCADE,
    target_url TEXT NOT NULL,
    source_type TEXT NOT NULL CHECK (source_type IN ('custom_domain', 'workers_dev', 'proxy', 'route', 'manual')),
    check_status TEXT NOT NULL CHECK (check_status IN ('succeeded', 'failed', 'unavailable')),
    http_status INTEGER,
    response_time_ms INTEGER,
    ssl_status TEXT,
    dns_status TEXT,
    route_status TEXT,
    error_message TEXT,
    diagnostics_json TEXT NOT NULL DEFAULT '{}',
    checked_by TEXT REFERENCES users(id) ON DELETE SET NULL,
    checked_at TEXT NOT NULL
  )`,
  `CREATE INDEX IF NOT EXISTS idx_app_health_checks_org_proj
    ON application_health_checks(organization_id, project_id, checked_at DESC)`,
];

const MIGRATION_0024_TABLES: string[] = [
  `CREATE TABLE IF NOT EXISTS application_monitoring_configs (
    id TEXT PRIMARY KEY,
    organization_id TEXT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    project_id TEXT NOT NULL REFERENCES worker_projects(id) ON DELETE CASCADE,
    enabled INTEGER NOT NULL DEFAULT 0,
    interval_seconds INTEGER NOT NULL DEFAULT 300 CHECK (interval_seconds >= 60 AND interval_seconds <= 86400),
    target_url TEXT,
    source_type TEXT NOT NULL DEFAULT 'custom_domain' CHECK (source_type IN ('custom_domain', 'workers_dev', 'proxy', 'route', 'manual')),
    expected_status_min INTEGER NOT NULL DEFAULT 200 CHECK (expected_status_min >= 100 AND expected_status_min <= 599),
    expected_status_max INTEGER NOT NULL DEFAULT 399 CHECK (expected_status_max >= 100 AND expected_status_max <= 599),
    expected_body_substring TEXT,
    latency_degraded_ms INTEGER NOT NULL DEFAULT 2500 CHECK (latency_degraded_ms >= 100 AND latency_degraded_ms <= 30000),
    failure_threshold INTEGER NOT NULL DEFAULT 2 CHECK (failure_threshold >= 1 AND failure_threshold <= 10),
    recovery_threshold INTEGER NOT NULL DEFAULT 1 CHECK (recovery_threshold >= 1 AND recovery_threshold <= 5),
    notify_on_failure INTEGER NOT NULL DEFAULT 1,
    notify_on_recovery INTEGER NOT NULL DEFAULT 1,
    notify_email TEXT,
    current_state TEXT NOT NULL DEFAULT 'not_yet_checked' CHECK (current_state IN ('not_configured', 'not_yet_checked', 'healthy', 'degraded', 'failed', 'unavailable')),
    consecutive_failures INTEGER NOT NULL DEFAULT 0,
    consecutive_successes INTEGER NOT NULL DEFAULT 0,
    last_check_at TEXT,
    last_success_at TEXT,
    last_failure_at TEXT,
    last_recovered_at TEXT,
    last_http_status INTEGER,
    last_latency_ms INTEGER,
    last_tls_status TEXT,
    last_tls_expires_at TEXT,
    last_dns_status TEXT,
    last_error TEXT,
    lock_id TEXT,
    lock_until TEXT,
    updated_by TEXT REFERENCES users(id) ON DELETE SET NULL,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    UNIQUE(organization_id, project_id)
  )`,
  `CREATE INDEX IF NOT EXISTS idx_app_monitoring_org_enabled
    ON application_monitoring_configs(organization_id, enabled, last_check_at)`,
  `CREATE INDEX IF NOT EXISTS idx_app_monitoring_due
    ON application_monitoring_configs(enabled, lock_until, last_check_at)`,
  `CREATE TABLE IF NOT EXISTS monitoring_incidents (
    id TEXT PRIMARY KEY,
    organization_id TEXT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    project_id TEXT REFERENCES worker_projects(id) ON DELETE CASCADE,
    fingerprint TEXT NOT NULL,
    title TEXT NOT NULL,
    summary TEXT NOT NULL,
    severity TEXT NOT NULL CHECK (severity IN ('critical', 'warning', 'info')) DEFAULT 'warning',
    status TEXT NOT NULL CHECK (status IN ('open', 'acknowledged', 'investigating', 'resolved')) DEFAULT 'open',
    trigger_source TEXT NOT NULL CHECK (trigger_source IN ('health_monitor', 'deployment', 'proxy', 'canary', 'manual')) DEFAULT 'health_monitor',
    target_url TEXT,
    related_deployment_id TEXT,
    related_account_id TEXT,
    failure_count INTEGER NOT NULL DEFAULT 1,
    consecutive_failures INTEGER NOT NULL DEFAULT 1,
    first_seen_at TEXT NOT NULL,
    last_seen_at TEXT NOT NULL,
    acknowledged_at TEXT,
    acknowledged_by TEXT REFERENCES users(id) ON DELETE SET NULL,
    resolved_at TEXT,
    resolved_by TEXT REFERENCES users(id) ON DELETE SET NULL,
    resolution_note TEXT,
    notification_status_json TEXT NOT NULL DEFAULT '{}',
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
  )`,
  `CREATE INDEX IF NOT EXISTS idx_monitoring_incidents_org_status
    ON monitoring_incidents(organization_id, status, last_seen_at DESC)`,
  `CREATE INDEX IF NOT EXISTS idx_monitoring_incidents_fp
    ON monitoring_incidents(organization_id, fingerprint, status)`,
  `CREATE INDEX IF NOT EXISTS idx_monitoring_incidents_proj
    ON monitoring_incidents(organization_id, project_id, last_seen_at DESC)`,
  `CREATE TABLE IF NOT EXISTS monitoring_incident_events (
    id TEXT PRIMARY KEY,
    organization_id TEXT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    incident_id TEXT NOT NULL REFERENCES monitoring_incidents(id) ON DELETE CASCADE,
    event_type TEXT NOT NULL CHECK (event_type IN ('opened', 'failure_recorded', 'degraded_recorded', 'recovered', 'status_changed', 'notification_sent', 'notification_failed', 'note_added', 'ai_explanation_generated')),
    message TEXT NOT NULL,
    metadata_json TEXT NOT NULL DEFAULT '{}',
    actor_user_id TEXT REFERENCES users(id) ON DELETE SET NULL,
    created_at TEXT NOT NULL
  )`,
  `CREATE INDEX IF NOT EXISTS idx_incident_events_inc
    ON monitoring_incident_events(incident_id, created_at DESC)`,
];

const MIGRATION_0025_TABLES: string[] = [
  `CREATE TABLE IF NOT EXISTS agency_profiles (
    id TEXT PRIMARY KEY,
    organization_id TEXT NOT NULL UNIQUE REFERENCES organizations(id) ON DELETE CASCADE,
    agency_name TEXT NOT NULL,
    slug TEXT NOT NULL UNIQUE,
    status TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'suspended')),
    contact_email TEXT,
    description TEXT NOT NULL DEFAULT '',
    created_by TEXT REFERENCES users(id) ON DELETE SET NULL,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
  )`,
  `CREATE INDEX IF NOT EXISTS idx_agency_profiles_org ON agency_profiles(organization_id)`,
  `CREATE INDEX IF NOT EXISTS idx_agency_profiles_slug ON agency_profiles(slug)`,
  `CREATE TABLE IF NOT EXISTS agency_client_relationships (
    id TEXT PRIMARY KEY,
    agency_organization_id TEXT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    client_organization_id TEXT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    status TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'suspended', 'revoked')),
    access_preset TEXT NOT NULL DEFAULT 'overview_only',
    granted_levels_json TEXT NOT NULL DEFAULT '["overview"]',
    granted_permissions_json TEXT NOT NULL DEFAULT '[]',
    created_by TEXT REFERENCES users(id) ON DELETE SET NULL,
    approved_by TEXT REFERENCES users(id) ON DELETE SET NULL,
    approved_at TEXT,
    suspended_by TEXT REFERENCES users(id) ON DELETE SET NULL,
    suspended_at TEXT,
    suspension_reason TEXT,
    revoked_by TEXT REFERENCES users(id) ON DELETE SET NULL,
    revoked_at TEXT,
    revocation_reason TEXT,
    notes TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    UNIQUE(agency_organization_id, client_organization_id),
    CHECK (agency_organization_id != client_organization_id)
  )`,
  `CREATE INDEX IF NOT EXISTS idx_agency_rels_agency ON agency_client_relationships(agency_organization_id, status)`,
  `CREATE INDEX IF NOT EXISTS idx_agency_rels_client ON agency_client_relationships(client_organization_id, status)`,
  `CREATE TABLE IF NOT EXISTS agency_client_invitations (
    id TEXT PRIMARY KEY,
    agency_organization_id TEXT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    target_client_organization_id TEXT REFERENCES organizations(id) ON DELETE CASCADE,
    target_client_identifier TEXT NOT NULL,
    target_client_email TEXT,
    initiated_by_side TEXT NOT NULL CHECK (initiated_by_side IN ('agency', 'client')),
    requested_levels_json TEXT NOT NULL DEFAULT '["overview"]',
    token_hash TEXT NOT NULL UNIQUE,
    status TEXT NOT NULL DEFAULT 'pending' CHECK (status IN ('pending', 'accepted', 'rejected', 'revoked', 'expired')),
    expires_at TEXT NOT NULL,
    accepted_at TEXT,
    accepted_by TEXT REFERENCES users(id) ON DELETE SET NULL,
    rejected_at TEXT,
    rejected_by TEXT REFERENCES users(id) ON DELETE SET NULL,
    revoked_at TEXT,
    revoked_by TEXT REFERENCES users(id) ON DELETE SET NULL,
    notification_status_json TEXT NOT NULL DEFAULT '{}',
    invited_by TEXT REFERENCES users(id) ON DELETE SET NULL,
    message TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
  )`,
  `CREATE INDEX IF NOT EXISTS idx_agency_inv_agency ON agency_client_invitations(agency_organization_id, status, created_at DESC)`,
  `CREATE INDEX IF NOT EXISTS idx_agency_inv_client ON agency_client_invitations(target_client_organization_id, status, created_at DESC)`,
  `CREATE INDEX IF NOT EXISTS idx_agency_inv_token ON agency_client_invitations(token_hash)`,
  `CREATE TABLE IF NOT EXISTS agency_client_assignments (
    id TEXT PRIMARY KEY,
    relationship_id TEXT NOT NULL REFERENCES agency_client_relationships(id) ON DELETE CASCADE,
    agency_organization_id TEXT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    client_organization_id TEXT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    agency_user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    max_levels_json TEXT NOT NULL DEFAULT '["overview","monitoring","deployments","domains","infrastructure","admin"]',
    assigned_by TEXT REFERENCES users(id) ON DELETE SET NULL,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    revoked_at TEXT,
    UNIQUE(relationship_id, agency_user_id)
  )`,
  `CREATE INDEX IF NOT EXISTS idx_agency_assign_user ON agency_client_assignments(agency_organization_id, agency_user_id, revoked_at)`,
  `CREATE INDEX IF NOT EXISTS idx_agency_assign_rel ON agency_client_assignments(relationship_id, revoked_at)`,
];

const MIGRATION_0026_TABLES: string[] = [
  `CREATE TABLE IF NOT EXISTS preview_environments (
    id TEXT PRIMARY KEY,
    organization_id TEXT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    project_id TEXT NOT NULL REFERENCES worker_projects(id) ON DELETE CASCADE,
    slug TEXT NOT NULL,
    name TEXT NOT NULL,
    environment_name TEXT NOT NULL,
    target_script_name TEXT NOT NULL,
    cloudflare_account_id TEXT NOT NULL REFERENCES cloudflare_accounts(id) ON DELETE CASCADE,
    source_revision_id TEXT REFERENCES project_revisions(id) ON DELETE SET NULL,
    effective_revision_id TEXT REFERENCES project_revisions(id) ON DELETE SET NULL,
    deployed_revision_id TEXT REFERENCES project_revisions(id) ON DELETE SET NULL,
    git_ref TEXT,
    git_commit_sha TEXT,
    last_build_run_id TEXT REFERENCES project_build_runs(id) ON DELETE SET NULL,
    last_provisioning_run_id TEXT REFERENCES deployment_provisioning_runs(id) ON DELETE SET NULL,
    last_deployment_batch_id TEXT REFERENCES deployment_batches(id) ON DELETE SET NULL,
    last_deployment_id TEXT REFERENCES deployments(id) ON DELETE SET NULL,
    status TEXT NOT NULL DEFAULT 'pending' CHECK (
      status IN (
        'pending',
        'provisioning',
        'building',
        'deploying',
        'ready',
        'failed',
        'expired',
        'deleting',
        'deleted',
        'unavailable'
      )
    ),
    lifecycle_step TEXT NOT NULL DEFAULT 'created',
    status_message TEXT,
    requires_confirmation INTEGER NOT NULL DEFAULT 1,
    confirmed_by TEXT REFERENCES users(id) ON DELETE SET NULL,
    confirmed_at TEXT,
    confirmation_digest TEXT,
    config_overrides_json TEXT NOT NULL DEFAULT '{}',
    shared_resource_approvals_json TEXT NOT NULL DEFAULT '{}',
    authorized_secret_reuse_json TEXT NOT NULL DEFAULT '[]',
    routing_mode TEXT NOT NULL DEFAULT 'workers_dev' CHECK (routing_mode IN ('workers_dev', 'custom_domain', 'worker_route')),
    preview_url TEXT,
    preview_url_source TEXT CHECK (
      preview_url_source IN ('workers_dev', 'custom_domain', 'worker_route', 'unavailable') OR preview_url_source IS NULL
    ),
    preview_hostname TEXT,
    preview_route_pattern TEXT,
    cf_zone_id TEXT,
    cf_route_id TEXT,
    cf_custom_domain_id TEXT,
    dns_record_id TEXT,
    routing_status TEXT NOT NULL DEFAULT 'not_configured' CHECK (
      routing_status IN ('not_configured', 'active', 'pending', 'failed', 'unavailable')
    ),
    routing_error TEXT,
    health_status TEXT NOT NULL DEFAULT 'not_run' CHECK (
      health_status IN ('not_run', 'succeeded', 'failed', 'unavailable')
    ),
    last_health_check_id TEXT,
    last_health_checked_at TEXT,
    cleanup_status TEXT NOT NULL DEFAULT 'not_needed' CHECK (
      cleanup_status IN ('not_needed', 'pending', 'in_progress', 'completed', 'cleanup_failed')
    ),
    cleanup_attempts INTEGER NOT NULL DEFAULT 0,
    last_cleanup_error TEXT,
    cleanup_lock_id TEXT,
    cleanup_lock_until TEXT,
    ttl_hours INTEGER NOT NULL DEFAULT 72 CHECK (ttl_hours >= 1 AND ttl_hours <= 720),
    last_activity_at TEXT NOT NULL,
    expires_at TEXT NOT NULL,
    expired_at TEXT,
    deleted_at TEXT,
    idempotency_key TEXT,
    created_by TEXT REFERENCES users(id) ON DELETE SET NULL,
    updated_by TEXT REFERENCES users(id) ON DELETE SET NULL,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    CHECK (LOWER(environment_name) != 'production' AND LOWER(environment_name) != 'all')
  )`,
  `CREATE INDEX IF NOT EXISTS idx_preview_envs_org_proj ON preview_environments(organization_id, project_id, created_at DESC)`,
  `CREATE INDEX IF NOT EXISTS idx_preview_envs_status_exp ON preview_environments(status, expires_at)`,
  `CREATE INDEX IF NOT EXISTS idx_preview_envs_cleanup ON preview_environments(status, cleanup_status, cleanup_lock_until)`,
  `CREATE UNIQUE INDEX IF NOT EXISTS idx_preview_envs_active_slug
    ON preview_environments(organization_id, project_id, slug)
    WHERE deleted_at IS NULL AND status != 'deleted'`,
  `CREATE UNIQUE INDEX IF NOT EXISTS idx_preview_envs_active_script
    ON preview_environments(organization_id, cloudflare_account_id, target_script_name)
    WHERE deleted_at IS NULL AND status != 'deleted'`,
  `CREATE UNIQUE INDEX IF NOT EXISTS idx_preview_envs_active_hostname
    ON preview_environments(organization_id, preview_hostname)
    WHERE preview_hostname IS NOT NULL AND deleted_at IS NULL AND status != 'deleted'`,
  `CREATE UNIQUE INDEX IF NOT EXISTS idx_preview_envs_idem
    ON preview_environments(organization_id, project_id, idempotency_key)
    WHERE idempotency_key IS NOT NULL`,
  `CREATE TABLE IF NOT EXISTS preview_environment_resources (
    id TEXT PRIMARY KEY,
    organization_id TEXT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    preview_environment_id TEXT NOT NULL REFERENCES preview_environments(id) ON DELETE CASCADE,
    project_id TEXT NOT NULL REFERENCES worker_projects(id) ON DELETE CASCADE,
    cloudflare_account_id TEXT NOT NULL REFERENCES cloudflare_accounts(id) ON DELETE CASCADE,
    binding_name TEXT NOT NULL,
    binding_type TEXT NOT NULL CHECK (
      binding_type IN (
        'd1',
        'kv_namespace',
        'r2_bucket',
        'queue',
        'durable_object_namespace',
        'service',
        'worker_script',
        'worker_route',
        'custom_domain',
        'dns_record'
      )
    ),
    resource_id TEXT NOT NULL,
    resource_name TEXT NOT NULL,
    cf_zone_id TEXT,
    ownership_mode TEXT NOT NULL CHECK (ownership_mode IN ('preview_owned', 'shared_approved')),
    provisioned_by_preview_id TEXT REFERENCES preview_environments(id) ON DELETE SET NULL,
    cleanup_status TEXT NOT NULL DEFAULT 'active' CHECK (
      cleanup_status IN ('active', 'cleaned', 'preserved_shared', 'cleanup_failed')
    ),
    cleanup_error TEXT,
    cleaned_at TEXT,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    UNIQUE(preview_environment_id, binding_type, binding_name)
  )`,
  `CREATE INDEX IF NOT EXISTS idx_preview_res_lookup
    ON preview_environment_resources(organization_id, cloudflare_account_id, binding_type, resource_id)`,
  `CREATE INDEX IF NOT EXISTS idx_preview_res_env
    ON preview_environment_resources(preview_environment_id, ownership_mode, cleanup_status)`,
  `CREATE TABLE IF NOT EXISTS preview_environment_events (
    id TEXT PRIMARY KEY,
    organization_id TEXT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    preview_environment_id TEXT NOT NULL REFERENCES preview_environments(id) ON DELETE CASCADE,
    project_id TEXT NOT NULL REFERENCES worker_projects(id) ON DELETE CASCADE,
    event_type TEXT NOT NULL,
    status TEXT NOT NULL CHECK (status IN ('info', 'success', 'warning', 'error')) DEFAULT 'info',
    message TEXT NOT NULL,
    metadata_json TEXT NOT NULL DEFAULT '{}',
    actor_user_id TEXT REFERENCES users(id) ON DELETE SET NULL,
    created_at TEXT NOT NULL
  )`,
  `CREATE INDEX IF NOT EXISTS idx_preview_events_env ON preview_environment_events(preview_environment_id, created_at DESC)`,
  `CREATE INDEX IF NOT EXISTS idx_app_health_checks_preview ON application_health_checks(preview_environment_id, checked_at DESC)`,
];

const MIGRATION_0027_TABLES: string[] = [
  `CREATE TABLE IF NOT EXISTS application_templates (
    id TEXT PRIMARY KEY,
    organization_id TEXT REFERENCES organizations(id) ON DELETE CASCADE,
    source_type TEXT NOT NULL CHECK (source_type IN ('builtin', 'organization')),
    slug TEXT NOT NULL,
    name TEXT NOT NULL,
    description TEXT NOT NULL DEFAULT '',
    category TEXT NOT NULL DEFAULT 'api',
    application_type TEXT NOT NULL DEFAULT 'worker-api',
    status TEXT NOT NULL DEFAULT 'published' CHECK (status IN ('draft', 'published', 'archived')),
    source_project_id TEXT REFERENCES worker_projects(id) ON DELETE SET NULL,
    latest_version_number INTEGER NOT NULL DEFAULT 1,
    latest_version_id TEXT,
    preview_compatible INTEGER NOT NULL DEFAULT 1,
    created_by TEXT REFERENCES users(id) ON DELETE SET NULL,
    updated_by TEXT REFERENCES users(id) ON DELETE SET NULL,
    archived_at TEXT,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
  )`,
  `CREATE UNIQUE INDEX IF NOT EXISTS idx_app_templates_builtin_slug
    ON application_templates(slug)
    WHERE source_type = 'builtin'`,
  `CREATE UNIQUE INDEX IF NOT EXISTS idx_app_templates_org_slug
    ON application_templates(organization_id, slug)
    WHERE organization_id IS NOT NULL`,
  `CREATE INDEX IF NOT EXISTS idx_app_templates_org_status
    ON application_templates(organization_id, status, updated_at DESC)`,
  `CREATE TABLE IF NOT EXISTS application_template_versions (
    id TEXT PRIMARY KEY,
    template_id TEXT NOT NULL REFERENCES application_templates(id) ON DELETE CASCADE,
    organization_id TEXT REFERENCES organizations(id) ON DELETE CASCADE,
    version_number INTEGER NOT NULL,
    changelog TEXT NOT NULL DEFAULT '',
    compatibility_requirements_json TEXT NOT NULL DEFAULT '{}',
    blueprint_json TEXT NOT NULL,
    validation_json TEXT NOT NULL DEFAULT '{}',
    checksum_sha256 TEXT NOT NULL,
    is_published INTEGER NOT NULL DEFAULT 1,
    published_by TEXT REFERENCES users(id) ON DELETE SET NULL,
    published_at TEXT NOT NULL,
    created_at TEXT NOT NULL,
    UNIQUE(template_id, version_number)
  )`,
  `CREATE INDEX IF NOT EXISTS idx_app_template_versions_tmpl
    ON application_template_versions(template_id, version_number DESC)`,
  `CREATE TABLE IF NOT EXISTS application_template_update_proposals (
    id TEXT PRIMARY KEY,
    organization_id TEXT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    project_id TEXT NOT NULL REFERENCES worker_projects(id) ON DELETE CASCADE,
    template_id TEXT NOT NULL REFERENCES application_templates(id) ON DELETE CASCADE,
    from_version_id TEXT REFERENCES application_template_versions(id) ON DELETE SET NULL,
    to_version_id TEXT NOT NULL REFERENCES application_template_versions(id) ON DELETE CASCADE,
    status TEXT NOT NULL DEFAULT 'pending' CHECK (status IN ('pending', 'applied', 'rejected', 'conflict')),
    diff_json TEXT NOT NULL DEFAULT '{}',
    conflicts_json TEXT NOT NULL DEFAULT '[]',
    resolution_choices_json TEXT NOT NULL DEFAULT '{}',
    confirmation_digest TEXT NOT NULL,
    applied_by TEXT REFERENCES users(id) ON DELETE SET NULL,
    applied_at TEXT,
    created_by TEXT REFERENCES users(id) ON DELETE SET NULL,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
  )`,
  `CREATE INDEX IF NOT EXISTS idx_app_tmpl_updates_proj
    ON application_template_update_proposals(organization_id, project_id, created_at DESC)`,
  `CREATE INDEX IF NOT EXISTS idx_worker_projects_template
    ON worker_projects(organization_id, template_id)`,
];

const MIGRATION_0028_TABLES: string[] = [
  `CREATE TABLE IF NOT EXISTS catalog_discovery_cursors (
    id TEXT PRIMARY KEY,
    source_key TEXT NOT NULL UNIQUE,
    source_type TEXT NOT NULL CHECK (source_type IN ('cloudflare_org', 'github_search', 'explicit_repo')),
    owner TEXT,
    query TEXT,
    cursor_token TEXT,
    last_page INTEGER NOT NULL DEFAULT 0,
    etag TEXT,
    status TEXT NOT NULL DEFAULT 'idle' CHECK (status IN ('idle', 'syncing', 'rate_limited', 'error')),
    last_error TEXT,
    rate_limit_remaining INTEGER,
    rate_limit_reset_at TEXT,
    items_discovered INTEGER NOT NULL DEFAULT 0,
    last_synced_at TEXT,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
  )`,
  `CREATE INDEX IF NOT EXISTS idx_catalog_cursors_status ON catalog_discovery_cursors(status, updated_at DESC)`,
  `CREATE TABLE IF NOT EXISTS catalog_discovery_runs (
    id TEXT PRIMARY KEY,
    source_key TEXT NOT NULL,
    status TEXT NOT NULL CHECK (status IN ('running', 'completed', 'partial', 'rate_limited', 'failed')),
    discovered_count INTEGER NOT NULL DEFAULT 0,
    updated_count INTEGER NOT NULL DEFAULT 0,
    monorepo_subdirs_count INTEGER NOT NULL DEFAULT 0,
    rate_limit_remaining INTEGER,
    rate_limit_reset_at TEXT,
    error_message TEXT,
    started_at TEXT NOT NULL,
    completed_at TEXT,
    created_at TEXT NOT NULL
  )`,
  `CREATE INDEX IF NOT EXISTS idx_catalog_discovery_runs_source ON catalog_discovery_runs(source_key, started_at DESC)`,
  `CREATE TABLE IF NOT EXISTS catalog_repositories (
    id TEXT PRIMARY KEY,
    source_key TEXT NOT NULL,
    provider TEXT NOT NULL DEFAULT 'github',
    repo_full_name TEXT NOT NULL,
    repo_owner TEXT NOT NULL,
    repo_name TEXT NOT NULL,
    subdir_path TEXT NOT NULL DEFAULT '',
    is_monorepo_entry INTEGER NOT NULL DEFAULT 0,
    is_official_cloudflare INTEGER NOT NULL DEFAULT 0,
    html_url TEXT NOT NULL,
    default_branch TEXT NOT NULL DEFAULT 'main',
    latest_commit_sha TEXT,
    description TEXT NOT NULL DEFAULT '',
    topics_json TEXT NOT NULL DEFAULT '[]',
    primary_language TEXT,
    stars_count INTEGER NOT NULL DEFAULT 0,
    forks_count INTEGER NOT NULL DEFAULT 0,
    archived INTEGER NOT NULL DEFAULT 0,
    disabled INTEGER NOT NULL DEFAULT 0,
    license_spdx TEXT,
    license_name TEXT,
    repo_pushed_at TEXT,
    repo_updated_at TEXT,
    discovered_at TEXT NOT NULL,
    last_synced_at TEXT NOT NULL,
    latest_evaluation_id TEXT,
    last_evaluated_commit_sha TEXT,
    last_evaluated_at TEXT,
    evaluation_status TEXT NOT NULL DEFAULT 'not_evaluated' CHECK (evaluation_status IN ('not_evaluated', 'pending', 'running', 'completed', 'incomplete', 'failed')),
    suggested_classification TEXT,
    evaluation_retry_count INTEGER NOT NULL DEFAULT 0,
    next_evaluation_retry_at TEXT,
    last_evaluation_error TEXT,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    UNIQUE(provider, repo_full_name, subdir_path)
  )`,
  `CREATE INDEX IF NOT EXISTS idx_catalog_repos_official_stars ON catalog_repositories(is_official_cloudflare DESC, stars_count DESC)`,
  `CREATE INDEX IF NOT EXISTS idx_catalog_repos_eval_status ON catalog_repositories(evaluation_status, suggested_classification)`,
  `CREATE INDEX IF NOT EXISTS idx_catalog_repos_full_name ON catalog_repositories(repo_full_name)`,
  `CREATE INDEX IF NOT EXISTS idx_catalog_repos_synced ON catalog_repositories(last_synced_at DESC)`,
];

const MIGRATION_0029_TABLES: string[] = [
  `CREATE TABLE IF NOT EXISTS catalog_evaluation_runs (
    id TEXT PRIMARY KEY,
    catalog_repository_id TEXT NOT NULL REFERENCES catalog_repositories(id) ON DELETE CASCADE,
    repository_commit_sha TEXT NOT NULL,
    evaluator_version TEXT NOT NULL,
    evaluation_status TEXT NOT NULL CHECK (evaluation_status IN ('pending', 'running', 'completed', 'incomplete', 'failed')),
    suggested_classification TEXT NOT NULL,
    deployment_target TEXT NOT NULL,
    complexity TEXT NOT NULL CHECK (complexity IN ('low', 'medium', 'high', 'unknown')),
    checks_json TEXT NOT NULL DEFAULT '{}',
    supported_services_json TEXT NOT NULL DEFAULT '[]',
    required_bindings_json TEXT NOT NULL DEFAULT '[]',
    environment_variables_json TEXT NOT NULL DEFAULT '[]',
    secret_declarations_json TEXT NOT NULL DEFAULT '[]',
    external_services_json TEXT NOT NULL DEFAULT '[]',
    build_manifest_json TEXT NOT NULL DEFAULT '{}',
    dependency_risks_json TEXT NOT NULL DEFAULT '[]',
    security_findings_json TEXT NOT NULL DEFAULT '[]',
    license_findings_json TEXT NOT NULL DEFAULT '{}',
    blocking_reasons_json TEXT NOT NULL DEFAULT '[]',
    warning_reasons_json TEXT NOT NULL DEFAULT '[]',
    evaluated_at TEXT,
    created_at TEXT NOT NULL
  )`,
  `CREATE INDEX IF NOT EXISTS idx_catalog_eval_repo_time ON catalog_evaluation_runs(catalog_repository_id, evaluated_at DESC, created_at DESC)`,
  `CREATE INDEX IF NOT EXISTS idx_catalog_eval_repo_sha ON catalog_evaluation_runs(catalog_repository_id, repository_commit_sha)`,
  `CREATE INDEX IF NOT EXISTS idx_catalog_eval_classification ON catalog_evaluation_runs(suggested_classification, evaluation_status)`,
  `CREATE UNIQUE INDEX IF NOT EXISTS idx_catalog_eval_running_lock ON catalog_evaluation_runs(catalog_repository_id, repository_commit_sha) WHERE evaluation_status = 'running'`,
  `CREATE INDEX IF NOT EXISTS idx_catalog_repos_latest_eval ON catalog_repositories(latest_evaluation_id)`,
  `CREATE INDEX IF NOT EXISTS idx_catalog_repos_eval_queue ON catalog_repositories(evaluation_status, next_evaluation_retry_at)`,
];

const MIGRATION_0030_TABLES: string[] = [
  `CREATE UNIQUE INDEX IF NOT EXISTS idx_catalog_eval_repo_running_lock
    ON catalog_evaluation_runs(catalog_repository_id)
    WHERE evaluation_status = 'running'`,
  `CREATE TRIGGER IF NOT EXISTS trg_catalog_eval_immutable_update
    BEFORE UPDATE ON catalog_evaluation_runs
    WHEN OLD.evaluation_status != 'running'
    BEGIN
      SELECT RAISE(ABORT, 'Catalog evaluation runs are immutable once finalized');
    END`,
  `CREATE TRIGGER IF NOT EXISTS trg_catalog_eval_immutable_identity
    BEFORE UPDATE ON catalog_evaluation_runs
    WHEN NEW.id != OLD.id
      OR NEW.catalog_repository_id != OLD.catalog_repository_id
      OR NEW.repository_commit_sha != OLD.repository_commit_sha
      OR NEW.created_at != OLD.created_at
    BEGIN
      SELECT RAISE(ABORT, 'Catalog evaluation run identity fields cannot be modified');
    END`,
  `CREATE TRIGGER IF NOT EXISTS trg_catalog_eval_valid_transition
    BEFORE UPDATE ON catalog_evaluation_runs
    WHEN OLD.evaluation_status = 'running'
      AND NEW.evaluation_status NOT IN ('completed', 'incomplete', 'failed')
    BEGIN
      SELECT RAISE(ABORT, 'Running catalog evaluation can only transition to completed, incomplete, or failed');
    END`,
  `CREATE TRIGGER IF NOT EXISTS trg_catalog_repo_valid_latest_eval_insert
    BEFORE INSERT ON catalog_repositories
    WHEN NEW.latest_evaluation_id IS NOT NULL
      AND NOT EXISTS (
        SELECT 1 FROM catalog_evaluation_runs e
        WHERE e.id = NEW.latest_evaluation_id AND e.catalog_repository_id = NEW.id
      )
    BEGIN
      SELECT RAISE(ABORT, 'latest_evaluation_id must reference an evaluation run belonging to this repository');
    END`,
  `CREATE TRIGGER IF NOT EXISTS trg_catalog_repo_valid_latest_eval_update
    BEFORE UPDATE OF latest_evaluation_id ON catalog_repositories
    WHEN NEW.latest_evaluation_id IS NOT NULL
      AND NOT EXISTS (
        SELECT 1 FROM catalog_evaluation_runs e
        WHERE e.id = NEW.latest_evaluation_id AND e.catalog_repository_id = NEW.id
      )
    BEGIN
      SELECT RAISE(ABORT, 'latest_evaluation_id must reference an evaluation run belonging to this repository');
    END`,
];

const MIGRATION_0031_TABLES: string[] = [
  `CREATE TRIGGER IF NOT EXISTS trg_catalog_eval_immutable_delete
    BEFORE DELETE ON catalog_evaluation_runs
    WHEN OLD.evaluation_status != 'running'
      AND EXISTS (
        SELECT 1 FROM catalog_repositories r
        WHERE r.id = OLD.catalog_repository_id
      )
    BEGIN
      SELECT RAISE(ABORT, 'Catalog evaluation runs cannot be deleted directly while the repository exists');
    END`,
  `CREATE TRIGGER IF NOT EXISTS trg_catalog_eval_clear_stale_pointer
    AFTER DELETE ON catalog_evaluation_runs
    WHEN EXISTS (
      SELECT 1 FROM catalog_repositories r
      WHERE r.latest_evaluation_id = OLD.id
    )
    BEGIN
      UPDATE catalog_repositories
      SET latest_evaluation_id = (
        SELECT e.id
        FROM catalog_evaluation_runs e
        WHERE e.catalog_repository_id = OLD.catalog_repository_id
        ORDER BY COALESCE(e.evaluated_at, e.created_at) DESC, e.created_at DESC
        LIMIT 1
      )
      WHERE latest_evaluation_id = OLD.id;
    END`,
];

const MIGRATION_0032_TABLES: string[] = [
  `CREATE TABLE IF NOT EXISTS platform_catalog_curators (
    user_id TEXT PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
    status TEXT NOT NULL CHECK (status IN ('active', 'revoked')),
    provisioned_by TEXT NOT NULL,
    provision_source TEXT NOT NULL CHECK (provision_source IN ('cli_bootstrap', 'env_allowlist')),
    notes TEXT NOT NULL DEFAULT '',
    granted_at TEXT NOT NULL,
    revoked_at TEXT,
    revoked_by TEXT,
    revoke_reason TEXT,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
  )`,
  `CREATE INDEX IF NOT EXISTS idx_platform_curators_status
    ON platform_catalog_curators(status, updated_at DESC)`,
  `CREATE TABLE IF NOT EXISTS catalog_curator_verifications (
    id TEXT PRIMARY KEY,
    catalog_repository_id TEXT NOT NULL REFERENCES catalog_repositories(id) ON DELETE CASCADE,
    repository_commit_sha TEXT NOT NULL,
    evaluation_run_id TEXT NOT NULL REFERENCES catalog_evaluation_runs(id) ON DELETE CASCADE,
    curator_user_id TEXT NOT NULL,
    curator_identity_snapshot TEXT NOT NULL,
    decision TEXT NOT NULL CHECK (decision IN ('approved', 'rejected', 'changes_requested', 'revoked')),
    policy_version TEXT NOT NULL,
    checklist_json TEXT NOT NULL,
    public_summary TEXT NOT NULL DEFAULT '',
    private_notes TEXT NOT NULL DEFAULT '',
    supersedes_verification_id TEXT REFERENCES catalog_curator_verifications(id),
    revocation_reason TEXT,
    verified_at TEXT NOT NULL,
    created_at TEXT NOT NULL
  )`,
  `CREATE INDEX IF NOT EXISTS idx_catalog_verif_repo_time
    ON catalog_curator_verifications(catalog_repository_id, verified_at DESC, created_at DESC)`,
  `CREATE INDEX IF NOT EXISTS idx_catalog_verif_eval
    ON catalog_curator_verifications(evaluation_run_id)`,
  `CREATE INDEX IF NOT EXISTS idx_catalog_verif_supersedes
    ON catalog_curator_verifications(supersedes_verification_id)`,
  `CREATE TABLE IF NOT EXISTS catalog_curator_review_claims (
    catalog_repository_id TEXT PRIMARY KEY REFERENCES catalog_repositories(id) ON DELETE CASCADE,
    repository_commit_sha TEXT NOT NULL,
    evaluation_run_id TEXT NOT NULL REFERENCES catalog_evaluation_runs(id) ON DELETE CASCADE,
    curator_user_id TEXT NOT NULL,
    started_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
  )`,
  `CREATE TRIGGER IF NOT EXISTS trg_catalog_verif_validate_insert
    BEFORE INSERT ON catalog_curator_verifications
    BEGIN
      SELECT CASE
        WHEN NOT EXISTS (
          SELECT 1 FROM catalog_evaluation_runs e
          WHERE e.id = NEW.evaluation_run_id
            AND e.catalog_repository_id = NEW.catalog_repository_id
            AND e.repository_commit_sha = NEW.repository_commit_sha
        )
        THEN RAISE(ABORT, 'Curator verification must reference an evaluation run matching the exact repository and commit SHA')
      END;
      SELECT CASE
        WHEN NEW.decision = 'approved' AND NOT EXISTS (
          SELECT 1 FROM catalog_evaluation_runs e
          WHERE e.id = NEW.evaluation_run_id
            AND e.evaluation_status = 'completed'
        )
        THEN RAISE(ABORT, 'Curator approval requires a completed automated evaluation run')
      END;
      SELECT CASE
        WHEN NEW.decision = 'revoked' AND (
          NEW.supersedes_verification_id IS NULL
          OR NOT EXISTS (
            SELECT 1 FROM catalog_curator_verifications v
            WHERE v.id = NEW.supersedes_verification_id
              AND v.catalog_repository_id = NEW.catalog_repository_id
              AND v.decision = 'approved'
          )
        )
        THEN RAISE(ABORT, 'Revocation must reference an existing approved verification on the same repository')
      END;
      SELECT CASE
        WHEN NEW.decision = 'revoked' AND EXISTS (
          SELECT 1 FROM catalog_curator_verifications v
          WHERE v.supersedes_verification_id = NEW.supersedes_verification_id
            AND v.decision = 'revoked'
        )
        THEN RAISE(ABORT, 'Referenced verification has already been revoked')
      END;
    END`,
  `CREATE TRIGGER IF NOT EXISTS trg_catalog_verif_immutable_update
    BEFORE UPDATE ON catalog_curator_verifications
    BEGIN
      SELECT RAISE(ABORT, 'Catalog curator verification records are immutable and append-only');
    END`,
  `CREATE TRIGGER IF NOT EXISTS trg_catalog_verif_immutable_delete
    BEFORE DELETE ON catalog_curator_verifications
    WHEN EXISTS (
      SELECT 1 FROM catalog_repositories r
      WHERE r.id = OLD.catalog_repository_id
    )
    BEGIN
      SELECT RAISE(ABORT, 'Catalog curator verification records cannot be deleted directly while the repository exists');
    END`,
];

const MIGRATION_0033_TABLES: string[] = [
  `DROP TRIGGER IF EXISTS trg_catalog_verif_validate_insert`,
  `CREATE TRIGGER IF NOT EXISTS trg_catalog_verif_validate_insert
    BEFORE INSERT ON catalog_curator_verifications
    BEGIN
      SELECT CASE
        WHEN NOT EXISTS (
          SELECT 1 FROM catalog_evaluation_runs e
          WHERE e.id = NEW.evaluation_run_id
            AND e.catalog_repository_id = NEW.catalog_repository_id
            AND e.repository_commit_sha = NEW.repository_commit_sha
        )
        THEN RAISE(ABORT, 'Curator verification must reference an evaluation run matching the exact repository and commit SHA')
      END;
      SELECT CASE
        WHEN NEW.decision = 'approved' AND NOT EXISTS (
          SELECT 1 FROM catalog_evaluation_runs e
          WHERE e.id = NEW.evaluation_run_id
            AND e.evaluation_status = 'completed'
        )
        THEN RAISE(ABORT, 'Curator approval requires a completed automated evaluation run')
      END;
      SELECT CASE
        WHEN NEW.decision = 'approved' AND NOT EXISTS (
          SELECT 1 FROM catalog_repositories r
          WHERE r.id = NEW.catalog_repository_id
            AND r.latest_commit_sha IS NOT NULL
            AND r.latest_commit_sha = NEW.repository_commit_sha
        )
        THEN RAISE(ABORT, 'Curator approval must reference the repository latest observed commit SHA')
      END;
      SELECT CASE
        WHEN NEW.decision = 'approved' AND NOT EXISTS (
          SELECT 1 FROM catalog_repositories r
          WHERE r.id = NEW.catalog_repository_id
            AND r.archived = 0
            AND r.disabled = 0
        )
        THEN RAISE(ABORT, 'Curator approval cannot be recorded for an archived or disabled repository')
      END;
      SELECT CASE
        WHEN NEW.decision = 'approved' AND EXISTS (
          SELECT 1 FROM catalog_evaluation_runs e
          WHERE e.id = NEW.evaluation_run_id
            AND e.suggested_classification IN ('deprecated', 'not_deployable')
        )
        THEN RAISE(ABORT, 'Curator approval cannot reference an ineligible repository classification')
      END;
      SELECT CASE
        WHEN NEW.decision = 'approved' AND EXISTS (
          SELECT 1
          FROM catalog_evaluation_runs e
          JOIN catalog_evaluation_runs e2
            ON e2.catalog_repository_id = e.catalog_repository_id
          WHERE e.id = NEW.evaluation_run_id
            AND e2.evaluation_status = 'completed'
            AND e2.id != e.id
            AND (
              COALESCE(e2.evaluated_at, e2.created_at) > COALESCE(e.evaluated_at, e.created_at)
              OR (
                COALESCE(e2.evaluated_at, e2.created_at) = COALESCE(e.evaluated_at, e.created_at)
                AND (
                  e2.created_at > e.created_at
                  OR (e2.created_at = e.created_at AND e2.rowid > e.rowid)
                )
              )
            )
        )
        THEN RAISE(ABORT, 'Curator approval cannot reference an evaluation superseded by a newer completed evaluation')
      END;
      SELECT CASE
        WHEN NEW.decision = 'revoked' AND (
          NEW.supersedes_verification_id IS NULL
          OR NOT EXISTS (
            SELECT 1 FROM catalog_curator_verifications v
            WHERE v.id = NEW.supersedes_verification_id
              AND v.catalog_repository_id = NEW.catalog_repository_id
              AND v.repository_commit_sha = NEW.repository_commit_sha
              AND v.evaluation_run_id = NEW.evaluation_run_id
              AND v.decision = 'approved'
          )
        )
        THEN RAISE(ABORT, 'Revocation must reference an existing approved verification on the same repository, commit SHA, and evaluation run')
      END;
      SELECT CASE
        WHEN NEW.decision = 'revoked' AND EXISTS (
          SELECT 1 FROM catalog_curator_verifications v
          WHERE v.supersedes_verification_id = NEW.supersedes_verification_id
            AND v.decision = 'revoked'
        )
        THEN RAISE(ABORT, 'Referenced verification has already been revoked')
      END;
    END`,
];

const MIGRATION_0034_REBUILD_APP_TEMPLATES: string[] = [
  `CREATE TABLE _mig0034_expected_counts (
    metric TEXT PRIMARY KEY,
    expected_count INTEGER NOT NULL
  )`,
  `INSERT INTO _mig0034_expected_counts (metric, expected_count)
   SELECT 'templates', COUNT(*) FROM application_templates`,
  `INSERT INTO _mig0034_expected_counts (metric, expected_count)
   SELECT 'versions', COUNT(*) FROM application_template_versions`,
  `INSERT INTO _mig0034_expected_counts (metric, expected_count)
   SELECT 'proposals', COUNT(*) FROM application_template_update_proposals`,
  `INSERT INTO _mig0034_expected_counts (metric, expected_count)
   SELECT 'project_refs', COUNT(*) FROM worker_projects WHERE template_id IS NOT NULL OR template_version_id IS NOT NULL`,
  `CREATE TABLE _mig0034_template_versions_backup AS
    SELECT
      id, template_id, organization_id, version_number, changelog,
      compatibility_requirements_json, blueprint_json, validation_json,
      checksum_sha256, is_published, published_by, published_at, created_at
    FROM application_template_versions`,
  `CREATE TABLE _mig0034_template_proposals_backup AS
    SELECT
      id, organization_id, project_id, template_id, from_version_id, to_version_id,
      status, diff_json, conflicts_json, resolution_choices_json,
      confirmation_digest, applied_by, applied_at, created_by, created_at, updated_at
    FROM application_template_update_proposals`,
  `CREATE TABLE _mig0034_project_template_refs_backup AS
    SELECT id AS project_id, template_id, template_version_id
    FROM worker_projects
    WHERE template_id IS NOT NULL OR template_version_id IS NOT NULL`,
  `CREATE TABLE application_templates_new (
    id TEXT PRIMARY KEY,
    organization_id TEXT REFERENCES organizations(id) ON DELETE CASCADE,
    source_type TEXT NOT NULL CHECK (source_type IN ('builtin', 'organization', 'platform_catalog')),
    slug TEXT NOT NULL,
    name TEXT NOT NULL,
    description TEXT NOT NULL DEFAULT '',
    category TEXT NOT NULL DEFAULT 'api',
    application_type TEXT NOT NULL DEFAULT 'worker-api',
    status TEXT NOT NULL DEFAULT 'published' CHECK (status IN ('draft', 'published', 'archived')),
    source_project_id TEXT REFERENCES worker_projects(id) ON DELETE SET NULL,
    catalog_repository_id TEXT REFERENCES catalog_repositories(id) ON DELETE SET NULL,
    catalog_repo_full_name TEXT,
    catalog_subdir_path TEXT,
    latest_source_commit_sha TEXT,
    latest_evaluation_run_id TEXT,
    latest_verification_id TEXT,
    promotion_candidate_id TEXT,
    build_classification TEXT,
    latest_version_number INTEGER NOT NULL DEFAULT 1,
    latest_version_id TEXT,
    preview_compatible INTEGER NOT NULL DEFAULT 1,
    created_by TEXT REFERENCES users(id) ON DELETE SET NULL,
    updated_by TEXT REFERENCES users(id) ON DELETE SET NULL,
    archived_at TEXT,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    CHECK (
      (source_type = 'organization' AND organization_id IS NOT NULL)
      OR (source_type IN ('builtin', 'platform_catalog') AND organization_id IS NULL)
    )
  )`,
  `INSERT INTO application_templates_new (
    id, organization_id, source_type, slug, name, description,
    category, application_type, status, source_project_id,
    latest_version_number, latest_version_id, preview_compatible,
    created_by, updated_by, archived_at, created_at, updated_at
  )
  SELECT
    id, organization_id, source_type, slug, name, description,
    category, application_type, status, source_project_id,
    latest_version_number, latest_version_id, preview_compatible,
    created_by, updated_by, archived_at, created_at, updated_at
  FROM application_templates`,
  `CREATE TABLE _mig0034_verify_integrity (
    check_name TEXT PRIMARY KEY,
    expected_count INTEGER NOT NULL,
    actual_count INTEGER NOT NULL,
    CHECK (actual_count = expected_count)
  )`,
  `INSERT INTO _mig0034_verify_integrity (check_name, expected_count, actual_count)
   SELECT 'pre_drop_templates', (SELECT expected_count FROM _mig0034_expected_counts WHERE metric = 'templates'), (SELECT COUNT(*) FROM application_templates_new)`,
  `DROP TABLE application_templates`,
  `ALTER TABLE application_templates_new RENAME TO application_templates`,
  `INSERT INTO application_template_versions (
    id, template_id, organization_id, version_number, changelog,
    compatibility_requirements_json, blueprint_json, validation_json,
    checksum_sha256, is_published, published_by, published_at, created_at
  )
  SELECT
    b.id, b.template_id, b.organization_id, b.version_number, b.changelog,
    b.compatibility_requirements_json, b.blueprint_json, b.validation_json,
    b.checksum_sha256, b.is_published, b.published_by, b.published_at, b.created_at
  FROM _mig0034_template_versions_backup b
  WHERE NOT EXISTS (
    SELECT 1 FROM application_template_versions existing WHERE existing.id = b.id
  )`,
  `INSERT INTO application_template_update_proposals (
    id, organization_id, project_id, template_id, from_version_id, to_version_id,
    status, diff_json, conflicts_json, resolution_choices_json,
    confirmation_digest, applied_by, applied_at, created_by, created_at, updated_at
  )
  SELECT
    b.id, b.organization_id, b.project_id, b.template_id, b.from_version_id, b.to_version_id,
    b.status, b.diff_json, b.conflicts_json, b.resolution_choices_json,
    b.confirmation_digest, b.applied_by, b.applied_at, b.created_by, b.created_at, b.updated_at
  FROM _mig0034_template_proposals_backup b
  WHERE NOT EXISTS (
    SELECT 1 FROM application_template_update_proposals existing WHERE existing.id = b.id
  )`,
  `UPDATE worker_projects
  SET
    template_id = COALESCE(
      worker_projects.template_id,
      (SELECT b.template_id FROM _mig0034_project_template_refs_backup b WHERE b.project_id = worker_projects.id)
    ),
    template_version_id = COALESCE(
      worker_projects.template_version_id,
      (SELECT b.template_version_id FROM _mig0034_project_template_refs_backup b WHERE b.project_id = worker_projects.id)
    )
  WHERE EXISTS (
    SELECT 1 FROM _mig0034_project_template_refs_backup b WHERE b.project_id = worker_projects.id
  )`,
  `INSERT INTO _mig0034_verify_integrity (check_name, expected_count, actual_count)
   SELECT 'templates_count', (SELECT expected_count FROM _mig0034_expected_counts WHERE metric = 'templates'), (SELECT COUNT(*) FROM application_templates)`,
  `INSERT INTO _mig0034_verify_integrity (check_name, expected_count, actual_count)
   SELECT 'versions_count', (SELECT expected_count FROM _mig0034_expected_counts WHERE metric = 'versions'), (SELECT COUNT(*) FROM application_template_versions)`,
  `INSERT INTO _mig0034_verify_integrity (check_name, expected_count, actual_count)
   SELECT 'proposals_count', (SELECT expected_count FROM _mig0034_expected_counts WHERE metric = 'proposals'), (SELECT COUNT(*) FROM application_template_update_proposals)`,
  `INSERT INTO _mig0034_verify_integrity (check_name, expected_count, actual_count)
   SELECT 'project_refs_count', (SELECT expected_count FROM _mig0034_expected_counts WHERE metric = 'project_refs'), (SELECT COUNT(*) FROM worker_projects WHERE template_id IS NOT NULL OR template_version_id IS NOT NULL)`,
  `INSERT INTO _mig0034_verify_integrity (check_name, expected_count, actual_count)
   SELECT 'orphan_versions', 0, (SELECT COUNT(*) FROM application_template_versions v WHERE NOT EXISTS (SELECT 1 FROM application_templates t WHERE t.id = v.template_id))`,
  `INSERT INTO _mig0034_verify_integrity (check_name, expected_count, actual_count)
   SELECT 'orphan_proposals', 0, (
     SELECT COUNT(*) FROM application_template_update_proposals p
     WHERE NOT EXISTS (SELECT 1 FROM application_templates t WHERE t.id = p.template_id)
        OR NOT EXISTS (SELECT 1 FROM application_template_versions tv WHERE tv.id = p.to_version_id)
        OR (p.from_version_id IS NOT NULL AND NOT EXISTS (SELECT 1 FROM application_template_versions fv WHERE fv.id = p.from_version_id))
   )`,
  `INSERT INTO _mig0034_verify_integrity (check_name, expected_count, actual_count)
   SELECT 'orphan_project_refs', 0, (
     SELECT COUNT(*) FROM worker_projects wp
     WHERE (wp.template_id IS NOT NULL AND NOT EXISTS (SELECT 1 FROM application_templates t WHERE t.id = wp.template_id))
        OR (wp.template_version_id IS NOT NULL AND NOT EXISTS (SELECT 1 FROM application_template_versions v WHERE v.id = wp.template_version_id))
   )`,
  `DROP TABLE _mig0034_verify_integrity`,
  `DROP TABLE _mig0034_expected_counts`,
  `DROP TABLE _mig0034_project_template_refs_backup`,
  `DROP TABLE _mig0034_template_proposals_backup`,
  `DROP TABLE _mig0034_template_versions_backup`,
];

const MIGRATION_0034_TABLES: string[] = [
  `CREATE UNIQUE INDEX IF NOT EXISTS idx_app_templates_builtin_slug
    ON application_templates(slug)
    WHERE source_type = 'builtin'`,
  `CREATE UNIQUE INDEX IF NOT EXISTS idx_app_templates_platform_catalog_slug
    ON application_templates(slug)
    WHERE source_type = 'platform_catalog'`,
  `CREATE UNIQUE INDEX IF NOT EXISTS idx_app_templates_platform_catalog_repo
    ON application_templates(catalog_repository_id)
    WHERE source_type = 'platform_catalog' AND catalog_repository_id IS NOT NULL`,
  `CREATE UNIQUE INDEX IF NOT EXISTS idx_app_templates_org_slug
    ON application_templates(organization_id, slug)
    WHERE organization_id IS NOT NULL`,
  `CREATE INDEX IF NOT EXISTS idx_app_templates_org_status
    ON application_templates(organization_id, status, updated_at DESC)`,
  `CREATE INDEX IF NOT EXISTS idx_app_templates_source_status
    ON application_templates(source_type, status, updated_at DESC)`,
  `CREATE TRIGGER IF NOT EXISTS trg_app_templates_immutable_source_type
    BEFORE UPDATE ON application_templates
    WHEN NEW.source_type != OLD.source_type
      OR (NEW.organization_id IS NOT OLD.organization_id)
    BEGIN
      SELECT RAISE(ABORT, 'Template source_type and organization ownership cannot be mutated');
    END`,
  `CREATE TRIGGER IF NOT EXISTS trg_app_templates_protect_platform_delete
    BEFORE DELETE ON application_templates
    WHEN OLD.source_type IN ('builtin', 'platform_catalog')
    BEGIN
      SELECT RAISE(ABORT, 'Built-in and platform-curated catalog templates cannot be deleted; archive them instead');
    END`,
  `CREATE INDEX IF NOT EXISTS idx_app_template_versions_catalog_repo
    ON application_template_versions(catalog_repository_id, source_commit_sha)
    WHERE catalog_repository_id IS NOT NULL`,
  `CREATE TRIGGER IF NOT EXISTS trg_app_template_versions_immutable_update
    BEFORE UPDATE ON application_template_versions
    BEGIN
      SELECT RAISE(ABORT, 'Published application template versions are immutable and cannot be modified');
    END`,
  `CREATE TRIGGER IF NOT EXISTS trg_app_template_versions_immutable_delete
    BEFORE DELETE ON application_template_versions
    WHEN EXISTS (
      SELECT 1 FROM application_templates t
      WHERE t.id = OLD.template_id
    )
    BEGIN
      SELECT RAISE(ABORT, 'Application template versions cannot be deleted while the parent template exists');
    END`,
  `CREATE TABLE IF NOT EXISTS catalog_template_promotion_candidates (
    id TEXT PRIMARY KEY,
    catalog_repository_id TEXT NOT NULL REFERENCES catalog_repositories(id) ON DELETE CASCADE,
    repo_full_name TEXT NOT NULL,
    subdir_path TEXT NOT NULL DEFAULT '',
    source_commit_sha TEXT NOT NULL,
    evaluation_run_id TEXT NOT NULL REFERENCES catalog_evaluation_runs(id) ON DELETE CASCADE,
    verification_id TEXT NOT NULL REFERENCES catalog_curator_verifications(id) ON DELETE CASCADE,
    promotion_mode TEXT NOT NULL CHECK (promotion_mode IN ('create_new', 'new_version')),
    target_template_id TEXT REFERENCES application_templates(id) ON DELETE SET NULL,
    parent_version_id TEXT REFERENCES application_template_versions(id) ON DELETE SET NULL,
    lifecycle_status TEXT NOT NULL CHECK (
      lifecycle_status IN (
        'candidate_created',
        'validation_pending',
        'validation_failed',
        'ready_for_review',
        'changes_requested',
        'rejected',
        'withdrawn',
        'stale',
        'published'
      )
    ),
    template_name TEXT NOT NULL,
    template_slug TEXT NOT NULL,
    template_description TEXT NOT NULL DEFAULT '',
    category TEXT NOT NULL DEFAULT 'api',
    application_type TEXT NOT NULL DEFAULT 'worker-api',
    changelog TEXT NOT NULL DEFAULT '',
    blueprint_json TEXT NOT NULL,
    validation_result_json TEXT NOT NULL DEFAULT '{}',
    build_classification TEXT NOT NULL CHECK (
      build_classification IN (
        'clareos_module_ready',
        'external_build_required',
        'manual_migration_required',
        'unsupported_runtime'
      )
    ),
    compatibility_report_json TEXT NOT NULL DEFAULT '{}',
    source_evidence_json TEXT NOT NULL DEFAULT '{}',
    version_diff_json TEXT,
    policy_version TEXT NOT NULL,
    validator_version TEXT NOT NULL,
    created_by TEXT NOT NULL,
    created_by_snapshot_json TEXT NOT NULL DEFAULT '{}',
    reviewed_by TEXT,
    reviewed_by_snapshot_json TEXT,
    review_notes TEXT NOT NULL DEFAULT '',
    public_review_summary TEXT NOT NULL DEFAULT '',
    decision_reason TEXT,
    stale_reason TEXT,
    published_template_id TEXT REFERENCES application_templates(id) ON DELETE SET NULL,
    published_template_version_id TEXT REFERENCES application_template_versions(id) ON DELETE SET NULL,
    published_version_number INTEGER,
    published_at TEXT,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
  )`,
  `CREATE INDEX IF NOT EXISTS idx_catalog_promo_repo_time
    ON catalog_template_promotion_candidates(catalog_repository_id, created_at DESC)`,
  `CREATE INDEX IF NOT EXISTS idx_catalog_promo_status
    ON catalog_template_promotion_candidates(lifecycle_status, updated_at DESC)`,
  `CREATE UNIQUE INDEX IF NOT EXISTS idx_catalog_promo_active_unique
    ON catalog_template_promotion_candidates(catalog_repository_id, source_commit_sha)
    WHERE lifecycle_status IN ('candidate_created', 'validation_pending', 'validation_failed', 'ready_for_review', 'changes_requested')`,
  `CREATE UNIQUE INDEX IF NOT EXISTS idx_catalog_promo_published_unique
    ON catalog_template_promotion_candidates(catalog_repository_id, source_commit_sha, verification_id)
    WHERE lifecycle_status = 'published'`,
  `CREATE TRIGGER IF NOT EXISTS trg_catalog_promo_validate_insert
    BEFORE INSERT ON catalog_template_promotion_candidates
    BEGIN
      SELECT CASE
        WHEN NEW.lifecycle_status = 'published'
        THEN RAISE(ABORT, 'Promotion candidates cannot be inserted directly in published state')
      END;
      SELECT CASE
        WHEN NEW.lifecycle_status NOT IN ('candidate_created', 'validation_pending', 'validation_failed', 'ready_for_review')
        THEN RAISE(ABORT, 'Promotion candidates must start in an initial pre-review lifecycle status')
      END;
      SELECT CASE
        WHEN NEW.promotion_mode = 'create_new' AND (
          NEW.target_template_id IS NOT NULL
          OR EXISTS (
            SELECT 1 FROM application_templates t
            WHERE t.source_type = 'platform_catalog'
              AND t.catalog_repository_id = NEW.catalog_repository_id
          )
        )
        THEN RAISE(ABORT, 'create_new promotion candidate cannot be created when a platform catalog template already exists for this repository')
      END;
      SELECT CASE
        WHEN NEW.promotion_mode = 'new_version' AND (
          NEW.target_template_id IS NULL
          OR NOT EXISTS (
            SELECT 1 FROM application_templates t
            WHERE t.id = NEW.target_template_id
              AND t.source_type = 'platform_catalog'
              AND t.catalog_repository_id = NEW.catalog_repository_id
          )
        )
        THEN RAISE(ABORT, 'new_version promotion candidate must target the existing platform catalog template for this repository')
      END;
      SELECT CASE
        WHEN NOT EXISTS (
          SELECT 1 FROM catalog_repositories r
          WHERE r.id = NEW.catalog_repository_id
            AND r.repo_full_name = NEW.repo_full_name
            AND r.subdir_path = NEW.subdir_path
            AND r.latest_commit_sha IS NOT NULL
            AND r.latest_commit_sha = NEW.source_commit_sha
            AND r.archived = 0
            AND r.disabled = 0
        )
        THEN RAISE(ABORT, 'Promotion candidate must target an active, non-archived repository at its exact latest commit SHA')
      END;
      SELECT CASE
        WHEN NOT EXISTS (
          SELECT 1 FROM catalog_evaluation_runs e
          WHERE e.id = NEW.evaluation_run_id
            AND e.catalog_repository_id = NEW.catalog_repository_id
            AND e.repository_commit_sha = NEW.source_commit_sha
            AND e.evaluation_status = 'completed'
            AND e.suggested_classification NOT IN ('deprecated', 'not_deployable')
        )
        THEN RAISE(ABORT, 'Promotion candidate must reference a completed, eligible evaluation run on the exact commit SHA')
      END;
      SELECT CASE
        WHEN EXISTS (
          SELECT 1
          FROM catalog_evaluation_runs e
          JOIN catalog_evaluation_runs e2
            ON e2.catalog_repository_id = e.catalog_repository_id
          WHERE e.id = NEW.evaluation_run_id
            AND e2.evaluation_status = 'completed'
            AND e2.id != e.id
            AND (
              COALESCE(e2.evaluated_at, e2.created_at) > COALESCE(e.evaluated_at, e.created_at)
              OR (
                COALESCE(e2.evaluated_at, e2.created_at) = COALESCE(e.evaluated_at, e.created_at)
                AND (e2.created_at > e.created_at OR (e2.created_at = e.created_at AND e2.rowid > e.rowid))
              )
            )
        )
        THEN RAISE(ABORT, 'Promotion candidate cannot reference a superseded evaluation run')
      END;
      SELECT CASE
        WHEN NOT EXISTS (
          SELECT 1 FROM catalog_curator_verifications v
          WHERE v.id = NEW.verification_id
            AND v.catalog_repository_id = NEW.catalog_repository_id
            AND v.repository_commit_sha = NEW.source_commit_sha
            AND v.evaluation_run_id = NEW.evaluation_run_id
            AND v.decision = 'approved'
        )
        THEN RAISE(ABORT, 'Promotion candidate requires an approved Phase C curator verification matching repository, commit SHA, and evaluation run')
      END;
      SELECT CASE
        WHEN EXISTS (
          SELECT 1 FROM catalog_curator_verifications v2
          WHERE v2.supersedes_verification_id = NEW.verification_id
            AND v2.decision = 'revoked'
        )
        OR EXISTS (
          SELECT 1
          FROM catalog_curator_verifications v
          JOIN catalog_curator_verifications v2
            ON v2.catalog_repository_id = v.catalog_repository_id
          WHERE v.id = NEW.verification_id
            AND v2.id != v.id
            AND (
              v2.supersedes_verification_id = v.id
              OR v2.verified_at > v.verified_at
              OR (v2.verified_at = v.verified_at AND v2.rowid > v.rowid)
            )
        )
        THEN RAISE(ABORT, 'Promotion candidate cannot reference a revoked or superseded curator approval')
      END;
    END`,
  `CREATE TRIGGER IF NOT EXISTS trg_catalog_promo_validate_update
    BEFORE UPDATE ON catalog_template_promotion_candidates
    BEGIN
      SELECT CASE
        WHEN NEW.id != OLD.id
          OR NEW.catalog_repository_id != OLD.catalog_repository_id
          OR NEW.repo_full_name != OLD.repo_full_name
          OR NEW.subdir_path != OLD.subdir_path
          OR NEW.source_commit_sha != OLD.source_commit_sha
          OR NEW.evaluation_run_id != OLD.evaluation_run_id
          OR NEW.verification_id != OLD.verification_id
          OR NEW.promotion_mode != OLD.promotion_mode
          OR (NEW.target_template_id IS NOT OLD.target_template_id)
          OR (NEW.parent_version_id IS NOT OLD.parent_version_id)
          OR NEW.policy_version != OLD.policy_version
          OR NEW.created_by != OLD.created_by
          OR NEW.created_by_snapshot_json != OLD.created_by_snapshot_json
          OR NEW.created_at != OLD.created_at
        THEN RAISE(ABORT, 'Promotion candidate immutable source provenance fields cannot be modified')
      END;
      SELECT CASE
        WHEN OLD.lifecycle_status IN ('published', 'rejected', 'withdrawn', 'stale')
        THEN RAISE(ABORT, 'Terminal promotion candidates (published, rejected, withdrawn, stale) are immutable')
      END;
      SELECT CASE
        WHEN NEW.lifecycle_status = 'published' AND OLD.lifecycle_status != 'ready_for_review'
        THEN RAISE(ABORT, 'Promotion candidate can only be published from ready_for_review status')
      END;
      SELECT CASE
        WHEN (OLD.lifecycle_status = 'candidate_created' AND NEW.lifecycle_status NOT IN ('candidate_created', 'validation_pending', 'validation_failed', 'ready_for_review', 'changes_requested', 'rejected', 'withdrawn', 'stale'))
          OR (OLD.lifecycle_status = 'validation_pending' AND NEW.lifecycle_status NOT IN ('validation_pending', 'validation_failed', 'ready_for_review', 'changes_requested', 'rejected', 'withdrawn', 'stale'))
          OR (OLD.lifecycle_status = 'validation_failed' AND NEW.lifecycle_status NOT IN ('validation_pending', 'validation_failed', 'ready_for_review', 'changes_requested', 'rejected', 'withdrawn', 'stale'))
          OR (OLD.lifecycle_status = 'ready_for_review' AND NEW.lifecycle_status NOT IN ('validation_pending', 'validation_failed', 'ready_for_review', 'changes_requested', 'rejected', 'withdrawn', 'stale', 'published'))
          OR (OLD.lifecycle_status = 'changes_requested' AND NEW.lifecycle_status NOT IN ('validation_pending', 'validation_failed', 'ready_for_review', 'changes_requested', 'rejected', 'withdrawn', 'stale'))
        THEN RAISE(ABORT, 'Invalid promotion candidate lifecycle transition')
      END;
      SELECT CASE
        WHEN NEW.lifecycle_status = 'published' AND (
          NEW.published_template_id IS NULL
          OR TRIM(NEW.published_template_id) = ''
          OR NEW.published_template_version_id IS NULL
          OR TRIM(NEW.published_template_version_id) = ''
          OR NEW.published_version_number IS NULL
          OR NEW.published_version_number < 1
          OR NEW.reviewed_by IS NULL
          OR TRIM(NEW.reviewed_by) = ''
          OR NEW.published_at IS NULL
          OR TRIM(NEW.published_at) = ''
          OR (NEW.promotion_mode = 'new_version' AND (NEW.target_template_id IS NULL OR NEW.published_template_id IS NOT NEW.target_template_id))
        )
        THEN RAISE(ABORT, 'Publishing a promotion candidate requires valid published template ID, version ID, version number, published_at, and reviewer identity')
      END;
      SELECT CASE
        WHEN NEW.lifecycle_status = 'published' AND NOT EXISTS (
          SELECT 1 FROM catalog_repositories r
          WHERE r.id = NEW.catalog_repository_id
            AND r.repo_full_name = NEW.repo_full_name
            AND r.subdir_path = NEW.subdir_path
            AND r.latest_commit_sha IS NOT NULL
            AND r.latest_commit_sha = NEW.source_commit_sha
            AND r.archived = 0
            AND r.disabled = 0
        )
        THEN RAISE(ABORT, 'Cannot publish promotion candidate when repository commit changed or repository is archived/disabled')
      END;
      SELECT CASE
        WHEN NEW.lifecycle_status = 'published' AND NOT EXISTS (
          SELECT 1 FROM catalog_evaluation_runs e
          WHERE e.id = NEW.evaluation_run_id
            AND e.catalog_repository_id = NEW.catalog_repository_id
            AND e.repository_commit_sha = NEW.source_commit_sha
            AND e.evaluation_status = 'completed'
            AND e.suggested_classification NOT IN ('deprecated', 'not_deployable')
        )
        THEN RAISE(ABORT, 'Cannot publish promotion candidate without a completed eligible evaluation run matching exact commit SHA')
      END;
      SELECT CASE
        WHEN NEW.lifecycle_status = 'published' AND (
          NOT EXISTS (
            SELECT 1 FROM catalog_curator_verifications v
            WHERE v.id = NEW.verification_id
              AND v.catalog_repository_id = NEW.catalog_repository_id
              AND v.repository_commit_sha = NEW.source_commit_sha
              AND v.evaluation_run_id = NEW.evaluation_run_id
              AND v.decision = 'approved'
          )
          OR EXISTS (
            SELECT 1 FROM catalog_curator_verifications rev
            WHERE rev.supersedes_verification_id = NEW.verification_id
              AND rev.decision = 'revoked'
          )
          OR EXISTS (
            SELECT 1
            FROM catalog_curator_verifications v
            JOIN catalog_curator_verifications v2
              ON v2.catalog_repository_id = v.catalog_repository_id
            WHERE v.id = NEW.verification_id
              AND v2.id != v.id
              AND (
                v2.supersedes_verification_id = v.id
                OR v2.verified_at > v.verified_at
                OR (v2.verified_at = v.verified_at AND v2.rowid > v.rowid)
              )
          )
        )
        THEN RAISE(ABORT, 'Cannot publish promotion candidate because curator approval was revoked or superseded')
      END;
      SELECT CASE
        WHEN NEW.lifecycle_status = 'published' AND EXISTS (
          SELECT 1
          FROM catalog_evaluation_runs e
          JOIN catalog_evaluation_runs e2
            ON e2.catalog_repository_id = e.catalog_repository_id
          WHERE e.id = NEW.evaluation_run_id
            AND e2.evaluation_status = 'completed'
            AND e2.id != e.id
            AND (
              COALESCE(e2.evaluated_at, e2.created_at) > COALESCE(e.evaluated_at, e.created_at)
              OR (
                COALESCE(e2.evaluated_at, e2.created_at) = COALESCE(e.evaluated_at, e.created_at)
                AND (e2.created_at > e.created_at OR (e2.created_at = e.created_at AND e2.rowid > e.rowid))
              )
            )
        )
        THEN RAISE(ABORT, 'Cannot publish promotion candidate because evaluation was superseded by a newer completed evaluation')
      END;
      SELECT CASE
        WHEN NEW.lifecycle_status = 'published' AND (
          NOT EXISTS (
            SELECT 1 FROM application_templates t
            WHERE t.id = NEW.published_template_id
              AND t.source_type = 'platform_catalog'
              AND t.organization_id IS NULL
              AND t.status = 'published'
              AND t.catalog_repository_id = NEW.catalog_repository_id
              AND (t.catalog_repo_full_name IS NEW.repo_full_name)
              AND (COALESCE(t.catalog_subdir_path, '') = NEW.subdir_path)
              AND (t.latest_version_id IS NEW.published_template_version_id)
              AND t.latest_version_number = NEW.published_version_number
              AND (t.promotion_candidate_id IS NEW.id)
              AND (t.latest_source_commit_sha IS NEW.source_commit_sha)
              AND (t.latest_evaluation_run_id IS NEW.evaluation_run_id)
              AND (t.latest_verification_id IS NEW.verification_id)
          )
          OR NOT EXISTS (
            SELECT 1 FROM application_template_versions vrow
            WHERE vrow.id = NEW.published_template_version_id
              AND vrow.template_id = NEW.published_template_id
              AND vrow.organization_id IS NULL
              AND vrow.version_number = NEW.published_version_number
              AND vrow.is_published = 1
              AND vrow.catalog_repository_id = NEW.catalog_repository_id
              AND (vrow.source_commit_sha IS NEW.source_commit_sha)
              AND (vrow.evaluation_run_id IS NEW.evaluation_run_id)
              AND (vrow.verification_id IS NEW.verification_id)
              AND (vrow.promotion_candidate_id IS NEW.id)
          )
        )
        THEN RAISE(ABORT, 'Cannot publish promotion candidate without matching backed platform template and version records')
      END;
    END`,
  `CREATE TRIGGER IF NOT EXISTS trg_catalog_promo_immutable_delete
    BEFORE DELETE ON catalog_template_promotion_candidates
    WHEN OLD.lifecycle_status = 'published'
      AND EXISTS (
        SELECT 1 FROM catalog_repositories r
        WHERE r.id = OLD.catalog_repository_id
      )
    BEGIN
      SELECT RAISE(ABORT, 'Published promotion provenance records cannot be deleted while the repository exists');
    END`,
  `CREATE TABLE IF NOT EXISTS catalog_template_promotion_events (
    id TEXT PRIMARY KEY,
    candidate_id TEXT NOT NULL REFERENCES catalog_template_promotion_candidates(id) ON DELETE CASCADE,
    catalog_repository_id TEXT NOT NULL REFERENCES catalog_repositories(id) ON DELETE CASCADE,
    event_type TEXT NOT NULL,
    from_status TEXT,
    to_status TEXT NOT NULL,
    actor_user_id TEXT,
    actor_snapshot_json TEXT NOT NULL DEFAULT '{}',
    summary TEXT NOT NULL,
    details_json TEXT NOT NULL DEFAULT '{}',
    created_at TEXT NOT NULL
  )`,
  `CREATE INDEX IF NOT EXISTS idx_catalog_promo_events_cand
    ON catalog_template_promotion_events(candidate_id, created_at ASC)`,
  `CREATE INDEX IF NOT EXISTS idx_catalog_promo_events_repo
    ON catalog_template_promotion_events(catalog_repository_id, created_at DESC)`,
  `CREATE TRIGGER IF NOT EXISTS trg_catalog_promo_events_immutable_update
    BEFORE UPDATE ON catalog_template_promotion_events
    BEGIN
      SELECT RAISE(ABORT, 'Promotion audit events are immutable and append-only');
    END`,
  `CREATE TRIGGER IF NOT EXISTS trg_catalog_promo_events_immutable_delete
    BEFORE DELETE ON catalog_template_promotion_events
    WHEN EXISTS (
      SELECT 1 FROM catalog_template_promotion_candidates c
      WHERE c.id = OLD.candidate_id
    ) AND EXISTS (
      SELECT 1 FROM catalog_repositories r
      WHERE r.id = OLD.catalog_repository_id
    )
    BEGIN
      SELECT RAISE(ABORT, 'Promotion audit events cannot be deleted while the candidate and repository exist');
    END`,
];

const MIGRATION_0035_TABLES: string[] = [
  `CREATE UNIQUE INDEX IF NOT EXISTS idx_catalog_promo_publish_idem
    ON catalog_template_promotion_candidates(id, publish_idempotency_key)
    WHERE publish_idempotency_key IS NOT NULL`,
  `DROP TRIGGER IF EXISTS trg_app_template_versions_immutable_update`,
  `CREATE TRIGGER IF NOT EXISTS trg_app_template_versions_immutable_update
    BEFORE UPDATE ON application_template_versions
    WHEN NOT (
      NEW.catalog_repository_id IS NULL
      AND OLD.catalog_repository_id IS NOT NULL
      AND NOT EXISTS (
        SELECT 1 FROM catalog_repositories r
        WHERE r.id = OLD.catalog_repository_id
      )
      AND NEW.id = OLD.id
      AND NEW.template_id = OLD.template_id
      AND (NEW.organization_id IS OLD.organization_id)
      AND NEW.version_number = OLD.version_number
      AND NEW.changelog = OLD.changelog
      AND NEW.compatibility_requirements_json = OLD.compatibility_requirements_json
      AND NEW.blueprint_json = OLD.blueprint_json
      AND NEW.validation_json = OLD.validation_json
      AND NEW.checksum_sha256 = OLD.checksum_sha256
      AND NEW.is_published = OLD.is_published
      AND (NEW.published_by IS OLD.published_by)
      AND NEW.published_at = OLD.published_at
      AND NEW.created_at = OLD.created_at
      AND (NEW.source_commit_sha IS OLD.source_commit_sha)
      AND (NEW.evaluation_run_id IS OLD.evaluation_run_id)
      AND (NEW.verification_id IS OLD.verification_id)
      AND (NEW.promotion_candidate_id IS OLD.promotion_candidate_id)
      AND (NEW.policy_version IS OLD.policy_version)
      AND (NEW.validator_version IS OLD.validator_version)
      AND (NEW.build_classification IS OLD.build_classification)
      AND NEW.external_dependencies_json = OLD.external_dependencies_json
    )
    BEGIN
      SELECT RAISE(ABORT, 'Published application template versions are immutable and cannot be modified');
    END`,
  `CREATE TRIGGER IF NOT EXISTS trg_app_templates_validate_platform_insert
    BEFORE INSERT ON application_templates
    WHEN NEW.source_type = 'platform_catalog'
    BEGIN
      SELECT CASE
        WHEN NEW.organization_id IS NOT NULL
          OR NEW.source_project_id IS NOT NULL
          OR NEW.status != 'published'
          OR NEW.latest_version_number != 1
          OR NEW.latest_version_id IS NULL
          OR NEW.catalog_repository_id IS NULL
          OR NEW.catalog_repo_full_name IS NULL
          OR NEW.latest_source_commit_sha IS NULL
          OR NEW.latest_evaluation_run_id IS NULL
          OR NEW.latest_verification_id IS NULL
          OR NEW.promotion_candidate_id IS NULL
          OR NEW.build_classification IS NULL
        THEN RAISE(ABORT, 'Platform catalog templates require published status v1 and complete immutable catalog provenance')
      END;
      SELECT CASE
        WHEN NOT EXISTS (
          SELECT 1 FROM catalog_repositories r
          WHERE r.id = NEW.catalog_repository_id
            AND r.repo_full_name = NEW.catalog_repo_full_name
            AND r.subdir_path = COALESCE(NEW.catalog_subdir_path, '')
            AND r.latest_commit_sha IS NOT NULL
            AND r.latest_commit_sha = NEW.latest_source_commit_sha
            AND r.archived = 0
            AND r.disabled = 0
        )
        THEN RAISE(ABORT, 'Platform catalog template must reference an active catalog repository at its exact latest commit SHA')
      END;
      SELECT CASE
        WHEN NOT EXISTS (
          SELECT 1 FROM catalog_evaluation_runs e
          WHERE e.id = NEW.latest_evaluation_run_id
            AND e.catalog_repository_id = NEW.catalog_repository_id
            AND e.repository_commit_sha = NEW.latest_source_commit_sha
            AND e.evaluation_status = 'completed'
            AND e.suggested_classification NOT IN ('deprecated', 'not_deployable')
        )
        THEN RAISE(ABORT, 'Platform catalog template must reference a completed eligible evaluation run on the exact commit SHA')
      END;
      SELECT CASE
        WHEN EXISTS (
          SELECT 1
          FROM catalog_evaluation_runs e
          JOIN catalog_evaluation_runs e2
            ON e2.catalog_repository_id = e.catalog_repository_id
          WHERE e.id = NEW.latest_evaluation_run_id
            AND e2.evaluation_status = 'completed'
            AND e2.id != e.id
            AND (
              COALESCE(e2.evaluated_at, e2.created_at) > COALESCE(e.evaluated_at, e.created_at)
              OR (
                COALESCE(e2.evaluated_at, e2.created_at) = COALESCE(e.evaluated_at, e.created_at)
                AND (e2.created_at > e.created_at OR (e2.created_at = e.created_at AND e2.rowid > e.rowid))
              )
            )
        )
        THEN RAISE(ABORT, 'Platform catalog template cannot reference a superseded evaluation run')
      END;
      SELECT CASE
        WHEN NOT EXISTS (
          SELECT 1 FROM catalog_curator_verifications v
          WHERE v.id = NEW.latest_verification_id
            AND v.catalog_repository_id = NEW.catalog_repository_id
            AND v.repository_commit_sha = NEW.latest_source_commit_sha
            AND v.evaluation_run_id = NEW.latest_evaluation_run_id
            AND v.decision = 'approved'
        )
        OR EXISTS (
          SELECT 1 FROM catalog_curator_verifications rev
          WHERE rev.supersedes_verification_id = NEW.latest_verification_id
            AND rev.decision = 'revoked'
        )
        OR EXISTS (
          SELECT 1
          FROM catalog_curator_verifications v
          JOIN catalog_curator_verifications v2
            ON v2.catalog_repository_id = v.catalog_repository_id
          WHERE v.id = NEW.latest_verification_id
            AND v2.id != v.id
            AND (
              v2.supersedes_verification_id = v.id
              OR v2.verified_at > v.verified_at
              OR (v2.verified_at = v.verified_at AND v2.rowid > v.rowid)
            )
        )
        THEN RAISE(ABORT, 'Platform catalog template requires a current unrevoked Phase C curator approval')
      END;
      SELECT CASE
        WHEN NOT EXISTS (
          SELECT 1 FROM catalog_template_promotion_candidates c
          WHERE c.id = NEW.promotion_candidate_id
            AND c.catalog_repository_id = NEW.catalog_repository_id
            AND c.source_commit_sha = NEW.latest_source_commit_sha
            AND c.evaluation_run_id = NEW.latest_evaluation_run_id
            AND c.verification_id = NEW.latest_verification_id
            AND c.promotion_mode = 'create_new'
            AND c.lifecycle_status = 'ready_for_review'
        )
        THEN RAISE(ABORT, 'Platform catalog template requires a ready_for_review create_new promotion candidate')
      END;
    END`,
  `CREATE TRIGGER IF NOT EXISTS trg_app_templates_protect_platform_update
    BEFORE UPDATE ON application_templates
    WHEN OLD.source_type = 'platform_catalog'
      AND NEW.source_type = OLD.source_type
      AND (NEW.organization_id IS OLD.organization_id)
    BEGIN
      SELECT CASE
        WHEN NOT (
          (
            NEW.catalog_repository_id IS NULL
            AND OLD.catalog_repository_id IS NOT NULL
            AND NOT EXISTS (
              SELECT 1 FROM catalog_repositories r
              WHERE r.id = OLD.catalog_repository_id
            )
            AND NEW.id = OLD.id
            AND (NEW.organization_id IS OLD.organization_id)
            AND NEW.source_type = OLD.source_type
            AND NEW.slug = OLD.slug
            AND NEW.name = OLD.name
            AND NEW.description = OLD.description
            AND NEW.category = OLD.category
            AND NEW.application_type = OLD.application_type
            AND NEW.status = OLD.status
            AND (NEW.source_project_id IS OLD.source_project_id)
            AND (NEW.catalog_repo_full_name IS OLD.catalog_repo_full_name)
            AND (NEW.catalog_subdir_path IS OLD.catalog_subdir_path)
            AND (NEW.latest_source_commit_sha IS OLD.latest_source_commit_sha)
            AND (NEW.latest_evaluation_run_id IS OLD.latest_evaluation_run_id)
            AND (NEW.latest_verification_id IS OLD.latest_verification_id)
            AND (NEW.promotion_candidate_id IS OLD.promotion_candidate_id)
            AND (NEW.build_classification IS OLD.build_classification)
            AND NEW.latest_version_number = OLD.latest_version_number
            AND (NEW.latest_version_id IS OLD.latest_version_id)
            AND NEW.preview_compatible = OLD.preview_compatible
            AND (NEW.created_by IS OLD.created_by)
            AND (NEW.updated_by IS OLD.updated_by)
            AND (NEW.archived_at IS OLD.archived_at)
            AND NEW.created_at = OLD.created_at
            AND NEW.updated_at = OLD.updated_at
          )
          OR
          (
            NEW.status IN ('published', 'archived')
            AND NEW.status != OLD.status
            AND (NEW.status != 'archived' OR NEW.archived_at IS NOT NULL)
            AND (NEW.status != 'published' OR NEW.archived_at IS NULL)
            AND NEW.id = OLD.id
            AND (NEW.organization_id IS OLD.organization_id)
            AND NEW.source_type = OLD.source_type
            AND NEW.slug = OLD.slug
            AND NEW.name = OLD.name
            AND NEW.description = OLD.description
            AND NEW.category = OLD.category
            AND NEW.application_type = OLD.application_type
            AND (NEW.source_project_id IS OLD.source_project_id)
            AND (NEW.catalog_repository_id IS OLD.catalog_repository_id)
            AND (NEW.catalog_repo_full_name IS OLD.catalog_repo_full_name)
            AND (NEW.catalog_subdir_path IS OLD.catalog_subdir_path)
            AND (NEW.latest_source_commit_sha IS OLD.latest_source_commit_sha)
            AND (NEW.latest_evaluation_run_id IS OLD.latest_evaluation_run_id)
            AND (NEW.latest_verification_id IS OLD.latest_verification_id)
            AND (NEW.promotion_candidate_id IS OLD.promotion_candidate_id)
            AND (NEW.build_classification IS OLD.build_classification)
            AND NEW.latest_version_number = OLD.latest_version_number
            AND (NEW.latest_version_id IS OLD.latest_version_id)
            AND NEW.preview_compatible = OLD.preview_compatible
            AND (NEW.created_by IS OLD.created_by)
            AND NEW.created_at = OLD.created_at
          )
          OR
          (
            OLD.status = 'published'
            AND NEW.status = 'published'
            AND NEW.id = OLD.id
            AND (NEW.organization_id IS OLD.organization_id)
            AND NEW.source_type = OLD.source_type
            AND NEW.slug = OLD.slug
            AND (NEW.source_project_id IS OLD.source_project_id)
            AND NEW.catalog_repository_id IS NOT NULL
            AND (NEW.catalog_repository_id IS OLD.catalog_repository_id)
            AND (NEW.catalog_repo_full_name IS OLD.catalog_repo_full_name)
            AND (NEW.catalog_subdir_path IS OLD.catalog_subdir_path)
            AND (NEW.archived_at IS OLD.archived_at)
            AND (NEW.created_by IS OLD.created_by)
            AND NEW.created_at = OLD.created_at
            AND NEW.latest_version_number = OLD.latest_version_number + 1
            AND NEW.latest_version_id IS NOT NULL
            AND (NEW.latest_version_id IS NOT OLD.latest_version_id)
            AND NEW.latest_source_commit_sha IS NOT NULL
            AND NEW.latest_evaluation_run_id IS NOT NULL
            AND NEW.latest_verification_id IS NOT NULL
            AND NEW.promotion_candidate_id IS NOT NULL
            AND (NEW.promotion_candidate_id IS NOT OLD.promotion_candidate_id)
            AND EXISTS (
              SELECT 1 FROM application_template_versions v
              WHERE v.id = NEW.latest_version_id
                AND v.template_id = NEW.id
                AND v.version_number = NEW.latest_version_number
                AND v.catalog_repository_id = NEW.catalog_repository_id
                AND v.source_commit_sha = NEW.latest_source_commit_sha
                AND v.evaluation_run_id = NEW.latest_evaluation_run_id
                AND v.verification_id = NEW.latest_verification_id
                AND v.promotion_candidate_id = NEW.promotion_candidate_id
            )
            AND EXISTS (
              SELECT 1 FROM catalog_template_promotion_candidates c
              WHERE c.id = NEW.promotion_candidate_id
                AND c.promotion_mode = 'new_version'
                AND c.target_template_id = NEW.id
                AND c.lifecycle_status = 'ready_for_review'
                AND c.catalog_repository_id = NEW.catalog_repository_id
                AND c.source_commit_sha = NEW.latest_source_commit_sha
                AND c.evaluation_run_id = NEW.latest_evaluation_run_id
                AND c.verification_id = NEW.latest_verification_id
            )
          )
        )
        THEN RAISE(ABORT, 'Published platform catalog templates are immutable except for controlled archival or authorized version promotion')
      END;
    END`,
  `CREATE TRIGGER IF NOT EXISTS trg_app_template_versions_validate_platform_insert
    BEFORE INSERT ON application_template_versions
    WHEN EXISTS (
      SELECT 1 FROM application_templates t
      WHERE t.id = NEW.template_id
        AND t.source_type = 'platform_catalog'
    )
    BEGIN
      SELECT CASE
        WHEN NOT EXISTS (
          SELECT 1 FROM application_templates t
          WHERE t.id = NEW.template_id
            AND t.source_type = 'platform_catalog'
            AND t.status = 'published'
            AND t.catalog_repository_id IS NOT NULL
            AND t.catalog_repository_id = NEW.catalog_repository_id
        )
        THEN RAISE(ABORT, 'Cannot insert version into an archived or repository-mismatched platform catalog template')
      END;
      SELECT CASE
        WHEN NEW.organization_id IS NOT NULL
          OR NEW.is_published != 1
          OR NEW.catalog_repository_id IS NULL
          OR NEW.source_commit_sha IS NULL
          OR NEW.evaluation_run_id IS NULL
          OR NEW.verification_id IS NULL
          OR NEW.promotion_candidate_id IS NULL
          OR NEW.policy_version IS NULL
          OR NEW.validator_version IS NULL
          OR NEW.build_classification IS NULL
        THEN RAISE(ABORT, 'Platform catalog template versions require complete published catalog provenance fields')
      END;
      SELECT CASE
        WHEN NOT (
          (
            NEW.version_number = 1
            AND EXISTS (
              SELECT 1 FROM application_templates t
              WHERE t.id = NEW.template_id
                AND t.latest_version_number = 1
                AND t.latest_version_id = NEW.id
            )
            AND NOT EXISTS (
              SELECT 1 FROM application_template_versions v0
              WHERE v0.template_id = NEW.template_id
            )
          )
          OR (
            EXISTS (
              SELECT 1 FROM application_templates t
              WHERE t.id = NEW.template_id
                AND NEW.version_number = t.latest_version_number + 1
            )
            AND EXISTS (
              SELECT 1 FROM application_template_versions v0
              JOIN application_templates t ON t.id = v0.template_id
              WHERE v0.template_id = NEW.template_id
                AND v0.version_number = t.latest_version_number
            )
          )
        )
        THEN RAISE(ABORT, 'Platform catalog template version number must strictly match initial v1 or next +1 sequence')
      END;
      SELECT CASE
        WHEN NOT EXISTS (
          SELECT 1 FROM catalog_template_promotion_candidates c
          WHERE c.id = NEW.promotion_candidate_id
            AND c.catalog_repository_id = NEW.catalog_repository_id
            AND c.source_commit_sha = NEW.source_commit_sha
            AND c.evaluation_run_id = NEW.evaluation_run_id
            AND c.verification_id = NEW.verification_id
            AND c.lifecycle_status = 'ready_for_review'
            AND (
              (NEW.version_number = 1 AND c.promotion_mode = 'create_new')
              OR (NEW.version_number > 1 AND c.promotion_mode = 'new_version' AND c.target_template_id = NEW.template_id)
            )
        )
        THEN RAISE(ABORT, 'Platform catalog template version must reference a matching ready_for_review promotion candidate')
      END;
      SELECT CASE
        WHEN NOT EXISTS (
          SELECT 1 FROM catalog_repositories r
          WHERE r.id = NEW.catalog_repository_id
            AND r.latest_commit_sha IS NOT NULL
            AND r.latest_commit_sha = NEW.source_commit_sha
            AND r.archived = 0
            AND r.disabled = 0
        )
        THEN RAISE(ABORT, 'Platform catalog template version requires an active repository matching source_commit_sha')
      END;
      SELECT CASE
        WHEN NOT EXISTS (
          SELECT 1 FROM catalog_evaluation_runs e
          WHERE e.id = NEW.evaluation_run_id
            AND e.catalog_repository_id = NEW.catalog_repository_id
            AND e.repository_commit_sha = NEW.source_commit_sha
            AND e.evaluation_status = 'completed'
            AND e.suggested_classification NOT IN ('deprecated', 'not_deployable')
        )
        OR EXISTS (
          SELECT 1
          FROM catalog_evaluation_runs e
          JOIN catalog_evaluation_runs e2
            ON e2.catalog_repository_id = e.catalog_repository_id
          WHERE e.id = NEW.evaluation_run_id
            AND e2.evaluation_status = 'completed'
            AND e2.id != e.id
            AND (
              COALESCE(e2.evaluated_at, e2.created_at) > COALESCE(e.evaluated_at, e.created_at)
              OR (
                COALESCE(e2.evaluated_at, e2.created_at) = COALESCE(e.evaluated_at, e.created_at)
                AND (e2.created_at > e.created_at OR (e2.created_at = e.created_at AND e2.rowid > e.rowid))
              )
            )
        )
        THEN RAISE(ABORT, 'Platform catalog template version requires a current non-superseded eligible evaluation run')
      END;
      SELECT CASE
        WHEN NOT EXISTS (
          SELECT 1 FROM catalog_curator_verifications v
          WHERE v.id = NEW.verification_id
            AND v.catalog_repository_id = NEW.catalog_repository_id
            AND v.repository_commit_sha = NEW.source_commit_sha
            AND v.evaluation_run_id = NEW.evaluation_run_id
            AND v.decision = 'approved'
        )
        OR EXISTS (
          SELECT 1 FROM catalog_curator_verifications rev
          WHERE rev.supersedes_verification_id = NEW.verification_id
            AND rev.decision = 'revoked'
        )
        OR EXISTS (
          SELECT 1
          FROM catalog_curator_verifications v
          JOIN catalog_curator_verifications v2
            ON v2.catalog_repository_id = v.catalog_repository_id
          WHERE v.id = NEW.verification_id
            AND v2.id != v.id
            AND (
              v2.supersedes_verification_id = v.id
              OR v2.verified_at > v.verified_at
              OR (v2.verified_at = v.verified_at AND v2.rowid > v.rowid)
            )
        )
        THEN RAISE(ABORT, 'Platform catalog template version requires a current unrevoked Phase C curator approval')
      END;
    END`,
  `DROP TRIGGER IF EXISTS trg_catalog_promo_validate_insert`,
  `CREATE TRIGGER IF NOT EXISTS trg_catalog_promo_validate_insert
    BEFORE INSERT ON catalog_template_promotion_candidates
    BEGIN
      SELECT CASE
        WHEN NEW.lifecycle_status = 'published'
        THEN RAISE(ABORT, 'Promotion candidates cannot be inserted directly in published state')
      END;
      SELECT CASE
        WHEN NEW.lifecycle_status NOT IN ('candidate_created', 'validation_pending', 'validation_failed', 'ready_for_review')
        THEN RAISE(ABORT, 'Promotion candidates must start in an initial pre-review lifecycle status')
      END;
      SELECT CASE
        WHEN NEW.promotion_mode = 'create_new' AND (
          NEW.target_template_id IS NOT NULL
          OR EXISTS (
            SELECT 1 FROM application_templates t
            WHERE t.source_type = 'platform_catalog'
              AND t.catalog_repository_id = NEW.catalog_repository_id
          )
        )
        THEN RAISE(ABORT, 'create_new promotion candidate cannot be created when a platform catalog template already exists for this repository')
      END;
      SELECT CASE
        WHEN NEW.promotion_mode = 'new_version' AND (
          NEW.target_template_id IS NULL
          OR NOT EXISTS (
            SELECT 1 FROM application_templates t
            WHERE t.id = NEW.target_template_id
              AND t.source_type = 'platform_catalog'
              AND t.catalog_repository_id = NEW.catalog_repository_id
          )
        )
        THEN RAISE(ABORT, 'new_version promotion candidate must target the existing platform catalog template for this repository')
      END;
      SELECT CASE
        WHEN NOT EXISTS (
          SELECT 1 FROM catalog_repositories r
          WHERE r.id = NEW.catalog_repository_id
            AND r.repo_full_name = NEW.repo_full_name
            AND r.subdir_path = NEW.subdir_path
            AND r.latest_commit_sha IS NOT NULL
            AND r.latest_commit_sha = NEW.source_commit_sha
            AND r.archived = 0
            AND r.disabled = 0
        )
        THEN RAISE(ABORT, 'Promotion candidate must target an active, non-archived repository at its exact latest commit SHA')
      END;
      SELECT CASE
        WHEN NOT EXISTS (
          SELECT 1 FROM catalog_evaluation_runs e
          WHERE e.id = NEW.evaluation_run_id
            AND e.catalog_repository_id = NEW.catalog_repository_id
            AND e.repository_commit_sha = NEW.source_commit_sha
            AND e.evaluation_status = 'completed'
            AND e.suggested_classification NOT IN ('deprecated', 'not_deployable')
        )
        THEN RAISE(ABORT, 'Promotion candidate must reference a completed, eligible evaluation run on the exact commit SHA')
      END;
      SELECT CASE
        WHEN EXISTS (
          SELECT 1
          FROM catalog_evaluation_runs e
          JOIN catalog_evaluation_runs e2
            ON e2.catalog_repository_id = e.catalog_repository_id
          WHERE e.id = NEW.evaluation_run_id
            AND e2.evaluation_status = 'completed'
            AND e2.id != e.id
            AND (
              COALESCE(e2.evaluated_at, e2.created_at) > COALESCE(e.evaluated_at, e.created_at)
              OR (
                COALESCE(e2.evaluated_at, e2.created_at) = COALESCE(e.evaluated_at, e.created_at)
                AND (e2.created_at > e.created_at OR (e2.created_at = e.created_at AND e2.rowid > e.rowid))
              )
            )
        )
        THEN RAISE(ABORT, 'Promotion candidate cannot reference a superseded evaluation run')
      END;
      SELECT CASE
        WHEN NOT EXISTS (
          SELECT 1 FROM catalog_curator_verifications v
          WHERE v.id = NEW.verification_id
            AND v.catalog_repository_id = NEW.catalog_repository_id
            AND v.repository_commit_sha = NEW.source_commit_sha
            AND v.evaluation_run_id = NEW.evaluation_run_id
            AND v.decision = 'approved'
        )
        THEN RAISE(ABORT, 'Promotion candidate requires an approved Phase C curator verification matching repository, commit SHA, and evaluation run')
      END;
      SELECT CASE
        WHEN EXISTS (
          SELECT 1 FROM catalog_curator_verifications v2
          WHERE v2.supersedes_verification_id = NEW.verification_id
            AND v2.decision = 'revoked'
        )
        OR EXISTS (
          SELECT 1
          FROM catalog_curator_verifications v
          JOIN catalog_curator_verifications v2
            ON v2.catalog_repository_id = v.catalog_repository_id
          WHERE v.id = NEW.verification_id
            AND v2.id != v.id
            AND (
              v2.supersedes_verification_id = v.id
              OR v2.verified_at > v.verified_at
              OR (v2.verified_at = v.verified_at AND v2.rowid > v.rowid)
            )
        )
        THEN RAISE(ABORT, 'Promotion candidate cannot reference a revoked or superseded curator approval')
      END;
    END`,
  `DROP TRIGGER IF EXISTS trg_catalog_promo_validate_update`,
  `CREATE TRIGGER IF NOT EXISTS trg_catalog_promo_validate_update
    BEFORE UPDATE ON catalog_template_promotion_candidates
    BEGIN
      SELECT CASE
        WHEN NEW.id != OLD.id
          OR NEW.catalog_repository_id != OLD.catalog_repository_id
          OR NEW.repo_full_name != OLD.repo_full_name
          OR NEW.subdir_path != OLD.subdir_path
          OR NEW.source_commit_sha != OLD.source_commit_sha
          OR NEW.evaluation_run_id != OLD.evaluation_run_id
          OR NEW.verification_id != OLD.verification_id
          OR NEW.promotion_mode != OLD.promotion_mode
          OR (NEW.target_template_id IS NOT OLD.target_template_id)
          OR (NEW.parent_version_id IS NOT OLD.parent_version_id)
          OR NEW.policy_version != OLD.policy_version
          OR NEW.created_by != OLD.created_by
          OR NEW.created_by_snapshot_json != OLD.created_by_snapshot_json
          OR NEW.created_at != OLD.created_at
          OR (OLD.publish_idempotency_key IS NOT NULL AND (NEW.publish_idempotency_key IS NOT OLD.publish_idempotency_key))
        THEN RAISE(ABORT, 'Promotion candidate immutable source provenance fields cannot be modified')
      END;
      SELECT CASE
        WHEN OLD.lifecycle_status IN ('published', 'rejected', 'withdrawn', 'stale')
        THEN RAISE(ABORT, 'Terminal promotion candidates (published, rejected, withdrawn, stale) are immutable')
      END;
      SELECT CASE
        WHEN NEW.lifecycle_status = 'published' AND OLD.lifecycle_status != 'ready_for_review'
        THEN RAISE(ABORT, 'Promotion candidate can only be published from ready_for_review status')
      END;
      SELECT CASE
        WHEN (OLD.lifecycle_status = 'candidate_created' AND NEW.lifecycle_status NOT IN ('candidate_created', 'validation_pending', 'validation_failed', 'ready_for_review', 'changes_requested', 'rejected', 'withdrawn', 'stale'))
          OR (OLD.lifecycle_status = 'validation_pending' AND NEW.lifecycle_status NOT IN ('validation_pending', 'validation_failed', 'ready_for_review', 'changes_requested', 'rejected', 'withdrawn', 'stale'))
          OR (OLD.lifecycle_status = 'validation_failed' AND NEW.lifecycle_status NOT IN ('validation_pending', 'validation_failed', 'ready_for_review', 'changes_requested', 'rejected', 'withdrawn', 'stale'))
          OR (OLD.lifecycle_status = 'ready_for_review' AND NEW.lifecycle_status NOT IN ('validation_pending', 'validation_failed', 'ready_for_review', 'changes_requested', 'rejected', 'withdrawn', 'stale', 'published'))
          OR (OLD.lifecycle_status = 'changes_requested' AND NEW.lifecycle_status NOT IN ('validation_pending', 'validation_failed', 'ready_for_review', 'changes_requested', 'rejected', 'withdrawn', 'stale'))
        THEN RAISE(ABORT, 'Invalid promotion candidate lifecycle transition')
      END;
      SELECT CASE
        WHEN NEW.lifecycle_status = 'published' AND (
          NEW.published_template_id IS NULL
          OR TRIM(NEW.published_template_id) = ''
          OR NEW.published_template_version_id IS NULL
          OR TRIM(NEW.published_template_version_id) = ''
          OR NEW.published_version_number IS NULL
          OR NEW.published_version_number < 1
          OR NEW.reviewed_by IS NULL
          OR TRIM(NEW.reviewed_by) = ''
          OR NEW.published_at IS NULL
          OR TRIM(NEW.published_at) = ''
          OR (NEW.promotion_mode = 'new_version' AND (NEW.target_template_id IS NULL OR NEW.published_template_id IS NOT NEW.target_template_id))
        )
        THEN RAISE(ABORT, 'Publishing a promotion candidate requires valid published template ID, version ID, version number, published_at, and reviewer identity')
      END;
      SELECT CASE
        WHEN NEW.lifecycle_status = 'published' AND NOT EXISTS (
          SELECT 1 FROM catalog_repositories r
          WHERE r.id = NEW.catalog_repository_id
            AND r.repo_full_name = NEW.repo_full_name
            AND r.subdir_path = NEW.subdir_path
            AND r.latest_commit_sha IS NOT NULL
            AND r.latest_commit_sha = NEW.source_commit_sha
            AND r.archived = 0
            AND r.disabled = 0
        )
        THEN RAISE(ABORT, 'Cannot publish promotion candidate when repository commit changed or repository is archived/disabled')
      END;
      SELECT CASE
        WHEN NEW.lifecycle_status = 'published' AND NOT EXISTS (
          SELECT 1 FROM catalog_evaluation_runs e
          WHERE e.id = NEW.evaluation_run_id
            AND e.catalog_repository_id = NEW.catalog_repository_id
            AND e.repository_commit_sha = NEW.source_commit_sha
            AND e.evaluation_status = 'completed'
            AND e.suggested_classification NOT IN ('deprecated', 'not_deployable')
        )
        THEN RAISE(ABORT, 'Cannot publish promotion candidate without a completed eligible evaluation run matching exact commit SHA')
      END;
      SELECT CASE
        WHEN NEW.lifecycle_status = 'published' AND (
          NOT EXISTS (
            SELECT 1 FROM catalog_curator_verifications v
            WHERE v.id = NEW.verification_id
              AND v.catalog_repository_id = NEW.catalog_repository_id
              AND v.repository_commit_sha = NEW.source_commit_sha
              AND v.evaluation_run_id = NEW.evaluation_run_id
              AND v.decision = 'approved'
          )
          OR EXISTS (
            SELECT 1 FROM catalog_curator_verifications rev
            WHERE rev.supersedes_verification_id = NEW.verification_id
              AND rev.decision = 'revoked'
          )
          OR EXISTS (
            SELECT 1
            FROM catalog_curator_verifications v
            JOIN catalog_curator_verifications v2
              ON v2.catalog_repository_id = v.catalog_repository_id
            WHERE v.id = NEW.verification_id
              AND v2.id != v.id
              AND (
                v2.supersedes_verification_id = v.id
                OR v2.verified_at > v.verified_at
                OR (v2.verified_at = v.verified_at AND v2.rowid > v.rowid)
              )
          )
        )
        THEN RAISE(ABORT, 'Cannot publish promotion candidate because curator approval was revoked or superseded')
      END;
      SELECT CASE
        WHEN NEW.lifecycle_status = 'published' AND EXISTS (
          SELECT 1
          FROM catalog_evaluation_runs e
          JOIN catalog_evaluation_runs e2
            ON e2.catalog_repository_id = e.catalog_repository_id
          WHERE e.id = NEW.evaluation_run_id
            AND e2.evaluation_status = 'completed'
            AND e2.id != e.id
            AND (
              COALESCE(e2.evaluated_at, e2.created_at) > COALESCE(e.evaluated_at, e.created_at)
              OR (
                COALESCE(e2.evaluated_at, e2.created_at) = COALESCE(e.evaluated_at, e.created_at)
                AND (e2.created_at > e.created_at OR (e2.created_at = e.created_at AND e2.rowid > e.rowid))
              )
            )
        )
        THEN RAISE(ABORT, 'Cannot publish promotion candidate because evaluation was superseded by a newer completed evaluation')
      END;
      SELECT CASE
        WHEN NEW.lifecycle_status = 'published' AND (
          NOT EXISTS (
            SELECT 1 FROM application_templates t
            WHERE t.id = NEW.published_template_id
              AND t.source_type = 'platform_catalog'
              AND t.organization_id IS NULL
              AND t.status = 'published'
              AND t.catalog_repository_id = NEW.catalog_repository_id
              AND (t.catalog_repo_full_name IS NEW.repo_full_name)
              AND (COALESCE(t.catalog_subdir_path, '') = NEW.subdir_path)
              AND (t.latest_version_id IS NEW.published_template_version_id)
              AND t.latest_version_number = NEW.published_version_number
              AND (t.promotion_candidate_id IS NEW.id)
              AND (t.latest_source_commit_sha IS NEW.source_commit_sha)
              AND (t.latest_evaluation_run_id IS NEW.evaluation_run_id)
              AND (t.latest_verification_id IS NEW.verification_id)
          )
          OR NOT EXISTS (
            SELECT 1 FROM application_template_versions vrow
            WHERE vrow.id = NEW.published_template_version_id
              AND vrow.template_id = NEW.published_template_id
              AND vrow.organization_id IS NULL
              AND vrow.version_number = NEW.published_version_number
              AND vrow.is_published = 1
              AND vrow.catalog_repository_id = NEW.catalog_repository_id
              AND (vrow.source_commit_sha IS NEW.source_commit_sha)
              AND (vrow.evaluation_run_id IS NEW.evaluation_run_id)
              AND (vrow.verification_id IS NEW.verification_id)
              AND (vrow.promotion_candidate_id IS NEW.id)
          )
        )
        THEN RAISE(ABORT, 'Cannot publish promotion candidate without matching backed platform template and version records')
      END;
    END`,
  `DROP TRIGGER IF EXISTS trg_catalog_promo_events_immutable_delete`,
  `CREATE TRIGGER IF NOT EXISTS trg_catalog_promo_events_immutable_delete
    BEFORE DELETE ON catalog_template_promotion_events
    WHEN EXISTS (
      SELECT 1 FROM catalog_template_promotion_candidates c
      WHERE c.id = OLD.candidate_id
    ) AND EXISTS (
      SELECT 1 FROM catalog_repositories r
      WHERE r.id = OLD.catalog_repository_id
    )
    BEGIN
      SELECT RAISE(ABORT, 'Promotion audit events cannot be deleted while the candidate and repository exist');
    END`,
  `CREATE TRIGGER IF NOT EXISTS trg_catalog_promo_events_validate_insert
    BEFORE INSERT ON catalog_template_promotion_events
    WHEN NEW.event_type IN (
      'candidate_published',
      'candidate_changes_requested',
      'candidate_rejected',
      'candidate_withdrawn',
      'candidate_invalidated'
    )
    BEGIN
      SELECT CASE
        WHEN NOT EXISTS (
          SELECT 1 FROM catalog_template_promotion_candidates c
          WHERE c.id = NEW.candidate_id
            AND c.catalog_repository_id = NEW.catalog_repository_id
            AND c.lifecycle_status = NEW.to_status
        )
        THEN RAISE(ABORT, 'Promotion lifecycle event rejected because candidate state did not match target transition')
      END;
    END`,
];

const MIGRATION_0036_TABLES: string[] = [
  `CREATE TABLE IF NOT EXISTS application_installations (
    id TEXT PRIMARY KEY,
    organization_id TEXT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    template_id TEXT REFERENCES application_templates(id) ON DELETE SET NULL,
    template_version_id TEXT REFERENCES application_template_versions(id) ON DELETE SET NULL,
    template_source_type TEXT NOT NULL CHECK (template_source_type IN ('builtin', 'organization', 'platform_catalog')),
    template_name TEXT NOT NULL,
    template_slug TEXT NOT NULL,
    template_version_number INTEGER NOT NULL,
    template_checksum_sha256 TEXT NOT NULL,
    provenance_snapshot_json TEXT NOT NULL DEFAULT '{}',
    project_mode TEXT NOT NULL DEFAULT 'create_new' CHECK (project_mode IN ('create_new', 'existing')),
    project_id TEXT REFERENCES worker_projects(id) ON DELETE SET NULL,
    cloudflare_account_id TEXT REFERENCES cloudflare_accounts(id) ON DELETE SET NULL,
    environment_name TEXT NOT NULL DEFAULT 'production',
    target_script_name TEXT,
    lifecycle_status TEXT NOT NULL CHECK (
      lifecycle_status IN (
        'draft',
        'configuring',
        'validation_pending',
        'ready_for_review',
        'awaiting_confirmation',
        'provisioning',
        'building',
        'deploying',
        'verifying',
        'installed',
        'partially_installed',
        'failed',
        'cancelled'
      )
    ),
    current_step INTEGER NOT NULL DEFAULT 1,
    app_name TEXT NOT NULL DEFAULT '',
    app_description TEXT NOT NULL DEFAULT '',
    config_json TEXT NOT NULL DEFAULT '{}',
    resource_plan_json TEXT NOT NULL DEFAULT '{}',
    build_plan_json TEXT NOT NULL DEFAULT '{}',
    secret_names_status_json TEXT NOT NULL DEFAULT '[]',
    step_results_json TEXT NOT NULL DEFAULT '{}',
    confirmation_digest TEXT,
    confirmed_by TEXT REFERENCES users(id) ON DELETE SET NULL,
    confirmed_at TEXT,
    idempotency_key TEXT,
    active_operation_lock TEXT,
    active_lock_expires_at TEXT,
    provisioning_run_id TEXT,
    build_run_id TEXT,
    deployment_batch_id TEXT,
    deployment_id TEXT,
    revision_id TEXT,
    health_check_id TEXT,
    deployment_url TEXT,
    last_error_code TEXT,
    last_error_message TEXT,
    last_error_guidance_json TEXT NOT NULL DEFAULT '[]',
    created_by TEXT REFERENCES users(id) ON DELETE SET NULL,
    updated_by TEXT REFERENCES users(id) ON DELETE SET NULL,
    completed_at TEXT,
    cancelled_at TEXT,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
  )`,
  `CREATE INDEX IF NOT EXISTS idx_app_installs_org_status
    ON application_installations(organization_id, lifecycle_status, updated_at DESC)`,
  `CREATE INDEX IF NOT EXISTS idx_app_installs_project
    ON application_installations(organization_id, project_id, updated_at DESC)`,
  `CREATE INDEX IF NOT EXISTS idx_app_installs_template
    ON application_installations(organization_id, template_id, created_at DESC)`,
  `CREATE UNIQUE INDEX IF NOT EXISTS idx_app_installs_org_idem
    ON application_installations(organization_id, idempotency_key)
    WHERE idempotency_key IS NOT NULL`,
  `CREATE TABLE IF NOT EXISTS application_installation_secrets (
    id TEXT PRIMARY KEY,
    organization_id TEXT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    installation_id TEXT NOT NULL REFERENCES application_installations(id) ON DELETE CASCADE,
    secret_name TEXT NOT NULL,
    encrypted_value TEXT NOT NULL,
    value_iv TEXT NOT NULL,
    key_version TEXT NOT NULL DEFAULT 'v1',
    configured_by TEXT REFERENCES users(id) ON DELETE SET NULL,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    UNIQUE(installation_id, secret_name)
  )`,
  `CREATE INDEX IF NOT EXISTS idx_app_install_secrets_install
    ON application_installation_secrets(installation_id)`,
  `CREATE TABLE IF NOT EXISTS application_installation_events (
    id TEXT PRIMARY KEY,
    organization_id TEXT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    installation_id TEXT NOT NULL REFERENCES application_installations(id) ON DELETE CASCADE,
    event_type TEXT NOT NULL,
    from_status TEXT,
    to_status TEXT,
    step_number INTEGER,
    status TEXT NOT NULL CHECK (status IN ('info', 'success', 'warning', 'error')),
    summary TEXT NOT NULL,
    details_json TEXT NOT NULL DEFAULT '{}',
    actor_user_id TEXT REFERENCES users(id) ON DELETE SET NULL,
    created_at TEXT NOT NULL
  )`,
  `CREATE INDEX IF NOT EXISTS idx_app_install_events_install
    ON application_installation_events(installation_id, created_at DESC)`,
];

const MIGRATION_0037_TABLES: string[] = [
  `CREATE TRIGGER IF NOT EXISTS trg_app_installs_validate_insert
    BEFORE INSERT ON application_installations
    BEGIN
      SELECT CASE
        WHEN NEW.project_id IS NOT NULL AND NOT EXISTS (
          SELECT 1 FROM worker_projects p
          WHERE p.id = NEW.project_id
            AND p.organization_id = NEW.organization_id
        )
        THEN RAISE(ABORT, 'Installation project_id must belong to the same organization')
      END;

      SELECT CASE
        WHEN NEW.cloudflare_account_id IS NOT NULL AND NOT EXISTS (
          SELECT 1 FROM cloudflare_accounts a
          WHERE a.id = NEW.cloudflare_account_id
            AND a.organization_id = NEW.organization_id
        )
        THEN RAISE(ABORT, 'Installation cloudflare_account_id must belong to the same organization')
      END;

      SELECT CASE
        WHEN NEW.template_id IS NOT NULL AND NOT EXISTS (
          SELECT 1 FROM application_templates t
          WHERE t.id = NEW.template_id
            AND t.source_type = NEW.template_source_type
            AND (t.organization_id = NEW.organization_id OR t.organization_id IS NULL)
        )
        THEN RAISE(ABORT, 'Installation template reference is invalid or not accessible to this organization')
      END;

      SELECT CASE
        WHEN NEW.template_version_id IS NOT NULL AND NOT EXISTS (
          SELECT 1 FROM application_template_versions v
          WHERE v.id = NEW.template_version_id
            AND v.template_id = NEW.template_id
            AND v.version_number = NEW.template_version_number
            AND v.checksum_sha256 = NEW.template_checksum_sha256
        )
        THEN RAISE(ABORT, 'Installation template version reference or checksum does not match version record')
      END;

      SELECT CASE
        WHEN NEW.lifecycle_status = 'installed'
        THEN RAISE(ABORT, 'New guided installations cannot be inserted directly in installed state')
      END;
    END`,
  `CREATE TRIGGER IF NOT EXISTS trg_app_installs_lifecycle_guard
    BEFORE UPDATE ON application_installations
    BEGIN
      SELECT CASE
        WHEN NOT (
          (
            NEW.project_id IS NULL
            AND OLD.project_id IS NOT NULL
            AND NOT EXISTS (SELECT 1 FROM worker_projects p WHERE p.id = OLD.project_id)
            AND NEW.organization_id = OLD.organization_id
            AND NEW.lifecycle_status = OLD.lifecycle_status
          )
          OR (
            NEW.cloudflare_account_id IS NULL
            AND OLD.cloudflare_account_id IS NOT NULL
            AND NOT EXISTS (SELECT 1 FROM cloudflare_accounts a WHERE a.id = OLD.cloudflare_account_id)
            AND NEW.organization_id = OLD.organization_id
            AND NEW.lifecycle_status = OLD.lifecycle_status
          )
          OR (
            NEW.template_id IS NULL
            AND OLD.template_id IS NOT NULL
            AND NOT EXISTS (SELECT 1 FROM application_templates t WHERE t.id = OLD.template_id)
            AND NEW.organization_id = OLD.organization_id
            AND NEW.lifecycle_status = OLD.lifecycle_status
          )
          OR (
            NEW.template_version_id IS NULL
            AND OLD.template_version_id IS NOT NULL
            AND NOT EXISTS (SELECT 1 FROM application_template_versions v WHERE v.id = OLD.template_version_id)
            AND NEW.organization_id = OLD.organization_id
            AND NEW.lifecycle_status = OLD.lifecycle_status
          )
          OR (
            (
              (NEW.confirmed_by IS NULL AND OLD.confirmed_by IS NOT NULL AND NOT EXISTS (SELECT 1 FROM users u WHERE u.id = OLD.confirmed_by))
              OR (NEW.created_by IS NULL AND OLD.created_by IS NOT NULL AND NOT EXISTS (SELECT 1 FROM users u WHERE u.id = OLD.created_by))
              OR (NEW.updated_by IS NULL AND OLD.updated_by IS NOT NULL AND NOT EXISTS (SELECT 1 FROM users u WHERE u.id = OLD.updated_by))
            )
            AND NEW.organization_id = OLD.organization_id
            AND NEW.lifecycle_status = OLD.lifecycle_status
          )
        )
        THEN (
          SELECT CASE
            WHEN NEW.organization_id != OLD.organization_id
            THEN RAISE(ABORT, 'Installation organization_id cannot be reassigned')
            WHEN NEW.project_id IS NOT NULL AND NOT EXISTS (
              SELECT 1 FROM worker_projects p
              WHERE p.id = NEW.project_id AND p.organization_id = NEW.organization_id
            )
            THEN RAISE(ABORT, 'Installation project_id must belong to the same organization')
            WHEN NEW.cloudflare_account_id IS NOT NULL AND NOT EXISTS (
              SELECT 1 FROM cloudflare_accounts a
              WHERE a.id = NEW.cloudflare_account_id AND a.organization_id = NEW.organization_id
            )
            THEN RAISE(ABORT, 'Installation cloudflare_account_id must belong to the same organization')
            WHEN NEW.template_id IS NOT NULL AND (NEW.template_id IS NOT OLD.template_id) AND NOT EXISTS (
              SELECT 1 FROM application_templates t
              WHERE t.id = NEW.template_id
                AND t.source_type = NEW.template_source_type
                AND (t.organization_id = NEW.organization_id OR t.organization_id IS NULL)
            )
            THEN RAISE(ABORT, 'Installation template_id reference is invalid or belongs to another organization')
            WHEN NEW.template_version_id IS NOT NULL AND (NEW.template_version_id IS NOT OLD.template_version_id) AND NOT EXISTS (
              SELECT 1 FROM application_template_versions v
              WHERE v.id = NEW.template_version_id
                AND v.template_id = NEW.template_id
                AND v.version_number = NEW.template_version_number
                AND v.checksum_sha256 = NEW.template_checksum_sha256
            )
            THEN RAISE(ABORT, 'Installation template_version_id reference or checksum is invalid')
            WHEN OLD.lifecycle_status = 'installed' AND (
              NEW.lifecycle_status != 'installed'
              OR (NEW.project_id IS NOT OLD.project_id)
              OR (NEW.deployment_id IS NOT OLD.deployment_id)
              OR (NEW.health_check_id IS NOT OLD.health_check_id)
              OR (NEW.completed_at IS NOT OLD.completed_at)
              OR (NEW.cancelled_at IS NOT OLD.cancelled_at)
            )
            THEN RAISE(ABORT, 'Completed installations are terminal and cannot transition backward or alter completion records')
            WHEN OLD.lifecycle_status = 'cancelled' AND (
              NEW.lifecycle_status != 'cancelled'
              OR (NEW.cancelled_at IS NOT OLD.cancelled_at)
            )
            THEN RAISE(ABORT, 'Cancelled installations are terminal and cannot be reopened')
            WHEN OLD.lifecycle_status = 'draft' AND NEW.lifecycle_status NOT IN (
              'draft', 'configuring', 'validation_pending', 'ready_for_review', 'awaiting_confirmation',
              'provisioning', 'building', 'failed', 'cancelled'
            )
            THEN RAISE(ABORT, 'Invalid installation lifecycle transition from draft')
            WHEN OLD.lifecycle_status IN ('configuring', 'validation_pending', 'ready_for_review', 'awaiting_confirmation')
              AND NEW.lifecycle_status NOT IN (
                'configuring', 'validation_pending', 'ready_for_review', 'awaiting_confirmation',
                'provisioning', 'building', 'failed', 'cancelled'
              )
            THEN RAISE(ABORT, 'Invalid installation lifecycle transition from pre-execution state')
            WHEN OLD.lifecycle_status = 'provisioning' AND NEW.lifecycle_status NOT IN (
              'provisioning', 'building', 'partially_installed', 'failed', 'cancelled'
            )
            THEN RAISE(ABORT, 'Invalid installation lifecycle transition from provisioning')
            WHEN OLD.lifecycle_status = 'building' AND NEW.lifecycle_status NOT IN (
              'building', 'deploying', 'partially_installed', 'failed', 'cancelled'
            )
            THEN RAISE(ABORT, 'Invalid installation lifecycle transition from building')
            WHEN OLD.lifecycle_status = 'deploying' AND NEW.lifecycle_status NOT IN (
              'deploying', 'verifying', 'installed', 'partially_installed', 'failed', 'cancelled'
            )
            THEN RAISE(ABORT, 'Invalid installation lifecycle transition from deploying')
            WHEN OLD.lifecycle_status = 'verifying' AND NEW.lifecycle_status NOT IN (
              'verifying', 'installed', 'partially_installed', 'failed', 'cancelled'
            )
            THEN RAISE(ABORT, 'Invalid installation lifecycle transition from verifying')
            WHEN OLD.lifecycle_status IN ('partially_installed', 'failed') AND NEW.lifecycle_status NOT IN (
              'configuring', 'validation_pending', 'ready_for_review', 'awaiting_confirmation',
              'provisioning', 'building', 'deploying', 'verifying', 'installed',
              'partially_installed', 'failed', 'cancelled'
            )
            THEN RAISE(ABORT, 'Invalid installation lifecycle transition from recovery state')
            WHEN NEW.lifecycle_status = 'installed' AND (
              NEW.project_id IS NULL
              OR NEW.completed_at IS NULL
              OR NEW.deployment_id IS NULL
              OR NEW.health_check_id IS NULL
              OR NOT EXISTS (
                SELECT 1 FROM deployments d
                WHERE d.id = NEW.deployment_id
                  AND d.organization_id = NEW.organization_id
                  AND d.project_id = NEW.project_id
                  AND d.status = 'Success'
              )
              OR NOT EXISTS (
                SELECT 1 FROM application_health_checks hc
                WHERE hc.id = NEW.health_check_id
                  AND hc.organization_id = NEW.organization_id
                  AND hc.project_id = NEW.project_id
                  AND hc.check_status = 'succeeded'
              )
            )
            THEN RAISE(ABORT, 'Cannot mark installation as installed without a successful deployment and succeeded health check')
          END
        )
      END;
    END`,
  `CREATE TRIGGER IF NOT EXISTS trg_app_install_secrets_validate_insert
    BEFORE INSERT ON application_installation_secrets
    BEGIN
      SELECT CASE
        WHEN NOT EXISTS (
          SELECT 1 FROM application_installations i
          WHERE i.id = NEW.installation_id
            AND i.organization_id = NEW.organization_id
        )
        THEN RAISE(ABORT, 'Staged secret must reference an installation in the same organization')
      END;
    END`,
  `CREATE TRIGGER IF NOT EXISTS trg_app_install_secrets_validate_update
    BEFORE UPDATE ON application_installation_secrets
    BEGIN
      SELECT CASE
        WHEN NEW.organization_id != OLD.organization_id
          OR NEW.installation_id != OLD.installation_id
          OR NOT EXISTS (
            SELECT 1 FROM application_installations i
            WHERE i.id = NEW.installation_id
              AND i.organization_id = NEW.organization_id
          )
        THEN RAISE(ABORT, 'Staged secret cannot be reassigned to another installation or organization')
      END;
    END`,
  `CREATE TRIGGER IF NOT EXISTS trg_app_install_events_validate_insert
    BEFORE INSERT ON application_installation_events
    BEGIN
      SELECT CASE
        WHEN NOT EXISTS (
          SELECT 1 FROM application_installations i
          WHERE i.id = NEW.installation_id
            AND i.organization_id = NEW.organization_id
        )
        THEN RAISE(ABORT, 'Installation event must reference an installation in the same organization')
      END;
    END`,
  `CREATE TRIGGER IF NOT EXISTS trg_app_install_events_immutable_update
    BEFORE UPDATE ON application_installation_events
    WHEN NOT (
      NEW.actor_user_id IS NULL
      AND OLD.actor_user_id IS NOT NULL
      AND NOT EXISTS (SELECT 1 FROM users u WHERE u.id = OLD.actor_user_id)
      AND NEW.id = OLD.id
      AND NEW.organization_id = OLD.organization_id
      AND NEW.installation_id = OLD.installation_id
      AND NEW.event_type = OLD.event_type
      AND (NEW.from_status IS OLD.from_status)
      AND (NEW.to_status IS OLD.to_status)
      AND (NEW.step_number IS OLD.step_number)
      AND NEW.status = OLD.status
      AND NEW.summary = OLD.summary
      AND NEW.details_json = OLD.details_json
      AND NEW.created_at = OLD.created_at
    )
    BEGIN
      SELECT RAISE(ABORT, 'Installation lifecycle events are append-only and cannot be modified');
    END`,
  `CREATE TRIGGER IF NOT EXISTS trg_app_install_events_immutable_delete
    BEFORE DELETE ON application_installation_events
    WHEN EXISTS (
      SELECT 1 FROM application_installations i
      WHERE i.id = OLD.installation_id
    ) AND EXISTS (
      SELECT 1 FROM organizations o
      WHERE o.id = OLD.organization_id
    )
    BEGIN
      SELECT RAISE(ABORT, 'Installation lifecycle events cannot be deleted while the installation exists');
    END`,
];

async function ensureMigrationTrackingMetadata(db: D1DatabaseLike): Promise<void> {
  await db
    .prepare(
      `CREATE TABLE IF NOT EXISTS _wm_migrations (
        name TEXT PRIMARY KEY,
        applied_at TEXT NOT NULL
      )`
    )
    .run();
  await ensureColumnExists(db, '_wm_migrations', 'checksum', 'checksum TEXT');
  await ensureColumnExists(db, '_wm_migrations', 'status', "status TEXT NOT NULL DEFAULT 'applied'");
  await ensureColumnExists(db, '_wm_migrations', 'error_message', 'error_message TEXT');
  await db
    .prepare(
      `CREATE TABLE IF NOT EXISTS _wm_migration_locks (
        id TEXT PRIMARY KEY,
        holder_id TEXT NOT NULL,
        acquired_at TEXT NOT NULL,
        expires_at TEXT NOT NULL
      )`
    )
    .run();
}

async function acquireMigrationLock(db: D1DatabaseLike, holderId: string): Promise<boolean> {
  const lockId = 'schema_migration_lock';
  const now = new Date();
  const nowIso = now.toISOString();
  const expiresIso = new Date(now.getTime() + 60_000).toISOString();

  await db
    .prepare(`DELETE FROM _wm_migration_locks WHERE id = ? AND expires_at <= ?`)
    .bind(lockId, nowIso)
    .run();

  const res = await db
    .prepare(
      `INSERT OR IGNORE INTO _wm_migration_locks (id, holder_id, acquired_at, expires_at)
       VALUES (?, ?, ?, ?)`
    )
    .bind(lockId, holderId, nowIso, expiresIso)
    .run();

  return Number(res.meta?.changes ?? 0) > 0;
}

async function releaseMigrationLock(db: D1DatabaseLike, holderId: string): Promise<void> {
  await db
    .prepare(`DELETE FROM _wm_migration_locks WHERE id = 'schema_migration_lock' AND holder_id = ?`)
    .bind(holderId)
    .run()
    .catch(() => undefined);
}

async function recordMigrationOutcome(
  db: D1DatabaseLike,
  name: string,
  appliedAt: string,
  checksumInput: unknown,
  status: 'applied' | 'failed',
  errorMessage: string | null
): Promise<void> {
  const checksum = sha256Hex(JSON.stringify(checksumInput));
  await db
    .prepare(
      `INSERT INTO _wm_migrations (name, applied_at, checksum, status, error_message)
       VALUES (?, ?, ?, ?, ?)
       ON CONFLICT(name) DO UPDATE SET
         applied_at = excluded.applied_at,
         checksum = excluded.checksum,
         status = excluded.status,
         error_message = excluded.error_message`
    )
    .bind(name, appliedAt, checksum, status, errorMessage)
    .run();
}

export async function getSchemaMigrationStatus(db: D1DatabaseLike): Promise<{
  required: readonly string[];
  applied: string[];
  missing: string[];
}> {
  const [wmTable, d1Table] = await Promise.all([
    db
      .prepare(`SELECT name FROM sqlite_master WHERE type = 'table' AND name = '_wm_migrations'`)
      .first<{ name: string }>(),
    db
      .prepare(`SELECT name FROM sqlite_master WHERE type = 'table' AND name = 'd1_migrations'`)
      .first<{ name: string }>(),
  ]);

  if (!wmTable && !d1Table) {
    return {
      required: REQUIRED_MIGRATIONS,
      applied: [],
      missing: [...REQUIRED_MIGRATIONS],
    };
  }

  const appliedSet = new Set<string>();
  const failedSet = new Set<string>();

  if (wmTable) {
    const info = await db.prepare(`PRAGMA table_info(_wm_migrations)`).all<{ name: string }>();
    const hasStatus = info.results.some((c) => c.name === 'status');
    const rows = hasStatus
      ? await db.prepare(`SELECT name, status FROM _wm_migrations`).all<{ name: string; status?: string }>()
      : await db.prepare(`SELECT name FROM _wm_migrations`).all<{ name: string; status?: string }>();

    for (const r of rows.results) {
      if (hasStatus && r.status != null && r.status !== 'applied') {
        failedSet.add(r.name);
      } else {
        appliedSet.add(r.name);
      }
    }
  }

  if (d1Table) {
    const d1Rows = await db.prepare(`SELECT name FROM d1_migrations`).all<{ name: string }>();
    for (const r of d1Rows.results) {
      if (!failedSet.has(r.name)) {
        appliedSet.add(r.name);
      }
    }
  }

  for (const failed of failedSet) {
    appliedSet.delete(failed);
  }

  const missing = REQUIRED_MIGRATIONS.filter((m) => !appliedSet.has(m));
  return {
    required: REQUIRED_MIGRATIONS,
    applied: REQUIRED_MIGRATIONS.filter((m) => appliedSet.has(m)),
    missing,
  };
}

async function performBootstrap(
  db: D1DatabaseLike,
  options?: { disableRuntimeMutations?: boolean }
): Promise<void> {
  if (options?.disableRuntimeMutations) {
    const status = await getSchemaMigrationStatus(db);
    if (status.missing.length > 0) {
      throw new D1SchemaNotReadyError(
        `Runtime migrations are disabled (DISABLE_RUNTIME_MIGRATIONS=true), and database is missing required migrations: ${status.missing.join(', ')}. Run wrangler d1 migrations apply first.`,
        status
      );
    }
    return;
  }

  await ensureMigrationTrackingMetadata(db);

  const preCheck = await getSchemaMigrationStatus(db);
  if (preCheck.missing.length === 0) {
    return;
  }

  const holderId = generateUuid();
  let acquired = false;
  for (let attempt = 0; attempt < 5; attempt++) {
    acquired = await acquireMigrationLock(db, holderId);
    if (acquired) break;
    await new Promise((resolve) => setTimeout(resolve, 150));
    const recheck = await getSchemaMigrationStatus(db);
    if (recheck.missing.length === 0) {
      return;
    }
  }

  if (!acquired) {
    throw new Error('Could not acquire D1 migration lock; another isolate is applying schema updates.');
  }

  try {
    const existingStatus = await getSchemaMigrationStatus(db);
    const applied = new Set(existingStatus.applied);

    if (existingStatus.missing.length === 0) {
      return;
    }

    const now = new Date().toISOString();

    const executeMigrationStep = async (
      name: string,
      checksumSeed: unknown,
      fn: () => Promise<void>
    ): Promise<void> => {
      if (applied.has(name)) return;
      try {
        await fn();
        await recordMigrationOutcome(db, name, now, checksumSeed, 'applied', null);
      } catch (err) {
        const msg = err instanceof Error ? err.message : String(err);
        await recordMigrationOutcome(db, name, now, checksumSeed, 'failed', msg).catch(() => undefined);
        throw err;
      }
    };

    await executeMigrationStep('0001_initial.sql', MIGRATION_0001_STATEMENTS, async () => {
      await runStatements(db, MIGRATION_0001_STATEMENTS);
    });

    await executeMigrationStep('0002_worker_proxy.sql', MIGRATION_0002_TABLES, async () => {
      await ensureColumnExists(db, 'cloudflare_accounts', 'workers_dev_subdomain', 'workers_dev_subdomain TEXT');
      await ensureColumnExists(db, 'account_worker_inventory', 'workers_dev_url', 'workers_dev_url TEXT');
      await ensureColumnExists(
        db,
        'account_worker_inventory',
        'workers_dev_enabled',
        'workers_dev_enabled INTEGER NOT NULL DEFAULT 0'
      );
      await ensureColumnExists(
        db,
        'account_worker_inventory',
        'proxy_status',
        "proxy_status TEXT NOT NULL DEFAULT 'unconfigured'"
      );
      await ensureColumnExists(db, 'deployments', 'workers_dev_url', 'workers_dev_url TEXT');
      await runStatements(db, MIGRATION_0002_TABLES);
    });

    await executeMigrationStep('0003_proxy_operations_and_metrics.sql', MIGRATION_0003_TABLES, async () => {
      await ensureColumnExists(
        db,
        'worker_proxy_mappings',
        'operation_status',
        "operation_status TEXT NOT NULL DEFAULT 'Active'"
      );
      await runStatements(db, MIGRATION_0003_TABLES);
    });

    await executeMigrationStep('0004_platform_extensions.sql', MIGRATION_0004_TABLES, async () => {
      await ensureColumnExists(
        db,
        'worker_proxy_mappings',
        'gateway_policy_json',
        "gateway_policy_json TEXT NOT NULL DEFAULT '{}'"
      );
      await ensureColumnExists(db, 'worker_proxy_mappings', 'jwt_secret_encrypted', 'jwt_secret_encrypted TEXT');
      await ensureColumnExists(db, 'worker_proxy_mappings', 'jwt_secret_iv', 'jwt_secret_iv TEXT');
      await runStatements(db, MIGRATION_0004_TABLES);
    });

    await executeMigrationStep('0005_identity_and_rbac.sql', MIGRATION_0005_TABLES, async () => {
      const memberInfo = await db.prepare(`PRAGMA table_info(organization_members)`).all<{ name: string }>();
      const hasCustomPerms = memberInfo.results.some((col) => col.name === 'custom_permissions_json');
      const memberMaster = await db
        .prepare(`SELECT sql FROM sqlite_master WHERE type = 'table' AND name = 'organization_members'`)
        .first<{ sql: string | null }>();
      const hasOperatorRole = Boolean(memberMaster?.sql && /'operator'/i.test(memberMaster.sql));
      if (!hasCustomPerms || !hasOperatorRole) {
        const permExpr = hasCustomPerms ? `COALESCE(NULLIF(TRIM(custom_permissions_json), ''), '{}')` : `'{}'`;
        await runStatements(db, [
          `CREATE TABLE _mig0005_expected (expected_count INTEGER NOT NULL)`,
          `INSERT INTO _mig0005_expected (expected_count) SELECT COUNT(*) FROM organization_members`,
          `CREATE TABLE organization_members_new (
            id TEXT PRIMARY KEY,
            organization_id TEXT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
            user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
            role TEXT NOT NULL CHECK (role IN ('super_admin', 'org_admin', 'developer', 'operator', 'viewer')),
            custom_permissions_json TEXT NOT NULL DEFAULT '{}',
            invited_by TEXT REFERENCES users(id) ON DELETE SET NULL,
            created_at TEXT NOT NULL,
            updated_at TEXT NOT NULL,
            UNIQUE(organization_id, user_id)
          )`,
          `INSERT INTO organization_members_new (id, organization_id, user_id, role, custom_permissions_json, invited_by, created_at, updated_at)
           SELECT id, organization_id, user_id, role, ${permExpr}, invited_by, created_at, updated_at FROM organization_members`,
          `CREATE TABLE _mig0005_verify (
            check_name TEXT NOT NULL,
            expected_count INTEGER NOT NULL,
            actual_count INTEGER NOT NULL,
            CHECK (actual_count = expected_count)
          )`,
          `INSERT INTO _mig0005_verify (check_name, expected_count, actual_count)
           SELECT 'pre_drop_copy', (SELECT expected_count FROM _mig0005_expected), (SELECT COUNT(*) FROM organization_members_new)`,
          `DROP TABLE organization_members`,
          `ALTER TABLE organization_members_new RENAME TO organization_members`,
          `CREATE INDEX IF NOT EXISTS idx_org_members_org ON organization_members(organization_id)`,
          `CREATE INDEX IF NOT EXISTS idx_org_members_user ON organization_members(user_id)`,
          `INSERT INTO _mig0005_verify (check_name, expected_count, actual_count)
           SELECT 'post_rename_members', (SELECT expected_count FROM _mig0005_expected), (SELECT COUNT(*) FROM organization_members)`,
          `DROP TABLE _mig0005_verify`,
          `DROP TABLE _mig0005_expected`,
        ]);
      }
      await ensureColumnExists(db, 'users', 'failed_login_attempts', 'failed_login_attempts INTEGER NOT NULL DEFAULT 0');
      await ensureColumnExists(db, 'users', 'locked_until', 'locked_until TEXT');
      await ensureColumnExists(db, 'users', 'email_verified_at', 'email_verified_at TEXT');
      await ensureColumnExists(db, 'users', 'password_updated_at', 'password_updated_at TEXT');
      await ensureColumnExists(db, 'sessions', 'last_active_at', 'last_active_at TEXT');
      await ensureColumnExists(db, 'sessions', 'idle_expires_at', 'idle_expires_at TEXT');
      await ensureColumnExists(db, 'sessions', 'mfa_verified', 'mfa_verified INTEGER NOT NULL DEFAULT 1');
      await ensureColumnExists(db, 'sessions', 'device_label', 'device_label TEXT');
      await ensureColumnExists(db, 'sessions', 'auth_method', "auth_method TEXT NOT NULL DEFAULT 'password'");
      await ensureColumnExists(db, 'cloudflare_accounts', 'alias', 'alias TEXT');
      await ensureColumnExists(db, 'cloudflare_accounts', 'labels_json', "labels_json TEXT NOT NULL DEFAULT '[]'");
      await ensureColumnExists(db, 'cloudflare_accounts', 'account_group', 'account_group TEXT');
      await ensureColumnExists(db, 'cloudflare_accounts', 'is_default', 'is_default INTEGER NOT NULL DEFAULT 0');
      await runStatements(db, MIGRATION_0005_TABLES);
    });

    await executeMigrationStep('0006_rate_limits.sql', MIGRATION_0006_TABLES, async () => {
      await runStatements(db, MIGRATION_0006_TABLES);
    });

    await executeMigrationStep('0007_jwt_rotation.sql', ['jwt_prev_secret_encrypted', 'jwt_prev_secret_iv'], async () => {
      await ensureColumnExists(db, 'worker_proxy_mappings', 'jwt_prev_secret_encrypted', 'jwt_prev_secret_encrypted TEXT');
      await ensureColumnExists(db, 'worker_proxy_mappings', 'jwt_prev_secret_iv', 'jwt_prev_secret_iv TEXT');
    });

    await executeMigrationStep('0008_auth_retention_indexes.sql', MIGRATION_0008_STATEMENTS, async () => {
      await runStatements(db, MIGRATION_0008_STATEMENTS);
    });

    await executeMigrationStep('0009_webauthn_challenge_policy.sql', ['webauthn_challenges.user_verification'], async () => {
      await ensureColumnExists(
        db,
        'webauthn_challenges',
        'user_verification',
        "user_verification TEXT NOT NULL DEFAULT 'preferred'"
      );
    });

    await executeMigrationStep('0010_deployment_reliability.sql', MIGRATION_0010_TABLES, async () => {
      await runStatements(db, MIGRATION_0010_TABLES);
    });

    await executeMigrationStep('0011_queue_leases_and_attempts.sql', MIGRATION_0011_TABLES, async () => {
      await ensureColumnExists(db, 'deployments', 'lease_owner', 'lease_owner TEXT');
      await ensureColumnExists(db, 'deployments', 'lease_expires_at', 'lease_expires_at TEXT');
      await ensureColumnExists(db, 'deployments', 'queue_status', "queue_status TEXT NOT NULL DEFAULT 'queued'");
      await ensureColumnExists(db, 'deployments', 'last_error_at', 'last_error_at TEXT');
      await ensureColumnExists(db, 'deployments', 'next_retry_at', 'next_retry_at TEXT');
      await runStatements(db, MIGRATION_0011_TABLES);
    });

    await executeMigrationStep('0012_security_and_reliability_hardening.sql', MIGRATION_0012_TABLES, async () => {
      await ensureColumnExists(db, 'git_webhook_deliveries', 'outcome_json', 'outcome_json TEXT');
      await ensureColumnExists(db, 'git_webhook_deliveries', 'http_status', 'http_status INTEGER');
      await ensureColumnExists(db, 'users', 'totp_last_counter', 'totp_last_counter INTEGER');
      await ensureColumnExists(db, 'organizations', 'ai_enabled', 'ai_enabled INTEGER NOT NULL DEFAULT 1');
      await ensureColumnExists(db, 'deployments', 'cf_etag', 'cf_etag TEXT');
      await ensureColumnExists(db, 'deployment_versions', 'cf_etag', 'cf_etag TEXT');
      await ensureColumnExists(db, 'deployment_versions', 'effective_manifest_json', 'effective_manifest_json TEXT');
      await ensureColumnExists(db, 'cloudflare_accounts', 'last_attempted_sync_at', 'last_attempted_sync_at TEXT');
      await ensureColumnExists(db, 'cloudflare_accounts', 'last_successful_sync_at', 'last_successful_sync_at TEXT');
      await ensureColumnExists(db, 'cloudflare_accounts', 'sync_partial_error', 'sync_partial_error TEXT');
      await runStatements(db, MIGRATION_0012_TABLES);
    });

    await executeMigrationStep('0013_platform_integrations.sql', MIGRATION_0013_TABLES, async () => {
      await ensureColumnExists(db, 'cloudflare_accounts', 'oauth_redirect_uri', 'oauth_redirect_uri TEXT');
      await ensureColumnExists(db, 'cloudflare_accounts', 'granted_scopes_json', 'granted_scopes_json TEXT');
      await ensureColumnExists(db, 'cloudflare_accounts', 'permission_probe_json', 'permission_probe_json TEXT');
      await ensureColumnExists(db, 'cloudflare_accounts', 'last_permission_check_at', 'last_permission_check_at TEXT');
      await ensureColumnExists(db, 'cloudflare_accounts', 'selected_accounts_json', 'selected_accounts_json TEXT');
      await runStatements(db, MIGRATION_0013_TABLES);
    });

    await executeMigrationStep('0014_central_broker_integration.sql', MIGRATION_0014_TABLES, async () => {
      await runStatements(db, MIGRATION_0014_TABLES);
      await ensureColumnExists(db, 'cloudflare_accounts', 'connection_origin', "connection_origin TEXT NOT NULL DEFAULT 'direct'");
      await ensureColumnExists(db, 'cloudflare_accounts', 'broker_installation_id', 'broker_installation_id TEXT');
      await ensureColumnExists(db, 'cloudflare_accounts', 'cloudflare_sub', 'cloudflare_sub TEXT');
      await ensureColumnExists(db, 'cloudflare_accounts', 'requested_scopes_json', 'requested_scopes_json TEXT');
      await ensureColumnExists(db, 'cloudflare_accounts', 'missing_scopes_json', 'missing_scopes_json TEXT');
      await ensureColumnExists(db, 'cloudflare_accounts', 'requested_capabilities_json', 'requested_capabilities_json TEXT');
      await ensureColumnExists(db, 'cloudflare_accounts', 'granted_capabilities_json', 'granted_capabilities_json TEXT');
      await ensureColumnExists(db, 'cloudflare_accounts', 'scope_grant_status', 'scope_grant_status TEXT');
      await ensureColumnExists(db, 'cloudflare_accounts', 'upstream_revocation_status', 'upstream_revocation_status TEXT');
      await ensureColumnExists(db, 'cloudflare_accounts', 'upstream_revoked_at', 'upstream_revoked_at TEXT');
      await ensureColumnExists(db, 'cloudflare_accounts', 'upstream_revocation_error', 'upstream_revocation_error TEXT');
      await db.prepare(`UPDATE cloudflare_accounts SET connection_origin = 'api_token' WHERE auth_type = 'api_token'`).run();
    });

    await executeMigrationStep('0015_broker_hardening.sql', MIGRATION_0015_TABLES, async () => {
      await ensureColumnExists(
        db,
        'broker_installations',
        'organization_id',
        'organization_id TEXT REFERENCES organizations(id) ON DELETE SET NULL'
      );
      await ensureColumnExists(
        db,
        'broker_installations',
        'previous_installation_secret_encrypted',
        'previous_installation_secret_encrypted TEXT'
      );
      await ensureColumnExists(
        db,
        'broker_installations',
        'previous_installation_secret_iv',
        'previous_installation_secret_iv TEXT'
      );
      await ensureColumnExists(
        db,
        'broker_installations',
        'pending_installation_secret_encrypted',
        'pending_installation_secret_encrypted TEXT'
      );
      await ensureColumnExists(
        db,
        'broker_installations',
        'pending_installation_secret_iv',
        'pending_installation_secret_iv TEXT'
      );
      await ensureColumnExists(db, 'broker_installations', 'rotation_state', "rotation_state TEXT NOT NULL DEFAULT 'idle'");
      await ensureColumnExists(db, 'broker_installations', 'rotation_started_at', 'rotation_started_at TEXT');
      await ensureColumnExists(db, 'broker_installations', 'rotation_lock_id', 'rotation_lock_id TEXT');
      await ensureColumnExists(db, 'broker_installations', 'rotation_lock_until', 'rotation_lock_until TEXT');
      await ensureColumnExists(db, 'broker_installations', 'revoked_at', 'revoked_at TEXT');
      await ensureColumnExists(
        db,
        'broker_installations',
        'deactivated_by',
        'deactivated_by TEXT REFERENCES users(id) ON DELETE SET NULL'
      );
      await ensureColumnExists(db, 'broker_installations', 'deactivation_reason', 'deactivation_reason TEXT');
      await ensureColumnExists(db, 'cloudflare_accounts', 'refresh_lock_id', 'refresh_lock_id TEXT');
      await ensureColumnExists(db, 'cloudflare_accounts', 'refresh_lock_until', 'refresh_lock_until TEXT');
      await runStatements(db, MIGRATION_0015_TABLES);
    });

    await executeMigrationStep('0016_source_blobs.sql', MIGRATION_0016_TABLES, async () => {
      await runStatements(db, MIGRATION_0016_TABLES);
    });

    await executeMigrationStep('0017_cloudflare_oauth_integrations.sql', MIGRATION_0017_TABLES, async () => {
      await ensureColumnExists(db, 'oauth_states', 'flow_source', "flow_source TEXT NOT NULL DEFAULT 'accounts'");
      await ensureColumnExists(db, 'oauth_states', 'requested_features_json', "requested_features_json TEXT NOT NULL DEFAULT '[]'");
      await ensureColumnExists(db, 'oauth_states', 'select_accounts', 'select_accounts INTEGER NOT NULL DEFAULT 0');
      await ensureColumnExists(db, 'oauth_states', 'response_mode', "response_mode TEXT NOT NULL DEFAULT 'popup'");
      await ensureColumnExists(db, 'oauth_states', 'target_connection_id', 'target_connection_id TEXT');
      await ensureColumnExists(db, 'cloudflare_accounts', 'oauth_connection_id', 'oauth_connection_id TEXT');
      await ensureColumnExists(db, 'cloudflare_accounts', 'authorized_features_json', "authorized_features_json TEXT NOT NULL DEFAULT '[]'");
      await runStatements(db, MIGRATION_0017_TABLES);
    });

    await executeMigrationStep('0018_phase1_reliability_and_reconciliation.sql', MIGRATION_0018_TABLES, async () => {
      await ensureColumnExists(db, 'cloudflare_access_configs', 'id', 'id TEXT');
      await ensureColumnExists(
        db,
        'cloudflare_access_configs',
        'enforce_admin_routes',
        'enforce_admin_routes INTEGER NOT NULL DEFAULT 0'
      );
      await ensureColumnExists(
        db,
        'cloudflare_access_configs',
        'auto_provision_users',
        'auto_provision_users INTEGER NOT NULL DEFAULT 0'
      );
      await ensureColumnExists(
        db,
        'cloudflare_access_configs',
        'created_by',
        'created_by TEXT REFERENCES users(id) ON DELETE SET NULL'
      );
      await ensureColumnExists(db, 'cloudflare_access_configs', 'created_at', 'created_at TEXT');

      await ensureColumnExists(db, 'project_git_triggers', 'encrypted_github_token', 'encrypted_github_token TEXT');
      await ensureColumnExists(db, 'project_git_triggers', 'github_token_iv', 'github_token_iv TEXT');
      await ensureColumnExists(db, 'project_git_triggers', 'last_sync_status', 'last_sync_status TEXT');
      await ensureColumnExists(db, 'project_git_triggers', 'last_sync_error', 'last_sync_error TEXT');
      await ensureColumnExists(db, 'project_git_triggers', 'last_synced_at', 'last_synced_at TEXT');
      await ensureColumnExists(db, 'project_files', 'managed_source', "managed_source TEXT NOT NULL DEFAULT 'manual'");
      await ensureColumnExists(db, 'git_webhook_deliveries', 'synced_files_count', 'synced_files_count INTEGER');
      await ensureColumnExists(db, 'git_webhook_deliveries', 'revision_id', 'revision_id TEXT');

      await ensureColumnExists(db, 'worker_canary_rollouts', 'evaluation_lock_id', 'evaluation_lock_id TEXT');
      await ensureColumnExists(db, 'worker_canary_rollouts', 'evaluation_lock_until', 'evaluation_lock_until TEXT');
      await ensureColumnExists(db, 'worker_canary_rollouts', 'last_metric_source', 'last_metric_source TEXT');
      await ensureColumnExists(db, 'worker_canary_rollouts', 'last_error_rate_percent', 'last_error_rate_percent REAL');
      await ensureColumnExists(db, 'worker_canary_rollouts', 'last_sample_count', 'last_sample_count INTEGER NOT NULL DEFAULT 0');
      await ensureColumnExists(db, 'worker_canary_rollouts', 'health_state', "health_state TEXT NOT NULL DEFAULT 'healthy'");
      await ensureColumnExists(db, 'worker_canary_rollouts', 'degradation_alert_sent_at', 'degradation_alert_sent_at TEXT');

      await ensureColumnExists(db, 'worker_proxy_mappings', 'last_health_failure_category', 'last_health_failure_category TEXT');
      await ensureColumnExists(db, 'worker_proxy_mappings', 'last_health_diagnostics_json', 'last_health_diagnostics_json TEXT');
      await ensureColumnExists(db, 'worker_proxy_mappings', 'health_check_lock_id', 'health_check_lock_id TEXT');
      await ensureColumnExists(db, 'worker_proxy_mappings', 'health_check_lock_until', 'health_check_lock_until TEXT');
      await ensureColumnExists(db, 'worker_proxy_mappings', 'unhealthy_alert_sent_at', 'unhealthy_alert_sent_at TEXT');
      await ensureColumnExists(db, 'worker_proxy_mappings', 'last_health_transition_at', 'last_health_transition_at TEXT');
      await ensureColumnExists(db, 'worker_proxy_health_checks', 'failure_category', 'failure_category TEXT');
      await ensureColumnExists(db, 'worker_proxy_health_checks', 'diagnostics_json', 'diagnostics_json TEXT');

      await runStatements(db, MIGRATION_0018_TABLES);
    });

    await executeMigrationStep('0019_phase2a_domain_management.sql', MIGRATION_0019_TABLES, async () => {
      await runStatements(db, MIGRATION_0019_TABLES);
    });

    await executeMigrationStep('0020_phase2b_security_center.sql', MIGRATION_0020_TABLES, async () => {
      await runStatements(db, MIGRATION_0020_TABLES);
    });

    await executeMigrationStep('0021_phase2c_ai_and_gateway.sql', MIGRATION_0021_TABLES, async () => {
      await runStatements(db, MIGRATION_0021_TABLES);
    });

    await executeMigrationStep('0022_phase2d_wrangler_and_provisioning.sql', MIGRATION_0022_TABLES, async () => {
      await ensureColumnExists(db, 'worker_configurations', 'config_format', "config_format TEXT NOT NULL DEFAULT 'toml'");
      await ensureColumnExists(db, 'worker_configurations', 'raw_config_text', 'raw_config_text TEXT');
      await ensureColumnExists(db, 'worker_configurations', 'preserved_unknown_json', "preserved_unknown_json TEXT NOT NULL DEFAULT '{}'");
      await ensureColumnExists(db, 'worker_configurations', 'durable_objects_json', "durable_objects_json TEXT NOT NULL DEFAULT '[]'");
      await ensureColumnExists(db, 'worker_configurations', 'do_migrations_json', "do_migrations_json TEXT NOT NULL DEFAULT '[]'");
      await ensureColumnExists(db, 'worker_configurations', 'queues_consumers_json', "queues_consumers_json TEXT NOT NULL DEFAULT '[]'");
      await ensureColumnExists(db, 'worker_configurations', 'build_config_json', "build_config_json TEXT NOT NULL DEFAULT '{}'");
      await ensureColumnExists(db, 'worker_configurations', 'assets_config_json', "assets_config_json TEXT NOT NULL DEFAULT '{}'");
      await ensureColumnExists(db, 'worker_configurations', 'validation_json', "validation_json TEXT NOT NULL DEFAULT '{}'");
      await ensureColumnExists(db, 'worker_configurations', 'last_saved_snapshot_json', 'last_saved_snapshot_json TEXT');
      await ensureColumnExists(db, 'worker_configurations', 'last_deployed_snapshot_json', 'last_deployed_snapshot_json TEXT');
      await ensureColumnExists(db, 'worker_configurations', 'last_deployed_at', 'last_deployed_at TEXT');
      await ensureColumnExists(db, 'worker_configurations', 'sync_status', "sync_status TEXT NOT NULL DEFAULT 'saved_only'");
      await ensureColumnExists(db, 'deployment_provisioning_runs', 'idempotency_key', 'idempotency_key TEXT');
      await ensureColumnExists(db, 'deployment_provisioning_runs', 'verification_json', "verification_json TEXT NOT NULL DEFAULT '{}'");
      await ensureColumnExists(db, 'deployment_provisioning_runs', 'selection_overrides_json', "selection_overrides_json TEXT NOT NULL DEFAULT '{}'");
      await runStatements(db, MIGRATION_0022_TABLES);
    });

    await executeMigrationStep('0023_phase2e_sites_apps_onboarding.sql', MIGRATION_0023_TABLES, async () => {
      await runStatements(db, MIGRATION_0023_TABLES);
    });

    await executeMigrationStep('0024_phase2f_monitoring_incidents_live_tail.sql', MIGRATION_0024_TABLES, async () => {
      await ensureColumnExists(db, 'application_health_checks', 'is_scheduled', 'is_scheduled INTEGER NOT NULL DEFAULT 0');
      await ensureColumnExists(db, 'application_health_checks', 'degraded_reason', 'degraded_reason TEXT');
      await ensureColumnExists(db, 'application_health_checks', 'tls_expires_at', 'tls_expires_at TEXT');
      await ensureColumnExists(db, 'application_health_checks', 'tls_issuer', 'tls_issuer TEXT');
      await ensureColumnExists(db, 'application_health_checks', 'response_bytes_read', 'response_bytes_read INTEGER');

      await ensureColumnExists(
        db,
        'worker_tail_sessions',
        'project_id',
        'project_id TEXT REFERENCES worker_projects(id) ON DELETE SET NULL'
      );
      await ensureColumnExists(
        db,
        'worker_tail_sessions',
        'stream_mode',
        "stream_mode TEXT NOT NULL DEFAULT 'sse_proxy'"
      );
      await ensureColumnExists(
        db,
        'worker_tail_sessions',
        'max_duration_seconds',
        'max_duration_seconds INTEGER NOT NULL DEFAULT 900'
      );
      await ensureColumnExists(
        db,
        'worker_tail_sessions',
        'filters_json',
        "filters_json TEXT NOT NULL DEFAULT '{}'"
      );
      await ensureColumnExists(db, 'worker_tail_sessions', 'last_activity_at', 'last_activity_at TEXT');
      await ensureColumnExists(db, 'worker_tail_sessions', 'closed_at', 'closed_at TEXT');
      await ensureColumnExists(
        db,
        'worker_tail_sessions',
        'events_streamed',
        'events_streamed INTEGER NOT NULL DEFAULT 0'
      );
      await ensureColumnExists(db, 'worker_tail_sessions', 'last_error', 'last_error TEXT');

      await runStatements(db, MIGRATION_0024_TABLES);
    });

    await executeMigrationStep('0025_phase2g_agency_multi_client.sql', MIGRATION_0025_TABLES, async () => {
      await ensureColumnExists(db, 'sessions', 'active_client_relationship_id', 'active_client_relationship_id TEXT');
      await ensureColumnExists(db, 'sessions', 'active_client_organization_id', 'active_client_organization_id TEXT');
      await runStatements(db, MIGRATION_0025_TABLES);
    });

    await executeMigrationStep('0026_phase2h_preview_environments.sql', MIGRATION_0026_TABLES, async () => {
      await ensureColumnExists(
        db,
        'application_health_checks',
        'preview_environment_id',
        'preview_environment_id TEXT REFERENCES preview_environments(id) ON DELETE SET NULL'
      );
      await runStatements(db, MIGRATION_0026_TABLES);
    });

    await executeMigrationStep('0027_phase2i_application_templates.sql', MIGRATION_0027_TABLES, async () => {
      await ensureColumnExists(
        db,
        'worker_projects',
        'template_id',
        'template_id TEXT REFERENCES application_templates(id) ON DELETE SET NULL'
      );
      await ensureColumnExists(
        db,
        'worker_projects',
        'template_version_id',
        'template_version_id TEXT REFERENCES application_template_versions(id) ON DELETE SET NULL'
      );
      await ensureColumnExists(db, 'worker_projects', 'template_version_number', 'template_version_number INTEGER');
      await ensureColumnExists(db, 'worker_projects', 'template_applied_at', 'template_applied_at TEXT');
      await ensureColumnExists(
        db,
        'worker_projects',
        'template_parameters_json',
        "template_parameters_json TEXT NOT NULL DEFAULT '{}'"
      );
      await runStatements(db, MIGRATION_0027_TABLES);
    });

    await executeMigrationStep('0028_phaseA_catalog_discovery.sql', MIGRATION_0028_TABLES, async () => {
      await runStatements(db, MIGRATION_0028_TABLES);
    });

    await executeMigrationStep('0029_phaseB_catalog_evaluation.sql', MIGRATION_0029_TABLES, async () => {
      await runStatements(db, MIGRATION_0029_TABLES);
    });

    await executeMigrationStep('0030_phaseB_evaluation_security_hardening.sql', MIGRATION_0030_TABLES, async () => {
      await ensureColumnExists(db, 'catalog_evaluation_runs', 'lock_expires_at', 'lock_expires_at TEXT');
      await runStatements(db, MIGRATION_0030_TABLES);
    });

    await executeMigrationStep('0031_phaseB_evaluation_delete_protection.sql', MIGRATION_0031_TABLES, async () => {
      await runStatements(db, MIGRATION_0031_TABLES);
    });

    await executeMigrationStep('0032_phaseC_catalog_curator_verification.sql', MIGRATION_0032_TABLES, async () => {
      await runStatements(db, MIGRATION_0032_TABLES);
    });

    await executeMigrationStep('0033_phaseC_catalog_verification_eligibility_triggers.sql', MIGRATION_0033_TABLES, async () => {
      await runStatements(db, MIGRATION_0033_TABLES);
    });

    await executeMigrationStep('0034_phaseD_catalog_template_promotion.sql', MIGRATION_0034_TABLES, async () => {
      const tplInfo = await db.prepare(`PRAGMA table_info(application_templates)`).all<{ name: string }>();
      const hasCatalogRepoCol = tplInfo.results.some((col) => col.name === 'catalog_repository_id');
      if (!hasCatalogRepoCol) {
        await db.prepare('PRAGMA foreign_keys = OFF').run().catch(() => undefined);
        try {
          await runStatements(db, MIGRATION_0034_REBUILD_APP_TEMPLATES);
        } finally {
          await db.prepare('PRAGMA foreign_keys = ON').run().catch(() => undefined);
        }
      }
      await ensureColumnExists(db, 'application_template_versions', 'catalog_repository_id', 'catalog_repository_id TEXT REFERENCES catalog_repositories(id) ON DELETE SET NULL');
      await ensureColumnExists(db, 'application_template_versions', 'source_commit_sha', 'source_commit_sha TEXT');
      await ensureColumnExists(db, 'application_template_versions', 'evaluation_run_id', 'evaluation_run_id TEXT');
      await ensureColumnExists(db, 'application_template_versions', 'verification_id', 'verification_id TEXT');
      await ensureColumnExists(db, 'application_template_versions', 'promotion_candidate_id', 'promotion_candidate_id TEXT');
      await ensureColumnExists(db, 'application_template_versions', 'policy_version', 'policy_version TEXT');
      await ensureColumnExists(db, 'application_template_versions', 'validator_version', 'validator_version TEXT');
      await ensureColumnExists(db, 'application_template_versions', 'build_classification', 'build_classification TEXT');
      await ensureColumnExists(db, 'application_template_versions', 'external_dependencies_json', "external_dependencies_json TEXT NOT NULL DEFAULT '[]'");
      await runStatements(db, MIGRATION_0034_TABLES);
    });

    await executeMigrationStep('0035_phaseD_integrity_closeout.sql', MIGRATION_0035_TABLES, async () => {
      await ensureColumnExists(
        db,
        'catalog_template_promotion_candidates',
        'publish_idempotency_key',
        'publish_idempotency_key TEXT'
      );
      await runStatements(db, MIGRATION_0035_TABLES);
    });

    await executeMigrationStep('0036_phaseE_guided_installations.sql', MIGRATION_0036_TABLES, async () => {
      await runStatements(db, MIGRATION_0036_TABLES);
    });

    await executeMigrationStep('0037_phaseE_integrity_closeout.sql', MIGRATION_0037_TABLES, async () => {
      await runStatements(db, MIGRATION_0037_TABLES);
    });
  } finally {
    await releaseMigrationLock(db, holderId);
  }
}

/**
 * Ensures an auto-provisioned Cloudflare D1 database has all FlareOS tables and
 * migrations applied on first isolate boot, unless DISABLE_RUNTIME_MIGRATIONS=true
 * (in which case it fails closed if any required migration is missing).
 */
export async function ensureD1SchemaBootstrapped(
  db: D1DatabaseLike,
  options?: { disableRuntimeMutations?: boolean }
): Promise<void> {
  if (!options?.disableRuntimeMutations) {
    const cached = bootstrapPromises.get(db as object);
    if (cached) {
      return cached;
    }
  }
  const promise = performBootstrap(db, options).catch((err) => {
    bootstrapPromises.delete(db as object);
    throw err;
  });
  if (!options?.disableRuntimeMutations) {
    bootstrapPromises.set(db as object, promise);
  }
  return promise;
}

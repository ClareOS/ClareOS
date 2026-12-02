import {
  deleteDnsRecord,
  isHostnameWithinZone,
} from '../../integrations/cloudflare/dns';
import { deleteWorkerScript } from '../../integrations/cloudflare/workers';
import {
  isPrivateOrLoopbackHost,
  isValidPublicHostname,
  normalizeHostname,
} from '../../proxy-worker/proxy-config';
import { CloudflareApiClient, CloudflareApiException } from '../cloudflare-api';
import { generateUuid, redactSecrets, sha256Hex } from '../crypto';
import { recordAuditLog } from '../security';
import { hasPermission, type AuthContext, type WorkerEnv } from '../types';
import {
  executeBuildRun,
  getBuildRunnerConfig,
  inspectProjectBuildManifest,
  listBuildRuns,
  type BuildManifestInspection,
  type BuildRunRecord,
  type BuildRunnerPublicConfig,
} from './build-execution';
import { resolveAccountToken, type CloudflareAccountRow } from './credentials';
import { createDeploymentBatch, processDeploymentJob } from './deployment-engine';
import { executeWebsiteHealthProbe, type WebsiteHealthProbeResult } from './monitoring-incidents-service';
import { createProjectRevisionSnapshot, saveProjectBinding, validateProjectSource, type SnapshotPackage } from './projects';
import {
  detectWranglerFormat,
  parseWranglerConfig,
  validateNormalizedWranglerConfig,
  type WranglerAssetsConfig,
  type WranglerBuildConfig,
} from './wrangler-parser';

export type PreviewEnvironmentStatus =
  | 'pending'
  | 'provisioning'
  | 'building'
  | 'deploying'
  | 'ready'
  | 'failed'
  | 'expired'
  | 'deleting'
  | 'deleted'
  | 'unavailable';

export type PreviewRoutingMode = 'workers_dev' | 'custom_domain' | 'worker_route';
export type PreviewOwnershipMode = 'preview_owned' | 'shared_approved';
export type PreviewResourceCleanupStatus = 'active' | 'cleaned' | 'preserved_shared' | 'cleanup_failed';

export interface PreviewConfigOverrides {
  compatibilityDate?: string | null;
  compatibilityFlags?: string[] | null;
  observabilityEnabled?: boolean | null;
  vars?: Record<string, string>;
  removedVars?: string[];
  buildCommand?: string | null;
  outputDirectory?: string | null;
}

export interface SharedResourceApprovalEntry {
  mode: PreviewOwnershipMode;
  approved: boolean;
  resourceId?: string | null;
  resourceName?: string | null;
  approvedBy?: string | null;
  approvedAt?: string | null;
  reason?: string | null;
}

export interface PreviewEnvironmentRecord {
  id: string;
  organizationId: string;
  projectId: string;
  projectName?: string;
  projectSlug?: string;
  slug: string;
  name: string;
  environmentName: string;
  targetScriptName: string;
  cloudflareAccountId: string;
  accountName?: string;
  cfAccountId?: string;
  sourceRevisionId: string | null;
  sourceRevisionNumber?: number | null;
  effectiveRevisionId: string | null;
  deployedRevisionId: string | null;
  deployedRevisionNumber?: number | null;
  gitRef: string | null;
  gitCommitSha: string | null;
  lastBuildRunId: string | null;
  lastProvisioningRunId: string | null;
  lastDeploymentBatchId: string | null;
  lastDeploymentId: string | null;
  status: PreviewEnvironmentStatus;
  lifecycleStep: string;
  statusMessage: string | null;
  requiresConfirmation: boolean;
  confirmedBy: string | null;
  confirmedAt: string | null;
  confirmationDigest: string | null;
  configOverrides: PreviewConfigOverrides;
  sharedResourceApprovals: Record<string, SharedResourceApprovalEntry>;
  authorizedSecretReuse: string[];
  routingMode: PreviewRoutingMode;
  previewUrl: string | null;
  previewUrlSource: 'workers_dev' | 'custom_domain' | 'worker_route' | 'unavailable' | null;
  previewHostname: string | null;
  previewRoutePattern: string | null;
  cfZoneId: string | null;
  cfRouteId: string | null;
  cfCustomDomainId: string | null;
  dnsRecordId: string | null;
  routingStatus: 'not_configured' | 'active' | 'pending' | 'failed' | 'unavailable';
  routingError: string | null;
  healthStatus: 'not_run' | 'succeeded' | 'failed' | 'unavailable';
  lastHealthCheckId: string | null;
  lastHealthCheckedAt: string | null;
  cleanupStatus: 'not_needed' | 'pending' | 'in_progress' | 'completed' | 'cleanup_failed';
  cleanupAttempts: number;
  lastCleanupError: string | null;
  ttlHours: number;
  lastActivityAt: string;
  expiresAt: string;
  expiredAt: string | null;
  deletedAt: string | null;
  createdBy: string | null;
  updatedBy: string | null;
  createdAt: string;
  updatedAt: string;
}

export interface PreviewEnvironmentResourceRecord {
  id: string;
  previewEnvironmentId: string;
  bindingName: string;
  bindingType:
    | 'd1'
    | 'kv_namespace'
    | 'r2_bucket'
    | 'queue'
    | 'durable_object_namespace'
    | 'service'
    | 'worker_script'
    | 'worker_route'
    | 'custom_domain'
    | 'dns_record';
  resourceId: string;
  resourceName: string;
  cfZoneId: string | null;
  ownershipMode: PreviewOwnershipMode;
  provisionedByPreviewId: string | null;
  cleanupStatus: PreviewResourceCleanupStatus;
  cleanupError: string | null;
  cleanedAt: string | null;
  createdAt: string;
  updatedAt: string;
}

export interface PreviewEnvironmentEventRecord {
  id: string;
  previewEnvironmentId: string;
  eventType: string;
  status: 'info' | 'success' | 'warning' | 'error';
  message: string;
  metadata: Record<string, unknown>;
  actorUserId: string | null;
  actorEmail?: string | null;
  actorName?: string | null;
  createdAt: string;
}

export interface PreviewConfigDiffReport {
  previewId: string;
  sourceRevisionId: string | null;
  sourceRevisionNumber: number | null;
  deployedRevisionId: string | null;
  revisionDrift: boolean;
  runtime: {
    mainModule: string;
    productionCompatibilityDate: string;
    previewCompatibilityDate: string;
    compatibilityDateChanged: boolean;
    productionCompatibilityFlags: string[];
    previewCompatibilityFlags: string[];
    compatibilityFlagsChanged: boolean;
    productionObservabilityEnabled: boolean;
    previewObservabilityEnabled: boolean;
    observabilityChanged: boolean;
  };
  variables: Array<{
    name: string;
    productionValue: string | null;
    previewValue: string | null;
    source: 'inherited' | 'overridden' | 'preview_only' | 'removed';
  }>;
  secrets: Array<{
    name: string;
    productionConfigured: boolean;
    previewOverrideConfigured: boolean;
    authorizedReuse: boolean;
    isolationStatus: 'isolated_excluded' | 'preview_override' | 'authorized_reuse' | 'preview_only';
    warning: string | null;
  }>;
  bindings: Array<{
    bindingName: string;
    bindingType: string;
    productionResourceId: string | null;
    plannedMode: PreviewOwnershipMode;
    plannedResourceId: string | null;
    plannedResourceName: string;
    approved: boolean;
    requiresExplicitApproval: boolean;
    isolationSummary: string;
    riskWarning: string | null;
  }>;
}

export interface PreviewDeploymentPlan {
  previewId: string;
  canConfirmDeploy: boolean;
  confirmationDigest: string;
  requiresConfirmation: boolean;
  blockers: string[];
  warnings: string[];
  account: {
    id: string;
    accountName: string;
    cfAccountId: string;
    status: string;
  };
  revision: {
    sourceRevisionId: string | null;
    sourceRevisionNumber: number | null;
    checksumSha256: string | null;
    message: string | null;
  };
  targetScriptName: string;
  environmentName: string;
  build: {
    manifest: BuildManifestInspection;
    runner: BuildRunnerPublicConfig;
    requiresRunner: boolean;
    runnerAvailable: boolean;
  };
  resources: PreviewConfigDiffReport['bindings'];
  secrets: PreviewConfigDiffReport['secrets'];
  routing: {
    mode: PreviewRoutingMode;
    previewHostname: string | null;
    previewRoutePattern: string | null;
    cfZoneId: string | null;
    estimatedUrl: string | null;
    collisionCheckPassed: boolean;
    collisionError: string | null;
  };
}

export class PreviewServiceError extends Error {
  public readonly status: number;
  public readonly code?: string;
  public readonly details?: Record<string, unknown>;

  constructor(message: string, status = 400, code?: string, details?: Record<string, unknown>) {
    super(message);
    this.name = 'PreviewServiceError';
    this.status = status;
    this.code = code;
    this.details = details;
  }
}

const PREVIEW_SLUG_RE = /^[a-z0-9](?:[a-z0-9-]{0,30}[a-z0-9])?$/;
const PREVIEW_VAR_NAME_RE = /^[A-Z_][A-Z0-9_]{0,63}$/i;
const IDEMPOTENCY_KEY_RE = /^[a-zA-Z0-9._:-]{1,120}$/;
export const DERIVED_PREVIEW_REVISION_RE = /^Preview "[^"]+" derived from r\d+$/;

function safeJsonParse<T>(raw: string | null | undefined, fallback: T): T {
  if (!raw) return fallback;
  try {
    return JSON.parse(raw) as T;
  } catch {
    return fallback;
  }
}

export function sanitizePreviewSlug(rawInput: string): string {
  const normalized = rawInput
    .trim()
    .toLowerCase()
    .replace(/[^a-z0-9-]+/g, '-')
    .replace(/-+/g, '-')
    .replace(/^-+|-+$/g, '')
    .slice(0, 32)
    .replace(/-+$/, '');

  if (!normalized || normalized.length < 2 || !PREVIEW_SLUG_RE.test(normalized)) {
    throw new PreviewServiceError(
      'Preview slug must be 2–32 characters of lowercase letters, numbers, or hyphens.',
      400,
      'INVALID_PREVIEW_SLUG'
    );
  }
  if (normalized === 'production' || normalized === 'all') {
    throw new PreviewServiceError('Preview slug cannot be "production" or "all".', 400, 'RESERVED_PREVIEW_NAME');
  }
  return normalized;
}

export function derivePreviewEnvironmentName(slug: string): string {
  const envName = `preview-${slug}`;
  if (envName.toLowerCase() === 'production' || envName.toLowerCase() === 'all') {
    throw new PreviewServiceError('Invalid preview environment name', 400);
  }
  return envName;
}

export function derivePreviewScriptName(projectSlug: string, previewSlug: string): string {
  const cleanProject = projectSlug
    .trim()
    .toLowerCase()
    .replace(/[^a-z0-9-]+/g, '-')
    .replace(/-+/g, '-')
    .replace(/^-+|-+$/g, '');
  const suffix = `-preview-${previewSlug}`;
  const maxProjectLen = Math.max(4, 58 - suffix.length);
  const candidate = `${cleanProject.slice(0, maxProjectLen).replace(/-+$/, '')}${suffix}`;
  if (candidate.toLowerCase() === cleanProject.toLowerCase()) {
    throw new PreviewServiceError('Preview script name must be distinct from the production Worker script.', 409);
  }
  return candidate;
}

function buildIsolatedResourceName(projectSlug: string, bindingName: string, previewEnvName: string): string {
  const p = projectSlug.toLowerCase().replace(/[^a-z0-9-]+/g, '-').replace(/-+/g, '-').replace(/^-|-$/g, '');
  const b = bindingName.toLowerCase().replace(/[^a-z0-9-]+/g, '-').replace(/-+/g, '-').replace(/^-|-$/g, '');
  const e = previewEnvName.toLowerCase().replace(/[^a-z0-9-]+/g, '-').replace(/-+/g, '-').replace(/^-|-$/g, '');
  return `${p}-${b}-${e}`.replace(/-+/g, '-').slice(0, 60).replace(/-$/, '');
}

function mapPreviewRow(row: Record<string, unknown>): PreviewEnvironmentRecord {
  return {
    id: String(row.id),
    organizationId: String(row.organization_id),
    projectId: String(row.project_id),
    projectName: row.project_name ? String(row.project_name) : undefined,
    projectSlug: row.project_slug ? String(row.project_slug) : undefined,
    slug: String(row.slug),
    name: String(row.name),
    environmentName: String(row.environment_name),
    targetScriptName: String(row.target_script_name),
    cloudflareAccountId: String(row.cloudflare_account_id),
    accountName: row.account_name ? String(row.account_name) : undefined,
    cfAccountId: row.cf_account_id ? String(row.cf_account_id) : undefined,
    sourceRevisionId: row.source_revision_id ? String(row.source_revision_id) : null,
    sourceRevisionNumber: row.source_revision_number != null ? Number(row.source_revision_number) : null,
    effectiveRevisionId: row.effective_revision_id ? String(row.effective_revision_id) : null,
    deployedRevisionId: row.deployed_revision_id ? String(row.deployed_revision_id) : null,
    deployedRevisionNumber: row.deployed_revision_number != null ? Number(row.deployed_revision_number) : null,
    gitRef: row.git_ref ? String(row.git_ref) : null,
    gitCommitSha: row.git_commit_sha ? String(row.git_commit_sha) : null,
    lastBuildRunId: row.last_build_run_id ? String(row.last_build_run_id) : null,
    lastProvisioningRunId: row.last_provisioning_run_id ? String(row.last_provisioning_run_id) : null,
    lastDeploymentBatchId: row.last_deployment_batch_id ? String(row.last_deployment_batch_id) : null,
    lastDeploymentId: row.last_deployment_id ? String(row.last_deployment_id) : null,
    status: String(row.status) as PreviewEnvironmentStatus,
    lifecycleStep: String(row.lifecycle_step || 'created'),
    statusMessage: row.status_message ? String(row.status_message) : null,
    requiresConfirmation: Number(row.requires_confirmation ?? 1) === 1,
    confirmedBy: row.confirmed_by ? String(row.confirmed_by) : null,
    confirmedAt: row.confirmed_at ? String(row.confirmed_at) : null,
    confirmationDigest: row.confirmation_digest ? String(row.confirmation_digest) : null,
    configOverrides: safeJsonParse<PreviewConfigOverrides>(row.config_overrides_json as string | null, {}),
    sharedResourceApprovals: safeJsonParse<Record<string, SharedResourceApprovalEntry>>(
      row.shared_resource_approvals_json as string | null,
      {}
    ),
    authorizedSecretReuse: safeJsonParse<string[]>(row.authorized_secret_reuse_json as string | null, []),
    routingMode: (String(row.routing_mode || 'workers_dev') as PreviewRoutingMode),
    previewUrl: row.preview_url ? String(row.preview_url) : null,
    previewUrlSource: (row.preview_url_source ? String(row.preview_url_source) : null) as PreviewEnvironmentRecord['previewUrlSource'],
    previewHostname: row.preview_hostname ? String(row.preview_hostname) : null,
    previewRoutePattern: row.preview_route_pattern ? String(row.preview_route_pattern) : null,
    cfZoneId: row.cf_zone_id ? String(row.cf_zone_id) : null,
    cfRouteId: row.cf_route_id ? String(row.cf_route_id) : null,
    cfCustomDomainId: row.cf_custom_domain_id ? String(row.cf_custom_domain_id) : null,
    dnsRecordId: row.dns_record_id ? String(row.dns_record_id) : null,
    routingStatus: String(row.routing_status || 'not_configured') as PreviewEnvironmentRecord['routingStatus'],
    routingError: row.routing_error ? String(row.routing_error) : null,
    healthStatus: String(row.health_status || 'not_run') as PreviewEnvironmentRecord['healthStatus'],
    lastHealthCheckId: row.last_health_check_id ? String(row.last_health_check_id) : null,
    lastHealthCheckedAt: row.last_health_checked_at ? String(row.last_health_checked_at) : null,
    cleanupStatus: String(row.cleanup_status || 'not_needed') as PreviewEnvironmentRecord['cleanupStatus'],
    cleanupAttempts: Number(row.cleanup_attempts ?? 0),
    lastCleanupError: row.last_cleanup_error ? String(row.last_cleanup_error) : null,
    ttlHours: Number(row.ttl_hours ?? 72),
    lastActivityAt: String(row.last_activity_at),
    expiresAt: String(row.expires_at),
    expiredAt: row.expired_at ? String(row.expired_at) : null,
    deletedAt: row.deleted_at ? String(row.deleted_at) : null,
    createdBy: row.created_by ? String(row.created_by) : null,
    updatedBy: row.updated_by ? String(row.updated_by) : null,
    createdAt: String(row.created_at),
    updatedAt: String(row.updated_at),
  };
}

function mapPreviewResourceRow(row: Record<string, unknown>): PreviewEnvironmentResourceRecord {
  return {
    id: String(row.id),
    previewEnvironmentId: String(row.preview_environment_id),
    bindingName: String(row.binding_name),
    bindingType: String(row.binding_type) as PreviewEnvironmentResourceRecord['bindingType'],
    resourceId: String(row.resource_id),
    resourceName: String(row.resource_name),
    cfZoneId: row.cf_zone_id ? String(row.cf_zone_id) : null,
    ownershipMode: String(row.ownership_mode) as PreviewOwnershipMode,
    provisionedByPreviewId: row.provisioned_by_preview_id ? String(row.provisioned_by_preview_id) : null,
    cleanupStatus: String(row.cleanup_status) as PreviewResourceCleanupStatus,
    cleanupError: row.cleanup_error ? String(row.cleanup_error) : null,
    cleanedAt: row.cleaned_at ? String(row.cleaned_at) : null,
    createdAt: String(row.created_at),
    updatedAt: String(row.updated_at),
  };
}

function mapPreviewEventRow(row: Record<string, unknown>): PreviewEnvironmentEventRecord {
  return {
    id: String(row.id),
    previewEnvironmentId: String(row.preview_environment_id),
    eventType: String(row.event_type),
    status: String(row.status || 'info') as PreviewEnvironmentEventRecord['status'],
    message: redactSecrets(String(row.message)),
    metadata: safeJsonParse<Record<string, unknown>>(row.metadata_json as string | null, {}),
    actorUserId: row.actor_user_id ? String(row.actor_user_id) : null,
    actorEmail: row.actor_email ? String(row.actor_email) : null,
    actorName: row.actor_name ? String(row.actor_name) : null,
    createdAt: String(row.created_at),
  };
}

async function addPreviewEvent(
  env: WorkerEnv,
  params: {
    organizationId: string;
    previewEnvironmentId: string;
    projectId: string;
    eventType: string;
    status?: 'info' | 'success' | 'warning' | 'error';
    message: string;
    metadata?: Record<string, unknown>;
    actorUserId?: string | null;
  }
): Promise<void> {
  await env.DB.prepare(
    `INSERT INTO preview_environment_events (
      id, organization_id, preview_environment_id, project_id, event_type,
      status, message, metadata_json, actor_user_id, created_at
    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
  )
    .bind(
      generateUuid(),
      params.organizationId,
      params.previewEnvironmentId,
      params.projectId,
      params.eventType,
      params.status ?? 'info',
      redactSecrets(params.message).slice(0, 2000),
      redactSecrets(JSON.stringify(params.metadata ?? {})).slice(0, 8000),
      params.actorUserId ?? null,
      new Date().toISOString()
    )
    .run();
}

async function getRawPreviewRow(
  env: WorkerEnv,
  organizationId: string,
  previewId: string
): Promise<Record<string, unknown> | null> {
  return env.DB.prepare(
    `SELECT pe.*,
            p.name AS project_name,
            p.slug AS project_slug,
            a.account_name AS account_name,
            a.cf_account_id AS cf_account_id,
            sr.revision_number AS source_revision_number,
            dr.revision_number AS deployed_revision_number
     FROM preview_environments pe
     JOIN worker_projects p ON p.id = pe.project_id AND p.organization_id = pe.organization_id
     JOIN cloudflare_accounts a ON a.id = pe.cloudflare_account_id AND a.organization_id = pe.organization_id
     LEFT JOIN project_revisions sr ON sr.id = pe.source_revision_id
     LEFT JOIN project_revisions dr ON dr.id = pe.deployed_revision_id
     WHERE pe.id = ? AND pe.organization_id = ?`
  )
    .bind(previewId, organizationId)
    .first<Record<string, unknown>>();
}

async function loadRevisionSnapshot(
  env: WorkerEnv,
  organizationId: string,
  projectId: string,
  revisionId: string
): Promise<{
  revision: {
    id: string;
    revision_number: number;
    message: string | null;
    main_module: string;
    compatibility_date: string;
    compatibility_flags_json: string;
    r2_snapshot_key: string;
    checksum_sha256: string;
    created_at: string;
  };
  snapshot: SnapshotPackage;
}> {
  const rev = await env.DB.prepare(
    `SELECT id, revision_number, message, main_module, compatibility_date,
            compatibility_flags_json, r2_snapshot_key, checksum_sha256, created_at
     FROM project_revisions
     WHERE id = ? AND project_id = ? AND organization_id = ?`
  )
    .bind(revisionId, projectId, organizationId)
    .first<{
      id: string;
      revision_number: number;
      message: string | null;
      main_module: string;
      compatibility_date: string;
      compatibility_flags_json: string;
      r2_snapshot_key: string;
      checksum_sha256: string;
      created_at: string;
    }>();

  if (!rev) {
    throw new PreviewServiceError('Selected revision does not exist in this project.', 404, 'REVISION_NOT_FOUND');
  }
  if (rev.message && DERIVED_PREVIEW_REVISION_RE.test(rev.message.trim())) {
    throw new PreviewServiceError(
      'Preview-derived effective snapshots cannot be used as an immutable source revision. Select an application source revision.',
      400,
      'DERIVED_REVISION_NOT_SELECTABLE'
    );
  }

  const obj = await env.SOURCE_BUCKET.get(rev.r2_snapshot_key);
  if (!obj) {
    throw new PreviewServiceError(
      `Immutable snapshot package for revision #${rev.revision_number} is missing from object storage.`,
      409,
      'REVISION_SNAPSHOT_MISSING'
    );
  }

  const snapshot = JSON.parse(await obj.text()) as SnapshotPackage;
  return { revision: rev, snapshot };
}

async function assertScriptNameIsolatedFromProduction(
  env: WorkerEnv,
  organizationId: string,
  cloudflareAccountId: string,
  targetScriptName: string,
  excludePreviewId?: string
): Promise<void> {
  const normalizedTarget = targetScriptName.trim().toLowerCase();

  const [projConflict, versionConflict, deployConflict, invConflict, activePreviewConflict] = await Promise.all([
    env.DB.prepare(
      `SELECT id, slug FROM worker_projects WHERE organization_id = ? AND LOWER(slug) = LOWER(?) LIMIT 1`
    )
      .bind(organizationId, normalizedTarget)
      .first<{ id: string; slug: string }>(),
    env.DB.prepare(
      `SELECT dv.id, COALESCE(d.environment_name, 'production') AS environment_name
       FROM deployment_versions dv
       LEFT JOIN deployments d ON d.id = dv.deployment_id
       WHERE dv.organization_id = ? AND dv.cloudflare_account_id = ? AND LOWER(dv.script_name) = LOWER(?)
         AND LOWER(COALESCE(d.environment_name, 'production')) NOT LIKE 'preview-%' AND dv.is_active = 1
       LIMIT 1`
    )
      .bind(organizationId, cloudflareAccountId, normalizedTarget)
      .first<{ id: string; environment_name: string }>(),
    env.DB.prepare(
      `SELECT id, environment_name FROM deployments
       WHERE organization_id = ? AND cloudflare_account_id = ? AND LOWER(target_script_name) = LOWER(?)
         AND LOWER(environment_name) NOT LIKE 'preview-%'
       LIMIT 1`
    )
      .bind(organizationId, cloudflareAccountId, normalizedTarget)
      .first<{ id: string; environment_name: string }>(),
    env.DB.prepare(
      `SELECT id, managed_project_id FROM account_worker_inventory
       WHERE organization_id = ? AND cloudflare_account_id = ? AND LOWER(script_name) = LOWER(?)
         AND is_deleted_remote = 0
         AND LOWER(script_name) NOT IN (
           SELECT LOWER(target_script_name) FROM preview_environments
           WHERE organization_id = ? AND cloudflare_account_id = ? AND deleted_at IS NULL AND status != 'deleted'
         )
       LIMIT 1`
    )
      .bind(organizationId, cloudflareAccountId, normalizedTarget, organizationId, cloudflareAccountId)
      .first<{ id: string; managed_project_id: string | null }>(),
    env.DB.prepare(
      `SELECT id, slug FROM preview_environments
       WHERE organization_id = ? AND cloudflare_account_id = ? AND LOWER(target_script_name) = LOWER(?)
         AND deleted_at IS NULL AND status != 'deleted'
         ${excludePreviewId ? 'AND id != ?' : ''}
       LIMIT 1`
    )
      .bind(...(excludePreviewId ? [organizationId, cloudflareAccountId, normalizedTarget, excludePreviewId] : [organizationId, cloudflareAccountId, normalizedTarget]))
      .first<{ id: string; slug: string }>(),
  ]);

  if (projConflict || versionConflict || deployConflict || invConflict) {
    throw new PreviewServiceError(
      `Target preview script name "${targetScriptName}" collides with an existing non-preview application or production Worker script.`,
      409,
      'PRODUCTION_SCRIPT_COLLISION'
    );
  }
  if (activePreviewConflict) {
    throw new PreviewServiceError(
      `Target preview script name "${targetScriptName}" is already in use by active preview "${activePreviewConflict.slug}".`,
      409,
      'PREVIEW_SCRIPT_COLLISION'
    );
  }
}

async function checkPreviewRoutingCollisions(
  env: WorkerEnv,
  params: {
    organizationId: string;
    previewId?: string;
    cloudflareAccountId: string;
    targetScriptName: string;
    routingMode: PreviewRoutingMode;
    previewHostname?: string | null;
    previewRoutePattern?: string | null;
    cfZoneId?: string | null;
    checkRemoteCloudflare?: boolean;
  }
): Promise<{
  ok: boolean;
  error: string | null;
  normalizedHostname: string | null;
  normalizedRoutePattern: string | null;
  zoneName: string | null;
}> {
  if (params.routingMode === 'workers_dev') {
    return {
      ok: true,
      error: null,
      normalizedHostname: null,
      normalizedRoutePattern: null,
      zoneName: null,
    };
  }

  const rawHost = (params.previewHostname || '').trim();
  const hostNorm = normalizeHostname(rawHost);
  if (!hostNorm || !isValidPublicHostname(hostNorm) || isPrivateOrLoopbackHost(hostNorm)) {
    return {
      ok: false,
      error: 'Preview custom hostname must be a valid public hostname (loopback/private targets are not allowed).',
      normalizedHostname: hostNorm || null,
      normalizedRoutePattern: null,
      zoneName: null,
    };
  }

  const zoneId = (params.cfZoneId || '').trim();
  if (!zoneId) {
    return {
      ok: false,
      error: 'A Cloudflare Zone ID is required for custom_domain or worker_route preview routing.',
      normalizedHostname: hostNorm,
      normalizedRoutePattern: null,
      zoneName: null,
    };
  }

  const routePattern =
    params.routingMode === 'worker_route'
      ? (params.previewRoutePattern?.trim() || `${hostNorm}/*`)
      : `${hostNorm}/*`;

  // Check internal ClareOS collisions (production domains, proxy mappings, other previews)
  const [domainConflict, proxyConflict, previewHostConflict] = await Promise.all([
    env.DB.prepare(
      `SELECT id, hostname, target_script_name FROM domain_mappings
       WHERE organization_id = ? AND (LOWER(hostname) = LOWER(?) OR LOWER(route_pattern) = LOWER(?))
       LIMIT 1`
    )
      .bind(params.organizationId, hostNorm, routePattern)
      .first<{ id: string; hostname: string; target_script_name: string | null }>(),
    env.DB.prepare(
      `SELECT id, public_hostname FROM worker_proxy_mappings
       WHERE organization_id = ? AND LOWER(public_hostname) = LOWER(?)
       LIMIT 1`
    )
      .bind(params.organizationId, hostNorm)
      .first<{ id: string; public_hostname: string }>(),
    env.DB.prepare(
      `SELECT id, slug, preview_hostname FROM preview_environments
       WHERE organization_id = ? AND LOWER(preview_hostname) = LOWER(?)
         AND deleted_at IS NULL AND status != 'deleted'
         ${params.previewId ? 'AND id != ?' : ''}
       LIMIT 1`
    )
      .bind(...(params.previewId ? [params.organizationId, hostNorm, params.previewId] : [params.organizationId, hostNorm]))
      .first<{ id: string; slug: string; preview_hostname: string }>(),
  ]);

  if (domainConflict) {
    return {
      ok: false,
      error: `Hostname "${hostNorm}" or route "${routePattern}" is already mapped in ClareOS Domains & Routing${
        domainConflict.target_script_name ? ` (script "${domainConflict.target_script_name}")` : ''
      }. Previews never overwrite production domains.`,
      normalizedHostname: hostNorm,
      normalizedRoutePattern: routePattern,
      zoneName: null,
    };
  }
  if (proxyConflict) {
    return {
      ok: false,
      error: `Hostname "${hostNorm}" is already allocated to Worker Proxy mapping "${proxyConflict.public_hostname}".`,
      normalizedHostname: hostNorm,
      normalizedRoutePattern: routePattern,
      zoneName: null,
    };
  }
  if (previewHostConflict) {
    return {
      ok: false,
      error: `Hostname "${hostNorm}" is already used by active preview "${previewHostConflict.slug}".`,
      normalizedHostname: hostNorm,
      normalizedRoutePattern: routePattern,
      zoneName: null,
    };
  }

  let zoneName: string | null = null;
  if (params.checkRemoteCloudflare) {
    const account = await env.DB.prepare(
      `SELECT * FROM cloudflare_accounts WHERE id = ? AND organization_id = ?`
    )
      .bind(params.cloudflareAccountId, params.organizationId)
      .first<CloudflareAccountRow>();

    if (!account || account.status !== 'connected') {
      return {
        ok: false,
        error: 'Connected Cloudflare account is required to validate preview zone and DNS collisions.',
        normalizedHostname: hostNorm,
        normalizedRoutePattern: routePattern,
        zoneName: null,
      };
    }

    const token = await resolveAccountToken(env, account);
    const cf = new CloudflareApiClient({ fetchFn: env.fetchImpl });

    let zone;
    try {
      zone = await cf.getZone(token, zoneId);
    } catch (err) {
      return {
        ok: false,
        error: redactSecrets(err instanceof Error ? err.message : 'Unable to inspect target Cloudflare zone.'),
        normalizedHostname: hostNorm,
        normalizedRoutePattern: routePattern,
        zoneName: null,
      };
    }

    if (zone.account?.id && zone.account.id.toLowerCase() !== account.cf_account_id.toLowerCase()) {
      return {
        ok: false,
        error: `Cloudflare Zone "${zone.name}" belongs to a different Cloudflare account than the preview target account.`,
        normalizedHostname: hostNorm,
        normalizedRoutePattern: routePattern,
        zoneName: zone.name,
      };
    }
    if (!isHostnameWithinZone(hostNorm, zone.name)) {
      return {
        ok: false,
        error: `Preview hostname "${hostNorm}" does not belong to Cloudflare zone "${zone.name}".`,
        normalizedHostname: hostNorm,
        normalizedRoutePattern: routePattern,
        zoneName: zone.name,
      };
    }
    zoneName = zone.name;

    if (params.routingMode === 'custom_domain') {
      const [remoteDomains, dnsRecords] = await Promise.all([
        cf.listCustomDomains(token, account.cf_account_id).catch(() => []),
        cf.listDnsRecords(token, zoneId, hostNorm).catch(() => []),
      ]);
      const domainConflictRemote = remoteDomains.find(
        (d) => d.hostname.toLowerCase() === hostNorm.toLowerCase() && d.service.toLowerCase() !== params.targetScriptName.toLowerCase()
      );
      if (domainConflictRemote) {
        return {
          ok: false,
          error: `Cloudflare Custom Domain "${hostNorm}" is already attached to script "${domainConflictRemote.service}". Choose a unique preview subdomain.`,
          normalizedHostname: hostNorm,
          normalizedRoutePattern: routePattern,
          zoneName,
        };
      }
      const existingOwnedHere = await env.DB.prepare(
        `SELECT dns_record_id FROM preview_environments WHERE id = ?`
      )
        .bind(params.previewId || '')
        .first<{ dns_record_id: string | null }>();
      const externalDns = dnsRecords.find((r) => r.id !== existingOwnedHere?.dns_record_id);
      if (externalDns) {
        return {
          ok: false,
          error: `DNS record "${externalDns.type} ${externalDns.name}" already exists in zone "${zone.name}". Preview environments refuse to overwrite existing DNS records.`,
          normalizedHostname: hostNorm,
          normalizedRoutePattern: routePattern,
          zoneName,
        };
      }
    } else if (params.routingMode === 'worker_route') {
      const [routes, dnsRecords] = await Promise.all([
        cf.listWorkerRoutes(token, zoneId).catch(() => []),
        cf.listDnsRecords(token, zoneId, hostNorm).catch(() => []),
      ]);
      const routeConflict = routes.find(
        (r) =>
          r.pattern.toLowerCase() === routePattern.toLowerCase() &&
          (r.script || '').toLowerCase() !== params.targetScriptName.toLowerCase()
      );
      if (routeConflict) {
        return {
          ok: false,
          error: `Cloudflare Worker route "${routePattern}" already exists for script "${routeConflict.script || 'unassigned'}". Choose an isolated route pattern.`,
          normalizedHostname: hostNorm,
          normalizedRoutePattern: routePattern,
          zoneName,
        };
      }
      const existingOwnedHere = await env.DB.prepare(
        `SELECT dns_record_id FROM preview_environments WHERE id = ?`
      )
        .bind(params.previewId || '')
        .first<{ dns_record_id: string | null }>();
      const externalDns = dnsRecords.find((r) => r.id !== existingOwnedHere?.dns_record_id);
      if (externalDns && externalDns.proxied === false) {
        return {
          ok: false,
          error: `Non-proxied DNS record "${externalDns.type} ${externalDns.name}" exists in zone "${zone.name}". Preview routes require clean proxied or isolated hostnames.`,
          normalizedHostname: hostNorm,
          normalizedRoutePattern: routePattern,
          zoneName,
        };
      }
      if (externalDns && routePattern.toLowerCase() === `${hostNorm}/*`.toLowerCase()) {
        return {
          ok: false,
          error: `Existing DNS record "${externalDns.type} ${externalDns.name}" already serves "${hostNorm}" in zone "${zone.name}". Whole-host preview routes cannot claim an existing DNS record.`,
          normalizedHostname: hostNorm,
          normalizedRoutePattern: routePattern,
          zoneName,
        };
      }
    }
  }

  return {
    ok: true,
    error: null,
    normalizedHostname: hostNorm,
    normalizedRoutePattern: routePattern,
    zoneName,
  };
}

async function resolveProductionBaselineState(
  env: WorkerEnv,
  organizationId: string,
  projectId: string,
  cloudflareAccountId: string
): Promise<{
  project: {
    id: string;
    name: string;
    slug: string;
    main_module: string;
    compatibility_date: string;
    compatibility_flags_json: string;
    observability_enabled: number;
    current_revision_id: string | null;
  };
  productionConfig: {
    compatibility_date: string | null;
    compatibility_flags_json: string | null;
    observability_enabled: number | null;
    build_config_json: string | null;
    assets_config_json: string | null;
  } | null;
  productionPlainVars: Map<string, string>;
  productionSecretNames: string[];
  productionResourceBindings: Array<{
    bindingName: string;
    bindingType: string;
    resourceId: string | null;
    metadataJson: string;
  }>;
}> {
  const [project, prodConfig, bindingsRes] = await Promise.all([
    env.DB.prepare(
      `SELECT id, name, slug, main_module, compatibility_date, compatibility_flags_json,
              observability_enabled, current_revision_id
       FROM worker_projects WHERE id = ? AND organization_id = ?`
    )
      .bind(projectId, organizationId)
      .first<{
        id: string;
        name: string;
        slug: string;
        main_module: string;
        compatibility_date: string;
        compatibility_flags_json: string;
        observability_enabled: number;
        current_revision_id: string | null;
      }>(),
    env.DB.prepare(
      `SELECT compatibility_date, compatibility_flags_json, observability_enabled, build_config_json, assets_config_json
       FROM worker_configurations
       WHERE organization_id = ? AND project_id = ? AND environment_name = 'production'
         AND (cloudflare_account_id = ? OR cloudflare_account_id IS NULL)
       ORDER BY CASE WHEN cloudflare_account_id IS NOT NULL THEN 0 ELSE 1 END
       LIMIT 1`
    )
      .bind(organizationId, projectId, cloudflareAccountId)
      .first<{
        compatibility_date: string | null;
        compatibility_flags_json: string | null;
        observability_enabled: number | null;
        build_config_json: string | null;
        assets_config_json: string | null;
      }>(),
    env.DB.prepare(
      `SELECT environment_name, cloudflare_account_id, binding_type, binding_name, plain_value,
              encrypted_value, value_iv, resource_id, metadata_json
       FROM worker_bindings
       WHERE organization_id = ? AND project_id = ? AND LOWER(environment_name) IN ('production', 'all')
         AND (cloudflare_account_id = ? OR cloudflare_account_id IS NULL)`
    )
      .bind(organizationId, projectId, cloudflareAccountId)
      .all<{
        environment_name: string;
        cloudflare_account_id: string | null;
        binding_type: string;
        binding_name: string;
        plain_value: string | null;
        encrypted_value: string | null;
        value_iv: string | null;
        resource_id: string | null;
        metadata_json: string;
      }>(),
  ]);

  if (!project) {
    throw new PreviewServiceError('Application project not found in organization.', 404, 'PROJECT_NOT_FOUND');
  }

  // Deterministic resolution priority: production + account > production + global > all + account > all + global
  const ranked = [...bindingsRes.results].sort((a, b) => {
    const score = (row: typeof a) =>
      (row.environment_name.toLowerCase() === 'production' ? 2 : 0) + (row.cloudflare_account_id ? 1 : 0);
    return score(a) - score(b);
  });

  const effective = new Map<string, (typeof ranked)[number]>();
  for (const row of ranked) {
    effective.set(row.binding_name, row);
  }

  const productionPlainVars = new Map<string, string>();
  const productionSecretNames: string[] = [];
  const productionResourceBindings: Array<{
    bindingName: string;
    bindingType: string;
    resourceId: string | null;
    metadataJson: string;
  }> = [];

  for (const b of effective.values()) {
    if (b.binding_type === 'plain_text') {
      productionPlainVars.set(b.binding_name, b.plain_value || '');
    } else if (b.binding_type === 'secret_text') {
      if (b.encrypted_value && b.value_iv) {
        productionSecretNames.push(b.binding_name);
      }
    } else {
      productionResourceBindings.push({
        bindingName: b.binding_name,
        bindingType: b.binding_type,
        resourceId: b.resource_id,
        metadataJson: b.metadata_json || '{}',
      });
    }
  }

  productionSecretNames.sort();
  productionResourceBindings.sort((a, b) => a.bindingName.localeCompare(b.bindingName));

  return {
    project,
    productionConfig: prodConfig,
    productionPlainVars,
    productionSecretNames,
    productionResourceBindings,
  };
}

async function computeConfirmationState(
  env: WorkerEnv,
  preview: PreviewEnvironmentRecord
): Promise<{
  diff: PreviewConfigDiffReport;
  plan: PreviewDeploymentPlan;
}> {
  const [baseline, previewBindingsRes, previewResourcesRes, accountRow, runnerConfig] = await Promise.all([
    resolveProductionBaselineState(env, preview.organizationId, preview.projectId, preview.cloudflareAccountId),
    env.DB.prepare(
      `SELECT binding_type, binding_name, plain_value, encrypted_value, value_iv, resource_id, metadata_json
       FROM worker_bindings
       WHERE organization_id = ? AND project_id = ? AND LOWER(environment_name) = LOWER(?)`
    )
      .bind(preview.organizationId, preview.projectId, preview.environmentName)
      .all<{
        binding_type: string;
        binding_name: string;
        plain_value: string | null;
        encrypted_value: string | null;
        value_iv: string | null;
        resource_id: string | null;
        metadata_json: string;
      }>(),
    env.DB.prepare(
      `SELECT * FROM preview_environment_resources WHERE preview_environment_id = ? AND organization_id = ?`
    )
      .bind(preview.id, preview.organizationId)
      .all<Record<string, unknown>>(),
    env.DB.prepare(
      `SELECT id, account_name, alias, cf_account_id, status, workers_dev_subdomain
       FROM cloudflare_accounts WHERE id = ? AND organization_id = ?`
    )
      .bind(preview.cloudflareAccountId, preview.organizationId)
      .first<{
        id: string;
        account_name: string;
        alias: string | null;
        cf_account_id: string;
        status: string;
        workers_dev_subdomain: string | null;
      }>(),
    getBuildRunnerConfig(env, preview.organizationId, preview.projectId),
  ]);

  if (!accountRow) {
    throw new PreviewServiceError('Target Cloudflare account not found in organization.', 404, 'ACCOUNT_NOT_FOUND');
  }

  let sourceRevMeta: {
    id: string;
    revision_number: number;
    checksum_sha256: string;
    message: string | null;
  } | null = null;
  let sourceSnapshot: SnapshotPackage | null = null;
  const blockers: string[] = [];
  const warnings: string[] = [];

  if (!preview.sourceRevisionId) {
    blockers.push('No immutable Git or project revision has been selected for this preview yet.');
  } else {
    try {
      const loaded = await loadRevisionSnapshot(env, preview.organizationId, preview.projectId, preview.sourceRevisionId);
      sourceRevMeta = loaded.revision;
      sourceSnapshot = loaded.snapshot;
      const srcVal = validateProjectSource(
        loaded.snapshot.mainModule,
        loaded.snapshot.files.map((f) => ({ filePath: f.filePath, contentText: f.contentText }))
      );
      if (!srcVal.valid) {
        blockers.push(...srcVal.errors);
      }
      warnings.push(...srcVal.warnings);
    } catch (err) {
      blockers.push(err instanceof Error ? err.message : 'Unable to load selected revision snapshot.');
    }
  }

  if (accountRow.status !== 'connected') {
    blockers.push(`Cloudflare account "${accountRow.account_name}" is currently ${accountRow.status}.`);
  }

  const prodCompatDate =
    baseline.productionConfig?.compatibility_date || baseline.project.compatibility_date || '2026-01-01';
  const prodCompatFlags = baseline.productionConfig?.compatibility_flags_json
    ? safeJsonParse<string[]>(baseline.productionConfig.compatibility_flags_json, [])
    : safeJsonParse<string[]>(baseline.project.compatibility_flags_json, []);
  const prodObs =
    baseline.productionConfig?.observability_enabled !== null &&
    baseline.productionConfig?.observability_enabled !== undefined
      ? baseline.productionConfig.observability_enabled === 1
      : baseline.project.observability_enabled === 1;

  const prevCompatDate = preview.configOverrides.compatibilityDate || sourceSnapshot?.compatibilityDate || prodCompatDate;
  const prevCompatFlags = preview.configOverrides.compatibilityFlags ?? sourceSnapshot?.compatibilityFlags ?? prodCompatFlags;
  const prevObs =
    typeof preview.configOverrides.observabilityEnabled === 'boolean'
      ? preview.configOverrides.observabilityEnabled
      : sourceSnapshot?.observabilityEnabled ?? prodObs;

  // Variables diff (never secret_text)
  const varOverrides = preview.configOverrides.vars || {};
  const removedVars = new Set(preview.configOverrides.removedVars || []);
  const allVarNames = new Set<string>([
    ...baseline.productionPlainVars.keys(),
    ...Object.keys(varOverrides),
    ...Array.from(removedVars),
  ]);
  const variables: PreviewConfigDiffReport['variables'] = [];
  for (const varName of Array.from(allVarNames).sort()) {
    const prodVal = baseline.productionPlainVars.get(varName) ?? null;
    if (removedVars.has(varName)) {
      variables.push({ name: varName, productionValue: prodVal, previewValue: null, source: 'removed' });
    } else if (Object.prototype.hasOwnProperty.call(varOverrides, varName)) {
      variables.push({
        name: varName,
        productionValue: prodVal,
        previewValue: String(varOverrides[varName]),
        source: prodVal !== null ? 'overridden' : 'preview_only',
      });
    } else if (prodVal !== null) {
      variables.push({ name: varName, productionValue: prodVal, previewValue: prodVal, source: 'inherited' });
    }
  }

  // Secrets isolation summary (existence/policy ONLY — never secret plaintext or ciphertext!)
  const previewSecretNames = new Set<string>(
    previewBindingsRes.results
      .filter((b) => b.binding_type === 'secret_text' && b.encrypted_value && b.value_iv)
      .map((b) => b.binding_name)
  );
  const authorizedReuseSet = new Set<string>(preview.authorizedSecretReuse);
  const allSecretNames = new Set<string>([
    ...baseline.productionSecretNames,
    ...previewSecretNames,
    ...authorizedReuseSet,
  ]);

  const secrets: PreviewConfigDiffReport['secrets'] = [];
  for (const sName of Array.from(allSecretNames).sort()) {
    const prodCfg = baseline.productionSecretNames.includes(sName);
    const prevCfg = previewSecretNames.has(sName);
    const reused = authorizedReuseSet.has(sName) && prodCfg && !prevCfg;
    let isolationStatus: PreviewConfigDiffReport['secrets'][number]['isolationStatus'] = 'isolated_excluded';
    let warning: string | null = null;
    if (prevCfg) {
      isolationStatus = prodCfg ? 'preview_override' : 'preview_only';
    } else if (reused) {
      isolationStatus = 'authorized_reuse';
      warning = `Preview explicitly authorized to inject production secret "${sName}" into the isolated preview script.`;
      warnings.push(warning);
    } else if (prodCfg) {
      isolationStatus = 'isolated_excluded';
    }
    secrets.push({
      name: sName,
      productionConfigured: prodCfg,
      previewOverrideConfigured: prevCfg,
      authorizedReuse: reused,
      isolationStatus,
      warning,
    });
  }

  // Bindings / resource isolation analysis
  const previewBindingMap = new Map(
    previewBindingsRes.results
      .filter((b) => b.binding_type !== 'plain_text' && b.binding_type !== 'secret_text')
      .map((b) => [b.binding_name, b])
  );
  const recordedResMap = new Map(
    previewResourcesRes.results
      .map(mapPreviewResourceRow)
      .filter((r) => !['worker_script', 'worker_route', 'custom_domain', 'dns_record'].includes(r.bindingType))
      .map((r) => [r.bindingName, r])
  );

  const bindings: PreviewConfigDiffReport['bindings'] = [];
  for (const prodBinding of baseline.productionResourceBindings) {
    const approval = preview.sharedResourceApprovals[prodBinding.bindingName];
    const recorded = recordedResMap.get(prodBinding.bindingName);
    const previewBinding = previewBindingMap.get(prodBinding.bindingName);
    const canAutoIsolate = ['d1', 'kv_namespace', 'r2_bucket', 'queue'].includes(prodBinding.bindingType);

    if (approval?.mode === 'shared_approved') {
      const approved = Boolean(approval.approved);
      const targetId = approval.resourceId || prodBinding.resourceId || null;
      const targetName = approval.resourceName || targetId || prodBinding.bindingName;
      const riskWarning = `Sharing "${prodBinding.bindingName}" (${prodBinding.bindingType}) with production/existing resource "${targetName}" allows preview requests to read or mutate live state.`;
      if (!approved) {
        blockers.push(
          `Shared resource "${prodBinding.bindingName}" (${prodBinding.bindingType}) requires explicit reuse approval before confirmation.`
        );
      } else {
        warnings.push(riskWarning);
      }
      bindings.push({
        bindingName: prodBinding.bindingName,
        bindingType: prodBinding.bindingType,
        productionResourceId: prodBinding.resourceId,
        plannedMode: 'shared_approved',
        plannedResourceId: targetId,
        plannedResourceName: targetName,
        approved,
        requiresExplicitApproval: true,
        isolationSummary: approved
          ? `Explicitly approved shared reuse of ${prodBinding.bindingType} "${targetName}". Cleanup will preserve this resource.`
          : `Pending explicit shared reuse confirmation for "${targetName}".`,
        riskWarning,
      });
    } else if (!canAutoIsolate) {
      // durable_object_namespace or service binding: cannot transparently isolate safely without explicit approval
      const approved = Boolean(approval?.approved);
      const targetId = approval?.resourceId || prodBinding.resourceId || null;
      const targetName = approval?.resourceName || targetId || prodBinding.bindingName;
      const riskWarning = `${prodBinding.bindingType} binding "${prodBinding.bindingName}" cannot be automatically isolated for previews and requires explicit shared approval before deployment.`;
      if (!approved) {
        blockers.push(riskWarning);
      } else {
        warnings.push(`Explicitly approved shared ${prodBinding.bindingType} binding "${prodBinding.bindingName}".`);
      }
      bindings.push({
        bindingName: prodBinding.bindingName,
        bindingType: prodBinding.bindingType,
        productionResourceId: prodBinding.resourceId,
        plannedMode: 'shared_approved',
        plannedResourceId: targetId,
        plannedResourceName: targetName,
        approved,
        requiresExplicitApproval: true,
        isolationSummary: approved
          ? `Explicitly approved shared ${prodBinding.bindingType} binding ("${targetName}"). Preserved during cleanup.`
          : `Blocked pending explicit shared approval for ${prodBinding.bindingType} binding.`,
        riskWarning,
      });
    } else {
      const isolatedName =
        recorded?.resourceName || buildIsolatedResourceName(baseline.project.slug, prodBinding.bindingName, preview.environmentName);
      const existingId = recorded?.resourceId || previewBinding?.resource_id || null;
      const requestedId = approval?.resourceId?.trim() || null;
      if (
        (existingId && prodBinding.resourceId && existingId === prodBinding.resourceId) ||
        (requestedId &&
          (requestedId === prodBinding.resourceId ||
            (existingId && requestedId !== existingId)))
      ) {
        blockers.push(
          `Preview binding "${prodBinding.bindingName}" attempts to reference "${requestedId || existingId}" while marked preview_owned; isolated previews cannot bind production resource IDs without explicit shared approval.`
        );
      }
      bindings.push({
        bindingName: prodBinding.bindingName,
        bindingType: prodBinding.bindingType,
        productionResourceId: prodBinding.resourceId,
        plannedMode: 'preview_owned',
        plannedResourceId: existingId,
        plannedResourceName: isolatedName,
        approved: true,
        requiresExplicitApproval: false,
        isolationSummary: existingId
          ? `Isolated preview-owned ${prodBinding.bindingType} "${isolatedName}" (${existingId}) already provisioned.`
          : `Will provision isolated preview-owned ${prodBinding.bindingType} "${isolatedName}" on deploy.`,
        riskWarning: null,
      });
    }
  }

  // Manifest / Wrangler config / build runner check
  const sourceFiles = sourceSnapshot
    ? sourceSnapshot.files.map((f) => ({ filePath: f.filePath, contentText: f.contentText }))
    : [];

  let snapshotWranglerBuild: WranglerBuildConfig | null = null;
  let snapshotWranglerAssets: WranglerAssetsConfig | null = null;
  const snapshotWranglerFile = sourceFiles.find((f) =>
    /^(wrangler\.jsonc|wrangler\.toml|wrangler\.json)$/i.test(f.filePath.replace(/^\.\//, ''))
  );
  if (snapshotWranglerFile) {
    const parsedWrangler = parseWranglerConfig(snapshotWranglerFile.contentText, {
      format: detectWranglerFormat(snapshotWranglerFile.contentText, snapshotWranglerFile.filePath),
      fileName: snapshotWranglerFile.filePath,
    });
    if (!parsedWrangler.ok) {
      blockers.push(`Wrangler configuration parse error (${snapshotWranglerFile.filePath}): ${parsedWrangler.error}`);
    } else {
      snapshotWranglerBuild = parsedWrangler.config.build ?? null;
      snapshotWranglerAssets = parsedWrangler.config.assets ?? null;
      const wranglerValidation = validateNormalizedWranglerConfig(
        {
          ...parsedWrangler.config,
          main: parsedWrangler.config.main || sourceSnapshot?.mainModule || baseline.project.main_module,
          compatibility_date: prevCompatDate,
          compatibility_flags: prevCompatFlags,
        },
        {
          projectFiles: sourceFiles,
          targetEnvironment: preview.environmentName,
        }
      );
      if (!wranglerValidation.valid) {
        blockers.push(...wranglerValidation.errors);
      }
      warnings.push(...wranglerValidation.warnings);
      if (parsedWrangler.config.routes.length > 0 || parsedWrangler.config.custom_domains.length > 0) {
        warnings.push(
          'Snapshot Wrangler configuration declares production routes/custom domains; preview deployments isolate routing and never apply production routes.'
        );
      }
    }
  } else if (sourceFiles.length > 0) {
    const effectiveRuntimeValidation = validateNormalizedWranglerConfig(
      {
        format: 'toml',
        name: preview.targetScriptName,
        main: sourceSnapshot?.mainModule || baseline.project.main_module,
        compatibility_date: prevCompatDate,
        compatibility_flags: prevCompatFlags,
        observability_enabled: prevObs,
        account_id: null,
        routes: [],
        custom_domains: [],
        d1_databases: [],
        kv_namespaces: [],
        r2_buckets: [],
        durable_objects: [],
        migrations: [],
        queues_producers: [],
        queues_consumers: [],
        services: [],
        vars: {},
        secret_names: [],
        build: null,
        assets: null,
        environments: {},
        preservedUnknown: {},
      },
      {
        projectFiles: sourceFiles,
        targetEnvironment: preview.environmentName,
      }
    );
    if (!effectiveRuntimeValidation.valid) {
      blockers.push(...effectiveRuntimeValidation.errors);
    }
  }

  const buildCfgParsed = safeJsonParse<{ command?: string; cwd?: string }>(
    baseline.productionConfig?.build_config_json,
    {}
  );
  const assetsCfgParsed = safeJsonParse<{ directory?: string }>(
    baseline.productionConfig?.assets_config_json,
    {}
  );
  const manifest = inspectProjectBuildManifest(sourceFiles, {
    mainModule: sourceSnapshot?.mainModule || baseline.project.main_module,
    buildConfig: {
      command: preview.configOverrides.buildCommand ?? buildCfgParsed.command ?? snapshotWranglerBuild?.command,
      cwd: buildCfgParsed.cwd ?? snapshotWranglerBuild?.cwd,
    },
    assetsConfig: {
      directory:
        preview.configOverrides.outputDirectory ??
        assetsCfgParsed.directory ??
        snapshotWranglerAssets?.directory,
    },
    runnerConfigured: runnerConfig.configured,
  });

  if (manifest.requiresExternalBuild && !runnerConfig.configured) {
    blockers.push(
      manifest.blockers[0] ||
        'Application requires an external Build Runner (dependencies, assets, or build command detected), and none is configured.'
    );
  } else if (manifest.blockers.length > 0) {
    blockers.push(...manifest.blockers);
  }
  warnings.push(...manifest.warnings);

  // Routing collision check (DB-level; remote check runs at config/deploy time as well)
  const routeCheck = await checkPreviewRoutingCollisions(env, {
    organizationId: preview.organizationId,
    previewId: preview.id,
    cloudflareAccountId: preview.cloudflareAccountId,
    targetScriptName: preview.targetScriptName,
    routingMode: preview.routingMode,
    previewHostname: preview.previewHostname,
    previewRoutePattern: preview.previewRoutePattern,
    cfZoneId: preview.cfZoneId,
    checkRemoteCloudflare: false,
  });
  if (!routeCheck.ok && routeCheck.error) {
    blockers.push(routeCheck.error);
  }

  const estimatedUrl =
    preview.routingMode === 'workers_dev'
      ? accountRow.workers_dev_subdomain
        ? `https://${preview.targetScriptName}.${accountRow.workers_dev_subdomain}.workers.dev`
        : null
      : routeCheck.normalizedHostname
        ? `https://${routeCheck.normalizedHostname}`
        : null;

  const diff: PreviewConfigDiffReport = {
    previewId: preview.id,
    sourceRevisionId: preview.sourceRevisionId,
    sourceRevisionNumber: sourceRevMeta?.revision_number ?? preview.sourceRevisionNumber ?? null,
    deployedRevisionId: preview.deployedRevisionId,
    revisionDrift: Boolean(preview.sourceRevisionId && preview.deployedRevisionId && preview.sourceRevisionId !== preview.deployedRevisionId),
    runtime: {
      mainModule: sourceSnapshot?.mainModule || baseline.project.main_module,
      productionCompatibilityDate: prodCompatDate,
      previewCompatibilityDate: prevCompatDate,
      compatibilityDateChanged: prodCompatDate !== prevCompatDate,
      productionCompatibilityFlags: prodCompatFlags,
      previewCompatibilityFlags: prevCompatFlags,
      compatibilityFlagsChanged: JSON.stringify(prodCompatFlags) !== JSON.stringify(prevCompatFlags),
      productionObservabilityEnabled: prodObs,
      previewObservabilityEnabled: prevObs,
      observabilityChanged: prodObs !== prevObs,
    },
    variables,
    secrets,
    bindings,
  };

  const confirmationDigest = sha256Hex(
    JSON.stringify({
      previewId: preview.id,
      sourceRevisionId: preview.sourceRevisionId,
      cloudflareAccountId: preview.cloudflareAccountId,
      targetScriptName: preview.targetScriptName,
      routingMode: preview.routingMode,
      previewHostname: routeCheck.normalizedHostname,
      previewRoutePattern: routeCheck.normalizedRoutePattern,
      cfZoneId: preview.cfZoneId,
      configOverrides: preview.configOverrides,
      sharedResourceApprovals: preview.sharedResourceApprovals,
      authorizedSecretReuse: [...preview.authorizedSecretReuse].sort(),
      bindings: bindings.map((b) => ({
        name: b.bindingName,
        mode: b.plannedMode,
        approved: b.approved,
        res: b.plannedMode === 'shared_approved' ? b.plannedResourceId : b.plannedResourceName,
      })),
    })
  );

  const plan: PreviewDeploymentPlan = {
    previewId: preview.id,
    canConfirmDeploy: blockers.length === 0,
    confirmationDigest,
    requiresConfirmation: preview.requiresConfirmation || preview.confirmationDigest !== confirmationDigest,
    blockers: Array.from(new Set(blockers)),
    warnings: Array.from(new Set(warnings)),
    account: {
      id: accountRow.id,
      accountName: accountRow.alias ? `${accountRow.alias} (${accountRow.account_name})` : accountRow.account_name,
      cfAccountId: accountRow.cf_account_id,
      status: accountRow.status,
    },
    revision: {
      sourceRevisionId: preview.sourceRevisionId,
      sourceRevisionNumber: sourceRevMeta?.revision_number ?? null,
      checksumSha256: sourceRevMeta?.checksum_sha256 ?? null,
      message: sourceRevMeta?.message ?? null,
    },
    targetScriptName: preview.targetScriptName,
    environmentName: preview.environmentName,
    build: {
      manifest,
      runner: runnerConfig,
      requiresRunner: manifest.requiresExternalBuild,
      runnerAvailable: runnerConfig.configured,
    },
    resources: bindings,
    secrets,
    routing: {
      mode: preview.routingMode,
      previewHostname: routeCheck.normalizedHostname,
      previewRoutePattern: routeCheck.normalizedRoutePattern,
      cfZoneId: preview.cfZoneId,
      estimatedUrl,
      collisionCheckPassed: routeCheck.ok,
      collisionError: routeCheck.error,
    },
  };

  return { diff, plan };
}

export async function createPreviewEnvironment(
  env: WorkerEnv,
  params: {
    organizationId: string;
    projectId: string;
    actorUserId: string;
    slug?: string;
    name?: string;
    cloudflareAccountId?: string;
    sourceRevisionId?: string;
    snapshotCurrentFiles?: boolean;
    gitRef?: string | null;
    gitCommitSha?: string | null;
    ttlHours?: number;
    routingMode?: PreviewRoutingMode;
    previewHostname?: string | null;
    previewRoutePattern?: string | null;
    cfZoneId?: string | null;
    configOverrides?: PreviewConfigOverrides;
    sharedResourceApprovals?: Record<string, SharedResourceApprovalEntry>;
    authorizedSecretReuse?: string[];
    canAuthorizeSecrets?: boolean;
    idempotencyKey?: string;
    ipAddress?: string | null;
  }
): Promise<{ preview: PreviewEnvironmentRecord; idempotentReplay?: boolean }> {
  if (params.idempotencyKey) {
    if (!IDEMPOTENCY_KEY_RE.test(params.idempotencyKey)) {
      throw new PreviewServiceError('Invalid idempotencyKey format.', 400, 'INVALID_IDEMPOTENCY_KEY');
    }
    const existingIdem = await env.DB.prepare(
      `SELECT id FROM preview_environments WHERE organization_id = ? AND project_id = ? AND idempotency_key = ?`
    )
      .bind(params.organizationId, params.projectId, params.idempotencyKey)
      .first<{ id: string }>();
    if (existingIdem) {
      const row = await getRawPreviewRow(env, params.organizationId, existingIdem.id);
      if (row) {
        return { preview: mapPreviewRow(row), idempotentReplay: true };
      }
    }
  }

  const project = await env.DB.prepare(
    `SELECT * FROM worker_projects WHERE id = ? AND organization_id = ?`
  )
    .bind(params.projectId, params.organizationId)
    .first<{
      id: string;
      name: string;
      slug: string;
      current_revision_id: string | null;
    }>();

  if (!project) {
    throw new PreviewServiceError('Application project not found in organization.', 404, 'PROJECT_NOT_FOUND');
  }

  let account: CloudflareAccountRow | null = null;
  if (params.cloudflareAccountId) {
    account = await env.DB.prepare(
      `SELECT * FROM cloudflare_accounts WHERE id = ? AND organization_id = ?`
    )
      .bind(params.cloudflareAccountId, params.organizationId)
      .first<CloudflareAccountRow>();
  } else {
    account = await env.DB.prepare(
      `SELECT * FROM cloudflare_accounts WHERE organization_id = ? AND status = 'connected' ORDER BY is_default DESC, created_at ASC LIMIT 1`
    )
      .bind(params.organizationId)
      .first<CloudflareAccountRow>();
  }

  if (!account) {
    throw new PreviewServiceError(
      'Connected Cloudflare account not found in organization.',
      404,
      'ACCOUNT_NOT_FOUND'
    );
  }

  const slugSource = params.slug?.trim() || params.gitRef?.trim() || `prev-${generateUuid().slice(0, 6)}`;
  const slug = sanitizePreviewSlug(slugSource);
  const environmentName = derivePreviewEnvironmentName(slug);
  const targetScriptName = derivePreviewScriptName(project.slug, slug);

  await assertScriptNameIsolatedFromProduction(env, params.organizationId, account.id, targetScriptName);

  // Check active slug uniqueness
  const existingSlug = await env.DB.prepare(
    `SELECT id FROM preview_environments
     WHERE organization_id = ? AND project_id = ? AND LOWER(slug) = LOWER(?)
       AND deleted_at IS NULL AND status != 'deleted' LIMIT 1`
  )
    .bind(params.organizationId, params.projectId, slug)
    .first<{ id: string }>();

  if (existingSlug) {
    throw new PreviewServiceError(`Active preview "${slug}" already exists for this application.`, 409, 'PREVIEW_EXISTS');
  }

  const routingMode: PreviewRoutingMode = params.routingMode || 'workers_dev';
  const routingCheck = await checkPreviewRoutingCollisions(env, {
    organizationId: params.organizationId,
    cloudflareAccountId: account.id,
    targetScriptName,
    routingMode,
    previewHostname: params.previewHostname,
    previewRoutePattern: params.previewRoutePattern,
    cfZoneId: params.cfZoneId,
    checkRemoteCloudflare: routingMode !== 'workers_dev',
  });
  if (!routingCheck.ok) {
    throw new PreviewServiceError(routingCheck.error || 'Preview routing collision detected.', 409, 'ROUTING_COLLISION');
  }

  // Resolve immutable source revision
  let sourceRevisionId = params.sourceRevisionId?.trim() || null;
  if (sourceRevisionId) {
    await loadRevisionSnapshot(env, params.organizationId, params.projectId, sourceRevisionId);
  } else if (params.snapshotCurrentFiles || !project.current_revision_id) {
    const snap = await createProjectRevisionSnapshot(env, {
      organizationId: params.organizationId,
      projectId: params.projectId,
      userId: params.actorUserId,
      message: `Revision snapshot for preview ${slug}`,
    });
    sourceRevisionId = snap.revisionId;
  } else {
    try {
      await loadRevisionSnapshot(env, params.organizationId, params.projectId, project.current_revision_id);
      sourceRevisionId = project.current_revision_id;
    } catch (err) {
      if (err instanceof PreviewServiceError && err.code === 'DERIVED_REVISION_NOT_SELECTABLE') {
        const snap = await createProjectRevisionSnapshot(env, {
          organizationId: params.organizationId,
          projectId: params.projectId,
          userId: params.actorUserId,
          message: `Revision snapshot for preview ${slug}`,
        });
        sourceRevisionId = snap.revisionId;
      } else {
        throw err;
      }
    }
  }

  const authorizedSecretReuse = Array.from(new Set((params.authorizedSecretReuse || []).map((s) => s.trim()).filter(Boolean)));
  if (authorizedSecretReuse.length > 0 && !params.canAuthorizeSecrets) {
    throw new PreviewServiceError(
      'Authorizing production secret reuse in previews requires secret management permission (projects.secrets).',
      403,
      'SECRET_REUSE_FORBIDDEN'
    );
  }

  const cleanVars: Record<string, string> = {};
  if (params.configOverrides?.vars) {
    for (const [k, v] of Object.entries(params.configOverrides.vars)) {
      if (!PREVIEW_VAR_NAME_RE.test(k.trim())) {
        throw new PreviewServiceError(`Invalid environment variable name "${k}".`, 400);
      }
      cleanVars[k.trim()] = String(v ?? '');
    }
  }
  const cleanOverrides: PreviewConfigOverrides = {
    ...(params.configOverrides?.compatibilityDate ? { compatibilityDate: params.configOverrides.compatibilityDate.trim() } : {}),
    ...(Array.isArray(params.configOverrides?.compatibilityFlags)
      ? { compatibilityFlags: params.configOverrides.compatibilityFlags.map((f) => f.trim()).filter(Boolean) }
      : {}),
    ...(typeof params.configOverrides?.observabilityEnabled === 'boolean'
      ? { observabilityEnabled: params.configOverrides.observabilityEnabled }
      : {}),
    ...(Object.keys(cleanVars).length > 0 ? { vars: cleanVars } : {}),
    ...(Array.isArray(params.configOverrides?.removedVars)
      ? { removedVars: params.configOverrides.removedVars.map((k) => k.trim()).filter(Boolean) }
      : {}),
    ...(params.configOverrides?.buildCommand !== undefined ? { buildCommand: params.configOverrides.buildCommand } : {}),
    ...(params.configOverrides?.outputDirectory !== undefined ? { outputDirectory: params.configOverrides.outputDirectory } : {}),
  };

  const approvals: Record<string, SharedResourceApprovalEntry> = {};
  const nowIso = new Date().toISOString();
  if (params.sharedResourceApprovals) {
    for (const [bName, entry] of Object.entries(params.sharedResourceApprovals)) {
      approvals[bName] = {
        mode: entry.mode === 'shared_approved' ? 'shared_approved' : 'preview_owned',
        approved: Boolean(entry.approved),
        resourceId: entry.resourceId ?? null,
        resourceName: entry.resourceName ?? null,
        approvedBy: entry.approved ? params.actorUserId : null,
        approvedAt: entry.approved ? nowIso : null,
        reason: entry.reason ?? null,
      };
    }
  }

  const ttlHours = Math.max(1, Math.min(720, Math.round(params.ttlHours ?? 72)));
  const expiresAt = new Date(Date.now() + ttlHours * 3600_000).toISOString();
  const previewId = generateUuid();
  const displayName = (params.name?.trim() || `Preview · ${slug}`).slice(0, 80);

  try {
    await env.DB.prepare(
      `INSERT INTO preview_environments (
        id, organization_id, project_id, slug, name, environment_name, target_script_name,
        cloudflare_account_id, source_revision_id, git_ref, git_commit_sha, status, lifecycle_step,
        status_message, requires_confirmation, config_overrides_json, shared_resource_approvals_json,
        authorized_secret_reuse_json, routing_mode, preview_hostname, preview_route_pattern, cf_zone_id,
        routing_status, health_status, cleanup_status, ttl_hours, last_activity_at, expires_at,
        idempotency_key, created_by, updated_by, created_at, updated_at
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'pending', 'awaiting_confirmation', ?, 1, ?, ?, ?, ?, ?, ?, ?, 'not_configured', 'not_run', 'not_needed', ?, ?, ?, ?, ?, ?, ?, ?)`
    )
      .bind(
        previewId,
        params.organizationId,
        params.projectId,
        slug,
        displayName,
        environmentName,
        targetScriptName,
        account.id,
        sourceRevisionId,
        params.gitRef?.trim() || null,
        params.gitCommitSha?.trim() || null,
        'Created preview draft. Review config diff, resource ownership, and confirm deployment.',
        JSON.stringify(cleanOverrides),
        JSON.stringify(approvals),
        JSON.stringify(authorizedSecretReuse),
        routingMode,
        routingCheck.normalizedHostname,
        routingCheck.normalizedRoutePattern,
        routingMode === 'workers_dev' ? null : (params.cfZoneId?.trim() || null),
        ttlHours,
        nowIso,
        expiresAt,
        params.idempotencyKey ?? null,
        params.actorUserId,
        params.actorUserId,
        nowIso,
        nowIso
      )
      .run();
  } catch (err) {
    const errMsg = (err instanceof Error ? err.message : String(err)).toLowerCase();
    if (errMsg.includes('unique') || errMsg.includes('constraint')) {
      if (params.idempotencyKey) {
        const raced = await env.DB.prepare(
          `SELECT id FROM preview_environments WHERE organization_id = ? AND project_id = ? AND idempotency_key = ?`
        )
          .bind(params.organizationId, params.projectId, params.idempotencyKey)
          .first<{ id: string }>();
        if (raced) {
          const row = await getRawPreviewRow(env, params.organizationId, raced.id);
          if (row) {
            return { preview: mapPreviewRow(row), idempotentReplay: true };
          }
        }
      }
      throw new PreviewServiceError(
        `A preview with slug "${slug}", script "${targetScriptName}", or hostname already exists.`,
        409,
        'PREVIEW_CONFLICT'
      );
    }
    throw err;
  }

  await addPreviewEvent(env, {
    organizationId: params.organizationId,
    previewEnvironmentId: previewId,
    projectId: params.projectId,
    eventType: 'preview.created',
    status: 'info',
    message: `Created preview "${slug}" targeting isolated script "${targetScriptName}" (TTL ${ttlHours}h).`,
    metadata: {
      slug,
      environmentName,
      targetScriptName,
      sourceRevisionId,
      routingMode,
      ttlHours,
    },
    actorUserId: params.actorUserId,
  });

  await recordAuditLog(env, {
    organizationId: params.organizationId,
    actorUserId: params.actorUserId,
    action: 'preview.created',
    resourceType: 'preview_environment',
    resourceId: previewId,
    status: 'success',
    ipAddress: params.ipAddress ?? undefined,
    details: {
      projectId: params.projectId,
      slug,
      targetScriptName,
      sourceRevisionId,
      routingMode,
    },
  });

  const row = await getRawPreviewRow(env, params.organizationId, previewId);
  return { preview: mapPreviewRow(row!) };
}

export async function listPreviewEnvironments(
  env: WorkerEnv,
  organizationId: string,
  options?: { projectId?: string; includeDeleted?: boolean }
): Promise<PreviewEnvironmentRecord[]> {
  // Automatically flag naturally expired previews truthfully
  const nowIso = new Date().toISOString();
  await env.DB.prepare(
    `UPDATE preview_environments
     SET status = 'expired',
         expired_at = COALESCE(expired_at, ?),
         cleanup_status = CASE WHEN cleanup_status = 'not_needed' THEN 'pending' ELSE cleanup_status END,
         status_message = 'Preview TTL expired and is awaiting cleanup.',
         updated_at = ?
     WHERE organization_id = ? AND deleted_at IS NULL
       AND status IN ('pending', 'ready', 'failed', 'unavailable')
       AND expires_at <= ?`
  )
    .bind(nowIso, nowIso, organizationId, nowIso)
    .run();

  const clauses = ['pe.organization_id = ?'];
  const binds: unknown[] = [organizationId];
  if (options?.projectId) {
    clauses.push('pe.project_id = ?');
    binds.push(options.projectId);
  }
  if (!options?.includeDeleted) {
    clauses.push("pe.deleted_at IS NULL AND pe.status != 'deleted'");
  }

  const rows = await env.DB.prepare(
    `SELECT pe.*,
            p.name AS project_name,
            p.slug AS project_slug,
            a.account_name AS account_name,
            a.cf_account_id AS cf_account_id,
            sr.revision_number AS source_revision_number,
            dr.revision_number AS deployed_revision_number
     FROM preview_environments pe
     JOIN worker_projects p ON p.id = pe.project_id
     JOIN cloudflare_accounts a ON a.id = pe.cloudflare_account_id
     LEFT JOIN project_revisions sr ON sr.id = pe.source_revision_id
     LEFT JOIN project_revisions dr ON dr.id = pe.deployed_revision_id
     WHERE ${clauses.join(' AND ')}
     ORDER BY pe.created_at DESC LIMIT 100`
  )
    .bind(...binds)
    .all<Record<string, unknown>>();

  return rows.results.map(mapPreviewRow);
}

async function provisionPreviewResources(
  env: WorkerEnv,
  preview: PreviewEnvironmentRecord,
  plan: PreviewDeploymentPlan,
  actorUserId: string
): Promise<{
  runId: string;
  resourceRecords: PreviewEnvironmentResourceRecord[];
}> {
  const account = await env.DB.prepare(
    `SELECT * FROM cloudflare_accounts WHERE id = ? AND organization_id = ?`
  )
    .bind(preview.cloudflareAccountId, preview.organizationId)
    .first<CloudflareAccountRow>();

  if (!account || account.status !== 'connected') {
    throw new PreviewServiceError('Connected Cloudflare account required for preview provisioning.', 409);
  }

  const token = await resolveAccountToken(env, account);
  const cf = new CloudflareApiClient({ fetchFn: env.fetchImpl });

  const nowIso = new Date().toISOString();
  const runId = generateUuid();

  await env.DB.prepare(
    `INSERT INTO deployment_provisioning_runs (
      id, organization_id, project_id, cloudflare_account_id, environment_name,
      plan_json, results_json, status, created_by, created_at
    ) VALUES (?, ?, ?, ?, ?, ?, '{}', 'running', ?, ?)`
  )
    .bind(
      runId,
      preview.organizationId,
      preview.projectId,
      preview.cloudflareAccountId,
      preview.environmentName,
      JSON.stringify({ previewId: preview.id, items: plan.resources }),
      actorUserId,
      nowIso
    )
    .run();

  const existingPreviewResources = await env.DB.prepare(
    `SELECT * FROM preview_environment_resources WHERE preview_environment_id = ? AND organization_id = ?`
  )
    .bind(preview.id, preview.organizationId)
    .all<Record<string, unknown>>();
  const existingByBinding = new Map(
    existingPreviewResources.results.map(mapPreviewResourceRow).map((r) => [`${r.bindingType}:${r.bindingName}`, r])
  );

  // Record ownership for the preview worker script itself
  const scriptKey = `worker_script:worker_script`;
  if (!existingByBinding.has(scriptKey)) {
    await env.DB.prepare(
      `INSERT INTO preview_environment_resources (
        id, organization_id, preview_environment_id, project_id, cloudflare_account_id,
        binding_name, binding_type, resource_id, resource_name, ownership_mode,
        provisioned_by_preview_id, cleanup_status, created_at, updated_at
      ) VALUES (?, ?, ?, ?, ?, 'worker_script', 'worker_script', ?, ?, 'preview_owned', ?, 'active', ?, ?)`
    )
      .bind(
        generateUuid(),
        preview.organizationId,
        preview.id,
        preview.projectId,
        preview.cloudflareAccountId,
        preview.targetScriptName,
        preview.targetScriptName,
        preview.id,
        nowIso,
        nowIso
      )
      .run();
  }

  const created: Array<{ bindingName: string; bindingType: string; resourceId: string; resourceName: string }> = [];
  const reusedShared: Array<{ bindingName: string; bindingType: string; resourceId: string }> = [];

  try {
    for (const item of plan.resources) {
      if (item.plannedMode === 'shared_approved') {
        if (!item.approved || !item.plannedResourceId) {
          throw new PreviewServiceError(
            `Shared binding "${item.bindingName}" requires explicit approval and a valid target resource ID.`,
            409,
            'SHARED_RESOURCE_APPROVAL_REQUIRED'
          );
        }
        const meta: Record<string, unknown> = {};
        if (item.bindingType === 'durable_object_namespace') {
          const prodDo = await env.DB.prepare(
            `SELECT metadata_json FROM worker_bindings
             WHERE organization_id = ? AND project_id = ? AND binding_type = 'durable_object_namespace' AND binding_name = ?
               AND LOWER(environment_name) IN ('production', 'all')
             ORDER BY CASE WHEN LOWER(environment_name) = 'production' THEN 0 ELSE 1 END
             LIMIT 1`
          )
            .bind(preview.organizationId, preview.projectId, item.bindingName)
            .first<{ metadata_json: string | null }>();
          const prodDoMeta = safeJsonParse<Record<string, unknown>>(prodDo?.metadata_json, {});
          if (typeof prodDoMeta.script_name === 'string' && prodDoMeta.script_name.trim()) {
            meta.script_name = prodDoMeta.script_name.trim();
          }
          meta.class_name = item.plannedResourceId;
        }
        await saveProjectBinding(env, {
          organizationId: preview.organizationId,
          projectId: preview.projectId,
          environmentName: preview.environmentName,
          cloudflareAccountId: preview.cloudflareAccountId,
          bindingType: item.bindingType,
          bindingName: item.bindingName,
          resourceId: item.plannedResourceId,
          metadata: meta,
          approved: true,
        });

        await env.DB.prepare(
          `INSERT INTO preview_environment_resources (
            id, organization_id, preview_environment_id, project_id, cloudflare_account_id,
            binding_name, binding_type, resource_id, resource_name, ownership_mode,
            provisioned_by_preview_id, cleanup_status, created_at, updated_at
          ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 'shared_approved', NULL, 'preserved_shared', ?, ?)
          ON CONFLICT(preview_environment_id, binding_type, binding_name) DO UPDATE SET
            resource_id = excluded.resource_id,
            resource_name = excluded.resource_name,
            ownership_mode = 'shared_approved',
            provisioned_by_preview_id = NULL,
            cleanup_status = 'preserved_shared',
            updated_at = excluded.updated_at`
        )
          .bind(
            generateUuid(),
            preview.organizationId,
            preview.id,
            preview.projectId,
            preview.cloudflareAccountId,
            item.bindingName,
            item.bindingType,
            item.plannedResourceId,
            item.plannedResourceName,
            nowIso,
            nowIso
          )
          .run();

        reusedShared.push({
          bindingName: item.bindingName,
          bindingType: item.bindingType,
          resourceId: item.plannedResourceId,
        });
        continue;
      }

      // preview_owned isolated resource
      const resKey = `${item.bindingType}:${item.bindingName}`;
      const already = existingByBinding.get(resKey);
      let resolvedId = already?.resourceId || item.plannedResourceId || '';
      let resolvedName = already?.resourceName || item.plannedResourceName;

      if (!resolvedId || already?.cleanupStatus === 'cleaned') {
        const assertIsolatedCandidate = async (candidateId: string, candidateName: string) => {
          if (
            item.productionResourceId &&
            (candidateId === item.productionResourceId || candidateName === item.productionResourceId)
          ) {
            throw new PreviewServiceError(
              `Safety block: remote ${item.bindingType} "${candidateName}" (${candidateId}) matches production resource without explicit shared approval.`,
              409,
              'PRODUCTION_RESOURCE_ISOLATION_VIOLATION'
            );
          }
          const [otherBinding, otherPreview] = await Promise.all([
            env.DB.prepare(
              `SELECT environment_name, binding_name FROM worker_bindings
               WHERE organization_id = ? AND binding_type = ? AND resource_id = ?
                 AND NOT (project_id = ? AND LOWER(environment_name) = LOWER(?))
               LIMIT 1`
            )
              .bind(preview.organizationId, item.bindingType, candidateId, preview.projectId, preview.environmentName)
              .first<{ environment_name: string; binding_name: string }>(),
            env.DB.prepare(
              `SELECT pe.slug FROM preview_environment_resources per
               JOIN preview_environments pe ON pe.id = per.preview_environment_id
               WHERE per.organization_id = ? AND per.preview_environment_id != ?
                 AND per.binding_type = ? AND (per.resource_id = ? OR LOWER(per.resource_name) = LOWER(?))
                 AND per.cleanup_status = 'active' AND pe.deleted_at IS NULL
               LIMIT 1`
            )
              .bind(preview.organizationId, preview.id, item.bindingType, candidateId, candidateName)
              .first<{ slug: string }>(),
          ]);
          if (otherBinding) {
            throw new PreviewServiceError(
              `Safety block: remote ${item.bindingType} "${candidateName}" (${candidateId}) is already bound to "${otherBinding.binding_name}" in "${otherBinding.environment_name}".`,
              409,
              'PRODUCTION_RESOURCE_ISOLATION_VIOLATION'
            );
          }
          if (otherPreview) {
            throw new PreviewServiceError(
              `Safety block: remote ${item.bindingType} "${candidateName}" (${candidateId}) is actively owned by preview "${otherPreview.slug}".`,
              409,
              'PREVIEW_RESOURCE_COLLISION'
            );
          }
        };

        if (item.bindingType === 'd1') {
          const existingD1s = await cf.listD1Databases(token, account.cf_account_id).catch(() => []);
          const safeMatch = existingD1s.find((d) => d.name === resolvedName);
          if (safeMatch) {
            await assertIsolatedCandidate(safeMatch.uuid, safeMatch.name);
            resolvedId = safeMatch.uuid;
            resolvedName = safeMatch.name;
          } else {
            const db = await cf.createD1Database(token, account.cf_account_id, resolvedName);
            resolvedId = db.uuid;
            resolvedName = db.name || resolvedName;
          }
        } else if (item.bindingType === 'kv_namespace') {
          const existingKvs = await cf.listKvNamespaces(token, account.cf_account_id).catch(() => []);
          const safeMatch = existingKvs.find((k) => k.title === resolvedName);
          if (safeMatch) {
            await assertIsolatedCandidate(safeMatch.id, safeMatch.title);
            resolvedId = safeMatch.id;
            resolvedName = safeMatch.title;
          } else {
            const kv = await cf.createKvNamespace(token, account.cf_account_id, resolvedName);
            resolvedId = kv.id;
            resolvedName = kv.title || resolvedName;
          }
        } else if (item.bindingType === 'r2_bucket') {
          const existingR2s = await cf.listR2Buckets(token, account.cf_account_id).catch(() => []);
          const safeMatch = existingR2s.find((b) => b.name === resolvedName);
          if (safeMatch) {
            await assertIsolatedCandidate(safeMatch.name, safeMatch.name);
            resolvedId = safeMatch.name;
            resolvedName = safeMatch.name;
          } else {
            const r2 = await cf.createR2Bucket(token, account.cf_account_id, resolvedName);
            resolvedId = r2.name || resolvedName;
            resolvedName = r2.name || resolvedName;
          }
        } else if (item.bindingType === 'queue') {
          const existingQueues = await cf.listQueues(token, account.cf_account_id).catch(() => []);
          const safeMatch = existingQueues.find((q) => q.queue_name === resolvedName);
          if (safeMatch) {
            await assertIsolatedCandidate(safeMatch.queue_name, safeMatch.queue_name);
            resolvedId = safeMatch.queue_name;
            resolvedName = safeMatch.queue_name;
          } else {
            const q = await cf.createQueue(token, account.cf_account_id, resolvedName);
            resolvedId = q.queue_name || resolvedName;
            resolvedName = q.queue_name || resolvedName;
          }
        }

        if (!resolvedId) {
          throw new PreviewServiceError(`Failed to resolve isolated resource ID for "${item.bindingName}".`, 500);
        }

        await assertIsolatedCandidate(resolvedId, resolvedName);

        created.push({
          bindingName: item.bindingName,
          bindingType: item.bindingType,
          resourceId: resolvedId,
          resourceName: resolvedName,
        });
      }

      await saveProjectBinding(env, {
        organizationId: preview.organizationId,
        projectId: preview.projectId,
        environmentName: preview.environmentName,
        cloudflareAccountId: preview.cloudflareAccountId,
        bindingType: item.bindingType,
        bindingName: item.bindingName,
        resourceId: resolvedId,
        metadata:
          item.bindingType === 'd1'
            ? { database_name: resolvedName }
            : item.bindingType === 'r2_bucket'
              ? { bucket_name: resolvedName }
              : item.bindingType === 'kv_namespace'
                ? { title: resolvedName }
                : { queue_name: resolvedName },
        approved: true,
      });

      await env.DB.prepare(
        `INSERT INTO preview_environment_resources (
          id, organization_id, preview_environment_id, project_id, cloudflare_account_id,
          binding_name, binding_type, resource_id, resource_name, ownership_mode,
          provisioned_by_preview_id, cleanup_status, created_at, updated_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 'preview_owned', ?, 'active', ?, ?)
        ON CONFLICT(preview_environment_id, binding_type, binding_name) DO UPDATE SET
          resource_id = excluded.resource_id,
          resource_name = excluded.resource_name,
          ownership_mode = 'preview_owned',
          provisioned_by_preview_id = excluded.provisioned_by_preview_id,
          cleanup_status = 'active',
          cleanup_error = NULL,
          cleaned_at = NULL,
          updated_at = excluded.updated_at`
      )
        .bind(
          generateUuid(),
          preview.organizationId,
          preview.id,
          preview.projectId,
          preview.cloudflareAccountId,
          item.bindingName,
          item.bindingType,
          resolvedId,
          resolvedName,
          preview.id,
          nowIso,
          nowIso
        )
        .run();
    }

    await env.DB.prepare(
      `UPDATE deployment_provisioning_runs
       SET status = 'completed', results_json = ?, completed_at = ?
       WHERE id = ?`
    )
      .bind(JSON.stringify({ created, existingLinked: reusedShared }), new Date().toISOString(), runId)
      .run();
  } catch (err) {
    const msg = redactSecrets(err instanceof Error ? err.message : 'Preview resource provisioning failed');
    await env.DB.prepare(
      `UPDATE deployment_provisioning_runs
       SET status = 'failed', results_json = ?, completed_at = ?
       WHERE id = ?`
    )
      .bind(JSON.stringify({ created, existingLinked: reusedShared, error: msg }), new Date().toISOString(), runId)
      .run();
    throw err;
  }

  const finalResources = await env.DB.prepare(
    `SELECT * FROM preview_environment_resources WHERE preview_environment_id = ? AND organization_id = ? ORDER BY created_at ASC`
  )
    .bind(preview.id, preview.organizationId)
    .all<Record<string, unknown>>();

  return {
    runId,
    resourceRecords: finalResources.results.map(mapPreviewResourceRow),
  };
}

async function createDerivedEffectiveRevision(
  env: WorkerEnv,
  preview: PreviewEnvironmentRecord,
  diff: PreviewConfigDiffReport,
  actorUserId: string
): Promise<string> {
  if (!preview.sourceRevisionId) {
    throw new PreviewServiceError('Preview does not have an immutable source revision selected.', 400);
  }
  const { revision: sourceRev, snapshot: sourceSnapshot } = await loadRevisionSnapshot(
    env,
    preview.organizationId,
    preview.projectId,
    preview.sourceRevisionId
  );

  // Build isolated bindingsSummary for preview.environmentName ONLY
  const bindingsSummary: SnapshotPackage['bindingsSummary'] = [];

  for (const v of diff.variables) {
    if (v.source === 'removed' || v.previewValue === null) continue;
    bindingsSummary.push({
      environmentName: preview.environmentName,
      cloudflareAccountId: preview.cloudflareAccountId,
      bindingType: 'plain_text',
      bindingName: v.name,
      plainValue: v.previewValue,
      encryptedValue: null,
      valueIv: null,
      resourceId: null,
      metadataJson: '{}',
    });
  }

  // Load preview-scoped bindings (provisioned preview_owned/shared_approved + preview secrets)
  const previewBindingsRes = await env.DB.prepare(
    `SELECT binding_type, binding_name, plain_value, encrypted_value, value_iv, resource_id, metadata_json
     FROM worker_bindings
     WHERE organization_id = ? AND project_id = ? AND LOWER(environment_name) = LOWER(?)`
  )
    .bind(preview.organizationId, preview.projectId, preview.environmentName)
    .all<{
      binding_type: string;
      binding_name: string;
      plain_value: string | null;
      encrypted_value: string | null;
      value_iv: string | null;
      resource_id: string | null;
      metadata_json: string;
    }>();

  const previewSecretsIncluded = new Set<string>();
  for (const pb of previewBindingsRes.results) {
    if (pb.binding_type === 'plain_text') continue;
    if (pb.binding_type === 'secret_text') {
      if (pb.encrypted_value && pb.value_iv) {
        previewSecretsIncluded.add(pb.binding_name);
        bindingsSummary.push({
          environmentName: preview.environmentName,
          cloudflareAccountId: preview.cloudflareAccountId,
          bindingType: 'secret_text',
          bindingName: pb.binding_name,
          plainValue: null,
          encryptedValue: pb.encrypted_value,
          valueIv: pb.value_iv,
          resourceId: null,
          metadataJson: pb.metadata_json || '{}',
        });
      }
      continue;
    }
    bindingsSummary.push({
      environmentName: preview.environmentName,
      cloudflareAccountId: preview.cloudflareAccountId,
      bindingType: pb.binding_type,
      bindingName: pb.binding_name,
      plainValue: pb.plain_value,
      encryptedValue: null,
      valueIv: null,
      resourceId: pb.resource_id,
      metadataJson: pb.metadata_json || '{}',
    });
  }

  // Include ONLY explicitly authorized production secret reuse if not overridden in preview
  if (preview.authorizedSecretReuse.length > 0) {
    const prodSecretsRes = await env.DB.prepare(
      `SELECT binding_name, encrypted_value, value_iv, metadata_json, environment_name, cloudflare_account_id
       FROM worker_bindings
       WHERE organization_id = ? AND project_id = ? AND binding_type = 'secret_text'
         AND LOWER(environment_name) IN ('production', 'all')
         AND (cloudflare_account_id = ? OR cloudflare_account_id IS NULL)`
    )
      .bind(preview.organizationId, preview.projectId, preview.cloudflareAccountId)
      .all<{
        binding_name: string;
        encrypted_value: string | null;
        value_iv: string | null;
        metadata_json: string;
        environment_name: string;
        cloudflare_account_id: string | null;
      }>();

    const bestProdSecret = new Map<string, (typeof prodSecretsRes.results)[number]>();
    for (const s of prodSecretsRes.results) {
      const prev = bestProdSecret.get(s.binding_name);
      const score = (r: typeof s) => (r.environment_name === 'production' ? 2 : 0) + (r.cloudflare_account_id ? 1 : 0);
      if (!prev || score(s) > score(prev)) {
        bestProdSecret.set(s.binding_name, s);
      }
    }

    for (const secretName of preview.authorizedSecretReuse) {
      if (previewSecretsIncluded.has(secretName)) continue;
      const found = bestProdSecret.get(secretName);
      if (found?.encrypted_value && found?.value_iv) {
        bindingsSummary.push({
          environmentName: preview.environmentName,
          cloudflareAccountId: preview.cloudflareAccountId,
          bindingType: 'secret_text',
          bindingName: secretName,
          plainValue: null,
          encryptedValue: found.encrypted_value,
          valueIv: found.value_iv,
          resourceId: null,
          metadataJson: found.metadata_json || '{}',
        });
      }
    }
  }

  // Upsert preview worker_configurations so processDeploymentJob picks up preview compat/observability only
  const nowIso = new Date().toISOString();
  const existingCfg = await env.DB.prepare(
    `SELECT id FROM worker_configurations
     WHERE organization_id = ? AND project_id = ? AND environment_name = ? AND COALESCE(cloudflare_account_id, '') = ?`
  )
    .bind(preview.organizationId, preview.projectId, preview.environmentName, preview.cloudflareAccountId)
    .first<{ id: string }>();

  if (existingCfg) {
    await env.DB.prepare(
      `UPDATE worker_configurations SET
        compatibility_date = ?, compatibility_flags_json = ?,
        observability_enabled = ?, routes_json = '[]', custom_domains_json = '[]',
        sync_status = 'pending', updated_at = ?
       WHERE id = ?`
    )
      .bind(
        diff.runtime.previewCompatibilityDate,
        JSON.stringify(diff.runtime.previewCompatibilityFlags),
        diff.runtime.previewObservabilityEnabled ? 1 : 0,
        nowIso,
        existingCfg.id
      )
      .run();
  } else {
    await env.DB.prepare(
      `INSERT INTO worker_configurations (
        id, organization_id, project_id, environment_name, cloudflare_account_id,
        compatibility_date, compatibility_flags_json, observability_enabled,
        routes_json, custom_domains_json, build_config_json, assets_config_json,
        do_migrations_json, sync_status, created_at, updated_at
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, '[]', '[]', '{}', '{}', '[]', 'pending', ?, ?)`
    )
      .bind(
        generateUuid(),
        preview.organizationId,
        preview.projectId,
        preview.environmentName,
        preview.cloudflareAccountId,
        diff.runtime.previewCompatibilityDate,
        JSON.stringify(diff.runtime.previewCompatibilityFlags),
        diff.runtime.previewObservabilityEnabled ? 1 : 0,
        nowIso,
        nowIso
      )
      .run();
  }

  // Create derived immutable snapshot WITHOUT touching worker_projects.current_revision_id
  const effectiveRevisionId = generateUuid();
  const r2SnapshotKey = `orgs/${preview.organizationId}/projects/${preview.projectId}/revisions/${effectiveRevisionId}.json`;
  const effectiveSnapshot: SnapshotPackage = {
    revisionId: effectiveRevisionId,
    projectId: preview.projectId,
    mainModule: sourceSnapshot.mainModule,
    compatibilityDate: diff.runtime.previewCompatibilityDate,
    compatibilityFlags: diff.runtime.previewCompatibilityFlags,
    observabilityEnabled: diff.runtime.previewObservabilityEnabled,
    files: sourceSnapshot.files,
    bindingsSummary,
    createdAt: nowIso,
  };

  const serialized = JSON.stringify(effectiveSnapshot);
  const checksumSha256 = sha256Hex(serialized);
  await env.SOURCE_BUCKET.put(r2SnapshotKey, serialized, {
    httpMetadata: { contentType: 'application/json' },
  });

  const manifestJson = JSON.stringify(
    sourceSnapshot.files.map((f) => ({
      filePath: f.filePath,
      sizeBytes: f.sizeBytes,
      checksumSha256: f.checksumSha256,
    }))
  );

  for (let attempt = 0; attempt < 8; attempt++) {
    const maxRow = await env.DB.prepare(
      `SELECT COALESCE(MAX(revision_number), 0) AS max_rev FROM project_revisions WHERE project_id = ?`
    )
      .bind(preview.projectId)
      .first<{ max_rev: number }>();
    const nextNum = (maxRow?.max_rev ?? 0) + 1;
    try {
      await env.DB.prepare(
        `INSERT INTO project_revisions (
          id, organization_id, project_id, revision_number, message,
          main_module, compatibility_date, compatibility_flags_json,
          manifest_json, r2_snapshot_key, checksum_sha256, created_by, created_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
      )
        .bind(
          effectiveRevisionId,
          preview.organizationId,
          preview.projectId,
          nextNum,
          `Preview "${preview.slug}" derived from r${sourceRev.revision_number}`,
          sourceSnapshot.mainModule,
          diff.runtime.previewCompatibilityDate,
          JSON.stringify(diff.runtime.previewCompatibilityFlags),
          manifestJson,
          r2SnapshotKey,
          checksumSha256,
          actorUserId,
          nowIso
        )
        .run();
      return effectiveRevisionId;
    } catch (err) {
      const msg = (err instanceof Error ? err.message : String(err)).toLowerCase();
      if (msg.includes('unique') || msg.includes('constraint')) continue;
      throw err;
    }
  }
  throw new PreviewServiceError('Failed to persist derived effective preview revision.', 500);
}

async function configurePreviewRoutingAfterDeploy(
  env: WorkerEnv,
  preview: PreviewEnvironmentRecord,
  actorUserId?: string | null
): Promise<PreviewEnvironmentRecord> {
  const account = await env.DB.prepare(
    `SELECT * FROM cloudflare_accounts WHERE id = ? AND organization_id = ?`
  )
    .bind(preview.cloudflareAccountId, preview.organizationId)
    .first<CloudflareAccountRow>();

  if (!account || account.status !== 'connected') {
    const errMsg = 'Target Cloudflare account is unavailable for routing configuration.';
    await env.DB.prepare(
      `UPDATE preview_environments SET routing_status = 'unavailable', preview_url = NULL, preview_url_source = 'unavailable', routing_error = ?, updated_at = ? WHERE id = ?`
    )
      .bind(errMsg, new Date().toISOString(), preview.id)
      .run();
    return mapPreviewRow((await getRawPreviewRow(env, preview.organizationId, preview.id))!);
  }

  const token = await resolveAccountToken(env, account);
  const cf = new CloudflareApiClient({ fetchFn: env.fetchImpl });
  const nowIso = new Date().toISOString();

  if (preview.routingMode === 'workers_dev') {
    try {
      await cf.setScriptSubdomain(token, account.cf_account_id, preview.targetScriptName, true);
      const acctSubdomain =
        (await cf.getAccountWorkersSubdomain(token, account.cf_account_id)) ||
        account.workers_dev_subdomain;

      if (!acctSubdomain) {
        const msg = 'Cloudflare account does not have an active workers.dev subdomain configured.';
        await env.DB.prepare(
          `UPDATE preview_environments SET
            routing_status = 'unavailable', preview_url = NULL, preview_url_source = 'unavailable',
            routing_error = ?, updated_at = ?
           WHERE id = ?`
        )
          .bind(msg, nowIso, preview.id)
          .run();
        await addPreviewEvent(env, {
          organizationId: preview.organizationId,
          previewEnvironmentId: preview.id,
          projectId: preview.projectId,
          eventType: 'preview.routing_unavailable',
          status: 'warning',
          message: msg,
          actorUserId,
        });
      } else {
        const previewUrl = `https://${preview.targetScriptName}.${acctSubdomain}.workers.dev`;
        await env.DB.prepare(
          `UPDATE preview_environments SET
            routing_status = 'active', preview_url = ?, preview_url_source = 'workers_dev',
            routing_error = NULL, updated_at = ?
           WHERE id = ?`
        )
          .bind(previewUrl, nowIso, preview.id)
          .run();
        await env.DB.prepare(
          `UPDATE cloudflare_accounts SET workers_dev_subdomain = ?, updated_at = ? WHERE id = ?`
        )
          .bind(acctSubdomain, nowIso, account.id)
          .run();
        await addPreviewEvent(env, {
          organizationId: preview.organizationId,
          previewEnvironmentId: preview.id,
          projectId: preview.projectId,
          eventType: 'preview.routing_configured',
          status: 'success',
          message: `Configured isolated preview URL ${previewUrl}.`,
          actorUserId,
        });
      }
    } catch (err) {
      const msg = redactSecrets(err instanceof Error ? err.message : 'Failed to enable preview workers.dev URL.');
      await env.DB.prepare(
        `UPDATE preview_environments SET
          routing_status = 'failed', preview_url = NULL, preview_url_source = 'unavailable',
          routing_error = ?, updated_at = ?
         WHERE id = ?`
      )
        .bind(msg, nowIso, preview.id)
        .run();
      await addPreviewEvent(env, {
        organizationId: preview.organizationId,
        previewEnvironmentId: preview.id,
        projectId: preview.projectId,
        eventType: 'preview.routing_failed',
        status: 'error',
        message: msg,
        actorUserId,
      });
    }
    return mapPreviewRow((await getRawPreviewRow(env, preview.organizationId, preview.id))!);
  }

  // custom_domain or worker_route
  const collision = await checkPreviewRoutingCollisions(env, {
    organizationId: preview.organizationId,
    previewId: preview.id,
    cloudflareAccountId: preview.cloudflareAccountId,
    targetScriptName: preview.targetScriptName,
    routingMode: preview.routingMode,
    previewHostname: preview.previewHostname,
    previewRoutePattern: preview.previewRoutePattern,
    cfZoneId: preview.cfZoneId,
    checkRemoteCloudflare: true,
  });

  if (!collision.ok || !collision.normalizedHostname || !preview.cfZoneId) {
    const errMsg = collision.error || 'Preview custom routing failed collision verification.';
    await env.DB.prepare(
      `UPDATE preview_environments SET
        routing_status = 'failed', preview_url = NULL, preview_url_source = 'unavailable',
        routing_error = ?, updated_at = ?
       WHERE id = ?`
    )
      .bind(errMsg, nowIso, preview.id)
      .run();
    await addPreviewEvent(env, {
      organizationId: preview.organizationId,
      previewEnvironmentId: preview.id,
      projectId: preview.projectId,
      eventType: 'preview.routing_blocked',
      status: 'error',
      message: errMsg,
      actorUserId,
    });
    return mapPreviewRow((await getRawPreviewRow(env, preview.organizationId, preview.id))!);
  }

  try {
    if (preview.routingMode === 'custom_domain') {
      const attached = await cf.attachCustomDomain(token, account.cf_account_id, {
        hostname: collision.normalizedHostname,
        zoneId: preview.cfZoneId,
        service: preview.targetScriptName,
        environment: 'production',
      });
      const previewUrl = `https://${collision.normalizedHostname}`;
      await env.DB.prepare(
        `UPDATE preview_environments SET
          cf_custom_domain_id = ?, routing_status = 'active', preview_url = ?,
          preview_url_source = 'custom_domain', routing_error = NULL, updated_at = ?
         WHERE id = ?`
      )
        .bind(attached.id, previewUrl, nowIso, preview.id)
        .run();
      await env.DB.prepare(
        `INSERT INTO preview_environment_resources (
          id, organization_id, preview_environment_id, project_id, cloudflare_account_id,
          binding_name, binding_type, resource_id, resource_name, cf_zone_id, ownership_mode,
          provisioned_by_preview_id, cleanup_status, created_at, updated_at
        ) VALUES (?, ?, ?, ?, ?, ?, 'custom_domain', ?, ?, ?, 'preview_owned', ?, 'active', ?, ?)
        ON CONFLICT(preview_environment_id, binding_type, binding_name) DO UPDATE SET
          resource_id = excluded.resource_id,
          resource_name = excluded.resource_name,
          cf_zone_id = excluded.cf_zone_id,
          cleanup_status = 'active',
          updated_at = excluded.updated_at`
      )
        .bind(
          generateUuid(),
          preview.organizationId,
          preview.id,
          preview.projectId,
          preview.cloudflareAccountId,
          collision.normalizedHostname,
          attached.id,
          collision.normalizedHostname,
          preview.cfZoneId,
          preview.id,
          nowIso,
          nowIso
        )
        .run();
      await addPreviewEvent(env, {
        organizationId: preview.organizationId,
        previewEnvironmentId: preview.id,
        projectId: preview.projectId,
        eventType: 'preview.routing_configured',
        status: 'success',
        message: `Attached isolated Cloudflare custom domain ${previewUrl}.`,
        actorUserId,
      });
    } else {
      // worker_route
      const routePattern = collision.normalizedRoutePattern || `${collision.normalizedHostname}/*`;
      let dnsRecordId = preview.dnsRecordId;
      if (!dnsRecordId) {
        const existingDns = await cf.listDnsRecords(token, preview.cfZoneId, collision.normalizedHostname).catch(() => []);
        if (existingDns.length === 0) {
          const createdDns = await cf.createDnsRecord(token, preview.cfZoneId, {
            type: 'AAAA',
            name: collision.normalizedHostname,
            content: '100::',
            proxied: true,
            ttl: 1,
          });
          dnsRecordId = createdDns.id;
          await env.DB.prepare(
            `INSERT INTO preview_environment_resources (
              id, organization_id, preview_environment_id, project_id, cloudflare_account_id,
              binding_name, binding_type, resource_id, resource_name, cf_zone_id, ownership_mode,
              provisioned_by_preview_id, cleanup_status, created_at, updated_at
            ) VALUES (?, ?, ?, ?, ?, ?, 'dns_record', ?, ?, ?, 'preview_owned', ?, 'active', ?, ?)
            ON CONFLICT(preview_environment_id, binding_type, binding_name) DO UPDATE SET
              resource_id = excluded.resource_id,
              cf_zone_id = excluded.cf_zone_id,
              cleanup_status = 'active',
              updated_at = excluded.updated_at`
          )
            .bind(
              generateUuid(),
              preview.organizationId,
              preview.id,
              preview.projectId,
              preview.cloudflareAccountId,
              collision.normalizedHostname,
              dnsRecordId,
              collision.normalizedHostname,
              preview.cfZoneId,
              preview.id,
              nowIso,
              nowIso
            )
            .run();
          await env.DB.prepare(
            `UPDATE preview_environments SET dns_record_id = ?, updated_at = ? WHERE id = ?`
          )
            .bind(dnsRecordId, nowIso, preview.id)
            .run();
        } else if (existingDns[0]?.id) {
          // Only adopt an existing DNS record if this preview already owns it in preview_environment_resources
          const ownedDnsRow = await env.DB.prepare(
            `SELECT id FROM preview_environment_resources
             WHERE preview_environment_id = ? AND organization_id = ? AND binding_type = 'dns_record'
               AND resource_id = ? AND ownership_mode = 'preview_owned'
             LIMIT 1`
          )
            .bind(preview.id, preview.organizationId, existingDns[0].id)
            .first<{ id: string }>();
          dnsRecordId = ownedDnsRow ? existingDns[0].id : null;
        }
      }

      const existingRoutes = await cf.listWorkerRoutes(token, preview.cfZoneId).catch(() => []);
      const existingOwnedRoute = existingRoutes.find(
        (r) =>
          r.pattern.toLowerCase() === routePattern.toLowerCase() &&
          (r.script || '').toLowerCase() === preview.targetScriptName.toLowerCase()
      );
      const routeObj =
        existingOwnedRoute ||
        (await cf.createWorkerRoute(token, preview.cfZoneId, routePattern, preview.targetScriptName));
      const previewUrl = `https://${collision.normalizedHostname}`;
      await env.DB.prepare(
        `UPDATE preview_environments SET
          cf_route_id = ?, dns_record_id = ?, preview_route_pattern = ?,
          routing_status = 'active', preview_url = ?, preview_url_source = 'worker_route',
          routing_error = NULL, updated_at = ?
         WHERE id = ?`
      )
        .bind(routeObj.id, dnsRecordId, routePattern, previewUrl, nowIso, preview.id)
        .run();

      await env.DB.prepare(
        `INSERT INTO preview_environment_resources (
          id, organization_id, preview_environment_id, project_id, cloudflare_account_id,
          binding_name, binding_type, resource_id, resource_name, cf_zone_id, ownership_mode,
          provisioned_by_preview_id, cleanup_status, created_at, updated_at
        ) VALUES (?, ?, ?, ?, ?, ?, 'worker_route', ?, ?, ?, 'preview_owned', ?, 'active', ?, ?)
        ON CONFLICT(preview_environment_id, binding_type, binding_name) DO UPDATE SET
          resource_id = excluded.resource_id,
          cf_zone_id = excluded.cf_zone_id,
          cleanup_status = 'active',
          updated_at = excluded.updated_at`
      )
        .bind(
          generateUuid(),
          preview.organizationId,
          preview.id,
          preview.projectId,
          preview.cloudflareAccountId,
          routePattern,
          routeObj.id,
          routePattern,
          preview.cfZoneId,
          preview.id,
          nowIso,
          nowIso
        )
        .run();

      await addPreviewEvent(env, {
        organizationId: preview.organizationId,
        previewEnvironmentId: preview.id,
        projectId: preview.projectId,
        eventType: 'preview.routing_configured',
        status: 'success',
        message: `Configured isolated Worker route "${routePattern}" (${previewUrl}).`,
        actorUserId,
      });
    }
  } catch (err) {
    const msg = redactSecrets(err instanceof Error ? err.message : 'Preview custom routing failed.');
    await env.DB.prepare(
      `UPDATE preview_environments SET
        routing_status = 'failed', preview_url = NULL, preview_url_source = 'unavailable',
        routing_error = ?, updated_at = ?
       WHERE id = ?`
    )
      .bind(msg, nowIso, preview.id)
      .run();
    await addPreviewEvent(env, {
      organizationId: preview.organizationId,
      previewEnvironmentId: preview.id,
      projectId: preview.projectId,
      eventType: 'preview.routing_failed',
      status: 'error',
      message: msg,
      actorUserId,
    });
  }

  return mapPreviewRow((await getRawPreviewRow(env, preview.organizationId, preview.id))!);
}

export async function syncPreviewDeploymentStatus(
  env: WorkerEnv,
  organizationId: string,
  previewId: string,
  actorUserId?: string | null,
  options?: { allowBuildResume?: boolean }
): Promise<PreviewEnvironmentRecord> {
  const row = await getRawPreviewRow(env, organizationId, previewId);
  if (!row) {
    throw new PreviewServiceError('Preview environment not found.', 404, 'PREVIEW_NOT_FOUND');
  }
  let preview = mapPreviewRow(row);
  const nowIso = new Date().toISOString();

  // Check TTL expiry if non-terminal
  if (
    !preview.deletedAt &&
    ['pending', 'ready', 'failed', 'unavailable'].includes(preview.status) &&
    preview.expiresAt <= nowIso
  ) {
    await env.DB.prepare(
      `UPDATE preview_environments SET
        status = 'expired',
        expired_at = COALESCE(expired_at, ?),
        cleanup_status = CASE WHEN cleanup_status = 'not_needed' THEN 'pending' ELSE cleanup_status END,
        status_message = 'Preview TTL expired.',
        updated_at = ?
       WHERE id = ? AND organization_id = ?`
    )
      .bind(nowIso, nowIso, preview.id, organizationId)
      .run();
    return mapPreviewRow((await getRawPreviewRow(env, organizationId, preview.id))!);
  }

  // Reconcile pending build run if in 'building'
  if (preview.status === 'building' && preview.lastBuildRunId) {
    const buildRow = await env.DB.prepare(
      `SELECT status, error_message FROM project_build_runs WHERE id = ? AND organization_id = ?`
    )
      .bind(preview.lastBuildRunId, organizationId)
      .first<{ status: string; error_message: string | null }>();

    if (buildRow) {
      if (buildRow.status === 'failed' || buildRow.status === 'cancelled') {
        await env.DB.prepare(
          `UPDATE preview_environments SET status = 'failed', lifecycle_step = 'build_failed', status_message = ?, updated_at = ? WHERE id = ?`
        )
          .bind(buildRow.error_message || `Build ${buildRow.status}`, nowIso, preview.id)
          .run();
        return mapPreviewRow((await getRawPreviewRow(env, organizationId, preview.id))!);
      }
      if (buildRow.status === 'runner_unavailable') {
        await env.DB.prepare(
          `UPDATE preview_environments SET status = 'unavailable', lifecycle_step = 'build_runner_unavailable', status_message = ?, updated_at = ? WHERE id = ?`
        )
          .bind(buildRow.error_message || 'External build runner unavailable', nowIso, preview.id)
          .run();
        return mapPreviewRow((await getRawPreviewRow(env, organizationId, preview.id))!);
      }
      if (options?.allowBuildResume && buildRow.status === 'succeeded' && !preview.lastDeploymentId) {
        try {
          const { diff, plan } = await computeConfirmationState(env, preview);
          if (!preview.requiresConfirmation && plan.canConfirmDeploy) {
            // Atomic claim prevents concurrent /sync calls from dispatching duplicate provisions/deployments
            const claimIso = new Date().toISOString();
            const claimRes = await env.DB.prepare(
              `UPDATE preview_environments
               SET status = 'provisioning', lifecycle_step = 'provisioning_resources',
                   status_message = 'Build succeeded; provisioning preview resources...', updated_at = ?
               WHERE id = ? AND organization_id = ? AND status = 'building' AND last_deployment_id IS NULL
                 AND deleted_at IS NULL AND (cleanup_lock_until IS NULL OR cleanup_lock_until < ?)`
            )
              .bind(claimIso, preview.id, organizationId, claimIso)
              .run();
            if (Number(claimRes.meta?.changes ?? 0) === 0) {
              return mapPreviewRow((await getRawPreviewRow(env, organizationId, preview.id))!);
            }
            preview = mapPreviewRow((await getRawPreviewRow(env, organizationId, preview.id))!);
            const effectiveActor = actorUserId || preview.confirmedBy || preview.updatedBy || preview.createdBy || 'system';
            const resumed = await executeProvisionAndDeployForPreview(env, {
              preview,
              diff,
              plan,
              actorUserId: effectiveActor,
              skipInlineSync: true,
            });
            preview = resumed.preview;
          }
        } catch (err) {
          const msg = redactSecrets(err instanceof Error ? err.message : 'Preview deployment failed after build completion.');
          await env.DB.prepare(
            `UPDATE preview_environments SET status = 'failed', lifecycle_step = 'provisioning_failed', status_message = ?, updated_at = ? WHERE id = ?`
          )
            .bind(msg, new Date().toISOString(), preview.id)
            .run();
          return mapPreviewRow((await getRawPreviewRow(env, organizationId, preview.id))!);
        }
      }
    }
  }

  // Reconcile deployment job state if deploying
  if (preview.lastDeploymentId && ['deploying', 'provisioning'].includes(preview.status)) {
    const depRow = await env.DB.prepare(
      `SELECT status, error_message, workers_dev_url FROM deployments WHERE id = ? AND organization_id = ?`
    )
      .bind(preview.lastDeploymentId, organizationId)
      .first<{ status: string; error_message: string | null; workers_dev_url: string | null }>();

    if (depRow) {
      if (depRow.status === 'Success') {
        await env.DB.prepare(
          `UPDATE preview_environments SET
            status = 'ready',
            lifecycle_step = 'deployed',
            deployed_revision_id = COALESCE(source_revision_id, deployed_revision_id),
            status_message = 'Preview deployed to isolated Worker.',
            last_activity_at = ?,
            updated_at = ?
           WHERE id = ? AND organization_id = ?`
        )
          .bind(nowIso, nowIso, preview.id, organizationId)
          .run();

        await addPreviewEvent(env, {
          organizationId,
          previewEnvironmentId: preview.id,
          projectId: preview.projectId,
          eventType: 'preview.deployed',
          status: 'success',
          message: `Preview deployment succeeded on "${preview.targetScriptName}".`,
          metadata: { deploymentId: preview.lastDeploymentId, sourceRevisionId: preview.sourceRevisionId },
          actorUserId,
        });

        preview = mapPreviewRow((await getRawPreviewRow(env, organizationId, preview.id))!);
        if (preview.routingStatus !== 'active' || !preview.previewUrl) {
          preview = await configurePreviewRoutingAfterDeploy(env, preview, actorUserId);
        }
      } else if (depRow.status === 'Failed' || depRow.status === 'Cancelled') {
        const errMsg = depRow.error_message || `Deployment ${depRow.status.toLowerCase()}.`;
        await env.DB.prepare(
          `UPDATE preview_environments SET
            status = 'failed',
            lifecycle_step = 'deployment_failed',
            status_message = ?,
            updated_at = ?
           WHERE id = ? AND organization_id = ?`
        )
          .bind(redactSecrets(errMsg), nowIso, preview.id, organizationId)
          .run();

        await addPreviewEvent(env, {
          organizationId,
          previewEnvironmentId: preview.id,
          projectId: preview.projectId,
          eventType: 'preview.deploy_failed',
          status: 'error',
          message: redactSecrets(errMsg),
          metadata: { deploymentId: preview.lastDeploymentId },
          actorUserId,
        });
      }
    }
  } else if (
    options?.allowBuildResume &&
    !preview.deletedAt &&
    preview.status === 'ready' &&
    (preview.routingStatus !== 'active' || !preview.previewUrl)
  ) {
    preview = await configurePreviewRoutingAfterDeploy(env, preview, actorUserId);
  }

  return mapPreviewRow((await getRawPreviewRow(env, organizationId, preview.id))!);
}

export async function syncPreviewAfterQueueJob(
  env: WorkerEnv,
  organizationId: string,
  deploymentId: string
): Promise<void> {
  const previewRow = await env.DB.prepare(
    `SELECT id FROM preview_environments WHERE organization_id = ? AND last_deployment_id = ? LIMIT 1`
  )
    .bind(organizationId, deploymentId)
    .first<{ id: string }>();
  if (previewRow) {
    await syncPreviewDeploymentStatus(env, organizationId, previewRow.id, null);
  }
}

export async function getPreviewEnvironmentDetail(
  env: WorkerEnv,
  organizationId: string,
  previewId: string
): Promise<{
  preview: PreviewEnvironmentRecord;
  diff: PreviewConfigDiffReport;
  plan: PreviewDeploymentPlan;
  resources: PreviewEnvironmentResourceRecord[];
  events: PreviewEnvironmentEventRecord[];
  healthChecks: Array<Record<string, unknown>>;
  deployments: Array<Record<string, unknown>>;
  buildRuns: BuildRunRecord[];
}> {
  const preview = await syncPreviewDeploymentStatus(env, organizationId, previewId, null, {
    allowBuildResume: false,
  });
  const [{ diff, plan }, resourcesRes, eventsRes, healthRes, deploymentsRes, allBuilds] = await Promise.all([
    computeConfirmationState(env, preview),
    env.DB.prepare(
      `SELECT * FROM preview_environment_resources WHERE preview_environment_id = ? AND organization_id = ? ORDER BY created_at ASC`
    )
      .bind(preview.id, organizationId)
      .all<Record<string, unknown>>(),
    env.DB.prepare(
      `SELECT e.*, u.email AS actor_email, u.full_name AS actor_name
       FROM preview_environment_events e
       LEFT JOIN users u ON u.id = e.actor_user_id
       WHERE e.preview_environment_id = ? AND e.organization_id = ?
       ORDER BY e.created_at DESC LIMIT 80`
    )
      .bind(preview.id, organizationId)
      .all<Record<string, unknown>>(),
    env.DB.prepare(
      `SELECT id, target_url, source_type, check_status, http_status, response_time_ms,
              ssl_status, dns_status, route_status, error_message, degraded_reason, checked_at
       FROM application_health_checks
       WHERE organization_id = ? AND preview_environment_id = ?
       ORDER BY checked_at DESC, rowid DESC LIMIT 20`
    )
      .bind(organizationId, preview.id)
      .all<Record<string, unknown>>(),
    env.DB.prepare(
      `SELECT d.id, d.target_script_name, d.environment_name, d.status, d.cf_version_id,
              d.cf_deployment_id, d.revision_id, d.error_message, d.duration_ms,
              d.created_at, d.completed_at, a.account_name
       FROM deployments d
       JOIN cloudflare_accounts a ON a.id = d.cloudflare_account_id
       WHERE d.organization_id = ? AND d.project_id = ? AND d.environment_name = ?
       ORDER BY d.created_at DESC LIMIT 15`
    )
      .bind(organizationId, preview.projectId, preview.environmentName)
      .all<Record<string, unknown>>(),
    listBuildRuns(env, organizationId, preview.projectId, 20),
  ]);

  return {
    preview,
    diff,
    plan,
    resources: resourcesRes.results.map(mapPreviewResourceRow),
    events: eventsRes.results.map(mapPreviewEventRow),
    healthChecks: healthRes.results,
    deployments: deploymentsRes.results,
    buildRuns: allBuilds.filter((b) => b.environmentName === preview.environmentName).slice(0, 10),
  };
}

export async function getPreviewLogsAndDiagnostics(
  env: WorkerEnv,
  auth: AuthContext,
  previewId: string
): Promise<{
  preview: PreviewEnvironmentRecord;
  events: PreviewEnvironmentEventRecord[];
  deployments: Array<{
    id: string;
    status: string;
    cfVersionId: string | null;
    errorMessage: string | null;
    logs: Array<{ timestamp: string; level: string; message: string }>;
    createdAt: string;
    completedAt: string | null;
  }>;
  buildRuns: BuildRunRecord[];
  healthChecks: Array<Record<string, unknown>>;
}> {
  const row = await getRawPreviewRow(env, auth.organizationId, previewId);
  if (!row) {
    throw new PreviewServiceError('Preview environment not found.', 404, 'PREVIEW_NOT_FOUND');
  }
  const preview = mapPreviewRow(row);

  const [eventsRes, depRes, buildRuns, healthRes] = await Promise.all([
    env.DB.prepare(
      `SELECT e.*, u.email AS actor_email, u.full_name AS actor_name
       FROM preview_environment_events e
       LEFT JOIN users u ON u.id = e.actor_user_id
       WHERE e.preview_environment_id = ? AND e.organization_id = ?
       ORDER BY e.created_at DESC LIMIT 100`
    )
      .bind(preview.id, auth.organizationId)
      .all<Record<string, unknown>>(),
    env.DB.prepare(
      `SELECT id, status, cf_version_id, error_message, logs_json, created_at, completed_at
       FROM deployments
       WHERE organization_id = ? AND project_id = ? AND environment_name = ?
       ORDER BY created_at DESC LIMIT 10`
    )
      .bind(auth.organizationId, preview.projectId, preview.environmentName)
      .all<Record<string, unknown>>(),
    listBuildRuns(env, auth.organizationId, preview.projectId, 20),
    env.DB.prepare(
      `SELECT id, target_url, check_status, http_status, response_time_ms,
              ssl_status, dns_status, route_status, error_message, degraded_reason, checked_at
       FROM application_health_checks
       WHERE organization_id = ? AND preview_environment_id = ?
       ORDER BY checked_at DESC, rowid DESC LIMIT 20`
    )
      .bind(auth.organizationId, preview.id)
      .all<Record<string, unknown>>(),
  ]);

  return {
    preview,
    events: eventsRes.results.map(mapPreviewEventRow),
    deployments: depRes.results.map((d) => ({
      id: String(d.id),
      status: String(d.status),
      cfVersionId: d.cf_version_id ? String(d.cf_version_id) : null,
      errorMessage: d.error_message ? redactSecrets(String(d.error_message)) : null,
      logs: safeJsonParse<Array<{ timestamp: string; level: string; message: string }>>(
        d.logs_json as string | null,
        []
      ).map((l) => ({
        ...l,
        message: redactSecrets(String(l.message || '')),
      })),
      createdAt: String(d.created_at),
      completedAt: d.completed_at ? String(d.completed_at) : null,
    })),
    buildRuns: buildRuns.filter((b) => b.environmentName === preview.environmentName).slice(0, 10),
    healthChecks: healthRes.results,
  };
}

export async function updatePreviewConfiguration(
  env: WorkerEnv,
  params: {
    organizationId: string;
    previewId: string;
    actorUserId: string;
    name?: string;
    ttlHours?: number;
    routingMode?: PreviewRoutingMode;
    previewHostname?: string | null;
    previewRoutePattern?: string | null;
    cfZoneId?: string | null;
    configOverrides?: PreviewConfigOverrides;
    sharedResourceApprovals?: Record<string, SharedResourceApprovalEntry>;
    authorizedSecretReuse?: string[];
    canAuthorizeSecrets?: boolean;
    ipAddress?: string | null;
  }
): Promise<PreviewEnvironmentRecord> {
  const row = await getRawPreviewRow(env, params.organizationId, params.previewId);
  if (!row) {
    throw new PreviewServiceError('Preview environment not found.', 404, 'PREVIEW_NOT_FOUND');
  }
  const existing = mapPreviewRow(row);
  if (existing.deletedAt || existing.status === 'deleted' || existing.status === 'deleting') {
    throw new PreviewServiceError('Deleted or deleting previews cannot be reconfigured.', 409, 'PREVIEW_TERMINAL');
  }
  if (['provisioning', 'building', 'deploying'].includes(existing.status)) {
    throw new PreviewServiceError(
      `Cannot update configuration while preview is actively ${existing.status}.`,
      409,
      'PREVIEW_DEPLOY_IN_PROGRESS'
    );
  }
  if (params.authorizedSecretReuse !== undefined && !params.canAuthorizeSecrets) {
    throw new PreviewServiceError(
      'Authorizing production secret reuse requires projects.secrets permission.',
      403,
      'SECRET_REUSE_FORBIDDEN'
    );
  }

  const nextRoutingMode = params.routingMode ?? existing.routingMode;
  const nextHostname =
    params.previewHostname !== undefined ? params.previewHostname : existing.previewHostname;
  const nextRoutePattern =
    params.previewRoutePattern !== undefined ? params.previewRoutePattern : existing.previewRoutePattern;
  const nextZoneId = params.cfZoneId !== undefined ? params.cfZoneId : existing.cfZoneId;

  const routeCheck = await checkPreviewRoutingCollisions(env, {
    organizationId: params.organizationId,
    previewId: existing.id,
    cloudflareAccountId: existing.cloudflareAccountId,
    targetScriptName: existing.targetScriptName,
    routingMode: nextRoutingMode,
    previewHostname: nextHostname,
    previewRoutePattern: nextRoutePattern,
    cfZoneId: nextZoneId,
    checkRemoteCloudflare: nextRoutingMode !== 'workers_dev',
  });
  if (!routeCheck.ok) {
    throw new PreviewServiceError(routeCheck.error || 'Routing configuration collision detected.', 409, 'ROUTING_COLLISION');
  }

  const nextOverrides: PreviewConfigOverrides = {
    ...existing.configOverrides,
    ...(params.configOverrides || {}),
  };
  if (params.configOverrides?.vars) {
    const mergedVars: Record<string, string> = { ...(existing.configOverrides.vars || {}) };
    for (const [k, v] of Object.entries(params.configOverrides.vars)) {
      if (!PREVIEW_VAR_NAME_RE.test(k.trim())) {
        throw new PreviewServiceError(`Invalid environment variable name "${k}".`, 400);
      }
      mergedVars[k.trim()] = String(v ?? '');
    }
    nextOverrides.vars = mergedVars;
  }

  const nowIso = new Date().toISOString();
  const nextApprovals: Record<string, SharedResourceApprovalEntry> = { ...existing.sharedResourceApprovals };
  if (params.sharedResourceApprovals) {
    for (const [bName, entry] of Object.entries(params.sharedResourceApprovals)) {
      nextApprovals[bName] = {
        mode: entry.mode === 'shared_approved' ? 'shared_approved' : 'preview_owned',
        approved: Boolean(entry.approved),
        resourceId: entry.resourceId ?? null,
        resourceName: entry.resourceName ?? null,
        approvedBy: entry.approved ? params.actorUserId : null,
        approvedAt: entry.approved ? nowIso : null,
        reason: entry.reason ?? null,
      };
    }
  }

  const nextAuthorizedSecrets =
    params.authorizedSecretReuse !== undefined
      ? Array.from(new Set(params.authorizedSecretReuse.map((s) => s.trim()).filter(Boolean)))
      : existing.authorizedSecretReuse;

  let nextTtl = existing.ttlHours;
  let nextExpiresAt = existing.expiresAt;
  if (params.ttlHours !== undefined) {
    nextTtl = Math.max(1, Math.min(720, Math.round(params.ttlHours)));
    nextExpiresAt = new Date(Date.now() + nextTtl * 3600_000).toISOString();
  }

  const cfgUpdateRes = await env.DB.prepare(
    `UPDATE preview_environments SET
      name = ?,
      ttl_hours = ?,
      expires_at = ?,
      routing_mode = ?,
      preview_hostname = ?,
      preview_route_pattern = ?,
      cf_zone_id = ?,
      config_overrides_json = ?,
      shared_resource_approvals_json = ?,
      authorized_secret_reuse_json = ?,
      requires_confirmation = 1,
      confirmed_by = NULL,
      confirmed_at = NULL,
      confirmation_digest = NULL,
      status = CASE WHEN status = 'expired' THEN 'pending' ELSE status END,
      expired_at = CASE WHEN status = 'expired' THEN NULL ELSE expired_at END,
      cleanup_status = CASE WHEN status = 'expired' THEN 'not_needed' ELSE cleanup_status END,
      last_activity_at = ?,
      updated_by = ?,
      updated_at = ?
     WHERE id = ? AND organization_id = ?
       AND deleted_at IS NULL
       AND status NOT IN ('provisioning', 'building', 'deploying', 'deleting', 'deleted')
       AND (cleanup_lock_until IS NULL OR cleanup_lock_until < ?)`
  )
    .bind(
      params.name?.trim() || existing.name,
      nextTtl,
      nextExpiresAt,
      nextRoutingMode,
      routeCheck.normalizedHostname,
      routeCheck.normalizedRoutePattern,
      nextRoutingMode === 'workers_dev' ? null : (nextZoneId?.trim() || null),
      JSON.stringify(nextOverrides),
      JSON.stringify(nextApprovals),
      JSON.stringify(nextAuthorizedSecrets),
      nowIso,
      params.actorUserId,
      nowIso,
      existing.id,
      params.organizationId,
      nowIso
    )
    .run();

  if (Number(cfgUpdateRes.meta?.changes ?? 0) === 0) {
    throw new PreviewServiceError(
      'Preview configuration cannot be updated while deployment or cleanup is in progress.',
      409,
      'PREVIEW_BUSY'
    );
  }

  await addPreviewEvent(env, {
    organizationId: params.organizationId,
    previewEnvironmentId: existing.id,
    projectId: existing.projectId,
    eventType: 'preview.config_updated',
    status: 'info',
    message: 'Preview configuration updated; explicit confirmation required before deployment.',
    metadata: {
      routingMode: nextRoutingMode,
      previewHostname: routeCheck.normalizedHostname,
      ttlHours: nextTtl,
      sharedApprovalsUpdated: Boolean(params.sharedResourceApprovals),
      authorizedSecretReuseCount: nextAuthorizedSecrets.length,
    },
    actorUserId: params.actorUserId,
  });

  await recordAuditLog(env, {
    organizationId: params.organizationId,
    actorUserId: params.actorUserId,
    action: 'preview.config_updated',
    resourceType: 'preview_environment',
    resourceId: existing.id,
    status: 'success',
    ipAddress: params.ipAddress ?? undefined,
    details: {
      projectId: existing.projectId,
      slug: existing.slug,
      routingMode: nextRoutingMode,
    },
  });

  return mapPreviewRow((await getRawPreviewRow(env, params.organizationId, existing.id))!);
}

export async function setPreviewSecretValue(
  env: WorkerEnv,
  params: {
    organizationId: string;
    previewId: string;
    actorUserId: string;
    secretName: string;
    secretValue: string;
    ipAddress?: string | null;
  }
): Promise<PreviewEnvironmentRecord> {
  const row = await getRawPreviewRow(env, params.organizationId, params.previewId);
  if (!row) {
    throw new PreviewServiceError('Preview environment not found.', 404, 'PREVIEW_NOT_FOUND');
  }
  const preview = mapPreviewRow(row);
  if (preview.deletedAt || preview.status === 'deleted' || preview.status === 'deleting') {
    throw new PreviewServiceError('Cannot modify secrets on a deleted or deleting preview.', 409, 'PREVIEW_TERMINAL');
  }
  if (['provisioning', 'building', 'deploying'].includes(preview.status)) {
    throw new PreviewServiceError(
      `Cannot modify preview secrets while preview is actively ${preview.status}.`,
      409,
      'PREVIEW_DEPLOY_IN_PROGRESS'
    );
  }
  const cleanName = params.secretName.trim();
  if (!PREVIEW_VAR_NAME_RE.test(cleanName)) {
    throw new PreviewServiceError(`Invalid secret name "${cleanName}".`, 400);
  }

  const nowIso = new Date().toISOString();
  const lockCheck = await env.DB.prepare(
    `UPDATE preview_environments SET
      requires_confirmation = 1, confirmed_by = NULL, confirmed_at = NULL, confirmation_digest = NULL,
      updated_by = ?, updated_at = ?
     WHERE id = ? AND organization_id = ?
       AND deleted_at IS NULL
       AND status NOT IN ('provisioning', 'building', 'deploying', 'deleting', 'deleted')
       AND (cleanup_lock_until IS NULL OR cleanup_lock_until < ?)`
  )
    .bind(params.actorUserId, nowIso, preview.id, params.organizationId, nowIso)
    .run();

  if (Number(lockCheck.meta?.changes ?? 0) === 0) {
    throw new PreviewServiceError(
      'Preview secrets cannot be modified while deployment or cleanup is in progress.',
      409,
      'PREVIEW_BUSY'
    );
  }

  await saveProjectBinding(env, {
    organizationId: params.organizationId,
    projectId: preview.projectId,
    environmentName: preview.environmentName,
    cloudflareAccountId: preview.cloudflareAccountId,
    bindingType: 'secret_text',
    bindingName: cleanName,
    value: params.secretValue,
    approved: true,
  });

  await addPreviewEvent(env, {
    organizationId: params.organizationId,
    previewEnvironmentId: preview.id,
    projectId: preview.projectId,
    eventType: 'preview.secret_updated',
    status: 'info',
    message: `Stored encrypted preview-only secret "${cleanName}" (production secrets untouched).`,
    metadata: { secretName: cleanName },
    actorUserId: params.actorUserId,
  });

  await recordAuditLog(env, {
    organizationId: params.organizationId,
    actorUserId: params.actorUserId,
    action: 'preview.secret_updated',
    resourceType: 'preview_environment',
    resourceId: preview.id,
    status: 'success',
    ipAddress: params.ipAddress ?? undefined,
    details: { projectId: preview.projectId, secretName: cleanName },
  });

  return mapPreviewRow((await getRawPreviewRow(env, params.organizationId, preview.id))!);
}

export async function selectPreviewRevision(
  env: WorkerEnv,
  params: {
    organizationId: string;
    previewId: string;
    actorUserId: string;
    sourceRevisionId?: string;
    snapshotCurrentFiles?: boolean;
    gitRef?: string | null;
    gitCommitSha?: string | null;
    ipAddress?: string | null;
  }
): Promise<PreviewEnvironmentRecord> {
  const row = await getRawPreviewRow(env, params.organizationId, params.previewId);
  if (!row) {
    throw new PreviewServiceError('Preview environment not found.', 404, 'PREVIEW_NOT_FOUND');
  }
  const preview = mapPreviewRow(row);
  if (preview.deletedAt || preview.status === 'deleted' || preview.status === 'deleting') {
    throw new PreviewServiceError('Cannot update revision on deleted or deleting preview.', 409, 'PREVIEW_TERMINAL');
  }
  if (['provisioning', 'building', 'deploying'].includes(preview.status)) {
    throw new PreviewServiceError(
      `Cannot switch revision while preview is actively ${preview.status}.`,
      409,
      'PREVIEW_DEPLOY_IN_PROGRESS'
    );
  }

  let nextRevisionId = params.sourceRevisionId?.trim() || null;
  if (nextRevisionId) {
    await loadRevisionSnapshot(env, params.organizationId, preview.projectId, nextRevisionId);
  } else if (params.snapshotCurrentFiles) {
    const snap = await createProjectRevisionSnapshot(env, {
      organizationId: params.organizationId,
      projectId: preview.projectId,
      userId: params.actorUserId,
      message: `Revision snapshot for preview ${preview.slug}`,
    });
    nextRevisionId = snap.revisionId;
  } else {
    throw new PreviewServiceError('Provide sourceRevisionId or snapshotCurrentFiles: true.', 400);
  }

  const nowIso = new Date().toISOString();
  const revUpd = await env.DB.prepare(
    `UPDATE preview_environments SET
      source_revision_id = ?,
      git_ref = COALESCE(?, git_ref),
      git_commit_sha = COALESCE(?, git_commit_sha),
      requires_confirmation = 1,
      confirmed_by = NULL,
      confirmed_at = NULL,
      confirmation_digest = NULL,
      last_activity_at = ?,
      updated_by = ?,
      updated_at = ?
     WHERE id = ? AND organization_id = ?
       AND deleted_at IS NULL
       AND status NOT IN ('provisioning', 'building', 'deploying', 'deleting', 'deleted')
       AND (cleanup_lock_until IS NULL OR cleanup_lock_until < ?)`
  )
    .bind(
      nextRevisionId,
      params.gitRef?.trim() || null,
      params.gitCommitSha?.trim() || null,
      nowIso,
      params.actorUserId,
      nowIso,
      preview.id,
      params.organizationId,
      nowIso
    )
    .run();

  if (Number(revUpd.meta?.changes ?? 0) === 0) {
    throw new PreviewServiceError(
      'Preview revision cannot be changed while deployment or cleanup is in progress.',
      409,
      'PREVIEW_BUSY'
    );
  }

  await addPreviewEvent(env, {
    organizationId: params.organizationId,
    previewEnvironmentId: preview.id,
    projectId: preview.projectId,
    eventType: 'preview.revision_selected',
    status: 'info',
    message: `Selected immutable source revision ${nextRevisionId}. Confirmation required to deploy.`,
    metadata: { sourceRevisionId: nextRevisionId },
    actorUserId: params.actorUserId,
  });

  await recordAuditLog(env, {
    organizationId: params.organizationId,
    actorUserId: params.actorUserId,
    action: 'preview.revision_selected',
    resourceType: 'preview_environment',
    resourceId: preview.id,
    status: 'success',
    ipAddress: params.ipAddress ?? undefined,
    details: { projectId: preview.projectId, sourceRevisionId: nextRevisionId },
  });

  return mapPreviewRow((await getRawPreviewRow(env, params.organizationId, preview.id))!);
}

export async function confirmPreviewPlan(
  env: WorkerEnv,
  params: {
    organizationId: string;
    previewId: string;
    actorUserId: string;
    confirmationDigest?: string;
    ipAddress?: string | null;
  }
): Promise<{ preview: PreviewEnvironmentRecord; plan: PreviewDeploymentPlan; diff: PreviewConfigDiffReport }> {
  const row = await getRawPreviewRow(env, params.organizationId, params.previewId);
  if (!row) {
    throw new PreviewServiceError('Preview environment not found.', 404, 'PREVIEW_NOT_FOUND');
  }
  const preview = mapPreviewRow(row);
  if (preview.deletedAt || preview.status === 'deleted' || preview.status === 'deleting') {
    throw new PreviewServiceError('Cannot confirm a deleted or deleting preview.', 409, 'PREVIEW_TERMINAL');
  }
  if (preview.status === 'expired') {
    throw new PreviewServiceError('Cannot confirm an expired preview environment.', 409, 'PREVIEW_EXPIRED');
  }
  if (['provisioning', 'building', 'deploying'].includes(preview.status)) {
    throw new PreviewServiceError(
      `Cannot confirm plan while preview is actively ${preview.status}.`,
      409,
      'PREVIEW_DEPLOY_IN_PROGRESS'
    );
  }
  const { diff, plan } = await computeConfirmationState(env, preview);

  if (params.confirmationDigest && params.confirmationDigest !== plan.confirmationDigest) {
    throw new PreviewServiceError(
      'Preview configuration or revision changed since this confirmation digest was generated. Refresh the plan and confirm again.',
      409,
      'STALE_CONFIRMATION_DIGEST'
    );
  }
  if (!plan.canConfirmDeploy) {
    throw new PreviewServiceError(
      plan.blockers[0] || 'Preview plan has blocking issues that must be resolved before confirmation.',
      409,
      'PREVIEW_PLAN_BLOCKED',
      { blockers: plan.blockers }
    );
  }

  const nowIso = new Date().toISOString();
  const confirmRes = await env.DB.prepare(
    `UPDATE preview_environments SET
      requires_confirmation = 0,
      confirmed_by = ?,
      confirmed_at = ?,
      confirmation_digest = ?,
      updated_by = ?,
      updated_at = ?
     WHERE id = ? AND organization_id = ?
       AND deleted_at IS NULL
       AND status IN ('pending', 'ready', 'failed', 'unavailable')
       AND (cleanup_lock_until IS NULL OR cleanup_lock_until < ?)`
  )
    .bind(
      params.actorUserId,
      nowIso,
      plan.confirmationDigest,
      params.actorUserId,
      nowIso,
      preview.id,
      params.organizationId,
      nowIso
    )
    .run();

  if (Number(confirmRes.meta?.changes ?? 0) === 0) {
    throw new PreviewServiceError(
      'Preview confirmation blocked because deployment, expiration, or cleanup occurred concurrently.',
      409,
      'PREVIEW_BUSY'
    );
  }

  await addPreviewEvent(env, {
    organizationId: params.organizationId,
    previewEnvironmentId: preview.id,
    projectId: preview.projectId,
    eventType: 'preview.confirmed',
    status: 'info',
    message: `Preview deployment plan confirmed (digest ${plan.confirmationDigest.slice(0, 12)}).`,
    metadata: { confirmationDigest: plan.confirmationDigest },
    actorUserId: params.actorUserId,
  });

  await recordAuditLog(env, {
    organizationId: params.organizationId,
    actorUserId: params.actorUserId,
    action: 'preview.confirmed',
    resourceType: 'preview_environment',
    resourceId: preview.id,
    status: 'success',
    ipAddress: params.ipAddress ?? undefined,
    details: { projectId: preview.projectId, confirmationDigest: plan.confirmationDigest },
  });

  return {
    preview: mapPreviewRow((await getRawPreviewRow(env, params.organizationId, preview.id))!),
    plan,
    diff,
  };
}

export async function deployPreviewEnvironment(
  env: WorkerEnv,
  params: {
    organizationId: string;
    previewId: string;
    actorUserId: string;
    confirmed?: boolean;
    confirmationDigest?: string;
    sourceRevisionId?: string;
    idempotencyKey?: string;
    ipAddress?: string | null;
  }
): Promise<{
  preview: PreviewEnvironmentRecord;
  deploymentBatchId: string | null;
  deploymentId: string | null;
  buildRun: BuildRunRecord | null;
  idempotentReplay?: boolean;
}> {
  if (params.idempotencyKey) {
    if (!IDEMPOTENCY_KEY_RE.test(params.idempotencyKey)) {
      throw new PreviewServiceError('Invalid idempotencyKey format.', 400);
    }
    const existingBatch = await env.DB.prepare(
      `SELECT batch_id FROM deployment_idempotency WHERE organization_id = ? AND idempotency_key = ?`
    )
      .bind(params.organizationId, `preview-deploy:${params.previewId}:${params.idempotencyKey}`)
      .first<{ batch_id: string }>();
    if (existingBatch) {
      const current = await syncPreviewDeploymentStatus(env, params.organizationId, params.previewId, params.actorUserId, {
        allowBuildResume: true,
      });
      return {
        preview: current,
        deploymentBatchId: current.lastDeploymentBatchId,
        deploymentId: current.lastDeploymentId,
        buildRun: null,
        idempotentReplay: true,
      };
    }
  }

  let row = await getRawPreviewRow(env, params.organizationId, params.previewId);
  if (!row) {
    throw new PreviewServiceError('Preview environment not found.', 404, 'PREVIEW_NOT_FOUND');
  }
  let preview = mapPreviewRow(row);

  if (preview.deletedAt || preview.status === 'deleted' || preview.status === 'deleting') {
    throw new PreviewServiceError('Cannot deploy a deleted or deleting preview environment.', 409, 'PREVIEW_TERMINAL');
  }
  if (preview.status === 'expired') {
    throw new PreviewServiceError(
      'Preview environment has expired. Extend TTL in configuration or create a new preview.',
      409,
      'PREVIEW_EXPIRED'
    );
  }
  if (['provisioning', 'building', 'deploying'].includes(preview.status)) {
    throw new PreviewServiceError(
      `Preview deployment already in progress (state "${preview.status}").`,
      409,
      'PREVIEW_DEPLOY_IN_PROGRESS'
    );
  }

  // Optional redeploy revision switch in same call (still enforces explicit confirmation!)
  if (params.sourceRevisionId && params.sourceRevisionId !== preview.sourceRevisionId) {
    preview = await selectPreviewRevision(env, {
      organizationId: params.organizationId,
      previewId: preview.id,
      actorUserId: params.actorUserId,
      sourceRevisionId: params.sourceRevisionId,
      ipAddress: params.ipAddress,
    });
  }

  await assertScriptNameIsolatedFromProduction(
    env,
    params.organizationId,
    preview.cloudflareAccountId,
    preview.targetScriptName,
    preview.id
  );

  const { diff, plan } = await computeConfirmationState(env, preview);

  if (params.confirmationDigest && params.confirmationDigest !== plan.confirmationDigest) {
    throw new PreviewServiceError(
      'Confirmation digest is stale; preview plan or revision changed. Review the updated plan and re-confirm.',
      409,
      'STALE_CONFIRMATION_DIGEST'
    );
  }

  // Enforce explicit confirmation before any provisioning or deployment
  const alreadyConfirmedCurrent =
    !preview.requiresConfirmation && preview.confirmationDigest === plan.confirmationDigest;
  if (!alreadyConfirmedCurrent) {
    if (!params.confirmed) {
      throw new PreviewServiceError(
        'Explicit confirmation is required before provisioning or deploying preview resources.',
        409,
        'CONFIRMATION_REQUIRED',
        { confirmationDigest: plan.confirmationDigest }
      );
    }
  }

  // Re-check build runner requirement BEFORE blockers check so runner unavailability sets truthful status 'unavailable'
  const nowIso = new Date().toISOString();
  if (plan.build.requiresRunner && !plan.build.runnerAvailable) {
    const unavailableMsg =
      plan.build.manifest.blockers[0] ||
      'External Build Runner is required for this application build but none is configured.';
    await env.DB.prepare(
      `UPDATE preview_environments SET status = 'unavailable', lifecycle_step = 'build_runner_unavailable', status_message = ?, updated_by = ?, updated_at = ? WHERE id = ?`
    )
      .bind(unavailableMsg, params.actorUserId, nowIso, preview.id)
      .run();
    await addPreviewEvent(env, {
      organizationId: params.organizationId,
      previewEnvironmentId: preview.id,
      projectId: preview.projectId,
      eventType: 'preview.build_runner_unavailable',
      status: 'warning',
      message: unavailableMsg,
      actorUserId: params.actorUserId,
    });
    throw new PreviewServiceError(unavailableMsg, 409, 'BUILD_RUNNER_UNAVAILABLE');
  }

  if (!plan.canConfirmDeploy) {
    throw new PreviewServiceError(
      plan.blockers[0] || 'Preview plan has blocking validation or isolation issues.',
      409,
      'PREVIEW_PLAN_BLOCKED',
      { blockers: plan.blockers }
    );
  }

  // Check remote routing collision before mutating Cloudflare
  if (preview.routingMode !== 'workers_dev') {
    const remoteRouteCheck = await checkPreviewRoutingCollisions(env, {
      organizationId: params.organizationId,
      previewId: preview.id,
      cloudflareAccountId: preview.cloudflareAccountId,
      targetScriptName: preview.targetScriptName,
      routingMode: preview.routingMode,
      previewHostname: preview.previewHostname,
      previewRoutePattern: preview.previewRoutePattern,
      cfZoneId: preview.cfZoneId,
      checkRemoteCloudflare: true,
    });
    if (!remoteRouteCheck.ok) {
      throw new PreviewServiceError(
        remoteRouteCheck.error || 'Cloudflare DNS/route collision detected.',
        409,
        'ROUTING_COLLISION'
      );
    }
  }

  // Atomic deploy lock prevents concurrent deploy races and resets last_deployment_id for async redeploy resumption
  const needsBuildStep = plan.build.requiresRunner || plan.build.runnerAvailable;
  const deployClaim = await env.DB.prepare(
    `UPDATE preview_environments SET
      requires_confirmation = 0,
      confirmed_by = COALESCE(confirmed_by, ?),
      confirmed_at = COALESCE(confirmed_at, ?),
      confirmation_digest = ?,
      status = ?,
      lifecycle_step = ?,
      status_message = ?,
      last_deployment_id = NULL,
      updated_by = ?,
      updated_at = ?
     WHERE id = ? AND organization_id = ?
       AND deleted_at IS NULL
       AND status IN ('pending', 'ready', 'failed', 'unavailable')
       AND (cleanup_lock_until IS NULL OR cleanup_lock_until < ?)`
  )
    .bind(
      params.actorUserId,
      nowIso,
      plan.confirmationDigest,
      needsBuildStep ? 'building' : 'provisioning',
      needsBuildStep ? 'running_build' : 'provisioning_resources',
      needsBuildStep ? 'Running external build...' : 'Provisioning preview resources...',
      params.actorUserId,
      nowIso,
      preview.id,
      params.organizationId,
      nowIso
    )
    .run();

  if (Number(deployClaim.meta?.changes ?? 0) === 0) {
    throw new PreviewServiceError(
      'Preview deployment or cleanup is already in progress, or preview state changed concurrently.',
      409,
      'PREVIEW_DEPLOY_IN_PROGRESS'
    );
  }

  preview = mapPreviewRow((await getRawPreviewRow(env, params.organizationId, preview.id))!);

  // Step A: Execute build runner if project requires an external build (or has build command/assets)
  let buildRun: BuildRunRecord | null = null;
  if (needsBuildStep) {
    let buildRes: Awaited<ReturnType<typeof executeBuildRun>>;
    try {
      buildRes = await executeBuildRun(env, {
        organizationId: params.organizationId,
        projectId: preview.projectId,
        userId: params.actorUserId,
        environmentName: preview.environmentName,
        manifest: plan.build.manifest,
        buildCommandOverride: preview.configOverrides.buildCommand ?? undefined,
        outputDirectoryOverride: preview.configOverrides.outputDirectory ?? undefined,
        idempotencyKey: params.idempotencyKey ? `preview-build:${preview.id}:${params.idempotencyKey}` : undefined,
        ipAddress: params.ipAddress ?? undefined,
      });
    } catch (err) {
      const msg = redactSecrets(err instanceof Error ? err.message : 'External build dispatch failed.');
      await env.DB.prepare(
        `UPDATE preview_environments SET status = 'failed', lifecycle_step = 'build_failed', status_message = ?, updated_at = ? WHERE id = ?`
      )
        .bind(msg, new Date().toISOString(), preview.id)
        .run();
      throw err;
    }
    buildRun = buildRes.run;

    await env.DB.prepare(
      `UPDATE preview_environments SET last_build_run_id = ?, updated_at = ? WHERE id = ?`
    )
      .bind(buildRun.id, new Date().toISOString(), preview.id)
      .run();

    if (buildRun.status === 'runner_unavailable') {
      const msg = buildRun.errorMessage || 'External build runner unavailable.';
      await env.DB.prepare(
        `UPDATE preview_environments SET status = 'unavailable', lifecycle_step = 'build_runner_unavailable', status_message = ?, updated_at = ? WHERE id = ?`
      )
        .bind(msg, new Date().toISOString(), preview.id)
        .run();
      await addPreviewEvent(env, {
        organizationId: params.organizationId,
        previewEnvironmentId: preview.id,
        projectId: preview.projectId,
        eventType: 'preview.build_unavailable',
        status: 'warning',
        message: msg,
        actorUserId: params.actorUserId,
      });
      throw new PreviewServiceError(msg, 409, 'BUILD_RUNNER_UNAVAILABLE');
    }

    if (buildRun.status === 'failed' || buildRun.status === 'cancelled') {
      const msg = buildRun.errorMessage || `External build ${buildRun.status}.`;
      await env.DB.prepare(
        `UPDATE preview_environments SET status = 'failed', lifecycle_step = 'build_failed', status_message = ?, updated_at = ? WHERE id = ?`
      )
        .bind(msg, new Date().toISOString(), preview.id)
        .run();
      await addPreviewEvent(env, {
        organizationId: params.organizationId,
        previewEnvironmentId: preview.id,
        projectId: preview.projectId,
        eventType: 'preview.build_failed',
        status: 'error',
        message: msg,
        actorUserId: params.actorUserId,
      });
      throw new PreviewServiceError(msg, 422, 'BUILD_FAILED');
    }

    if (buildRun.status === 'queued' || buildRun.status === 'running') {
      await env.DB.prepare(
        `UPDATE preview_environments SET status = 'building', lifecycle_step = 'awaiting_external_build', status_message = 'External build dispatched; awaiting completion.', updated_at = ? WHERE id = ?`
      )
        .bind(new Date().toISOString(), preview.id)
        .run();
      await addPreviewEvent(env, {
        organizationId: params.organizationId,
        previewEnvironmentId: preview.id,
        projectId: preview.projectId,
        eventType: 'preview.build_dispatched',
        status: 'info',
        message: `External build run ${buildRun.id} is ${buildRun.status}; deployment will proceed once build finishes.`,
        metadata: { buildRunId: buildRun.id },
        actorUserId: params.actorUserId,
      });
      return {
        preview: mapPreviewRow((await getRawPreviewRow(env, params.organizationId, preview.id))!),
        deploymentBatchId: null,
        deploymentId: null,
        buildRun,
      };
    }
  }

  const res = await executeProvisionAndDeployForPreview(env, {
    preview,
    diff,
    plan,
    actorUserId: params.actorUserId,
    idempotencyKey: params.idempotencyKey,
    ipAddress: params.ipAddress,
  });

  return {
    ...res,
    buildRun,
  };
}

async function executeProvisionAndDeployForPreview(
  env: WorkerEnv,
  params: {
    preview: PreviewEnvironmentRecord;
    diff: PreviewConfigDiffReport;
    plan: PreviewDeploymentPlan;
    actorUserId: string;
    idempotencyKey?: string;
    ipAddress?: string | null;
    skipInlineSync?: boolean;
  }
): Promise<{
  preview: PreviewEnvironmentRecord;
  deploymentBatchId: string;
  deploymentId: string | null;
}> {
  const { preview, diff, plan } = params;

  // Step B: Provision isolated preview resources & bind approved shared resources
  await env.DB.prepare(
    `UPDATE preview_environments SET status = 'provisioning', lifecycle_step = 'provisioning_resources', status_message = 'Provisioning preview resources...', updated_at = ? WHERE id = ?`
  )
    .bind(new Date().toISOString(), preview.id)
    .run();

  let provRunId: string;
  try {
    const prov = await provisionPreviewResources(env, preview, plan, params.actorUserId);
    provRunId = prov.runId;
    await env.DB.prepare(
      `UPDATE preview_environments SET last_provisioning_run_id = ?, updated_at = ? WHERE id = ?`
    )
      .bind(provRunId, new Date().toISOString(), preview.id)
      .run();
  } catch (err) {
    const msg = redactSecrets(err instanceof Error ? err.message : 'Preview resource provisioning failed');
    await env.DB.prepare(
      `UPDATE preview_environments SET status = 'failed', lifecycle_step = 'provisioning_failed', status_message = ?, updated_at = ? WHERE id = ?`
    )
      .bind(msg, new Date().toISOString(), preview.id)
      .run();
    await addPreviewEvent(env, {
      organizationId: preview.organizationId,
      previewEnvironmentId: preview.id,
      projectId: preview.projectId,
      eventType: 'preview.provisioning_failed',
      status: 'error',
      message: msg,
      actorUserId: params.actorUserId,
    });
    throw err;
  }

  // Step C: Build isolated derived snapshot & enqueue deployment via existing ClareOS deployment engine
  let effectiveRevisionId: string;
  let batchResult: Awaited<ReturnType<typeof createDeploymentBatch>>;
  try {
    effectiveRevisionId = await createDerivedEffectiveRevision(env, preview, diff, params.actorUserId);

    const priorDeployment = await env.DB.prepare(
      `SELECT id FROM deployments
       WHERE organization_id = ? AND project_id = ? AND cloudflare_account_id = ? AND target_script_name = ? AND status = 'Success'
       LIMIT 1`
    )
      .bind(preview.organizationId, preview.projectId, preview.cloudflareAccountId, preview.targetScriptName)
      .first<{ id: string }>();

    await env.DB.prepare(
      `UPDATE preview_environments SET
        effective_revision_id = ?,
        status = 'deploying',
        lifecycle_step = 'deploying_worker',
        status_message = 'Deploying immutable revision to isolated preview Worker...',
        updated_at = ?
       WHERE id = ?`
    )
      .bind(effectiveRevisionId, new Date().toISOString(), preview.id)
      .run();

    batchResult = await createDeploymentBatch(env, {
      organizationId: preview.organizationId,
      userId: params.actorUserId,
      projectId: preview.projectId,
      environmentName: preview.environmentName,
      mode: priorDeployment ? 'update-existing' : 'create-new',
      targets: [
        {
          cloudflareAccountId: preview.cloudflareAccountId,
          targetScriptName: preview.targetScriptName,
          mode: priorDeployment ? 'update-existing' : 'create-new',
        },
      ],
      revisionId: effectiveRevisionId,
      batchIdempotencyKey: params.idempotencyKey
        ? `preview-deploy:${preview.id}:${params.idempotencyKey}`
        : undefined,
      commitMessage: `Preview "${preview.slug}" from revision r${diff.sourceRevisionNumber || '?'}`,
      allowPreviewDeploy: true,
    });
  } catch (err) {
    const msg = redactSecrets(err instanceof Error ? err.message : 'Preview deployment dispatch failed.');
    await env.DB.prepare(
      `UPDATE preview_environments SET status = 'failed', lifecycle_step = 'deploy_dispatch_failed', status_message = ?, updated_at = ? WHERE id = ?`
    )
      .bind(msg, new Date().toISOString(), preview.id)
      .run();
    await addPreviewEvent(env, {
      organizationId: preview.organizationId,
      previewEnvironmentId: preview.id,
      projectId: preview.projectId,
      eventType: 'preview.deploy_dispatch_failed',
      status: 'error',
      message: msg,
      actorUserId: params.actorUserId,
    });
    throw err;
  }

  const deploymentId = batchResult.deploymentIds[0] || null;
  await env.DB.prepare(
    `UPDATE preview_environments SET
      last_deployment_batch_id = ?,
      last_deployment_id = ?,
      last_activity_at = ?,
      updated_at = ?
     WHERE id = ?`
  )
    .bind(batchResult.batchId, deploymentId, new Date().toISOString(), new Date().toISOString(), preview.id)
    .run();

  await addPreviewEvent(env, {
    organizationId: preview.organizationId,
    previewEnvironmentId: preview.id,
    projectId: preview.projectId,
    eventType: 'preview.deployment_queued',
    status: 'info',
    message: `Queued deployment ${deploymentId || batchResult.batchId} for exact revision r${diff.sourceRevisionNumber || '?'}.`,
    metadata: {
      batchId: batchResult.batchId,
      deploymentId,
      effectiveRevisionId,
      sourceRevisionId: preview.sourceRevisionId,
    },
    actorUserId: params.actorUserId,
  });

  await recordAuditLog(env, {
    organizationId: preview.organizationId,
    actorUserId: params.actorUserId,
    action: 'preview.deploy_started',
    resourceType: 'preview_environment',
    resourceId: preview.id,
    status: 'success',
    ipAddress: params.ipAddress ?? undefined,
    details: {
      projectId: preview.projectId,
      slug: preview.slug,
      targetScriptName: preview.targetScriptName,
      sourceRevisionId: preview.sourceRevisionId,
      effectiveRevisionId,
      batchId: batchResult.batchId,
      deploymentId,
    },
  });

  const updatedPreview = params.skipInlineSync
    ? mapPreviewRow((await getRawPreviewRow(env, preview.organizationId, preview.id))!)
    : await syncPreviewDeploymentStatus(env, preview.organizationId, preview.id, params.actorUserId, {
        allowBuildResume: false,
      });

  return {
    preview: updatedPreview,
    deploymentBatchId: batchResult.batchId,
    deploymentId,
  };
}

export async function runPreviewHealthCheck(
  env: WorkerEnv,
  params: {
    organizationId: string;
    previewId: string;
    actorUserId: string;
    targetUrl?: string | null;
    ipAddress?: string | null;
  }
): Promise<{
  check: WebsiteHealthProbeResult;
  preview: PreviewEnvironmentRecord;
}> {
  const preview = await syncPreviewDeploymentStatus(env, params.organizationId, params.previewId, params.actorUserId, {
    allowBuildResume: false,
  });
  if (preview.deletedAt || preview.status === 'deleted' || preview.status === 'expired') {
    throw new PreviewServiceError(`Cannot run health checks on a ${preview.status} preview environment.`, 409);
  }

  if (!preview.previewUrl) {
    throw new PreviewServiceError(
      'This preview does not have an active preview URL yet. Deploy and configure routing first.',
      409,
      'PREVIEW_URL_UNAVAILABLE'
    );
  }

  const parsedPreview = new URL(preview.previewUrl);
  let targetUrl = preview.previewUrl;
  if (params.targetUrl?.trim()) {
    const rawInput = params.targetUrl.trim();
    if (/^https?:\/\//i.test(rawInput)) {
      let parsedTarget: URL;
      try {
        parsedTarget = new URL(rawInput);
      } catch {
        throw new PreviewServiceError('Invalid health check targetUrl.', 400, 'INVALID_PREVIEW_HEALTH_URL');
      }
      if (parsedTarget.origin !== parsedPreview.origin) {
        throw new PreviewServiceError(
          `Health check targetUrl origin (${parsedTarget.origin}) must match preview origin (${parsedPreview.origin}).`,
          400,
          'PREVIEW_HEALTH_ORIGIN_MISMATCH'
        );
      }
      targetUrl = parsedTarget.toString();
    } else if (rawInput.startsWith('/')) {
      targetUrl = new URL(rawInput, parsedPreview.origin).toString();
    } else {
      throw new PreviewServiceError(
        'Health check targetUrl must match the preview origin or be a relative path starting with "/".',
        400,
        'PREVIEW_HEALTH_ORIGIN_MISMATCH'
      );
    }
  }

  const probe = await executeWebsiteHealthProbe(env, {
    organizationId: params.organizationId,
    projectId: preview.projectId,
    previewEnvironmentId: preview.id,
    targetUrl,
    sourceType:
      preview.previewUrlSource === 'custom_domain'
        ? 'custom_domain'
        : preview.previewUrlSource === 'worker_route'
          ? 'route'
          : preview.previewUrlSource === 'workers_dev'
            ? 'workers_dev'
            : 'manual',
    accountId: preview.cloudflareAccountId,
    zoneId: preview.cfZoneId,
    isScheduled: false,
    checkedBy: params.actorUserId,
  });

  const nowIso = new Date().toISOString();
  await env.DB.prepare(
    `UPDATE preview_environments SET
      health_status = ?,
      last_health_check_id = ?,
      last_health_checked_at = ?,
      last_activity_at = ?,
      updated_at = ?
     WHERE id = ? AND organization_id = ?`
  )
    .bind(probe.checkStatus, probe.id, probe.checkedAt, nowIso, nowIso, preview.id, params.organizationId)
    .run();

  await addPreviewEvent(env, {
    organizationId: params.organizationId,
    previewEnvironmentId: preview.id,
    projectId: preview.projectId,
    eventType: 'preview.health_checked',
    status: probe.checkStatus === 'succeeded' ? 'success' : probe.checkStatus === 'failed' ? 'error' : 'warning',
    message:
      probe.errorMessage ||
      `Preview health check ${probe.checkStatus} (${probe.targetUrl}${probe.httpStatus ? ` · HTTP ${probe.httpStatus}` : ''}).`,
    metadata: {
      healthCheckId: probe.id,
      checkStatus: probe.checkStatus,
      httpStatus: probe.httpStatus,
      responseTimeMs: probe.responseTimeMs,
    },
    actorUserId: params.actorUserId,
  });

  await recordAuditLog(env, {
    organizationId: params.organizationId,
    actorUserId: params.actorUserId,
    action: 'preview.health_checked',
    resourceType: 'preview_environment',
    resourceId: preview.id,
    status: probe.checkStatus === 'succeeded' ? 'success' : 'failure',
    ipAddress: params.ipAddress ?? undefined,
    details: {
      projectId: preview.projectId,
      targetUrl: probe.targetUrl,
      checkStatus: probe.checkStatus,
      httpStatus: probe.httpStatus,
    },
  });

  return {
    check: probe,
    preview: mapPreviewRow((await getRawPreviewRow(env, params.organizationId, preview.id))!),
  };
}

async function hasExternalDependencyReference(
  env: WorkerEnv,
  preview: PreviewEnvironmentRecord,
  res: PreviewEnvironmentResourceRecord
): Promise<string | null> {
  if (res.ownershipMode !== 'preview_owned') {
    return 'Resource is marked as shared_approved.';
  }
  if (res.provisionedByPreviewId && res.provisionedByPreviewId !== preview.id) {
    return 'Resource ownership belongs to another preview environment.';
  }

  // 1. Check worker_bindings outside this preview's exact environment_name (by resource_id, plain_value, or metadata name)
  const externalBindingsRes = await env.DB.prepare(
    `SELECT environment_name, binding_name, binding_type, resource_id, plain_value, metadata_json
     FROM worker_bindings
     WHERE organization_id = ? AND binding_type = ?
       AND NOT (project_id = ? AND LOWER(environment_name) = LOWER(?))`
  )
    .bind(preview.organizationId, res.bindingType, preview.projectId, preview.environmentName)
    .all<{
      environment_name: string;
      binding_name: string;
      binding_type: string;
      resource_id: string | null;
      plain_value: string | null;
      metadata_json: string | null;
    }>();

  const targetIdLower = res.resourceId.toLowerCase();
  const targetNameLower = res.resourceName.toLowerCase();
  for (const wb of externalBindingsRes.results) {
    const meta = safeJsonParse<Record<string, unknown>>(wb.metadata_json, {});
    const metaNames = [meta.database_name, meta.bucket_name, meta.queue_name, meta.title]
      .filter((v): v is string => typeof v === 'string' && v.trim().length > 0)
      .map((v) => v.trim().toLowerCase());
    const matchesRef =
      (wb.resource_id && [targetIdLower, targetNameLower].includes(wb.resource_id.toLowerCase())) ||
      (wb.plain_value && [targetIdLower, targetNameLower].includes(wb.plain_value.toLowerCase())) ||
      metaNames.includes(targetIdLower) ||
      metaNames.includes(targetNameLower);
    if (matchesRef) {
      return `Referenced by worker_bindings "${wb.binding_name}" in environment "${wb.environment_name}".`;
    }
  }

  // 2. Check other active preview_environment_resources in the org (matching resource_id or resource_name)
  const otherPreviewRes = await env.DB.prepare(
    `SELECT per.preview_environment_id, pe.slug
     FROM preview_environment_resources per
     JOIN preview_environments pe ON pe.id = per.preview_environment_id
     WHERE per.organization_id = ? AND per.preview_environment_id != ?
       AND per.binding_type = ? AND (per.resource_id IN (?, ?) OR LOWER(per.resource_name) IN (LOWER(?), LOWER(?)))
       AND per.cleanup_status = 'active' AND pe.deleted_at IS NULL
     LIMIT 1`
  )
    .bind(
      preview.organizationId,
      preview.id,
      res.bindingType,
      res.resourceId,
      res.resourceName,
      res.resourceId,
      res.resourceName
    )
    .first<{ preview_environment_id: string; slug: string }>();
  if (otherPreviewRes) {
    return `Actively used by another preview environment "${otherPreviewRes.slug}".`;
  }

  // 3. Script-specific safety check
  if (res.bindingType === 'worker_script') {
    const [projSlugMatch, nonPreviewDeploy, activeVersionMatch, domainUse, proxyUse] = await Promise.all([
      env.DB.prepare(
        `SELECT id FROM worker_projects WHERE organization_id = ? AND LOWER(slug) = LOWER(?) LIMIT 1`
      )
        .bind(preview.organizationId, res.resourceId)
        .first<{ id: string }>(),
      env.DB.prepare(
        `SELECT id, environment_name FROM deployments
         WHERE organization_id = ? AND cloudflare_account_id = ? AND LOWER(target_script_name) = LOWER(?)
           AND LOWER(environment_name) != LOWER(?)
         LIMIT 1`
      )
        .bind(preview.organizationId, preview.cloudflareAccountId, res.resourceId, preview.environmentName)
        .first<{ id: string; environment_name: string }>(),
      env.DB.prepare(
        `SELECT dv.id, COALESCE(d.environment_name, 'production') AS environment_name
         FROM deployment_versions dv
         LEFT JOIN deployments d ON d.id = dv.deployment_id
         WHERE dv.organization_id = ? AND dv.cloudflare_account_id = ? AND LOWER(dv.script_name) = LOWER(?)
           AND dv.is_active = 1 AND LOWER(COALESCE(d.environment_name, 'production')) NOT LIKE 'preview-%'
         LIMIT 1`
      )
        .bind(preview.organizationId, preview.cloudflareAccountId, res.resourceId)
        .first<{ id: string; environment_name: string }>(),
      env.DB.prepare(
        `SELECT id, hostname FROM domain_mappings
         WHERE organization_id = ? AND LOWER(target_script_name) = LOWER(?)
         LIMIT 1`
      )
        .bind(preview.organizationId, res.resourceId)
        .first<{ id: string; hostname: string }>(),
      env.DB.prepare(
        `SELECT id, public_hostname FROM worker_proxy_mappings
         WHERE organization_id = ? AND LOWER(secondary_worker_script_name) = LOWER(?)
         LIMIT 1`
      )
        .bind(preview.organizationId, res.resourceId)
        .first<{ id: string; public_hostname: string }>(),
    ]);

    if (projSlugMatch) return 'Matches a production project slug.';
    if (nonPreviewDeploy) return `Referenced by non-preview deployment (${nonPreviewDeploy.environment_name}).`;
    if (activeVersionMatch) return `Referenced by active non-preview deployment version (${activeVersionMatch.environment_name}).`;
    if (domainUse) return `Targeted by production domain mapping "${domainUse.hostname}".`;
    if (proxyUse) return `Targeted by Worker Proxy mapping "${proxyUse.public_hostname}".`;
  }

  // 4. Routing / DNS safety check
  if (res.bindingType === 'custom_domain' || res.bindingType === 'worker_route' || res.bindingType === 'dns_record') {
    const [domainMapping, proxyHostUse] = await Promise.all([
      env.DB.prepare(
        `SELECT id, hostname FROM domain_mappings
         WHERE organization_id = ?
           AND (cf_custom_domain_id = ? OR cf_route_id = ? OR dns_record_id = ? OR LOWER(hostname) = LOWER(?))
         LIMIT 1`
      )
        .bind(preview.organizationId, res.resourceId, res.resourceId, res.resourceId, res.resourceName)
        .first<{ id: string; hostname: string }>(),
      env.DB.prepare(
        `SELECT id, public_hostname FROM worker_proxy_mappings
         WHERE organization_id = ? AND LOWER(public_hostname) = LOWER(?)
         LIMIT 1`
      )
        .bind(preview.organizationId, res.resourceName)
        .first<{ id: string; public_hostname: string }>(),
    ]);
    if (domainMapping) {
      return `Owned/referenced by production domain mapping "${domainMapping.hostname}".`;
    }
    if (proxyHostUse) {
      return `Owned/referenced by Worker Proxy mapping "${proxyHostUse.public_hostname}".`;
    }
  }

  return null;
}

const CLEANUP_ORDER: Record<PreviewEnvironmentResourceRecord['bindingType'], number> = {
  custom_domain: 1,
  worker_route: 2,
  dns_record: 3,
  worker_script: 4,
  d1: 5,
  kv_namespace: 6,
  r2_bucket: 7,
  queue: 8,
  durable_object_namespace: 9,
  service: 10,
};

async function executePreviewCleanupInternal(
  env: WorkerEnv,
  preview: PreviewEnvironmentRecord,
  actorUserId?: string | null,
  ipAddress?: string | null
): Promise<{
  preview: PreviewEnvironmentRecord;
  cleanedCount: number;
  preservedCount: number;
  failedCount: number;
}> {
  const nowIso = new Date().toISOString();
  const lockId = generateUuid();
  const lockUntil = new Date(Date.now() + 120_000).toISOString();

  if (['provisioning', 'deploying'].includes(preview.status)) {
    throw new PreviewServiceError(
      `Preview is actively ${preview.status}; wait for the active deployment stage to settle before cleanup.`,
      409,
      'PREVIEW_DEPLOY_IN_PROGRESS'
    );
  }

  const lockRes = await env.DB.prepare(
    `UPDATE preview_environments SET
      cleanup_lock_id = ?,
      cleanup_lock_until = ?,
      status = 'deleting',
      cleanup_status = 'in_progress',
      cleanup_attempts = cleanup_attempts + 1,
      updated_by = COALESCE(?, updated_by),
      updated_at = ?
     WHERE id = ? AND organization_id = ?
       AND deleted_at IS NULL
       AND status NOT IN ('provisioning', 'deploying', 'deleted')
       AND (cleanup_lock_until IS NULL OR cleanup_lock_until < ?)`
  )
    .bind(lockId, lockUntil, actorUserId ?? null, nowIso, preview.id, preview.organizationId, nowIso)
    .run();

  if (Number(lockRes.meta?.changes ?? 0) === 0) {
    throw new PreviewServiceError(
      'Preview cleanup is already in progress, blocked by an active deployment, or already completed.',
      409,
      'CLEANUP_LOCKED'
    );
  }

  let cleanedCount = 0;
  let preservedCount = 0;
  let failedCount = 0;
  let scriptPreserved = false;
  const errors: string[] = [];

  try {
    const account = await env.DB.prepare(
      `SELECT * FROM cloudflare_accounts WHERE id = ? AND organization_id = ?`
    )
      .bind(preview.cloudflareAccountId, preview.organizationId)
      .first<CloudflareAccountRow>();

    const token = account && account.status === 'connected' ? await resolveAccountToken(env, account) : null;
    const cf = new CloudflareApiClient({ fetchFn: env.fetchImpl });

    const resourcesRes = await env.DB.prepare(
      `SELECT * FROM preview_environment_resources
       WHERE preview_environment_id = ? AND organization_id = ?
         AND cleanup_status IN ('active', 'cleanup_failed', 'preserved_shared')`
    )
      .bind(preview.id, preview.organizationId)
      .all<Record<string, unknown>>();

    const resources = resourcesRes.results
      .map(mapPreviewResourceRow)
      .sort((a, b) => (CLEANUP_ORDER[a.bindingType] ?? 99) - (CLEANUP_ORDER[b.bindingType] ?? 99));

    for (const res of resources) {
      if (res.cleanupStatus === 'preserved_shared') {
        if (res.bindingType === 'worker_script') scriptPreserved = true;
        preservedCount++;
        continue;
      }

      // Re-verify lock and ownership/external references immediately before any destructive remote API call
      const lockVerify = await env.DB.prepare(
        `SELECT cleanup_lock_id, deleted_at FROM preview_environments WHERE id = ? AND organization_id = ?`
      )
        .bind(preview.id, preview.organizationId)
        .first<{ cleanup_lock_id: string | null; deleted_at: string | null }>();
      if (!lockVerify || lockVerify.deleted_at || lockVerify.cleanup_lock_id !== lockId) {
        throw new PreviewServiceError('Cleanup lock lost concurrently before remote deletion.', 409, 'CLEANUP_LOCKED');
      }

      const refReason = await hasExternalDependencyReference(env, preview, res);
      if (refReason) {
        if (res.bindingType === 'worker_script') scriptPreserved = true;
        await env.DB.prepare(
          `UPDATE preview_environment_resources SET
            cleanup_status = 'preserved_shared',
            cleanup_error = ?,
            cleaned_at = ?,
            updated_at = ?
           WHERE id = ?`
        )
          .bind(refReason, nowIso, nowIso, res.id)
          .run();
        preservedCount++;
        await addPreviewEvent(env, {
          organizationId: preview.organizationId,
          previewEnvironmentId: preview.id,
          projectId: preview.projectId,
          eventType: 'preview.resource_preserved',
          status: 'info',
          message: `Preserved ${res.bindingType} "${res.resourceName}" (${res.resourceId}): ${refReason}`,
          metadata: { bindingType: res.bindingType, resourceId: res.resourceId, reason: refReason },
          actorUserId,
        });
        continue;
      }

      if (!token || !account) {
        const errText = 'Connected Cloudflare account credentials unavailable for remote resource cleanup.';
        await env.DB.prepare(
          `UPDATE preview_environment_resources SET cleanup_status = 'cleanup_failed', cleanup_error = ?, updated_at = ? WHERE id = ?`
        )
          .bind(errText, nowIso, res.id)
          .run();
        failedCount++;
        errors.push(`${res.bindingType} ${res.resourceName}: ${errText}`);
        continue;
      }

      // Final re-check of external references immediately preceding remote delete call
      const immediateRefCheck = await hasExternalDependencyReference(env, preview, res);
      if (immediateRefCheck) {
        if (res.bindingType === 'worker_script') scriptPreserved = true;
        await env.DB.prepare(
          `UPDATE preview_environment_resources SET
            cleanup_status = 'preserved_shared',
            cleanup_error = ?,
            cleaned_at = ?,
            updated_at = ?
           WHERE id = ?`
        )
          .bind(immediateRefCheck, nowIso, nowIso, res.id)
          .run();
        preservedCount++;
        continue;
      }

      try {
        if (res.bindingType === 'custom_domain') {
          await cf.deleteCustomDomain(token, account.cf_account_id, res.resourceId);
        } else if (res.bindingType === 'worker_route' && res.cfZoneId) {
          await cf.deleteWorkerRoute(token, res.cfZoneId, res.resourceId);
        } else if (res.bindingType === 'dns_record' && res.cfZoneId) {
          await deleteDnsRecord(env, token, res.cfZoneId, res.resourceId);
        } else if (res.bindingType === 'worker_script') {
          await deleteWorkerScript(env, token, account.cf_account_id, res.resourceId);
        } else if (res.bindingType === 'd1') {
          await cf.deleteD1Database(token, account.cf_account_id, res.resourceId);
        } else if (res.bindingType === 'kv_namespace') {
          await cf.deleteKvNamespace(token, account.cf_account_id, res.resourceId);
        } else if (res.bindingType === 'r2_bucket') {
          await cf.deleteR2Bucket(token, account.cf_account_id, res.resourceId);
        } else if (res.bindingType === 'queue') {
          const qList = await cf.listQueues(token, account.cf_account_id);
          const foundQ = qList.find((q) => q.queue_id === res.resourceId || q.queue_name === res.resourceId);
          if (foundQ) {
            await cf.deleteQueue(token, account.cf_account_id, foundQ.queue_id);
          }
        }

        await env.DB.prepare(
          `UPDATE preview_environment_resources SET cleanup_status = 'cleaned', cleanup_error = NULL, cleaned_at = ?, updated_at = ? WHERE id = ?`
        )
          .bind(nowIso, nowIso, res.id)
          .run();
        cleanedCount++;
      } catch (err) {
        if (err instanceof CloudflareApiException && err.status === 404) {
          // Resource already absent remotely — idempotent success
          await env.DB.prepare(
            `UPDATE preview_environment_resources SET cleanup_status = 'cleaned', cleanup_error = NULL, cleaned_at = ?, updated_at = ? WHERE id = ?`
          )
            .bind(nowIso, nowIso, res.id)
            .run();
          cleanedCount++;
        } else {
          const errMsg = redactSecrets(err instanceof Error ? err.message : 'Remote deletion failed');
          await env.DB.prepare(
            `UPDATE preview_environment_resources SET cleanup_status = 'cleanup_failed', cleanup_error = ?, updated_at = ? WHERE id = ?`
          )
            .bind(errMsg, nowIso, res.id)
            .run();
          failedCount++;
          errors.push(`${res.bindingType} ${res.resourceName}: ${errMsg}`);
        }
      }
    }

    const doneAt = new Date().toISOString();
    if (failedCount === 0) {
      // Clean up preview-only D1 environment configs/bindings and deactivate preview version/inventory (only if script not preserved)
      const postCleanupQueries: Array<Promise<unknown>> = [];
      if (/^preview-/i.test(preview.environmentName.trim())) {
        postCleanupQueries.push(
          env.DB.prepare(
            `DELETE FROM worker_bindings WHERE organization_id = ? AND project_id = ? AND LOWER(environment_name) = LOWER(?)`
          )
            .bind(preview.organizationId, preview.projectId, preview.environmentName)
            .run(),
          env.DB.prepare(
            `DELETE FROM worker_configurations WHERE organization_id = ? AND project_id = ? AND LOWER(environment_name) = LOWER(?)`
          )
            .bind(preview.organizationId, preview.projectId, preview.environmentName)
            .run()
        );
      }
      if (!scriptPreserved) {
        postCleanupQueries.push(
          env.DB.prepare(
            `UPDATE deployment_versions SET is_active = 0
             WHERE organization_id = ? AND cloudflare_account_id = ? AND LOWER(script_name) = LOWER(?)
               AND deployment_id IN (
                 SELECT id FROM deployments WHERE organization_id = ? AND LOWER(environment_name) = LOWER(?)
               )`
          )
            .bind(
              preview.organizationId,
              preview.cloudflareAccountId,
              preview.targetScriptName,
              preview.organizationId,
              preview.environmentName
            )
            .run(),
          env.DB.prepare(
            `UPDATE account_worker_inventory SET is_deleted_remote = 1, updated_at = ? WHERE organization_id = ? AND cloudflare_account_id = ? AND LOWER(script_name) = LOWER(?)`
          )
            .bind(doneAt, preview.organizationId, preview.cloudflareAccountId, preview.targetScriptName)
            .run()
        );
      }
      await Promise.all(postCleanupQueries);

      await env.DB.prepare(
        `UPDATE preview_environments SET
          status = 'deleted',
          lifecycle_step = 'deleted',
          cleanup_status = 'completed',
          last_cleanup_error = NULL,
          cleanup_lock_id = NULL,
          cleanup_lock_until = NULL,
          preview_url = NULL,
          routing_status = 'not_configured',
          deleted_at = ?,
          status_message = ?,
          updated_at = ?
         WHERE id = ? AND organization_id = ?`
      )
        .bind(
          doneAt,
          `Preview deleted safely (${cleanedCount} preview resource(s) cleaned, ${preservedCount} shared resource(s) preserved).`,
          doneAt,
          preview.id,
          preview.organizationId
        )
        .run();

      await addPreviewEvent(env, {
        organizationId: preview.organizationId,
        previewEnvironmentId: preview.id,
        projectId: preview.projectId,
        eventType: 'preview.deleted',
        status: 'success',
        message: `Completed safe cleanup (${cleanedCount} cleaned, ${preservedCount} shared preserved).`,
        metadata: { cleanedCount, preservedCount },
        actorUserId,
      });

      await recordAuditLog(env, {
        organizationId: preview.organizationId,
        actorUserId: actorUserId ?? undefined,
        action: 'preview.deleted',
        resourceType: 'preview_environment',
        resourceId: preview.id,
        status: 'success',
        ipAddress: ipAddress ?? undefined,
        details: {
          projectId: preview.projectId,
          slug: preview.slug,
          cleanedCount,
          preservedCount,
        },
      });
    } else {
      const summaryErr = errors.join('; ').slice(0, 1800);
      await env.DB.prepare(
        `UPDATE preview_environments SET
          status = 'deleting',
          lifecycle_step = 'cleanup_failed',
          cleanup_status = 'cleanup_failed',
          last_cleanup_error = ?,
          cleanup_lock_id = NULL,
          cleanup_lock_until = NULL,
          status_message = ?,
          updated_at = ?
         WHERE id = ? AND organization_id = ?`
      )
        .bind(summaryErr, `Partial cleanup failure: ${summaryErr}`, doneAt, preview.id, preview.organizationId)
        .run();

      await addPreviewEvent(env, {
        organizationId: preview.organizationId,
        previewEnvironmentId: preview.id,
        projectId: preview.projectId,
        eventType: 'preview.cleanup_failed',
        status: 'error',
        message: `Preview cleanup encountered ${failedCount} failure(s); retry safe cleanup once resolved. ${summaryErr}`,
        metadata: { cleanedCount, preservedCount, failedCount },
        actorUserId,
      });

      await recordAuditLog(env, {
        organizationId: preview.organizationId,
        actorUserId: actorUserId ?? undefined,
        action: 'preview.cleanup_failed',
        resourceType: 'preview_environment',
        resourceId: preview.id,
        status: 'failure',
        ipAddress: ipAddress ?? undefined,
        details: {
          projectId: preview.projectId,
          cleanedCount,
          preservedCount,
          failedCount,
          error: summaryErr,
        },
      });
    }
  } catch (err) {
    const fatalErr = redactSecrets(err instanceof Error ? err.message : 'Unexpected cleanup error');
    await env.DB.prepare(
      `UPDATE preview_environments SET
        cleanup_status = 'cleanup_failed',
        last_cleanup_error = ?,
        cleanup_lock_id = NULL,
        cleanup_lock_until = NULL,
        updated_at = ?
       WHERE id = ? AND organization_id = ?`
    )
      .bind(fatalErr, new Date().toISOString(), preview.id, preview.organizationId)
      .run();
    throw err;
  }

  return {
    preview: mapPreviewRow((await getRawPreviewRow(env, preview.organizationId, preview.id))!),
    cleanedCount,
    preservedCount,
    failedCount,
  };
}

export async function expirePreviewEnvironment(
  env: WorkerEnv,
  params: {
    organizationId: string;
    previewId: string;
    actorUserId: string;
    cleanupNow?: boolean;
    ipAddress?: string | null;
  }
): Promise<PreviewEnvironmentRecord> {
  const row = await getRawPreviewRow(env, params.organizationId, params.previewId);
  if (!row) {
    throw new PreviewServiceError('Preview environment not found.', 404, 'PREVIEW_NOT_FOUND');
  }
  const existing = mapPreviewRow(row);
  if (existing.deletedAt || existing.status === 'deleted' || existing.status === 'deleting') {
    throw new PreviewServiceError('Preview environment is already deleted or deleting.', 409, 'PREVIEW_TERMINAL');
  }
  if (['provisioning', 'deploying'].includes(existing.status)) {
    throw new PreviewServiceError(
      `Cannot expire preview while deployment stage "${existing.status}" is in progress.`,
      409,
      'PREVIEW_DEPLOY_IN_PROGRESS'
    );
  }

  const nowIso = new Date().toISOString();
  const expRes = await env.DB.prepare(
    `UPDATE preview_environments SET
      status = 'expired',
      expired_at = COALESCE(expired_at, ?),
      expires_at = CASE WHEN expires_at > ? THEN ? ELSE expires_at END,
      cleanup_status = CASE WHEN cleanup_status = 'not_needed' THEN 'pending' ELSE cleanup_status END,
      status_message = 'Preview expired by operator.',
      updated_by = ?,
      updated_at = ?
     WHERE id = ? AND organization_id = ?
       AND deleted_at IS NULL
       AND status NOT IN ('provisioning', 'deploying', 'deleting', 'deleted')
       AND (cleanup_lock_until IS NULL OR cleanup_lock_until < ?)`
  )
    .bind(nowIso, nowIso, nowIso, params.actorUserId, nowIso, existing.id, params.organizationId, nowIso)
    .run();

  if (Number(expRes.meta?.changes ?? 0) === 0) {
    throw new PreviewServiceError(
      'Preview cannot be expired concurrently with an active deployment or cleanup.',
      409,
      'PREVIEW_BUSY'
    );
  }

  await addPreviewEvent(env, {
    organizationId: params.organizationId,
    previewEnvironmentId: existing.id,
    projectId: existing.projectId,
    eventType: 'preview.expired',
    status: 'warning',
    message: 'Preview environment marked expired.',
    actorUserId: params.actorUserId,
  });

  await recordAuditLog(env, {
    organizationId: params.organizationId,
    actorUserId: params.actorUserId,
    action: 'preview.expired',
    resourceType: 'preview_environment',
    resourceId: existing.id,
    status: 'success',
    ipAddress: params.ipAddress ?? undefined,
    details: { projectId: existing.projectId, slug: existing.slug },
  });

  if (params.cleanupNow) {
    const updated = mapPreviewRow((await getRawPreviewRow(env, params.organizationId, existing.id))!);
    const res = await executePreviewCleanupInternal(env, updated, params.actorUserId, params.ipAddress);
    return res.preview;
  }

  return mapPreviewRow((await getRawPreviewRow(env, params.organizationId, existing.id))!);
}

export async function deleteOrCleanupPreviewEnvironment(
  env: WorkerEnv,
  params: {
    organizationId: string;
    previewId: string;
    actorUserId: string;
    ipAddress?: string | null;
  }
): Promise<{
  preview: PreviewEnvironmentRecord;
  cleanedCount: number;
  preservedCount: number;
  failedCount: number;
}> {
  const row = await getRawPreviewRow(env, params.organizationId, params.previewId);
  if (!row) {
    throw new PreviewServiceError('Preview environment not found.', 404, 'PREVIEW_NOT_FOUND');
  }
  const existing = mapPreviewRow(row);
  if (existing.deletedAt || existing.status === 'deleted') {
    return {
      preview: existing,
      cleanedCount: 0,
      preservedCount: 0,
      failedCount: 0,
    };
  }

  return executePreviewCleanupInternal(env, existing, params.actorUserId, params.ipAddress);
}

export async function cleanupExpiredPreviewEnvironments(
  env: WorkerEnv,
  options?: { batchSize?: number; maxBatches?: number }
): Promise<{
  expiredMarked: number;
  processed: number;
  deleted: number;
  failed: number;
}> {
  const batchSize = Math.max(1, Math.min(25, options?.batchSize ?? 10));
  const maxBatches = Math.max(1, Math.min(10, options?.maxBatches ?? 3));
  const nowIso = new Date().toISOString();

  const expRes = await env.DB.prepare(
    `UPDATE preview_environments SET
      status = 'expired',
      expired_at = COALESCE(expired_at, ?),
      cleanup_status = CASE WHEN cleanup_status = 'not_needed' THEN 'pending' ELSE cleanup_status END,
      status_message = 'Preview TTL expired and queued for cleanup.',
      updated_at = ?
     WHERE deleted_at IS NULL
       AND status IN ('pending', 'ready', 'failed', 'unavailable')
       AND expires_at <= ?`
  )
    .bind(nowIso, nowIso, nowIso)
    .run();

  const expiredMarked = Number(expRes.meta?.changes ?? 0);
  let processed = 0;
  let deleted = 0;
  let failed = 0;

  const attemptedPreviewIds = new Set<string>();

  for (let b = 0; b < maxBatches; b++) {
    const candidates = await env.DB.prepare(
      `SELECT pe.*,
              p.name AS project_name,
              p.slug AS project_slug,
              a.account_name AS account_name,
              a.cf_account_id AS cf_account_id
       FROM preview_environments pe
       JOIN worker_projects p ON p.id = pe.project_id
       JOIN cloudflare_accounts a ON a.id = pe.cloudflare_account_id
       WHERE pe.deleted_at IS NULL
         AND (pe.status IN ('expired', 'deleting') OR pe.cleanup_status IN ('pending', 'cleanup_failed'))
         AND (pe.cleanup_lock_until IS NULL OR pe.cleanup_lock_until < ?)
       ORDER BY pe.cleanup_attempts ASC, pe.expires_at ASC
       LIMIT ?`
    )
      .bind(nowIso, batchSize)
      .all<Record<string, unknown>>();

    const freshRows = candidates.results.filter((row) => !attemptedPreviewIds.has(String(row.id)));
    if (freshRows.length === 0) break;

    for (const row of freshRows) {
      const preview = mapPreviewRow(row);
      attemptedPreviewIds.add(preview.id);
      processed++;
      try {
        const res = await executePreviewCleanupInternal(env, preview, null, null);
        if (res.failedCount === 0 && res.preview.status === 'deleted') {
          deleted++;
        } else {
          failed++;
        }
      } catch {
        failed++;
      }
    }

    if (candidates.results.length < batchSize) break;
  }

  return { expiredMarked, processed, deleted, failed };
}

export async function processQueuedPreviewDeploymentForTest(
  env: WorkerEnv,
  deploymentId: string,
  organizationId: string
): Promise<PreviewEnvironmentRecord> {
  await processDeploymentJob(env, {
    type: 'deploy_worker',
    deploymentId,
    organizationId,
    attempt: 0,
  });
  const previewRow = await env.DB.prepare(
    `SELECT id FROM preview_environments WHERE organization_id = ? AND last_deployment_id = ? LIMIT 1`
  )
    .bind(organizationId, deploymentId)
    .first<{ id: string }>();
  if (!previewRow) {
    throw new PreviewServiceError('Preview environment not found for deployment.', 404);
  }
  return syncPreviewDeploymentStatus(env, organizationId, previewRow.id, null);
}

export function canAuthorizePreviewSecretReuse(auth: AuthContext): boolean {
  if (!hasPermission(auth, 'projects.secrets')) return false;
  if (auth.agencyContext?.isDelegatedContext) {
    return auth.agencyContext.effectiveLevels.includes('admin');
  }
  return true;
}

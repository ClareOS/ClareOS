import {
  encryptSecret,
  generateSecureToken,
  generateUuid,
  redactKnownSecrets,
  redactKnownSecretsInValue,
  redactSecrets,
  sha256Hex,
} from '../crypto';
import {
  decryptSecretWithEnv,
  getEncryptionKey,
  inferModuleContentType,
  recordAuditLog,
  sanitizeModulePath,
} from '../security';
import {
  hasDelegatedAccessLevel,
  hasPermission,
  type AuthContext,
  type WorkerEnv,
} from '../types';
import type {
  ApplicationInstallationEventRecord,
  ApplicationInstallationRecord,
  InstallationBuildAssessment,
  InstallationConfigState,
  InstallationDetailResponse,
  InstallationLifecycleStatus,
  InstallationPlannedResourceItem,
  InstallationProvenanceSnapshot,
  InstallationReviewSummary,
  InstallationSecretStatusItem,
  InstallationStepOutcome,
  ProvisioningSelectionOverride,
  TemplateBlueprint,
  TemplateResourceOverrideInput,
} from '../../types/api';
import { executeBuildRun, getBuildRunnerConfig, inspectProjectBuildManifest } from './build-execution';
import type { CloudflareAccountRow } from './credentials';
import { cancelDeploymentJob, createDeploymentBatch, runDeploymentPreflight } from './deployment-engine';
import { isSafeRepoFullName, syncProjectFilesFromGithub } from './git-source';
import { createProjectRevisionSnapshot, saveProjectBinding } from './projects';
import {
  getApplicationHealthSummary,
  runApplicationHealthCheck,
  translateTechnicalError,
} from './sites-apps-service';
import {
  buildBlueprintNormalizedWranglerConfig,
  buildTemplateApplicationPlan,
  substituteTemplatePlaceholders,
  TemplateServiceError,
  toSlug,
  verifyTemplateForInstallation,
} from './templates-service';
import { applyNormalizedWranglerConfig, provisionMissingResources } from './wrangler-config';

const ACTIVE_LOCK_TTL_MS = 120_000;
const LOCK_HEARTBEAT_INTERVAL_MS = 20_000;

const RESOURCE_PURPOSE_DESCRIPTIONS: Record<string, string> = {
  d1: 'Serverless SQLite database (Cloudflare D1) for relational application data.',
  kv_namespace: 'Distributed key-value store (Cloudflare KV) for low-latency configuration and cache.',
  r2_bucket: 'Object storage bucket (Cloudflare R2) for files, media, or artifacts.',
  queue: 'Durable message queue (Cloudflare Queues) for asynchronous background jobs.',
  durable_object_namespace: 'Stateful edge coordination class (Cloudflare Durable Objects).',
  service: 'Internal Worker-to-Worker RPC service binding.',
};

const RESOURCE_CONSTRAINTS: Record<string, string | null> = {
  d1: 'Database schema migrations (if any) must be applied separately or on Worker startup.',
  kv_namespace: 'Eventually consistent reads across global edge locations.',
  r2_bucket: null,
  queue: 'Queue consumers are declared in Wrangler config and attached during Worker deployment.',
  durable_object_namespace: 'Declared in Wrangler config and created automatically by Cloudflare during Worker deployment.',
  service: 'Automatic creation of target service Workers is not supported; select an existing Worker script in your account.',
};

const AUTO_PROVISION_SUPPORTED_TYPES = new Set(['d1', 'kv_namespace', 'r2_bucket', 'queue']);

export class InstallationServiceError extends Error {
  public readonly status: number;
  public readonly code: string;
  public readonly details?: Record<string, unknown>;

  constructor(message: string, status = 400, code = 'INSTALLATION_ERROR', details?: Record<string, unknown>) {
    super(redactSecrets(message));
    this.name = 'InstallationServiceError';
    this.status = status;
    this.code = code;
    this.details = details;
  }
}

function safeJsonParse<T>(raw: unknown, fallback: T): T {
  if (typeof raw !== 'string' || !raw) return fallback;
  try {
    return JSON.parse(raw) as T;
  } catch {
    return fallback;
  }
}

function escapeJsLiteral(val: string): string {
  return val.replace(/\\/g, '\\\\').replace(/"/g, '\\"').replace(/'/g, "\\'");
}

function normalizeConfigState(raw: Partial<InstallationConfigState> | null | undefined, blueprint?: TemplateBlueprint): InstallationConfigState {
  const defaultEnvVars: Record<string, string> = {};
  if (blueprint) {
    for (const v of blueprint.envVars || []) {
      defaultEnvVars[v.name] = v.defaultValue || '';
    }
  }
  return {
    parameters: raw?.parameters && typeof raw.parameters === 'object' ? { ...raw.parameters } : {},
    envVars: {
      ...defaultEnvVars,
      ...(raw?.envVars && typeof raw.envVars === 'object' ? raw.envVars : {}),
    },
    resourceOverrides:
      raw?.resourceOverrides && typeof raw.resourceOverrides === 'object' ? { ...raw.resourceOverrides } : {},
    gitRepository:
      raw?.gitRepository && typeof raw.gitRepository === 'object'
        ? {
            repoFullName: raw.gitRepository.repoFullName,
            branch: raw.gitRepository.branch,
            subdir: raw.gitRepository.subdir,
            syncNow: raw.gitRepository.syncNow,
          }
        : null,
    deferMissingSecrets: Boolean(raw?.deferMissingSecrets),
    provisionResources: raw?.provisionResources !== false,
    deployNow: raw?.deployNow !== false,
    skipHealthCheck: Boolean(raw?.skipHealthCheck),
    healthCheckPath: raw?.healthCheckPath || blueprint?.deploymentSettings?.healthCheckPath,
  };
}

function computeConfirmationDigest(payload: {
  installationId: string;
  templateId: string | null;
  templateVersionId: string | null;
  templateChecksumSha256: string;
  projectMode: string;
  projectId: string | null;
  cloudflareAccountId: string | null;
  environmentName: string;
  targetScriptName: string | null;
  appName: string;
  config: InstallationConfigState;
  resourcePlan: InstallationPlannedResourceItem[];
  secretsStatus: InstallationSecretStatusItem[];
  buildPlan: InstallationBuildAssessment | null;
}): string {
  const canonical = {
    id: payload.installationId,
    templateId: payload.templateId,
    templateVersionId: payload.templateVersionId,
    templateChecksumSha256: payload.templateChecksumSha256,
    projectMode: payload.projectMode,
    projectId: payload.projectId,
    cloudflareAccountId: payload.cloudflareAccountId,
    environmentName: payload.environmentName,
    targetScriptName: payload.targetScriptName,
    appName: payload.appName,
    config: {
      parameters: payload.config.parameters,
      envVars: payload.config.envVars,
      resourceOverrides: payload.config.resourceOverrides,
      gitRepository: payload.config.gitRepository,
      deferMissingSecrets: payload.config.deferMissingSecrets,
      provisionResources: payload.config.provisionResources,
      deployNow: payload.config.deployNow,
      skipHealthCheck: payload.config.skipHealthCheck,
    },
    resources: payload.resourcePlan.map((r) => ({
      bindingName: r.bindingName,
      bindingType: r.bindingType,
      desiredName: r.desiredName,
      action: r.action,
      approvedUseExisting: r.approvedUseExisting,
      existingId: r.existingMatch?.id || null,
    })),
    secretsStatus: payload.secretsStatus.map((s) => ({
      name: s.name,
      status: s.status,
    })),
    buildClassification: payload.buildPlan?.classification || null,
  };
  return sha256Hex(JSON.stringify(canonical));
}

function buildAssessmentFromBlueprint(params: {
  blueprint: TemplateBlueprint;
  buildClassification: InstallationProvenanceSnapshot['buildClassification'];
  runnerConfigured: boolean;
}): InstallationBuildAssessment {
  const manifest = inspectProjectBuildManifest(
    (params.blueprint.starterFiles || []).map((sf) => ({ filePath: sf.filePath, contentText: sf.contentText })),
    {
      mainModule: params.blueprint.runtime.mainModule,
      buildConfig: params.blueprint.wrangler.build || null,
      assetsConfig: params.blueprint.wrangler.assets || null,
      runnerConfigured: params.runnerConfigured,
    }
  );
  const effectiveClass =
    params.buildClassification || (manifest.requiresExternalBuild ? 'external_build_required' : 'clareos_module_ready');

  const blockers = [...manifest.blockers];
  const warnings = [...manifest.warnings];

  if (effectiveClass === 'manual_migration_required' || effectiveClass === 'unsupported_runtime') {
    blockers.push(
      'This template requires manual migration or an unsupported runtime and cannot be automatically deployed by ClareOS.'
    );
  }

  let readiness: InstallationBuildAssessment['readiness'] = manifest.readiness;
  if (blockers.length > 0) {
    readiness = 'blocked';
  }

  let explanation = 'Pre-built Cloudflare Worker module ready for direct ClareOS deployment without external build steps.';
  if (effectiveClass === 'manual_migration_required' || effectiveClass === 'unsupported_runtime') {
    explanation = blockers[0];
  } else if (manifest.configuredBuildCommand && !params.runnerConfigured) {
    explanation = `Template defines Wrangler build command "${manifest.configuredBuildCommand}". ClareOS does not run repository npm/build scripts inside Workers; configure an external Build Runner (or supply a pre-built bundle) before automated deployment.`;
  } else if (manifest.requiresExternalBuild && !params.runnerConfigured) {
    explanation = 'Application declares package dependencies or static assets; configure an external Build Runner if bundling is needed, or verify pre-built modules are included.';
  } else if (params.runnerConfigured) {
    explanation = 'External Build Runner is configured and ready to execute the project build before deployment.';
  }

  return {
    classification: effectiveClass,
    readiness,
    requiresExternalBuild: manifest.requiresExternalBuild || effectiveClass === 'external_build_required',
    configuredBuildCommand: manifest.configuredBuildCommand || manifest.suggestedBuildCommand,
    assetsDirectory: manifest.configuredAssetsDirectory,
    runnerConfigured: params.runnerConfigured,
    blockers,
    warnings,
    explanation,
  };
}

function buildReviewSummary(params: {
  installationId: string;
  templateId: string | null;
  templateVersionId: string | null;
  templateChecksumSha256: string;
  projectMode: 'create_new' | 'existing';
  projectId: string | null;
  cloudflareAccountId: string | null;
  environmentName: string;
  targetScriptName: string | null;
  appName: string;
  config: InstallationConfigState;
  resourcePlan: InstallationPlannedResourceItem[];
  secretsStatus: InstallationSecretStatusItem[];
  buildPlan: InstallationBuildAssessment;
  trustBlockers: string[];
  trustWarnings: string[];
  planBlockers: string[];
  planWarnings: string[];
  unsupportedFeatures: string[];
}): InstallationReviewSummary {
  const blockers: string[] = [...params.trustBlockers];
  const warnings: string[] = [...params.trustWarnings, ...params.planWarnings];

  if (!params.appName || params.appName.trim().length < 2) {
    blockers.push('Application name must be at least 2 characters.');
  }
  if (!params.cloudflareAccountId) {
    blockers.push('Select a connected Cloudflare account before installing.');
  }
  if (/^preview-/i.test(params.environmentName)) {
    blockers.push('Primary installations must use a standard environment such as "production".');
  }
  for (const pb of params.planBlockers) {
    // Missing secret blocker is handled explicitly with defer logic below
    if (pb.startsWith('Missing required secret values')) continue;
    if (!blockers.includes(pb)) blockers.push(pb);
  }

  for (const b of params.buildPlan.blockers) {
    if (!blockers.includes(b)) blockers.push(b);
  }
  for (const w of params.buildPlan.warnings) {
    if (!warnings.includes(w)) warnings.push(w);
  }

  const missingReqSecrets = params.secretsStatus.filter((s) => s.status === 'missing_required');
  const deferredSecrets = params.secretsStatus.filter((s) => s.status === 'deferred');
  if (missingReqSecrets.length > 0) {
    blockers.push(`Required secret(s) must be provided or explicitly deferred: ${missingReqSecrets.map((s) => s.name).join(', ')}.`);
  }
  if (deferredSecrets.length > 0 && params.config.deployNow) {
    blockers.push(
      `Cannot execute immediate deployment while required secret(s) are deferred: ${deferredSecrets.map((s) => s.name).join(', ')}. Provide secrets or disable immediate deployment.`
    );
  } else if (deferredSecrets.length > 0) {
    warnings.push(
      `Deferred required secret(s): ${deferredSecrets.map((s) => s.name).join(', ')}. The application project will be staged without deploying until secrets are entered.`
    );
  }

  const requiredPermissions = ['projects.write (Write application files & configuration)'];
  const provCount = params.resourcePlan.filter((r) => r.action === 'create_new' && r.provisioningSupported).length;
  const reuseCount = params.resourcePlan.filter((r) => r.action === 'use_existing').length;
  const manualOrSkipCount = params.resourcePlan.filter((r) => r.action === 'skip' || !r.provisioningSupported).length;
  if (params.config.provisionResources && provCount > 0) {
    requiredPermissions.push('resources.write + Cloudflare infrastructure scope (Create D1/KV/R2/Queue resources)');
  }
  if (params.secretsStatus.some((s) => s.provided)) {
    requiredPermissions.push('projects.secrets + Admin delegation level (Encrypt and store Worker secrets)');
  }
  if (params.config.deployNow) {
    requiredPermissions.push('workers.deploy (Upload and publish Worker to Cloudflare)');
  }

  const confirmationDigest = computeConfirmationDigest({
    installationId: params.installationId,
    templateId: params.templateId,
    templateVersionId: params.templateVersionId,
    templateChecksumSha256: params.templateChecksumSha256,
    projectMode: params.projectMode,
    projectId: params.projectId,
    cloudflareAccountId: params.cloudflareAccountId,
    environmentName: params.environmentName,
    targetScriptName: params.targetScriptName,
    appName: params.appName,
    config: params.config,
    resourcePlan: params.resourcePlan,
    secretsStatus: params.secretsStatus,
    buildPlan: params.buildPlan,
  });

  return {
    canExecute: blockers.length === 0,
    blockers,
    warnings,
    unsupportedFeatures: params.unsupportedFeatures,
    requiredPermissions,
    resourcesToCreateCount: provCount,
    resourcesToReuseCount: reuseCount,
    resourcesManualOrSkippedCount: manualOrSkipCount,
    secretsProvidedCount: params.secretsStatus.filter((s) => s.provided).length,
    secretsDeferredCount: deferredSecrets.length,
    secretsMissingRequiredCount: missingReqSecrets.length,
    confirmationDigest,
  };
}

function mapInstallationRow(
  row: Record<string, unknown>,
  accountName: string | null = null
): ApplicationInstallationRecord {
  const provenance = safeJsonParse<InstallationProvenanceSnapshot>(row.provenance_snapshot_json, {
    templateId: String(row.template_id || ''),
    templateName: String(row.template_name || ''),
    templateSlug: String(row.template_slug || ''),
    templateSourceType: String(row.template_source_type || 'builtin') as ApplicationInstallationRecord['templateSourceType'],
    templateVersionId: String(row.template_version_id || ''),
    templateVersionNumber: Number(row.template_version_number || 1),
    templateChecksumSha256: String(row.template_checksum_sha256 || ''),
    catalogRepositoryId: null,
    catalogRepoFullName: null,
    catalogSubdirPath: null,
    pinnedCommitSha: null,
    evaluationRunId: null,
    verificationId: null,
    promotionCandidateId: null,
    buildClassification: null,
    deploymentTargetLabel: null,
    curatorStatus: 'not_applicable',
    curatorSummary: null,
    externalDependencies: [],
    licenseSpdx: null,
  });

  const configRaw = safeJsonParse<Partial<InstallationConfigState>>(row.config_json, {});
  const config = normalizeConfigState(configRaw);
  const resourcePlanPayload = safeJsonParse<{ items?: InstallationPlannedResourceItem[]; reviewSummary?: InstallationReviewSummary | null }>(
    row.resource_plan_json,
    {}
  );

  return {
    id: String(row.id),
    organizationId: String(row.organization_id),
    templateId: row.template_id ? String(row.template_id) : null,
    templateVersionId: row.template_version_id ? String(row.template_version_id) : null,
    templateSourceType: String(row.template_source_type) as ApplicationInstallationRecord['templateSourceType'],
    templateName: String(row.template_name),
    templateSlug: String(row.template_slug),
    templateVersionNumber: Number(row.template_version_number || 1),
    templateChecksumSha256: String(row.template_checksum_sha256 || ''),
    provenance,
    projectMode: String(row.project_mode || 'create_new') as 'create_new' | 'existing',
    projectId: row.project_id ? String(row.project_id) : null,
    cloudflareAccountId: row.cloudflare_account_id ? String(row.cloudflare_account_id) : null,
    cloudflareAccountName: accountName,
    environmentName: String(row.environment_name || 'production'),
    targetScriptName: row.target_script_name ? String(row.target_script_name) : null,
    lifecycleStatus: String(row.lifecycle_status) as InstallationLifecycleStatus,
    currentStep: Number(row.current_step || 1),
    appName: String(row.app_name || ''),
    appDescription: String(row.app_description || ''),
    config,
    resourcePlan: Array.isArray(resourcePlanPayload.items) ? resourcePlanPayload.items : [],
    buildPlan: safeJsonParse<InstallationBuildAssessment | null>(row.build_plan_json, null),
    secretsStatus: safeJsonParse<InstallationSecretStatusItem[]>(row.secret_names_status_json, []),
    stepResults: safeJsonParse<Record<string, InstallationStepOutcome>>(row.step_results_json, {}),
    reviewSummary: resourcePlanPayload.reviewSummary || null,
    confirmationDigest: row.confirmation_digest ? String(row.confirmation_digest) : null,
    confirmedBy: row.confirmed_by ? String(row.confirmed_by) : null,
    confirmedAt: row.confirmed_at ? String(row.confirmed_at) : null,
    provisioningRunId: row.provisioning_run_id ? String(row.provisioning_run_id) : null,
    buildRunId: row.build_run_id ? String(row.build_run_id) : null,
    deploymentBatchId: row.deployment_batch_id ? String(row.deployment_batch_id) : null,
    deploymentId: row.deployment_id ? String(row.deployment_id) : null,
    revisionId: row.revision_id ? String(row.revision_id) : null,
    healthCheckId: row.health_check_id ? String(row.health_check_id) : null,
    deploymentUrl: row.deployment_url ? String(row.deployment_url) : null,
    lastErrorCode: row.last_error_code ? String(row.last_error_code) : null,
    lastErrorMessage: row.last_error_message ? String(row.last_error_message) : null,
    lastErrorGuidance: safeJsonParse<string[]>(row.last_error_guidance_json, []),
    createdBy: row.created_by ? String(row.created_by) : null,
    updatedBy: row.updated_by ? String(row.updated_by) : null,
    completedAt: row.completed_at ? String(row.completed_at) : null,
    cancelledAt: row.cancelled_at ? String(row.cancelled_at) : null,
    createdAt: String(row.created_at),
    updatedAt: String(row.updated_at),
  };
}

function mapEventRow(row: Record<string, unknown>): ApplicationInstallationEventRecord {
  return {
    id: String(row.id),
    installationId: String(row.installation_id),
    eventType: String(row.event_type),
    fromStatus: row.from_status ? String(row.from_status) : null,
    toStatus: row.to_status ? String(row.to_status) : null,
    stepNumber: row.step_number != null ? Number(row.step_number) : null,
    status: (row.status as ApplicationInstallationEventRecord['status']) || 'info',
    summary: String(row.summary),
    details: safeJsonParse<Record<string, unknown>>(row.details_json, {}),
    actorUserId: row.actor_user_id ? String(row.actor_user_id) : null,
    createdAt: String(row.created_at),
  };
}

async function recordInstallationEvent(
  env: WorkerEnv,
  params: {
    organizationId: string;
    installationId: string;
    eventType: string;
    fromStatus?: string | null;
    toStatus?: string | null;
    stepNumber?: number | null;
    status: 'info' | 'success' | 'warning' | 'error';
    summary: string;
    details?: Record<string, unknown>;
    actorUserId?: string | null;
    knownSecrets?: Iterable<string>;
  }
): Promise<void> {
  const now = new Date().toISOString();
  const safeSummary = (
    params.knownSecrets ? redactKnownSecrets(params.summary, params.knownSecrets) : redactSecrets(params.summary)
  ).slice(0, 1000);
  const safeDetailsObj = params.knownSecrets
    ? redactKnownSecretsInValue(params.details || {}, params.knownSecrets)
    : redactKnownSecretsInValue(params.details || {}, []);
  const safeDetailsJson = JSON.stringify(safeDetailsObj);
  await env.DB.prepare(
    `INSERT INTO application_installation_events (
      id, organization_id, installation_id, event_type, from_status, to_status,
      step_number, status, summary, details_json, actor_user_id, created_at
    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
  )
    .bind(
      generateUuid(),
      params.organizationId,
      params.installationId,
      params.eventType,
      params.fromStatus ?? null,
      params.toStatus ?? null,
      params.stepNumber ?? null,
      params.status,
      safeSummary,
      safeDetailsJson,
      params.actorUserId ?? null,
      now
    )
    .run();
}

async function loadInstallationKnownSecrets(
  env: WorkerEnv,
  organizationId: string,
  installationId: string,
  projectId?: string | null
): Promise<string[]> {
  const plaintexts: string[] = [];
  const staged = await env.DB.prepare(
    `SELECT encrypted_value, value_iv
     FROM application_installation_secrets
     WHERE organization_id = ? AND installation_id = ?`
  )
    .bind(organizationId, installationId)
    .all<{ encrypted_value: string; value_iv: string }>();
  for (const row of staged.results) {
    try {
      const val = await decryptSecretWithEnv(row.encrypted_value, row.value_iv, env);
      if (val) plaintexts.push(val);
    } catch {
      // Ignore undecryptable rows while scrubbing error output
    }
  }
  if (projectId) {
    const bindings = await env.DB.prepare(
      `SELECT encrypted_value, value_iv
       FROM worker_bindings
       WHERE organization_id = ? AND project_id = ? AND binding_type = 'secret_text'
         AND encrypted_value IS NOT NULL AND value_iv IS NOT NULL`
    )
      .bind(organizationId, projectId)
      .all<{ encrypted_value: string; value_iv: string }>();
    for (const row of bindings.results) {
      try {
        const val = await decryptSecretWithEnv(row.encrypted_value, row.value_iv, env);
        if (val) plaintexts.push(val);
      } catch {
        // Ignore undecryptable rows while scrubbing error output
      }
    }
  }
  return plaintexts;
}

async function scrubInstallationText(
  env: WorkerEnv,
  text: string,
  organizationId: string,
  installationId: string,
  projectId?: string | null,
  extraSecrets?: Iterable<string>
): Promise<string> {
  if (!text) return '';
  const loaded = await loadInstallationKnownSecrets(env, organizationId, installationId, projectId);
  try {
    const combined = extraSecrets ? [...extraSecrets, ...loaded] : loaded;
    return redactKnownSecrets(text, combined);
  } finally {
    loaded.length = 0;
  }
}

async function acquireInstallationLock(
  env: WorkerEnv,
  organizationId: string,
  installationId: string
): Promise<string> {
  const lockId = generateUuid();
  const now = new Date();
  const nowIso = now.toISOString();
  const expiresIso = new Date(now.getTime() + ACTIVE_LOCK_TTL_MS).toISOString();

  const res = await env.DB.prepare(
    `UPDATE application_installations
     SET active_operation_lock = ?, active_lock_expires_at = ?, updated_at = ?
     WHERE id = ? AND organization_id = ?
       AND (active_operation_lock IS NULL OR active_lock_expires_at IS NULL OR active_lock_expires_at <= ?)`
  )
    .bind(lockId, expiresIso, nowIso, installationId, organizationId, nowIso)
    .run();

  if (Number(res.meta?.changes ?? 0) !== 1) {
    throw new InstallationServiceError(
      'Another installation operation is currently in progress for this application.',
      409,
      'INSTALLATION_IN_PROGRESS'
    );
  }
  return lockId;
}

async function renewInstallationLock(
  env: WorkerEnv,
  organizationId: string,
  installationId: string,
  lockId: string
): Promise<boolean> {
  const expiresIso = new Date(Date.now() + ACTIVE_LOCK_TTL_MS).toISOString();
  const res = await env.DB.prepare(
    `UPDATE application_installations
     SET active_lock_expires_at = ?
     WHERE id = ? AND organization_id = ? AND active_operation_lock = ?`
  )
    .bind(expiresIso, installationId, organizationId, lockId)
    .run();
  return Number(res.meta?.changes ?? 0) === 1;
}

async function assertInstallationLockHeld(
  env: WorkerEnv,
  organizationId: string,
  installationId: string,
  lockId: string
): Promise<void> {
  const held = await renewInstallationLock(env, organizationId, installationId, lockId);
  if (!held) {
    throw new InstallationServiceError(
      'Installation operation lock was lost to another concurrent operation before completion.',
      409,
      'INSTALLATION_LOCK_LOST'
    );
  }
}

function assertLockUpdateApplied(result: { meta?: { changes?: number } } | null | undefined): void {
  if (Number(result?.meta?.changes ?? 0) !== 1) {
    throw new InstallationServiceError(
      'Installation operation lock was lost to another concurrent operation.',
      409,
      'INSTALLATION_LOCK_LOST'
    );
  }
}

async function releaseInstallationLock(
  env: WorkerEnv,
  organizationId: string,
  installationId: string,
  lockId: string
): Promise<void> {
  await env.DB.prepare(
    `UPDATE application_installations
     SET active_operation_lock = NULL, active_lock_expires_at = NULL
     WHERE id = ? AND organization_id = ? AND active_operation_lock = ?`
  )
    .bind(installationId, organizationId, lockId)
    .run()
    .catch(() => undefined);
}

async function withInstallationLock<T>(
  env: WorkerEnv,
  organizationId: string,
  installationId: string,
  fn: (lockId: string) => Promise<T>
): Promise<T> {
  const lockId = await acquireInstallationLock(env, organizationId, installationId);
  let stopped = false;
  let renewing = false;
  const timer = setInterval(() => {
    if (stopped || renewing) return;
    renewing = true;
    void renewInstallationLock(env, organizationId, installationId, lockId)
      .catch(() => false)
      .finally(() => {
        renewing = false;
      });
  }, LOCK_HEARTBEAT_INTERVAL_MS);
  if (typeof (timer as { unref?: () => void }).unref === 'function') {
    (timer as { unref: () => void }).unref();
  }
  try {
    return await fn(lockId);
  } finally {
    stopped = true;
    clearInterval(timer);
    await releaseInstallationLock(env, organizationId, installationId, lockId);
  }
}

async function getStagedSecretNames(
  env: WorkerEnv,
  organizationId: string,
  installationId: string
): Promise<Set<string>> {
  const rows = await env.DB.prepare(
    `SELECT secret_name FROM application_installation_secrets
     WHERE organization_id = ? AND installation_id = ?`
  )
    .bind(organizationId, installationId)
    .all<{ secret_name: string }>();
  return new Set(rows.results.map((r) => r.secret_name));
}

async function computeInstallationPlans(env: WorkerEnv, params: {
  organizationId: string;
  installationId: string;
  templateId: string;
  versionId: string;
  projectMode: 'create_new' | 'existing';
  projectId: string | null;
  cloudflareAccountId: string | null;
  environmentName: string;
  appName: string;
  targetScriptName: string | null;
  config: InstallationConfigState;
}): Promise<{
  template: Awaited<ReturnType<typeof verifyTemplateForInstallation>>['template'];
  version: Awaited<ReturnType<typeof verifyTemplateForInstallation>>['version'];
  installability: Awaited<ReturnType<typeof verifyTemplateForInstallation>>['installability'];
  targetScriptName: string;
  appName: string;
  resourcePlan: InstallationPlannedResourceItem[];
  secretsStatus: InstallationSecretStatusItem[];
  buildPlan: InstallationBuildAssessment;
  reviewSummary: InstallationReviewSummary;
}> {
  const verified = await verifyTemplateForInstallation(env, {
    organizationId: params.organizationId,
    templateId: params.templateId,
    versionId: params.versionId,
  });

  const blueprint = verified.version.blueprint;
  const effectiveAppName = params.appName.trim() || `${verified.template.name} App`;
  const mergedParams: Record<string, string | boolean | undefined> = {
    ...params.config.parameters,
    ...(params.targetScriptName ? { slug: params.targetScriptName } : {}),
  };

  // Merge user-entered envVars back into parameter/var mapping for Wrangler planning
  const dummySecretsForPlan: Record<string, string> = {};
  const stagedNames = await getStagedSecretNames(env, params.organizationId, params.installationId);
  if (params.projectId) {
    const existingSecretRows = await env.DB.prepare(
      `SELECT binding_name FROM worker_bindings
       WHERE organization_id = ? AND project_id = ? AND environment_name = ? AND binding_type = 'secret_text'
         AND encrypted_value IS NOT NULL AND value_iv IS NOT NULL`
    )
      .bind(params.organizationId, params.projectId, params.environmentName)
      .all<{ binding_name: string }>();
    for (const sr of existingSecretRows.results) {
      stagedNames.add(sr.binding_name);
    }
  }
  for (const decl of blueprint.secretDeclarations || []) {
    if (stagedNames.has(decl.name)) {
      dummySecretsForPlan[decl.name] = 'configured-placeholder';
    }
  }

  let plan: Awaited<ReturnType<typeof buildTemplateApplicationPlan>> | null = null;
  const planBlockers: string[] = [];
  const planWarnings: string[] = [];

  try {
    plan = await buildTemplateApplicationPlan(env, {
      organizationId: params.organizationId,
      templateId: verified.template.id,
      versionId: verified.version.id,
      appName: effectiveAppName,
      environmentName: params.environmentName,
      cloudflareAccountId: params.cloudflareAccountId,
      parameters: mergedParams,
      secrets: dummySecretsForPlan,
      resourceOverrides: params.config.resourceOverrides,
      gitRepository: params.config.gitRepository,
      deferMissingSecrets: params.config.deferMissingSecrets,
      deployNow: params.config.deployNow,
      projectId: params.projectId,
      installationId: params.installationId,
    });
    planBlockers.push(...plan.blockers);
    planWarnings.push(...plan.warnings);
  } catch (err) {
    planBlockers.push(
      redactSecrets(err instanceof Error ? err.message : 'Unable to build template deployment plan.')
    );
  }

  const targetSlug = toSlug(params.targetScriptName || plan?.targetSlug || effectiveAppName);
  const resourcePlan: InstallationPlannedResourceItem[] = (plan?.resources || []).map((r) => {
    const supported = AUTO_PROVISION_SUPPORTED_TYPES.has(r.bindingType);
    return {
      ...r,
      purpose: RESOURCE_PURPOSE_DESCRIPTIONS[r.bindingType] || `${r.bindingType} binding`,
      provisioningSupported: supported,
      constraints: RESOURCE_CONSTRAINTS[r.bindingType] ?? null,
    };
  });

  const secretsStatus: InstallationSecretStatusItem[] = (blueprint.secretDeclarations || []).map((decl) => {
    const provided = stagedNames.has(decl.name);
    const deferred = !provided && decl.required && params.config.deferMissingSecrets;
    const status: InstallationSecretStatusItem['status'] = provided
      ? 'provided'
      : deferred
        ? 'deferred'
        : decl.required
          ? 'missing_required'
          : 'optional_unprovided';
    return {
      name: decl.name,
      description: decl.description || '',
      required: decl.required,
      provided,
      deferred,
      status,
    };
  });

  let runnerConfigured = false;
  if (params.projectId) {
    const runnerCfg = await getBuildRunnerConfig(env, params.organizationId, params.projectId);
    runnerConfigured = runnerCfg.configured;
  }

  const buildPlan = buildAssessmentFromBlueprint({
    blueprint,
    buildClassification: verified.version.buildClassification || verified.template.buildClassification || null,
    runnerConfigured,
  });

  const unsupportedFeatures = verified.installability.unsupportedCloudflareServices.map(
    (u) => `${u.label}: ${u.notes}`
  );

  const reviewSummary = buildReviewSummary({
    installationId: params.installationId,
    templateId: verified.template.id,
    templateVersionId: verified.version.id,
    templateChecksumSha256: verified.version.checksumSha256,
    projectMode: params.projectMode,
    projectId: params.projectId,
    cloudflareAccountId: params.cloudflareAccountId,
    environmentName: params.environmentName,
    targetScriptName: targetSlug,
    appName: effectiveAppName,
    config: params.config,
    resourcePlan,
    secretsStatus,
    buildPlan,
    trustBlockers: verified.installability.installable ? [] : verified.installability.blockers,
    trustWarnings: verified.installability.warnings,
    planBlockers,
    planWarnings,
    unsupportedFeatures,
  });

  return {
    template: verified.template,
    version: verified.version,
    installability: verified.installability,
    targetScriptName: targetSlug,
    appName: effectiveAppName,
    resourcePlan,
    secretsStatus,
    buildPlan,
    reviewSummary,
  };
}

export async function syncInstallationRuntimeState(
  env: WorkerEnv,
  row: Record<string, unknown>,
  options?: { canAutoVerify?: boolean; actorUserId?: string }
): Promise<Record<string, unknown>> {
  const status = String(row.lifecycle_status) as InstallationLifecycleStatus;
  if (status !== 'deploying' && status !== 'verifying') {
    return row;
  }
  const deploymentId = row.deployment_id ? String(row.deployment_id) : null;
  const orgId = String(row.organization_id);
  const instId = String(row.id);

  if (!deploymentId) return row;

  const dep = await env.DB.prepare(
    `SELECT id, status, workers_dev_url, error_message, completed_at, created_at
     FROM deployments WHERE id = ? AND organization_id = ?`
  )
    .bind(deploymentId, orgId)
    .first<{
      id: string;
      status: string;
      workers_dev_url: string | null;
      error_message: string | null;
      completed_at: string | null;
      created_at: string;
    }>();

  if (!dep) return row;
  if (dep.status !== 'Failed' && dep.status !== 'Cancelled' && dep.status !== 'Success') {
    return row;
  }

  try {
    return await withInstallationLock(env, orgId, instId, async (lockId) => {
      const freshRow = await env.DB.prepare(
        `SELECT * FROM application_installations WHERE id = ? AND organization_id = ? AND active_operation_lock = ?`
      )
        .bind(instId, orgId, lockId)
        .first<Record<string, unknown>>();
      if (!freshRow) return row;

      const freshStatus = String(freshRow.lifecycle_status) as InstallationLifecycleStatus;
      if (freshStatus !== 'deploying' && freshStatus !== 'verifying') {
        return freshRow;
      }

      const projectId = freshRow.project_id ? String(freshRow.project_id) : null;
      const stepResults = safeJsonParse<Record<string, InstallationStepOutcome>>(freshRow.step_results_json, {});
      const now = new Date().toISOString();

      if (dep.status === 'Failed' || dep.status === 'Cancelled') {
        const knownSecrets = await loadInstallationKnownSecrets(env, orgId, instId, projectId);
        try {
          const safeErr = redactKnownSecrets(
            dep.error_message || `Deployment ${dep.status.toLowerCase()}.`,
            knownSecrets
          );
          const nextStatus: InstallationLifecycleStatus = projectId ? 'partially_installed' : 'failed';
          delete stepResults.pendingDeployBatchKey;
          stepResults.deployStep = {
            status: 'failed',
            summary: safeErr,
            updatedAt: now,
            details: { deploymentId: dep.id, deploymentStatus: dep.status },
          };
          const guidance = translateTechnicalError(safeErr)?.recoverySteps || [
            'Inspect deployment logs and fix any account permissions or binding issues before retrying.',
          ];
          const upd = await env.DB.prepare(
            `UPDATE application_installations
             SET lifecycle_status = ?, step_results_json = ?, last_error_code = ?, last_error_message = ?,
                 last_error_guidance_json = ?, updated_at = ?
             WHERE id = ? AND organization_id = ? AND active_operation_lock = ? AND lifecycle_status IN ('deploying', 'verifying')`
          )
            .bind(
              nextStatus,
              JSON.stringify(stepResults),
              dep.status === 'Cancelled' ? 'DEPLOYMENT_CANCELLED' : 'DEPLOYMENT_FAILED',
              safeErr,
              JSON.stringify(guidance),
              now,
              instId,
              orgId,
              lockId
            )
            .run();

          if (Number(upd.meta?.changes ?? 0) === 1) {
            await recordInstallationEvent(env, {
              organizationId: orgId,
              installationId: instId,
              eventType: 'deployment.failed',
              fromStatus: freshStatus,
              toStatus: nextStatus,
              stepNumber: 7,
              status: 'error',
              summary: safeErr,
              details: { deploymentId: dep.id },
              knownSecrets,
            });
          }
        } finally {
          knownSecrets.length = 0;
        }

        const refreshed = await env.DB.prepare(
          `SELECT * FROM application_installations WHERE id = ? AND organization_id = ?`
        )
          .bind(instId, orgId)
          .first<Record<string, unknown>>();
        return refreshed || freshRow;
      }

      if (dep.status === 'Success') {
        let resolvedUrl = freshRow.deployment_url ? String(freshRow.deployment_url) : dep.workers_dev_url || null;
        if (!resolvedUrl && projectId) {
          const healthSummary = await getApplicationHealthSummary(env, orgId, projectId).catch(() => null);
          resolvedUrl = healthSummary?.candidateUrls[0]?.url || null;
        }

        delete stepResults.pendingDeployBatchKey;
        stepResults.deployStep = {
          status: 'completed',
          summary: resolvedUrl ? `Deployed Worker to ${resolvedUrl}.` : 'Deployment succeeded on Cloudflare Workers.',
          updatedAt: dep.completed_at || now,
          details: { deploymentId: dep.id, deploymentUrl: resolvedUrl },
        };

        const existingHealth = freshRow.health_check_id
          ? await env.DB.prepare(
              `SELECT id, check_status, target_url, error_message, checked_at
               FROM application_health_checks WHERE id = ? AND organization_id = ?`
            )
              .bind(String(freshRow.health_check_id), orgId)
              .first<{
                id: string;
                check_status: string;
                target_url: string;
                error_message: string | null;
                checked_at: string;
              }>()
          : projectId
            ? await env.DB.prepare(
                `SELECT id, check_status, target_url, error_message, checked_at
                 FROM application_health_checks
                 WHERE organization_id = ? AND project_id = ? AND checked_at >= ?
                 ORDER BY checked_at DESC, rowid DESC LIMIT 1`
              )
                .bind(orgId, projectId, dep.created_at)
                .first<{
                  id: string;
                  check_status: string;
                  target_url: string;
                  error_message: string | null;
                  checked_at: string;
                }>()
            : null;

        if (existingHealth) {
          if (existingHealth.check_status === 'succeeded') {
            stepResults.verifyStep = {
              status: 'completed',
              summary: `Verified live endpoint (${existingHealth.target_url}).`,
              updatedAt: existingHealth.checked_at,
              details: { healthCheckId: existingHealth.id, checkStatus: existingHealth.check_status },
            };
            const upd = await env.DB.prepare(
              `UPDATE application_installations
               SET lifecycle_status = 'installed', current_step = 8, deployment_url = ?, health_check_id = ?,
                   step_results_json = ?, last_error_code = NULL, last_error_message = NULL,
                   last_error_guidance_json = '[]', completed_at = ?, updated_at = ?
               WHERE id = ? AND organization_id = ? AND active_operation_lock = ? AND lifecycle_status IN ('deploying', 'verifying')`
            )
              .bind(resolvedUrl, existingHealth.id, JSON.stringify(stepResults), now, now, instId, orgId, lockId)
              .run();
            if (Number(upd.meta?.changes ?? 0) === 1) {
              await env.DB.prepare(
                `DELETE FROM application_installation_secrets WHERE organization_id = ? AND installation_id = ?`
              )
                .bind(orgId, instId)
                .run();
              await recordInstallationEvent(env, {
                organizationId: orgId,
                installationId: instId,
                eventType: 'installation.completed',
                fromStatus: freshStatus,
                toStatus: 'installed',
                stepNumber: 8,
                status: 'success',
                summary: `Application installed and verified live at ${existingHealth.target_url}.`,
                details: { healthCheckId: existingHealth.id },
                actorUserId: options?.actorUserId ?? (freshRow.confirmed_by ? String(freshRow.confirmed_by) : null),
              });
            }
          } else {
            const msg = existingHealth.error_message
              ? await scrubInstallationText(env, existingHealth.error_message, orgId, instId, projectId)
              : `Worker deployed, but live health verification returned "${existingHealth.check_status}".`;
            stepResults.verifyStep = {
              status: 'failed',
              summary: msg,
              updatedAt: existingHealth.checked_at,
              details: { healthCheckId: existingHealth.id, checkStatus: existingHealth.check_status },
            };
            await env.DB.prepare(
              `UPDATE application_installations
               SET lifecycle_status = 'partially_installed', current_step = 8, deployment_url = ?, health_check_id = ?,
                   step_results_json = ?, last_error_code = 'HEALTH_CHECK_FAILED', last_error_message = ?,
                   last_error_guidance_json = ?, updated_at = ?
               WHERE id = ? AND organization_id = ? AND active_operation_lock = ? AND lifecycle_status IN ('deploying', 'verifying')`
            )
              .bind(
                resolvedUrl,
                existingHealth.id,
                JSON.stringify(stepResults),
                msg,
                JSON.stringify(['Inspect Website Health & Diagnostics and re-run verification once DNS or Worker responses stabilize.']),
                now,
                instId,
                orgId,
                lockId
              )
              .run();
          }
        } else if (projectId && options?.canAutoVerify) {
          const configRaw = safeJsonParse<Partial<InstallationConfigState>>(freshRow.config_json, {});
          const config = normalizeConfigState(configRaw);
          const actorUserId = options.actorUserId || String(freshRow.confirmed_by || freshRow.updated_by || freshRow.created_by || orgId);
          const verStartUpd = await env.DB.prepare(
            `UPDATE application_installations
             SET lifecycle_status = 'verifying', current_step = 8, deployment_url = ?,
                 step_results_json = ?, updated_at = ?
             WHERE id = ? AND organization_id = ? AND active_operation_lock = ? AND lifecycle_status IN ('deploying', 'verifying')`
          )
            .bind(resolvedUrl, JSON.stringify(stepResults), now, instId, orgId, lockId)
            .run();

          if (Number(verStartUpd.meta?.changes ?? 0) === 1) {
            await runPostDeployVerificationStep(env, {
              auth: { userId: actorUserId, organizationId: orgId },
              installationId: instId,
              projectId,
              resolvedUrl,
              skipHealthCheck: config.skipHealthCheck,
              stepResults,
              lockId,
            });
          }
        }

        const refreshed = await env.DB.prepare(
          `SELECT * FROM application_installations WHERE id = ? AND organization_id = ?`
        )
          .bind(instId, orgId)
          .first<Record<string, unknown>>();
        return refreshed || freshRow;
      }

      return freshRow;
    });
  } catch (err) {
    if (
      err instanceof InstallationServiceError &&
      ['INSTALLATION_IN_PROGRESS', 'INSTALLATION_LOCK_LOST'].includes(err.code)
    ) {
      const current = await env.DB.prepare(
        `SELECT * FROM application_installations WHERE id = ? AND organization_id = ?`
      )
        .bind(instId, orgId)
        .first<Record<string, unknown>>();
      return current || row;
    }
    throw err;
  }
}

/**
 * Shared under-lock recovery & reconciliation for operations that exclusively acquired `lockId`.
 * Reconciles finished deployment rows, and transitions orphaned active states whose previous lock expired
 * into recoverable `partially_installed` or `failed` states unless a live queue deployment is still running.
 */
async function reconcileAndRecoverLocked(
  env: WorkerEnv,
  organizationId: string,
  rawRow: Record<string, unknown>,
  lockId: string,
  options?: { actorUserId?: string }
): Promise<Record<string, unknown>> {
  const status = String(rawRow.lifecycle_status) as InstallationLifecycleStatus;
  if (!['provisioning', 'building', 'deploying', 'verifying'].includes(status)) {
    return rawRow;
  }

  const instId = String(rawRow.id);
  const projectId = rawRow.project_id ? String(rawRow.project_id) : null;
  const deploymentId = rawRow.deployment_id ? String(rawRow.deployment_id) : null;
  const stepResults = safeJsonParse<Record<string, InstallationStepOutcome>>(rawRow.step_results_json, {});
  const now = new Date().toISOString();

  if (deploymentId) {
    const dep = await env.DB.prepare(
      `SELECT id, status, workers_dev_url, error_message, completed_at, created_at
       FROM deployments WHERE id = ? AND organization_id = ?`
    )
      .bind(deploymentId, organizationId)
      .first<{
        id: string;
        status: string;
        workers_dev_url: string | null;
        error_message: string | null;
        completed_at: string | null;
        created_at: string;
      }>();

    if (dep && ['Queued', 'Validating', 'Running', 'Retrying'].includes(dep.status)) {
      return rawRow;
    }

    if (dep && (dep.status === 'Failed' || dep.status === 'Cancelled')) {
      const knownSecrets = await loadInstallationKnownSecrets(env, organizationId, instId, projectId);
      try {
        const safeErr = redactKnownSecrets(
          dep.error_message || `Deployment ${dep.status.toLowerCase()}.`,
          knownSecrets
        );
        const nextStatus: InstallationLifecycleStatus = projectId ? 'partially_installed' : 'failed';
        delete stepResults.pendingDeployBatchKey;
        stepResults.deployStep = {
          status: 'failed',
          summary: safeErr,
          updatedAt: now,
          details: { deploymentId: dep.id, deploymentStatus: dep.status },
        };
        const guidance = translateTechnicalError(safeErr)?.recoverySteps || [
          'Inspect deployment logs and fix any account permissions or binding issues before retrying.',
        ];
        const failUpd = await env.DB.prepare(
          `UPDATE application_installations
           SET lifecycle_status = ?, step_results_json = ?, last_error_code = ?, last_error_message = ?,
               last_error_guidance_json = ?, updated_at = ?
           WHERE id = ? AND organization_id = ? AND active_operation_lock = ?`
        )
          .bind(
            nextStatus,
            JSON.stringify(stepResults),
            dep.status === 'Cancelled' ? 'DEPLOYMENT_CANCELLED' : 'DEPLOYMENT_FAILED',
            safeErr,
            JSON.stringify(guidance),
            now,
            instId,
            organizationId,
            lockId
          )
          .run();
        assertLockUpdateApplied(failUpd);
        await recordInstallationEvent(env, {
          organizationId,
          installationId: instId,
          eventType: 'deployment.failed',
          fromStatus: status,
          toStatus: nextStatus,
          stepNumber: 7,
          status: 'error',
          summary: safeErr,
          details: { deploymentId: dep.id },
          actorUserId: options?.actorUserId ?? null,
          knownSecrets,
        });
      } finally {
        knownSecrets.length = 0;
      }
      const refreshed = await env.DB.prepare(
        `SELECT * FROM application_installations WHERE id = ? AND organization_id = ? AND active_operation_lock = ?`
      )
        .bind(instId, organizationId, lockId)
        .first<Record<string, unknown>>();
      return refreshed || rawRow;
    }

    if (dep && dep.status === 'Success' && status === 'deploying') {
      let resolvedUrl = rawRow.deployment_url ? String(rawRow.deployment_url) : dep.workers_dev_url || null;
      if (!resolvedUrl && projectId) {
        const healthSummary = await getApplicationHealthSummary(env, organizationId, projectId).catch(() => null);
        resolvedUrl = healthSummary?.candidateUrls[0]?.url || null;
      }
      delete stepResults.pendingDeployBatchKey;
      stepResults.deployStep = {
        status: 'completed',
        summary: resolvedUrl ? `Deployed Worker to ${resolvedUrl}.` : 'Deployment succeeded on Cloudflare Workers.',
        updatedAt: dep.completed_at || now,
        details: { deploymentId: dep.id, deploymentUrl: resolvedUrl },
      };

      const existingHealth = rawRow.health_check_id
        ? await env.DB.prepare(
            `SELECT id, check_status, target_url, error_message, checked_at
             FROM application_health_checks WHERE id = ? AND organization_id = ?`
          )
            .bind(String(rawRow.health_check_id), organizationId)
            .first<{
              id: string;
              check_status: string;
              target_url: string;
              error_message: string | null;
              checked_at: string;
            }>()
        : projectId
          ? await env.DB.prepare(
              `SELECT id, check_status, target_url, error_message, checked_at
               FROM application_health_checks
               WHERE organization_id = ? AND project_id = ? AND checked_at >= ?
               ORDER BY checked_at DESC, rowid DESC LIMIT 1`
            )
              .bind(organizationId, projectId, dep.created_at)
              .first<{
                id: string;
                check_status: string;
                target_url: string;
                error_message: string | null;
                checked_at: string;
              }>()
          : null;

      if (existingHealth?.check_status === 'succeeded') {
        stepResults.verifyStep = {
          status: 'completed',
          summary: `Verified live endpoint (${existingHealth.target_url}).`,
          updatedAt: existingHealth.checked_at,
          details: { healthCheckId: existingHealth.id, checkStatus: existingHealth.check_status },
        };
        const upd = await env.DB.prepare(
          `UPDATE application_installations
           SET lifecycle_status = 'installed', current_step = 8, deployment_url = ?, health_check_id = ?,
               step_results_json = ?, last_error_code = NULL, last_error_message = NULL,
               last_error_guidance_json = '[]', completed_at = ?, updated_at = ?
           WHERE id = ? AND organization_id = ? AND active_operation_lock = ?`
        )
          .bind(resolvedUrl, existingHealth.id, JSON.stringify(stepResults), now, now, instId, organizationId, lockId)
          .run();
        assertLockUpdateApplied(upd);
        await env.DB.prepare(
          `DELETE FROM application_installation_secrets WHERE organization_id = ? AND installation_id = ?`
        )
          .bind(organizationId, instId)
          .run();
        await recordInstallationEvent(env, {
          organizationId,
          installationId: instId,
          eventType: 'installation.completed',
          fromStatus: status,
          toStatus: 'installed',
          stepNumber: 8,
          status: 'success',
          summary: `Application installed and verified live at ${existingHealth.target_url}.`,
          details: { healthCheckId: existingHealth.id },
          actorUserId: options?.actorUserId ?? null,
        });
      } else {
        const msg = existingHealth
          ? (existingHealth.error_message
              ? await scrubInstallationText(env, existingHealth.error_message, organizationId, instId, projectId)
              : '') ||
            `Worker deployed, but live health verification returned "${existingHealth.check_status}".`
          : 'Worker deployed cleanly; endpoint verification is ready to run.';
        if (existingHealth) {
          stepResults.verifyStep = {
            status: 'failed',
            summary: msg,
            updatedAt: existingHealth.checked_at,
            details: { healthCheckId: existingHealth.id, checkStatus: existingHealth.check_status },
          };
        }
        const partialUpd = await env.DB.prepare(
          `UPDATE application_installations
           SET lifecycle_status = 'partially_installed', current_step = 8, deployment_url = ?,
               health_check_id = COALESCE(?, health_check_id),
               step_results_json = ?, last_error_code = ?, last_error_message = ?,
               last_error_guidance_json = ?, updated_at = ?
           WHERE id = ? AND organization_id = ? AND active_operation_lock = ?`
        )
          .bind(
            resolvedUrl,
            existingHealth?.id ?? null,
            JSON.stringify(stepResults),
            existingHealth ? 'HEALTH_CHECK_FAILED' : 'VERIFICATION_PENDING',
            msg,
            JSON.stringify(['Click "Run Verification Check" or safely retry to complete health verification.']),
            now,
            instId,
            organizationId,
            lockId
          )
          .run();
        assertLockUpdateApplied(partialUpd);
      }
      const refreshed = await env.DB.prepare(
        `SELECT * FROM application_installations WHERE id = ? AND organization_id = ? AND active_operation_lock = ?`
      )
        .bind(instId, organizationId, lockId)
        .first<Record<string, unknown>>();
      return refreshed || rawRow;
    }
  }

  // No in-flight queue deployment exists and we hold the exclusive operation lock -> previous execution crashed or timed out
  const recoveredStatus: InstallationLifecycleStatus = projectId ? 'partially_installed' : 'failed';
  const recoveryMsg = `Previous installation operation during "${status}" was interrupted before completion and has been safely recovered.`;
  delete stepResults.pendingDeployBatchKey;
  if (stepResults.provisioningStep?.status === 'in_progress') {
    stepResults.provisioningStep = { ...stepResults.provisioningStep, status: 'failed', summary: recoveryMsg, updatedAt: now };
  }
  if (stepResults.buildStep?.status === 'in_progress') {
    stepResults.buildStep = { ...stepResults.buildStep, status: 'failed', summary: recoveryMsg, updatedAt: now };
  }
  if (stepResults.deployStep?.status === 'in_progress') {
    stepResults.deployStep = { ...stepResults.deployStep, status: 'failed', summary: recoveryMsg, updatedAt: now };
  }

  const recoverUpd = await env.DB.prepare(
    `UPDATE application_installations
     SET lifecycle_status = ?, step_results_json = ?, last_error_code = 'EXECUTION_INTERRUPTED',
         last_error_message = ?, last_error_guidance_json = ?, updated_at = ?
     WHERE id = ? AND organization_id = ? AND active_operation_lock = ?`
  )
    .bind(
      recoveredStatus,
      JSON.stringify(stepResults),
      recoveryMsg,
      JSON.stringify(['Review configuration or click "Safe Retry Installation" to reconcile Cloudflare state and continue.']),
      now,
      instId,
      organizationId,
      lockId
    )
    .run();
  assertLockUpdateApplied(recoverUpd);

  await recordInstallationEvent(env, {
    organizationId,
    installationId: instId,
    eventType: 'installation.interrupted_recovered',
    fromStatus: status,
    toStatus: recoveredStatus,
    stepNumber: Number(rawRow.current_step || 7),
    status: 'warning',
    summary: recoveryMsg,
    actorUserId: options?.actorUserId ?? null,
  });

  const refreshed = await env.DB.prepare(
    `SELECT * FROM application_installations WHERE id = ? AND organization_id = ? AND active_operation_lock = ?`
  )
    .bind(instId, organizationId, lockId)
    .first<Record<string, unknown>>();
  return refreshed || rawRow;
}

export async function startInstallation(
  env: WorkerEnv,
  auth: AuthContext,
  input: {
    templateId: string;
    versionId?: string | null;
    projectMode?: 'create_new' | 'existing';
    projectId?: string | null;
    cloudflareAccountId?: string | null;
    environmentName?: string;
    appName?: string;
    appDescription?: string;
  },
  ipAddress?: string
): Promise<InstallationDetailResponse> {
  const verified = await verifyTemplateForInstallation(env, {
    organizationId: auth.organizationId,
    templateId: input.templateId,
    versionId: input.versionId,
  });

  if (!verified.installability.installable) {
    throw new InstallationServiceError(
      verified.installability.blockers.join(' ') || 'Template is not eligible for guided installation.',
      409,
      'TEMPLATE_NOT_INSTALLABLE',
      { blockers: verified.installability.blockers }
    );
  }

  const projectMode = input.projectMode === 'existing' ? 'existing' : 'create_new';
  let existingProjectRow: { id: string; name: string; slug: string; description: string } | null = null;
  if (projectMode === 'existing') {
    if (!input.projectId) {
      throw new InstallationServiceError('projectId is required when targeting an existing project.', 400, 'PROJECT_ID_REQUIRED');
    }
    existingProjectRow = await env.DB.prepare(
      `SELECT id, name, slug, description FROM worker_projects WHERE id = ? AND organization_id = ?`
    )
      .bind(input.projectId, auth.organizationId)
      .first<{ id: string; name: string; slug: string; description: string }>();
    if (!existingProjectRow) {
      throw new InstallationServiceError('Target project not found in your organization.', 404, 'PROJECT_NOT_FOUND');
    }
  }

  let validAccountId: string | null = null;
  let accountName: string | null = null;
  if (input.cloudflareAccountId) {
    const acct = await env.DB.prepare(
      `SELECT id, account_name, alias, status FROM cloudflare_accounts WHERE id = ? AND organization_id = ?`
    )
      .bind(input.cloudflareAccountId, auth.organizationId)
      .first<{ id: string; account_name: string; alias: string | null; status: string }>();
    if (!acct) {
      throw new InstallationServiceError('Cloudflare account not found in your organization.', 404, 'ACCOUNT_NOT_FOUND');
    }
    validAccountId = acct.id;
    accountName = acct.alias ? `${acct.alias} (${acct.account_name})` : acct.account_name;
  }

  const envName = (input.environmentName || verified.version.blueprint.deploymentSettings.defaultEnvironment || 'production').trim();
  const appName = (input.appName || existingProjectRow?.name || `${verified.template.name} App`).trim();
  const appDescription = (input.appDescription || existingProjectRow?.description || verified.template.description || '').trim();
  const config = normalizeConfigState(undefined, verified.version.blueprint);
  const installationId = generateUuid();
  const now = new Date().toISOString();

  const provenance: InstallationProvenanceSnapshot = {
    templateId: verified.template.id,
    templateName: verified.template.name,
    templateSlug: verified.template.slug,
    templateSourceType: verified.template.sourceType,
    templateVersionId: verified.version.id,
    templateVersionNumber: verified.version.versionNumber,
    templateChecksumSha256: verified.version.checksumSha256,
    catalogRepositoryId: verified.template.catalogRepositoryId ?? null,
    catalogRepoFullName: verified.template.catalogRepoFullName ?? null,
    catalogSubdirPath: verified.template.catalogSubdirPath ?? null,
    pinnedCommitSha: verified.version.sourceCommitSha ?? verified.template.latestSourceCommitSha ?? null,
    evaluationRunId: verified.version.evaluationRunId ?? verified.template.latestEvaluationRunId ?? null,
    verificationId: verified.version.verificationId ?? verified.template.latestVerificationId ?? null,
    promotionCandidateId: verified.version.promotionCandidateId ?? verified.template.promotionCandidateId ?? null,
    buildClassification: verified.version.buildClassification ?? verified.template.buildClassification ?? null,
    deploymentTargetLabel: verified.installability.deploymentTargetLabel,
    curatorStatus: verified.installability.curatorStatus,
    curatorSummary: verified.installability.curatorSummary,
    externalDependencies: verified.installability.externalDependencies,
    licenseSpdx: verified.installability.licenseSpdx,
  };

  const plans = await computeInstallationPlans(env, {
    organizationId: auth.organizationId,
    installationId,
    templateId: verified.template.id,
    versionId: verified.version.id,
    projectMode,
    projectId: existingProjectRow?.id ?? null,
    cloudflareAccountId: validAccountId,
    environmentName: envName,
    appName,
    targetScriptName: existingProjectRow?.slug ?? null,
    config,
  });

  const initialStepResults: Record<string, InstallationStepOutcome> = {
    overviewStep: {
      status: 'completed',
      summary: `Selected ${verified.template.name} v${verified.version.versionNumber}.`,
      updatedAt: now,
    },
  };

  await env.DB.prepare(
    `INSERT INTO application_installations (
      id, organization_id, template_id, template_version_id, template_source_type,
      template_name, template_slug, template_version_number, template_checksum_sha256,
      provenance_snapshot_json, project_mode, project_id, cloudflare_account_id,
      environment_name, target_script_name, lifecycle_status, current_step,
      app_name, app_description, config_json, resource_plan_json, build_plan_json,
      secret_names_status_json, step_results_json, confirmation_digest,
      created_by, updated_by, created_at, updated_at
    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'draft', 1, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
  )
    .bind(
      installationId,
      auth.organizationId,
      verified.template.id,
      verified.version.id,
      verified.template.sourceType,
      verified.template.name,
      verified.template.slug,
      verified.version.versionNumber,
      verified.version.checksumSha256,
      JSON.stringify(provenance),
      projectMode,
      existingProjectRow?.id ?? null,
      validAccountId,
      envName,
      plans.targetScriptName,
      plans.appName,
      appDescription,
      JSON.stringify(config),
      JSON.stringify({ items: plans.resourcePlan, reviewSummary: plans.reviewSummary }),
      JSON.stringify(plans.buildPlan),
      JSON.stringify(plans.secretsStatus),
      JSON.stringify(initialStepResults),
      plans.reviewSummary.confirmationDigest,
      auth.userId,
      auth.userId,
      now,
      now
    )
    .run();

  await recordInstallationEvent(env, {
    organizationId: auth.organizationId,
    installationId,
    eventType: 'installation.started',
    toStatus: 'draft',
    stepNumber: 1,
    status: 'info',
    summary: `Started guided installation for "${verified.template.name}" (v${verified.version.versionNumber}).`,
    details: {
      templateId: verified.template.id,
      templateVersionId: verified.version.id,
      templateSourceType: verified.template.sourceType,
      accountName,
    },
    actorUserId: auth.userId,
  });

  await recordAuditLog(env, {
    organizationId: auth.organizationId,
    actorUserId: auth.userId,
    action: 'installation.started',
    resourceType: 'application_installation',
    resourceId: installationId,
    status: 'success',
    ipAddress,
    details: {
      templateId: verified.template.id,
      templateVersionId: verified.version.id,
      templateSourceType: verified.template.sourceType,
    },
  });

  return getInstallationDetail(env, auth.organizationId, installationId);
}

export async function listInstallations(
  env: WorkerEnv,
  organizationId: string,
  options?: { projectId?: string; status?: InstallationLifecycleStatus; limit?: number; canAutoVerify?: boolean; actorUserId?: string }
): Promise<ApplicationInstallationRecord[]> {
  const limit = Math.max(1, Math.min(100, options?.limit ?? 40));
  const clauses = ['i.organization_id = ?'];
  const binds: unknown[] = [organizationId];
  if (options?.projectId) {
    clauses.push('i.project_id = ?');
    binds.push(options.projectId);
  }
  if (options?.status) {
    clauses.push('i.lifecycle_status = ?');
    binds.push(options.status);
  }
  binds.push(limit);

  const res = await env.DB.prepare(
    `SELECT i.*, a.account_name AS cf_account_name, a.alias AS cf_account_alias
     FROM application_installations i
     LEFT JOIN cloudflare_accounts a ON a.id = i.cloudflare_account_id
     WHERE ${clauses.join(' AND ')}
     ORDER BY i.updated_at DESC
     LIMIT ?`
  )
    .bind(...binds)
    .all<Record<string, unknown>>();

  const out: ApplicationInstallationRecord[] = [];
  for (const row of res.results) {
    const synced = await syncInstallationRuntimeState(env, row, {
      canAutoVerify: Boolean(options?.canAutoVerify),
      actorUserId: options?.actorUserId,
    });
    const acctName = row.cf_account_alias
      ? `${String(row.cf_account_alias)} (${String(row.cf_account_name)})`
      : row.cf_account_name
        ? String(row.cf_account_name)
        : null;
    out.push(mapInstallationRow(synced, acctName));
  }
  return out;
}

export async function getInstallationDetail(
  env: WorkerEnv,
  organizationId: string,
  installationId: string,
  options?: { canAutoVerify?: boolean; actorUserId?: string }
): Promise<InstallationDetailResponse> {
  const rawRow = await env.DB.prepare(
    `SELECT i.*, a.account_name AS cf_account_name, a.alias AS cf_account_alias
     FROM application_installations i
     LEFT JOIN cloudflare_accounts a ON a.id = i.cloudflare_account_id
     WHERE i.id = ? AND i.organization_id = ?`
  )
    .bind(installationId, organizationId)
    .first<Record<string, unknown>>();

  if (!rawRow) {
    throw new InstallationServiceError('Guided installation session not found', 404, 'INSTALLATION_NOT_FOUND');
  }

  const row = await syncInstallationRuntimeState(env, rawRow, {
    canAutoVerify: options?.canAutoVerify ?? false,
    actorUserId: options?.actorUserId,
  });
  const acctName = rawRow.cf_account_alias
    ? `${String(rawRow.cf_account_alias)} (${String(rawRow.cf_account_name)})`
    : rawRow.cf_account_name
      ? String(rawRow.cf_account_name)
      : null;

  const installation = mapInstallationRow(row, acctName);

  const [eventsRes, depRow, healthRow] = await Promise.all([
    env.DB.prepare(
      `SELECT * FROM application_installation_events
       WHERE installation_id = ? AND organization_id = ?
       ORDER BY created_at ASC, rowid ASC`
    )
      .bind(installationId, organizationId)
      .all<Record<string, unknown>>(),
    installation.deploymentId
      ? env.DB.prepare(
          `SELECT id, status, workers_dev_url, error_message, completed_at
           FROM deployments WHERE id = ? AND organization_id = ?`
        )
          .bind(installation.deploymentId, organizationId)
          .first<{
            id: string;
            status: string;
            workers_dev_url: string | null;
            error_message: string | null;
            completed_at: string | null;
          }>()
      : Promise.resolve(null),
    installation.healthCheckId
      ? env.DB.prepare(
          `SELECT id, check_status, target_url, http_status, response_time_ms, error_message, checked_at
           FROM application_health_checks WHERE id = ? AND organization_id = ?`
        )
          .bind(installation.healthCheckId, organizationId)
          .first<{
            id: string;
            check_status: 'succeeded' | 'failed' | 'unavailable';
            target_url: string;
            http_status: number | null;
            response_time_ms: number | null;
            error_message: string | null;
            checked_at: string;
          }>()
      : Promise.resolve(null),
  ]);

  let trustStatus: InstallationDetailResponse['trustStatus'] = {
    installable: true,
    blockers: [],
    warnings: [],
  };
  if (installation.templateId) {
    try {
      const verified = await verifyTemplateForInstallation(env, {
        organizationId,
        templateId: installation.templateId,
        versionId: installation.templateVersionId,
      });
      trustStatus = {
        installable: verified.installability.installable,
        blockers: verified.installability.blockers,
        warnings: verified.installability.warnings,
      };
    } catch (err) {
      trustStatus = {
        installable: false,
        blockers: [redactSecrets(err instanceof Error ? err.message : 'Template is no longer available.')],
        warnings: [],
      };
    }
  } else {
    trustStatus = {
      installable: false,
      blockers: ['Source template record was removed after this installation was created.'],
      warnings: [],
    };
  }

  return {
    installation,
    events: eventsRes.results.map(mapEventRow),
    trustStatus,
    liveDeployment: depRow
      ? {
          id: depRow.id,
          status: depRow.status,
          workersDevUrl: depRow.workers_dev_url,
          errorMessage: depRow.error_message ? redactSecrets(depRow.error_message) : null,
          completedAt: depRow.completed_at,
        }
      : null,
    liveHealthCheck: healthRow
      ? {
          id: healthRow.id,
          checkStatus: healthRow.check_status,
          targetUrl: healthRow.target_url,
          httpStatus: healthRow.http_status,
          responseTimeMs: healthRow.response_time_ms,
          errorMessage: healthRow.error_message ? redactSecrets(healthRow.error_message) : null,
          checkedAt: healthRow.checked_at,
        }
      : null,
  };
}

export async function updateInstallationConfig(
  env: WorkerEnv,
  auth: AuthContext,
  installationId: string,
  input: {
    currentStep?: number;
    appName?: string;
    appDescription?: string;
    projectMode?: 'create_new' | 'existing';
    projectId?: string | null;
    cloudflareAccountId?: string | null;
    environmentName?: string;
    targetScriptName?: string | null;
    parameters?: Record<string, string | boolean>;
    envVars?: Record<string, string>;
    resourceOverrides?: Record<string, TemplateResourceOverrideInput>;
    gitRepository?: { repoFullName?: string; branch?: string; subdir?: string; syncNow?: boolean } | null;
    secrets?: Record<string, string>;
    clearSecrets?: string[];
    deferMissingSecrets?: boolean;
    provisionResources?: boolean;
    deployNow?: boolean;
    skipHealthCheck?: boolean;
    markAwaitingConfirmation?: boolean;
  },
  ipAddress?: string
): Promise<InstallationDetailResponse> {
  const secretEntries = Object.entries(input.secrets || {}).filter(
    ([, val]) => typeof val === 'string' && val.trim().length > 0
  );
  const clearList = (input.clearSecrets || []).filter(Boolean);

  if (secretEntries.length > 0 || clearList.length > 0) {
    if (!hasPermission(auth, 'projects.secrets') || !hasDelegatedAccessLevel(auth, ['admin'])) {
      throw new InstallationServiceError(
        'Setting or clearing installation secrets requires projects.secrets permission and admin delegation access.',
        403,
        'SECRET_PERMISSION_DENIED'
      );
    }
  }

  const existsCheck = await env.DB.prepare(
    `SELECT id FROM application_installations WHERE id = ? AND organization_id = ?`
  )
    .bind(installationId, auth.organizationId)
    .first<{ id: string }>();

  if (!existsCheck) {
    throw new InstallationServiceError('Guided installation session not found', 404, 'INSTALLATION_NOT_FOUND');
  }

  const submittedSecretPlaintexts = secretEntries.map(([, val]) => val);
  try {
    await withInstallationLock(env, auth.organizationId, installationId, async (lockId) => {
    const initialExisting = await env.DB.prepare(
      `SELECT * FROM application_installations WHERE id = ? AND organization_id = ? AND active_operation_lock = ?`
    )
      .bind(installationId, auth.organizationId, lockId)
      .first<Record<string, unknown>>();

    if (!initialExisting) {
      throw new InstallationServiceError('Guided installation session not found', 404, 'INSTALLATION_NOT_FOUND');
    }

    const existing = await reconcileAndRecoverLocked(env, auth.organizationId, initialExisting, lockId, {
      actorUserId: auth.userId,
    });

    const currentStatus = String(existing.lifecycle_status) as InstallationLifecycleStatus;
    if (currentStatus === 'cancelled') {
      throw new InstallationServiceError('Cancelled installations cannot be modified.', 409, 'INSTALLATION_CANCELLED');
    }
    if (currentStatus === 'installed') {
      throw new InstallationServiceError(
        'This application is already installed. Use redeploy or reconfigure variables/secrets from Application Details.',
        409,
        'ALREADY_INSTALLED'
      );
    }
    if (['provisioning', 'building', 'deploying', 'verifying'].includes(currentStatus)) {
      throw new InstallationServiceError(
        `Cannot modify configuration while installation is in "${currentStatus}" state.`,
        409,
        'INSTALLATION_ACTIVE'
      );
    }
    if (!existing.template_id || !existing.template_version_id) {
      throw new InstallationServiceError(
        'Source template is no longer linked; configuration updates are blocked.',
        409,
        'TEMPLATE_MISSING'
      );
    }

    const prevConfig = safeJsonParse<Partial<InstallationConfigState>>(existing.config_json, {});
    const mergedConfig = normalizeConfigState({
      ...prevConfig,
      ...(input.parameters !== undefined ? { parameters: input.parameters } : {}),
      ...(input.envVars !== undefined ? { envVars: input.envVars } : {}),
      ...(input.resourceOverrides !== undefined ? { resourceOverrides: input.resourceOverrides } : {}),
      ...(input.gitRepository !== undefined ? { gitRepository: input.gitRepository } : {}),
      ...(input.deferMissingSecrets !== undefined ? { deferMissingSecrets: input.deferMissingSecrets } : {}),
      ...(input.provisionResources !== undefined ? { provisionResources: input.provisionResources } : {}),
      ...(input.deployNow !== undefined ? { deployNow: input.deployNow } : {}),
      ...(input.skipHealthCheck !== undefined ? { skipHealthCheck: input.skipHealthCheck } : {}),
    });

    const prevProjectMode = String(existing.project_mode || 'create_new') as 'create_new' | 'existing';
    const projectMode = input.projectMode !== undefined ? input.projectMode : prevProjectMode;
    const prevProjectId = existing.project_id ? String(existing.project_id) : null;
    let nextProjectId = input.projectId !== undefined ? input.projectId : prevProjectId;

    if (projectMode === 'create_new' && input.projectMode === 'create_new' && !existing.completed_at) {
      const stepResults = safeJsonParse<Record<string, InstallationStepOutcome>>(existing.step_results_json, {});
      if (stepResults.projectStep?.status !== 'completed') {
        nextProjectId = null;
      }
    }

    if (projectMode === 'existing') {
      if (!nextProjectId) {
        throw new InstallationServiceError('Select an existing project.', 400, 'PROJECT_ID_REQUIRED');
      }
      const projRow = await env.DB.prepare(
        `SELECT id FROM worker_projects WHERE id = ? AND organization_id = ?`
      )
        .bind(nextProjectId, auth.organizationId)
        .first<{ id: string }>();
      if (!projRow) {
        throw new InstallationServiceError('Selected project does not belong to your organization.', 404, 'PROJECT_NOT_FOUND');
      }
    }

    const prevAccountId = existing.cloudflare_account_id ? String(existing.cloudflare_account_id) : null;
    const nextAccountId = input.cloudflareAccountId !== undefined ? input.cloudflareAccountId : prevAccountId;

    if (nextAccountId) {
      const acctRow = await env.DB.prepare(
        `SELECT id FROM cloudflare_accounts WHERE id = ? AND organization_id = ?`
      )
        .bind(nextAccountId, auth.organizationId)
        .first<{ id: string }>();
      if (!acctRow) {
        throw new InstallationServiceError(
          'Selected Cloudflare account does not belong to your organization.',
          403,
          'ACCOUNT_CROSS_ORG_DENIED'
        );
      }
    }

    const prevEnv = String(existing.environment_name || 'production');
    const nextEnv = (input.environmentName ?? prevEnv).trim();
    const nextAppName = (input.appName ?? String(existing.app_name || '')).trim();
    const nextAppDescription = (input.appDescription ?? String(existing.app_description || '')).trim();
    const prevScriptSlug = existing.target_script_name ? String(existing.target_script_name) : null;
    const nextScriptSlug = input.targetScriptName !== undefined ? input.targetScriptName : prevScriptSlug;
    const nextStep = input.currentStep != null ? Math.max(1, Math.min(8, input.currentStep)) : Number(existing.current_step || 1);

    const now = new Date().toISOString();

    if (clearList.length > 0 || secretEntries.length > 0) {
      await assertInstallationLockHeld(env, auth.organizationId, installationId, lockId);
    }

    if (clearList.length > 0) {
      for (const sName of clearList) {
        await env.DB.prepare(
          `DELETE FROM application_installation_secrets WHERE organization_id = ? AND installation_id = ? AND secret_name = ?`
        )
          .bind(auth.organizationId, installationId, sName)
          .run();
      }
    }
    if (secretEntries.length > 0) {
      const keyVersion = env.ENCRYPTION_KEY_VERSION || 'v1';
      const encKey = getEncryptionKey(env);
      for (const [sName, sVal] of secretEntries) {
        const encrypted = await encryptSecret(sVal, encKey, keyVersion);
        await env.DB.prepare(
          `INSERT INTO application_installation_secrets (
            id, organization_id, installation_id, secret_name, encrypted_value,
            value_iv, key_version, configured_by, created_at, updated_at
          ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
          ON CONFLICT(installation_id, secret_name) DO UPDATE SET
            encrypted_value = excluded.encrypted_value,
            value_iv = excluded.value_iv,
            key_version = excluded.key_version,
            configured_by = excluded.configured_by,
            updated_at = excluded.updated_at`
        )
          .bind(
            generateUuid(),
            auth.organizationId,
            installationId,
            sName,
            encrypted.ciphertext,
            encrypted.iv,
            keyVersion,
            auth.userId,
            now,
            now
          )
          .run();
      }
    }

    const plans = await computeInstallationPlans(env, {
      organizationId: auth.organizationId,
      installationId,
      templateId: String(existing.template_id),
      versionId: String(existing.template_version_id),
      projectMode,
      projectId: nextProjectId,
      cloudflareAccountId: nextAccountId,
      environmentName: nextEnv,
      appName: nextAppName,
      targetScriptName: nextScriptSlug,
      config: mergedConfig,
    });

    let nextStatus: InstallationLifecycleStatus = 'configuring';
    if (plans.reviewSummary.canExecute) {
      nextStatus = input.markAwaitingConfirmation
        ? 'awaiting_confirmation'
        : nextStep >= 6
          ? 'ready_for_review'
          : 'configuring';
    } else if (nextStep >= 5) {
      nextStatus = 'validation_pending';
    } else {
      nextStatus = 'configuring';
    }

    const stepResults = safeJsonParse<Record<string, InstallationStepOutcome>>(existing.step_results_json, {});
    const secretsChanged = secretEntries.length > 0 || clearList.length > 0;
    const accountChanged = nextAccountId !== prevAccountId;
    const targetProjectChanged = projectMode !== prevProjectMode || nextProjectId !== prevProjectId;
    const bindingsOrEnvChanged =
      nextEnv !== prevEnv ||
      nextScriptSlug !== prevScriptSlug ||
      JSON.stringify(mergedConfig.parameters) !== JSON.stringify(prevConfig.parameters || {}) ||
      JSON.stringify(mergedConfig.envVars) !== JSON.stringify(prevConfig.envVars || {}) ||
      JSON.stringify(mergedConfig.resourceOverrides) !== JSON.stringify(prevConfig.resourceOverrides || {}) ||
      JSON.stringify(mergedConfig.gitRepository) !== JSON.stringify(prevConfig.gitRepository || null);

    let resetProvisioningRef = false;
    let resetDeployRef = false;
    let resetBuildRef = false;

    if (secretsChanged) {
      delete stepResults.secretsStep;
      delete stepResults.deployStep;
      delete stepResults.verifyStep;
      delete stepResults.pendingDeployBatchKey;
      resetDeployRef = true;
    }
    if (accountChanged) {
      delete stepResults.projectStep;
      delete stepResults.secretsStep;
      delete stepResults.provisioningStep;
      delete stepResults.deployStep;
      delete stepResults.verifyStep;
      delete stepResults.pendingDeployBatchKey;
      resetProvisioningRef = true;
      resetDeployRef = true;
      if (projectMode === 'create_new' && existing.project_id && prevAccountId) {
        await assertInstallationLockHeld(env, auth.organizationId, installationId, lockId);
        await env.DB.prepare(
          `DELETE FROM worker_bindings
           WHERE organization_id = ? AND project_id = ? AND cloudflare_account_id = ? AND environment_name = ?`
        )
          .bind(auth.organizationId, String(existing.project_id), prevAccountId, prevEnv)
          .run();
        await env.DB.prepare(
          `DELETE FROM worker_configurations
           WHERE organization_id = ? AND project_id = ? AND cloudflare_account_id = ? AND environment_name = ?`
        )
          .bind(auth.organizationId, String(existing.project_id), prevAccountId, prevEnv)
          .run();
      }
    }
    if (targetProjectChanged) {
      delete stepResults.projectStep;
      delete stepResults.secretsStep;
      delete stepResults.provisioningStep;
      delete stepResults.buildStep;
      delete stepResults.deployStep;
      delete stepResults.verifyStep;
      delete stepResults.pendingDeployBatchKey;
      resetProvisioningRef = true;
      resetBuildRef = true;
      resetDeployRef = true;
    }
    if (bindingsOrEnvChanged) {
      delete stepResults.projectStep;
      delete stepResults.provisioningStep;
      delete stepResults.buildStep;
      delete stepResults.deployStep;
      delete stepResults.verifyStep;
      delete stepResults.pendingDeployBatchKey;
      resetProvisioningRef = true;
      resetDeployRef = true;
    }

    const resetRevisionRef = secretsChanged || accountChanged || targetProjectChanged || bindingsOrEnvChanged;

    stepResults.configStep = {
      status: plans.reviewSummary.canExecute ? 'completed' : 'warning',
      summary: plans.reviewSummary.canExecute
        ? 'Configuration and validation checks ready for review.'
        : plans.reviewSummary.blockers[0] || 'Configuration needs attention.',
      updatedAt: now,
    };

    await assertInstallationLockHeld(env, auth.organizationId, installationId, lockId);

    const cfgUpd = await env.DB.prepare(
      `UPDATE application_installations
       SET project_mode = ?, project_id = ?, cloudflare_account_id = ?, environment_name = ?,
           target_script_name = ?, lifecycle_status = ?, current_step = ?, app_name = ?,
           app_description = ?, config_json = ?, resource_plan_json = ?, build_plan_json = ?,
           secret_names_status_json = ?, step_results_json = ?, confirmation_digest = ?,
           provisioning_run_id = CASE WHEN ? = 1 THEN NULL ELSE provisioning_run_id END,
           build_run_id = CASE WHEN ? = 1 THEN NULL ELSE build_run_id END,
           revision_id = CASE WHEN ? = 1 THEN NULL ELSE revision_id END,
           deployment_batch_id = CASE WHEN ? = 1 THEN NULL ELSE deployment_batch_id END,
           deployment_id = CASE WHEN ? = 1 THEN NULL ELSE deployment_id END,
           health_check_id = CASE WHEN ? = 1 THEN NULL ELSE health_check_id END,
           confirmed_by = NULL, confirmed_at = NULL, updated_by = ?, updated_at = ?
       WHERE id = ? AND organization_id = ? AND active_operation_lock = ?`
    )
      .bind(
        projectMode,
        nextProjectId,
        nextAccountId,
        nextEnv,
        plans.targetScriptName,
        nextStatus,
        nextStep,
        plans.appName,
        nextAppDescription,
        JSON.stringify(mergedConfig),
        JSON.stringify({ items: plans.resourcePlan, reviewSummary: plans.reviewSummary }),
        JSON.stringify(plans.buildPlan),
        JSON.stringify(plans.secretsStatus),
        JSON.stringify(stepResults),
        plans.reviewSummary.confirmationDigest,
        resetProvisioningRef ? 1 : 0,
        resetBuildRef ? 1 : 0,
        resetRevisionRef ? 1 : 0,
        resetDeployRef ? 1 : 0,
        resetDeployRef ? 1 : 0,
        resetDeployRef ? 1 : 0,
        auth.userId,
        now,
        installationId,
        auth.organizationId,
        lockId
      )
      .run();
    assertLockUpdateApplied(cfgUpd);

    await recordInstallationEvent(env, {
      organizationId: auth.organizationId,
      installationId,
      eventType: 'installation.configured',
      fromStatus: currentStatus,
      toStatus: nextStatus,
      stepNumber: nextStep,
      status: plans.reviewSummary.canExecute ? 'success' : 'info',
      summary: `Saved installation configuration at step ${nextStep} (${nextStatus}).`,
      details: {
        currentStep: nextStep,
        secretsUpdatedKeys: secretEntries.map(([k]) => k),
        secretsClearedKeys: clearList,
        accountChanged,
        canExecute: plans.reviewSummary.canExecute,
        blockersCount: plans.reviewSummary.blockers.length,
      },
      actorUserId: auth.userId,
    });

    await recordAuditLog(env, {
      organizationId: auth.organizationId,
      actorUserId: auth.userId,
      action: 'installation.configured',
      resourceType: 'application_installation',
      resourceId: installationId,
      status: 'success',
      ipAddress,
      details: {
        currentStep: nextStep,
        nextStatus,
        secretsUpdatedKeys: secretEntries.map(([k]) => k),
      },
      knownSecrets: submittedSecretPlaintexts,
    });
  });
  } catch (cfgErr) {
    if (cfgErr instanceof InstallationServiceError) {
      throw new InstallationServiceError(
        redactKnownSecrets(cfgErr.message, submittedSecretPlaintexts),
        cfgErr.status,
        cfgErr.code,
        cfgErr.details
      );
    }
    const rawMsg = cfgErr instanceof Error ? cfgErr.message : 'Failed to update installation configuration.';
    throw new Error(redactKnownSecrets(rawMsg, submittedSecretPlaintexts));
  } finally {
    submittedSecretPlaintexts.length = 0;
  }

  return getInstallationDetail(env, auth.organizationId, installationId, {
    canAutoVerify: false,
    actorUserId: auth.userId,
  });
}

export async function prepareInstallationReview(
  env: WorkerEnv,
  auth: AuthContext,
  installationId: string,
  ipAddress?: string
): Promise<InstallationDetailResponse> {
  return updateInstallationConfig(
    env,
    auth,
    installationId,
    { currentStep: 6, markAwaitingConfirmation: true },
    ipAddress
  );
}

function sanitizeBatchIdempotencyKey(raw: string): string {
  const cleaned = raw.replace(/[^a-zA-Z0-9._:-]/g, '-').slice(0, 120);
  return cleaned || `inst-dep-${generateUuid().slice(0, 12)}`;
}

function canCallerAutoVerify(auth: AuthContext): boolean {
  return (
    hasPermission(auth, 'monitoring.write') &&
    hasDelegatedAccessLevel(auth, ['monitoring', 'deployments', 'infrastructure', 'admin'])
  );
}

export async function executeInstallation(
  env: WorkerEnv,
  auth: AuthContext,
  installationId: string,
  input: {
    confirm: boolean;
    confirmationDigest: string;
    idempotencyKey?: string;
  },
  ipAddress?: string
): Promise<{
  idempotentReplay: boolean;
  detail: InstallationDetailResponse;
}> {
  if (!input.confirm) {
    throw new InstallationServiceError(
      'Explicit installation confirmation (confirm: true) is required before provisioning or deploying.',
      400,
      'CONFIRMATION_REQUIRED'
    );
  }

  const autoVerify = canCallerAutoVerify(auth);

  if (input.idempotencyKey) {
    const priorByKey = await env.DB.prepare(
      `SELECT id FROM application_installations WHERE organization_id = ? AND idempotency_key = ? LIMIT 1`
    )
      .bind(auth.organizationId, input.idempotencyKey)
      .first<{ id: string }>();
    if (priorByKey) {
      if (priorByKey.id !== installationId) {
        throw new InstallationServiceError(
          'Idempotency key has already been used by another installation.',
          409,
          'IDEMPOTENCY_KEY_CONFLICT'
        );
      }
      const detail = await getInstallationDetail(env, auth.organizationId, installationId, {
        canAutoVerify: autoVerify,
        actorUserId: auth.userId,
      });
      return { idempotentReplay: true, detail };
    }
  }

  const existsRow = await env.DB.prepare(
    `SELECT id FROM application_installations WHERE id = ? AND organization_id = ?`
  )
    .bind(installationId, auth.organizationId)
    .first<{ id: string }>();

  if (!existsRow) {
    throw new InstallationServiceError('Guided installation session not found', 404, 'INSTALLATION_NOT_FOUND');
  }

  let shouldRunReturn = false;
  let immediateReturn: { idempotentReplay: boolean; detail: InstallationDetailResponse } | null = null;

  await withInstallationLock(env, auth.organizationId, installationId, async (lockId) => {
    const initialRow = await env.DB.prepare(
      `SELECT * FROM application_installations WHERE id = ? AND organization_id = ? AND active_operation_lock = ?`
    )
      .bind(installationId, auth.organizationId, lockId)
      .first<Record<string, unknown>>();

    if (!initialRow) {
      throw new InstallationServiceError(
        'Another installation operation is currently in progress for this application.',
        409,
        'INSTALLATION_IN_PROGRESS'
      );
    }

    if (input.idempotencyKey && initialRow.idempotency_key === input.idempotencyKey) {
      shouldRunReturn = true;
    }

    const rawRow = shouldRunReturn
      ? initialRow
      : await reconcileAndRecoverLocked(env, auth.organizationId, initialRow, lockId, { actorUserId: auth.userId });

    const statusBefore = String(rawRow.lifecycle_status) as InstallationLifecycleStatus;
    if (statusBefore === 'cancelled') {
      throw new InstallationServiceError('Cancelled installations cannot be executed.', 409, 'INSTALLATION_CANCELLED');
    }
    if (statusBefore === 'installed') {
      shouldRunReturn = true;
    }

    if (!shouldRunReturn && ['provisioning', 'building', 'deploying', 'verifying'].includes(statusBefore)) {
      if (rawRow.deployment_id) {
        const activeDep = await env.DB.prepare(
          `SELECT id, status FROM deployments WHERE id = ? AND organization_id = ?`
        )
          .bind(String(rawRow.deployment_id), auth.organizationId)
          .first<{ id: string; status: string }>();
        if (activeDep && ['Queued', 'Validating', 'Running', 'Retrying'].includes(activeDep.status)) {
          throw new InstallationServiceError(
            `Deployment job is currently "${activeDep.status}". Wait for completion before executing again.`,
            409,
            'DEPLOYMENT_IN_PROGRESS'
          );
        }
      }
      throw new InstallationServiceError(
        `Installation is already in "${statusBefore}" state.`,
        409,
        'INSTALLATION_IN_PROGRESS'
      );
    }

    if (!shouldRunReturn) {
      if (!rawRow.template_id || !rawRow.template_version_id) {
        throw new InstallationServiceError('Source template reference missing; cannot verify installation.', 409, 'TEMPLATE_MISSING');
      }

      const inst = mapInstallationRow(rawRow);

      // 1. Live re-verification of template provenance & trust right before execution
      const verified = await verifyTemplateForInstallation(env, {
        organizationId: auth.organizationId,
        templateId: rawRow.template_id ? String(rawRow.template_id) : '',
        versionId: rawRow.template_version_id ? String(rawRow.template_version_id) : '',
      });

      if (!verified.installability.installable) {
        throw new InstallationServiceError(
          verified.installability.blockers.join(' '),
          409,
          'TEMPLATE_TRUST_FAILED',
          { blockers: verified.installability.blockers }
        );
      }
      if (verified.version.checksumSha256 !== inst.templateChecksumSha256) {
        throw new InstallationServiceError(
          'Template version checksum changed since this installation session started. Restart installation to review the updated template.',
          409,
          'TEMPLATE_CHECKSUM_CHANGED'
        );
      }

      // 2. Recompute live plans & check confirmation digest
      const livePlans = await computeInstallationPlans(env, {
        organizationId: auth.organizationId,
        installationId,
        templateId: verified.template.id,
        versionId: verified.version.id,
        projectMode: inst.projectMode,
        projectId: inst.projectId,
        cloudflareAccountId: inst.cloudflareAccountId,
        environmentName: inst.environmentName,
        appName: inst.appName,
        targetScriptName: inst.targetScriptName,
        config: inst.config,
      });

      if (!input.confirmationDigest || input.confirmationDigest !== livePlans.reviewSummary.confirmationDigest) {
        const digestUpd = await env.DB.prepare(
          `UPDATE application_installations
           SET resource_plan_json = ?, build_plan_json = ?, secret_names_status_json = ?,
               confirmation_digest = ?, updated_at = ?
           WHERE id = ? AND organization_id = ? AND active_operation_lock = ?`
        )
          .bind(
            JSON.stringify({ items: livePlans.resourcePlan, reviewSummary: livePlans.reviewSummary }),
            JSON.stringify(livePlans.buildPlan),
            JSON.stringify(livePlans.secretsStatus),
            livePlans.reviewSummary.confirmationDigest,
            new Date().toISOString(),
            installationId,
            auth.organizationId,
            lockId
          )
          .run();
        assertLockUpdateApplied(digestUpd);

        throw new InstallationServiceError(
          'Installation review digest is outdated because template, resource, or configuration state changed. Refresh the review summary and confirm again.',
          409,
          'CONFIRMATION_DIGEST_MISMATCH',
          { expectedDigest: livePlans.reviewSummary.confirmationDigest }
        );
      }

      if (!livePlans.reviewSummary.canExecute) {
        throw new InstallationServiceError(
          `Installation blocked: ${livePlans.reviewSummary.blockers.join(' ')}`,
          409,
          'EXECUTION_BLOCKED',
          { blockers: livePlans.reviewSummary.blockers }
        );
      }

      // 3. Enforce granular RBAC + agency delegation right before mutating Cloudflare/DB state
      if (!hasPermission(auth, 'projects.write') || !hasDelegatedAccessLevel(auth, ['infrastructure', 'deployments', 'admin'])) {
        throw new InstallationServiceError('Forbidden: missing projects.write permission', 403, 'FORBIDDEN');
      }
      const willCreateResources =
        inst.config.provisionResources &&
        livePlans.resourcePlan.some((r) => r.action === 'create_new' && r.provisioningSupported);
      const willProvision =
        inst.config.provisionResources &&
        (willCreateResources ||
          (inst.stepResults.provisioningStep?.status !== 'completed' &&
            livePlans.resourcePlan.some(
              (r) => r.provisioningSupported && r.action === 'use_existing' && r.approvedUseExisting
            )));
      if (willCreateResources && (!hasPermission(auth, 'resources.write') || !hasDelegatedAccessLevel(auth, ['infrastructure', 'admin']))) {
        throw new InstallationServiceError(
          'Forbidden: provisioning Cloudflare resources requires resources.write permission and infrastructure/admin delegation access.',
          403,
          'RESOURCE_PERMISSION_DENIED'
        );
      }
      const stagedSecretsRows = await env.DB.prepare(
        `SELECT secret_name, encrypted_value, value_iv, key_version
         FROM application_installation_secrets
         WHERE organization_id = ? AND installation_id = ?`
      )
        .bind(auth.organizationId, installationId)
        .all<{
          secret_name: string;
          encrypted_value: string;
          value_iv: string;
          key_version: string;
        }>();

      if (stagedSecretsRows.results.length > 0 && (!hasPermission(auth, 'projects.secrets') || !hasDelegatedAccessLevel(auth, ['admin']))) {
        throw new InstallationServiceError(
          'Forbidden: applying encrypted secrets requires projects.secrets permission and admin delegation access.',
          403,
          'SECRET_PERMISSION_DENIED'
        );
      }
      if (inst.config.deployNow && (!hasPermission(auth, 'workers.deploy') || !hasDelegatedAccessLevel(auth, ['deployments', 'infrastructure', 'admin']))) {
        throw new InstallationServiceError(
          'Forbidden: deploying Workers requires workers.deploy permission.',
          403,
          'DEPLOY_PERMISSION_DENIED'
        );
      }

      // 4. Verify selected account belongs to org and is connected
      const accountRow = inst.cloudflareAccountId
        ? await env.DB.prepare(
            `SELECT * FROM cloudflare_accounts WHERE id = ? AND organization_id = ?`
          )
            .bind(inst.cloudflareAccountId, auth.organizationId)
            .first<CloudflareAccountRow>()
        : null;

      if (!accountRow || accountRow.status !== 'connected') {
        throw new InstallationServiceError(
          accountRow
            ? `Selected Cloudflare account "${accountRow.account_name}" is ${accountRow.status}.`
            : 'Selected Cloudflare account was not found.',
          409,
          'ACCOUNT_NOT_CONNECTED'
        );
      }

      const blueprint = verified.version.blueprint;
      const now = new Date().toISOString();
      const stepResults: Record<string, InstallationStepOutcome> = { ...inst.stepResults };
      const initialActiveStatus: InstallationLifecycleStatus = willProvision ? 'provisioning' : 'building';

      if (input.idempotencyKey) {
        const lockKeyConflict = await env.DB.prepare(
          `SELECT id FROM application_installations WHERE organization_id = ? AND idempotency_key = ? AND id != ? LIMIT 1`
        )
          .bind(auth.organizationId, input.idempotencyKey, installationId)
          .first<{ id: string }>();
        if (lockKeyConflict) {
          throw new InstallationServiceError(
            'Idempotency key has already been used by another installation.',
            409,
            'IDEMPOTENCY_KEY_CONFLICT'
          );
        }
      }

      let projectId = inst.projectId;
      let finalSlug = livePlans.targetScriptName;

      const knownSecretPlaintexts: string[] = [];

      try {
        // Record confirmation, latest execution/retry idempotency key, and active state atomically before side effects
        const startUpd = await env.DB.prepare(
          `UPDATE application_installations
           SET lifecycle_status = ?, confirmed_by = ?, confirmed_at = ?,
               idempotency_key = COALESCE(?, idempotency_key),
               current_step = 7, last_error_code = NULL, last_error_message = NULL,
               last_error_guidance_json = '[]', updated_by = ?, updated_at = ?
           WHERE id = ? AND organization_id = ? AND active_operation_lock = ?`
        )
          .bind(
            initialActiveStatus,
            auth.userId,
            now,
            input.idempotencyKey ?? null,
            auth.userId,
            now,
            installationId,
            auth.organizationId,
            lockId
          )
          .run();
        assertLockUpdateApplied(startUpd);

        await recordInstallationEvent(env, {
          organizationId: auth.organizationId,
          installationId,
          eventType: 'installation.confirmed',
          fromStatus: statusBefore,
          toStatus: initialActiveStatus,
          stepNumber: 7,
          status: 'info',
          summary: `Installation confirmed by operator; starting execution.`,
          details: { accountId: accountRow.id, environmentName: inst.environmentName },
          actorUserId: auth.userId,
        });

        // Step A: Create or update worker_projects + starter files + Wrangler config
        const resolvedParameters: Record<string, string | boolean> = {
          app_name: livePlans.appName,
          slug: finalSlug,
          ...inst.config.parameters,
        };
        for (const [varName, varVal] of Object.entries(inst.config.envVars || {})) {
          const envDecl = blueprint.envVars.find((v) => v.name === varName);
          if (envDecl?.parameterKey) {
            resolvedParameters[envDecl.parameterKey] = varVal;
          }
        }

        if (!projectId || stepResults.projectStep?.status !== 'completed') {
          await assertInstallationLockHeld(env, auth.organizationId, installationId, lockId);
          if (inst.projectMode === 'create_new' && !projectId) {
            projectId = generateUuid();
            const conflictSlug = await env.DB.prepare(
              `SELECT id FROM worker_projects WHERE organization_id = ? AND LOWER(slug) = LOWER(?) LIMIT 1`
            )
              .bind(auth.organizationId, finalSlug)
              .first<{ id: string }>();
            finalSlug = conflictSlug ? `${finalSlug.slice(0, 52)}-${projectId.slice(0, 5)}` : finalSlug;
            resolvedParameters.slug = finalSlug;

            await env.DB.prepare(
              `INSERT INTO worker_projects (
                id, organization_id, name, slug, description, main_module,
                compatibility_date, compatibility_flags_json, observability_enabled,
                template_id, template_version_id, template_version_number, template_applied_at, template_parameters_json,
                created_by, created_at, updated_at
              ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
            )
              .bind(
                projectId,
                auth.organizationId,
                livePlans.appName,
                finalSlug,
                inst.appDescription || verified.template.description || '',
                blueprint.runtime.mainModule,
                blueprint.runtime.compatibilityDate,
                JSON.stringify(blueprint.runtime.compatibilityFlags || []),
                blueprint.runtime.observabilityEnabled ? 1 : 0,
                verified.template.id,
                verified.version.id,
                verified.version.versionNumber,
                now,
                JSON.stringify(resolvedParameters),
                auth.userId,
                now,
                now
              )
              .run();

            // Persist project_id immediately so crash/retry never recreates an orphan project
            const projLinkUpd = await env.DB.prepare(
              `UPDATE application_installations
               SET project_id = ?, target_script_name = ?, updated_at = ?
               WHERE id = ? AND organization_id = ? AND active_operation_lock = ?`
            )
              .bind(projectId, finalSlug, now, installationId, auth.organizationId, lockId)
              .run();
            assertLockUpdateApplied(projLinkUpd);

            // Starter files to R2 + D1 (idempotent upsert on project_id + file_path)
            const filesToWrite =
              blueprint.starterFiles.length > 0
                ? blueprint.starterFiles
                : [
                    {
                      filePath: blueprint.runtime.mainModule,
                      contentText: `export default {\n  async fetch(request: Request): Promise<Response> {\n    return Response.json({ ok: true, service: "${escapeJsLiteral(livePlans.appName)}", url: request.url });\n  },\n};\n`,
                    },
                  ];

            for (const sf of filesToWrite) {
              const cleanPath = sanitizeModulePath(sf.filePath);
              const renderedContent = substituteTemplatePlaceholders(sf.contentText, resolvedParameters, {
                escapeForCode: /\.(ts|tsx|js|mjs|cjs)$/i.test(cleanPath),
              });
              const r2Key = `orgs/${auth.organizationId}/projects/${projectId}/files/${cleanPath}`;
              const mime = inferModuleContentType(cleanPath);
              const sizeBytes = new TextEncoder().encode(renderedContent).length;
              const checksum = sha256Hex(renderedContent);
              await env.SOURCE_BUCKET.put(r2Key, renderedContent, { httpMetadata: { contentType: mime } });
              await env.DB.prepare(
                `INSERT INTO project_files (
                  id, organization_id, project_id, file_path, content_type,
                  size_bytes, checksum_sha256, content_text, r2_key, created_at, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(project_id, file_path) DO UPDATE SET
                  content_type = excluded.content_type,
                  size_bytes = excluded.size_bytes,
                  checksum_sha256 = excluded.checksum_sha256,
                  content_text = excluded.content_text,
                  r2_key = excluded.r2_key,
                  updated_at = excluded.updated_at`
              )
                .bind(generateUuid(), auth.organizationId, projectId, cleanPath, mime, sizeBytes, checksum, renderedContent, r2Key, now, now)
                .run();
            }
          } else if (projectId) {
            const existingProj = await env.DB.prepare(
              `SELECT id, slug FROM worker_projects WHERE id = ? AND organization_id = ?`
            )
              .bind(projectId, auth.organizationId)
              .first<{ id: string; slug: string }>();
            if (!existingProj) {
              throw new InstallationServiceError('Target project no longer exists.', 404, 'PROJECT_NOT_FOUND');
            }
            finalSlug = existingProj.slug;
            resolvedParameters.slug = finalSlug;
            await env.DB.prepare(
              `UPDATE worker_projects
               SET template_id = ?, template_version_id = ?, template_version_number = ?,
                   template_applied_at = ?, template_parameters_json = ?, updated_at = ?
               WHERE id = ? AND organization_id = ?`
            )
              .bind(
                verified.template.id,
                verified.version.id,
                verified.version.versionNumber,
                now,
                JSON.stringify(resolvedParameters),
                now,
                projectId,
                auth.organizationId
              )
              .run();
          }

          // Apply Git trigger if requested
          if (inst.config.gitRepository?.repoFullName && isSafeRepoFullName(inst.config.gitRepository.repoFullName)) {
            const existingGit = await env.DB.prepare(
              `SELECT id FROM project_git_triggers WHERE organization_id = ? AND project_id = ? LIMIT 1`
            )
              .bind(auth.organizationId, projectId!)
              .first<{ id: string }>();
            if (!existingGit) {
              const keyVersion = env.ENCRYPTION_KEY_VERSION || 'v1';
              const encKey = getEncryptionKey(env);
              const encryptedWebhook = await encryptSecret(generateSecureToken(24), encKey, keyVersion);
              await env.DB.prepare(
                `INSERT INTO project_git_triggers (
                  id, organization_id, project_id, provider, repo_full_name, branch_pattern,
                  environment_name, deploy_mode, target_account_ids_json, webhook_token,
                  encrypted_webhook_secret, webhook_secret_iv, key_version, enabled,
                  created_by, created_at, updated_at
                ) VALUES (?, ?, ?, 'github', ?, ?, ?, 'update-existing', ?, ?, ?, ?, ?, 1, ?, ?, ?)`
              )
                .bind(
                  generateUuid(),
                  auth.organizationId,
                  projectId!,
                  inst.config.gitRepository.repoFullName,
                  inst.config.gitRepository.branch || 'main',
                  inst.environmentName,
                  JSON.stringify([accountRow.id]),
                  generateSecureToken(20),
                  encryptedWebhook.ciphertext,
                  encryptedWebhook.iv,
                  keyVersion,
                  auth.userId,
                  now,
                  now
                )
                .run();
            }
            if (inst.config.gitRepository.syncNow) {
              await syncProjectFilesFromGithub(env, {
                organizationId: auth.organizationId,
                projectId: projectId!,
                mainModule: blueprint.runtime.mainModule,
                repoFullName: inst.config.gitRepository.repoFullName,
                ref: inst.config.gitRepository.branch || 'main',
                subdir: inst.config.gitRepository.subdir || undefined,
                managedSource: 'git',
              }).catch(() => undefined);
            }
          }

          // Apply normalized Wrangler configuration & explicit envVars
          const normalizedWrangler = buildBlueprintNormalizedWranglerConfig(blueprint, {
            scriptSlug: finalSlug,
            resolvedValues: resolvedParameters,
            environmentName: inst.environmentName,
            resolvedResources: livePlans.resourcePlan
              .filter((r) => r.action !== 'skip')
              .map((r) => {
                const decl = blueprint.resources.find((d) => d.bindingName === r.bindingName);
                return {
                  bindingName: r.bindingName,
                  bindingType: r.bindingType,
                  resourceName: r.desiredName,
                  resourceId: r.action === 'use_existing' && r.approvedUseExisting && r.existingMatch ? r.existingMatch.id : null,
                  className: decl?.className,
                  scriptName: decl?.scriptName,
                  environment: decl?.environment,
                };
              }),
          });
          for (const [k, v] of Object.entries(inst.config.envVars || {})) {
            normalizedWrangler.vars[k] = v;
          }

          await assertInstallationLockHeld(env, auth.organizationId, installationId, lockId);
          await applyNormalizedWranglerConfig(env, {
            organizationId: auth.organizationId,
            projectId: projectId!,
            userId: auth.userId,
            environmentName: inst.environmentName,
            cloudflareAccountId: accountRow.id,
            config: normalizedWrangler,
            replaceBindings: inst.projectMode === 'create_new',
            ipAddress,
            canWriteSecrets: false,
          });

          stepResults.projectStep = {
            status: 'completed',
            summary:
              inst.projectMode === 'existing'
                ? `Linked configuration to existing project "${finalSlug}".`
                : `Created application project "${livePlans.appName}" (${finalSlug}) with starter modules.`,
            updatedAt: now,
            details: { projectId, targetScriptName: finalSlug },
          };

          const projStepUpd = await env.DB.prepare(
            `UPDATE application_installations
             SET project_id = ?, target_script_name = ?, step_results_json = ?, updated_at = ?
             WHERE id = ? AND organization_id = ? AND active_operation_lock = ?`
          )
            .bind(projectId, finalSlug, JSON.stringify(stepResults), now, installationId, auth.organizationId, lockId)
            .run();
          assertLockUpdateApplied(projStepUpd);
        }

        // Step B: Transfer staged encrypted secrets into worker_bindings (decrypted strictly in memory)
        if (stagedSecretsRows.results.length > 0 && stepResults.secretsStep?.status !== 'completed') {
          await assertInstallationLockHeld(env, auth.organizationId, installationId, lockId);
          for (const sRow of stagedSecretsRows.results) {
            const plainVal = await decryptSecretWithEnv(sRow.encrypted_value, sRow.value_iv, env);
            knownSecretPlaintexts.push(plainVal);
            await saveProjectBinding(env, {
              organizationId: auth.organizationId,
              projectId: projectId!,
              environmentName: inst.environmentName,
              cloudflareAccountId: accountRow.id,
              bindingType: 'secret_text',
              bindingName: sRow.secret_name,
              value: plainVal,
              approved: true,
            });
          }
          stepResults.secretsStep = {
            status: 'completed',
            summary: `Encrypted and linked ${stagedSecretsRows.results.length} secret binding(s) to the application.`,
            updatedAt: new Date().toISOString(),
            details: { secretNames: stagedSecretsRows.results.map((s) => s.secret_name) },
          };
          const secStepUpd = await env.DB.prepare(
            `UPDATE application_installations
             SET step_results_json = ?, updated_at = ?
             WHERE id = ? AND organization_id = ? AND active_operation_lock = ?`
          )
            .bind(JSON.stringify(stepResults), new Date().toISOString(), installationId, auth.organizationId, lockId)
            .run();
          assertLockUpdateApplied(secStepUpd);
        } else if (stagedSecretsRows.results.length === 0 && !stepResults.secretsStep) {
          stepResults.secretsStep = {
            status: 'skipped',
            summary: 'No staged secrets required transfer.',
            updatedAt: new Date().toISOString(),
          };
        }

        // Step C: Provision missing supported Cloudflare resources (keyed per account so switching CF accounts works cleanly)
        let provisioningRunId = inst.provisioningRunId;
        if (willProvision && stepResults.provisioningStep?.status !== 'completed') {
          const provStartUpd = await env.DB.prepare(
            `UPDATE application_installations
             SET lifecycle_status = 'provisioning', step_results_json = ?, updated_at = ?
             WHERE id = ? AND organization_id = ? AND active_operation_lock = ?`
          )
            .bind(JSON.stringify(stepResults), new Date().toISOString(), installationId, auth.organizationId, lockId)
            .run();
          assertLockUpdateApplied(provStartUpd);

          const selectionOverrides: Record<string, ProvisioningSelectionOverride> = {};
          for (const r of livePlans.resourcePlan) {
            if (r.action === 'skip' || !r.provisioningSupported) {
              selectionOverrides[r.bindingName] = { action: 'skip', desiredName: r.desiredName };
            } else if (r.action === 'use_existing' && r.approvedUseExisting && r.existingMatch) {
              selectionOverrides[r.bindingName] = {
                action: 'use_existing',
                selectedResourceId: r.existingMatch.id,
                desiredName: r.existingMatch.name,
              };
            } else {
              selectionOverrides[r.bindingName] = {
                action: 'create_new',
                desiredName: r.desiredName,
              };
            }
          }

          try {
            await assertInstallationLockHeld(env, auth.organizationId, installationId, lockId);
            const prov = await provisionMissingResources(env, {
              organizationId: auth.organizationId,
              userId: auth.userId,
              cloudflareAccountId: accountRow.id,
              projectId: projectId!,
              environmentName: inst.environmentName,
              targetScriptName: finalSlug,
              ipAddress,
              idempotencyKey: `install-prov:${installationId}:${accountRow.id}`,
              selectionOverrides,
            });
            await assertInstallationLockHeld(env, auth.organizationId, installationId, lockId);
            provisioningRunId = prov.runId;
            stepResults.provisioningStep = {
              status: 'completed',
              summary: `Created ${prov.created.length} resource(s), reused ${prov.existingLinked.length} existing resource(s).`,
              updatedAt: new Date().toISOString(),
              details: {
                runId: prov.runId,
                createdCount: prov.created.length,
                existingLinkedCount: prov.existingLinked.length,
              },
            };
          } catch (err) {
            if (err instanceof InstallationServiceError && err.code === 'INSTALLATION_LOCK_LOST') {
              throw err;
            }
            const loadedSecrets = await loadInstallationKnownSecrets(
              env,
              auth.organizationId,
              installationId,
              projectId
            );
            try {
              const allSecrets = [...knownSecretPlaintexts, ...loadedSecrets];
              const safeErr = redactKnownSecrets(
                err instanceof Error ? err.message : 'Resource provisioning failed',
                allSecrets
              );
              const guidance = [
                'Any resources created before this error remain tracked safely for idempotent retry.',
                'Review Cloudflare account permissions or resource name collisions and retry the installation.',
              ];
              stepResults.provisioningStep = {
                status: 'failed',
                summary: safeErr,
                updatedAt: new Date().toISOString(),
              };
              const provFailUpd = await env.DB.prepare(
                `UPDATE application_installations
                 SET lifecycle_status = 'partially_installed', step_results_json = ?,
                     last_error_code = 'PROVISIONING_FAILED', last_error_message = ?,
                     last_error_guidance_json = ?, updated_at = ?
                 WHERE id = ? AND organization_id = ? AND active_operation_lock = ?`
              )
                .bind(
                  JSON.stringify(stepResults),
                  safeErr,
                  JSON.stringify(guidance),
                  new Date().toISOString(),
                  installationId,
                  auth.organizationId,
                  lockId
                )
                .run();
              assertLockUpdateApplied(provFailUpd);

              await recordInstallationEvent(env, {
                organizationId: auth.organizationId,
                installationId,
                eventType: 'provisioning.failed',
                fromStatus: 'provisioning',
                toStatus: 'partially_installed',
                stepNumber: 7,
                status: 'error',
                summary: safeErr,
                actorUserId: auth.userId,
                knownSecrets: allSecrets,
              });
            } finally {
              loadedSecrets.length = 0;
            }

            immediateReturn = {
              idempotentReplay: false,
              detail: await getInstallationDetail(env, auth.organizationId, installationId, {
                canAutoVerify: false,
                actorUserId: auth.userId,
              }),
            };
            return immediateReturn;
          }
        } else if (!stepResults.provisioningStep) {
          stepResults.provisioningStep = {
            status: 'skipped',
            summary: 'No automatic Cloudflare resource provisioning required.',
            updatedAt: new Date().toISOString(),
          };
        }

        // Step D: Build check / runner invocation & immutable revision snapshot
        const buildEnterUpd = await env.DB.prepare(
          `UPDATE application_installations
           SET lifecycle_status = 'building', provisioning_run_id = ?, step_results_json = ?, updated_at = ?
           WHERE id = ? AND organization_id = ? AND active_operation_lock = ?`
        )
          .bind(
            provisioningRunId ?? null,
            JSON.stringify(stepResults),
            new Date().toISOString(),
            installationId,
            auth.organizationId,
            lockId
          )
          .run();
        assertLockUpdateApplied(buildEnterUpd);

        const projFilesRes = await env.DB.prepare(
          `SELECT file_path, content_text FROM project_files WHERE organization_id = ? AND project_id = ?`
        )
          .bind(auth.organizationId, projectId!)
          .all<{ file_path: string; content_text: string | null }>();
        const runnerCfg = await getBuildRunnerConfig(env, auth.organizationId, projectId!);
        const liveManifest = inspectProjectBuildManifest(
          projFilesRes.results.map((f) => ({ filePath: f.file_path, contentText: f.content_text || '' })),
          {
            mainModule: blueprint.runtime.mainModule,
            buildConfig: blueprint.wrangler.build || null,
            assetsConfig: blueprint.wrangler.assets || null,
            runnerConfigured: runnerCfg.configured,
          }
        );

        let buildRunId = inst.buildRunId;
        if (liveManifest.blockers.length > 0) {
          const msg = await scrubInstallationText(
            env,
            liveManifest.blockers.join(' '),
            auth.organizationId,
            installationId,
            projectId,
            knownSecretPlaintexts
          );
          stepResults.buildStep = {
            status: 'blocked',
            summary: msg,
            updatedAt: new Date().toISOString(),
          };
          const buildBlkUpd = await env.DB.prepare(
            `UPDATE application_installations
             SET lifecycle_status = 'partially_installed', step_results_json = ?,
                 last_error_code = 'BUILD_RUNNER_REQUIRED', last_error_message = ?,
                 last_error_guidance_json = ?, updated_at = ?
             WHERE id = ? AND organization_id = ? AND active_operation_lock = ?`
          )
            .bind(
              JSON.stringify(stepResults),
              msg,
              JSON.stringify([
                'Configure an external Build Runner (GitHub Actions or webhook) in Project Settings, or upload pre-built Worker bundles.',
              ]),
              new Date().toISOString(),
              installationId,
              auth.organizationId,
              lockId
            )
            .run();
          assertLockUpdateApplied(buildBlkUpd);

          await recordInstallationEvent(env, {
            organizationId: auth.organizationId,
            installationId,
            eventType: 'build.blocked',
            fromStatus: 'building',
            toStatus: 'partially_installed',
            stepNumber: 7,
            status: 'error',
            summary: msg,
            actorUserId: auth.userId,
          });

          immediateReturn = {
            idempotentReplay: false,
            detail: await getInstallationDetail(env, auth.organizationId, installationId, {
              canAutoVerify: false,
              actorUserId: auth.userId,
            }),
          };
          return immediateReturn;
        }

        if (liveManifest.requiresExternalBuild && runnerCfg.configured) {
          let existingBuildStatus: string | null = null;
          if (buildRunId) {
            const existingBuild = await env.DB.prepare(
              `SELECT id, status FROM project_build_runs WHERE id = ? AND organization_id = ?`
            )
              .bind(buildRunId, auth.organizationId)
              .first<{ id: string; status: string }>();
            if (existingBuild && ['succeeded', 'queued', 'running'].includes(existingBuild.status)) {
              existingBuildStatus = existingBuild.status;
            } else {
              buildRunId = null;
            }
          }

          if (!buildRunId) {
            await assertInstallationLockHeld(env, auth.organizationId, installationId, lockId);
            const buildIdemKey = sanitizeBatchIdempotencyKey(
              `install-build:${installationId}:${input.idempotencyKey || generateUuid().slice(0, 8)}`
            );
            const buildRes = await executeBuildRun(env, {
              organizationId: auth.organizationId,
              projectId: projectId!,
              userId: auth.userId,
              environmentName: inst.environmentName,
              manifest: liveManifest,
              idempotencyKey: buildIdemKey,
              ipAddress,
            });
            await assertInstallationLockHeld(env, auth.organizationId, installationId, lockId);
            buildRunId = buildRes.run.id;
            if (
              buildRes.run.status === 'failed' ||
              buildRes.run.status === 'runner_unavailable' ||
              buildRes.run.status === 'cancelled'
            ) {
              const msg = await scrubInstallationText(
                env,
                buildRes.run.errorMessage || 'External build runner failed.',
                auth.organizationId,
                installationId,
                projectId,
                knownSecretPlaintexts
              );
              stepResults.buildStep = {
                status: 'failed',
                summary: msg,
                updatedAt: new Date().toISOString(),
                details: { buildRunId },
              };
              const buildFailUpd = await env.DB.prepare(
                `UPDATE application_installations
                 SET lifecycle_status = 'partially_installed', build_run_id = ?, step_results_json = ?,
                     last_error_code = 'BUILD_FAILED', last_error_message = ?,
                     last_error_guidance_json = ?, updated_at = ?
                 WHERE id = ? AND organization_id = ? AND active_operation_lock = ?`
              )
                .bind(
                  buildRunId,
                  JSON.stringify(stepResults),
                  msg,
                  JSON.stringify([
                    'Inspect the external build run logs in Project Settings -> Build Lifecycle, then click "Safe Retry Installation".',
                  ]),
                  new Date().toISOString(),
                  installationId,
                  auth.organizationId,
                  lockId
                )
                .run();
              assertLockUpdateApplied(buildFailUpd);

              await recordInstallationEvent(env, {
                organizationId: auth.organizationId,
                installationId,
                eventType: 'build.failed',
                fromStatus: 'building',
                toStatus: 'partially_installed',
                stepNumber: 7,
                status: 'error',
                summary: msg,
                details: { buildRunId },
                actorUserId: auth.userId,
              });

              immediateReturn = {
                idempotentReplay: false,
                detail: await getInstallationDetail(env, auth.organizationId, installationId, {
                  canAutoVerify: false,
                  actorUserId: auth.userId,
                }),
              };
              return immediateReturn;
            }
            stepResults.buildStep = {
              status: 'completed',
              summary: `Dispatched external build (${buildRes.run.runnerType}) cleanly.`,
              updatedAt: new Date().toISOString(),
              details: { buildRunId, status: buildRes.run.status },
            };
          } else {
            stepResults.buildStep = {
              status: existingBuildStatus === 'succeeded' ? 'completed' : 'in_progress',
              summary: `Reusing external build run (${existingBuildStatus}) cleanly.`,
              updatedAt: new Date().toISOString(),
              details: { buildRunId, status: existingBuildStatus },
            };
          }
        } else {
          stepResults.buildStep = {
            status: 'completed',
            summary: 'Pre-built Cloudflare Worker module validated for direct edge upload.',
            updatedAt: new Date().toISOString(),
          };
        }

        let revisionId = inst.revisionId;
        if (!revisionId && blueprint.deploymentSettings.autoCreateInitialRevision !== false) {
          await assertInstallationLockHeld(env, auth.organizationId, installationId, lockId);
          const snap = await createProjectRevisionSnapshot(env, {
            organizationId: auth.organizationId,
            projectId: projectId!,
            userId: auth.userId,
            message: `Guided install: ${verified.template.name} v${verified.version.versionNumber}`,
          }).catch(() => null);
          revisionId = snap?.revisionId ?? null;
        }

        // If deployNow is false (e.g., staged draft with deferred secrets), stop cleanly as partially_installed
        if (!inst.config.deployNow) {
          stepResults.deployStep = {
            status: 'skipped',
            summary: 'Immediate deployment disabled; project, files, and configuration saved.',
            updatedAt: new Date().toISOString(),
          };
          const stageUpd = await env.DB.prepare(
            `UPDATE application_installations
             SET lifecycle_status = 'partially_installed', build_run_id = ?, revision_id = ?,
                 step_results_json = ?, current_step = 7, updated_at = ?
             WHERE id = ? AND organization_id = ? AND active_operation_lock = ?`
          )
            .bind(
              buildRunId ?? null,
              revisionId ?? null,
              JSON.stringify(stepResults),
              new Date().toISOString(),
              installationId,
              auth.organizationId,
              lockId
            )
            .run();
          assertLockUpdateApplied(stageUpd);

          await recordInstallationEvent(env, {
            organizationId: auth.organizationId,
            installationId,
            eventType: 'installation.staged_without_deploy',
            fromStatus: 'building',
            toStatus: 'partially_installed',
            stepNumber: 7,
            status: 'warning',
            summary: 'Application project created and staged; deployment deferred.',
            actorUserId: auth.userId,
          });

          immediateReturn = {
            idempotentReplay: false,
            detail: await getInstallationDetail(env, auth.organizationId, installationId, {
              canAutoVerify: false,
              actorUserId: auth.userId,
            }),
          };
          return immediateReturn;
        }

        // Step E: Deploy via existing ClareOS Deployment Engine
        const deployEnterUpd = await env.DB.prepare(
          `UPDATE application_installations
           SET lifecycle_status = 'deploying', build_run_id = ?, revision_id = ?,
               step_results_json = ?, updated_at = ?
           WHERE id = ? AND organization_id = ? AND active_operation_lock = ?`
        )
          .bind(
            buildRunId ?? null,
            revisionId ?? null,
            JSON.stringify(stepResults),
            new Date().toISOString(),
            installationId,
            auth.organizationId,
            lockId
          )
          .run();
        assertLockUpdateApplied(deployEnterUpd);

        await assertInstallationLockHeld(env, auth.organizationId, installationId, lockId);

        const preflight = await runDeploymentPreflight(env, {
          organizationId: auth.organizationId,
          projectId: projectId!,
          environmentName: inst.environmentName,
          accountIds: [accountRow.id],
          scriptOverrides: { [accountRow.id]: finalSlug },
        });

        if (!preflight.ready) {
          const failedChecks = preflight.checks.filter((c) => c.status === 'fail').map((c) => c.detail);
          const msg = await scrubInstallationText(
            env,
            failedChecks.join(' ') || 'Deployment preflight checks failed.',
            auth.organizationId,
            installationId,
            projectId,
            knownSecretPlaintexts
          );
          stepResults.deployStep = { status: 'failed', summary: msg, updatedAt: new Date().toISOString() };
          const pfFailUpd = await env.DB.prepare(
            `UPDATE application_installations
             SET lifecycle_status = 'partially_installed', step_results_json = ?,
                 last_error_code = 'PREFLIGHT_FAILED', last_error_message = ?,
                 last_error_guidance_json = ?, updated_at = ?
             WHERE id = ? AND organization_id = ? AND active_operation_lock = ?`
          )
            .bind(
              JSON.stringify(stepResults),
              msg,
              JSON.stringify(['Inspect Project Bindings and Cloudflare account credentials, then retry deployment.']),
              new Date().toISOString(),
              installationId,
              auth.organizationId,
              lockId
            )
            .run();
          assertLockUpdateApplied(pfFailUpd);

          await recordInstallationEvent(env, {
            organizationId: auth.organizationId,
            installationId,
            eventType: 'deployment.preflight_failed',
            fromStatus: 'deploying',
            toStatus: 'partially_installed',
            stepNumber: 7,
            status: 'error',
            summary: msg,
            actorUserId: auth.userId,
          });

          immediateReturn = {
            idempotentReplay: false,
            detail: await getInstallationDetail(env, auth.organizationId, installationId, {
              canAutoVerify: false,
              actorUserId: auth.userId,
            }),
          };
          return immediateReturn;
        }

        let batchId = inst.deploymentBatchId;
        let deploymentId = inst.deploymentId;

        let depRow = deploymentId
          ? await env.DB.prepare(
              `SELECT id, status, workers_dev_url, error_message, completed_at
               FROM deployments WHERE id = ? AND organization_id = ?`
            )
              .bind(deploymentId, auth.organizationId)
              .first<{
                id: string;
                status: string;
                workers_dev_url: string | null;
                error_message: string | null;
                completed_at: string | null;
              }>()
          : null;

        // Only submit a new deployment batch if no active or already-succeeded deployment exists
        if (!depRow || (depRow.status !== 'Success' && !['Queued', 'Validating', 'Running', 'Retrying'].includes(depRow.status))) {
          const existingPendingKey =
            typeof stepResults.deployStep?.details?.pendingBatchKey === 'string'
              ? stepResults.deployStep.details.pendingBatchKey
              : null;
          const batchKey =
            existingPendingKey ||
            sanitizeBatchIdempotencyKey(`inst-dep-${installationId}-${input.idempotencyKey || generateUuid().slice(0, 8)}`);

          // Persist pendingBatchKey BEFORE submitting to deployment engine so interrupted calls recover the same batch
          stepResults.deployStep = {
            status: 'in_progress',
            summary: 'Submitting deployment job to ClareOS deployment queue...',
            updatedAt: new Date().toISOString(),
            details: { pendingBatchKey: batchKey },
          };
          const batchPrepUpd = await env.DB.prepare(
            `UPDATE application_installations
             SET step_results_json = ?, updated_at = ?
             WHERE id = ? AND organization_id = ? AND active_operation_lock = ?`
          )
            .bind(JSON.stringify(stepResults), new Date().toISOString(), installationId, auth.organizationId, lockId)
            .run();
          assertLockUpdateApplied(batchPrepUpd);

          // Revalidate lock ownership, template provenance/checksum, and account status immediately before remote deployment submission
          await assertInstallationLockHeld(env, auth.organizationId, installationId, lockId);
          const preDeployVerified = await verifyTemplateForInstallation(env, {
            organizationId: auth.organizationId,
            templateId: verified.template.id,
            versionId: verified.version.id,
          });
          if (!preDeployVerified.installability.installable) {
            throw new InstallationServiceError(
              preDeployVerified.installability.blockers.join(' '),
              409,
              'TEMPLATE_TRUST_FAILED',
              { blockers: preDeployVerified.installability.blockers }
            );
          }
          if (preDeployVerified.version.checksumSha256 !== inst.templateChecksumSha256) {
            throw new InstallationServiceError(
              'Template version checksum changed before deployment. Restart installation to review the updated template.',
              409,
              'TEMPLATE_CHECKSUM_CHANGED'
            );
          }
          const latestAcct = await env.DB.prepare(
            `SELECT status, account_name FROM cloudflare_accounts WHERE id = ? AND organization_id = ?`
          )
            .bind(accountRow.id, auth.organizationId)
            .first<{ status: string; account_name: string }>();
          if (!latestAcct || latestAcct.status !== 'connected') {
            throw new InstallationServiceError(
              latestAcct
                ? `Selected Cloudflare account "${latestAcct.account_name}" is ${latestAcct.status}.`
                : 'Selected Cloudflare account was not found.',
              409,
              'ACCOUNT_NOT_CONNECTED'
            );
          }

          const batch = await createDeploymentBatch(env, {
            organizationId: auth.organizationId,
            projectId: projectId!,
            userId: auth.userId,
            environmentName: inst.environmentName,
            mode: inst.projectMode === 'existing' ? 'update-existing' : 'create-new',
            targets: [{ cloudflareAccountId: accountRow.id, targetScriptName: finalSlug }],
            revisionId: revisionId || undefined,
            commitMessage: `Guided install: ${verified.template.name} v${verified.version.versionNumber}`,
            batchIdempotencyKey: batchKey,
          });
          batchId = batch.batchId;
          deploymentId = batch.deploymentIds[0] || null;

          // Record deployment reference cleanly right away
          const depLinkUpd = await env.DB.prepare(
            `UPDATE application_installations
             SET deployment_batch_id = ?, deployment_id = ?, updated_at = ?
             WHERE id = ? AND organization_id = ? AND active_operation_lock = ?`
          )
            .bind(batchId, deploymentId, new Date().toISOString(), installationId, auth.organizationId, lockId)
            .run();
          assertLockUpdateApplied(depLinkUpd);

          depRow = deploymentId
            ? await env.DB.prepare(
                `SELECT id, status, workers_dev_url, error_message, completed_at
                 FROM deployments WHERE id = ? AND organization_id = ?`
              )
                .bind(deploymentId, auth.organizationId)
                .first<{
                  id: string;
                  status: string;
                  workers_dev_url: string | null;
                  error_message: string | null;
                  completed_at: string | null;
                }>()
            : null;
        }

        if (!depRow || ['Queued', 'Validating', 'Running', 'Retrying'].includes(depRow.status)) {
          stepResults.deployStep = {
            status: 'in_progress',
            summary: `Deployment queued (${depRow?.status || 'Queued'}). Waiting for queue worker completion before verification.`,
            updatedAt: new Date().toISOString(),
            details: { batchId, deploymentId },
          };
          const depQueueUpd = await env.DB.prepare(
            `UPDATE application_installations
             SET lifecycle_status = 'deploying', step_results_json = ?, current_step = 7, updated_at = ?
             WHERE id = ? AND organization_id = ? AND active_operation_lock = ?`
          )
            .bind(JSON.stringify(stepResults), new Date().toISOString(), installationId, auth.organizationId, lockId)
            .run();
          assertLockUpdateApplied(depQueueUpd);
          await recordInstallationEvent(env, {
            organizationId: auth.organizationId,
            installationId,
            eventType: 'deployment.queued',
            fromStatus: 'deploying',
            toStatus: 'deploying',
            stepNumber: 7,
            status: 'info',
            summary: `Deployment dispatched to queue (${deploymentId}).`,
            details: { batchId, deploymentId },
            actorUserId: auth.userId,
          });
          await recordAuditLog(env, {
            organizationId: auth.organizationId,
            actorUserId: auth.userId,
            action: 'installation.executed',
            resourceType: 'application_installation',
            resourceId: installationId,
            status: 'success',
            ipAddress,
            details: { projectId, deploymentId, lifecycleStatus: 'deploying' },
          });

          immediateReturn = {
            idempotentReplay: false,
            detail: await getInstallationDetail(env, auth.organizationId, installationId, {
              canAutoVerify: false,
              actorUserId: auth.userId,
            }),
          };
          return immediateReturn;
        }

        if (depRow.status !== 'Success') {
          const loadedSecrets = await loadInstallationKnownSecrets(
            env,
            auth.organizationId,
            installationId,
            projectId
          );
          try {
            const allSecrets = [...knownSecretPlaintexts, ...loadedSecrets];
            const safeErr = redactKnownSecrets(
              depRow.error_message || `Deployment finished with status "${depRow.status}".`,
              allSecrets
            );
            const guidance = translateTechnicalError(safeErr)?.recoverySteps || ['Inspect deployment logs and retry.'];
            stepResults.deployStep = {
              status: 'failed',
              summary: safeErr,
              updatedAt: new Date().toISOString(),
              details: { batchId, deploymentId, status: depRow.status },
            };
            const depFailUpd = await env.DB.prepare(
              `UPDATE application_installations
               SET lifecycle_status = 'partially_installed', step_results_json = ?,
                   last_error_code = 'DEPLOYMENT_FAILED', last_error_message = ?,
                   last_error_guidance_json = ?, updated_at = ?
               WHERE id = ? AND organization_id = ? AND active_operation_lock = ?`
            )
              .bind(
                JSON.stringify(stepResults),
                safeErr,
                JSON.stringify(guidance),
                new Date().toISOString(),
                installationId,
                auth.organizationId,
                lockId
              )
              .run();
            assertLockUpdateApplied(depFailUpd);

            await recordInstallationEvent(env, {
              organizationId: auth.organizationId,
              installationId,
              eventType: 'deployment.failed',
              fromStatus: 'deploying',
              toStatus: 'partially_installed',
              stepNumber: 7,
              status: 'error',
              summary: safeErr,
              actorUserId: auth.userId,
              knownSecrets: allSecrets,
            });

            await recordAuditLog(env, {
              organizationId: auth.organizationId,
              actorUserId: auth.userId,
              action: 'installation.partially_installed',
              resourceType: 'application_installation',
              resourceId: installationId,
              status: 'failure',
              ipAddress,
              details: { projectId, deploymentId, reason: 'deployment_failed' },
              knownSecrets: allSecrets,
            });
          } finally {
            loadedSecrets.length = 0;
          }

          immediateReturn = {
            idempotentReplay: false,
            detail: await getInstallationDetail(env, auth.organizationId, installationId, {
              canAutoVerify: false,
              actorUserId: auth.userId,
            }),
          };
          return immediateReturn;
        }

        // Inline deployment succeeded! Move to verifying and run live health check
        let resolvedUrl = depRow.workers_dev_url || null;
        if (!resolvedUrl && projectId) {
          const hSummary = await getApplicationHealthSummary(env, auth.organizationId, projectId).catch(() => null);
          resolvedUrl = hSummary?.candidateUrls[0]?.url || null;
        }

        stepResults.deployStep = {
          status: 'completed',
          summary: resolvedUrl ? `Deployed Worker to ${resolvedUrl}.` : 'Worker deployed cleanly to Cloudflare.',
          updatedAt: depRow.completed_at || new Date().toISOString(),
          details: { batchId, deploymentId, deploymentUrl: resolvedUrl },
        };

        const verifyEnterUpd = await env.DB.prepare(
          `UPDATE application_installations
           SET lifecycle_status = 'verifying', current_step = 8, deployment_url = ?, step_results_json = ?, updated_at = ?
           WHERE id = ? AND organization_id = ? AND active_operation_lock = ?`
        )
          .bind(resolvedUrl, JSON.stringify(stepResults), new Date().toISOString(), installationId, auth.organizationId, lockId)
          .run();
        assertLockUpdateApplied(verifyEnterUpd);

        await runPostDeployVerificationStep(env, {
          auth,
          installationId,
          projectId: projectId!,
          resolvedUrl,
          skipHealthCheck: inst.config.skipHealthCheck,
          stepResults,
          ipAddress,
          lockId,
        });
      } catch (execErr) {
        if (
          execErr instanceof InstallationServiceError &&
          execErr.status === 409 &&
          ['DEPLOYMENT_IN_PROGRESS', 'INSTALLATION_IN_PROGRESS', 'INSTALLATION_LOCK_LOST'].includes(execErr.code)
        ) {
          throw execErr;
        }
        const loadedSecrets = await loadInstallationKnownSecrets(
          env,
          auth.organizationId,
          installationId,
          projectId
        );
        try {
          const allSecrets = [...knownSecretPlaintexts, ...loadedSecrets];
          const safeErr = redactKnownSecrets(
            execErr instanceof Error ? execErr.message : 'Installation execution failed unexpectedly.',
            allSecrets
          );
          const errStatus: InstallationLifecycleStatus = projectId ? 'partially_installed' : 'failed';
          const errUpd = await env.DB.prepare(
            `UPDATE application_installations
             SET lifecycle_status = ?, last_error_code = ?, last_error_message = ?,
                 last_error_guidance_json = ?, step_results_json = ?, updated_at = ?
             WHERE id = ? AND organization_id = ? AND active_operation_lock = ?`
          )
            .bind(
              errStatus,
              execErr instanceof InstallationServiceError ? execErr.code : 'EXECUTION_FAILED',
              safeErr,
              JSON.stringify(['Inspect installation step details and safely retry installation.']),
              JSON.stringify(stepResults),
              new Date().toISOString(),
              installationId,
              auth.organizationId,
              lockId
            )
            .run()
            .catch(() => null);

          if (Number(errUpd?.meta?.changes ?? 0) === 1) {
            await recordInstallationEvent(env, {
              organizationId: auth.organizationId,
              installationId,
              eventType: 'installation.execution_failed',
              fromStatus: initialActiveStatus,
              toStatus: errStatus,
              stepNumber: 7,
              status: 'error',
              summary: safeErr,
              actorUserId: auth.userId,
              knownSecrets: allSecrets,
            }).catch(() => undefined);
          }

          if (execErr instanceof InstallationServiceError && execErr.status >= 400 && execErr.status < 500) {
            throw new InstallationServiceError(safeErr, execErr.status, execErr.code, execErr.details);
          }
        } finally {
          loadedSecrets.length = 0;
        }
      } finally {
        knownSecretPlaintexts.length = 0;
      }
    }
  });

  if (immediateReturn) {
    return immediateReturn;
  }

  const detail = await getInstallationDetail(env, auth.organizationId, installationId, {
    canAutoVerify: autoVerify,
    actorUserId: auth.userId,
  });
  return { idempotentReplay: shouldRunReturn, detail };
}

async function runPostDeployVerificationStep(
  env: WorkerEnv,
  params: {
    auth: { userId: string; organizationId: string };
    installationId: string;
    projectId: string;
    resolvedUrl: string | null;
    skipHealthCheck: boolean;
    stepResults: Record<string, InstallationStepOutcome>;
    ipAddress?: string;
    targetUrlOverride?: string | null;
    lockId?: string;
  }
): Promise<void> {
  const now = new Date().toISOString();
  const { auth, installationId, projectId, stepResults } = params;
  const lockClause = params.lockId ? ' AND active_operation_lock = ?' : '';
  const bindLock = (base: unknown[]) => (params.lockId ? [...base, params.lockId] : base);

  if (params.skipHealthCheck) {
    const msg = 'Deployment succeeded, but live health verification was skipped. Verify the endpoint before marking complete.';
    stepResults.verifyStep = {
      status: 'skipped',
      summary: msg,
      updatedAt: now,
    };
    const skipUpd = await env.DB.prepare(
      `UPDATE application_installations
       SET lifecycle_status = 'partially_installed', current_step = 8, deployment_url = COALESCE(?, deployment_url),
           step_results_json = ?, last_error_code = 'VERIFICATION_SKIPPED', last_error_message = ?,
           last_error_guidance_json = ?, updated_at = ?
       WHERE id = ? AND organization_id = ?${lockClause}`
    )
      .bind(
        ...bindLock([
          params.resolvedUrl,
          JSON.stringify(stepResults),
          msg,
          JSON.stringify(['Click "Run Verification Check" to verify live HTTP responsiveness.']),
          now,
          installationId,
          auth.organizationId,
        ])
      )
      .run();
    if (params.lockId) assertLockUpdateApplied(skipUpd);
    await recordInstallationEvent(env, {
      organizationId: auth.organizationId,
      installationId,
      eventType: 'verification.skipped',
      fromStatus: 'verifying',
      toStatus: 'partially_installed',
      stepNumber: 8,
      status: 'warning',
      summary: msg,
      actorUserId: auth.userId,
    });
    return;
  }

  try {
    if (params.lockId) {
      await assertInstallationLockHeld(env, auth.organizationId, installationId, params.lockId);
    }
    const checkRes = await runApplicationHealthCheck(env, {
      organizationId: auth.organizationId,
      projectId,
      actorUserId: auth.userId,
      targetUrl: params.targetUrlOverride || params.resolvedUrl,
      ipAddress: params.ipAddress,
    });
    const finalUrl = checkRes.check.targetUrl || params.resolvedUrl;

    if (checkRes.check.checkStatus === 'succeeded') {
      stepResults.verifyStep = {
        status: 'completed',
        summary: `Verified HTTP ${checkRes.check.httpStatus ?? 200} at ${finalUrl} (${checkRes.check.responseTimeMs ?? 0}ms).`,
        updatedAt: checkRes.check.checkedAt,
        details: {
          healthCheckId: checkRes.check.id,
          httpStatus: checkRes.check.httpStatus,
          responseTimeMs: checkRes.check.responseTimeMs,
        },
      };
      const upd = await env.DB.prepare(
        `UPDATE application_installations
         SET lifecycle_status = 'installed', current_step = 8, deployment_url = ?, health_check_id = ?,
             step_results_json = ?, last_error_code = NULL, last_error_message = NULL,
             last_error_guidance_json = '[]', completed_at = ?, updated_at = ?
         WHERE id = ? AND organization_id = ?${lockClause}`
      )
        .bind(
          ...bindLock([
            finalUrl,
            checkRes.check.id,
            JSON.stringify(stepResults),
            now,
            now,
            installationId,
            auth.organizationId,
          ])
        )
        .run();
      if (params.lockId) assertLockUpdateApplied(upd);

      if (Number(upd.meta?.changes ?? 0) === 1) {
        // Scrub staged secrets once installation has reached terminal 'installed'
        await env.DB.prepare(
          `DELETE FROM application_installation_secrets WHERE organization_id = ? AND installation_id = ?`
        )
          .bind(auth.organizationId, installationId)
          .run();

        await recordInstallationEvent(env, {
          organizationId: auth.organizationId,
          installationId,
          eventType: 'installation.completed',
          fromStatus: 'verifying',
          toStatus: 'installed',
          stepNumber: 8,
          status: 'success',
          summary: `Application installed and verified live at ${finalUrl}.`,
          details: { healthCheckId: checkRes.check.id },
          actorUserId: auth.userId,
        });

        await recordAuditLog(env, {
          organizationId: auth.organizationId,
          actorUserId: auth.userId,
          action: 'installation.completed',
          resourceType: 'application_installation',
          resourceId: installationId,
          status: 'success',
          ipAddress: params.ipAddress,
          details: { projectId, deploymentUrl: finalUrl, healthCheckId: checkRes.check.id },
        });
      }
    } else {
      const msg =
        (checkRes.check.errorMessage
          ? await scrubInstallationText(env, checkRes.check.errorMessage, auth.organizationId, installationId, projectId)
          : '') ||
        `Worker deployed, but live verification reported "${checkRes.check.checkStatus}" (HTTP ${checkRes.check.httpStatus ?? 'N/A'}).`;
      stepResults.verifyStep = {
        status: 'failed',
        summary: msg,
        updatedAt: checkRes.check.checkedAt,
        details: { healthCheckId: checkRes.check.id, checkStatus: checkRes.check.checkStatus },
      };
      const verFailUpd = await env.DB.prepare(
        `UPDATE application_installations
         SET lifecycle_status = 'partially_installed', current_step = 8, deployment_url = ?, health_check_id = ?,
             step_results_json = ?, last_error_code = 'HEALTH_CHECK_FAILED', last_error_message = ?,
             last_error_guidance_json = ?, updated_at = ?
         WHERE id = ? AND organization_id = ?${lockClause}`
      )
        .bind(
          ...bindLock([
            finalUrl,
            checkRes.check.id,
            JSON.stringify(stepResults),
            msg,
            JSON.stringify([
              'The Worker deployment succeeded, so no resources need to be recreated.',
              'Inspect live logs or route configuration, then click "Run Verification Check".',
            ]),
            now,
            installationId,
            auth.organizationId,
          ])
        )
        .run();
      if (params.lockId) assertLockUpdateApplied(verFailUpd);

      await recordInstallationEvent(env, {
        organizationId: auth.organizationId,
        installationId,
        eventType: 'verification.failed',
        fromStatus: 'verifying',
        toStatus: 'partially_installed',
        stepNumber: 8,
        status: 'error',
        summary: msg,
        details: { healthCheckId: checkRes.check.id },
        actorUserId: auth.userId,
      });
    }
  } catch (err) {
    if (err instanceof InstallationServiceError && err.code === 'INSTALLATION_LOCK_LOST') {
      throw err;
    }
    const msg = await scrubInstallationText(
      env,
      err instanceof Error ? err.message : 'Health verification could not run.',
      auth.organizationId,
      installationId,
      projectId
    );
    stepResults.verifyStep = {
      status: 'warning',
      summary: msg,
      updatedAt: now,
    };
    const verErrUpd = await env.DB.prepare(
      `UPDATE application_installations
       SET lifecycle_status = 'partially_installed', current_step = 8, deployment_url = COALESCE(?, deployment_url),
           step_results_json = ?, last_error_code = 'VERIFICATION_UNAVAILABLE', last_error_message = ?,
           last_error_guidance_json = ?, updated_at = ?
       WHERE id = ? AND organization_id = ?${lockClause}`
    )
      .bind(
        ...bindLock([
          params.resolvedUrl,
          JSON.stringify(stepResults),
          msg,
          JSON.stringify(['Attach a custom domain or enable workers.dev on the account, then run verification.']),
          now,
          installationId,
          auth.organizationId,
        ])
      )
      .run();
    if (params.lockId) assertLockUpdateApplied(verErrUpd);

    await recordInstallationEvent(env, {
      organizationId: auth.organizationId,
      installationId,
      eventType: 'verification.unavailable',
      fromStatus: 'verifying',
      toStatus: 'partially_installed',
      stepNumber: 8,
      status: 'warning',
      summary: msg,
      actorUserId: auth.userId,
    });
  }
}

export async function verifyInstallationHealth(
  env: WorkerEnv,
  auth: AuthContext,
  installationId: string,
  input?: { targetUrl?: string | null },
  ipAddress?: string
): Promise<InstallationDetailResponse> {
  const existsRow = await env.DB.prepare(
    `SELECT id FROM application_installations WHERE id = ? AND organization_id = ?`
  )
    .bind(installationId, auth.organizationId)
    .first<{ id: string }>();
  if (!existsRow) {
    throw new InstallationServiceError('Guided installation session not found', 404, 'INSTALLATION_NOT_FOUND');
  }

  await withInstallationLock(env, auth.organizationId, installationId, async (lockId) => {
    const detailBefore = await getInstallationDetailInternal(env, auth.organizationId, installationId, {
      skipRuntimeSync: true,
    });
    const inst = detailBefore.installation;

    if (inst.lifecycleStatus === 'installed') {
      return detailBefore;
    }
    if (inst.lifecycleStatus === 'cancelled') {
      throw new InstallationServiceError('Cancelled installations cannot be verified.', 409, 'INSTALLATION_CANCELLED');
    }
    if (!inst.projectId) {
      throw new InstallationServiceError('No application project has been created yet.', 409, 'PROJECT_NOT_CREATED');
    }
    if (['draft', 'configuring', 'validation_pending', 'ready_for_review', 'awaiting_confirmation'].includes(inst.lifecycleStatus)) {
      throw new InstallationServiceError('Execute the installation deployment before running verification.', 409, 'NOT_DEPLOYED');
    }
    if (!inst.deploymentId || !detailBefore.liveDeployment) {
      throw new InstallationServiceError('No deployment record found for this installation.', 409, 'DEPLOYMENT_NOT_SUCCESS');
    }
    if (detailBefore.liveDeployment.status !== 'Success') {
      throw new InstallationServiceError(
        `Deployment status is "${detailBefore.liveDeployment.status}". Wait for deployment success before verifying.`,
        409,
        'DEPLOYMENT_NOT_SUCCESS'
      );
    }

    await runPostDeployVerificationStep(env, {
      auth,
      installationId,
      projectId: inst.projectId,
      resolvedUrl: inst.deploymentUrl || detailBefore.liveDeployment.workersDevUrl || null,
      skipHealthCheck: false,
      stepResults: { ...inst.stepResults },
      ipAddress,
      targetUrlOverride: input?.targetUrl ?? null,
      lockId,
    });
  });

  return getInstallationDetail(env, auth.organizationId, installationId, {
    canAutoVerify: canCallerAutoVerify(auth),
    actorUserId: auth.userId,
  });
}

async function getInstallationDetailInternal(
  env: WorkerEnv,
  organizationId: string,
  installationId: string,
  options?: { skipRuntimeSync?: boolean }
): Promise<InstallationDetailResponse> {
  if (!options?.skipRuntimeSync) {
    return getInstallationDetail(env, organizationId, installationId, { canAutoVerify: false });
  }
  const rawRow = await env.DB.prepare(
    `SELECT i.*, a.account_name AS cf_account_name, a.alias AS cf_account_alias
     FROM application_installations i
     LEFT JOIN cloudflare_accounts a ON a.id = i.cloudflare_account_id
     WHERE i.id = ? AND i.organization_id = ?`
  )
    .bind(installationId, organizationId)
    .first<Record<string, unknown>>();
  if (!rawRow) {
    throw new InstallationServiceError('Guided installation session not found', 404, 'INSTALLATION_NOT_FOUND');
  }
  const acctName = rawRow.cf_account_alias
    ? `${String(rawRow.cf_account_alias)} (${String(rawRow.cf_account_name)})`
    : rawRow.cf_account_name
      ? String(rawRow.cf_account_name)
      : null;
  const installation = mapInstallationRow(rawRow, acctName);
  const [eventsRes, depRow, healthRow] = await Promise.all([
    env.DB.prepare(
      `SELECT * FROM application_installation_events
       WHERE installation_id = ? AND organization_id = ?
       ORDER BY created_at ASC, rowid ASC`
    )
      .bind(installationId, organizationId)
      .all<Record<string, unknown>>(),
    installation.deploymentId
      ? env.DB.prepare(
          `SELECT id, status, workers_dev_url, error_message, completed_at
           FROM deployments WHERE id = ? AND organization_id = ?`
        )
          .bind(installation.deploymentId, organizationId)
          .first<{
            id: string;
            status: string;
            workers_dev_url: string | null;
            error_message: string | null;
            completed_at: string | null;
          }>()
      : Promise.resolve(null),
    installation.healthCheckId
      ? env.DB.prepare(
          `SELECT id, check_status, target_url, http_status, response_time_ms, error_message, checked_at
           FROM application_health_checks WHERE id = ? AND organization_id = ?`
        )
          .bind(installation.healthCheckId, organizationId)
          .first<{
            id: string;
            check_status: 'succeeded' | 'failed' | 'unavailable';
            target_url: string;
            http_status: number | null;
            response_time_ms: number | null;
            error_message: string | null;
            checked_at: string;
          }>()
      : Promise.resolve(null),
  ]);
  return {
    installation,
    events: eventsRes.results.map(mapEventRow),
    trustStatus: { installable: true, blockers: [], warnings: [] },
    liveDeployment: depRow
      ? {
          id: depRow.id,
          status: depRow.status,
          workersDevUrl: depRow.workers_dev_url,
          errorMessage: depRow.error_message,
          completedAt: depRow.completed_at,
        }
      : null,
    liveHealthCheck: healthRow
      ? {
          id: healthRow.id,
          checkStatus: healthRow.check_status,
          targetUrl: healthRow.target_url,
          httpStatus: healthRow.http_status,
          responseTimeMs: healthRow.response_time_ms,
          errorMessage: healthRow.error_message,
          checkedAt: healthRow.checked_at,
        }
      : null,
  };
}

export async function retryInstallation(
  env: WorkerEnv,
  auth: AuthContext,
  installationId: string,
  input?: { confirmationDigest?: string; idempotencyKey?: string },
  ipAddress?: string
): Promise<{ idempotentReplay: boolean; detail: InstallationDetailResponse }> {
  const autoVerify = canCallerAutoVerify(auth);

  if (input?.idempotencyKey) {
    const priorByKey = await env.DB.prepare(
      `SELECT id FROM application_installations WHERE organization_id = ? AND idempotency_key = ? LIMIT 1`
    )
      .bind(auth.organizationId, input.idempotencyKey)
      .first<{ id: string }>();
    if (priorByKey) {
      if (priorByKey.id !== installationId) {
        throw new InstallationServiceError(
          'Idempotency key has already been used by another installation.',
          409,
          'IDEMPOTENCY_KEY_CONFLICT'
        );
      }
      const detail = await getInstallationDetail(env, auth.organizationId, installationId, {
        canAutoVerify: autoVerify,
        actorUserId: auth.userId,
      });
      return { idempotentReplay: true, detail };
    }
  }

  const current = await getInstallationDetail(env, auth.organizationId, installationId, {
    canAutoVerify: autoVerify,
    actorUserId: auth.userId,
  });
  const inst = current.installation;

  if (inst.lifecycleStatus === 'cancelled') {
    throw new InstallationServiceError('Cancelled installations cannot be retried.', 409, 'INSTALLATION_CANCELLED');
  }
  if (inst.lifecycleStatus === 'installed') {
    return { idempotentReplay: true, detail: current };
  }
  if (
    current.liveDeployment &&
    ['Queued', 'Validating', 'Running', 'Retrying'].includes(current.liveDeployment.status)
  ) {
    throw new InstallationServiceError(
      `Deployment job is currently "${current.liveDeployment.status}". Wait for completion before retrying.`,
      409,
      'DEPLOYMENT_IN_PROGRESS'
    );
  }

  const preRetryStoredDigest = inst.confirmationDigest || inst.reviewSummary?.confirmationDigest || '';

  if (input?.confirmationDigest) {
    let matchesCurrent = input.confirmationDigest === preRetryStoredDigest;
    if (!matchesCurrent && inst.templateId && inst.templateVersionId) {
      const prePlans = await computeInstallationPlans(env, {
        organizationId: auth.organizationId,
        installationId,
        templateId: inst.templateId,
        versionId: inst.templateVersionId,
        projectMode: inst.projectMode,
        projectId: inst.projectId,
        cloudflareAccountId: inst.cloudflareAccountId,
        environmentName: inst.environmentName,
        appName: inst.appName,
        targetScriptName: inst.targetScriptName,
        config: inst.config,
      });
      matchesCurrent = input.confirmationDigest === prePlans.reviewSummary.confirmationDigest;
    }
    if (!matchesCurrent) {
      throw new InstallationServiceError(
        'Installation review digest is outdated because template, resource, or configuration state changed. Refresh the review summary and confirm again.',
        409,
        'CONFIRMATION_DIGEST_MISMATCH'
      );
    }
  }

  // Revalidate authorization, template provenance/checksum, and account status BEFORE modifying installation state
  if (!hasPermission(auth, 'projects.write') || !hasDelegatedAccessLevel(auth, ['infrastructure', 'deployments', 'admin'])) {
    throw new InstallationServiceError('Forbidden: missing projects.write permission', 403, 'FORBIDDEN');
  }
  if (!inst.templateId || !inst.templateVersionId) {
    throw new InstallationServiceError('Source template reference missing; cannot verify installation.', 409, 'TEMPLATE_MISSING');
  }
  const preRetryVerified = await verifyTemplateForInstallation(env, {
    organizationId: auth.organizationId,
    templateId: inst.templateId,
    versionId: inst.templateVersionId,
  });
  if (!preRetryVerified.installability.installable) {
    throw new InstallationServiceError(
      preRetryVerified.installability.blockers.join(' '),
      409,
      'TEMPLATE_TRUST_FAILED',
      { blockers: preRetryVerified.installability.blockers }
    );
  }
  if (preRetryVerified.version.checksumSha256 !== inst.templateChecksumSha256) {
    throw new InstallationServiceError(
      'Template version checksum changed since this installation session started. Restart installation to review the updated template.',
      409,
      'TEMPLATE_CHECKSUM_CHANGED'
    );
  }
  if (inst.cloudflareAccountId) {
    const retryAcct = await env.DB.prepare(
      `SELECT account_name, status FROM cloudflare_accounts WHERE id = ? AND organization_id = ?`
    )
      .bind(inst.cloudflareAccountId, auth.organizationId)
      .first<{ account_name: string; status: string }>();
    if (!retryAcct || retryAcct.status !== 'connected') {
      throw new InstallationServiceError(
        retryAcct
          ? `Selected Cloudflare account "${retryAcct.account_name}" is ${retryAcct.status}.`
          : 'Selected Cloudflare account was not found.',
        409,
        'ACCOUNT_NOT_CONNECTED'
      );
    }
  }

  // Ensure config has deployNow = true when retrying a partial installation unless secrets are still missing
  if (!inst.config.deployNow) {
    const missingRequired = inst.secretsStatus.some((s) => s.required && !s.provided);
    if (!missingRequired) {
      await updateInstallationConfig(
        env,
        auth,
        installationId,
        { deployNow: true, deferMissingSecrets: false, markAwaitingConfirmation: true },
        ipAddress
      );
    }
  }

  let digestForRetry = input?.confirmationDigest || '';
  let fallbackKey = 'retry-0';

  await withInstallationLock(env, auth.organizationId, installationId, async (lockId) => {
    const initialRow = await env.DB.prepare(
      `SELECT * FROM application_installations WHERE id = ? AND organization_id = ? AND active_operation_lock = ?`
    )
      .bind(installationId, auth.organizationId, lockId)
      .first<Record<string, unknown>>();
    if (!initialRow) {
      throw new InstallationServiceError('Guided installation session not found', 404, 'INSTALLATION_NOT_FOUND');
    }
    const rawRow = await reconcileAndRecoverLocked(env, auth.organizationId, initialRow, lockId, {
      actorUserId: auth.userId,
    });
    const refreshedInst = mapInstallationRow(rawRow);
    fallbackKey = sanitizeBatchIdempotencyKey(`retry-${refreshedInst.updatedAt}`);

    digestForRetry =
      input?.confirmationDigest ||
      refreshedInst.reviewSummary?.confirmationDigest ||
      refreshedInst.confirmationDigest ||
      '';

    if (refreshedInst.templateId && refreshedInst.templateVersionId) {
      const livePlans = await computeInstallationPlans(env, {
        organizationId: auth.organizationId,
        installationId,
        templateId: refreshedInst.templateId,
        versionId: refreshedInst.templateVersionId,
        projectMode: refreshedInst.projectMode,
        projectId: refreshedInst.projectId,
        cloudflareAccountId: refreshedInst.cloudflareAccountId,
        environmentName: refreshedInst.environmentName,
        appName: refreshedInst.appName,
        targetScriptName: refreshedInst.targetScriptName,
        config: refreshedInst.config,
      });
      // Refresh digest when no digest was supplied OR client echoed the pre-retry session digest
      // (which shifts legitimately when retry enables deployNow or reconciles newly created resources).
      if (
        !input?.confirmationDigest ||
        input.confirmationDigest === preRetryStoredDigest ||
        input.confirmationDigest === refreshedInst.confirmationDigest
      ) {
        digestForRetry = livePlans.reviewSummary.confirmationDigest;
      }
      const retryPlanUpd = await env.DB.prepare(
        `UPDATE application_installations
         SET resource_plan_json = ?, build_plan_json = ?, secret_names_status_json = ?,
             confirmation_digest = ?, updated_at = ?
         WHERE id = ? AND organization_id = ? AND active_operation_lock = ?`
      )
        .bind(
          JSON.stringify({ items: livePlans.resourcePlan, reviewSummary: livePlans.reviewSummary }),
          JSON.stringify(livePlans.buildPlan),
          JSON.stringify(livePlans.secretsStatus),
          livePlans.reviewSummary.confirmationDigest,
          new Date().toISOString(),
          installationId,
          auth.organizationId,
          lockId
        )
        .run();
      assertLockUpdateApplied(retryPlanUpd);
    }
  });

  if (!digestForRetry) {
    throw new InstallationServiceError('Review summary digest missing; open Review step first.', 409, 'CONFIRMATION_REQUIRED');
  }

  return executeInstallation(
    env,
    auth,
    installationId,
    {
      confirm: true,
      confirmationDigest: digestForRetry,
      idempotencyKey: input?.idempotencyKey || fallbackKey,
    },
    ipAddress
  );
}

export async function cancelInstallation(
  env: WorkerEnv,
  auth: AuthContext,
  installationId: string,
  input?: { reason?: string },
  ipAddress?: string
): Promise<InstallationDetailResponse> {
  const autoVerify = canCallerAutoVerify(auth);
  const existsRow = await env.DB.prepare(
    `SELECT id FROM application_installations WHERE id = ? AND organization_id = ?`
  )
    .bind(installationId, auth.organizationId)
    .first<{ id: string }>();

  if (!existsRow) {
    throw new InstallationServiceError('Guided installation session not found', 404, 'INSTALLATION_NOT_FOUND');
  }

  let earlyCancelledReturn: InstallationDetailResponse | null = null;
  await withInstallationLock(env, auth.organizationId, installationId, async (lockId) => {
    const existing = await env.DB.prepare(
      `SELECT * FROM application_installations WHERE id = ? AND organization_id = ? AND active_operation_lock = ?`
    )
      .bind(installationId, auth.organizationId, lockId)
      .first<Record<string, unknown>>();

    if (!existing) {
      throw new InstallationServiceError('Guided installation session not found', 404, 'INSTALLATION_NOT_FOUND');
    }

    const currentStatus = String(existing.lifecycle_status) as InstallationLifecycleStatus;
    if (currentStatus === 'installed') {
      throw new InstallationServiceError('Completed installations cannot be cancelled.', 409, 'ALREADY_INSTALLED');
    }
    if (currentStatus === 'cancelled') {
      earlyCancelledReturn = await getInstallationDetailInternal(env, auth.organizationId, installationId, {
        skipRuntimeSync: true,
      });
      return;
    }

    const cancelKnownSecrets = await loadInstallationKnownSecrets(
      env,
      auth.organizationId,
      installationId,
      existing.project_id ? String(existing.project_id) : null
    );
    try {
      let cancelledDeploymentId: string | null = null;
      if (existing.deployment_id) {
        const dep = await env.DB.prepare(
          `SELECT id, status FROM deployments WHERE id = ? AND organization_id = ?`
        )
          .bind(String(existing.deployment_id), auth.organizationId)
          .first<{ id: string; status: string }>();

        if (dep) {
          if (dep.status === 'Validating' || dep.status === 'Running') {
            throw new InstallationServiceError(
              `Deployment "${dep.id}" is actively "${dep.status}" against Cloudflare and cannot be cancelled mid-upload.`,
              409,
              'DEPLOYMENT_ACTIVE_IN_FLIGHT'
            );
          }
          if (['Draft', 'Queued', 'Retrying'].includes(dep.status)) {
            await assertInstallationLockHeld(env, auth.organizationId, installationId, lockId);
            try {
              await cancelDeploymentJob(env, auth.organizationId, dep.id);
              cancelledDeploymentId = dep.id;
            } catch (cancelErr) {
              throw new InstallationServiceError(
                redactKnownSecrets(
                  cancelErr instanceof Error ? cancelErr.message : 'Active deployment could not be cancelled.',
                  cancelKnownSecrets
                ),
                409,
                'DEPLOYMENT_ACTIVE_IN_FLIGHT'
              );
            }
          }
        }
      }

      const now = new Date().toISOString();
      const reason = redactKnownSecrets((input?.reason || 'Cancelled by operator').trim(), cancelKnownSecrets).slice(
        0,
        500
      );

      await assertInstallationLockHeld(env, auth.organizationId, installationId, lockId);

      // Scrub staged encrypted secrets strictly under the held operation lock while preserving created project/CF resources
      const batchRes = await env.DB.batch([
        env.DB.prepare(
          `DELETE FROM application_installation_secrets
           WHERE organization_id = ? AND installation_id = ?
             AND EXISTS (
               SELECT 1 FROM application_installations
               WHERE id = ? AND organization_id = ? AND active_operation_lock = ?
             )`
        ).bind(auth.organizationId, installationId, installationId, auth.organizationId, lockId),
        env.DB.prepare(
          `UPDATE application_installations
           SET lifecycle_status = 'cancelled', cancelled_at = ?, last_error_message = ?,
               updated_by = ?, updated_at = ?
           WHERE id = ? AND organization_id = ? AND active_operation_lock = ?`
        ).bind(now, reason, auth.userId, now, installationId, auth.organizationId, lockId),
      ]);
      assertLockUpdateApplied(batchRes[1] as { meta?: { changes?: number } } | undefined);

      await recordInstallationEvent(env, {
        organizationId: auth.organizationId,
        installationId,
        eventType: 'installation.cancelled',
        fromStatus: currentStatus,
        toStatus: 'cancelled',
        status: 'warning',
        summary: cancelledDeploymentId
          ? `Installation cancelled: ${reason}. Pending deployment ${cancelledDeploymentId} was cancelled; any already created Cloudflare resources were left untouched.`
          : `Installation cancelled: ${reason}. Already provisioned Cloudflare resources were left untouched.`,
        details: { reason, cancelledDeploymentId },
        actorUserId: auth.userId,
        knownSecrets: cancelKnownSecrets,
      });

      await recordAuditLog(env, {
        organizationId: auth.organizationId,
        actorUserId: auth.userId,
        action: 'installation.cancelled',
        resourceType: 'application_installation',
        resourceId: installationId,
        status: 'success',
        ipAddress,
        details: { previousStatus: currentStatus, reason, cancelledDeploymentId },
        knownSecrets: cancelKnownSecrets,
      });
    } finally {
      cancelKnownSecrets.length = 0;
    }
  });

  if (earlyCancelledReturn) {
    return earlyCancelledReturn;
  }

  return getInstallationDetail(env, auth.organizationId, installationId, {
    canAutoVerify: autoVerify,
    actorUserId: auth.userId,
  });
}

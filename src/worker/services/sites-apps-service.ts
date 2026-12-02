import { validateUpstreamUrl } from '../../proxy-worker/proxy-config';
import type { InstallationLifecycleStatus, InstallationProvenanceSnapshot } from '../../types/api';
import { generateUuid, redactSecrets } from '../crypto';
import { recordAuditLog } from '../security';
import { getSourceBucket } from '../source-bucket';
import { hasPermission, type AuthContext, type WorkerEnv } from '../types';
import {
  getBuildRunnerConfig,
  inspectProjectBuildManifest,
  listBuildRuns,
  type BuildManifestInspection,
  type BuildRunRecord,
  type BuildRunnerPublicConfig,
} from './build-execution';
import {
  executeWebsiteHealthProbe,
  getApplicationMonitoringConfig,
  getIncidentById,
  getMonitoringSummariesByProject,
  recordProbeOutcomeIntoMonitorAndIncidents,
  type ApplicationMonitoringConfigRecord,
  type MonitoringIncidentRecord,
  type MonitoringState,
} from './monitoring-incidents-service';
import {
  assembleNormalizedWranglerState,
  detectProjectDependencies,
  diagnoseProjectBindings,
  loadProjectFilesForAnalysis,
  type WranglerBindingRow,
} from './wrangler-config';

export type ReadinessStatus =
  | 'ready'
  | 'needs_attention'
  | 'blocked'
  | 'not_configured'
  | 'verification_unavailable';

export type WebsiteHealthStatus = 'succeeded' | 'failed' | 'unavailable' | 'not_run';

export type OnboardingWorkflowStatus = 'in_progress' | 'completed' | 'paused';

export type OnboardingStepKey =
  | 'create_connect_app'
  | 'git_repository'
  | 'cloudflare_account'
  | 'inspect_config'
  | 'resources_bindings'
  | 'domain_routing'
  | 'validate_readiness'
  | 'review_plan'
  | 'confirm_deployment'
  | 'verify_deployment';

export type OnboardingStepState =
  | 'completed'
  | 'in_progress'
  | 'required'
  | 'optional'
  | 'blocked'
  | 'unverified'
  | 'skipped';

export interface PlainLanguageTranslation {
  message: string;
  recoverySteps: string[];
}

export interface SiteAppReadinessItem {
  pillar:
    | 'configuration'
    | 'bindings'
    | 'account_access'
    | 'build'
    | 'deployment'
    | 'domain_routing'
    | 'security'
    | 'monitoring_health';
  label: string;
  status: ReadinessStatus;
  summary: string;
  detail: string;
  recoveryGuidance: string | null;
  actionLabel?: string;
  actionTarget?: string;
}

export interface SiteAppReadinessReport {
  projectId: string;
  projectName: string;
  environmentName: string;
  overallStatus: ReadinessStatus;
  checkedAt: string;
  counts: {
    ready: number;
    needsAttention: number;
    blocked: number;
    notConfigured: number;
    verificationUnavailable: number;
    total: number;
  };
  items: SiteAppReadinessItem[];
}

export interface SiteAppCandidateUrl {
  url: string;
  sourceType: 'custom_domain' | 'workers_dev' | 'proxy' | 'route' | 'manual';
  label: string;
  accountId?: string | null;
  zoneId?: string | null;
  mappingId?: string | null;
}

export interface SiteAppHealthCheckRecord {
  id: string;
  projectId: string;
  targetUrl: string;
  sourceType: 'custom_domain' | 'workers_dev' | 'proxy' | 'route' | 'manual';
  checkStatus: 'succeeded' | 'failed' | 'unavailable';
  httpStatus: number | null;
  responseTimeMs: number | null;
  sslStatus: string | null;
  dnsStatus: string | null;
  routeStatus: string | null;
  errorMessage: string | null;
  diagnostics: Record<string, unknown>;
  isScheduled: boolean;
  degradedReason: string | null;
  tlsExpiresAt: string | null;
  tlsIssuer: string | null;
  responseBytesRead: number | null;
  checkedBy: string | null;
  checkedAt: string;
}

export interface SiteAppHealthSummary {
  projectId: string;
  status: WebsiteHealthStatus;
  monitoringState: MonitoringState;
  statusLabel: string;
  statusExplanation: string;
  latestCheck: SiteAppHealthCheckRecord | null;
  lastSuccessfulCheck: SiteAppHealthCheckRecord | null;
  recentFailures: SiteAppHealthCheckRecord[];
  history: SiteAppHealthCheckRecord[];
  candidateUrls: SiteAppCandidateUrl[];
  monitoringConfig: ApplicationMonitoringConfigRecord | null;
  activeIncident: MonitoringIncidentRecord | null;
}

export interface SiteAppOnboardingStep {
  stepNumber: number;
  key: OnboardingStepKey;
  title: string;
  description: string;
  required: boolean;
  status: OnboardingStepState;
  detail: string;
  plainLanguageError: string | null;
  recoveryGuidance: string[];
}

export interface SiteAppOnboardingRecord {
  id: string;
  organizationId: string;
  projectId: string | null;
  appName: string | null;
  status: OnboardingWorkflowStatus;
  currentStep: number;
  skippedSteps: OnboardingStepKey[];
  stepData: Record<string, unknown>;
  lastError: string | null;
  lastErrorTranslated: PlainLanguageTranslation | null;
  createdBy: string | null;
  updatedBy: string | null;
  createdAt: string;
  updatedAt: string;
  completedAt: string | null;
}

export interface SiteAppOnboardingSnapshot {
  record: SiteAppOnboardingRecord | null;
  effectiveStatus: OnboardingWorkflowStatus;
  suggestedNextStep: number;
  completedCount: number;
  totalSteps: number;
  steps: SiteAppOnboardingStep[];
}

export interface SiteAppActivityEvent {
  id: string;
  timestamp: string;
  category: 'application' | 'git' | 'configuration' | 'resources' | 'build' | 'deployment' | 'domain' | 'health' | 'audit';
  action: string;
  title: string;
  summary: string;
  status: 'success' | 'warning' | 'error' | 'info';
  actorName: string | null;
  actorEmail: string | null;
  sourceType: string;
  metadata: Record<string, unknown>;
}

export interface SiteAppSummary {
  id: string;
  name: string;
  slug: string;
  description: string;
  mainModule: string;
  compatibilityDate: string;
  observabilityEnabled: boolean;
  createdAt: string;
  updatedAt: string;
  git: {
    connected: boolean;
    repoFullName: string | null;
    branchPattern: string | null;
    environmentName: string | null;
    enabled: boolean;
    lastTriggeredAt: string | null;
    lastSyncStatus: string | null;
    lastSyncError: string | null;
  };
  cloudflare: {
    accounts: Array<{
      accountId: string;
      accountName: string;
      alias: string | null;
      cfAccountId: string;
      accountStatus: string;
      scriptName: string;
      workersDevUrl: string | null;
      workersDevEnabled: boolean;
      activeVersionId: string | null;
      deployedAt: string | null;
      externalChangeDetected: boolean;
    }>;
    primaryAccountId: string | null;
    primaryAccountName: string | null;
    primaryScriptName: string;
  };
  deployment: {
    status: string;
    environmentName: string | null;
    cfVersionId: string | null;
    cfDeploymentId: string | null;
    revisionNumber: number | null;
    commitMessage: string | null;
    lastDeployedAt: string | null;
    durationMs: number | null;
    errorMessage: string | null;
    errorGuidance: PlainLanguageTranslation | null;
    workersDevUrl: string | null;
  };
  routing: {
    status: 'active_custom_domain' | 'workers_dev_only' | 'pending_dns' | 'error' | 'not_configured';
    primaryUrl: string | null;
    candidateUrls: SiteAppCandidateUrl[];
    domainMappingsCount: number;
    proxyMappingsCount: number;
    customDomains: Array<{
      id: string;
      hostname: string;
      routePattern: string;
      status: string;
      zoneId: string;
      accountId: string;
      lastVerifiedAt: string | null;
    }>;
  };
  bindings: {
    totalCount: number;
    unlinkedCount: number;
    unapprovedCount: number;
    missingDeclaredCount: number;
    readinessStatus: ReadinessStatus;
    summary: string;
    latestProvisioningStatus: string | null;
    latestProvisioningAt: string | null;
  };
  build: {
    readiness: BuildManifestInspection['readiness'];
    hasPackageJson: boolean;
    requiresExternalBuild: boolean;
    configuredBuildCommand: string | null;
    runnerConfigured: boolean;
    latestBuildStatus: string | null;
    latestBuildAt: string | null;
    summary: string;
  };
  health: {
    status: WebsiteHealthStatus;
    monitoringState: MonitoringState;
    statusLabel: string;
    targetUrl: string | null;
    httpStatus: number | null;
    responseTimeMs: number | null;
    sslStatus: string | null;
    tlsExpiresAt: string | null;
    degradedReason: string | null;
    dnsStatus: string | null;
    routeStatus: string | null;
    lastCheckedAt: string | null;
    lastSuccessfulAt: string | null;
    recentFailureCount: number;
    errorMessage: string | null;
    monitoringEnabled: boolean;
    monitoringIntervalSeconds: number | null;
    consecutiveFailures: number;
  };
  activeIncident: {
    id: string;
    title: string;
    severity: 'critical' | 'warning' | 'info';
    status: 'open' | 'acknowledged' | 'investigating' | 'resolved';
    failureCount: number;
    lastSeenAt: string;
  } | null;
  readinessSummary: {
    overallStatus: ReadinessStatus;
    readyCount: number;
    attentionCount: number;
    blockedCount: number;
    notConfiguredCount: number;
    unavailableCount: number;
    totalPillars: number;
  };
  onboarding: {
    hasRecord: boolean;
    status: OnboardingWorkflowStatus;
    currentStep: number;
    completedCount: number;
    totalSteps: number;
  };
  template?: {
    templateId: string;
    templateName: string | null;
    templateVersionId: string | null;
    templateVersionNumber: number | null;
    latestVersionNumber: number | null;
    templateAppliedAt: string | null;
    updateAvailable: boolean;
  } | null;
  installation?: {
    installationId: string;
    lifecycleStatus: InstallationLifecycleStatus;
    currentStep: number;
    deploymentUrl: string | null;
    updatedAt: string;
    completedAt: string | null;
    lastErrorMessage: string | null;
  } | null;
  provenance?: InstallationProvenanceSnapshot | null;
}

export interface UnlinkedWorkerSummary {
  inventoryId: string;
  accountId: string;
  accountName: string;
  accountStatus: string;
  scriptName: string;
  workersDevUrl: string | null;
  workersDevEnabled: boolean;
  compatibilityDate: string | null;
  lastSyncedAt: string;
}

const ONBOARDING_STEP_DEFINITIONS: Array<{
  stepNumber: number;
  key: OnboardingStepKey;
  title: string;
  description: string;
  required: boolean;
}> = [
  {
    stepNumber: 1,
    key: 'create_connect_app',
    title: 'Create or connect application',
    description: 'Create a new Worker application or connect an existing ClareOS project / Cloudflare Worker.',
    required: true,
  },
  {
    stepNumber: 2,
    key: 'git_repository',
    title: 'Select or connect Git repository',
    description: 'Optionally import source code from GitHub and enable automatic webhook deployments.',
    required: false,
  },
  {
    stepNumber: 3,
    key: 'cloudflare_account',
    title: 'Select Cloudflare account',
    description: 'Choose which connected Cloudflare account will host this Worker and its resources.',
    required: true,
  },
  {
    stepNumber: 4,
    key: 'inspect_config',
    title: 'Inspect application configuration',
    description: 'Review your entry module, compatibility date, observability, and Wrangler configuration.',
    required: true,
  },
  {
    stepNumber: 5,
    key: 'resources_bindings',
    title: 'Configure resources & bindings',
    description: 'Link or provision any D1 databases, KV namespaces, R2 buckets, queues, or secrets needed.',
    required: false,
  },
  {
    stepNumber: 6,
    key: 'domain_routing',
    title: 'Connect domain or Worker URL',
    description: 'Serve traffic on your account workers.dev URL or attach a Cloudflare custom domain.',
    required: false,
  },
  {
    stepNumber: 7,
    key: 'validate_readiness',
    title: 'Validate configuration & readiness',
    description: 'Run deployment preflight and readiness checks to catch missing bindings or account issues.',
    required: true,
  },
  {
    stepNumber: 8,
    key: 'review_plan',
    title: 'Review build & deployment plan',
    description: 'Confirm build requirements, target environment, script name, and deployment targets.',
    required: true,
  },
  {
    stepNumber: 9,
    key: 'confirm_deployment',
    title: 'Confirm deployment',
    description: 'Launch or verify the deployment to Cloudflare Workers.',
    required: true,
  },
  {
    stepNumber: 10,
    key: 'verify_deployment',
    title: 'Verify deployed application',
    description: 'Run a live website health check to confirm HTTPS availability, DNS, and routing.',
    required: false,
  },
];

export const ALL_ONBOARDING_STEPS = ONBOARDING_STEP_DEFINITIONS;

function safeJsonParse<T>(raw: string | null | undefined, fallback: T): T {
  if (!raw) return fallback;
  try {
    return JSON.parse(raw) as T;
  } catch {
    return fallback;
  }
}

export function translateTechnicalError(rawError: string | null | undefined): PlainLanguageTranslation | null {
  if (!rawError || !rawError.trim()) return null;
  const safe = redactSecrets(rawError.trim());
  const lower = safe.toLowerCase();

  if (lower.includes('401') || lower.includes('403') || lower.includes('authentication') || lower.includes('token') && lower.includes('invalid')) {
    return {
      message: 'Cloudflare rejected the account credentials or permissions for this action.',
      recoverySteps: [
        'Open Workspace > Cloudflare Accounts and verify your API token or OAuth connection.',
        'Ensure the token includes Workers Scripts Edit, Account Settings Read, and any resource permissions needed.',
      ],
    };
  }
  if (lower.includes('email') && lower.includes('verif')) {
    return {
      message: 'Your account email address must be verified before performing sensitive deployments or checks.',
      recoverySteps: ['Verify your email from Workspace > Security & Identity, then retry this step.'],
    };
  }
  if (lower.includes('deploy_queue') || lower.includes('allow_non_durable_queue')) {
    return {
      message: 'Deployment dispatch queue is not configured for production mode.',
      recoverySteps: [
        'Bind DEPLOY_QUEUE in wrangler.toml or enable ALLOW_NON_DURABLE_QUEUE=true in environment settings.',
      ],
    };
  }
  if (lower.includes('enotfound') || lower.includes('dns') || lower.includes('name not resolved') || lower.includes('getaddrinfo')) {
    return {
      message: 'The application hostname does not resolve in DNS yet.',
      recoverySteps: [
        'If you recently connected a custom domain, wait for DNS propagation or check nameservers in Domains & Routing.',
        'Verify your workers.dev subdomain is enabled if testing a *.workers.dev URL.',
      ],
    };
  }
  if (lower.includes('timeout') || lower.includes('timed out') || lower.includes('aborted')) {
    return {
      message: 'The live check timed out before receiving a response from the application.',
      recoverySteps: [
        'Check whether the Worker script is throwing an unhandled exception or waiting on an unreachable upstream.',
        'Inspect logs in Monitoring & Logs and retry the health check.',
      ],
    };
  }
  if (lower.includes('binding') || lower.includes('resource_id') || lower.includes('unlinked')) {
    return {
      message: 'One or more Worker bindings are missing a linked Cloudflare resource ID.',
      recoverySteps: [
        'Open Project Bindings or the Guided Resources step to select existing resources or run Provision Missing Resources.',
      ],
    };
  }
  if (lower.includes('compatibility_date') || lower.includes('main module') || lower.includes('entry')) {
    return {
      message: 'Application entry module or Wrangler runtime configuration needs attention.',
      recoverySteps: [
        'Verify the main module file exists in the project and compatibility_date uses YYYY-MM-DD format.',
      ],
    };
  }

  return {
    message: safe,
    recoverySteps: ['Review the details above and inspect configuration or account status before retrying.'],
  };
}

function mapHealthCheckRow(row: Record<string, unknown>): SiteAppHealthCheckRecord {
  const diagnostics = safeJsonParse<Record<string, unknown>>(row.diagnostics_json as string | null, {});
  return {
    id: String(row.id),
    projectId: String(row.project_id),
    targetUrl: String(row.target_url),
    sourceType: String(row.source_type || 'manual') as SiteAppHealthCheckRecord['sourceType'],
    checkStatus: String(row.check_status || 'unavailable') as SiteAppHealthCheckRecord['checkStatus'],
    httpStatus: typeof row.http_status === 'number' ? row.http_status : row.http_status != null ? Number(row.http_status) : null,
    responseTimeMs:
      typeof row.response_time_ms === 'number'
        ? row.response_time_ms
        : row.response_time_ms != null
          ? Number(row.response_time_ms)
          : null,
    sslStatus: row.ssl_status ? String(row.ssl_status) : null,
    dnsStatus: row.dns_status ? String(row.dns_status) : null,
    routeStatus: row.route_status ? String(row.route_status) : null,
    errorMessage: row.error_message ? String(row.error_message) : null,
    diagnostics,
    isScheduled: Number(row.is_scheduled ?? 0) === 1,
    degradedReason: row.degraded_reason
      ? String(row.degraded_reason)
      : typeof diagnostics.degradedReason === 'string'
        ? diagnostics.degradedReason
        : null,
    tlsExpiresAt: row.tls_expires_at ? String(row.tls_expires_at) : null,
    tlsIssuer: row.tls_issuer ? String(row.tls_issuer) : null,
    responseBytesRead: row.response_bytes_read != null ? Number(row.response_bytes_read) : null,
    checkedBy: row.checked_by ? String(row.checked_by) : null,
    checkedAt: String(row.checked_at),
  };
}

function mapOnboardingRow(row: Record<string, unknown>): SiteAppOnboardingRecord {
  const rawLastErr = row.last_error ? String(row.last_error) : null;
  return {
    id: String(row.id),
    organizationId: String(row.organization_id),
    projectId: row.project_id ? String(row.project_id) : null,
    appName: row.app_name ? String(row.app_name) : null,
    status: String(row.status || 'in_progress') as OnboardingWorkflowStatus,
    currentStep: Math.max(1, Math.min(10, Number(row.current_step || 1))),
    skippedSteps: safeJsonParse<OnboardingStepKey[]>(row.skipped_steps_json as string | null, []),
    stepData: safeJsonParse<Record<string, unknown>>(row.step_data_json as string | null, {}),
    lastError: rawLastErr,
    lastErrorTranslated: translateTechnicalError(rawLastErr),
    createdBy: row.created_by ? String(row.created_by) : null,
    updatedBy: row.updated_by ? String(row.updated_by) : null,
    createdAt: String(row.created_at),
    updatedAt: String(row.updated_at),
    completedAt: row.completed_at ? String(row.completed_at) : null,
  };
}

function deriveCandidateUrls(params: {
  domainMappings: Array<{
    id: string;
    hostname: string;
    route_pattern: string;
    cf_zone_id: string;
    cloudflare_account_id: string;
    status: string;
  }>;
  proxyMappings: Array<{
    id: string;
    public_hostname: string;
    status: string;
  }>;
  cfAccounts: Array<{
    accountId: string;
    workersDevUrl: string | null;
    workersDevEnabled: boolean;
  }>;
  configRoutes: Array<{ pattern: string; custom_domain?: boolean }>;
  configCustomDomains: string[];
}): SiteAppCandidateUrl[] {
  const seen = new Set<string>();
  const out: SiteAppCandidateUrl[] = [];

  const pushUnique = (entry: SiteAppCandidateUrl) => {
    const key = entry.url.toLowerCase();
    if (seen.has(key)) return;
    seen.add(key);
    out.push(entry);
  };

  for (const dm of params.domainMappings) {
    const cleanHost = dm.hostname.trim().toLowerCase();
    if (!cleanHost) continue;
    pushUnique({
      url: `https://${cleanHost}/`,
      sourceType: dm.route_pattern ? 'route' : 'custom_domain',
      label: dm.route_pattern ? `${dm.route_pattern} (${dm.status})` : `${cleanHost} (Custom Domain · ${dm.status})`,
      accountId: dm.cloudflare_account_id,
      zoneId: dm.cf_zone_id,
      mappingId: dm.id,
    });
  }

  for (const pm of params.proxyMappings) {
    const cleanHost = pm.public_hostname.trim().toLowerCase();
    if (!cleanHost) continue;
    pushUnique({
      url: `https://${cleanHost}/`,
      sourceType: 'proxy',
      label: `${cleanHost} (Worker Proxy · ${pm.status})`,
    });
  }

  for (const cd of params.configCustomDomains) {
    const cleanHost = cd.trim().toLowerCase();
    if (!cleanHost) continue;
    pushUnique({
      url: `https://${cleanHost}/`,
      sourceType: 'custom_domain',
      label: `${cleanHost} (Wrangler Custom Domain)`,
    });
  }

  for (const r of params.configRoutes) {
    if (!r.pattern) continue;
    const host = r.pattern.replace(/^https?:\/\//i, '').split('/')[0]?.replace(/\*$/, '');
    if (host && host.includes('.') && !host.includes('*')) {
      pushUnique({
        url: `https://${host}/`,
        sourceType: r.custom_domain ? 'custom_domain' : 'route',
        label: `${r.pattern} (Wrangler Route)`,
      });
    }
  }

  for (const acct of params.cfAccounts) {
    if (acct.workersDevUrl) {
      const normalized = acct.workersDevUrl.endsWith('/') ? acct.workersDevUrl : `${acct.workersDevUrl}/`;
      pushUnique({
        url: normalized,
        sourceType: 'workers_dev',
        label: `${normalized.replace(/^https?:\/\//, '').replace(/\/$/, '')} (workers.dev)`,
        accountId: acct.accountId,
      });
    }
  }

  return out;
}

function summarizeHealthStatus(
  history: SiteAppHealthCheckRecord[],
  hasCandidateUrl = false,
  monitoringConfig?: ApplicationMonitoringConfigRecord | null
): {
  status: WebsiteHealthStatus;
  monitoringState: MonitoringState;
  statusLabel: string;
  statusExplanation: string;
} {
  if (history.length === 0) {
    const monitoringState: MonitoringState = monitoringConfig
      ? monitoringConfig.currentState
      : hasCandidateUrl
        ? 'not_yet_checked'
        : 'not_configured';
    return {
      status: 'not_run',
      monitoringState,
      statusLabel: monitoringState === 'not_configured' ? 'Not configured' : 'Not checked yet',
      statusExplanation:
        monitoringState === 'not_configured'
          ? 'No deployed Worker URL or domain target is configured for health checks yet.'
          : 'No website health check has been run yet for this application.',
    };
  }
  const latest = history[0];
  if (latest.checkStatus === 'succeeded') {
    if (latest.degradedReason) {
      return {
        status: 'succeeded',
        monitoringState: 'degraded',
        statusLabel: `Degraded${latest.httpStatus ? ` (HTTP ${latest.httpStatus})` : ''}`,
        statusExplanation: latest.degradedReason,
      };
    }
    return {
      status: 'succeeded',
      monitoringState: 'healthy',
      statusLabel: `Healthy${latest.httpStatus ? ` (HTTP ${latest.httpStatus})` : ''}`,
      statusExplanation: `Last check succeeded at ${latest.checkedAt}${latest.responseTimeMs != null ? ` in ${latest.responseTimeMs}ms` : ''}.`,
    };
  }
  if (latest.checkStatus === 'failed') {
    return {
      status: 'failed',
      monitoringState: 'failed',
      statusLabel: `Failed${latest.httpStatus ? ` (HTTP ${latest.httpStatus})` : ''}`,
      statusExplanation: latest.errorMessage || `Last health check failed at ${latest.checkedAt}.`,
    };
  }
  return {
    status: 'unavailable',
    monitoringState: 'unavailable',
    statusLabel: 'Verification unavailable',
    statusExplanation:
      latest.errorMessage || 'Live health verification could not reach the target endpoint from the current runtime.',
  };
}

export async function listSitesAndApps(
  env: WorkerEnv,
  organizationId: string
): Promise<{
  apps: SiteAppSummary[];
  onboardingDrafts: SiteAppOnboardingRecord[];
  unlinkedWorkers: UnlinkedWorkerSummary[];
  summary: {
    totalApps: number;
    deployedApps: number;
    attentionApps: number;
    notCheckedApps: number;
    healthyApps: number;
    pausedOnboardingCount: number;
  };
}> {
  const [
    projectsRes,
    gitRes,
    versionsRes,
    inventoryRes,
    accountsRes,
    deploymentsRes,
    domainMappingsRes,
    proxyMappingsRes,
    bindingsRes,
    configsRes,
    runnersRes,
    buildRunsRes,
    provRunsRes,
    healthChecksRes,
    onboardingRes,
    revisionsRes,
    filesRes,
    accessCfgRow,
    turnstileCfgRow,
    domainProfilesRes,
    monitoringSummaries,
    previewScriptsRes,
    templatesRes,
    installationsRes,
  ] = await Promise.all([
    env.DB.prepare(
      `SELECT * FROM worker_projects WHERE organization_id = ? ORDER BY updated_at DESC`
    )
      .bind(organizationId)
      .all<Record<string, unknown>>(),
    env.DB.prepare(
      `SELECT * FROM project_git_triggers WHERE organization_id = ? ORDER BY updated_at DESC`
    )
      .bind(organizationId)
      .all<Record<string, unknown>>(),
    env.DB.prepare(
      `SELECT dv.*, a.account_name, a.alias, a.cf_account_id, a.status AS account_status, a.workers_dev_subdomain
       FROM deployment_versions dv
       JOIN cloudflare_accounts a ON a.id = dv.cloudflare_account_id
       WHERE dv.organization_id = ? AND dv.is_active = 1
       ORDER BY dv.created_at DESC`
    )
      .bind(organizationId)
      .all<Record<string, unknown>>(),
    env.DB.prepare(
      `SELECT i.*, a.account_name, a.alias, a.cf_account_id, a.status AS account_status, a.workers_dev_subdomain
       FROM account_worker_inventory i
       JOIN cloudflare_accounts a ON a.id = i.cloudflare_account_id
       WHERE i.organization_id = ? AND i.is_deleted_remote = 0
       ORDER BY i.last_synced_at DESC`
    )
      .bind(organizationId)
      .all<Record<string, unknown>>(),
    env.DB.prepare(
      `SELECT id, account_name, alias, cf_account_id, status, workers_dev_subdomain, permission_probe_json
       FROM cloudflare_accounts WHERE organization_id = ? ORDER BY is_default DESC, created_at ASC`
    )
      .bind(organizationId)
      .all<Record<string, unknown>>(),
    env.DB.prepare(
      `SELECT d.*, b.revision_id AS batch_revision_id
       FROM deployments d
       LEFT JOIN deployment_batches b ON b.id = d.batch_id
       WHERE d.organization_id = ? AND LOWER(d.environment_name) NOT LIKE 'preview-%'
       ORDER BY d.created_at DESC LIMIT 300`
    )
      .bind(organizationId)
      .all<Record<string, unknown>>(),
    env.DB.prepare(
      `SELECT * FROM domain_mappings WHERE organization_id = ? ORDER BY updated_at DESC`
    )
      .bind(organizationId)
      .all<Record<string, unknown>>(),
    env.DB.prepare(
      `SELECT id, public_hostname, secondary_worker_script_name, secondary_cloudflare_account_id, status, health_status
       FROM worker_proxy_mappings WHERE organization_id = ? ORDER BY updated_at DESC`
    )
      .bind(organizationId)
      .all<Record<string, unknown>>(),
    env.DB.prepare(
      `SELECT id, project_id, environment_name, cloudflare_account_id, binding_type, binding_name,
              CASE WHEN binding_type = 'secret_text' THEN NULL ELSE plain_value END AS plain_value,
              encrypted_value, value_iv, resource_id, metadata_json, requires_remote_approval, approved_at
       FROM worker_bindings WHERE organization_id = ? AND LOWER(environment_name) NOT LIKE 'preview-%'`
    )
      .bind(organizationId)
      .all<Record<string, unknown>>(),
    env.DB.prepare(
      `SELECT * FROM worker_configurations WHERE organization_id = ? AND LOWER(environment_name) NOT LIKE 'preview-%' ORDER BY updated_at DESC`
    )
      .bind(organizationId)
      .all<Record<string, unknown>>(),
    env.DB.prepare(
      `SELECT project_id, runner_type, updated_at FROM project_build_runners WHERE organization_id = ?`
    )
      .bind(organizationId)
      .all<Record<string, unknown>>(),
    env.DB.prepare(
      `SELECT project_id, status, created_at FROM project_build_runs WHERE organization_id = ? AND LOWER(environment_name) NOT LIKE 'preview-%' ORDER BY created_at DESC LIMIT 200`
    )
      .bind(organizationId)
      .all<Record<string, unknown>>(),
    env.DB.prepare(
      `SELECT project_id, status, created_at, completed_at FROM deployment_provisioning_runs
       WHERE organization_id = ? AND LOWER(environment_name) NOT LIKE 'preview-%' ORDER BY created_at DESC LIMIT 200`
    )
      .bind(organizationId)
      .all<Record<string, unknown>>(),
    env.DB.prepare(
      `SELECT * FROM application_health_checks WHERE organization_id = ? AND preview_environment_id IS NULL ORDER BY checked_at DESC, rowid DESC LIMIT 400`
    )
      .bind(organizationId)
      .all<Record<string, unknown>>(),
    env.DB.prepare(
      `SELECT * FROM application_onboarding_states WHERE organization_id = ? ORDER BY updated_at DESC`
    )
      .bind(organizationId)
      .all<Record<string, unknown>>(),
    env.DB.prepare(
      `SELECT id, project_id, revision_number, message FROM project_revisions WHERE organization_id = ?`
    )
      .bind(organizationId)
      .all<Record<string, unknown>>(),
    env.DB.prepare(
      `SELECT project_id, file_path, content_text FROM project_files WHERE organization_id = ?`
    )
      .bind(organizationId)
      .all<{ project_id: string; file_path: string; content_text: string | null }>(),
    env.DB.prepare(
      `SELECT enabled, team_domain, audience_tag FROM cloudflare_access_configs WHERE organization_id = ? LIMIT 1`
    )
      .bind(organizationId)
      .first<{ enabled: number; team_domain: string | null; audience_tag: string | null }>()
      .catch(() => null),
    env.DB.prepare(
      `SELECT enabled, site_key, encrypted_secret FROM cloudflare_turnstile_configs WHERE organization_id = ? LIMIT 1`
    )
      .bind(organizationId)
      .first<{ enabled: number; site_key: string | null; encrypted_secret: string | null }>()
      .catch(() => null),
    env.DB.prepare(
      `SELECT cf_zone_id, ssl_available, ssl_status FROM domain_profiles WHERE organization_id = ?`
    )
      .bind(organizationId)
      .all<{ cf_zone_id: string; ssl_available: number; ssl_status: string | null }>()
      .catch(() => ({ results: [] as Array<{ cf_zone_id: string; ssl_available: number; ssl_status: string | null }> })),
    getMonitoringSummariesByProject(env, organizationId),
    env.DB.prepare(
      `SELECT target_script_name, preview_hostname FROM preview_environments WHERE organization_id = ?`
    )
      .bind(organizationId)
      .all<{ target_script_name: string; preview_hostname: string | null }>()
      .catch(() => ({ results: [] as Array<{ target_script_name: string; preview_hostname: string | null }> })),
    env.DB.prepare(
      `SELECT id, name, latest_version_number FROM application_templates WHERE organization_id = ? OR organization_id IS NULL`
    )
      .bind(organizationId)
      .all<{ id: string; name: string; latest_version_number: number }>()
      .catch(() => ({ results: [] as Array<{ id: string; name: string; latest_version_number: number }> })),
    env.DB.prepare(
      `SELECT id, project_id, lifecycle_status, current_step, deployment_url, updated_at, completed_at, last_error_message, provenance_snapshot_json
       FROM application_installations
       WHERE organization_id = ? AND project_id IS NOT NULL
       ORDER BY updated_at DESC`
    )
      .bind(organizationId)
      .all<{
        id: string;
        project_id: string;
        lifecycle_status: InstallationLifecycleStatus;
        current_step: number;
        deployment_url: string | null;
        updated_at: string;
        completed_at: string | null;
        last_error_message: string | null;
        provenance_snapshot_json: string;
      }>()
      .catch(() => ({
        results: [] as Array<{
          id: string;
          project_id: string;
          lifecycle_status: InstallationLifecycleStatus;
          current_step: number;
          deployment_url: string | null;
          updated_at: string;
          completed_at: string | null;
          last_error_message: string | null;
          provenance_snapshot_json: string;
        }>,
      })),
  ]);

  const previewScriptSet = new Set(previewScriptsRes.results.map((p) => p.target_script_name.toLowerCase()));
  const filteredVersions = versionsRes.results.filter(
    (v) => !previewScriptSet.has(String(v.script_name || '').toLowerCase())
  );
  const filteredInventory = inventoryRes.results.filter(
    (i) => !previewScriptSet.has(String(i.script_name || '').toLowerCase())
  );

  const accounts = accountsRes.results;
  const revisionById = new Map<string, { revisionNumber: number; message: string | null }>();
  for (const r of revisionsRes.results) {
    revisionById.set(String(r.id), {
      revisionNumber: Number(r.revision_number || 0),
      message: r.message ? String(r.message) : null,
    });
  }

  const onboardingByProjectId = new Map<string, SiteAppOnboardingRecord>();
  const onboardingDrafts: SiteAppOnboardingRecord[] = [];
  for (const row of onboardingRes.results) {
    const mapped = mapOnboardingRow(row);
    if (mapped.projectId) {
      onboardingByProjectId.set(mapped.projectId, mapped);
    } else {
      onboardingDrafts.push(mapped);
    }
  }

  const profileByZoneId = new Map<string, { sslAvailable: boolean; sslStatus: string | null }>();
  for (const dp of domainProfilesRes.results) {
    profileByZoneId.set(dp.cf_zone_id, {
      sslAvailable: dp.ssl_available === 1,
      sslStatus: dp.ssl_status,
    });
  }

  const templateMetaById = new Map<string, { name: string; latestVersionNumber: number }>();
  for (const tm of templatesRes.results) {
    templateMetaById.set(String(tm.id), {
      name: String(tm.name),
      latestVersionNumber: Number(tm.latest_version_number || 1),
    });
  }

  const latestInstallationByProjectId = new Map<
    string,
    {
      installation: NonNullable<SiteAppSummary['installation']>;
      provenance: InstallationProvenanceSnapshot | null;
    }
  >();
  for (const row of installationsRes.results) {
    if (!row.project_id || latestInstallationByProjectId.has(row.project_id)) continue;
    const prov = safeJsonParse<InstallationProvenanceSnapshot | null>(row.provenance_snapshot_json, null);
    latestInstallationByProjectId.set(row.project_id, {
      installation: {
        installationId: row.id,
        lifecycleStatus: row.lifecycle_status,
        currentStep: Number(row.current_step || 1),
        deploymentUrl: row.deployment_url ? String(row.deployment_url) : null,
        updatedAt: String(row.updated_at),
        completedAt: row.completed_at ? String(row.completed_at) : null,
        lastErrorMessage: row.last_error_message ? redactSecrets(String(row.last_error_message)) : null,
      },
      provenance: prov,
    });
  }

  const apps: SiteAppSummary[] = [];

  for (const proj of projectsRes.results) {
    const projectId = String(proj.id);
    const projectSlug = String(proj.slug);
    const mainModule = String(proj.main_module || 'src/index.ts');
    const compatDate = String(proj.compatibility_date || '2026-01-01');
    const observabilityEnabled = proj.observability_enabled === 1;

    const projectGit = gitRes.results.find((g) => String(g.project_id) === projectId);
    const projectVersions = filteredVersions.filter((v) => String(v.project_id) === projectId);
    const projectDeployments = deploymentsRes.results.filter((d) => String(d.project_id) === projectId);
    const latestDeploy = projectDeployments[0] || null;
    const projectInventory = filteredInventory.filter(
      (i) =>
        String(i.managed_project_id || '') === projectId ||
        String(i.script_name || '').toLowerCase() === projectSlug.toLowerCase() ||
        projectVersions.some(
          (v) =>
            String(v.cloudflare_account_id) === String(i.cloudflare_account_id) &&
            String(v.script_name).toLowerCase() === String(i.script_name).toLowerCase()
        )
    );

    const accountMap = new Map<
      string,
      SiteAppSummary['cloudflare']['accounts'][number]
    >();

    for (const v of projectVersions) {
      const acctId = String(v.cloudflare_account_id);
      const scriptName = String(v.script_name);
      const inv = projectInventory.find(
        (i) => String(i.cloudflare_account_id) === acctId && String(i.script_name).toLowerCase() === scriptName.toLowerCase()
      );
      const sub = v.workers_dev_subdomain ? String(v.workers_dev_subdomain) : null;
      const wDevUrl =
        (inv?.workers_dev_url ? String(inv.workers_dev_url) : null) ||
        (sub ? `https://${scriptName}.${sub}.workers.dev` : null);
      accountMap.set(`${acctId}:${scriptName}`, {
        accountId: acctId,
        accountName: String(v.account_name),
        alias: v.alias ? String(v.alias) : null,
        cfAccountId: String(v.cf_account_id),
        accountStatus: String(v.account_status),
        scriptName,
        workersDevUrl: wDevUrl,
        workersDevEnabled: inv ? inv.workers_dev_enabled === 1 : Boolean(wDevUrl),
        activeVersionId: v.cf_version_id ? String(v.cf_version_id) : null,
        deployedAt: v.created_at ? String(v.created_at) : null,
        externalChangeDetected: inv ? inv.external_change_detected === 1 : false,
      });
    }

    for (const inv of projectInventory) {
      const acctId = String(inv.cloudflare_account_id);
      const scriptName = String(inv.script_name);
      const key = `${acctId}:${scriptName}`;
      if (!accountMap.has(key)) {
        const sub = inv.workers_dev_subdomain ? String(inv.workers_dev_subdomain) : null;
        const wDevUrl =
          (inv.workers_dev_url ? String(inv.workers_dev_url) : null) ||
          (inv.workers_dev_enabled === 1 && sub ? `https://${scriptName}.${sub}.workers.dev` : null);
        accountMap.set(key, {
          accountId: acctId,
          accountName: String(inv.account_name),
          alias: inv.alias ? String(inv.alias) : null,
          cfAccountId: String(inv.cf_account_id),
          accountStatus: String(inv.account_status),
          scriptName,
          workersDevUrl: wDevUrl,
          workersDevEnabled: inv.workers_dev_enabled === 1,
          activeVersionId: inv.latest_version_id ? String(inv.latest_version_id) : null,
          deployedAt: inv.modified_on_cf ? String(inv.modified_on_cf) : null,
          externalChangeDetected: inv.external_change_detected === 1,
        });
      }
    }

    const cfAccounts = Array.from(accountMap.values());
    const scriptNamesLower = new Set<string>([
      projectSlug.toLowerCase(),
      ...cfAccounts.map((a) => a.scriptName.toLowerCase()),
    ]);

    const projectConfigs = configsRes.results.filter((c) => String(c.project_id) === projectId);
    const prodConfig = projectConfigs.find((c) => String(c.environment_name) === 'production') || projectConfigs[0];
    const configRoutes = safeJsonParse<Array<{ pattern: string; custom_domain?: boolean }>>(
      prodConfig?.routes_json as string | null,
      []
    );
    const configCustomDomains = safeJsonParse<string[]>(prodConfig?.custom_domains_json as string | null, []);

    const projectDomainMappings = domainMappingsRes.results.filter(
      (dm) =>
        String(dm.project_id || '') === projectId ||
        (dm.target_script_name && scriptNamesLower.has(String(dm.target_script_name).toLowerCase()))
    );
    const projectProxyMappings = proxyMappingsRes.results.filter((pm) =>
      scriptNamesLower.has(String(pm.secondary_worker_script_name || '').toLowerCase())
    );

    const candidateUrls = deriveCandidateUrls({
      domainMappings: projectDomainMappings.map((dm) => ({
        id: String(dm.id),
        hostname: String(dm.hostname),
        route_pattern: String(dm.route_pattern || ''),
        cf_zone_id: String(dm.cf_zone_id),
        cloudflare_account_id: String(dm.cloudflare_account_id),
        status: String(dm.status || 'pending'),
      })),
      proxyMappings: projectProxyMappings.map((pm) => ({
        id: String(pm.id),
        public_hostname: String(pm.public_hostname),
        status: String(pm.status || 'pending'),
      })),
      cfAccounts,
      configRoutes,
      configCustomDomains,
    });

    if (latestDeploy?.workers_dev_url && !candidateUrls.some((c) => c.sourceType === 'workers_dev')) {
      const wUrl = String(latestDeploy.workers_dev_url);
      candidateUrls.push({
        url: wUrl.endsWith('/') ? wUrl : `${wUrl}/`,
        sourceType: 'workers_dev',
        label: `${wUrl.replace(/^https?:\/\//, '')} (workers.dev)`,
        accountId: latestDeploy.cloudflare_account_id ? String(latestDeploy.cloudflare_account_id) : null,
      });
    }

    let routingStatus: SiteAppSummary['routing']['status'] = 'not_configured';
    if (projectDomainMappings.some((dm) => dm.status === 'error') || projectProxyMappings.some((pm) => pm.health_status === 'unhealthy')) {
      routingStatus = 'error';
    } else if (projectDomainMappings.some((dm) => dm.status === 'active') || projectProxyMappings.some((pm) => pm.status === 'active')) {
      routingStatus = 'active_custom_domain';
    } else if (projectDomainMappings.length > 0) {
      routingStatus = 'pending_dns';
    } else if (candidateUrls.some((c) => c.sourceType === 'workers_dev')) {
      routingStatus = 'workers_dev_only';
    }

    const projectBindings = bindingsRes.results.filter((b) => String(b.project_id) === projectId);
    const wranglerBindings: WranglerBindingRow[] = projectBindings.map((b) => ({
      id: String(b.id),
      environment_name: String(b.environment_name),
      cloudflare_account_id: b.cloudflare_account_id ? String(b.cloudflare_account_id) : null,
      binding_type: String(b.binding_type),
      binding_name: String(b.binding_name),
      plain_value: b.plain_value ? String(b.plain_value) : null,
      resource_id: b.resource_id ? String(b.resource_id) : null,
      metadata_json: String(b.metadata_json || '{}'),
    }));

    const projFiles = filesRes.results
      .filter((f) => f.project_id === projectId)
      .map((f) => ({ filePath: f.file_path, contentText: f.content_text ?? '' }));

    const depDetect = detectProjectDependencies(projFiles, wranglerBindings, 'production');
    const unlinkedCount = projectBindings.filter(
      (b) => ['d1', 'kv_namespace', 'r2_bucket', 'queue', 'service'].includes(String(b.binding_type)) && !b.resource_id
    ).length;
    const brokenSecretCount = projectBindings.filter(
      (b) => String(b.binding_type) === 'secret_text' && (!b.encrypted_value || !b.value_iv)
    ).length;
    const unapprovedCount = projectBindings.filter(
      (b) => b.requires_remote_approval === 1 && !b.approved_at
    ).length;

    const latestProvRun = provRunsRes.results.find((r) => String(r.project_id) === projectId) || null;

    let bindingReadiness: ReadinessStatus = 'ready';
    let bindingSummary =
      projectBindings.length === 0
        ? 'Stateless Worker (no required bindings)'
        : `${projectBindings.length} binding(s) configured`;
    if (unlinkedCount > 0 || brokenSecretCount > 0) {
      bindingReadiness = 'blocked';
      bindingSummary = `${unlinkedCount + brokenSecretCount} binding(s) missing a linked resource or secret value`;
    } else if (unapprovedCount > 0 || depDetect.missingDeclaredBindings.length > 0) {
      bindingReadiness = 'needs_attention';
      bindingSummary =
        depDetect.missingDeclaredBindings.length > 0
          ? `Code references undeclared bindings: ${depDetect.missingDeclaredBindings.join(', ')}`
          : `${unapprovedCount} binding(s) awaiting deployment approval`;
    }

    const runnerRow = runnersRes.results.find((r) => String(r.project_id) === projectId);
    const buildConfigParsed = safeJsonParse<{ command?: string; cwd?: string }>(
      prodConfig?.build_config_json as string | null,
      {}
    );
    const assetsConfigParsed = safeJsonParse<{ directory?: string }>(
      prodConfig?.assets_config_json as string | null,
      {}
    );
    const buildManifest = inspectProjectBuildManifest(projFiles, {
      mainModule,
      buildConfig: buildConfigParsed,
      assetsConfig: assetsConfigParsed,
      runnerConfigured: Boolean(runnerRow),
    });
    const latestBuildRun = buildRunsRes.results.find((r) => String(r.project_id) === projectId) || null;

    const projectHealthChecks = healthChecksRes.results
      .filter((h) => String(h.project_id) === projectId)
      .map(mapHealthCheckRow);
    const monitorCfg = monitoringSummaries.configsByProjectId.get(projectId) || null;
    const activeIncident = monitoringSummaries.activeIncidentByProjectId.get(projectId) || null;
    const healthMeta = summarizeHealthStatus(projectHealthChecks, candidateUrls.length > 0, monitorCfg);
    const latestHealth = projectHealthChecks[0] || null;
    const lastSuccessHealth = projectHealthChecks.find((h) => h.checkStatus === 'succeeded') || null;
    const recentFailureCount = projectHealthChecks.filter((h) => h.checkStatus === 'failed').length;

    // Factual 8-pillar summary counts
    const hasConnectedAccount = accounts.some((a) => String(a.status) === 'connected');
    const linkedDisconnected = cfAccounts.some((a) => a.accountStatus !== 'connected');
    const configValidation = safeJsonParse<{ valid?: boolean; errors?: string[]; warnings?: string[] }>(
      prodConfig?.validation_json as string | null,
      {}
    );
    const syncDrift = prodConfig?.sync_status === 'drift';

    const configStatus: ReadinessStatus =
      !projFiles.some((f) => f.filePath === mainModule) || configValidation.valid === false
        ? 'blocked'
        : syncDrift || (configValidation.warnings?.length || 0) > 0
          ? 'needs_attention'
          : 'ready';

    const accountAccessStatus: ReadinessStatus =
      accounts.length === 0
        ? 'not_configured'
        : linkedDisconnected || (cfAccounts.length === 0 && !hasConnectedAccount)
          ? 'blocked'
          : cfAccounts.length === 0
            ? 'needs_attention'
            : 'ready';

    const buildStatus: ReadinessStatus =
      buildManifest.blockers.length > 0 || latestBuildRun?.status === 'failed'
        ? 'blocked'
        : buildManifest.readiness === 'needs_runner' || latestBuildRun?.status === 'runner_unavailable'
          ? 'needs_attention'
          : 'ready';

    const deployStatusStr = latestDeploy ? String(latestDeploy.status) : 'Not deployed';
    const deploymentStatus: ReadinessStatus =
      !latestDeploy && cfAccounts.length === 0
        ? 'not_configured'
        : deployStatusStr === 'Failed'
          ? 'blocked'
          : ['Queued', 'Validating', 'Running', 'Retrying'].includes(deployStatusStr)
            ? 'needs_attention'
            : 'ready';

    const domainRoutingStatus: ReadinessStatus =
      routingStatus === 'error'
        ? 'blocked'
        : routingStatus === 'pending_dns'
          ? 'needs_attention'
          : routingStatus === 'not_configured'
            ? 'not_configured'
            : 'ready';

    const accessEnabled = Boolean(accessCfgRow?.enabled === 1 && accessCfgRow.team_domain && accessCfgRow.audience_tag);
    const turnstileEnabled = Boolean(
      turnstileCfgRow?.enabled === 1 && turnstileCfgRow.site_key && turnstileCfgRow.encrypted_secret
    );
    const zoneSslOk = projectDomainMappings.some((dm) => profileByZoneId.get(String(dm.cf_zone_id))?.sslAvailable);
    const securityStatus: ReadinessStatus =
      accessEnabled || turnstileEnabled || zoneSslOk
        ? 'ready'
        : accounts.length === 0
          ? 'not_configured'
          : 'verification_unavailable';

    const monitoringHealthStatus: ReadinessStatus =
      healthMeta.status === 'failed' || Boolean(activeIncident && activeIncident.severity === 'critical')
        ? 'blocked'
        : healthMeta.monitoringState === 'degraded' || Boolean(activeIncident)
          ? 'needs_attention'
          : healthMeta.status === 'unavailable'
            ? 'verification_unavailable'
            : healthMeta.status === 'not_run'
              ? candidateUrls.length > 0
                ? 'needs_attention'
                : 'not_configured'
              : 'ready';

    const pillarStatuses: ReadinessStatus[] = [
      configStatus,
      bindingReadiness,
      accountAccessStatus,
      buildStatus,
      deploymentStatus,
      domainRoutingStatus,
      securityStatus,
      monitoringHealthStatus,
    ];

    const readyCount = pillarStatuses.filter((s) => s === 'ready').length;
    const attentionCount = pillarStatuses.filter((s) => s === 'needs_attention').length;
    const blockedCount = pillarStatuses.filter((s) => s === 'blocked').length;
    const notConfiguredCount = pillarStatuses.filter((s) => s === 'not_configured').length;
    const unavailableCount = pillarStatuses.filter((s) => s === 'verification_unavailable').length;

    const overallReadiness: ReadinessStatus =
      blockedCount > 0
        ? 'blocked'
        : attentionCount > 0
          ? 'needs_attention'
          : unavailableCount > 0 && readyCount === 0
            ? 'verification_unavailable'
            : notConfiguredCount > 0 && readyCount < 3
              ? 'not_configured'
              : 'ready';

    const onboardingRec = onboardingByProjectId.get(projectId) || null;
    const onboardComputed = computeOnboardingStepStatuses({
      projectId,
      hasGit: Boolean(projectGit),
      hasSelectedAccount: cfAccounts.length > 0 || Boolean(onboardingRec?.stepData?.targetAccountId),
      configStatus,
      bindingStatus: bindingReadiness,
      hasBindings: projectBindings.length > 0 || depDetect.referencedEnvBindings.length > 0,
      hasRouting: candidateUrls.length > 0 || Boolean(onboardingRec?.stepData?.domainChoice),
      readinessBlocked: blockedCount > 0,
      buildReady: buildStatus === 'ready',
      hasPlanReviewed: Boolean(onboardingRec?.stepData?.planReviewed) || Boolean(latestDeploy),
      deployStatusStr,
      hasDeployedOnce: Boolean(latestDeploy?.status === 'Success' || projectVersions.length > 0),
      healthStatus: healthMeta.status,
      onboardingRecord: onboardingRec,
    });

    const latestRevisionId = latestDeploy?.revision_id
      ? String(latestDeploy.revision_id)
      : latestDeploy?.batch_revision_id
        ? String(latestDeploy.batch_revision_id)
        : proj.current_revision_id
          ? String(proj.current_revision_id)
          : null;
    const revMeta = latestRevisionId ? revisionById.get(latestRevisionId) : undefined;
    const deployErrorRaw = latestDeploy?.error_message ? String(latestDeploy.error_message) : null;

    apps.push({
      id: projectId,
      name: String(proj.name),
      slug: projectSlug,
      description: String(proj.description || ''),
      mainModule,
      compatibilityDate: compatDate,
      observabilityEnabled,
      createdAt: String(proj.created_at),
      updatedAt: String(proj.updated_at),
      git: {
        connected: Boolean(projectGit),
        repoFullName: projectGit?.repo_full_name ? String(projectGit.repo_full_name) : null,
        branchPattern: projectGit?.branch_pattern ? String(projectGit.branch_pattern) : null,
        environmentName: projectGit?.environment_name ? String(projectGit.environment_name) : null,
        enabled: projectGit ? projectGit.enabled === 1 : false,
        lastTriggeredAt: projectGit?.last_triggered_at ? String(projectGit.last_triggered_at) : null,
        lastSyncStatus: projectGit?.last_sync_status ? String(projectGit.last_sync_status) : null,
        lastSyncError: projectGit?.last_sync_error ? String(projectGit.last_sync_error) : null,
      },
      cloudflare: {
        accounts: cfAccounts,
        primaryAccountId: cfAccounts[0]?.accountId || (accounts[0]?.id ? String(accounts[0].id) : null),
        primaryAccountName: cfAccounts[0]?.accountName || null,
        primaryScriptName: cfAccounts[0]?.scriptName || projectSlug,
      },
      deployment: {
        status: deployStatusStr,
        environmentName: latestDeploy?.environment_name ? String(latestDeploy.environment_name) : null,
        cfVersionId:
          (latestDeploy?.cf_version_id ? String(latestDeploy.cf_version_id) : null) ||
          cfAccounts[0]?.activeVersionId ||
          null,
        cfDeploymentId: latestDeploy?.cf_deployment_id ? String(latestDeploy.cf_deployment_id) : null,
        revisionNumber: revMeta?.revisionNumber ?? null,
        commitMessage: revMeta?.message ?? null,
        lastDeployedAt:
          (latestDeploy?.completed_at ? String(latestDeploy.completed_at) : null) ||
          (latestDeploy?.created_at ? String(latestDeploy.created_at) : null) ||
          cfAccounts[0]?.deployedAt ||
          null,
        durationMs: latestDeploy?.duration_ms != null ? Number(latestDeploy.duration_ms) : null,
        errorMessage: deployErrorRaw,
        errorGuidance: translateTechnicalError(deployErrorRaw),
        workersDevUrl:
          (latestDeploy?.workers_dev_url ? String(latestDeploy.workers_dev_url) : null) ||
          cfAccounts[0]?.workersDevUrl ||
          null,
      },
      routing: {
        status: routingStatus,
        primaryUrl: candidateUrls[0]?.url || null,
        candidateUrls,
        domainMappingsCount: projectDomainMappings.length,
        proxyMappingsCount: projectProxyMappings.length,
        customDomains: projectDomainMappings.map((dm) => ({
          id: String(dm.id),
          hostname: String(dm.hostname),
          routePattern: String(dm.route_pattern || ''),
          status: String(dm.status || 'pending'),
          zoneId: String(dm.cf_zone_id),
          accountId: String(dm.cloudflare_account_id),
          lastVerifiedAt: dm.last_verified_at ? String(dm.last_verified_at) : null,
        })),
      },
      bindings: {
        totalCount: projectBindings.length,
        unlinkedCount: unlinkedCount + brokenSecretCount,
        unapprovedCount,
        missingDeclaredCount: depDetect.missingDeclaredBindings.length,
        readinessStatus: bindingReadiness,
        summary: bindingSummary,
        latestProvisioningStatus: latestProvRun?.status ? String(latestProvRun.status) : null,
        latestProvisioningAt: latestProvRun?.completed_at
          ? String(latestProvRun.completed_at)
          : latestProvRun?.created_at
            ? String(latestProvRun.created_at)
            : null,
      },
      build: {
        readiness: buildManifest.readiness,
        hasPackageJson: buildManifest.hasPackageJson,
        requiresExternalBuild: buildManifest.requiresExternalBuild,
        configuredBuildCommand: buildManifest.configuredBuildCommand,
        runnerConfigured: Boolean(runnerRow),
        latestBuildStatus: latestBuildRun?.status ? String(latestBuildRun.status) : null,
        latestBuildAt: latestBuildRun?.created_at ? String(latestBuildRun.created_at) : null,
        summary:
          buildManifest.blockers[0] ||
          (buildManifest.readiness === 'ready_pre_built'
            ? 'Direct Edge Worker upload ready'
            : buildManifest.readiness === 'runner_ready'
              ? `External ${String(runnerRow?.runner_type || 'CI')} build runner ready`
              : 'External build runner recommended for package dependencies/build command'),
      },
      health: {
        status: healthMeta.status,
        monitoringState: healthMeta.monitoringState,
        statusLabel: healthMeta.statusLabel,
        targetUrl: latestHealth?.targetUrl || monitorCfg?.targetUrl || candidateUrls[0]?.url || null,
        httpStatus: latestHealth?.httpStatus ?? monitorCfg?.lastHttpStatus ?? null,
        responseTimeMs: latestHealth?.responseTimeMs ?? monitorCfg?.lastLatencyMs ?? null,
        sslStatus: latestHealth?.sslStatus ?? monitorCfg?.lastTlsStatus ?? null,
        tlsExpiresAt: latestHealth?.tlsExpiresAt ?? monitorCfg?.lastTlsExpiresAt ?? null,
        degradedReason: latestHealth?.degradedReason ?? null,
        dnsStatus: latestHealth?.dnsStatus ?? monitorCfg?.lastDnsStatus ?? null,
        routeStatus: latestHealth?.routeStatus ?? null,
        lastCheckedAt: latestHealth?.checkedAt ?? monitorCfg?.lastCheckAt ?? null,
        lastSuccessfulAt: lastSuccessHealth?.checkedAt ?? monitorCfg?.lastSuccessAt ?? null,
        recentFailureCount,
        errorMessage: latestHealth?.errorMessage ?? monitorCfg?.lastError ?? null,
        monitoringEnabled: Boolean(monitorCfg?.enabled),
        monitoringIntervalSeconds: monitorCfg?.intervalSeconds ?? null,
        consecutiveFailures: monitorCfg?.consecutiveFailures ?? 0,
      },
      activeIncident: activeIncident
        ? {
            id: activeIncident.id,
            title: activeIncident.title,
            severity: activeIncident.severity,
            status: activeIncident.status,
            failureCount: activeIncident.failureCount,
            lastSeenAt: activeIncident.lastSeenAt,
          }
        : null,
      readinessSummary: {
        overallStatus: overallReadiness,
        readyCount,
        attentionCount,
        blockedCount,
        notConfiguredCount,
        unavailableCount,
        totalPillars: pillarStatuses.length,
      },
      onboarding: {
        hasRecord: Boolean(onboardingRec),
        status: onboardComputed.effectiveStatus,
        currentStep: onboardingRec?.currentStep || onboardComputed.suggestedNextStep,
        completedCount: onboardComputed.completedCount,
        totalSteps: ONBOARDING_STEP_DEFINITIONS.length,
      },
      template: proj.template_id
        ? (() => {
            const tId = String(proj.template_id);
            const tMeta = templateMetaById.get(tId);
            const instMeta = latestInstallationByProjectId.get(projectId);
            const appliedVerNum =
              proj.template_version_number != null ? Number(proj.template_version_number) : null;
            const latestVerNum = tMeta?.latestVersionNumber ?? null;
            return {
              templateId: tId,
              templateName: tMeta?.name ?? instMeta?.provenance?.templateName ?? null,
              templateVersionId: proj.template_version_id ? String(proj.template_version_id) : null,
              templateVersionNumber: appliedVerNum,
              latestVersionNumber: latestVerNum,
              templateAppliedAt: proj.template_applied_at ? String(proj.template_applied_at) : null,
              updateAvailable:
                appliedVerNum != null && latestVerNum != null ? latestVerNum > appliedVerNum : false,
            };
          })()
        : latestInstallationByProjectId.get(projectId)?.provenance
          ? (() => {
              const prov = latestInstallationByProjectId.get(projectId)!.provenance!;
              const tMeta = prov.templateId ? templateMetaById.get(prov.templateId) : undefined;
              const latestVerNum = tMeta?.latestVersionNumber ?? null;
              return {
                templateId: prov.templateId,
                templateName: tMeta?.name ?? prov.templateName,
                templateVersionId: prov.templateVersionId || null,
                templateVersionNumber: prov.templateVersionNumber ?? null,
                latestVersionNumber: latestVerNum,
                templateAppliedAt: String(proj.template_applied_at || proj.created_at),
                updateAvailable:
                  prov.templateVersionNumber != null && latestVerNum != null
                    ? latestVerNum > prov.templateVersionNumber
                    : false,
              };
            })()
          : null,
      installation: latestInstallationByProjectId.get(projectId)?.installation ?? null,
      provenance: latestInstallationByProjectId.get(projectId)?.provenance ?? null,
    });
  }

  // Identify synced inventory Workers that are not linked to any ClareOS project yet
  const linkedScripts = new Set<string>();
  for (const app of apps) {
    for (const acct of app.cloudflare.accounts) {
      linkedScripts.add(`${acct.accountId}:${acct.scriptName.toLowerCase()}`);
    }
  }
  const unlinkedWorkers: UnlinkedWorkerSummary[] = filteredInventory
    .filter((inv) => {
      if (inv.managed_project_id) return false;
      const key = `${String(inv.cloudflare_account_id)}:${String(inv.script_name).toLowerCase()}`;
      return !linkedScripts.has(key);
    })
    .map((inv) => {
      const sub = inv.workers_dev_subdomain ? String(inv.workers_dev_subdomain) : null;
      const wDevUrl =
        (inv.workers_dev_url ? String(inv.workers_dev_url) : null) ||
        (inv.workers_dev_enabled === 1 && sub ? `https://${String(inv.script_name)}.${sub}.workers.dev` : null);
      return {
        inventoryId: String(inv.id),
        accountId: String(inv.cloudflare_account_id),
        accountName: inv.alias ? `${String(inv.alias)} (${String(inv.account_name)})` : String(inv.account_name),
        accountStatus: String(inv.account_status),
        scriptName: String(inv.script_name),
        workersDevUrl: wDevUrl,
        workersDevEnabled: inv.workers_dev_enabled === 1,
        compatibilityDate: inv.compatibility_date ? String(inv.compatibility_date) : null,
        lastSyncedAt: String(inv.last_synced_at),
      };
    });

  return {
    apps,
    onboardingDrafts,
    unlinkedWorkers,
    summary: {
      totalApps: apps.length,
      deployedApps: apps.filter((a) => a.deployment.status === 'Success' || a.cloudflare.accounts.length > 0).length,
      attentionApps: apps.filter(
        (a) => a.readinessSummary.overallStatus === 'blocked' || a.readinessSummary.overallStatus === 'needs_attention'
      ).length,
      notCheckedApps: apps.filter((a) => a.health.status === 'not_run').length,
      healthyApps: apps.filter((a) => a.health.status === 'succeeded').length,
      pausedOnboardingCount:
        onboardingDrafts.length + apps.filter((a) => a.onboarding.hasRecord && a.onboarding.status !== 'completed').length,
    },
  };
}

export async function evaluateApplicationReadiness(
  env: WorkerEnv,
  organizationId: string,
  projectId: string,
  options?: { environmentName?: string; accountId?: string | null }
): Promise<SiteAppReadinessReport> {
  const environmentName = (options?.environmentName || 'production').trim() || 'production';
  const wranglerState = await assembleNormalizedWranglerState(env, {
    organizationId,
    projectId,
    environmentName,
    cloudflareAccountId: options?.accountId ?? null,
  });

  const [
    accountsRes,
    versionsRes,
    inventoryRes,
    deploymentsRes,
    domainMappingsRes,
    proxyMappingsRes,
    runnerConfig,
    buildRuns,
    healthChecksRes,
    accessConfigRow,
    accessVerifiedRow,
    turnstileConfigRow,
    alertWebhooksCountRow,
    domainProfilesRes,
  ] = await Promise.all([
    env.DB.prepare(
      `SELECT id, account_name, alias, cf_account_id, status, status_message, workers_dev_subdomain, permission_probe_json
       FROM cloudflare_accounts WHERE organization_id = ?`
    )
      .bind(organizationId)
      .all<Record<string, unknown>>(),
    env.DB.prepare(
      `SELECT dv.*, a.account_name, a.status AS account_status, a.workers_dev_subdomain
       FROM deployment_versions dv
       JOIN cloudflare_accounts a ON a.id = dv.cloudflare_account_id
       WHERE dv.organization_id = ? AND dv.project_id = ? AND dv.is_active = 1
         AND dv.script_name NOT IN (SELECT target_script_name FROM preview_environments WHERE organization_id = ?)`
    )
      .bind(organizationId, projectId, organizationId)
      .all<Record<string, unknown>>(),
    env.DB.prepare(
      `SELECT i.*, a.workers_dev_subdomain
       FROM account_worker_inventory i
       JOIN cloudflare_accounts a ON a.id = i.cloudflare_account_id
       WHERE i.organization_id = ? AND i.is_deleted_remote = 0
         AND (i.managed_project_id = ? OR LOWER(i.script_name) = LOWER(?))
         AND i.script_name NOT IN (SELECT target_script_name FROM preview_environments WHERE organization_id = ?)`
    )
      .bind(organizationId, projectId, wranglerState.project.slug, organizationId)
      .all<Record<string, unknown>>(),
    env.DB.prepare(
      `SELECT * FROM deployments WHERE organization_id = ? AND project_id = ? AND LOWER(environment_name) NOT LIKE 'preview-%' ORDER BY created_at DESC LIMIT 10`
    )
      .bind(organizationId, projectId)
      .all<Record<string, unknown>>(),
    env.DB.prepare(
      `SELECT * FROM domain_mappings WHERE organization_id = ? AND (project_id = ? OR LOWER(target_script_name) = LOWER(?))`
    )
      .bind(organizationId, projectId, wranglerState.project.slug)
      .all<Record<string, unknown>>(),
    env.DB.prepare(
      `SELECT id, public_hostname, status, health_status, last_health_error
       FROM worker_proxy_mappings WHERE organization_id = ? AND LOWER(secondary_worker_script_name) = LOWER(?)`
    )
      .bind(organizationId, wranglerState.project.slug)
      .all<Record<string, unknown>>(),
    getBuildRunnerConfig(env, organizationId, projectId),
    listBuildRuns(env, organizationId, projectId, 15).then((runs) =>
      runs.filter((r) => !r.environmentName.toLowerCase().startsWith('preview-')).slice(0, 5)
    ),
    env.DB.prepare(
      `SELECT * FROM application_health_checks WHERE organization_id = ? AND project_id = ? AND preview_environment_id IS NULL ORDER BY checked_at DESC, rowid DESC LIMIT 10`
    )
      .bind(organizationId, projectId)
      .all<Record<string, unknown>>(),
    env.DB.prepare(
      `SELECT enabled, team_domain, audience_tag FROM cloudflare_access_configs WHERE organization_id = ? LIMIT 1`
    )
      .bind(organizationId)
      .first<{ enabled: number; team_domain: string | null; audience_tag: string | null }>()
      .catch(() => null),
    env.DB.prepare(
      `SELECT COUNT(*) AS cnt FROM cloudflare_access_app_states WHERE organization_id = ? AND verification_status = 'protected'`
    )
      .bind(organizationId)
      .first<{ cnt: number }>()
      .catch(() => ({ cnt: 0 })),
    env.DB.prepare(
      `SELECT enabled, site_key, encrypted_secret FROM cloudflare_turnstile_configs WHERE organization_id = ? LIMIT 1`
    )
      .bind(organizationId)
      .first<{ enabled: number; site_key: string | null; encrypted_secret: string | null }>()
      .catch(() => null),
    env.DB.prepare(
      `SELECT COUNT(*) AS cnt FROM alert_webhooks WHERE organization_id = ? AND enabled = 1`
    )
      .bind(organizationId)
      .first<{ cnt: number }>()
      .catch(() => ({ cnt: 0 })),
    env.DB.prepare(
      `SELECT cf_zone_id, ssl_available, ssl_status, last_checked_at FROM domain_profiles WHERE organization_id = ?`
    )
      .bind(organizationId)
      .all<{ cf_zone_id: string; ssl_available: number; ssl_status: string | null; last_checked_at: string | null }>()
      .catch(() => ({ results: [] as Array<{ cf_zone_id: string; ssl_available: number; ssl_status: string | null; last_checked_at: string | null }> })),
  ]);

  const items: SiteAppReadinessItem[] = [];

  // 1. Configuration validity
  const { validation, syncState, files, bindings, normalized } = wranglerState;
  if (!validation.valid) {
    items.push({
      pillar: 'configuration',
      label: 'Configuration validity',
      status: 'blocked',
      summary: validation.errors[0] || 'Application configuration has validation errors.',
      detail: validation.errors.join(' '),
      recoveryGuidance: 'Open Projects > Wrangler Configuration to fix the entry module, compatibility date, or binding fields.',
      actionLabel: 'Inspect Configuration',
      actionTarget: 'projects',
    });
  } else if (syncState.status === 'drift' || validation.warnings.length > 0) {
    items.push({
      pillar: 'configuration',
      label: 'Configuration validity',
      status: 'needs_attention',
      summary:
        syncState.status === 'drift'
          ? 'Saved configuration changes have not been deployed yet.'
          : validation.warnings[0] || 'Configuration is valid with advisory warnings.',
      detail:
        syncState.status === 'drift'
          ? 'Your saved Wrangler settings differ from the last deployed snapshot. Redeploy when ready to apply changes.'
          : validation.warnings.join(' '),
      recoveryGuidance:
        syncState.status === 'drift'
          ? 'Review changes in Configuration or Deployments and launch a rollout to sync Cloudflare.'
          : 'Review Wrangler validation notices.',
      actionLabel: 'Review Configuration',
      actionTarget: 'projects',
    });
  } else {
    items.push({
      pillar: 'configuration',
      label: 'Configuration validity',
      status: 'ready',
      summary: `Valid configuration (${normalized.main}, compat ${normalized.compatibility_date}).`,
      detail:
        syncState.status === 'deployed'
          ? 'Saved configuration matches the active deployed snapshot.'
          : 'Wrangler configuration is valid and ready for deployment.',
      recoveryGuidance: null,
    });
  }

  // 2. Required resource bindings
  const bindingDiag = diagnoseProjectBindings({
    bindings,
    environmentName,
    cloudflareAccountId: options?.accountId ?? null,
    discovered: null,
  });
  const depDetect = detectProjectDependencies(files, bindings, environmentName);
  const brokenSecrets = await env.DB.prepare(
    `SELECT binding_name FROM worker_bindings
     WHERE organization_id = ? AND project_id = ? AND binding_type = 'secret_text'
       AND LOWER(environment_name) NOT LIKE 'preview-%'
       AND (encrypted_value IS NULL OR value_iv IS NULL)`
  )
    .bind(organizationId, projectId)
    .all<{ binding_name: string }>();
  const unapprovedBindings = await env.DB.prepare(
    `SELECT binding_name FROM worker_bindings
     WHERE organization_id = ? AND project_id = ?
       AND LOWER(environment_name) NOT LIKE 'preview-%'
       AND requires_remote_approval = 1 AND approved_at IS NULL`
  )
    .bind(organizationId, projectId)
    .all<{ binding_name: string }>();

  const unlinkedDiags = bindingDiag.filter((d) => d.status === 'unlinked' || d.status === 'duplicate' || d.status === 'missing_resource');
  if (unlinkedDiags.length > 0 || brokenSecrets.results.length > 0) {
    const names = [
      ...unlinkedDiags.map((d) => d.bindingName),
      ...brokenSecrets.results.map((b) => b.binding_name),
    ];
    items.push({
      pillar: 'bindings',
      label: 'Required resource bindings',
      status: 'blocked',
      summary: `${names.length} binding(s) need attention (${names.slice(0, 3).join(', ')}).`,
      detail: unlinkedDiags[0]?.message || 'Secret or resource bindings are incomplete.',
      recoveryGuidance: 'Link existing Cloudflare resources or run Provision Missing Resources in Projects / Guided Onboarding.',
      actionLabel: 'Manage Resources',
      actionTarget: 'projects',
    });
  } else if (depDetect.missingDeclaredBindings.length > 0 || unapprovedBindings.results.length > 0) {
    items.push({
      pillar: 'bindings',
      label: 'Required resource bindings',
      status: 'needs_attention',
      summary:
        depDetect.missingDeclaredBindings.length > 0
          ? `Source code references undeclared binding(s): ${depDetect.missingDeclaredBindings.join(', ')}.`
          : `${unapprovedBindings.results.length} binding(s) are waiting for deployment approval.`,
      detail:
        depDetect.missingDeclaredBindings.length > 0
          ? 'Declare missing env bindings or verify whether they are optional.'
          : 'Approve pending bindings before or during One-Click Deploy.',
      recoveryGuidance: 'Configure and approve required bindings in Projects or Resources.',
      actionLabel: 'Configure Bindings',
      actionTarget: 'projects',
    });
  } else {
    items.push({
      pillar: 'bindings',
      label: 'Required resource bindings',
      status: 'ready',
      summary:
        bindingDiag.length === 0
          ? 'Stateless Worker — no external bindings required.'
          : `All ${bindingDiag.length} configured binding(s) have identifiers saved.`,
      detail:
        bindingDiag.length === 0
          ? 'No undeclared env references detected.'
          : 'Bindings and encrypted secrets are configured for deployment.',
      recoveryGuidance: null,
    });
  }

  // 3. Cloudflare account access
  const accounts = accountsRes.results;
  const connectedAccounts = accounts.filter((a) => String(a.status) === 'connected');
  const targetedAccountIds = new Set<string>([
    ...versionsRes.results.map((v) => String(v.cloudflare_account_id)),
    ...inventoryRes.results.map((i) => String(i.cloudflare_account_id)),
  ]);
  if (options?.accountId) targetedAccountIds.add(options.accountId);
  const targetedAccounts = accounts.filter((a) => targetedAccountIds.has(String(a.id)));
  const brokenTargeted = targetedAccounts.filter((a) => String(a.status) !== 'connected');

  if (accounts.length === 0) {
    items.push({
      pillar: 'account_access',
      label: 'Cloudflare account access',
      status: 'not_configured',
      summary: 'No Cloudflare accounts are connected to this organization yet.',
      detail: 'Connect a Cloudflare account with Workers Scripts permissions before deploying.',
      recoveryGuidance: 'Go to Workspace > Cloudflare Accounts to connect via API Token or OAuth 2.0.',
      actionLabel: 'Connect Account',
      actionTarget: 'accounts',
    });
  } else if (brokenTargeted.length > 0 || connectedAccounts.length === 0) {
    const broken = brokenTargeted[0] || accounts[0];
    items.push({
      pillar: 'account_access',
      label: 'Cloudflare account access',
      status: 'blocked',
      summary: `Account "${String(broken.account_name)}" is ${String(broken.status)}.`,
      detail: broken.status_message ? redactSecrets(String(broken.status_message)) : 'Account credentials cannot currently authenticate with Cloudflare.',
      recoveryGuidance: 'Re-verify or update the API token / OAuth authorization under Cloudflare Accounts.',
      actionLabel: 'Fix Account Access',
      actionTarget: 'accounts',
    });
  } else if (targetedAccounts.length === 0) {
    items.push({
      pillar: 'account_access',
      label: 'Cloudflare account access',
      status: 'needs_attention',
      summary: `${connectedAccounts.length} Cloudflare account(s) connected, none targeted yet for this app.`,
      detail: 'Select a target Cloudflare account in Guided Onboarding or when deploying.',
      recoveryGuidance: 'Choose a connected account during onboarding or deployment.',
      actionLabel: 'Select Account',
      actionTarget: 'deployments',
    });
  } else {
    items.push({
      pillar: 'account_access',
      label: 'Cloudflare account access',
      status: 'ready',
      summary: `Connected to ${targetedAccounts.map((a) => String(a.alias || a.account_name)).join(', ')}.`,
      detail: 'Target Cloudflare account credentials are active and verified.',
      recoveryGuidance: null,
    });
  }

  // 4. Build readiness
  const manifest = inspectProjectBuildManifest(files, {
    mainModule: normalized.main ?? undefined,
    buildConfig: normalized.build,
    assetsConfig: normalized.assets,
    runnerConfigured: runnerConfig.configured,
  });
  const latestBuild = buildRuns[0] || null;
  if (manifest.blockers.length > 0 || latestBuild?.status === 'failed') {
    items.push({
      pillar: 'build',
      label: 'Build readiness',
      status: 'blocked',
      summary: manifest.blockers[0] || latestBuild?.errorMessage || 'Build blocker detected.',
      detail: manifest.blockers.join(' ') || 'The most recent build run failed.',
      recoveryGuidance: 'Configure an external Build Runner (GitHub Actions or webhook) or upload pre-built Worker modules.',
      actionLabel: 'Open Build Lifecycle',
      actionTarget: 'projects',
    });
  } else if (manifest.readiness === 'needs_runner' || latestBuild?.status === 'runner_unavailable') {
    items.push({
      pillar: 'build',
      label: 'Build readiness',
      status: 'needs_attention',
      summary: 'Project has package dependencies or assets that may require an external build runner.',
      detail: manifest.warnings.join(' ') || 'Direct upload expects bundled Worker files.',
      recoveryGuidance: 'Configure a Build Runner in Projects > Builds or confirm bundled output is uploaded.',
      actionLabel: 'Review Build Plan',
      actionTarget: 'projects',
    });
  } else {
    items.push({
      pillar: 'build',
      label: 'Build readiness',
      status: 'ready',
      summary:
        manifest.readiness === 'runner_ready'
          ? `Build runner ready (${runnerConfig.runnerType}).`
          : 'Pre-built Worker source ready for direct upload.',
      detail: manifest.hasPackageJson
        ? `Detected ${manifest.packageManager} manifest (${Object.keys(manifest.dependencies).length} dependencies).`
        : 'Pure Worker module ready without extra build steps.',
      recoveryGuidance: null,
    });
  }

  // 5. Deployment state
  const latestDeploy = deploymentsRes.results[0] || null;
  if (!latestDeploy && versionsRes.results.length === 0) {
    items.push({
      pillar: 'deployment',
      label: 'Deployment state',
      status: 'not_configured',
      summary: 'This application has not been deployed yet.',
      detail: 'Run Guided Onboarding or One-Click Deploy once configuration and account access are ready.',
      recoveryGuidance: 'Confirm deployment in Guided Onboarding or Releases > Deployments.',
      actionLabel: 'Deploy Application',
      actionTarget: 'deployments',
    });
  } else if (latestDeploy && String(latestDeploy.status) === 'Failed') {
    const translated = translateTechnicalError(latestDeploy.error_message ? String(latestDeploy.error_message) : 'Deployment failed');
    items.push({
      pillar: 'deployment',
      label: 'Deployment state',
      status: 'blocked',
      summary: `Latest deployment failed (${String(latestDeploy.target_script_name)}).`,
      detail: translated?.message || 'Deployment execution failed.',
      recoveryGuidance: translated?.recoverySteps[0] || 'Inspect deployment logs and retry.',
      actionLabel: 'Inspect Deployment',
      actionTarget: 'deployments',
    });
  } else if (latestDeploy && ['Queued', 'Validating', 'Running', 'Retrying'].includes(String(latestDeploy.status))) {
    items.push({
      pillar: 'deployment',
      label: 'Deployment state',
      status: 'needs_attention',
      summary: `Deployment is currently ${String(latestDeploy.status)}.`,
      detail: `Target script "${String(latestDeploy.target_script_name)}" (${String(latestDeploy.environment_name)}).`,
      recoveryGuidance: 'Wait for deployment completion or inspect job logs.',
      actionLabel: 'View Releases',
      actionTarget: 'deployments',
    });
  } else {
    items.push({
      pillar: 'deployment',
      label: 'Deployment state',
      status: 'ready',
      summary: `Active deployment succeeded (${versionsRes.results.length || 1} target(s)).`,
      detail: latestDeploy?.completed_at
        ? `Last deployed at ${String(latestDeploy.completed_at)}.`
        : 'Active deployed version recorded.',
      recoveryGuidance: null,
    });
  }

  // 6. Domain & routing configuration
  const hasWorkersDev =
    versionsRes.results.some((v) => v.workers_dev_subdomain) ||
    deploymentsRes.results.some((d) => Boolean(d.workers_dev_url)) ||
    inventoryRes.results.some((i) => Boolean(i.workers_dev_url) || (i.workers_dev_enabled === 1 && i.workers_dev_subdomain));
  const mappings = domainMappingsRes.results;
  const proxies = proxyMappingsRes.results;

  if (mappings.some((m) => m.status === 'error') || proxies.some((p) => p.health_status === 'unhealthy')) {
    items.push({
      pillar: 'domain_routing',
      label: 'Domain & routing configuration',
      status: 'blocked',
      summary: 'A connected domain mapping or Worker proxy is reporting an error.',
      detail: 'Verify DNS delegation, SSL status, and Cloudflare Worker route settings.',
      recoveryGuidance: 'Open Domains & Routing to run diagnostics and repair routing.',
      actionLabel: 'Manage Domains',
      actionTarget: 'domains',
    });
  } else if (mappings.some((m) => m.status === 'pending' || m.status === 'warning')) {
    items.push({
      pillar: 'domain_routing',
      label: 'Domain & routing configuration',
      status: 'needs_attention',
      summary: 'Custom domain routing is pending DNS verification or zone activation.',
      detail: `Mapping(s): ${mappings.map((m) => String(m.hostname)).join(', ')}.`,
      recoveryGuidance: 'Complete registrar nameserver updates or verify DNS in Domains & Routing.',
      actionLabel: 'Verify Domain',
      actionTarget: 'domains',
    });
  } else if (mappings.some((m) => m.status === 'active') || proxies.some((p) => p.status === 'active') || hasWorkersDev) {
    items.push({
      pillar: 'domain_routing',
      label: 'Domain & routing configuration',
      status: 'ready',
      summary:
        mappings.length > 0
          ? `Custom domain active (${mappings.map((m) => String(m.hostname)).join(', ')}).`
          : proxies.length > 0
            ? `Worker Proxy active (${proxies.map((p) => String(p.public_hostname)).join(', ')}).`
            : 'workers.dev routing available (custom domain optional).',
      detail: 'Application has an addressable HTTPS route.',
      recoveryGuidance: null,
    });
  } else {
    items.push({
      pillar: 'domain_routing',
      label: 'Domain & routing configuration',
      status: 'not_configured',
      summary: 'No custom domain or active workers.dev route configured yet.',
      detail: 'Deploy the Worker to activate a workers.dev URL or connect a custom domain.',
      recoveryGuidance: 'Deploy your app or connect a domain in Domains & Routing.',
      actionLabel: 'Connect Domain',
      actionTarget: 'domains',
    });
  }

  // 7. Security configuration (never report missing external integration as healthy)
  const orgAccessActive = Boolean(
    accessConfigRow?.enabled === 1 && accessConfigRow.team_domain && accessConfigRow.audience_tag
  );
  const verifiedAccessApps = Number(accessVerifiedRow?.cnt ?? 0);
  const orgTurnstileActive = Boolean(
    turnstileConfigRow?.enabled === 1 && turnstileConfigRow.site_key && turnstileConfigRow.encrypted_secret
  );
  const matchingProfiles = mappings
    .map((m) => domainProfilesRes.results.find((dp) => dp.cf_zone_id === String(m.cf_zone_id)))
    .filter((x): x is NonNullable<typeof x> => Boolean(x));
  const sslVerified = matchingProfiles.some((dp) => dp.ssl_available === 1);

  if (accounts.length === 0) {
    items.push({
      pillar: 'security',
      label: 'Security configuration',
      status: 'not_configured',
      summary: 'Security posture requires a connected Cloudflare account.',
      detail: 'External Cloudflare WAF, Access, and Turnstile checks are not yet available.',
      recoveryGuidance: 'Connect a Cloudflare account, then review Edge Security & AI > Security Center.',
      actionLabel: 'Open Security Center',
      actionTarget: 'security_center',
    });
  } else if (orgAccessActive && verifiedAccessApps > 0 && orgTurnstileActive) {
    items.push({
      pillar: 'security',
      label: 'Security configuration',
      status: 'ready',
      summary: 'Zero Trust Access and Turnstile protections are configured.',
      detail: `${verifiedAccessApps} Access app(s) verified and encrypted Turnstile credentials active.`,
      recoveryGuidance: null,
    });
  } else if (sslVerified || orgAccessActive || orgTurnstileActive) {
    items.push({
      pillar: 'security',
      label: 'Security configuration',
      status: 'needs_attention',
      summary: 'Partial security controls configured (review WAF, Access, or Turnstile posture).',
      detail: 'Some edge protections are active while others have not been configured or verified.',
      recoveryGuidance: 'Inspect WAF rules, IP controls, and Zero Trust Access in Security Center.',
      actionLabel: 'Inspect Security Posture',
      actionTarget: 'security_center',
    });
  } else {
    items.push({
      pillar: 'security',
      label: 'Security configuration',
      status: 'verification_unavailable',
      summary: 'Live Cloudflare WAF / Access / Turnstile posture has not been verified for this app.',
      detail: 'ClareOS does not assume edge WAF or Zero Trust protection without live Security Center verification.',
      recoveryGuidance: 'Open Edge Security & AI > Security Center to inspect live WAF, Access, and Turnstile status.',
      actionLabel: 'Verify Security Posture',
      actionTarget: 'security_center',
    });
  }

  // 8. Monitoring & health-check availability
  const checks = healthChecksRes.results.map(mapHealthCheckRow);
  const healthMeta = summarizeHealthStatus(checks);
  const webhooksEnabledCount = Number(alertWebhooksCountRow?.cnt ?? 0);

  if (healthMeta.status === 'succeeded') {
    items.push({
      pillar: 'monitoring_health',
      label: 'Monitoring & health-check availability',
      status: 'ready',
      summary: `Live health check succeeded${checks[0]?.httpStatus ? ` (HTTP ${checks[0].httpStatus})` : ''}.`,
      detail: `${healthMeta.statusExplanation}${webhooksEnabledCount > 0 ? ` ${webhooksEnabledCount} alert webhook(s) enabled.` : ''}`,
      recoveryGuidance: null,
    });
  } else if (healthMeta.status === 'failed') {
    items.push({
      pillar: 'monitoring_health',
      label: 'Monitoring & health-check availability',
      status: 'blocked',
      summary: `Latest website health check failed${checks[0]?.httpStatus ? ` (HTTP ${checks[0].httpStatus})` : ''}.`,
      detail: healthMeta.statusExplanation,
      recoveryGuidance: 'Inspect Diagnostics, confirm the Worker responds without 5xx errors, and re-run the health check.',
      actionLabel: 'Run Health Check',
      actionTarget: 'health',
    });
  } else if (healthMeta.status === 'unavailable') {
    items.push({
      pillar: 'monitoring_health',
      label: 'Monitoring & health-check availability',
      status: 'verification_unavailable',
      summary: 'Website health check could not complete from this environment.',
      detail: healthMeta.statusExplanation,
      recoveryGuidance: 'Verify DNS propagation and outbound network reachability, then retry the health check.',
      actionLabel: 'Retry Health Check',
      actionTarget: 'health',
    });
  } else if (hasWorkersDev || mappings.length > 0 || proxies.length > 0) {
    items.push({
      pillar: 'monitoring_health',
      label: 'Monitoring & health-check availability',
      status: 'needs_attention',
      summary: 'No website health check has been run yet.',
      detail: 'Target URL exists, but HTTPS availability and response time have not been verified yet.',
      recoveryGuidance: 'Click Run Health Check to record real HTTP, SSL, and DNS diagnostics.',
      actionLabel: 'Run Health Check',
      actionTarget: 'health',
    });
  } else {
    items.push({
      pillar: 'monitoring_health',
      label: 'Monitoring & health-check availability',
      status: 'not_configured',
      summary: 'Monitoring and health checks await a deployed URL or domain.',
      detail: `Observability logging is ${wranglerState.normalized.observability_enabled !== false ? 'enabled' : 'disabled'}; ${webhooksEnabledCount} alert webhook(s) active.`,
      recoveryGuidance: 'Deploy the application or connect a domain, then run a health check.',
      actionLabel: 'Deploy First',
      actionTarget: 'deployments',
    });
  }

  const counts = {
    ready: items.filter((i) => i.status === 'ready').length,
    needsAttention: items.filter((i) => i.status === 'needs_attention').length,
    blocked: items.filter((i) => i.status === 'blocked').length,
    notConfigured: items.filter((i) => i.status === 'not_configured').length,
    verificationUnavailable: items.filter((i) => i.status === 'verification_unavailable').length,
    total: items.length,
  };

  let overallStatus: ReadinessStatus = 'ready';
  if (counts.blocked > 0) overallStatus = 'blocked';
  else if (counts.needsAttention > 0) overallStatus = 'needs_attention';
  else if (counts.verificationUnavailable > 0 && counts.ready < 4) overallStatus = 'verification_unavailable';
  else if (counts.notConfigured > 0 && counts.ready < 3) overallStatus = 'not_configured';

  return {
    projectId,
    projectName: wranglerState.project.name,
    environmentName,
    overallStatus,
    checkedAt: new Date().toISOString(),
    counts,
    items,
  };
}

export async function getApplicationHealthSummary(
  env: WorkerEnv,
  organizationId: string,
  projectId: string
): Promise<SiteAppHealthSummary> {
  const project = await env.DB.prepare(
    `SELECT id, slug FROM worker_projects WHERE id = ? AND organization_id = ?`
  )
    .bind(projectId, organizationId)
    .first<{ id: string; slug: string }>();

  if (!project) {
    throw new Error('Application project not found');
  }

  const [checksRes, versionsRes, invRes, domainMappingsRes, proxyMappingsRes, configsRes, latestDeployRes, monitoringConfig, openIncidentRow] =
    await Promise.all([
      env.DB.prepare(
        `SELECT * FROM application_health_checks
         WHERE organization_id = ? AND project_id = ? AND preview_environment_id IS NULL
         ORDER BY checked_at DESC, rowid DESC LIMIT 25`
      )
        .bind(organizationId, projectId)
        .all<Record<string, unknown>>(),
      env.DB.prepare(
        `SELECT dv.cloudflare_account_id, dv.script_name, a.workers_dev_subdomain
         FROM deployment_versions dv
         JOIN cloudflare_accounts a ON a.id = dv.cloudflare_account_id
         WHERE dv.organization_id = ? AND dv.project_id = ? AND dv.is_active = 1
           AND dv.script_name NOT IN (SELECT target_script_name FROM preview_environments WHERE organization_id = ?)`
      )
        .bind(organizationId, projectId, organizationId)
        .all<{ cloudflare_account_id: string; script_name: string; workers_dev_subdomain: string | null }>(),
      env.DB.prepare(
        `SELECT i.cloudflare_account_id, i.script_name, i.workers_dev_url, i.workers_dev_enabled, a.workers_dev_subdomain
         FROM account_worker_inventory i
         JOIN cloudflare_accounts a ON a.id = i.cloudflare_account_id
         WHERE i.organization_id = ? AND i.is_deleted_remote = 0
           AND (i.managed_project_id = ? OR LOWER(i.script_name) = LOWER(?))
           AND i.script_name NOT IN (SELECT target_script_name FROM preview_environments WHERE organization_id = ?)`
      )
        .bind(organizationId, projectId, project.slug, organizationId)
        .all<{
          cloudflare_account_id: string;
          script_name: string;
          workers_dev_url: string | null;
          workers_dev_enabled: number;
          workers_dev_subdomain: string | null;
        }>(),
      env.DB.prepare(
        `SELECT id, hostname, route_pattern, cf_zone_id, cloudflare_account_id, status
         FROM domain_mappings WHERE organization_id = ? AND (project_id = ? OR LOWER(target_script_name) = LOWER(?))`
      )
        .bind(organizationId, projectId, project.slug)
        .all<{
          id: string;
          hostname: string;
          route_pattern: string;
          cf_zone_id: string;
          cloudflare_account_id: string;
          status: string;
        }>(),
      env.DB.prepare(
        `SELECT id, public_hostname, status
         FROM worker_proxy_mappings
         WHERE organization_id = ? AND LOWER(secondary_worker_script_name) = LOWER(?)`
      )
        .bind(organizationId, project.slug)
        .all<{ id: string; public_hostname: string; status: string }>(),
      env.DB.prepare(
        `SELECT routes_json, custom_domains_json FROM worker_configurations
         WHERE organization_id = ? AND project_id = ? AND environment_name = 'production' LIMIT 1`
      )
        .bind(organizationId, projectId)
        .first<{ routes_json: string | null; custom_domains_json: string | null }>(),
      env.DB.prepare(
        `SELECT workers_dev_url, cloudflare_account_id FROM deployments
         WHERE organization_id = ? AND project_id = ? AND workers_dev_url IS NOT NULL
           AND LOWER(environment_name) NOT LIKE 'preview-%'
         ORDER BY created_at DESC LIMIT 1`
      )
        .bind(organizationId, projectId)
        .first<{ workers_dev_url: string; cloudflare_account_id: string }>(),
      getApplicationMonitoringConfig(env, organizationId, projectId),
      env.DB.prepare(
        `SELECT id FROM monitoring_incidents
         WHERE organization_id = ? AND project_id = ? AND status != 'resolved'
         ORDER BY last_seen_at DESC LIMIT 1`
      )
        .bind(organizationId, projectId)
        .first<{ id: string }>()
        .catch(() => null),
    ]);

  const activeIncident = openIncidentRow?.id
    ? await getIncidentById(env, organizationId, openIncidentRow.id)
    : null;

  const cfAccts: Array<{ accountId: string; workersDevUrl: string | null; workersDevEnabled: boolean }> = [];
  for (const v of versionsRes.results) {
    if (v.workers_dev_subdomain) {
      cfAccts.push({
        accountId: v.cloudflare_account_id,
        workersDevUrl: `https://${v.script_name}.${v.workers_dev_subdomain}.workers.dev`,
        workersDevEnabled: true,
      });
    }
  }
  for (const inv of invRes.results) {
    const url =
      inv.workers_dev_url ||
      (inv.workers_dev_enabled === 1 && inv.workers_dev_subdomain
        ? `https://${inv.script_name}.${inv.workers_dev_subdomain}.workers.dev`
        : null);
    if (url) {
      cfAccts.push({
        accountId: inv.cloudflare_account_id,
        workersDevUrl: url,
        workersDevEnabled: inv.workers_dev_enabled === 1,
      });
    }
  }
  if (latestDeployRes?.workers_dev_url) {
    cfAccts.push({
      accountId: latestDeployRes.cloudflare_account_id,
      workersDevUrl: latestDeployRes.workers_dev_url,
      workersDevEnabled: true,
    });
  }

  const candidateUrls = deriveCandidateUrls({
    domainMappings: domainMappingsRes.results,
    proxyMappings: proxyMappingsRes.results,
    cfAccounts: cfAccts,
    configRoutes: safeJsonParse<Array<{ pattern: string; custom_domain?: boolean }>>(configsRes?.routes_json, []),
    configCustomDomains: safeJsonParse<string[]>(configsRes?.custom_domains_json, []),
  });

  const history = checksRes.results.map(mapHealthCheckRow);
  const meta = summarizeHealthStatus(history, candidateUrls.length > 0, monitoringConfig);

  return {
    projectId,
    status: meta.status,
    monitoringState: meta.monitoringState,
    statusLabel: meta.statusLabel,
    statusExplanation: meta.statusExplanation,
    latestCheck: history[0] || null,
    lastSuccessfulCheck: history.find((h) => h.checkStatus === 'succeeded') || null,
    recentFailures: history.filter((h) => h.checkStatus === 'failed').slice(0, 5),
    history,
    candidateUrls,
    monitoringConfig,
    activeIncident,
  };
}

export async function runApplicationHealthCheck(
  env: WorkerEnv,
  params: {
    organizationId: string;
    projectId: string;
    actorUserId: string;
    targetUrl?: string | null;
    sourceType?: 'custom_domain' | 'workers_dev' | 'proxy' | 'route' | 'manual' | null;
    ipAddress?: string | null;
  }
): Promise<{
  check: SiteAppHealthCheckRecord;
  healthSummary: SiteAppHealthSummary;
  incident: MonitoringIncidentRecord | null;
  incidentAction: 'none' | 'opened' | 'updated' | 'recovered';
}> {
  const existingSummary = await getApplicationHealthSummary(env, params.organizationId, params.projectId);
  const monitorCfg = existingSummary.monitoringConfig;

  let chosenUrl = params.targetUrl?.trim() || '';
  let chosenSourceType: SiteAppHealthCheckRecord['sourceType'] = params.sourceType || 'manual';
  let matchedCandidate: SiteAppCandidateUrl | undefined;

  if (!chosenUrl) {
    if (monitorCfg?.targetUrl) {
      chosenUrl = monitorCfg.targetUrl;
      chosenSourceType = monitorCfg.sourceType;
      matchedCandidate = existingSummary.candidateUrls.find(
        (c) => c.url.replace(/\/+$/, '').toLowerCase() === chosenUrl.replace(/\/+$/, '').toLowerCase()
      );
    } else {
      matchedCandidate = existingSummary.candidateUrls[0];
      if (!matchedCandidate) {
        throw new Error(
          'No deployed Worker URL or custom domain is configured for this application yet. Deploy the application or specify a public HTTPS URL.'
        );
      }
      chosenUrl = matchedCandidate.url;
      chosenSourceType = matchedCandidate.sourceType;
    }
  } else {
    matchedCandidate = existingSummary.candidateUrls.find(
      (c) => c.url.replace(/\/+$/, '').toLowerCase() === chosenUrl.replace(/\/+$/, '').toLowerCase()
    );
    if (!params.sourceType && matchedCandidate) {
      chosenSourceType = matchedCandidate.sourceType;
    }
  }

  const probe = await executeWebsiteHealthProbe(env, {
    organizationId: params.organizationId,
    projectId: params.projectId,
    targetUrl: chosenUrl,
    sourceType: chosenSourceType,
    expectedStatusMin: monitorCfg ? monitorCfg.expectedStatusMin : 200,
    expectedStatusMax: monitorCfg ? monitorCfg.expectedStatusMax : 499,
    expectedBodySubstring: monitorCfg?.expectedBodySubstring ?? null,
    latencyDegradedMs: monitorCfg?.latencyDegradedMs ?? 2500,
    accountId: matchedCandidate?.accountId ?? null,
    zoneId: matchedCandidate?.zoneId ?? null,
    mappingId: matchedCandidate?.mappingId ?? null,
    isScheduled: false,
    checkedBy: params.actorUserId,
  });

  const outcome = await recordProbeOutcomeIntoMonitorAndIncidents(env, {
    organizationId: params.organizationId,
    projectId: params.projectId,
    probe,
    actorUserId: params.actorUserId,
  });

  await recordAuditLog(env, {
    organizationId: params.organizationId,
    actorUserId: params.actorUserId,
    action: 'site_app.health_checked',
    resourceType: 'worker_project',
    resourceId: params.projectId,
    status: probe.checkStatus === 'succeeded' ? 'success' : 'failure',
    ipAddress: params.ipAddress ?? undefined,
    details: {
      projectId: params.projectId,
      targetUrl: probe.targetUrl,
      sourceType: chosenSourceType,
      checkStatus: probe.checkStatus,
      monitoringState: probe.monitoringState,
      httpStatus: probe.httpStatus,
      responseTimeMs: probe.responseTimeMs,
    },
  });

  const insertedCheck: SiteAppHealthCheckRecord = {
    id: probe.id,
    projectId: probe.projectId,
    targetUrl: probe.targetUrl,
    sourceType: probe.sourceType,
    checkStatus: probe.checkStatus,
    httpStatus: probe.httpStatus,
    responseTimeMs: probe.responseTimeMs,
    sslStatus: probe.sslStatus,
    dnsStatus: probe.dnsStatus,
    routeStatus: probe.routeStatus,
    errorMessage: probe.errorMessage,
    diagnostics: probe.diagnostics,
    isScheduled: false,
    degradedReason: probe.degradedReason,
    tlsExpiresAt: probe.tlsExpiresAt,
    tlsIssuer: probe.tlsIssuer,
    responseBytesRead: probe.responseBytesRead,
    checkedBy: params.actorUserId,
    checkedAt: probe.checkedAt,
  };

  const healthSummary = await getApplicationHealthSummary(env, params.organizationId, params.projectId);
  return {
    check: insertedCheck,
    healthSummary,
    incident: outcome.incident,
    incidentAction: outcome.incidentAction,
  };
}

function computeOnboardingStepStatuses(input: {
  projectId: string | null;
  hasGit: boolean;
  hasSelectedAccount: boolean;
  configStatus: ReadinessStatus;
  bindingStatus: ReadinessStatus;
  hasBindings: boolean;
  hasRouting: boolean;
  readinessBlocked: boolean;
  buildReady: boolean;
  hasPlanReviewed: boolean;
  deployStatusStr: string;
  hasDeployedOnce: boolean;
  healthStatus: WebsiteHealthStatus;
  onboardingRecord: SiteAppOnboardingRecord | null;
}): {
  effectiveStatus: OnboardingWorkflowStatus;
  suggestedNextStep: number;
  completedCount: number;
  steps: SiteAppOnboardingStep[];
} {
  const skipped = new Set<OnboardingStepKey>(input.onboardingRecord?.skippedSteps || []);
  const stepData = input.onboardingRecord?.stepData || {};
  const lastErrTranslated = input.onboardingRecord?.lastErrorTranslated || null;

  const steps: SiteAppOnboardingStep[] = ONBOARDING_STEP_DEFINITIONS.map((def) => {
    let status: OnboardingStepState = def.required ? 'required' : 'optional';
    let detail = def.description;
    let plainLanguageError: string | null = null;
    let recoveryGuidance: string[] = [];

    switch (def.key) {
      case 'create_connect_app':
        if (input.projectId) {
          status = 'completed';
          detail = 'Application project created and linked in ClareOS.';
        } else {
          status = 'in_progress';
          detail = 'Create a new Worker project or connect an existing Cloudflare Worker.';
        }
        break;
      case 'git_repository':
        if (input.hasGit || stepData.gitRepoFullName) {
          status = 'completed';
          detail = stepData.gitRepoFullName
            ? `Connected repository ${String(stepData.gitRepoFullName)}.`
            : 'GitHub repository / auto-deploy connected.';
        } else if (skipped.has('git_repository') || stepData.skipGit) {
          status = 'skipped';
          detail = 'Skipped — managing source files directly in ClareOS IDE.';
        } else if (input.hasDeployedOnce) {
          status = 'optional';
          detail = 'Optional: connect a GitHub repository anytime for automated deploys.';
        }
        break;
      case 'cloudflare_account':
        if (input.hasSelectedAccount) {
          status = 'completed';
          detail = 'Connected Cloudflare account selected.';
        } else if (input.projectId) {
          status = 'required';
          detail = 'Select a connected Cloudflare account to host this application.';
        }
        break;
      case 'inspect_config':
        if (!input.projectId) {
          status = 'required';
        } else if (input.configStatus === 'blocked') {
          status = 'blocked';
          detail = 'Configuration has validation errors that must be resolved.';
          plainLanguageError = 'Wrangler configuration or entry module validation failed.';
          recoveryGuidance = ['Open Projects > Wrangler Configuration and ensure your main module & compatibility date are valid.'];
        } else if (input.hasDeployedOnce || stepData.configInspected || input.configStatus === 'ready') {
          status = 'completed';
          detail = 'Configuration validated (entry module and compatibility settings verified).';
        }
        break;
      case 'resources_bindings':
        if (!input.projectId) {
          status = 'optional';
        } else if (input.bindingStatus === 'blocked') {
          status = 'blocked';
          detail = 'One or more resource bindings are missing a linked Cloudflare resource.';
          plainLanguageError = 'Required resource bindings do not have Cloudflare resource IDs linked yet.';
          recoveryGuidance = ['Link an existing D1/KV/R2/Queue resource or run Provision Missing Resources.'];
        } else if (skipped.has('resources_bindings') || (!input.hasBindings && (input.hasDeployedOnce || stepData.bindingsReviewed))) {
          status = input.hasBindings ? 'completed' : 'skipped';
          detail = input.hasBindings ? 'All bindings configured.' : 'Stateless app — no external bindings required.';
        } else if (input.bindingStatus === 'ready' && (input.hasBindings || stepData.bindingsReviewed)) {
          status = 'completed';
          detail = input.hasBindings ? 'Bindings and secrets configured.' : 'Confirmed stateless (no external bindings).';
        }
        break;
      case 'domain_routing':
        if (input.hasRouting) {
          status = 'completed';
          detail = 'Domain or workers.dev route configured for traffic.';
        } else if (skipped.has('domain_routing') || stepData.domainChoice === 'workers_dev') {
          status = stepData.domainChoice === 'workers_dev' ? 'completed' : 'skipped';
          detail =
            stepData.domainChoice === 'workers_dev'
              ? 'Using Cloudflare workers.dev URL (custom domain optional).'
              : 'Skipped custom domain setup for now.';
        }
        break;
      case 'validate_readiness':
        if (!input.projectId) {
          status = 'required';
        } else if (input.readinessBlocked) {
          status = 'blocked';
          detail = 'Readiness check found blocking issues in configuration, bindings, or account access.';
          plainLanguageError = 'Resolve blocked prerequisites above before deploying.';
          recoveryGuidance = ['Check Configuration, Bindings, and Cloudflare Account Access steps.'];
        } else if (stepData.readinessValidated || input.hasDeployedOnce) {
          status = 'completed';
          detail = 'Configuration and deployment readiness checks passed.';
        }
        break;
      case 'review_plan':
        if (!input.projectId) {
          status = 'required';
        } else if (!input.buildReady && !stepData.planReviewed && !input.hasDeployedOnce) {
          status = 'required';
          detail = 'Review build warnings and deployment targets before launching.';
        } else if (input.hasPlanReviewed) {
          status = 'completed';
          detail = 'Build & deployment plan reviewed.';
        }
        break;
      case 'confirm_deployment':
        if (input.deployStatusStr === 'Failed') {
          status = 'blocked';
          detail = 'The most recent deployment failed.';
          plainLanguageError = lastErrTranslated?.message || 'Deployment execution failed.';
          recoveryGuidance = lastErrTranslated?.recoverySteps || ['Review deployment error logs and retry.'];
        } else if (['Queued', 'Validating', 'Running', 'Retrying'].includes(input.deployStatusStr)) {
          status = 'in_progress';
          detail = `Deployment is currently ${input.deployStatusStr}.`;
        } else if (input.hasDeployedOnce) {
          status = 'completed';
          detail = 'Application deployed to Cloudflare Workers.';
        }
        break;
      case 'verify_deployment':
        if (input.healthStatus === 'succeeded') {
          status = 'completed';
          detail = 'Live HTTPS health check succeeded.';
        } else if (input.healthStatus === 'failed') {
          status = 'blocked';
          detail = 'Live website health check failed.';
          plainLanguageError = 'The deployed URL returned an error during verification.';
          recoveryGuidance = ['Inspect error details in Website Health & Diagnostics and redeploy if needed.'];
        } else if (input.healthStatus === 'unavailable') {
          status = 'unverified';
          detail = 'Verification could not reach the endpoint from this environment.';
        } else if (skipped.has('verify_deployment')) {
          status = 'skipped';
          detail = 'Skipped live health check verification.';
        } else if (input.hasDeployedOnce) {
          status = 'unverified';
          detail = 'Deployed, awaiting live website health verification.';
        } else {
          status = 'unverified';
          detail = 'Available after deployment completes.';
        }
        break;
    }

    return {
      stepNumber: def.stepNumber,
      key: def.key,
      title: def.title,
      description: def.description,
      required: def.required,
      status,
      detail,
      plainLanguageError,
      recoveryGuidance,
    };
  });

  const completedCount = steps.filter((s) => s.status === 'completed' || s.status === 'skipped').length;
  const firstIncomplete = steps.find((s) => s.status !== 'completed' && s.status !== 'skipped');
  const suggestedNextStep = firstIncomplete ? firstIncomplete.stepNumber : 10;

  let effectiveStatus: OnboardingWorkflowStatus = input.onboardingRecord?.status || 'in_progress';
  if (!firstIncomplete || (input.onboardingRecord?.status === 'completed')) {
    effectiveStatus = 'completed';
  } else if (input.onboardingRecord?.status === 'paused') {
    effectiveStatus = 'paused';
  } else if (input.hasDeployedOnce && input.healthStatus === 'succeeded' && !input.readinessBlocked) {
    effectiveStatus = 'completed';
  } else {
    effectiveStatus = 'in_progress';
  }

  return {
    effectiveStatus,
    suggestedNextStep,
    completedCount,
    steps,
  };
}

export async function getProjectOnboardingState(
  env: WorkerEnv,
  organizationId: string,
  projectId: string
): Promise<SiteAppOnboardingSnapshot> {
  const [recordRow, readiness, healthSummary, gitRow, versionsRes, deploymentsRes] = await Promise.all([
    env.DB.prepare(
      `SELECT * FROM application_onboarding_states WHERE organization_id = ? AND project_id = ? LIMIT 1`
    )
      .bind(organizationId, projectId)
      .first<Record<string, unknown>>(),
    evaluateApplicationReadiness(env, organizationId, projectId),
    getApplicationHealthSummary(env, organizationId, projectId),
    env.DB.prepare(`SELECT id FROM project_git_triggers WHERE organization_id = ? AND project_id = ? LIMIT 1`)
      .bind(organizationId, projectId)
      .first<{ id: string }>(),
    env.DB.prepare(
      `SELECT id FROM deployment_versions WHERE organization_id = ? AND project_id = ? AND is_active = 1
         AND script_name NOT IN (SELECT target_script_name FROM preview_environments WHERE organization_id = ?) LIMIT 1`
    )
      .bind(organizationId, projectId, organizationId)
      .first<{ id: string }>(),
    env.DB.prepare(
      `SELECT status FROM deployments WHERE organization_id = ? AND project_id = ? AND LOWER(environment_name) NOT LIKE 'preview-%' ORDER BY created_at DESC LIMIT 1`
    )
      .bind(organizationId, projectId)
      .first<{ status: string }>(),
  ]);

  const bindingsCount = await env.DB.prepare(
    `SELECT COUNT(*) AS cnt FROM worker_bindings WHERE organization_id = ? AND project_id = ? AND LOWER(environment_name) NOT LIKE 'preview-%'`
  )
    .bind(organizationId, projectId)
    .first<{ cnt: number }>();

  const onboardingRecord = recordRow ? mapOnboardingRow(recordRow) : null;
  const itemByPillar = new Map(readiness.items.map((i) => [i.pillar, i]));

  const computed = computeOnboardingStepStatuses({
    projectId,
    hasGit: Boolean(gitRow),
    hasSelectedAccount:
      itemByPillar.get('account_access')?.status === 'ready' ||
      Boolean(onboardingRecord?.stepData?.targetAccountId),
    configStatus: itemByPillar.get('configuration')?.status || 'ready',
    bindingStatus: itemByPillar.get('bindings')?.status || 'ready',
    hasBindings: Number(bindingsCount?.cnt ?? 0) > 0,
    hasRouting:
      healthSummary.candidateUrls.length > 0 ||
      Boolean(onboardingRecord?.stepData?.domainChoice),
    readinessBlocked: readiness.counts.blocked > 0,
    buildReady: itemByPillar.get('build')?.status === 'ready',
    hasPlanReviewed:
      Boolean(onboardingRecord?.stepData?.planReviewed) || Boolean(deploymentsRes || versionsRes),
    deployStatusStr: deploymentsRes?.status || 'Not deployed',
    hasDeployedOnce: deploymentsRes?.status === 'Success' || Boolean(versionsRes),
    healthStatus: healthSummary.status,
    onboardingRecord,
  });

  return {
    record: onboardingRecord,
    effectiveStatus: computed.effectiveStatus,
    suggestedNextStep: computed.suggestedNextStep,
    completedCount: computed.completedCount,
    totalSteps: ONBOARDING_STEP_DEFINITIONS.length,
    steps: computed.steps,
  };
}

export async function listOnboardingStates(
  env: WorkerEnv,
  organizationId: string
): Promise<SiteAppOnboardingRecord[]> {
  const rows = await env.DB.prepare(
    `SELECT * FROM application_onboarding_states WHERE organization_id = ? ORDER BY updated_at DESC`
  )
    .bind(organizationId)
    .all<Record<string, unknown>>();
  return rows.results.map(mapOnboardingRow);
}

const REQUIRED_STEP_KEYS = new Set<OnboardingStepKey>(
  ONBOARDING_STEP_DEFINITIONS.filter((s) => s.required).map((s) => s.key)
);

export async function upsertOnboardingState(
  env: WorkerEnv,
  params: {
    id?: string | null;
    organizationId: string;
    projectId?: string | null;
    appName?: string | null;
    status: OnboardingWorkflowStatus;
    currentStep: number;
    skippedSteps?: OnboardingStepKey[];
    stepData?: Record<string, unknown>;
    lastError?: string | null;
    actorUserId: string;
    ipAddress?: string | null;
  }
): Promise<SiteAppOnboardingRecord> {
  const skipped = (params.skippedSteps || []).filter((k) => !REQUIRED_STEP_KEYS.has(k));
  if ((params.skippedSteps || []).some((k) => REQUIRED_STEP_KEYS.has(k))) {
    throw new Error('Required onboarding steps cannot be skipped.');
  }

  if (params.projectId) {
    const project = await env.DB.prepare(
      `SELECT id, name FROM worker_projects WHERE id = ? AND organization_id = ?`
    )
      .bind(params.projectId, params.organizationId)
      .first<{ id: string; name: string }>();
    if (!project) {
      throw new Error('Project not found in organization');
    }
  }

  const existing = params.id
    ? await env.DB.prepare(
        `SELECT * FROM application_onboarding_states WHERE id = ? AND organization_id = ?`
      )
        .bind(params.id, params.organizationId)
        .first<Record<string, unknown>>()
    : params.projectId
      ? await env.DB.prepare(
          `SELECT * FROM application_onboarding_states WHERE organization_id = ? AND project_id = ?`
        )
          .bind(params.organizationId, params.projectId)
          .first<Record<string, unknown>>()
      : null;

  const now = new Date().toISOString();
  const clampedStep = Math.max(1, Math.min(10, Math.round(params.currentStep)));
  const completedAt =
    params.status === 'completed' ? (existing?.completed_at ? String(existing.completed_at) : now) : null;
  const mergedStepData = {
    ...(existing ? safeJsonParse<Record<string, unknown>>(existing.step_data_json as string | null, {}) : {}),
    ...(params.stepData || {}),
  };

  let targetId = existing ? String(existing.id) : params.id || generateUuid();

  if (existing) {
    await env.DB.prepare(
      `UPDATE application_onboarding_states SET
        project_id = COALESCE(?, project_id),
        app_name = COALESCE(?, app_name),
        status = ?,
        current_step = ?,
        skipped_steps_json = ?,
        step_data_json = ?,
        last_error = ?,
        updated_by = ?,
        updated_at = ?,
        completed_at = ?
       WHERE id = ? AND organization_id = ?`
    )
      .bind(
        params.projectId ?? null,
        params.appName ?? null,
        params.status,
        clampedStep,
        JSON.stringify(skipped),
        redactSecrets(JSON.stringify(mergedStepData)).slice(0, 16000),
        params.lastError ? redactSecrets(params.lastError).slice(0, 2000) : null,
        params.actorUserId,
        now,
        completedAt,
        targetId,
        params.organizationId
      )
      .run();
  } else {
    await env.DB.prepare(
      `INSERT INTO application_onboarding_states (
        id, organization_id, project_id, app_name, status, current_step,
        skipped_steps_json, step_data_json, last_error, created_by, updated_by,
        created_at, updated_at, completed_at
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
    )
      .bind(
        targetId,
        params.organizationId,
        params.projectId ?? null,
        params.appName ?? null,
        params.status,
        clampedStep,
        JSON.stringify(skipped),
        redactSecrets(JSON.stringify(mergedStepData)).slice(0, 16000),
        params.lastError ? redactSecrets(params.lastError).slice(0, 2000) : null,
        params.actorUserId,
        params.actorUserId,
        now,
        now,
        completedAt
      )
      .run();
  }

  await recordAuditLog(env, {
    organizationId: params.organizationId,
    actorUserId: params.actorUserId,
    action: 'site_app.onboarding_updated',
    resourceType: params.projectId ? 'worker_project' : 'application_onboarding',
    resourceId: params.projectId || targetId,
    status: 'success',
    ipAddress: params.ipAddress ?? undefined,
    details: {
      onboardingId: targetId,
      projectId: params.projectId ?? null,
      status: params.status,
      currentStep: clampedStep,
    },
  });

  const saved = await env.DB.prepare(
    `SELECT * FROM application_onboarding_states WHERE id = ? AND organization_id = ?`
  )
    .bind(targetId, params.organizationId)
    .first<Record<string, unknown>>();

  return mapOnboardingRow(saved!);
}

export async function deleteOnboardingState(
  env: WorkerEnv,
  organizationId: string,
  onboardingId: string
): Promise<boolean> {
  const res = await env.DB.prepare(
    `DELETE FROM application_onboarding_states WHERE id = ? AND organization_id = ?`
  )
    .bind(onboardingId, organizationId)
    .run();
  return Number(res.meta?.changes ?? 0) > 0;
}

export async function connectInventoryWorkerAsProject(
  env: WorkerEnv,
  params: {
    organizationId: string;
    inventoryId: string;
    projectName?: string | null;
    actorUserId: string;
    ipAddress?: string | null;
  }
): Promise<{ projectId: string; projectSlug: string; projectName: string }> {
  const inv = await env.DB.prepare(
    `SELECT i.*, a.account_name
     FROM account_worker_inventory i
     JOIN cloudflare_accounts a ON a.id = i.cloudflare_account_id
     WHERE i.id = ? AND i.organization_id = ? AND i.is_deleted_remote = 0`
  )
    .bind(params.inventoryId, params.organizationId)
    .first<Record<string, unknown>>();

  if (!inv) {
    throw new Error('Synced Cloudflare Worker not found in your organization');
  }

  if (inv.managed_project_id) {
    const existingProj = await env.DB.prepare(
      `SELECT id, slug, name FROM worker_projects WHERE id = ? AND organization_id = ?`
    )
      .bind(String(inv.managed_project_id), params.organizationId)
      .first<{ id: string; slug: string; name: string }>();
    if (existingProj) {
      return {
        projectId: existingProj.id,
        projectSlug: existingProj.slug,
        projectName: existingProj.name,
      };
    }
  }

  const scriptName = String(inv.script_name);
  const name = (params.projectName || scriptName).trim();
  const baseSlug =
    scriptName
      .toLowerCase()
      .replace(/[^a-z0-9-]+/g, '-')
      .replace(/^-+|-+$/g, '')
      .slice(0, 56) || 'worker-app';

  const existingBySlug = await env.DB.prepare(
    `SELECT id, slug, name FROM worker_projects WHERE organization_id = ? AND LOWER(slug) = LOWER(?)`
  )
    .bind(params.organizationId, baseSlug)
    .first<{ id: string; slug: string; name: string }>();

  let projectId: string;
  let finalSlug: string;
  let finalName: string;

  if (existingBySlug) {
    projectId = existingBySlug.id;
    finalSlug = existingBySlug.slug;
    finalName = existingBySlug.name;
  } else {
    projectId = generateUuid();
    finalSlug = baseSlug;
    finalName = name;
    const compatDate = inv.compatibility_date ? String(inv.compatibility_date) : '2026-01-01';
    const compatFlagsJson = String(inv.compatibility_flags_json || '[]');
    const now = new Date().toISOString();

    await env.DB.prepare(
      `INSERT INTO worker_projects (
        id, organization_id, name, slug, description, main_module,
        compatibility_date, compatibility_flags_json, observability_enabled,
        created_by, created_at, updated_at
      ) VALUES (?, ?, ?, ?, ?, 'src/index.ts', ?, ?, 1, ?, ?, ?)`
    )
      .bind(
        projectId,
        params.organizationId,
        finalName,
        finalSlug,
        `Connected from Cloudflare Worker "${scriptName}" (${String(inv.account_name)}).`,
        /^\d{4}-\d{2}-\d{2}$/.test(compatDate) ? compatDate : '2026-01-01',
        compatFlagsJson,
        params.actorUserId,
        now,
        now
      )
      .run();

    const starterCode = `// Connected to existing Cloudflare Worker "${scriptName}"\nexport default {\n  async fetch(request: Request): Promise<Response> {\n    return Response.json({ service: "${scriptName.replace(/"/g, '')}", ok: true, url: request.url });\n  },\n};\n`;
    const r2Key = `orgs/${params.organizationId}/projects/${projectId}/files/src/index.ts`;
    await getSourceBucket(env)
      .put(r2Key, starterCode, {
        httpMetadata: { contentType: 'application/typescript' },
      })
      .catch(() => undefined);

    const { sha256Hex } = await import('../crypto');
    await env.DB.prepare(
      `INSERT INTO project_files (
        id, organization_id, project_id, file_path, content_type,
        size_bytes, checksum_sha256, content_text, r2_key, created_at, updated_at
      ) VALUES (?, ?, ?, 'src/index.ts', 'application/typescript', ?, ?, ?, ?, ?, ?)`
    )
      .bind(
        generateUuid(),
        params.organizationId,
        projectId,
        new TextEncoder().encode(starterCode).length,
        sha256Hex(starterCode),
        starterCode,
        r2Key,
        now,
        now
      )
      .run();
  }

  await env.DB.prepare(
    `UPDATE account_worker_inventory SET managed_project_id = ?, updated_at = ? WHERE id = ? AND organization_id = ?`
  )
    .bind(projectId, new Date().toISOString(), String(inv.id), params.organizationId)
    .run();

  await recordAuditLog(env, {
    organizationId: params.organizationId,
    actorUserId: params.actorUserId,
    action: 'site_app.worker_connected',
    resourceType: 'worker_project',
    resourceId: projectId,
    status: 'success',
    ipAddress: params.ipAddress ?? undefined,
    details: {
      inventoryId: String(inv.id),
      scriptName,
      accountId: String(inv.cloudflare_account_id),
    },
  });

  return { projectId, projectSlug: finalSlug, projectName: finalName };
}

export async function getApplicationActivity(
  env: WorkerEnv,
  auth: AuthContext,
  projectId: string,
  limit = 60
): Promise<{
  events: SiteAppActivityEvent[];
  auditIncluded: boolean;
}> {
  const project = await env.DB.prepare(
    `SELECT id, name, slug, created_at FROM worker_projects WHERE id = ? AND organization_id = ?`
  )
    .bind(projectId, auth.organizationId)
    .first<{ id: string; name: string; slug: string; created_at: string }>();

  if (!project) {
    throw new Error('Application project not found');
  }

  const auditIncluded = hasPermission(auth, 'audit.read');
  const cappedLimit = Math.max(10, Math.min(200, limit));

  const [
    deploymentsRes,
    provRunsRes,
    buildRunsRes,
    gitDeliveriesRes,
    domainMappingsRes,
    healthChecksRes,
    installationEventsRes,
    auditRes,
  ] = await Promise.all([
    env.DB.prepare(
      `SELECT d.id, d.target_script_name, d.environment_name, d.mode, d.status, d.error_message,
              d.duration_ms, d.cf_version_id, d.created_at, d.completed_at, a.account_name
       FROM deployments d
       JOIN cloudflare_accounts a ON a.id = d.cloudflare_account_id
       WHERE d.organization_id = ? AND d.project_id = ? AND LOWER(d.environment_name) NOT LIKE 'preview-%'
       ORDER BY d.created_at DESC LIMIT 30`
    )
      .bind(auth.organizationId, projectId)
      .all<Record<string, unknown>>(),
    env.DB.prepare(
      `SELECT pr.id, pr.environment_name, pr.status, pr.results_json, pr.created_at, pr.completed_at, a.account_name
       FROM deployment_provisioning_runs pr
       JOIN cloudflare_accounts a ON a.id = pr.cloudflare_account_id
       WHERE pr.organization_id = ? AND pr.project_id = ? AND LOWER(pr.environment_name) NOT LIKE 'preview-%'
       ORDER BY pr.created_at DESC LIMIT 20`
    )
      .bind(auth.organizationId, projectId)
      .all<Record<string, unknown>>(),
    env.DB.prepare(
      `SELECT id, environment_name, runner_type, status, build_command, error_message, created_at, completed_at
       FROM project_build_runs
       WHERE organization_id = ? AND project_id = ? AND LOWER(environment_name) NOT LIKE 'preview-%'
       ORDER BY created_at DESC LIMIT 20`
    )
      .bind(auth.organizationId, projectId)
      .all<Record<string, unknown>>(),
    env.DB.prepare(
      `SELECT gd.id, gd.event_type, gd.branch, gd.commit_sha, gd.status, gd.error_message, gd.created_at, gt.repo_full_name
       FROM git_webhook_deliveries gd
       JOIN project_git_triggers gt ON gt.id = gd.trigger_id
       WHERE gd.organization_id = ? AND gt.project_id = ?
       ORDER BY gd.created_at DESC LIMIT 20`
    )
      .bind(auth.organizationId, projectId)
      .all<Record<string, unknown>>(),
    env.DB.prepare(
      `SELECT id, hostname, route_pattern, destination_type, status, created_at, updated_at, last_verified_at
       FROM domain_mappings
       WHERE organization_id = ? AND (project_id = ? OR LOWER(target_script_name) = LOWER(?))
       ORDER BY updated_at DESC LIMIT 20`
    )
      .bind(auth.organizationId, projectId, project.slug)
      .all<Record<string, unknown>>(),
    env.DB.prepare(
      `SELECT id, target_url, source_type, check_status, http_status, response_time_ms, error_message, checked_at
       FROM application_health_checks
       WHERE organization_id = ? AND project_id = ? AND preview_environment_id IS NULL
       ORDER BY checked_at DESC, rowid DESC LIMIT 20`
    )
      .bind(auth.organizationId, projectId)
      .all<Record<string, unknown>>(),
    env.DB.prepare(
      `SELECT e.id, e.installation_id, e.event_type, e.status, e.summary, e.details_json, e.created_at
       FROM application_installation_events e
       JOIN application_installations i ON i.id = e.installation_id
       WHERE e.organization_id = ? AND i.project_id = ?
       ORDER BY e.created_at DESC LIMIT 30`
    )
      .bind(auth.organizationId, projectId)
      .all<Record<string, unknown>>()
      .catch(() => ({ results: [] as Record<string, unknown>[] })),
    auditIncluded
      ? env.DB.prepare(
          `SELECT l.id, l.action, l.resource_type, l.resource_id, l.status, l.details_json, l.created_at,
                  u.full_name AS actor_name, u.email AS actor_email
           FROM audit_logs l
           LEFT JOIN users u ON u.id = l.actor_user_id
           WHERE l.organization_id = ?
           ORDER BY l.created_at DESC LIMIT 150`
        )
          .bind(auth.organizationId)
          .all<Record<string, unknown>>()
      : Promise.resolve({ results: [] as Record<string, unknown>[] }),
  ]);

  const events: SiteAppActivityEvent[] = [];

  for (const ie of installationEventsRes.results) {
    const st = String(ie.status || 'info') as SiteAppActivityEvent['status'];
    events.push({
      id: `inst:${String(ie.id)}`,
      timestamp: String(ie.created_at),
      category: 'application',
      action: String(ie.event_type),
      title: `Guided install · ${String(ie.event_type).replace(/\./g, ' ')}`,
      summary: redactSecrets(String(ie.summary || '')),
      status: ['success', 'warning', 'error', 'info'].includes(st) ? st : 'info',
      actorName: null,
      actorEmail: null,
      sourceType: 'application_installation_events',
      metadata: safeJsonParse<Record<string, unknown>>(ie.details_json as string | null, {}),
    });
  }

  for (const d of deploymentsRes.results) {
    const statusStr = String(d.status);
    const errMsg = d.error_message ? redactSecrets(String(d.error_message)) : null;
    events.push({
      id: `dep:${String(d.id)}`,
      timestamp: String(d.completed_at || d.created_at),
      category: 'deployment',
      action: `deployment.${statusStr.toLowerCase()}`,
      title: `Deployment ${statusStr} · ${String(d.target_script_name)}`,
      summary:
        errMsg ||
        `Target ${String(d.account_name)} (${String(d.environment_name)} · ${String(d.mode)})${d.duration_ms != null ? ` in ${String(d.duration_ms)}ms` : ''}.`,
      status:
        statusStr === 'Success'
          ? 'success'
          : statusStr === 'Failed'
            ? 'error'
            : statusStr === 'Cancelled'
              ? 'warning'
              : 'info',
      actorName: null,
      actorEmail: null,
      sourceType: 'deployments',
      metadata: {
        environmentName: d.environment_name,
        cfVersionId: d.cf_version_id,
      },
    });
  }

  for (const pr of provRunsRes.results) {
    const st = String(pr.status);
    const resObj = safeJsonParse<{ created?: unknown[]; existingLinked?: unknown[]; error?: string }>(
      pr.results_json as string | null,
      {}
    );
    events.push({
      id: `prov:${String(pr.id)}`,
      timestamp: String(pr.completed_at || pr.created_at),
      category: 'resources',
      action: `provisioning.${st}`,
      title: `Resource provisioning ${st} · ${String(pr.account_name)}`,
      summary:
        resObj.error ||
        `${Array.isArray(resObj.created) ? resObj.created.length : 0} created, ${Array.isArray(resObj.existingLinked) ? resObj.existingLinked.length : 0} linked (${String(pr.environment_name)}).`,
      status: st === 'completed' ? 'success' : st === 'failed' ? 'error' : 'info',
      actorName: null,
      actorEmail: null,
      sourceType: 'deployment_provisioning_runs',
      metadata: { environmentName: pr.environment_name },
    });
  }

  for (const br of buildRunsRes.results) {
    const st = String(br.status);
    events.push({
      id: `build:${String(br.id)}`,
      timestamp: String(br.completed_at || br.created_at),
      category: 'build',
      action: `build.${st}`,
      title: `Build ${st} (${String(br.runner_type)})`,
      summary: br.error_message
        ? redactSecrets(String(br.error_message))
        : `${br.build_command ? `Command: ${String(br.build_command)}` : 'Build step'} · env ${String(br.environment_name)}`,
      status: st === 'succeeded' ? 'success' : st === 'failed' ? 'error' : st === 'runner_unavailable' ? 'warning' : 'info',
      actorName: null,
      actorEmail: null,
      sourceType: 'project_build_runs',
      metadata: { environmentName: br.environment_name },
    });
  }

  for (const gd of gitDeliveriesRes.results) {
    const st = String(gd.status);
    events.push({
      id: `git:${String(gd.id)}`,
      timestamp: String(gd.created_at),
      category: 'git',
      action: `git.${String(gd.event_type)}`,
      title: `Git ${String(gd.event_type)} (${String(gd.repo_full_name)})`,
      summary: gd.error_message
        ? redactSecrets(String(gd.error_message))
        : `Branch ${String(gd.branch || 'main')}${gd.commit_sha ? ` · ${String(gd.commit_sha).slice(0, 7)}` : ''} · ${st}`,
      status: st === 'deployed' || st === 'processed' || st === 'triggered' ? 'success' : st === 'failed' || st === 'rejected' ? 'error' : 'info',
      actorName: null,
      actorEmail: null,
      sourceType: 'git_webhook_deliveries',
      metadata: { branch: gd.branch, commitSha: gd.commit_sha },
    });
  }

  for (const dm of domainMappingsRes.results) {
    const st = String(dm.status);
    events.push({
      id: `dom:${String(dm.id)}`,
      timestamp: String(dm.last_verified_at || dm.updated_at || dm.created_at),
      category: 'domain',
      action: `domain.${st}`,
      title: `Domain mapping ${String(dm.hostname)}`,
      summary: `${dm.route_pattern ? `${String(dm.route_pattern)} · ` : ''}Status: ${st}`,
      status: st === 'active' ? 'success' : st === 'error' ? 'error' : 'warning',
      actorName: null,
      actorEmail: null,
      sourceType: 'domain_mappings',
      metadata: { hostname: dm.hostname },
    });
  }

  for (const hc of healthChecksRes.results) {
    const st = String(hc.check_status);
    events.push({
      id: `hc:${String(hc.id)}`,
      timestamp: String(hc.checked_at),
      category: 'health',
      action: `health.${st}`,
      title: `Website health check ${st === 'succeeded' ? 'passed' : st}`,
      summary:
        hc.error_message
          ? redactSecrets(String(hc.error_message))
          : `${String(hc.target_url)}${hc.http_status != null ? ` · HTTP ${String(hc.http_status)}` : ''}${hc.response_time_ms != null ? ` · ${String(hc.response_time_ms)}ms` : ''}`,
      status: st === 'succeeded' ? 'success' : st === 'failed' ? 'error' : 'warning',
      actorName: null,
      actorEmail: null,
      sourceType: 'application_health_checks',
      metadata: { targetUrl: hc.target_url, httpStatus: hc.http_status },
    });
  }

  if (auditIncluded) {
    for (const log of auditRes.results) {
      const details = safeJsonParse<Record<string, unknown>>(log.details_json as string | null, {});
      const matchesProject =
        String(log.resource_id || '') === projectId ||
        String(details.projectId || '') === projectId ||
        String(details.targetScriptName || '').toLowerCase() === project.slug.toLowerCase();

      if (!matchesProject) continue;

      const action = String(log.action);
      let category: SiteAppActivityEvent['category'] = 'audit';
      if (action.startsWith('project.wrangler') || action.startsWith('project.updated')) category = 'configuration';
      else if (action.startsWith('project.binding') || action.startsWith('deployment.resources_provisioned')) category = 'resources';
      else if (action.startsWith('git.') || action.startsWith('project.github')) category = 'git';
      else if (action.startsWith('domain.')) category = 'domain';
      else if (action.startsWith('project.')) category = 'application';

      events.push({
        id: `audit:${String(log.id)}`,
        timestamp: String(log.created_at),
        category,
        action,
        title: action.replace(/\./g, ' › '),
        summary: details.name
          ? `Project "${String(details.name)}"`
          : details.bindingName
            ? `Binding ${String(details.bindingName)}`
            : details.environmentName
              ? `Environment ${String(details.environmentName)}`
              : `Audit event (${String(log.status)})`,
        status: log.status === 'success' ? 'success' : log.status === 'failure' ? 'error' : 'info',
        actorName: log.actor_name ? String(log.actor_name) : null,
        actorEmail: log.actor_email ? String(log.actor_email) : null,
        sourceType: 'audit_logs',
        metadata: details,
      });
    }
  }

  events.sort((a, b) => (a.timestamp < b.timestamp ? 1 : a.timestamp > b.timestamp ? -1 : 0));

  return {
    events: events.slice(0, cappedLimit),
    auditIncluded,
  };
}

export async function getSiteAppOverview(
  env: WorkerEnv,
  auth: AuthContext,
  projectId: string,
  options?: { environmentName?: string; accountId?: string | null }
): Promise<{
  app: SiteAppSummary;
  readiness: SiteAppReadinessReport;
  healthSummary: SiteAppHealthSummary;
  monitoringConfig: ApplicationMonitoringConfigRecord | null;
  activeIncident: MonitoringIncidentRecord | null;
  onboarding: SiteAppOnboardingSnapshot;
  activity: SiteAppActivityEvent[];
  auditIncluded: boolean;
  manifest: BuildManifestInspection;
  runnerConfig: BuildRunnerPublicConfig;
  recentBuildRuns: BuildRunRecord[];
}> {
  const listRes = await listSitesAndApps(env, auth.organizationId);
  const app = listRes.apps.find((a) => a.id === projectId);
  if (!app) {
    throw new Error('Application project not found');
  }

  const [readiness, healthSummary, onboarding, activityRes, wranglerState, runnerConfig, recentBuildRuns] =
    await Promise.all([
      evaluateApplicationReadiness(env, auth.organizationId, projectId, options),
      getApplicationHealthSummary(env, auth.organizationId, projectId),
      getProjectOnboardingState(env, auth.organizationId, projectId),
      getApplicationActivity(env, auth, projectId, 60),
      assembleNormalizedWranglerState(env, {
        organizationId: auth.organizationId,
        projectId,
        environmentName: options?.environmentName || 'production',
        cloudflareAccountId: options?.accountId ?? null,
      }),
      getBuildRunnerConfig(env, auth.organizationId, projectId),
      listBuildRuns(env, auth.organizationId, projectId, 5),
    ]);

  const files = await loadProjectFilesForAnalysis(env, auth.organizationId, projectId);
  const manifest = inspectProjectBuildManifest(files, {
    mainModule: wranglerState.normalized.main ?? undefined,
    buildConfig: wranglerState.normalized.build,
    assetsConfig: wranglerState.normalized.assets,
    runnerConfigured: runnerConfig.configured,
  });

  return {
    app,
    readiness,
    healthSummary,
    monitoringConfig: healthSummary.monitoringConfig,
    activeIncident: healthSummary.activeIncident,
    onboarding,
    activity: activityRes.events,
    auditIncluded: activityRes.auditIncluded,
    manifest,
    runnerConfig,
    recentBuildRuns,
  };
}

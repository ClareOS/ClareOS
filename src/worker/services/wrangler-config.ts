import {
  createD1Database,
  createKvNamespace,
  createQueue,
  createR2Bucket,
  getD1Database,
  getQueueDetails,
  listD1Databases,
  listDurableObjectNamespaces,
  listKvNamespaces,
  listQueues,
  listR2Buckets,
  listWorkerCustomDomains,
  listWorkers,
  listZones,
  probeAccountPermissions,
  upsertQueueConsumer,
} from '../../integrations/cloudflare';
import type {
  CloudflarePermissionProbeReport,
  CloudflareServiceCapabilityKey,
  DurableObjectNamespaceSummary,
} from '../../integrations/cloudflare';
import { validateUpstreamUrl } from '../../proxy-worker/proxy-config';
import { safeOutboundFetch } from '../../proxy-worker/upstream-fetch';
import { encryptSecret, generateUuid, redactSecrets, sha256Hex } from '../crypto';
import { getEncryptionKey, recordAuditLog } from '../security';
import { getSourceBucket } from '../source-bucket';
import type { WorkerEnv } from '../types';
import { resolveAccountToken, type CloudflareAccountRow } from './credentials';
import {
  computeWranglerDiff,
  serializeWranglerConfig,
  validateNormalizedWranglerConfig,
  type NormalizedWranglerConfig,
  type WranglerDoMigration,
  type WranglerFormat,
  type WranglerQueueConsumer,
  type WranglerValidationResult,
} from './wrangler-parser';

export interface WranglerProjectInput {
  id: string;
  name: string;
  slug: string;
  main_module: string;
  compatibility_date: string;
  compatibility_flags_json: string;
  observability_enabled: number;
}

export interface WranglerBindingRow {
  id?: string;
  environment_name: string;
  cloudflare_account_id: string | null;
  binding_type: string;
  binding_name: string;
  plain_value: string | null;
  resource_id: string | null;
  metadata_json: string;
}

export interface WranglerConfigRow {
  id?: string;
  environment_name?: string;
  cloudflare_account_id?: string | null;
  compatibility_date?: string | null;
  compatibility_flags_json?: string | null;
  observability_enabled?: number | null;
  routes_json?: string | null;
  custom_domains_json?: string | null;
  config_format?: string | null;
  raw_config_text?: string | null;
  preserved_unknown_json?: string | null;
  durable_objects_json?: string | null;
  do_migrations_json?: string | null;
  queues_consumers_json?: string | null;
  build_config_json?: string | null;
  assets_config_json?: string | null;
  validation_json?: string | null;
  last_saved_snapshot_json?: string | null;
  last_deployed_snapshot_json?: string | null;
  last_deployed_at?: string | null;
  sync_status?: string | null;
  updated_at?: string | null;
}

export interface DependencyDetectionResult {
  referencedEnvBindings: string[];
  cloudflareBuiltins: string[];
  requiredCapabilities: CloudflareServiceCapabilityKey[];
  missingDeclaredBindings: string[];
  declaredBindings: Array<{
    bindingName: string;
    bindingType: string;
    resourceId: string | null;
  }>;
  warnings: string[];
}

export interface ProvisioningSelectionOverride {
  action: 'use_existing' | 'create_new' | 'skip';
  selectedResourceId?: string;
  desiredName?: string;
}

export interface ProvisioningResourceItem {
  bindingName: string;
  bindingType:
    | 'd1'
    | 'kv_namespace'
    | 'r2_bucket'
    | 'queue'
    | 'secret_text'
    | 'plain_text'
    | 'durable_object_namespace'
    | 'service';
  status: 'existing' | 'missing_to_create' | 'manual_action_required' | 'skipped';
  actionSelected?: 'use_existing' | 'create_new' | 'skip';
  desiredName: string;
  resolvedResourceId: string | null;
  resolvedResourceName: string | null;
  reason: string;
  availableOptions?: Array<{ id: string; name: string }>;
}

export interface AccountProvisioningPlan {
  cloudflareAccountId: string;
  cfAccountId: string;
  accountName: string;
  targetScriptName: string;
  environmentName: string;
  permissionProbe: CloudflarePermissionProbeReport | null;
  missingPermissions: Array<{ service: CloudflareServiceCapabilityKey; label: string; state: string }>;
  items: ProvisioningResourceItem[];
  missingCount: number;
}

export interface ProvisioningVerificationEntry {
  bindingName: string;
  bindingType: string;
  resourceId: string;
  resourceName: string;
  verified: boolean;
  verificationMethod: string;
  detail: string;
}

export interface DiscoveredAccountResources {
  account: { id: string; accountName: string; cfAccountId: string };
  d1: Array<{ uuid: string; name: string; version?: string; created_at?: string }>;
  kv: Array<{ id: string; title: string }>;
  r2: Array<{ name: string; creation_date?: string; location?: string }>;
  queues: Array<{ queue_id: string; queue_name: string }>;
  durableObjects: DurableObjectNamespaceSummary[];
  workers: Array<{ id: string; modified_on?: string }>;
  zones: Array<{ id: string; name: string; status: string }>;
  customDomains: Array<{ id?: string; hostname?: string; service?: string; zone_name?: string }>;
  permissionProbe: CloudflarePermissionProbeReport | null;
  discoveryErrors: Record<string, string>;
}

export interface BindingDiagnosticItem {
  bindingId: string | null;
  bindingName: string;
  bindingType: string;
  environmentName: string;
  cloudflareAccountId: string | null;
  resourceId: string | null;
  status: 'valid' | 'missing_resource' | 'unlinked' | 'duplicate' | 'warning';
  message: string;
  suggestion?: string;
}

function escapeTomlString(value: string): string {
  return value.replace(/\\/g, '\\\\').replace(/"/g, '\\"').replace(/\r?\n/g, '\\n');
}

function parseJsonArray<T = string>(raw: string | null | undefined): T[] {
  if (!raw) return [];
  try {
    const parsed = JSON.parse(raw);
    return Array.isArray(parsed) ? (parsed as T[]) : [];
  } catch {
    return [];
  }
}

function parseJsonObject(raw: string | null | undefined): Record<string, unknown> {
  if (!raw) return {};
  try {
    const parsed = JSON.parse(raw);
    return parsed && typeof parsed === 'object' && !Array.isArray(parsed)
      ? (parsed as Record<string, unknown>)
      : {};
  } catch {
    return {};
  }
}

export function resolveEffectiveBindings(
  bindings: WranglerBindingRow[],
  environmentName: string,
  cloudflareAccountId?: string | null
): WranglerBindingRow[] {
  const map = new Map<string, WranglerBindingRow>();
  for (const row of bindings) {
    if (row.environment_name !== environmentName) continue;
    if (cloudflareAccountId && row.cloudflare_account_id && row.cloudflare_account_id !== cloudflareAccountId) {
      continue;
    }
    if (!cloudflareAccountId && row.cloudflare_account_id) {
      continue;
    }
    const existing = map.get(row.binding_name);
    if (!existing || row.cloudflare_account_id) {
      map.set(row.binding_name, row);
    }
  }
  return Array.from(map.values()).sort((a, b) => a.binding_name.localeCompare(b.binding_name));
}

export function generateWranglerToml(params: {
  project: WranglerProjectInput;
  environmentName: string;
  scriptName?: string;
  cloudflareAccountId?: string | null;
  config?: WranglerConfigRow | null;
  bindings: WranglerBindingRow[];
}): string {
  const scriptName = (params.scriptName || params.project.slug || 'worker-script').trim().toLowerCase();
  const compatDate = params.config?.compatibility_date || params.project.compatibility_date || '2026-01-01';
  const compatFlags = params.config?.compatibility_flags_json
    ? parseJsonArray<string>(params.config.compatibility_flags_json)
    : parseJsonArray<string>(params.project.compatibility_flags_json);
  const obsEnabled =
    params.config?.observability_enabled !== null && params.config?.observability_enabled !== undefined
      ? params.config.observability_enabled === 1
      : params.project.observability_enabled === 1;

  const lines: string[] = [
    `# Generated by ClareOS Guided Deployment Center (${params.environmentName})`,
    `name = "${escapeTomlString(scriptName)}"`,
    `main = "${escapeTomlString(params.project.main_module || 'src/index.ts')}"`,
    `compatibility_date = "${escapeTomlString(compatDate)}"`,
  ];

  if (compatFlags.length > 0) {
    lines.push(
      `compatibility_flags = [${compatFlags.map((f) => `"${escapeTomlString(f)}"`).join(', ')}]`
    );
  }

  lines.push('');
  lines.push('[observability]');
  lines.push(`enabled = ${obsEnabled ? 'true' : 'false'}`);

  const routes = parseJsonArray<string | { pattern?: string; zone_name?: string }>(params.config?.routes_json);
  if (routes.length > 0) {
    for (const r of routes) {
      if (typeof r === 'string' && r.trim()) {
        lines.push('');
        lines.push('[[routes]]');
        lines.push(`pattern = "${escapeTomlString(r.trim())}"`);
      } else if (r && typeof r === 'object' && typeof r.pattern === 'string') {
        lines.push('');
        lines.push('[[routes]]');
        lines.push(`pattern = "${escapeTomlString(r.pattern)}"`);
        if (typeof r.zone_name === 'string' && r.zone_name) {
          lines.push(`zone_name = "${escapeTomlString(r.zone_name)}"`);
        }
      }
    }
  }

  const effectiveBindings = resolveEffectiveBindings(
    params.bindings,
    params.environmentName,
    params.cloudflareAccountId
  );

  const plainVars: WranglerBindingRow[] = [];
  const secrets: WranglerBindingRow[] = [];

  for (const b of effectiveBindings) {
    const meta = parseJsonObject(b.metadata_json);
    if (b.binding_type === 'plain_text') {
      plainVars.push(b);
    } else if (b.binding_type === 'secret_text') {
      secrets.push(b);
    } else if (b.binding_type === 'd1') {
      lines.push('');
      lines.push('[[d1_databases]]');
      lines.push(`binding = "${escapeTomlString(b.binding_name)}"`);
      lines.push(
        `database_name = "${escapeTomlString(
          typeof meta.database_name === 'string' && meta.database_name
            ? meta.database_name
            : `${scriptName}-${b.binding_name.toLowerCase().replace(/_/g, '-')}`
        )}"`
      );
      if (b.resource_id) {
        lines.push(`database_id = "${escapeTomlString(b.resource_id)}"`);
      }
    } else if (b.binding_type === 'kv_namespace') {
      lines.push('');
      lines.push('[[kv_namespaces]]');
      lines.push(`binding = "${escapeTomlString(b.binding_name)}"`);
      if (b.resource_id) {
        lines.push(`id = "${escapeTomlString(b.resource_id)}"`);
      }
    } else if (b.binding_type === 'r2_bucket') {
      lines.push('');
      lines.push('[[r2_buckets]]');
      lines.push(`binding = "${escapeTomlString(b.binding_name)}"`);
      lines.push(
        `bucket_name = "${escapeTomlString(
          b.resource_id ||
            (typeof meta.bucket_name === 'string' && meta.bucket_name
              ? meta.bucket_name
              : `${scriptName}-${b.binding_name.toLowerCase().replace(/_/g, '-')}`)
        )}"`
      );
    } else if (b.binding_type === 'queue') {
      lines.push('');
      lines.push('[[queues.producers]]');
      lines.push(`binding = "${escapeTomlString(b.binding_name)}"`);
      lines.push(
        `queue = "${escapeTomlString(
          b.resource_id ||
            (typeof meta.queue_name === 'string' && meta.queue_name
              ? meta.queue_name
              : `${scriptName}-${b.binding_name.toLowerCase().replace(/_/g, '-')}`)
        )}"`
      );
    } else if (b.binding_type === 'durable_object_namespace') {
      lines.push('');
      lines.push('[[durable_objects.bindings]]');
      lines.push(`name = "${escapeTomlString(b.binding_name)}"`);
      lines.push(
        `class_name = "${escapeTomlString(
          typeof meta.class_name === 'string' && meta.class_name
            ? meta.class_name
            : b.resource_id || 'DurableObjectClass'
        )}"`
      );
      if (typeof meta.script_name === 'string' && meta.script_name) {
        lines.push(`script_name = "${escapeTomlString(meta.script_name)}"`);
      }
    } else if (b.binding_type === 'service') {
      lines.push('');
      lines.push('[[services]]');
      lines.push(`binding = "${escapeTomlString(b.binding_name)}"`);
      lines.push(`service = "${escapeTomlString(b.resource_id || scriptName)}"`);
      if (typeof meta.environment === 'string' && meta.environment) {
        lines.push(`environment = "${escapeTomlString(meta.environment)}"`);
      }
    }
  }

  if (plainVars.length > 0) {
    lines.push('');
    lines.push('[vars]');
    for (const v of plainVars) {
      lines.push(`${v.binding_name} = "${escapeTomlString(v.plain_value || '')}"`);
    }
  }

  if (secrets.length > 0) {
    lines.push('');
    lines.push('# Encrypted Secrets (stored in ClareOS AES-256-GCM vault; never embedded in wrangler.toml):');
    for (const s of secrets) {
      lines.push(`# - ${s.binding_name}`);
    }
  }

  return `${lines.join('\n')}\n`;
}

export function detectProjectDependencies(
  files: Array<{ filePath: string; contentText: string }>,
  bindings: WranglerBindingRow[],
  environmentName: string
): DependencyDetectionResult {
  const referencedSet = new Set<string>();
  const builtinsSet = new Set<string>();
  const requiredCaps = new Set<CloudflareServiceCapabilityKey>(['workers']);
  const warnings: string[] = [];

  for (const file of files) {
    const content = file.contentText || '';
    const envMatches = content.matchAll(/\benv\.([A-Z_][A-Z0-9_]*)\b/g);
    for (const m of envMatches) {
      const name = m[1];
      if (name) {
        referencedSet.add(name);
        if (name === 'AI') requiredCaps.add('ai');
        if (name === 'DB' || new RegExp(`env\\.${name}\\s*\\.\\s*prepare\\(`).test(content)) requiredCaps.add('d1');
        if (new RegExp(`env\\.${name}\\s*\\.\\s*send\\(`).test(content)) requiredCaps.add('queues');
        if (new RegExp(`env\\.${name}\\s*\\.\\s*idFromName\\(`).test(content)) requiredCaps.add('durableObjects');
      }
    }

    const importMatches = content.matchAll(/['"](cloudflare:[a-z0-9_-]+)['"]/gi);
    for (const m of importMatches) {
      if (m[1]) builtinsSet.add(m[1]);
    }
  }

  const effective = resolveEffectiveBindings(bindings, environmentName);
  const declaredNames = new Set(effective.map((b) => b.binding_name));

  for (const b of effective) {
    if (b.binding_type === 'd1') requiredCaps.add('d1');
    else if (b.binding_type === 'kv_namespace') requiredCaps.add('kv');
    else if (b.binding_type === 'r2_bucket') requiredCaps.add('r2');
    else if (b.binding_type === 'queue') requiredCaps.add('queues');
    else if (b.binding_type === 'durable_object_namespace') requiredCaps.add('durableObjects');
  }

  const missingDeclaredBindings = Array.from(referencedSet).filter((name) => !declaredNames.has(name));
  if (missingDeclaredBindings.length > 0) {
    warnings.push(
      `Source code references env binding(s) not declared for "${environmentName}": ${missingDeclaredBindings.join(', ')}.`
    );
  }

  return {
    referencedEnvBindings: Array.from(referencedSet).sort(),
    cloudflareBuiltins: Array.from(builtinsSet).sort(),
    requiredCapabilities: Array.from(requiredCaps),
    missingDeclaredBindings,
    declaredBindings: effective.map((b) => ({
      bindingName: b.binding_name,
      bindingType: b.binding_type,
      resourceId: b.resource_id,
    })),
    warnings,
  };
}

export async function discoverAccountResources(
  env: WorkerEnv,
  params: {
    organizationId: string;
    cloudflareAccountId: string;
  }
): Promise<DiscoveredAccountResources> {
  const account = await env.DB.prepare(
    `SELECT * FROM cloudflare_accounts WHERE id = ? AND organization_id = ?`
  )
    .bind(params.cloudflareAccountId, params.organizationId)
    .first<CloudflareAccountRow>();

  if (!account) {
    throw new Error('Cloudflare account not found in organization');
  }
  if (account.status !== 'connected') {
    throw new Error(`Account "${account.account_name}" is ${account.status} and cannot discover resources.`);
  }

  const token = await resolveAccountToken(env, account);
  const discoveryErrors: Record<string, string> = {};

  const safeCall = async <T>(key: string, fallback: T, fn: () => Promise<T>): Promise<T> => {
    try {
      return await fn();
    } catch (err) {
      discoveryErrors[key] = redactSecrets(err instanceof Error ? err.message : `Failed to list ${key}`);
      return fallback;
    }
  };

  const [d1, kv, r2, queues, durableObjects, workers, zones, customDomains, permissionProbe] =
    await Promise.all([
      safeCall('d1', [], () => listD1Databases(env, token, account.cf_account_id)),
      safeCall('kv', [], () => listKvNamespaces(env, token, account.cf_account_id)),
      safeCall('r2', [], () => listR2Buckets(env, token, account.cf_account_id)),
      safeCall('queues', [], () => listQueues(env, token, account.cf_account_id)),
      safeCall('durableObjects', [], () => listDurableObjectNamespaces(env, token, account.cf_account_id)),
      safeCall('workers', [], () => listWorkers(env, token, account.cf_account_id)),
      safeCall('zones', [], () => listZones(env, token, account.cf_account_id)),
      safeCall('customDomains', [], () => listWorkerCustomDomains(env, token, account.cf_account_id)),
      probeAccountPermissions(env, token, account.cf_account_id).catch(() => null),
    ]);

  return {
    account: {
      id: account.id,
      accountName: account.alias ? `${account.alias} (${account.account_name})` : account.account_name,
      cfAccountId: account.cf_account_id,
    },
    d1: d1.map((d) => ({ uuid: d.uuid, name: d.name, version: d.version, created_at: d.created_at })),
    kv: kv.map((k) => ({ id: k.id, title: k.title })),
    r2: r2.map((b) => ({ name: b.name, creation_date: b.creation_date, location: b.location })),
    queues: queues.map((q) => ({ queue_id: q.queue_id, queue_name: q.queue_name })),
    durableObjects,
    workers: workers.map((w) => ({ id: String((w as { id?: string }).id || ''), modified_on: (w as { modified_on?: string }).modified_on })),
    zones: zones.map((z) => ({ id: z.id, name: z.name, status: z.status })),
    customDomains: customDomains.map((cd) => {
      const rec = cd as { id?: string; hostname?: string; service?: string; zone_name?: string };
      return {
        id: rec.id,
        hostname: rec.hostname,
        service: rec.service,
        zone_name: rec.zone_name,
      };
    }),
    permissionProbe,
    discoveryErrors,
  };
}

export function diagnoseProjectBindings(params: {
  bindings: WranglerBindingRow[];
  environmentName: string;
  cloudflareAccountId?: string | null;
  discovered?: DiscoveredAccountResources | null;
}): BindingDiagnosticItem[] {
  const diagnostics: BindingDiagnosticItem[] = [];
  const envBindings = params.bindings.filter(
    (b) =>
      b.environment_name === params.environmentName &&
      (!params.cloudflareAccountId || !b.cloudflare_account_id || b.cloudflare_account_id === params.cloudflareAccountId)
  );

  // Detect duplicates across global/account scopes
  const nameCounts = new Map<string, number>();
  for (const b of envBindings) {
    if (b.cloudflare_account_id || !params.cloudflareAccountId) {
      nameCounts.set(b.binding_name, (nameCounts.get(b.binding_name) || 0) + 1);
    }
  }

  const effective = resolveEffectiveBindings(params.bindings, params.environmentName, params.cloudflareAccountId);
  for (const b of effective) {
    const meta = parseJsonObject(b.metadata_json);
    const id = b.id || null;
    if ((nameCounts.get(b.binding_name) || 0) > 1) {
      diagnostics.push({
        bindingId: id,
        bindingName: b.binding_name,
        bindingType: b.binding_type,
        environmentName: b.environment_name,
        cloudflareAccountId: b.cloudflare_account_id,
        resourceId: b.resource_id,
        status: 'duplicate',
        message: `Duplicate binding declarations exist for "${b.binding_name}" in ${b.environment_name}.`,
        suggestion: 'Remove duplicate binding rows so only one definition applies.',
      });
      continue;
    }

    if (b.binding_type === 'plain_text' || b.binding_type === 'secret_text') {
      diagnostics.push({
        bindingId: id,
        bindingName: b.binding_name,
        bindingType: b.binding_type,
        environmentName: b.environment_name,
        cloudflareAccountId: b.cloudflare_account_id,
        resourceId: b.resource_id,
        status: 'valid',
        message:
          b.binding_type === 'secret_text'
            ? 'Encrypted secret configured (AES-256-GCM).'
            : 'Plain text environment variable configured.',
      });
      continue;
    }

    if (b.binding_type === 'durable_object_namespace') {
      const className = typeof meta.class_name === 'string' ? meta.class_name : b.resource_id;
      if (!className) {
        diagnostics.push({
          bindingId: id,
          bindingName: b.binding_name,
          bindingType: b.binding_type,
          environmentName: b.environment_name,
          cloudflareAccountId: b.cloudflare_account_id,
          resourceId: b.resource_id,
          status: 'unlinked',
          message: 'Durable Object binding requires a class_name.',
          suggestion: 'Edit the binding to specify class_name.',
        });
      } else {
        diagnostics.push({
          bindingId: id,
          bindingName: b.binding_name,
          bindingType: b.binding_type,
          environmentName: b.environment_name,
          cloudflareAccountId: b.cloudflare_account_id,
          resourceId: b.resource_id,
          status: 'valid',
          message: `Targets Durable Object class "${className}"${typeof meta.script_name === 'string' && meta.script_name ? ` on script "${meta.script_name}"` : ''}.`,
        });
      }
      continue;
    }

    if (!b.resource_id) {
      diagnostics.push({
        bindingId: id,
        bindingName: b.binding_name,
        bindingType: b.binding_type,
        environmentName: b.environment_name,
        cloudflareAccountId: b.cloudflare_account_id,
        resourceId: null,
        status: 'unlinked',
        message: `Binding "${b.binding_name}" does not have a linked Cloudflare resource ID/name yet.`,
        suggestion: 'Select an existing resource or run Provision Missing Resources.',
      });
      continue;
    }

    if (params.discovered) {
      const disc = params.discovered;
      if (b.binding_type === 'd1' && !disc.discoveryErrors.d1) {
        const match = disc.d1.find((d) => d.uuid === b.resource_id || d.name === b.resource_id);
        diagnostics.push(
          match
            ? {
                bindingId: id,
                bindingName: b.binding_name,
                bindingType: b.binding_type,
                environmentName: b.environment_name,
                cloudflareAccountId: b.cloudflare_account_id,
                resourceId: b.resource_id,
                status: 'valid',
                message: `Verified D1 database "${match.name}" (${match.uuid}).`,
              }
            : {
                bindingId: id,
                bindingName: b.binding_name,
                bindingType: b.binding_type,
                environmentName: b.environment_name,
                cloudflareAccountId: b.cloudflare_account_id,
                resourceId: b.resource_id,
                status: 'missing_resource',
                message: `D1 database "${b.resource_id}" was not found on account ${disc.account.accountName}.`,
                suggestion: 'Re-bind to an existing D1 database or provision a new database.',
              }
        );
        continue;
      }

      if (b.binding_type === 'kv_namespace' && !disc.discoveryErrors.kv) {
        const match = disc.kv.find((k) => k.id === b.resource_id);
        diagnostics.push(
          match
            ? {
                bindingId: id,
                bindingName: b.binding_name,
                bindingType: b.binding_type,
                environmentName: b.environment_name,
                cloudflareAccountId: b.cloudflare_account_id,
                resourceId: b.resource_id,
                status: 'valid',
                message: `Verified KV namespace "${match.title}" (${match.id}).`,
              }
            : {
                bindingId: id,
                bindingName: b.binding_name,
                bindingType: b.binding_type,
                environmentName: b.environment_name,
                cloudflareAccountId: b.cloudflare_account_id,
                resourceId: b.resource_id,
                status: 'missing_resource',
                message: `KV namespace "${b.resource_id}" was not found on account ${disc.account.accountName}.`,
                suggestion: 'Select an existing KV namespace or provision a new namespace.',
              }
        );
        continue;
      }

      if (b.binding_type === 'r2_bucket' && !disc.discoveryErrors.r2) {
        const match = disc.r2.find((r) => r.name === b.resource_id);
        diagnostics.push(
          match
            ? {
                bindingId: id,
                bindingName: b.binding_name,
                bindingType: b.binding_type,
                environmentName: b.environment_name,
                cloudflareAccountId: b.cloudflare_account_id,
                resourceId: b.resource_id,
                status: 'valid',
                message: `Verified R2 bucket "${match.name}".`,
              }
            : {
                bindingId: id,
                bindingName: b.binding_name,
                bindingType: b.binding_type,
                environmentName: b.environment_name,
                cloudflareAccountId: b.cloudflare_account_id,
                resourceId: b.resource_id,
                status: 'missing_resource',
                message: `R2 bucket "${b.resource_id}" was not found on account ${disc.account.accountName}.`,
                suggestion: 'Create the bucket or re-bind to an existing bucket.',
              }
        );
        continue;
      }

      if (b.binding_type === 'queue' && !disc.discoveryErrors.queues) {
        const match = disc.queues.find((q) => q.queue_name === b.resource_id || q.queue_id === b.resource_id);
        diagnostics.push(
          match
            ? {
                bindingId: id,
                bindingName: b.binding_name,
                bindingType: b.binding_type,
                environmentName: b.environment_name,
                cloudflareAccountId: b.cloudflare_account_id,
                resourceId: b.resource_id,
                status: 'valid',
                message: `Verified Queue "${match.queue_name}".`,
              }
            : {
                bindingId: id,
                bindingName: b.binding_name,
                bindingType: b.binding_type,
                environmentName: b.environment_name,
                cloudflareAccountId: b.cloudflare_account_id,
                resourceId: b.resource_id,
                status: 'missing_resource',
                message: `Queue "${b.resource_id}" was not found on account ${disc.account.accountName}.`,
                suggestion: 'Create the queue or bind an existing queue.',
              }
        );
        continue;
      }

      if (b.binding_type === 'service' && !disc.discoveryErrors.workers) {
        const match = disc.workers.find((w) => w.id === b.resource_id);
        diagnostics.push(
          match
            ? {
                bindingId: id,
                bindingName: b.binding_name,
                bindingType: b.binding_type,
                environmentName: b.environment_name,
                cloudflareAccountId: b.cloudflare_account_id,
                resourceId: b.resource_id,
                status: 'valid',
                message: `Verified target Worker script "${match.id}".`,
              }
            : {
                bindingId: id,
                bindingName: b.binding_name,
                bindingType: b.binding_type,
                environmentName: b.environment_name,
                cloudflareAccountId: b.cloudflare_account_id,
                resourceId: b.resource_id,
                status: 'warning',
                message: `Target service script "${b.resource_id}" was not found in deployed Workers on ${disc.account.accountName}.`,
                suggestion: 'Deploy the target Worker script before routing service calls to it.',
              }
        );
        continue;
      }
    }

    diagnostics.push({
      bindingId: id,
      bindingName: b.binding_name,
      bindingType: b.binding_type,
      environmentName: b.environment_name,
      cloudflareAccountId: b.cloudflare_account_id,
      resourceId: b.resource_id,
      status: 'valid',
      message: `Configured resource "${b.resource_id}" (run account discovery to verify remote presence).`,
    });
  }

  return diagnostics;
}

function buildDesiredResourceName(projectSlug: string, bindingName: string, environmentName: string): string {
  const base = `${projectSlug}-${bindingName.toLowerCase().replace(/[^a-z0-9-]+/g, '-')}-${environmentName.toLowerCase().replace(/[^a-z0-9-]+/g, '-')}`;
  return base.replace(/-+/g, '-').replace(/^-|-$/g, '').slice(0, 60);
}

export async function buildProvisioningPlan(
  env: WorkerEnv,
  params: {
    organizationId: string;
    cloudflareAccountId: string;
    projectId: string;
    environmentName: string;
    targetScriptName?: string;
    userId?: string;
    recordRun?: boolean;
    selectionOverrides?: Record<string, ProvisioningSelectionOverride>;
    failOnDiscoveryError?: boolean;
    priorCreatedResources?: Array<{ bindingName: string; bindingType: string; resourceId: string; resourceName: string }>;
    priorPendingResource?: { bindingName: string; bindingType: string; desiredName: string } | null;
  }
): Promise<{ plan: AccountProvisioningPlan; runId?: string }> {
  const project = await env.DB.prepare(
    `SELECT id, name, slug, main_module, compatibility_date, compatibility_flags_json, observability_enabled
     FROM worker_projects WHERE id = ? AND organization_id = ?`
  )
    .bind(params.projectId, params.organizationId)
    .first<WranglerProjectInput>();

  if (!project) {
    throw new Error('Worker project not found');
  }

  const account = await env.DB.prepare(
    `SELECT * FROM cloudflare_accounts WHERE id = ? AND organization_id = ?`
  )
    .bind(params.cloudflareAccountId, params.organizationId)
    .first<CloudflareAccountRow>();

  if (!account) {
    throw new Error('Cloudflare account not found in organization');
  }
  if (account.status !== 'connected') {
    throw new Error(`Account "${account.account_name}" is ${account.status} and cannot inspect or provision resources.`);
  }

  const [bindingRows, trackedResourcesRes] = await Promise.all([
    env.DB.prepare(
      `SELECT id, environment_name, cloudflare_account_id, binding_type, binding_name, plain_value, resource_id, metadata_json
       FROM worker_bindings WHERE project_id = ? AND organization_id = ?`
    )
      .bind(params.projectId, params.organizationId)
      .all<WranglerBindingRow>(),
    env.DB.prepare(
      `SELECT resource_type, resource_id, resource_name, managed_by_clareos, metadata_json
       FROM cloudflare_resources WHERE organization_id = ? AND cloudflare_account_id = ?`
    )
      .bind(params.organizationId, account.id)
      .all<{
        resource_type: string;
        resource_id: string;
        resource_name: string;
        managed_by_clareos: number;
        metadata_json: string;
      }>(),
  ]);

  const effectiveBindings = resolveEffectiveBindings(
    bindingRows.results,
    params.environmentName,
    account.id
  );

  const trackedByTypeAndId = new Map<string, { projectId: string | null; managed: boolean; name: string; bindingName: string | null }>();
  for (const r of trackedResourcesRes.results) {
    const rMeta = parseJsonObject(r.metadata_json);
    trackedByTypeAndId.set(`${r.resource_type}:${r.resource_id}`, {
      projectId: typeof rMeta.projectId === 'string' ? rMeta.projectId : null,
      managed: Number(r.managed_by_clareos) === 1,
      name: r.resource_name,
      bindingName: typeof rMeta.bindingName === 'string' ? rMeta.bindingName : null,
    });
  }

  const isOwnedByCurrentProject = (
    bindingType: string,
    bindingName: string,
    bindingResourceId: string | null,
    candidateId: string,
    candidateName: string
  ): boolean => {
    // Only d1/kv_namespace store opaque Cloudflare IDs in worker_bindings.resource_id once created;
    // r2_bucket and queue store their desired bucket/queue name in resource_id before creation.
    if (
      ['d1', 'kv_namespace'].includes(bindingType) &&
      bindingResourceId &&
      (bindingResourceId === candidateId || bindingResourceId === candidateName)
    ) {
      return true;
    }
    const tracked = trackedByTypeAndId.get(`${bindingType}:${candidateId}`);
    if (tracked && tracked.managed && tracked.projectId === params.projectId) {
      return true;
    }
    if (
      params.priorCreatedResources?.some(
        (c) =>
          c.bindingType === bindingType &&
          c.bindingName === bindingName &&
          (c.resourceId === candidateId || c.resourceName === candidateName)
      )
    ) {
      return true;
    }
    if (
      params.priorPendingResource &&
      params.priorPendingResource.bindingType === bindingType &&
      params.priorPendingResource.bindingName === bindingName &&
      params.priorPendingResource.desiredName === candidateName
    ) {
      return true;
    }
    return false;
  };

  const token = await resolveAccountToken(env, account);

  const needsD1 = effectiveBindings.some((b) => b.binding_type === 'd1');
  const needsKv = effectiveBindings.some((b) => b.binding_type === 'kv_namespace');
  const needsR2 = effectiveBindings.some((b) => b.binding_type === 'r2_bucket');
  const needsQueues = effectiveBindings.some((b) => b.binding_type === 'queue');
  const needsService = effectiveBindings.some((b) => b.binding_type === 'service');

  const safeList = <T>(p: Promise<T>): Promise<T> =>
    params.failOnDiscoveryError ? p : (p.catch(() => [] as unknown as T) as Promise<T>);

  const [d1List, kvList, r2List, queueList, workerScripts, probeReport] = await Promise.all([
    needsD1 ? safeList(listD1Databases(env, token, account.cf_account_id)) : Promise.resolve([]),
    needsKv ? safeList(listKvNamespaces(env, token, account.cf_account_id)) : Promise.resolve([]),
    needsR2 ? safeList(listR2Buckets(env, token, account.cf_account_id)) : Promise.resolve([]),
    needsQueues ? safeList(listQueues(env, token, account.cf_account_id)) : Promise.resolve([]),
    needsService ? listWorkers(env, token, account.cf_account_id).catch(() => []) : Promise.resolve([]),
    (async (): Promise<CloudflarePermissionProbeReport | null> => {
      if (account.permission_probe_json) {
        try {
          return JSON.parse(account.permission_probe_json) as CloudflarePermissionProbeReport;
        } catch {
          // fall through to live probe
        }
      }
      return probeAccountPermissions(env, token, account.cf_account_id).catch(() => null);
    })(),
  ]);

  const items: ProvisioningResourceItem[] = [];
  const overrides = params.selectionOverrides || {};

  for (const b of effectiveBindings) {
    const meta = parseJsonObject(b.metadata_json);
    const override = overrides[b.binding_name];

    if (override?.action === 'skip') {
      items.push({
        bindingName: b.binding_name,
        bindingType: b.binding_type as ProvisioningResourceItem['bindingType'],
        status: 'skipped',
        actionSelected: 'skip',
        desiredName: override.desiredName || b.resource_id || b.binding_name,
        resolvedResourceId: b.resource_id,
        resolvedResourceName: b.resource_id,
        reason: 'Skipped by user provisioning selection.',
      });
      continue;
    }

    const defaultDesiredName =
      (b.binding_type === 'd1' && typeof meta.database_name === 'string' && meta.database_name) ||
      (b.binding_type === 'r2_bucket' && typeof meta.bucket_name === 'string' && meta.bucket_name) ||
      (b.binding_type === 'queue' && typeof meta.queue_name === 'string' && meta.queue_name) ||
      (b.binding_type === 'kv_namespace' && typeof meta.title === 'string' && meta.title) ||
      buildDesiredResourceName(project.slug, b.binding_name, params.environmentName);

    const desiredName = override?.desiredName?.trim() || defaultDesiredName;

    if (b.binding_type === 'd1') {
      const availableOptions = d1List.map((d) => ({ id: d.uuid, name: d.name }));
      if (override?.action === 'create_new') {
        const ownedMatch = d1List.find((d) =>
          isOwnedByCurrentProject('d1', b.binding_name, b.resource_id, d.uuid, d.name) &&
          (d.uuid === b.resource_id || d.name === desiredName)
        );
        const collisionMatch = !ownedMatch ? d1List.find((d) => d.name === desiredName) : undefined;
        if (ownedMatch) {
          items.push({
            bindingName: b.binding_name,
            bindingType: 'd1',
            status: 'existing',
            actionSelected: 'use_existing',
            desiredName: ownedMatch.name,
            resolvedResourceId: ownedMatch.uuid,
            resolvedResourceName: ownedMatch.name,
            reason: `D1 database "${ownedMatch.name}" was already provisioned for this application and will be reused idempotently.`,
            availableOptions,
          });
        } else if (collisionMatch) {
          items.push({
            bindingName: b.binding_name,
            bindingType: 'd1',
            status: 'manual_action_required',
            actionSelected: 'create_new',
            desiredName,
            resolvedResourceId: null,
            resolvedResourceName: null,
            reason: `Resource collision: D1 database "${desiredName}" already exists on Cloudflare account and is not owned by this project. Choose "Reuse Existing" to authorize linking it or use a unique name.`,
            availableOptions,
          });
        } else {
          items.push({
            bindingName: b.binding_name,
            bindingType: 'd1',
            status: 'missing_to_create',
            actionSelected: 'create_new',
            desiredName,
            resolvedResourceId: null,
            resolvedResourceName: null,
            reason: `Will create D1 database "${desiredName}" and link its UUID to binding ${b.binding_name}.`,
            availableOptions,
          });
        }
      } else {
        const selectedMatch =
          override?.action === 'use_existing' && override.selectedResourceId
            ? d1List.find((d) => d.uuid === override.selectedResourceId || d.name === override.selectedResourceId)
            : d1List.find((d) => (b.resource_id && d.uuid === b.resource_id) || d.name === desiredName);

        items.push(
          selectedMatch
            ? {
                bindingName: b.binding_name,
                bindingType: 'd1',
                status: 'existing',
                actionSelected: 'use_existing',
                desiredName: selectedMatch.name,
                resolvedResourceId: selectedMatch.uuid,
                resolvedResourceName: selectedMatch.name,
                reason: 'D1 database exists on Cloudflare account and will be linked.',
                availableOptions,
              }
            : {
                bindingName: b.binding_name,
                bindingType: 'd1',
                status: 'missing_to_create',
                actionSelected: 'create_new',
                desiredName,
                resolvedResourceId: null,
                resolvedResourceName: null,
                reason: `Will create D1 database "${desiredName}" and link its UUID to binding ${b.binding_name}.`,
                availableOptions,
              }
        );
      }
    } else if (b.binding_type === 'kv_namespace') {
      const availableOptions = kvList.map((k) => ({ id: k.id, name: k.title }));
      if (override?.action === 'create_new') {
        const ownedMatch = kvList.find((k) =>
          isOwnedByCurrentProject('kv_namespace', b.binding_name, b.resource_id, k.id, k.title) &&
          (k.id === b.resource_id || k.title === desiredName)
        );
        const collisionMatch = !ownedMatch ? kvList.find((k) => k.title === desiredName) : undefined;
        if (ownedMatch) {
          items.push({
            bindingName: b.binding_name,
            bindingType: 'kv_namespace',
            status: 'existing',
            actionSelected: 'use_existing',
            desiredName: ownedMatch.title,
            resolvedResourceId: ownedMatch.id,
            resolvedResourceName: ownedMatch.title,
            reason: `KV namespace "${ownedMatch.title}" was already provisioned for this application and will be reused idempotently.`,
            availableOptions,
          });
        } else if (collisionMatch) {
          items.push({
            bindingName: b.binding_name,
            bindingType: 'kv_namespace',
            status: 'manual_action_required',
            actionSelected: 'create_new',
            desiredName,
            resolvedResourceId: null,
            resolvedResourceName: null,
            reason: `Resource collision: KV namespace "${desiredName}" already exists on Cloudflare account and is not owned by this project. Choose "Reuse Existing" to authorize linking it or use a unique name.`,
            availableOptions,
          });
        } else {
          items.push({
            bindingName: b.binding_name,
            bindingType: 'kv_namespace',
            status: 'missing_to_create',
            actionSelected: 'create_new',
            desiredName,
            resolvedResourceId: null,
            resolvedResourceName: null,
            reason: `Will create KV namespace "${desiredName}" and bind its ID to ${b.binding_name}.`,
            availableOptions,
          });
        }
      } else {
        const match =
          override?.action === 'use_existing' && override.selectedResourceId
            ? kvList.find((k) => k.id === override.selectedResourceId || k.title === override.selectedResourceId)
            : kvList.find((k) => (b.resource_id && k.id === b.resource_id) || k.title === desiredName);

        items.push(
          match
            ? {
                bindingName: b.binding_name,
                bindingType: 'kv_namespace',
                status: 'existing',
                actionSelected: 'use_existing',
                desiredName: match.title,
                resolvedResourceId: match.id,
                resolvedResourceName: match.title,
                reason: 'KV namespace exists on Cloudflare account and will be linked.',
                availableOptions,
              }
            : {
                bindingName: b.binding_name,
                bindingType: 'kv_namespace',
                status: 'missing_to_create',
                actionSelected: 'create_new',
                desiredName,
                resolvedResourceId: null,
                resolvedResourceName: null,
                reason: `Will create KV namespace "${desiredName}" and bind its ID to ${b.binding_name}.`,
                availableOptions,
              }
        );
      }
    } else if (b.binding_type === 'r2_bucket') {
      const availableOptions = r2List.map((r) => ({ id: r.name, name: r.name }));
      const targetBucket = override?.desiredName?.trim() || b.resource_id || desiredName;
      if (override?.action === 'create_new') {
        const ownedMatch = r2List.find((r) =>
          isOwnedByCurrentProject('r2_bucket', b.binding_name, b.resource_id, r.name, r.name) &&
          r.name === targetBucket
        );
        const collisionMatch = !ownedMatch ? r2List.find((r) => r.name === targetBucket) : undefined;
        if (ownedMatch) {
          items.push({
            bindingName: b.binding_name,
            bindingType: 'r2_bucket',
            status: 'existing',
            actionSelected: 'use_existing',
            desiredName: ownedMatch.name,
            resolvedResourceId: ownedMatch.name,
            resolvedResourceName: ownedMatch.name,
            reason: `R2 bucket "${ownedMatch.name}" was already provisioned for this application and will be reused idempotently.`,
            availableOptions,
          });
        } else if (collisionMatch) {
          items.push({
            bindingName: b.binding_name,
            bindingType: 'r2_bucket',
            status: 'manual_action_required',
            actionSelected: 'create_new',
            desiredName: targetBucket,
            resolvedResourceId: null,
            resolvedResourceName: null,
            reason: `Resource collision: R2 bucket "${targetBucket}" already exists on Cloudflare account and is not owned by this project. Choose "Reuse Existing" to authorize linking it or choose a unique bucket name.`,
            availableOptions,
          });
        } else {
          items.push({
            bindingName: b.binding_name,
            bindingType: 'r2_bucket',
            status: 'missing_to_create',
            actionSelected: 'create_new',
            desiredName: targetBucket,
            resolvedResourceId: null,
            resolvedResourceName: null,
            reason: `Will create R2 bucket "${targetBucket}" and bind it to ${b.binding_name}.`,
            availableOptions,
          });
        }
      } else {
        const match =
          override?.action === 'use_existing' && override.selectedResourceId
            ? r2List.find((r) => r.name === override.selectedResourceId)
            : r2List.find((r) => r.name === targetBucket);

        items.push(
          match
            ? {
                bindingName: b.binding_name,
                bindingType: 'r2_bucket',
                status: 'existing',
                actionSelected: 'use_existing',
                desiredName: match.name,
                resolvedResourceId: match.name,
                resolvedResourceName: match.name,
                reason: 'R2 bucket exists on Cloudflare account and will be linked.',
                availableOptions,
              }
            : {
                bindingName: b.binding_name,
                bindingType: 'r2_bucket',
                status: 'missing_to_create',
                actionSelected: 'create_new',
                desiredName: targetBucket,
                resolvedResourceId: null,
                resolvedResourceName: null,
                reason: `Will create R2 bucket "${targetBucket}" and bind it to ${b.binding_name}.`,
                availableOptions,
              }
        );
      }
    } else if (b.binding_type === 'queue') {
      const availableOptions = queueList.map((q) => ({ id: q.queue_name, name: q.queue_name }));
      const targetQueue = override?.desiredName?.trim() || b.resource_id || desiredName;
      if (override?.action === 'create_new') {
        const ownedMatch = queueList.find((q) =>
          isOwnedByCurrentProject('queue', b.binding_name, b.resource_id, q.queue_name, q.queue_name) &&
          (q.queue_name === targetQueue || q.queue_id === targetQueue)
        );
        const collisionMatch = !ownedMatch ? queueList.find((q) => q.queue_name === targetQueue || q.queue_id === targetQueue) : undefined;
        if (ownedMatch) {
          items.push({
            bindingName: b.binding_name,
            bindingType: 'queue',
            status: 'existing',
            actionSelected: 'use_existing',
            desiredName: ownedMatch.queue_name,
            resolvedResourceId: ownedMatch.queue_name,
            resolvedResourceName: ownedMatch.queue_name,
            reason: `Cloudflare Queue "${ownedMatch.queue_name}" was already provisioned for this application and will be reused idempotently.`,
            availableOptions,
          });
        } else if (collisionMatch) {
          items.push({
            bindingName: b.binding_name,
            bindingType: 'queue',
            status: 'manual_action_required',
            actionSelected: 'create_new',
            desiredName: targetQueue,
            resolvedResourceId: null,
            resolvedResourceName: null,
            reason: `Resource collision: Cloudflare Queue "${targetQueue}" already exists on this account and is not owned by this project. Choose "Reuse Existing" to authorize linking it or choose a unique queue name.`,
            availableOptions,
          });
        } else {
          items.push({
            bindingName: b.binding_name,
            bindingType: 'queue',
            status: 'missing_to_create',
            actionSelected: 'create_new',
            desiredName: targetQueue,
            resolvedResourceId: null,
            resolvedResourceName: null,
            reason: `Will create Cloudflare Queue "${targetQueue}" and bind it to ${b.binding_name}.`,
            availableOptions,
          });
        }
      } else {
        const match =
          override?.action === 'use_existing' && override.selectedResourceId
            ? queueList.find((q) => q.queue_id === override.selectedResourceId || q.queue_name === override.selectedResourceId)
            : queueList.find((q) => q.queue_id === targetQueue || q.queue_name === targetQueue);

        items.push(
          match
            ? {
                bindingName: b.binding_name,
                bindingType: 'queue',
                status: 'existing',
                actionSelected: 'use_existing',
                desiredName: match.queue_name,
                resolvedResourceId: match.queue_name,
                resolvedResourceName: match.queue_name,
                reason: 'Cloudflare Queue exists on account and will be linked.',
                availableOptions,
              }
            : {
                bindingName: b.binding_name,
                bindingType: 'queue',
                status: 'missing_to_create',
                actionSelected: 'create_new',
                desiredName: targetQueue,
                resolvedResourceId: null,
                resolvedResourceName: null,
                reason: `Will create Cloudflare Queue "${targetQueue}" and bind it to ${b.binding_name}.`,
                availableOptions,
              }
        );
      }
    } else if (b.binding_type === 'service') {
      const targetSvc = override?.selectedResourceId || b.resource_id || '';
      const foundScript = workerScripts.find((w) => (w as { id?: string }).id === targetSvc);
      const availableOptions = workerScripts.map((w) => {
        const sid = String((w as { id?: string }).id || '');
        return { id: sid, name: sid };
      });
      items.push({
        bindingName: b.binding_name,
        bindingType: 'service',
        status: foundScript ? 'existing' : 'manual_action_required',
        desiredName: targetSvc || b.binding_name,
        resolvedResourceId: foundScript ? targetSvc : b.resource_id,
        resolvedResourceName: foundScript ? targetSvc : b.resource_id,
        reason: foundScript
          ? `Verified target Worker script "${targetSvc}" exists on account.`
          : `Target Worker script "${targetSvc || '(unset)'}" not found on this account. Deploy it first or choose an existing script.`,
        availableOptions,
      });
    } else if (b.binding_type === 'durable_object_namespace') {
      items.push({
        bindingName: b.binding_name,
        bindingType: 'durable_object_namespace',
        status: b.resource_id || meta.class_name ? 'existing' : 'manual_action_required',
        desiredName: b.resource_id || String(meta.class_name || b.binding_name),
        resolvedResourceId: b.resource_id,
        resolvedResourceName: b.resource_id,
        reason:
          b.resource_id || meta.class_name
            ? 'Durable Object binding and class metadata configured; provisioned automatically when Worker uploads with DO migrations.'
            : 'Configure target class_name (and migrations tag) in Wrangler config or project bindings.',
      });
    }
  }

  const missingPermissions: AccountProvisioningPlan['missingPermissions'] = [];
  if (probeReport) {
    const requiredForAccount = new Set<CloudflareServiceCapabilityKey>(['workers']);
    if (needsD1) requiredForAccount.add('d1');
    if (needsKv) requiredForAccount.add('kv');
    if (needsR2) requiredForAccount.add('r2');
    if (needsQueues) requiredForAccount.add('queues');

    for (const capKey of requiredForAccount) {
      const cap = probeReport.capabilities[capKey];
      if (cap && cap.state === 'denied') {
        missingPermissions.push({
          service: capKey,
          label: cap.label,
          state: cap.state,
        });
      }
    }
  }

  const plan: AccountProvisioningPlan = {
    cloudflareAccountId: account.id,
    cfAccountId: account.cf_account_id,
    accountName: account.alias ? `${account.alias} (${account.account_name})` : account.account_name,
    targetScriptName: (params.targetScriptName || project.slug).trim().toLowerCase(),
    environmentName: params.environmentName,
    permissionProbe: probeReport,
    missingPermissions,
    items,
    missingCount: items.filter((i) => i.status === 'missing_to_create').length,
  };

  let runId: string | undefined;
  if (params.recordRun) {
    runId = generateUuid();
    await env.DB.prepare(
      `INSERT INTO deployment_provisioning_runs (
        id, organization_id, project_id, cloudflare_account_id, environment_name,
        plan_json, results_json, status, selection_overrides_json, created_by, created_at
      ) VALUES (?, ?, ?, ?, ?, ?, '{}', 'planned', ?, ?, ?)`
    )
      .bind(
        runId,
        params.organizationId,
        params.projectId,
        account.id,
        params.environmentName,
        JSON.stringify(plan),
        JSON.stringify(overrides),
        params.userId ?? null,
        new Date().toISOString()
      )
      .run();
  }

  return { plan, runId };
}

async function verifyProvisionedResource(
  env: WorkerEnv,
  token: string,
  cfAccountId: string,
  item: ProvisioningResourceItem,
  resourceId: string,
  resourceName: string
): Promise<ProvisioningVerificationEntry> {
  if (item.bindingType === 'd1') {
    const dbObj = await getD1Database(env, token, cfAccountId, resourceId).catch(() => null);
    if (dbObj && (dbObj.uuid === resourceId || dbObj.name === resourceName)) {
      return {
        bindingName: item.bindingName,
        bindingType: item.bindingType,
        resourceId,
        resourceName,
        verified: true,
        verificationMethod: 'GET /d1/database/{id}',
        detail: `Confirmed D1 database "${resourceName}" (${resourceId}) exists on Cloudflare.`,
      };
    }
    const list = await listD1Databases(env, token, cfAccountId).catch(() => []);
    const found = list.find((d) => d.uuid === resourceId || d.name === resourceName);
    return {
      bindingName: item.bindingName,
      bindingType: item.bindingType,
      resourceId,
      resourceName,
      verified: Boolean(found),
      verificationMethod: 'GET /d1/database',
      detail: found
        ? `Confirmed D1 database "${found.name}" (${found.uuid}) in account listing.`
        : `Read-after-write verification could not confirm D1 database "${resourceName}" (${resourceId}).`,
    };
  }

  if (item.bindingType === 'kv_namespace') {
    const list = await listKvNamespaces(env, token, cfAccountId).catch(() => []);
    const found = list.find((k) => k.id === resourceId || k.title === resourceName);
    return {
      bindingName: item.bindingName,
      bindingType: item.bindingType,
      resourceId,
      resourceName,
      verified: Boolean(found),
      verificationMethod: 'GET /storage/kv/namespaces',
      detail: found
        ? `Confirmed KV namespace "${found.title}" (${found.id}) in account listing.`
        : `Read-after-write verification could not confirm KV namespace "${resourceName}" (${resourceId}).`,
    };
  }

  if (item.bindingType === 'r2_bucket') {
    const list = await listR2Buckets(env, token, cfAccountId).catch(() => []);
    const found = list.find((b) => b.name === resourceName || b.name === resourceId);
    return {
      bindingName: item.bindingName,
      bindingType: item.bindingType,
      resourceId,
      resourceName,
      verified: Boolean(found),
      verificationMethod: 'GET /r2/buckets',
      detail: found
        ? `Confirmed R2 bucket "${found.name}" in account listing.`
        : `Read-after-write verification could not confirm R2 bucket "${resourceName}".`,
    };
  }

  if (item.bindingType === 'queue') {
    const details = await getQueueDetails(env, token, cfAccountId, resourceId).catch(() => null);
    if (details?.queue) {
      return {
        bindingName: item.bindingName,
        bindingType: item.bindingType,
        resourceId,
        resourceName,
        verified: true,
        verificationMethod: 'GET /queues/{id}',
        detail: `Confirmed Queue "${resourceName}" exists on Cloudflare.`,
      };
    }
    const list = await listQueues(env, token, cfAccountId).catch(() => []);
    const found = list.find((q) => q.queue_name === resourceName || q.queue_id === resourceId);
    return {
      bindingName: item.bindingName,
      bindingType: item.bindingType,
      resourceId,
      resourceName,
      verified: Boolean(found),
      verificationMethod: 'GET /queues',
      detail: found
        ? `Confirmed Queue "${found.queue_name}" in account listing.`
        : `Read-after-write verification could not confirm Queue "${resourceName}".`,
    };
  }

  return {
    bindingName: item.bindingName,
    bindingType: item.bindingType,
    resourceId,
    resourceName,
    verified: true,
    verificationMethod: 'metadata',
    detail: 'Resource identifier recorded.',
  };
}

async function upsertAccountBindingResourceId(
  env: WorkerEnv,
  params: {
    organizationId: string;
    projectId: string;
    environmentName: string;
    cloudflareAccountId: string;
    bindingType: string;
    bindingName: string;
    resourceId: string;
    metadata: Record<string, unknown>;
  }
) {
  const now = new Date().toISOString();
  const accountSpecific = await env.DB.prepare(
    `SELECT id FROM worker_bindings
     WHERE project_id = ? AND organization_id = ? AND environment_name = ?
       AND cloudflare_account_id = ? AND binding_name = ?`
  )
    .bind(
      params.projectId,
      params.organizationId,
      params.environmentName,
      params.cloudflareAccountId,
      params.bindingName
    )
    .first<{ id: string }>();

  if (accountSpecific) {
    await env.DB.prepare(
      `UPDATE worker_bindings SET resource_id = ?, metadata_json = ?, approved_at = ?, updated_at = ? WHERE id = ?`
    )
      .bind(params.resourceId, JSON.stringify(params.metadata), now, now, accountSpecific.id)
      .run();
    return;
  }

  await env.DB.prepare(
    `INSERT INTO worker_bindings (
      id, organization_id, project_id, environment_name, cloudflare_account_id,
      binding_type, binding_name, plain_value, encrypted_value, value_iv,
      key_version, resource_id, metadata_json, requires_remote_approval, approved_at,
      created_at, updated_at
    ) VALUES (?, ?, ?, ?, ?, ?, ?, NULL, NULL, NULL, 'v1', ?, ?, 1, ?, ?, ?)`
  )
    .bind(
      generateUuid(),
      params.organizationId,
      params.projectId,
      params.environmentName,
      params.cloudflareAccountId,
      params.bindingType,
      params.bindingName,
      params.resourceId,
      JSON.stringify(params.metadata),
      now,
      now,
      now
    )
    .run();
}

export async function provisionMissingResources(
  env: WorkerEnv,
  params: {
    organizationId: string;
    userId: string;
    cloudflareAccountId: string;
    projectId: string;
    environmentName: string;
    targetScriptName?: string;
    ipAddress?: string;
    idempotencyKey?: string;
    selectionOverrides?: Record<string, ProvisioningSelectionOverride>;
  }
): Promise<{
  runId: string;
  status: 'completed' | 'failed';
  idempotentReplay?: boolean;
  created: Array<{ bindingName: string; bindingType: string; resourceId: string; resourceName: string }>;
  existingLinked: Array<{ bindingName: string; bindingType: string; resourceId: string }>;
  verifications: ProvisioningVerificationEntry[];
  plan: AccountProvisioningPlan;
}> {
  const PROVISIONING_LEASE_TTL_MS = 120_000;
  const PROVISIONING_HEARTBEAT_MS = 20_000;
  const leaseOwner = generateUuid();
  const leaseOwnerPattern = `%"leaseOwner":"${leaseOwner}"%`;

  let resumedRunId: string | null = null;
  let priorCreated: Array<{ bindingName: string; bindingType: string; resourceId: string; resourceName: string }> = [];
  let priorExistingLinked: Array<{ bindingName: string; bindingType: string; resourceId: string }> = [];
  let priorVerifications: ProvisioningVerificationEntry[] = [];
  let priorPendingResource: { bindingName: string; bindingType: string; desiredName: string } | null = null;

  if (params.idempotencyKey) {
    const prior = await env.DB.prepare(
      `SELECT id, status, plan_json, results_json, verification_json, created_at, completed_at
       FROM deployment_provisioning_runs
       WHERE organization_id = ? AND idempotency_key = ?`
    )
      .bind(params.organizationId, params.idempotencyKey)
      .first<{
        id: string;
        status: string;
        plan_json: string;
        results_json: string;
        verification_json: string;
        created_at: string;
        completed_at: string | null;
      }>();
    if (prior && prior.status === 'completed') {
      const results = parseJsonObject(prior.results_json);
      const verificationsObj = parseJsonObject(prior.verification_json);
      return {
        runId: prior.id,
        status: 'completed',
        idempotentReplay: true,
        created: Array.isArray(results.created) ? (results.created as Array<{ bindingName: string; bindingType: string; resourceId: string; resourceName: string }>) : [],
        existingLinked: Array.isArray(results.existingLinked) ? (results.existingLinked as Array<{ bindingName: string; bindingType: string; resourceId: string }>) : [],
        verifications: Array.isArray(verificationsObj.entries) ? (verificationsObj.entries as ProvisioningVerificationEntry[]) : [],
        plan: JSON.parse(prior.plan_json) as AccountProvisioningPlan,
      };
    }
    if (prior) {
      const existingResults = parseJsonObject(prior.results_json);
      const leaseExpiresMs =
        typeof existingResults.leaseExpiresAt === 'string' ? Date.parse(existingResults.leaseExpiresAt) : NaN;
      const createdMs = Date.parse(prior.created_at || '');
      const isFreshRunning =
        prior.status === 'running' &&
        !prior.completed_at &&
        (Number.isFinite(leaseExpiresMs)
          ? leaseExpiresMs > Date.now()
          : Number.isFinite(createdMs) && Date.now() - createdMs < PROVISIONING_LEASE_TTL_MS);
      if (isFreshRunning) {
        throw new Error('Resource provisioning is already in progress for this idempotency key.');
      }

      priorCreated = Array.isArray(existingResults.created)
        ? (existingResults.created as Array<{ bindingName: string; bindingType: string; resourceId: string; resourceName: string }>)
        : [];
      priorExistingLinked = Array.isArray(existingResults.existingLinked)
        ? (existingResults.existingLinked as Array<{ bindingName: string; bindingType: string; resourceId: string }>)
        : [];
      const verificationsObj = parseJsonObject(prior.verification_json);
      priorVerifications = Array.isArray(verificationsObj.entries)
        ? (verificationsObj.entries as ProvisioningVerificationEntry[])
        : [];
      if (existingResults.pendingResource && typeof existingResults.pendingResource === 'object') {
        const pr = existingResults.pendingResource as Record<string, unknown>;
        if (
          typeof pr.bindingName === 'string' &&
          typeof pr.bindingType === 'string' &&
          typeof pr.desiredName === 'string'
        ) {
          priorPendingResource = {
            bindingName: pr.bindingName,
            bindingType: pr.bindingType,
            desiredName: pr.desiredName,
          };
        }
      }

      const now = new Date();
      const nowIso = now.toISOString();
      const nextLeaseExpiresIso = new Date(now.getTime() + PROVISIONING_LEASE_TTL_MS).toISOString();
      const claimedResultsJson = JSON.stringify({
        leaseOwner,
        leaseExpiresAt: nextLeaseExpiresIso,
        created: priorCreated,
        existingLinked: priorExistingLinked,
        ...(priorPendingResource
          ? { pendingResource: { ...priorPendingResource, startedAt: nowIso } }
          : {}),
      });

      const claimRes = await env.DB.prepare(
        `UPDATE deployment_provisioning_runs
         SET status = 'running', cloudflare_account_id = ?, environment_name = ?,
             selection_overrides_json = ?, results_json = ?, created_at = ?, completed_at = NULL
         WHERE id = ? AND organization_id = ? AND status = ?
           AND COALESCE(created_at, '') = ? AND COALESCE(results_json, '') = ?`
      )
        .bind(
          params.cloudflareAccountId,
          params.environmentName,
          JSON.stringify(params.selectionOverrides || {}),
          claimedResultsJson,
          nowIso,
          prior.id,
          params.organizationId,
          prior.status,
          prior.created_at || '',
          prior.results_json || ''
        )
        .run();
      if (Number(claimRes.meta?.changes ?? 0) !== 1) {
        throw new Error('Resource provisioning run is currently locked by a concurrent request.');
      }

      resumedRunId = prior.id;
    }
  }

  let effectiveRunId = resumedRunId || '';
  const created: Array<{ bindingName: string; bindingType: string; resourceId: string; resourceName: string }> = [...priorCreated];
  const existingLinked: Array<{ bindingName: string; bindingType: string; resourceId: string }> = [...priorExistingLinked];
  const verifications: ProvisioningVerificationEntry[] = [...priorVerifications];
  let currentPendingResource: { bindingName: string; bindingType: string; desiredName: string } | null = priorPendingResource;
  let leaseActive = Boolean(resumedRunId);
  let stateWriteChain: Promise<void> = Promise.resolve();

  const buildResultsJson = (extra?: { includeLease?: boolean; errorMessage?: string }) => {
    const includeLease = extra?.includeLease !== false;
    const nowMs = Date.now();
    return JSON.stringify({
      ...(includeLease
        ? {
            leaseOwner,
            leaseExpiresAt: new Date(nowMs + PROVISIONING_LEASE_TTL_MS).toISOString(),
          }
        : {}),
      ...(extra?.errorMessage ? { error: extra.errorMessage } : {}),
      created,
      existingLinked,
      ...(currentPendingResource
        ? { pendingResource: { ...currentPendingResource, startedAt: new Date(nowMs).toISOString() } }
        : {}),
    });
  };

  const runLeaseFencedWrite = async (fn: () => Promise<void>): Promise<void> => {
    const next = stateWriteChain.then(fn);
    stateWriteChain = next.catch(() => undefined);
    return next;
  };

  const assertLeaseAndRenew = async (pendingResource?: {
    bindingName: string;
    bindingType: string;
    desiredName: string;
  } | null) => {
    if (!effectiveRunId || !leaseActive) return;
    await runLeaseFencedWrite(async () => {
      if (pendingResource !== undefined) {
        currentPendingResource = pendingResource ?? null;
      }
      const nowIso = new Date().toISOString();
      const res = await env.DB.prepare(
        `UPDATE deployment_provisioning_runs
         SET results_json = ?, verification_json = ?, created_at = ?
         WHERE id = ? AND organization_id = ? AND status = 'running' AND results_json LIKE ?`
      )
        .bind(
          buildResultsJson({ includeLease: true }),
          JSON.stringify({ entries: verifications }),
          nowIso,
          effectiveRunId,
          params.organizationId,
          leaseOwnerPattern
        )
        .run();
      if (Number(res.meta?.changes ?? 0) !== 1) {
        leaseActive = false;
        throw new Error('Resource provisioning lease was lost to a concurrent request.');
      }
    });
  };

  let heartbeatStopped = false;
  let heartbeatRunning = false;
  const heartbeatTimer = setInterval(() => {
    if (heartbeatStopped || heartbeatRunning || !leaseActive || !effectiveRunId) return;
    heartbeatRunning = true;
    void assertLeaseAndRenew()
      .catch(() => undefined)
      .finally(() => {
        heartbeatRunning = false;
      });
  }, PROVISIONING_HEARTBEAT_MS);
  if (typeof (heartbeatTimer as { unref?: () => void }).unref === 'function') {
    (heartbeatTimer as { unref: () => void }).unref();
  }

  let plan: AccountProvisioningPlan;
  try {
    try {
      const planned = await buildProvisioningPlan(env, {
        organizationId: params.organizationId,
        cloudflareAccountId: params.cloudflareAccountId,
        projectId: params.projectId,
        environmentName: params.environmentName,
        targetScriptName: params.targetScriptName,
        userId: params.userId,
        recordRun: !resumedRunId,
        selectionOverrides: params.selectionOverrides,
        failOnDiscoveryError: true,
        priorCreatedResources: priorCreated,
        priorPendingResource,
      });
      plan = planned.plan;
      if (!effectiveRunId) {
        effectiveRunId = planned.runId || generateUuid();
        if (params.idempotencyKey) {
          try {
            await env.DB.prepare(
              `UPDATE deployment_provisioning_runs SET idempotency_key = ? WHERE id = ? AND organization_id = ?`
            )
              .bind(params.idempotencyKey, effectiveRunId, params.organizationId)
              .run();
          } catch (err) {
            // Concurrent insert raced on the same (organization_id, idempotency_key)
            await env.DB.prepare(`DELETE FROM deployment_provisioning_runs WHERE id = ? AND organization_id = ?`)
              .bind(effectiveRunId, params.organizationId)
              .run()
              .catch(() => undefined);
            throw new Error(
              err instanceof Error && /UNIQUE/i.test(err.message)
                ? 'Resource provisioning is already in progress for this idempotency key.'
                : err instanceof Error
                  ? err.message
                  : 'Failed to lock provisioning idempotency key.'
            );
          }
        }
        const startIso = new Date().toISOString();
        const startClaim = await env.DB.prepare(
          `UPDATE deployment_provisioning_runs
           SET status = 'running', results_json = ?, created_at = ?
           WHERE id = ? AND organization_id = ? AND status = 'planned'`
        )
          .bind(buildResultsJson({ includeLease: true }), startIso, effectiveRunId, params.organizationId)
          .run();
        if (Number(startClaim.meta?.changes ?? 0) !== 1) {
          throw new Error('Resource provisioning run is currently locked by a concurrent request.');
        }
        leaseActive = true;
      } else {
        await runLeaseFencedWrite(async () => {
          const planUpd = await env.DB.prepare(
            `UPDATE deployment_provisioning_runs SET plan_json = ?
             WHERE id = ? AND organization_id = ? AND status = 'running' AND results_json LIKE ?`
          )
            .bind(JSON.stringify(plan), effectiveRunId, params.organizationId, leaseOwnerPattern)
            .run();
          if (Number(planUpd.meta?.changes ?? 0) !== 1) {
            leaseActive = false;
            throw new Error('Resource provisioning lease was lost to a concurrent request.');
          }
        });
      }
    } catch (err) {
      const safeMsg = redactSecrets(err instanceof Error ? err.message : 'Provisioning failed');
      if (effectiveRunId && leaseActive) {
        await runLeaseFencedWrite(async () => {
          await env.DB.prepare(
            `UPDATE deployment_provisioning_runs
             SET status = 'failed', results_json = ?, verification_json = ?, completed_at = ?
             WHERE id = ? AND organization_id = ? AND status = 'running' AND results_json LIKE ?`
          )
            .bind(
              buildResultsJson({ includeLease: false, errorMessage: safeMsg }),
              JSON.stringify({ entries: verifications }),
              new Date().toISOString(),
              effectiveRunId,
              params.organizationId,
              leaseOwnerPattern
            )
            .run()
            .catch(() => undefined);
          leaseActive = false;
        });
      }
      throw err;
    }

    const account = await env.DB.prepare(
      `SELECT * FROM cloudflare_accounts WHERE id = ? AND organization_id = ?`
    )
      .bind(params.cloudflareAccountId, params.organizationId)
      .first<CloudflareAccountRow>();

    if (!account) {
      throw new Error('Cloudflare account not found');
    }

    const token = await resolveAccountToken(env, account);

    await assertLeaseAndRenew();

    const persistProgress = async (pendingResource?: {
      bindingName: string;
      bindingType: string;
      desiredName: string;
    } | null) => {
      await assertLeaseAndRenew(pendingResource ?? null);
    };

    try {
      // Reject explicit create_new collisions before performing any partial resource creation
      for (const item of plan.items) {
        if (
          item.status === 'manual_action_required' &&
          params.selectionOverrides?.[item.bindingName]?.action === 'create_new'
        ) {
          throw new Error(item.reason);
        }
      }

      for (const item of plan.items) {
        if (item.status === 'skipped') continue;

        if (item.status === 'existing' && item.resolvedResourceId) {
          if (['d1', 'kv_namespace', 'r2_bucket', 'queue', 'service'].includes(item.bindingType)) {
            const wasRecoveredFromInterruptedPending =
              priorPendingResource &&
              priorPendingResource.bindingName === item.bindingName &&
              priorPendingResource.bindingType === item.bindingType &&
              priorPendingResource.desiredName === (item.resolvedResourceName || item.desiredName);

            if (wasRecoveredFromInterruptedPending && ['d1', 'kv_namespace', 'r2_bucket', 'queue'].includes(item.bindingType)) {
              await assertLeaseAndRenew();
              const now = new Date().toISOString();
              const verification = await verifyProvisionedResource(
                env,
                token,
                account.cf_account_id,
                item,
                item.resolvedResourceId,
                item.resolvedResourceName || item.desiredName
              );
              await assertLeaseAndRenew();
              await env.DB.prepare(
                `INSERT INTO cloudflare_resources (
                  id, organization_id, cloudflare_account_id, resource_type, resource_id, resource_name,
                  environment_name, managed_by_clareos, metadata_json, created_at, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, 1, ?, ?, ?)
                ON CONFLICT(organization_id, cloudflare_account_id, resource_type, resource_id) DO UPDATE SET
                  resource_name = excluded.resource_name,
                  metadata_json = excluded.metadata_json,
                  updated_at = excluded.updated_at`
              )
                .bind(
                  generateUuid(),
                  params.organizationId,
                  account.id,
                  item.bindingType,
                  item.resolvedResourceId,
                  item.resolvedResourceName || item.desiredName,
                  params.environmentName,
                  JSON.stringify({
                    bindingName: item.bindingName,
                    projectId: params.projectId,
                    verified: verification.verified,
                    verificationMethod: verification.verificationMethod,
                  }),
                  now,
                  now
                )
                .run();
              if (!created.some((c) => c.bindingName === item.bindingName && c.resourceId === item.resolvedResourceId)) {
                created.push({
                  bindingName: item.bindingName,
                  bindingType: item.bindingType,
                  resourceId: item.resolvedResourceId,
                  resourceName: item.resolvedResourceName || item.desiredName,
                });
              }
              if (!verifications.some((v) => v.bindingName === item.bindingName && v.resourceId === item.resolvedResourceId)) {
                verifications.push(verification);
              }
            }

            await assertLeaseAndRenew();
            await upsertAccountBindingResourceId(env, {
              organizationId: params.organizationId,
              projectId: params.projectId,
              environmentName: params.environmentName,
              cloudflareAccountId: account.id,
              bindingType: item.bindingType,
              bindingName: item.bindingName,
              resourceId: item.resolvedResourceId,
              metadata: {
                ...(item.bindingType === 'd1' ? { database_name: item.resolvedResourceName || item.desiredName } : {}),
                ...(item.bindingType === 'r2_bucket' ? { bucket_name: item.resolvedResourceName || item.desiredName } : {}),
                ...(item.bindingType === 'queue' ? { queue_name: item.resolvedResourceName || item.desiredName } : {}),
              },
            });

            const alreadyInCreated = created.some(
              (c) => c.bindingName === item.bindingName && c.resourceId === item.resolvedResourceId
            );
            if (
              !alreadyInCreated &&
              !existingLinked.some((e) => e.bindingName === item.bindingName && e.resourceId === item.resolvedResourceId)
            ) {
              existingLinked.push({
                bindingName: item.bindingName,
                bindingType: item.bindingType,
                resourceId: item.resolvedResourceId,
              });
            }
            if (!verifications.some((v) => v.bindingName === item.bindingName && v.resourceId === item.resolvedResourceId)) {
              verifications.push({
                bindingName: item.bindingName,
                bindingType: item.bindingType,
                resourceId: item.resolvedResourceId,
                resourceName: item.resolvedResourceName || item.desiredName,
                verified: true,
                verificationMethod: 'pre-existing',
                detail: item.reason,
              });
            }
            await persistProgress(null);
          }
          continue;
        }

        if (item.status !== 'missing_to_create') continue;

        let resourceId = '';
        const resourceName = item.desiredName;

        // Persist in-flight creation intent & assert lease before mutating Cloudflare
        await persistProgress({
          bindingName: item.bindingName,
          bindingType: item.bindingType,
          desiredName: resourceName,
        });

        if (item.bindingType === 'd1') {
          const db = await createD1Database(env, token, account.cf_account_id, resourceName);
          resourceId = db.uuid;
        } else if (item.bindingType === 'kv_namespace') {
          const ns = await createKvNamespace(env, token, account.cf_account_id, resourceName);
          resourceId = ns.id;
        } else if (item.bindingType === 'r2_bucket') {
          const bucket = await createR2Bucket(env, token, account.cf_account_id, resourceName);
          resourceId = bucket.name || resourceName;
        } else if (item.bindingType === 'queue') {
          const q = await createQueue(env, token, account.cf_account_id, resourceName);
          resourceId = q.queue_name || resourceName;
        }

        if (!resourceId) continue;

        await assertLeaseAndRenew({
          bindingName: item.bindingName,
          bindingType: item.bindingType,
          desiredName: resourceName,
        });

        const verification = await verifyProvisionedResource(
          env,
          token,
          account.cf_account_id,
          item,
          resourceId,
          resourceName
        );
        verifications.push(verification);

        const now = new Date().toISOString();
        await env.DB.prepare(
          `INSERT INTO cloudflare_resources (
            id, organization_id, cloudflare_account_id, resource_type, resource_id, resource_name,
            environment_name, managed_by_clareos, metadata_json, created_at, updated_at
          ) VALUES (?, ?, ?, ?, ?, ?, ?, 1, ?, ?, ?)
          ON CONFLICT(organization_id, cloudflare_account_id, resource_type, resource_id) DO UPDATE SET
            resource_name = excluded.resource_name,
            metadata_json = excluded.metadata_json,
            updated_at = excluded.updated_at`
        )
          .bind(
            generateUuid(),
            params.organizationId,
            account.id,
            item.bindingType,
            resourceId,
            resourceName,
            params.environmentName,
            JSON.stringify({
              bindingName: item.bindingName,
              projectId: params.projectId,
              verified: verification.verified,
              verificationMethod: verification.verificationMethod,
            }),
            now,
            now
          )
          .run();

        await upsertAccountBindingResourceId(env, {
          organizationId: params.organizationId,
          projectId: params.projectId,
          environmentName: params.environmentName,
          cloudflareAccountId: account.id,
          bindingType: item.bindingType,
          bindingName: item.bindingName,
          resourceId,
          metadata: {
            ...(item.bindingType === 'd1' ? { database_name: resourceName } : {}),
            ...(item.bindingType === 'r2_bucket' ? { bucket_name: resourceName } : {}),
            ...(item.bindingType === 'queue' ? { queue_name: resourceName } : {}),
            verified: verification.verified,
          },
        });

        created.push({
          bindingName: item.bindingName,
          bindingType: item.bindingType,
          resourceId,
          resourceName,
        });

        // Incrementally flush created resource progress and clear pending intent
        await persistProgress(null);
      }

      const completedAt = new Date().toISOString();
      await runLeaseFencedWrite(async () => {
        currentPendingResource = null;
        const compRes = await env.DB.prepare(
          `UPDATE deployment_provisioning_runs
           SET status = 'completed', results_json = ?, verification_json = ?, completed_at = ?
           WHERE id = ? AND organization_id = ? AND status = 'running' AND results_json LIKE ?`
        )
          .bind(
            JSON.stringify({ created, existingLinked }),
            JSON.stringify({ entries: verifications }),
            completedAt,
            effectiveRunId,
            params.organizationId,
            leaseOwnerPattern
          )
          .run();
        if (Number(compRes.meta?.changes ?? 0) !== 1) {
          leaseActive = false;
          throw new Error('Resource provisioning lease was lost to a concurrent request.');
        }
        leaseActive = false;
      });

      await recordAuditLog(env, {
        organizationId: params.organizationId,
        actorUserId: params.userId,
        action: 'deployment.resources_provisioned',
        resourceType: 'worker_project',
        resourceId: params.projectId,
        status: 'success',
        ipAddress: params.ipAddress,
        details: {
          runId: effectiveRunId,
          cloudflareAccountId: account.id,
          environmentName: params.environmentName,
          createdCount: created.length,
          existingLinkedCount: existingLinked.length,
          verifiedCount: verifications.filter((v) => v.verified).length,
        },
      });

      return {
        runId: effectiveRunId,
        status: 'completed',
        created,
        existingLinked,
        verifications,
        plan,
      };
    } catch (err) {
      const safeMsg = redactSecrets(err instanceof Error ? err.message : 'Provisioning failed');
      if (leaseActive && effectiveRunId) {
        await runLeaseFencedWrite(async () => {
          await env.DB.prepare(
            `UPDATE deployment_provisioning_runs
             SET status = 'failed', results_json = ?, verification_json = ?, completed_at = ?
             WHERE id = ? AND organization_id = ? AND status = 'running' AND results_json LIKE ?`
          )
            .bind(
              buildResultsJson({ includeLease: false, errorMessage: safeMsg }),
              JSON.stringify({ entries: verifications }),
              new Date().toISOString(),
              effectiveRunId,
              params.organizationId,
              leaseOwnerPattern
            )
            .run()
            .catch(() => undefined);
          leaseActive = false;
        });
      }
      throw new Error(safeMsg);
    }
  } finally {
    heartbeatStopped = true;
    clearInterval(heartbeatTimer);
  }
}

export async function syncQueueConsumerForAccount(
  env: WorkerEnv,
  params: {
    organizationId: string;
    cloudflareAccountId: string;
    queueNameOrId: string;
    scriptName: string;
    batchSize?: number;
    maxRetries?: number;
    maxWaitTimeMs?: number;
    deadLetterQueue?: string;
    userId: string;
    ipAddress?: string;
  }
) {
  const account = await env.DB.prepare(
    `SELECT * FROM cloudflare_accounts WHERE id = ? AND organization_id = ?`
  )
    .bind(params.cloudflareAccountId, params.organizationId)
    .first<CloudflareAccountRow>();

  if (!account || account.status !== 'connected') {
    throw new Error('Connected Cloudflare account is required to attach Queue consumer.');
  }

  const token = await resolveAccountToken(env, account);
  const queues = await listQueues(env, token, account.cf_account_id);
  const queue = queues.find(
    (q) => q.queue_id === params.queueNameOrId || q.queue_name === params.queueNameOrId
  );
  if (!queue) {
    throw new Error(`Queue "${params.queueNameOrId}" was not found on account "${account.account_name}".`);
  }

  const result = await upsertQueueConsumer(env, token, account.cf_account_id, queue.queue_id, {
    scriptName: params.scriptName,
    type: 'worker',
    batchSize: params.batchSize,
    maxRetries: params.maxRetries,
    maxWaitTimeMs: params.maxWaitTimeMs,
    deadLetterQueue: params.deadLetterQueue,
  });

  await recordAuditLog(env, {
    organizationId: params.organizationId,
    actorUserId: params.userId,
    action: 'resource.queue_consumer_synced',
    resourceType: 'cloudflare_queue',
    resourceId: queue.queue_id,
    status: 'success',
    ipAddress: params.ipAddress,
    details: { queueName: queue.queue_name, scriptName: params.scriptName },
  });

  return { queue, consumer: result };
}

export async function assembleNormalizedWranglerState(
  env: WorkerEnv,
  params: {
    organizationId: string;
    projectId: string;
    environmentName: string;
    cloudflareAccountId?: string | null;
    format?: WranglerFormat;
  }
): Promise<{
  project: WranglerProjectInput;
  configRow: WranglerConfigRow | null;
  normalized: NormalizedWranglerConfig;
  renderedText: string;
  renderedToml: string;
  renderedJsonc: string;
  validation: WranglerValidationResult;
  syncState: {
    status: 'saved_only' | 'deployed' | 'drift';
    lastSavedAt: string | null;
    lastDeployedAt: string | null;
    savedVsDeployedDiff: ReturnType<typeof computeWranglerDiff> | null;
  };
  files: Array<{ filePath: string; contentText: string }>;
  bindings: WranglerBindingRow[];
}> {
  const project = await env.DB.prepare(
    `SELECT id, name, slug, main_module, compatibility_date, compatibility_flags_json, observability_enabled
     FROM worker_projects WHERE id = ? AND organization_id = ?`
  )
    .bind(params.projectId, params.organizationId)
    .first<WranglerProjectInput>();

  if (!project) {
    throw new Error('Worker project not found');
  }

  const [bindingsRes, configRow, files] = await Promise.all([
    env.DB.prepare(
      `SELECT id, environment_name, cloudflare_account_id, binding_type, binding_name,
              CASE WHEN binding_type = 'secret_text' THEN NULL ELSE plain_value END AS plain_value,
              resource_id, metadata_json
       FROM worker_bindings
       WHERE project_id = ? AND organization_id = ?
       ORDER BY environment_name ASC, binding_name ASC`
    )
      .bind(params.projectId, params.organizationId)
      .all<WranglerBindingRow>(),
    env.DB.prepare(
      `SELECT * FROM worker_configurations
       WHERE project_id = ? AND organization_id = ? AND environment_name = ?
         AND (cloudflare_account_id = ? OR cloudflare_account_id IS NULL)
       ORDER BY CASE WHEN cloudflare_account_id IS NOT NULL THEN 0 ELSE 1 END
       LIMIT 1`
    )
      .bind(params.projectId, params.organizationId, params.environmentName, params.cloudflareAccountId || '')
      .first<WranglerConfigRow>(),
    loadProjectFilesForAnalysis(env, params.organizationId, params.projectId),
  ]);

  const effective = resolveEffectiveBindings(
    bindingsRes.results,
    params.environmentName,
    params.cloudflareAccountId
  );

  const routes = parseJsonArray<WranglerConfigRow extends never ? never : { pattern: string; zone_name?: string; zone_id?: string; custom_domain?: boolean }>(
    configRow?.routes_json
  );
  const customDomains = parseJsonArray<string>(configRow?.custom_domains_json);
  const preservedUnknown = parseJsonObject(configRow?.preserved_unknown_json);
  const migrations = parseJsonArray<WranglerDoMigration>(configRow?.do_migrations_json);
  const queuesConsumers = parseJsonArray<WranglerQueueConsumer>(configRow?.queues_consumers_json);
  const buildParsed = parseJsonObject(configRow?.build_config_json);
  const assetsParsed = parseJsonObject(configRow?.assets_config_json);

  const vars: Record<string, string> = {};
  const secretNames: string[] = [];
  const d1_databases: NormalizedWranglerConfig['d1_databases'] = [];
  const kv_namespaces: NormalizedWranglerConfig['kv_namespaces'] = [];
  const r2_buckets: NormalizedWranglerConfig['r2_buckets'] = [];
  const durable_objects: NormalizedWranglerConfig['durable_objects'] = [];
  const queues_producers: NormalizedWranglerConfig['queues_producers'] = [];
  const services: NormalizedWranglerConfig['services'] = [];

  for (const b of effective) {
    const meta = parseJsonObject(b.metadata_json);
    if (b.binding_type === 'plain_text') {
      vars[b.binding_name] = b.plain_value || '';
    } else if (b.binding_type === 'secret_text') {
      secretNames.push(b.binding_name);
    } else if (b.binding_type === 'd1') {
      d1_databases.push({
        binding: b.binding_name,
        ...(typeof meta.database_name === 'string' && meta.database_name ? { database_name: meta.database_name } : {}),
        ...(b.resource_id ? { database_id: b.resource_id } : {}),
      });
    } else if (b.binding_type === 'kv_namespace') {
      kv_namespaces.push({
        binding: b.binding_name,
        ...(b.resource_id ? { id: b.resource_id } : {}),
      });
    } else if (b.binding_type === 'r2_bucket') {
      r2_buckets.push({
        binding: b.binding_name,
        bucket_name: b.resource_id || (typeof meta.bucket_name === 'string' ? meta.bucket_name : undefined),
      });
    } else if (b.binding_type === 'durable_object_namespace') {
      durable_objects.push({
        name: b.binding_name,
        class_name: typeof meta.class_name === 'string' && meta.class_name ? meta.class_name : b.resource_id || 'DurableObject',
        ...(typeof meta.script_name === 'string' && meta.script_name ? { script_name: meta.script_name } : {}),
      });
    } else if (b.binding_type === 'queue') {
      queues_producers.push({
        binding: b.binding_name,
        queue: b.resource_id || (typeof meta.queue_name === 'string' ? meta.queue_name : b.binding_name.toLowerCase()),
      });
    } else if (b.binding_type === 'service') {
      services.push({
        binding: b.binding_name,
        service: b.resource_id || project.slug,
        ...(typeof meta.environment === 'string' && meta.environment ? { environment: meta.environment } : {}),
      });
    }
  }

  const format: WranglerFormat =
    params.format || (configRow?.config_format === 'jsonc' ? 'jsonc' : 'toml');

  const normalized: NormalizedWranglerConfig = {
    format,
    name: project.slug,
    main: project.main_module,
    compatibility_date: configRow?.compatibility_date || project.compatibility_date,
    compatibility_flags: configRow?.compatibility_flags_json
      ? parseJsonArray<string>(configRow.compatibility_flags_json)
      : parseJsonArray<string>(project.compatibility_flags_json),
    observability_enabled:
      configRow?.observability_enabled !== null && configRow?.observability_enabled !== undefined
        ? configRow.observability_enabled === 1
        : project.observability_enabled === 1,
    account_id: null,
    routes: routes.map((r) => (typeof r === 'string' ? { pattern: r } : r)),
    custom_domains: customDomains,
    d1_databases,
    kv_namespaces,
    r2_buckets,
    durable_objects,
    migrations,
    queues_producers,
    queues_consumers: queuesConsumers,
    services,
    vars,
    secret_names: secretNames,
    build: Object.keys(buildParsed).length > 0 ? (buildParsed as NormalizedWranglerConfig['build']) : null,
    assets: Object.keys(assetsParsed).length > 0 ? (assetsParsed as NormalizedWranglerConfig['assets']) : null,
    environments: {},
    preservedUnknown,
  };

  const renderedToml = serializeWranglerConfig(normalized, {
    format: 'toml',
    secretNames,
  });
  const renderedJsonc = serializeWranglerConfig(normalized, {
    format: 'jsonc',
    existingRawText: configRow?.config_format === 'jsonc' ? configRow.raw_config_text : null,
    secretNames,
  });
  const renderedText = format === 'jsonc' ? renderedJsonc : renderedToml;

  const validation = validateNormalizedWranglerConfig(normalized, {
    projectFiles: files,
    targetEnvironment: params.environmentName,
  });

  // Saved vs Deployed comparison
  const savedHash = sha256Hex(
    JSON.stringify({
      mainModule: normalized.main,
      compatibilityDate: normalized.compatibility_date,
      compatibilityFlags: normalized.compatibility_flags,
      observabilityEnabled: normalized.observability_enabled,
      migrations: normalized.migrations,
      bindingsCount: effective.length,
      vars: normalized.vars,
      secretNames,
    })
  );
  const deployedSnap = configRow?.last_deployed_snapshot_json
    ? parseJsonObject(configRow.last_deployed_snapshot_json)
    : null;
  let syncStatus: 'saved_only' | 'deployed' | 'drift' = 'saved_only';
  if (configRow?.last_deployed_at) {
    syncStatus = configRow.sync_status === 'deployed' && deployedSnap ? 'deployed' : 'drift';
    if (
      deployedSnap &&
      (deployedSnap.mainModule !== normalized.main ||
        deployedSnap.compatibilityDate !== normalized.compatibility_date ||
        JSON.stringify(deployedSnap.compatibilityFlags || []) !== JSON.stringify(normalized.compatibility_flags) ||
        Boolean(deployedSnap.observabilityEnabled) !== Boolean(normalized.observability_enabled))
    ) {
      syncStatus = 'drift';
    }
  }
  void savedHash;

  return {
    project,
    configRow,
    normalized,
    renderedText,
    renderedToml,
    renderedJsonc,
    validation,
    syncState: {
      status: syncStatus,
      lastSavedAt: configRow?.updated_at || null,
      lastDeployedAt: configRow?.last_deployed_at || null,
      savedVsDeployedDiff:
        configRow?.last_deployed_snapshot_json && configRow?.last_saved_snapshot_json
          ? computeWranglerDiff(configRow.last_deployed_snapshot_json, configRow.last_saved_snapshot_json)
          : null,
    },
    files,
    bindings: bindingsRes.results,
  };
}

export async function applyNormalizedWranglerConfig(
  env: WorkerEnv,
  params: {
    organizationId: string;
    projectId: string;
    userId: string;
    environmentName: string;
    cloudflareAccountId?: string | null;
    config: NormalizedWranglerConfig;
    rawConfigText?: string | null;
    replaceBindings?: boolean;
    secretsToSet?: Record<string, string>;
    ipAddress?: string;
    canWriteSecrets?: boolean;
  }
): Promise<{
  savedEnvironment: string;
  bindingsSaved: number;
  bindingsRemoved: number;
  validation: WranglerValidationResult;
}> {
  const now = new Date().toISOString();
  const files = await loadProjectFilesForAnalysis(env, params.organizationId, params.projectId);
  const validation = validateNormalizedWranglerConfig(params.config, {
    projectFiles: files,
    targetEnvironment: params.environmentName,
  });

  if (!validation.valid) {
    throw new Error(`Configuration validation failed: ${validation.errors.join(' ')}`);
  }

  // Determine target environment values (top-level or env.<name>)
  const envOverride = params.config.environments[params.environmentName];
  const compatDate = envOverride?.compatibility_date || params.config.compatibility_date || '2026-01-01';
  const compatFlags = envOverride?.compatibility_flags || params.config.compatibility_flags || [];
  const obsEnabled =
    envOverride?.observability_enabled !== undefined && envOverride.observability_enabled !== null
      ? envOverride.observability_enabled
      : params.config.observability_enabled !== null
        ? params.config.observability_enabled
        : true;

  // Update project base settings if editing production / default environment
  if (params.environmentName === 'production') {
    await env.DB.prepare(
      `UPDATE worker_projects SET
        main_module = COALESCE(?, main_module),
        compatibility_date = ?,
        compatibility_flags_json = ?,
        observability_enabled = ?,
        updated_at = ?
       WHERE id = ? AND organization_id = ?`
    )
      .bind(
        params.config.main || null,
        compatDate,
        JSON.stringify(compatFlags),
        obsEnabled ? 1 : 0,
        now,
        params.projectId,
        params.organizationId
      )
      .run();
  }

  const routes = envOverride?.routes.length ? envOverride.routes : params.config.routes;
  const customDomains = envOverride?.custom_domains.length
    ? envOverride.custom_domains
    : params.config.custom_domains;
  const preservedUnknown = {
    ...(params.config.preservedUnknown || {}),
    ...(envOverride?.preservedUnknown && Object.keys(envOverride.preservedUnknown).length > 0
      ? { __envPreserved: envOverride.preservedUnknown }
      : {}),
  };

  const rawRendered =
    params.rawConfigText ||
    serializeWranglerConfig(params.config, {
      format: params.config.format,
      secretNames: params.config.secret_names,
    });

  const savedSnapshotJson = JSON.stringify(
    {
      mainModule: envOverride?.main || params.config.main,
      compatibilityDate: compatDate,
      compatibilityFlags: compatFlags,
      observabilityEnabled: obsEnabled,
      routes,
      customDomains,
      migrations: params.config.migrations,
      queuesConsumers: params.config.queues_consumers,
      build: params.config.build,
      assets: params.config.assets,
    },
    null,
    2
  );

  const existingCfg = await env.DB.prepare(
    `SELECT id, last_deployed_at FROM worker_configurations
     WHERE project_id = ? AND organization_id = ? AND environment_name = ?
       AND (cloudflare_account_id IS ? OR (? IS NULL AND cloudflare_account_id IS NULL))`
  )
    .bind(
      params.projectId,
      params.organizationId,
      params.environmentName,
      params.cloudflareAccountId || null,
      params.cloudflareAccountId || null
    )
    .first<{ id: string; last_deployed_at: string | null }>();

  const nextSyncStatus = existingCfg?.last_deployed_at ? 'drift' : 'saved_only';

  if (existingCfg) {
    await env.DB.prepare(
      `UPDATE worker_configurations SET
        compatibility_date = ?, compatibility_flags_json = ?, observability_enabled = ?,
        routes_json = ?, custom_domains_json = ?, config_format = ?, raw_config_text = ?,
        preserved_unknown_json = ?, durable_objects_json = ?, do_migrations_json = ?,
        queues_consumers_json = ?, build_config_json = ?, assets_config_json = ?,
        validation_json = ?, last_saved_snapshot_json = ?, sync_status = ?, updated_at = ?
       WHERE id = ? AND organization_id = ?`
    )
      .bind(
        compatDate,
        JSON.stringify(compatFlags),
        obsEnabled ? 1 : 0,
        JSON.stringify(routes),
        JSON.stringify(customDomains),
        params.config.format,
        rawRendered,
        JSON.stringify(preservedUnknown),
        JSON.stringify(envOverride?.durable_objects.length ? envOverride.durable_objects : params.config.durable_objects),
        JSON.stringify(params.config.migrations),
        JSON.stringify(envOverride?.queues_consumers.length ? envOverride.queues_consumers : params.config.queues_consumers),
        JSON.stringify(params.config.build || {}),
        JSON.stringify(params.config.assets || {}),
        JSON.stringify(validation),
        savedSnapshotJson,
        nextSyncStatus,
        now,
        existingCfg.id,
        params.organizationId
      )
      .run();
  } else {
    await env.DB.prepare(
      `INSERT INTO worker_configurations (
        id, organization_id, project_id, environment_name, cloudflare_account_id,
        compatibility_date, compatibility_flags_json, observability_enabled,
        routes_json, custom_domains_json, config_format, raw_config_text,
        preserved_unknown_json, durable_objects_json, do_migrations_json,
        queues_consumers_json, build_config_json, assets_config_json,
        validation_json, last_saved_snapshot_json, sync_status, created_at, updated_at
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
    )
      .bind(
        generateUuid(),
        params.organizationId,
        params.projectId,
        params.environmentName,
        params.cloudflareAccountId || null,
        compatDate,
        JSON.stringify(compatFlags),
        obsEnabled ? 1 : 0,
        JSON.stringify(routes),
        JSON.stringify(customDomains),
        params.config.format,
        rawRendered,
        JSON.stringify(preservedUnknown),
        JSON.stringify(envOverride?.durable_objects.length ? envOverride.durable_objects : params.config.durable_objects),
        JSON.stringify(params.config.migrations),
        JSON.stringify(envOverride?.queues_consumers.length ? envOverride.queues_consumers : params.config.queues_consumers),
        JSON.stringify(params.config.build || {}),
        JSON.stringify(params.config.assets || {}),
        JSON.stringify(validation),
        savedSnapshotJson,
        'saved_only',
        now,
        now
      )
      .run();
  }

  // Upsert bindings from config without ever deleting secrets
  const d1List = envOverride?.d1_databases.length ? envOverride.d1_databases : params.config.d1_databases;
  const kvList = envOverride?.kv_namespaces.length ? envOverride.kv_namespaces : params.config.kv_namespaces;
  const r2List = envOverride?.r2_buckets.length ? envOverride.r2_buckets : params.config.r2_buckets;
  const doList = envOverride?.durable_objects.length ? envOverride.durable_objects : params.config.durable_objects;
  const qProducers = envOverride?.queues_producers.length
    ? envOverride.queues_producers
    : params.config.queues_producers;
  const svcList = envOverride?.services.length ? envOverride.services : params.config.services;
  const varsObj = envOverride && Object.keys(envOverride.vars).length > 0 ? envOverride.vars : params.config.vars;

  const incomingBindings: Array<{
    bindingType: string;
    bindingName: string;
    plainValue: string | null;
    resourceId: string | null;
    metadata: Record<string, unknown>;
  }> = [];

  for (const d of d1List) {
    incomingBindings.push({
      bindingType: 'd1',
      bindingName: d.binding,
      plainValue: null,
      resourceId: d.database_id || null,
      metadata: {
        ...(d.database_name ? { database_name: d.database_name } : {}),
        ...(d.preview_database_id ? { preview_database_id: d.preview_database_id } : {}),
      },
    });
  }
  for (const k of kvList) {
    incomingBindings.push({
      bindingType: 'kv_namespace',
      bindingName: k.binding,
      plainValue: null,
      resourceId: k.id || null,
      metadata: k.preview_id ? { preview_id: k.preview_id } : {},
    });
  }
  for (const r of r2List) {
    incomingBindings.push({
      bindingType: 'r2_bucket',
      bindingName: r.binding,
      plainValue: null,
      resourceId: r.bucket_name || null,
      metadata: {
        ...(r.bucket_name ? { bucket_name: r.bucket_name } : {}),
        ...(r.preview_bucket_name ? { preview_bucket_name: r.preview_bucket_name } : {}),
      },
    });
  }
  for (const dob of doList) {
    incomingBindings.push({
      bindingType: 'durable_object_namespace',
      bindingName: dob.name,
      plainValue: null,
      resourceId: dob.class_name,
      metadata: {
        class_name: dob.class_name,
        ...(dob.script_name ? { script_name: dob.script_name } : {}),
        ...(dob.environment ? { environment: dob.environment } : {}),
      },
    });
  }
  for (const qp of qProducers) {
    incomingBindings.push({
      bindingType: 'queue',
      bindingName: qp.binding,
      plainValue: null,
      resourceId: qp.queue,
      metadata: {
        queue_name: qp.queue,
        ...(qp.delivery_delay !== undefined ? { delivery_delay: qp.delivery_delay } : {}),
      },
    });
  }
  for (const svc of svcList) {
    incomingBindings.push({
      bindingType: 'service',
      bindingName: svc.binding,
      plainValue: null,
      resourceId: svc.service,
      metadata: svc.environment ? { environment: svc.environment } : {},
    });
  }
  for (const [k, v] of Object.entries(varsObj)) {
    incomingBindings.push({
      bindingType: 'plain_text',
      bindingName: k,
      plainValue: v,
      resourceId: null,
      metadata: {},
    });
  }

  let bindingsSaved = 0;
  for (const item of incomingBindings) {
    const existingRow = await env.DB.prepare(
      `SELECT id FROM worker_bindings
       WHERE project_id = ? AND organization_id = ? AND environment_name = ?
         AND (cloudflare_account_id IS ? OR (? IS NULL AND cloudflare_account_id IS NULL))
         AND binding_name = ?`
    )
      .bind(
        params.projectId,
        params.organizationId,
        params.environmentName,
        params.cloudflareAccountId || null,
        params.cloudflareAccountId || null,
        item.bindingName
      )
      .first<{ id: string }>();

    if (existingRow) {
      await env.DB.prepare(
        `UPDATE worker_bindings SET
          binding_type = ?, plain_value = ?, resource_id = ?, metadata_json = ?,
          requires_remote_approval = 1, approved_at = COALESCE(approved_at, ?), updated_at = ?
         WHERE id = ? AND organization_id = ?`
      )
        .bind(
          item.bindingType,
          item.plainValue,
          item.resourceId,
          JSON.stringify(item.metadata),
          now,
          now,
          existingRow.id,
          params.organizationId
        )
        .run();
    } else {
      await env.DB.prepare(
        `INSERT INTO worker_bindings (
          id, organization_id, project_id, environment_name, cloudflare_account_id,
          binding_type, binding_name, plain_value, encrypted_value, value_iv,
          key_version, resource_id, metadata_json, requires_remote_approval, approved_at,
          created_at, updated_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, NULL, NULL, 'v1', ?, ?, 1, ?, ?, ?)`
      )
        .bind(
          generateUuid(),
          params.organizationId,
          params.projectId,
          params.environmentName,
          params.cloudflareAccountId || null,
          item.bindingType,
          item.bindingName,
          item.plainValue,
          item.resourceId,
          JSON.stringify(item.metadata),
          now,
          now,
          now
        )
        .run();
    }
    bindingsSaved++;
  }

  // Optional write-only secrets supplied explicitly during import
  if (params.secretsToSet && Object.keys(params.secretsToSet).length > 0) {
    if (!params.canWriteSecrets) {
      throw new Error('Permission "projects.secrets" is required to save secret bindings.');
    }
    const encKey = getEncryptionKey(env);
    const keyVersion = env.ENCRYPTION_KEY_VERSION || 'v1';
    for (const [secName, secValue] of Object.entries(params.secretsToSet)) {
      if (!secValue) continue;
      const enc = await encryptSecret(secValue, encKey);
      const existingSec = await env.DB.prepare(
        `SELECT id FROM worker_bindings
         WHERE project_id = ? AND organization_id = ? AND environment_name = ?
           AND (cloudflare_account_id IS ? OR (? IS NULL AND cloudflare_account_id IS NULL))
           AND binding_name = ?`
      )
        .bind(
          params.projectId,
          params.organizationId,
          params.environmentName,
          params.cloudflareAccountId || null,
          params.cloudflareAccountId || null,
          secName
        )
        .first<{ id: string }>();
      if (existingSec) {
        await env.DB.prepare(
          `UPDATE worker_bindings SET binding_type = 'secret_text', plain_value = NULL,
            encrypted_value = ?, value_iv = ?, key_version = ?, updated_at = ?
           WHERE id = ? AND organization_id = ?`
        )
          .bind(enc.ciphertext, enc.iv, keyVersion, now, existingSec.id, params.organizationId)
          .run();
      } else {
        await env.DB.prepare(
          `INSERT INTO worker_bindings (
            id, organization_id, project_id, environment_name, cloudflare_account_id,
            binding_type, binding_name, plain_value, encrypted_value, value_iv,
            key_version, resource_id, metadata_json, requires_remote_approval, approved_at,
            created_at, updated_at
          ) VALUES (?, ?, ?, ?, ?, 'secret_text', ?, NULL, ?, ?, ?, NULL, '{}', 0, ?, ?, ?)`
        )
          .bind(
            generateUuid(),
            params.organizationId,
            params.projectId,
            params.environmentName,
            params.cloudflareAccountId || null,
            secName,
            enc.ciphertext,
            enc.iv,
            keyVersion,
            now,
            now,
            now
          )
          .run();
      }
      bindingsSaved++;
    }
  }

  let bindingsRemoved = 0;
  if (params.replaceBindings) {
    const keepNames = new Set(incomingBindings.map((i) => i.bindingName));
    const currentRows = await env.DB.prepare(
      `SELECT id, binding_name, binding_type FROM worker_bindings
       WHERE project_id = ? AND organization_id = ? AND environment_name = ?
         AND (cloudflare_account_id IS ? OR (? IS NULL AND cloudflare_account_id IS NULL))`
    )
      .bind(
        params.projectId,
        params.organizationId,
        params.environmentName,
        params.cloudflareAccountId || null,
        params.cloudflareAccountId || null
      )
      .all<{ id: string; binding_name: string; binding_type: string }>();

    for (const row of currentRows.results) {
      if (row.binding_type === 'secret_text') continue; // Never drop encrypted secrets implicitly on config import
      if (!keepNames.has(row.binding_name)) {
        await env.DB.prepare(
          `DELETE FROM worker_bindings WHERE id = ? AND organization_id = ?`
        )
          .bind(row.id, params.organizationId)
          .run();
        bindingsRemoved++;
      }
    }
  }

  await recordAuditLog(env, {
    organizationId: params.organizationId,
    actorUserId: params.userId,
    action: 'project.wrangler_config_saved',
    resourceType: 'worker_project',
    resourceId: params.projectId,
    status: 'success',
    ipAddress: params.ipAddress,
    details: {
      environmentName: params.environmentName,
      format: params.config.format,
      bindingsSaved,
      bindingsRemoved,
    },
  });

  return {
    savedEnvironment: params.environmentName,
    bindingsSaved,
    bindingsRemoved,
    validation,
  };
}

export async function verifyDeploymentEndpointHealth(
  env: Pick<WorkerEnv, 'fetchImpl' | 'dnsLookup'>,
  endpointUrl: string
): Promise<{
  ok: boolean;
  status: number | null;
  latencyMs: number;
  checkedUrl: string;
  error?: string;
}> {
  const started = Date.now();
  const validation = validateUpstreamUrl(endpointUrl);
  if (!validation.valid || !validation.normalizedUrl) {
    return {
      ok: false,
      status: null,
      latencyMs: Date.now() - started,
      checkedUrl: endpointUrl,
      error: validation.error || 'Invalid Worker endpoint URL',
    };
  }

  try {
    const { response } = await safeOutboundFetch(validation.normalizedUrl, {
      method: 'GET',
      timeoutMs: 5000,
      allowRedirects: false,
      fetchImpl: env.fetchImpl,
      dnsLookup: env.dnsLookup,
      validateUrl: (u) => validateUpstreamUrl(u),
    });
    return {
      ok: response.status >= 200 && response.status < 500,
      status: response.status,
      latencyMs: Date.now() - started,
      checkedUrl: validation.normalizedUrl,
    };
  } catch (err) {
    return {
      ok: false,
      status: null,
      latencyMs: Date.now() - started,
      checkedUrl: validation.normalizedUrl,
      error: redactSecrets(err instanceof Error ? err.message : 'Health probe failed'),
    };
  }
}

export async function loadProjectFilesForAnalysis(
  env: WorkerEnv,
  organizationId: string,
  projectId: string
): Promise<Array<{ filePath: string; contentText: string }>> {
  const rows = await env.DB.prepare(
    `SELECT file_path, content_text, r2_key FROM project_files
     WHERE project_id = ? AND organization_id = ? ORDER BY file_path ASC`
  )
    .bind(projectId, organizationId)
    .all<{ file_path: string; content_text: string | null; r2_key: string | null }>();

  const out: Array<{ filePath: string; contentText: string }> = [];
  for (const row of rows.results) {
    let text = row.content_text ?? '';
    if (!text && row.r2_key) {
      const obj = await getSourceBucket(env).get(row.r2_key);
      if (obj) text = await obj.text();
    }
    out.push({ filePath: row.file_path, contentText: text });
  }
  return out;
}

/**
 * Optional Node-only Wrangler CLI executor gated behind ENABLE_LOCAL_WRANGLER_DEPLOY === 'true'.
 * In standard Cloudflare Workers isolates (and tests by default), ClareOS deploys directly via the
 * Cloudflare Workers Script Upload REST API without spawning local child processes.
 */
export async function maybeRunLocalWranglerDeploy(
  env: WorkerEnv,
  params: {
    apiToken: string;
    cfAccountId: string;
    wranglerToml: string;
    files: Array<{ filePath: string; contentText: string }>;
  }
): Promise<{ executed: boolean; output?: string; reason?: string }> {
  const isNode = typeof process !== 'undefined' && Boolean(process.versions?.node);
  const enabled = env.ENABLE_LOCAL_WRANGLER_DEPLOY === 'true' || (isNode && process.env.ENABLE_LOCAL_WRANGLER_DEPLOY === 'true');
  if (!isNode || !enabled) {
    return {
      executed: false,
      reason: 'Local Wrangler CLI disabled; using direct Cloudflare Workers API upload.',
    };
  }

  const dynImport = (specifier: string) =>
    (Function('s', 'return import(s)') as (s: string) => Promise<unknown>)(specifier);
  const cp = (await dynImport('node:child_process')) as typeof import('node:child_process');
  const fs = (await dynImport('node:fs/promises')) as typeof import('node:fs/promises');
  const os = (await dynImport('node:os')) as typeof import('node:os');
  const path = (await dynImport('node:path')) as typeof import('node:path');

  const workDir = await fs.mkdtemp(path.join(os.tmpdir(), 'clareos-wrangler-'));
  try {
    const configPath = path.join(workDir, 'wrangler.toml');
    await fs.writeFile(configPath, params.wranglerToml, 'utf8');
    for (const file of params.files) {
      const target = path.resolve(workDir, file.filePath);
      if (!target.startsWith(`${workDir}${path.sep}`)) {
        throw new Error(`Unsafe file path in Wrangler package: ${file.filePath}`);
      }
      await fs.mkdir(path.dirname(target), { recursive: true });
      await fs.writeFile(target, file.contentText, 'utf8');
    }

    const output = await new Promise<string>((resolve, reject) => {
      cp.execFile(
        'npx',
        ['--no-install', 'wrangler', 'deploy', '--config', configPath],
        {
          cwd: workDir,
          timeout: 60_000,
          env: {
            ...process.env,
            CLOUDFLARE_API_TOKEN: params.apiToken,
            CLOUDFLARE_ACCOUNT_ID: params.cfAccountId,
          },
        },
        (err, stdout, stderr) => {
          if (err) {
            reject(new Error(redactSecrets(stderr || err.message)));
          } else {
            resolve(redactSecrets(`${stdout}\n${stderr}`.trim()));
          }
        }
      );
    });

    return { executed: true, output };
  } finally {
    await fs.rm(workDir, { recursive: true, force: true }).catch(() => undefined);
  }
}

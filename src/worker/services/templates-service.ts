import {
  listD1Databases,
  listKvNamespaces,
  listQueues,
  listR2Buckets,
  listWorkers,
} from '../../integrations/cloudflare';
import { encryptSecret, generateSecureToken, generateUuid, redactSecrets, sha256Hex } from '../crypto';
import {
  getEncryptionKey,
  inferModuleContentType,
  recordAuditLog,
  sanitizeModulePath,
} from '../security';
import type { WorkerEnv } from '../types';
import type {
  ApplicationTemplateRecord,
  ApplicationTemplateVersionRecord,
  CatalogExternalServiceItem,
  CatalogPromotionBuildClassification,
  ProvisioningSelectionOverride,
  TemplateApplicationPlan,
  TemplateApplicationType,
  TemplateBlueprint,
  TemplateCategory,
  TemplateCuratorTrustStatus,
  TemplateDeploymentReadiness,
  TemplateDriftComparison,
  TemplateDriftItem,
  TemplateEnvVarDefinition,
  TemplateInstallabilityServiceItem,
  TemplateInstallabilitySummary,
  TemplateParameterDefinition,
  TemplatePlannedResourceItem,
  TemplateResourceDeclaration,
  TemplateResourceOverrideInput,
  TemplateSecretDeclaration,
  TemplateSourceType,
  TemplateStarterFile,
  TemplateStatus,
  TemplateUpdateProposalRecord,
  TemplateValidationIssue,
  TemplateValidationResult,
} from '../../types/api';
import { inspectProjectBuildManifest } from './build-execution';
import { BUILTIN_TEMPLATES } from './builtin-templates';
import { resolveAccountToken, type CloudflareAccountRow } from './credentials';
import { createDeploymentBatch, runDeploymentPreflight } from './deployment-engine';
import { isSafeRepoFullName, syncProjectFilesFromGithub } from './git-source';
import { createProjectRevisionSnapshot, saveProjectBinding } from './projects';
import {
  applyNormalizedWranglerConfig,
  assembleNormalizedWranglerState,
  provisionMissingResources,
} from './wrangler-config';
import {
  serializeWranglerConfig,
  validateNormalizedWranglerConfig,
  type NormalizedWranglerConfig,
} from './wrangler-parser';

const VALID_BINDING_IDENTIFIER_RE = /^[A-Za-z_][A-Za-z0-9_]*$/;
const COMPAT_DATE_RE = /^\d{4}-\d{2}-\d{2}$/;
const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const HEX32_RE = /^[0-9a-f]{32}$/i;
const PLACEHOLDER_RE = /\{\{\s*([a-zA-Z0-9_]+)\s*\}\}/g;

const SECRET_VALUE_PATTERNS: Array<{ code: string; pattern: RegExp; label: string }> = [
  { code: 'SECRET_TOKEN_PATTERN', pattern: /\bsk_(?:live|test)_[A-Za-z0-9]{12,}\b/, label: 'Stripe-style secret key' },
  { code: 'SECRET_TOKEN_PATTERN', pattern: /\b(?:ghp|gho|ghu|ghs)_[A-Za-z0-9]{20,}\b/, label: 'GitHub OAuth/PAT token' },
  { code: 'SECRET_TOKEN_PATTERN', pattern: /\bgithub_pat_[A-Za-z0-9_]{20,}\b/, label: 'GitHub fine-grained PAT' },
  { code: 'SECRET_TOKEN_PATTERN', pattern: /\bxox[baprs]-[A-Za-z0-9-]{10,}\b/, label: 'Slack token' },
  { code: 'SECRET_TOKEN_PATTERN', pattern: /\bAKIA[0-9A-Z]{16}\b/, label: 'AWS access key' },
  { code: 'SECRET_TOKEN_PATTERN', pattern: /-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----/, label: 'Private key block' },
  { code: 'SECRET_TOKEN_PATTERN', pattern: /\bBearer\s+[A-Za-z0-9._~+/-]{24,}\b/, label: 'Hardcoded Bearer credential' },
];

const SENSITIVE_VAR_NAME_RE = /(?:SECRET|PASSWORD|PASSWD|PRIVATE_KEY|API_KEY|ACCESS_TOKEN|REFRESH_TOKEN|AUTH_TOKEN|SIGNING_KEY|WEBHOOK_SECRET)/i;
const PRIVACY_SAFE_PLACEHOLDER_RE = /^(\{\{[^}]+\}\}|<[^>]+>|replace[-_ ]?me|changeme|example|sample|)$/i;

export class TemplateServiceError extends Error {
  public readonly status: number;
  public readonly details?: Record<string, unknown>;
  constructor(message: string, status = 400, details?: Record<string, unknown>) {
    super(message);
    this.name = 'TemplateServiceError';
    this.status = status;
    this.details = details;
  }
}

function safeJsonParse<T>(raw: string | null | undefined, fallback: T): T {
  if (!raw) return fallback;
  try {
    return JSON.parse(raw) as T;
  } catch {
    return fallback;
  }
}

export function toSlug(input: string): string {
  return (
    input
      .toLowerCase()
      .replace(/[^a-z0-9-]+/g, '-')
      .replace(/^-+|-+$/g, '')
      .slice(0, 60) || 'app-template'
  );
}

function escapeJsStringLiteral(val: string): string {
  return val.replace(/\\/g, '\\\\').replace(/"/g, '\\"').replace(/'/g, "\\'");
}

function detectSecretLeakInText(text: string): string | null {
  for (const rule of SECRET_VALUE_PATTERNS) {
    if (rule.pattern.test(text)) {
      return rule.label;
    }
  }
  return null;
}

function scanObjectForSecrets(
  value: unknown,
  path: string,
  errors: TemplateValidationIssue[],
  depth = 0
): void {
  if (depth > 8 || value === null || value === undefined) return;
  if (typeof value === 'string') {
    const leak = detectSecretLeakInText(value);
    if (leak) {
      errors.push({
        severity: 'error',
        code: 'EMBEDDED_SECRET_DETECTED',
        path,
        message: `Potential secret material (${leak}) detected in template field "${path}". Secrets must never be stored in templates.`,
        suggestion: 'Remove the secret value and declare it in secretDeclarations instead.',
      });
    }
    return;
  }
  if (Array.isArray(value)) {
    value.forEach((item, idx) => scanObjectForSecrets(item, `${path}[${idx}]`, errors, depth + 1));
    return;
  }
  if (typeof value === 'object') {
    for (const [k, v] of Object.entries(value as Record<string, unknown>)) {
      if (
        SENSITIVE_VAR_NAME_RE.test(k) &&
        typeof v === 'string' &&
        v.trim().length > 0 &&
        !PRIVACY_SAFE_PLACEHOLDER_RE.test(v.trim())
      ) {
        errors.push({
          severity: 'error',
          code: 'SENSITIVE_KEY_WITH_VALUE',
          path: `${path}.${k}`,
          message: `Sensitive key "${k}" contains a non-placeholder literal value inside the template.`,
          suggestion: 'Declare secret keys in secretDeclarations without storing values.',
        });
      }
      scanObjectForSecrets(v, `${path}.${k}`, errors, depth + 1);
    }
  }
}

export function substituteTemplatePlaceholders(
  raw: string,
  values: Record<string, string | boolean>,
  options?: { escapeForCode?: boolean }
): string {
  return raw.replace(PLACEHOLDER_RE, (full, key: string) => {
    if (Object.prototype.hasOwnProperty.call(values, key)) {
      const str = String(values[key]);
      return options?.escapeForCode ? escapeJsStringLiteral(str) : str;
    }
    return full;
  });
}

function sanitizeResourceName(raw: string, bindingType: TemplateResourceDeclaration['bindingType']): string {
  const cleaned = raw
    .trim()
    .replace(/[^a-zA-Z0-9_-]+/g, '-')
    .replace(/^-+|-+$/g, '')
    .slice(0, 62);
  if (bindingType === 'd1' || bindingType === 'r2_bucket' || bindingType === 'queue') {
    return (cleaned.toLowerCase() || 'resource').replace(/_/g, '-');
  }
  return cleaned || 'resource';
}

export function buildBlueprintNormalizedWranglerConfig(
  blueprint: TemplateBlueprint,
  options: {
    scriptSlug: string;
    resolvedValues: Record<string, string | boolean>;
    environmentName?: string;
    resolvedResources?: Array<{
      bindingName: string;
      bindingType: TemplateResourceDeclaration['bindingType'];
      resourceName: string;
      resourceId?: string | null;
      className?: string;
      scriptName?: string;
      environment?: string;
    }>;
  }
): NormalizedWranglerConfig {
  const vars: Record<string, string> = {};
  for (const v of blueprint.envVars) {
    let val = v.defaultValue || '';
    if (v.parameterKey && Object.prototype.hasOwnProperty.call(options.resolvedValues, v.parameterKey)) {
      val = String(options.resolvedValues[v.parameterKey]);
    } else {
      val = substituteTemplatePlaceholders(val, options.resolvedValues);
    }
    vars[v.name] = val;
  }

  const d1_databases: NormalizedWranglerConfig['d1_databases'] = [];
  const kv_namespaces: NormalizedWranglerConfig['kv_namespaces'] = [];
  const r2_buckets: NormalizedWranglerConfig['r2_buckets'] = [];
  const durable_objects: NormalizedWranglerConfig['durable_objects'] = [];
  const queues_producers: NormalizedWranglerConfig['queues_producers'] = [];
  const services: NormalizedWranglerConfig['services'] = [];

  const resourceList =
    options.resolvedResources ||
    blueprint.resources.map((r) => {
      const paramVal =
        r.parameterKey && Object.prototype.hasOwnProperty.call(options.resolvedValues, r.parameterKey)
          ? String(options.resolvedValues[r.parameterKey])
          : substituteTemplatePlaceholders(r.defaultNameTemplate || `${options.scriptSlug}-${r.bindingName}`, options.resolvedValues);
      return {
        bindingName: r.bindingName,
        bindingType: r.bindingType,
        resourceName: sanitizeResourceName(paramVal, r.bindingType),
        resourceId: null,
        className: r.className,
        scriptName: r.scriptName,
        environment: r.environment,
      };
    });

  for (const r of resourceList) {
    if (r.bindingType === 'd1') {
      d1_databases.push({
        binding: r.bindingName,
        database_name: r.resourceName,
        ...(r.resourceId ? { database_id: r.resourceId } : {}),
      });
    } else if (r.bindingType === 'kv_namespace') {
      kv_namespaces.push({
        binding: r.bindingName,
        ...(r.resourceId ? { id: r.resourceId } : {}),
      });
    } else if (r.bindingType === 'r2_bucket') {
      r2_buckets.push({
        binding: r.bindingName,
        bucket_name: r.resourceId || r.resourceName,
      });
    } else if (r.bindingType === 'queue') {
      queues_producers.push({
        binding: r.bindingName,
        queue: r.resourceId || r.resourceName,
      });
    } else if (r.bindingType === 'durable_object_namespace') {
      durable_objects.push({
        name: r.bindingName,
        class_name: r.className || r.resourceName || 'DurableObject',
        ...(r.scriptName ? { script_name: r.scriptName } : {}),
        ...(r.environment ? { environment: r.environment } : {}),
      });
    } else if (r.bindingType === 'service') {
      services.push({
        binding: r.bindingName,
        service: r.resourceId || r.scriptName || r.resourceName,
        ...(r.environment ? { environment: r.environment } : {}),
      });
    }
  }

  for (const doItem of blueprint.wrangler.durableObjects || []) {
    if (!durable_objects.some((d) => d.name === doItem.name)) {
      durable_objects.push({ ...doItem });
    }
  }
  for (const svcItem of blueprint.wrangler.services || []) {
    if (!services.some((s) => s.binding === svcItem.binding)) {
      services.push({ ...svcItem });
    }
  }

  const queuesConsumers = (blueprint.wrangler.queuesConsumers || []).map((qc) => ({
    ...qc,
    queue: sanitizeResourceName(substituteTemplatePlaceholders(qc.queue, options.resolvedValues), 'queue'),
  }));

  const buildCfg = blueprint.wrangler.build
    ? {
        ...blueprint.wrangler.build,
        ...(blueprint.wrangler.build.command
          ? { command: substituteTemplatePlaceholders(blueprint.wrangler.build.command, options.resolvedValues) }
          : {}),
        ...(blueprint.wrangler.build.cwd
          ? { cwd: substituteTemplatePlaceholders(blueprint.wrangler.build.cwd, options.resolvedValues) }
          : {}),
      }
    : null;

  const assetsCfg = blueprint.wrangler.assets
    ? {
        ...blueprint.wrangler.assets,
        ...(blueprint.wrangler.assets.directory
          ? { directory: substituteTemplatePlaceholders(blueprint.wrangler.assets.directory, options.resolvedValues) }
          : {}),
      }
    : null;

  const routes: NormalizedWranglerConfig['routes'] = [];
  const customDomains: string[] = [];
  if (blueprint.routing.mode === 'custom_domain' && blueprint.routing.hostnameTemplate) {
    const resolvedHost = substituteTemplatePlaceholders(blueprint.routing.hostnameTemplate, options.resolvedValues).trim();
    if (resolvedHost && !PLACEHOLDER_RE.test(resolvedHost)) {
      customDomains.push(resolvedHost);
    }
  } else if (blueprint.routing.mode === 'worker_route' && blueprint.routing.routePatternTemplate) {
    const resolvedPattern = substituteTemplatePlaceholders(blueprint.routing.routePatternTemplate, options.resolvedValues).trim();
    if (resolvedPattern && !PLACEHOLDER_RE.test(resolvedPattern)) {
      routes.push({ pattern: resolvedPattern });
    }
  }

  return {
    format: blueprint.wrangler.format || 'toml',
    name: options.scriptSlug,
    main: blueprint.runtime.mainModule,
    compatibility_date: blueprint.runtime.compatibilityDate,
    compatibility_flags: blueprint.runtime.compatibilityFlags || [],
    observability_enabled: blueprint.runtime.observabilityEnabled,
    account_id: null,
    routes,
    custom_domains: customDomains,
    d1_databases,
    kv_namespaces,
    r2_buckets,
    durable_objects,
    migrations: blueprint.wrangler.migrations || [],
    queues_producers,
    queues_consumers: queuesConsumers,
    services,
    vars,
    secret_names: blueprint.secretDeclarations.map((s) => s.name),
    build: buildCfg,
    assets: assetsCfg,
    environments: {},
    preservedUnknown: blueprint.wrangler.preservedUnknown || {},
  };
}

export function validateTemplateBlueprint(blueprint: TemplateBlueprint): TemplateValidationResult {
  const errors: TemplateValidationIssue[] = [];
  const warnings: TemplateValidationIssue[] = [];

  if (!blueprint.runtime || typeof blueprint.runtime !== 'object') {
    errors.push({
      severity: 'error',
      code: 'MISSING_RUNTIME',
      path: 'runtime',
      message: 'Blueprint runtime metadata is required.',
    });
  } else {
    try {
      sanitizeModulePath(blueprint.runtime.mainModule);
    } catch (err) {
      errors.push({
        severity: 'error',
        code: 'INVALID_MAIN_MODULE',
        path: 'runtime.mainModule',
        message: err instanceof Error ? err.message : 'Invalid mainModule path.',
      });
    }
    if (!COMPAT_DATE_RE.test(blueprint.runtime.compatibilityDate || '')) {
      errors.push({
        severity: 'error',
        code: 'INVALID_COMPAT_DATE',
        path: 'runtime.compatibilityDate',
        message: 'compatibilityDate must use YYYY-MM-DD format.',
      });
    }
  }

  // Secret declaration hygiene: never allow secret values in declarations
  const seenSecrets = new Set<string>();
  for (let i = 0; i < (blueprint.secretDeclarations || []).length; i++) {
    const rawDecl = blueprint.secretDeclarations[i] as TemplateSecretDeclaration & Record<string, unknown>;
    if (!VALID_BINDING_IDENTIFIER_RE.test(rawDecl.name || '')) {
      errors.push({
        severity: 'error',
        code: 'INVALID_SECRET_NAME',
        path: `secretDeclarations[${i}].name`,
        message: `Secret binding "${rawDecl.name}" must be a valid JS identifier.`,
      });
    } else if (seenSecrets.has(rawDecl.name)) {
      errors.push({
        severity: 'error',
        code: 'DUPLICATE_SECRET_NAME',
        path: `secretDeclarations[${i}].name`,
        message: `Duplicate secret declaration "${rawDecl.name}".`,
      });
    }
    seenSecrets.add(rawDecl.name);

    for (const forbiddenKey of ['value', 'secretValue', 'encryptedValue', 'plainValue', 'defaultValue']) {
      if (rawDecl[forbiddenKey] !== undefined && rawDecl[forbiddenKey] !== null && String(rawDecl[forbiddenKey]).trim() !== '') {
        errors.push({
          severity: 'error',
          code: 'SECRET_VALUE_FORBIDDEN',
          path: `secretDeclarations[${i}].${forbiddenKey}`,
          message: `Secret declaration "${rawDecl.name}" must not contain a secret value.`,
          suggestion: 'Secrets are collected separately when creating an application.',
        });
      }
    }
  }

  // Env vars hygiene & duplicate check
  const seenEnv = new Set<string>();
  for (let i = 0; i < (blueprint.envVars || []).length; i++) {
    const v = blueprint.envVars[i];
    if (!VALID_BINDING_IDENTIFIER_RE.test(v.name || '')) {
      errors.push({
        severity: 'error',
        code: 'INVALID_ENV_VAR_NAME',
        path: `envVars[${i}].name`,
        message: `Environment variable "${v.name}" must be a valid JS identifier.`,
      });
    }
    if (seenEnv.has(v.name)) {
      errors.push({
        severity: 'error',
        code: 'DUPLICATE_ENV_VAR',
        path: `envVars[${i}].name`,
        message: `Duplicate environment variable "${v.name}".`,
      });
    }
    seenEnv.add(v.name);

    if (seenSecrets.has(v.name)) {
      errors.push({
        severity: 'error',
        code: 'VAR_SECRET_COLLISION',
        path: `envVars[${i}].name`,
        message: `"${v.name}" is declared as both a non-secret envVar and a secretDeclaration.`,
      });
    }

    if (
      SENSITIVE_VAR_NAME_RE.test(v.name) &&
      v.defaultValue &&
      !PRIVACY_SAFE_PLACEHOLDER_RE.test(v.defaultValue.trim())
    ) {
      errors.push({
        severity: 'error',
        code: 'SENSITIVE_ENV_VAR_DEFAULT',
        path: `envVars[${i}].defaultValue`,
        message: `Environment variable "${v.name}" appears to contain a sensitive credential value. Move it to secretDeclarations.`,
      });
    }
  }

  // Resource declarations & production-identifier blockers
  const seenBindings = new Set<string>();
  const seenNamesByType = new Map<string, Set<string>>();
  for (let i = 0; i < (blueprint.resources || []).length; i++) {
    const r = blueprint.resources[i] as TemplateResourceDeclaration & Record<string, unknown>;
    if (!VALID_BINDING_IDENTIFIER_RE.test(r.bindingName || '')) {
      errors.push({
        severity: 'error',
        code: 'INVALID_BINDING_NAME',
        path: `resources[${i}].bindingName`,
        message: `Resource binding "${r.bindingName}" must be a valid JS identifier.`,
      });
    }
    if (seenBindings.has(r.bindingName)) {
      errors.push({
        severity: 'error',
        code: 'DUPLICATE_BINDING_NAME',
        path: `resources[${i}].bindingName`,
        message: `Duplicate resource binding "${r.bindingName}".`,
      });
    }
    seenBindings.add(r.bindingName);

    // Reject hardcoded live Cloudflare IDs inside resource declarations
    for (const idField of ['database_id', 'databaseId', 'id', 'kvId', 'preview_id', 'preview_database_id', 'resourceId', 'defaultNameTemplate']) {
      const rawId = r[idField];
      if (typeof rawId === 'string' && rawId.trim()) {
        if (UUID_RE.test(rawId.trim()) || HEX32_RE.test(rawId.trim())) {
          errors.push({
            severity: 'error',
            code: 'HARDCODED_PRODUCTION_RESOURCE_ID',
            path: `resources[${i}].${idField}`,
            message: `Template resource "${r.bindingName}" contains hardcoded Cloudflare resource ID "${rawId}". Templates must remain portable and declare logical resource names instead.`,
            suggestion: 'Remove the hardcoded UUID/ID; resource IDs are provisioned or selected at app creation time.',
          });
        }
      }
    }

    const nameKey = (r.defaultNameTemplate || '').trim().toLowerCase();
    if (nameKey && !nameKey.includes('{{')) {
      const bucket = seenNamesByType.get(r.bindingType) || new Set<string>();
      if (bucket.has(nameKey)) {
        errors.push({
          severity: 'error',
          code: 'DUPLICATE_RESOURCE_NAME',
          path: `resources[${i}].defaultNameTemplate`,
          message: `Duplicate default ${r.bindingType} resource name "${r.defaultNameTemplate}".`,
        });
      }
      bucket.add(nameKey);
      seenNamesByType.set(r.bindingType, bucket);
    }

    if (r.bindingType === 'durable_object_namespace' && !r.className) {
      errors.push({
        severity: 'error',
        code: 'MISSING_DO_CLASS_NAME',
        path: `resources[${i}].className`,
        message: `Durable Object binding "${r.bindingName}" requires className.`,
      });
    }
  }

  // Parameters validation
  const seenParams = new Set<string>();
  for (let i = 0; i < (blueprint.parameters || []).length; i++) {
    const p = blueprint.parameters[i];
    if (!/^[a-zA-Z_][a-zA-Z0-9_]*$/.test(p.key || '')) {
      errors.push({
        severity: 'error',
        code: 'INVALID_PARAMETER_KEY',
        path: `parameters[${i}].key`,
        message: `Parameter key "${p.key}" must be alphanumeric/underscore.`,
      });
    }
    if (seenParams.has(p.key)) {
      errors.push({
        severity: 'error',
        code: 'DUPLICATE_PARAMETER_KEY',
        path: `parameters[${i}].key`,
        message: `Duplicate parameter key "${p.key}".`,
      });
    }
    seenParams.add(p.key);
    if (p.type === 'select' && (!Array.isArray(p.allowedValues) || p.allowedValues.length === 0)) {
      errors.push({
        severity: 'error',
        code: 'SELECT_MISSING_OPTIONS',
        path: `parameters[${i}].allowedValues`,
        message: `Select parameter "${p.key}" must define allowedValues.`,
      });
    }
    if (p.pattern) {
      try {
        new RegExp(p.pattern);
      } catch {
        errors.push({
          severity: 'error',
          code: 'INVALID_PARAMETER_REGEX',
          path: `parameters[${i}].pattern`,
          message: `Parameter "${p.key}" has an invalid validation regex.`,
        });
      }
    }
  }

  // Check routing for hardcoded production hostnames / zones
  if (blueprint.routing?.hostnameTemplate) {
    const h = blueprint.routing.hostnameTemplate.trim();
    if (h && !h.includes('{{')) {
      errors.push({
        severity: 'error',
        code: 'HARDCODED_PRODUCTION_HOSTNAME',
        path: 'routing.hostnameTemplate',
        message: `Template routing hostname "${h}" is hardcoded without parameterization (e.g. "{{subdomain}}.example.com" or "{{domain}}").`,
        suggestion: 'Parameterize the hostname template or use workers.dev default routing.',
      });
    }
  }
  if (blueprint.routing?.routePatternTemplate) {
    const rp = blueprint.routing.routePatternTemplate.trim();
    if (rp && !rp.includes('{{')) {
      errors.push({
        severity: 'error',
        code: 'HARDCODED_PRODUCTION_ROUTE',
        path: 'routing.routePatternTemplate',
        message: `Template route pattern "${rp}" is hardcoded without parameterization.`,
      });
    }
  }

  // Check preservedUnknown for unsafe/production identifiers (account_id, unsafe bindings, etc.)
  const preservedUnknown = blueprint.wrangler?.preservedUnknown || {};
  const preservedKeys = Object.keys(preservedUnknown);
  if (preservedKeys.length > 0) {
    if (typeof preservedUnknown.account_id === 'string' && HEX32_RE.test(preservedUnknown.account_id.trim())) {
      errors.push({
        severity: 'error',
        code: 'HARDCODED_ACCOUNT_ID',
        path: 'wrangler.preservedUnknown.account_id',
        message: 'Hardcoded Cloudflare account_id is forbidden in reusable templates.',
      });
    }
    if (typeof preservedUnknown.zone_id === 'string' && HEX32_RE.test(preservedUnknown.zone_id.trim())) {
      errors.push({
        severity: 'error',
        code: 'HARDCODED_ZONE_ID',
        path: 'wrangler.preservedUnknown.zone_id',
        message: 'Hardcoded Cloudflare zone_id is forbidden in reusable templates.',
      });
    }
    if (Object.prototype.hasOwnProperty.call(preservedUnknown, 'unsafe')) {
      errors.push({
        severity: 'error',
        code: 'UNSAFE_WRANGLER_KEY',
        path: 'wrangler.preservedUnknown.unsafe',
        message: 'Wrangler "unsafe" configuration blocks cannot be embedded in reusable templates.',
      });
    }
    const safeUnknownKeys = preservedKeys.filter((k) => k !== 'account_id' && k !== 'zone_id' && k !== 'unsafe');
    if (safeUnknownKeys.length > 0) {
      warnings.push({
        severity: 'warning',
        code: 'PRESERVED_UNKNOWN_KEYS',
        path: 'wrangler.preservedUnknown',
        message: `Compatible custom Wrangler keys preserved as metadata (not executed as provisioning): ${safeUnknownKeys.join(', ')}.`,
      });
    }
  }

  // Starter files path & syntax checks
  const filePaths = new Set<string>();
  let totalStarterBytes = 0;
  for (let i = 0; i < (blueprint.starterFiles || []).length; i++) {
    const sf = blueprint.starterFiles[i];
    try {
      const clean = sanitizeModulePath(sf.filePath);
      if (filePaths.has(clean)) {
        errors.push({
          severity: 'error',
          code: 'DUPLICATE_STARTER_FILE',
          path: `starterFiles[${i}].filePath`,
          message: `Duplicate starter file path "${clean}".`,
        });
      }
      filePaths.add(clean);
    } catch (err) {
      errors.push({
        severity: 'error',
        code: 'INVALID_STARTER_FILE_PATH',
        path: `starterFiles[${i}].filePath`,
        message: err instanceof Error ? err.message : 'Invalid starter file path',
      });
    }
    totalStarterBytes += new TextEncoder().encode(sf.contentText || '').length;
  }

  if (totalStarterBytes > 2 * 1024 * 1024) {
    errors.push({
      severity: 'error',
      code: 'STARTER_FILES_TOO_LARGE',
      path: 'starterFiles',
      message: 'Starter files exceed 2 MB template limit.',
    });
  }

  if (
    blueprint.starterFiles &&
    blueprint.starterFiles.length > 0 &&
    blueprint.runtime?.mainModule &&
    !filePaths.has(blueprint.runtime.mainModule)
  ) {
    warnings.push({
      severity: 'warning',
      code: 'MAIN_MODULE_NOT_IN_STARTER_FILES',
      path: 'runtime.mainModule',
      message: `Main module "${blueprint.runtime.mainModule}" is not included in starterFiles; ensure Git sync or manual files provide it before deployment.`,
    });
  }

  if (blueprint.gitReference?.repoFullName && !isSafeRepoFullName(blueprint.gitReference.repoFullName)) {
    errors.push({
      severity: 'error',
      code: 'INVALID_GIT_REPO_REF',
      path: 'gitReference.repoFullName',
      message: 'gitReference.repoFullName must be in safe "owner/repo" format.',
    });
  }

  // Secret leakage scan across blueprint contents
  scanObjectForSecrets(blueprint.envVars, 'envVars', errors);
  scanObjectForSecrets(blueprint.parameters, 'parameters', errors);
  scanObjectForSecrets(blueprint.starterFiles, 'starterFiles', errors);
  scanObjectForSecrets(blueprint.wrangler?.preservedUnknown, 'wrangler.preservedUnknown', errors);
  scanObjectForSecrets(blueprint.gitReference, 'gitReference', errors);
  scanObjectForSecrets(blueprint.setupInstructions, 'setupInstructions', errors);

  // Dry-run Wrangler validation using sample/default parameter values
  if (errors.length === 0) {
    const sampleValues: Record<string, string | boolean> = {
      app_name: 'sample-app',
      slug: 'sample-app',
    };
    for (const p of blueprint.parameters || []) {
      if (p.defaultValue !== undefined) {
        sampleValues[p.key] =
          typeof p.defaultValue === 'string'
            ? substituteTemplatePlaceholders(p.defaultValue, sampleValues)
            : p.defaultValue;
      } else if (p.allowedValues && p.allowedValues.length > 0) {
        sampleValues[p.key] = p.allowedValues[0];
      } else {
        sampleValues[p.key] = p.type === 'boolean' ? true : 'sample-value';
      }
    }
    const dryNormalized = buildBlueprintNormalizedWranglerConfig(blueprint, {
      scriptSlug: 'sample-app',
      resolvedValues: sampleValues,
    });
    const dryValidation = validateNormalizedWranglerConfig(dryNormalized, {
      projectFiles: (blueprint.starterFiles || []).map((f) => ({
        filePath: f.filePath,
        contentText: f.contentText,
      })),
    });
    for (const errMsg of dryValidation.errors) {
      errors.push({
        severity: 'error',
        code: 'WRANGLER_VALIDATION_ERROR',
        path: 'wrangler',
        message: errMsg,
      });
    }
    for (const warnMsg of dryValidation.warnings) {
      warnings.push({
        severity: 'warning',
        code: 'WRANGLER_VALIDATION_WARNING',
        path: 'wrangler',
        message: warnMsg,
      });
    }
  }

  return {
    valid: errors.length === 0,
    errors,
    warnings,
    preservedUnknownKeys: preservedKeys,
    checkedAt: new Date().toISOString(),
  };
}

export function mapTemplateVersionRow(row: Record<string, unknown>): ApplicationTemplateVersionRecord {
  const blueprint = safeJsonParse<TemplateBlueprint>(row.blueprint_json as string, {
    category: 'custom',
    applicationType: 'worker-api',
    compatibility: {
      runtime: 'cloudflare-workers',
      framework: 'Cloudflare Workers',
      minCompatibilityDate: '2025-01-01',
      previewCompatible: true,
    },
    runtime: {
      mainModule: 'src/index.ts',
      compatibilityDate: '2026-01-01',
      compatibilityFlags: [],
      observabilityEnabled: true,
    },
    wrangler: { format: 'toml' },
    resources: [],
    envVars: [],
    secretDeclarations: [],
    routing: { mode: 'workers_dev', supportsWorkersDev: true },
    deploymentSettings: {
      defaultEnvironment: 'production',
      deployMode: 'create-new',
      autoCreateInitialRevision: true,
    },
    gitReference: null,
    parameters: [],
    starterFiles: [],
    setupInstructions: '',
  });
  return {
    id: String(row.id),
    templateId: String(row.template_id),
    versionNumber: Number(row.version_number || 1),
    changelog: String(row.changelog || ''),
    compatibilityRequirements: safeJsonParse(
      row.compatibility_requirements_json as string,
      blueprint.compatibility
    ),
    blueprint,
    validation: safeJsonParse<TemplateValidationResult>(row.validation_json as string, {
      valid: true,
      errors: [],
      warnings: [],
      preservedUnknownKeys: [],
      checkedAt: String(row.created_at),
    }),
    checksumSha256: String(row.checksum_sha256),
    isPublished: Number(row.is_published ?? 1) === 1,
    publishedBy: row.published_by ? String(row.published_by) : null,
    publishedAt: String(row.published_at),
    createdAt: String(row.created_at),
    ...(row.catalog_repository_id ? { catalogRepositoryId: String(row.catalog_repository_id) } : {}),
    ...(row.source_commit_sha ? { sourceCommitSha: String(row.source_commit_sha) } : {}),
    ...(row.evaluation_run_id ? { evaluationRunId: String(row.evaluation_run_id) } : {}),
    ...(row.verification_id ? { verificationId: String(row.verification_id) } : {}),
    ...(row.promotion_candidate_id ? { promotionCandidateId: String(row.promotion_candidate_id) } : {}),
    ...(row.policy_version ? { policyVersion: String(row.policy_version) } : {}),
    ...(row.validator_version ? { validatorVersion: String(row.validator_version) } : {}),
    ...(row.build_classification
      ? {
          buildClassification: String(
            row.build_classification
          ) as ApplicationTemplateVersionRecord['buildClassification'],
        }
      : {}),
    ...(row.external_dependencies_json
      ? {
          externalDependencies: safeJsonParse(row.external_dependencies_json as string, []),
        }
      : {}),
  };
}

export function mapTemplateRow(
  row: Record<string, unknown>,
  latestVersion?: ApplicationTemplateVersionRecord | null
): ApplicationTemplateRecord {
  return {
    id: String(row.id),
    organizationId: row.organization_id ? String(row.organization_id) : null,
    sourceType: String(row.source_type) as TemplateSourceType,
    slug: String(row.slug),
    name: String(row.name),
    description: String(row.description || ''),
    category: String(row.category || 'api') as TemplateCategory,
    applicationType: String(row.application_type || 'worker-api') as TemplateApplicationType,
    status: String(row.status || 'published') as TemplateStatus,
    sourceProjectId: row.source_project_id ? String(row.source_project_id) : null,
    latestVersionNumber: Number(row.latest_version_number || 1),
    latestVersionId: row.latest_version_id ? String(row.latest_version_id) : null,
    previewCompatible: Number(row.preview_compatible ?? 1) === 1,
    createdBy: row.created_by ? String(row.created_by) : null,
    updatedBy: row.updated_by ? String(row.updated_by) : null,
    archivedAt: row.archived_at ? String(row.archived_at) : null,
    createdAt: String(row.created_at),
    updatedAt: String(row.updated_at),
    ...(row.catalog_repository_id ? { catalogRepositoryId: String(row.catalog_repository_id) } : {}),
    ...(row.catalog_repo_full_name ? { catalogRepoFullName: String(row.catalog_repo_full_name) } : {}),
    ...(row.catalog_subdir_path !== undefined && row.catalog_subdir_path !== null
      ? { catalogSubdirPath: String(row.catalog_subdir_path) }
      : {}),
    ...(row.latest_source_commit_sha ? { latestSourceCommitSha: String(row.latest_source_commit_sha) } : {}),
    ...(row.latest_evaluation_run_id ? { latestEvaluationRunId: String(row.latest_evaluation_run_id) } : {}),
    ...(row.latest_verification_id ? { latestVerificationId: String(row.latest_verification_id) } : {}),
    ...(row.promotion_candidate_id ? { promotionCandidateId: String(row.promotion_candidate_id) } : {}),
    ...(row.build_classification
      ? {
          buildClassification: String(
            row.build_classification
          ) as ApplicationTemplateRecord['buildClassification'],
        }
      : {}),
    ...(latestVersion !== undefined ? { latestVersion } : {}),
  };
}

const seededDbs = new WeakSet<object>();

export async function ensureBuiltinTemplatesSeeded(env: WorkerEnv): Promise<void> {
  if (seededDbs.has(env.DB as object)) return;
  const now = new Date().toISOString();

  for (const seed of BUILTIN_TEMPLATES) {
    const versionId = `${seed.id}-v1`;
    const validation = validateTemplateBlueprint(seed.blueprint);
    const blueprintJson = JSON.stringify(seed.blueprint);
    const checksum = sha256Hex(blueprintJson);

    const existing = await env.DB.prepare(
      `SELECT id, latest_version_id FROM application_templates WHERE id = ?`
    )
      .bind(seed.id)
      .first<{ id: string; latest_version_id: string | null }>();

    if (!existing) {
      await env.DB.prepare(
        `INSERT INTO application_templates (
          id, organization_id, source_type, slug, name, description,
          category, application_type, status, source_project_id,
          latest_version_number, latest_version_id, preview_compatible,
          created_by, updated_by, created_at, updated_at
        ) VALUES (?, NULL, 'builtin', ?, ?, ?, ?, ?, 'published', NULL, 1, ?, ?, NULL, NULL, ?, ?)`
      )
        .bind(
          seed.id,
          seed.slug,
          seed.name,
          seed.description,
          seed.category,
          seed.applicationType,
          versionId,
          seed.previewCompatible ? 1 : 0,
          now,
          now
        )
        .run();

      await env.DB.prepare(
        `INSERT OR IGNORE INTO application_template_versions (
          id, template_id, organization_id, version_number, changelog,
          compatibility_requirements_json, blueprint_json, validation_json,
          checksum_sha256, is_published, published_by, published_at, created_at
        ) VALUES (?, ?, NULL, 1, ?, ?, ?, ?, ?, 1, NULL, ?, ?)`
      )
        .bind(
          versionId,
          seed.id,
          seed.changelog,
          JSON.stringify(seed.blueprint.compatibility),
          blueprintJson,
          JSON.stringify(validation),
          checksum,
          now,
          now
        )
        .run();
    }
  }

  seededDbs.add(env.DB as object);
}

const RESOURCE_TYPE_LABELS: Record<string, string> = {
  d1: 'Cloudflare D1 Database',
  kv_namespace: 'Cloudflare KV Namespace',
  r2_bucket: 'Cloudflare R2 Bucket',
  queue: 'Cloudflare Queues',
  durable_object_namespace: 'Durable Objects',
  service: 'Worker Service Binding',
};

const AUTO_PROVISION_RESOURCE_TYPES = new Set(['d1', 'kv_namespace', 'r2_bucket', 'queue']);

function buildInstallabilityFromArtifacts(params: {
  template: ApplicationTemplateRecord;
  version: ApplicationTemplateVersionRecord | null;
  rawBlueprintJson?: string | null;
  curatorStatus: TemplateCuratorTrustStatus;
  curatorSummary: string | null;
  curatorRevokedReason?: string | null;
  repoArchived?: boolean;
  repoDisabled?: boolean;
  candidateStaleReason?: string | null;
  candidateLifecycleStatus?: string | null;
  licenseSpdx?: string | null;
  evalSupportedServices?: Array<{ service: string; label: string; supportedByClareos: boolean; detectedInRepo?: boolean; requiredByApp?: boolean; notes?: string }>;
  evalExternalServices?: CatalogExternalServiceItem[];
  evalDeploymentTarget?: string | null;
}): TemplateInstallabilitySummary {
  const { template, version } = params;
  const blockers: string[] = [];
  const warnings: string[] = [];

  if (template.status === 'archived') {
    blockers.push('This template is archived and cannot be used for new installations.');
  } else if (template.status !== 'published') {
    blockers.push(`Template status is "${template.status}"; only published templates can be installed.`);
  }

  let versionPublished = false;
  let checksumValid = false;
  let validationValid = false;

  if (!version) {
    blockers.push('No published template version is available.');
  } else {
    versionPublished = Boolean(version.isPublished);
    if (!versionPublished) {
      blockers.push(`Template version v${version.versionNumber} is not published.`);
    }

    const blueprintStr = params.rawBlueprintJson ?? JSON.stringify(version.blueprint);
    checksumValid = sha256Hex(blueprintStr) === version.checksumSha256;
    if (!checksumValid) {
      blockers.push('Template version integrity checksum verification failed.');
    }

    const liveValidation = validateTemplateBlueprint(version.blueprint);
    validationValid = Boolean(version.validation?.valid) && liveValidation.valid;
    if (!validationValid) {
      const firstErr =
        liveValidation.errors[0]?.message ||
        version.validation?.errors?.[0]?.message ||
        'Blueprint validation failed.';
      blockers.push(`Template validation failed: ${firstErr}`);
    }
  }

  if (template.sourceType === 'platform_catalog') {
    if (params.repoArchived || params.repoDisabled) {
      blockers.push('Source catalog repository has been archived or disabled.');
    }
    if (params.candidateLifecycleStatus === 'stale') {
      blockers.push(
        params.candidateStaleReason || 'Platform catalog template promotion is marked stale and requires re-evaluation.'
      );
    } else if (params.candidateLifecycleStatus && ['rejected', 'withdrawn', 'validation_failed'].includes(params.candidateLifecycleStatus)) {
      blockers.push(`Platform catalog promotion status is "${params.candidateLifecycleStatus}".`);
    }

    if (params.curatorStatus === 'revoked') {
      blockers.push(
        params.curatorRevokedReason
          ? `Curator verification was revoked: ${params.curatorRevokedReason}`
          : 'Curator verification for this platform catalog template has been revoked.'
      );
    } else if (params.curatorStatus === 'stale') {
      blockers.push('Curator verification for this platform catalog template is stale and must be re-approved.');
    } else if (params.curatorStatus === 'unverified') {
      blockers.push('Platform catalog template lacks valid curator verification.');
    }
  }

  const bp = version?.blueprint;
  const requiredCloudflareServices: TemplateInstallabilityServiceItem[] = [
    {
      id: 'workers',
      label: 'Cloudflare Workers Runtime',
      provisioningSupported: true,
      notes: bp?.runtime?.compatibilityDate ? `Compatibility date ${bp.runtime.compatibilityDate}` : undefined,
    },
  ];
  const unsupportedCloudflareServices: Array<{ id: string; label: string; notes: string }> = [];

  if (bp) {
    for (const res of bp.resources || []) {
      const label = RESOURCE_TYPE_LABELS[res.bindingType] || res.bindingType;
      const canProvision = AUTO_PROVISION_RESOURCE_TYPES.has(res.bindingType);
      requiredCloudflareServices.push({
        id: res.bindingType,
        label,
        bindingName: res.bindingName,
        provisioningSupported: canProvision,
        notes: canProvision
          ? 'Automatic provisioning and existing-resource reuse supported.'
          : res.bindingType === 'durable_object_namespace'
            ? 'Declared via Wrangler config and deployed with the Worker.'
            : 'Requires an existing target Worker script in your Cloudflare account.',
      });
    }
  }

  for (const svc of params.evalSupportedServices || []) {
    if (!svc.supportedByClareos && (svc.requiredByApp || svc.detectedInRepo)) {
      unsupportedCloudflareServices.push({
        id: svc.service,
        label: svc.label,
        notes: svc.notes || `${svc.label} is not currently provisioned automatically by ClareOS.`,
      });
    }
  }

  const manifest = bp
    ? inspectProjectBuildManifest(
        (bp.starterFiles || []).map((sf) => ({ filePath: sf.filePath, contentText: sf.contentText })),
        {
          mainModule: bp.runtime?.mainModule,
          buildConfig: bp.wrangler?.build || null,
          assetsConfig: bp.wrangler?.assets || null,
          runnerConfigured: false,
        }
      )
    : null;

  const rawBuildClass = version?.buildClassification || template.buildClassification || null;
  const effectiveBuildClass: CatalogPromotionBuildClassification | 'clareos_module_ready' =
    rawBuildClass || (manifest?.requiresExternalBuild ? 'external_build_required' : 'clareos_module_ready');

  const requiresExternalBuild =
    effectiveBuildClass === 'external_build_required' || Boolean(manifest?.requiresExternalBuild);
  const hasAssets = Boolean(bp?.wrangler?.assets?.directory);
  const assetsDirectory = bp?.wrangler?.assets?.directory || null;
  const buildCommand = bp?.wrangler?.build?.command || manifest?.suggestedBuildCommand || null;

  let deploymentReadiness: TemplateDeploymentReadiness = 'ready_direct';
  let buildNotes = 'Pre-built Cloudflare Worker module ready for direct ClareOS deployment.';

  if (effectiveBuildClass === 'manual_migration_required' || effectiveBuildClass === 'unsupported_runtime') {
    deploymentReadiness = 'manual_or_unsupported';
    buildNotes = 'This application requires manual migration or an unsupported runtime and cannot be automatically deployed by ClareOS.';
    blockers.push(buildNotes);
  } else if (unsupportedCloudflareServices.length > 0 && effectiveBuildClass !== 'clareos_module_ready') {
    deploymentReadiness = 'manual_or_unsupported';
    buildNotes = `Requires unsupported Cloudflare service(s): ${unsupportedCloudflareServices.map((u) => u.label).join(', ')}.`;
  } else if (requiresExternalBuild) {
    deploymentReadiness = 'external_build_required';
    buildNotes = buildCommand
      ? `Requires external build step ("${buildCommand}") via an external Build Runner or pre-built artifact before edge upload.`
      : 'Includes package dependencies or static assets that require an external Build Runner or pre-built bundle.';
    warnings.push(buildNotes);
  }

  const externalDependencies: CatalogExternalServiceItem[] =
    (version?.externalDependencies && version.externalDependencies.length > 0
      ? version.externalDependencies
      : params.evalExternalServices) || [];

  const supportedTargets: string[] = ['Cloudflare Workers'];
  if (hasAssets) {
    supportedTargets.push('Workers with Static Assets');
  }
  const deploymentTargetLabel =
    params.evalDeploymentTarget === 'workers_with_static_assets' || hasAssets
      ? 'Cloudflare Workers + Static Assets'
      : params.evalDeploymentTarget === 'cloudflare_pages'
        ? 'Cloudflare Pages (Unsupported direct install)'
        : 'Cloudflare Workers';

  if (bp?.compatibility?.previewCompatible) {
    supportedTargets.push('Preview Environments');
  }

  return {
    installable: blockers.length === 0,
    blockers,
    warnings,
    curatorStatus: params.curatorStatus,
    curatorSummary: params.curatorSummary,
    verifiedCommitSha: version?.sourceCommitSha || template.latestSourceCommitSha || null,
    deploymentReadiness,
    deploymentTargetLabel,
    supportedTargets,
    requiredCloudflareServices,
    unsupportedCloudflareServices,
    externalDependencies,
    buildRequirements: {
      classification: effectiveBuildClass,
      requiresExternalBuild,
      command: buildCommand,
      packageManager: manifest?.packageManager || null,
      hasAssets,
      assetsDirectory,
      notes: buildNotes,
    },
    validationValid,
    versionPublished,
    checksumValid,
    licenseSpdx: params.licenseSpdx ?? null,
  };
}

async function hydratePlatformCatalogInstallability(
  env: WorkerEnv,
  templates: ApplicationTemplateRecord[],
  rawBlueprintByVersionId?: Map<string, string>
): Promise<ApplicationTemplateRecord[]> {
  const catalogReposNeeded = Array.from(
    new Set(
      templates
        .filter((t) => t.sourceType === 'platform_catalog' && t.catalogRepositoryId)
        .map((t) => t.catalogRepositoryId!)
    )
  );
  const verificationIdsNeeded = Array.from(
    new Set(
      templates
        .filter((t) => t.sourceType === 'platform_catalog' && (t.latestVersion?.verificationId || t.latestVerificationId))
        .map((t) => (t.latestVersion?.verificationId || t.latestVerificationId)!)
    )
  );
  const candidateIdsNeeded = Array.from(
    new Set(
      templates
        .filter((t) => t.sourceType === 'platform_catalog' && (t.latestVersion?.promotionCandidateId || t.promotionCandidateId))
        .map((t) => (t.latestVersion?.promotionCandidateId || t.promotionCandidateId)!)
    )
  );
  const evalIdsNeeded = Array.from(
    new Set(
      templates
        .filter((t) => t.sourceType === 'platform_catalog' && (t.latestVersion?.evaluationRunId || t.latestEvaluationRunId))
        .map((t) => (t.latestVersion?.evaluationRunId || t.latestEvaluationRunId)!)
    )
  );

  const repoMap = new Map<string, { archived: boolean; disabled: boolean; licenseSpdx: string | null }>();
  const verifMap = new Map<string, { decision: string; publicSummary: string; revocationReason: string | null }>();
  const revokedByTargetVerif = new Map<string, string>();
  const latestRevokedRepo = new Map<string, string>();
  const candMap = new Map<string, { lifecycleStatus: string; staleReason: string | null }>();
  const evalMap = new Map<
    string,
    {
      deploymentTarget: string | null;
      supportedServices: Array<{ service: string; label: string; supportedByClareos: boolean; detectedInRepo?: boolean; requiredByApp?: boolean; notes?: string }>;
      externalServices: CatalogExternalServiceItem[];
    }
  >();

  if (catalogReposNeeded.length > 0) {
    const ph = catalogReposNeeded.map(() => '?').join(',');
    const [rRes, revRepoRes] = await Promise.all([
      env.DB.prepare(
        `SELECT id, archived, disabled, license_spdx FROM catalog_repositories WHERE id IN (${ph})`
      )
        .bind(...catalogReposNeeded)
        .all<{ id: string; archived: number; disabled: number; license_spdx: string | null }>()
        .catch(() => ({ results: [] })),
      env.DB.prepare(
        `SELECT catalog_repository_id, decision, revocation_reason, created_at
         FROM catalog_curator_verifications
         WHERE catalog_repository_id IN (${ph})
         ORDER BY created_at DESC, rowid DESC`
      )
        .bind(...catalogReposNeeded)
        .all<{ catalog_repository_id: string; decision: string; revocation_reason: string | null }>()
        .catch(() => ({ results: [] })),
    ]);
    for (const r of rRes.results) {
      repoMap.set(r.id, {
        archived: Number(r.archived) === 1,
        disabled: Number(r.disabled) === 1,
        licenseSpdx: r.license_spdx || null,
      });
    }
    const seenRepoLatest = new Set<string>();
    for (const vr of revRepoRes.results) {
      if (seenRepoLatest.has(vr.catalog_repository_id)) continue;
      seenRepoLatest.add(vr.catalog_repository_id);
      if (vr.decision === 'revoked' || vr.decision === 'rejected') {
        latestRevokedRepo.set(vr.catalog_repository_id, vr.revocation_reason || `Latest verification decision is "${vr.decision}".`);
      }
    }
  }

  if (verificationIdsNeeded.length > 0) {
    const ph = verificationIdsNeeded.map(() => '?').join(',');
    const [vRows, revRows] = await Promise.all([
      env.DB.prepare(
        `SELECT id, decision, public_summary, revocation_reason FROM catalog_curator_verifications WHERE id IN (${ph})`
      )
        .bind(...verificationIdsNeeded)
        .all<{ id: string; decision: string; public_summary: string; revocation_reason: string | null }>()
        .catch(() => ({ results: [] })),
      env.DB.prepare(
        `SELECT supersedes_verification_id, revocation_reason
         FROM catalog_curator_verifications
         WHERE supersedes_verification_id IN (${ph}) AND decision = 'revoked'`
      )
        .bind(...verificationIdsNeeded)
        .all<{ supersedes_verification_id: string; revocation_reason: string | null }>()
        .catch(() => ({ results: [] })),
    ]);
    for (const vr of vRows.results) {
      verifMap.set(vr.id, {
        decision: vr.decision,
        publicSummary: vr.public_summary || '',
        revocationReason: vr.revocation_reason,
      });
    }
    for (const rv of revRows.results) {
      revokedByTargetVerif.set(rv.supersedes_verification_id, rv.revocation_reason || 'Verification revoked by curator.');
    }
  }

  if (candidateIdsNeeded.length > 0) {
    const ph = candidateIdsNeeded.map(() => '?').join(',');
    const cRows = await env.DB.prepare(
      `SELECT id, lifecycle_status, stale_reason FROM catalog_template_promotion_candidates WHERE id IN (${ph})`
    )
      .bind(...candidateIdsNeeded)
      .all<{ id: string; lifecycle_status: string; stale_reason: string | null }>()
      .catch(() => ({ results: [] }));
    for (const cr of cRows.results) {
      candMap.set(cr.id, { lifecycleStatus: cr.lifecycle_status, staleReason: cr.stale_reason });
    }
  }

  if (evalIdsNeeded.length > 0) {
    const ph = evalIdsNeeded.map(() => '?').join(',');
    const eRows = await env.DB.prepare(
      `SELECT id, deployment_target, supported_services_json, external_services_json
       FROM catalog_evaluation_runs WHERE id IN (${ph})`
    )
      .bind(...evalIdsNeeded)
      .all<{ id: string; deployment_target: string | null; supported_services_json: string | null; external_services_json: string | null }>()
      .catch(() => ({ results: [] }));
    for (const er of eRows.results) {
      evalMap.set(er.id, {
        deploymentTarget: er.deployment_target,
        supportedServices: safeJsonParse(er.supported_services_json, []),
        externalServices: safeJsonParse(er.external_services_json, []),
      });
    }
  }

  return templates.map((t) => {
    const ver = t.latestVersion || null;
    const rawJson = ver && rawBlueprintByVersionId ? rawBlueprintByVersionId.get(ver.id) ?? null : null;

    if (t.sourceType !== 'platform_catalog') {
      return {
        ...t,
        installability: buildInstallabilityFromArtifacts({
          template: t,
          version: ver,
          rawBlueprintJson: rawJson,
          curatorStatus: 'not_applicable',
          curatorSummary:
            t.sourceType === 'builtin'
              ? 'Built-in ClareOS curated starter blueprint.'
              : 'Organization-owned template managed by your workspace.',
        }),
      };
    }

    const repoInfo = t.catalogRepositoryId ? repoMap.get(t.catalogRepositoryId) : undefined;
    const verifId = ver?.verificationId || t.latestVerificationId || null;
    const verifInfo = verifId ? verifMap.get(verifId) : undefined;
    const candId = ver?.promotionCandidateId || t.promotionCandidateId || null;
    const candInfo = candId ? candMap.get(candId) : undefined;
    const evalId = ver?.evaluationRunId || t.latestEvaluationRunId || null;
    const evalInfo = evalId ? evalMap.get(evalId) : undefined;

    const explicitRevokeReason =
      (verifId ? revokedByTargetVerif.get(verifId) : undefined) ||
      (t.catalogRepositoryId ? latestRevokedRepo.get(t.catalogRepositoryId) : undefined) ||
      (verifInfo?.decision === 'revoked' ? verifInfo.revocationReason || 'Revoked by curator.' : undefined);

    let curatorStatus: TemplateCuratorTrustStatus = 'unverified';
    let curatorSummary: string | null = verifInfo?.publicSummary || null;

    if (explicitRevokeReason) {
      curatorStatus = 'revoked';
    } else if (candInfo?.lifecycleStatus === 'stale') {
      curatorStatus = 'stale';
    } else if (verifInfo) {
      curatorStatus = verifInfo.decision === 'approved' ? 'verified' : 'unverified';
    } else if (!t.catalogRepositoryId && t.catalogRepoFullName && verifId) {
      // Upstream catalog_repositories row deleted post-promotion; retained immutable snapshot still identifies verificationId
      curatorStatus = 'verified';
      curatorSummary = curatorSummary || 'Verified snapshot preserved from published platform catalog promotion.';
    }

    return {
      ...t,
      installability: buildInstallabilityFromArtifacts({
        template: t,
        version: ver,
        rawBlueprintJson: rawJson,
        curatorStatus,
        curatorSummary,
        curatorRevokedReason: explicitRevokeReason || null,
        repoArchived: repoInfo?.archived,
        repoDisabled: repoInfo?.disabled,
        candidateLifecycleStatus: candInfo?.lifecycleStatus || null,
        candidateStaleReason: candInfo?.staleReason || null,
        licenseSpdx: repoInfo?.licenseSpdx || null,
        evalSupportedServices: evalInfo?.supportedServices,
        evalExternalServices: evalInfo?.externalServices,
        evalDeploymentTarget: evalInfo?.deploymentTarget,
      }),
    };
  });
}

export async function verifyTemplateForInstallation(
  env: WorkerEnv,
  params: {
    organizationId: string;
    templateId: string;
    versionId?: string | null;
  }
): Promise<{
  template: ApplicationTemplateRecord;
  version: ApplicationTemplateVersionRecord;
  rawBlueprintJson: string;
  installability: TemplateInstallabilitySummary;
}> {
  await ensureBuiltinTemplatesSeeded(env);

  const tplRow = await env.DB.prepare(
    `SELECT * FROM application_templates
     WHERE id = ? AND (source_type IN ('builtin', 'platform_catalog') OR organization_id = ?)`
  )
    .bind(params.templateId, params.organizationId)
    .first<Record<string, unknown>>();

  if (!tplRow) {
    throw new TemplateServiceError('Template not found', 404);
  }

  const targetVerId = params.versionId || (tplRow.latest_version_id ? String(tplRow.latest_version_id) : null);
  const verRow = targetVerId
    ? await env.DB.prepare(
        `SELECT * FROM application_template_versions WHERE id = ? AND template_id = ?`
      )
        .bind(targetVerId, params.templateId)
        .first<Record<string, unknown>>()
    : await env.DB.prepare(
        `SELECT * FROM application_template_versions WHERE template_id = ? ORDER BY version_number DESC LIMIT 1`
      )
        .bind(params.templateId)
        .first<Record<string, unknown>>();

  if (!verRow) {
    throw new TemplateServiceError('Template version not found', 404);
  }

  const version = mapTemplateVersionRow(verRow);
  const rawBlueprintJson = String(verRow.blueprint_json || '');
  const baseTemplate = mapTemplateRow(tplRow, version);
  const hydrated = await hydratePlatformCatalogInstallability(
    env,
    [baseTemplate],
    new Map([[version.id, rawBlueprintJson]])
  );
  const enriched = hydrated[0];

  return {
    template: enriched,
    version,
    rawBlueprintJson,
    installability: enriched.installability!,
  };
}

export async function listTemplates(
  env: WorkerEnv,
  organizationId: string,
  options?: { includeArchived?: boolean; sourceType?: TemplateSourceType; category?: string }
): Promise<{
  builtin: ApplicationTemplateRecord[];
  platformCatalog: ApplicationTemplateRecord[];
  organization: ApplicationTemplateRecord[];
  all: ApplicationTemplateRecord[];
}> {
  await ensureBuiltinTemplatesSeeded(env);

  const includeArchived = Boolean(options?.includeArchived);
  const rows = await env.DB.prepare(
    `SELECT * FROM application_templates
     WHERE (
       source_type IN ('builtin', 'platform_catalog')
       OR organization_id = ?
     )
       ${includeArchived ? '' : "AND status != 'archived'"}
     ORDER BY CASE
       WHEN source_type = 'platform_catalog' THEN 0
       WHEN source_type = 'builtin' THEN 1
       ELSE 2
     END, updated_at DESC`
  )
    .bind(organizationId)
    .all<Record<string, unknown>>();

  const versionIds = rows.results
    .map((r) => (r.latest_version_id ? String(r.latest_version_id) : null))
    .filter((id): id is string => Boolean(id));

  const versionMap = new Map<string, ApplicationTemplateVersionRecord>();
  const rawJsonMap = new Map<string, string>();
  if (versionIds.length > 0) {
    const placeholders = versionIds.map(() => '?').join(',');
    const vRows = await env.DB.prepare(
      `SELECT * FROM application_template_versions WHERE id IN (${placeholders})`
    )
      .bind(...versionIds)
      .all<Record<string, unknown>>();
    for (const vr of vRows.results) {
      const mapped = mapTemplateVersionRow(vr);
      versionMap.set(mapped.id, mapped);
      rawJsonMap.set(mapped.id, String(vr.blueprint_json || ''));
    }
  }

  const preFiltered = rows.results
    .map((r) => {
      const v = r.latest_version_id ? versionMap.get(String(r.latest_version_id)) || null : null;
      return mapTemplateRow(r, v);
    })
    .filter((t) => {
      if (t.sourceType === 'platform_catalog' && !t.latestVersion) return false;
      if (options?.sourceType && t.sourceType !== options.sourceType) return false;
      if (options?.category && t.category !== options.category) return false;
      return true;
    });

  const allMapped = await hydratePlatformCatalogInstallability(env, preFiltered, rawJsonMap);

  return {
    builtin: allMapped.filter((t) => t.sourceType === 'builtin'),
    platformCatalog: allMapped.filter((t) => t.sourceType === 'platform_catalog'),
    organization: allMapped.filter((t) => t.sourceType === 'organization'),
    all: allMapped,
  };
}

export async function getTemplateDetail(
  env: WorkerEnv,
  organizationId: string,
  templateId: string
): Promise<{
  template: ApplicationTemplateRecord;
  versions: ApplicationTemplateVersionRecord[];
  linkedApplicationsCount: number;
}> {
  await ensureBuiltinTemplatesSeeded(env);

  const row = await env.DB.prepare(
    `SELECT * FROM application_templates
     WHERE id = ? AND (source_type IN ('builtin', 'platform_catalog') OR organization_id = ?)`
  )
    .bind(templateId, organizationId)
    .first<Record<string, unknown>>();

  if (!row) {
    throw new TemplateServiceError('Template not found', 404);
  }

  const [versionsRes, linkedCountRow] = await Promise.all([
    env.DB.prepare(
      `SELECT * FROM application_template_versions WHERE template_id = ? ORDER BY version_number DESC`
    )
      .bind(templateId)
      .all<Record<string, unknown>>(),
    env.DB.prepare(
      `SELECT COUNT(*) AS cnt FROM worker_projects WHERE organization_id = ? AND template_id = ?`
    )
      .bind(organizationId, templateId)
      .first<{ cnt: number }>(),
  ]);

  const versions = versionsRes.results.map(mapTemplateVersionRow);
  const rawJsonMap = new Map<string, string>();
  for (const vr of versionsRes.results) {
    rawJsonMap.set(String(vr.id), String(vr.blueprint_json || ''));
  }

  if (String(row.source_type) === 'platform_catalog' && versions.length === 0) {
    throw new TemplateServiceError('Platform catalog template has no published version', 404);
  }
  const latest =
    versions.find((v) => v.id === String(row.latest_version_id || '')) || versions[0] || null;

  const [enrichedTemplate] = await hydratePlatformCatalogInstallability(
    env,
    [mapTemplateRow(row, latest)],
    rawJsonMap
  );

  return {
    template: enrichedTemplate,
    versions,
    linkedApplicationsCount: Number(linkedCountRow?.cnt || 0),
  };
}

export async function createOrganizationTemplate(
  env: WorkerEnv,
  params: {
    organizationId: string;
    userId: string;
    name: string;
    slug?: string;
    description?: string;
    sourceProjectId?: string | null;
    changelog?: string;
    blueprint: TemplateBlueprint;
    ipAddress?: string;
  }
): Promise<{ template: ApplicationTemplateRecord; version: ApplicationTemplateVersionRecord }> {
  await ensureBuiltinTemplatesSeeded(env);

  const cleanName = params.name.trim();
  if (cleanName.length < 2 || cleanName.length > 100) {
    throw new TemplateServiceError('Template name must be between 2 and 100 characters', 400);
  }

  const validation = validateTemplateBlueprint(params.blueprint);
  if (!validation.valid) {
    await recordAuditLog(env, {
      organizationId: params.organizationId,
      actorUserId: params.userId,
      action: 'template.validation_failed',
      resourceType: 'application_template',
      status: 'failure',
      ipAddress: params.ipAddress,
      details: {
        operation: 'create',
        name: cleanName,
        errorCodes: validation.errors.map((e) => e.code),
        errorPaths: validation.errors.map((e) => e.path),
      },
    }).catch(() => undefined);
    throw new TemplateServiceError(
      `Template blueprint validation failed: ${validation.errors.map((e) => e.message).join(' ')}`,
      400,
      { validation }
    );
  }

  const templateId = generateUuid();
  const versionId = generateUuid();
  const baseSlug = toSlug(params.slug?.trim() || cleanName);
  const existingSlug = await env.DB.prepare(
    `SELECT id FROM application_templates WHERE organization_id = ? AND slug = ?`
  )
    .bind(params.organizationId, baseSlug)
    .first<{ id: string }>();

  const finalSlug = existingSlug ? `${baseSlug.slice(0, 52)}-${templateId.slice(0, 6)}` : baseSlug;
  const now = new Date().toISOString();
  const blueprintJson = JSON.stringify(params.blueprint);
  const checksum = sha256Hex(blueprintJson);

  await env.DB.batch([
    env.DB.prepare(
      `INSERT INTO application_templates (
        id, organization_id, source_type, slug, name, description,
        category, application_type, status, source_project_id,
        latest_version_number, latest_version_id, preview_compatible,
        created_by, updated_by, created_at, updated_at
      ) VALUES (?, ?, 'organization', ?, ?, ?, ?, ?, 'published', ?, 1, ?, ?, ?, ?, ?, ?)`
    ).bind(
      templateId,
      params.organizationId,
      finalSlug,
      cleanName,
      (params.description || '').trim(),
      params.blueprint.category,
      params.blueprint.applicationType,
      params.sourceProjectId ?? null,
      versionId,
      params.blueprint.compatibility.previewCompatible ? 1 : 0,
      params.userId,
      params.userId,
      now,
      now
    ),
    env.DB.prepare(
      `INSERT INTO application_template_versions (
        id, template_id, organization_id, version_number, changelog,
        compatibility_requirements_json, blueprint_json, validation_json,
        checksum_sha256, is_published, published_by, published_at, created_at
      ) VALUES (?, ?, ?, 1, ?, ?, ?, ?, ?, 1, ?, ?, ?)`
    ).bind(
      versionId,
      templateId,
      params.organizationId,
      (params.changelog || 'Initial template version').trim(),
      JSON.stringify(params.blueprint.compatibility),
      blueprintJson,
      JSON.stringify(validation),
      checksum,
      params.userId,
      now,
      now
    ),
  ]);

  await recordAuditLog(env, {
    organizationId: params.organizationId,
    actorUserId: params.userId,
    action: 'template.created',
    resourceType: 'application_template',
    resourceId: templateId,
    status: 'success',
    ipAddress: params.ipAddress,
    details: {
      name: cleanName,
      slug: finalSlug,
      versionNumber: 1,
      sourceProjectId: params.sourceProjectId ?? null,
      secretDeclarationsCount: params.blueprint.secretDeclarations.length,
    },
  });

  const detail = await getTemplateDetail(env, params.organizationId, templateId);
  return { template: detail.template, version: detail.versions[0] };
}

export async function publishNewTemplateVersion(
  env: WorkerEnv,
  params: {
    organizationId: string;
    userId: string;
    templateId: string;
    name?: string;
    description?: string;
    changelog?: string;
    blueprint: TemplateBlueprint;
    ipAddress?: string;
  }
): Promise<{ template: ApplicationTemplateRecord; version: ApplicationTemplateVersionRecord }> {
  const existing = await env.DB.prepare(
    `SELECT * FROM application_templates WHERE id = ? AND organization_id = ?`
  )
    .bind(params.templateId, params.organizationId)
    .first<Record<string, unknown>>();

  if (!existing) {
    const platformCheck = await env.DB.prepare(
      `SELECT id, source_type FROM application_templates WHERE id = ? AND source_type IN ('builtin', 'platform_catalog')`
    )
      .bind(params.templateId)
      .first<{ id: string; source_type: string }>();
    if (platformCheck) {
      throw new TemplateServiceError(
        platformCheck.source_type === 'platform_catalog'
          ? 'Platform-curated catalog templates can only receive new versions via the Platform Curator promotion workflow. Duplicate the template to customize it for your organization.'
          : 'Built-in ClareOS templates are immutable. Duplicate the template to customize it for your organization.',
        403
      );
    }
    throw new TemplateServiceError('Template not found', 404);
  }

  if (String(existing.status) === 'archived') {
    throw new TemplateServiceError('Archived templates must be restored before publishing a new version.', 409);
  }

  const validation = validateTemplateBlueprint(params.blueprint);
  if (!validation.valid) {
    await recordAuditLog(env, {
      organizationId: params.organizationId,
      actorUserId: params.userId,
      action: 'template.validation_failed',
      resourceType: 'application_template',
      resourceId: params.templateId,
      status: 'failure',
      ipAddress: params.ipAddress,
      details: {
        operation: 'publish_version',
        errorCodes: validation.errors.map((e) => e.code),
        errorPaths: validation.errors.map((e) => e.path),
      },
    }).catch(() => undefined);
    throw new TemplateServiceError(
      `Template blueprint validation failed: ${validation.errors.map((e) => e.message).join(' ')}`,
      400,
      { validation }
    );
  }

  const nextVersionNumber = Number(existing.latest_version_number || 0) + 1;
  const versionId = generateUuid();
  const now = new Date().toISOString();
  const blueprintJson = JSON.stringify(params.blueprint);
  const checksum = sha256Hex(blueprintJson);

  await env.DB.batch([
    env.DB.prepare(
      `INSERT INTO application_template_versions (
        id, template_id, organization_id, version_number, changelog,
        compatibility_requirements_json, blueprint_json, validation_json,
        checksum_sha256, is_published, published_by, published_at, created_at
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 1, ?, ?, ?)`
    ).bind(
      versionId,
      params.templateId,
      params.organizationId,
      nextVersionNumber,
      (params.changelog || `Version ${nextVersionNumber}`).trim(),
      JSON.stringify(params.blueprint.compatibility),
      blueprintJson,
      JSON.stringify(validation),
      checksum,
      params.userId,
      now,
      now
    ),
    env.DB.prepare(
      `UPDATE application_templates SET
        name = COALESCE(?, name),
        description = COALESCE(?, description),
        category = ?,
        application_type = ?,
        latest_version_number = ?,
        latest_version_id = ?,
        preview_compatible = ?,
        updated_by = ?,
        updated_at = ?
       WHERE id = ? AND organization_id = ?`
    ).bind(
      params.name?.trim() ?? null,
      params.description !== undefined ? params.description.trim() : null,
      params.blueprint.category,
      params.blueprint.applicationType,
      nextVersionNumber,
      versionId,
      params.blueprint.compatibility.previewCompatible ? 1 : 0,
      params.userId,
      now,
      params.templateId,
      params.organizationId
    ),
  ]);

  await recordAuditLog(env, {
    organizationId: params.organizationId,
    actorUserId: params.userId,
    action: 'template.version_published',
    resourceType: 'application_template',
    resourceId: params.templateId,
    status: 'success',
    ipAddress: params.ipAddress,
    details: {
      versionId,
      versionNumber: nextVersionNumber,
      changelog: (params.changelog || '').slice(0, 200),
    },
  });

  const detail = await getTemplateDetail(env, params.organizationId, params.templateId);
  return { template: detail.template, version: detail.versions[0] };
}

export async function duplicateTemplate(
  env: WorkerEnv,
  params: {
    organizationId: string;
    userId: string;
    templateId: string;
    name?: string;
    versionId?: string | null;
    ipAddress?: string;
  }
): Promise<{ template: ApplicationTemplateRecord; version: ApplicationTemplateVersionRecord }> {
  const detail = await getTemplateDetail(env, params.organizationId, params.templateId);
  const chosenVersion = params.versionId
    ? detail.versions.find((v) => v.id === params.versionId)
    : detail.template.latestVersion || detail.versions[0];

  if (!chosenVersion) {
    throw new TemplateServiceError('Specified template version was not found', 404);
  }

  const copyName = params.name?.trim() || `${detail.template.name} Copy`;
  const created = await createOrganizationTemplate(env, {
    organizationId: params.organizationId,
    userId: params.userId,
    name: copyName,
    description: detail.template.description,
    sourceProjectId: detail.template.sourceProjectId,
    changelog: `Duplicated from ${detail.template.name} v${chosenVersion.versionNumber}`,
    blueprint: chosenVersion.blueprint,
    ipAddress: params.ipAddress,
  });

  await recordAuditLog(env, {
    organizationId: params.organizationId,
    actorUserId: params.userId,
    action: 'template.duplicated',
    resourceType: 'application_template',
    resourceId: created.template.id,
    status: 'success',
    ipAddress: params.ipAddress,
    details: {
      sourceTemplateId: detail.template.id,
      sourceVersionId: chosenVersion.id,
      sourceVersionNumber: chosenVersion.versionNumber,
      name: created.template.name,
    },
  });

  return created;
}

export async function setTemplateArchiveState(
  env: WorkerEnv,
  params: {
    organizationId: string;
    userId: string;
    templateId: string;
    archived: boolean;
    ipAddress?: string;
  }
): Promise<ApplicationTemplateRecord> {
  const existing = await env.DB.prepare(
    `SELECT * FROM application_templates WHERE id = ? AND organization_id = ?`
  )
    .bind(params.templateId, params.organizationId)
    .first<Record<string, unknown>>();

  if (!existing) {
    const platformCheck = await env.DB.prepare(
      `SELECT id, source_type FROM application_templates WHERE id = ? AND source_type IN ('builtin', 'platform_catalog')`
    )
      .bind(params.templateId)
      .first<{ id: string; source_type: string }>();
    if (platformCheck) {
      throw new TemplateServiceError(
        platformCheck.source_type === 'platform_catalog'
          ? 'Platform-curated catalog templates cannot be archived by tenant administrators; only platform catalog curators may manage their lifecycle.'
          : 'Built-in templates cannot be archived.',
        403
      );
    }
    throw new TemplateServiceError('Organization template not found (built-in and platform catalog templates cannot be archived by tenants)', 404);
  }

  const now = new Date().toISOString();
  const nextStatus: TemplateStatus = params.archived ? 'archived' : 'published';
  await env.DB.prepare(
    `UPDATE application_templates
     SET status = ?, archived_at = ?, updated_by = ?, updated_at = ?
     WHERE id = ? AND organization_id = ?`
  )
    .bind(nextStatus, params.archived ? now : null, params.userId, now, params.templateId, params.organizationId)
    .run();

  await recordAuditLog(env, {
    organizationId: params.organizationId,
    actorUserId: params.userId,
    action: params.archived ? 'template.archived' : 'template.restored',
    resourceType: 'application_template',
    resourceId: params.templateId,
    status: 'success',
    ipAddress: params.ipAddress,
    details: { name: String(existing.name), status: nextStatus },
  });

  return (await getTemplateDetail(env, params.organizationId, params.templateId)).template;
}

export async function deleteOrganizationTemplate(
  env: WorkerEnv,
  params: {
    organizationId: string;
    userId: string;
    templateId: string;
    ipAddress?: string;
  }
): Promise<void> {
  const existing = await env.DB.prepare(
    `SELECT id, name, source_type FROM application_templates WHERE id = ? AND (organization_id = ? OR source_type IN ('builtin', 'platform_catalog'))`
  )
    .bind(params.templateId, params.organizationId)
    .first<{ id: string; name: string; source_type: string }>();

  if (!existing) {
    throw new TemplateServiceError('Template not found', 404);
  }
  if (existing.source_type === 'builtin' || existing.source_type === 'platform_catalog') {
    throw new TemplateServiceError(
      existing.source_type === 'platform_catalog'
        ? 'Platform-curated catalog templates cannot be deleted by tenant users.'
        : 'Built-in ClareOS templates cannot be deleted.',
      403
    );
  }

  await env.DB.prepare(
    `DELETE FROM application_templates WHERE id = ? AND organization_id = ?`
  )
    .bind(params.templateId, params.organizationId)
    .run();

  await recordAuditLog(env, {
    organizationId: params.organizationId,
    actorUserId: params.userId,
    action: 'template.deleted',
    resourceType: 'application_template',
    resourceId: params.templateId,
    status: 'success',
    ipAddress: params.ipAddress,
    details: { name: existing.name },
  });
}

async function resolveProjectPrimaryAccountId(
  env: WorkerEnv,
  organizationId: string,
  projectId: string,
  environmentName: string
): Promise<string | null> {
  const bindingAcc = await env.DB.prepare(
    `SELECT cloudflare_account_id FROM worker_bindings
     WHERE organization_id = ? AND project_id = ? AND environment_name = ? AND cloudflare_account_id IS NOT NULL
     ORDER BY updated_at DESC LIMIT 1`
  )
    .bind(organizationId, projectId, environmentName)
    .first<{ cloudflare_account_id: string | null }>();
  if (bindingAcc?.cloudflare_account_id) return bindingAcc.cloudflare_account_id;

  const cfgAcc = await env.DB.prepare(
    `SELECT cloudflare_account_id FROM worker_configurations
     WHERE organization_id = ? AND project_id = ? AND environment_name = ? AND cloudflare_account_id IS NOT NULL
     ORDER BY updated_at DESC LIMIT 1`
  )
    .bind(organizationId, projectId, environmentName)
    .first<{ cloudflare_account_id: string | null }>();
  if (cfgAcc?.cloudflare_account_id) return cfgAcc.cloudflare_account_id;

  const depAcc = await env.DB.prepare(
    `SELECT cloudflare_account_id FROM deployments
     WHERE organization_id = ? AND project_id = ? AND environment_name = ? AND cloudflare_account_id IS NOT NULL
     ORDER BY created_at DESC LIMIT 1`
  )
    .bind(organizationId, projectId, environmentName)
    .first<{ cloudflare_account_id: string | null }>();
  return depAcc?.cloudflare_account_id || null;
}

/**
 * Derives a reusable blueprint safely from an existing application.
 * NEVER copies secret values, production resource UUIDs, Cloudflare account IDs, zone IDs, or Git/runner credentials.
 */
export async function deriveTemplateBlueprintFromProject(
  env: WorkerEnv,
  params: {
    organizationId: string;
    projectId: string;
    environmentName?: string;
    cloudflareAccountId?: string | null;
    includeStarterFiles?: boolean;
    category?: TemplateCategory;
    applicationType?: TemplateApplicationType;
  }
): Promise<{
  suggestedName: string;
  suggestedDescription: string;
  blueprint: TemplateBlueprint;
  sanitizedSummary: {
    strippedSecretsCount: number;
    strippedResourceIdsCount: number;
    strippedRoutesCount: number;
    includedFilesCount: number;
  };
}> {
  const envName = params.environmentName || 'production';
  const effectiveAccountId =
    params.cloudflareAccountId !== undefined
      ? params.cloudflareAccountId
      : await resolveProjectPrimaryAccountId(env, params.organizationId, params.projectId, envName);

  const assembled = await assembleNormalizedWranglerState(env, {
    organizationId: params.organizationId,
    projectId: params.projectId,
    environmentName: envName,
    cloudflareAccountId: effectiveAccountId,
  });

  const [projectRow, gitRow, allSecretRows] = await Promise.all([
    env.DB.prepare(
      `SELECT id, name, slug, description, main_module, compatibility_date, compatibility_flags_json, observability_enabled
       FROM worker_projects WHERE id = ? AND organization_id = ?`
    )
      .bind(params.projectId, params.organizationId)
      .first<Record<string, unknown>>(),
    env.DB.prepare(
      `SELECT repo_full_name, branch_pattern FROM project_git_triggers WHERE project_id = ? AND organization_id = ? LIMIT 1`
    )
      .bind(params.projectId, params.organizationId)
      .first<{ repo_full_name: string; branch_pattern: string }>()
      .catch(() => null),
    env.DB.prepare(
      `SELECT DISTINCT binding_name FROM worker_bindings
       WHERE organization_id = ? AND project_id = ? AND environment_name = ? AND binding_type = 'secret_text'
       ORDER BY binding_name ASC`
    )
      .bind(params.organizationId, params.projectId, envName)
      .all<{ binding_name: string }>(),
  ]);

  if (!projectRow) {
    throw new TemplateServiceError('Source application project not found', 404);
  }

  const normalized = assembled.normalized;
  const resources: TemplateResourceDeclaration[] = [];
  const parameters: TemplateParameterDefinition[] = [
    {
      key: 'app_name',
      label: 'Application Name',
      description: 'Display name for the newly created application.',
      type: 'string',
      required: true,
      defaultValue: `${String(projectRow.name)} App`,
      minLength: 2,
      maxLength: 80,
      target: 'app_name',
    },
  ];

  let strippedResourceIdsCount = 0;

  for (const d1 of normalized.d1_databases) {
    if (d1.database_id || d1.preview_database_id) strippedResourceIdsCount++;
    const pKey = `${d1.binding.toLowerCase()}_database_name`;
    const defTpl = `{{slug}}-${d1.binding.toLowerCase().replace(/[^a-z0-9-]+/g, '-')}`;
    resources.push({
      bindingName: d1.binding,
      bindingType: 'd1',
      defaultNameTemplate: defTpl,
      parameterKey: pKey,
      description: `D1 database for binding ${d1.binding}`,
      required: true,
    });
    parameters.push({
      key: pKey,
      label: `${d1.binding} D1 Database Name`,
      type: 'resource_name',
      required: true,
      defaultValue: defTpl,
      pattern: '^[a-z0-9][a-z0-9-_]{1,62}$',
      target: 'resource_name',
    });
  }

  for (const kv of normalized.kv_namespaces) {
    if (kv.id || kv.preview_id) strippedResourceIdsCount++;
    const pKey = `${kv.binding.toLowerCase()}_kv_title`;
    const defTpl = `{{slug}}-${kv.binding.toLowerCase().replace(/[^a-z0-9-]+/g, '-')}`;
    resources.push({
      bindingName: kv.binding,
      bindingType: 'kv_namespace',
      defaultNameTemplate: defTpl,
      parameterKey: pKey,
      description: `KV namespace for binding ${kv.binding}`,
      required: true,
    });
    parameters.push({
      key: pKey,
      label: `${kv.binding} KV Namespace Title`,
      type: 'resource_name',
      required: true,
      defaultValue: defTpl,
      pattern: '^[a-zA-Z0-9][a-zA-Z0-9_-]{1,62}$',
      target: 'resource_name',
    });
  }

  for (const r2 of normalized.r2_buckets) {
    if (r2.bucket_name || r2.preview_bucket_name) strippedResourceIdsCount++;
    const pKey = `${r2.binding.toLowerCase()}_bucket_name`;
    const defTpl = `{{slug}}-${r2.binding.toLowerCase().replace(/[^a-z0-9-]+/g, '-')}`;
    resources.push({
      bindingName: r2.binding,
      bindingType: 'r2_bucket',
      defaultNameTemplate: defTpl,
      parameterKey: pKey,
      description: `R2 bucket for binding ${r2.binding}`,
      required: true,
    });
    parameters.push({
      key: pKey,
      label: `${r2.binding} R2 Bucket Name`,
      type: 'resource_name',
      required: true,
      defaultValue: defTpl,
      pattern: '^[a-z0-9][a-z0-9-]{1,62}$',
      target: 'resource_name',
    });
  }

  for (const q of normalized.queues_producers) {
    if (q.queue) strippedResourceIdsCount++;
    const pKey = `${q.binding.toLowerCase()}_queue_name`;
    const defTpl = `{{slug}}-${q.binding.toLowerCase().replace(/[^a-z0-9-]+/g, '-')}`;
    resources.push({
      bindingName: q.binding,
      bindingType: 'queue',
      defaultNameTemplate: defTpl,
      parameterKey: pKey,
      description: `Cloudflare Queue for binding ${q.binding}`,
      required: true,
    });
    parameters.push({
      key: pKey,
      label: `${q.binding} Queue Name`,
      type: 'resource_name',
      required: true,
      defaultValue: defTpl,
      pattern: '^[a-z0-9][a-z0-9-]{1,62}$',
      target: 'resource_name',
    });
  }

  for (const dObj of normalized.durable_objects) {
    resources.push({
      bindingName: dObj.name,
      bindingType: 'durable_object_namespace',
      defaultNameTemplate: dObj.class_name,
      description: `Durable Object class ${dObj.class_name}`,
      required: true,
      className: dObj.class_name,
      ...(dObj.script_name ? { scriptName: dObj.script_name } : {}),
    });
  }

  for (const svc of normalized.services) {
    const pKey = `${svc.binding.toLowerCase()}_service_name`;
    resources.push({
      bindingName: svc.binding,
      bindingType: 'service',
      defaultNameTemplate: svc.service,
      parameterKey: pKey,
      description: `Worker service binding ${svc.binding}`,
      required: false,
      scriptName: svc.service,
      ...(svc.environment ? { environment: svc.environment } : {}),
    });
    parameters.push({
      key: pKey,
      label: `${svc.binding} Target Worker Script`,
      type: 'string',
      required: false,
      defaultValue: svc.service,
      target: 'resource_name',
    });
  }

  const mergedSecretNames = Array.from(
    new Set([...normalized.secret_names, ...(allSecretRows?.results || []).map((r) => r.binding_name)])
  ).sort();

  const secretDeclarations: TemplateSecretDeclaration[] = mergedSecretNames.map((name) => ({
    name,
    description: `Required secret "${name}" derived from source application (secret value intentionally omitted).`,
    required: true,
    placeholderHint: `Enter a separate value for ${name}`,
  }));

  const envVars: TemplateEnvVarDefinition[] = [];
  for (const [k, rawVal] of Object.entries(normalized.vars)) {
    // Safety guard: if an existing plain var looks like a secret, move to secretDeclarations instead of copying value
    if (SENSITIVE_VAR_NAME_RE.test(k) || detectSecretLeakInText(rawVal)) {
      if (!secretDeclarations.some((s) => s.name === k)) {
        secretDeclarations.push({
          name: k,
          description: `Sensitive variable "${k}" converted to secret declaration (value stripped for safety).`,
          required: true,
        });
      }
      continue;
    }
    const pKey = `var_${k.toLowerCase()}`;
    envVars.push({
      name: k,
      defaultValue: rawVal,
      parameterKey: pKey,
      description: `Environment variable ${k}`,
      required: false,
    });
    parameters.push({
      key: pKey,
      label: `Variable: ${k}`,
      type: 'string',
      required: false,
      defaultValue: rawVal,
      target: 'var',
    });
  }

  const includeFiles = params.includeStarterFiles !== false;
  const starterFiles: TemplateStarterFile[] = [];
  if (includeFiles) {
    for (const f of assembled.files) {
      if (/^(wrangler\.(toml|jsonc?)|\.env.*|\.dev\.vars.*)$/i.test(f.filePath)) continue;
      if (detectSecretLeakInText(f.contentText)) {
        throw new TemplateServiceError(
          `Source file "${f.filePath}" appears to contain embedded secret material and cannot be exported into a template. Remove hardcoded tokens first.`,
          400
        );
      }
      starterFiles.push({
        filePath: f.filePath,
        contentText: f.contentText,
      });
    }
  }

  // Strip account_id, zone_id, unsafe keys from preservedUnknown
  const cleanPreservedUnknown: Record<string, unknown> = {};
  for (const [k, v] of Object.entries(normalized.preservedUnknown || {})) {
    if (k === 'account_id' || k === 'zone_id' || k === 'unsafe' || k === '__envPreserved') continue;
    cleanPreservedUnknown[k] = v;
  }

  const strippedRoutesCount = normalized.routes.length + normalized.custom_domains.length;

  const appType: TemplateApplicationType =
    params.applicationType ||
    (normalized.queues_consumers.length > 0
      ? 'queue-worker'
      : normalized.assets?.directory
        ? 'full-stack-app'
        : 'worker-api');

  const category: TemplateCategory =
    params.category ||
    (appType === 'queue-worker'
      ? 'async-workers'
      : appType === 'full-stack-app'
        ? 'full-stack'
        : 'api');

  const blueprint: TemplateBlueprint = {
    category,
    applicationType: appType,
    compatibility: {
      runtime: 'cloudflare-workers',
      framework: normalized.assets?.directory ? 'Cloudflare Workers + Assets' : 'Cloudflare Workers',
      minCompatibilityDate: normalized.compatibility_date || '2025-01-01',
      previewCompatible: true,
      previewNotes: 'Derived from an existing ClareOS application with production IDs and secrets removed.',
    },
    runtime: {
      mainModule: normalized.main || String(projectRow.main_module || 'src/index.ts'),
      compatibilityDate: normalized.compatibility_date || '2026-01-01',
      compatibilityFlags: normalized.compatibility_flags || [],
      observabilityEnabled: Boolean(normalized.observability_enabled ?? true),
    },
    wrangler: {
      format: normalized.format || 'toml',
      build: normalized.build || null,
      assets: normalized.assets || null,
      queuesConsumers: normalized.queues_consumers || [],
      durableObjects: normalized.durable_objects || [],
      migrations: normalized.migrations || [],
      services: normalized.services || [],
      preservedUnknown: cleanPreservedUnknown,
    },
    resources,
    envVars,
    secretDeclarations,
    routing: {
      mode: 'workers_dev',
      supportsWorkersDev: true,
      notes:
        strippedRoutesCount > 0
          ? `${strippedRoutesCount} production route/domain mapping(s) from the source app were omitted so each derived app configures its own domain safely.`
          : 'Uses workers.dev by default; attach a custom domain during or after app creation.',
    },
    deploymentSettings: {
      defaultEnvironment: 'production',
      deployMode: 'create-new',
      autoCreateInitialRevision: true,
      healthCheckPath: '/health',
    },
    gitReference: gitRow
      ? {
          repoFullName: gitRow.repo_full_name,
          branch: gitRow.branch_pattern,
          notes: 'Git repository reference only; webhook secrets and GitHub tokens are never copied.',
        }
      : null,
    parameters,
    starterFiles,
    setupInstructions: `Derived from "${String(projectRow.name)}". Configure separate Cloudflare resources and supply all required secrets before deploying.`,
  };

  return {
    suggestedName: `${String(projectRow.name)} Template`,
    suggestedDescription: String(projectRow.description || `Reusable template derived from ${String(projectRow.name)}`),
    blueprint,
    sanitizedSummary: {
      strippedSecretsCount: secretDeclarations.length,
      strippedResourceIdsCount,
      strippedRoutesCount,
      includedFilesCount: starterFiles.length,
    },
  };
}

function validateAndResolveParameters(
  blueprint: TemplateBlueprint,
  inputAppName: string | undefined,
  rawParams: Record<string, string | boolean | undefined>
): {
  appName: string;
  targetSlug: string;
  resolved: Record<string, string | boolean>;
  errors: Array<{ key: string; message: string }>;
} {
  const errors: Array<{ key: string; message: string }> = [];
  const candidateName = (
    inputAppName ||
    (typeof rawParams.app_name === 'string' ? rawParams.app_name : '') ||
    ''
  ).trim();

  if (candidateName.length < 2 || candidateName.length > 80) {
    errors.push({ key: 'app_name', message: 'Application name must be between 2 and 80 characters.' });
  }

  const targetSlug = toSlug(
    typeof rawParams.slug === 'string' && rawParams.slug.trim() ? rawParams.slug : candidateName || 'worker-app'
  );

  const resolved: Record<string, string | boolean> = {
    app_name: candidateName || 'New Worker App',
    slug: targetSlug,
  };

  for (const p of blueprint.parameters || []) {
    if (p.key === 'app_name' || p.key === 'slug') {
      if (p.key === 'app_name' && candidateName) resolved.app_name = candidateName;
      continue;
    }

    const incoming = rawParams[p.key];
    let val: string | boolean | undefined = incoming;
    if (val === undefined || val === '') {
      if (p.defaultValue !== undefined) {
        val =
          typeof p.defaultValue === 'string'
            ? substituteTemplatePlaceholders(p.defaultValue, resolved)
            : p.defaultValue;
      }
    } else if (typeof val === 'string') {
      val = substituteTemplatePlaceholders(val, resolved);
    }

    if (p.required && (val === undefined || String(val).trim() === '')) {
      errors.push({ key: p.key, message: `${p.label} (${p.key}) is required.` });
      continue;
    }

    if (val === undefined) continue;

    if (p.type === 'select' && p.allowedValues && !p.allowedValues.includes(String(val))) {
      errors.push({
        key: p.key,
        message: `${p.label} must be one of: ${p.allowedValues.join(', ')}.`,
      });
    }

    if (typeof val === 'string') {
      if (p.minLength !== undefined && val.length < p.minLength) {
        errors.push({ key: p.key, message: `${p.label} must be at least ${p.minLength} characters.` });
      }
      if (p.maxLength !== undefined && val.length > p.maxLength) {
        errors.push({ key: p.key, message: `${p.label} must be at most ${p.maxLength} characters.` });
      }
      if (p.pattern) {
        try {
          const re = new RegExp(p.pattern);
          if (!re.test(val)) {
            errors.push({
              key: p.key,
              message: `${p.label} ("${val}") does not match required format ${p.pattern}.`,
            });
          }
        } catch {
          // ignore bad author regex caught at template validation
        }
      }
    }

    resolved[p.key] = val;
  }

  return {
    appName: candidateName || String(resolved.app_name),
    targetSlug,
    resolved,
    errors,
  };
}

export async function buildTemplateApplicationPlan(
  env: WorkerEnv,
  params: {
    organizationId: string;
    templateId: string;
    versionId?: string | null;
    appName?: string;
    environmentName?: string;
    cloudflareAccountId?: string | null;
    parameters?: Record<string, string | boolean | undefined>;
    secrets?: Record<string, string | undefined>;
    resourceOverrides?: Record<string, TemplateResourceOverrideInput>;
    gitRepository?: { repoFullName?: string; branch?: string; subdir?: string } | null;
    deferMissingSecrets?: boolean;
    deployNow?: boolean;
    projectId?: string | null;
    installationId?: string | null;
  }
): Promise<TemplateApplicationPlan> {
  const detail = await getTemplateDetail(env, params.organizationId, params.templateId);
  const version = params.versionId
    ? detail.versions.find((v) => v.id === params.versionId)
    : detail.template.latestVersion || detail.versions[0];

  if (!version) {
    throw new TemplateServiceError('Template version not found', 404);
  }
  if (detail.template.status === 'archived') {
    throw new TemplateServiceError('Cannot create a new application from an archived template.', 409);
  }

  const blueprint = version.blueprint;
  const blockers: string[] = [];
  const warnings: string[] = [];

  if (!version.validation.valid) {
    blockers.push('This template version failed blueprint validation and cannot be applied.');
  }
  for (const w of version.validation.warnings) {
    warnings.push(w.message);
  }

  const paramEval = validateAndResolveParameters(blueprint, params.appName, params.parameters || {});
  for (const pe of paramEval.errors) {
    blockers.push(pe.message);
  }

  const environmentName = (params.environmentName || blueprint.deploymentSettings.defaultEnvironment || 'production').trim();
  if (/^preview-/i.test(environmentName)) {
    blockers.push('New applications must target a primary environment (e.g. production); create previews afterward.');
  }

  // Check secret declarations (never prefilled from template)
  const inputSecrets = params.secrets || {};
  const secretsStatus = blueprint.secretDeclarations.map((s) => {
    const provided = typeof inputSecrets[s.name] === 'string' && inputSecrets[s.name]!.trim().length > 0;
    const status = provided
      ? ('provided' as const)
      : s.required
        ? ('missing_required' as const)
        : ('optional_unprovided' as const);
    return {
      name: s.name,
      description: s.description,
      required: s.required,
      provided,
      status,
    };
  });

  const missingRequiredSecrets = secretsStatus.filter((s) => s.status === 'missing_required').map((s) => s.name);
  if (missingRequiredSecrets.length > 0) {
    if (params.deployNow || !params.deferMissingSecrets) {
      blockers.push(
        `Missing required secret values (must be entered separately): ${missingRequiredSecrets.join(', ')}.`
      );
    } else {
      warnings.push(
        `Application can be created as a draft, but deployment will remain blocked until secrets are set: ${missingRequiredSecrets.join(', ')}.`
      );
    }
  }

  // Check project slug and preview script collisions in ClareOS DB
  const [existingProjByName, existingPreviewScript] = await Promise.all([
    env.DB.prepare(
      `SELECT id, name, slug FROM worker_projects
       WHERE organization_id = ? AND (LOWER(slug) = LOWER(?) OR LOWER(name) = LOWER(?))
         AND (? IS NULL OR id != ?)
       LIMIT 1`
    )
      .bind(
        params.organizationId,
        paramEval.targetSlug,
        paramEval.appName,
        params.projectId ?? null,
        params.projectId ?? null
      )
      .first<{ id: string; name: string; slug: string }>(),
    env.DB.prepare(
      `SELECT id, slug FROM preview_environments WHERE organization_id = ? AND LOWER(target_script_name) = LOWER(?) AND deleted_at IS NULL AND status != 'deleted' LIMIT 1`
    )
      .bind(params.organizationId, paramEval.targetSlug)
      .first<{ id: string; slug: string }>(),
  ]);

  if (existingProjByName) {
    warnings.push(
      `An existing project named "${existingProjByName.name}" already uses a matching name/slug; a unique suffix will be generated for the new project slug.`
    );
  }
  if (existingPreviewScript) {
    blockers.push(`Target script slug "${paramEval.targetSlug}" conflicts with an active preview environment ("${existingPreviewScript.slug}").`);
  }

  // Account inspection for resource collisions & existing workers
  let accountRow: CloudflareAccountRow | null = null;
  let d1List: Array<{ uuid: string; name: string }> = [];
  let kvList: Array<{ id: string; title: string }> = [];
  let r2List: Array<{ name: string }> = [];
  let queueList: Array<{ queue_id: string; queue_name: string }> = [];
  let workerList: Array<{ id?: string }> = [];

  if (params.cloudflareAccountId) {
    accountRow = await env.DB.prepare(
      `SELECT * FROM cloudflare_accounts WHERE id = ? AND organization_id = ?`
    )
      .bind(params.cloudflareAccountId, params.organizationId)
      .first<CloudflareAccountRow>();

    if (!accountRow) {
      blockers.push('Selected Cloudflare account was not found in your organization.');
    } else if (accountRow.status !== 'connected') {
      blockers.push(`Selected Cloudflare account "${accountRow.account_name}" is ${accountRow.status}.`);
    } else {
      try {
        const token = await resolveAccountToken(env, accountRow);
        const [d1, kv, r2, q, w] = await Promise.all([
          listD1Databases(env, token, accountRow.cf_account_id).catch(() => []),
          listKvNamespaces(env, token, accountRow.cf_account_id).catch(() => []),
          listR2Buckets(env, token, accountRow.cf_account_id).catch(() => []),
          listQueues(env, token, accountRow.cf_account_id).catch(() => []),
          listWorkers(env, token, accountRow.cf_account_id).catch(() => []),
        ]);
        d1List = d1;
        kvList = kv;
        r2List = r2;
        queueList = q;
        workerList = w;
      } catch (err) {
        warnings.push(
          `Could not verify remote resources on "${accountRow.account_name}": ${redactSecrets(err instanceof Error ? err.message : 'Discovery unavailable')}`
        );
      }
    }
  } else if (params.deployNow) {
    blockers.push('Select a connected Cloudflare account to provision resources and deploy.');
  }

  if (workerList.some((w) => String(w.id || '').toLowerCase() === paramEval.targetSlug.toLowerCase())) {
    warnings.push(
      `Cloudflare Worker script "${paramEval.targetSlug}" already exists on the target account; a unique slug suffix will be assigned unless you customize it.`
    );
  }

  // Inspect local ClareOS bindings, tracked resources, interrupted provisioning state, & preview-owned resources
  const provRunKey =
    params.installationId && params.cloudflareAccountId
      ? `install-prov:${params.installationId}:${params.cloudflareAccountId}`
      : null;

  const [orgBindingsRes, previewResRows, trackedResRows, provRunRow] = await Promise.all([
    env.DB.prepare(
      `SELECT binding_type, binding_name, resource_id, metadata_json, project_id, cloudflare_account_id
       FROM worker_bindings WHERE organization_id = ?`
    )
      .bind(params.organizationId)
      .all<{
        binding_type: string;
        binding_name: string;
        resource_id: string | null;
        metadata_json: string;
        project_id: string;
        cloudflare_account_id: string | null;
      }>(),
    env.DB.prepare(
      `SELECT per.binding_type, per.resource_id, per.resource_name, pe.slug
       FROM preview_environment_resources per
       JOIN preview_environments pe ON pe.id = per.preview_environment_id
       WHERE per.organization_id = ? AND pe.deleted_at IS NULL AND pe.status != 'deleted'`
    )
      .bind(params.organizationId)
      .all<{ binding_type: string; resource_id: string; resource_name: string; slug: string }>(),
    params.cloudflareAccountId
      ? env.DB.prepare(
          `SELECT resource_type, resource_id, resource_name, managed_by_clareos, metadata_json
           FROM cloudflare_resources
           WHERE organization_id = ? AND cloudflare_account_id = ?`
        )
          .bind(params.organizationId, params.cloudflareAccountId)
          .all<{
            resource_type: string;
            resource_id: string;
            resource_name: string;
            managed_by_clareos: number;
            metadata_json: string;
          }>()
      : Promise.resolve({ results: [] as Array<{ resource_type: string; resource_id: string; resource_name: string; managed_by_clareos: number; metadata_json: string }> }),
    provRunKey
      ? env.DB.prepare(
          `SELECT results_json FROM deployment_provisioning_runs
           WHERE organization_id = ? AND idempotency_key = ? LIMIT 1`
        )
          .bind(params.organizationId, provRunKey)
          .first<{ results_json: string }>()
      : Promise.resolve(null),
  ]);

  const provRunResults = provRunRow
    ? safeJsonParse<{
        created?: Array<{ bindingName: string; bindingType: string; resourceId: string; resourceName: string }>;
        pendingResource?: { bindingName: string; bindingType: string; desiredName: string } | null;
      }>(provRunRow.results_json, {})
    : {};
  const priorCreatedResources = Array.isArray(provRunResults.created) ? provRunResults.created : [];
  const priorPendingResource =
    provRunResults.pendingResource &&
    typeof provRunResults.pendingResource.bindingName === 'string' &&
    typeof provRunResults.pendingResource.bindingType === 'string' &&
    typeof provRunResults.pendingResource.desiredName === 'string'
      ? provRunResults.pendingResource
      : null;

  const overrides = params.resourceOverrides || {};
  const plannedResources: TemplatePlannedResourceItem[] = [];
  const seenDesiredNamesByType = new Map<string, string>();

  for (const resDecl of blueprint.resources) {
    const override = overrides[resDecl.bindingName];
    const baseName =
      override?.desiredName?.trim() ||
      (resDecl.parameterKey && paramEval.resolved[resDecl.parameterKey] !== undefined
        ? String(paramEval.resolved[resDecl.parameterKey])
        : substituteTemplatePlaceholders(
            resDecl.defaultNameTemplate || `${paramEval.targetSlug}-${resDecl.bindingName}`,
            paramEval.resolved
          ));
    const desiredName = sanitizeResourceName(baseName, resDecl.bindingType);

    // Check duplicate desired resource names within the same template application
    const typeKey = `${resDecl.bindingType}:${desiredName.toLowerCase()}`;
    if (override?.action !== 'skip') {
      const prevBinding = seenDesiredNamesByType.get(typeKey);
      if (prevBinding) {
        blockers.push(
          `Resource bindings "${prevBinding}" and "${resDecl.bindingName}" both resolve to the same ${resDecl.bindingType} name "${desiredName}". Choose distinct resource names.`
        );
      } else {
        seenDesiredNamesByType.set(typeKey, resDecl.bindingName);
      }
    }

    let availableOptions: Array<{ id: string; name: string }> = [];
    let accountMatch: { id: string; name: string } | null = null;
    if (resDecl.bindingType === 'd1') {
      availableOptions = d1List.map((d) => ({ id: d.uuid, name: d.name }));
      accountMatch =
        (override?.selectedResourceId
          ? d1List.find((d) => d.uuid === override.selectedResourceId || d.name === override.selectedResourceId)
          : d1List.find((d) => d.name.toLowerCase() === desiredName.toLowerCase()))
          ? (() => {
              const m = override?.selectedResourceId
                ? d1List.find((d) => d.uuid === override.selectedResourceId || d.name === override.selectedResourceId)!
                : d1List.find((d) => d.name.toLowerCase() === desiredName.toLowerCase())!;
              return { id: m.uuid, name: m.name };
            })()
          : null;
    } else if (resDecl.bindingType === 'kv_namespace') {
      availableOptions = kvList.map((k) => ({ id: k.id, name: k.title }));
      const m = override?.selectedResourceId
        ? kvList.find((k) => k.id === override.selectedResourceId || k.title === override.selectedResourceId)
        : kvList.find((k) => k.title.toLowerCase() === desiredName.toLowerCase());
      if (m) accountMatch = { id: m.id, name: m.title };
    } else if (resDecl.bindingType === 'r2_bucket') {
      availableOptions = r2List.map((b) => ({ id: b.name, name: b.name }));
      const m = override?.selectedResourceId
        ? r2List.find((b) => b.name === override.selectedResourceId)
        : r2List.find((b) => b.name.toLowerCase() === desiredName.toLowerCase());
      if (m) accountMatch = { id: m.name, name: m.name };
    } else if (resDecl.bindingType === 'queue') {
      availableOptions = queueList.map((q) => ({ id: q.queue_name, name: q.queue_name }));
      const m = override?.selectedResourceId
        ? queueList.find((q) => q.queue_name === override.selectedResourceId || q.queue_id === override.selectedResourceId)
        : queueList.find((q) => q.queue_name.toLowerCase() === desiredName.toLowerCase());
      if (m) accountMatch = { id: m.queue_name, name: m.queue_name };
    } else if (resDecl.bindingType === 'service') {
      availableOptions = workerList.map((w) => {
        const id = String(w.id || '');
        return { id, name: id };
      });
      const targetSvc = override?.selectedResourceId || desiredName;
      const m = workerList.find((w) => String(w.id || '') === targetSvc);
      if (m && m.id) accountMatch = { id: m.id, name: m.id };
    }

    // Check preview & ClareOS project resource ownership collisions (scoped to target Cloudflare account)
    const previewOwner = previewResRows.results.find(
      (pr) =>
        pr.binding_type === resDecl.bindingType &&
        (pr.resource_name.toLowerCase() === desiredName.toLowerCase() ||
          (accountMatch && pr.resource_id === accountMatch.id))
    );
    const matchingAccountBindings = orgBindingsRes.results.filter((ob) => {
      if (ob.binding_type !== resDecl.bindingType) return false;
      if (params.cloudflareAccountId && ob.cloudflare_account_id && ob.cloudflare_account_id !== params.cloudflareAccountId) {
        return false;
      }
      if (accountMatch && ob.resource_id === accountMatch.id) return true;
      const meta = safeJsonParse<Record<string, unknown>>(ob.metadata_json, {});
      const metaName =
        (typeof meta.database_name === 'string' && meta.database_name) ||
        (typeof meta.bucket_name === 'string' && meta.bucket_name) ||
        (typeof meta.queue_name === 'string' && meta.queue_name) ||
        (typeof meta.title === 'string' && meta.title) ||
        '';
      return metaName.toLowerCase() === desiredName.toLowerCase();
    });
    const otherProjectMatch = matchingAccountBindings.find((ob) => !params.projectId || ob.project_id !== params.projectId);
    const thisProjectBinding = params.projectId
      ? matchingAccountBindings.find(
          (ob) =>
            ob.project_id === params.projectId &&
            ob.binding_name === resDecl.bindingName &&
            Boolean(ob.resource_id) &&
            ['d1', 'kv_namespace'].includes(resDecl.bindingType)
        )
      : undefined;
    const localProjectMatch = otherProjectMatch || thisProjectBinding;

    const trackedForMatch =
      accountMatch
        ? trackedResRows.results.find(
            (tr) => tr.resource_type === resDecl.bindingType && tr.resource_id === accountMatch!.id
          )
        : undefined;
    const trackedMeta = trackedForMatch
      ? safeJsonParse<Record<string, unknown>>(trackedForMatch.metadata_json, {})
      : {};
    const trackedOtherOwner =
      trackedForMatch &&
      typeof trackedMeta.projectId === 'string' &&
      (!params.projectId || trackedMeta.projectId !== params.projectId)
        ? trackedForMatch
        : undefined;
    const trackedThisOwner =
      trackedForMatch &&
      Number(trackedForMatch.managed_by_clareos) === 1 &&
      Boolean(params.projectId) &&
      trackedMeta.projectId === params.projectId
        ? trackedForMatch
        : undefined;

    const recoveredFromPriorCreated = priorCreatedResources.find(
      (c) =>
        c.bindingType === resDecl.bindingType &&
        c.bindingName === resDecl.bindingName &&
        (!accountMatch || c.resourceId === accountMatch.id || c.resourceName.toLowerCase() === desiredName.toLowerCase())
    );
    const recoveredFromInterruptedPending =
      !previewOwner &&
      !otherProjectMatch &&
      !trackedOtherOwner &&
      accountMatch !== null &&
      priorPendingResource !== null &&
      priorPendingResource.bindingType === resDecl.bindingType &&
      priorPendingResource.bindingName === resDecl.bindingName &&
      priorPendingResource.desiredName.toLowerCase() === desiredName.toLowerCase();

    const ownedByCurrentInstallation =
      !previewOwner &&
      !otherProjectMatch &&
      !trackedOtherOwner &&
      Boolean(thisProjectBinding || trackedThisOwner || recoveredFromPriorCreated || recoveredFromInterruptedPending);

    if (previewOwner) {
      blockers.push(
        `Resource "${desiredName}" (${resDecl.bindingType}) belongs to active preview environment "${previewOwner.slug}" and cannot be bound to a new application.`
      );
    }

    if (override?.action === 'skip') {
      if (resDecl.required) {
        warnings.push(`Required resource binding "${resDecl.bindingName}" is marked to skip; configure it before deploying.`);
      }
      plannedResources.push({
        bindingName: resDecl.bindingName,
        bindingType: resDecl.bindingType,
        desiredName,
        action: 'skip',
        collisionDetected: false,
        existingMatch: null,
        requiresExplicitApproval: false,
        approvedUseExisting: false,
        availableOptions,
        detail: 'Skipped by operator selection.',
      });
      continue;
    }

    if (resDecl.bindingType === 'durable_object_namespace') {
      plannedResources.push({
        bindingName: resDecl.bindingName,
        bindingType: resDecl.bindingType,
        desiredName: resDecl.className || desiredName,
        action: 'create_new',
        collisionDetected: false,
        existingMatch: null,
        requiresExplicitApproval: false,
        approvedUseExisting: false,
        availableOptions: [],
        detail: `Durable Object class "${resDecl.className}" will be declared in Wrangler config.`,
      });
      continue;
    }

    const wantsUseExisting = override?.action === 'use_existing' || ownedByCurrentInstallation;
    const approvedExisting = Boolean((override?.action === 'use_existing' && override?.approvedUseExisting) || ownedByCurrentInstallation);
    const existingMatch = accountMatch
      ? { id: accountMatch.id, name: accountMatch.name, source: 'cloudflare_account' as const }
      : recoveredFromPriorCreated
        ? { id: recoveredFromPriorCreated.resourceId, name: recoveredFromPriorCreated.resourceName, source: 'cloudflare_account' as const }
        : localProjectMatch?.resource_id
          ? { id: localProjectMatch.resource_id, name: desiredName, source: 'clareos_project' as const }
          : null;

    const collisionDetected = Boolean(existingMatch) && !wantsUseExisting;
    const requiresExplicitApproval = Boolean((existingMatch || override?.action === 'use_existing') && !ownedByCurrentInstallation);

    if (collisionDetected) {
      blockers.push(
        `Resource "${desiredName}" (${resDecl.bindingType}) already exists (${existingMatch!.id}). Rename it to provision a dedicated resource, or explicitly approve reusing the existing resource.`
      );
    } else if (wantsUseExisting && !approvedExisting) {
      blockers.push(
        `Reusing existing resource "${override?.selectedResourceId || desiredName}" for binding "${resDecl.bindingName}" requires explicit approval (approvedUseExisting: true).`
      );
    } else if (wantsUseExisting && !existingMatch) {
      blockers.push(
        `Selected existing resource "${override?.selectedResourceId || desiredName}" for binding "${resDecl.bindingName}" was not found on the selected Cloudflare account.`
      );
    }

    plannedResources.push({
      bindingName: resDecl.bindingName,
      bindingType: resDecl.bindingType,
      desiredName: existingMatch && wantsUseExisting ? existingMatch.name : desiredName,
      action: wantsUseExisting ? 'use_existing' : 'create_new',
      collisionDetected,
      existingMatch,
      requiresExplicitApproval,
      approvedUseExisting: approvedExisting,
      availableOptions,
      detail: ownedByCurrentInstallation && existingMatch
        ? `Already provisioned for this installation (${existingMatch.id}); will verify and reuse idempotently.`
        : wantsUseExisting
          ? approvedExisting && existingMatch
            ? `Explicitly approved reuse of existing ${resDecl.bindingType} "${existingMatch.name}" (${existingMatch.id}).`
            : `Requires explicit approval to reuse existing ${resDecl.bindingType}.`
          : collisionDetected
            ? `Name collision with existing ${resDecl.bindingType} "${existingMatch!.name}". Rename or explicitly approve reuse.`
            : `Will provision new dedicated ${resDecl.bindingType} named "${desiredName}".`,
    });
  }

  const normalizedWrangler = buildBlueprintNormalizedWranglerConfig(blueprint, {
    scriptSlug: paramEval.targetSlug,
    resolvedValues: paramEval.resolved,
    environmentName,
    resolvedResources: plannedResources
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

  const renderedWranglerText = serializeWranglerConfig(normalizedWrangler, {
    format: normalizedWrangler.format,
    secretNames: normalizedWrangler.secret_names,
  });

  const resolvedHost =
    blueprint.routing.mode === 'custom_domain' && blueprint.routing.hostnameTemplate
      ? substituteTemplatePlaceholders(blueprint.routing.hostnameTemplate, paramEval.resolved)
      : null;
  const resolvedRoute =
    blueprint.routing.mode === 'worker_route' && blueprint.routing.routePatternTemplate
      ? substituteTemplatePlaceholders(blueprint.routing.routePatternTemplate, paramEval.resolved)
      : null;

  const gitRepo = params.gitRepository?.repoFullName?.trim() || blueprint.gitReference?.repoFullName || null;
  if (gitRepo && !isSafeRepoFullName(gitRepo)) {
    blockers.push(`Invalid Git repository name "${gitRepo}". Use "owner/repo" format.`);
  }

  return {
    template: {
      id: detail.template.id,
      name: detail.template.name,
      slug: detail.template.slug,
      sourceType: detail.template.sourceType,
      versionId: version.id,
      versionNumber: version.versionNumber,
    },
    canApply: blockers.length === 0,
    blockers,
    warnings,
    appName: paramEval.appName,
    targetSlug: paramEval.targetSlug,
    environmentName,
    cloudflareAccountId: params.cloudflareAccountId ?? null,
    parameterErrors: paramEval.errors,
    resolvedParameters: paramEval.resolved,
    secretsStatus,
    resources: plannedResources,
    renderedWranglerText,
    renderedWranglerFormat: normalizedWrangler.format,
    resolvedEnvVars: normalizedWrangler.vars,
    routingPreview: {
      mode: blueprint.routing.mode,
      hostname: resolvedHost,
      routePattern: resolvedRoute,
      notes: blueprint.routing.notes || null,
    },
    gitSourcePreview: {
      repoFullName: gitRepo,
      branch: params.gitRepository?.branch?.trim() || blueprint.gitReference?.branch || (gitRepo ? 'main' : null),
      subdir: params.gitRepository?.subdir?.trim() || blueprint.gitReference?.subdir || null,
    },
    starterFilesSummary: (blueprint.starterFiles || []).map((sf) => {
      const rendered = substituteTemplatePlaceholders(sf.contentText, paramEval.resolved, { escapeForCode: true });
      return {
        filePath: sf.filePath,
        sizeBytes: new TextEncoder().encode(rendered).length,
      };
    }),
    previewCompatible: blueprint.compatibility.previewCompatible,
  };
}

export async function applyTemplateToCreateApplication(
  env: WorkerEnv,
  params: {
    organizationId: string;
    userId: string;
    templateId: string;
    versionId?: string | null;
    appName: string;
    description?: string;
    environmentName?: string;
    cloudflareAccountId?: string | null;
    parameters?: Record<string, string | boolean | undefined>;
    secrets?: Record<string, string | undefined>;
    resourceOverrides?: Record<string, TemplateResourceOverrideInput>;
    gitRepository?: { repoFullName?: string; branch?: string; subdir?: string; syncNow?: boolean } | null;
    provisionResources?: boolean;
    deployNow?: boolean;
    deferMissingSecrets?: boolean;
    idempotencyKey?: string;
    ipAddress?: string;
  }
): Promise<{
  idempotentReplay: boolean;
  project: { id: string; name: string; slug: string; templateId: string; templateVersionId: string; templateVersionNumber: number };
  revisionId: string | null;
  provisioning: {
    attempted: boolean;
    status: 'completed' | 'failed' | 'skipped';
    runId?: string;
    createdCount?: number;
    existingLinkedCount?: number;
    error?: string;
  };
  deployment: {
    attempted: boolean;
    status: 'queued' | 'failed' | 'skipped';
    batchId?: string;
    deploymentIds?: string[];
    error?: string;
  };
  warnings: string[];
}> {
  if (params.idempotencyKey) {
    const existingRows = await env.DB.prepare(
      `SELECT id, name, slug, template_id, template_version_id, template_version_number, current_revision_id, template_parameters_json
       FROM worker_projects
       WHERE organization_id = ? AND template_id = ?`
    )
      .bind(params.organizationId, params.templateId)
      .all<Record<string, unknown>>();

    for (const row of existingRows.results) {
      const meta = safeJsonParse<Record<string, unknown>>(row.template_parameters_json as string, {});
      if (meta._idempotencyKey === params.idempotencyKey) {
        return {
          idempotentReplay: true,
          project: {
            id: String(row.id),
            name: String(row.name),
            slug: String(row.slug),
            templateId: String(row.template_id),
            templateVersionId: String(row.template_version_id),
            templateVersionNumber: Number(row.template_version_number || 1),
          },
          revisionId: row.current_revision_id ? String(row.current_revision_id) : null,
          provisioning: { attempted: false, status: 'skipped' },
          deployment: { attempted: false, status: 'skipped' },
          warnings: ['Idempotent replay returned existing application created for this key.'],
        };
      }
    }
  }

  const plan = await buildTemplateApplicationPlan(env, {
    organizationId: params.organizationId,
    templateId: params.templateId,
    versionId: params.versionId,
    appName: params.appName,
    environmentName: params.environmentName,
    cloudflareAccountId: params.cloudflareAccountId,
    parameters: params.parameters,
    secrets: params.secrets,
    resourceOverrides: params.resourceOverrides,
    gitRepository: params.gitRepository,
    deferMissingSecrets: params.deferMissingSecrets,
    deployNow: params.deployNow,
  });

  if (!plan.canApply) {
    throw new TemplateServiceError(
      `Cannot apply template: ${plan.blockers.join(' ')}`,
      400,
      { plan }
    );
  }

  const detail = await getTemplateDetail(env, params.organizationId, params.templateId);
  const version = detail.versions.find((v) => v.id === plan.template.versionId) || detail.versions[0];
  const blueprint = version.blueprint;

  const projectId = generateUuid();
  // Guarantee unique project slug without colliding with existing projects or preview scripts
  const baseSlug = plan.targetSlug;
  const conflictSlug = await env.DB.prepare(
    `SELECT id FROM worker_projects WHERE organization_id = ? AND LOWER(slug) = LOWER(?) LIMIT 1`
  )
    .bind(params.organizationId, baseSlug)
    .first<{ id: string }>();
  const finalSlug = conflictSlug ? `${baseSlug.slice(0, 52)}-${projectId.slice(0, 5)}` : baseSlug;

  const now = new Date().toISOString();
  const persistedParams = {
    ...plan.resolvedParameters,
    ...(params.idempotencyKey ? { _idempotencyKey: params.idempotencyKey } : {}),
  };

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
      params.organizationId,
      plan.appName,
      finalSlug,
      (params.description || detail.template.description || '').trim(),
      blueprint.runtime.mainModule,
      blueprint.runtime.compatibilityDate,
      JSON.stringify(blueprint.runtime.compatibilityFlags || []),
      blueprint.runtime.observabilityEnabled ? 1 : 0,
      detail.template.id,
      version.id,
      version.versionNumber,
      now,
      JSON.stringify(persistedParams),
      params.userId,
      now,
      now
    )
    .run();

  // Write starter files (D1 + R2)
  const filesToWrite =
    blueprint.starterFiles.length > 0
      ? blueprint.starterFiles
      : [
          {
            filePath: blueprint.runtime.mainModule,
            contentText: `export default {\n  async fetch(request: Request): Promise<Response> {\n    return Response.json({ ok: true, service: "${escapeJsStringLiteral(plan.appName)}", url: request.url });\n  },\n};\n`,
          },
        ];

  for (const sf of filesToWrite) {
    const cleanPath = sanitizeModulePath(sf.filePath);
    const renderedContent = substituteTemplatePlaceholders(sf.contentText, plan.resolvedParameters, {
      escapeForCode: /\.(ts|tsx|js|mjs|cjs)$/i.test(cleanPath),
    });
    const r2Key = `orgs/${params.organizationId}/projects/${projectId}/files/${cleanPath}`;
    const mime = inferModuleContentType(cleanPath);
    const sizeBytes = new TextEncoder().encode(renderedContent).length;
    const checksum = sha256Hex(renderedContent);

    await env.SOURCE_BUCKET.put(r2Key, renderedContent, { httpMetadata: { contentType: mime } });
    await env.DB.prepare(
      `INSERT INTO project_files (
        id, organization_id, project_id, file_path, content_type,
        size_bytes, checksum_sha256, content_text, r2_key, created_at, updated_at
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
    )
      .bind(
        generateUuid(),
        params.organizationId,
        projectId,
        cleanPath,
        mime,
        sizeBytes,
        checksum,
        renderedContent,
        r2Key,
        now,
        now
      )
      .run();
  }

  // Optional Git reference & initial sync
  const warnings = [...plan.warnings];
  if (plan.gitSourcePreview.repoFullName) {
    const triggerId = generateUuid();
    const webhookToken = generateSecureToken(20);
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
        triggerId,
        params.organizationId,
        projectId,
        plan.gitSourcePreview.repoFullName,
        plan.gitSourcePreview.branch || 'main',
        plan.environmentName,
        JSON.stringify(params.cloudflareAccountId ? [params.cloudflareAccountId] : []),
        webhookToken,
        encryptedWebhook.ciphertext,
        encryptedWebhook.iv,
        keyVersion,
        params.userId,
        now,
        now
      )
      .run();

    if (params.gitRepository?.syncNow) {
      try {
        await syncProjectFilesFromGithub(env, {
          organizationId: params.organizationId,
          projectId,
          mainModule: blueprint.runtime.mainModule,
          repoFullName: plan.gitSourcePreview.repoFullName,
          ref: plan.gitSourcePreview.branch || 'main',
          subdir: plan.gitSourcePreview.subdir || undefined,
          managedSource: 'git',
        });
      } catch (err) {
        warnings.push(
          `Git source sync did not complete automatically: ${redactSecrets(err instanceof Error ? err.message : 'Git sync failed')}`
        );
      }
    }
  }

  // Apply normalized Wrangler configuration (saves config + non-secret bindings)
  const normalizedWrangler = buildBlueprintNormalizedWranglerConfig(blueprint, {
    scriptSlug: finalSlug,
    resolvedValues: plan.resolvedParameters,
    environmentName: plan.environmentName,
    resolvedResources: plan.resources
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

  await applyNormalizedWranglerConfig(env, {
    organizationId: params.organizationId,
    projectId,
    userId: params.userId,
    environmentName: plan.environmentName,
    cloudflareAccountId: params.cloudflareAccountId || null,
    config: normalizedWrangler,
    rawConfigText: plan.renderedWranglerText,
    replaceBindings: true,
    ipAddress: params.ipAddress,
    canWriteSecrets: false,
  });

  // Store separately supplied secrets encrypted (AES-256-GCM)
  const suppliedSecrets = params.secrets || {};
  for (const decl of blueprint.secretDeclarations) {
    const secretVal = suppliedSecrets[decl.name];
    if (typeof secretVal === 'string' && secretVal.trim().length > 0) {
      await saveProjectBinding(env, {
        organizationId: params.organizationId,
        projectId,
        environmentName: plan.environmentName,
        cloudflareAccountId: params.cloudflareAccountId || null,
        bindingType: 'secret_text',
        bindingName: decl.name,
        value: secretVal,
        approved: true,
      });
    }
  }

  // Provision Cloudflare resources if requested and account is connected
  let provisioningResult: {
    attempted: boolean;
    status: 'completed' | 'failed' | 'skipped';
    runId?: string;
    createdCount?: number;
    existingLinkedCount?: number;
    error?: string;
  } = { attempted: false, status: 'skipped' };

  if (params.provisionResources && params.cloudflareAccountId) {
    const selectionOverrides: Record<string, ProvisioningSelectionOverride> = {};
    for (const r of plan.resources) {
      if (r.action === 'skip') {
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
      const prov = await provisionMissingResources(env, {
        organizationId: params.organizationId,
        userId: params.userId,
        cloudflareAccountId: params.cloudflareAccountId,
        projectId,
        environmentName: plan.environmentName,
        targetScriptName: finalSlug,
        ipAddress: params.ipAddress,
        idempotencyKey: params.idempotencyKey ? `tpl-prov:${params.idempotencyKey}` : undefined,
        selectionOverrides,
      });
      provisioningResult = {
        attempted: true,
        status: prov.status,
        runId: prov.runId,
        createdCount: prov.created.length,
        existingLinkedCount: prov.existingLinked.length,
      };
    } catch (err) {
      provisioningResult = {
        attempted: true,
        status: 'failed',
        error: redactSecrets(err instanceof Error ? err.message : 'Resource provisioning failed'),
      };
      warnings.push(
        `Resource provisioning hit an error (${provisioningResult.error}). Previously created resources remain recorded for idempotent retry; no shared resources were deleted.`
      );
    }
  }

  // Create immutable initial snapshot
  let revisionId: string | null = null;
  if (blueprint.deploymentSettings.autoCreateInitialRevision !== false) {
    try {
      const snap = await createProjectRevisionSnapshot(env, {
        organizationId: params.organizationId,
        projectId,
        userId: params.userId,
        message: `Initialized from template ${detail.template.name} v${version.versionNumber}`,
      });
      revisionId = snap.revisionId;
    } catch (err) {
      warnings.push(
        `Initial snapshot skipped: ${redactSecrets(err instanceof Error ? err.message : 'Source incomplete')}`
      );
    }
  }

  // Optional immediate deployment reusing ClareOS deployment engine
  let deploymentResult: {
    attempted: boolean;
    status: 'queued' | 'failed' | 'skipped';
    batchId?: string;
    deploymentIds?: string[];
    error?: string;
  } = { attempted: false, status: 'skipped' };

  if (params.deployNow && params.cloudflareAccountId) {
    if (provisioningResult.status === 'failed') {
      deploymentResult = {
        attempted: false,
        status: 'failed',
        error: 'Skipped deployment because resource provisioning failed.',
      };
    } else {
      try {
        const preflight = await runDeploymentPreflight(env, {
          organizationId: params.organizationId,
          projectId,
          environmentName: plan.environmentName,
          accountIds: [params.cloudflareAccountId],
          scriptOverrides: { [params.cloudflareAccountId]: finalSlug },
        });
        if (!preflight.ready) {
          const failedChecks = preflight.checks.filter((c) => c.status === 'fail').map((c) => c.detail);
          deploymentResult = {
            attempted: true,
            status: 'failed',
            error: failedChecks.join(' ') || 'Deployment preflight checks failed.',
          };
        } else {
          const batch = await createDeploymentBatch(env, {
            organizationId: params.organizationId,
            projectId,
            userId: params.userId,
            environmentName: plan.environmentName,
            mode: 'create-new',
            targets: [{ cloudflareAccountId: params.cloudflareAccountId, targetScriptName: finalSlug }],
            revisionId: revisionId || undefined,
            commitMessage: `Initial deploy from template ${detail.template.name} v${version.versionNumber}`,
            batchIdempotencyKey: params.idempotencyKey ? `tpl-dep-${params.idempotencyKey}` : undefined,
          });
          deploymentResult = {
            attempted: true,
            status: 'queued',
            batchId: batch.batchId,
            deploymentIds: batch.deploymentIds,
          };
        }
      } catch (err) {
        deploymentResult = {
          attempted: true,
          status: 'failed',
          error: redactSecrets(err instanceof Error ? err.message : 'Deployment dispatch failed'),
        };
      }
    }
  }

  await recordAuditLog(env, {
    organizationId: params.organizationId,
    actorUserId: params.userId,
    action: 'template.application_created',
    resourceType: 'worker_project',
    resourceId: projectId,
    status: 'success',
    ipAddress: params.ipAddress,
    details: {
      templateId: detail.template.id,
      templateVersionId: version.id,
      templateVersionNumber: version.versionNumber,
      projectSlug: finalSlug,
      provisioningStatus: provisioningResult.status,
      deploymentStatus: deploymentResult.status,
      secretsConfiguredCount: plan.secretsStatus.filter((s) => s.provided).length,
    },
  });

  return {
    idempotentReplay: false,
    project: {
      id: projectId,
      name: plan.appName,
      slug: finalSlug,
      templateId: detail.template.id,
      templateVersionId: version.id,
      templateVersionNumber: version.versionNumber,
    },
    revisionId,
    provisioning: provisioningResult,
    deployment: deploymentResult,
    warnings,
  };
}

export async function compareApplicationWithTemplate(
  env: WorkerEnv,
  params: {
    organizationId: string;
    projectId: string;
    targetVersionId?: string | null;
    environmentName?: string;
  }
): Promise<TemplateDriftComparison> {
  const proj = await env.DB.prepare(
    `SELECT id, name, slug, template_id, template_version_id, template_version_number, template_parameters_json
     FROM worker_projects WHERE id = ? AND organization_id = ?`
  )
    .bind(params.projectId, params.organizationId)
    .first<{
      id: string;
      name: string;
      slug: string;
      template_id: string | null;
      template_version_id: string | null;
      template_version_number: number | null;
      template_parameters_json: string | null;
    }>();

  if (!proj) {
    throw new TemplateServiceError('Application not found', 404);
  }
  if (!proj.template_id) {
    throw new TemplateServiceError('This application is not linked to a template.', 400);
  }

  const detail = await getTemplateDetail(env, params.organizationId, proj.template_id);
  const fromVersion = proj.template_version_id
    ? detail.versions.find((v) => v.id === proj.template_version_id) || null
    : null;
  const targetVersion = params.targetVersionId
    ? detail.versions.find((v) => v.id === params.targetVersionId)
    : detail.template.latestVersion || detail.versions[0];

  if (!targetVersion) {
    throw new TemplateServiceError('Target template version not found', 404);
  }

  const envName = params.environmentName || 'production';
  const effectiveAccountId = await resolveProjectPrimaryAccountId(
    env,
    params.organizationId,
    params.projectId,
    envName
  );
  const currentState = await assembleNormalizedWranglerState(env, {
    organizationId: params.organizationId,
    projectId: params.projectId,
    environmentName: envName,
    cloudflareAccountId: effectiveAccountId,
  });

  const storedParams = safeJsonParse<Record<string, string | boolean>>(proj.template_parameters_json, {
    app_name: proj.name,
    slug: proj.slug,
  });

  const baseNorm = fromVersion
    ? buildBlueprintNormalizedWranglerConfig(fromVersion.blueprint, {
        scriptSlug: proj.slug,
        resolvedValues: storedParams,
      })
    : null;

  // For target version, if an envVar's defaultValue was explicitly changed by the template author
  // between fromVersion and targetVersion, evaluate that updated default rather than re-injecting
  // the old parameter value from creation time so 3-way drift/conflict detection sees the template change.
  const targetResolvedParams: Record<string, string | boolean> = { ...storedParams };
  if (fromVersion) {
    for (const tv of targetVersion.blueprint.envVars) {
      if (!tv.parameterKey) continue;
      const fv = fromVersion.blueprint.envVars.find((v) => v.name === tv.name);
      if (fv && (fv.defaultValue || '') !== (tv.defaultValue || '')) {
        delete targetResolvedParams[tv.parameterKey];
      }
    }
  }

  const targetNorm = buildBlueprintNormalizedWranglerConfig(targetVersion.blueprint, {
    scriptSlug: proj.slug,
    resolvedValues: targetResolvedParams,
  });
  const currentNorm = currentState.normalized;

  const items: TemplateDriftItem[] = [];

  const classifyField = (
    id: string,
    category: TemplateDriftItem['category'],
    key: string,
    label: string,
    baseVal: unknown,
    targetVal: unknown,
    currVal: unknown
  ) => {
    const bStr = JSON.stringify(baseVal ?? null);
    const tStr = JSON.stringify(targetVal ?? null);
    const cStr = JSON.stringify(currVal ?? null);

    if (tStr === cStr) {
      items.push({
        id,
        category,
        key,
        label,
        classification: 'unchanged',
        baseTemplateValue: baseVal,
        targetTemplateValue: targetVal,
        currentAppValue: currVal,
        detail: `${label} matches target template v${targetVersion.versionNumber}.`,
        autoApplicable: false,
      });
      return;
    }

    if (!fromVersion || bStr === cStr) {
      items.push({
        id,
        category,
        key,
        label,
        classification: 'safe_update',
        baseTemplateValue: baseVal,
        targetTemplateValue: targetVal,
        currentAppValue: currVal,
        detail: `${label} updated in template v${targetVersion.versionNumber} and has not been customized locally.`,
        autoApplicable: true,
      });
      return;
    }

    if (bStr === tStr) {
      items.push({
        id,
        category,
        key,
        label,
        classification: 'app_customized',
        baseTemplateValue: baseVal,
        targetTemplateValue: targetVal,
        currentAppValue: currVal,
        detail: `${label} was customized on this application; template update leaves it untouched.`,
        autoApplicable: false,
      });
      return;
    }

    items.push({
      id,
      category,
      key,
      label,
      classification: 'conflict',
      baseTemplateValue: baseVal,
      targetTemplateValue: targetVal,
      currentAppValue: currVal,
      detail: `Conflict: both the application and template v${targetVersion.versionNumber} modified ${label}. Choose keep_app or accept_template.`,
      autoApplicable: false,
    });
  };

  classifyField(
    'runtime:compatibility_date',
    'runtime',
    'compatibility_date',
    'Compatibility Date',
    baseNorm?.compatibility_date,
    targetNorm.compatibility_date,
    currentNorm.compatibility_date
  );
  classifyField(
    'runtime:compatibility_flags',
    'runtime',
    'compatibility_flags',
    'Compatibility Flags',
    baseNorm?.compatibility_flags || [],
    targetNorm.compatibility_flags || [],
    currentNorm.compatibility_flags || []
  );
  classifyField(
    'runtime:observability_enabled',
    'runtime',
    'observability_enabled',
    'Observability Logging',
    baseNorm?.observability_enabled ?? true,
    targetNorm.observability_enabled ?? true,
    currentNorm.observability_enabled ?? true
  );
  classifyField(
    'wrangler:assets',
    'wrangler',
    'assets',
    'Assets Configuration',
    baseNorm?.assets || null,
    targetNorm.assets || null,
    currentNorm.assets || null
  );
  classifyField(
    'wrangler:build',
    'wrangler',
    'build',
    'Build Configuration',
    baseNorm?.build || null,
    targetNorm.build || null,
    currentNorm.build || null
  );

  // Environment variables comparison
  const allVarKeys = new Set([
    ...Object.keys(baseNorm?.vars || {}),
    ...Object.keys(targetNorm.vars || {}),
    ...Object.keys(currentNorm.vars || {}),
  ]);
  for (const varKey of Array.from(allVarKeys).sort()) {
    const inTarget = Object.prototype.hasOwnProperty.call(targetNorm.vars, varKey);
    const inCurrent = Object.prototype.hasOwnProperty.call(currentNorm.vars, varKey);
    const inBase = baseNorm ? Object.prototype.hasOwnProperty.call(baseNorm.vars, varKey) : false;

    if (inTarget && !inCurrent && !inBase) {
      items.push({
        id: `env_var:${varKey}`,
        category: 'env_var',
        key: varKey,
        label: `Variable ${varKey}`,
        classification: 'safe_add',
        baseTemplateValue: null,
        targetTemplateValue: targetNorm.vars[varKey],
        currentAppValue: null,
        detail: `New variable "${varKey}" added in template v${targetVersion.versionNumber}.`,
        autoApplicable: true,
      });
    } else if (inTarget) {
      classifyField(
        `env_var:${varKey}`,
        'env_var',
        varKey,
        `Variable ${varKey}`,
        baseNorm?.vars[varKey] ?? null,
        targetNorm.vars[varKey],
        currentNorm.vars[varKey] ?? null
      );
    } else if (inCurrent && !inBase) {
      items.push({
        id: `env_var:${varKey}`,
        category: 'env_var',
        key: varKey,
        label: `Variable ${varKey}`,
        classification: 'app_customized',
        baseTemplateValue: null,
        targetTemplateValue: null,
        currentAppValue: currentNorm.vars[varKey],
        detail: `App-specific variable "${varKey}" will be preserved.`,
        autoApplicable: false,
      });
    }
  }

  // Secret declarations comparison (never exposes secret values)
  const appSecrets = new Set(currentNorm.secret_names);
  for (const sd of targetVersion.blueprint.secretDeclarations) {
    const configured = appSecrets.has(sd.name);
    items.push({
      id: `secret:${sd.name}`,
      category: 'secret_declaration',
      key: sd.name,
      label: `Secret Declaration ${sd.name}`,
      classification: configured ? 'unchanged' : 'safe_add',
      baseTemplateValue: fromVersion?.blueprint.secretDeclarations.some((b) => b.name === sd.name) ?? false,
      targetTemplateValue: { required: sd.required, configured: false },
      currentAppValue: { configured },
      detail: configured
        ? `Secret "${sd.name}" is already configured on this application (value preserved).`
        : `Template v${targetVersion.versionNumber} declares secret "${sd.name}" (${sd.required ? 'required' : 'optional'}). Supply secret separately after reviewing update.`,
      autoApplicable: false,
      requiresSecretInput: !configured,
    });
  }

  // Resource bindings comparison
  const currentBindingTypes = new Map<string, string>();
  for (const b of currentState.bindings) {
    if (b.environment_name === envName) {
      currentBindingTypes.set(b.binding_name, b.binding_type);
    }
  }
  const baseBindingTypes = new Map<string, string>();
  for (const br of fromVersion?.blueprint.resources || []) {
    baseBindingTypes.set(br.bindingName, br.bindingType);
  }

  for (const tr of targetVersion.blueprint.resources) {
    const curType = currentBindingTypes.get(tr.bindingName);
    const baseType = baseBindingTypes.get(tr.bindingName);
    if (!curType && !baseType) {
      items.push({
        id: `resource:${tr.bindingName}`,
        category: 'resource',
        key: tr.bindingName,
        label: `Resource Binding ${tr.bindingName} (${tr.bindingType})`,
        classification: 'safe_add',
        baseTemplateValue: null,
        targetTemplateValue: { bindingType: tr.bindingType, defaultNameTemplate: tr.defaultNameTemplate },
        currentAppValue: null,
        detail: `New ${tr.bindingType} binding "${tr.bindingName}" declared in template v${targetVersion.versionNumber}. Will be added as unlinked until provisioned.`,
        autoApplicable: true,
      });
    } else if (curType === tr.bindingType) {
      items.push({
        id: `resource:${tr.bindingName}`,
        category: 'resource',
        key: tr.bindingName,
        label: `Resource Binding ${tr.bindingName} (${tr.bindingType})`,
        classification: 'unchanged',
        baseTemplateValue: baseType || tr.bindingType,
        targetTemplateValue: tr.bindingType,
        currentAppValue: curType,
        detail: `Existing ${tr.bindingType} binding and its provisioned resource ID are preserved.`,
        autoApplicable: false,
      });
    } else {
      items.push({
        id: `resource:${tr.bindingName}`,
        category: 'resource',
        key: tr.bindingName,
        label: `Resource Binding ${tr.bindingName}`,
        classification: 'conflict',
        baseTemplateValue: baseType || null,
        targetTemplateValue: tr.bindingType,
        currentAppValue: curType || null,
        detail: `Binding "${tr.bindingName}" type changed (${curType || 'removed'} vs template ${tr.bindingType}). Manual resolution required.`,
        autoApplicable: false,
      });
    }
  }

  const summary = {
    unchanged: items.filter((i) => i.classification === 'unchanged').length,
    safeAdditions: items.filter((i) => i.classification === 'safe_add').length,
    safeUpdates: items.filter((i) => i.classification === 'safe_update').length,
    appCustomizations: items.filter((i) => i.classification === 'app_customized').length,
    conflicts: items.filter((i) => i.classification === 'conflict').length,
  };

  const confirmationDigest = sha256Hex(
    JSON.stringify({
      projectId: proj.id,
      templateId: detail.template.id,
      fromVersionId: fromVersion?.id ?? null,
      targetVersionId: targetVersion.id,
      items: items.map((i) => ({ id: i.id, classification: i.classification, target: i.targetTemplateValue })),
    })
  );

  return {
    projectId: proj.id,
    projectName: proj.name,
    templateId: detail.template.id,
    templateName: detail.template.name,
    fromVersionId: fromVersion?.id ?? null,
    fromVersionNumber: fromVersion?.versionNumber ?? proj.template_version_number ?? null,
    targetVersionId: targetVersion.id,
    targetVersionNumber: targetVersion.versionNumber,
    isUpToDate:
      fromVersion?.id === targetVersion.id &&
      summary.safeAdditions === 0 &&
      summary.safeUpdates === 0 &&
      summary.conflicts === 0,
    confirmationDigest,
    summary,
    items,
    preservedNotices: [
      'Existing application secrets are never overwritten, removed, or exposed during template updates.',
      'Existing provisioned D1/KV/R2/Queue resource IDs and custom domains are always preserved.',
    ],
  };
}

export async function proposeTemplateUpdateForApplication(
  env: WorkerEnv,
  params: {
    organizationId: string;
    userId: string;
    projectId: string;
    targetVersionId?: string | null;
    ipAddress?: string;
  }
): Promise<TemplateUpdateProposalRecord> {
  const diff = await compareApplicationWithTemplate(env, {
    organizationId: params.organizationId,
    projectId: params.projectId,
    targetVersionId: params.targetVersionId,
  });

  const conflicts = diff.items.filter((i) => i.classification === 'conflict');
  const status = conflicts.length > 0 ? 'conflict' : 'pending';
  const id = generateUuid();
  const now = new Date().toISOString();

  await env.DB.prepare(
    `INSERT INTO application_template_update_proposals (
      id, organization_id, project_id, template_id, from_version_id, to_version_id,
      status, diff_json, conflicts_json, resolution_choices_json, confirmation_digest,
      created_by, created_at, updated_at
    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, '{}', ?, ?, ?, ?)`
  )
    .bind(
      id,
      params.organizationId,
      params.projectId,
      diff.templateId,
      diff.fromVersionId,
      diff.targetVersionId,
      status,
      JSON.stringify(diff),
      JSON.stringify(conflicts),
      diff.confirmationDigest,
      params.userId,
      now,
      now
    )
    .run();

  await recordAuditLog(env, {
    organizationId: params.organizationId,
    actorUserId: params.userId,
    action: 'template.update_proposed',
    resourceType: 'worker_project',
    resourceId: params.projectId,
    status: 'success',
    ipAddress: params.ipAddress,
    details: {
      proposalId: id,
      templateId: diff.templateId,
      fromVersionId: diff.fromVersionId,
      toVersionId: diff.targetVersionId,
      conflictsCount: conflicts.length,
    },
  });

  return {
    id,
    organizationId: params.organizationId,
    projectId: params.projectId,
    templateId: diff.templateId,
    fromVersionId: diff.fromVersionId,
    toVersionId: diff.targetVersionId,
    status,
    diff,
    conflicts,
    resolutionChoices: {},
    confirmationDigest: diff.confirmationDigest,
    appliedBy: null,
    appliedAt: null,
    createdBy: params.userId,
    createdAt: now,
    updatedAt: now,
  };
}

export async function applyTemplateUpdateProposal(
  env: WorkerEnv,
  params: {
    organizationId: string;
    userId: string;
    projectId: string;
    proposalId: string;
    confirmationDigest: string;
    confirm: boolean;
    resolutions?: Record<string, 'keep_app' | 'accept_template'>;
    ipAddress?: string;
  }
): Promise<{
  proposal: TemplateUpdateProposalRecord;
  appliedChanges: string[];
  preservedCustomizations: string[];
}> {
  if (!params.confirm) {
    throw new TemplateServiceError('Explicit confirmation (confirm: true) is required to apply a template update.', 400);
  }

  const row = await env.DB.prepare(
    `SELECT * FROM application_template_update_proposals
     WHERE id = ? AND project_id = ? AND organization_id = ?`
  )
    .bind(params.proposalId, params.projectId, params.organizationId)
    .first<Record<string, unknown>>();

  if (!row) {
    throw new TemplateServiceError('Template update proposal not found', 404);
  }
  if (String(row.status) === 'applied') {
    throw new TemplateServiceError('This template update proposal has already been applied.', 409);
  }
  if (String(row.confirmation_digest) !== params.confirmationDigest) {
    throw new TemplateServiceError(
      'Confirmation digest mismatch. Re-fetch the template drift comparison before applying updates.',
      409
    );
  }

  const diff = safeJsonParse<TemplateDriftComparison>(row.diff_json as string, {} as TemplateDriftComparison);
  const conflicts = safeJsonParse<TemplateDriftItem[]>(row.conflicts_json as string, []);
  const resolutions = params.resolutions || {};

  const unresolved = conflicts.filter(
    (c) => resolutions[c.id] !== 'keep_app' && resolutions[c.id] !== 'accept_template'
  );
  if (unresolved.length > 0) {
    throw new TemplateServiceError(
      `Unresolved merge conflicts remain for: ${unresolved.map((u) => u.label).join(', ')}. Specify keep_app or accept_template for each conflict.`,
      409,
      { unresolvedConflicts: unresolved }
    );
  }

  const detail = await getTemplateDetail(env, params.organizationId, String(row.template_id));
  const targetVersion = detail.versions.find((v) => v.id === String(row.to_version_id));
  if (!targetVersion) {
    throw new TemplateServiceError('Target template version no longer exists', 404);
  }

  const effectiveAccountId = await resolveProjectPrimaryAccountId(
    env,
    params.organizationId,
    params.projectId,
    'production'
  );
  const currentState = await assembleNormalizedWranglerState(env, {
    organizationId: params.organizationId,
    projectId: params.projectId,
    environmentName: 'production',
    cloudflareAccountId: effectiveAccountId,
  });

  const nextConfig: NormalizedWranglerConfig = {
    ...currentState.normalized,
    vars: { ...currentState.normalized.vars },
    d1_databases: [...currentState.normalized.d1_databases],
    kv_namespaces: [...currentState.normalized.kv_namespaces],
    r2_buckets: [...currentState.normalized.r2_buckets],
    queues_producers: [...currentState.normalized.queues_producers],
    durable_objects: [...currentState.normalized.durable_objects],
    services: [...currentState.normalized.services],
  };

  const appliedChanges: string[] = [];
  const preservedCustomizations: string[] = [];
  const targetBlueprint = targetVersion.blueprint;

  for (const item of diff.items) {
    const decision =
      item.classification === 'conflict'
        ? resolutions[item.id]
        : item.classification === 'safe_add' || item.classification === 'safe_update'
          ? 'accept_template'
          : 'keep_app';

    if (decision !== 'accept_template') {
      if (item.classification === 'app_customized' || item.classification === 'conflict') {
        preservedCustomizations.push(item.label);
      }
      continue;
    }

    if (item.id === 'runtime:compatibility_date' && typeof item.targetTemplateValue === 'string') {
      nextConfig.compatibility_date = item.targetTemplateValue;
      appliedChanges.push(item.label);
    } else if (item.id === 'runtime:compatibility_flags' && Array.isArray(item.targetTemplateValue)) {
      nextConfig.compatibility_flags = item.targetTemplateValue.map(String);
      appliedChanges.push(item.label);
    } else if (item.id === 'runtime:observability_enabled' && typeof item.targetTemplateValue === 'boolean') {
      nextConfig.observability_enabled = item.targetTemplateValue;
      appliedChanges.push(item.label);
    } else if (item.id === 'wrangler:assets') {
      nextConfig.assets = item.targetTemplateValue as NormalizedWranglerConfig['assets'];
      appliedChanges.push(item.label);
    } else if (item.id === 'wrangler:build') {
      nextConfig.build = item.targetTemplateValue as NormalizedWranglerConfig['build'];
      appliedChanges.push(item.label);
    } else if (item.category === 'env_var') {
      nextConfig.vars[item.key] = String(item.targetTemplateValue ?? '');
      appliedChanges.push(item.label);
    } else if (item.category === 'resource') {
      const decl = targetBlueprint.resources.find((r) => r.bindingName === item.key);
      if (decl) {
        const resName = sanitizeResourceName(
          substituteTemplatePlaceholders(decl.defaultNameTemplate || `${currentState.project.slug}-${decl.bindingName}`, {
            app_name: currentState.project.name,
            slug: currentState.project.slug,
          }),
          decl.bindingType
        );
        if (decl.bindingType === 'd1' && !nextConfig.d1_databases.some((d) => d.binding === decl.bindingName)) {
          nextConfig.d1_databases.push({ binding: decl.bindingName, database_name: resName });
          appliedChanges.push(item.label);
        } else if (decl.bindingType === 'kv_namespace' && !nextConfig.kv_namespaces.some((k) => k.binding === decl.bindingName)) {
          nextConfig.kv_namespaces.push({ binding: decl.bindingName });
          appliedChanges.push(item.label);
        } else if (decl.bindingType === 'r2_bucket' && !nextConfig.r2_buckets.some((b) => b.binding === decl.bindingName)) {
          nextConfig.r2_buckets.push({ binding: decl.bindingName, bucket_name: resName });
          appliedChanges.push(item.label);
        } else if (decl.bindingType === 'queue' && !nextConfig.queues_producers.some((q) => q.binding === decl.bindingName)) {
          nextConfig.queues_producers.push({ binding: decl.bindingName, queue: resName });
          appliedChanges.push(item.label);
        } else if (decl.bindingType === 'durable_object_namespace' && !nextConfig.durable_objects.some((d) => d.name === decl.bindingName)) {
          nextConfig.durable_objects.push({ name: decl.bindingName, class_name: decl.className || resName });
          appliedChanges.push(item.label);
        } else if (decl.bindingType === 'service' && !nextConfig.services.some((s) => s.binding === decl.bindingName)) {
          nextConfig.services.push({ binding: decl.bindingName, service: decl.scriptName || resName });
          appliedChanges.push(item.label);
        }
      }
    }
  }

  await applyNormalizedWranglerConfig(env, {
    organizationId: params.organizationId,
    projectId: params.projectId,
    userId: params.userId,
    environmentName: 'production',
    cloudflareAccountId: effectiveAccountId,
    config: nextConfig,
    replaceBindings: true,
    ipAddress: params.ipAddress,
    canWriteSecrets: false,
  });

  const now = new Date().toISOString();
  await env.DB.batch([
    env.DB.prepare(
      `UPDATE worker_projects
       SET template_version_id = ?, template_version_number = ?, template_applied_at = ?, updated_at = ?
       WHERE id = ? AND organization_id = ?`
    ).bind(
      targetVersion.id,
      targetVersion.versionNumber,
      now,
      now,
      params.projectId,
      params.organizationId
    ),
    env.DB.prepare(
      `UPDATE application_template_update_proposals
       SET status = 'applied', resolution_choices_json = ?, applied_by = ?, applied_at = ?, updated_at = ?
       WHERE id = ? AND organization_id = ?`
    ).bind(
      JSON.stringify(resolutions),
      params.userId,
      now,
      now,
      params.proposalId,
      params.organizationId
    ),
  ]);

  await recordAuditLog(env, {
    organizationId: params.organizationId,
    actorUserId: params.userId,
    action: 'template.update_applied',
    resourceType: 'worker_project',
    resourceId: params.projectId,
    status: 'success',
    ipAddress: params.ipAddress,
    details: {
      proposalId: params.proposalId,
      templateId: detail.template.id,
      toVersionId: targetVersion.id,
      toVersionNumber: targetVersion.versionNumber,
      appliedChanges,
      preservedCustomizations,
    },
  });

  return {
    proposal: {
      id: String(row.id),
      organizationId: params.organizationId,
      projectId: params.projectId,
      templateId: detail.template.id,
      fromVersionId: row.from_version_id ? String(row.from_version_id) : null,
      toVersionId: targetVersion.id,
      status: 'applied',
      diff,
      conflicts,
      resolutionChoices: resolutions,
      confirmationDigest: String(row.confirmation_digest),
      appliedBy: params.userId,
      appliedAt: now,
      createdBy: row.created_by ? String(row.created_by) : null,
      createdAt: String(row.created_at),
      updatedAt: now,
    },
    appliedChanges,
    preservedCustomizations,
  };
}

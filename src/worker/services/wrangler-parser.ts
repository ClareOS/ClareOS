import * as jsonc from 'jsonc-parser';
import { parse as parseToml, stringify as stringifyToml } from 'smol-toml';

export type WranglerFormat = 'toml' | 'jsonc';

export interface WranglerRouteConfig {
  pattern: string;
  zone_name?: string;
  zone_id?: string;
  custom_domain?: boolean;
}

export interface WranglerD1Binding {
  binding: string;
  database_name?: string;
  database_id?: string;
  preview_database_id?: string;
}

export interface WranglerKvBinding {
  binding: string;
  id?: string;
  preview_id?: string;
}

export interface WranglerR2Binding {
  binding: string;
  bucket_name?: string;
  preview_bucket_name?: string;
}

export interface WranglerDoBinding {
  name: string;
  class_name: string;
  script_name?: string;
  environment?: string;
}

export interface WranglerDoMigration {
  tag: string;
  new_classes?: string[];
  new_sqlite_classes?: string[];
  renamed_classes?: Array<{ from: string; to: string }>;
  deleted_classes?: string[];
}

export interface WranglerQueueProducer {
  binding: string;
  queue: string;
  delivery_delay?: number;
}

export interface WranglerQueueConsumer {
  queue: string;
  max_batch_size?: number;
  max_batch_timeout?: number;
  max_retries?: number;
  dead_letter_queue?: string;
  retry_delay?: number;
}

export interface WranglerServiceBinding {
  binding: string;
  service: string;
  environment?: string;
}

export interface WranglerBuildConfig {
  command?: string;
  cwd?: string;
  watch_dir?: string | string[];
}

export interface WranglerAssetsConfig {
  directory?: string;
  binding?: string;
  html_handling?: string;
  not_found_handling?: string;
  run_worker_first?: boolean | string[];
}

export interface NormalizedWranglerEnvSection {
  name?: string;
  main?: string;
  compatibility_date?: string;
  compatibility_flags?: string[];
  observability_enabled?: boolean | null;
  routes: WranglerRouteConfig[];
  custom_domains: string[];
  d1_databases: WranglerD1Binding[];
  kv_namespaces: WranglerKvBinding[];
  r2_buckets: WranglerR2Binding[];
  durable_objects: WranglerDoBinding[];
  queues_producers: WranglerQueueProducer[];
  queues_consumers: WranglerQueueConsumer[];
  services: WranglerServiceBinding[];
  vars: Record<string, string>;
  preservedUnknown: Record<string, unknown>;
}

export interface NormalizedWranglerConfig {
  format: WranglerFormat;
  name: string | null;
  main: string | null;
  compatibility_date: string | null;
  compatibility_flags: string[];
  observability_enabled: boolean | null;
  account_id: string | null;
  routes: WranglerRouteConfig[];
  custom_domains: string[];
  d1_databases: WranglerD1Binding[];
  kv_namespaces: WranglerKvBinding[];
  r2_buckets: WranglerR2Binding[];
  durable_objects: WranglerDoBinding[];
  migrations: WranglerDoMigration[];
  queues_producers: WranglerQueueProducer[];
  queues_consumers: WranglerQueueConsumer[];
  services: WranglerServiceBinding[];
  vars: Record<string, string>;
  secret_names: string[];
  build: WranglerBuildConfig | null;
  assets: WranglerAssetsConfig | null;
  environments: Record<string, NormalizedWranglerEnvSection>;
  preservedUnknown: Record<string, unknown>;
}

export interface WranglerValidationIssue {
  severity: 'error' | 'warning';
  path: string;
  title: string;
  message: string;
  suggestion?: string;
}

export interface WranglerValidationResult {
  valid: boolean;
  errors: string[];
  warnings: string[];
  issues: WranglerValidationIssue[];
}

export interface WranglerFieldSupportEntry {
  field: string;
  label: string;
  parsed: boolean;
  validated: boolean;
  persisted: boolean;
  deploymentBehavior: 'applied_on_upload' | 'explicit_sync' | 'build_runner_or_cli' | 'saved_only';
  note: string;
}

export const WRANGLER_FIELD_SUPPORT_MATRIX: WranglerFieldSupportEntry[] = [
  {
    field: 'name / main / compatibility_date / compatibility_flags / observability',
    label: 'Core Runtime & Entrypoint',
    parsed: true,
    validated: true,
    persisted: true,
    deploymentBehavior: 'applied_on_upload',
    note: 'Applied directly in Worker module upload metadata on every Cloudflare deployment.',
  },
  {
    field: 'd1_databases / kv_namespaces / r2_buckets / queues.producers / services / durable_objects.bindings',
    label: 'Resource & Service Bindings',
    parsed: true,
    validated: true,
    persisted: true,
    deploymentBehavior: 'applied_on_upload',
    note: 'Stored in worker_bindings and attached to Worker metadata during deployment.',
  },
  {
    field: 'migrations',
    label: 'Durable Object Migrations',
    parsed: true,
    validated: true,
    persisted: true,
    deploymentBehavior: 'applied_on_upload',
    note: 'Persisted per environment and included in Cloudflare Worker upload metadata when present.',
  },
  {
    field: 'vars / secrets',
    label: 'Environment Variables & Secrets',
    parsed: true,
    validated: true,
    persisted: true,
    deploymentBehavior: 'applied_on_upload',
    note: 'Plain vars attach via metadata; secrets are AES-256-GCM encrypted and pushed via PUT /secrets (never echoed in API reads).',
  },
  {
    field: 'routes / custom_domains',
    label: 'Routes & Custom Domains',
    parsed: true,
    validated: true,
    persisted: true,
    deploymentBehavior: 'explicit_sync',
    note: 'Saved per environment in ClareOS; apply to Cloudflare zones via Domains & DNS or Route Sync (not bundled in raw script upload).',
  },
  {
    field: 'queues.consumers',
    label: 'Queue Consumers',
    parsed: true,
    validated: true,
    persisted: true,
    deploymentBehavior: 'explicit_sync',
    note: 'Parsed and validated in ClareOS; attach to a live Queue via explicit Queue Consumer Sync.',
  },
  {
    field: 'build / assets',
    label: 'Build Command & Static Assets',
    parsed: true,
    validated: true,
    persisted: true,
    deploymentBehavior: 'build_runner_or_cli',
    note: 'Inspected and planned in Build Lifecycle; executed by a configured external Build Runner or Wrangler CLI.',
  },
  {
    field: 'env.<name> & custom/unrecognized keys',
    label: 'Environments & Preserved Unknown Fields',
    parsed: true,
    validated: true,
    persisted: true,
    deploymentBehavior: 'saved_only',
    note: 'Environment overrides are persisted; unrecognized keys (triggers, placement, limits, ai, etc.) are preserved across round-trip edits.',
  },
];

const TOP_LEVEL_KNOWN_KEYS = new Set([
  'name',
  'main',
  'compatibility_date',
  'compatibility_flags',
  'observability',
  'account_id',
  'route',
  'routes',
  'd1_databases',
  'kv_namespaces',
  'r2_buckets',
  'durable_objects',
  'migrations',
  'queues',
  'services',
  'vars',
  'secrets',
  'build',
  'assets',
  'env',
]);

const ENV_KNOWN_KEYS = new Set([
  'name',
  'main',
  'compatibility_date',
  'compatibility_flags',
  'observability',
  'route',
  'routes',
  'd1_databases',
  'kv_namespaces',
  'r2_buckets',
  'durable_objects',
  'queues',
  'services',
  'vars',
]);

function isPlainObject(v: unknown): v is Record<string, unknown> {
  return Boolean(v && typeof v === 'object' && !Array.isArray(v));
}

function asString(v: unknown): string | undefined {
  return typeof v === 'string' && v.trim().length > 0 ? v.trim() : undefined;
}

function asStringArray(v: unknown): string[] {
  if (!Array.isArray(v)) return [];
  return v.filter((x): x is string => typeof x === 'string' && x.trim().length > 0).map((x) => x.trim());
}

function parseRoutesFromObject(raw: Record<string, unknown>): {
  routes: WranglerRouteConfig[];
  custom_domains: string[];
} {
  const routes: WranglerRouteConfig[] = [];
  const customDomains: string[] = [];

  const handleEntry = (entry: unknown) => {
    if (typeof entry === 'string' && entry.trim()) {
      routes.push({ pattern: entry.trim() });
      return;
    }
    if (isPlainObject(entry) && typeof entry.pattern === 'string' && entry.pattern.trim()) {
      const pattern = entry.pattern.trim();
      const customDomain = entry.custom_domain === true;
      if (customDomain) {
        customDomains.push(pattern);
      }
      routes.push({
        pattern,
        ...(asString(entry.zone_name) ? { zone_name: asString(entry.zone_name) } : {}),
        ...(asString(entry.zone_id) ? { zone_id: asString(entry.zone_id) } : {}),
        ...(customDomain ? { custom_domain: true } : {}),
      });
    }
  };

  if (raw.route !== undefined) handleEntry(raw.route);
  if (Array.isArray(raw.routes)) {
    for (const r of raw.routes) handleEntry(r);
  }

  return { routes, custom_domains: Array.from(new Set(customDomains)) };
}

function parseEnvSection(raw: Record<string, unknown>): NormalizedWranglerEnvSection {
  const { routes, custom_domains } = parseRoutesFromObject(raw);

  const d1_databases: WranglerD1Binding[] = Array.isArray(raw.d1_databases)
    ? raw.d1_databases
        .filter(isPlainObject)
        .filter((d) => typeof d.binding === 'string')
        .map((d) => ({
          binding: String(d.binding).trim(),
          ...(asString(d.database_name) ? { database_name: asString(d.database_name) } : {}),
          ...(asString(d.database_id) ? { database_id: asString(d.database_id) } : {}),
          ...(asString(d.preview_database_id) ? { preview_database_id: asString(d.preview_database_id) } : {}),
        }))
    : [];

  const kv_namespaces: WranglerKvBinding[] = Array.isArray(raw.kv_namespaces)
    ? raw.kv_namespaces
        .filter(isPlainObject)
        .filter((k) => typeof k.binding === 'string')
        .map((k) => ({
          binding: String(k.binding).trim(),
          ...(asString(k.id) ? { id: asString(k.id) } : {}),
          ...(asString(k.preview_id) ? { preview_id: asString(k.preview_id) } : {}),
        }))
    : [];

  const r2_buckets: WranglerR2Binding[] = Array.isArray(raw.r2_buckets)
    ? raw.r2_buckets
        .filter(isPlainObject)
        .filter((r) => typeof r.binding === 'string')
        .map((r) => ({
          binding: String(r.binding).trim(),
          ...(asString(r.bucket_name) ? { bucket_name: asString(r.bucket_name) } : {}),
          ...(asString(r.preview_bucket_name) ? { preview_bucket_name: asString(r.preview_bucket_name) } : {}),
        }))
    : [];

  const durableObjectsRaw = isPlainObject(raw.durable_objects) ? raw.durable_objects : null;
  const doBindingsRaw = durableObjectsRaw && Array.isArray(durableObjectsRaw.bindings)
    ? durableObjectsRaw.bindings
    : [];
  const durable_objects: WranglerDoBinding[] = doBindingsRaw
    .filter(isPlainObject)
    .filter((d) => typeof d.name === 'string' && typeof d.class_name === 'string')
    .map((d) => ({
      name: String(d.name).trim(),
      class_name: String(d.class_name).trim(),
      ...(asString(d.script_name) ? { script_name: asString(d.script_name) } : {}),
      ...(asString(d.environment) ? { environment: asString(d.environment) } : {}),
    }));

  const queuesRaw = isPlainObject(raw.queues) ? raw.queues : null;
  const queues_producers: WranglerQueueProducer[] =
    queuesRaw && Array.isArray(queuesRaw.producers)
      ? queuesRaw.producers
          .filter(isPlainObject)
          .filter((p) => typeof p.binding === 'string' && typeof p.queue === 'string')
          .map((p) => ({
            binding: String(p.binding).trim(),
            queue: String(p.queue).trim(),
            ...(typeof p.delivery_delay === 'number' ? { delivery_delay: p.delivery_delay } : {}),
          }))
      : [];

  const queues_consumers: WranglerQueueConsumer[] =
    queuesRaw && Array.isArray(queuesRaw.consumers)
      ? queuesRaw.consumers
          .filter(isPlainObject)
          .filter((c) => typeof c.queue === 'string')
          .map((c) => ({
            queue: String(c.queue).trim(),
            ...(typeof c.max_batch_size === 'number' ? { max_batch_size: c.max_batch_size } : {}),
            ...(typeof c.max_batch_timeout === 'number' ? { max_batch_timeout: c.max_batch_timeout } : {}),
            ...(typeof c.max_retries === 'number' ? { max_retries: c.max_retries } : {}),
            ...(asString(c.dead_letter_queue) ? { dead_letter_queue: asString(c.dead_letter_queue) } : {}),
            ...(typeof c.retry_delay === 'number' ? { retry_delay: c.retry_delay } : {}),
          }))
      : [];

  const services: WranglerServiceBinding[] = Array.isArray(raw.services)
    ? raw.services
        .filter(isPlainObject)
        .filter((s) => typeof s.binding === 'string' && typeof s.service === 'string')
        .map((s) => ({
          binding: String(s.binding).trim(),
          service: String(s.service).trim(),
          ...(asString(s.environment) ? { environment: asString(s.environment) } : {}),
        }))
    : [];

  const vars: Record<string, string> = {};
  if (isPlainObject(raw.vars)) {
    for (const [k, v] of Object.entries(raw.vars)) {
      if (v === null || v === undefined) continue;
      vars[k] = typeof v === 'string' ? v : JSON.stringify(v);
    }
  }

  let observability_enabled: boolean | null = null;
  if (isPlainObject(raw.observability) && typeof raw.observability.enabled === 'boolean') {
    observability_enabled = raw.observability.enabled;
  }

  const preservedUnknown: Record<string, unknown> = {};
  for (const [k, v] of Object.entries(raw)) {
    if (!ENV_KNOWN_KEYS.has(k)) {
      preservedUnknown[k] = v;
    }
  }
  if (isPlainObject(raw.observability)) {
    const obsExtras: Record<string, unknown> = {};
    for (const [ok, ov] of Object.entries(raw.observability)) {
      if (ok !== 'enabled') obsExtras[ok] = ov;
    }
    if (Object.keys(obsExtras).length > 0) {
      preservedUnknown.__observability_extras = obsExtras;
    }
  }

  return {
    ...(asString(raw.name) ? { name: asString(raw.name) } : {}),
    ...(asString(raw.main) ? { main: asString(raw.main) } : {}),
    ...(asString(raw.compatibility_date) ? { compatibility_date: asString(raw.compatibility_date) } : {}),
    ...(raw.compatibility_flags !== undefined ? { compatibility_flags: asStringArray(raw.compatibility_flags) } : {}),
    observability_enabled,
    routes,
    custom_domains,
    d1_databases,
    kv_namespaces,
    r2_buckets,
    durable_objects,
    queues_producers,
    queues_consumers,
    services,
    vars,
    preservedUnknown,
  };
}

export function detectWranglerFormat(rawText: string, fileName?: string): WranglerFormat {
  if (fileName) {
    const lower = fileName.toLowerCase();
    if (lower.endsWith('.jsonc') || lower.endsWith('.json')) return 'jsonc';
    if (lower.endsWith('.toml')) return 'toml';
  }
  const trimmed = rawText.trim();
  if (trimmed.startsWith('{') || trimmed.startsWith('//') || trimmed.startsWith('/*')) {
    return 'jsonc';
  }
  return 'toml';
}

export function parseWranglerConfig(
  rawText: string,
  options?: { format?: WranglerFormat; fileName?: string }
): {
  ok: true;
  config: NormalizedWranglerConfig;
  rawObject: Record<string, unknown>;
} | {
  ok: false;
  format: WranglerFormat;
  error: string;
} {
  const format = options?.format || detectWranglerFormat(rawText, options?.fileName);
  if (!rawText || !rawText.trim()) {
    return { ok: false, format, error: 'Configuration text is empty.' };
  }

  let parsedUnknown: unknown;
  if (format === 'jsonc') {
    const errors: jsonc.ParseError[] = [];
    parsedUnknown = jsonc.parse(rawText, errors, { allowTrailingComma: true, allowEmptyContent: false });
    if (errors.length > 0) {
      const first = errors[0];
      const line = rawText.slice(0, first.offset).split('\n').length;
      return {
        ok: false,
        format,
        error: `JSONC syntax error near line ${line}: ${jsonc.printParseErrorCode(first.error)}`,
      };
    }
  } else {
    try {
      parsedUnknown = parseToml(rawText);
    } catch (err) {
      return {
        ok: false,
        format,
        error: `TOML syntax error: ${err instanceof Error ? err.message : 'Unable to parse TOML configuration'}`,
      };
    }
  }

  if (!isPlainObject(parsedUnknown)) {
    return {
      ok: false,
      format,
      error: `Expected a top-level ${format.toUpperCase()} object/table representing Wrangler configuration.`,
    };
  }

  const baseSection = parseEnvSection(parsedUnknown);

  const migrations: WranglerDoMigration[] = Array.isArray(parsedUnknown.migrations)
    ? parsedUnknown.migrations
        .filter(isPlainObject)
        .filter((m) => typeof m.tag === 'string' && m.tag.trim().length > 0)
        .map((m) => ({
          tag: String(m.tag).trim(),
          ...(Array.isArray(m.new_classes) ? { new_classes: asStringArray(m.new_classes) } : {}),
          ...(Array.isArray(m.new_sqlite_classes)
            ? { new_sqlite_classes: asStringArray(m.new_sqlite_classes) }
            : {}),
          ...(Array.isArray(m.renamed_classes)
            ? {
                renamed_classes: m.renamed_classes
                  .filter(isPlainObject)
                  .filter((rc) => typeof rc.from === 'string' && typeof rc.to === 'string')
                  .map((rc) => ({ from: String(rc.from).trim(), to: String(rc.to).trim() })),
              }
            : {}),
          ...(Array.isArray(m.deleted_classes) ? { deleted_classes: asStringArray(m.deleted_classes) } : {}),
        }))
    : [];

  let build: WranglerBuildConfig | null = null;
  if (isPlainObject(parsedUnknown.build)) {
    const watchDirRaw = parsedUnknown.build.watch_dir;
    const watchDir =
      typeof watchDirRaw === 'string'
        ? watchDirRaw.trim()
        : Array.isArray(watchDirRaw)
          ? asStringArray(watchDirRaw)
          : undefined;
    build = {
      ...(asString(parsedUnknown.build.command) ? { command: asString(parsedUnknown.build.command) } : {}),
      ...(asString(parsedUnknown.build.cwd) ? { cwd: asString(parsedUnknown.build.cwd) } : {}),
      ...(watchDir ? { watch_dir: watchDir } : {}),
    };
  }

  let assets: WranglerAssetsConfig | null = null;
  if (isPlainObject(parsedUnknown.assets)) {
    const rwfRaw = parsedUnknown.assets.run_worker_first;
    const runWorkerFirst =
      typeof rwfRaw === 'boolean'
        ? rwfRaw
        : Array.isArray(rwfRaw)
          ? asStringArray(rwfRaw)
          : undefined;
    assets = {
      ...(asString(parsedUnknown.assets.directory) ? { directory: asString(parsedUnknown.assets.directory) } : {}),
      ...(asString(parsedUnknown.assets.binding) ? { binding: asString(parsedUnknown.assets.binding) } : {}),
      ...(asString(parsedUnknown.assets.html_handling)
        ? { html_handling: asString(parsedUnknown.assets.html_handling) }
        : {}),
      ...(asString(parsedUnknown.assets.not_found_handling)
        ? { not_found_handling: asString(parsedUnknown.assets.not_found_handling) }
        : {}),
      ...(runWorkerFirst !== undefined ? { run_worker_first: runWorkerFirst } : {}),
    };
  }

  const secretNames: string[] = [];
  if (Array.isArray(parsedUnknown.secrets)) {
    for (const s of parsedUnknown.secrets) {
      if (typeof s === 'string' && s.trim()) secretNames.push(s.trim());
    }
  } else if (isPlainObject(parsedUnknown.secrets) && Array.isArray(parsedUnknown.secrets.required)) {
    for (const s of parsedUnknown.secrets.required) {
      if (typeof s === 'string' && s.trim()) secretNames.push(s.trim());
    }
  }

  const environments: Record<string, NormalizedWranglerEnvSection> = {};
  if (isPlainObject(parsedUnknown.env)) {
    for (const [envName, envObj] of Object.entries(parsedUnknown.env)) {
      if (isPlainObject(envObj)) {
        environments[envName] = parseEnvSection(envObj);
      }
    }
  }

  const preservedUnknown: Record<string, unknown> = {};
  for (const [k, v] of Object.entries(parsedUnknown)) {
    if (!TOP_LEVEL_KNOWN_KEYS.has(k)) {
      preservedUnknown[k] = v;
    }
  }
  if (baseSection.preservedUnknown.__observability_extras) {
    preservedUnknown.__observability_extras = baseSection.preservedUnknown.__observability_extras;
  }

  return {
    ok: true,
    rawObject: parsedUnknown,
    config: {
      format,
      name: baseSection.name || null,
      main: baseSection.main || null,
      compatibility_date: baseSection.compatibility_date || null,
      compatibility_flags: baseSection.compatibility_flags || [],
      observability_enabled: baseSection.observability_enabled ?? null,
      account_id: asString(parsedUnknown.account_id) || null,
      routes: baseSection.routes,
      custom_domains: baseSection.custom_domains,
      d1_databases: baseSection.d1_databases,
      kv_namespaces: baseSection.kv_namespaces,
      r2_buckets: baseSection.r2_buckets,
      durable_objects: baseSection.durable_objects,
      migrations,
      queues_producers: baseSection.queues_producers,
      queues_consumers: baseSection.queues_consumers,
      services: baseSection.services,
      vars: baseSection.vars,
      secret_names: Array.from(new Set(secretNames)),
      build,
      assets,
      environments,
      preservedUnknown,
    },
  };
}

const VALID_BINDING_NAME_RE = /^[A-Za-z_][A-Za-z0-9_]*$/;
const VALID_SCRIPT_NAME_RE = /^[a-z0-9][a-z0-9-]{0,62}$/;
const VALID_DATE_RE = /^\d{4}-\d{2}-\d{2}$/;
const SECRET_KEY_HINT_RE = /(SECRET|TOKEN|PASSWORD|PASSKEY|PRIVATE_KEY|API_KEY|CLIENT_SECRET|SIGNING_KEY)/i;
const SECRET_VALUE_HINT_RE = /^(sk-[A-Za-z0-9_-]{12,}|ghp_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|AIza[A-Za-z0-9_-]{20,}|xox[baprs]-[A-Za-z0-9-]{10,})/;

function isSafeRelativeConfigPath(p: string): boolean {
  const normalized = p.replace(/\\/g, '/').trim();
  if (!normalized || normalized.startsWith('/') || /^[a-zA-Z]:/.test(normalized)) return false;
  return !normalized.split('/').some((seg) => seg === '..');
}

export function validateNormalizedWranglerConfig(
  config: NormalizedWranglerConfig,
  options?: {
    projectFiles?: Array<{ filePath: string; contentText: string }>;
    targetEnvironment?: string;
  }
): WranglerValidationResult {
  const issues: WranglerValidationIssue[] = [];
  const fileMap = new Map(
    (options?.projectFiles || []).map((f) => [f.filePath.replace(/^\.\//, ''), f.contentText])
  );

  if (!config.name) {
    issues.push({
      severity: 'error',
      path: 'name',
      title: 'Missing Worker script name',
      message: 'Set a top-level "name" field so Cloudflare knows which Worker script to target.',
      suggestion: 'Use lowercase letters, numbers, and hyphens (e.g. "api-gateway").',
    });
  } else if (!VALID_SCRIPT_NAME_RE.test(config.name)) {
    issues.push({
      severity: 'error',
      path: 'name',
      title: 'Invalid Worker script name',
      message: `Worker name "${config.name}" must be 1-63 lowercase alphanumeric characters or hyphens.`,
      suggestion: `Try "${config.name.toLowerCase().replace(/[^a-z0-9-]+/g, '-').replace(/^-|-$/g, '') || 'worker-app'}".`,
    });
  }

  if (!config.main) {
    issues.push({
      severity: 'warning',
      path: 'main',
      title: 'Entry module ("main") is not set',
      message: 'Without a "main" entry file, ClareOS will fall back to the project main module.',
      suggestion: 'Specify e.g. main = "src/index.ts".',
    });
  } else if (!isSafeRelativeConfigPath(config.main)) {
    issues.push({
      severity: 'error',
      path: 'main',
      title: 'Unsafe entry module path',
      message: `Entry path "${config.main}" must be a relative path inside the project without ".." traversal.`,
    });
  } else if (fileMap.size > 0 && !fileMap.has(config.main.replace(/^\.\//, ''))) {
    issues.push({
      severity: 'warning',
      path: 'main',
      title: 'Entry file not currently found in project modules',
      message: `"${config.main}" is not among the ${fileMap.size} saved project module(s).`,
      suggestion: 'Upload/create that module or run an external build step if it is generated.',
    });
  }

  if (!config.compatibility_date) {
    issues.push({
      severity: 'warning',
      path: 'compatibility_date',
      title: 'Missing compatibility_date',
      message: 'Cloudflare recommends setting a YYYY-MM-DD compatibility_date for deterministic runtime APIs.',
      suggestion: 'Set compatibility_date = "2026-01-01".',
    });
  } else if (!VALID_DATE_RE.test(config.compatibility_date)) {
    issues.push({
      severity: 'error',
      path: 'compatibility_date',
      title: 'Invalid compatibility_date format',
      message: `"${config.compatibility_date}" must follow YYYY-MM-DD (for example 2026-01-01).`,
    });
  }

  // Validate binding name uniqueness across top-level bindings
  const seenBindingNames = new Map<string, string>();
  const registerBinding = (name: string, category: string, path: string) => {
    if (!VALID_BINDING_NAME_RE.test(name)) {
      issues.push({
        severity: 'error',
        path,
        title: `Invalid binding identifier "${name}"`,
        message: `Binding names must be valid JavaScript identifiers (letters, digits, underscores; cannot start with a digit).`,
      });
    }
    const prev = seenBindingNames.get(name);
    if (prev) {
      issues.push({
        severity: 'error',
        path,
        title: `Duplicate binding name "${name}"`,
        message: `"${name}" is declared in both ${prev} and ${category}. Each binding on env must have a unique name.`,
      });
    } else {
      seenBindingNames.set(name, category);
    }
  };

  for (const d of config.d1_databases) {
    registerBinding(d.binding, 'd1_databases', `d1_databases.${d.binding}`);
    if (!d.database_id && !d.database_name) {
      issues.push({
        severity: 'error',
        path: `d1_databases.${d.binding}`,
        title: `D1 binding "${d.binding}" needs a database_name or database_id`,
        message: 'Provide database_id to link an existing database or database_name to provision a new one.',
      });
    }
  }

  for (const k of config.kv_namespaces) {
    registerBinding(k.binding, 'kv_namespaces', `kv_namespaces.${k.binding}`);
    if (!k.id) {
      issues.push({
        severity: 'warning',
        path: `kv_namespaces.${k.binding}`,
        title: `KV binding "${k.binding}" has no namespace ID yet`,
        message: 'Provision a KV namespace or attach an existing namespace ID before deploying.',
      });
    }
  }

  for (const r of config.r2_buckets) {
    registerBinding(r.binding, 'r2_buckets', `r2_buckets.${r.binding}`);
    if (!r.bucket_name) {
      issues.push({
        severity: 'error',
        path: `r2_buckets.${r.binding}`,
        title: `R2 binding "${r.binding}" is missing bucket_name`,
        message: 'Specify the R2 bucket_name (lowercase letters, digits, and hyphens).',
      });
    } else if (!/^[a-z0-9][a-z0-9-]{1,61}[a-z0-9]$/.test(r.bucket_name)) {
      issues.push({
        severity: 'error',
        path: `r2_buckets.${r.binding}.bucket_name`,
        title: `Invalid R2 bucket name "${r.bucket_name}"`,
        message: 'R2 bucket names must be 3-63 characters using only lowercase letters, digits, and hyphens.',
      });
    }
  }

  const allSourceText = Array.from(fileMap.values()).join('\n');
  for (const dob of config.durable_objects) {
    registerBinding(dob.name, 'durable_objects', `durable_objects.${dob.name}`);
    if (!VALID_BINDING_NAME_RE.test(dob.class_name)) {
      issues.push({
        severity: 'error',
        path: `durable_objects.${dob.name}.class_name`,
        title: `Invalid Durable Object class_name "${dob.class_name}"`,
        message: 'Durable Object class_name must be a valid exported class identifier.',
      });
    } else if (!dob.script_name && fileMap.size > 0) {
      const exportRe = new RegExp(`export\\s+(?:declare\\s+)?class\\s+${dob.class_name}\\b`);
      if (!exportRe.test(allSourceText)) {
        issues.push({
          severity: 'warning',
          path: `durable_objects.${dob.name}`,
          title: `Durable Object class "${dob.class_name}" not detected in local source files`,
          message: `Binding "${dob.name}" targets local class "${dob.class_name}", which was not found as an exported class in saved modules.`,
          suggestion: `Export class ${dob.class_name} in your Worker modules or set script_name if hosted externally.`,
        });
      }
    }
  }

  // DO migration checks
  const seenMigrationTags = new Set<string>();
  for (const mig of config.migrations) {
    if (seenMigrationTags.has(mig.tag)) {
      issues.push({
        severity: 'error',
        path: `migrations.${mig.tag}`,
        title: `Duplicate migration tag "${mig.tag}"`,
        message: 'Each Durable Object migration tag must be unique.',
      });
    }
    seenMigrationTags.add(mig.tag);
    const hasOps =
      (mig.new_classes?.length || 0) > 0 ||
      (mig.new_sqlite_classes?.length || 0) > 0 ||
      (mig.renamed_classes?.length || 0) > 0 ||
      (mig.deleted_classes?.length || 0) > 0;
    if (!hasOps) {
      issues.push({
        severity: 'warning',
        path: `migrations.${mig.tag}`,
        title: `Migration "${mig.tag}" has no class operations`,
        message: 'Add new_classes, new_sqlite_classes, renamed_classes, or deleted_classes.',
      });
    }
  }

  for (const qp of config.queues_producers) {
    registerBinding(qp.binding, 'queues.producers', `queues.producers.${qp.binding}`);
    if (!/^[a-z0-9][a-z0-9-]{0,61}[a-z0-9]$/.test(qp.queue)) {
      issues.push({
        severity: 'error',
        path: `queues.producers.${qp.binding}.queue`,
        title: `Invalid Queue name "${qp.queue}"`,
        message: 'Cloudflare Queue names must be 2-63 characters using lowercase letters, numbers, and hyphens.',
      });
    }
  }

  for (const qc of config.queues_consumers) {
    if (qc.max_batch_size !== undefined && (qc.max_batch_size < 1 || qc.max_batch_size > 100)) {
      issues.push({
        severity: 'error',
        path: `queues.consumers.${qc.queue}.max_batch_size`,
        title: `Invalid queue consumer max_batch_size (${qc.max_batch_size})`,
        message: 'max_batch_size must be between 1 and 100.',
      });
    }
    if (qc.max_retries !== undefined && (qc.max_retries < 0 || qc.max_retries > 100)) {
      issues.push({
        severity: 'error',
        path: `queues.consumers.${qc.queue}.max_retries`,
        title: `Invalid queue consumer max_retries (${qc.max_retries})`,
        message: 'max_retries must be between 0 and 100.',
      });
    }
  }

  for (const svc of config.services) {
    registerBinding(svc.binding, 'services', `services.${svc.binding}`);
    if (!VALID_SCRIPT_NAME_RE.test(svc.service)) {
      issues.push({
        severity: 'warning',
        path: `services.${svc.binding}.service`,
        title: `Unusual target service name "${svc.service}"`,
        message: 'Target Worker service names typically use lowercase letters, digits, and hyphens.',
      });
    }
  }

  for (const [varKey, varVal] of Object.entries(config.vars)) {
    registerBinding(varKey, 'vars', `vars.${varKey}`);
    if (SECRET_KEY_HINT_RE.test(varKey) || SECRET_VALUE_HINT_RE.test(varVal)) {
      issues.push({
        severity: 'warning',
        path: `vars.${varKey}`,
        title: `Possible secret stored in plain [vars]: "${varKey}"`,
        message: `"[vars]" are stored unencrypted and visible in generated configs. Sensitive credentials should be stored as Encrypted Secrets instead.`,
        suggestion: `Move "${varKey}" to Encrypted Secrets in Bindings & Secrets.`,
      });
    }
  }

  for (const r of config.routes) {
    if (!r.pattern || r.pattern.includes(' ')) {
      issues.push({
        severity: 'error',
        path: `routes`,
        title: `Malformed route pattern "${r.pattern}"`,
        message: 'Route patterns cannot be empty or contain spaces (e.g. "api.example.com/*").',
      });
    }
  }

  if (config.build?.cwd && !isSafeRelativeConfigPath(config.build.cwd)) {
    issues.push({
      severity: 'error',
      path: 'build.cwd',
      title: 'Unsafe build working directory',
      message: `build.cwd ("${config.build.cwd}") must be a relative path inside the repository without ".." traversal.`,
    });
  }

  if (config.assets?.directory && !isSafeRelativeConfigPath(config.assets.directory)) {
    issues.push({
      severity: 'error',
      path: 'assets.directory',
      title: 'Unsafe assets directory',
      message: 'assets.directory must be a relative path inside the repository (e.g. "dist" or "public").',
    });
  }

  const errors = issues.filter((i) => i.severity === 'error').map((i) => `${i.title}: ${i.message}`);
  const warnings = issues.filter((i) => i.severity === 'warning').map((i) => `${i.title}: ${i.message}`);

  return {
    valid: errors.length === 0,
    errors,
    warnings,
    issues,
  };
}

function buildWritableObjectFromNormalized(
  config: NormalizedWranglerConfig,
  options?: { secretNames?: string[] }
): Record<string, unknown> {
  const out: Record<string, unknown> = {};

  if (config.name) out.name = config.name;
  if (config.main) out.main = config.main;
  if (config.compatibility_date) out.compatibility_date = config.compatibility_date;
  if (config.compatibility_flags.length > 0) out.compatibility_flags = config.compatibility_flags;
  if (config.account_id) out.account_id = config.account_id;

  const obsExtras = isPlainObject(config.preservedUnknown.__observability_extras)
    ? config.preservedUnknown.__observability_extras
    : undefined;
  if (config.observability_enabled !== null || obsExtras) {
    out.observability = {
      ...(obsExtras || {}),
      ...(config.observability_enabled !== null ? { enabled: config.observability_enabled } : {}),
    };
  }

  if (config.routes.length > 0) {
    out.routes = config.routes.map((r) => {
      if (!r.zone_name && !r.zone_id && !r.custom_domain) return r.pattern;
      return {
        pattern: r.pattern,
        ...(r.zone_name ? { zone_name: r.zone_name } : {}),
        ...(r.zone_id ? { zone_id: r.zone_id } : {}),
        ...(r.custom_domain ? { custom_domain: true } : {}),
      };
    });
  }

  if (config.d1_databases.length > 0) out.d1_databases = config.d1_databases;
  if (config.kv_namespaces.length > 0) out.kv_namespaces = config.kv_namespaces;
  if (config.r2_buckets.length > 0) out.r2_buckets = config.r2_buckets;
  if (config.durable_objects.length > 0) out.durable_objects = { bindings: config.durable_objects };
  if (config.migrations.length > 0) out.migrations = config.migrations;

  if (config.queues_producers.length > 0 || config.queues_consumers.length > 0) {
    out.queues = {
      ...(config.queues_producers.length > 0 ? { producers: config.queues_producers } : {}),
      ...(config.queues_consumers.length > 0 ? { consumers: config.queues_consumers } : {}),
    };
  }

  if (config.services.length > 0) out.services = config.services;
  if (Object.keys(config.vars).length > 0) out.vars = config.vars;
  if (config.build && Object.keys(config.build).length > 0) out.build = config.build;
  if (config.assets && Object.keys(config.assets).length > 0) out.assets = config.assets;

  if (Object.keys(config.environments).length > 0) {
    const envOut: Record<string, unknown> = {};
    for (const [envName, envSec] of Object.entries(config.environments)) {
      const eObj: Record<string, unknown> = {};
      if (envSec.name) eObj.name = envSec.name;
      if (envSec.main) eObj.main = envSec.main;
      if (envSec.compatibility_date) eObj.compatibility_date = envSec.compatibility_date;
      if (envSec.compatibility_flags && envSec.compatibility_flags.length > 0) {
        eObj.compatibility_flags = envSec.compatibility_flags;
      }
      if (envSec.observability_enabled !== null && envSec.observability_enabled !== undefined) {
        eObj.observability = { enabled: envSec.observability_enabled };
      }
      if (envSec.routes.length > 0) eObj.routes = envSec.routes;
      if (envSec.d1_databases.length > 0) eObj.d1_databases = envSec.d1_databases;
      if (envSec.kv_namespaces.length > 0) eObj.kv_namespaces = envSec.kv_namespaces;
      if (envSec.r2_buckets.length > 0) eObj.r2_buckets = envSec.r2_buckets;
      if (envSec.durable_objects.length > 0) eObj.durable_objects = { bindings: envSec.durable_objects };
      if (envSec.queues_producers.length > 0 || envSec.queues_consumers.length > 0) {
        eObj.queues = {
          ...(envSec.queues_producers.length > 0 ? { producers: envSec.queues_producers } : {}),
          ...(envSec.queues_consumers.length > 0 ? { consumers: envSec.queues_consumers } : {}),
        };
      }
      if (envSec.services.length > 0) eObj.services = envSec.services;
      if (Object.keys(envSec.vars).length > 0) eObj.vars = envSec.vars;
      for (const [uk, uv] of Object.entries(envSec.preservedUnknown || {})) {
        if (uk !== '__observability_extras') eObj[uk] = uv;
      }
      envOut[envName] = eObj;
    }
    out.env = envOut;
  }

  for (const [uk, uv] of Object.entries(config.preservedUnknown || {})) {
    if (uk !== '__observability_extras') {
      out[uk] = uv;
    }
  }

  void options;
  return out;
}

export function serializeWranglerConfig(
  config: NormalizedWranglerConfig,
  options?: {
    format?: WranglerFormat;
    existingRawText?: string | null;
    secretNames?: string[];
  }
): string {
  const format = options?.format || config.format || 'toml';
  const obj = buildWritableObjectFromNormalized(config, { secretNames: options?.secretNames });
  const secretList = Array.from(new Set([...(config.secret_names || []), ...(options?.secretNames || [])])).sort();

  if (format === 'jsonc') {
    if (options?.existingRawText && detectWranglerFormat(options.existingRawText) === 'jsonc') {
      const errs: jsonc.ParseError[] = [];
      jsonc.parse(options.existingRawText, errs, { allowTrailingComma: true });
      if (errs.length === 0) {
        let updatedText = options.existingRawText;
        const formattingOptions: jsonc.FormattingOptions = { insertSpaces: true, tabSize: 2, eol: '\n' };
        const keysToSync = [
          'name',
          'main',
          'compatibility_date',
          'compatibility_flags',
          'observability',
          'routes',
          'd1_databases',
          'kv_namespaces',
          'r2_buckets',
          'durable_objects',
          'migrations',
          'queues',
          'services',
          'vars',
          'build',
          'assets',
          'env',
        ];
        for (const key of keysToSync) {
          const nextVal = key in obj ? obj[key] : undefined;
          const edits = jsonc.modify(updatedText, [key], nextVal, { formattingOptions });
          updatedText = jsonc.applyEdits(updatedText, edits);
        }
        return updatedText.endsWith('\n') ? updatedText : `${updatedText}\n`;
      }
    }

    const headerLines = [
      '// Generated by ClareOS Wrangler Workspace',
      ...(secretList.length > 0
        ? [`// Write-only encrypted secrets in ClareOS vault (never embedded): ${secretList.join(', ')}`]
        : []),
    ];
    return `${headerLines.join('\n')}\n${JSON.stringify(obj, null, 2)}\n`;
  }

  // TOML serialization preserving unknown fields accurately via smol-toml
  const tomlString = stringifyToml(obj);
  const header = [
    '# Managed by ClareOS Wrangler Workspace',
    ...(secretList.length > 0
      ? [`# Write-only encrypted secrets in ClareOS vault (never embedded): ${secretList.join(', ')}`]
      : []),
  ].join('\n');

  return `${header}\n${tomlString.trimEnd()}\n`;
}

export interface WranglerDiffSummary {
  changed: boolean;
  addedLines: number;
  removedLines: number;
  hunks: Array<{
    type: 'context' | 'added' | 'removed';
    lineNumberBefore: number | null;
    lineNumberAfter: number | null;
    text: string;
  }>;
}

export function computeWranglerDiff(beforeText: string, afterText: string): WranglerDiffSummary {
  const aLines = beforeText.replace(/\r\n/g, '\n').split('\n');
  const bLines = afterText.replace(/\r\n/g, '\n').split('\n');

  if (beforeText === afterText) {
    return { changed: false, addedLines: 0, removedLines: 0, hunks: [] };
  }

  // Bounded LCS diff suitable for Wrangler configs (up to ~1500 lines)
  const m = Math.min(aLines.length, 600);
  const n = Math.min(bLines.length, 600);
  const dp: number[][] = Array.from({ length: m + 1 }, () => new Array(n + 1).fill(0));
  for (let i = m - 1; i >= 0; i--) {
    for (let j = n - 1; j >= 0; j--) {
      if (aLines[i] === bLines[j]) {
        dp[i][j] = 1 + dp[i + 1][j + 1];
      } else {
        dp[i][j] = Math.max(dp[i + 1][j], dp[i][j + 1]);
      }
    }
  }

  const hunks: WranglerDiffSummary['hunks'] = [];
  let i = 0;
  let j = 0;
  let addedLines = 0;
  let removedLines = 0;

  while (i < m && j < n) {
    if (aLines[i] === bLines[j]) {
      hunks.push({ type: 'context', lineNumberBefore: i + 1, lineNumberAfter: j + 1, text: aLines[i] });
      i++;
      j++;
    } else if (dp[i + 1][j] >= dp[i][j + 1]) {
      hunks.push({ type: 'removed', lineNumberBefore: i + 1, lineNumberAfter: null, text: aLines[i] });
      removedLines++;
      i++;
    } else {
      hunks.push({ type: 'added', lineNumberBefore: null, lineNumberAfter: j + 1, text: bLines[j] });
      addedLines++;
      j++;
    }
  }
  while (i < aLines.length) {
    hunks.push({ type: 'removed', lineNumberBefore: i + 1, lineNumberAfter: null, text: aLines[i] });
    removedLines++;
    i++;
  }
  while (j < bLines.length) {
    hunks.push({ type: 'added', lineNumberBefore: null, lineNumberAfter: j + 1, text: bLines[j] });
    addedLines++;
    j++;
  }

  return {
    changed: addedLines > 0 || removedLines > 0,
    addedLines,
    removedLines,
    hunks,
  };
}

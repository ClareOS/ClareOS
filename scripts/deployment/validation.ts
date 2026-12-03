import { spawnSync } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';

export type DeployMode = 'install' | 'upgrade' | 'repair' | 'migrate' | 'prepare' | 'reset';
export type DeployProfile = 'quick' | 'advanced';
export type DeployEnvironment = 'production' | 'staging' | 'preview';

export interface WranglerEnvironmentConfig {
  env: DeployEnvironment;
  workerName: string | null;
  accountId: string | null;
  hasD1: boolean;
  hasKv: boolean;
  r2Enabled: boolean;
  queuesEnabled: boolean;
  databaseName: string | null;
  databaseId: string | null;
  kvNamespaceId: string | null;
  bucketNames: string[];
  keepVars?: boolean;
  vars: Record<string, string>;
}

export interface CliExecutionResult {
  status: number | null;
  stdout: string;
  stderr: string;
}

export type CliRunnerFn = (command: string, args: string[]) => CliExecutionResult;

export interface DeployCliOptions {
  mode: DeployMode;
  profile: DeployProfile;
  env: DeployEnvironment;
  dryRun: boolean;
  skipBuild: boolean;
  skipMigrate: boolean;
  approveMigrations: boolean;
  confirmReset: boolean;
  syncWrangler: boolean;
  autoCreate: boolean;
  autoSecrets: boolean;
  appUrl: string | null;
  help: boolean;
  databaseName: string;
  databaseId: string | null;
  kvTitle: string;
}

export interface DeployPlanStep {
  id: string;
  label: string;
  command: string[];
  requiredInModes: DeployMode[];
}

export interface DeployStageStatuses {
  authAndDiscovery: 'pending' | 'passed' | 'failed' | 'skipped';
  migrations: 'pending' | 'passed' | 'failed' | 'skipped';
  stage5SchemaVerification: 'pending' | 'passed' | 'failed' | 'skipped';
  workerDeploy: 'pending' | 'passed' | 'failed' | 'skipped';
  secretProvisioning: 'pending' | 'passed' | 'failed' | 'skipped';
  healthCheck: 'pending' | 'passed' | 'failed' | 'skipped';
}

export interface ProductionBuildVerificationResult {
  valid: boolean;
  frontendIndexPath: string;
  workerBundlePath: string;
  errors: string[];
}

export const VALID_MODES = new Set<DeployMode>(['install', 'upgrade', 'repair', 'migrate', 'prepare', 'reset']);
export const VALID_PROFILES = new Set<DeployProfile>(['quick', 'advanced']);
export const VALID_ENVS = new Set<DeployEnvironment>(['production', 'staging', 'preview']);

export const UUID_REGEX = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
export const KV_ID_REGEX = /^[0-9a-f]{32}$/i;
export const ACCOUNT_ID_REGEX = /^[0-9a-f]{32}$/i;

const cachedBinaryPresence = new Map<string, boolean>();

function hasBinaryInPath(binName: string): boolean {
  const cached = cachedBinaryPresence.get(binName);
  if (cached !== undefined) return cached;
  const check = spawnSync(binName, ['--version'], { encoding: 'utf8', shell: false });
  const available = !check.error && check.status === 0;
  cachedBinaryPresence.set(binName, available);
  return available;
}

export function resolveLocalBin(binName: string, rootDir: string = process.cwd()): string | null {
  const ext = process.platform === 'win32' ? '.cmd' : '';
  const candidate = path.resolve(rootDir, 'node_modules', '.bin', `${binName}${ext}`);
  if (fs.existsSync(candidate)) {
    return candidate;
  }
  const fallbackCandidate = path.resolve(rootDir, 'node_modules', '.bin', binName);
  if (fs.existsSync(fallbackCandidate)) {
    return fallbackCandidate;
  }
  return null;
}

export function resolveCliInvocation(command: string, args: string[]): { cmd: string; args: string[] } {
  if (command === 'wrangler') {
    const localWrangler = resolveLocalBin('wrangler');
    if (localWrangler) {
      return { cmd: localWrangler, args };
    }
    if (hasBinaryInPath('bunx')) {
      return { cmd: 'bunx', args: ['--no-install', 'wrangler', ...args] };
    }
    return { cmd: 'npx', args: ['--no-install', 'wrangler', ...args] };
  }

  if (command === 'bunx') {
    const wranglerIdx = args.indexOf('wrangler');
    if (wranglerIdx !== -1) {
      const localWrangler = resolveLocalBin('wrangler');
      if (localWrangler) {
        return { cmd: localWrangler, args: args.slice(wranglerIdx + 1) };
      }
    }
    if (hasBinaryInPath('bunx')) {
      return { cmd: 'bunx', args };
    }
    return { cmd: 'npx', args };
  }

  if (command === 'bun') {
    if (hasBinaryInPath('bun')) {
      return { cmd: 'bun', args };
    }
    return { cmd: 'npm', args };
  }

  return { cmd: command, args };
}

export function createScopedCliRunner(
  envOverrides?: Record<string, string | undefined>
): CliRunnerFn {
  return (command: string, args: string[]): CliExecutionResult => {
    const resolved = resolveCliInvocation(command, args);
    const res = spawnSync(resolved.cmd, resolved.args, {
      encoding: 'utf8',
      env: envOverrides ? { ...process.env, ...envOverrides } : process.env,
      shell: false,
    });
    return {
      status: res.status,
      stdout: res.stdout || '',
      stderr: res.stderr || '',
    };
  };
}

export function defaultRunCli(command: string, args: string[]): CliExecutionResult {
  return createScopedCliRunner()(command, args);
}

export function runJsonCommand<T>(
  command: string,
  args: string[],
  runCli: CliRunnerFn = defaultRunCli
): { ok: boolean; data?: T; stderr?: string; status?: number | null } {
  const res = runCli(command, args);
  if (res.status !== 0) {
    return {
      ok: false,
      status: res.status,
      stderr: (res.stderr || res.stdout || '').trim(),
    };
  }
  const stdout = (res.stdout || '').trim();
  if (!stdout) {
    return {
      ok: false,
      status: res.status,
      stderr: 'Wrangler returned an empty response where JSON was required.',
    };
  }
  try {
    return { ok: true, status: res.status, data: JSON.parse(stdout) as T };
  } catch {
    const firstJsonChar = stdout.search(/[\[{]/);
    if (firstJsonChar > 0) {
      try {
        return {
          ok: true,
          status: res.status,
          data: JSON.parse(stdout.slice(firstJsonChar)) as T,
        };
      } catch {
        // Fall through to malformed JSON error
      }
    }
    return {
      ok: false,
      status: res.status,
      stderr: 'Wrangler returned malformed JSON; refusing to continue with unverified Cloudflare resource or secret state.',
    };
  }
}

export function isPlaceholderValue(value: string | null | undefined): boolean {
  if (!value) return true;
  const trimmed = value.trim();
  if (!trimmed) return true;
  return (
    (trimmed.startsWith('<') && trimmed.endsWith('>')) ||
    /^your[_-]/i.test(trimmed) ||
    /^(replace|placeholder|todo|changeme|example)[_-]/i.test(trimmed) ||
    /^(0{32}|0{8}-0{4}-0{4}-0{4}-0{12})$/i.test(trimmed)
  );
}

export function isWorkerScriptNotFoundError(stderr?: string): boolean {
  if (!stderr) return false;
  return /10007|workers\.api\.error\.script_not_found|does not exist|script not found|could not find worker/i.test(
    stderr
  );
}

export function getKvTitleCandidates(
  config: WranglerEnvironmentConfig,
  explicitKvTitle?: string
): string[] {
  const candidates: string[] = [];
  const addCandidate = (value?: string | null) => {
    if (value && !candidates.includes(value)) {
      candidates.push(value);
    }
  };
  addCandidate(explicitKvTitle);
  if (config.env === 'production') {
    addCandidate('clareos-app-kv');
    addCandidate('clareos-APP_KV');
    if (config.workerName) {
      addCandidate(`${config.workerName}-app-kv`);
      addCandidate(`${config.workerName}-APP_KV`);
    }
  } else {
    addCandidate(`clareos-app-kv-${config.env}`);
    addCandidate(`clareos-APP_KV-${config.env}`);
    if (config.workerName) {
      addCandidate(`${config.workerName}-app-kv`);
      addCandidate(`${config.workerName}-APP_KV`);
    }
  }
  return candidates;
}

export function findMatchingKvNamespaces<T extends { id: string; title: string }>(
  kvNamespaces: T[],
  candidates: string[]
): T[] {
  const normalizedCandidates = new Set(candidates.map((c) => c.toLowerCase()));
  const matched: T[] = [];
  const seenIds = new Set<string>();
  for (const ns of kvNamespaces) {
    if (!ns.title) continue;
    if (normalizedCandidates.has(ns.title.toLowerCase())) {
      const normalizedId = ns.id.toLowerCase();
      if (!seenIds.has(normalizedId)) {
        seenIds.add(normalizedId);
        matched.push(ns);
      }
    }
  }
  return matched;
}

export function validateExplicitResourceIds(
  config: WranglerEnvironmentConfig,
  options?: { requireIds?: boolean }
): { valid: boolean; errors: string[]; warnings: string[] } {
  const errors: string[] = [];
  const warnings: string[] = [];
  const requireIds = options?.requireIds ?? true;

  if (!config.hasD1 || !config.databaseName) {
    errors.push(`[${config.env}] Missing [[d1_databases]] binding or database_name in wrangler.toml.`);
  }

  if (!config.hasKv) {
    errors.push(`[${config.env}] Missing [[kv_namespaces]] (APP_KV) binding in wrangler.toml.`);
  }

  if (config.accountId && !ACCOUNT_ID_REGEX.test(config.accountId)) {
    errors.push(`[${config.env}] Invalid account_id "${config.accountId}" in wrangler.toml (expected 32 hex chars).`);
  }

  if (!config.databaseId || isPlaceholderValue(config.databaseId)) {
    const msg =
      `[${config.env}] Explicit D1 database_id is missing for "${config.databaseName || 'clareos-db'}". ` +
      `Run \`npm run deploy\` to discover and bind it automatically.`;
    if (requireIds) errors.push(msg);
    else warnings.push(msg);
  } else if (!UUID_REGEX.test(config.databaseId)) {
    errors.push(
      `[${config.env}] Malformed D1 database_id "${config.databaseId}" in wrangler.toml (expected UUID format).`
    );
  }

  if (!config.kvNamespaceId || isPlaceholderValue(config.kvNamespaceId)) {
    const msg =
      `[${config.env}] Explicit KV namespace id is missing for APP_KV (causes Cloudflare [code: 10014]). ` +
      `Run \`npm run deploy\` to discover and bind it automatically.`;
    if (requireIds) errors.push(msg);
    else warnings.push(msg);
  } else if (!KV_ID_REGEX.test(config.kvNamespaceId)) {
    errors.push(
      `[${config.env}] Malformed KV namespace id "${config.kvNamespaceId}" in wrangler.toml (expected 32 hex chars).`
    );
  }

  return { valid: errors.length === 0, errors, warnings };
}

export function validateEnvironmentIsolation(configs: {
  production: WranglerEnvironmentConfig;
  staging?: WranglerEnvironmentConfig | null;
  preview?: WranglerEnvironmentConfig | null;
}): { valid: boolean; errors: string[] } {
  const errors: string[] = [];
  const configured = [configs.production, configs.staging, configs.preview].filter(
    (c): c is WranglerEnvironmentConfig => Boolean(c)
  );
  for (let i = 0; i < configured.length; i++) {
    for (let j = i + 1; j < configured.length; j++) {
      const a = configured[i], b = configured[j];
      const nonProduction = a.env === 'production' ? b : b.env === 'production' ? a : null;
      const prefix = nonProduction
        ? `[${nonProduction.env}] shares production`
        : `[${a.env}] and [${b.env}] share`;
      if (a.databaseName && b.databaseName && a.databaseName === b.databaseName) {
        errors.push(`${prefix} D1 database_name "${a.databaseName}". Environments must use isolated databases.`);
      }
      if (
        a.databaseId &&
        b.databaseId &&
        !isPlaceholderValue(a.databaseId) &&
        !isPlaceholderValue(b.databaseId) &&
        a.databaseId.toLowerCase() === b.databaseId.toLowerCase()
      ) {
        errors.push(`${prefix} D1 database_id "${a.databaseId}". Environments must use isolated databases.`);
      }
      if (
        a.kvNamespaceId &&
        b.kvNamespaceId &&
        !isPlaceholderValue(a.kvNamespaceId) &&
        !isPlaceholderValue(b.kvNamespaceId) &&
        a.kvNamespaceId.toLowerCase() === b.kvNamespaceId.toLowerCase()
      ) {
        errors.push(`${prefix} KV namespace id "${a.kvNamespaceId}". Environments must use isolated namespaces.`);
      }
      for (const bucket of a.bucketNames) {
        if (b.bucketNames.includes(bucket)) {
          errors.push(`${prefix} R2 bucket_name "${bucket}". Environments must use isolated buckets.`);
        }
      }
    }
  }
  return { valid: errors.length === 0, errors };
}

export function validateDatabaseBindingTarget(
  opts: Pick<DeployCliOptions, 'env' | 'databaseName' | 'databaseId'>,
  targetEnvConfig: WranglerEnvironmentConfig,
  allEnvs?: Record<DeployEnvironment, WranglerEnvironmentConfig>
): { valid: boolean; errors: string[] } {
  const errors: string[] = [];

  if (!targetEnvConfig.hasD1 || !targetEnvConfig.databaseName) {
    errors.push(`[${opts.env}] Missing [[d1_databases]] binding or database_name in wrangler.toml.`);
  } else if (opts.databaseName !== targetEnvConfig.databaseName) {
    errors.push(
      `[${opts.env}] Database target mismatch: requested --db-name "${opts.databaseName}" does not match wrangler.toml binding "${targetEnvConfig.databaseName}". Refusing cross-environment or unbound migration.`
    );
  }

  if (opts.env !== 'production') {
    const prodDb = allEnvs?.production?.databaseName || 'clareos-db';
    if (opts.databaseName === prodDb) {
      errors.push(
        `[${opts.env}] Refusing to target production D1 database "${prodDb}" from non-production environment "${opts.env}".`
      );
    }
  } else {
    const nonProdNames = new Set(
      [allEnvs?.staging?.databaseName, allEnvs?.preview?.databaseName, 'clareos-db-staging', 'clareos-db-preview'].filter(
        (v): v is string => Boolean(v)
      )
    );
    if (nonProdNames.has(opts.databaseName) || /-(staging|preview)$/i.test(opts.databaseName)) {
      errors.push(
        `[production] Refusing to apply non-production database "${opts.databaseName}" when targeting production.`
      );
    }
  }

  if (targetEnvConfig.vars.ENVIRONMENT && targetEnvConfig.vars.ENVIRONMENT !== opts.env) {
    errors.push(
      `[${opts.env}] wrangler.toml ENVIRONMENT="${targetEnvConfig.vars.ENVIRONMENT}" does not match target environment "${opts.env}".`
    );
  }

  if (targetEnvConfig.vars.DISABLE_RUNTIME_MIGRATIONS !== 'true') {
    errors.push(
      `[${opts.env}] wrangler.toml must set DISABLE_RUNTIME_MIGRATIONS="true" so schema changes occur only in the gated deployment pipeline.`
    );
  }

  if (
    opts.databaseId &&
    targetEnvConfig.databaseId &&
    !isPlaceholderValue(targetEnvConfig.databaseId) &&
    opts.databaseId.toLowerCase() !== targetEnvConfig.databaseId.toLowerCase()
  ) {
    errors.push(
      `[${opts.env}] Requested --db-id "${opts.databaseId}" does not match wrangler.toml database_id "${targetEnvConfig.databaseId}".`
    );
  }

  return { valid: errors.length === 0, errors };
}

export function assertProductionMigrationPolicy(
  environments: Record<DeployEnvironment, WranglerEnvironmentConfig>
): { valid: boolean; errors: string[] } {
  const errors: string[] = [];
  const prod = environments.production;

  if (!prod) {
    errors.push('[production] Missing production configuration in wrangler.toml.');
    return { valid: false, errors };
  }

  if (prod.vars.DISABLE_RUNTIME_MIGRATIONS !== 'true') {
    errors.push(
      '[production] DISABLE_RUNTIME_MIGRATIONS must be "true" in wrangler.toml so schema mutations never execute inside Worker request handling.'
    );
  }

  const isolation = validateEnvironmentIsolation(environments);
  if (!isolation.valid) {
    errors.push(...isolation.errors);
  }

  return { valid: errors.length === 0, errors };
}

export function validateEnvironmentTargetSafety(
  target: {
    env: DeployEnvironment;
    databaseName: string;
    kvTitle?: string;
    databaseId?: string | null;
  },
  environments: Record<DeployEnvironment, WranglerEnvironmentConfig>
): { valid: boolean; errors: string[] } {
  const errors: string[] = [];
  const targetCfg = environments[target.env];
  if (!targetCfg) {
    return { valid: false, errors: [`Unsupported target environment "${target.env}".`] };
  }

  if (target.env !== 'production') {
    const prodDb = environments.production?.databaseName || 'clareos-db';
    if (target.databaseName === prodDb) {
      errors.push(
        `[${target.env}] Environment isolation violation: refusing to target production D1 database "${prodDb}" from "${target.env}".`
      );
    }
    const prodKvCandidates = environments.production
      ? getKvTitleCandidates(environments.production).map((c) => c.toLowerCase())
      : ['clareos-app-kv'];
    if (target.kvTitle && prodKvCandidates.includes(target.kvTitle.toLowerCase())) {
      errors.push(
        `[${target.env}] Environment isolation violation: refusing to bind production KV namespace "${target.kvTitle}" in "${target.env}".`
      );
    }
  } else {
    const nonProdDbs = [
      environments.staging?.databaseName,
      environments.preview?.databaseName,
      'clareos-db-staging',
      'clareos-db-preview',
    ].filter((v): v is string => Boolean(v));
    if (nonProdDbs.includes(target.databaseName) || /-(staging|preview)$/i.test(target.databaseName)) {
      errors.push(
        `[production] Environment isolation violation: refusing to target non-production D1 database "${target.databaseName}" in production.`
      );
    }
  }

  const bindingCheck = validateDatabaseBindingTarget(
    {
      env: target.env,
      databaseName: target.databaseName,
      databaseId: target.databaseId ?? null,
    },
    targetCfg,
    environments
  );
  if (!bindingCheck.valid) {
    errors.push(...bindingCheck.errors);
  }

  return { valid: errors.length === 0, errors };
}

export function validateProductionWorkflowAuthorization(
  opts: Pick<DeployCliOptions, 'env' | 'dryRun' | 'mode'>,
  envVars: Record<string, string | undefined> = process.env
): { valid: boolean; errors: string[] } {
  const errors: string[] = [];
  if (opts.dryRun || opts.env !== 'production') {
    return { valid: true, errors };
  }

  if (envVars.WORKERS_CI === '1' || envVars.CF_WORKERS_CI === '1') {
    const ciBranch = envVars.WORKERS_CI_BRANCH?.trim() || '';
    if (ciBranch && ciBranch !== 'main' && ciBranch !== 'refs/heads/main') {
      errors.push(
        `[production] Refusing Cloudflare Workers Builds production deployment from non-main branch "${ciBranch}". Production deploys are restricted to main.`
      );
    }
  }

  if (envVars.GITHUB_ACTIONS === 'true') {
    const ref = envVars.GITHUB_REF?.trim() || '';
    const eventName = envVars.GITHUB_EVENT_NAME?.trim() || '';
    if (eventName === 'pull_request' || eventName === 'pull_request_target') {
      errors.push(
        `[production] Refusing GitHub Actions production operation on "${eventName}" event. Pull requests must never mutate production.`
      );
    }
    if (ref !== 'refs/heads/main') {
      errors.push(
        `[production] Refusing GitHub Actions production deployment from non-main ref "${ref || 'unknown'}". Production deploys are restricted to refs/heads/main.`
      );
    }
  }

  return { valid: errors.length === 0, errors };
}

export interface RemoteResourceValidationInput {
  config: WranglerEnvironmentConfig;
  expectedAccountId?: string;
  whoAmIAccountIds?: string[];
  d1Databases: Array<{ uuid: string; name: string }>;
  kvNamespaces: Array<{ id: string; title: string }>;
  kvTitle?: string;
  r2CapabilityEnabled?: boolean;
  r2Buckets?: Array<{ name: string; creation_date?: string }>;
  r2Error?: string;
  secretNames?: string[];
  plainTextVars?: Record<string, string>;
}

export function validateRemoteResourcesAndSecrets(
  input: RemoteResourceValidationInput
): { valid: boolean; errors: string[] } {
  const errors: string[] = [];
  const {
    config,
    expectedAccountId,
    whoAmIAccountIds,
    d1Databases,
    kvNamespaces,
    kvTitle,
    r2CapabilityEnabled,
    r2Buckets,
    r2Error,
    secretNames,
  } = input;

  if (expectedAccountId && !ACCOUNT_ID_REGEX.test(expectedAccountId)) {
    errors.push(`CLOUDFLARE_ACCOUNT_ID "${expectedAccountId}" is invalid (expected 32-char hex ID).`);
  }

  if (
    expectedAccountId &&
    config.accountId &&
    expectedAccountId.toLowerCase() !== config.accountId.toLowerCase()
  ) {
    errors.push(
      `Account mismatch: CLOUDFLARE_ACCOUNT_ID (${expectedAccountId}) does not match wrangler.toml account_id (${config.accountId}) for environment "${config.env}".`
    );
  }

  if (expectedAccountId && whoAmIAccountIds && whoAmIAccountIds.length > 0) {
    const allowed = whoAmIAccountIds.some((id) => id.toLowerCase() === expectedAccountId.toLowerCase());
    if (!allowed) {
      errors.push(
        `Authenticated Wrangler session does not own CLOUDFLARE_ACCOUNT_ID "${expectedAccountId}".`
      );
    }
  }

  if (config.databaseName) {
    const matchingNameDbs = d1Databases.filter((d) => d.name === config.databaseName);
    if (matchingNameDbs.length > 1) {
      errors.push(
        `Duplicate D1 databases named "${config.databaseName}" detected (${matchingNameDbs.map((d) => d.uuid).join(', ')}). Refusing ambiguous deployment.`
      );
    }
    if (config.databaseId && !isPlaceholderValue(config.databaseId)) {
      const matchedById = d1Databases.find(
        (d) => d.uuid.toLowerCase() === config.databaseId!.toLowerCase()
      );
      if (!matchedById) {
        errors.push(
          `Configured D1 database_id "${config.databaseId}" for environment "${config.env}" does not exist on the target Cloudflare account.`
        );
      } else if (matchedById.name !== config.databaseName) {
        errors.push(
          `D1 resource mismatch: database_id "${config.databaseId}" belongs to "${matchedById.name}", expected "${config.databaseName}".`
        );
      }
    }
  }

  const kvCandidates = getKvTitleCandidates(config, kvTitle);
  const matchingTitleKvs = findMatchingKvNamespaces(kvNamespaces, kvCandidates);
  if (matchingTitleKvs.length > 1) {
    errors.push(
      `Duplicate KV namespaces matching [${kvCandidates.join(', ')}] detected (${matchingTitleKvs.map((ns) => `${ns.title}:${ns.id}`).join(', ')}). Clean up ambiguity before deploying.`
    );
  }
  if (config.kvNamespaceId && !isPlaceholderValue(config.kvNamespaceId)) {
    const matchedKv = kvNamespaces.find(
      (ns) => ns.id.toLowerCase() === config.kvNamespaceId!.toLowerCase()
    );
    if (!matchedKv) {
      errors.push(
        `Configured KV namespace id "${config.kvNamespaceId}" for APP_KV (${config.env}) does not exist on the target Cloudflare account.`
      );
    } else if (matchedKv.title) {
      const reservedForOtherEnv = (['production', 'staging', 'preview'] as DeployEnvironment[])
        .filter((otherEnv) => otherEnv !== config.env)
        .some((otherEnv) =>
          getKvTitleCandidates({
            ...config,
            env: otherEnv,
            workerName: otherEnv === 'production' ? 'clareos' : `clareos-${otherEnv}`,
          }).some((c) => c.toLowerCase() === matchedKv.title.toLowerCase())
        );
      if (reservedForOtherEnv) {
        errors.push(
          `KV environment isolation violation: [${config.env}] APP_KV id "${config.kvNamespaceId}" belongs to "${matchedKv.title}", which is reserved for another environment.`
        );
      }
    }
  } else if (matchingTitleKvs.length === 1) {
    errors.push(
      `KV namespace "${matchingTitleKvs[0].title}" already exists on Cloudflare (id: ${matchingTitleKvs[0].id}), but configuration omits \`id\` (causes Cloudflare [code: 10014]).`
    );
  }

  if (config.r2Enabled && config.bucketNames.length > 0) {
    if (r2CapabilityEnabled === false) {
      errors.push(
        `[${config.env}] Cloudflare R2 is not enabled on the target account (${r2Error || 'enable R2 in the Cloudflare Dashboard or remove [[r2_buckets]] from wrangler.toml to use D1 source fallback'}).`
      );
    } else if (r2Buckets !== undefined) {
      for (const bucketName of config.bucketNames) {
        const matches = r2Buckets.filter((b) => b.name === bucketName);
        if (matches.length === 0) {
          errors.push(
            `[${config.env}] Configured R2 bucket "${bucketName}" does not exist on the target Cloudflare account.`
          );
        } else if (matches.length > 1) {
          errors.push(
            `[${config.env}] Duplicate R2 buckets named "${bucketName}" detected. Refusing ambiguous deployment.`
          );
        }
      }
    }
  }

  if (secretNames) {
    const presentSecrets = new Set(secretNames);
    const presentVars = new Set(Object.keys(input.plainTextVars ?? {}));
    const missingErrors: string[] = [];
    if (!presentSecrets.has('ENCRYPTION_KEY')) {
      missingErrors.push('ENCRYPTION_KEY');
    }
    if (config.env === 'production' && !presentSecrets.has('APP_URL') && !presentVars.has('APP_URL')) {
      missingErrors.push('APP_URL');
    }
    if (missingErrors.length > 0) {
      errors.push(
        `[${config.env}] Missing required Cloudflare Worker secret(s): ${missingErrors.join(', ')}.`
      );
    }
  }

  return { valid: errors.length === 0, errors };
}

export function verifyProductionBuildExists(rootDir: string = process.cwd()): ProductionBuildVerificationResult {
  const errors: string[] = [];
  const frontendIndexPath = path.join(rootDir, 'dist', 'index.html');
  const workerBundlePath = path.join(rootDir, 'build', 'worker', 'cloudflare-entry.js');

  if (!fs.existsSync(frontendIndexPath)) {
    errors.push('Frontend production bundle missing (dist/index.html). Run `npm run build` first.');
  } else if (fs.statSync(frontendIndexPath).size <= 0) {
    errors.push('Frontend production bundle dist/index.html is empty. Re-run `npm run build`.');
  }

  if (!fs.existsSync(workerBundlePath)) {
    errors.push('Worker bundle missing (build/worker/cloudflare-entry.js). Run `npm run build` first.');
  } else if (fs.statSync(workerBundlePath).size <= 0) {
    errors.push('Worker bundle build/worker/cloudflare-entry.js is empty. Re-run `npm run build`.');
  }

  return {
    valid: errors.length === 0,
    frontendIndexPath,
    workerBundlePath,
    errors,
  };
}

export function parseDeployArgs(argv: string[]): DeployCliOptions {
  let mode: DeployMode = 'install';
  let profile: DeployProfile = 'quick';
  let env: DeployEnvironment = 'production';
  let dryRun = false;
  let skipBuild = false;
  let skipMigrate = false;
  let approveMigrations = false;
  let confirmReset = false;
  let syncWrangler = false;
  let autoCreate = false;
  let autoSecretsExplicit: boolean | null = null;
  let appUrl: string | null = null;
  let help = false;
  let databaseName = 'clareos-db';
  let databaseNameExplicit = false;
  let databaseId: string | null = null;
  let kvTitle = 'clareos-app-kv';
  let kvTitleExplicit = false;

  const valuedOptions = new Set(['--app-url', '--mode', '--profile', '--env', '--db-name', '--db-id', '--kv-title']);
  const wrapperFlags = new Set(['--check', '--preflight', '--post-deploy', '--skip-checks']);
  for (let i = 0; i < argv.length; i++) {
    const token = argv[i];
    if (!token.startsWith('--') && token !== '-h') {
      throw new Error(`Unexpected positional argument "${token}". Use --help to see supported options.`);
    }
    if (token === '--help' || token === '-h') { help = true; continue; }
    if (token === '--dry-run') { dryRun = true; continue; }
    if (token === '--skip-build') { skipBuild = true; continue; }
    if (token === '--skip-migrate') { skipMigrate = true; continue; }
    if (token === '--approve-migrations') { approveMigrations = true; continue; }
    if (token === '--confirm-reset') { confirmReset = true; continue; }
    if (token === '--sync-wrangler') { syncWrangler = true; continue; }
    if (token === '--auto-create') { autoCreate = true; continue; }
    if (token === '--no-auto-create') { autoCreate = false; continue; }
    if (token === '--auto-secrets') { autoSecretsExplicit = true; continue; }
    if (token === '--no-auto-secrets') { autoSecretsExplicit = false; continue; }
    if (wrapperFlags.has(token)) continue;

    const equalsAt = token.indexOf('=');
    const key = equalsAt >= 0 ? token.slice(0, equalsAt) : token;
    if (!valuedOptions.has(key)) {
      throw new Error(`Unknown deployment option "${token}". Use --help to see supported options.`);
    }
    let value = equalsAt >= 0 ? token.slice(equalsAt + 1) : argv[++i];
    if (value === undefined || value.trim() === '' || value.startsWith('--')) {
      throw new Error(`Option "${key}" requires a non-empty value.`);
    }
    value = value.trim();

    switch (key) {
      case '--app-url': {
        let parsed: URL;
        try { parsed = new URL(value); } catch {
          throw new Error(`Invalid --app-url "${value}". Expected an HTTPS origin such as https://clareos.example.com.`);
        }
        if (parsed.username || parsed.password || parsed.search || parsed.hash) {
          throw new Error('--app-url must be an origin only (no credentials, path, query, or fragment).');
        }
        if (parsed.protocol !== 'https:' && parsed.protocol !== 'http:') {
          throw new Error('APP_URL must use https:// (or http:// for non-production local environments).');
        }
        appUrl = parsed.origin;
        break;
      }
      case '--mode':
        if (!VALID_MODES.has(value as DeployMode)) throw new Error(`Invalid --mode "${value}". Expected: install, upgrade, repair, migrate, prepare, reset.`);
        mode = value as DeployMode; break;
      case '--profile':
        if (!VALID_PROFILES.has(value as DeployProfile)) throw new Error(`Invalid --profile "${value}". Expected quick or advanced.`);
        profile = value as DeployProfile; break;
      case '--env':
        if (!VALID_ENVS.has(value as DeployEnvironment)) throw new Error(`Invalid --env "${value}". Expected production, staging, or preview.`);
        env = value as DeployEnvironment; break;
      case '--db-name':
        databaseName = value; databaseNameExplicit = true; break;
      case '--db-id':
        if (!UUID_REGEX.test(value)) {
          throw new Error(`Invalid --db-id "${value}". Expected a Cloudflare D1 UUID.`);
        }
        databaseId = value.toLowerCase();
        break;
      case '--kv-title':
        kvTitle = value; kvTitleExplicit = true; break;
    }
  }

  if (appUrl && env === 'production' && !appUrl.startsWith('https://')) {
    throw new Error('Production --app-url must use https://.');
  }
  if (!databaseNameExplicit && env !== 'production') databaseName = `clareos-db-${env}`;
  if (!kvTitleExplicit && env !== 'production') kvTitle = `clareos-app-kv-${env}`;
  if (mode === 'reset' && !confirmReset && !dryRun && !help) {
    throw new Error('Destructive reset mode requires --confirm-reset (or pass --dry-run to preview steps).');
  }

  return {
    mode,
    profile,
    env,
    dryRun,
    skipBuild,
    skipMigrate,
    approveMigrations,
    confirmReset,
    syncWrangler,
    autoCreate,
    autoSecrets: autoSecretsExplicit ?? mode === 'install',
    appUrl,
    help,
    databaseName,
    databaseId,
    kvTitle,
  };
}

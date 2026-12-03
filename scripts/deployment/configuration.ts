import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import {
  type CloudflareAuthVerificationResult,
  verifyAuthenticatedCloudflareAccount,
  verifyCloudflareAuthentication,
  verifyTokenAccountConsistencyViaApi,
} from './auth';
import {
  reconcileDeploymentConfiguration,
  type ConfigConflictPolicy,
} from './config-manifest';
import {
  autoCreateMissingCloudflareResources,
  type CloudflareD1Record,
  CloudflareDiscoveryError,
  type CloudflareKvRecord,
  type CloudflareR2Record,
  classifyCloudflareError,
  discoverCloudflareResources,
  evaluateFirstTimeProvisioningSafety,
  fetchAccountScopedD1ViaApi,
  fetchAccountScopedKvViaApi,
  fetchRemoteCloudflareInventory,
  inspectLiveWorkerBindingsViaApi,
  listWorkerSecrets,
  type LiveWorkerBindingState,
  resolveMissingResourceIdsFromRemote,
} from './resources';
import {
  type CliRunnerFn,
  createScopedCliRunner,
  defaultRunCli,
  type DeployCliOptions,
  type DeployEnvironment,
  isWorkerScriptNotFoundError,
  VALID_ENVS,
  validateDatabaseBindingTarget,
  validateEnvironmentIsolation,
  validateExplicitResourceIds,
  validateRemoteResourcesAndSecrets,
  type WranglerEnvironmentConfig,
} from './validation';

export interface EphemeralWranglerConfigHandle {
  path: string;
  resolvedConfig: WranglerEnvironmentConfig;
  cleanup: () => void;
}

function stripTomlComments(content: string): string {
  return content
    .split(/\r?\n/)
    .map((line) => {
      let inQuotes = false;
      let quoteChar = '';
      for (let i = 0; i < line.length; i++) {
        const ch = line[i];
        if ((ch === '"' || ch === "'") && line[i - 1] !== '\\') {
          if (!inQuotes) {
            inQuotes = true;
            quoteChar = ch;
          } else if (quoteChar === ch) {
            inQuotes = false;
          }
        } else if (ch === '#' && !inQuotes) {
          return line.slice(0, i);
        }
      }
      return line;
    })
    .filter((line) => line.trim().length > 0)
    .join('\n');
}

export function parseWranglerEnvironments(wranglerTomlPath: string): Record<DeployEnvironment, WranglerEnvironmentConfig> {
  const empty = (env: DeployEnvironment): WranglerEnvironmentConfig => ({
    env,
    workerName: null,
    accountId: null,
    hasD1: false,
    hasKv: false,
    r2Enabled: false,
    queuesEnabled: false,
    databaseName: null,
    databaseId: null,
    kvNamespaceId: null,
    bucketNames: [],
    keepVars: false,
    vars: {},
  });

  const result: Record<DeployEnvironment, WranglerEnvironmentConfig> = {
    production: empty('production'),
    staging: empty('staging'),
    preview: empty('preview'),
  };

  if (!fs.existsSync(wranglerTomlPath)) {
    return result;
  }

  const cleaned = stripTomlComments(fs.readFileSync(wranglerTomlPath, 'utf8'));
  const lines = cleaned.split(/\r?\n/);

  let currentEnv: DeployEnvironment = 'production';
  let currentSection = 'root';

  for (const rawLine of lines) {
    const line = rawLine.trim();
    if (!line) continue;

    const sectionMatch = line.match(/^(\[\[?[^\]]+\]\]?)$/);
    if (sectionMatch) {
      const sec = sectionMatch[1];
      if (sec.startsWith('[env.staging') || sec.startsWith('[[env.staging')) {
        currentEnv = 'staging';
      } else if (sec.startsWith('[env.preview') || sec.startsWith('[[env.preview')) {
        currentEnv = 'preview';
      } else if (sec.startsWith('[env.') || sec.startsWith('[[env.')) {
        const envName = sec.match(/^\[\[?env\.([A-Za-z0-9_-]+)/)?.[1];
        if (!envName || !VALID_ENVS.has(envName as DeployEnvironment)) {
          throw new Error(`Unsupported Wrangler environment section "${sec}". Supported environments: production, staging, preview.`);
        }
        currentEnv = envName as DeployEnvironment;
      } else if (!sec.includes('.')) {
        currentEnv = 'production';
      }

      if (sec.includes('d1_databases')) {
        result[currentEnv].hasD1 = true;
        currentSection = 'd1';
      } else if (sec.includes('kv_namespaces')) {
        result[currentEnv].hasKv = true;
        currentSection = 'kv';
      } else if (sec.includes('r2_buckets')) {
        result[currentEnv].r2Enabled = true;
        currentSection = 'r2';
      } else if (sec.includes('queues.producers')) {
        result[currentEnv].queuesEnabled = true;
        currentSection = 'queues';
      } else if (sec.endsWith('.vars]') || sec === '[vars]') {
        currentSection = 'vars';
      } else {
        currentSection = sec;
      }
      continue;
    }

    const boolMatch = line.match(/^([A-Za-z0-9_]+)\s*=\s*(true|false)\b/);
    if (boolMatch && (currentSection === 'root' || currentSection.startsWith('[env.'))) {
      if (boolMatch[1] === 'keep_vars' && boolMatch[2] === 'true') {
        result[currentEnv].keepVars = true;
        if (currentSection === 'root') {
          result.staging.keepVars = true;
          result.preview.keepVars = true;
        }
      }
      continue;
    }

    const kvMatch = line.match(/^([A-Za-z0-9_]+)\s*=\s*"([^"]*)"/);
    if (!kvMatch) continue;
    const [, key, val] = kvMatch;
    const cfg = result[currentEnv];

    if (currentSection === 'root' || currentSection.startsWith('[env.')) {
      if (key === 'name') cfg.workerName = val;
      if (key === 'account_id') cfg.accountId = val;
    } else if (currentSection === 'd1') {
      if (key === 'database_name') cfg.databaseName = val;
      if (key === 'database_id') cfg.databaseId = val;
    } else if (currentSection === 'kv') {
      if (key === 'id') cfg.kvNamespaceId = val;
    } else if (currentSection === 'r2') {
      if (key === 'bucket_name') cfg.bucketNames.push(val);
    } else if (currentSection === 'vars') {
      cfg.vars[key] = val;
    }
  }

  return result;
}

export function inspectWranglerConfig(wranglerTomlPath: string): {
  exists: boolean;
  hasD1: boolean;
  hasKv: boolean;
  r2Enabled: boolean;
  queuesEnabled: boolean;
  databaseName: string | null;
  databaseId: string | null;
  kvNamespaceId: string | null;
  environments: Record<DeployEnvironment, WranglerEnvironmentConfig>;
} {
  if (!fs.existsSync(wranglerTomlPath)) {
    const empty = parseWranglerEnvironments(wranglerTomlPath);
    return {
      exists: false,
      hasD1: false,
      hasKv: false,
      r2Enabled: false,
      queuesEnabled: false,
      databaseName: null,
      databaseId: null,
      kvNamespaceId: null,
      environments: empty,
    };
  }
  const environments = parseWranglerEnvironments(wranglerTomlPath);
  const prod = environments.production;
  return {
    exists: true,
    hasD1: prod.hasD1,
    hasKv: prod.hasKv,
    r2Enabled: prod.r2Enabled,
    queuesEnabled: prod.queuesEnabled,
    databaseName: prod.databaseName,
    databaseId: prod.databaseId,
    kvNamespaceId: prod.kvNamespaceId,
    environments,
  };
}

export function injectResolvedResourceIdsIntoToml(
  rawToml: string,
  env: DeployEnvironment,
  ids: {
    databaseId?: string | null;
    databaseName?: string | null;
    kvNamespaceId?: string | null;
    projectRoot?: string;
    disableR2?: boolean;
    keepVars?: boolean;
    varsOverrides?: Record<string, string>;
  }
): string {
  const lines = rawToml.split(/\r?\n/);
  const out: string[] = [];

  let currentEnv: DeployEnvironment = 'production';
  let currentSection = 'root';
  let d1IdWritten = false;
  let d1NameWritten = false;
  let kvIdWritten = false;
  let inDisabledR2Section = false;
  let keepVarsFound = false;

  const varOverrides = ids.varsOverrides ? { ...ids.varsOverrides } : {};
  const writtenOverrideKeys = new Set<string>();
  const hasVarOverrides = Object.keys(varOverrides).length > 0;
  let targetVarsSectionSeen = false;

  const normalizeSectionEnv = (sec: string): DeployEnvironment => {
    if (sec.startsWith('[env.staging') || sec.startsWith('[[env.staging')) return 'staging';
    if (sec.startsWith('[env.preview') || sec.startsWith('[[env.preview')) return 'preview';
    return 'production';
  };

  for (let i = 0; i < lines.length; i++) {
    let line = lines[i];
    const trimmed = line.trim();

    if (ids.projectRoot) {
      const mainMatch = line.match(/^(\s*main\s*=\s*)"([^"]+)"/);
      if (mainMatch && !path.isAbsolute(mainMatch[2])) {
        const abs = path.resolve(ids.projectRoot, mainMatch[2]).replace(/\\/g, '/');
        line = `${mainMatch[1]}"${abs}"`;
      }
      const dirMatch = line.match(/^(\s*directory\s*=\s*)"([^"]+)"/);
      if (dirMatch && !path.isAbsolute(dirMatch[2])) {
        const abs = path.resolve(ids.projectRoot, dirMatch[2]).replace(/\\/g, '/');
        line = `${dirMatch[1]}"${abs}"`;
      }
      const migMatch = line.match(/^(\s*migrations_dir\s*=\s*)"([^"]+)"/);
      if (migMatch && !path.isAbsolute(migMatch[2])) {
        const abs = path.resolve(ids.projectRoot, migMatch[2]).replace(/\\/g, '/');
        line = `${migMatch[1]}"${abs}"`;
      }
    }

    const secMatch = trimmed.match(/^(\[\[?[^\]]+\]\]?)$/);
    if (secMatch) {
      if (ids.keepVars && currentSection === 'root' && !keepVarsFound) {
        out.push('keep_vars = true');
        keepVarsFound = true;
      }
      if (currentEnv === env && currentSection === 'd1' && !d1NameWritten && ids.databaseName) {
        out.push(`database_name = "${ids.databaseName}"`);
        d1NameWritten = true;
      }
      if (currentEnv === env && currentSection === 'd1' && !d1IdWritten && ids.databaseId) {
        out.push(`database_id = "${ids.databaseId}"`);
        d1IdWritten = true;
      }
      if (currentEnv === env && currentSection === 'kv' && !kvIdWritten && ids.kvNamespaceId) {
        out.push(`id = "${ids.kvNamespaceId}"`);
        kvIdWritten = true;
      }
      if (hasVarOverrides && currentEnv === env && currentSection === 'vars') {
        for (const [varKey, varVal] of Object.entries(varOverrides)) {
          if (!writtenOverrideKeys.has(varKey)) {
            out.push(`${varKey} = ${JSON.stringify(varVal)}`);
            writtenOverrideKeys.add(varKey);
          }
        }
      }

      const sec = secMatch[1];
      currentEnv = normalizeSectionEnv(sec);
      if (sec.includes('d1_databases')) currentSection = 'd1';
      else if (sec.includes('kv_namespaces')) currentSection = 'kv';
      else if (sec.includes('r2_buckets')) currentSection = 'r2';
      else if (sec === '[vars]' || sec.endsWith('.vars]')) {
        currentSection = 'vars';
        if (currentEnv === env) targetVarsSectionSeen = true;
      } else currentSection = sec;

      inDisabledR2Section = Boolean(ids.disableR2 && currentEnv === env && currentSection === 'r2');
      if (inDisabledR2Section) {
        out.push(`# [r2-disabled-fallback] ${line}`);
        continue;
      }

      out.push(line);
      continue;
    }

    if (inDisabledR2Section) {
      if (trimmed.length > 0 && !trimmed.startsWith('#')) {
        out.push(`# [r2-disabled-fallback] ${line}`);
      } else {
        out.push(line);
      }
      continue;
    }

    if (currentSection === 'root' && /^keep_vars\s*=/.test(trimmed)) {
      keepVarsFound = true;
      if (ids.keepVars) {
        out.push('keep_vars = true');
        continue;
      }
    }

    if (currentEnv === env && currentSection === 'd1' && ids.databaseName) {
      if (/^(?:#\s*)?database_name\s*=/.test(trimmed)) {
        if (!d1NameWritten) {
          out.push(`database_name = "${ids.databaseName}"`);
          d1NameWritten = true;
        }
        continue;
      }
    }

    if (currentEnv === env && currentSection === 'd1' && ids.databaseId) {
      if (/^(?:#\s*)?database_id\s*=/.test(trimmed)) {
        if (!d1IdWritten) {
          out.push(`database_id = "${ids.databaseId}"`);
          d1IdWritten = true;
        }
        continue;
      }
    }

    if (currentEnv === env && currentSection === 'kv' && ids.kvNamespaceId) {
      if (/^(?:#\s*)?id\s*=/.test(trimmed)) {
        if (!kvIdWritten) {
          out.push(`id = "${ids.kvNamespaceId}"`);
          kvIdWritten = true;
        }
        continue;
      }
    }

    if (hasVarOverrides && currentEnv === env && currentSection === 'vars') {
      const varLineMatch = trimmed.match(/^([A-Za-z0-9_]+)\s*=/);
      if (varLineMatch && Object.prototype.hasOwnProperty.call(varOverrides, varLineMatch[1])) {
        const varKey = varLineMatch[1];
        if (!writtenOverrideKeys.has(varKey)) {
          out.push(`${varKey} = ${JSON.stringify(varOverrides[varKey])}`);
          writtenOverrideKeys.add(varKey);
        }
        continue;
      }
    }

    out.push(line);
  }

  if (currentEnv === env && currentSection === 'd1' && !d1NameWritten && ids.databaseName) {
    out.push(`database_name = "${ids.databaseName}"`);
  }
  if (currentEnv === env && currentSection === 'd1' && !d1IdWritten && ids.databaseId) {
    out.push(`database_id = "${ids.databaseId}"`);
  }
  if (currentEnv === env && currentSection === 'kv' && !kvIdWritten && ids.kvNamespaceId) {
    out.push(`id = "${ids.kvNamespaceId}"`);
  }
  if (hasVarOverrides && currentEnv === env && currentSection === 'vars') {
    for (const [varKey, varVal] of Object.entries(varOverrides)) {
      if (!writtenOverrideKeys.has(varKey)) {
        out.push(`${varKey} = ${JSON.stringify(varVal)}`);
        writtenOverrideKeys.add(varKey);
      }
    }
  }
  if (hasVarOverrides && !targetVarsSectionSeen) {
    const remaining = Object.entries(varOverrides).filter(([k]) => !writtenOverrideKeys.has(k));
    if (remaining.length > 0) {
      out.push(env === 'production' ? '\n[vars]' : `\n[env.${env}.vars]`);
      for (const [varKey, varVal] of remaining) {
        out.push(`${varKey} = ${JSON.stringify(varVal)}`);
      }
    }
  }

  return out.join('\n');
}

export function generateEphemeralWranglerConfig(params: {
  wranglerTomlPath: string;
  env: DeployEnvironment;
  resolvedConfig: WranglerEnvironmentConfig;
  allEnvs: Record<DeployEnvironment, WranglerEnvironmentConfig>;
  disableR2?: boolean;
  varsOverrides?: Record<string, string>;
}): EphemeralWranglerConfigHandle {
  const { wranglerTomlPath, env, resolvedConfig, allEnvs, varsOverrides } = params;
  const disableR2 = params.disableR2 ?? (!resolvedConfig.r2Enabled && Boolean(allEnvs[env]?.r2Enabled));

  const updatedEnvs: Record<DeployEnvironment, WranglerEnvironmentConfig> = {
    ...allEnvs,
    [env]: resolvedConfig,
  };

  const explicitCheck = validateExplicitResourceIds(resolvedConfig, { requireIds: true });
  if (!explicitCheck.valid) {
    throw new Error(`Cloudflare resource binding validation failed:\n  - ${explicitCheck.errors.join('\n  - ')}`);
  }

  const isolationCheck = validateEnvironmentIsolation(updatedEnvs);
  if (!isolationCheck.valid) {
    throw new Error(`Environment isolation check failed:\n  - ${isolationCheck.errors.join('\n  - ')}`);
  }

  const rawToml = fs.readFileSync(wranglerTomlPath, 'utf8');
  const updatedToml = injectResolvedResourceIdsIntoToml(rawToml, env, {
    databaseId: resolvedConfig.databaseId,
    databaseName:
      resolvedConfig.databaseName && resolvedConfig.databaseName !== allEnvs[env]?.databaseName
        ? resolvedConfig.databaseName
        : null,
    kvNamespaceId: resolvedConfig.kvNamespaceId,
    projectRoot: path.dirname(wranglerTomlPath),
    disableR2,
    keepVars: true,
    varsOverrides,
  });

  const tempPath = path.join(
    os.tmpdir(),
    `clareos-wrangler-${env}-${process.pid}-${crypto.randomUUID().slice(0, 8)}.toml`
  );
  fs.writeFileSync(tempPath, updatedToml, { encoding: 'utf8', mode: 0o600 });

  const reparsed = parseWranglerEnvironments(tempPath)[env];
  const reparsedCheck = validateExplicitResourceIds(reparsed, { requireIds: true });
  if (!reparsedCheck.valid) {
    fs.rmSync(tempPath, { force: true });
    throw new Error(
      `Generated ephemeral Wrangler config failed validation:\n  - ${reparsedCheck.errors.join('\n  - ')}`
    );
  }

  return {
    path: tempPath,
    resolvedConfig: reparsed,
    cleanup: () => fs.rmSync(tempPath, { force: true }),
  };
}

export interface LiveEnvironmentResolutionDeps {
  runCli?: CliRunnerFn;
  envVars?: Record<string, string | undefined>;
  fetchFn?: typeof fetch;
  prefetchedAuth?: CloudflareAuthVerificationResult;
  liveWorkerD1BindingId?: string | null;
  liveWorkerBindingState?: LiveWorkerBindingState;
  prefetchedWorkerExists?: boolean;
  prefetchedSecretNames?: string[];
  prefetchedPlainTextVars?: Record<string, string>;
  prefetchedD1Databases?: CloudflareD1Record[];
  prefetchedKvNamespaces?: CloudflareKvRecord[];
}

export interface LiveEnvironmentResolutionResult {
  resolvedConfigPath: string | null;
  resolvedConfig: WranglerEnvironmentConfig;
  d1Databases: CloudflareD1Record[];
  kvNamespaces: CloudflareKvRecord[];
  r2CapabilityEnabled?: boolean;
  r2Buckets?: CloudflareR2Record[];
  liveWorkerPlainTextVars?: Record<string, string>;
  workerExistedBefore: boolean;
  auth: CloudflareAuthVerificationResult;
}

export function resolveAndVerifyLiveEnvironment(
  opts: DeployCliOptions,
  wranglerTomlPath: string,
  allEnvs: Record<DeployEnvironment, WranglerEnvironmentConfig>,
  deps?: LiveEnvironmentResolutionDeps
): LiveEnvironmentResolutionResult {
  const rawRunCli = deps?.runCli ?? defaultRunCli;
  const envVars = deps?.envVars ?? process.env;
  const baseEnvConfig = allEnvs[opts.env];
  const targetBindingCheck = validateDatabaseBindingTarget(opts, baseEnvConfig, allEnvs);
  if (!targetBindingCheck.valid) {
    throw new Error(targetBindingCheck.errors.join('\n'));
  }

  const expectedAccountId = envVars.CLOUDFLARE_ACCOUNT_ID?.trim() || baseEnvConfig.accountId;
  const auth =
    deps?.prefetchedAuth ??
    verifyCloudflareAuthentication({ expectedAccountId, envVars, runCli: rawRunCli });
  console.log(
    `[auth-check] Verified Cloudflare account ${auth.accountId} (${auth.authSource}${auth.workersBuildsNative ? ', Workers Builds native' : ''}).`
  );

  // Pin every subsequent Wrangler subprocess to the verified Cloudflare account
  // and clear inherited CLOUDFLARE_ENV so `kv namespace create` does not double-prefix
  // staging/preview namespace titles (env-scoped commands pass `--env` explicitly).
  const runCli =
    deps?.runCli ??
    createScopedCliRunner({
      CLOUDFLARE_ACCOUNT_ID: auth.accountId,
      CLOUDFLARE_ENV: '',
    });

  // Inspect existing Worker state BEFORE any first-time resource provisioning decision
  // so missing production D1 on an already-deployed Worker always fails closed,
  // and auth/permission/rate-limit/network failures are NEVER misclassified as missing DBs.
  const workerName = baseEnvConfig.workerName || (opts.env === 'production' ? 'clareos' : `clareos-${opts.env}`);
  let workerExistedBefore: boolean;
  let preSecretProbe: { ok: boolean; names: string[]; stderr?: string };

  if (deps?.prefetchedWorkerExists !== undefined) {
    workerExistedBefore = deps.prefetchedWorkerExists;
    preSecretProbe = {
      ok: deps.prefetchedWorkerExists,
      names: deps.prefetchedSecretNames ?? [],
    };
  } else {
    preSecretProbe = listWorkerSecrets({
      env: opts.env,
      resolvedConfigPath: null,
      workerName,
      runCli,
    });
    if (preSecretProbe.ok) {
      workerExistedBefore = true;
    } else if (isWorkerScriptNotFoundError(preSecretProbe.stderr)) {
      workerExistedBefore = false;
    } else {
      const classified = classifyCloudflareError({ output: preSecretProbe.stderr });
      throw new CloudflareDiscoveryError(
        classified.code,
        `Failed to inspect Worker "${workerName}" on Cloudflare account ${auth.accountId}: ${classified.detail}. Refusing to assume Worker or database state when Cloudflare API status is unknown.`
      );
    }
  }

  const resolvedBindingState: LiveWorkerBindingState =
    deps?.liveWorkerBindingState ??
    (deps?.liveWorkerD1BindingId
      ? 'bound'
      : !workerExistedBefore
        ? 'not_found'
        : deps?.prefetchedWorkerExists === undefined && preSecretProbe.ok && preSecretProbe.names.length === 0
          ? 'unbound'
          : 'unknown');

  const includeR2 = opts.mode !== 'migrate' && opts.mode !== 'prepare';
  let fallbackR2ToD1 = false;
  let discovery = discoverCloudflareResources({
    config: baseEnvConfig,
    auth,
    kvTitle: opts.kvTitle,
    includeR2,
    explicitDatabaseId: opts.databaseId,
    liveWorkerD1BindingId: deps?.liveWorkerD1BindingId,
    liveWorkerBindingState: resolvedBindingState,
    prefetchedD1Databases: deps?.prefetchedD1Databases,
    prefetchedKvNamespaces: deps?.prefetchedKvNamespaces,
    runCli,
  });

  if (discovery.reconciledReason) {
    console.log(`[resource-resolve] ${discovery.reconciledReason}.`);
  }

  if (
    discovery.missingD1Name ||
    discovery.missingKvTitle ||
    discovery.missingR2Buckets.length > 0 ||
    discovery.r2CapabilityEnabled === false
  ) {
    const decision = evaluateFirstTimeProvisioningSafety({
      mode: opts.mode,
      autoCreate: opts.autoCreate,
      env: opts.env,
      workerExistedBefore,
      discovery,
    });
    if (!decision.allowed) {
      throw new Error(decision.errors.join('\n'));
    }

    if (decision.fallbackR2ToD1) {
      fallbackR2ToD1 = true;
      console.log(
        `[resource-resolve] Cloudflare R2 is not enabled on account ${auth.accountId}; activating D1/KV source storage fallback for "${opts.env}".`
      );
    }

    if (decision.createD1 || decision.createKv || decision.createR2Buckets.length > 0) {
      const provisionResult = autoCreateMissingCloudflareResources({
        env: opts.env,
        missingD1Name: decision.createD1 ? discovery.missingD1Name : null,
        missingKvTitle: decision.createKv ? discovery.missingKvTitle : null,
        missingR2Buckets: decision.createR2Buckets,
        allowProductionD1Create: decision.createD1,
        allowR2FallbackOnDisabled:
          opts.autoCreate && (opts.mode === 'install' || opts.mode === 'upgrade' || opts.mode === 'repair'),
        runCli,
      });
      if (provisionResult?.r2DisabledFallback) {
        fallbackR2ToD1 = true;
      }

      discovery = discoverCloudflareResources({
        config: baseEnvConfig,
        auth,
        kvTitle: opts.kvTitle,
        includeR2: includeR2 && !fallbackR2ToD1,
        explicitDatabaseId: opts.databaseId,
        liveWorkerD1BindingId: deps?.liveWorkerD1BindingId,
        liveWorkerBindingState: resolvedBindingState,
        runCli,
      });
    }
  }

  if (fallbackR2ToD1 && discovery.resolvedConfig.r2Enabled) {
    discovery.resolvedConfig = {
      ...discovery.resolvedConfig,
      r2Enabled: false,
      bucketNames: [],
    };
    discovery.r2CapabilityEnabled = false;
    discovery.r2Buckets = [];
    discovery.missingR2Buckets = [];
    discovery.resolvedFromRemote = true;
  }

  if (discovery.errors.length > 0) {
    throw new Error(discovery.errors.join('\n'));
  }
  if (discovery.missingR2Buckets.length > 0) {
    throw new Error(
      `[${opts.env}] Configured R2 bucket(s) missing after provisioning: ${discovery.missingR2Buckets.join(', ')}.`
    );
  }

  if (
    opts.databaseId &&
    discovery.resolvedConfig.databaseId &&
    opts.databaseId.toLowerCase() !== discovery.resolvedConfig.databaseId.toLowerCase()
  ) {
    throw new Error(
      `[${opts.env}] D1 database identity mismatch: expected UUID "${opts.databaseId}", but Cloudflare "${discovery.resolvedConfig.databaseName}" resolved to "${discovery.resolvedConfig.databaseId}".`
    );
  }

  const livePlainTextVars = deps?.prefetchedPlainTextVars ?? {};
  const initialSecretNames = preSecretProbe.ok ? preSecretProbe.names : [];
  const conflictPolicy: ConfigConflictPolicy =
    envVars.CLAREOS_CONFIG_SYNC_POLICY === 'prefer-github' ? 'prefer-github' : 'preserve-cloudflare';

  const configReconciliation = reconcileDeploymentConfiguration({
    env: opts.env,
    wranglerConfig: discovery.resolvedConfig,
    cloudflareSecretNames: initialSecretNames,
    cloudflarePlainTextVars: livePlainTextVars,
    envVars,
    appUrlOverride: opts.appUrl,
    allowKeyGeneration: opts.autoSecrets || !workerExistedBefore || opts.mode === 'install',
    conflictPolicy,
  });

  const preDeployInvalidActions = configReconciliation.actions.filter(
    (a) => a.action === 'rejected_invalid'
  );
  if (preDeployInvalidActions.length > 0) {
    throw new Error(preDeployInvalidActions.map((a) => a.detail).join('\n'));
  }

  for (const conflict of configReconciliation.conflicts) {
    console.log(`[config-sync] ${conflict.message}`);
  }
  if (configReconciliation.preservedDashboardOnlyVars.length > 0) {
    console.log(
      `[config-sync] Preserving dashboard variable(s) via keep_vars=true: ${configReconciliation.preservedDashboardOnlyVars.join(', ')}.`
    );
  }
  const injectedVarKeys = Object.keys(configReconciliation.varsToInject);
  if (injectedVarKeys.length > 0) {
    console.log(
      `[config-sync] Reconciling ephemeral [vars] for "${opts.env}": ${injectedVarKeys.join(', ')}.`
    );
  }

  let ephemeralHandle: EphemeralWranglerConfigHandle | null = null;
  if (discovery.resolvedFromRemote || injectedVarKeys.length > 0) {
    ephemeralHandle = generateEphemeralWranglerConfig({
      wranglerTomlPath,
      env: opts.env,
      resolvedConfig: discovery.resolvedConfig,
      allEnvs,
      disableR2: fallbackR2ToD1,
      varsOverrides: configReconciliation.varsToInject,
    });
    console.log(
      `[resource-resolve] Bound Cloudflare resources into ephemeral Wrangler config for "${opts.env}" (canonical wrangler.toml untouched): ` +
        `D1(${ephemeralHandle.resolvedConfig.databaseName})=${ephemeralHandle.resolvedConfig.databaseId}, KV(${opts.kvTitle})=${ephemeralHandle.resolvedConfig.kvNamespaceId}`
    );
  } else {
    const explicitCheck = validateExplicitResourceIds(discovery.resolvedConfig, { requireIds: true });
    if (!explicitCheck.valid) {
      throw new Error(`Cloudflare resource binding validation failed:\n  - ${explicitCheck.errors.join('\n  - ')}`);
    }
    const isolationCheck = validateEnvironmentIsolation({ ...allEnvs, [opts.env]: discovery.resolvedConfig });
    if (!isolationCheck.valid) {
      throw new Error(`Environment isolation check failed:\n  - ${isolationCheck.errors.join('\n  - ')}`);
    }
  }

  const finalConfig = ephemeralHandle ? ephemeralHandle.resolvedConfig : discovery.resolvedConfig;
  const resolvedConfigPath = ephemeralHandle ? ephemeralHandle.path : null;

  const secretsList = preSecretProbe.ok
    ? preSecretProbe
    : listWorkerSecrets({
        env: opts.env,
        resolvedConfigPath,
        workerName: finalConfig.workerName,
        runCli,
      });
  let secretNames: string[] | undefined;
  const deferSecretProvisioning = opts.autoSecrets || opts.mode === 'install';

  if (!secretsList.ok) {
    if (
      isWorkerScriptNotFoundError(secretsList.stderr) &&
      (deferSecretProvisioning || opts.autoCreate || opts.mode === 'upgrade' || opts.mode === 'migrate' || opts.mode === 'prepare')
    ) {
      workerExistedBefore = false;
      console.log(
        `[secret-check] Worker "${finalConfig.workerName || 'clareos'}" is not yet deployed on Cloudflare; required secrets will be automatically provisioned right after initial Worker creation.`
      );
      secretNames = undefined;
    } else {
      ephemeralHandle?.cleanup();
      throw new Error(
        `Failed to inspect Worker secrets for "${opts.env}" (${secretsList.stderr || 'secret check failed'}).`
      );
    }
  } else {
    workerExistedBefore = true;
    secretNames =
      deferSecretProvisioning || opts.mode === 'migrate' || opts.mode === 'prepare' ? undefined : secretsList.names;
  }

  const validation = validateRemoteResourcesAndSecrets({
    config: finalConfig,
    expectedAccountId: auth.accountId,
    whoAmIAccountIds: auth.accountIds,
    d1Databases: discovery.d1Databases,
    kvNamespaces: discovery.kvNamespaces,
    kvTitle: opts.kvTitle,
    r2CapabilityEnabled: discovery.r2CapabilityEnabled,
    r2Buckets: discovery.r2Buckets,
    r2Error: discovery.r2Error,
    secretNames,
    plainTextVars: { ...(finalConfig.vars ?? {}), ...livePlainTextVars },
  });

  if (!validation.valid) {
    ephemeralHandle?.cleanup();
    throw new Error(validation.errors.join('\n'));
  }

  const r2Summary =
    finalConfig.r2Enabled && finalConfig.bucketNames.length > 0
      ? `, R2 (${finalConfig.bucketNames.join(', ')})`
      : '';
  console.log(
    `[resource-check] Verified D1 (${finalConfig.databaseName} -> ${finalConfig.databaseId}), KV (APP_KV -> ${finalConfig.kvNamespaceId})${r2Summary}${secretNames ? ', and required secret names' : ''} for "${opts.env}".`
  );
  return {
    resolvedConfigPath,
    resolvedConfig: finalConfig,
    d1Databases: discovery.d1Databases,
    kvNamespaces: discovery.kvNamespaces,
    r2CapabilityEnabled: discovery.r2CapabilityEnabled,
    r2Buckets: discovery.r2Buckets,
    liveWorkerPlainTextVars: livePlainTextVars,
    workerExistedBefore,
    auth,
  };
}

export async function resolveAndVerifyLiveEnvironmentAsync(
  opts: DeployCliOptions,
  wranglerTomlPath: string,
  allEnvs: Record<DeployEnvironment, WranglerEnvironmentConfig>,
  deps?: LiveEnvironmentResolutionDeps
): Promise<LiveEnvironmentResolutionResult> {
  const rawRunCli = deps?.runCli ?? defaultRunCli;
  const envVars = deps?.envVars ?? process.env;
  const baseEnvConfig = allEnvs[opts.env];
  const targetBindingCheck = validateDatabaseBindingTarget(opts, baseEnvConfig, allEnvs);
  if (!targetBindingCheck.valid) {
    throw new Error(targetBindingCheck.errors.join('\n'));
  }

  const expectedAccountId = envVars.CLOUDFLARE_ACCOUNT_ID?.trim() || baseEnvConfig.accountId;
  const auth =
    deps?.prefetchedAuth ??
    verifyCloudflareAuthentication({ expectedAccountId, envVars, runCli: rawRunCli });

  const apiToken = envVars.CLOUDFLARE_API_TOKEN?.trim();
  const useApiDiscovery = Boolean(apiToken && (deps?.fetchFn || !deps?.runCli));

  let prefetchedWorkerExists = deps?.prefetchedWorkerExists;
  let prefetchedSecretNames = deps?.prefetchedSecretNames;
  let prefetchedPlainTextVars = deps?.prefetchedPlainTextVars;
  let liveWorkerD1BindingId = deps?.liveWorkerD1BindingId;
  let liveWorkerBindingState = deps?.liveWorkerBindingState;
  let prefetchedD1Databases = deps?.prefetchedD1Databases;
  let prefetchedKvNamespaces = deps?.prefetchedKvNamespaces;

  if (useApiDiscovery && apiToken) {
    await verifyTokenAccountConsistencyViaApi({
      accountId: auth.accountId,
      apiToken,
      fetchFn: deps?.fetchFn,
    });

    const workerName =
      baseEnvConfig.workerName || (opts.env === 'production' ? 'clareos' : `clareos-${opts.env}`);
    const workerSummary = await inspectLiveWorkerBindingsViaApi({
      accountId: auth.accountId,
      workerName,
      apiToken,
      fetchFn: deps?.fetchFn,
    });
    prefetchedWorkerExists = workerSummary.workerExists;
    liveWorkerBindingState = liveWorkerBindingState ?? workerSummary.bindingState;
    if (workerSummary.secretNames) {
      prefetchedSecretNames = workerSummary.secretNames;
    }
    if (workerSummary.plainTextVars) {
      prefetchedPlainTextVars = workerSummary.plainTextVars;
    }
    if (!liveWorkerD1BindingId && workerSummary.d1DatabaseId) {
      liveWorkerD1BindingId = workerSummary.d1DatabaseId;
    }

    prefetchedD1Databases = await fetchAccountScopedD1ViaApi({
      accountId: auth.accountId,
      apiToken,
      targetDatabaseName: baseEnvConfig.databaseName,
      targetDatabaseId: opts.databaseId ?? baseEnvConfig.databaseId ?? liveWorkerD1BindingId,
      fetchFn: deps?.fetchFn,
    });

    prefetchedKvNamespaces = await fetchAccountScopedKvViaApi({
      accountId: auth.accountId,
      apiToken,
      fetchFn: deps?.fetchFn,
    });
  }

  return resolveAndVerifyLiveEnvironment(opts, wranglerTomlPath, allEnvs, {
    ...deps,
    prefetchedAuth: auth,
    prefetchedWorkerExists,
    prefetchedSecretNames,
    prefetchedPlainTextVars,
    liveWorkerD1BindingId,
    liveWorkerBindingState,
    prefetchedD1Databases,
    prefetchedKvNamespaces,
  });
}

export function syncWranglerTomlFromRemote(wranglerTomlPath: string): void {
  const check = inspectWranglerConfig(wranglerTomlPath);
  if (!check.exists) {
    throw new Error('wrangler.toml not found in current working directory.');
  }
  const configuredAccountIds = [
    ...new Set(Object.values(check.environments).map((cfg) => cfg.accountId).filter((id): id is string => Boolean(id))),
  ];
  if (configuredAccountIds.length > 1) {
    throw new Error('Cannot sync Wrangler IDs across multiple configured Cloudflare accounts in one operation.');
  }
  verifyAuthenticatedCloudflareAccount(process.env.CLOUDFLARE_ACCOUNT_ID?.trim() || configuredAccountIds[0]);
  const { d1Databases, kvNamespaces } = fetchRemoteCloudflareInventory();
  let tomlText = fs.readFileSync(wranglerTomlPath, 'utf8');
  let changed = false;

  for (const envName of ['production', 'staging', 'preview'] as DeployEnvironment[]) {
    const cfg = check.environments[envName];
    const resolved = resolveMissingResourceIdsFromRemote({ config: cfg, d1Databases, kvNamespaces });
    if (resolved.resolvedFromRemote) {
      tomlText = injectResolvedResourceIdsIntoToml(tomlText, envName, {
        databaseId: resolved.config.databaseId,
        kvNamespaceId: resolved.config.kvNamespaceId,
      });
      changed = true;
      console.log(
        `[sync-wrangler] Updated [${envName}] -> D1=${resolved.config.databaseId}, KV=${resolved.config.kvNamespaceId}`
      );
    } else if (resolved.errors.length > 0) {
      console.warn(`[sync-wrangler] Skipped [${envName}]: ${resolved.errors.join(' | ')}`);
    } else {
      console.log(`[sync-wrangler] [${envName}] already has explicit IDs configured.`);
    }
  }

  if (changed) {
    fs.writeFileSync(wranglerTomlPath, tomlText, 'utf8');
  }
}

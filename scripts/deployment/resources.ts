import { spawnSync } from 'node:child_process';
import crypto from 'node:crypto';
import { redactSecrets, validateEncryptionKeyMaterial } from '../../src/worker/crypto';
import type { CloudflareAuthVerificationResult } from './auth';
import {
  type CliRunnerFn,
  defaultRunCli,
  type DeployCliOptions,
  type DeployEnvironment,
  type DeployMode,
  findMatchingKvNamespaces,
  getKvTitleCandidates,
  isPlaceholderValue,
  resolveCliInvocation,
  runJsonCommand,
  validateRemoteResourcesAndSecrets,
  type WranglerEnvironmentConfig,
} from './validation';

export interface CloudflareD1Record {
  uuid: string;
  name: string;
}

export interface CloudflareKvRecord {
  id: string;
  title: string;
}

export interface CloudflareR2Record {
  name: string;
  creation_date?: string;
}

export interface ResourceDiscoveryResult {
  verifiedAccountId: string;
  auth: CloudflareAuthVerificationResult;
  resolvedConfig: WranglerEnvironmentConfig;
  resolvedFromRemote: boolean;
  d1InventoryVerified: boolean;
  d1Databases: CloudflareD1Record[];
  kvNamespaces: CloudflareKvRecord[];
  r2CapabilityEnabled?: boolean;
  r2Buckets?: CloudflareR2Record[];
  r2Error?: string;
  missingD1Name: string | null;
  missingKvTitle: string | null;
  missingR2Buckets: string[];
  errors: string[];
}

export interface FirstTimeProvisioningDecision {
  allowed: boolean;
  createD1: boolean;
  createKv: boolean;
  createR2Buckets: string[];
  errors: string[];
}

export interface PlannedSecretProvision {
  name: string;
  value: string;
  source: 'env' | 'generated' | 'deployed-url';
}

export { findMatchingKvNamespaces, getKvTitleCandidates };

export function isR2NotEnabledError(output?: string): boolean {
  if (!output) return false;
  return /enable r2|r2.*not enabled|10042|r2 subscription|activate r2/i.test(output);
}

export function parseWranglerKvNamespaceListOutput(output: string): CloudflareKvRecord[] {
  const trimmed = output.trim();
  if (!trimmed) {
    throw new Error(
      'Wrangler returned empty output for KV namespace list; refusing to continue without verified KV inventory.'
    );
  }

  let parsed: unknown;
  try {
    parsed = JSON.parse(trimmed);
  } catch {
    const isAuthHint = /not authenticated|wrangler login|CLOUDFLARE_API_TOKEN|authentication error|10000/i.test(
      trimmed
    );
    throw new Error(
      isAuthHint
        ? `Wrangler KV namespace list failed authentication or authorization (${trimmed.slice(0, 240)}).`
        : 'Wrangler returned malformed or non-JSON KV namespace list output; refusing to continue with unverified Cloudflare resource state.'
    );
  }

  if (!Array.isArray(parsed)) {
    throw new Error(
      'Wrangler KV namespace list returned non-array JSON; refusing to continue with unverified Cloudflare resource state.'
    );
  }

  const records: CloudflareKvRecord[] = [];
  for (const item of parsed) {
    if (
      !item ||
      typeof item !== 'object' ||
      typeof (item as { id?: unknown }).id !== 'string' ||
      (item as { id: string }).id.trim().length === 0 ||
      typeof (item as { title?: unknown }).title !== 'string'
    ) {
      throw new Error(
        'Wrangler KV namespace list contained a malformed namespace record (expected string id and title).'
      );
    }
    records.push({
      id: (item as { id: string }).id.trim(),
      title: (item as { title: string }).title.trim(),
    });
  }

  return records;
}

export function parseWranglerR2BucketListOutput(output: string): CloudflareR2Record[] {
  const trimmed = output.trim();
  if (!trimmed) return [];
  if (trimmed.startsWith('[')) {
    try {
      const parsed = JSON.parse(trimmed) as Array<{ name?: string; creation_date?: string }>;
      if (Array.isArray(parsed)) {
        return parsed
          .filter((b): b is { name: string; creation_date?: string } => Boolean(b?.name))
          .map((b) => ({ name: b.name, creation_date: b.creation_date }));
      }
    } catch {
      // Fall back to plain-text Wrangler output parsing
    }
  }
  const buckets: CloudflareR2Record[] = [];
  let current: CloudflareR2Record | null = null;
  for (const rawLine of trimmed.split(/\r?\n/)) {
    const line = rawLine.trim();
    if (!line) continue;
    const nameMatch = line.match(/^name:\s*(.+)$/i);
    if (nameMatch) {
      if (current) buckets.push(current);
      current = { name: nameMatch[1].trim() };
      continue;
    }
    const dateMatch = line.match(/^creation_date:\s*(.+)$/i);
    if (dateMatch && current) {
      current.creation_date = dateMatch[1].trim();
    }
  }
  if (current) buckets.push(current);
  return buckets;
}

export function resolveMissingResourceIdsFromRemote(input: {
  config: WranglerEnvironmentConfig;
  d1Databases: CloudflareD1Record[];
  kvNamespaces: CloudflareKvRecord[];
  kvTitle?: string;
}): {
  config: WranglerEnvironmentConfig;
  resolvedFromRemote: boolean;
  missingD1Name: string | null;
  missingKvTitle: string | null;
  errors: string[];
} {
  const errors: string[] = [];
  let resolvedFromRemote = false;
  let missingD1Name: string | null = null;
  let missingKvTitle: string | null = null;
  const next: WranglerEnvironmentConfig = { ...input.config };

  if (!next.databaseId || isPlaceholderValue(next.databaseId)) {
    const targetDbName = next.databaseName || (next.env === 'production' ? 'clareos-db' : `clareos-db-${next.env}`);
    const matches = input.d1Databases.filter((d) => d.name === targetDbName);
    if (matches.length === 1) {
      next.databaseId = matches[0].uuid;
      resolvedFromRemote = true;
    } else if (matches.length > 1) {
      errors.push(
        `[${next.env}] Ambiguous D1 databases named "${targetDbName}" (${matches.map((d) => d.uuid).join(', ')}). Refusing to guess.`
      );
    } else {
      missingD1Name = targetDbName;
      errors.push(
        `[${next.env}] No existing D1 database named "${targetDbName}" found on Cloudflare account, and database_id is unset.`
      );
    }
  }

  if (!next.kvNamespaceId || isPlaceholderValue(next.kvNamespaceId)) {
    const candidates = getKvTitleCandidates(next, input.kvTitle);
    const primaryKvTitle = candidates[0];
    const matches = findMatchingKvNamespaces(input.kvNamespaces, candidates);

    if (matches.length === 1) {
      next.kvNamespaceId = matches[0].id;
      resolvedFromRemote = true;
    } else if (matches.length > 1) {
      errors.push(
        `[${next.env}] Ambiguous KV namespaces matching [${candidates.join(', ')}] (${matches.map((ns) => `${ns.title}:${ns.id}`).join(', ')}). Clean up duplicates before deploying.`
      );
    } else {
      missingKvTitle = primaryKvTitle;
      errors.push(
        `[${next.env}] No existing KV namespace titled "${primaryKvTitle}" found on Cloudflare account, and id is unset.`
      );
    }
  }

  return { config: next, resolvedFromRemote, missingD1Name, missingKvTitle, errors };
}

export function fetchRemoteCloudflareInventory(options?: {
  runCli?: CliRunnerFn;
}): {
  d1Databases: CloudflareD1Record[];
  kvNamespaces: CloudflareKvRecord[];
} {
  const runCli = options?.runCli ?? defaultRunCli;

  const d1ListRes = runJsonCommand<CloudflareD1Record[]>(
    'bunx',
    ['--no-install', 'wrangler', 'd1', 'list', '--json'],
    runCli
  );
  if (!d1ListRes.ok) {
    throw new Error(
      `Failed to query Cloudflare D1 databases via Wrangler (${redactSecrets(d1ListRes.stderr || 'authentication required')}).`
    );
  }
  if (!Array.isArray(d1ListRes.data)) {
    throw new Error(
      'Wrangler returned non-array JSON for Cloudflare D1 databases; refusing to continue with unverified resource state.'
    );
  }

  const kvRawRes = runCli('bunx', ['--no-install', 'wrangler', 'kv', 'namespace', 'list']);
  if (kvRawRes.status !== 0) {
    const errDetail = (kvRawRes.stderr || kvRawRes.stdout || '').trim();
    throw new Error(
      `Failed to query Cloudflare KV namespaces via Wrangler (${redactSecrets(errDetail || 'authentication required')}).`
    );
  }

  const kvNamespaces = parseWranglerKvNamespaceListOutput(kvRawRes.stdout || '');

  return {
    d1Databases: d1ListRes.data,
    kvNamespaces,
  };
}

export function fetchRemoteR2Inventory(
  bucketNames: string[],
  options?: { runCli?: CliRunnerFn }
): {
  capabilityEnabled: boolean;
  buckets: CloudflareR2Record[];
  error?: string;
} {
  const runCli = options?.runCli ?? defaultRunCli;
  const res = runCli('bunx', ['--no-install', 'wrangler', 'r2', 'bucket', 'list']);
  const combined = `${res.stdout || ''}\n${res.stderr || ''}`.trim();
  if (res.status !== 0) {
    if (isR2NotEnabledError(combined)) {
      return { capabilityEnabled: false, buckets: [], error: combined };
    }
    throw new Error(
      `Failed to query Cloudflare R2 buckets via Wrangler (${redactSecrets(combined || 'authentication or R2 permission required')}).`
    );
  }

  const buckets = parseWranglerR2BucketListOutput(res.stdout || '');
  const seen = new Set(buckets.map((b) => b.name));

  for (const name of bucketNames) {
    if (seen.has(name)) continue;
    const infoRes = runJsonCommand<{ name?: string; creation_date?: string }>(
      'bunx',
      ['--no-install', 'wrangler', 'r2', 'bucket', 'info', name, '--json'],
      runCli
    );
    if (infoRes.ok && infoRes.data?.name) {
      buckets.push({ name: infoRes.data.name, creation_date: infoRes.data.creation_date });
      seen.add(infoRes.data.name);
    } else if (isR2NotEnabledError(infoRes.stderr)) {
      return { capabilityEnabled: false, buckets, error: infoRes.stderr };
    }
  }

  return { capabilityEnabled: true, buckets };
}

export function discoverCloudflareResources(options: {
  config: WranglerEnvironmentConfig;
  auth: CloudflareAuthVerificationResult;
  kvTitle?: string;
  includeR2?: boolean;
  runCli?: CliRunnerFn;
}): ResourceDiscoveryResult {
  const { d1Databases, kvNamespaces } = fetchRemoteCloudflareInventory({ runCli: options.runCli });

  let r2Inventory:
    | { capabilityEnabled: boolean; buckets: CloudflareR2Record[]; error?: string }
    | undefined;
  if (options.includeR2 && options.config.r2Enabled && options.config.bucketNames.length > 0) {
    r2Inventory = fetchRemoteR2Inventory(options.config.bucketNames, { runCli: options.runCli });
  }

  const resolved = resolveMissingResourceIdsFromRemote({
    config: options.config,
    d1Databases,
    kvNamespaces,
    kvTitle: options.kvTitle,
  });

  const missingR2Buckets =
    r2Inventory && r2Inventory.capabilityEnabled
      ? options.config.bucketNames.filter((name) => !r2Inventory!.buckets.some((b) => b.name === name))
      : [];

  return {
    verifiedAccountId: options.auth.accountId,
    auth: options.auth,
    resolvedConfig: resolved.config,
    resolvedFromRemote: resolved.resolvedFromRemote,
    d1InventoryVerified: true,
    d1Databases,
    kvNamespaces,
    r2CapabilityEnabled: r2Inventory?.capabilityEnabled,
    r2Buckets: r2Inventory?.buckets,
    r2Error: r2Inventory?.error,
    missingD1Name: resolved.missingD1Name,
    missingKvTitle: resolved.missingKvTitle,
    missingR2Buckets,
    errors: resolved.errors,
  };
}

export function evaluateFirstTimeProvisioningSafety(params: {
  mode: DeployMode;
  autoCreate: boolean;
  env: DeployEnvironment;
  workerExistedBefore: boolean;
  discovery: ResourceDiscoveryResult;
}): FirstTimeProvisioningDecision {
  const { mode, autoCreate, env, workerExistedBefore, discovery } = params;
  const errors: string[] = [];

  const nonMissingErrors = discovery.errors.filter(
    (msg) =>
      !msg.startsWith(`[${env}] No existing D1 database`) &&
      !msg.startsWith(`[${env}] No existing KV namespace`)
  );
  if (nonMissingErrors.length > 0) {
    errors.push(...nonMissingErrors);
  }

  if (discovery.r2CapabilityEnabled === false && discovery.resolvedConfig.r2Enabled) {
    errors.push(
      `[${env}] Cloudflare R2 is not enabled on account ${discovery.verifiedAccountId} (${redactSecrets(discovery.r2Error || 'enable R2 in the Cloudflare Dashboard or remove [[r2_buckets]] from wrangler.toml')}).`
    );
  }

  let createD1 = false;
  let createKv = false;
  const createR2Buckets: string[] = [];

  if (discovery.missingD1Name) {
    if (!autoCreate) {
      errors.push(
        `[${env}] Refusing to automatically create or replace ${env === 'production' ? 'production ' : ''}D1 database "${discovery.missingD1Name}" because --no-auto-create is active. Verify CLOUDFLARE_ACCOUNT_ID and existing D1 databases via \`wrangler d1 list\`.`
      );
    } else if (mode !== 'install') {
      errors.push(
        `[${env}] Refusing to automatically create D1 database "${discovery.missingD1Name}" in "${mode}" mode. Automatic first-time D1 provisioning is restricted to fresh installation.`
      );
    } else if (env === 'production' && workerExistedBefore) {
      errors.push(
        `[production] Worker "${discovery.resolvedConfig.workerName || 'clareos'}" already exists on Cloudflare account ${discovery.verifiedAccountId}, yet D1 database "${discovery.missingD1Name}" was not found. Refusing to create a replacement production database.`
      );
    } else if (!discovery.d1InventoryVerified) {
      errors.push(
        `[${env}] Refusing to provision D1 database "${discovery.missingD1Name}" without a verified remote D1 inventory response.`
      );
    } else {
      createD1 = true;
    }
  }

  if (discovery.missingKvTitle) {
    if (!autoCreate || mode === 'migrate' || mode === 'prepare') {
      errors.push(
        `[${env}] No existing KV namespace titled "${discovery.missingKvTitle}" found on Cloudflare account ${discovery.verifiedAccountId}.`
      );
    } else {
      createKv = true;
    }
  }

  if (discovery.missingR2Buckets.length > 0) {
    if (!autoCreate || mode === 'migrate' || mode === 'prepare') {
      for (const bucketName of discovery.missingR2Buckets) {
        errors.push(
          `[${env}] Configured R2 bucket "${bucketName}" does not exist on Cloudflare account ${discovery.verifiedAccountId}.`
        );
      }
    } else {
      createR2Buckets.push(...discovery.missingR2Buckets);
    }
  }

  return {
    allowed: errors.length === 0,
    createD1,
    createKv,
    createR2Buckets,
    errors,
  };
}

function runProvisionCommand(
  command: string,
  args: string[],
  runCli: CliRunnerFn = defaultRunCli
): { ok: boolean; output: string } {
  const res = runCli(command, args);
  const combined = `${res.stdout || ''}\n${res.stderr || ''}`.trim();
  return { ok: res.status === 0, output: combined };
}

export function autoCreateMissingCloudflareResources(params: {
  env: DeployEnvironment;
  missingD1Name: string | null;
  missingKvTitle: string | null;
  missingR2Buckets?: string[];
  allowProductionD1Create?: boolean;
  runCli?: CliRunnerFn;
}): void {
  const runCli = params.runCli ?? defaultRunCli;
  if (params.missingD1Name) {
    if (params.env === 'production' && !params.allowProductionD1Create) {
      throw new Error(
        `[production] Automatically creating or replacing production D1 database "${params.missingD1Name}" is forbidden.`
      );
    }
    console.log(`[auto-provision] Creating missing D1 database "${params.missingD1Name}"...`);
    const created = runProvisionCommand('bunx', ['--no-install', 'wrangler', 'd1', 'create', params.missingD1Name], runCli);
    if (!created.ok && !/already exists|7406/i.test(created.output)) {
      throw new Error(
        `Failed to auto-create D1 database "${params.missingD1Name}": ${redactSecrets(created.output || 'unknown error')}`
      );
    }
    console.log(`[auto-provision] Provisioned D1 database "${params.missingD1Name}".`);
  }

  if (params.missingKvTitle) {
    console.log(`[auto-provision] Creating missing KV namespace "${params.missingKvTitle}"...`);
    const created = runProvisionCommand(
      'bunx',
      ['--no-install', 'wrangler', 'kv', 'namespace', 'create', params.missingKvTitle],
      runCli
    );
    if (!created.ok && !/10014|already exists/i.test(created.output)) {
      throw new Error(
        `Failed to auto-create KV namespace "${params.missingKvTitle}": ${redactSecrets(created.output || 'unknown error')}`
      );
    }
    console.log(`[auto-provision] Provisioned KV namespace "${params.missingKvTitle}".`);
  }

  for (const bucketName of params.missingR2Buckets ?? []) {
    console.log(`[auto-provision] Creating missing R2 bucket "${bucketName}"...`);
    const created = runProvisionCommand(
      'bunx',
      ['--no-install', 'wrangler', 'r2', 'bucket', 'create', bucketName],
      runCli
    );
    if (!created.ok && !/10004|already exists/i.test(created.output)) {
      throw new Error(
        `Failed to auto-create R2 bucket "${bucketName}": ${redactSecrets(created.output || 'unknown error')}`
      );
    }
    console.log(`[auto-provision] Provisioned R2 bucket "${bucketName}".`);
  }
}

const OPTIONAL_DEPLOY_SECRET_KEYS = [
  'RESEND_API_KEY',
  'EMAIL_FROM',
  'EMAIL_WEBHOOK_URL',
  'EMAIL_WEBHOOK_SECRET',
  'CLOUDFLARE_OAUTH_CLIENT_ID',
  'CLOUDFLARE_OAUTH_CLIENT_SECRET',
  'AUTH_GOOGLE_CLIENT_ID',
  'AUTH_GOOGLE_CLIENT_SECRET',
  'AUTH_GITHUB_CLIENT_ID',
  'AUTH_GITHUB_CLIENT_SECRET',
  'AUTH_MICROSOFT_CLIENT_ID',
  'AUTH_MICROSOFT_CLIENT_SECRET',
  'GITHUB_INTEGRATION_CLIENT_ID',
  'GITHUB_INTEGRATION_CLIENT_SECRET',
  'GEMINI_API_KEY',
] as const;

export function planOneClickSecrets(input: {
  env: DeployEnvironment;
  existingSecretNames: string[];
  envVars: Record<string, string | undefined>;
  appUrlOverride?: string | null;
  deployedWorkerUrl?: string | null;
  allowKeyGeneration: boolean;
}): { toProvision: PlannedSecretProvision[]; resolvedAppUrl: string | null; errors: string[] } {
  const present = new Set(input.existingSecretNames);
  const toProvision: PlannedSecretProvision[] = [];
  const errors: string[] = [];

  if (!present.has('ENCRYPTION_KEY')) {
    const suppliedKey = input.envVars.ENCRYPTION_KEY?.trim();
    if (suppliedKey) {
      const check = validateEncryptionKeyMaterial(suppliedKey, { strictProduction: true });
      if (!check.valid) {
        errors.push(
          `[${input.env}] Supplied ENCRYPTION_KEY is invalid (${check.error || 'must be 32-byte base64 or 64-char hex'}).`
        );
      } else {
        toProvision.push({ name: 'ENCRYPTION_KEY', value: suppliedKey, source: 'env' });
      }
    } else if (input.allowKeyGeneration) {
      toProvision.push({
        name: 'ENCRYPTION_KEY',
        value: crypto.randomBytes(32).toString('base64'),
        source: 'generated',
      });
    } else {
      errors.push(
        `[${input.env}] Missing required Cloudflare Worker secret ENCRYPTION_KEY. Provide ENCRYPTION_KEY in the environment or allow initial auto-provisioning.`
      );
    }
  }

  if (!present.has('SESSION_SECRET')) {
    const suppliedSession = input.envVars.SESSION_SECRET?.trim();
    if (suppliedSession) {
      toProvision.push({ name: 'SESSION_SECRET', value: suppliedSession, source: 'env' });
    } else if (input.allowKeyGeneration) {
      toProvision.push({
        name: 'SESSION_SECRET',
        value: crypto.randomBytes(32).toString('base64'),
        source: 'generated',
      });
    }
  }

  const envAppUrl = input.appUrlOverride?.trim() || input.envVars.APP_URL?.trim() || null;
  const candidateAppUrl = envAppUrl || input.deployedWorkerUrl || null;
  let resolvedAppUrl: string | null = null;
  if (candidateAppUrl) {
    try {
      const parsed = new URL(candidateAppUrl);
      if (input.env === 'production' && parsed.protocol !== 'https:') {
        errors.push(`[production] APP_URL must use https:// (got ${parsed.protocol}).`);
      } else if (parsed.protocol === 'https:' || parsed.protocol === 'http:') {
        resolvedAppUrl = parsed.origin;
      }
    } catch {
      errors.push(`[${input.env}] Candidate APP_URL is not a valid URL.`);
    }
  }

  if (!present.has('APP_URL')) {
    if (resolvedAppUrl) {
      toProvision.push({
        name: 'APP_URL',
        value: resolvedAppUrl,
        source: envAppUrl ? 'env' : 'deployed-url',
      });
    } else if (input.env === 'production') {
      errors.push(
        `[production] Could not determine canonical APP_URL for Worker secret setup. Set APP_URL or pass --app-url=https://your-domain.com.`
      );
    }
  }

  for (const key of OPTIONAL_DEPLOY_SECRET_KEYS) {
    if (present.has(key)) continue;
    const val = input.envVars[key]?.trim();
    if (val) {
      toProvision.push({ name: key, value: val, source: 'env' });
    }
  }

  return { toProvision, resolvedAppUrl, errors };
}

export function listWorkerSecrets(params: {
  env: DeployEnvironment;
  resolvedConfigPath: string | null;
  workerName?: string | null;
  runCli?: CliRunnerFn;
}): { ok: boolean; names: string[]; stderr?: string } {
  const envArgs = params.env === 'production' ? [] : ['--env', params.env];
  const cfgArgs = params.resolvedConfigPath ? ['--config', params.resolvedConfigPath] : [];
  const nameArgs = !params.resolvedConfigPath && params.workerName ? ['--name', params.workerName] : [];
  const res = runJsonCommand<Array<{ name: string }>>(
    'bunx',
    [
      '--no-install',
      'wrangler',
      'secret',
      'list',
      '--format',
      'json',
      ...nameArgs,
      ...cfgArgs,
      ...(nameArgs.length > 0 ? [] : envArgs),
    ],
    params.runCli ?? defaultRunCli
  );
  if (!res.ok) {
    return { ok: false, names: [], stderr: res.stderr };
  }
  return {
    ok: true,
    names: Array.isArray(res.data) ? res.data.map((s) => s.name) : [],
  };
}

export function putWorkerSecret(params: {
  name: string;
  value: string;
  env: DeployEnvironment;
  resolvedConfigPath: string | null;
  runSecretPutCli?: (args: string[], stdinValue: string) => { status: number | null; stdout: string; stderr: string };
}): void {
  const envArgs = params.env === 'production' ? [] : ['--env', params.env];
  const cfgArgs = params.resolvedConfigPath ? ['--config', params.resolvedConfigPath] : [];
  const rawArgs = ['secret', 'put', params.name, ...cfgArgs, ...envArgs];
  const res = params.runSecretPutCli
    ? params.runSecretPutCli(rawArgs, params.value)
    : (() => {
        const resolved = resolveCliInvocation('wrangler', rawArgs);
        const proc = spawnSync(resolved.cmd, resolved.args, {
          input: params.value,
          encoding: 'utf8',
          env: {
            ...process.env,
            CLOUDFLARE_ENV: params.env === 'production' ? '' : params.env,
          },
          shell: false,
        });
        return {
          status: proc.status,
          stdout: proc.stdout || '',
          stderr: proc.stderr || '',
        };
      })();

  if (res.status !== 0) {
    throw new Error(
      `Failed to set Worker secret "${params.name}" for "${params.env}": ${redactSecrets((res.stderr || res.stdout || '').trim()) || 'unknown error'}`
    );
  }
}

export async function provisionAndVerifyRequiredSecrets(params: {
  opts: DeployCliOptions;
  resolvedConfig: WranglerEnvironmentConfig;
  resolvedConfigPath: string | null;
  d1Databases: CloudflareD1Record[];
  kvNamespaces: CloudflareKvRecord[];
  deployedWorkerUrl: string | null;
  workerExistedBefore: boolean;
  runCli?: CliRunnerFn;
  runSecretPutCli?: (args: string[], stdinValue: string) => { status: number | null; stdout: string; stderr: string };
  envVars?: Record<string, string | undefined>;
}): Promise<string | null> {
  const envVars = params.envVars ?? process.env;
  const secretList = listWorkerSecrets({
    env: params.opts.env,
    resolvedConfigPath: params.resolvedConfigPath,
    runCli: params.runCli,
  });
  if (!secretList.ok) {
    throw new Error(
      `Failed to verify Worker secrets after deployment for "${params.opts.env}": ${redactSecrets(secretList.stderr || 'unknown error')}`
    );
  }

  const plan = planOneClickSecrets({
    env: params.opts.env,
    existingSecretNames: secretList.names,
    envVars,
    appUrlOverride: params.opts.appUrl,
    deployedWorkerUrl: params.deployedWorkerUrl,
    allowKeyGeneration: params.opts.autoSecrets || !params.workerExistedBefore || params.opts.mode === 'install',
  });

  if (plan.errors.length > 0) {
    throw new Error(plan.errors.join('\n'));
  }

  for (const item of plan.toProvision) {
    putWorkerSecret({
      name: item.name,
      value: item.value,
      env: params.opts.env,
      resolvedConfigPath: params.resolvedConfigPath,
      runSecretPutCli: params.runSecretPutCli,
    });
    const sourceLabel =
      item.source === 'generated'
        ? 'auto-generated 256-bit key'
        : item.source === 'deployed-url'
          ? `auto-detected Worker origin (${item.value})`
          : 'configured from environment';
    console.log(`[secret-provision] Configured Worker secret ${item.name} (${sourceLabel}).`);
  }

  const verifiedList = listWorkerSecrets({
    env: params.opts.env,
    resolvedConfigPath: params.resolvedConfigPath,
    runCli: params.runCli,
  });
  if (!verifiedList.ok) {
    throw new Error(
      `Failed to confirm provisioned Worker secrets for "${params.opts.env}": ${redactSecrets(verifiedList.stderr || 'unknown error')}`
    );
  }

  const finalCheck = validateRemoteResourcesAndSecrets({
    config: params.resolvedConfig,
    expectedAccountId: envVars.CLOUDFLARE_ACCOUNT_ID?.trim() || undefined,
    d1Databases: params.d1Databases,
    kvNamespaces: params.kvNamespaces,
    kvTitle: params.opts.kvTitle,
    secretNames: verifiedList.names,
  });

  if (!finalCheck.valid) {
    throw new Error(finalCheck.errors.join('\n'));
  }

  console.log(
    `[secret-check] Confirmed required secrets active on "${params.opts.env}" (${verifiedList.names.join(', ') || 'none'}).`
  );

  return plan.resolvedAppUrl || params.deployedWorkerUrl;
}

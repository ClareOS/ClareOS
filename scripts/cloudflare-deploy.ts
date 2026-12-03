import { spawnSync } from 'node:child_process';
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { redactSecrets, validateEncryptionKeyMaterial } from '../src/worker/crypto';
import { REQUIRED_MIGRATIONS } from '../src/worker/d1-bootstrap';

export type DeployMode = 'install' | 'upgrade' | 'repair' | 'migrate' | 'prepare' | 'reset';
export type DeployProfile = 'quick' | 'advanced';
export type DeployEnvironment = 'production' | 'staging' | 'preview';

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
  vars: Record<string, string>;
}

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

export interface RemoteResourceValidationInput {
  config: WranglerEnvironmentConfig;
  expectedAccountId?: string;
  whoAmIAccountIds?: string[];
  d1Databases: CloudflareD1Record[];
  kvNamespaces: CloudflareKvRecord[];
  kvTitle?: string;
  r2CapabilityEnabled?: boolean;
  r2Buckets?: CloudflareR2Record[];
  r2Error?: string;
  secretNames?: string[];
}

const VALID_MODES = new Set<DeployMode>(['install', 'upgrade', 'repair', 'migrate', 'prepare', 'reset']);
const VALID_PROFILES = new Set<DeployProfile>(['quick', 'advanced']);
const VALID_ENVS = new Set<DeployEnvironment>(['production', 'staging', 'preview']);

const UUID_REGEX = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const KV_ID_REGEX = /^[0-9a-f]{32}$/i;
const ACCOUNT_ID_REGEX = /^[0-9a-f]{32}$/i;

export function isPlaceholderValue(value: string | null | undefined): boolean {
  if (!value) return true;
  const trimmed = value.trim();
  if (!trimmed) return true;
  return (
    trimmed.startsWith('<') ||
    trimmed.endsWith('>') ||
    /^(your|replace|placeholder|todo|changeme|example)[_-]/i.test(trimmed) ||
    /^(0{32}|0{8}-0{4}-0{4}-0{4}-0{12})$/i.test(trimmed)
  );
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
      `Obtain the existing UUID via \`bunx --no-install wrangler d1 list\` and set database_id in wrangler.toml.`;
    if (requireIds) errors.push(msg);
    else warnings.push(msg);
  } else if (!UUID_REGEX.test(config.databaseId)) {
    errors.push(
      `[${config.env}] Malformed D1 database_id "${config.databaseId}" in wrangler.toml (expected UUID format).`
    );
  }

  if (!config.kvNamespaceId || isPlaceholderValue(config.kvNamespaceId)) {
    const msg =
      `[${config.env}] Explicit KV namespace id is missing for APP_KV. ` +
      `Omitted KV IDs trigger Cloudflare error [code: 10014] when "clareos-app-kv" already exists. ` +
      `Obtain the existing ID via \`bunx --no-install wrangler kv namespace list\` and set id in wrangler.toml.`;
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
      if (a.databaseId && b.databaseId && !isPlaceholderValue(a.databaseId) &&
          !isPlaceholderValue(b.databaseId) && a.databaseId.toLowerCase() === b.databaseId.toLowerCase()) {
        errors.push(`${prefix} D1 database_id "${a.databaseId}". Environments must use isolated databases.`);
      }
      if (a.kvNamespaceId && b.kvNamespaceId && !isPlaceholderValue(a.kvNamespaceId) &&
          !isPlaceholderValue(b.kvNamespaceId) && a.kvNamespaceId.toLowerCase() === b.kvNamespaceId.toLowerCase()) {
        errors.push(`${prefix} KV namespace id "${a.kvNamespaceId}". Environments must use isolated namespaces.`);
      }
      for (const bucket of a.bucketNames) {
        if (b.bucketNames.includes(bucket)) errors.push(`${prefix} R2 bucket_name "${bucket}". Environments must use isolated buckets.`);
      }
    }
  }
  return { valid: errors.length === 0, errors };
}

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

export function findMatchingKvNamespaces(
  kvNamespaces: CloudflareKvRecord[],
  candidates: string[]
): CloudflareKvRecord[] {
  const normalizedCandidates = new Set(candidates.map((c) => c.toLowerCase()));
  const matched: CloudflareKvRecord[] = [];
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
      `KV namespace "${matchingTitleKvs[0].title}" already exists on Cloudflare (id: ${matchingTitleKvs[0].id}), but wrangler.toml omits \`id\`. Set \`id = "${matchingTitleKvs[0].id}"\` in wrangler.toml to prevent Wrangler error [code: 10014].`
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
    const present = new Set(secretNames);
    const required = config.env === 'production' ? ['ENCRYPTION_KEY', 'APP_URL'] : ['ENCRYPTION_KEY'];
    const missingSecrets = required.filter((key) => !present.has(key));
    if (missingSecrets.length > 0) {
      errors.push(
        `[${config.env}] Missing required Cloudflare Worker secret(s): ${missingSecrets.join(', ')}. Configure via \`bunx --no-install wrangler secret put <KEY>${config.env === 'production' ? '' : ` --env ${config.env}`}\`.`
      );
    }
  }

  return { valid: errors.length === 0, errors };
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
        `[${next.env}] No existing D1 database named "${targetDbName}" found on Cloudflare account, and database_id is unset in wrangler.toml.`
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
        `[${next.env}] No existing KV namespace titled "${primaryKvTitle}" found on Cloudflare account, and id is unset in wrangler.toml.`
      );
    }
  }

  return { config: next, resolvedFromRemote, missingD1Name, missingKvTitle, errors };
}

export function isWorkerScriptNotFoundError(stderr?: string): boolean {
  if (!stderr) return false;
  return /10007|workers\.api\.error\.script_not_found|does not exist|script not found|could not find worker/i.test(
    stderr
  );
}

export function injectResolvedResourceIdsIntoToml(
  rawToml: string,
  env: DeployEnvironment,
  ids: { databaseId?: string | null; kvNamespaceId?: string | null; projectRoot?: string }
): string {
  const lines = rawToml.split(/\r?\n/);
  const out: string[] = [];

  let currentEnv: DeployEnvironment = 'production';
  let currentSection = 'root';
  let d1IdWritten = false;
  let kvIdWritten = false;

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
      if (currentEnv === env && currentSection === 'd1' && !d1IdWritten && ids.databaseId) {
        out.push(`database_id = "${ids.databaseId}"`);
        d1IdWritten = true;
      }
      if (currentEnv === env && currentSection === 'kv' && !kvIdWritten && ids.kvNamespaceId) {
        out.push(`id = "${ids.kvNamespaceId}"`);
        kvIdWritten = true;
      }

      const sec = secMatch[1];
      currentEnv = normalizeSectionEnv(sec);
      if (sec.includes('d1_databases')) currentSection = 'd1';
      else if (sec.includes('kv_namespaces')) currentSection = 'kv';
      else currentSection = sec;

      out.push(line);
      continue;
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

    out.push(line);
  }

  if (currentEnv === env && currentSection === 'd1' && !d1IdWritten && ids.databaseId) {
    out.push(`database_id = "${ids.databaseId}"`);
  }
  if (currentEnv === env && currentSection === 'kv' && !kvIdWritten && ids.kvNamespaceId) {
    out.push(`id = "${ids.kvNamespaceId}"`);
  }

  return out.join('\n');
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
    mode, profile, env, dryRun, skipBuild, skipMigrate, approveMigrations, confirmReset, syncWrangler,
    autoCreate, autoSecrets: autoSecretsExplicit ?? mode === 'install', appUrl, help, databaseName, databaseId, kvTitle,
  };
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

export const REQUIRED_CORE_APPLICATION_TABLES = [
  'd1_migrations',
  'users',
  'organizations',
  'organization_members',
  'sessions',
  'audit_logs',
  'cloudflare_accounts',
  'worker_projects',
  'project_files',
  'deployment_batches',
  'application_templates',
  'application_installations',
] as const;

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

export function computePendingMigrations(
  appliedNames: readonly string[],
  requiredMigrations: readonly string[] = REQUIRED_MIGRATIONS
): { applied: string[]; pending: string[]; upToDate: boolean } {
  const expectedPrefix = requiredMigrations.slice(0, appliedNames.length);
  for (let i = 0; i < appliedNames.length; i++) {
    if (appliedNames[i] !== expectedPrefix[i]) {
      throw new Error(
        `Applied migration at position ${i + 1} is "${appliedNames[i]}", expected "${expectedPrefix[i] || 'none'}".`
      );
    }
  }
  const applied = [...appliedNames];
  const pending = requiredMigrations.slice(appliedNames.length);
  return {
    applied,
    pending,
    upToDate: pending.length === 0,
  };
}

export function validatePostMigrationSchemaState(input: {
  tables: readonly string[];
  migrationHistoryOutput?: string | null;
  requiredMigrations?: readonly string[];
}): { appliedCount: number; tableCount: number } {
  const required = input.requiredMigrations ?? REQUIRED_MIGRATIONS;
  const tableSet = new Set(input.tables);

  if (!tableSet.has('d1_migrations')) {
    throw new Error(
      'Post-migration schema check failed: d1_migrations table is missing (D1 database has no initialized schema). Blocking Worker deployment.'
    );
  }

  const leftoverTempTables = input.tables.filter((name) => /^_mig\d+/i.test(name) || /_new$/i.test(name));
  if (leftoverTempTables.length > 0) {
    throw new Error(
      `Post-migration schema check failed: leftover migration temp tables detected (${leftoverTempTables.join(', ')}). Blocking Worker deployment.`
    );
  }

  const missingCoreTables = REQUIRED_CORE_APPLICATION_TABLES.filter((table) => !tableSet.has(table));
  if (missingCoreTables.length > 0) {
    throw new Error(
      `Post-migration schema check failed: missing required application table(s): ${missingCoreTables.join(', ')}. Blocking Worker deployment.`
    );
  }

  if (!input.migrationHistoryOutput || !input.migrationHistoryOutput.trim()) {
    throw new Error(
      'Post-migration schema check failed: d1_migrations history query returned no output. Blocking Worker deployment.'
    );
  }

  const applied = validateWranglerD1MigrationHistory(input.migrationHistoryOutput);
  const { pending } = computePendingMigrations(applied, required);
  if (pending.length > 0) {
    throw new Error(
      `Post-migration schema check failed: ${pending.length} pending migration(s) remain (${pending.join(', ')}). Blocking Worker deployment.`
    );
  }

  return {
    appliedCount: applied.length,
    tableCount: input.tables.length,
  };
}

export function validateLiveHealthPayload(
  body: unknown,
  expectedMinMigrations: number = REQUIRED_MIGRATIONS.length
): { valid: boolean; reason?: string } {
  if (!body || typeof body !== 'object') {
    return { valid: false, reason: 'Health endpoint returned non-JSON or empty payload.' };
  }
  const payload = body as {
    ok?: unknown;
    status?: unknown;
    database?: unknown;
    code?: unknown;
    migrations?: { required?: unknown; applied?: unknown; missingCount?: unknown };
  };
  if (payload.ok !== true || payload.status !== 'healthy' || payload.database !== 'ready') {
    return {
      valid: false,
      reason: `status=${String(payload.status)}, database=${String(payload.database)}, code=${String(payload.code ?? 'none')}`,
    };
  }
  const applied = typeof payload.migrations?.applied === 'number' ? payload.migrations.applied : 0;
  const required =
    typeof payload.migrations?.required === 'number' ? payload.migrations.required : expectedMinMigrations;
  const missingCount =
    typeof payload.migrations?.missingCount === 'number'
      ? payload.migrations.missingCount
      : Math.max(0, required - applied);
  if (applied < expectedMinMigrations || required < expectedMinMigrations || missingCount !== 0) {
    return {
      valid: false,
      reason: `migrations applied=${applied}/${required} (expected >=${expectedMinMigrations}), missingCount=${missingCount}`,
    };
  }
  return { valid: true };
}

export function buildDeployPlan(opts: DeployCliOptions): DeployPlanStep[] {
  const envArgs = opts.env === 'production' ? [] : ['--env', opts.env];

  const steps: DeployPlanStep[] = [
    // Stage 1: Validate source code and migrations
    {
      id: 'verify-lint',
      label: 'Run TypeScript strict typecheck (`bun run lint`)',
      command: ['bun', 'run', 'lint'],
      requiredInModes: ['install', 'upgrade', 'repair', 'prepare'],
    },
    {
      id: 'verify-migrations',
      label: `Verify ${REQUIRED_MIGRATIONS.length} local D1 SQL migrations match bootstrap & SQL safety rules`,
      command: ['bun', 'run', 'migrations:check'],
      requiredInModes: ['install', 'upgrade', 'repair', 'migrate', 'prepare'],
    },
  ];

  if (!opts.skipBuild) {
    steps.push({
      id: 'build-bundle',
      label: 'Build production frontend bundle with fail-closed artifact checks',
      command: ['bun', 'run', 'build'],
      requiredInModes: ['install', 'upgrade', 'repair', 'prepare'],
    });
  }

  // Stage 2: Verify target environment and D1 database identity
  steps.push({
    id: 'wrangler-whoami',
    label: 'Verify authenticated Cloudflare Wrangler session and account ownership',
    command: ['bunx', '--no-install', 'wrangler', 'whoami'],
    requiredInModes: ['install', 'upgrade', 'repair', 'migrate', 'prepare'],
  });

  steps.push({
    id: 'inspect-secrets',
    label: `Verify target environment (${opts.env}), D1 database identity (${opts.databaseName}), bindings, and secrets`,
    command: ['bunx', '--no-install', 'wrangler', 'secret', 'list', '--format', 'json', ...envArgs],
    requiredInModes: ['install', 'upgrade', 'repair', 'migrate', 'prepare'],
  });

  if (!opts.dryRun) {
    steps.push({
      id: 'wrangler-dry-run',
      label: `Validate Worker bundle & bindings via Wrangler dry-run (${opts.env})`,
      command: [
        'bunx',
        '--no-install',
        'wrangler',
        'deploy',
        '--dry-run',
        ...envArgs,
        '--outdir',
        '/tmp/clareos-wrangler-dry-run',
      ],
      requiredInModes: ['install', 'upgrade', 'repair', 'prepare'],
    });
  }

  // Stage 3 & Stage 4: Check pending migrations, then apply pending migrations to the intended D1 database
  if (!opts.skipMigrate) {
    steps.push({
      id: 'check-pending-migrations',
      label: `Inspect applied vs pending D1 migrations on ${opts.databaseName} (${opts.env})`,
      command: [
        'bunx',
        '--no-install',
        'wrangler',
        'd1',
        'execute',
        opts.databaseName,
        '--remote',
        '--json',
        '--command',
        "SELECT name FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%' ORDER BY name;",
        ...envArgs,
      ],
      requiredInModes: ['install', 'upgrade', 'repair', 'migrate', 'prepare'],
    });
    steps.push({
      id: 'apply-d1-migrations',
      label: `Apply pending remote D1 migrations to ${opts.databaseName} (${opts.env})`,
      command: ['bunx', '--no-install', 'wrangler', 'd1', 'migrations', 'apply', opts.databaseName, '--remote', '-y', ...envArgs],
      requiredInModes: ['install', 'upgrade', 'repair', 'migrate'],
    });
  }

  // Stage 5: Verify schema and migration history BEFORE deploying the Worker (even if --skip-migrate is set)
  steps.push({
    id: 'verify-d1-schema-post-migration',
    label: `Verify complete D1 schema and ${REQUIRED_MIGRATIONS.length}/${REQUIRED_MIGRATIONS.length} migration history on ${opts.databaseName} (${opts.env})`,
    command: [
      'bunx',
      '--no-install',
      'wrangler',
      'd1',
      'execute',
      opts.databaseName,
      '--remote',
      '--json',
      '--command',
      "SELECT name FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%' ORDER BY name;",
      ...envArgs,
    ],
    requiredInModes: ['install', 'upgrade', 'repair', 'migrate'],
  });

  // Stage 6: Deploy the Worker only after successful migration verification
  steps.push({
    id: 'deploy-worker',
    label: `Deploy ClareOS Worker (${opts.env}, ${opts.profile} profile)`,
    command: opts.dryRun
      ? [
          'bunx',
          '--no-install',
          'wrangler',
          'deploy',
          '--dry-run',
          ...envArgs,
          '--outdir',
          '/tmp/clareos-wrangler-dry-run',
        ]
      : ['bunx', '--no-install', 'wrangler', 'deploy', ...envArgs],
    requiredInModes: ['install', 'upgrade', 'repair'],
  });

  if (opts.mode === 'reset') {
    steps.push({
      id: 'reset-local-state',
      label: 'Clear local development SQLite/KV artifacts under .data/',
      command: [
        'node',
        '-e',
        "require('fs').rmSync('.data', { recursive: true, force: true }); console.log('Cleared .data/');",
      ],
      requiredInModes: ['reset'],
    });
  }

  return steps.filter((s) => s.requiredInModes.includes(opts.mode));
}

const cachedBinaryPresence = new Map<string, boolean>();

function hasBinaryInPath(binName: string): boolean {
  const cached = cachedBinaryPresence.get(binName);
  if (cached !== undefined) return cached;
  const check = spawnSync(binName, ['--version'], { encoding: 'utf8', shell: false });
  const available = !check.error && check.status === 0;
  cachedBinaryPresence.set(binName, available);
  return available;
}

export function resolveCliInvocation(command: string, args: string[]): { cmd: string; args: string[] } {
  if (command === 'bunx') {
    if (hasBinaryInPath('bunx')) {
      return { cmd: 'bunx', args };
    }
    const wranglerIdx = args.indexOf('wrangler');
    if (wranglerIdx !== -1) {
      const localWrangler = path.resolve(process.cwd(), 'node_modules', '.bin', 'wrangler');
      if (fs.existsSync(localWrangler)) {
        return { cmd: localWrangler, args: args.slice(wranglerIdx + 1) };
      }
      return { cmd: 'npx', args };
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

export interface CliExecutionResult {
  status: number | null;
  stdout: string;
  stderr: string;
}

export type CliRunnerFn = (command: string, args: string[]) => CliExecutionResult;

function defaultRunCli(command: string, args: string[]): CliExecutionResult {
  const resolved = resolveCliInvocation(command, args);
  const res = spawnSync(resolved.cmd, resolved.args, {
    encoding: 'utf8',
    shell: false,
  });
  return {
    status: res.status,
    stdout: res.stdout || '',
    stderr: res.stderr || '',
  };
}

function runJsonCommand<T>(
  command: string,
  args: string[],
  runCli: CliRunnerFn = defaultRunCli
): { ok: boolean; data?: T; stderr?: string } {
  const res = runCli(command, args);
  if (res.status !== 0) {
    return { ok: false, stderr: (res.stderr || res.stdout || '').trim() };
  }
  const stdout = (res.stdout || '').trim();
  if (!stdout) {
    return { ok: false, stderr: 'Wrangler returned an empty response where JSON was required.' };
  }
  try {
    return { ok: true, data: JSON.parse(stdout) as T };
  } catch {
    return {
      ok: false,
      stderr: 'Wrangler returned malformed JSON; refusing to continue with unverified Cloudflare resource or secret state.',
    };
  }
}

export function validateWranglerD1MigrationHistory(output: string): string[] {
  let response: unknown;

  try {
    response = JSON.parse(output);
  } catch {
    throw new Error('Wrangler returned malformed JSON for D1 migration history.');
  }

  if (!Array.isArray(response) || response.length === 0) {
    throw new Error('Wrangler returned an invalid or empty D1 migration-history response.');
  }

  const rows: unknown[] = [];

  for (const result of response) {
    if (
      typeof result !== 'object' ||
      result === null ||
      !('success' in result) ||
      result.success !== true ||
      !('results' in result) ||
      !Array.isArray(result.results)
    ) {
      throw new Error('Wrangler returned an unsuccessful or invalid D1 migration-history result.');
    }

    rows.push(...result.results);
  }

  if (rows.length === 0) {
    throw new Error('D1 migration history is empty despite the presence of d1_migrations.');
  }

  const appliedNames: string[] = [];
  const seen = new Set<string>();
  const migrationIndexes = new Map<string, number>(
    REQUIRED_MIGRATIONS.map((name, index) => [name, index])
  );

  for (const row of rows) {
    if (
      typeof row !== 'object' ||
      row === null ||
      !('name' in row) ||
      typeof row.name !== 'string' ||
      row.name.length === 0
    ) {
      throw new Error('D1 migration history contains a row without a valid migration name.');
    }

    const name = row.name;

    if (!migrationIndexes.has(name)) {
      throw new Error(`D1 migration history contains an unknown migration: ${name}`);
    }

    if (seen.has(name)) {
      throw new Error(`D1 migration history contains a duplicate migration: ${name}`);
    }

    seen.add(name);
    appliedNames.push(name);
  }

  let previousIndex = -1;

  for (const name of appliedNames) {
    const index = migrationIndexes.get(name)!;

    if (index <= previousIndex) {
      throw new Error(`D1 migration history is out of order at migration: ${name}`);
    }

    previousIndex = index;
  }

  for (let index = 0; index < appliedNames.length; index += 1) {
    if (migrationIndexes.get(appliedNames[index]) !== index) {
      throw new Error(
        `D1 migration history is missing a required migration before: ${appliedNames[index]}`
      );
    }
  }

  return appliedNames;
}

export function parseWranglerWhoAmIAccountIds(output: string): string[] {
  const clean = output.replace(/\u001b\[[0-9;]*m/g, '');
  const ids = new Set<string>();

  const trimmed = clean.trim();
  const jsonStart = trimmed.indexOf('{');
  if (jsonStart >= 0) {
    try {
      const parsed = JSON.parse(trimmed.slice(jsonStart)) as {
        accounts?: Array<{ id?: unknown }>;
      };
      if (Array.isArray(parsed.accounts)) {
        for (const account of parsed.accounts) {
          if (typeof account?.id === 'string' && ACCOUNT_ID_REGEX.test(account.id.trim())) {
            ids.add(account.id.trim().toLowerCase());
          }
        }
      }
    } catch {
      // Fall back to text/table extraction below
    }
  }

  for (const match of clean.matchAll(/[│|][^│|\n]*[│|]\s*([0-9a-f]{32})\s*[│|]/gi)) {
    ids.add(match[1].toLowerCase());
  }

  for (const match of clean.matchAll(/dash\.cloudflare\.com\/([0-9a-f]{32})\/api-tokens/gi)) {
    ids.add(match[1].toLowerCase());
  }

  for (const match of clean.matchAll(/Account ID\s*:\s*([0-9a-f]{32})/gi)) {
    ids.add(match[1].toLowerCase());
  }

  return [...ids];
}

export function verifyAuthenticatedCloudflareAccount(
  expectedAccountId?: string | null,
  runCli: CliRunnerFn = defaultRunCli
): string {
  let result = runCli('bunx', ['--no-install', 'wrangler', 'whoami', '--json']);
  let output = `${result.stdout || ''}\n${result.stderr || ''}`;

  if (result.status !== 0 && /unknown argument|unknown option/i.test(output)) {
    result = runCli('bunx', ['--no-install', 'wrangler', 'whoami']);
    output = `${result.stdout || ''}\n${result.stderr || ''}`;
  }

  if (result.status !== 0) {
    throw new Error(
      `Unable to verify authenticated Cloudflare account: ${redactSecrets(output.trim()) || 'wrangler whoami failed'}`
    );
  }

  let ids = parseWranglerWhoAmIAccountIds(output);
  if (ids.length === 0 && !/"accounts"\s*:/i.test(output)) {
    const fallback = runCli('bunx', ['--no-install', 'wrangler', 'whoami']);
    if (fallback.status === 0) {
      ids = parseWranglerWhoAmIAccountIds(`${fallback.stdout || ''}\n${fallback.stderr || ''}`);
    }
  }

  if (ids.length === 0) {
    throw new Error('Wrangler whoami did not expose a verifiable Account ID. Refusing to inspect or mutate Cloudflare resources.');
  }
  const expected = expectedAccountId?.trim().toLowerCase();
  if (expected && !ids.includes(expected)) {
    throw new Error(`Authenticated Wrangler account does not match the intended Cloudflare account ${expected}.`);
  }
  if (!expected && ids.length !== 1) {
    throw new Error('Multiple Cloudflare accounts were reported by Wrangler. Set CLOUDFLARE_ACCOUNT_ID to select the intended account explicitly.');
  }
  return expected || ids[0];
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
      `Failed to query Cloudflare D1 databases via Wrangler (${d1ListRes.stderr || 'authentication required'}).`
    );
  }
  if (!Array.isArray(d1ListRes.data)) {
    throw new Error(
      'Wrangler returned non-array JSON for Cloudflare D1 databases; refusing to continue with unverified resource state.'
    );
  }

  // Wrangler 4.x `kv namespace list` writes JSON directly to stdout without a `--json` flag.
  const kvRawRes = runCli('bunx', ['--no-install', 'wrangler', 'kv', 'namespace', 'list']);
  if (kvRawRes.status !== 0) {
    const errDetail = (kvRawRes.stderr || kvRawRes.stdout || '').trim();
    throw new Error(
      `Failed to query Cloudflare KV namespaces via Wrangler (${errDetail || 'authentication required'}).`
    );
  }

  const kvNamespaces = parseWranglerKvNamespaceListOutput(kvRawRes.stdout || '');

  return {
    d1Databases: d1ListRes.data,
    kvNamespaces,
  };
}

function fetchRemoteR2Inventory(bucketNames: string[]): {
  capabilityEnabled: boolean;
  buckets: CloudflareR2Record[];
  error?: string;
} {
  const resolved = resolveCliInvocation('bunx', ['--no-install', 'wrangler', 'r2', 'bucket', 'list']);
  const res = spawnSync(resolved.cmd, resolved.args, {
    encoding: 'utf8',
    shell: false,
  });
  const combined = `${res.stdout || ''}\n${res.stderr || ''}`.trim();
  if (res.status !== 0) {
    if (isR2NotEnabledError(combined)) {
      return { capabilityEnabled: false, buckets: [], error: combined };
    }
    throw new Error(
      `Failed to query Cloudflare R2 buckets via Wrangler (${combined || 'authentication or R2 permission required'}).`
    );
  }

  const buckets = parseWranglerR2BucketListOutput(res.stdout || '');
  const seen = new Set(buckets.map((b) => b.name));

  // Verify any configured bucket absent from list text via structured `r2 bucket info <name> --json`
  for (const name of bucketNames) {
    if (seen.has(name)) continue;
    const infoRes = runJsonCommand<{ name?: string; creation_date?: string }>('bunx', [
      '--no-install',
      'wrangler',
      'r2',
      'bucket',
      'info',
      name,
      '--json',
    ]);
    if (infoRes.ok && infoRes.data?.name) {
      buckets.push({ name: infoRes.data.name, creation_date: infoRes.data.creation_date });
      seen.add(infoRes.data.name);
    } else if (isR2NotEnabledError(infoRes.stderr)) {
      return { capabilityEnabled: false, buckets, error: infoRes.stderr };
    }
  }

  return { capabilityEnabled: true, buckets };
}

function runProvisionCommand(command: string, args: string[]): { ok: boolean; output: string } {
  const resolved = resolveCliInvocation(command, args);
  const res = spawnSync(resolved.cmd, resolved.args, {
    encoding: 'utf8',
    shell: false,
  });
  const combined = `${res.stdout || ''}\n${res.stderr || ''}`.trim();
  return { ok: res.status === 0, output: combined };
}

function autoCreateMissingCloudflareResources(params: {
  env: DeployEnvironment;
  missingD1Name: string | null;
  missingKvTitle: string | null;
  missingR2Buckets?: string[];
}): void {
  if (params.missingD1Name) {
    if (params.env === 'production') {
      throw new Error(
        `[production] Automatically creating or replacing production D1 database "${params.missingD1Name}" is forbidden.`
      );
    }
    console.log(`[auto-provision] Creating missing D1 database "${params.missingD1Name}"...`);
    const created = runProvisionCommand('bunx', ['--no-install', 'wrangler', 'd1', 'create', params.missingD1Name]);
    // If a concurrent build created the exact same D1 database simultaneously,
    // re-listing immediately afterward will resolve it if unique or fail closed if ambiguous.
    if (!created.ok && !/already exists|7406/i.test(created.output)) {
      throw new Error(
        `Failed to auto-create D1 database "${params.missingD1Name}": ${redactSecrets(created.output || 'unknown error')}`
      );
    }
    console.log(`[auto-provision] Provisioned D1 database "${params.missingD1Name}".`);
  }

  if (params.missingKvTitle) {
    console.log(`[auto-provision] Creating missing KV namespace "${params.missingKvTitle}"...`);
    const created = runProvisionCommand('bunx', [
      '--no-install',
      'wrangler',
      'kv',
      'namespace',
      'create',
      params.missingKvTitle,
    ]);
    // If another parallel build created the exact same namespace simultaneously ([code: 10014]),
    // re-listing immediately afterward will resolve it if unique or fail closed if ambiguous.
    if (!created.ok && !/10014|already exists/i.test(created.output)) {
      throw new Error(
        `Failed to auto-create KV namespace "${params.missingKvTitle}": ${created.output || 'unknown error'}`
      );
    }
    console.log(`[auto-provision] Provisioned KV namespace "${params.missingKvTitle}".`);
  }

  for (const bucketName of params.missingR2Buckets ?? []) {
    console.log(`[auto-provision] Creating missing R2 bucket "${bucketName}"...`);
    const created = runProvisionCommand('bunx', [
      '--no-install',
      'wrangler',
      'r2',
      'bucket',
      'create',
      bucketName,
    ]);
    if (!created.ok && !/10004|already exists/i.test(created.output)) {
      throw new Error(
        `Failed to auto-create R2 bucket "${bucketName}": ${created.output || 'unknown error'}`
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

export interface PlannedSecretProvision {
  name: string;
  value: string;
  source: 'env' | 'generated' | 'deployed-url';
}

export function extractDeployedWorkerUrl(wranglerOutput: string, workerName?: string | null): string | null {
  const matches = wranglerOutput.match(/https:\/\/[a-z0-9.-]+/gi) || [];
  const normalizedCandidates: string[] = [];
  for (const raw of matches) {
    try {
      const url = new URL(raw);
      if (url.protocol === 'https:') {
        normalizedCandidates.push(url.origin);
      }
    } catch {
      // ignore invalid URL fragments
    }
  }
  if (normalizedCandidates.length === 0) return null;

  if (workerName) {
    const exactWorkersDev = normalizedCandidates.find((u) => {
      const host = new URL(u).hostname.toLowerCase();
      return host.startsWith(`${workerName.toLowerCase()}.`) && host.endsWith('.workers.dev');
    });
    if (exactWorkersDev) return exactWorkersDev;
  }

  const anyWorkersDev = normalizedCandidates.find((u) => new URL(u).hostname.toLowerCase().endsWith('.workers.dev'));
  if (anyWorkersDev) return anyWorkersDev;

  const nonCloudflareApi = normalizedCandidates.find(
    (u) => !['developers.cloudflare.com', 'dash.cloudflare.com', 'api.cloudflare.com'].includes(new URL(u).hostname)
  );
  return nonCloudflareApi || null;
}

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
        `[${input.env}] Missing required Cloudflare Worker secret ENCRYPTION_KEY. Provide ENCRYPTION_KEY in the environment or pass --auto-secrets only for fresh installations.`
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
        `[production] Could not determine canonical APP_URL for Worker secret setup. Pass --app-url=https://your-domain.com or set APP_URL.`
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

function putWorkerSecret(params: {
  name: string;
  value: string;
  env: DeployEnvironment;
  resolvedConfigPath: string | null;
}): void {
  const envArgs = params.env === 'production' ? [] : ['--env', params.env];
  const cfgArgs = params.resolvedConfigPath ? ['--config', params.resolvedConfigPath] : [];
  const resolved = resolveCliInvocation('bunx', [
    '--no-install',
    'wrangler',
    'secret',
    'put',
    params.name,
    ...cfgArgs,
    ...envArgs,
  ]);
  const res = spawnSync(resolved.cmd, resolved.args, {
    input: params.value,
    encoding: 'utf8',
    shell: false,
  });
  if (res.status !== 0) {
    throw new Error(
      `Failed to set Worker secret "${params.name}" for "${params.env}": ${(res.stderr || res.stdout || '').trim() || 'unknown error'}`
    );
  }
}

function listWorkerSecrets(params: {
  env: DeployEnvironment;
  resolvedConfigPath: string | null;
}): { ok: boolean; names: string[]; stderr?: string } {
  const envArgs = params.env === 'production' ? [] : ['--env', params.env];
  const cfgArgs = params.resolvedConfigPath ? ['--config', params.resolvedConfigPath] : [];
  const res = runJsonCommand<Array<{ name: string }>>('bunx', [
    '--no-install',
    'wrangler',
    'secret',
    'list',
    '--format',
    'json',
    ...cfgArgs,
    ...envArgs,
  ]);
  if (!res.ok) {
    return { ok: false, names: [], stderr: res.stderr };
  }
  return {
    ok: true,
    names: Array.isArray(res.data) ? res.data.map((s) => s.name) : [],
  };
}

export async function verifyLiveHealthEndpoint(
  baseUrl: string,
  retryDelaysMs: readonly number[] = [0, 2000, 3500]
): Promise<void> {
  const healthUrl = `${baseUrl.replace(/\/+$/, '')}/api/health`;
  let lastStatus = 0;
  let lastDetail = '';

  for (const waitMs of retryDelaysMs) {
    if (waitMs > 0) {
      await new Promise((resolve) => setTimeout(resolve, waitMs));
    }
    try {
      const res = await fetch(healthUrl, { method: 'GET' });
      lastStatus = res.status;
      if (res.ok) {
        const body = await res.json().catch(() => null);
        const check = validateLiveHealthPayload(body);
        if (check.valid) {
          console.log(
            `[health-check] Verified live deployment healthy & schema-ready: GET ${healthUrl} -> HTTP ${res.status} (${REQUIRED_MIGRATIONS.length}/${REQUIRED_MIGRATIONS.length} migrations)`
          );
          return;
        }
        lastDetail = `HTTP ${res.status} (${check.reason || 'invalid health payload'})`;
      } else {
        lastDetail = `HTTP ${res.status}`;
      }
    } catch (err) {
      lastDetail = err instanceof Error ? err.message : String(err);
    }
  }

  throw new Error(
    `[health-check] Deployment health verification failed for ${healthUrl} after retries (${redactSecrets(lastDetail || `HTTP ${lastStatus}`)}).`
  );
}

async function provisionAndVerifyRequiredSecrets(params: {
  opts: DeployCliOptions;
  resolvedConfig: WranglerEnvironmentConfig;
  resolvedConfigPath: string | null;
  d1Databases: CloudflareD1Record[];
  kvNamespaces: CloudflareKvRecord[];
  deployedWorkerUrl: string | null;
  workerExistedBefore: boolean;
}): Promise<string | null> {
  const secretList = listWorkerSecrets({
    env: params.opts.env,
    resolvedConfigPath: params.resolvedConfigPath,
  });
  if (!secretList.ok) {
    throw new Error(
      `Failed to verify Worker secrets after deployment for "${params.opts.env}": ${secretList.stderr || 'unknown error'}`
    );
  }

  const plan = planOneClickSecrets({
    env: params.opts.env,
    existingSecretNames: secretList.names,
    envVars: process.env,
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
  });
  if (!verifiedList.ok) {
    throw new Error(
      `Failed to confirm provisioned Worker secrets for "${params.opts.env}": ${verifiedList.stderr || 'unknown error'}`
    );
  }

  const finalCheck = validateRemoteResourcesAndSecrets({
    config: params.resolvedConfig,
    expectedAccountId: process.env.CLOUDFLARE_ACCOUNT_ID?.trim() || undefined,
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

function resolveAndVerifyLiveEnvironment(
  opts: DeployCliOptions,
  wranglerTomlPath: string,
  allEnvs: Record<DeployEnvironment, WranglerEnvironmentConfig>
): {
  resolvedConfigPath: string | null;
  resolvedConfig: WranglerEnvironmentConfig;
  d1Databases: CloudflareD1Record[];
  kvNamespaces: CloudflareKvRecord[];
  r2CapabilityEnabled?: boolean;
  r2Buckets?: CloudflareR2Record[];
  workerExistedBefore: boolean;
} {
  const baseEnvConfig = allEnvs[opts.env];
  const targetBindingCheck = validateDatabaseBindingTarget(opts, baseEnvConfig, allEnvs);
  if (!targetBindingCheck.valid) {
    throw new Error(targetBindingCheck.errors.join('\n'));
  }

  verifyAuthenticatedCloudflareAccount(process.env.CLOUDFLARE_ACCOUNT_ID?.trim() || baseEnvConfig.accountId);
  let { d1Databases, kvNamespaces } = fetchRemoteCloudflareInventory();

  let r2Inventory:
    | { capabilityEnabled: boolean; buckets: CloudflareR2Record[]; error?: string }
    | undefined;
  if (opts.mode !== 'migrate' && opts.mode !== 'prepare' && baseEnvConfig.r2Enabled && baseEnvConfig.bucketNames.length > 0) {
    r2Inventory = fetchRemoteR2Inventory(baseEnvConfig.bucketNames);
    if (!r2Inventory.capabilityEnabled) {
      throw new Error(
        `[${opts.env}] Cloudflare R2 is not enabled on the target account (${redactSecrets(r2Inventory.error || 'enable R2 in the Cloudflare Dashboard or remove [[r2_buckets]] from wrangler.toml')}).`
      );
    }
  }

  let resolved = resolveMissingResourceIdsFromRemote({
    config: baseEnvConfig,
    d1Databases,
    kvNamespaces,
    kvTitle: opts.kvTitle,
  });

  if (opts.env === 'production' && resolved.missingD1Name) {
    throw new Error(
      `[production] Refusing to automatically create or replace production D1 database "${resolved.missingD1Name}". Verify CLOUDFLARE_ACCOUNT_ID and existing D1 databases via \`wrangler d1 list\` before retrying.`
    );
  }

  let missingR2Buckets = r2Inventory
    ? baseEnvConfig.bucketNames.filter((name) => !r2Inventory!.buckets.some((b) => b.name === name))
    : [];

  if (opts.autoCreate && opts.mode !== 'migrate' && opts.mode !== 'prepare' && (resolved.missingD1Name || resolved.missingKvTitle || missingR2Buckets.length > 0)) {
    const blockingErrors = resolved.errors.filter(
      (msg) => !msg.startsWith(`[${opts.env}] No existing D1 database`) && !msg.startsWith(`[${opts.env}] No existing KV namespace`)
    );
    if (blockingErrors.length > 0) {
      throw new Error(blockingErrors.join('\n'));
    }

    autoCreateMissingCloudflareResources({
      env: opts.env,
      missingD1Name: resolved.missingD1Name,
      missingKvTitle: resolved.missingKvTitle,
      missingR2Buckets,
    });

    ({ d1Databases, kvNamespaces } = fetchRemoteCloudflareInventory());
    resolved = resolveMissingResourceIdsFromRemote({
      config: baseEnvConfig,
      d1Databases,
      kvNamespaces,
      kvTitle: opts.kvTitle,
    });
    if (missingR2Buckets.length > 0 && baseEnvConfig.r2Enabled && baseEnvConfig.bucketNames.length > 0) {
      r2Inventory = fetchRemoteR2Inventory(baseEnvConfig.bucketNames);
      missingR2Buckets = baseEnvConfig.bucketNames.filter(
        (name) => !r2Inventory!.buckets.some((b) => b.name === name)
      );
    }
  }

  if (resolved.errors.length > 0) {
    throw new Error(resolved.errors.join('\n'));
  }

  if (
    opts.databaseId &&
    resolved.config.databaseId &&
    opts.databaseId.toLowerCase() !== resolved.config.databaseId.toLowerCase()
  ) {
    throw new Error(
      `[${opts.env}] D1 database identity mismatch: expected UUID "${opts.databaseId}", but Cloudflare "${resolved.config.databaseName}" resolved to "${resolved.config.databaseId}".`
    );
  }

  const resolvedEnvs: Record<DeployEnvironment, WranglerEnvironmentConfig> = {
    ...allEnvs,
    [opts.env]: resolved.config,
  };

  const explicitCheck = validateExplicitResourceIds(resolved.config, { requireIds: true });
  if (!explicitCheck.valid) {
    throw new Error(`Cloudflare resource binding validation failed:\n  - ${explicitCheck.errors.join('\n  - ')}`);
  }

  const isolationCheck = validateEnvironmentIsolation(resolvedEnvs);
  if (!isolationCheck.valid) {
    throw new Error(`Environment isolation check failed:\n  - ${isolationCheck.errors.join('\n  - ')}`);
  }

  let resolvedConfigPath: string | null = null;
  if (resolved.resolvedFromRemote) {
    const rawToml = fs.readFileSync(wranglerTomlPath, 'utf8');
    const updatedToml = injectResolvedResourceIdsIntoToml(rawToml, opts.env, {
      databaseId: resolved.config.databaseId,
      kvNamespaceId: resolved.config.kvNamespaceId,
      projectRoot: path.dirname(wranglerTomlPath),
    });
    resolvedConfigPath = path.join(os.tmpdir(), `clareos-wrangler-${opts.env}-${process.pid}.toml`);
    fs.writeFileSync(resolvedConfigPath, updatedToml, 'utf8');
    console.log(
      `[resource-resolve] Bound Cloudflare resources for "${opts.env}" without duplication: ` +
        `D1(${resolved.config.databaseName})=${resolved.config.databaseId}, KV(${opts.kvTitle})=${resolved.config.kvNamespaceId}`
    );
  }

  const secretsList = listWorkerSecrets({ env: opts.env, resolvedConfigPath });
  let workerExistedBefore = true;
  let secretNames: string[] | undefined;
  const deferSecretProvisioning = opts.autoSecrets || opts.mode === 'install';

  if (!secretsList.ok) {
    if (
      isWorkerScriptNotFoundError(secretsList.stderr) &&
      (deferSecretProvisioning || opts.autoCreate || opts.mode === 'upgrade' || opts.mode === 'migrate' || opts.mode === 'prepare')
    ) {
      workerExistedBefore = false;
      console.log(
        `[secret-check] Worker "${resolved.config.workerName || 'clareos'}" is not yet deployed on Cloudflare; required secrets will be automatically provisioned right after initial Worker creation.`
      );
      secretNames = undefined;
    } else {
      if (resolvedConfigPath) fs.rmSync(resolvedConfigPath, { force: true });
      throw new Error(
        `Failed to inspect Worker secrets for "${opts.env}" (${secretsList.stderr || 'secret check failed'}).`
      );
    }
  } else {
    secretNames = deferSecretProvisioning || opts.mode === 'migrate' || opts.mode === 'prepare' ? undefined : secretsList.names;
  }

  const validation = validateRemoteResourcesAndSecrets({
    config: resolved.config,
    expectedAccountId: process.env.CLOUDFLARE_ACCOUNT_ID?.trim() || undefined,
    d1Databases,
    kvNamespaces,
    kvTitle: opts.kvTitle,
    r2CapabilityEnabled: r2Inventory?.capabilityEnabled,
    r2Buckets: r2Inventory?.buckets,
    r2Error: r2Inventory?.error,
    secretNames,
  });

  if (!validation.valid) {
    if (resolvedConfigPath) fs.rmSync(resolvedConfigPath, { force: true });
    throw new Error(validation.errors.join('\n'));
  }

  const r2Summary =
    resolved.config.r2Enabled && resolved.config.bucketNames.length > 0
      ? `, R2 (${resolved.config.bucketNames.join(', ')})`
      : '';
  console.log(
    `[resource-check] Verified D1 (${resolved.config.databaseName} -> ${resolved.config.databaseId}), KV (APP_KV -> ${resolved.config.kvNamespaceId})${r2Summary}${secretNames ? `, and required secret names` : ''} for "${opts.env}".`
  );
  return {
    resolvedConfigPath,
    resolvedConfig: resolved.config,
    d1Databases,
    kvNamespaces,
    r2CapabilityEnabled: r2Inventory?.capabilityEnabled,
    r2Buckets: r2Inventory?.buckets,
    workerExistedBefore,
  };
}

function syncWranglerTomlFromRemote(wranglerTomlPath: string): void {
  const check = inspectWranglerConfig(wranglerTomlPath);
  if (!check.exists) {
    throw new Error('wrangler.toml not found in current working directory.');
  }
  const configuredAccountIds = [...new Set(Object.values(check.environments).map((cfg) => cfg.accountId).filter((id): id is string => Boolean(id)))];
  if (configuredAccountIds.length > 1) throw new Error('Cannot sync Wrangler IDs across multiple configured Cloudflare accounts in one operation.');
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

function printHelp(): void {
  console.log(`ClareOS Deployment & Lifecycle Manager (Bun-first)

Usage:
  bun run deploy:one-click -- [options]
  bun run deploy -- [options]
  bun run deploy:setup -- [options]
  bun run deploy:sync-ids

Options:
  --mode=<mode>         Lifecycle mode: install (default), upgrade, repair, migrate, prepare, reset
  --profile=<profile>   Setup profile: quick (Workers Free compatible, default) or advanced (R2/Queues)
  --env=<env>           Target environment: production (default), staging, preview
  --db-name=<name>      Cloudflare D1 database name (must match wrangler.toml binding for --env)
  --db-id=<uuid>        Expected Cloudflare D1 database UUID (fails closed on identity mismatch)
  --kv-title=<title>    Cloudflare KV namespace title (default: clareos-app-kv)
  --app-url=<origin>    Canonical HTTPS origin for APP_URL secret (defaults to deployed *.workers.dev URL)
  --auto-secrets        Auto-generate/configure missing ENCRYPTION_KEY, SESSION_SECRET & APP_URL after deploy
  --no-auto-secrets     Fail instead of auto-provisioning missing Worker secrets
  --skip-build          Skip running vite build before deploying (when already built in prior step)
  --skip-migrate        Skip applying remote D1 migrations (still enforces post-migration schema verification)
  --approve-migrations  Explicitly authorize the planned remote D1 migration step
  --dry-run             Run local gates + Wrangler dry-run without remote mutations
  --auto-create         Allow automatic creation of missing non-production D1 or KV/R2 resources
  --no-auto-create      Explicitly disable automatic Cloudflare resource creation (default)
  --sync-wrangler       Query existing Cloudflare D1/KV resources and write their IDs into wrangler.toml
  --confirm-reset       Required confirmation flag when running --mode=reset
  --help, -h            Show this help message

Required Production Secrets (auto-configured by \`deploy:one-click\` or set via \`wrangler secret put\`):
  - ENCRYPTION_KEY      32-byte AES-256-GCM master key (e.g. \`openssl rand -base64 32\`)
  - APP_URL             Canonical HTTPS origin (e.g. https://clareos.your-domain.com)
  - SESSION_SECRET      Recommended HMAC-SHA256 session secret
`);
}

function withResolvedConfigArgs(command: string[], resolvedConfigPath: string | null): string[] {
  if (!resolvedConfigPath) return command;
  if (command[0] === 'bunx' && command.includes('wrangler')) {
    return [...command, '--config', resolvedConfigPath];
  }
  return command;
}

export function parseWranglerD1TableNames(output: string): string[] {
  let response: unknown;

  try {
    response = JSON.parse(output);
  } catch {
    throw new Error('Wrangler returned malformed JSON for D1 table inspection.');
  }

  if (!Array.isArray(response) || response.length === 0) {
    throw new Error('Wrangler returned an invalid D1 table-inspection response.');
  }

  const names: string[] = [];
  const seen = new Set<string>();

  for (const result of response) {
    if (
      typeof result !== 'object' ||
      result === null ||
      !('success' in result) ||
      result.success !== true ||
      !('results' in result) ||
      !Array.isArray(result.results)
    ) {
      throw new Error('Wrangler returned an unsuccessful or invalid D1 table-inspection result.');
    }

    for (const row of result.results) {
      if (
        typeof row !== 'object' ||
        row === null ||
        !('name' in row) ||
        typeof row.name !== 'string' ||
        row.name.length === 0
      ) {
        throw new Error('D1 table inspection contains a row without a valid table name.');
      }

      if (seen.has(row.name)) {
        throw new Error(`D1 table inspection contains a duplicate table: ${row.name}`);
      }

      seen.add(row.name);
      names.push(row.name);
    }
  }

  return names;
}

export function validateD1MigrationTableState(
  tables: readonly string[]
): { fresh: boolean } {
  const hasMigrationTable = tables.includes('d1_migrations');
  const applicationTables = tables.filter((name) => name !== 'd1_migrations');

  if (!hasMigrationTable && applicationTables.length > 0) {
    throw new Error(
      `Remote D1 database contains application tables but has no d1_migrations history table (${applicationTables.join(', ')}). Refusing to apply migrations without verified history.`
    );
  }

  return { fresh: !hasMigrationTable };
}

function runD1HistoryQuery(
  baseExecuteCommand: string[],
  runCli: CliRunnerFn
): string {
  const historyCommand = [...baseExecuteCommand];
  const commandIndex = historyCommand.indexOf('--command');
  if (commandIndex < 0 || !historyCommand[commandIndex + 1]) {
    throw new Error('Cannot safely construct the read-only D1 migration-history query.');
  }
  historyCommand[commandIndex + 1] = 'SELECT name FROM d1_migrations ORDER BY id;';

  console.log(`    $ ${historyCommand.join(' ')}`);
  const historyResult = runCli(historyCommand[0], historyCommand.slice(1));
  if (historyResult.stderr) {
    process.stderr.write(redactSecrets(historyResult.stderr));
  }
  if (historyResult.status !== 0) {
    throw new Error(
      `Remote D1 migration-history query failed with exit code ${historyResult.status ?? 'unknown'}.`
    );
  }
  return historyResult.stdout.trim();
}

function runStep(
  step: DeployPlanStep,
  dryRun: boolean,
  resolvedConfigPath: string | null,
  approveMigrations: boolean,
  runCli?: CliRunnerFn,
  stepEnv?: Record<string, string | undefined>
): { output: string; stage5Verified?: { appliedCount: number; tableCount: number } } {
  if (step.id === 'apply-d1-migrations' && !dryRun && !approveMigrations) {
    throw new Error('Blocked remote D1 migration: explicit --approve-migrations approval is required.');
  }

  const effectiveCommand = withResolvedConfigArgs(step.command, resolvedConfigPath);
  const resolved = resolveCliInvocation(effectiveCommand[0], effectiveCommand.slice(1));
  const cmdStr = [resolved.cmd, ...resolved.args].join(' ');
  console.log(`\n==> [${step.id}] ${step.label}`);
  console.log(`    $ ${cmdStr}`);

  if (dryRun && step.id === 'inspect-secrets') {
    console.log('    (skipped remote secret list in --dry-run)');
    return { output: '' };
  }

  if (
    dryRun &&
    (step.id === 'wrangler-whoami' ||
      step.id === 'check-pending-migrations' ||
      step.id === 'apply-d1-migrations' ||
      step.id === 'verify-d1-schema-post-migration')
  ) {
    console.log('    (skipped remote call in --dry-run)');
    return { output: '' };
  }

  if (step.id === 'inspect-secrets') {
    return { output: '' };
  }

  const cliExec: CliRunnerFn =
    runCli ??
    ((command, args) => {
      const inv = resolveCliInvocation(command, args);
      const captureOutput =
        (step.id === 'deploy-worker' ||
          step.id === 'check-pending-migrations' ||
          step.id === 'apply-d1-migrations' ||
          step.id === 'verify-d1-schema-post-migration') &&
        !dryRun;
      const res = spawnSync(inv.cmd, inv.args, {
        stdio: captureOutput ? ['inherit', 'pipe', 'pipe'] : 'inherit',
        encoding: captureOutput ? 'utf8' : undefined,
        env: stepEnv ? { ...process.env, ...stepEnv } : process.env,
        shell: false,
      });
      return {
        status: res.status,
        stdout: typeof res.stdout === 'string' ? res.stdout : '',
        stderr: typeof res.stderr === 'string' ? res.stderr : '',
      };
    });

  const result = cliExec(effectiveCommand[0], effectiveCommand.slice(1));
  const out = result.stdout || '';
  const err = result.stderr || '';

  if (step.id === 'deploy-worker' || step.id === 'apply-d1-migrations') {
    if (out) process.stdout.write(redactSecrets(out));
    if (err) process.stderr.write(redactSecrets(err));
  } else if (err) {
    process.stderr.write(redactSecrets(err));
  }

  const captured = step.id === 'deploy-worker' ? `${out}\n${err}`.trim() : out.trim();

  if (step.id === 'wrangler-dry-run' || (dryRun && step.id === 'deploy-worker')) {
    fs.rmSync('/tmp/clareos-wrangler-dry-run', { recursive: true, force: true });
  }

  if (result.status !== 0) {
    throw new Error(
      `Step "${step.id}" failed with exit code ${result.status ?? 'unknown'}${err ? `: ${redactSecrets(err.trim().slice(0, 400))}` : ''}`
    );
  }

  if (step.id === 'check-pending-migrations') {
    const tables = parseWranglerD1TableNames(captured);
    const migrationTableState = validateD1MigrationTableState(tables);

    if (migrationTableState.fresh) {
      console.log(
        `    [pending-migrations] Fresh database: 0/${REQUIRED_MIGRATIONS.length} applied; ${REQUIRED_MIGRATIONS.length} pending (${REQUIRED_MIGRATIONS[0]} .. ${REQUIRED_MIGRATIONS[REQUIRED_MIGRATIONS.length - 1]}).`
      );
      return { output: captured };
    }

    const historyOutput = runD1HistoryQuery(effectiveCommand, cliExec);
    const appliedMigrations = validateWranglerD1MigrationHistory(historyOutput);
    const { pending } = computePendingMigrations(appliedMigrations);
    console.log(
      `    [pending-migrations] ${appliedMigrations.length}/${REQUIRED_MIGRATIONS.length} applied in canonical order; ${pending.length} pending${pending.length > 0 ? ` (${pending.join(', ')})` : ' (up to date)'}.`
    );
  }

  if (step.id === 'verify-d1-schema-post-migration') {
    const tables = parseWranglerD1TableNames(captured);
    if (!tables.includes('d1_migrations')) {
      validatePostMigrationSchemaState({ tables });
    }
    const historyOutput = runD1HistoryQuery(effectiveCommand, cliExec);
    const verified = validatePostMigrationSchemaState({
      tables,
      migrationHistoryOutput: historyOutput,
    });
    console.log(
      `    [schema-verify] Confirmed ${verified.appliedCount}/${REQUIRED_MIGRATIONS.length} applied migrations and ${verified.tableCount} tables; 0 pending. Worker deploy unlocked.`
    );
    return { output: captured, stage5Verified: verified };
  }

  return { output: captured };
}

export async function executeDeployPlan(params: {
  opts: DeployCliOptions;
  plan: DeployPlanStep[];
  targetEnvConfig: WranglerEnvironmentConfig;
  resolveEnvironmentFn: () => ReturnType<typeof resolveAndVerifyLiveEnvironment>;
  runCli?: CliRunnerFn;
  provisionSecretsFn?: typeof provisionAndVerifyRequiredSecrets;
  verifyHealthFn?: (baseUrl: string) => Promise<void>;
  envVars?: Record<string, string | undefined>;
}): Promise<{ deployedWorkerUrl: string | null }> {
  const { opts, plan, targetEnvConfig, resolveEnvironmentFn, runCli } = params;
  const authCheck = validateProductionWorkflowAuthorization(opts, params.envVars ?? process.env);
  if (!authCheck.valid) {
    throw new Error(authCheck.errors.join('\n'));
  }

  const provisionSecretsFn = params.provisionSecretsFn ?? provisionAndVerifyRequiredSecrets;
  const verifyHealthFn = params.verifyHealthFn ?? ((url: string) => verifyLiveHealthEndpoint(url));

  let liveContext: ReturnType<typeof resolveAndVerifyLiveEnvironment> | null = null;
  let deployedWorkerUrl: string | null = null;
  let stage5Proof: { appliedCount: number; tableCount: number } | null = null;
  let stage5ProofPath: string | null = null;

  try {
    for (const step of plan) {
      if (step.id === 'inspect-secrets' && !opts.dryRun) {
        console.log(`\n==> [${step.id}] ${step.label}`);
        liveContext = resolveEnvironmentFn();
        continue;
      }

      let stepEnv: Record<string, string | undefined> | undefined;
      if (step.id === 'wrangler-dry-run' || (opts.dryRun && step.id === 'deploy-worker')) {
        stepEnv = { CLAREOS_WRANGLER_DRY_RUN: '1' };
      } else if (step.id === 'deploy-worker' && !opts.dryRun) {
        if (!stage5Proof || stage5Proof.appliedCount < REQUIRED_MIGRATIONS.length) {
          throw new Error(
            'Blocked Worker deploy: Stage 5 post-migration D1 schema verification has not succeeded.'
          );
        }
        const proofToken = crypto.randomUUID();
        stage5ProofPath = path.join(os.tmpdir(), `clareos-stage5-proof-${crypto.randomUUID()}.json`);
        fs.writeFileSync(
          stage5ProofPath,
          JSON.stringify({
            token: proofToken,
            appliedMigrations: stage5Proof.appliedCount,
            tableCount: stage5Proof.tableCount,
            env: opts.env,
            databaseName: liveContext?.resolvedConfig.databaseName ?? targetEnvConfig.databaseName,
            verifiedAtMs: Date.now(),
          }),
          { encoding: 'utf8', mode: 0o600 }
        );
        stepEnv = {
          CLAREOS_STAGE5_PROOF_FILE: stage5ProofPath,
          CLAREOS_STAGE5_PROOF_TOKEN: proofToken,
        };
      }

      const stepRes = runStep(
        step,
        opts.dryRun,
        liveContext?.resolvedConfigPath ?? null,
        opts.approveMigrations,
        runCli,
        stepEnv
      );
      if (stepRes.stage5Verified) {
        stage5Proof = stepRes.stage5Verified;
      }
      if (step.id === 'deploy-worker' && !opts.dryRun) {
        deployedWorkerUrl = extractDeployedWorkerUrl(
          stepRes.output,
          liveContext?.resolvedConfig.workerName ?? targetEnvConfig.workerName
        );
      }
    }

    if (!opts.dryRun && liveContext && plan.some((s) => s.id === 'deploy-worker')) {
      let verifiedUrl: string | null = null;
      if (opts.autoSecrets || !liveContext.workerExistedBefore || opts.mode === 'install') {
        verifiedUrl = await provisionSecretsFn({
          opts,
          resolvedConfig: liveContext.resolvedConfig,
          resolvedConfigPath: liveContext.resolvedConfigPath,
          d1Databases: liveContext.d1Databases,
          kvNamespaces: liveContext.kvNamespaces,
          deployedWorkerUrl,
          workerExistedBefore: liveContext.workerExistedBefore,
        });
      }
      verifiedUrl =
        verifiedUrl ||
        opts.appUrl ||
        process.env.APP_URL?.trim() ||
        process.env.WORKERS_CI_URL?.trim() ||
        deployedWorkerUrl;
      if (!verifiedUrl) {
        throw new Error('[health-check] Cannot determine a verified deployment URL. Supply --app-url=https://... or APP_URL; refusing to report deployment success without a live health probe.');
      }
      if (opts.env === 'production' && new URL(verifiedUrl).protocol !== 'https:') {
        throw new Error('[health-check] Production health-check URL must use HTTPS.');
      }
      await verifyHealthFn(verifiedUrl);
    }
  } finally {
    if (stage5ProofPath) {
      fs.rmSync(stage5ProofPath, { force: true });
    }
    if (liveContext?.resolvedConfigPath) {
      fs.rmSync(liveContext.resolvedConfigPath, { force: true });
    }
  }

  return { deployedWorkerUrl };
}

interface DeployLockHandle { path: string; token: string; }
function acquireDeployLock(): DeployLockHandle {
  const key = crypto.createHash('sha256').update(path.resolve(process.cwd())).digest('hex').slice(0, 16);
  const lockPath = path.join(os.tmpdir(), `clareos-deploy-${key}.lock`);
  const token = crypto.randomUUID();
  const payload = JSON.stringify({ token, pid: process.pid, createdAt: new Date().toISOString(), cwd: path.resolve(process.cwd()) });
  try {
    const fd = fs.openSync(lockPath, 'wx', 0o600);
    try { fs.writeFileSync(fd, payload, 'utf8'); fs.fsyncSync(fd); } finally { fs.closeSync(fd); }
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code === 'EEXIST') {
      let owner = 'unknown owner';
      try {
        const parsed = JSON.parse(fs.readFileSync(lockPath, 'utf8')) as { pid?: number; createdAt?: string };
        owner = `pid=${parsed.pid ?? 'unknown'}, createdAt=${parsed.createdAt ?? 'unknown'}`;
      } catch { owner = 'lock file is unreadable/corrupt'; }
      throw new Error(`Another ClareOS deployment may be active (${owner}). Refusing concurrent execution. Inspect and remove ${lockPath} manually only after confirming no deployment is running.`);
    }
    throw err;
  }
  return { path: lockPath, token };
}
function releaseDeployLock(lock: DeployLockHandle): void {
  try {
    const current = JSON.parse(fs.readFileSync(lock.path, 'utf8')) as { token?: string };
    if (current.token !== lock.token) {
      console.error('[deploy-lock] Lock ownership changed; refusing to remove another process lock.');
      return;
    }
    fs.unlinkSync(lock.path);
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code !== 'ENOENT') {
      console.error(`[deploy-lock] Could not release lock safely: ${err instanceof Error ? err.message : String(err)}`);
    }
  }
}

async function main(): Promise<void> {
  const opts = parseDeployArgs(process.argv.slice(2));
  if (opts.help) {
    printHelp();
    return;
  }
  if (!opts.dryRun && !opts.skipMigrate && !opts.approveMigrations && opts.mode !== 'prepare') {
    throw new Error('Remote D1 migrations require explicit --approve-migrations approval, or use --skip-migrate.');
  }
  const workflowAuth = validateProductionWorkflowAuthorization(opts, process.env);
  if (!workflowAuth.valid) {
    throw new Error(workflowAuth.errors.join('\n'));
  }

  const wranglerTomlPath = path.resolve(process.cwd(), 'wrangler.toml');
  const deployLock = acquireDeployLock();
  try {
    if (opts.syncWrangler) {
      syncWranglerTomlFromRemote(wranglerTomlPath);
      return;
    }

    const wranglerCheck = inspectWranglerConfig(wranglerTomlPath);
    if (!wranglerCheck.exists) {
      throw new Error('wrangler.toml not found in current working directory.');
    }

    const targetEnvConfig = wranglerCheck.environments[opts.env];
    const targetBindingCheck = validateDatabaseBindingTarget(opts, targetEnvConfig, wranglerCheck.environments);
    if (!targetBindingCheck.valid) {
      throw new Error(targetBindingCheck.errors.join('\n'));
    }

    const isolation = validateEnvironmentIsolation(wranglerCheck.environments);
    if (!isolation.valid) {
      throw new Error(`Environment isolation check failed:\n  - ${isolation.errors.join('\n  - ')}`);
    }

    const idValidation = validateExplicitResourceIds(targetEnvConfig, {
      requireIds: false,
    });

    console.log('ClareOS Deployment Inspection:');
    console.log(`  Environment: ${opts.env}`);
    console.log(`  Mode:        ${opts.mode}`);
    console.log(`  Profile:     ${opts.profile}`);
    console.log(
      `  D1 Binding:  ${targetEnvConfig.hasD1 ? `configured (${targetEnvConfig.databaseName || opts.databaseName}, id=${opts.databaseId || targetEnvConfig.databaseId || 'RESOLVE_AT_DEPLOY'})` : 'MISSING'}`
    );
    console.log(
      `  KV Binding:  ${targetEnvConfig.hasKv ? `configured (APP_KV, id=${targetEnvConfig.kvNamespaceId || 'RESOLVE_AT_DEPLOY'})` : 'MISSING'}`
    );
    console.log(`  R2 Storage:  ${targetEnvConfig.r2Enabled ? 'enabled (SOURCE_BUCKET)' : 'optional (D1/KV durable fallback active)'}`);
    console.log(`  Queues:      ${targetEnvConfig.queuesEnabled ? 'enabled (DEPLOY_QUEUE)' : 'optional (ctx.waitUntil background mode active)'}`);
    console.log(`  Broker:      CLAREOS_BROKER_ENABLED=${targetEnvConfig.vars.CLAREOS_BROKER_ENABLED ?? 'false'}`);

    for (const w of idValidation.warnings) {
      console.warn(`[warn] ${w}`);
    }
    if (!idValidation.valid) {
      throw new Error(`Cloudflare resource binding validation failed:\n  - ${idValidation.errors.join('\n  - ')}`);
    }

    if (opts.profile === 'advanced' && (!targetEnvConfig.r2Enabled || !targetEnvConfig.queuesEnabled)) {
      console.log(
        '\n[note] Advanced profile selected: uncomment [[r2_buckets]] and [[queues]] in wrangler.toml when targeting Workers Paid.'
      );
    }

    const plan = buildDeployPlan(opts);
    await executeDeployPlan({
      opts,
      plan,
      targetEnvConfig,
      resolveEnvironmentFn: () => resolveAndVerifyLiveEnvironment(opts, wranglerTomlPath, wranglerCheck.environments),
    });

    console.log(`\n[clareos deploy] Completed successfully (${opts.env}, mode=${opts.mode}).`);
  } finally {
    releaseDeployLock(deployLock);
  }
}

export { main as runCloudflareDeployCli };

const isDirectEntry =
  typeof process !== 'undefined' &&
  Boolean(process.argv[1]) &&
  path.resolve(process.argv[1]).endsWith('cloudflare-deploy.ts');

if (isDirectEntry) {
  main().catch((err) => {
    const msg = err instanceof Error ? err.message : String(err);
    console.error(`[clareos deploy] Error: ${redactSecrets(msg)}`);
    process.exit(1);
  });
}

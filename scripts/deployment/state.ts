import fs from 'node:fs';
import path from 'node:path';
import { redactSecrets } from '../../src/worker/crypto';
import type { CloudflareD1Record, CloudflareKvRecord } from './resources';
import type { DeployEnvironment } from './validation';

export type DeployStepKey =
  | 'auth_and_discovery'
  | 'provisioning'
  | 'migrations'
  | 'verification'
  | 'deploy'
  | 'secrets'
  | 'health';

export interface DeploymentStateRecord {
  version: 1;
  env: DeployEnvironment;
  accountId: string | null;
  workerName: string | null;
  databaseName: string | null;
  databaseId: string | null;
  kvNamespaceId: string | null;
  r2FallbackActive: boolean;
  completedSteps: DeployStepKey[];
  lastStep: DeployStepKey | null;
  lastError: string | null;
  deployedUrl: string | null;
  updatedAt: string;
}

export function getDeployStateFilePath(rootDir: string, env: DeployEnvironment): string {
  return path.resolve(rootDir, '.data', `deploy-state-${env}.json`);
}

export function createInitialDeploymentState(params: {
  env: DeployEnvironment;
  workerName?: string | null;
  databaseName?: string | null;
}): DeploymentStateRecord {
  return {
    version: 1,
    env: params.env,
    accountId: null,
    workerName: params.workerName ?? null,
    databaseName: params.databaseName ?? null,
    databaseId: null,
    kvNamespaceId: null,
    r2FallbackActive: false,
    completedSteps: [],
    lastStep: null,
    lastError: null,
    deployedUrl: null,
    updatedAt: new Date().toISOString(),
  };
}

export function loadDeploymentState(statePath: string): DeploymentStateRecord | null {
  try {
    if (!fs.existsSync(statePath)) return null;
    const raw = fs.readFileSync(statePath, 'utf8');
    const parsed = JSON.parse(raw) as Partial<DeploymentStateRecord>;
    if (
      !parsed ||
      typeof parsed !== 'object' ||
      parsed.version !== 1 ||
      (parsed.env !== 'production' && parsed.env !== 'staging' && parsed.env !== 'preview')
    ) {
      return null;
    }
    return {
      version: 1,
      env: parsed.env,
      accountId: typeof parsed.accountId === 'string' ? parsed.accountId : null,
      workerName: typeof parsed.workerName === 'string' ? parsed.workerName : null,
      databaseName: typeof parsed.databaseName === 'string' ? parsed.databaseName : null,
      databaseId: typeof parsed.databaseId === 'string' ? parsed.databaseId : null,
      kvNamespaceId: typeof parsed.kvNamespaceId === 'string' ? parsed.kvNamespaceId : null,
      r2FallbackActive: Boolean(parsed.r2FallbackActive),
      completedSteps: Array.isArray(parsed.completedSteps)
        ? (parsed.completedSteps.filter((s): s is DeployStepKey => typeof s === 'string') as DeployStepKey[])
        : [],
      lastStep: typeof parsed.lastStep === 'string' ? (parsed.lastStep as DeployStepKey) : null,
      lastError: typeof parsed.lastError === 'string' ? redactSecrets(parsed.lastError) : null,
      deployedUrl: typeof parsed.deployedUrl === 'string' ? redactSecrets(parsed.deployedUrl) : null,
      updatedAt: typeof parsed.updatedAt === 'string' ? parsed.updatedAt : new Date().toISOString(),
    };
  } catch {
    return null;
  }
}

export function saveDeploymentState(statePath: string, state: DeploymentStateRecord): void {
  const dir = path.dirname(statePath);
  fs.mkdirSync(dir, { recursive: true, mode: 0o700 });

  // Strict non-secret allowlist only
  const sanitized: DeploymentStateRecord = {
    version: 1,
    env: state.env,
    accountId: state.accountId ? state.accountId.trim() : null,
    workerName: state.workerName ? state.workerName.trim() : null,
    databaseName: state.databaseName ? state.databaseName.trim() : null,
    databaseId: state.databaseId ? state.databaseId.trim() : null,
    kvNamespaceId: state.kvNamespaceId ? state.kvNamespaceId.trim() : null,
    r2FallbackActive: Boolean(state.r2FallbackActive),
    completedSteps: [...new Set(state.completedSteps)],
    lastStep: state.lastStep,
    lastError: state.lastError ? redactSecrets(state.lastError).slice(0, 600) : null,
    deployedUrl: state.deployedUrl ? redactSecrets(state.deployedUrl) : null,
    updatedAt: new Date().toISOString(),
  };

  const tmpPath = `${statePath}.${process.pid}.tmp`;
  fs.writeFileSync(tmpPath, JSON.stringify(sanitized, null, 2) + '\n', { encoding: 'utf8', mode: 0o600 });
  fs.renameSync(tmpPath, statePath);
}

export function clearDeploymentState(statePath: string): void {
  try {
    fs.rmSync(statePath, { force: true });
  } catch {
    // Ignore cleanup errors for state file
  }
}

export function reconcileDeploymentStateWithLive(
  saved: DeploymentStateRecord | null,
  live: {
    env: DeployEnvironment;
    accountId: string;
    d1Databases: CloudflareD1Record[];
    kvNamespaces: CloudflareKvRecord[];
  }
): {
  resumed: boolean;
  discardedReason: string | null;
  verifiedDatabaseId: string | null;
  verifiedKvNamespaceId: string | null;
} {
  if (!saved) {
    return {
      resumed: false,
      discardedReason: null,
      verifiedDatabaseId: null,
      verifiedKvNamespaceId: null,
    };
  }
  if (saved.env !== live.env) {
    return {
      resumed: false,
      discardedReason: `Saved state environment "${saved.env}" does not match target "${live.env}".`,
      verifiedDatabaseId: null,
      verifiedKvNamespaceId: null,
    };
  }
  if (saved.accountId && saved.accountId.toLowerCase() !== live.accountId.toLowerCase()) {
    return {
      resumed: false,
      discardedReason: `Saved state account (${saved.accountId}) differs from authenticated account (${live.accountId}).`,
      verifiedDatabaseId: null,
      verifiedKvNamespaceId: null,
    };
  }

  const dbMatch = saved.databaseId
    ? live.d1Databases.find((d) => d.uuid.toLowerCase() === saved.databaseId!.toLowerCase())
    : null;
  const kvMatch = saved.kvNamespaceId
    ? live.kvNamespaces.find((k) => k.id.toLowerCase() === saved.kvNamespaceId!.toLowerCase())
    : null;

  if (saved.databaseId && !dbMatch) {
    return {
      resumed: false,
      discardedReason: `Previously recorded D1 ID ${saved.databaseId} was not found in live Cloudflare account inventory.`,
      verifiedDatabaseId: null,
      verifiedKvNamespaceId: null,
    };
  }
  if (saved.kvNamespaceId && !kvMatch) {
    return {
      resumed: false,
      discardedReason: `Previously recorded KV ID ${saved.kvNamespaceId} was not found in live Cloudflare account inventory.`,
      verifiedDatabaseId: dbMatch?.uuid ?? null,
      verifiedKvNamespaceId: null,
    };
  }

  return {
    resumed: true,
    discardedReason: null,
    verifiedDatabaseId: dbMatch?.uuid ?? null,
    verifiedKvNamespaceId: kvMatch?.id ?? null,
  };
}

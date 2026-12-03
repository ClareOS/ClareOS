import { spawnSync } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';
import { pathToFileURL } from 'node:url';
import { LocalD1Database } from '../src/runtime/d1-sqlite';
import { REQUIRED_MIGRATIONS } from '../src/worker/d1-bootstrap';
import { inspectWranglerConfig } from './deployment/configuration';
import {
  type DeployEnvironment,
  parseDeployArgs,
  resolveCliInvocation,
  resolveLocalBin,
  validateDatabaseBindingTarget,
  validateEnvironmentIsolation,
} from './deployment/validation';
import { auditInstallationIndependence, verifyMigrations } from './one-click-deploy';

export interface WranglerStructuralReport {
  valid: boolean;
  environments: DeployEnvironment[];
  errors: string[];
}

export interface LocalD1ValidationReport {
  valid: boolean;
  appliedCount: number;
  tableCount: number;
  errors: string[];
}

export interface BuildArtifactManifest {
  generatedAt: string;
  accountIndependent: boolean;
  frontendDir: string;
  frontendIndexExists: boolean;
  workerBundlePath: string;
  workerBundleBytes: number;
  migrationCount: number;
  wranglerValidated: boolean;
  localD1Validated: boolean;
}

const REQUIRED_RUNTIME_TABLES = [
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

export function validateWranglerStructure(rootDir: string = process.cwd()): WranglerStructuralReport {
  const errors: string[] = [];
  const wranglerPath = path.join(rootDir, 'wrangler.toml');
  const inspection = inspectWranglerConfig(wranglerPath);

  if (!inspection.exists) {
    return {
      valid: false,
      environments: [],
      errors: ['wrangler.toml not found in repository root.'],
    };
  }

  const rawToml = fs.readFileSync(wranglerPath, 'utf8');
  if (!/\[build\]\s*\n\s*command\s*=\s*"npm run build:wrangler"/.test(rawToml)) {
    errors.push('wrangler.toml [build] must declare command = "npm run build:wrangler".');
  }
  if (!rawToml.includes('/api/*') || !rawToml.includes('/_proxy-gateway/*')) {
    errors.push('wrangler.toml [assets].run_worker_first must include "/api/*" and "/_proxy-gateway/*".');
  }
  if (!inspection.environments.production.keepVars) {
    errors.push(
      'wrangler.toml must set keep_vars = true so Cloudflare Dashboard plaintext variables are preserved across deploys.'
    );
  }

  const isolation = validateEnvironmentIsolation(inspection.environments);
  if (!isolation.valid) {
    errors.push(...isolation.errors);
  }

  const independence = auditInstallationIndependence(rootDir);
  if (!independence.ok) {
    errors.push(...independence.findings);
  }

  const envs: DeployEnvironment[] = ['production', 'staging', 'preview'];
  for (const envName of envs) {
    const cfg = inspection.environments[envName];
    const bindingCheck = validateDatabaseBindingTarget(
      parseDeployArgs([`--env=${envName}`]),
      cfg,
      inspection.environments
    );
    if (!bindingCheck.valid) {
      errors.push(...bindingCheck.errors);
    }
    if (cfg.vars.ALLOW_AUTO_ENCRYPTION_KEY !== 'false') {
      errors.push(`[${envName}] wrangler.toml must set ALLOW_AUTO_ENCRYPTION_KEY="false".`);
    }
    if (cfg.vars.CLAREOS_BROKER_ENABLED !== 'false') {
      errors.push(`[${envName}] wrangler.toml must set CLAREOS_BROKER_ENABLED="false".`);
    }
    if (cfg.vars.CLAREOS_ALLOW_ENV_INSTALLATION_FALLBACK !== 'false') {
      errors.push(`[${envName}] wrangler.toml must set CLAREOS_ALLOW_ENV_INSTALLATION_FALLBACK="false".`);
    }
    if (Object.prototype.hasOwnProperty.call(cfg.vars, 'ENCRYPTION_KEY_VERSION')) {
      errors.push(
        `[${envName}] wrangler.toml must not hardcode ENCRYPTION_KEY_VERSION in [vars]; manage key version via Dashboard or GitHub sync so rotation tags (e.g. v2) persist across rebuilds.`
      );
    }
  }

  return {
    valid: errors.length === 0,
    environments: envs,
    errors,
  };
}

export async function validateLocalD1Migrations(rootDir: string = process.cwd()): Promise<LocalD1ValidationReport> {
  const errors: string[] = [];
  const migrationsDir = path.join(rootDir, 'migrations');
  const manifestCheck = verifyMigrations(migrationsDir);
  if (!manifestCheck.ok) {
    return {
      valid: false,
      appliedCount: 0,
      tableCount: 0,
      errors: [manifestCheck.detail],
    };
  }

  const db = new LocalD1Database(':memory:');
  try {
    db.applyMigrations(migrationsDir);
    const appliedRows = db.raw
      .prepare(`SELECT name FROM _wm_migrations WHERE status = 'applied' ORDER BY name`)
      .all() as Array<{ name: string }>;
    const appliedNames = appliedRows.map((row) => row.name);
    const missingMigrations = REQUIRED_MIGRATIONS.filter((m) => !appliedNames.includes(m));
    if (missingMigrations.length > 0) {
      errors.push(`Local D1 failed to apply migrations: ${missingMigrations.join(', ')}`);
    }

    const tableRows = db.raw
      .prepare(`SELECT name FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%' ORDER BY name`)
      .all() as Array<{ name: string }>;
    const tableSet = new Set(tableRows.map((row) => row.name));
    const missingTables = REQUIRED_RUNTIME_TABLES.filter((table) => !tableSet.has(table));
    if (missingTables.length > 0) {
      errors.push(`Local D1 missing required core table(s): ${missingTables.join(', ')}`);
    }

    return {
      valid: errors.length === 0,
      appliedCount: appliedNames.length,
      tableCount: tableSet.size,
      errors,
    };
  } finally {
    db.raw.close();
  }
}

export function createCredentialFreeEnv(baseEnv: NodeJS.ProcessEnv = process.env): NodeJS.ProcessEnv {
  const sanitized: NodeJS.ProcessEnv = { ...baseEnv };
  delete sanitized.CLOUDFLARE_API_TOKEN;
  delete sanitized.CLOUDFLARE_ACCOUNT_ID;
  delete sanitized.CF_API_TOKEN;
  delete sanitized.CF_ACCOUNT_ID;
  return sanitized;
}

function runCredentialFreeCommand(
  cmd: string,
  args: string[],
  options: { cwd: string; extraEnv?: Record<string, string | undefined> }
): void {
  const env = {
    ...createCredentialFreeEnv(process.env),
    ...(options.extraEnv ?? {}),
  };
  const res = spawnSync(cmd, args, {
    cwd: options.cwd,
    env,
    stdio: 'inherit',
    shell: false,
  });
  if (res.status !== 0) {
    throw new Error(`Command failed (${cmd} ${args.join(' ')}): exit code ${res.status ?? 'unknown'}`);
  }
}

export function compileWorkerBundle(rootDir: string = process.cwd()): {
  bundlePath: string;
  bundleBytes: number;
} {
  const outDir = path.join(rootDir, 'build', 'worker');
  fs.rmSync(outDir, { recursive: true, force: true });
  fs.mkdirSync(outDir, { recursive: true });

  const inv = resolveCliInvocation('wrangler', [
    'deploy',
    '--dry-run',
    '--outdir',
    outDir,
  ]);
  runCredentialFreeCommand(inv.cmd, inv.args, {
    cwd: rootDir,
    extraEnv: { CLAREOS_WRANGLER_DRY_RUN: '1', CLOUDFLARE_ENV: '' },
  });

  // Strip sourcemaps from generated build artifacts to prevent accidental leakage
  for (const entry of fs.readdirSync(outDir, { withFileTypes: true })) {
    if (entry.isFile() && entry.name.endsWith('.map')) {
      fs.rmSync(path.join(outDir, entry.name), { force: true });
    }
  }

  const bundlePath = path.join(outDir, 'cloudflare-entry.js');
  if (!fs.existsSync(bundlePath)) {
    throw new Error(`Worker bundle was not generated at ${bundlePath}`);
  }
  const stat = fs.statSync(bundlePath);
  if (stat.size <= 0) {
    throw new Error(`Worker bundle at ${bundlePath} is empty.`);
  }

  return {
    bundlePath: path.relative(rootDir, bundlePath),
    bundleBytes: stat.size,
  };
}

export async function runStageABuild(options?: {
  rootDir?: string;
  validateOnly?: boolean;
  workerOnly?: boolean;
}): Promise<{
  wrangler: WranglerStructuralReport;
  localD1: LocalD1ValidationReport;
  manifest: BuildArtifactManifest | null;
}> {
  const rootDir = options?.rootDir ?? process.cwd();

  const wrangler = validateWranglerStructure(rootDir);
  if (!wrangler.valid) {
    throw new Error(`Wrangler structural validation failed:\n  - ${wrangler.errors.join('\n  - ')}`);
  }

  const localD1 = await validateLocalD1Migrations(rootDir);
  if (!localD1.valid) {
    throw new Error(`Local D1 migration validation failed:\n  - ${localD1.errors.join('\n  - ')}`);
  }

  if (options?.validateOnly) {
    console.log(
      `[stage-a:validate] Verified wrangler.toml (${wrangler.environments.join(', ')}) and ${localD1.appliedCount}/${REQUIRED_MIGRATIONS.length} local D1 migrations (${localD1.tableCount} tables) with zero Cloudflare credentials.`
    );
    return { wrangler, localD1, manifest: null };
  }

  if (!options?.workerOnly) {
    const tscBin = resolveLocalBin('tsc', rootDir);
    if (tscBin) {
      runCredentialFreeCommand(tscBin, ['--noEmit'], { cwd: rootDir });
    } else {
      runCredentialFreeCommand('npx', ['--no-install', 'tsc', '--noEmit'], { cwd: rootDir });
    }

    const viteBin = resolveLocalBin('vite', rootDir);
    if (viteBin) {
      runCredentialFreeCommand(viteBin, ['build'], { cwd: rootDir });
    } else {
      runCredentialFreeCommand('npx', ['--no-install', 'vite', 'build'], { cwd: rootDir });
    }
  }

  const worker = compileWorkerBundle(rootDir);
  const frontendIndex = path.join(rootDir, 'dist', 'index.html');
  const frontendIndexExists = fs.existsSync(frontendIndex);
  if (!options?.workerOnly && !frontendIndexExists) {
    throw new Error(`Frontend build artifact missing at ${frontendIndex}`);
  }

  const manifest: BuildArtifactManifest = {
    generatedAt: new Date().toISOString(),
    accountIndependent: true,
    frontendDir: 'dist',
    frontendIndexExists,
    workerBundlePath: worker.bundlePath,
    workerBundleBytes: worker.bundleBytes,
    migrationCount: localD1.appliedCount,
    wranglerValidated: true,
    localD1Validated: true,
  };

  const manifestPath = path.join(rootDir, 'build', 'artifact-manifest.json');
  fs.mkdirSync(path.dirname(manifestPath), { recursive: true });
  fs.writeFileSync(manifestPath, `${JSON.stringify(manifest, null, 2)}\n`, 'utf8');

  console.log(
    `[stage-a:build] Generated account-independent artifacts: dist/index.html + ${manifest.workerBundlePath} (${manifest.workerBundleBytes} bytes) + build/artifact-manifest.json.`
  );

  return { wrangler, localD1, manifest };
}

const isDirectEntry =
  typeof process !== 'undefined' &&
  Boolean(process.argv[1]) &&
  import.meta.url === pathToFileURL(path.resolve(process.argv[1])).href;

if (isDirectEntry) {
  const args = new Set(process.argv.slice(2));
  runStageABuild({
    validateOnly: args.has('--validate-only'),
    workerOnly: args.has('--worker-only'),
  }).catch((err) => {
    console.error('[stage-a:build] Error:', err instanceof Error ? err.message : String(err));
    process.exit(1);
  });
}

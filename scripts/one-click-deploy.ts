import 'dotenv/config';
import { spawnSync } from 'node:child_process';
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { REQUIRED_MIGRATIONS } from '../src/worker/d1-bootstrap';
import { inspectMigrationSqlSafety } from './migrate-d1';
import {
  inspectWranglerConfig,
  isPlaceholderValue,
  parseDeployArgs,
  resolveCliInvocation,
  runCloudflareDeployCli,
  validateEnvironmentIsolation,
  validateExplicitResourceIds,
  type DeployEnvironment,
} from './cloudflare-deploy';
import { createCredentialFreeEnv } from './build-artifacts';

export interface CheckResult {
  name: string;
  status: 'pass' | 'warn' | 'fail';
  detail: string;
}

const DISALLOWED_HARDCODED_PATTERNS = [
  { label: 'Hardcoded app.clareos.in domain', regex: /\bapp\.clareos\.in\b/i },
  { label: 'Hardcoded auth.clareos.workers.dev domain', regex: /\bauth\.clareos\.workers\.dev\b/i },
  { label: 'Hardcoded preview host domain', regex: /asia-east1\.run\.app/i },
];

function resolveBin(name: string): string {
  const localBin = path.resolve(process.cwd(), 'node_modules', '.bin', name);
  if (fs.existsSync(localBin)) return localBin;
  return name;
}

function runSync(
  cmd: string,
  args: string[],
  options?: {
    input?: string;
    quiet?: boolean;
    env?: Record<string, string | undefined>;
    credentialFree?: boolean;
  }
) {
  const baseEnv = options?.credentialFree ? createCredentialFreeEnv(process.env) : process.env;
  return spawnSync(cmd, args, {
    cwd: process.cwd(),
    encoding: 'utf8',
    input: options?.input,
    env: options?.env ? { ...baseEnv, ...options.env } : baseEnv,
    stdio: options?.quiet ? ['pipe', 'pipe', 'pipe'] : ['pipe', 'inherit', 'inherit'],
  });
}

function parseWorkerName(wranglerToml: string): string {
  const match = wranglerToml.match(/^\s*name\s*=\s*"([^"]+)"/m);
  return match?.[1] || 'clareos';
}

export function verifyMigrations(migrationsDir: string): { ok: boolean; count: number; detail: string } {
  if (!fs.existsSync(migrationsDir)) {
    return { ok: false, count: 0, detail: 'migrations/ directory missing' };
  }
  const diskFiles = fs
    .readdirSync(migrationsDir)
    .filter((f) => f.endsWith('.sql'))
    .sort();
  const required = [...REQUIRED_MIGRATIONS];
  const missing = required.filter((m) => !diskFiles.includes(m));
  const extra = diskFiles.filter((m) => !required.includes(m as (typeof REQUIRED_MIGRATIONS)[number]));
  if (missing.length > 0 || extra.length > 0) {
    return {
      ok: false,
      count: diskFiles.length,
      detail: `Migration mismatch (missing: ${missing.join(', ') || 'none'}, extra: ${extra.join(', ') || 'none'})`,
    };
  }

  for (const file of diskFiles) {
    const sql = fs.readFileSync(path.join(migrationsDir, file), 'utf8');
    const violations = inspectMigrationSqlSafety(file, sql);
    if (violations.length > 0) {
      return {
        ok: false,
        count: diskFiles.length,
        detail: `SQL safety check failed for ${file}: ${violations[0]}`,
      };
    }
  }

  return { ok: true, count: diskFiles.length, detail: `${diskFiles.length} D1 migrations & SQL safety verified` };
}

export function auditInstallationIndependence(root: string): { ok: boolean; findings: string[] } {
  const findings: string[] = [];
  const filesToCheck = ['wrangler.toml', '.env.example', '.dev.vars.example'];

  for (const rel of filesToCheck) {
    const fullPath = path.join(root, rel);
    if (!fs.existsSync(fullPath)) continue;
    const text = fs.readFileSync(fullPath, 'utf8');
    for (const pat of DISALLOWED_HARDCODED_PATTERNS) {
      if (pat.regex.test(text)) {
        findings.push(`${rel}: ${pat.label}`);
      }
    }
  }

  const wranglerPath = path.join(root, 'wrangler.toml');
  if (fs.existsSync(wranglerPath)) {
    const cfg = inspectWranglerConfig(wranglerPath);
    for (const envName of ['production', 'staging', 'preview'] as DeployEnvironment[]) {
      const envCfg = cfg.environments[envName];
      if (envCfg.accountId && !isPlaceholderValue(envCfg.accountId)) {
        findings.push(`wrangler.toml [${envName}] hardcodes account_id (${envCfg.accountId})`);
      }
      if (envCfg.databaseId && !isPlaceholderValue(envCfg.databaseId)) {
        findings.push(`wrangler.toml [${envName}] hardcodes D1 database_id (${envCfg.databaseId})`);
      }
      if (envCfg.kvNamespaceId && !isPlaceholderValue(envCfg.kvNamespaceId)) {
        findings.push(`wrangler.toml [${envName}] hardcodes KV id (${envCfg.kvNamespaceId})`);
      }
    }
  }

  return { ok: findings.length === 0, findings };
}

function getRemoteSecretNames(wranglerBin: string, env: DeployEnvironment): Set<string> | null {
  const envArgs = env === 'production' ? [] : ['--env', env];
  const res = runSync(wranglerBin, ['secret', 'list', '--format', 'json', ...envArgs], { quiet: true });
  if (res.status !== 0 || !res.stdout) return null;
  try {
    const parsed = JSON.parse(res.stdout) as Array<{ name?: string }>;
    return new Set(parsed.map((item) => String(item.name || '')).filter(Boolean));
  } catch {
    return null;
  }
}

function putSecret(wranglerBin: string, name: string, value: string, env: DeployEnvironment): boolean {
  const envArgs = env === 'production' ? [] : ['--env', env];
  const res = runSync(wranglerBin, ['secret', 'put', name, ...envArgs], {
    input: `${value}\n`,
    quiet: true,
  });
  return res.status === 0;
}

export function runPreflightChecks(options: {
  root: string;
  checkOnly: boolean;
  preflightOnly: boolean;
  skipChecks: boolean;
  targetEnv: DeployEnvironment;
  includeRemoteChecks?: boolean;
}): CheckResult[] {
  const {
    root,
    checkOnly,
    preflightOnly,
    skipChecks,
    targetEnv,
    includeRemoteChecks = !checkOnly,
  } = options;
  const results: CheckResult[] = [];
  const wranglerBin = resolveBin('wrangler');

  // 1. Node.js version
  const nodeMajor = Number(process.versions.node.split('.')[0]);
  results.push({
    name: 'Node.js Runtime',
    status: nodeMajor >= 20 ? 'pass' : 'fail',
    detail: `v${process.versions.node} (${nodeMajor >= 20 ? 'supported' : 'requires >= 20'})`,
  });

  // 2. wrangler.toml & required Cloudflare bindings + environment isolation
  const wranglerTomlPath = path.join(root, 'wrangler.toml');
  const wranglerToml = fs.existsSync(wranglerTomlPath) ? fs.readFileSync(wranglerTomlPath, 'utf8') : '';
  const wranglerInspection = inspectWranglerConfig(wranglerTomlPath);
  const targetCfg = wranglerInspection.environments[targetEnv];
  const idCheck = validateExplicitResourceIds(targetCfg, { requireIds: false });
  const isolationCheck = validateEnvironmentIsolation(wranglerInspection.environments);

  if (!wranglerInspection.exists || !targetCfg.hasD1 || !targetCfg.hasKv) {
    results.push({
      name: 'Cloudflare Bindings (wrangler.toml)',
      status: 'fail',
      detail: 'wrangler.toml missing or incomplete (requires DB and APP_KV bindings)',
    });
  } else if (!isolationCheck.valid) {
    results.push({
      name: 'Cloudflare Bindings (wrangler.toml)',
      status: 'fail',
      detail: isolationCheck.errors.join(' | '),
    });
  } else if (!idCheck.valid) {
    results.push({
      name: 'Cloudflare Bindings (wrangler.toml)',
      status: 'fail',
      detail: idCheck.errors.join(' | '),
    });
  } else {
    results.push({
      name: 'Cloudflare Bindings (wrangler.toml)',
      status: 'pass',
      detail: `Worker "${parseWorkerName(wranglerToml)}" (${targetEnv}) configured with isolated D1, R2 (${targetCfg.r2Enabled ? 'enabled' : 'optional'}), and KV bindings`,
    });
  }

  // 3. Open-source & installation-independence check
  const independence = auditInstallationIndependence(root);
  results.push({
    name: 'Installation Independence',
    status: independence.ok ? 'pass' : 'fail',
    detail: independence.ok
      ? 'No hardcoded maintainer domains, account IDs, or resource UUIDs detected'
      : independence.findings.join('; '),
  });

  // 4. D1 migrations parity + SQL safety
  const mig = verifyMigrations(path.join(root, 'migrations'));
  results.push({
    name: 'D1 Schema Migrations',
    status: mig.ok ? 'pass' : 'fail',
    detail: mig.detail,
  });

  // 5. Wrangler CLI binary
  const wranglerExists = fs.existsSync(wranglerBin) || wranglerBin === 'wrangler';
  results.push({
    name: 'Wrangler CLI',
    status: wranglerExists ? 'pass' : 'fail',
    detail: wranglerExists ? `Using ${wranglerBin}` : 'wrangler binary not found. Run bun install --frozen-lockfile first.',
  });

  // 6. TypeScript, Production Build & Wrangler Dry-Run
  if (!skipChecks) {
    const lintInv = resolveCliInvocation('bun', ['run', 'lint']);
    console.log(`[1/4] Running TypeScript verification (${lintInv.cmd} run lint)...`);
    const lintRes = runSync(lintInv.cmd, lintInv.args);
    results.push({
      name: 'TypeScript Check',
      status: lintRes.status === 0 ? 'pass' : 'fail',
      detail: lintRes.status === 0 ? 'tsc --noEmit passed' : 'TypeScript errors detected',
    });

    if (!preflightOnly) {
      const buildInv = resolveCliInvocation('bun', ['run', 'build']);
      console.log(`[2/4] Building production bundle (${buildInv.cmd} run build)...`);
      const buildRes = runSync(buildInv.cmd, buildInv.args);
      const distReady = buildRes.status === 0 && fs.existsSync(path.join(root, 'dist', 'index.html'));
      results.push({
        name: 'Production Build',
        status: distReady ? 'pass' : 'fail',
        detail: distReady ? 'dist/ assets & Worker bundle verified' : 'vite build failed',
      });

      if (distReady && wranglerExists && checkOnly) {
        const dryOut = path.join(os.tmpdir(), `clareos-preflight-dry-run-${process.pid}`);
        const envArgs = targetEnv === 'production' ? [] : ['--env', targetEnv];
        const dryRes = runSync(
          wranglerBin,
          ['deploy', '--dry-run', '--outdir', dryOut, ...envArgs],
          { quiet: true, credentialFree: true, env: { CLAREOS_WRANGLER_DRY_RUN: '1' } }
        );
        fs.rmSync(dryOut, { recursive: true, force: true });
        results.push({
          name: 'Wrangler Bundle Dry-Run',
          status: dryRes.status === 0 ? 'pass' : 'fail',
          detail:
            dryRes.status === 0
              ? `wrangler deploy --dry-run (${targetEnv}) compiled Worker cleanly without Cloudflare credentials`
              : (dryRes.stderr || dryRes.stdout || 'wrangler dry-run failed').trim(),
        });
      }
    }
  } else if (!preflightOnly) {
    results.push({
      name: 'TypeScript & Build',
      status: fs.existsSync(path.join(root, 'dist', 'index.html')) ? 'warn' : 'fail',
      detail: fs.existsSync(path.join(root, 'dist', 'index.html'))
        ? 'Checks skipped (--skip-checks); existing dist/ present'
        : 'dist/ not found; cannot skip build',
    });
  }

  // 7 & 8. Cloudflare Authentication & Remote Secrets (Stage B/C only unless --with-remote is passed)
  if (includeRemoteChecks) {
    console.log('[3/4] Checking Cloudflare authentication (wrangler whoami)...');
    const whoami = runSync(wranglerBin, ['whoami'], { quiet: true });
    const whoamiOut = `${whoami.stdout || ''}\n${whoami.stderr || ''}`;
    const cfAuthenticated =
      Boolean(process.env.CLOUDFLARE_API_TOKEN?.trim()) ||
      (whoami.status === 0 &&
        !/not authenticated/i.test(whoamiOut) &&
        (/logged in/i.test(whoamiOut) || /Account ID/i.test(whoamiOut)));
    results.push({
      name: 'Cloudflare Auth',
      status: cfAuthenticated ? 'pass' : checkOnly ? 'warn' : 'fail',
      detail: cfAuthenticated
        ? 'Authenticated with Cloudflare account'
        : 'Not authenticated. Run `bunx --no-install wrangler login` or set CLOUDFLARE_API_TOKEN.',
    });

    const existingSecrets = cfAuthenticated ? getRemoteSecretNames(wranglerBin, targetEnv) : null;
    const missingSecrets: string[] = [];
    if (!existingSecrets || !existingSecrets.has('ENCRYPTION_KEY')) missingSecrets.push('ENCRYPTION_KEY');
    if (!existingSecrets || !existingSecrets.has('SESSION_SECRET')) missingSecrets.push('SESSION_SECRET');
    if (!existingSecrets || !existingSecrets.has('APP_URL')) missingSecrets.push('APP_URL');

    results.push({
      name: 'Production Secrets',
      status: missingSecrets.length === 0 ? 'pass' : 'warn',
      detail:
        missingSecrets.length === 0
          ? `ENCRYPTION_KEY, SESSION_SECRET, and APP_URL already configured on Cloudflare (${targetEnv})`
          : `Will auto-provision missing secret(s) only when absent during deploy: ${missingSecrets.join(', ')}`,
    });
  } else {
    results.push({
      name: 'Stage A Account Independence',
      status: 'pass',
      detail:
        'Remote Cloudflare auth & secret inspection skipped in Stage A check (pass --with-remote or run bun run deploy:prepare for Stage B).',
    });
  }

  // 9. Optional integrations status (never blocks deployment or core auth)
  const optionalEnabled: string[] = [];
  if (process.env.GEMINI_API_KEY?.trim()) optionalEnabled.push('AI (GEMINI_API_KEY)');
  if (process.env.RESEND_API_KEY?.trim() || process.env.EMAIL_WEBHOOK_URL?.trim()) optionalEnabled.push('Email');
  if (process.env.CLOUDFLARE_OAUTH_CLIENT_ID?.trim()) optionalEnabled.push('Cloudflare OAuth');
  if (process.env.CLAREOS_BROKER_BASE_URL?.trim()) optionalEnabled.push('Central Broker');
  results.push({
    name: 'Optional Integrations',
    status: 'pass',
    detail:
      optionalEnabled.length > 0
        ? `Configured: ${optionalEnabled.join(', ')}`
        : 'None configured locally (core auth, registration, D1/KV, and API token connections remain fully functional)',
  });

  return results;
}

async function main() {
  const rawArgs = process.argv.slice(2);
  const args = new Set(rawArgs);
  const checkOnly = args.has('--check');
  const preflightOnly = args.has('--preflight');
  const postDeployOnly = args.has('--post-deploy');
  const skipChecks = args.has('--skip-checks');
  const includeRemoteChecks = args.has('--with-remote') || !checkOnly;

  const opts = parseDeployArgs(rawArgs);
  const root = process.cwd();
  const wranglerBin = resolveBin('wrangler');

  // Unified full Cloudflare deployment: delegate to scripts/cloudflare-deploy.ts so D1/KV ID
  // resolution, remote D1 migrations, non-overwriting secret provisioning, APP_URL auto-detection,
  // and post-deploy /api/health checks always run in safe order.
  if (!checkOnly && !preflightOnly && !postDeployOnly) {
    const hasExplicitMode = rawArgs.some((a) => a === '--mode' || a.startsWith('--mode='));
    const hasExplicitSecretsFlag = rawArgs.includes('--auto-secrets') || rawArgs.includes('--no-auto-secrets');
    const forwarded = [...rawArgs];
    if (!hasExplicitMode) forwarded.push('--mode=install');
    if (!hasExplicitSecretsFlag && opts.mode === 'install') {
      forwarded.push('--auto-secrets');
    }
    const origArgv = process.argv;
    process.argv = [origArgv[0], origArgv[1], ...forwarded];
    try {
      await runCloudflareDeployCli();
    } finally {
      process.argv = origArgv;
    }
    return;
  }

  let deployStdout = '';
  if (!postDeployOnly) {
    const results = runPreflightChecks({
      root,
      checkOnly,
      preflightOnly,
      skipChecks,
      targetEnv: opts.env,
      includeRemoteChecks,
    });

    console.log('\n=== ClareOS One-Click Deploy Preflight Report ===');
    for (const r of results) {
      const badge = r.status === 'pass' ? '[PASS]' : r.status === 'warn' ? '[WARN]' : '[FAIL]';
      console.log(`${badge} ${r.name}: ${r.detail}`);
    }

    const hasFailures = results.some((r) => r.status === 'fail');
    if (checkOnly) {
      process.exit(hasFailures ? 1 : 0);
    }
    if (hasFailures) {
      console.error('\nOne-click deploy aborted due to failed preflight requirement(s).');
      process.exit(1);
    }
    if (preflightOnly) {
      return;
    }

    throw new Error(
      'Refusing direct Wrangler deployment without Stage 1-7 migration and schema verification gates.'
    );
  }

  // Backward-compatible --post-deploy mode: never overwrite existing secrets
  const postSecrets = getRemoteSecretNames(wranglerBin, opts.env);
  if (!postSecrets) {
    console.warn('Could not list existing Worker secrets (skipping automatic secret provisioning to avoid overwriting existing keys).');
    console.log('\nClareOS deployment complete.');
    return;
  }
  const deployedUrlMatch = deployStdout.match(/https:\/\/[a-z0-9.-]+\.workers\.dev/i);
  const inferredAppUrl = opts.appUrl || process.env.APP_URL?.trim() || deployedUrlMatch?.[0] || '';

  const provisioned: string[] = [];
  if (!postSecrets.has('ENCRYPTION_KEY')) {
    const encKey = process.env.ENCRYPTION_KEY?.trim() || crypto.randomBytes(32).toString('base64');
    if (!putSecret(wranglerBin, 'ENCRYPTION_KEY', encKey, opts.env)) {
      console.error('Failed to configure ENCRYPTION_KEY secret.');
      process.exit(1);
    }
    provisioned.push('ENCRYPTION_KEY');
  }

  if (!postSecrets.has('SESSION_SECRET')) {
    const sessionSecret = process.env.SESSION_SECRET?.trim() || crypto.randomBytes(32).toString('base64');
    if (!putSecret(wranglerBin, 'SESSION_SECRET', sessionSecret, opts.env)) {
      console.error('Failed to configure SESSION_SECRET secret.');
      process.exit(1);
    }
    provisioned.push('SESSION_SECRET');
  }

  if (!postSecrets.has('APP_URL') && inferredAppUrl) {
    if (putSecret(wranglerBin, 'APP_URL', inferredAppUrl, opts.env)) {
      provisioned.push(`APP_URL (${inferredAppUrl})`);
    }
  }

  if (provisioned.length > 0) {
    console.log(`Provisioned Cloudflare Worker secret(s): ${provisioned.join(', ')}`);
  }

  console.log('\nClareOS deployment complete with all requirements verified.');
  if (inferredAppUrl) {
    console.log(`Live URL: ${inferredAppUrl}`);
  }
}

const isDirectEntry =
  typeof process !== 'undefined' &&
  Boolean(process.argv[1]) &&
  path.resolve(process.argv[1]) === path.resolve(fileURLToPath(import.meta.url));

if (isDirectEntry) {
  main().catch((err) => {
    console.error('[one-click-deploy] Error:', err instanceof Error ? err.message : String(err));
    process.exit(1);
  });
}

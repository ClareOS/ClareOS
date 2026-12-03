import { spawnSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { pathToFileURL } from 'node:url';
import { REQUIRED_MIGRATIONS } from '../src/worker/d1-bootstrap';
import { runDeploy } from './deploy';
import { assessWorkersBuildsAuthReadiness } from './deployment/auth';
import { inspectWranglerConfig } from './deployment/configuration';
import { listWorkerSecrets } from './deployment/resources';
import {
  type CliRunnerFn,
  type DeployEnvironment,
  isPlaceholderValue,
  resolveCliInvocation,
  resolveLocalBin,
  validateEnvironmentIsolation,
  validateExplicitResourceIds,
} from './deployment/validation';
import { inspectMigrationSqlSafety } from './migrate-d1';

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

function createSanitizedEnv(baseEnv: NodeJS.ProcessEnv = process.env): NodeJS.ProcessEnv {
  const sanitized: NodeJS.ProcessEnv = { ...baseEnv };
  delete sanitized.CLOUDFLARE_API_TOKEN;
  delete sanitized.CLOUDFLARE_ACCOUNT_ID;
  delete sanitized.CF_API_TOKEN;
  delete sanitized.CF_ACCOUNT_ID;
  return sanitized;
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
  const baseEnv = options?.credentialFree ? createSanitizedEnv(process.env) : process.env;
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

export function runPreflightChecks(options: {
  root: string;
  checkOnly: boolean;
  preflightOnly: boolean;
  skipChecks: boolean;
  targetEnv: DeployEnvironment;
  includeRemoteChecks?: boolean;
  envVars?: Record<string, string | undefined>;
  runRemoteCli?: CliRunnerFn;
}): CheckResult[] {
  const {
    root,
    checkOnly,
    preflightOnly,
    skipChecks,
    targetEnv,
    includeRemoteChecks = !checkOnly,
    envVars = process.env,
    runRemoteCli,
  } = options;
  const results: CheckResult[] = [];
  const wranglerBin = resolveLocalBin('wrangler', root) ?? 'wrangler';

  const nodeMajor = Number(process.versions.node.split('.')[0]);
  results.push({
    name: 'Node.js Runtime',
    status: nodeMajor >= 20 ? 'pass' : 'fail',
    detail: `v${process.versions.node} (${nodeMajor >= 20 ? 'supported' : 'requires >= 20'})`,
  });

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

  const independence = auditInstallationIndependence(root);
  results.push({
    name: 'Installation Independence',
    status: independence.ok ? 'pass' : 'fail',
    detail: independence.ok
      ? 'No hardcoded maintainer domains, account IDs, or resource UUIDs detected'
      : independence.findings.join('; '),
  });

  const mig = verifyMigrations(path.join(root, 'migrations'));
  results.push({
    name: 'D1 Schema Migrations',
    status: mig.ok ? 'pass' : 'fail',
    detail: mig.detail,
  });

  const wranglerExists = fs.existsSync(wranglerBin) || wranglerBin === 'wrangler';
  results.push({
    name: 'Wrangler CLI',
    status: wranglerExists ? 'pass' : 'fail',
    detail: wranglerExists ? `Using ${wranglerBin}` : 'wrangler binary not found. Run npm install first.',
  });

  if (!skipChecks) {
    const lintInv = resolveCliInvocation('bun', ['run', 'lint']);
    const lintRes = runSync(lintInv.cmd, lintInv.args);
    results.push({
      name: 'TypeScript Check',
      status: lintRes.status === 0 ? 'pass' : 'fail',
      detail: lintRes.status === 0 ? 'tsc --noEmit passed' : 'TypeScript errors detected',
    });

    if (!preflightOnly) {
      const buildInv = resolveCliInvocation('bun', ['run', 'build']);
      const buildRes = runSync(buildInv.cmd, buildInv.args);
      const distReady = buildRes.status === 0 && fs.existsSync(path.join(root, 'dist', 'index.html'));
      results.push({
        name: 'Production Build',
        status: distReady ? 'pass' : 'fail',
        detail: distReady ? 'dist/ assets & Worker bundle verified' : 'build failed',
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

  if (includeRemoteChecks) {
    const execWrangler = (args: string[]) =>
      runRemoteCli
        ? runRemoteCli('bunx', ['--no-install', 'wrangler', ...args])
        : runSync(wranglerBin, args, { quiet: true });

    let whoami = execWrangler(['whoami', '--json']);
    let whoamiOut = `${whoami.stdout || ''}\n${whoami.stderr || ''}`;
    if (whoami.status !== 0 && /unknown argument|unknown option/i.test(whoamiOut)) {
      whoami = execWrangler(['whoami']);
      whoamiOut = `${whoami.stdout || ''}\n${whoami.stderr || ''}`;
    }

    const authAssessment = assessWorkersBuildsAuthReadiness(envVars, whoamiOut, whoami.status);
    const cfAuthenticated = authAssessment.authenticated;

    results.push({
      name: 'Cloudflare Auth',
      status: cfAuthenticated ? 'pass' : checkOnly ? 'warn' : 'fail',
      detail: authAssessment.reason,
    });

    let existingSecrets: Set<string> | null = null;
    if (cfAuthenticated) {
      const secretList = listWorkerSecrets({
        env: targetEnv,
        resolvedConfigPath: null,
        runCli: runRemoteCli,
      });
      if (secretList.ok) {
        existingSecrets = new Set(secretList.names);
      }
    }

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
      detail: 'Remote Cloudflare auth & secret inspection skipped in credential-free build/check mode.',
    });
  }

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

const isDirectEntry =
  typeof process !== 'undefined' &&
  Boolean(process.argv[1]) &&
  import.meta.url === pathToFileURL(path.resolve(process.argv[1])).href;

if (isDirectEntry) {
  runDeploy().catch((err) => {
    console.error('[one-click-deploy] Error:', err instanceof Error ? err.message : String(err));
    process.exit(1);
  });
}

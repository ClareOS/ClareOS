import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';
import {
  createCredentialFreeEnv,
  runStageABuild,
  validateLocalD1Migrations,
  validateWranglerStructure,
} from '../scripts/build-artifacts';
import {
  buildDeployPlan,
  executeDeployPlan,
  inspectWranglerConfig,
  parseDeployArgs,
} from '../scripts/cloudflare-deploy';
import { runPreflightChecks } from '../scripts/one-click-deploy';
import { REQUIRED_MIGRATIONS } from '../src/worker/d1-bootstrap';

describe('Account-Independent Build Architecture (Stages A, B & C)', () => {
  const cleanups: Array<() => void> = [];

  afterEach(() => {
    while (cleanups.length > 0) {
      cleanups.pop()?.();
    }
  });

  it('strips Cloudflare account credentials via createCredentialFreeEnv while preserving standard env vars', () => {
    const clean = createCredentialFreeEnv({
      PATH: '/usr/local/bin:/usr/bin',
      NODE_ENV: 'test',
      CLOUDFLARE_API_TOKEN: 'cfat_secret_should_be_removed',
      CLOUDFLARE_ACCOUNT_ID: '0123456789abcdef0123456789abcdef',
      CF_API_TOKEN: 'cf_secret_should_be_removed',
      CF_ACCOUNT_ID: 'fedcba9876543210fedcba9876543210',
    });

    expect(clean.PATH).toBe('/usr/local/bin:/usr/bin');
    expect(clean.NODE_ENV).toBe('test');
    expect(clean.CLOUDFLARE_API_TOKEN).toBeUndefined();
    expect(clean.CLOUDFLARE_ACCOUNT_ID).toBeUndefined();
    expect(clean.CF_API_TOKEN).toBeUndefined();
    expect(clean.CF_ACCOUNT_ID).toBeUndefined();
  });

  it('validates wrangler.toml structure, isolation, and local in-memory D1 migrations without Cloudflare credentials', async () => {
    const rootDir = process.cwd();
    const wranglerReport = validateWranglerStructure(rootDir);
    expect(wranglerReport.valid).toBe(true);
    expect(wranglerReport.errors).toEqual([]);
    expect(wranglerReport.environments).toEqual(['production', 'staging', 'preview']);

    const d1Report = await validateLocalD1Migrations(rootDir);
    expect(d1Report.valid).toBe(true);
    expect(d1Report.errors).toEqual([]);
    expect(d1Report.appliedCount).toBe(REQUIRED_MIGRATIONS.length);
    expect(d1Report.tableCount).toBeGreaterThanOrEqual(11);

    const stageAResult = await runStageABuild({ rootDir, validateOnly: true });
    expect(stageAResult.wrangler.valid).toBe(true);
    expect(stageAResult.localD1.valid).toBe(true);
    expect(stageAResult.manifest).toBeNull();
  });

  it('fails structural wrangler validation when build guard or security flags are violated', () => {
    const tempDir = fs.mkdtempSync(path.join(os.tmpdir(), 'clareos-wrangler-invalid-'));
    cleanups.push(() => fs.rmSync(tempDir, { recursive: true, force: true }));

    fs.writeFileSync(
      path.join(tempDir, 'wrangler.toml'),
      `
name = "clareos"
main = "src/worker/cloudflare-entry.ts"
compatibility_date = "2026-01-01"

[vars]
ENVIRONMENT = "production"
DISABLE_RUNTIME_MIGRATIONS = "false"
ALLOW_AUTO_ENCRYPTION_KEY = "true"
CLAREOS_BROKER_ENABLED = "false"
CLAREOS_ALLOW_ENV_INSTALLATION_FALLBACK = "false"
`,
      'utf8'
    );

    const report = validateWranglerStructure(tempDir);
    expect(report.valid).toBe(false);
    expect(report.errors.some((e) => e.includes('npm run build:wrangler'))).toBe(true);
    expect(report.errors.some((e) => e.includes('run_worker_first'))).toBe(true);
    expect(report.errors.some((e) => e.includes('ALLOW_AUTO_ENCRYPTION_KEY'))).toBe(true);
  });

  it('runs deploy:check preflight cleanly without remote Cloudflare auth or credential lookup', () => {
    const results = runPreflightChecks({
      root: process.cwd(),
      checkOnly: true,
      preflightOnly: true,
      skipChecks: true,
      targetEnv: 'production',
      includeRemoteChecks: false,
    });

    const failures = results.filter((r) => r.status === 'fail');
    expect(failures).toEqual([]);
    const independenceItem = results.find((r) => r.name === 'Stage A Account Independence');
    expect(independenceItem?.status).toBe('pass');
    expect(results.some((r) => r.name === 'Cloudflare Auth')).toBe(false);
  });

  it('Stage B (prepare mode) inspects bindings and pending migrations read-only, never deploys or migrates, and still enforces production auth', async () => {
    const rootDir = process.cwd();
    const prepareOpts = parseDeployArgs([
      '--mode=prepare',
      '--env=production',
      '--db-name=clareos-db',
      '--skip-build',
    ]);
    expect(prepareOpts.mode).toBe('prepare');

    const plan = buildDeployPlan(prepareOpts);
    const stepIds = plan.map((s) => s.id);
    expect(stepIds).toContain('verify-lint');
    expect(stepIds).toContain('verify-migrations');
    expect(stepIds).toContain('wrangler-whoami');
    expect(stepIds).toContain('inspect-secrets');
    expect(stepIds).toContain('wrangler-dry-run');
    expect(stepIds).toContain('check-pending-migrations');
    expect(stepIds).not.toContain('apply-d1-migrations');
    expect(stepIds).not.toContain('verify-d1-schema-post-migration');
    expect(stepIds).not.toContain('deploy-worker');

    const prodConfig = inspectWranglerConfig(path.join(rootDir, 'wrangler.toml')).environments.production;
    const fakeEnvContext = () => ({
      resolvedConfigPath: null,
      resolvedConfig: {
        ...prodConfig,
        databaseId: '11111111-1111-4111-8111-111111111111',
        kvNamespaceId: '22222222222222222222222222222222',
      },
      d1Databases: [{ uuid: '11111111-1111-4111-8111-111111111111', name: 'clareos-db' }],
      kvNamespaces: [{ id: '22222222222222222222222222222222', title: 'clareos-app-kv' }],
      workerExistedBefore: true,
    });

    // Non-main branch execution MUST fail closed even in read-only prepare mode
    await expect(
      executeDeployPlan({
        opts: prepareOpts,
        plan,
        targetEnvConfig: prodConfig,
        resolveEnvironmentFn: fakeEnvContext,
        envVars: {
          WORKERS_CI: '1',
          WORKERS_CI_BRANCH: 'feature/bypass',
        },
        runCli: () => ({ status: 0, stdout: '', stderr: '' }),
      })
    ).rejects.toThrow(/non-main branch/i);

    // Authorized production preparation on main executes only read-only checks and never migrates or deploys
    const invoked: string[] = [];
    let secretsProvisioned = false;
    let healthProbed = false;

    const res = await executeDeployPlan({
      opts: prepareOpts,
      plan,
      targetEnvConfig: prodConfig,
      resolveEnvironmentFn: fakeEnvContext,
      envVars: {
        WORKERS_CI: '1',
        WORKERS_CI_BRANCH: 'main',
      },
      provisionSecretsFn: async () => {
        secretsProvisioned = true;
        return null;
      },
      verifyHealthFn: async () => {
        healthProbed = true;
      },
      runCli: (_cmd, args) => {
        const joined = args.join(' ');
        invoked.push(joined);
        if (joined.includes('sqlite_master')) {
          return {
            status: 0,
            stdout: JSON.stringify([{ success: true, results: [{ name: 'd1_migrations' }, { name: 'users' }] }]),
            stderr: '',
          };
        }
        if (joined.includes('FROM d1_migrations')) {
          return {
            status: 0,
            stdout: JSON.stringify([
              {
                success: true,
                results: REQUIRED_MIGRATIONS.map((name) => ({ name })),
              },
            ]),
            stderr: '',
          };
        }
        return { status: 0, stdout: 'ok', stderr: '' };
      },
    });

    expect(res.deployedWorkerUrl).toBeNull();
    expect(secretsProvisioned).toBe(false);
    expect(healthProbed).toBe(false);
    expect(invoked.some((cmd) => cmd.includes('migrations apply'))).toBe(false);
    expect(invoked.some((cmd) => cmd.includes('wrangler deploy') && !cmd.includes('--dry-run'))).toBe(false);
  });

  it('keeps package.json and all GitHub workflows free of Cloudflare secrets and redundant deploy stage commands', () => {
    const rootDir = process.cwd();
    const pkg = JSON.parse(fs.readFileSync(path.join(rootDir, 'package.json'), 'utf8')) as {
      scripts: Record<string, string>;
    };
    expect(pkg.scripts.build).toBe('tsx scripts/build-artifacts.ts');
    expect(pkg.scripts.deploy).toBe('tsx scripts/deploy.ts');
    expect(pkg.scripts['build:wrangler']).toBe('tsx scripts/wrangler-build-guard.ts');
    expect(pkg.scripts['validate:wrangler']).toBe('tsx scripts/build-artifacts.ts --validate-only');
    expect(pkg.scripts['build:worker']).toBeUndefined();
    expect(pkg.scripts['build:ci']).toBeUndefined();
    expect(pkg.scripts['deploy:check']).toBeUndefined();
    expect(pkg.scripts['deploy:prepare']).toBeUndefined();
    expect(pkg.scripts['deploy:workers-ci']).toBeUndefined();
    expect(pkg.scripts['deploy:migrate']).toBeUndefined();
    expect(pkg.scripts['deploy:one-click']).toBeUndefined();

    const ciBuild = fs.readFileSync(path.join(rootDir, '.github/workflows/ci-build.yml'), 'utf8');
    const testsAndMig = fs.readFileSync(path.join(rootDir, '.github/workflows/tests-and-migrations.yml'), 'utf8');
    const ciYml = fs.readFileSync(path.join(rootDir, '.github/workflows/ci.yml'), 'utf8');
    const deployYml = fs.readFileSync(path.join(rootDir, '.github/workflows/deploy.yml'), 'utf8');
    const codeqlYml = fs.readFileSync(path.join(rootDir, '.github/workflows/codeql.yml'), 'utf8');

    for (const wf of [ciBuild, testsAndMig, ciYml, deployYml, codeqlYml]) {
      expect(wf).not.toContain('CLOUDFLARE_API_TOKEN');
      expect(wf).not.toContain('CLOUDFLARE_ACCOUNT_ID');
      expect(wf).not.toMatch(/secrets\.CLOUDFLARE_/i);
      expect(wf).not.toContain('CLAREOS_SERVER_APPROVAL_VERIFIED');
      expect(wf).not.toContain('/approvals');
      expect(wf).not.toContain('deploy_production');
    }

    expect(ciBuild).toContain('bun install --frozen-lockfile');
    expect(ciBuild).toContain('bun run build');

    expect(testsAndMig).toContain('bun install --frozen-lockfile');
    expect(testsAndMig).toContain('bun run migrations:check');
    expect(testsAndMig).toContain('bun run validate:wrangler');
    expect(testsAndMig).toContain('bun run test');

    expect(deployYml).toContain('bun run validate:wrangler');
    expect(deployYml).toContain('bun run migrations:check');
    expect(deployYml).toContain('bun run build');
  });
});

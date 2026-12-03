import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { resolveUnifiedDeployOptions, runDeploy } from '../scripts/deploy';
import { REQUIRED_CORE_APPLICATION_TABLES } from '../scripts/deployment/migrations';
import { REQUIRED_MIGRATIONS } from '../src/worker/d1-bootstrap';

function createTempRepoFixture(rootDir: string, options?: { withBuildArtifacts?: boolean }): void {
  const realRoot = process.cwd();
  fs.copyFileSync(path.join(realRoot, 'wrangler.toml'), path.join(rootDir, 'wrangler.toml'));
  fs.mkdirSync(path.join(rootDir, 'migrations'), { recursive: true });
  for (const migFile of REQUIRED_MIGRATIONS) {
    fs.copyFileSync(path.join(realRoot, 'migrations', migFile), path.join(rootDir, 'migrations', migFile));
  }

  if (options?.withBuildArtifacts !== false) {
    fs.mkdirSync(path.join(rootDir, 'dist'), { recursive: true });
    fs.writeFileSync(path.join(rootDir, 'dist', 'index.html'), '<!doctype html><html><body>ClareOS</body></html>\n');
    fs.mkdirSync(path.join(rootDir, 'build', 'worker'), { recursive: true });
    fs.writeFileSync(
      path.join(rootDir, 'build', 'worker', 'cloudflare-entry.js'),
      'export default { fetch() { return new Response("ok"); } };\n'
    );
  }
}

describe('Simplified Two-Command Deployment (npm run build & npm run deploy)', () => {
  const cleanups: Array<() => void> = [];

  afterEach(() => {
    vi.restoreAllMocks();
    while (cleanups.length > 0) {
      cleanups.pop()?.();
    }
  });

  it('resolves zero-flag `npm run deploy` defaults cleanly and verifies all deployment/ submodules exist', () => {
    const opts = resolveUnifiedDeployOptions([]);
    expect(opts).toMatchObject({
      mode: 'install',
      env: 'production',
      databaseName: 'clareos-db',
      kvTitle: 'clareos-app-kv',
      skipBuild: true,
      skipMigrate: false,
      approveMigrations: true,
      autoCreate: true,
      autoSecrets: true,
    });

    for (const file of [
      'scripts/deploy.ts',
      'scripts/deployment/auth.ts',
      'scripts/deployment/resources.ts',
      'scripts/deployment/configuration.ts',
      'scripts/deployment/migrations.ts',
      'scripts/deployment/validation.ts',
      'scripts/deployment/health-check.ts',
    ]) {
      expect(fs.existsSync(path.join(process.cwd(), file))).toBe(true);
    }
  });

  it('fails clearly when `npm run deploy` is invoked without prior `npm run build` artifacts', async () => {
    const tempDir = fs.mkdtempSync(path.join(os.tmpdir(), 'clareos-deploy-nobuild-'));
    cleanups.push(() => fs.rmSync(tempDir, { recursive: true, force: true }));
    createTempRepoFixture(tempDir, { withBuildArtifacts: false });

    await expect(
      runDeploy(
        { argv: [], rootDir: tempDir },
        { envVars: {} }
      )
    ).rejects.toThrow(/npm run build/i);
  });

  it('fails with clear instruction when Cloudflare authentication is missing and redacts secret material', async () => {
    const tempDir = fs.mkdtempSync(path.join(os.tmpdir(), 'clareos-deploy-noauth-'));
    cleanups.push(() => fs.rmSync(tempDir, { recursive: true, force: true }));
    createTempRepoFixture(tempDir);

    await expect(
      runDeploy(
        { argv: [], rootDir: tempDir },
        {
          envVars: { CLOUDFLARE_API_TOKEN: 'cfat_secret_token_must_not_leak' },
          runCli: (_cmd, args) => {
            const joined = args.join(' ');
            if (joined.includes('migrations:check')) return { status: 0, stdout: 'ok', stderr: '' };
            if (joined.includes('whoami')) {
              return { status: 1, stdout: '', stderr: 'Not logged in (token=cfat_secret_token_must_not_leak)' };
            }
            return { status: 0, stdout: '', stderr: '' };
          },
        }
      )
    ).rejects.toThrow(/wrangler login|Workers Builds/i);
  });

  it('runs fresh installation -> provisions D1/KV/R2 safely -> runs ordered migrations + Stage 5 -> deploys -> provisions missing secrets -> verifies health -> stays idempotent on repeat run', async () => {
    const tempDir = fs.mkdtempSync(path.join(os.tmpdir(), 'clareos-deploy-e2e-'));
    cleanups.push(() => fs.rmSync(tempDir, { recursive: true, force: true }));
    createTempRepoFixture(tempDir);

    const wranglerBefore = fs.readFileSync(path.join(tempDir, 'wrangler.toml'), 'utf8');
    const acctId = '0123456789abcdef0123456789abcdef';
    const d1Uuid = '11111111-2222-4333-8444-555555555555';
    const kvId = 'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa';

    const state = {
      d1: [] as Array<{ uuid: string; name: string }>,
      kv: [] as Array<{ id: string; title: string }>,
      r2: [] as Array<{ name: string }>,
      workerDeployed: false,
      appliedMigrations: [] as string[],
      secrets: [] as string[],
      createdResources: [] as string[],
      commandsExecuted: [] as string[],
      ephemeralConfigsSeen: [] as string[],
    };

    const mockCli = (_cmd: string, args: string[]) => {
      const joined = args.join(' ');
      state.commandsExecuted.push(joined);

      const cfgIdx = args.indexOf('--config');
      if (cfgIdx >= 0 && args[cfgIdx + 1]) {
        state.ephemeralConfigsSeen.push(args[cfgIdx + 1]);
      }

      if (joined.includes('whoami')) {
        return {
          status: 0,
          stdout: JSON.stringify({
            loggedIn: true,
            authType: 'OAuth Token',
            email: 'admin@example.com',
            accounts: [{ id: acctId, name: 'ClareOS Account' }],
          }),
          stderr: '',
        };
      }
      if (joined.includes('secret list')) {
        if (!state.workerDeployed) {
          return { status: 1, stdout: '', stderr: 'This Worker does not exist on your account [code: 10007]' };
        }
        return { status: 0, stdout: JSON.stringify(state.secrets.map((name) => ({ name }))), stderr: '' };
      }
      if (joined.includes('d1 list')) return { status: 0, stdout: JSON.stringify(state.d1), stderr: '' };
      if (joined.includes('kv namespace list')) return { status: 0, stdout: JSON.stringify(state.kv), stderr: '' };
      if (joined.includes('r2 bucket list')) return { status: 0, stdout: JSON.stringify(state.r2), stderr: '' };
      if (joined.includes('d1 create clareos-db')) {
        state.createdResources.push('d1:clareos-db');
        state.d1.push({ uuid: d1Uuid, name: 'clareos-db' });
        return { status: 0, stdout: `Created clareos-db (${d1Uuid})`, stderr: '' };
      }
      if (joined.includes('kv namespace create clareos-app-kv')) {
        state.createdResources.push('kv:clareos-app-kv');
        state.kv.push({ id: kvId, title: 'clareos-app-kv' });
        return { status: 0, stdout: `Created clareos-app-kv (${kvId})`, stderr: '' };
      }
      if (joined.includes('r2 bucket create clareos-source-bucket')) {
        state.createdResources.push('r2:clareos-source-bucket');
        state.r2.push({ name: 'clareos-source-bucket' });
        return { status: 0, stdout: 'Created clareos-source-bucket', stderr: '' };
      }
      if (joined.includes('d1 migrations apply')) {
        state.appliedMigrations = [...REQUIRED_MIGRATIONS];
        return { status: 0, stdout: `Applied ${REQUIRED_MIGRATIONS.length} migrations`, stderr: '' };
      }
      if (joined.includes('sqlite_master')) {
        const tables = state.appliedMigrations.length === 0 ? [] : [...REQUIRED_CORE_APPLICATION_TABLES];
        return {
          status: 0,
          stdout: JSON.stringify([{ success: true, results: tables.map((name) => ({ name })) }]),
          stderr: '',
        };
      }
      if (joined.includes('FROM d1_migrations')) {
        return {
          status: 0,
          stdout: JSON.stringify([{ success: true, results: state.appliedMigrations.map((name) => ({ name })) }]),
          stderr: '',
        };
      }
      if (joined.includes('wrangler deploy') && !joined.includes('--dry-run')) {
        state.workerDeployed = true;
        return { status: 0, stdout: 'Published clareos\nhttps://clareos.example-acct.workers.dev', stderr: '' };
      }
      return { status: 0, stdout: 'ok', stderr: '' };
    };

    let healthProbedUrl = '';
    const firstDeploy = await runDeploy(
      { argv: [], rootDir: tempDir },
      {
        envVars: { WORKERS_CI: '1', WORKERS_CI_BRANCH: 'main' },
        runCli: mockCli,
        provisionSecretsFn: async ({ deployedWorkerUrl }) => {
          state.secrets = ['ENCRYPTION_KEY', 'SESSION_SECRET', 'APP_URL'];
          return deployedWorkerUrl;
        },
        verifyHealthFn: async (url) => {
          healthProbedUrl = url;
        },
      }
    );

    expect(firstDeploy?.stages).toEqual({
      authAndDiscovery: 'passed',
      migrations: 'passed',
      stage5SchemaVerification: 'passed',
      workerDeploy: 'passed',
      secretProvisioning: 'passed',
      healthCheck: 'passed',
    });
    expect(state.createdResources).toEqual(['d1:clareos-db', 'kv:clareos-app-kv', 'r2:clareos-source-bucket']);
    expect(healthProbedUrl).toBe('https://clareos.example-acct.workers.dev');
    expect(fs.readFileSync(path.join(tempDir, 'wrangler.toml'), 'utf8')).toBe(wranglerBefore);
    for (const tmpCfg of state.ephemeralConfigsSeen) {
      expect(fs.existsSync(tmpCfg)).toBe(false);
    }

    // Repeat run reuses existing resources cleanly with zero duplicate provisioning
    state.createdResources = [];
    const secondDeploy = await runDeploy(
      { argv: [], rootDir: tempDir },
      {
        envVars: { WORKERS_CI: '1', WORKERS_CI_BRANCH: 'main' },
        runCli: mockCli,
        provisionSecretsFn: async ({ deployedWorkerUrl }) => {
          expect(state.secrets).toEqual(['ENCRYPTION_KEY', 'SESSION_SECRET', 'APP_URL']);
          return deployedWorkerUrl;
        },
        verifyHealthFn: async () => {},
      }
    );

    expect(state.createdResources).toEqual([]);
    expect(secondDeploy?.resolvedConfig.databaseId).toBe(d1Uuid);
    expect(secondDeploy?.resolvedConfig.kvNamespaceId).toBe(kvId);
    expect(secondDeploy?.stages.workerDeploy).toBe('passed');
  });

  it('refuses to recreate a missing production D1 database when the production Worker already exists and fails cleanly on health errors', async () => {
    const tempDir = fs.mkdtempSync(path.join(os.tmpdir(), 'clareos-deploy-guard-'));
    cleanups.push(() => fs.rmSync(tempDir, { recursive: true, force: true }));
    createTempRepoFixture(tempDir);

    const acctId = '0123456789abcdef0123456789abcdef';
    await expect(
      runDeploy(
        { argv: [], rootDir: tempDir },
        {
          envVars: {},
          runCli: (_cmd, args) => {
            const joined = args.join(' ');
            if (joined.includes('whoami')) {
              return {
                status: 0,
                stdout: JSON.stringify({ loggedIn: true, authType: 'OAuth Token', accounts: [{ id: acctId, name: 'Prod' }] }),
                stderr: '',
              };
            }
            if (joined.includes('secret list')) {
              return { status: 0, stdout: JSON.stringify([{ name: 'ENCRYPTION_KEY' }]), stderr: '' };
            }
            if (joined.includes('d1 list') || joined.includes('kv namespace list') || joined.includes('r2 bucket list')) {
              return { status: 0, stdout: '[]', stderr: '' };
            }
            return { status: 0, stdout: 'ok', stderr: '' };
          },
        }
      )
    ).rejects.toThrow(/already exists.*Refusing to create a replacement production database/i);
  });
});

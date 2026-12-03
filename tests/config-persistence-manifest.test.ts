import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { afterEach, describe, expect, it, vi } from 'vitest';
import {
  CONFIG_MANIFEST,
  CONFIG_MANIFEST_BY_BINDING,
  REQUIRED_CRITICAL_COLUMNS,
  REQUIRED_CRITICAL_INDEXES,
  WRANGLER_INVARIANT_KEYS,
  type CliRunnerFn,
  generateEphemeralWranglerConfig,
  hasSyncableConfigInputs,
  injectResolvedResourceIdsIntoToml,
  inspectWranglerConfig,
  parseWranglerEnvironments,
  planOneClickSecrets,
  provisionAndVerifyRequiredSecrets,
  reconcileDeploymentConfiguration,
  resolveAndVerifyLiveEnvironmentAsync,
  resolveCanonicalInputsFromEnv,
  runDeploy,
  validateConfigEntryValue,
  validateRemoteResourcesAndSecrets,
} from '../scripts/cloudflare-deploy';
import { validateWranglerStructure } from '../scripts/build-artifacts';
import { REQUIRED_MIGRATIONS } from '../src/worker/d1-bootstrap';
import { logWorkerEvent, sanitizeErrorMessage } from '../src/worker/logger';
import { createTestEnv, registerTestUser } from './test-harness';

const VALID_ACCT = '0123456789abcdef0123456789abcdef';
const DB_UUID = '11111111-2222-4333-8444-555555555555';
const KV_ID = 'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa';
const TEST_ENC_KEY_A = '0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef';
const TEST_ENC_KEY_B = 'fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210';
const TEST_PEM_PRIVATE_KEY = [
  '-----BEGIN RSA PRIVATE KEY-----',
  'MIIBOgIBAAJBAL7fakeTestKeyMaterialNotRealDoNotUseInProduction1234',
  '-----END RSA PRIVATE KEY-----',
].join('\n');

function createTempRepoFixture(tempDir: string): string {
  const rootWrangler = fs.readFileSync(path.resolve(process.cwd(), 'wrangler.toml'), 'utf8');
  fs.writeFileSync(path.join(tempDir, 'wrangler.toml'), rootWrangler, 'utf8');
  fs.mkdirSync(path.join(tempDir, 'dist', 'assets'), { recursive: true });
  fs.mkdirSync(path.join(tempDir, 'build', 'worker'), { recursive: true });
  fs.writeFileSync(path.join(tempDir, 'dist', 'index.html'), '<!doctype html><html></html>\n');
  fs.writeFileSync(path.join(tempDir, 'dist', 'assets', 'app.js'), 'console.log("ok");\n');
  fs.writeFileSync(path.join(tempDir, 'build', 'worker', 'cloudflare-entry.js'), 'export default {};\n');
  return rootWrangler;
}

describe('Configuration Persistence, Source-of-Truth & Manifest Hardening', () => {
  const cleanups: Array<() => void> = [];

  afterEach(() => {
    vi.restoreAllMocks();
    while (cleanups.length > 0) {
      cleanups.pop()?.();
    }
  });

  it('0. Manifest completeness & canonical Domain A vs Domain B GitHub separation', () => {
    const prodVars = CONFIG_MANIFEST.filter((e) => e.workerBindingName !== 'CLOUDFLARE_ACCOUNT_ID');
    expect(prodVars.length).toBeGreaterThanOrEqual(35);

    // Known baseline GitHub production inventory must all map cleanly
    const requiredFromInventory = [
      'APP_PRIVATE_KEY_GITHUB',
      'AUTH_GITHUB_CLIENT_SECRET',
      'AUTH_GOOGLE_CLIENT_SECRET',
      'GITHUB_INTEGRATION_CLIENT_SECRET',
      'RESEND_API_KEY',
      'APP_ID_GITHUB',
      'AUTH_GITHUB_CLIENT_ID',
      'AUTH_GOOGLE_CLIENT_ID',
      'CLOUDFLARE_ACCOUNT_ID',
      'CLOUDFLARE_OAUTH_CLIENT_ID',
      'EMAIL_FROM',
      'ENCRYPTION_KEY_VERSION',
      'ENVIRONMENT',
      'GITHUB_INTEGRATION_CLIENT_ID',
    ];
    for (const binding of requiredFromInventory) {
      expect(CONFIG_MANIFEST_BY_BINDING.has(binding)).toBe(true);
    }

    // Aliases INTEGRATION_CLIENT_ID_GITHUB / INTEGRATION_CLIENT_SECRET_GITHUB map to Domain B cleanly
    const resolved = resolveCanonicalInputsFromEnv({
      AUTH_GITHUB_CLIENT_ID: 'domain-a-sso-client-id',
      AUTH_GITHUB_CLIENT_SECRET: 'domain-a-sso-secret-1234',
      INTEGRATION_CLIENT_ID_GITHUB: 'domain-b-int-client-id',
      INTEGRATION_CLIENT_SECRET_GITHUB: 'domain-b-int-secret-1234',
      APP_ID_GITHUB: '987654',
      APP_PRIVATE_KEY_GITHUB: TEST_PEM_PRIVATE_KEY,
    });
    expect(resolved.aliasConflicts).toEqual([]);
    expect(resolved.values.AUTH_GITHUB_CLIENT_ID?.value).toBe('domain-a-sso-client-id');
    expect(resolved.values.GITHUB_INTEGRATION_CLIENT_ID?.value).toBe('domain-b-int-client-id');
    expect(resolved.values.GITHUB_INTEGRATION_CLIENT_SECRET?.value).toBe('domain-b-int-secret-1234');
    expect(resolved.values.APP_ID_GITHUB?.value).toBe('987654');
    expect(resolved.values.APP_PRIVATE_KEY_GITHUB?.value).toBe(TEST_PEM_PRIVATE_KEY);

    // Structural invariants owned by wrangler.toml
    expect(WRANGLER_INVARIANT_KEYS.has('DISABLE_RUNTIME_MIGRATIONS')).toBe(true);
    expect(WRANGLER_INVARIANT_KEYS.has('ALLOW_AUTO_ENCRYPTION_KEY')).toBe(true);
    expect(WRANGLER_INVARIANT_KEYS.has('CLAREOS_BROKER_ENABLED')).toBe(true);
    expect(WRANGLER_INVARIANT_KEYS.has('CLAREOS_ALLOW_ENV_INSTALLATION_FALLBACK')).toBe(true);
    expect(WRANGLER_INVARIANT_KEYS.has('ENCRYPTION_KEY_VERSION')).toBe(false);
  });

  it('1. GitHub secret supplied & Cloudflare secret missing -> provisions missing secret safely', async () => {
    const putCalls: Array<{ args: string[]; stdinValue: string }> = [];
    const cfg = inspectWranglerConfig('wrangler.toml').environments.production;

    const appUrl = await provisionAndVerifyRequiredSecrets({
      opts: {
        env: 'production',
        mode: 'upgrade',
        dryRun: false,
        help: false,
        appUrl: null,
        approveMigrations: true,
        autoCreate: true,
        autoSecrets: false,
        databaseName: 'clareos-db',
        databaseId: DB_UUID,
        kvTitle: 'clareos-app-kv',
        syncWrangler: false,
      },
      resolvedConfig: { ...cfg, databaseId: DB_UUID, kvNamespaceId: KV_ID },
      resolvedConfigPath: null,
      d1Databases: [{ uuid: DB_UUID, name: 'clareos-db' }],
      kvNamespaces: [{ id: KV_ID, title: 'clareos-app-kv' }],
      deployedWorkerUrl: 'https://clareos.example.com',
      workerExistedBefore: true,
      accountId: VALID_ACCT,
      existingPlainTextVars: { APP_URL: 'https://clareos.example.com' },
      envVars: {
        INTEGRATION_CLIENT_SECRET_GITHUB: 'gh-domain-b-secret-9999',
        APP_PRIVATE_KEY_GITHUB: TEST_PEM_PRIVATE_KEY,
        RESEND_API_KEY: 're_live_1234567890abcdef',
      },
      runCli: (_cmd, args) => {
        if (args.includes('secret') && args.includes('list')) {
          return {
            status: 0,
            stdout: JSON.stringify([{ name: 'ENCRYPTION_KEY' }, { name: 'SESSION_SECRET' }]),
            stderr: '',
          };
        }
        return { status: 0, stdout: '[]', stderr: '' };
      },
      runSecretPutCli: (args, stdinValue) => {
        putCalls.push({ args, stdinValue });
        return { status: 0, stdout: 'ok', stderr: '' };
      },
    });

    expect(appUrl).toBe('https://clareos.example.com');
    const provisionedNames = putCalls.map((c) => c.args[2]);
    expect(provisionedNames).toEqual([
      'RESEND_API_KEY',
      'GITHUB_INTEGRATION_CLIENT_SECRET',
      'APP_PRIVATE_KEY_GITHUB',
    ]);
    expect(provisionedNames).not.toContain('ENCRYPTION_KEY');
    expect(provisionedNames).not.toContain('SESSION_SECRET');
    expect(provisionedNames).not.toContain('APP_URL');
  });

  it('2. GitHub secret missing & Cloudflare secret present -> preserves Cloudflare secrets without overwrite', () => {
    const cfg = inspectWranglerConfig('wrangler.toml').environments.production;
    const plan = planOneClickSecrets({
      env: 'production',
      existingSecretNames: [
        'ENCRYPTION_KEY',
        'SESSION_SECRET',
        'APP_URL',
        'AUTH_GOOGLE_CLIENT_SECRET',
        'AUTH_GITHUB_CLIENT_SECRET',
        'RESEND_API_KEY',
      ],
      envVars: {},
      deployedWorkerUrl: null,
      allowKeyGeneration: false,
    });
    expect(plan.toProvision).toEqual([]);
    expect(plan.errors).toEqual([]);

    const rec = reconcileDeploymentConfiguration({
      env: 'production',
      wranglerConfig: cfg,
      cloudflareSecretNames: [
        'ENCRYPTION_KEY',
        'SESSION_SECRET',
        'APP_URL',
        'AUTH_GOOGLE_CLIENT_SECRET',
        'RESEND_API_KEY',
      ],
      envVars: {},
      allowKeyGeneration: false,
    });
    expect(rec.secretsToProvision).toEqual([]);
    expect(rec.errors).toEqual([]);
    expect(
      rec.actions.some(
        (a) => a.workerBindingName === 'RESEND_API_KEY' && a.action === 'preserve_cloudflare_secret'
      )
    ).toBe(true);
  });

  it('3. Both sources present with identical values -> preserved cleanly as no-op', () => {
    const cfg = inspectWranglerConfig('wrangler.toml').environments.production;
    const rec = reconcileDeploymentConfiguration({
      env: 'production',
      wranglerConfig: cfg,
      cloudflareSecretNames: ['ENCRYPTION_KEY', 'APP_URL', 'RESEND_API_KEY'],
      cloudflarePlainTextVars: {
        APP_URL: 'https://app.clareos.in',
        EMAIL_FROM: 'ClareOS <noreply@clareos.in>',
        ENCRYPTION_KEY_VERSION: 'v2',
        CLOUDFLARE_OAUTH_CLIENT_ID: 'cf-oauth-id-123',
      },
      knownCloudflareSecretValues: {
        ENCRYPTION_KEY: TEST_ENC_KEY_A,
        RESEND_API_KEY: 're_identical_key_1234',
      },
      envVars: {
        APP_URL: 'https://app.clareos.in',
        EMAIL_FROM: 'ClareOS <noreply@clareos.in>',
        ENCRYPTION_KEY_VERSION: 'v2',
        CLOUDFLARE_OAUTH_CLIENT_ID: 'cf-oauth-id-123',
        ENCRYPTION_KEY: TEST_ENC_KEY_A,
        RESEND_API_KEY: 're_identical_key_1234',
      },
      allowKeyGeneration: false,
    });

    expect(rec.errors).toEqual([]);
    expect(rec.conflicts).toEqual([]);
    expect(rec.secretsToProvision).toEqual([]);
    expect(rec.varsToInject).toEqual({});
    expect(
      rec.actions.filter((a) => a.action === 'preserve_identical').map((a) => a.workerBindingName)
    ).toEqual(
      expect.arrayContaining([
        'APP_URL',
        'ENCRYPTION_KEY',
        'ENCRYPTION_KEY_VERSION',
        'RESEND_API_KEY',
        'EMAIL_FROM',
        'CLOUDFLARE_OAUTH_CLIENT_ID',
      ])
    );
  });

  it('4. Both sources present with different values -> reports conflict & respects ownership policy', () => {
    const cfg = inspectWranglerConfig('wrangler.toml').environments.production;

    // Default preserve-cloudflare keeps live dashboard vars and existing secrets
    const preserveRes = reconcileDeploymentConfiguration({
      env: 'production',
      wranglerConfig: cfg,
      cloudflareSecretNames: ['ENCRYPTION_KEY', 'APP_URL', 'AUTH_GOOGLE_CLIENT_SECRET'],
      cloudflarePlainTextVars: {
        ENCRYPTION_KEY_VERSION: 'v2',
        EMAIL_FROM: 'ops@dashboard.example.com',
      },
      envVars: {
        ENCRYPTION_KEY: TEST_ENC_KEY_B,
        ENCRYPTION_KEY_VERSION: 'v1',
        EMAIL_FROM: 'ci@github.example.com',
        AUTH_GOOGLE_CLIENT_SECRET: 'new-google-secret-value',
      },
      allowKeyGeneration: false,
      conflictPolicy: 'preserve-cloudflare',
    });

    expect(preserveRes.errors).toEqual([]);
    expect(preserveRes.secretsToProvision).toEqual([]);
    expect(preserveRes.varsToInject).toEqual({});
    expect(preserveRes.conflicts.map((c) => c.workerBindingName)).toEqual(
      expect.arrayContaining([
        'ENCRYPTION_KEY',
        'ENCRYPTION_KEY_VERSION',
        'EMAIL_FROM',
        'AUTH_GOOGLE_CLIENT_SECRET',
      ])
    );
    expect(preserveRes.conflicts.every((c) => c.resolution === 'kept_cloudflare')).toBe(true);

    // Optional prefer-github updates mutable vars, while immutable secrets remain protected without rotation allowlist
    const preferGhRes = reconcileDeploymentConfiguration({
      env: 'production',
      wranglerConfig: cfg,
      cloudflareSecretNames: ['ENCRYPTION_KEY', 'APP_URL', 'AUTH_GOOGLE_CLIENT_SECRET'],
      cloudflarePlainTextVars: {
        ENCRYPTION_KEY_VERSION: 'v2',
        EMAIL_FROM: 'ops@dashboard.example.com',
      },
      envVars: {
        ENCRYPTION_KEY: TEST_ENC_KEY_B,
        ENCRYPTION_KEY_VERSION: 'v3',
        EMAIL_FROM: 'ci@github.example.com',
        AUTH_GOOGLE_CLIENT_SECRET: 'new-google-secret-value',
      },
      allowKeyGeneration: false,
      conflictPolicy: 'prefer-github',
    });

    expect(preferGhRes.varsToInject).toEqual({
      ENCRYPTION_KEY_VERSION: 'v3',
      EMAIL_FROM: 'ci@github.example.com',
    });
    expect(preferGhRes.secretsToProvision).toEqual([]);
    expect(
      preferGhRes.conflicts.find((c) => c.workerBindingName === 'ENCRYPTION_KEY')?.resolution
    ).toBe('kept_cloudflare');
    expect(
      preferGhRes.conflicts.find((c) => c.workerBindingName === 'EMAIL_FROM')?.resolution
    ).toBe('updated_from_github');
  });

  it('5. GitHub empty strings and placeholder values are ignored cleanly without deleting Cloudflare config', () => {
    const cfg = inspectWranglerConfig('wrangler.toml').environments.production;
    const rec = reconcileDeploymentConfiguration({
      env: 'production',
      wranglerConfig: cfg,
      cloudflareSecretNames: ['ENCRYPTION_KEY', 'APP_URL'],
      cloudflarePlainTextVars: {
        ENCRYPTION_KEY_VERSION: 'v2',
        EMAIL_FROM: 'noreply@live-domain.com',
      },
      envVars: {
        ENCRYPTION_KEY: '',
        ENCRYPTION_KEY_VERSION: '   ',
        EMAIL_FROM: '<REPLACE_WITH_EMAIL>',
        APP_ID_GITHUB: 'YOUR_GH_APP_ID',
        RESEND_API_KEY: 'placeholder-key',
      },
      allowKeyGeneration: false,
    });

    expect(rec.errors).toEqual([]);
    expect(rec.conflicts).toEqual([]);
    expect(rec.secretsToProvision).toEqual([]);
    expect(rec.varsToInject).toEqual({});
    expect(
      rec.actions.filter((a) => a.action === 'ignored_empty').length
    ).toBeGreaterThanOrEqual(4);
  });

  it('6. Invalid GitHub values are rejected safely without plaintext leakage and leave Cloudflare untouched', () => {
    const badEncryptionKey = 'weak-secret-plain-value-leak-check';
    const badPem = 'NOT-A-VALID-PEM-PRIVATE-KEY-SECRET-LEAK';
    const cfg = inspectWranglerConfig('wrangler.toml').environments.production;

    expect(validateConfigEntryValue('APP_ID_GITHUB', 'abc-not-numeric', 'production').valid).toBe(false);
    expect(validateConfigEntryValue('APP_URL', 'http://insecure.example.com', 'production').valid).toBe(false);
    expect(validateConfigEntryValue('EMAIL_FROM', 'not-an-email', 'production').valid).toBe(false);

    const rec = reconcileDeploymentConfiguration({
      env: 'production',
      wranglerConfig: cfg,
      cloudflareSecretNames: ['ENCRYPTION_KEY', 'APP_URL'],
      cloudflarePlainTextVars: { APP_URL: 'https://live.example.com' },
      envVars: {
        ENCRYPTION_KEY: badEncryptionKey,
        APP_PRIVATE_KEY_GITHUB: badPem,
        APP_ID_GITHUB: 'bad-id',
        EMAIL_FROM: 'bad email',
      },
      allowKeyGeneration: false,
    });

    expect(rec.errors.length).toBe(4);
    expect(rec.secretsToProvision).toEqual([]);
    const combinedErrors = rec.errors.join('\n');
    expect(combinedErrors).not.toContain(badEncryptionKey);
    expect(combinedErrors).not.toContain(badPem);
  });

  it('7. Dashboard-only variables (ALLOWED_HOSTS, APP_URL, ENCRYPTION_KEY_VERSION=v2, custom vars) persist across rebuilds', () => {
    const parsed = parseWranglerEnvironments(path.resolve(process.cwd(), 'wrangler.toml'));

    // Canonical wrangler.toml uses keep_vars = true globally and omits ENCRYPTION_KEY_VERSION
    expect(parsed.production.keepVars).toBe(true);
    expect(parsed.staging.keepVars).toBe(true);
    expect(parsed.preview.keepVars).toBe(true);
    expect(parsed.production.vars.ENCRYPTION_KEY_VERSION).toBeUndefined();
    expect(parsed.staging.vars.ENCRYPTION_KEY_VERSION).toBeUndefined();
    expect(parsed.preview.vars.ENCRYPTION_KEY_VERSION).toBeUndefined();

    // Dashboard-only vars are detected and preserved via keep_vars = true
    const rec = reconcileDeploymentConfiguration({
      env: 'production',
      wranglerConfig: parsed.production,
      cloudflareSecretNames: ['ENCRYPTION_KEY'],
      cloudflarePlainTextVars: {
        APP_URL: 'https://app.clareos.in',
        ALLOWED_HOSTS: 'app.clareos.in,portal.clareos.in',
        ENCRYPTION_KEY_VERSION: 'v2',
        CUSTOM_OPERATOR_FLAG: 'enabled',
      },
      envVars: {},
      allowKeyGeneration: false,
    });

    expect(rec.errors).toEqual([]);
    expect(rec.resolvedAppUrl).toBe('https://app.clareos.in');
    expect(rec.preservedDashboardOnlyVars).toEqual(
      expect.arrayContaining([
        'APP_URL',
        'ALLOWED_HOSTS',
        'ENCRYPTION_KEY_VERSION',
        'CUSTOM_OPERATOR_FLAG',
      ])
    );

    // Remote validator accepts APP_URL when configured as dashboard plain_text var
    const remoteCheck = validateRemoteResourcesAndSecrets({
      config: { ...parsed.production, databaseId: DB_UUID, kvNamespaceId: KV_ID, r2Enabled: false, bucketNames: [] },
      expectedAccountId: VALID_ACCT,
      whoAmIAccountIds: [VALID_ACCT],
      d1Databases: [{ uuid: DB_UUID, name: 'clareos-db' }],
      kvNamespaces: [{ id: KV_ID, title: 'clareos-app-kv' }],
      secretNames: ['ENCRYPTION_KEY'],
      plainTextVars: { APP_URL: 'https://app.clareos.in' },
    });
    expect(remoteCheck.valid).toBe(true);
  });

  it('8 & 9. Missing GitHub Environment & Cloudflare-only self-hosted deploy work cleanly with zero GitHub credentials', async () => {
    const tempDir = fs.mkdtempSync(path.join(os.tmpdir(), 'clareos-cf-only-'));
    cleanups.push(() => fs.rmSync(tempDir, { recursive: true, force: true }));
    createTempRepoFixture(tempDir);

    const secretPutLog: string[] = [];
    const fetchFn: typeof fetch = async (input) => {
      const url = String(input);
      if (url === `https://api.cloudflare.com/client/v4/accounts/${VALID_ACCT}`) {
        return new Response(JSON.stringify({ success: true, result: { id: VALID_ACCT } }), { status: 200 });
      }
      if (url.includes(`/workers/scripts/clareos/settings`)) {
        return new Response(
          JSON.stringify({
            success: true,
            result: {
              bindings: [
                { type: 'd1', name: 'DB', id: DB_UUID, database_name: 'clareos-db' },
                { type: 'kv_namespace', name: 'APP_KV', namespace_id: KV_ID },
                { type: 'secret_text', name: 'ENCRYPTION_KEY' },
                { type: 'secret_text', name: 'SESSION_SECRET' },
                { type: 'plain_text', name: 'APP_URL', text: 'https://selfhosted.example.com' },
                { type: 'plain_text', name: 'ENCRYPTION_KEY_VERSION', text: 'v2' },
              ],
            },
          }),
          { status: 200 }
        );
      }
      if (url.includes(`/d1/database`)) {
        return new Response(
          JSON.stringify({
            success: true,
            result: [{ uuid: DB_UUID, name: 'clareos-db' }],
            result_info: { page: 1, total_pages: 1, total_count: 1 },
          }),
          { status: 200 }
        );
      }
      if (url.includes(`/storage/kv/namespaces`)) {
        return new Response(
          JSON.stringify({
            success: true,
            result: [{ id: KV_ID, title: 'clareos-app-kv' }],
            result_info: { page: 1, total_pages: 1, total_count: 1 },
          }),
          { status: 200 }
        );
      }
      throw new Error(`Unexpected URL: ${url}`);
    };

    const runCli: CliRunnerFn = (_cmd, args) => {
      const joined = args.join(' ');
      if (joined.includes('whoami')) {
        return {
          status: 0,
          stdout: JSON.stringify({ loggedIn: true, accounts: [{ id: VALID_ACCT, name: 'Self-Hosted' }] }),
          stderr: '',
        };
      }
      if (joined.includes('r2 bucket list')) {
        return { status: 0, stdout: JSON.stringify([{ name: 'clareos-source-bucket' }]), stderr: '' };
      }
      if (joined.includes('d1 execute') && joined.includes('sqlite_master')) {
        return {
          status: 0,
          stdout: JSON.stringify([
            {
              success: true,
              results: [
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
              ].map((name) => ({ name })),
            },
          ]),
          stderr: '',
        };
      }
      if (joined.includes('d1 execute') && joined.includes('d1_migrations')) {
        return {
          status: 0,
          stdout: JSON.stringify([{ success: true, results: REQUIRED_MIGRATIONS.map((name) => ({ name })) }]),
          stderr: '',
        };
      }
      if (joined.includes('d1 execute') && joined.includes('sqlite_schema')) {
        return {
          status: 0,
          stdout: JSON.stringify([{ success: true, results: REQUIRED_CRITICAL_INDEXES.map((name) => ({ name })) }]),
          stderr: '',
        };
      }
      if (joined.includes('d1 execute') && joined.includes('PRAGMA table_info(')) {
        const tbl = joined.match(/PRAGMA table_info\(([^)]+)\)/)?.[1] || '';
        return {
          status: 0,
          stdout: JSON.stringify([{ success: true, results: (REQUIRED_CRITICAL_COLUMNS[tbl] || []).map((name) => ({ name })) }]),
          stderr: '',
        };
      }
      if (joined.includes('secret list')) {
        return {
          status: 0,
          stdout: JSON.stringify([{ name: 'ENCRYPTION_KEY' }, { name: 'SESSION_SECRET' }]),
          stderr: '',
        };
      }
      if (joined.includes('secret put')) {
        secretPutLog.push(joined);
        return { status: 0, stdout: 'ok', stderr: '' };
      }
      if (joined.includes('wrangler deploy')) {
        return { status: 0, stdout: 'Published clareos\nhttps://selfhosted.example.com\n', stderr: '' };
      }
      return { status: 0, stdout: JSON.stringify([{ success: true, results: [] }]), stderr: '' };
    };

    // Zero GitHub Environment vars supplied -> succeeds purely on Cloudflare state
    expect(hasSyncableConfigInputs({})).toBe(false);
    const result = await runDeploy(
      { argv: [], rootDir: tempDir },
      {
        envVars: {
          CLOUDFLARE_API_TOKEN: 'cf-selfhosted-token-123456',
          CLOUDFLARE_ACCOUNT_ID: VALID_ACCT,
        },
        fetchFn,
        runCli,
        verifyHealthFn: async (url) => {
          expect(url).toBe('https://selfhosted.example.com');
        },
      }
    );

    expect(result?.stages.workerDeploy).toBe('passed');
    expect(result?.stages.healthCheck).toBe('passed');
    expect(secretPutLog).toEqual([]);
  });

  it('10. Repeated rebuild is deterministic, keeps keep_vars = true, and leaves canonical wrangler.toml untouched', () => {
    const wranglerPath = path.resolve(process.cwd(), 'wrangler.toml');
    const rawToml = fs.readFileSync(wranglerPath, 'utf8');
    const structCheck1 = validateWranglerStructure();
    const structCheck2 = validateWranglerStructure();
    expect(structCheck1.valid).toBe(true);
    expect(structCheck2.valid).toBe(true);

    const parsed = parseWranglerEnvironments(wranglerPath);
    const injectedA = injectResolvedResourceIdsIntoToml(rawToml, 'production', {
      databaseName: 'clareos-db',
      databaseId: DB_UUID,
      kvNamespaceId: KV_ID,
      keepVars: true,
      varsOverrides: {
        ALLOWED_HOSTS: 'app.clareos.in',
        ENCRYPTION_KEY_VERSION: 'v2',
      },
    });
    const injectedB = injectResolvedResourceIdsIntoToml(rawToml, 'production', {
      databaseName: 'clareos-db',
      databaseId: DB_UUID,
      kvNamespaceId: KV_ID,
      keepVars: true,
      varsOverrides: {
        ALLOWED_HOSTS: 'app.clareos.in',
        ENCRYPTION_KEY_VERSION: 'v2',
      },
    });
    expect(injectedA).toBe(injectedB);

    const tmpToml = path.join(os.tmpdir(), `clareos-reparse-${Date.now()}.toml`);
    cleanups.push(() => fs.rmSync(tmpToml, { force: true }));
    fs.writeFileSync(tmpToml, injectedA, 'utf8');
    const reparsed = parseWranglerEnvironments(tmpToml);
    expect(reparsed.production.keepVars).toBe(true);
    expect(reparsed.production.vars.ALLOWED_HOSTS).toBe('app.clareos.in');
    expect(reparsed.production.vars.ENCRYPTION_KEY_VERSION).toBe('v2');
    expect(reparsed.production.vars.DISABLE_RUNTIME_MIGRATIONS).toBe('true');

    // Ephemeral config generates identical values without touching canonical wrangler.toml
    const eph = generateEphemeralWranglerConfig({
      wranglerTomlPath: path.resolve(process.cwd(), 'wrangler.toml'),
      env: 'production',
      resolvedConfig: { ...parsed.production, databaseId: DB_UUID, kvNamespaceId: KV_ID },
      allEnvs: parsed,
      varsOverrides: { APP_ID_GITHUB: '445566' },
    });
    try {
      expect(eph.resolvedConfig.keepVars).toBe(true);
      expect(eph.resolvedConfig.vars.APP_ID_GITHUB).toBe('445566');
    } finally {
      eph.cleanup();
    }
  });

  it('11, 12, 13 & 16. Repeated deployment preserves encryption keys, OAuth/GitHub App credentials, dashboard vars, and D1/KV/R2 bindings', async () => {
    const tempDir = fs.mkdtempSync(path.join(os.tmpdir(), 'clareos-repeat-deploy-'));
    cleanups.push(() => fs.rmSync(tempDir, { recursive: true, force: true }));
    const canonicalToml = createTempRepoFixture(tempDir);

    // Simulated live Cloudflare Worker state that evolves additively only when missing
    const cfSecrets = new Set<string>([
      'ENCRYPTION_KEY',
      'SESSION_SECRET',
      'APP_URL',
      'AUTH_GOOGLE_CLIENT_SECRET',
      'AUTH_GITHUB_CLIENT_SECRET',
    ]);
    const cfPlainVars: Record<string, string> = {
      ENVIRONMENT: 'production',
      DISABLE_RUNTIME_MIGRATIONS: 'true',
      ENCRYPTION_KEY_VERSION: 'v2',
      ALLOWED_HOSTS: 'app.clareos.in',
      AUTH_GOOGLE_CLIENT_ID: 'existing-google-client-id',
      AUTH_GITHUB_CLIENT_ID: 'existing-domain-a-github-id',
    };
    const secretPuts: string[] = [];
    const destroyedResources: string[] = [];
    const ephemeralVarsSeen: Array<Record<string, string>> = [];

    const fetchFn: typeof fetch = async (input) => {
      const url = String(input);
      if (url === `https://api.cloudflare.com/client/v4/accounts/${VALID_ACCT}`) {
        return new Response(JSON.stringify({ success: true, result: { id: VALID_ACCT } }), { status: 200 });
      }
      if (url.includes(`/workers/scripts/clareos/settings`)) {
        return new Response(
          JSON.stringify({
            success: true,
            result: {
              bindings: [
                { type: 'd1', name: 'DB', id: DB_UUID, database_name: 'clareos-db' },
                { type: 'kv_namespace', name: 'APP_KV', namespace_id: KV_ID },
                { type: 'r2_bucket', name: 'SOURCE_BUCKET', bucket_name: 'clareos-source-bucket' },
                ...[...cfSecrets].map((name) => ({ type: 'secret_text', name })),
                ...Object.entries(cfPlainVars).map(([name, text]) => ({ type: 'plain_text', name, text })),
              ],
            },
          }),
          { status: 200 }
        );
      }
      if (url.includes(`/d1/database`)) {
        return new Response(
          JSON.stringify({
            success: true,
            result: [{ uuid: DB_UUID, name: 'clareos-db' }],
            result_info: { page: 1, total_pages: 1, total_count: 1 },
          }),
          { status: 200 }
        );
      }
      if (url.includes(`/storage/kv/namespaces`)) {
        return new Response(
          JSON.stringify({
            success: true,
            result: [{ id: KV_ID, title: 'clareos-app-kv' }],
            result_info: { page: 1, total_pages: 1, total_count: 1 },
          }),
          { status: 200 }
        );
      }
      throw new Error(`Unexpected URL: ${url}`);
    };

    const runCli: CliRunnerFn = (_cmd, args) => {
      const joined = args.join(' ');
      if (joined.includes('delete') || joined.includes('destroy')) {
        destroyedResources.push(joined);
      }
      if (joined.includes('wrangler deploy') && args.includes('--config')) {
        const cfgFile = args[args.indexOf('--config') + 1];
        const parsedCfg = parseWranglerEnvironments(cfgFile);
        ephemeralVarsSeen.push(parsedCfg.production.vars);
      }
      if (joined.includes('whoami')) {
        return {
          status: 0,
          stdout: JSON.stringify({ loggedIn: true, accounts: [{ id: VALID_ACCT, name: 'Prod' }] }),
          stderr: '',
        };
      }
      if (joined.includes('r2 bucket list')) {
        return { status: 0, stdout: JSON.stringify([{ name: 'clareos-source-bucket' }]), stderr: '' };
      }
      if (joined.includes('d1 execute') && joined.includes('sqlite_master')) {
        return {
          status: 0,
          stdout: JSON.stringify([
            {
              success: true,
              results: [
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
              ].map((name) => ({ name })),
            },
          ]),
          stderr: '',
        };
      }
      if (joined.includes('d1 execute') && joined.includes('d1_migrations')) {
        return {
          status: 0,
          stdout: JSON.stringify([{ success: true, results: REQUIRED_MIGRATIONS.map((name) => ({ name })) }]),
          stderr: '',
        };
      }
      if (joined.includes('d1 execute') && joined.includes('sqlite_schema')) {
        return {
          status: 0,
          stdout: JSON.stringify([{ success: true, results: REQUIRED_CRITICAL_INDEXES.map((name) => ({ name })) }]),
          stderr: '',
        };
      }
      if (joined.includes('d1 execute') && joined.includes('PRAGMA table_info(')) {
        const tbl = joined.match(/PRAGMA table_info\(([^)]+)\)/)?.[1] || '';
        return {
          status: 0,
          stdout: JSON.stringify([{ success: true, results: (REQUIRED_CRITICAL_COLUMNS[tbl] || []).map((name) => ({ name })) }]),
          stderr: '',
        };
      }
      if (joined.includes('secret list')) {
        return {
          status: 0,
          stdout: JSON.stringify([...cfSecrets].map((name) => ({ name }))),
          stderr: '',
        };
      }
      if (joined.includes('wrangler deploy')) {
        return { status: 0, stdout: 'Published clareos\nhttps://app.clareos.in\n', stderr: '' };
      }
      return { status: 0, stdout: JSON.stringify([{ success: true, results: [] }]), stderr: '' };
    };

    const ghEnv = {
      WORKERS_CI: '1',
      WORKERS_CI_BRANCH: 'main',
      CLOUDFLARE_API_TOKEN: 'cf-prod-token-987654',
      CLOUDFLARE_ACCOUNT_ID: VALID_ACCT,
      ENCRYPTION_KEY: TEST_ENC_KEY_B, // Different from existing CF ENCRYPTION_KEY -> must NOT overwrite!
      ENCRYPTION_KEY_VERSION: 'v1', // Older than live Cloudflare v2 -> must preserve v2!
      AUTH_GOOGLE_CLIENT_SECRET: 'new-google-secret-ignored',
      INTEGRATION_CLIENT_ID_GITHUB: 'domain-b-client-id-123',
      INTEGRATION_CLIENT_SECRET_GITHUB: 'domain-b-client-secret-999',
      APP_ID_GITHUB: '777888',
      APP_PRIVATE_KEY_GITHUB: TEST_PEM_PRIVATE_KEY,
      RESEND_API_KEY: 're_prod_new_secret_123',
      EMAIL_FROM: 'ClareOS <security@clareos.in>',
      CLOUDFLARE_OAUTH_CLIENT_ID: 'cf-oauth-public-id',
    };

    const provisionFn = async (
      params: Parameters<typeof provisionAndVerifyRequiredSecrets>[0]
    ): Promise<string | null> => {
      return provisionAndVerifyRequiredSecrets({
        ...params,
        runSecretPutCli: (args) => {
          const name = args[2];
          secretPuts.push(name);
          cfSecrets.add(name);
          return { status: 0, stdout: 'ok', stderr: '' };
        },
      });
    };

    // Run 1: adds missing Domain B / Resend secrets, leaves ENCRYPTION_KEY & AUTH_* untouched, syncs missing plain vars while preserving v2
    const run1 = await runDeploy(
      { argv: [], rootDir: tempDir },
      {
        envVars: ghEnv,
        fetchFn,
        runCli,
        provisionSecretsFn: provisionFn,
        verifyHealthFn: async () => {},
      }
    );

    expect(run1?.stages.workerDeploy).toBe('passed');
    expect(secretPuts).toEqual([
      'RESEND_API_KEY',
      'GITHUB_INTEGRATION_CLIENT_SECRET',
      'APP_PRIVATE_KEY_GITHUB',
    ]);
    expect(secretPuts).not.toContain('ENCRYPTION_KEY');
    expect(secretPuts).not.toContain('SESSION_SECRET');
    expect(secretPuts).not.toContain('AUTH_GOOGLE_CLIENT_SECRET');
    expect(secretPuts).not.toContain('AUTH_GITHUB_CLIENT_SECRET');

    // Sync plain vars discovered in ephemeral deploy config to simulated Cloudflare plain_text vars
    Object.assign(cfPlainVars, ephemeralVarsSeen[0]);
    expect(cfPlainVars.ENCRYPTION_KEY_VERSION).toBe('v2'); // Preserved!
    expect(cfPlainVars.ALLOWED_HOSTS).toBe('app.clareos.in');
    expect(cfPlainVars.APP_ID_GITHUB).toBe('777888');
    expect(cfPlainVars.GITHUB_INTEGRATION_CLIENT_ID).toBe('domain-b-client-id-123');

    // Run 2: completely idempotent — zero new secret puts, persistent resources untouched
    secretPuts.length = 0;
    const run2 = await runDeploy(
      { argv: [], rootDir: tempDir },
      {
        envVars: ghEnv,
        fetchFn,
        runCli,
        provisionSecretsFn: provisionFn,
        verifyHealthFn: async () => {},
      }
    );

    expect(run2?.stages.workerDeploy).toBe('passed');
    expect(secretPuts).toEqual([]);
    expect(destroyedResources).toEqual([]);
    expect(fs.readFileSync(path.join(tempDir, 'wrangler.toml'), 'utf8')).toBe(canonicalToml);

    // State file never stores secret values
    const stateContent = fs.readFileSync(path.join(tempDir, '.data', 'deploy-state-production.json'), 'utf8');
    expect(stateContent).not.toContain(TEST_ENC_KEY_B);
    expect(stateContent).not.toContain(TEST_PEM_PRIVATE_KEY);
    expect(stateContent).not.toContain('re_prod_new_secret_123');
    expect(stateContent).not.toContain('cf-prod-token-987654');
  });

  it('13b. Runtime Domain B Git integration route recognizes both GITHUB_INTEGRATION_* and APP_ID_GITHUB + APP_PRIVATE_KEY_GITHUB', async () => {
    const ctx = createTestEnv();
    cleanups.push(ctx.cleanup);
    const { sessionToken } = await registerTestUser(ctx.app, ctx.env);

    // Domain A SSO alone must NOT mark Domain B Git integration configured
    const resDomainAOnly = await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/git/triggers', {
        method: 'GET',
        headers: { Cookie: `wm_session=${encodeURIComponent(sessionToken)}` },
      }),
      {
        ...ctx.env,
        AUTH_GITHUB_CLIENT_ID: 'domain-a-id',
        AUTH_GITHUB_CLIENT_SECRET: 'domain-a-secret',
      }
    );
    expect(resDomainAOnly.status).toBe(200);
    const bodyA = (await resDomainAOnly.json()) as { githubIntegrationConfigured: boolean };
    expect(bodyA.githubIntegrationConfigured).toBe(false);

    // Domain B GitHub App credentials mark Git integration configured
    const resDomainBApp = await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/git/triggers', {
        method: 'GET',
        headers: { Cookie: `wm_session=${encodeURIComponent(sessionToken)}` },
      }),
      {
        ...ctx.env,
        APP_ID_GITHUB: '998877',
        APP_PRIVATE_KEY_GITHUB: TEST_PEM_PRIVATE_KEY,
      }
    );
    expect(resDomainBApp.status).toBe(200);
    const bodyB = (await resDomainBApp.json()) as { githubIntegrationConfigured: boolean };
    expect(bodyB.githubIntegrationConfigured).toBe(true);
  });

  it('14. Missing optional webhook/email/OAuth/AI secrets are allowed cleanly', () => {
    const cfg = inspectWranglerConfig('wrangler.toml').environments.production;
    const rec = reconcileDeploymentConfiguration({
      env: 'production',
      wranglerConfig: cfg,
      cloudflareSecretNames: ['ENCRYPTION_KEY', 'SESSION_SECRET', 'APP_URL'],
      envVars: {},
      allowKeyGeneration: false,
    });
    expect(rec.errors).toEqual([]);
    const optionalMissing = rec.actions
      .filter((a) => a.action === 'optional_missing_ok')
      .map((a) => a.workerBindingName);
    expect(optionalMissing).toEqual(
      expect.arrayContaining([
        'EMAIL_WEBHOOK_SECRET',
        'EMAIL_WEBHOOK_URL',
        'RESEND_API_KEY',
        'GEMINI_API_KEY',
        'CLOUDFLARE_OAUTH_CLIENT_SECRET',
      ])
    );
  });

  it('15. No secret plaintext logging in reconcile output, error sanitization, or logger output', async () => {
    const logSpy = vi.spyOn(console, 'error').mockImplementation(() => {});
    const sensitiveEnv = {
      ENCRYPTION_KEY: TEST_ENC_KEY_A,
      APP_PRIVATE_KEY_GITHUB: 'PRIVATE-SIGNING-KEY-SUPER-SECRET-TOKEN',
      GITHUB_CATALOG_TOKEN: 'ghp_catalogSuperSecretToken123456',
      CLAREOS_INSTALLATION_SECRET: 'install-secret-value-7890',
    };

    const sanitized = sanitizeErrorMessage(
      `Deploy error containing ${sensitiveEnv.APP_PRIVATE_KEY_GITHUB} and ${sensitiveEnv.GITHUB_CATALOG_TOKEN} and ${sensitiveEnv.CLAREOS_INSTALLATION_SECRET}`,
      sensitiveEnv
    );
    expect(sanitized).not.toContain(sensitiveEnv.APP_PRIVATE_KEY_GITHUB);
    expect(sanitized).not.toContain(sensitiveEnv.GITHUB_CATALOG_TOKEN);
    expect(sanitized).not.toContain(sensitiveEnv.CLAREOS_INSTALLATION_SECRET);

    logWorkerEvent(
      {
        level: 'error',
        event: 'config.test',
        error: `Leak check ${sensitiveEnv.ENCRYPTION_KEY}`,
        details: {
          private_key: sensitiveEnv.APP_PRIVATE_KEY_GITHUB,
          nestedNote: `See ${sensitiveEnv.GITHUB_CATALOG_TOKEN}`,
        },
      },
      sensitiveEnv
    );
    expect(logSpy).toHaveBeenCalledTimes(1);
    const logged = String(logSpy.mock.calls[0][0]);
    expect(logged).not.toContain(sensitiveEnv.ENCRYPTION_KEY);
    expect(logged).not.toContain(sensitiveEnv.APP_PRIVATE_KEY_GITHUB);
    expect(logged).not.toContain(sensitiveEnv.GITHUB_CATALOG_TOKEN);

    await expect(
      resolveAndVerifyLiveEnvironmentAsync(
        {
          env: 'production',
          mode: 'upgrade',
          dryRun: false,
          help: false,
          appUrl: null,
          approveMigrations: true,
          autoCreate: true,
          autoSecrets: false,
          databaseName: 'clareos-db',
          databaseId: null,
          kvTitle: 'clareos-app-kv',
          syncWrangler: false,
        },
        path.resolve(process.cwd(), 'wrangler.toml'),
        inspectWranglerConfig('wrangler.toml').environments,
        {
          envVars: {
            CLOUDFLARE_API_TOKEN: 'cf-api-token-secret',
            ENCRYPTION_KEY: 'too-short-secret-value-leak',
          },
          runCli: (_cmd, args) => {
            if (args.join(' ').includes('whoami')) {
              return {
                status: 0,
                stdout: JSON.stringify({ loggedIn: true, accounts: [{ id: VALID_ACCT }] }),
                stderr: '',
              };
            }
            if (args.join(' ').includes('r2 bucket list')) {
              return { status: 0, stdout: JSON.stringify([{ name: 'clareos-source-bucket' }]), stderr: '' };
            }
            return { status: 0, stdout: '[]', stderr: '' };
          },
          fetchFn: async (input) => {
            const url = String(input);
            if (url.includes(`/workers/scripts/clareos/settings`)) {
              return new Response(
                JSON.stringify({
                  success: true,
                  result: {
                    bindings: [
                      { type: 'd1', name: 'DB', id: DB_UUID, database_name: 'clareos-db' },
                      { type: 'kv_namespace', name: 'APP_KV', namespace_id: KV_ID },
                      { type: 'secret_text', name: 'ENCRYPTION_KEY' },
                      { type: 'plain_text', name: 'APP_URL', text: 'https://app.clareos.in' },
                    ],
                  },
                }),
                { status: 200 }
              );
            }
            if (url.includes(`/d1/database`)) {
              return new Response(
                JSON.stringify({
                  success: true,
                  result: [{ uuid: DB_UUID, name: 'clareos-db' }],
                  result_info: { page: 1, total_pages: 1, total_count: 1 },
                }),
                { status: 200 }
              );
            }
            if (url.includes(`/storage/kv/namespaces`)) {
              return new Response(
                JSON.stringify({
                  success: true,
                  result: [{ id: KV_ID, title: 'clareos-app-kv' }],
                  result_info: { page: 1, total_pages: 1, total_count: 1 },
                }),
                { status: 200 }
              );
            }
            return new Response(JSON.stringify({ success: true, result: { id: VALID_ACCT } }), { status: 200 });
          },
        }
      )
    ).rejects.toThrow(/^((?!too-short-secret-value-leak).)*$/s);
  });
});

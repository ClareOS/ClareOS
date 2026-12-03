import { execFileSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import { afterEach, describe, expect, it } from 'vitest';
import {
  isR2NotEnabledError,
  parseWranglerR2BucketListOutput,
  planOneClickSecrets,
  resolveMissingResourceIdsFromRemote,
  validateRemoteResourcesAndSecrets,
  type WranglerEnvironmentConfig,
} from '../scripts/cloudflare-deploy';
import { inspectMigrationSqlSafety } from '../scripts/migrate-d1';
import { scanGitRepository } from '../scripts/scan-git-history';
import { LocalD1Database } from '../src/runtime/d1-sqlite';
import {
  ensureD1SchemaBootstrapped,
  getSchemaMigrationStatus,
  REQUIRED_MIGRATIONS,
} from '../src/worker/d1-bootstrap';
import { createTestEnv } from './test-harness';

function seedPre0034TemplateData(rawDb: DatabaseSync) {
  const now = '2026-01-01T00:00:00.000Z';
  rawDb.exec(`
    INSERT INTO users (id, email, password_hash, full_name, created_at, updated_at)
      VALUES ('u1', 'admin@example.com', 'hash', 'Admin User', '${now}', '${now}');
    INSERT INTO organizations (id, name, slug, owner_user_id, created_at, updated_at)
      VALUES ('o1', 'Acme Org', 'acme-org', 'u1', '${now}', '${now}');
    INSERT INTO worker_projects (id, organization_id, name, slug, compatibility_date, created_at, updated_at)
      VALUES ('p_src', 'o1', 'Source Project', 'source-project', '2026-01-01', '${now}', '${now}');
    INSERT INTO application_templates (
      id, organization_id, source_type, slug, name, description, category, application_type,
      status, source_project_id, latest_version_number, latest_version_id, preview_compatible,
      created_by, updated_by, created_at, updated_at
    ) VALUES
      ('t_org', 'o1', 'organization', 'custom-api', 'Custom API', 'Org template', 'api', 'worker-api', 'published', 'p_src', 2, 'tv2', 1, 'u1', 'u1', '${now}', '${now}'),
      ('t_builtin', NULL, 'builtin', 'starter-worker', 'Starter Worker', 'Built-in template', 'starter', 'worker-api', 'published', NULL, 1, 'tv_b1', 1, NULL, NULL, '${now}', '${now}');
    INSERT INTO application_template_versions (
      id, template_id, organization_id, version_number, changelog, blueprint_json,
      validation_json, checksum_sha256, is_published, published_by, published_at, created_at
    ) VALUES
      ('tv1', 't_org', 'o1', 1, 'v1 release', '{"v":1}', '{"ok":true}', 'sha_v1', 1, 'u1', '${now}', '${now}'),
      ('tv2', 't_org', 'o1', 2, 'v2 release', '{"v":2}', '{"ok":true}', 'sha_v2', 1, 'u1', '${now}', '${now}'),
      ('tv_b1', 't_builtin', NULL, 1, 'builtin v1', '{"builtin":1}', '{"ok":true}', 'sha_b1', 1, NULL, '${now}', '${now}');
    INSERT INTO worker_projects (
      id, organization_id, name, slug, compatibility_date,
      template_id, template_version_id, template_version_number, template_applied_at, template_parameters_json,
      created_at, updated_at
    ) VALUES
      ('p1', 'o1', 'Project One', 'project-one', '2026-01-01', 't_org', 'tv1', 1, '${now}', '{"env":"prod"}', '${now}', '${now}'),
      ('p2', 'o1', 'Project Two', 'project-two', '2026-01-01', 't_builtin', 'tv_b1', 1, '${now}', '{}', '${now}', '${now}');
    INSERT INTO application_template_update_proposals (
      id, organization_id, project_id, template_id, from_version_id, to_version_id,
      status, diff_json, conflicts_json, resolution_choices_json, confirmation_digest,
      created_by, created_at, updated_at
    ) VALUES
      ('prop1', 'o1', 'p1', 't_org', 'tv1', 'tv2', 'pending', '{"changed":true}', '[]', '{}', 'digest_1', 'u1', '${now}', '${now}');
  `);
}

function assertPre0034DataPreserved(rawDb: DatabaseSync) {
  const counts = {
    templates: (rawDb.prepare(`SELECT COUNT(*) AS c FROM application_templates`).get() as { c: number }).c,
    versions: (rawDb.prepare(`SELECT COUNT(*) AS c FROM application_template_versions`).get() as { c: number }).c,
    proposals: (rawDb.prepare(`SELECT COUNT(*) AS c FROM application_template_update_proposals`).get() as { c: number }).c,
  };
  expect(counts).toEqual({ templates: 2, versions: 3, proposals: 1 });

  const p1 = rawDb
    .prepare(`SELECT template_id, template_version_id, template_version_number, template_parameters_json FROM worker_projects WHERE id = 'p1'`)
    .get() as {
    template_id: string | null;
    template_version_id: string | null;
    template_version_number: number | null;
    template_parameters_json: string;
  };
  expect(p1).toEqual({
    template_id: 't_org',
    template_version_id: 'tv1',
    template_version_number: 1,
    template_parameters_json: '{"env":"prod"}',
  });

  const p2 = rawDb
    .prepare(`SELECT template_id, template_version_id, template_version_number FROM worker_projects WHERE id = 'p2'`)
    .get() as {
    template_id: string | null;
    template_version_id: string | null;
    template_version_number: number | null;
  };
  expect(p2).toEqual({
    template_id: 't_builtin',
    template_version_id: 'tv_b1',
    template_version_number: 1,
  });

  const proposal = rawDb
    .prepare(`SELECT id, template_id, from_version_id, to_version_id, status FROM application_template_update_proposals WHERE id = 'prop1'`)
    .get() as {
    id: string;
    template_id: string;
    from_version_id: string;
    to_version_id: string;
    status: string;
  };
  expect(proposal).toEqual({
    id: 'prop1',
    template_id: 't_org',
    from_version_id: 'tv1',
    to_version_id: 'tv2',
    status: 'pending',
  });

  // Staging backup tables must be completely cleaned up
  const leftoverStaging = rawDb
    .prepare(`SELECT name FROM sqlite_master WHERE type = 'table' AND name LIKE '_mig0034_%'`)
    .all() as Array<{ name: string }>;
  expect(leftoverStaging).toEqual([]);

  // Foreign key integrity must pass cleanly
  expect(rawDb.prepare(`PRAGMA foreign_key_check`).all()).toEqual([]);

  // Expected triggers and indexes must exist
  const tplTriggers = (
    rawDb
      .prepare(`SELECT name FROM sqlite_master WHERE type = 'trigger' AND tbl_name = 'application_templates'`)
      .all() as Array<{ name: string }>
  ).map((r) => r.name);
  expect(tplTriggers).toEqual(
    expect.arrayContaining([
      'trg_app_templates_immutable_source_type',
      'trg_app_templates_protect_platform_delete',
      'trg_app_templates_protect_platform_update',
      'trg_app_templates_validate_platform_insert',
    ])
  );

  const verTriggers = (
    rawDb
      .prepare(`SELECT name FROM sqlite_master WHERE type = 'trigger' AND tbl_name = 'application_template_versions'`)
      .all() as Array<{ name: string }>
  ).map((r) => r.name);
  expect(verTriggers).toEqual(
    expect.arrayContaining([
      'trg_app_template_versions_immutable_update',
      'trg_app_template_versions_immutable_delete',
      'trg_app_template_versions_validate_platform_insert',
    ])
  );
}

describe('P0/P1 Production Safety Remediations', () => {
  const cleanups: Array<() => void> = [];

  afterEach(() => {
    while (cleanups.length > 0) {
      cleanups.pop()?.();
    }
  });

  it('P0.1 preserves templates, versions, proposals, project links, and FK integrity across migration 0034 with PRAGMA foreign_keys=ON inside a transaction', () => {
    const migrationsDir = path.resolve(process.cwd(), 'migrations');
    const allFiles = fs
      .readdirSync(migrationsDir)
      .filter((f) => f.endsWith('.sql'))
      .sort();

    // Also verify SQL safety inspector accepts real 0034 yet still blocks orphan/raw DROP TABLE
    const sql0034 = fs.readFileSync(path.join(migrationsDir, '0034_phaseD_catalog_template_promotion.sql'), 'utf8');
    expect(inspectMigrationSqlSafety('0034_phaseD_catalog_template_promotion.sql', sql0034)).toEqual([]);
    expect(
      inspectMigrationSqlSafety('9999_bad.sql', 'DROP TABLE _mig0034_uncreated;').length
    ).toBeGreaterThan(0);

    // 1. Simulate remote Cloudflare D1 execution: PRAGMA foreign_keys=ON inside a transaction
    const rawDb = new DatabaseSync(':memory:');
    cleanups.push(() => rawDb.close());
    rawDb.exec('PRAGMA foreign_keys = ON;');

    for (const f of allFiles.filter((name) => name < '0034_')) {
      rawDb.exec(fs.readFileSync(path.join(migrationsDir, f), 'utf8'));
    }
    seedPre0034TemplateData(rawDb);

    rawDb.exec('BEGIN;');
    for (const f of allFiles.filter((name) => name >= '0034_')) {
      rawDb.exec(fs.readFileSync(path.join(migrationsDir, f), 'utf8'));
    }
    rawDb.exec('COMMIT;');

    assertPre0034DataPreserved(rawDb);

    // Verify FK enforcement remains active after 0034..0037
    expect(() =>
      rawDb
        .prepare(
          `INSERT INTO application_template_versions (id, template_id, version_number, blueprint_json, checksum_sha256, published_at, created_at)
           VALUES ('bad_ver', 'nonexistent_tmpl', 1, '{}', 'chk', '2026-01-01T00:00:00Z', '2026-01-01T00:00:00Z')`
        )
        .run()
    ).toThrow(/FOREIGN KEY/i);

    // 2. Also verify LocalD1Database.applyMigrations() incremental upgrade preserves all rows
    const localDb = new LocalD1Database(':memory:');
    cleanups.push(() => localDb.raw.close());
    const tmpPreDir = fs.mkdtempSync(path.join(os.tmpdir(), 'clareos-pre0034-'));
    cleanups.push(() => fs.rmSync(tmpPreDir, { recursive: true, force: true }));
    for (const f of allFiles.filter((name) => name < '0034_')) {
      fs.copyFileSync(path.join(migrationsDir, f), path.join(tmpPreDir, f));
    }
    localDb.applyMigrations(tmpPreDir);
    seedPre0034TemplateData(localDb.raw);
    localDb.applyMigrations(migrationsDir);
    assertPre0034DataPreserved(localDb.raw);
  });

  it('P0.1b preserves populated template data when ensureD1SchemaBootstrapped() executes 0034 rebuild with PRAGMA foreign_keys=ON', async () => {
    const migrationsDir = path.resolve(process.cwd(), 'migrations');
    const allFiles = fs
      .readdirSync(migrationsDir)
      .filter((f) => f.endsWith('.sql'))
      .sort();

    const db = new LocalD1Database(':memory:');
    cleanups.push(() => db.raw.close());
    // Enforce foreign keys without allowing pragma toggle
    for (const f of allFiles.filter((name) => name < '0034_')) {
      db.raw.exec(fs.readFileSync(path.join(migrationsDir, f), 'utf8'));
    }
    seedPre0034TemplateData(db.raw);

    // Simulate Cloudflare D1 where PRAGMA foreign_keys = OFF is ignored/unavailable
    const wrappedDb = {
      prepare: (query: string) => {
        if (/PRAGMA\s+foreign_keys\s*=\s*OFF/i.test(query)) {
          return {
            bind: () => wrappedDb.prepare(query),
            first: async () => null,
            all: async () => ({ results: [], success: true }),
            run: async () => ({ success: true }),
          };
        }
        return db.prepare(query);
      },
      batch: db.batch.bind(db),
      exec: db.exec.bind(db),
    };

    await ensureD1SchemaBootstrapped(wrappedDb);
    assertPre0034DataPreserved(db.raw);
  });

  it('P0.2 eliminates /api/health migration split-brain across mixed, overlapping, legacy, and failed migration histories', async () => {
    const now = new Date().toISOString();

    // 1. Mixed split history: 0001..0027 in _wm_migrations and 0028..0037 in d1_migrations -> healthy 200 (applied=37)
    const splitCtx = createTestEnv();
    cleanups.push(splitCtx.cleanup);
    await splitCtx.db.exec(
      `DELETE FROM _wm_migrations WHERE name >= '0028_';` +
        `CREATE TABLE IF NOT EXISTS d1_migrations (id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT UNIQUE, applied_at TEXT NOT NULL);`
    );
    for (const m of REQUIRED_MIGRATIONS.filter((name) => name >= '0028_')) {
      await splitCtx.db
        .prepare(`INSERT INTO d1_migrations (name, applied_at) VALUES (?, ?)`)
        .bind(m, now)
        .run();
    }
    const splitStatus = await getSchemaMigrationStatus(splitCtx.db);
    expect(splitStatus.applied.length).toBe(REQUIRED_MIGRATIONS.length);
    expect(splitStatus.missing).toEqual([]);
    await expect(
      ensureD1SchemaBootstrapped(splitCtx.db, { disableRuntimeMutations: true })
    ).resolves.toBeUndefined();
    const splitHealthRes = await splitCtx.app.fetch(
      new Request('https://clareos.example.com/api/health'),
      splitCtx.env
    );
    expect(splitHealthRes.status).toBe(200);
    const splitHealth = (await splitHealthRes.json()) as {
      ok: boolean;
      migrations: { required: number; applied: number };
    };
    expect(splitHealth.ok).toBe(true);
    expect(splitHealth.migrations.applied).toBe(REQUIRED_MIGRATIONS.length);

    // 2. Overlapping partial migration history: 35 unique migrations even though total rows = 45 (> 37)
    // Previously /api/health had split-brain count discrepancies; must deduplicate and report 503 migrations_pending
    await splitCtx.db.exec(`DELETE FROM _wm_migrations; DELETE FROM d1_migrations;`);
    for (const m of REQUIRED_MIGRATIONS.slice(0, 35)) {
      await splitCtx.db
        .prepare(`INSERT INTO _wm_migrations (name, applied_at, status) VALUES (?, ?, 'applied')`)
        .bind(m, now)
        .run();
    }
    for (const m of REQUIRED_MIGRATIONS.slice(0, 10)) {
      await splitCtx.db
        .prepare(`INSERT INTO d1_migrations (name, applied_at) VALUES (?, ?)`)
        .bind(m, now)
        .run();
    }
    await expect(
      ensureD1SchemaBootstrapped(splitCtx.db, { disableRuntimeMutations: true })
    ).rejects.toThrow(/missing required migrations/i);
    const overlapHealthRes = await splitCtx.app.fetch(
      new Request('https://clareos.example.com/api/health'),
      splitCtx.env
    );
    expect(overlapHealthRes.status).toBe(503);
    const overlapHealth = (await overlapHealthRes.json()) as {
      ok: boolean;
      status: string;
      database: string;
      migrations: { required: number; applied: number; missingCount: number };
    };
    expect(overlapHealth.ok).toBe(false);
    expect(overlapHealth.status).toBe('degraded');
    expect(overlapHealth.database).toBe('migrations_pending');
    expect(overlapHealth.migrations).toEqual({
      required: REQUIRED_MIGRATIONS.length,
      applied: 35,
      missingCount: REQUIRED_MIGRATIONS.length - 35,
    });

    // 3. Failed migration in _wm_migrations overrides d1_migrations presence -> 503 degraded
    await splitCtx.db.exec(`DELETE FROM _wm_migrations; DELETE FROM d1_migrations;`);
    for (const m of REQUIRED_MIGRATIONS) {
      await splitCtx.db
        .prepare(`INSERT INTO d1_migrations (name, applied_at) VALUES (?, ?)`)
        .bind(m, now)
        .run();
    }
    await splitCtx.db
      .prepare(`INSERT INTO _wm_migrations (name, applied_at, status) VALUES (?, ?, 'failed')`)
      .bind('0034_phaseD_catalog_template_promotion.sql', now)
      .run();
    await expect(
      ensureD1SchemaBootstrapped(splitCtx.db, { disableRuntimeMutations: true })
    ).rejects.toThrow(/0034_phaseD_catalog_template_promotion\.sql/);
    const failedHealthRes = await splitCtx.app.fetch(
      new Request('https://clareos.example.com/api/health'),
      splitCtx.env
    );
    expect(failedHealthRes.status).toBe(503);
    const failedHealth = (await failedHealthRes.json()) as {
      migrations: { required: number; applied: number; missingCount: number };
    };
    expect(failedHealth.migrations.applied).toBe(REQUIRED_MIGRATIONS.length - 1);
    expect(failedHealth.migrations.missingCount).toBe(1);

    // 4. Legacy _wm_migrations table without a status column -> 200 healthy when all 37 present
    await splitCtx.db.exec(
      `DROP TABLE _wm_migrations;` +
        `CREATE TABLE _wm_migrations (name TEXT PRIMARY KEY, applied_at TEXT NOT NULL);`
    );
    for (const m of REQUIRED_MIGRATIONS) {
      await splitCtx.db
        .prepare(`INSERT INTO _wm_migrations (name, applied_at) VALUES (?, ?)`)
        .bind(m, now)
        .run();
    }
    const legacyHealthRes = await splitCtx.app.fetch(
      new Request('https://clareos.example.com/api/health'),
      splitCtx.env
    );
    expect(legacyHealthRes.status).toBe(200);
  });

  it('P1.2 resolves legacy clareos-APP_KV without duplicates, aborts cross-title KV ambiguity, enforces isolation, and checks R2 capability/buckets', () => {
    const prodCfg: WranglerEnvironmentConfig = {
      env: 'production',
      workerName: 'clareos',
      accountId: '0123456789abcdef0123456789abcdef',
      hasD1: true,
      hasKv: true,
      r2Enabled: true,
      queuesEnabled: false,
      databaseName: 'clareos-db',
      databaseId: null,
      kvNamespaceId: null,
      bucketNames: ['clareos-source-bucket'],
      vars: {},
    };

    // 1. Resolves legacy `clareos-APP_KV` cleanly without proposing creation
    const legacyKvResolved = resolveMissingResourceIdsFromRemote({
      config: prodCfg,
      d1Databases: [{ uuid: '11111111-2222-4333-8444-555555555555', name: 'clareos-db' }],
      kvNamespaces: [{ id: 'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa', title: 'clareos-APP_KV' }],
    });
    expect(legacyKvResolved.errors).toEqual([]);
    expect(legacyKvResolved.missingKvTitle).toBeNull();
    expect(legacyKvResolved.config.kvNamespaceId).toBe('aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa');

    // 2. Detects ambiguity when BOTH `clareos-app-kv` AND `clareos-APP_KV` exist and aborts safely
    const crossTitleAmbiguous = resolveMissingResourceIdsFromRemote({
      config: prodCfg,
      d1Databases: [{ uuid: '11111111-2222-4333-8444-555555555555', name: 'clareos-db' }],
      kvNamespaces: [
        { id: 'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa', title: 'clareos-app-kv' },
        { id: 'bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb', title: 'clareos-APP_KV' },
      ],
    });
    expect(crossTitleAmbiguous.config.kvNamespaceId).toBeNull();
    expect(crossTitleAmbiguous.missingKvTitle).toBeNull();
    expect(crossTitleAmbiguous.errors.some((e) => e.includes('Ambiguous KV namespaces'))).toBe(true);

    // 3. Staging never resolves production's `clareos-APP_KV`, and rejects cross-environment explicit ID
    const stagingMissing = resolveMissingResourceIdsFromRemote({
      config: {
        ...prodCfg,
        env: 'staging',
        workerName: 'clareos-staging',
        databaseName: 'clareos-db-staging',
        bucketNames: ['clareos-source-bucket-staging'],
      },
      d1Databases: [{ uuid: '22222222-2222-4333-8444-555555555555', name: 'clareos-db-staging' }],
      kvNamespaces: [{ id: 'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa', title: 'clareos-APP_KV' }],
    });
    expect(stagingMissing.config.kvNamespaceId).toBeNull();
    expect(stagingMissing.missingKvTitle).toBe('clareos-app-kv-staging');

    const crossEnvKvCheck = validateRemoteResourcesAndSecrets({
      config: {
        ...prodCfg,
        env: 'staging',
        workerName: 'clareos-staging',
        databaseName: 'clareos-db-staging',
        databaseId: '22222222-2222-4333-8444-555555555555',
        kvNamespaceId: 'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa',
        bucketNames: ['clareos-source-bucket-staging'],
      },
      d1Databases: [{ uuid: '22222222-2222-4333-8444-555555555555', name: 'clareos-db-staging' }],
      kvNamespaces: [{ id: 'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa', title: 'clareos-APP_KV' }],
      r2CapabilityEnabled: true,
      r2Buckets: [{ name: 'clareos-source-bucket-staging' }],
      secretNames: ['ENCRYPTION_KEY'],
    });
    expect(crossEnvKvCheck.valid).toBe(false);
    expect(crossEnvKvCheck.errors.some((e) => e.includes('KV environment isolation violation'))).toBe(true);

    // 4. Parses Wrangler `r2 bucket list` text output & rejects disabled R2 or missing R2 bucket
    const parsedBuckets = parseWranglerR2BucketListOutput(
      'name: clareos-source-bucket\ncreation_date: 2026-01-01T00:00:00.000Z\n\nname: clareos-source-bucket-staging\ncreation_date: 2026-01-02T00:00:00.000Z\n'
    );
    expect(parsedBuckets.map((b) => b.name)).toEqual([
      'clareos-source-bucket',
      'clareos-source-bucket-staging',
    ]);
    expect(isR2NotEnabledError('Please enable R2 through the Cloudflare Dashboard [code: 10042]')).toBe(true);

    const r2Disabled = validateRemoteResourcesAndSecrets({
      config: {
        ...prodCfg,
        databaseId: '11111111-2222-4333-8444-555555555555',
        kvNamespaceId: 'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa',
      },
      d1Databases: [{ uuid: '11111111-2222-4333-8444-555555555555', name: 'clareos-db' }],
      kvNamespaces: [{ id: 'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa', title: 'clareos-APP_KV' }],
      r2CapabilityEnabled: false,
      r2Error: 'Please enable R2 through the Cloudflare Dashboard [code: 10042]',
      secretNames: ['ENCRYPTION_KEY', 'APP_URL'],
    });
    expect(r2Disabled.valid).toBe(false);
    expect(r2Disabled.errors.some((e) => e.includes('Cloudflare R2 is not enabled'))).toBe(true);

    const r2Missing = validateRemoteResourcesAndSecrets({
      config: {
        ...prodCfg,
        databaseId: '11111111-2222-4333-8444-555555555555',
        kvNamespaceId: 'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa',
      },
      d1Databases: [{ uuid: '11111111-2222-4333-8444-555555555555', name: 'clareos-db' }],
      kvNamespaces: [{ id: 'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa', title: 'clareos-APP_KV' }],
      r2CapabilityEnabled: true,
      r2Buckets: [],
      secretNames: ['ENCRYPTION_KEY', 'APP_URL'],
    });
    expect(r2Missing.valid).toBe(false);
    expect(r2Missing.errors.some((e) => e.includes('Configured R2 bucket "clareos-source-bucket" does not exist'))).toBe(true);

    // 5. Preserves existing Worker secrets without overwriting
    const existingSecretPlan = planOneClickSecrets({
      env: 'production',
      existingSecretNames: ['ENCRYPTION_KEY', 'SESSION_SECRET', 'APP_URL'],
      envVars: { ENCRYPTION_KEY: 'new-key', SESSION_SECRET: 'new-sess', APP_URL: 'https://other.example' },
      allowKeyGeneration: true,
    });
    expect(existingSecretPlan.toProvision).toEqual([]);
    expect(existingSecretPlan.errors).toEqual([]);
  });

  it('P1.1 and P1.3 enforce CodeQL Default vs Advanced Setup JSON detection and full Git history secret scanning', () => {
    // 1. Validate CI workflow uses fetch-depth: 0 and inspects default-setup JSON state safely
    const ciYml = fs.readFileSync(path.resolve(process.cwd(), '.github/workflows/ci.yml'), 'utf8');
    expect(ciYml.match(/fetch-depth:\s*0/g)?.length).toBeGreaterThanOrEqual(2);
    expect(ciYml).toContain('/code-scanning/default-setup');
    expect(ciYml).toContain('SETUP_STATE');
    expect(ciYml).toContain('configured');
    expect(ciYml).toContain('not-configured');
    expect(ciYml).toContain('retention-days: 14');
    const sarifArchiveStep = ciYml.split('- name: Archive CodeQL SARIF report')[1]?.split('- name: Dependency audit')[0] ?? '';
    expect(sarifArchiveStep).not.toContain('continue-on-error: true');
    expect(ciYml).toContain('continue-on-error: true'); // optional coverage publishing must not mask test/build/security failures

    // 2. Test full Git history secret scanner against temporary full Git repos
    const gitRepo = fs.mkdtempSync(path.join(os.tmpdir(), 'clareos-git-scan-'));
    cleanups.push(() => fs.rmSync(gitRepo, { recursive: true, force: true }));
    const git = (...args: string[]) =>
      execFileSync('git', args, {
        cwd: gitRepo,
        encoding: 'utf8',
        env: {
          ...process.env,
          GIT_AUTHOR_NAME: 'Test',
          GIT_AUTHOR_EMAIL: 'test@example.com',
          GIT_COMMITTER_NAME: 'Test',
          GIT_COMMITTER_EMAIL: 'test@example.com',
        },
      });

    git('init');
    // Empty .git repo with 0 commits -> unverified
    const emptyScan = scanGitRepository(gitRepo, { runGitleaks: false });
    expect(emptyScan.status).toBe('unverified');
    expect(emptyScan.historyComplete).toBe(false);

    // Clean initial commit with space in filename -> passed
    fs.writeFileSync(path.join(gitRepo, 'hello world.txt'), 'clean file\n');
    git('add', 'hello world.txt');
    git('commit', '-m', 'clean initial commit');
    const cleanScan = scanGitRepository(gitRepo, { runGitleaks: false });
    expect(cleanScan.status).toBe('passed');
    expect(cleanScan.historyComplete).toBe(true);

    // Commit a secret and later remove it from HEAD -> full history scan still catches it!
    fs.writeFileSync(path.join(gitRepo, 'config with spaces.ts'), 'export const tok = "cfat_abcdefghijklmnopqrstuvwxyz1234";\n');
    git('add', 'config with spaces.ts');
    git('commit', '-m', 'accidental secret');
    git('rm', 'config with spaces.ts');
    git('commit', '-m', 'remove secret from head');

    const leakedScan = scanGitRepository(gitRepo, { runGitleaks: false });
    expect(leakedScan.status).toBe('failed');
    expect(leakedScan.historyComplete).toBe(true);
    expect(leakedScan.confirmedCredentials.some((f) => f.path === 'config with spaces.ts')).toBe(true);
  });

  it('reconciles known pre-P0.1 0034 migration checksum in LocalD1Database without data loss while still rejecting arbitrary drift', () => {
    const db = new LocalD1Database(':memory:');
    cleanups.push(() => db.raw.close());

    const migrationsDir = path.resolve(process.cwd(), 'migrations');
    db.applyMigrations(migrationsDir);

    // Simulate an existing self-hosted DB created with the pre-P0.1 0034 checksum
    db.raw
      .prepare(`UPDATE _wm_migrations SET checksum = ? WHERE name = ?`)
      .run(
        '715a50bb4ac98db6e432857dc9c0fa0466351b84cdf007ee680e9e3ce2bc870e',
        '0034_phaseD_catalog_template_promotion.sql'
      );

    expect(() => db.applyMigrations(migrationsDir)).not.toThrow();

    const expectedSha = createHash('sha256')
      .update(fs.readFileSync(path.join(migrationsDir, '0034_phaseD_catalog_template_promotion.sql'), 'utf8'))
      .digest('hex');
    const updatedRow = db.raw
      .prepare(`SELECT checksum FROM _wm_migrations WHERE name = ?`)
      .get('0034_phaseD_catalog_template_promotion.sql') as { checksum: string };
    expect(updatedRow.checksum).toBe(expectedSha);

    // Any arbitrary/tampered checksum still fails closed
    db.raw
      .prepare(`UPDATE _wm_migrations SET checksum = ? WHERE name = ?`)
      .run('deadbeef'.repeat(8), '0034_phaseD_catalog_template_promotion.sql');
    expect(() => db.applyMigrations(migrationsDir)).toThrow(/Migration checksum drift detected/);
  });

  it('enforces hardened SQL migration safety checks and fail-closed stale backup detection', () => {
    const migrationsDir = path.resolve(process.cwd(), 'migrations');
    const diskFiles = fs.readdirSync(migrationsDir).filter((f) => f.endsWith('.sql')).sort();
    for (const file of diskFiles) {
      const sql = fs.readFileSync(path.join(migrationsDir, file), 'utf8');
      expect(inspectMigrationSqlSafety(file, sql)).toEqual([]);
    }

    expect(inspectMigrationSqlSafety('9999_pragma.sql', 'PRAGMA foreign_keys = OFF;').length).toBeGreaterThan(0);
    expect(
      inspectMigrationSqlSafety(
        '9999_stale_backup.sql',
        'CREATE TABLE IF NOT EXISTS _mig9999_bak AS SELECT * FROM users; DROP TABLE _mig9999_bak;'
      ).length
    ).toBeGreaterThan(0);
    expect(
      inspectMigrationSqlSafety(
        '9999_if_not_exists_new.sql',
        'CREATE TABLE IF NOT EXISTS users_new (id TEXT); INSERT INTO users_new SELECT id FROM users; DROP TABLE users; ALTER TABLE users_new RENAME TO users;'
      ).length
    ).toBeGreaterThan(0);
    expect(
      inspectMigrationSqlSafety(
        '9999_insert_ignore_rebuild.sql',
        'CREATE TABLE users_new (id TEXT); INSERT OR IGNORE INTO users_new SELECT id FROM users; DROP TABLE users; ALTER TABLE users_new RENAME TO users;'
      ).length
    ).toBeGreaterThan(0);

    // Simulate a stale leftover backup table before running 0034 -> must abort and leave application_templates intact
    const localDb = new LocalD1Database(':memory:');
    cleanups.push(() => localDb.raw.close());
    const tmpPreDir = fs.mkdtempSync(path.join(os.tmpdir(), 'clareos-stale0034-'));
    cleanups.push(() => fs.rmSync(tmpPreDir, { recursive: true, force: true }));
    for (const f of diskFiles.filter((name) => name < '0034_')) {
      fs.copyFileSync(path.join(migrationsDir, f), path.join(tmpPreDir, f));
    }
    localDb.applyMigrations(tmpPreDir);
    seedPre0034TemplateData(localDb.raw);
    localDb.raw.exec(`CREATE TABLE _mig0034_template_versions_backup (id TEXT);`);

    expect(() => localDb.applyMigrations(migrationsDir)).toThrow(/already exists/i);
    const intactTemplates = localDb.raw.prepare(`SELECT COUNT(*) AS cnt FROM application_templates`).get() as { cnt: number };
    expect(intactTemplates.cnt).toBe(2);
  });

  it('preserves organization_members across 0005 SQL rebuild and preserves custom_permissions_json in bootstrap when upgrading', async () => {
    const migrationsDir = path.resolve(process.cwd(), 'migrations');
    const diskFiles = fs.readdirSync(migrationsDir).filter((f) => f.endsWith('.sql')).sort();

    // 1. Raw SQL 0001..0004 -> seed members -> apply 0005
    const rawDb = new DatabaseSync(':memory:');
    cleanups.push(() => rawDb.close());
    rawDb.exec('PRAGMA foreign_keys = ON;');
    for (const f of diskFiles.filter((name) => name < '0005_')) {
      rawDb.exec(fs.readFileSync(path.join(migrationsDir, f), 'utf8'));
    }
    const now = '2026-01-01T00:00:00.000Z';
    rawDb.exec(`
      INSERT INTO users (id, email, password_hash, full_name, created_at, updated_at)
        VALUES ('u_admin', 'a@example.com', 'h', 'Admin', '${now}', '${now}'),
               ('u_dev', 'd@example.com', 'h', 'Dev', '${now}', '${now}');
      INSERT INTO organizations (id, name, slug, owner_user_id, created_at, updated_at)
        VALUES ('o1', 'Org 1', 'org-1', 'u_admin', '${now}', '${now}');
      INSERT INTO organization_members (id, organization_id, user_id, role, invited_by, created_at, updated_at)
        VALUES ('m1', 'o1', 'u_admin', 'org_admin', NULL, '${now}', '${now}'),
               ('m2', 'o1', 'u_dev', 'developer', 'u_admin', '${now}', '${now}');
    `);
    rawDb.exec('BEGIN;');
    rawDb.exec(fs.readFileSync(path.join(migrationsDir, '0005_identity_and_rbac.sql'), 'utf8'));
    rawDb.exec('COMMIT;');

    const members = rawDb.prepare(`SELECT id, role, custom_permissions_json FROM organization_members ORDER BY id`).all() as Array<{
      id: string;
      role: string;
      custom_permissions_json: string;
    }>;
    expect(members).toEqual([
      { id: 'm1', role: 'org_admin', custom_permissions_json: '{}' },
      { id: 'm2', role: 'developer', custom_permissions_json: '{}' },
    ]);
    // Operator role now allowed; invalid role rejected
    rawDb.exec(`INSERT INTO users (id, email, password_hash, full_name, created_at, updated_at) VALUES ('u_op', 'op@example.com', 'h', 'Op', '${now}', '${now}');`);
    expect(() =>
      rawDb.exec(`INSERT INTO organization_members (id, organization_id, user_id, role, custom_permissions_json, created_at, updated_at) VALUES ('m3', 'o1', 'u_op', 'operator', '{"deploy":true}', '${now}', '${now}');`)
    ).not.toThrow();
    expect(() =>
      rawDb.exec(`INSERT INTO organization_members (id, organization_id, user_id, role, custom_permissions_json, created_at, updated_at) VALUES ('m4', 'o1', 'u_op', 'invalid_role', '{}', '${now}', '${now}');`)
    ).toThrow(/CHECK constraint failed/i);

    // 2. Bootstrap upgrade preserves non-empty custom_permissions_json when table had custom_permissions_json without operator role
    const bootDb = new LocalD1Database(':memory:');
    cleanups.push(() => bootDb.raw.close());
    for (const f of diskFiles.filter((name) => name < '0005_')) {
      bootDb.raw.exec(fs.readFileSync(path.join(migrationsDir, f), 'utf8'));
    }
    bootDb.raw.exec(`
      INSERT INTO users (id, email, password_hash, full_name, created_at, updated_at)
        VALUES ('u1', 'u1@example.com', 'h', 'User One', '${now}', '${now}');
      INSERT INTO organizations (id, name, slug, owner_user_id, created_at, updated_at)
        VALUES ('o1', 'Org 1', 'org-1', 'u1', '${now}', '${now}');
      ALTER TABLE organization_members ADD COLUMN custom_permissions_json TEXT NOT NULL DEFAULT '{}';
      INSERT INTO organization_members (id, organization_id, user_id, role, custom_permissions_json, created_at, updated_at)
        VALUES ('m_custom', 'o1', 'u1', 'developer', '{"secrets.read":true}', '${now}', '${now}');
    `);
    await ensureD1SchemaBootstrapped(bootDb);
    const preserved = bootDb.raw
      .prepare(`SELECT role, custom_permissions_json FROM organization_members WHERE id = 'm_custom'`)
      .get() as { role: string; custom_permissions_json: string };
    expect(preserved).toEqual({ role: 'developer', custom_permissions_json: '{"secrets.read":true}' });
  });
});

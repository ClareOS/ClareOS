import { afterEach, describe, expect, it } from 'vitest';
import { runScheduledSyncTasks } from '../src/worker/index';
import { hashPasswordArgon2id } from '../src/worker/crypto';
import { upsertDiscoveredCatalogEntry } from '../src/worker/services/catalog-discovery-service';
import {
  CatalogEvaluationError,
  evaluateCatalogRepository,
} from '../src/worker/services/catalog-evaluation-service';
import { createTestEnv, registerTestUser } from './test-harness';

interface MockRepoTree {
  commitSha: string;
  truncated?: boolean;
  failTreeStatus?: number;
  failCommitStatus?: number;
  failFilePaths?: Record<string, number>;
  rateLimitRemaining?: number;
  files: Record<string, string>;
}

function encodeBase64(text: string): string {
  return Buffer.from(text, 'utf8').toString('base64');
}

function createGithubMockFetch(repos: Record<string, MockRepoTree>): typeof fetch {
  return async (input) => {
    const rawUrl = typeof input === 'string' ? input : input instanceof URL ? input.toString() : input.url;
    const url = new URL(rawUrl);

    if (url.hostname !== 'api.github.com') {
      return new Response(JSON.stringify({ error: 'Unexpected host' }), { status: 404 });
    }

    // Org discovery endpoint
    const orgMatch = url.pathname.match(/^\/orgs\/([^/]+)\/repos$/);
    if (orgMatch) {
      return new Response(
        JSON.stringify([
          {
            full_name: 'cloudflare/workers-sdk',
            name: 'workers-sdk',
            owner: { login: 'cloudflare' },
            html_url: 'https://github.com/cloudflare/workers-sdk',
            description: 'Cloudflare Workers SDK monorepo',
            topics: ['cloudflare-workers'],
            language: 'TypeScript',
            stargazers_count: 3500,
            forks_count: 500,
            archived: false,
            disabled: false,
            default_branch: 'main',
            license: { spdx_id: 'MIT', name: 'MIT License' },
            pushed_at: new Date().toISOString(),
            updated_at: new Date().toISOString(),
          },
        ]),
        {
          status: 200,
          headers: { 'Content-Type': 'application/json', 'x-ratelimit-remaining': '50' },
        }
      );
    }

    // Commit lookup
    const commitMatch = url.pathname.match(/^\/repos\/([^/]+\/[^/]+)\/commits\/(.+)$/);
    if (commitMatch) {
      const fullName = commitMatch[1];
      const spec = repos[fullName];
      if (!spec) return new Response(JSON.stringify({ message: 'Not Found' }), { status: 404 });
      if (spec.failCommitStatus) {
        return new Response(JSON.stringify({ message: 'Rate limit or error' }), {
          status: spec.failCommitStatus,
          headers: { 'x-ratelimit-remaining': '0' },
        });
      }
      return new Response(JSON.stringify({ sha: spec.commitSha }), {
        status: 200,
        headers: {
          'Content-Type': 'application/json',
          'x-ratelimit-remaining': String(spec.rateLimitRemaining ?? 55),
        },
      });
    }

    // Git tree lookup
    const treeMatch = url.pathname.match(/^\/repos\/([^/]+\/[^/]+)\/git\/trees\/(.+)$/);
    if (treeMatch) {
      const fullName = treeMatch[1];
      const spec = repos[fullName];
      if (!spec) return new Response(JSON.stringify({ message: 'Not Found' }), { status: 404 });
      if (spec.failTreeStatus) {
        return new Response(JSON.stringify({ message: 'API rate limit exceeded' }), {
          status: spec.failTreeStatus,
          headers: { 'x-ratelimit-remaining': '0' },
        });
      }
      return new Response(
        JSON.stringify({
          sha: spec.commitSha,
          truncated: Boolean(spec.truncated),
          tree: Object.keys(spec.files).map((p) => ({
            path: p,
            type: 'blob',
            size: Buffer.byteLength(spec.files[p], 'utf8'),
          })),
        }),
        {
          status: 200,
          headers: {
            'Content-Type': 'application/json',
            'x-ratelimit-remaining': String(spec.rateLimitRemaining ?? 55),
          },
        }
      );
    }

    // File contents lookup
    const contentMatch = url.pathname.match(/^\/repos\/([^/]+\/[^/]+)\/contents\/(.+)$/);
    if (contentMatch) {
      const fullName = contentMatch[1];
      const filePath = decodeURIComponent(contentMatch[2]);
      const spec = repos[fullName];
      if (!spec) return new Response(JSON.stringify({ message: 'Not Found' }), { status: 404 });

      const forcedFail = spec.failFilePaths?.[filePath];
      if (forcedFail) {
        return new Response(JSON.stringify({ message: 'Simulated file fetch failure' }), {
          status: forcedFail,
          headers: { 'x-ratelimit-remaining': String(spec.rateLimitRemaining ?? 50) },
        });
      }

      const content = spec.files[filePath];
      if (content === undefined) {
        return new Response(JSON.stringify({ message: 'Not Found' }), { status: 404 });
      }
      return new Response(
        JSON.stringify({
          type: 'file',
          path: filePath,
          size: Buffer.byteLength(content, 'utf8'),
          encoding: 'base64',
          content: encodeBase64(content),
        }),
        {
          status: 200,
          headers: {
            'Content-Type': 'application/json',
            'x-ratelimit-remaining': String(spec.rateLimitRemaining ?? 55),
          },
        }
      );
    }

    return new Response(JSON.stringify({ message: 'Unhandled GitHub endpoint' }), { status: 404 });
  };
}

describe('Phase B — Cloudflare Compatibility Evaluation & Repository Classification', () => {
  const cleanups: Array<() => void> = [];

  afterEach(() => {
    while (cleanups.length > 0) {
      cleanups.pop()?.();
    }
  });

  function authHeaders(sessionToken: string, csrfToken: string, extra?: Record<string, string>) {
    return {
      Cookie: `wm_session=${sessionToken}`,
      'X-CSRF-Token': csrfToken,
      'Content-Type': 'application/json',
      ...(extra || {}),
    };
  }

  it('evaluates a clean direct ES module Worker as automated ready_to_deploy candidate without executing repo code', async () => {
    const fetchMock = createGithubMockFetch({
      'acme/clean-worker': {
        commitSha: '1111111111111111111111111111111111111111',
        files: {
          'wrangler.toml': `name = "clean-worker"\nmain = "src/index.ts"\ncompatibility_date = "2026-01-01"\n`,
          'package.json': JSON.stringify({
            name: 'clean-worker',
            license: 'MIT',
            scripts: { postinstall: 'echo SHOULD_NEVER_EXECUTE' },
            devDependencies: { wrangler: '^4.0.0' },
          }),
          'src/index.ts': `export default { async fetch() { return new Response('hello'); } };\n`,
          'README.md': '# Clean Edge Worker\nZero-dependency JSON API Worker.\n',
        },
      },
    });
    const ctx = createTestEnv(fetchMock);
    cleanups.push(ctx.cleanup);

    const { id } = await upsertDiscoveredCatalogEntry(ctx.env, {
      sourceKey: 'test',
      repoFullName: 'acme/clean-worker',
      latestCommitSha: '1111111111111111111111111111111111111111',
      licenseSpdx: 'MIT',
      licenseName: 'MIT License',
    });

    const evalRun = await evaluateCatalogRepository(ctx.env, id);
    expect(evalRun.evaluationStatus).toBe('completed');
    expect(evalRun.suggestedClassification).toBe('ready_to_deploy');
    expect(evalRun.deploymentTarget).toBe('cloudflare_workers');
    expect(evalRun.completenessState).toBe('automated_deployment_candidate');
    expect(evalRun.buildManifest.isPreBuiltModuleDeployable).toBe(true);
    expect(evalRun.buildManifest.clareosEngineCompatible).toBe(true);
    expect(evalRun.buildManifest.lifecycleScripts).toEqual([
      { name: 'postinstall', command: 'echo SHOULD_NEVER_EXECUTE' },
    ]);
    expect(evalRun.securityFindings.some((f) => f.type === 'lifecycle_script')).toBe(true);
    expect(evalRun.checks.auditNotice).toMatch(/not admin|Automated static analysis only/i);
  });

  it('distinguishes supported vs unsupported Cloudflare services and preserves unknown Wrangler keys', async () => {
    const fetchMock = createGithubMockFetch({
      'acme/supported-worker': {
        commitSha: '2222222222222222222222222222222222222222',
        files: {
          'wrangler.jsonc': `{
            "name": "supported-worker",
            "main": "src/index.ts",
            "compatibility_date": "2026-01-01",
            "account_id": "1234567890abcdef1234567890abcdef",
            "d1_databases": [{ "binding": "DB", "database_name": "app-db", "database_id": "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee" }],
            "kv_namespaces": [{ "binding": "CACHE", "id": "0123456789abcdef0123456789abcdef" }],
            "r2_buckets": [{ "binding": "ASSETS", "bucket_name": "app-assets" }],
            "durable_objects": { "bindings": [{ "name": "COUNTER", "class_name": "CounterDO" }] },
            "queues": { "producers": [{ "binding": "JOBS", "queue": "jobs-queue" }] },
            "services": [{ "binding": "AUTH", "service": "auth-worker" }],
            "placement": { "mode": "smart" },
            "triggers": { "crons": ["*/5 * * * *"] }
          }`,
          'src/index.ts': `export class CounterDO {}\nexport default { async fetch() { return new Response('ok'); } };`,
        },
      },
      'acme/ai-vectorize-worker': {
        commitSha: '3333333333333333333333333333333333333333',
        files: {
          'wrangler.toml': `name = "rag-worker"\nmain = "src/index.ts"\ncompatibility_date = "2026-01-01"\n[ai]\nbinding = "AI"\n[[vectorize]]\nbinding = "VEC"\nindex_name = "docs-idx"\n[browser]\nbinding = "BROWSER"\n[[hyperdrive]]\nbinding = "HD"\nid = "11111111222222223333333344444444"\n`,
          'src/index.ts': `export default { async fetch() { return new Response('rag'); } };`,
        },
      },
    });
    const ctx = createTestEnv(fetchMock);
    cleanups.push(ctx.cleanup);

    const { id: supId } = await upsertDiscoveredCatalogEntry(ctx.env, {
      sourceKey: 'test',
      repoFullName: 'acme/supported-worker',
      latestCommitSha: '2222222222222222222222222222222222222222',
    });
    const supRun = await evaluateCatalogRepository(ctx.env, supId);
    expect(supRun.suggestedClassification).toBe('deployable_with_config');
    expect(supRun.checks.wrangler.hardcodedAccountId).toBe(true);
    expect(supRun.checks.wrangler.hardcodedResourceIds).toEqual(['d1:DB', 'kv:CACHE']);
    expect(supRun.checks.wrangler.preservedUnknownKeys).toContain('placement');
    expect(supRun.checks.wrangler.preservedUnknownKeys).toContain('triggers');
    for (const svcId of ['workers', 'd1', 'r2', 'kv', 'durable_objects', 'queues', 'services'] as const) {
      const item = supRun.supportedServices.find((s) => s.service === svcId);
      expect(item?.detectedInRepo).toBe(true);
      expect(item?.supportedByClareos).toBe(true);
    }

    const { id: unsupId } = await upsertDiscoveredCatalogEntry(ctx.env, {
      sourceKey: 'test',
      repoFullName: 'acme/ai-vectorize-worker',
      latestCommitSha: '3333333333333333333333333333333333333333',
    });
    const unsupRun = await evaluateCatalogRepository(ctx.env, unsupId);
    expect(unsupRun.suggestedClassification).toBe('requires_manual_migration');
    for (const svcId of ['workers_ai', 'vectorize', 'browser_rendering', 'hyperdrive'] as const) {
      const item = unsupRun.supportedServices.find((s) => s.service === svcId);
      expect(item?.detectedInRepo).toBe(true);
      expect(item?.supportedByClareos).toBe(false);
      expect(item?.supportStatus).toBe('not_supported');
    }
  });

  it('detects Pages, hybrid frameworks, native addons, Node-only APIs, and external services accurately', async () => {
    const fetchMock = createGithubMockFetch({
      'acme/pages-site': {
        commitSha: 'aaaa1111aaaa1111aaaa1111aaaa1111aaaa1111',
        files: {
          'wrangler.toml': `name = "pages-app"\npages_build_output_dir = "dist"\n`,
          'functions/api/hello.ts': `export const onRequest = () => new Response('hi');`,
        },
      },
      'acme/next-hybrid': {
        commitSha: 'bbbb2222bbbb2222bbbb2222bbbb2222bbbb2222',
        files: {
          'package.json': JSON.stringify({
            name: 'next-edge',
            dependencies: { next: '15.0.0', '@opennextjs/cloudflare': '^1.0.0' },
          }),
          'next.config.mjs': `export default {};`,
          'wrangler.toml': `name = "next-edge"\nmain = ".open-next/worker.js"\n`,
        },
      },
      'acme/node-native-app': {
        commitSha: 'cccc3333cccc3333cccc3333cccc3333cccc3333',
        files: {
          'wrangler.toml': `name = "img-api"\nmain = "src/index.ts"\ncompatibility_date = "2026-01-01"\n`,
          'package.json': JSON.stringify({
            name: 'img-api',
            dependencies: { sharp: '^0.33.0' },
          }),
          'src/index.ts': `import { execSync } from 'node:child_process';\nexport default { async fetch() { return new Response(String(execSync)); } };`,
        },
      },
      'acme/stripe-postgres-worker': {
        commitSha: 'dddd4444dddd4444dddd4444dddd4444dddd4444',
        files: {
          'wrangler.toml': `name = "billing-worker"\nmain = "src/index.ts"\ncompatibility_date = "2026-01-01"\n`,
          'package.json': JSON.stringify({
            name: 'billing-worker',
            dependencies: { stripe: '^16.0.0', '@neondatabase/serverless': '^0.10.0' },
          }),
          '.env.example': `STRIPE_SECRET_KEY=your-stripe-key-here\nDATABASE_URL=postgres://user:pass@localhost:5432/app\n`,
          'src/index.ts': `export default { async fetch() { return new Response('ok'); } };`,
        },
      },
    });
    const ctx = createTestEnv(fetchMock);
    cleanups.push(ctx.cleanup);

    const pEntry = await upsertDiscoveredCatalogEntry(ctx.env, {
      sourceKey: 'test',
      repoFullName: 'acme/pages-site',
      latestCommitSha: 'aaaa1111aaaa1111aaaa1111aaaa1111aaaa1111',
    });
    const pRun = await evaluateCatalogRepository(ctx.env, pEntry.id);
    expect(pRun.deploymentTarget).toBe('cloudflare_pages');
    expect(pRun.suggestedClassification).toBe('requires_manual_migration');

    const hEntry = await upsertDiscoveredCatalogEntry(ctx.env, {
      sourceKey: 'test',
      repoFullName: 'acme/next-hybrid',
      latestCommitSha: 'bbbb2222bbbb2222bbbb2222bbbb2222bbbb2222',
    });
    const hRun = await evaluateCatalogRepository(ctx.env, hEntry.id);
    expect(hRun.deploymentTarget).toBe('hybrid_framework');
    expect(hRun.suggestedClassification).toBe('requires_manual_migration');

    const nEntry = await upsertDiscoveredCatalogEntry(ctx.env, {
      sourceKey: 'test',
      repoFullName: 'acme/node-native-app',
      latestCommitSha: 'cccc3333cccc3333cccc3333cccc3333cccc3333',
    });
    const nRun = await evaluateCatalogRepository(ctx.env, nEntry.id);
    expect(nRun.suggestedClassification).toBe('requires_manual_migration');
    expect(nRun.dependencyRisks.some((r) => r.packageName === 'sharp' && r.category === 'native_addon' && r.severity === 'blocking')).toBe(true);
    expect(nRun.dependencyRisks.some((r) => r.packageName === 'child_process' && r.category === 'node_only_runtime')).toBe(true);

    const extEntry = await upsertDiscoveredCatalogEntry(ctx.env, {
      sourceKey: 'test',
      repoFullName: 'acme/stripe-postgres-worker',
      latestCommitSha: 'dddd4444dddd4444dddd4444dddd4444dddd4444',
    });
    const extRun = await evaluateCatalogRepository(ctx.env, extEntry.id);
    expect(extRun.suggestedClassification).toBe('requires_external_services');
    expect(extRun.externalServices.some((e) => e.provider === 'stripe')).toBe(true);
    expect(extRun.externalServices.some((e) => e.provider === 'postgresql')).toBe(true);
    // Safe placeholders in .env.example must NOT trigger exposed_secret
    expect(extRun.securityFindings.some((f) => f.type === 'exposed_secret')).toBe(false);
  });

  it('enforces secret redaction, never returns raw leaked tokens, and respects license, monorepo, deprecation, and staleness rules', async () => {
    const rawSecret = 'sk_live_51AbCdEfGhIjKlMnOpQrStUvWxYz0123456789';
    const staleDate = new Date(Date.now() - 500 * 24 * 60 * 60 * 1000).toISOString();

    const fetchMock = createGithubMockFetch({
      'acme/leaked-secret': {
        commitSha: 'eeee5555eeee5555eeee5555eeee5555eeee5555',
        files: {
          'wrangler.toml': `name = "leaky"\nmain = "src/index.ts"\ncompatibility_date = "2026-01-01"\n[vars]\nSTRIPE_SECRET_KEY = "${rawSecret}"\n`,
          'src/index.ts': `export default { async fetch() { return new Response('ok'); } };`,
        },
      },
      'cloudflare/monorepo-kit': {
        commitSha: 'ffff6666ffff6666ffff6666ffff6666ffff6666',
        files: {
          'package.json': JSON.stringify({ name: 'monorepo-root', private: true }),
          'pnpm-lock.yaml': 'lockfileVersion: 9.0\n',
          'LICENSE': 'MIT License\nPermission is hereby granted, free of charge, to any person obtaining a copy...',
          'templates/worker-kv/wrangler.toml': `name = "worker-kv"\nmain = "src/index.ts"\ncompatibility_date = "2026-01-01"\n[[kv_namespaces]]\nbinding = "KV"\n`,
          'templates/worker-kv/src/index.ts': `export default { async fetch() { return new Response('kv'); } };`,
        },
      },
      'acme/archived-repo': {
        commitSha: '7777777777777777777777777777777777777777',
        files: {
          'wrangler.toml': `name = "old-app"\nmain = "src/index.ts"\n`,
          'src/index.ts': `export default { async fetch() { return new Response('old'); } };`,
        },
      },
      'acme/inactive-noassertion': {
        commitSha: '8888888888888888888888888888888888888888',
        files: {
          'wrangler.toml': `name = "steady-app"\nmain = "src/index.ts"\ncompatibility_date = "2025-01-01"\n`,
          'src/index.ts': `export default { async fetch() { return new Response('steady'); } };`,
        },
      },
      'acme/cf-sdk': {
        commitSha: '9999999999999999999999999999999999999999',
        files: {
          'package.json': JSON.stringify({
            name: '@acme/workers-sdk',
            exports: { '.': './dist/index.js' },
            types: './dist/index.d.ts',
            license: 'GPL-3.0',
          }),
          'README.md': '# Workers SDK\nTypeScript client library.\n',
        },
      },
      'acme/docs-only': {
        commitSha: '1212121212121212121212121212121212121212',
        files: {
          'README.md': '# Awesome Cloudflare Docs\nDocumentation only repository.\n',
        },
      },
    });
    const ctx = createTestEnv(fetchMock);
    cleanups.push(ctx.cleanup);

    // 1. Secret leak redaction & needs_review
    const leakEntry = await upsertDiscoveredCatalogEntry(ctx.env, {
      sourceKey: 'test',
      repoFullName: 'acme/leaked-secret',
      latestCommitSha: 'eeee5555eeee5555eeee5555eeee5555eeee5555',
    });
    const leakRun = await evaluateCatalogRepository(ctx.env, leakEntry.id);
    expect(leakRun.suggestedClassification).toBe('needs_review');
    expect(leakRun.securityFindings.some((f) => f.severity === 'critical')).toBe(true);
    expect(JSON.stringify(leakRun)).not.toContain(rawSecret);

    // 2. Monorepo subdir picks up root lockfile + MIT license + example_or_starter
    const monoEntry = await upsertDiscoveredCatalogEntry(ctx.env, {
      sourceKey: 'test',
      repoFullName: 'cloudflare/monorepo-kit',
      subdirPath: 'templates/worker-kv',
      isMonorepoEntry: true,
      latestCommitSha: 'ffff6666ffff6666ffff6666ffff6666ffff6666',
    });
    const monoRun = await evaluateCatalogRepository(ctx.env, monoEntry.id);
    expect(monoRun.suggestedClassification).toBe('example_or_starter');
    expect(monoRun.buildManifest.packageManager).toBe('pnpm');
    expect(monoRun.licenseFindings.category).toBe('permissive_open_source');
    expect(monoRun.licenseFindings.isClearForCommercialUse).toBe(true);

    // 3. Archived repo -> deprecated
    const archEntry = await upsertDiscoveredCatalogEntry(ctx.env, {
      sourceKey: 'test',
      repoFullName: 'acme/archived-repo',
      archived: true,
      latestCommitSha: '7777777777777777777777777777777777777777',
    });
    const archRun = await evaluateCatalogRepository(ctx.env, archEntry.id);
    expect(archRun.suggestedClassification).toBe('deprecated');

    // 4. Stale inactive repo is NOT deprecated and NOASSERTION is never treated as permissive
    const staleEntry = await upsertDiscoveredCatalogEntry(ctx.env, {
      sourceKey: 'test',
      repoFullName: 'acme/inactive-noassertion',
      archived: false,
      disabled: false,
      licenseSpdx: 'NOASSERTION',
      licenseName: 'Other',
      repoPushedAt: staleDate,
      latestCommitSha: '8888888888888888888888888888888888888888',
    });
    const staleRun = await evaluateCatalogRepository(ctx.env, staleEntry.id);
    expect(staleRun.suggestedClassification).not.toBe('deprecated');
    expect(staleRun.suggestedClassification).toBe('ready_to_deploy');
    expect(staleRun.checks.classificationTrace.isStaleRepo).toBe(true);
    expect(staleRun.licenseFindings.category).toBe('unknown');
    expect(staleRun.licenseFindings.isClearForCommercialUse).toBe(false);

    // 5. Framework/library + copyleft licence
    const sdkEntry = await upsertDiscoveredCatalogEntry(ctx.env, {
      sourceKey: 'test',
      repoFullName: 'acme/cf-sdk',
      latestCommitSha: '9999999999999999999999999999999999999999',
    });
    const sdkRun = await evaluateCatalogRepository(ctx.env, sdkEntry.id);
    expect(sdkRun.suggestedClassification).toBe('framework_or_library');
    expect(sdkRun.licenseFindings.category).toBe('copyleft_open_source');
    expect(sdkRun.licenseFindings.isClearForCommercialUse).toBe(false);

    // 6. Docs-only -> not_deployable + none_detected license
    const docsEntry = await upsertDiscoveredCatalogEntry(ctx.env, {
      sourceKey: 'test',
      repoFullName: 'acme/docs-only',
      latestCommitSha: '1212121212121212121212121212121212121212',
    });
    const docsRun = await evaluateCatalogRepository(ctx.env, docsEntry.id);
    expect(docsRun.suggestedClassification).toBe('not_deployable');
    expect(docsRun.licenseFindings.category).toBe('none_detected');
  });

  it('marks evaluation incomplete on GitHub rate limit or file failure, preserves immutable history across commits, and prevents concurrent duplicate runs', async () => {
    const repoState: Record<string, MockRepoTree> = {
      'acme/evolving-worker': {
        commitSha: 'aaaa0000aaaa0000aaaa0000aaaa0000aaaa0001',
        failFilePaths: { 'wrangler.toml': 403 },
        files: {
          'wrangler.toml': `name = "evolving"\nmain = "src/index.ts"\ncompatibility_date = "2026-01-01"\n`,
          'src/index.ts': `export default { async fetch() { return new Response('v1'); } };`,
        },
      },
    };
    const fetchMock = createGithubMockFetch(repoState);
    const ctx = createTestEnv(fetchMock);
    cleanups.push(ctx.cleanup);

    const { id } = await upsertDiscoveredCatalogEntry(ctx.env, {
      sourceKey: 'test',
      repoFullName: 'acme/evolving-worker',
      latestCommitSha: 'aaaa0000aaaa0000aaaa0000aaaa0000aaaa0001',
    });

    // Run 1: wrangler.toml returns 403 -> incomplete + needs_review
    const run1 = await evaluateCatalogRepository(ctx.env, id);
    expect(run1.evaluationStatus).toBe('incomplete');
    expect(run1.suggestedClassification).toBe('needs_review');
    expect(run1.checks.missingOrFailedFiles.some((m) => m.path === 'wrangler.toml')).toBe(true);

    // Run 2: new commit succeeds -> creates a second immutable row preserving Run 1 untouched
    repoState['acme/evolving-worker'] = {
      commitSha: 'bbbb0000bbbb0000bbbb0000bbbb0000bbbb0002',
      files: {
        'wrangler.toml': `name = "evolving"\nmain = "src/index.ts"\ncompatibility_date = "2026-01-01"\n`,
        'src/index.ts': `export default { async fetch() { return new Response('v2'); } };`,
      },
    };
    const run2 = await evaluateCatalogRepository(ctx.env, id, { refreshCommit: true });
    expect(run2.id).not.toBe(run1.id);
    expect(run2.evaluationStatus).toBe('completed');
    expect(run2.suggestedClassification).toBe('ready_to_deploy');
    expect(run2.repositoryCommitSha).toBe('bbbb0000bbbb0000bbbb0000bbbb0000bbbb0002');

    const rows = await ctx.env.DB.prepare(
      `SELECT id, repository_commit_sha, evaluation_status FROM catalog_evaluation_runs WHERE catalog_repository_id = ? ORDER BY created_at ASC`
    )
      .bind(id)
      .all<{ id: string; repository_commit_sha: string; evaluation_status: string }>();
    expect(rows.results).toHaveLength(2);
    expect(rows.results[0].evaluation_status).toBe('incomplete');
    expect(rows.results[1].evaluation_status).toBe('completed');

    // Concurrent running lock enforcement (409 Conflict)
    await ctx.env.DB.prepare(
      `INSERT INTO catalog_evaluation_runs (
        id, catalog_repository_id, repository_commit_sha, evaluator_version, evaluation_status,
        suggested_classification, deployment_target, complexity,
        checks_json, supported_services_json, required_bindings_json,
        environment_variables_json, secret_declarations_json, external_services_json,
        build_manifest_json, dependency_risks_json, security_findings_json,
        license_findings_json, blocking_reasons_json, warning_reasons_json,
        evaluated_at, created_at
      ) VALUES ('lock-run-1', ?, 'bbbb0000bbbb0000bbbb0000bbbb0000bbbb0002', 'v1', 'running',
        'needs_review', 'unsupported_or_unclear', 'unknown',
        '{}', '[]', '[]', '[]', '[]', '[]', '{}', '[]', '[]', '{}', '[]', '[]', NULL, datetime('now'))`
    )
      .bind(id)
      .run();

    await expect(evaluateCatalogRepository(ctx.env, id)).rejects.toThrow(CatalogEvaluationError);
  });

  it('enforces API RBAC, rejects client verdict overrides, blocks delegated agency contexts, and runs bounded scheduled evaluation', async () => {
    const fetchMock = createGithubMockFetch({
      'acme/api-worker': {
        commitSha: 'cc11cc11cc11cc11cc11cc11cc11cc11cc11cc11',
        files: {
          'wrangler.toml': `name = "api-worker"\nmain = "src/index.ts"\ncompatibility_date = "2026-01-01"\n`,
          'src/index.ts': `export default { async fetch() { return new Response('api'); } };`,
        },
      },
    });
    const ctx = createTestEnv(fetchMock);
    cleanups.push(ctx.cleanup);

    const { id } = await upsertDiscoveredCatalogEntry(ctx.env, {
      sourceKey: 'test',
      repoFullName: 'acme/api-worker',
      latestCommitSha: 'cc11cc11cc11cc11cc11cc11cc11cc11cc11cc11',
    });

    // 1. Unauthenticated access denied
    const unauthRes = await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/catalog/repositories'),
      ctx.env
    );
    expect(unauthRes.status).toBe(401);

    // 2. Register org admin & test verdict override rejection (400)
    const admin = await registerTestUser(ctx.app, ctx.env);
    const overrideRes = await ctx.app.fetch(
      new Request(`https://test.worker-manager.local/api/catalog/repositories/${id}/evaluate`, {
        method: 'POST',
        headers: authHeaders(admin.sessionToken, admin.csrfToken),
        body: JSON.stringify({ suggestedClassification: 'ready_to_deploy', approved: true }),
      }),
      ctx.env
    );
    expect(overrideRes.status).toBe(400);

    // 3. Delegated agency session cannot trigger global catalog evaluation or discovery sync (403)
    const clientRes = await registerTestUser(ctx.app, ctx.env, {
      email: 'client-owner@example.com',
      organizationName: 'Client Co',
    });
    const now = new Date().toISOString();
    const agencyProfileId = 'agency-prof-1';
    const relId = 'agency-rel-1';
    await ctx.env.DB.prepare(
      `INSERT INTO agency_profiles (id, organization_id, agency_name, slug, status, created_by, created_at, updated_at)
       VALUES (?, ?, 'Test Agency', 'test-agency', 'active', ?, ?, ?)`
    )
      .bind(agencyProfileId, admin.user.organizationId, admin.user.id, now, now)
      .run();
    await ctx.env.DB.prepare(
      `INSERT INTO agency_client_relationships (
        id, agency_organization_id, client_organization_id, status,
        access_preset, granted_levels_json, approved_by, approved_at, created_at, updated_at
      ) VALUES (?, ?, ?, 'active', 'full_delegated_admin', ?, ?, ?, ?, ?)`
    )
      .bind(
        relId,
        admin.user.organizationId,
        clientRes.user.organizationId,
        JSON.stringify(['overview', 'monitoring', 'deployments', 'domains', 'infrastructure', 'admin']),
        clientRes.user.id,
        now,
        now,
        now
      )
      .run();

    const delegatedEvalRes = await ctx.app.fetch(
      new Request(`https://test.worker-manager.local/api/catalog/repositories/${id}/evaluate`, {
        method: 'POST',
        headers: authHeaders(admin.sessionToken, admin.csrfToken, {
          'X-ClareOS-Client-Org': clientRes.user.organizationId,
        }),
        body: JSON.stringify({}),
      }),
      ctx.env
    );
    expect(delegatedEvalRes.status).toBe(403);

    // 4. Viewer role denied evaluation trigger (403)
    const viewerId = 'viewer-user-1';
    const viewerPw = await hashPasswordArgon2id('ViewerPassword123!');
    await ctx.env.DB.prepare(
      `INSERT INTO users (id, email, full_name, password_hash, email_verified, email_verified_at, created_at, updated_at)
       VALUES (?, 'viewer@example.com', 'Viewer', ?, 1, ?, ?, ?)`
    )
      .bind(viewerId, viewerPw, now, now, now)
      .run();
    await ctx.env.DB.prepare(
      `INSERT INTO organization_members (id, organization_id, user_id, role, custom_permissions_json, created_at, updated_at)
       VALUES ('viewer-mem-1', ?, ?, 'viewer', '{}', ?, ?)`
    )
      .bind(admin.user.organizationId, viewerId, now, now)
      .run();
    const loginViewer = await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/auth/login', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ email: 'viewer@example.com', password: 'ViewerPassword123!' }),
      }),
      ctx.env
    );
    const viewerBody = (await loginViewer.json()) as { csrfToken: string };
    const viewerCookie = (loginViewer.headers.get('set-cookie') || '').match(/wm_session=([^;]+)/)?.[1] || '';
    const viewerEvalRes = await ctx.app.fetch(
      new Request(`https://test.worker-manager.local/api/catalog/repositories/${id}/evaluate`, {
        method: 'POST',
        headers: authHeaders(decodeURIComponent(viewerCookie), viewerBody.csrfToken),
        body: JSON.stringify({}),
      }),
      ctx.env
    );
    expect(viewerEvalRes.status).toBe(403);

    // 5. Scheduled pipeline evaluates bounded pending repositories cleanly
    const schedSummary = await runScheduledSyncTasks(ctx.env);
    expect(schedSummary.catalogEvaluation).not.toBeNull();
    expect(schedSummary.catalogEvaluation?.evaluatedCount).toBe(1);
    expect(schedSummary.catalogEvaluation?.completedCount).toBe(1);

    // 6. Authenticated read returns 8 humanSummary sections
    const detailRes = await ctx.app.fetch(
      new Request(`https://test.worker-manager.local/api/catalog/repositories/${id}`, {
        headers: { Cookie: `wm_session=${admin.sessionToken}` },
      }),
      ctx.env
    );
    expect(detailRes.status).toBe(200);
    const detailJson = (await detailRes.json()) as {
      latestEvaluation: { suggestedClassification: string };
      humanSummary: Record<string, unknown>;
    };
    expect(detailJson.latestEvaluation.suggestedClassification).toBe('ready_to_deploy');
    expect(Object.keys(detailJson.humanSummary)).toEqual(
      expect.arrayContaining([
        'whatItDoes',
        'whereItCanRun',
        'cloudflareResourcesNeeded',
        'externalServicesNeeded',
        'buildAndDeploymentRequirements',
        'securityAndDependencyNotices',
        'evaluationEvidenceSummary',
        'notYetSupported',
      ])
    );
  });
});

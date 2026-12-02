import { afterEach, describe, expect, it } from 'vitest';
import { LocalD1Database } from '../src/runtime/d1-sqlite';
import { ensureD1SchemaBootstrapped } from '../src/worker/d1-bootstrap';
import {
  cleanupExpiredAuthRecords,
  cleanupExpiredOperationalRecords,
} from '../src/worker/services/auth-cleanup';
import {
  getCatalogRepositoryDetail,
  upsertDiscoveredCatalogEntry,
} from '../src/worker/services/catalog-discovery-service';
import { evaluateCatalogRepository } from '../src/worker/services/catalog-evaluation-service';
import { createTestEnv, registerTestUser } from './test-harness';

interface MockRepoSpec {
  commitSha: string;
  failTreeStatus?: number;
  files: Record<string, string>;
}

function createGithubMockFetch(repos: Record<string, MockRepoSpec>): typeof fetch {
  return async (input) => {
    const rawUrl = typeof input === 'string' ? input : input instanceof URL ? input.toString() : input.url;
    const url = new URL(rawUrl);

    if (url.hostname !== 'api.github.com') {
      return new Response(JSON.stringify({ error: 'Unexpected host' }), { status: 404 });
    }

    const treeMatch = url.pathname.match(/^\/repos\/([^/]+\/[^/]+)\/git\/trees\/(.+)$/);
    if (treeMatch) {
      const spec = repos[treeMatch[1]];
      if (!spec) return new Response(JSON.stringify({ message: 'Not Found' }), { status: 404 });
      if (spec.failTreeStatus) {
        return new Response(JSON.stringify({ message: 'Upstream failure' }), {
          status: spec.failTreeStatus,
          headers: { 'x-ratelimit-remaining': '50' },
        });
      }
      return new Response(
        JSON.stringify({
          sha: spec.commitSha,
          truncated: false,
          tree: Object.keys(spec.files).map((p) => ({
            path: p,
            type: 'blob',
            size: Buffer.byteLength(spec.files[p], 'utf8'),
          })),
        }),
        { status: 200, headers: { 'Content-Type': 'application/json', 'x-ratelimit-remaining': '50' } }
      );
    }

    const contentMatch = url.pathname.match(/^\/repos\/([^/]+\/[^/]+)\/contents\/(.+)$/);
    if (contentMatch) {
      const spec = repos[contentMatch[1]];
      const filePath = decodeURIComponent(contentMatch[2]);
      if (!spec || spec.files[filePath] === undefined) {
        return new Response(JSON.stringify({ message: 'Not Found' }), { status: 404 });
      }
      const content = spec.files[filePath];
      return new Response(
        JSON.stringify({
          type: 'file',
          path: filePath,
          size: Buffer.byteLength(content, 'utf8'),
          encoding: 'base64',
          content: Buffer.from(content, 'utf8').toString('base64'),
        }),
        { status: 200, headers: { 'Content-Type': 'application/json', 'x-ratelimit-remaining': '50' } }
      );
    }

    return new Response(JSON.stringify({ message: 'Not Found' }), { status: 404 });
  };
}

describe('Phase B — Final Historical Evaluation Integrity Check', () => {
  const cleanups: Array<() => void> = [];

  afterEach(() => {
    while (cleanups.length > 0) {
      cleanups.pop()?.();
    }
  });

  it('blocks direct deletion of finalized (completed) evaluations at the DB and API layers', async () => {
    const commitA = 'aaaa1111aaaa1111aaaa1111aaaa1111aaaa1111';
    const fetchMock = createGithubMockFetch({
      'acme/finalized-worker': {
        commitSha: commitA,
        files: {
          'wrangler.toml': `name = "finalized"\nmain = "src/index.ts"\ncompatibility_date = "2026-01-01"\n`,
          'src/index.ts': `export default { async fetch() { return new Response('ok'); } };`,
        },
      },
    });
    const ctx = createTestEnv(fetchMock);
    cleanups.push(ctx.cleanup);

    const repo = await upsertDiscoveredCatalogEntry(ctx.env, {
      sourceKey: 'test',
      repoFullName: 'acme/finalized-worker',
      latestCommitSha: commitA,
    });
    const completedRun = await evaluateCatalogRepository(ctx.env, repo.id);
    expect(completedRun.evaluationStatus).toBe('completed');

    // Direct SQL DELETE of finalized evaluation must abort while repository exists
    await expect(
      ctx.env.DB.prepare(`DELETE FROM catalog_evaluation_runs WHERE id = ?`).bind(completedRun.id).run()
    ).rejects.toThrow(/cannot be deleted directly/i);

    // No DELETE API endpoints exist for evaluations or catalog repositories
    const admin = await registerTestUser(ctx.app, ctx.env);
    const delEvalRes = await ctx.app.fetch(
      new Request(
        `https://test.worker-manager.local/api/catalog/repositories/${repo.id}/evaluations/${completedRun.id}`,
        {
          method: 'DELETE',
          headers: { Cookie: `wm_session=${admin.sessionToken}`, 'X-CSRF-Token': admin.csrfToken },
        }
      ),
      ctx.env
    );
    expect(delEvalRes.status).toBe(404);

    const delRepoRes = await ctx.app.fetch(
      new Request(`https://test.worker-manager.local/api/catalog/repositories/${repo.id}`, {
        method: 'DELETE',
        headers: { Cookie: `wm_session=${admin.sessionToken}`, 'X-CSRF-Token': admin.csrfToken },
      }),
      ctx.env
    );
    expect(delRepoRes.status).toBe(404);

    const detail = await getCatalogRepositoryDetail(ctx.env, repo.id);
    expect(detail.latestEvaluation?.id).toBe(completedRun.id);
    expect(detail.evaluationHistory).toHaveLength(1);
  });

  it('blocks direct deletion of incomplete/failed evaluations while repository exists', async () => {
    const commitA = 'bbbb2222bbbb2222bbbb2222bbbb2222bbbb2222';
    const repoState: Record<string, MockRepoSpec> = {
      'acme/incomplete-worker': {
        commitSha: commitA,
        failTreeStatus: 503,
        files: {},
      },
    };
    const ctx = createTestEnv(createGithubMockFetch(repoState));
    cleanups.push(ctx.cleanup);

    const repo = await upsertDiscoveredCatalogEntry(ctx.env, {
      sourceKey: 'test',
      repoFullName: 'acme/incomplete-worker',
      latestCommitSha: commitA,
    });
    const incompleteRun = await evaluateCatalogRepository(ctx.env, repo.id);
    expect(incompleteRun.evaluationStatus).toBe('incomplete');

    await expect(
      ctx.env.DB.prepare(`DELETE FROM catalog_evaluation_runs WHERE id = ?`).bind(incompleteRun.id).run()
    ).rejects.toThrow(/cannot be deleted directly/i);

    const detail = await getCatalogRepositoryDetail(ctx.env, repo.id);
    expect(detail.latestEvaluation?.id).toBe(incompleteRun.id);
    expect(detail.evaluationHistory).toHaveLength(1);
  });

  it('cascades repository deletion to remove its complete evaluation history without affecting other repositories', async () => {
    const commitA = 'cccc3333cccc3333cccc3333cccc3333cccc3333';
    const commitB = 'dddd4444dddd4444dddd4444dddd4444dddd4444';
    const repoState: Record<string, MockRepoSpec> = {
      'acme/repo-to-delete': {
        commitSha: commitA,
        files: {
          'wrangler.toml': `name = "repo-del"\nmain = "src/index.ts"\ncompatibility_date = "2026-01-01"\n`,
          'src/index.ts': `export default { async fetch() { return new Response('del'); } };`,
        },
      },
      'acme/repo-preserved': {
        commitSha: commitA,
        files: {
          'wrangler.toml': `name = "repo-keep"\nmain = "src/index.ts"\ncompatibility_date = "2026-01-01"\n`,
          'src/index.ts': `export default { async fetch() { return new Response('keep'); } };`,
        },
      },
    };
    const ctx = createTestEnv(createGithubMockFetch(repoState));
    cleanups.push(ctx.cleanup);

    const repoDel = await upsertDiscoveredCatalogEntry(ctx.env, {
      sourceKey: 'test',
      repoFullName: 'acme/repo-to-delete',
      latestCommitSha: commitA,
    });
    const repoKeep = await upsertDiscoveredCatalogEntry(ctx.env, {
      sourceKey: 'test',
      repoFullName: 'acme/repo-preserved',
      latestCommitSha: commitA,
    });

    const delCompleted = await evaluateCatalogRepository(ctx.env, repoDel.id);
    // Add an incomplete evaluation as well on repo-to-delete
    await upsertDiscoveredCatalogEntry(ctx.env, {
      sourceKey: 'test',
      repoFullName: 'acme/repo-to-delete',
      latestCommitSha: commitB,
    });
    repoState['acme/repo-to-delete'].failTreeStatus = 502;
    const delIncomplete = await evaluateCatalogRepository(ctx.env, repoDel.id);
    expect(delCompleted.evaluationStatus).toBe('completed');
    expect(delIncomplete.evaluationStatus).toBe('incomplete');

    const keepCompleted = await evaluateCatalogRepository(ctx.env, repoKeep.id);

    // Deleting repoDel must cascade cleanly and remove both finalized and incomplete runs
    await ctx.env.DB.prepare(`DELETE FROM catalog_repositories WHERE id = ?`).bind(repoDel.id).run();

    const remainingDelRuns = await ctx.env.DB.prepare(
      `SELECT COUNT(*) AS cnt FROM catalog_evaluation_runs WHERE catalog_repository_id = ?`
    )
      .bind(repoDel.id)
      .first<{ cnt: number }>();
    expect(Number(remainingDelRuns?.cnt ?? -1)).toBe(0);

    // Preserved repository and its evaluation history/pointer remain completely intact
    const keepDetail = await getCatalogRepositoryDetail(ctx.env, repoKeep.id);
    expect(keepDetail.latestEvaluation?.id).toBe(keepCompleted.id);
    expect(keepDetail.evaluationHistory).toHaveLength(1);
    expect(keepDetail.evaluationHistory[0].repositoryCommitSha).toBe(commitA);
  });

  it('preserves evaluation history across cleanup jobs, re-discovery, and bootstrap, and clears stale pointers if an unfinalized run is removed', async () => {
    const commitA = 'eeee5555eeee5555eeee5555eeee5555eeee5555';
    const commitB = 'ffff6666ffff6666ffff6666ffff6666ffff6666';
    const ctx = createTestEnv(
      createGithubMockFetch({
        'acme/retention-safe': {
          commitSha: commitA,
          files: {
            'wrangler.toml': `name = "ret-safe"\nmain = "src/index.ts"\ncompatibility_date = "2026-01-01"\n`,
            'src/index.ts': `export default { async fetch() { return new Response('ok'); } };`,
          },
        },
      })
    );
    cleanups.push(ctx.cleanup);

    const repo = await upsertDiscoveredCatalogEntry(ctx.env, {
      sourceKey: 'test',
      repoFullName: 'acme/retention-safe',
      latestCommitSha: commitA,
    });
    const evalA = await evaluateCatalogRepository(ctx.env, repo.id);

    // Backdate evaluation timestamps and run auth/operational cleanup + re-discovery + bootstrap
    const agedIso = new Date(Date.now() - 400 * 86_400_000).toISOString();
    await ctx.env.DB.prepare(`UPDATE catalog_repositories SET updated_at = ?, last_synced_at = ? WHERE id = ?`)
      .bind(agedIso, agedIso, repo.id)
      .run();

    await cleanupExpiredAuthRecords(ctx.env, { now: new Date() });
    await cleanupExpiredOperationalRecords(ctx.env, { now: new Date() });
    await upsertDiscoveredCatalogEntry(ctx.env, {
      sourceKey: 'test',
      repoFullName: 'acme/retention-safe',
      latestCommitSha: commitB,
    });
    await ensureD1SchemaBootstrapped(ctx.env.DB);

    const detailAfterCleanup = await getCatalogRepositoryDetail(ctx.env, repo.id);
    expect(detailAfterCleanup.latestEvaluation?.id).toBe(evalA.id);
    expect(detailAfterCleanup.evaluationHistory).toHaveLength(1);
    expect(detailAfterCleanup.commitStale).toBe(true);

    // Also verify d1-bootstrap applies DELETE protection on fresh isolate DBs and
    // trg_catalog_eval_clear_stale_pointer safely clears/repoints latest_evaluation_id if a non-finalized row is removed
    const freshDb = new LocalD1Database(':memory:');
    await ensureD1SchemaBootstrapped(freshDb);
    const freshRepoId = 'fresh-repo-1';
    const freshRunningId = 'fresh-run-running';
    const now = new Date().toISOString();

    await freshDb
      .prepare(
        `INSERT INTO catalog_repositories (
          id, source_key, provider, repo_full_name, repo_owner, repo_name, subdir_path,
          html_url, default_branch, discovered_at, last_synced_at, evaluation_status, created_at, updated_at
        ) VALUES (?, 'test', 'github', 'acme/fresh', 'acme', 'fresh', '',
          'https://github.com/acme/fresh', 'main', ?, ?, 'completed', ?, ?)`
      )
      .bind(freshRepoId, now, now, now, now)
      .run();

    await freshDb
      .prepare(
        `INSERT INTO catalog_evaluation_runs (
          id, catalog_repository_id, repository_commit_sha, evaluator_version, evaluation_status,
          suggested_classification, deployment_target, complexity, created_at
        ) VALUES (?, ?, ?, 'v1', 'running', 'needs_review', 'unsupported_or_unclear', 'unknown', ?)`
      )
      .bind(freshRunningId, freshRepoId, commitA, now)
      .run();

    await freshDb
      .prepare(`UPDATE catalog_repositories SET latest_evaluation_id = ? WHERE id = ?`)
      .bind(freshRunningId, freshRepoId)
      .run();

    await freshDb.prepare(`DELETE FROM catalog_evaluation_runs WHERE id = ?`).bind(freshRunningId).run();

    const freshRepoRow = await freshDb
      .prepare(`SELECT latest_evaluation_id FROM catalog_repositories WHERE id = ?`)
      .bind(freshRepoId)
      .first<{ latest_evaluation_id: string | null }>();
    expect(freshRepoRow?.latest_evaluation_id).toBeNull();
  });
});

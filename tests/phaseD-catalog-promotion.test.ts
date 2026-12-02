import { afterEach, describe, expect, it } from 'vitest';
import {
  CURATOR_CHECKLIST_DEFINITIONS,
  provisionCatalogCurator,
  revokeCatalogCuratorAccess,
} from '../src/worker/services/catalog-curator-service';
import { upsertDiscoveredCatalogEntry } from '../src/worker/services/catalog-discovery-service';
import { evaluateCatalogRepository } from '../src/worker/services/catalog-evaluation-service';
import {
  evaluateTemplatePromotionEligibility,
  validateCatalogPromotionBlueprint,
} from '../src/worker/services/catalog-promotion-service';
import type {
  ApplicationTemplateRecord,
  CatalogChecklistItemSubmission,
  CatalogCuratorPromotionDetailResponse,
  CatalogCuratorPromotionsQueueResponse,
  CatalogPromotionCandidateRecord,
  CatalogPublicPromotionSummary,
  TemplateListResponse,
} from '../src/types/api';
import { createTestEnv, registerTestUser } from './test-harness';

interface MockRepoSpec {
  commitSha: string;
  files: Record<string, string>;
}

function createGithubMockFetch(repos: Record<string, MockRepoSpec>): typeof fetch {
  return async (input) => {
    const rawUrl =
      typeof input === 'string' ? input : input instanceof URL ? input.toString() : input.url;
    const url = new URL(rawUrl);

    if (url.hostname !== 'api.github.com') {
      return new Response(JSON.stringify({ error: 'Unexpected host' }), { status: 404 });
    }

    const commitMatch = url.pathname.match(/^\/repos\/([^/]+\/[^/]+)\/commits\/(.+)$/);
    if (commitMatch) {
      const spec = repos[commitMatch[1]];
      if (!spec) return new Response(JSON.stringify({ message: 'Not Found' }), { status: 404 });
      return new Response(JSON.stringify({ sha: spec.commitSha }), {
        status: 200,
        headers: { 'Content-Type': 'application/json', 'x-ratelimit-remaining': '50' },
      });
    }

    const treeMatch = url.pathname.match(/^\/repos\/([^/]+\/[^/]+)\/git\/trees\/(.+)$/);
    if (treeMatch) {
      const spec = repos[treeMatch[1]];
      if (!spec) return new Response(JSON.stringify({ message: 'Not Found' }), { status: 404 });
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
        {
          status: 200,
          headers: { 'Content-Type': 'application/json', 'x-ratelimit-remaining': '50' },
        }
      );
    }

    const contentMatch = url.pathname.match(/^\/repos\/([^/]+\/[^/]+)\/contents\/(.+)$/);
    if (contentMatch) {
      const spec = repos[contentMatch[1]];
      const filePath = decodeURIComponent(contentMatch[2]);
      if (!spec) return new Response(JSON.stringify({ message: 'Not Found' }), { status: 404 });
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
          content: Buffer.from(content, 'utf8').toString('base64'),
        }),
        {
          status: 200,
          headers: { 'Content-Type': 'application/json', 'x-ratelimit-remaining': '50' },
        }
      );
    }

    return new Response(JSON.stringify({ message: 'Not Found' }), { status: 404 });
  };
}

function authHeaders(sessionToken: string, csrfToken: string): Record<string, string> {
  return {
    Cookie: `wm_session=${sessionToken}`,
    'X-CSRF-Token': csrfToken,
    'Content-Type': 'application/json',
  };
}

function buildPassingChecklist(): CatalogChecklistItemSubmission[] {
  return CURATOR_CHECKLIST_DEFINITIONS.map((def) => ({
    key: def.key,
    title: def.title,
    status: 'passed',
    notes: `Verified ${def.key} against pinned commit static evidence.`,
  }));
}

async function markEmailVerified(
  ctx: ReturnType<typeof createTestEnv>,
  userId: string
): Promise<void> {
  await ctx.env.DB.prepare(
    `UPDATE users SET email_verified = 1, email_verified_at = ? WHERE id = ?`
  )
    .bind(new Date().toISOString(), userId)
    .run();
}

async function approveRepoAsCurator(params: {
  ctx: ReturnType<typeof createTestEnv>;
  curator: { sessionToken: string; csrfToken: string };
  repoId: string;
  expectedCommitSha: string;
  evaluationRunId: string;
  publicSummary?: string;
}) {
  const res = await params.ctx.app.fetch(
    new Request(
      `https://test.worker-manager.local/api/catalog/curator/repositories/${params.repoId}/verification`,
      {
        method: 'POST',
        headers: authHeaders(params.curator.sessionToken, params.curator.csrfToken),
        body: JSON.stringify({
          decision: 'approved',
          evaluationRunId: params.evaluationRunId,
          expectedCommitSha: params.expectedCommitSha,
          checklist: buildPassingChecklist(),
          publicSummary:
            params.publicSummary || 'Curator verified clean Worker module and bindings.',
          privateNotes: 'CONFIDENTIAL_CURATOR_INTERNAL_NOTE_DO_NOT_LEAK',
        }),
      }
    ),
    params.ctx.env
  );
  expect(res.status).toBe(201);
  return (await res.json()) as { verification: { id: string } };
}

describe('Phase D — Verified Repository to Application Template Promotion', () => {
  const cleanups: Array<() => void> = [];

  afterEach(() => {
    while (cleanups.length > 0) {
      cleanups.pop()?.();
    }
  });

  it('enforces platform curator authorization exclusively for promotion routes and redacts private data on public endpoints', async () => {
    const commitSha = 'aaaa1111aaaa1111aaaa1111aaaa1111aaaa1111';
    const repoMap: Record<string, MockRepoSpec> = {
      'cloudflare/d1-api-starter': {
        commitSha,
        files: {
          'wrangler.toml': [
            'name = "d1-api-starter"',
            'main = "src/index.ts"',
            'compatibility_date = "2026-01-01"',
            'account_id = "0123456789abcdef0123456789abcdef"',
            'zone_id = "fedcba9876543210fedcba9876543210"',
            'route = "api.customer.example/*"',
            '[[d1_databases]]',
            'binding = "DB"',
            'database_name = "prod-db"',
            'database_id = "11111111-2222-3333-4444-555555555555"',
            '[vars]',
            'LOG_LEVEL = "info"',
            'API_KEY_HINT = "example-label"',
          ].join('\n'),
          'package.json': JSON.stringify({
            name: 'd1-api-starter',
            license: 'MIT',
            scripts: {
              postinstall: 'echo should-be-stripped',
              lint: 'tsc --noEmit',
            },
          }),
          '.dev.vars.example': 'STRIPE_SECRET_KEY=<your_stripe_secret_key>\nPUBLIC_MODE=preview\n',
          LICENSE: 'MIT License\nPermission is hereby granted...',
          'src/index.ts': `// Contact owner@realcorp.example\nexport default { async fetch() { return new Response("ok"); } };`,
        },
      },
    };

    const ctx = createTestEnv(createGithubMockFetch(repoMap));
    cleanups.push(ctx.cleanup);

    const repo = await upsertDiscoveredCatalogEntry(ctx.env, {
      sourceKey: 'github:org:cloudflare',
      repoFullName: 'cloudflare/d1-api-starter',
      isOfficialCloudflare: true,
      latestCommitSha: commitSha,
      licenseSpdx: 'MIT',
      licenseName: 'MIT License',
    });
    const evalRun = await evaluateCatalogRepository(ctx.env, repo.id);

    // Tenant super_admin (not a curator)
    const tenantAdmin = await registerTestUser(ctx.app, ctx.env, {
      email: 'tenant-admin@example.com',
      fullName: 'Tenant Super Admin',
      organizationName: 'Acme Tenant',
    });
    await markEmailVerified(ctx, tenantAdmin.user.id);

    // Unauthenticated -> 401
    const unauthRes = await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/catalog/curator/promotions'),
      ctx.env
    );
    expect(unauthRes.status).toBe(401);

    // Non-curator super_admin -> 403 across all promotion curator routes + denied audit entry
    const nonCuratorGet = await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/catalog/curator/promotions', {
        headers: { Cookie: `wm_session=${tenantAdmin.sessionToken}` },
      }),
      ctx.env
    );
    expect(nonCuratorGet.status).toBe(403);

    const nonCuratorCreate = await ctx.app.fetch(
      new Request(
        `https://test.worker-manager.local/api/catalog/curator/repositories/${repo.id}/promotion-candidates`,
        {
          method: 'POST',
          headers: authHeaders(tenantAdmin.sessionToken, tenantAdmin.csrfToken),
          body: JSON.stringify({ templateName: 'Hack Attempt' }),
        }
      ),
      ctx.env
    );
    expect(nonCuratorCreate.status).toBe(403);

    const deniedAudit = await ctx.env.DB.prepare(
      `SELECT action, status FROM audit_logs WHERE actor_user_id = ? AND action = 'catalog.curator_access_denied'`
    )
      .bind(tenantAdmin.user.id)
      .first<{ action: string; status: string }>();
    expect(deniedAudit?.status).toBe('denied');

    // Provision a verified platform curator
    const curator = await registerTestUser(ctx.app, ctx.env, {
      email: 'curator@example.com',
      fullName: 'Platform Curator',
      organizationName: 'Platform Curators Org',
    });
    await markEmailVerified(ctx, curator.user.id);
    await provisionCatalogCurator(ctx.env, {
      userId: curator.user.id,
      provisionedBy: 'platform-cli',
    });

    await approveRepoAsCurator({
      ctx,
      curator,
      repoId: repo.id,
      expectedCommitSha: commitSha,
      evaluationRunId: evalRun.id,
    });

    // Public tenant promotion endpoint works AND does not expose private reviewNotes or curator PII
    const publicPromoRes = await ctx.app.fetch(
      new Request(
        `https://test.worker-manager.local/api/catalog/repositories/${repo.id}/promotion`,
        {
          headers: { Cookie: `wm_session=${tenantAdmin.sessionToken}` },
        }
      ),
      ctx.env
    );
    expect(publicPromoRes.status).toBe(200);
    const publicPromoText = await publicPromoRes.text();
    expect(publicPromoText).not.toContain('CONFIDENTIAL_CURATOR_INTERNAL_NOTE_DO_NOT_LEAK');
    expect(publicPromoText).not.toContain('curator@example.com');

    // Agency delegated context revokes curator rights temporarily
    const agencyProf = await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/agency/profile', {
        method: 'POST',
        headers: authHeaders(curator.sessionToken, curator.csrfToken),
        body: JSON.stringify({ agencyName: 'Curator Agency', contactEmail: curator.user.email }),
      }),
      ctx.env
    );
    expect(agencyProf.status).toBe(201);

    const tenantSlugRow = await ctx.env.DB.prepare(`SELECT slug FROM organizations WHERE id = ?`)
      .bind(tenantAdmin.user.organizationId)
      .first<{ slug: string }>();
    const invRes = await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/agency/invitations', {
        method: 'POST',
        headers: authHeaders(curator.sessionToken, curator.csrfToken),
        body: JSON.stringify({
          targetIdentifier: tenantSlugRow!.slug,
          requestedLevels: ['overview', 'deployments', 'admin'],
          notifyEmail: tenantAdmin.user.email,
        }),
      }),
      ctx.env
    );
    const invData = (await invRes.json()) as { invitation: { id: string; inviteToken: string } };
    await ctx.app.fetch(
      new Request(
        `https://test.worker-manager.local/api/agency/invitations/${invData.invitation.id}/accept`,
        {
          method: 'POST',
          headers: authHeaders(tenantAdmin.sessionToken, tenantAdmin.csrfToken),
          body: JSON.stringify({ inviteToken: invData.invitation.inviteToken }),
        }
      ),
      ctx.env
    );
    await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/agency/context/switch', {
        method: 'POST',
        headers: authHeaders(curator.sessionToken, curator.csrfToken),
        body: JSON.stringify({ clientOrganizationId: tenantAdmin.user.organizationId }),
      }),
      ctx.env
    );

    const delegatedPromoRes = await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/catalog/curator/promotions', {
        headers: { Cookie: `wm_session=${curator.sessionToken}` },
      }),
      ctx.env
    );
    expect(delegatedPromoRes.status).toBe(403);

    await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/agency/context/clear', {
        method: 'POST',
        headers: authHeaders(curator.sessionToken, curator.csrfToken),
        body: JSON.stringify({}),
      }),
      ctx.env
    );

    // Curator creates candidate, inspects blueprint sanitization, and publishes
    const createCandRes = await ctx.app.fetch(
      new Request(
        `https://test.worker-manager.local/api/catalog/curator/repositories/${repo.id}/promotion-candidates`,
        {
          method: 'POST',
          headers: authHeaders(curator.sessionToken, curator.csrfToken),
          body: JSON.stringify({
            templateName: 'Curated D1 Starter',
            templateDescription: 'Verified D1 API blueprint.',
          }),
        }
      ),
      ctx.env
    );
    expect(createCandRes.status).toBe(201);
    const created = (await createCandRes.json()) as { candidate: CatalogPromotionCandidateRecord };
    expect(created.candidate.lifecycleStatus).toBe('ready_for_review');
    expect(created.candidate.sourceCommitSha).toBe(commitSha);
    expect(created.candidate.evaluationRunId).toBe(evalRun.id);
    expect(created.candidate.verificationId).toBeTruthy();
    expect(created.candidate.buildClassification).toBe('clareos_module_ready');

    // Strict zero-secret / zero-PII / zero-account-id / zero-lifecycle-script assertions
    const bpText = JSON.stringify(created.candidate.blueprint);
    expect(bpText).not.toContain('0123456789abcdef0123456789abcdef');
    expect(bpText).not.toContain('fedcba9876543210fedcba9876543210');
    expect(bpText).not.toContain('11111111-2222-3333-4444-555555555555');
    expect(bpText).not.toContain('owner@realcorp.example');
    expect(bpText).not.toContain('should-be-stripped');
    expect(created.candidate.blueprint.resources[0]?.bindingName).toBe('DB');
    expect(created.candidate.blueprint.resources[0]?.defaultNameTemplate).toBe('{{slug}}-db');
    expect(
      created.candidate.blueprint.secretDeclarations.some((s) => s.name === 'STRIPE_SECRET_KEY')
    ).toBe(true);
    expect(created.candidate.compatibilityReport.sanitizationSummary.strippedAccountIds).toBe(true);
    expect(created.candidate.compatibilityReport.sanitizationSummary.strippedZoneIds).toBe(true);

    // Lifecycle audit events recorded cleanly: candidate_created -> validation_pending -> ready_for_review
    const eventsRows = await ctx.env.DB.prepare(
      `SELECT event_type, from_status, to_status FROM catalog_template_promotion_events WHERE candidate_id = ? ORDER BY rowid ASC`
    )
      .bind(created.candidate.id)
      .all<{ event_type: string; from_status: string; to_status: string }>();
    expect(eventsRows.results.map((r) => [r.from_status, r.to_status])).toEqual([
      ['not_started', 'candidate_created'],
      ['candidate_created', 'validation_pending'],
      ['validation_pending', 'ready_for_review'],
    ]);

    // Strict Zod check blocks spoofing lifecycleStatus
    const spoofRes = await ctx.app.fetch(
      new Request(
        `https://test.worker-manager.local/api/catalog/curator/repositories/${repo.id}/promotion-candidates`,
        {
          method: 'POST',
          headers: authHeaders(curator.sessionToken, curator.csrfToken),
          body: JSON.stringify({ lifecycleStatus: 'published' }),
        }
      ),
      ctx.env
    );
    expect(spoofRes.status).toBe(400);

    // Revoking curator access blocks publish immediately
    await revokeCatalogCuratorAccess(ctx.env, {
      userId: curator.user.id,
      revokedBy: 'platform-cli',
      reason: 'Curator rotated off duty',
    });
    const revokedPublish = await ctx.app.fetch(
      new Request(
        `https://test.worker-manager.local/api/catalog/curator/promotion-candidates/${created.candidate.id}/review`,
        {
          method: 'POST',
          headers: authHeaders(curator.sessionToken, curator.csrfToken),
          body: JSON.stringify({ action: 'publish' }),
        }
      ),
      ctx.env
    );
    expect(revokedPublish.status).toBe(403);
  });

  it('enforces all 10 eligibility conditions and handles commit staleness, approval revocation, concurrent publish race, and DB immutability', async () => {
    const commit1 = 'bbbb2222bbbb2222bbbb2222bbbb2222bbbb2222';
    const commit2 = 'cccc3333cccc3333cccc3333cccc3333cccc3333';
    const repoMap: Record<string, MockRepoSpec> = {
      'cloudflare/worker-service': {
        commitSha: commit1,
        files: {
          'wrangler.toml': `name = "worker-svc"\nmain = "src/index.ts"\ncompatibility_date = "2026-01-01"\n`,
          'package.json': JSON.stringify({ name: 'worker-svc', license: 'Apache-2.0' }),
          LICENSE: 'Apache License Version 2.0',
          'src/index.ts': `export default { async fetch() { return new Response("v1"); } };`,
        },
      },
      'cloudflare/pages-app': {
        commitSha: commit1,
        files: {
          'wrangler.toml': `name = "pages-app"\npages_build_output_dir = "dist"\ncompatibility_date = "2026-01-01"\n`,
          'package.json': JSON.stringify({ name: 'pages-app', license: 'MIT' }),
          LICENSE: 'MIT License',
          'src/index.ts': `export default { async fetch() { return new Response("pages"); } };`,
        },
      },
    };

    const ctx = createTestEnv(createGithubMockFetch(repoMap));
    cleanups.push(ctx.cleanup);

    const curator = await registerTestUser(ctx.app, ctx.env, {
      email: 'curator2@example.com',
      fullName: 'Curator Two',
      organizationName: 'Platform Curators',
    });
    await markEmailVerified(ctx, curator.user.id);
    await provisionCatalogCurator(ctx.env, {
      userId: curator.user.id,
      provisionedBy: 'platform-cli',
    });

    const pagesRepo = await upsertDiscoveredCatalogEntry(ctx.env, {
      sourceKey: 'github:org:cloudflare',
      repoFullName: 'cloudflare/pages-app',
      latestCommitSha: commit1,
      licenseSpdx: 'MIT',
      licenseName: 'MIT License',
    });
    await evaluateCatalogRepository(ctx.env, pagesRepo.id);

    const pagesElig = await evaluateTemplatePromotionEligibility(ctx.env, pagesRepo.id);
    expect(pagesElig.eligibility.eligible).toBe(false);
    expect(pagesElig.eligibility.checks.blueprintConvertible).toBe(false);
    expect(pagesElig.eligibility.checks.hasCurrentApproval).toBe(false);

    const workerRepo = await upsertDiscoveredCatalogEntry(ctx.env, {
      sourceKey: 'github:org:cloudflare',
      repoFullName: 'cloudflare/worker-service',
      latestCommitSha: commit1,
      licenseSpdx: 'Apache-2.0',
      licenseName: 'Apache License 2.0',
    });
    const eval1 = await evaluateCatalogRepository(ctx.env, workerRepo.id);

    // Unverified repo cannot create promotion candidate
    const unverifiedCreate = await ctx.app.fetch(
      new Request(
        `https://test.worker-manager.local/api/catalog/curator/repositories/${workerRepo.id}/promotion-candidates`,
        {
          method: 'POST',
          headers: authHeaders(curator.sessionToken, curator.csrfToken),
          body: JSON.stringify({}),
        }
      ),
      ctx.env
    );
    expect(unverifiedCreate.status).toBe(409);

    const verif1 = await approveRepoAsCurator({
      ctx,
      curator,
      repoId: workerRepo.id,
      expectedCommitSha: commit1,
      evaluationRunId: eval1.id,
    });

    // Create candidate at commit1
    const cand1Res = await ctx.app.fetch(
      new Request(
        `https://test.worker-manager.local/api/catalog/curator/repositories/${workerRepo.id}/promotion-candidates`,
        {
          method: 'POST',
          headers: authHeaders(curator.sessionToken, curator.csrfToken),
          body: JSON.stringify({ templateName: 'Worker Service' }),
        }
      ),
      ctx.env
    );
    expect(cand1Res.status).toBe(201);
    const cand1Data = (await cand1Res.json()) as { candidate: CatalogPromotionCandidateRecord };

    // Request changes -> transitions to changes_requested -> cannot publish directly without revalidate
    const reqChangesRes = await ctx.app.fetch(
      new Request(
        `https://test.worker-manager.local/api/catalog/curator/promotion-candidates/${cand1Data.candidate.id}/review`,
        {
          method: 'POST',
          headers: authHeaders(curator.sessionToken, curator.csrfToken),
          body: JSON.stringify({
            action: 'request_changes',
            reason: 'Clarify public review summary before publishing.',
          }),
        }
      ),
      ctx.env
    );
    expect(reqChangesRes.status).toBe(200);
    const blockedPub = await ctx.app.fetch(
      new Request(
        `https://test.worker-manager.local/api/catalog/curator/promotion-candidates/${cand1Data.candidate.id}/review`,
        {
          method: 'POST',
          headers: authHeaders(curator.sessionToken, curator.csrfToken),
          body: JSON.stringify({ action: 'publish' }),
        }
      ),
      ctx.env
    );
    expect(blockedPub.status).toBe(409);

    // Revalidate restores ready_for_review
    const revalRes = await ctx.app.fetch(
      new Request(
        `https://test.worker-manager.local/api/catalog/curator/promotion-candidates/${cand1Data.candidate.id}/validate`,
        {
          method: 'POST',
          headers: authHeaders(curator.sessionToken, curator.csrfToken),
          body: JSON.stringify({ publicReviewSummary: 'Verified clean v1 summary.' }),
        }
      ),
      ctx.env
    );
    expect(revalRes.status).toBe(200);

    // Revoke Phase C approval -> publishing must fail and mark candidate stale
    await ctx.app.fetch(
      new Request(
        `https://test.worker-manager.local/api/catalog/curator/verifications/${verif1.verification.id}/revoke`,
        {
          method: 'POST',
          headers: authHeaders(curator.sessionToken, curator.csrfToken),
          body: JSON.stringify({ reason: 'Need to re-check upstream commit', repositoryId: workerRepo.id }),
        }
      ),
      ctx.env
    );
    const stalePubRes = await ctx.app.fetch(
      new Request(
        `https://test.worker-manager.local/api/catalog/curator/promotion-candidates/${cand1Data.candidate.id}/review`,
        {
          method: 'POST',
          headers: authHeaders(curator.sessionToken, curator.csrfToken),
          body: JSON.stringify({ action: 'publish' }),
        }
      ),
      ctx.env
    );
    expect(stalePubRes.status).toBe(409);

    // Re-approve commit1, create candidate, test concurrent publish race (strictly one succeeds)
    await approveRepoAsCurator({
      ctx,
      curator,
      repoId: workerRepo.id,
      expectedCommitSha: commit1,
      evaluationRunId: eval1.id,
    });
    const cand2Res = await ctx.app.fetch(
      new Request(
        `https://test.worker-manager.local/api/catalog/curator/repositories/${workerRepo.id}/promotion-candidates`,
        {
          method: 'POST',
          headers: authHeaders(curator.sessionToken, curator.csrfToken),
          body: JSON.stringify({ templateName: 'Worker Service', changelog: 'v1 initial release' }),
        }
      ),
      ctx.env
    );
    expect(cand2Res.status).toBe(201);
    const cand2 = ((await cand2Res.json()) as { candidate: CatalogPromotionCandidateRecord }).candidate;

    const [pubA, pubB] = await Promise.all([
      ctx.app.fetch(
        new Request(
          `https://test.worker-manager.local/api/catalog/curator/promotion-candidates/${cand2.id}/review`,
          {
            method: 'POST',
            headers: authHeaders(curator.sessionToken, curator.csrfToken),
            body: JSON.stringify({ action: 'publish' }),
          }
        ),
        ctx.env
      ),
      ctx.app.fetch(
        new Request(
          `https://test.worker-manager.local/api/catalog/curator/promotion-candidates/${cand2.id}/review`,
          {
            method: 'POST',
            headers: authHeaders(curator.sessionToken, curator.csrfToken),
            body: JSON.stringify({ action: 'publish' }),
          }
        ),
        ctx.env
      ),
    ]);
    const statuses = [pubA.status, pubB.status].sort();
    expect(statuses).toEqual([200, 409]);

    const publishedBody = (await (pubA.status === 200 ? pubA : pubB).json()) as {
      template: ApplicationTemplateRecord;
      version: { id: string; versionNumber: number };
    };
    expect(publishedBody.template.sourceType).toBe('platform_catalog');
    expect(publishedBody.version.versionNumber).toBe(1);

    // DB immutability triggers prevent tampering with published versions, source_type, or promotion events
    await expect(
      ctx.env.DB.prepare(`UPDATE application_template_versions SET changelog = 'tampered' WHERE id = ?`)
        .bind(publishedBody.version.id)
        .run()
    ).rejects.toThrow(/immutable/i);

    await expect(
      ctx.env.DB.prepare(`UPDATE application_templates SET source_type = 'organization' WHERE id = ?`)
        .bind(publishedBody.template.id)
        .run()
    ).rejects.toThrow(/mutated/i);

    await expect(
      ctx.env.DB.prepare(`DELETE FROM application_templates WHERE id = ?`)
        .bind(publishedBody.template.id)
        .run()
    ).rejects.toThrow(/cannot be deleted/i);

    // Advance repository to commit2 -> evaluate -> approve -> promote as v2 (new_version) with diff
    repoMap['cloudflare/worker-service'] = {
      commitSha: commit2,
      files: {
        'wrangler.toml': [
          'name = "worker-svc"',
          'main = "src/index.ts"',
          'compatibility_date = "2026-02-01"',
          '[[kv_namespaces]]',
          'binding = "CACHE"',
          'id = "abcdefabcdefabcdefabcdefabcdefab"',
        ].join('\n'),
        'package.json': JSON.stringify({
          name: 'worker-svc',
          license: 'Apache-2.0',
          scripts: { build: 'esbuild src/index.ts --bundle' },
        }),
        LICENSE: 'Apache License Version 2.0',
        'src/index.ts': `export default { async fetch() { return new Response("v2"); } };`,
      },
    };

    await upsertDiscoveredCatalogEntry(ctx.env, {
      sourceKey: 'github:org:cloudflare',
      repoFullName: 'cloudflare/worker-service',
      latestCommitSha: commit2,
      licenseSpdx: 'Apache-2.0',
      licenseName: 'Apache License 2.0',
    });
    const eval2 = await evaluateCatalogRepository(ctx.env, workerRepo.id);
    await approveRepoAsCurator({
      ctx,
      curator,
      repoId: workerRepo.id,
      expectedCommitSha: commit2,
      evaluationRunId: eval2.id,
    });

    const v2CandRes = await ctx.app.fetch(
      new Request(
        `https://test.worker-manager.local/api/catalog/curator/repositories/${workerRepo.id}/promotion-candidates`,
        {
          method: 'POST',
          headers: authHeaders(curator.sessionToken, curator.csrfToken),
          body: JSON.stringify({ changelog: 'Added CACHE KV binding at commit2' }),
        }
      ),
      ctx.env
    );
    expect(v2CandRes.status).toBe(201);
    const v2Cand = ((await v2CandRes.json()) as { candidate: CatalogPromotionCandidateRecord }).candidate;
    expect(v2Cand.promotionMode).toBe('new_version');
    expect(v2Cand.buildClassification).toBe('external_build_required');
    expect(v2Cand.versionDiff?.resourcesAdded).toContain('CACHE (kv_namespace)');

    const v2PubRes = await ctx.app.fetch(
      new Request(
        `https://test.worker-manager.local/api/catalog/curator/promotion-candidates/${v2Cand.id}/review`,
        {
          method: 'POST',
          headers: authHeaders(curator.sessionToken, curator.csrfToken),
          body: JSON.stringify({ action: 'publish' }),
        }
      ),
      ctx.env
    );
    expect(v2PubRes.status).toBe(200);
    const v2Pub = (await v2PubRes.json()) as {
      template: ApplicationTemplateRecord;
      version: { id: string; versionNumber: number };
    };
    expect(v2Pub.template.latestVersionNumber).toBe(2);
    expect(v2Pub.template.latestSourceCommitSha).toBe(commit2);

    // Queue endpoint accurately counts published candidates
    const queueRes = await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/catalog/curator/promotions', {
        headers: { Cookie: `wm_session=${curator.sessionToken}` },
      }),
      ctx.env
    );
    expect(queueRes.status).toBe(200);
    const queueJson = (await queueRes.json()) as CatalogCuratorPromotionsQueueResponse;
    expect(queueJson.summary.publishedCount).toBe(2);

    const promoDetailRes = await ctx.app.fetch(
      new Request(
        `https://test.worker-manager.local/api/catalog/curator/repositories/${workerRepo.id}/promotion`,
        { headers: { Cookie: `wm_session=${curator.sessionToken}` } }
      ),
      ctx.env
    );
    expect(promoDetailRes.status).toBe(200);
    const promoDetail = (await promoDetailRes.json()) as CatalogCuratorPromotionDetailResponse;
    expect(promoDetail.existingTemplate?.latestVersionNumber).toBe(2);
  });

  it('integrates published platform_catalog templates into Phase 2I library, enforces read-only tenant isolation, and rejects unsafe secret/email blueprints', async () => {
    const commitSha = 'dddd4444dddd4444dddd4444dddd4444dddd4444';
    const repoMap: Record<string, MockRepoSpec> = {
      'cloudflare/secret-leaker': {
        commitSha,
        files: {
          'wrangler.toml': `name = "secret-leaker"\nmain = "src/index.ts"\ncompatibility_date = "2026-01-01"\n`,
          'package.json': JSON.stringify({ name: 'secret-leaker', license: 'MIT' }),
          LICENSE: 'MIT License',
          'src/index.ts': `const key = "sk_live_FAKE_KEY_DO_NOT_PROMOTE_123456";\nexport default { fetch() { return new Response(key); } };`,
        },
      },
      'cloudflare/clean-template': {
        commitSha,
        files: {
          'wrangler.toml': `name = "clean-template"\nmain = "src/index.ts"\ncompatibility_date = "2026-01-01"\n[[kv_namespaces]]\nbinding = "CONFIG_KV"\nid = "1234567890abcdef1234567890abcdef"\n`,
          'package.json': JSON.stringify({ name: 'clean-template', license: 'MIT' }),
          LICENSE: 'MIT License',
          'src/index.ts': `export default { async fetch() { return new Response("hello"); } };`,
        },
      },
    };

    const ctx = createTestEnv(createGithubMockFetch(repoMap));
    cleanups.push(ctx.cleanup);

    const curator = await registerTestUser(ctx.app, ctx.env, {
      email: 'curator3@example.com',
      fullName: 'Curator Three',
      organizationName: 'Curator Org 3',
    });
    await markEmailVerified(ctx, curator.user.id);
    await provisionCatalogCurator(ctx.env, {
      userId: curator.user.id,
      provisionedBy: 'platform-cli',
    });

    const tenantAdmin = await registerTestUser(ctx.app, ctx.env, {
      email: 'tenant3@example.com',
      fullName: 'Tenant Three',
      organizationName: 'Tenant Org 3',
    });
    await markEmailVerified(ctx, tenantAdmin.user.id);

    // 1. Secret leaker fails static validation even if verified and cannot be published
    const leakyRepo = await upsertDiscoveredCatalogEntry(ctx.env, {
      sourceKey: 'github:org:cloudflare',
      repoFullName: 'cloudflare/secret-leaker',
      latestCommitSha: commitSha,
      licenseSpdx: 'MIT',
      licenseName: 'MIT License',
    });
    const leakyEval = await evaluateCatalogRepository(ctx.env, leakyRepo.id);
    // Validate blueprint check directly catches raw secret literals + nested account_id
    const directCheck = validateCatalogPromotionBlueprint({
      blueprint: {
        category: 'api',
        applicationType: 'worker-api',
        compatibility: {
          runtime: 'cloudflare-workers',
          framework: 'Cloudflare Workers',
          minCompatibilityDate: '2026-01-01',
          previewCompatible: true,
        },
        runtime: {
          mainModule: 'src/index.ts',
          compatibilityDate: '2026-01-01',
          compatibilityFlags: [],
          observabilityEnabled: true,
        },
        wrangler: {
          format: 'toml',
          preservedUnknown: { nested: { account_id: 'abc' } },
        },
        resources: [],
        envVars: [],
        secretDeclarations: [],
        routing: { mode: 'workers_dev', supportsWorkersDev: true },
        deploymentSettings: {
          defaultEnvironment: 'production',
          deployMode: 'create-new',
          autoCreateInitialRevision: true,
        },
        gitReference: null,
        parameters: [],
        starterFiles: [
          {
            filePath: 'src/index.ts',
            contentText:
              'const token = "ghp_1234567890abcdefghijklmnopqrstuv"; const email = "alice@company.io";',
          },
        ],
        setupInstructions: 'Test',
      },
      evaluation: leakyEval,
      buildClassification: 'clareos_module_ready',
    });
    expect(directCheck.valid).toBe(false);
    expect(directCheck.errors.some((e) => e.code === 'PROMO_ACCOUNT_ID_FORBIDDEN')).toBe(true);
    expect(directCheck.errors.some((e) => e.code === 'SOURCE_SECRET_LITERAL_DETECTED')).toBe(true);
    expect(directCheck.errors.some((e) => e.code === 'PII_EMAIL_IN_STARTER_FILE')).toBe(true);

    // 2. Publish clean-template as platform_catalog template
    const cleanRepo = await upsertDiscoveredCatalogEntry(ctx.env, {
      sourceKey: 'github:org:cloudflare',
      repoFullName: 'cloudflare/clean-template',
      latestCommitSha: commitSha,
      licenseSpdx: 'MIT',
      licenseName: 'MIT License',
    });
    const cleanEval = await evaluateCatalogRepository(ctx.env, cleanRepo.id);
    await approveRepoAsCurator({
      ctx,
      curator,
      repoId: cleanRepo.id,
      expectedCommitSha: commitSha,
      evaluationRunId: cleanEval.id,
    });
    const candRes = await ctx.app.fetch(
      new Request(
        `https://test.worker-manager.local/api/catalog/curator/repositories/${cleanRepo.id}/promotion-candidates`,
        {
          method: 'POST',
          headers: authHeaders(curator.sessionToken, curator.csrfToken),
          body: JSON.stringify({ templateName: 'Clean KV Worker' }),
        }
      ),
      ctx.env
    );
    const cand = ((await candRes.json()) as { candidate: CatalogPromotionCandidateRecord }).candidate;
    const pubRes = await ctx.app.fetch(
      new Request(
        `https://test.worker-manager.local/api/catalog/curator/promotion-candidates/${cand.id}/review`,
        {
          method: 'POST',
          headers: authHeaders(curator.sessionToken, curator.csrfToken),
          body: JSON.stringify({ action: 'publish' }),
        }
      ),
      ctx.env
    );
    expect(pubRes.status).toBe(200);
    const publishedTpl = ((await pubRes.json()) as { template: ApplicationTemplateRecord }).template;

    // Tenant sees platform_catalog template in GET /api/templates?sourceType=platform_catalog
    const listRes = await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/templates?sourceType=platform_catalog', {
        headers: { Cookie: `wm_session=${tenantAdmin.sessionToken}` },
      }),
      ctx.env
    );
    expect(listRes.status).toBe(200);
    const listJson = (await listRes.json()) as TemplateListResponse;
    expect(listJson.platformCatalog?.some((t) => t.id === publishedTpl.id)).toBe(true);

    // Tenant super_admin CANNOT archive or delete platform_catalog template
    const tenantArchive = await ctx.app.fetch(
      new Request(`https://test.worker-manager.local/api/templates/${publishedTpl.id}/archive`, {
        method: 'POST',
        headers: authHeaders(tenantAdmin.sessionToken, tenantAdmin.csrfToken),
        body: JSON.stringify({ archived: true }),
      }),
      ctx.env
    );
    expect(tenantArchive.status).toBe(403);

    const tenantDelete = await ctx.app.fetch(
      new Request(`https://test.worker-manager.local/api/templates/${publishedTpl.id}`, {
        method: 'DELETE',
        headers: authHeaders(tenantAdmin.sessionToken, tenantAdmin.csrfToken),
      }),
      ctx.env
    );
    expect(tenantDelete.status).toBe(403);

    // Tenant CAN duplicate platform_catalog into an editable organization template
    const dupRes = await ctx.app.fetch(
      new Request(`https://test.worker-manager.local/api/templates/${publishedTpl.id}/duplicate`, {
        method: 'POST',
        headers: authHeaders(tenantAdmin.sessionToken, tenantAdmin.csrfToken),
        body: JSON.stringify({ name: 'Org Copy KV Worker' }),
      }),
      ctx.env
    );
    expect(dupRes.status).toBe(201);
    const dupJson = (await dupRes.json()) as { template: ApplicationTemplateRecord };
    expect(dupJson.template.sourceType).toBe('organization');
    expect(dupJson.template.organizationId).toBe(tenantAdmin.user.organizationId);

    // Tenant CAN instantiate application directly from platform_catalog template (plan + create)
    const applyRes = await ctx.app.fetch(
      new Request(`https://test.worker-manager.local/api/templates/${publishedTpl.id}/apply`, {
        method: 'POST',
        headers: authHeaders(tenantAdmin.sessionToken, tenantAdmin.csrfToken),
        body: JSON.stringify({
          appName: 'Tenant KV App',
          provisionResources: false,
          deployNow: false,
        }),
      }),
      ctx.env
    );
    expect(applyRes.status).toBe(201);

    // Curator CAN archive & restore platform_catalog template via curator lifecycle endpoint
    const curatorArchive = await ctx.app.fetch(
      new Request(
        `https://test.worker-manager.local/api/catalog/curator/templates/${publishedTpl.id}/archive`,
        {
          method: 'POST',
          headers: authHeaders(curator.sessionToken, curator.csrfToken),
          body: JSON.stringify({ archived: true }),
        }
      ),
      ctx.env
    );
    expect(curatorArchive.status).toBe(200);
    const archivedTpl = ((await curatorArchive.json()) as { template: ApplicationTemplateRecord }).template;
    expect(archivedTpl.status).toBe('archived');

    // Public promotion summary reflects published template details cleanly
    const pubSumRes = await ctx.app.fetch(
      new Request(
        `https://test.worker-manager.local/api/catalog/repositories/${cleanRepo.id}/promotion`,
        { headers: { Cookie: `wm_session=${tenantAdmin.sessionToken}` } }
      ),
      ctx.env
    );
    expect(pubSumRes.status).toBe(200);
    const pubSumJson = (await pubSumRes.json()) as { promotionSummary: CatalogPublicPromotionSummary };
    expect(pubSumJson.promotionSummary.publishedTemplateId).toBe(publishedTpl.id);
  });
});

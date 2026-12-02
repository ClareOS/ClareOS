import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';
import { runManageCuratorsCli } from '../scripts/manage-curators';
import { LocalD1Database } from '../src/runtime/d1-sqlite';
import { generateTotpCode, hashPasswordArgon2id } from '../src/worker/crypto';
import {
  CURATOR_CHECKLIST_DEFINITIONS,
  CURATOR_POLICY_VERSION,
  provisionCatalogCurator,
  resolveCatalogCuratorAccess,
  revokeCatalogCuratorAccess,
} from '../src/worker/services/catalog-curator-service';
import { upsertDiscoveredCatalogEntry } from '../src/worker/services/catalog-discovery-service';
import { evaluateCatalogRepository } from '../src/worker/services/catalog-evaluation-service';
import type {
  CatalogChecklistItemSubmission,
  CatalogCuratorQueueResponse,
  CatalogCuratorReviewDetailResponse,
  CatalogPublicVerificationsResponse,
  CatalogRepositoriesListResponse,
  CatalogRepositoryDetailResponse,
} from '../src/types/api';
import { createTestEnv, extractSessionCookie, registerTestUser } from './test-harness';

interface MockRepoSpec {
  commitSha: string;
  licenseSpdx?: string | null;
  licenseName?: string | null;
  archived?: boolean;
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

function buildPassingChecklist(
  overrides?: Partial<Record<string, { status: 'passed' | 'failed' | 'not_applicable' | 'needs_attention'; notes: string }>>
): CatalogChecklistItemSubmission[] {
  return CURATOR_CHECKLIST_DEFINITIONS.map((def) => ({
    key: def.key,
    title: def.title,
    status: overrides?.[def.key]?.status ?? 'passed',
    notes: overrides?.[def.key]?.notes ?? `Verified ${def.key} against static repository evidence.`,
  }));
}

function authHeaders(sessionToken: string, csrfToken: string): Record<string, string> {
  return {
    Cookie: `wm_session=${sessionToken}`,
    'X-CSRF-Token': csrfToken,
    'Content-Type': 'application/json',
  };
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

describe('Phase C — Curator Verification & Trust Governance', () => {
  const cleanups: Array<() => void> = [];

  afterEach(() => {
    while (cleanups.length > 0) {
      cleanups.pop()?.();
    }
  });

  it('strictly isolates curator authorization from tenant RBAC (org_admin, super_admin, agency delegation, unverified email/MFA, revocation)', async () => {
    const repoMap: Record<string, MockRepoSpec> = {
      'cloudflare/clean-api': {
        commitSha: '1111111111111111111111111111111111111111',
        files: {
          'wrangler.toml': `name = "clean-api"\nmain = "src/index.ts"\ncompatibility_date = "2026-01-01"\n`,
          'package.json': JSON.stringify({ name: 'clean-api', license: 'MIT' }),
          LICENSE: 'MIT License\nPermission is hereby granted, free of charge...',
          'src/index.ts': `export default { async fetch() { return new Response('ok'); } };`,
        },
      },
    };
    const ctx = createTestEnv(createGithubMockFetch(repoMap));
    cleanups.push(ctx.cleanup);

    const repo = await upsertDiscoveredCatalogEntry(ctx.env, {
      sourceKey: 'github:org:cloudflare',
      repoFullName: 'cloudflare/clean-api',
      isOfficialCloudflare: true,
      latestCommitSha: '1111111111111111111111111111111111111111',
      licenseSpdx: 'MIT',
      licenseName: 'MIT License',
    });
    await evaluateCatalogRepository(ctx.env, repo.id);

    // 1. Unauthenticated request -> 401
    const unauthQueue = await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/catalog/curator/queue'),
      ctx.env
    );
    expect(unauthQueue.status).toBe(401);

    // 2. Super admin with verified email (NOT a platform curator) -> 403 + isCatalogCurator=false
    const superAdmin = await registerTestUser(ctx.app, ctx.env, {
      email: 'tenant-super-admin@example.com',
      fullName: 'Tenant Super Admin',
      organizationName: 'Tenant One',
    });
    await markEmailVerified(ctx, superAdmin.user.id);

    const meSuper = await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/auth/me', {
        headers: { Cookie: `wm_session=${superAdmin.sessionToken}` },
      }),
      ctx.env
    );
    expect(meSuper.status).toBe(200);
    const meSuperData = (await meSuper.json()) as { user: { isCatalogCurator?: boolean; role: string } };
    expect(meSuperData.user.role).toBe('super_admin');
    expect(meSuperData.user.isCatalogCurator).toBe(false);

    const deniedSuper = await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/catalog/curator/queue', {
        headers: { Cookie: `wm_session=${superAdmin.sessionToken}` },
      }),
      ctx.env
    );
    expect(deniedSuper.status).toBe(403);

    // 3. org_admin inside Tenant One (NOT a platform curator) -> 403
    const orgAdminEmail = 'org-admin@example.com';
    const orgAdminId = crypto.randomUUID();
    const now = new Date().toISOString();
    await ctx.env.DB.prepare(
      `INSERT INTO users (id, email, full_name, password_hash, email_verified, email_verified_at, created_at, updated_at)
       VALUES (?, ?, 'Org Admin User', ?, 1, ?, ?, ?)`
    )
      .bind(orgAdminId, orgAdminEmail, hashPasswordArgon2id('OrgAdminPassword123!'), now, now, now)
      .run();
    await ctx.env.DB.prepare(
      `INSERT INTO organization_members (id, organization_id, user_id, role, custom_permissions_json, created_at, updated_at)
       VALUES (?, ?, ?, 'org_admin', '{}', ?, ?)`
    )
      .bind(crypto.randomUUID(), superAdmin.user.organizationId, orgAdminId, now, now)
      .run();
    const orgAdminLogin = await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/auth/login', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ email: orgAdminEmail, password: 'OrgAdminPassword123!' }),
      }),
      ctx.env
    );
    const orgAdminCookie = extractSessionCookie(orgAdminLogin);
    const deniedOrgAdmin = await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/catalog/curator/queue', {
        headers: { Cookie: `wm_session=${orgAdminCookie}` },
      }),
      ctx.env
    );
    expect(deniedOrgAdmin.status).toBe(403);

    // 4. Provisioned curator with UNVERIFIED email cannot exercise curator privileges or be provisioned
    const curatorCandidate = await registerTestUser(ctx.app, ctx.env, {
      email: 'platform-curator@example.com',
      fullName: 'Platform Curator',
      organizationName: 'Curator Home Org',
    });
    await expect(
      provisionCatalogCurator(ctx.env, {
        userId: curatorCandidate.user.id,
        provisionedBy: 'platform-operator',
      })
    ).rejects.toThrow(/verified email/i);

    // Even if added via PLATFORM_CURATOR_USER_IDS env var before verifying email -> denied
    ctx.env.PLATFORM_CURATOR_USER_IDS = curatorCandidate.user.id;
    const unverifiedEnvCuratorRes = await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/catalog/curator/queue', {
        headers: { Cookie: `wm_session=${curatorCandidate.sessionToken}` },
      }),
      ctx.env
    );
    expect(unverifiedEnvCuratorRes.status).toBe(403);

    // Verify email -> env allowlist now works
    await markEmailVerified(ctx, curatorCandidate.user.id);
    const envCuratorAllowed = await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/catalog/curator/queue', {
        headers: { Cookie: `wm_session=${curatorCandidate.sessionToken}` },
      }),
      ctx.env
    );
    expect(envCuratorAllowed.status).toBe(200);

    // 5. DB revocation overrides PLATFORM_CURATOR_USER_IDS immediately
    await revokeCatalogCuratorAccess(ctx.env, {
      userId: curatorCandidate.user.id,
      revokedBy: 'platform-operator',
      reason: 'Temporary curator suspension during access audit',
    });
    const revokedCuratorRes = await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/catalog/curator/queue', {
        headers: { Cookie: `wm_session=${curatorCandidate.sessionToken}` },
      }),
      ctx.env
    );
    expect(revokedCuratorRes.status).toBe(403);

    // Re-provision cleanly in DB
    ctx.env.PLATFORM_CURATOR_USER_IDS = '';
    await provisionCatalogCurator(ctx.env, {
      userId: curatorCandidate.user.id,
      provisionedBy: 'platform-operator',
    });

    // 6. Agency delegation blocks curator access even for a valid DB-provisioned curator
    const clientAdmin = await registerTestUser(ctx.app, ctx.env, {
      email: 'client-owner@example.com',
      fullName: 'Client Owner',
      organizationName: 'Client Co',
    });
    await markEmailVerified(ctx, clientAdmin.user.id);

    const agencyProfRes = await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/agency/profile', {
        method: 'POST',
        headers: authHeaders(curatorCandidate.sessionToken, curatorCandidate.csrfToken),
        body: JSON.stringify({
          agencyName: 'Curator Home Agency',
          contactEmail: curatorCandidate.user.email,
        }),
      }),
      ctx.env
    );
    expect(agencyProfRes.status).toBe(201);

    const clientOrgRow = await ctx.env.DB.prepare(`SELECT slug FROM organizations WHERE id = ?`)
      .bind(clientAdmin.user.organizationId)
      .first<{ slug: string }>();

    const invRes = await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/agency/invitations', {
        method: 'POST',
        headers: authHeaders(curatorCandidate.sessionToken, curatorCandidate.csrfToken),
        body: JSON.stringify({
          targetIdentifier: clientOrgRow!.slug,
          requestedLevels: ['overview', 'deployments', 'monitoring'],
          notifyEmail: clientAdmin.user.email,
        }),
      }),
      ctx.env
    );
    expect(invRes.status).toBe(201);
    const invJson = (await invRes.json()) as {
      invitation: { id: string; inviteToken: string };
    };
    const accRes = await ctx.app.fetch(
      new Request(
        `https://test.worker-manager.local/api/agency/invitations/${invJson.invitation.id}/accept`,
        {
          method: 'POST',
          headers: authHeaders(clientAdmin.sessionToken, clientAdmin.csrfToken),
          body: JSON.stringify({ inviteToken: invJson.invitation.inviteToken }),
        }
      ),
      ctx.env
    );
    expect(accRes.status).toBe(200);

    const switchRes = await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/agency/context/switch', {
        method: 'POST',
        headers: authHeaders(curatorCandidate.sessionToken, curatorCandidate.csrfToken),
        body: JSON.stringify({ clientOrganizationId: clientAdmin.user.organizationId }),
      }),
      ctx.env
    );
    expect(switchRes.status).toBe(200);

    // Inside delegated context -> /api/auth/me must return isCatalogCurator=false and curator queue -> 403
    const delegatedMe = await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/auth/me', {
        headers: { Cookie: `wm_session=${curatorCandidate.sessionToken}` },
      }),
      ctx.env
    );
    const delegatedMeJson = (await delegatedMe.json()) as {
      user: { isCatalogCurator?: boolean; agencyContext?: { isDelegatedContext?: boolean } };
    };
    expect(delegatedMeJson.user.agencyContext?.isDelegatedContext).toBe(true);
    expect(delegatedMeJson.user.isCatalogCurator).toBe(false);

    const delegatedQueueRes = await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/catalog/curator/queue', {
        headers: { Cookie: `wm_session=${curatorCandidate.sessionToken}` },
      }),
      ctx.env
    );
    expect(delegatedQueueRes.status).toBe(403);

    // Clear delegated context -> curator access restored
    const clearCtxRes = await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/agency/context/clear', {
        method: 'POST',
        headers: authHeaders(curatorCandidate.sessionToken, curatorCandidate.csrfToken),
        body: JSON.stringify({}),
      }),
      ctx.env
    );
    expect(clearCtxRes.status).toBe(200);

    // 7. MFA verification requirement when MFA is enabled on curator account
    const totpSetupRes = await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/auth/mfa/setup', {
        method: 'POST',
        headers: authHeaders(curatorCandidate.sessionToken, curatorCandidate.csrfToken),
        body: JSON.stringify({}),
      }),
      ctx.env
    );
    expect(totpSetupRes.status).toBe(200);
    const totpSetup = (await totpSetupRes.json()) as { secret: string };
    const code = await generateTotpCode(totpSetup.secret);
    const enableMfaRes = await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/auth/mfa/enable', {
        method: 'POST',
        headers: authHeaders(curatorCandidate.sessionToken, curatorCandidate.csrfToken),
        body: JSON.stringify({ code }),
      }),
      ctx.env
    );
    expect(enableMfaRes.status).toBe(200);
    const enableMfaJson = (await enableMfaRes.json()) as { recoveryCodes: string[] };

    // Fresh login produces mfa_verified=0 session until MFA verify completes
    const preMfaLogin = await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/auth/login', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          email: curatorCandidate.user.email,
          password: 'SuperSecurePassword123!',
        }),
      }),
      ctx.env
    );
    expect(preMfaLogin.status).toBe(200);
    const preMfaSession = extractSessionCookie(preMfaLogin);
    const preMfaBody = (await preMfaLogin.json()) as {
      mfaRequired: boolean;
      csrfToken: string;
      user: { isCatalogCurator?: boolean };
    };
    expect(preMfaBody.mfaRequired).toBe(true);
    expect(preMfaBody.user.isCatalogCurator).toBe(false);

    // Unverified MFA session cannot access curator routes or satisfy resolveCatalogCuratorAccess
    const directMfaDeny = await resolveCatalogCuratorAccess(ctx.env, {
      userId: curatorCandidate.user.id,
      email: curatorCandidate.user.email,
      fullName: 'Platform Curator',
      organizationId: curatorCandidate.user.organizationId,
      organizationName: 'Curator Home Org',
      organizationSlug: 'curator-home-org',
      role: 'super_admin',
      permissions: [],
      sessionId: 'sess-unverified-mfa',
      csrfToken: preMfaBody.csrfToken,
      mfaEnabled: true,
      mfaVerified: false,
      emailVerified: true,
    });
    expect(directMfaDeny.allowed).toBe(false);
    expect(directMfaDeny.reason).toBe('mfa_unverified');

    const preMfaQueue = await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/catalog/curator/queue', {
        headers: { Cookie: `wm_session=${preMfaSession}` },
      }),
      ctx.env
    );
    expect([401, 403]).toContain(preMfaQueue.status);

    const mfaVerifyRes = await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/auth/mfa/verify', {
        method: 'POST',
        headers: authHeaders(preMfaSession, preMfaBody.csrfToken),
        body: JSON.stringify({ code: enableMfaJson.recoveryCodes[0] }),
      }),
      ctx.env
    );
    expect(mfaVerifyRes.status).toBe(200);
    const mfaVerifyBody = (await mfaVerifyRes.json()) as {
      user: { isCatalogCurator?: boolean };
    };
    expect(mfaVerifyBody.user.isCatalogCurator).toBe(true);

    // Verify audit logs recorded denied attempts
    const deniedAudits = await ctx.env.DB.prepare(
      `SELECT COUNT(*) AS c FROM audit_logs WHERE action = 'catalog.curator_access_denied'`
    ).first<{ c: number }>();
    expect((deniedAudits?.c ?? 0) >= 3).toBe(true);
  });

  it('enforces eligibility blockers, strict checklist rules, DB triggers, non-override guarantees, and secret/privateNote isolation', async () => {
    const commitClean = 'aaaa1111aaaa1111aaaa1111aaaa1111aaaa1111';
    const commitCrit = 'bbbb2222bbbb2222bbbb2222bbbb2222bbbb2222';
    const commitNoLic = 'cccc3333cccc3333cccc3333cccc3333cccc3333';
    const commitOther = 'dddd4444dddd4444dddd4444dddd4444dddd4444';

    const repoMap: Record<string, MockRepoSpec> = {
      'cloudflare/bindings-and-ext': {
        commitSha: commitClean,
        files: {
          'wrangler.toml': `name = "bindings-and-ext"\nmain = "src/index.ts"\ncompatibility_date = "2026-01-01"\n[[kv_namespaces]]\nbinding = "CACHE_KV"\n`,
          'package.json': JSON.stringify({
            name: 'bindings-and-ext',
            license: 'MIT',
            dependencies: { '@supabase/supabase-js': '^2.0.0' },
          }),
          LICENSE: 'MIT License',
          '.env.example': 'SUPABASE_URL=\nSUPABASE_SERVICE_ROLE_KEY=\n',
          'src/index.ts': `export default { async fetch() { return new Response('ok'); } };`,
        },
      },
      'acme/critical-finding': {
        commitSha: commitCrit,
        files: {
          'wrangler.toml': `name = "critical-finding"\nmain = "src/index.ts"\ncompatibility_date = "2026-01-01"\n[vars]\nOPENAI_API_KEY = "sk-proj-1234567890abcdef1234567890abcdef"\n`,
          'package.json': JSON.stringify({ name: 'critical-finding', license: 'MIT' }),
          LICENSE: 'MIT License',
          'src/index.ts': `export default { async fetch() { return new Response('crit'); } };`,
        },
      },
      'acme/no-license': {
        commitSha: commitNoLic,
        files: {
          'wrangler.toml': `name = "no-license"\nmain = "src/index.ts"\ncompatibility_date = "2026-01-01"\n`,
          'package.json': JSON.stringify({ name: 'no-license' }),
          'src/index.ts': `export default { async fetch() { return new Response('nolicense'); } };`,
        },
      },
      'acme/other-clean': {
        commitSha: commitOther,
        files: {
          'wrangler.toml': `name = "other-clean"\nmain = "src/index.ts"\ncompatibility_date = "2026-01-01"\n`,
          'package.json': JSON.stringify({ name: 'other-clean', license: 'Apache-2.0' }),
          LICENSE: 'Apache License 2.0',
          'src/index.ts': `export default { async fetch() { return new Response('other'); } };`,
        },
      },
    };

    const ctx = createTestEnv(createGithubMockFetch(repoMap));
    cleanups.push(ctx.cleanup);

    const curator = await registerTestUser(ctx.app, ctx.env, {
      email: 'curator-elig@example.com',
      fullName: 'Lead Platform Curator',
    });
    await markEmailVerified(ctx, curator.user.id);
    await provisionCatalogCurator(ctx.env, {
      userId: curator.user.id,
      provisionedBy: 'platform-operator',
    });

    const rClean = await upsertDiscoveredCatalogEntry(ctx.env, {
      sourceKey: 'test',
      repoFullName: 'cloudflare/bindings-and-ext',
      isOfficialCloudflare: true,
      latestCommitSha: commitClean,
      licenseSpdx: 'MIT',
      licenseName: 'MIT License',
    });
    const evalClean = await evaluateCatalogRepository(ctx.env, rClean.id);

    const rCrit = await upsertDiscoveredCatalogEntry(ctx.env, {
      sourceKey: 'test',
      repoFullName: 'acme/critical-finding',
      latestCommitSha: commitCrit,
      licenseSpdx: 'MIT',
      licenseName: 'MIT License',
    });
    const evalCrit = await evaluateCatalogRepository(ctx.env, rCrit.id);

    const rNoLic = await upsertDiscoveredCatalogEntry(ctx.env, {
      sourceKey: 'test',
      repoFullName: 'acme/no-license',
      latestCommitSha: commitNoLic,
    });
    const evalNoLic = await evaluateCatalogRepository(ctx.env, rNoLic.id);

    const rOther = await upsertDiscoveredCatalogEntry(ctx.env, {
      sourceKey: 'test',
      repoFullName: 'acme/other-clean',
      latestCommitSha: commitOther,
      licenseSpdx: 'Apache-2.0',
    });
    const evalOther = await evaluateCatalogRepository(ctx.env, rOther.id);

    // 1. Critical security finding blocks approval
    const critApprove = await ctx.app.fetch(
      new Request(
        `https://test.worker-manager.local/api/catalog/curator/repositories/${rCrit.id}/verification`,
        {
          method: 'POST',
          headers: authHeaders(curator.sessionToken, curator.csrfToken),
          body: JSON.stringify({
            decision: 'approved',
            evaluationRunId: evalCrit.id,
            expectedCommitSha: commitCrit,
            policyVersion: CURATOR_POLICY_VERSION,
            checklist: buildPassingChecklist(),
            publicSummary: 'Attempting invalid approval over critical secret exposure.',
          }),
        }
      ),
      ctx.env
    );
    expect(critApprove.status).toBe(409);
    const critErr = (await critApprove.json()) as { blockers?: string[] };
    expect(critErr.blockers?.some((b) => /critical security/i.test(b))).toBe(true);

    // 2. Missing/undetected license blocks approval
    const noLicApprove = await ctx.app.fetch(
      new Request(
        `https://test.worker-manager.local/api/catalog/curator/repositories/${rNoLic.id}/verification`,
        {
          method: 'POST',
          headers: authHeaders(curator.sessionToken, curator.csrfToken),
          body: JSON.stringify({
            decision: 'approved',
            evaluationRunId: evalNoLic.id,
            expectedCommitSha: commitNoLic,
            policyVersion: CURATOR_POLICY_VERSION,
            checklist: buildPassingChecklist(),
            publicSummary: 'Attempting approval on repository with no detected license.',
          }),
        }
      ),
      ctx.env
    );
    expect(noLicApprove.status).toBe(409);
    const noLicErr = (await noLicApprove.json()) as { blockers?: string[] };
    expect(noLicErr.blockers?.some((b) => /licen[cs]e/i.test(b))).toBe(true);

    // 3. Cross-repository evaluationRunId rejected
    const crossEval = await ctx.app.fetch(
      new Request(
        `https://test.worker-manager.local/api/catalog/curator/repositories/${rClean.id}/verification`,
        {
          method: 'POST',
          headers: authHeaders(curator.sessionToken, curator.csrfToken),
          body: JSON.stringify({
            decision: 'approved',
            evaluationRunId: evalOther.id,
            expectedCommitSha: commitClean,
            policyVersion: CURATOR_POLICY_VERSION,
            checklist: buildPassingChecklist(),
            publicSummary: 'Cross-repo evaluation substitution attempt.',
          }),
        }
      ),
      ctx.env
    );
    expect(crossEval.status).toBe(400);

    // 4. Client trying to spoof curator identity or override classification rejected by .strict()
    const spoofAttempt = await ctx.app.fetch(
      new Request(
        `https://test.worker-manager.local/api/catalog/curator/repositories/${rClean.id}/verification`,
        {
          method: 'POST',
          headers: authHeaders(curator.sessionToken, curator.csrfToken),
          body: JSON.stringify({
            decision: 'approved',
            evaluationRunId: evalClean.id,
            expectedCommitSha: commitClean,
            policyVersion: CURATOR_POLICY_VERSION,
            checklist: buildPassingChecklist(),
            publicSummary: 'Trying to override Phase B classification.',
            suggestedClassification: 'not_deployable',
          }),
        }
      ),
      ctx.env
    );
    expect(spoofAttempt.status).toBe(400);

    // 5. Required bindings / external services marked 'not_applicable' when bindings & external services exist -> rejected
    const badChecklist = await ctx.app.fetch(
      new Request(
        `https://test.worker-manager.local/api/catalog/curator/repositories/${rClean.id}/verification`,
        {
          method: 'POST',
          headers: authHeaders(curator.sessionToken, curator.csrfToken),
          body: JSON.stringify({
            decision: 'approved',
            evaluationRunId: evalClean.id,
            expectedCommitSha: commitClean,
            policyVersion: CURATOR_POLICY_VERSION,
            checklist: buildPassingChecklist({
              required_bindings: { status: 'not_applicable', notes: 'Skipped bindings' },
            }),
            publicSummary: 'Verified clean repository with bindings.',
          }),
        }
      ),
      ctx.env
    );
    expect(badChecklist.status).toBe(400);

    // 6. Concurrent valid approvals: only one succeeds, concurrent duplicate gets 409 ALREADY_APPROVED
    const approvalPayload = JSON.stringify({
      decision: 'approved',
      evaluationRunId: evalClean.id,
      expectedCommitSha: commitClean,
      policyVersion: CURATOR_POLICY_VERSION,
      checklist: buildPassingChecklist(),
      publicSummary: 'Verified KV binding, Supabase credentials, and MIT license for commit aaaa111.',
      privateNotes: 'Internal audit note ghp_1234567890abcdefghijklmnop NEVER_PUBLIC_TOKEN',
    });
    const [race1, race2] = await Promise.all([
      ctx.app.fetch(
        new Request(
          `https://test.worker-manager.local/api/catalog/curator/repositories/${rClean.id}/verification`,
          {
            method: 'POST',
            headers: authHeaders(curator.sessionToken, curator.csrfToken),
            body: approvalPayload,
          }
        ),
        ctx.env
      ),
      ctx.app.fetch(
        new Request(
          `https://test.worker-manager.local/api/catalog/curator/repositories/${rClean.id}/verification`,
          {
            method: 'POST',
            headers: authHeaders(curator.sessionToken, curator.csrfToken),
            body: approvalPayload,
          }
        ),
        ctx.env
      ),
    ]);
    const statuses = [race1.status, race2.status].sort();
    expect(statuses).toEqual([201, 409]);

    // 7. Public routes MUST NEVER expose privateNotes or curator email/userId, and secrets must be redacted
    const publicVerifRes = await ctx.app.fetch(
      new Request(
        `https://test.worker-manager.local/api/catalog/repositories/${rClean.id}/verifications`,
        { headers: { Cookie: `wm_session=${curator.sessionToken}` } }
      ),
      ctx.env
    );
    expect(publicVerifRes.status).toBe(200);
    const publicVerifText = await publicVerifRes.text();
    expect(publicVerifText).not.toContain('NEVER_PUBLIC_TOKEN');
    expect(publicVerifText).not.toContain('curator-elig@example.com');
    expect(publicVerifText).not.toContain('privateNotes');

    const publicVerifJson = JSON.parse(publicVerifText) as CatalogPublicVerificationsResponse;
    expect(publicVerifJson.verificationSummary.effectiveStatus).toBe('approved');
    expect(publicVerifJson.verificationSummary.isCurrentCommitVerified).toBe(true);
    expect(publicVerifJson.verificationSummary.verifiedCommitSha).toBe(commitClean);

    // Curator-only review view DOES receive redacted privateNotes
    const curatorReviewRes = await ctx.app.fetch(
      new Request(
        `https://test.worker-manager.local/api/catalog/curator/repositories/${rClean.id}/review`,
        { headers: { Cookie: `wm_session=${curator.sessionToken}` } }
      ),
      ctx.env
    );
    expect(curatorReviewRes.status).toBe(200);
    const curatorReviewJson = (await curatorReviewRes.json()) as CatalogCuratorReviewDetailResponse;
    expect(curatorReviewJson.verificationHistory[0].privateNotes).toContain('NEVER_PUBLIC_TOKEN');
    expect(curatorReviewJson.verificationHistory[0].privateNotes).not.toContain(
      'ghp_1234567890abcdefghijklmnop'
    );

    // 8. DB immutability triggers block UPDATE & direct DELETE while preserving repo deletion cascade
    const verifId = curatorReviewJson.verificationHistory[0].id;
    await expect(
      ctx.env.DB.prepare(
        `UPDATE catalog_curator_verifications SET decision = 'rejected' WHERE id = ?`
      )
        .bind(verifId)
        .run()
    ).rejects.toThrow(/immutable/i);

    await expect(
      ctx.env.DB.prepare(`DELETE FROM catalog_curator_verifications WHERE id = ?`)
        .bind(verifId)
        .run()
    ).rejects.toThrow(/cannot be deleted directly/i);

    // Trigger blocks direct SQL INSERT referencing incomplete/failed run for approved decision
    const incompleteEvalId = crypto.randomUUID();
    await ctx.env.DB.prepare(
      `INSERT INTO catalog_evaluation_runs (
        id, catalog_repository_id, repository_commit_sha, evaluator_version, evaluation_status,
        suggested_classification, deployment_target, complexity, checks_json,
        supported_services_json, required_bindings_json, environment_variables_json,
        secret_declarations_json, external_services_json, build_manifest_json,
        dependency_risks_json, security_findings_json, license_findings_json,
        blocking_reasons_json, warning_reasons_json, created_at
      ) VALUES (?, ?, ?, 'phaseB-static-v1', 'incomplete', 'needs_review', 'cloudflare_workers', 'unknown', '{}', '[]', '[]', '[]', '[]', '[]', '{}', '[]', '[]', '{}', '[]', '[]', ?)`
    )
      .bind(incompleteEvalId, rOther.id, commitOther, new Date().toISOString())
      .run();

    await expect(
      ctx.env.DB.prepare(
        `INSERT INTO catalog_curator_verifications (
          id, catalog_repository_id, repository_commit_sha, evaluation_run_id, curator_user_id,
          curator_identity_snapshot, decision, policy_version, checklist_json, verified_at, created_at
        ) VALUES (?, ?, ?, ?, ?, '{}', 'approved', ?, '[]', ?, ?)`
      )
        .bind(
          crypto.randomUUID(),
          rOther.id,
          commitOther,
          incompleteEvalId,
          curator.user.id,
          CURATOR_POLICY_VERSION,
          new Date().toISOString(),
          new Date().toISOString()
        )
        .run()
    ).rejects.toThrow(/completed automated evaluation/i);

    // Deleting parent catalog repository cascades cleanly
    await ctx.env.DB.prepare(`DELETE FROM catalog_repositories WHERE id = ?`)
      .bind(rClean.id)
      .run();
    const remaining = await ctx.env.DB.prepare(
      `SELECT COUNT(*) AS c FROM catalog_curator_verifications WHERE catalog_repository_id = ?`
    )
      .bind(rClean.id)
      .first<{ c: number }>();
    expect(remaining?.c).toBe(0);
  });

  it('tracks full lifecycle: start-review -> changes_requested -> approve Commit A -> new eval or Commit B staleness -> revoke & re-approve history -> CLI management', async () => {
    const commitA = '1111aaaa1111aaaa1111aaaa1111aaaa1111aaaa';
    const commitB = '2222bbbb2222bbbb2222bbbb2222bbbb2222bbbb';

    const repoMap: Record<string, MockRepoSpec> = {
      'cloudflare/lifecycle-worker': {
        commitSha: commitA,
        files: {
          'wrangler.toml': `name = "lifecycle-worker"\nmain = "src/index.ts"\ncompatibility_date = "2026-01-01"\n`,
          'package.json': JSON.stringify({ name: 'lifecycle-worker', license: 'MIT' }),
          LICENSE: 'MIT License',
          'src/index.ts': `export default { async fetch() { return new Response('v1'); } };`,
        },
      },
    };

    const ctx = createTestEnv(createGithubMockFetch(repoMap));
    cleanups.push(ctx.cleanup);

    const curator = await registerTestUser(ctx.app, ctx.env, {
      email: 'lifecycle-curator@example.com',
      fullName: 'Lifecycle Curator',
    });
    await markEmailVerified(ctx, curator.user.id);
    await provisionCatalogCurator(ctx.env, {
      userId: curator.user.id,
      provisionedBy: 'platform-operator',
    });

    const repo = await upsertDiscoveredCatalogEntry(ctx.env, {
      sourceKey: 'test',
      repoFullName: 'cloudflare/lifecycle-worker',
      isOfficialCloudflare: true,
      latestCommitSha: commitA,
      licenseSpdx: 'MIT',
    });
    const evalA1 = await evaluateCatalogRepository(ctx.env, repo.id);

    // 1. Mark In Review
    const startRes = await ctx.app.fetch(
      new Request(
        `https://test.worker-manager.local/api/catalog/curator/repositories/${repo.id}/start-review`,
        {
          method: 'POST',
          headers: authHeaders(curator.sessionToken, curator.csrfToken),
          body: JSON.stringify({}),
        }
      ),
      ctx.env
    );
    expect(startRes.status).toBe(200);
    const startJson = (await startRes.json()) as {
      claim: { repositoryId: string; commitSha: string; evaluationRunId: string };
    };
    expect(startJson.claim.commitSha).toBe(commitA);

    const afterStartVerifs = await ctx.app.fetch(
      new Request(
        `https://test.worker-manager.local/api/catalog/repositories/${repo.id}/verifications`,
        { headers: { Cookie: `wm_session=${curator.sessionToken}` } }
      ),
      ctx.env
    );
    const afterStartJson = (await afterStartVerifs.json()) as CatalogPublicVerificationsResponse;
    expect(afterStartJson.verificationSummary.effectiveStatus).toBe('in_review');

    // 2. Request Changes (clears active review claim)
    const changesRes = await ctx.app.fetch(
      new Request(
        `https://test.worker-manager.local/api/catalog/curator/repositories/${repo.id}/verification`,
        {
          method: 'POST',
          headers: authHeaders(curator.sessionToken, curator.csrfToken),
          body: JSON.stringify({
            decision: 'changes_requested',
            evaluationRunId: evalA1.id,
            expectedCommitSha: commitA,
            policyVersion: CURATOR_POLICY_VERSION,
            checklist: buildPassingChecklist({
              documentation_maintenance: {
                status: 'needs_attention',
                notes: 'Add README deployment limitation steps.',
              },
            }),
            publicSummary: 'Documentation clarification requested before curator sign-off.',
          }),
        }
      ),
      ctx.env
    );
    expect(changesRes.status).toBe(201);

    // 3. Approve Commit A
    const approveRes = await ctx.app.fetch(
      new Request(
        `https://test.worker-manager.local/api/catalog/curator/repositories/${repo.id}/verification`,
        {
          method: 'POST',
          headers: authHeaders(curator.sessionToken, curator.csrfToken),
          body: JSON.stringify({
            decision: 'approved',
            evaluationRunId: evalA1.id,
            expectedCommitSha: commitA,
            policyVersion: CURATOR_POLICY_VERSION,
            checklist: buildPassingChecklist(),
            publicSummary: 'Verified clean static compatibility for commit 1111aaa.',
          }),
        }
      ),
      ctx.env
    );
    expect(approveRes.status).toBe(201);
    const approveJson = (await approveRes.json()) as {
      verification: { id: string };
      verificationSummary: { effectiveStatus: string; isCurrentCommitVerified: boolean };
    };
    expect(approveJson.verificationSummary.effectiveStatus).toBe('approved');
    expect(approveJson.verificationSummary.isCurrentCommitVerified).toBe(true);

    // 4. Filter /api/catalog/repositories?verificationStatus=approved returns repo
    const filteredApproved = await ctx.app.fetch(
      new Request(
        'https://test.worker-manager.local/api/catalog/repositories?verificationStatus=approved',
        { headers: { Cookie: `wm_session=${curator.sessionToken}` } }
      ),
      ctx.env
    );
    const filteredApprovedJson = (await filteredApproved.json()) as CatalogRepositoriesListResponse;
    expect(filteredApprovedJson.repositories.map((r) => r.id)).toContain(repo.id);

    // 5. Revoke approval -> prior approval remains in append-only history; cross-repo revoke fails 400 REPOSITORY_MISMATCH
    const crossRepoRevoke = await ctx.app.fetch(
      new Request(
        `https://test.worker-manager.local/api/catalog/curator/verifications/${approveJson.verification.id}/revoke`,
        {
          method: 'POST',
          headers: authHeaders(curator.sessionToken, curator.csrfToken),
          body: JSON.stringify({
            reason: 'Wrong repository check',
            repositoryId: '00000000-0000-0000-0000-000000000000',
          }),
        }
      ),
      ctx.env
    );
    expect(crossRepoRevoke.status).toBe(400);
    const crossRepoErr = (await crossRepoRevoke.json()) as { code?: string };
    expect(crossRepoErr.code).toBe('REPOSITORY_MISMATCH');

    const revokeRes = await ctx.app.fetch(
      new Request(
        `https://test.worker-manager.local/api/catalog/curator/verifications/${approveJson.verification.id}/revoke`,
        {
          method: 'POST',
          headers: authHeaders(curator.sessionToken, curator.csrfToken),
          body: JSON.stringify({
            reason: 'Found missing environment variable documentation during audit.',
            repositoryId: repo.id,
          }),
        }
      ),
      ctx.env
    );
    expect(revokeRes.status).toBe(201);
    const revokeJson = (await revokeRes.json()) as {
      verificationSummary: { effectiveStatus: string; isCurrentCommitVerified: boolean; revocationReason: string };
    };
    expect(revokeJson.verificationSummary.effectiveStatus).toBe('revoked');
    expect(revokeJson.verificationSummary.isCurrentCommitVerified).toBe(false);

    // 6. Re-approve same commit + evaluation -> preserves revocation + original approval in history
    const reapproveRes = await ctx.app.fetch(
      new Request(
        `https://test.worker-manager.local/api/catalog/curator/repositories/${repo.id}/verification`,
        {
          method: 'POST',
          headers: authHeaders(curator.sessionToken, curator.csrfToken),
          body: JSON.stringify({
            decision: 'approved',
            evaluationRunId: evalA1.id,
            expectedCommitSha: commitA,
            policyVersion: CURATOR_POLICY_VERSION,
            checklist: buildPassingChecklist(),
            publicSummary: 'Re-approved after verifying documentation clarity.',
          }),
        }
      ),
      ctx.env
    );
    expect(reapproveRes.status).toBe(201);

    // 7. New completed evaluation on SAME commit makes prior approval stale (newer eval superseded old eval)
    await new Promise((r) => setTimeout(r, 10));
    const evalA2 = await evaluateCatalogRepository(ctx.env, repo.id, { force: true });
    expect(evalA2.id).not.toBe(evalA1.id);

    const afterNewEvalDetail = await ctx.app.fetch(
      new Request(`https://test.worker-manager.local/api/catalog/repositories/${repo.id}`, {
        headers: { Cookie: `wm_session=${curator.sessionToken}` },
      }),
      ctx.env
    );
    const afterNewEvalJson = (await afterNewEvalDetail.json()) as CatalogRepositoryDetailResponse;
    expect(afterNewEvalJson.verificationSummary.effectiveStatus).toBe('stale');
    expect(afterNewEvalJson.verificationSummary.isCurrentCommitVerified).toBe(false);

    // Approve evalA2, then advance repository commit to commitB -> verification becomes stale
    await ctx.app.fetch(
      new Request(
        `https://test.worker-manager.local/api/catalog/curator/repositories/${repo.id}/verification`,
        {
          method: 'POST',
          headers: authHeaders(curator.sessionToken, curator.csrfToken),
          body: JSON.stringify({
            decision: 'approved',
            evaluationRunId: evalA2.id,
            expectedCommitSha: commitA,
            policyVersion: CURATOR_POLICY_VERSION,
            checklist: buildPassingChecklist(),
            publicSummary: 'Approved latest static run evalA2 for commit A.',
          }),
        }
      ),
      ctx.env
    );

    repoMap['cloudflare/lifecycle-worker'].commitSha = commitB;
    await upsertDiscoveredCatalogEntry(ctx.env, {
      sourceKey: 'test',
      repoFullName: 'cloudflare/lifecycle-worker',
      isOfficialCloudflare: true,
      latestCommitSha: commitB,
      licenseSpdx: 'MIT',
    });

    const queueRes = await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/catalog/curator/queue', {
        headers: { Cookie: `wm_session=${curator.sessionToken}` },
      }),
      ctx.env
    );
    expect(queueRes.status).toBe(200);
    const queueJson = (await queueRes.json()) as CatalogCuratorQueueResponse;
    expect(queueJson.summary.staleCount).toBe(1);
    expect(queueJson.queue[0].queueCategory).toBe('stale_verification');
    expect(queueJson.queue[0].verificationSummary.effectiveStatus).toBe('stale');
    expect(queueJson.queue[0].verificationSummary.isCurrentCommitVerified).toBe(false);

    // Verify full append-only history preserved (changes_requested, approved, revoked, approved, approved)
    const histCount = await ctx.env.DB.prepare(
      `SELECT COUNT(*) AS c FROM catalog_curator_verifications WHERE catalog_repository_id = ?`
    )
      .bind(repo.id)
      .first<{ c: number }>();
    expect(histCount?.c).toBe(5);

    // 8. CLI grant / list / revoke workflow on a real SQLite file + audit_logs verification
    const tempDir = fs.mkdtempSync(path.join(os.tmpdir(), 'wm-curator-cli-'));
    cleanups.push(() => fs.rmSync(tempDir, { recursive: true, force: true }));
    const cliDbPath = path.join(tempDir, 'cli.db');
    const cliDb = new LocalD1Database(cliDbPath);
    cliDb.applyMigrations(path.resolve(process.cwd(), 'migrations'));
    const cliUserId = crypto.randomUUID();
    const cliOrgId = crypto.randomUUID();
    const nowIso = new Date().toISOString();
    await cliDb
      .prepare(
        `INSERT INTO users (id, email, full_name, password_hash, email_verified, email_verified_at, created_at, updated_at)
         VALUES (?, 'cli-curator@example.com', 'CLI Curator', 'hash', 1, ?, ?, ?)`
      )
      .bind(cliUserId, nowIso, nowIso, nowIso)
      .run();
    await cliDb
      .prepare(
        `INSERT INTO organizations (id, name, slug, owner_user_id, created_at, updated_at)
         VALUES (?, 'CLI Ops Org', 'cli-ops-org', ?, ?, ?)`
      )
      .bind(cliOrgId, cliUserId, nowIso, nowIso)
      .run();
    await cliDb
      .prepare(
        `INSERT INTO organization_members (id, organization_id, user_id, role, custom_permissions_json, created_at, updated_at)
         VALUES (?, ?, ?, 'super_admin', '{}', ?, ?)`
      )
      .bind(crypto.randomUUID(), cliOrgId, cliUserId, nowIso, nowIso)
      .run();

    expect(
      await runManageCuratorsCli([
        'grant',
        `--email=cli-curator@example.com`,
        '--by=ops-lead',
        `--db=${cliDbPath}`,
      ])
    ).toBe(0);
    expect(await runManageCuratorsCli(['list', `--db=${cliDbPath}`])).toBe(0);
    expect(
      await runManageCuratorsCli([
        'revoke',
        `--user-id=${cliUserId}`,
        '--by=ops-lead',
        '--reason=Rotation',
        `--db=${cliDbPath}`,
      ])
    ).toBe(0);

    const cliAudits = await cliDb
      .prepare(`SELECT action, details_json FROM audit_logs WHERE organization_id = ? ORDER BY created_at ASC`)
      .bind(cliOrgId)
      .all<{ action: string; details_json: string }>();
    expect(cliAudits.results.map((r) => r.action)).toEqual([
      'catalog.curator_granted',
      'catalog.curator_revoked',
    ]);
    expect(JSON.parse(cliAudits.results[0].details_json)).toMatchObject({
      operatorLabel: 'ops-lead',
      operatorIdentityVerified: false,
      operatorAuthSource: 'cli_unauthenticated_label',
    });
  });

  it('enforces migration 0033 DB triggers, concurrent revocation safety, and superseded revocation protection', async () => {
    const commit1 = '1111000011110000111100001111000011110000';
    const commit2 = '2222000022220000222200002222000022220000';

    const repoMap: Record<string, MockRepoSpec> = {
      'cloudflare/trigger-hardening': {
        commitSha: commit1,
        files: {
          'wrangler.toml': `name = "trigger-hardening"\nmain = "src/index.ts"\ncompatibility_date = "2026-01-01"\n`,
          'package.json': JSON.stringify({ name: 'trigger-hardening', license: 'MIT' }),
          LICENSE: 'MIT License',
          'src/index.ts': `export default { async fetch() { return new Response('ok'); } };`,
        },
      },
    };

    const ctx = createTestEnv(createGithubMockFetch(repoMap));
    cleanups.push(ctx.cleanup);

    const curator = await registerTestUser(ctx.app, ctx.env, {
      email: 'trigger-curator@example.com',
      fullName: 'Trigger Curator',
    });
    await markEmailVerified(ctx, curator.user.id);
    await provisionCatalogCurator(ctx.env, {
      userId: curator.user.id,
      provisionedBy: 'platform-operator',
    });

    const repo = await upsertDiscoveredCatalogEntry(ctx.env, {
      sourceKey: 'test',
      repoFullName: 'cloudflare/trigger-hardening',
      latestCommitSha: commit1,
      licenseSpdx: 'MIT',
    });
    const eval1 = await evaluateCatalogRepository(ctx.env, repo.id);

    // 1. Newer completed evaluation supersedes eval1 -> direct SQL approved insert referencing eval1 MUST fail at DB level
    await new Promise((r) => setTimeout(r, 10));
    const eval2 = await evaluateCatalogRepository(ctx.env, repo.id, { force: true });
    expect(eval2.id).not.toBe(eval1.id);

    await expect(
      ctx.env.DB.prepare(
        `INSERT INTO catalog_curator_verifications (
          id, catalog_repository_id, repository_commit_sha, evaluation_run_id, curator_user_id,
          curator_identity_snapshot, decision, policy_version, checklist_json, verified_at, created_at
        ) VALUES (?, ?, ?, ?, ?, '{}', 'approved', ?, '[]', ?, ?)`
      )
        .bind(
          crypto.randomUUID(),
          repo.id,
          commit1,
          eval1.id,
          curator.user.id,
          CURATOR_POLICY_VERSION,
          new Date().toISOString(),
          new Date().toISOString()
        )
        .run()
    ).rejects.toThrow(/superseded by a newer completed evaluation/i);

    // 2. Repository moves to commit2 -> direct SQL approved insert referencing commit1/eval2 MUST fail at DB level
    await ctx.env.DB.prepare(`UPDATE catalog_repositories SET latest_commit_sha = ? WHERE id = ?`)
      .bind(commit2, repo.id)
      .run();

    await expect(
      ctx.env.DB.prepare(
        `INSERT INTO catalog_curator_verifications (
          id, catalog_repository_id, repository_commit_sha, evaluation_run_id, curator_user_id,
          curator_identity_snapshot, decision, policy_version, checklist_json, verified_at, created_at
        ) VALUES (?, ?, ?, ?, ?, '{}', 'approved', ?, '[]', ?, ?)`
      )
        .bind(
          crypto.randomUUID(),
          repo.id,
          commit1,
          eval2.id,
          curator.user.id,
          CURATOR_POLICY_VERSION,
          new Date().toISOString(),
          new Date().toISOString()
        )
        .run()
    ).rejects.toThrow(/latest observed commit SHA/i);

    // Move back to commit1 and mark repository archived -> direct SQL approval blocked at DB level
    await ctx.env.DB.prepare(`UPDATE catalog_repositories SET latest_commit_sha = ?, archived = 1 WHERE id = ?`)
      .bind(commit1, repo.id)
      .run();

    await expect(
      ctx.env.DB.prepare(
        `INSERT INTO catalog_curator_verifications (
          id, catalog_repository_id, repository_commit_sha, evaluation_run_id, curator_user_id,
          curator_identity_snapshot, decision, policy_version, checklist_json, verified_at, created_at
        ) VALUES (?, ?, ?, ?, ?, '{}', 'approved', ?, '[]', ?, ?)`
      )
        .bind(
          crypto.randomUUID(),
          repo.id,
          commit1,
          eval2.id,
          curator.user.id,
          CURATOR_POLICY_VERSION,
          new Date().toISOString(),
          new Date().toISOString()
        )
        .run()
    ).rejects.toThrow(/archived or disabled/i);

    // Unarchive, insert an ineligible 'not_deployable' evaluation -> direct SQL approval blocked at DB level
    await ctx.env.DB.prepare(`UPDATE catalog_repositories SET archived = 0 WHERE id = ?`).bind(repo.id).run();
    const ineligEvalId = crypto.randomUUID();
    const laterIso = new Date(Date.now() + 5000).toISOString();
    await ctx.env.DB.prepare(
      `INSERT INTO catalog_evaluation_runs (
        id, catalog_repository_id, repository_commit_sha, evaluator_version, evaluation_status,
        suggested_classification, deployment_target, complexity, checks_json,
        supported_services_json, required_bindings_json, environment_variables_json,
        secret_declarations_json, external_services_json, build_manifest_json,
        dependency_risks_json, security_findings_json, license_findings_json,
        blocking_reasons_json, warning_reasons_json, evaluated_at, created_at
      ) VALUES (?, ?, ?, 'phaseB-static-v1', 'completed', 'not_deployable', 'unsupported_or_unclear', 'unknown', '{}', '[]', '[]', '[]', '[]', '[]', '{}', '[]', '[]', '{}', '[]', '[]', ?, ?)`
    )
      .bind(ineligEvalId, repo.id, commit1, laterIso, laterIso)
      .run();

    await expect(
      ctx.env.DB.prepare(
        `INSERT INTO catalog_curator_verifications (
          id, catalog_repository_id, repository_commit_sha, evaluation_run_id, curator_user_id,
          curator_identity_snapshot, decision, policy_version, checklist_json, verified_at, created_at
        ) VALUES (?, ?, ?, ?, ?, '{}', 'approved', ?, '[]', ?, ?)`
      )
        .bind(
          crypto.randomUUID(),
          repo.id,
          commit1,
          ineligEvalId,
          curator.user.id,
          CURATOR_POLICY_VERSION,
          laterIso,
          laterIso
        )
        .run()
    ).rejects.toThrow(/ineligible repository classification/i);

    // Clean repo for API concurrency & superseded revocation checks
    repoMap['cloudflare/trigger-clean'] = {
      commitSha: commit1,
      files: {
        'wrangler.toml': `name = "trigger-clean"\nmain = "src/index.ts"\ncompatibility_date = "2026-01-01"\n`,
        'package.json': JSON.stringify({ name: 'trigger-clean', license: 'MIT' }),
        LICENSE: 'MIT License',
        'src/index.ts': `export default { async fetch() { return new Response('ok'); } };`,
      },
    };
    const cleanRepo = await upsertDiscoveredCatalogEntry(ctx.env, {
      sourceKey: 'test',
      repoFullName: 'cloudflare/trigger-clean',
      latestCommitSha: commit1,
      licenseSpdx: 'MIT',
    });
    const cleanEval = await evaluateCatalogRepository(ctx.env, cleanRepo.id);

    const approve1 = await ctx.app.fetch(
      new Request(
        `https://test.worker-manager.local/api/catalog/curator/repositories/${cleanRepo.id}/verification`,
        {
          method: 'POST',
          headers: authHeaders(curator.sessionToken, curator.csrfToken),
          body: JSON.stringify({
            decision: 'approved',
            evaluationRunId: cleanEval.id,
            expectedCommitSha: commit1,
            policyVersion: CURATOR_POLICY_VERSION,
            checklist: buildPassingChecklist(),
            publicSummary: 'Approved for concurrent revocation verification test.',
          }),
        }
      ),
      ctx.env
    );
    expect(approve1.status).toBe(201);
    const approve1Json = (await approve1.json()) as { verification: { id: string } };

    // Advance repo to commit2 and run real evaluation for commit2
    repoMap['cloudflare/trigger-clean'].commitSha = commit2;
    await upsertDiscoveredCatalogEntry(ctx.env, {
      sourceKey: 'test',
      repoFullName: 'cloudflare/trigger-clean',
      latestCommitSha: commit2,
      licenseSpdx: 'MIT',
    });
    const evalCommit2 = await evaluateCatalogRepository(ctx.env, cleanRepo.id);

    // Direct SQL revocation with mismatched commit SHA / eval run MUST fail at DB level
    await expect(
      ctx.env.DB.prepare(
        `INSERT INTO catalog_curator_verifications (
          id, catalog_repository_id, repository_commit_sha, evaluation_run_id, curator_user_id,
          curator_identity_snapshot, decision, policy_version, checklist_json, supersedes_verification_id,
          revocation_reason, verified_at, created_at
        ) VALUES (?, ?, ?, ?, ?, '{}', 'revoked', ?, '[]', ?, 'Commit mismatch test', ?, ?)`
      )
        .bind(
          crypto.randomUUID(),
          cleanRepo.id,
          commit2,
          evalCommit2.id,
          curator.user.id,
          CURATOR_POLICY_VERSION,
          approve1Json.verification.id,
          new Date().toISOString(),
          new Date().toISOString()
        )
        .run()
    ).rejects.toThrow(/same repository, commit SHA, and evaluation run/i);

    // Concurrent revocation race: exactly one succeeds (201), duplicate receives 409 ALREADY_REVOKED
    const revokeBody = JSON.stringify({
      reason: 'Concurrent revocation audit test',
      repositoryId: cleanRepo.id,
    });
    const [revRace1, revRace2] = await Promise.all([
      ctx.app.fetch(
        new Request(
          `https://test.worker-manager.local/api/catalog/curator/verifications/${approve1Json.verification.id}/revoke`,
          {
            method: 'POST',
            headers: authHeaders(curator.sessionToken, curator.csrfToken),
            body: revokeBody,
          }
        ),
        ctx.env
      ),
      ctx.app.fetch(
        new Request(
          `https://test.worker-manager.local/api/catalog/curator/verifications/${approve1Json.verification.id}/revoke`,
          {
            method: 'POST',
            headers: authHeaders(curator.sessionToken, curator.csrfToken),
            body: revokeBody,
          }
        ),
        ctx.env
      ),
    ]);
    const revStatuses = [revRace1.status, revRace2.status].sort();
    expect(revStatuses).toEqual([201, 409]);
    const conflictRes = revRace1.status === 409 ? revRace1 : revRace2;
    expect(((await conflictRes.json()) as { code?: string }).code).toBe('ALREADY_REVOKED');

    // Supersede with new approval on commit2, then ensure revoking an older superseded approval fails 409 ALREADY_SUPERSEDED
    const approve2 = await ctx.app.fetch(
      new Request(
        `https://test.worker-manager.local/api/catalog/curator/repositories/${cleanRepo.id}/verification`,
        {
          method: 'POST',
          headers: authHeaders(curator.sessionToken, curator.csrfToken),
          body: JSON.stringify({
            decision: 'approved',
            evaluationRunId: evalCommit2.id,
            expectedCommitSha: commit2,
            policyVersion: CURATOR_POLICY_VERSION,
            checklist: buildPassingChecklist(),
            publicSummary: 'Approved commit2 cleanly.',
          }),
        }
      ),
      ctx.env
    );
    expect(approve2.status).toBe(201);
    const approve2Json = (await approve2.json()) as { verification: { id: string } };

    // Record a newer rejection superseding approve2
    const reject2 = await ctx.app.fetch(
      new Request(
        `https://test.worker-manager.local/api/catalog/curator/repositories/${cleanRepo.id}/verification`,
        {
          method: 'POST',
          headers: authHeaders(curator.sessionToken, curator.csrfToken),
          body: JSON.stringify({
            decision: 'rejected',
            evaluationRunId: evalCommit2.id,
            expectedCommitSha: commit2,
            policyVersion: CURATOR_POLICY_VERSION,
            checklist: buildPassingChecklist({
              documentation_maintenance: {
                status: 'failed',
                notes: 'Documentation found inaccurate during follow-up audit.',
              },
            }),
            publicSummary: 'Superseded prior approval with rejection.',
          }),
        }
      ),
      ctx.env
    );
    expect(reject2.status).toBe(201);

    // Attempt to revoke the now-superseded approve2 -> 409 ALREADY_SUPERSEDED
    const revokeSuperseded = await ctx.app.fetch(
      new Request(
        `https://test.worker-manager.local/api/catalog/curator/verifications/${approve2Json.verification.id}/revoke`,
        {
          method: 'POST',
          headers: authHeaders(curator.sessionToken, curator.csrfToken),
          body: JSON.stringify({
            reason: 'Attempting to revoke superseded approval',
            repositoryId: cleanRepo.id,
          }),
        }
      ),
      ctx.env
    );
    expect(revokeSuperseded.status).toBe(409);
    expect(((await revokeSuperseded.json()) as { code?: string }).code).toBe('ALREADY_SUPERSEDED');
  });
});

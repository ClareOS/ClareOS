import { afterEach, describe, expect, it } from 'vitest';
import { encryptSecret, hashPasswordArgon2id, sha256Hex } from '../src/worker/crypto';
import type { DelegatedAccessLevel, Role } from '../src/worker/types';
import { createTestEnv, extractSessionCookie, registerTestUser } from './test-harness';

describe('Phase 2G Security Closeout — Delegated Access, Session Isolation, Escalation & Audit Integrity', () => {
  const cleanups: Array<() => void> = [];

  afterEach(() => {
    while (cleanups.length > 0) {
      cleanups.pop()?.();
    }
  });

  function authHeaders(
    sessionToken: string,
    csrfToken: string,
    extra?: Record<string, string>
  ): Record<string, string> {
    return {
      Cookie: `wm_session=${sessionToken}`,
      'X-CSRF-Token': csrfToken,
      'Content-Type': 'application/json',
      ...(extra || {}),
    };
  }

  async function verifyUserEmail(ctx: ReturnType<typeof createTestEnv>, userId: string) {
    await ctx.env.DB.prepare(`UPDATE users SET email_verified = 1, email_verified_at = ? WHERE id = ?`)
      .bind(new Date().toISOString(), userId)
      .run();
  }

  async function getOrgSlug(ctx: ReturnType<typeof createTestEnv>, orgId: string): Promise<string> {
    const row = await ctx.env.DB.prepare(`SELECT slug FROM organizations WHERE id = ?`)
      .bind(orgId)
      .first<{ slug: string }>();
    return row!.slug;
  }

  async function createOrgMember(
    ctx: ReturnType<typeof createTestEnv>,
    organizationId: string,
    role: Role
  ) {
    const email = `${role}-${Math.random().toString(36).slice(2)}@example.com`;
    const password = 'MemberPassword123!';
    const userId = crypto.randomUUID();
    const now = new Date().toISOString();

    await ctx.env.DB.prepare(
      `INSERT INTO users (id, email, full_name, password_hash, email_verified, email_verified_at, created_at, updated_at)
       VALUES (?, ?, ?, ?, 1, ?, ?, ?)`
    )
      .bind(userId, email, `Member ${role}`, hashPasswordArgon2id(password), now, now, now)
      .run();

    await ctx.env.DB.prepare(
      `INSERT INTO organization_members (id, organization_id, user_id, role, custom_permissions_json, created_at, updated_at)
       VALUES (?, ?, ?, ?, '{}', ?, ?)`
    )
      .bind(crypto.randomUUID(), organizationId, userId, role, now, now)
      .run();

    const loginRes = await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/auth/login', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ email, password }),
      }),
      ctx.env
    );
    expect(loginRes.status).toBe(200);
    const sessionToken = extractSessionCookie(loginRes);
    const body = (await loginRes.json()) as { csrfToken: string };
    return { userId, email, sessionToken, csrfToken: body.csrfToken };
  }

  async function createAgencyProfileAndLinkClient(params: {
    ctx: ReturnType<typeof createTestEnv>;
    agencyAdmin: { sessionToken: string; csrfToken: string; user: { id: string; organizationId: string; email: string } };
    clientAdmin: { sessionToken: string; csrfToken: string; user: { id: string; organizationId: string; email: string } };
    agencyName?: string;
    requestedLevels: DelegatedAccessLevel[];
    grantedLevels?: DelegatedAccessLevel[];
    skipProfileCreate?: boolean;
  }) {
    const { ctx, agencyAdmin, clientAdmin } = params;

    if (!params.skipProfileCreate) {
      const profileRes = await ctx.app.fetch(
        new Request('https://test.worker-manager.local/api/agency/profile', {
          method: 'POST',
          headers: authHeaders(agencyAdmin.sessionToken, agencyAdmin.csrfToken),
          body: JSON.stringify({
            agencyName: params.agencyName || 'Northstar Agency Ops',
            contactEmail: agencyAdmin.user.email,
          }),
        }),
        ctx.env
      );
      expect(profileRes.status).toBe(201);
    }

    const clientSlug = await getOrgSlug(ctx, clientAdmin.user.organizationId);
    const invRes = await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/agency/invitations', {
        method: 'POST',
        headers: authHeaders(agencyAdmin.sessionToken, agencyAdmin.csrfToken),
        body: JSON.stringify({
          targetIdentifier: clientSlug,
          requestedLevels: params.requestedLevels,
          notifyEmail: clientAdmin.user.email,
        }),
      }),
      ctx.env
    );
    expect(invRes.status).toBe(201);
    const invJson = (await invRes.json()) as {
      invitation: { id: string; inviteToken: string };
    };

    const acceptRes = await ctx.app.fetch(
      new Request(`https://test.worker-manager.local/api/agency/invitations/${invJson.invitation.id}/accept`, {
        method: 'POST',
        headers: authHeaders(clientAdmin.sessionToken, clientAdmin.csrfToken),
        body: JSON.stringify({
          grantedLevels: params.grantedLevels || params.requestedLevels,
        }),
      }),
      ctx.env
    );
    expect(acceptRes.status).toBe(200);
    const acceptJson = (await acceptRes.json()) as {
      relationship: { relationshipId: string; grantedLevels: DelegatedAccessLevel[] };
    };

    return {
      invitationId: invJson.invitation.id,
      inviteToken: invJson.invitation.inviteToken,
      relationshipId: acceptJson.relationship.relationshipId,
      grantedLevels: acceptJson.relationship.grantedLevels,
    };
  }

  async function seedClientResources(
    ctx: ReturnType<typeof createTestEnv>,
    clientAdmin: { sessionToken: string; csrfToken: string; user: { id: string; organizationId: string } }
  ) {
    const now = new Date().toISOString();
    const accountId = crypto.randomUUID();
    const cfAccountId = '0123456789abcdef0123456789abcdef';
    const enc = await encryptSecret('cf-super-secret-token-value-1234567890', ctx.env.ENCRYPTION_KEY!, 'v1');

    await ctx.env.DB.prepare(
      `INSERT INTO cloudflare_accounts (
        id, organization_id, account_name, cf_account_id, auth_type, status,
        encrypted_api_token, api_token_iv, key_version, created_by, created_at, updated_at
      ) VALUES (?, ?, ?, ?, 'api_token', 'connected', ?, ?, 'v1', ?, ?, ?)`
    )
      .bind(accountId, clientAdmin.user.organizationId, 'Client CF Account', cfAccountId, enc.ciphertext, enc.iv, clientAdmin.user.id, now, now)
      .run();

    const projRes = await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/projects', {
        method: 'POST',
        headers: authHeaders(clientAdmin.sessionToken, clientAdmin.csrfToken),
        body: JSON.stringify({
          name: 'Client Core Worker',
          mainModule: 'src/index.ts',
          compatibilityDate: '2026-02-01',
        }),
      }),
      ctx.env
    );
    expect(projRes.status).toBe(201);
    const { project } = (await projRes.json()) as { project: { id: string; slug: string } };

    // Add a plain_text env var and a secret_text env var directly
    const plainRes = await ctx.app.fetch(
      new Request(`https://test.worker-manager.local/api/projects/${project.id}/bindings`, {
        method: 'POST',
        headers: authHeaders(clientAdmin.sessionToken, clientAdmin.csrfToken),
        body: JSON.stringify({
          environmentName: 'production',
          bindingType: 'plain_text',
          bindingName: 'PUBLIC_APP_ENV',
          value: 'production-v1',
        }),
      }),
      ctx.env
    );
    expect(plainRes.status).toBe(201);
    const plainJson = (await plainRes.json()) as { id: string };

    const secretRes = await ctx.app.fetch(
      new Request(`https://test.worker-manager.local/api/projects/${project.id}/bindings`, {
        method: 'POST',
        headers: authHeaders(clientAdmin.sessionToken, clientAdmin.csrfToken),
        body: JSON.stringify({
          environmentName: 'production',
          bindingType: 'secret_text',
          bindingName: 'CLIENT_PAYMENT_SECRET',
          value: 'sk_live_client_top_secret_999',
        }),
      }),
      ctx.env
    );
    expect(secretRes.status).toBe(201);
    const secretJson = (await secretRes.json()) as { id: string };

    // Seed revision, batch, and deployment row so rollback/detail queries have a valid target
    let revRow = await ctx.env.DB.prepare(
      `SELECT id FROM project_revisions WHERE project_id = ? LIMIT 1`
    )
      .bind(project.id)
      .first<{ id: string }>();
    if (!revRow) {
      const revRes = await ctx.app.fetch(
        new Request(`https://test.worker-manager.local/api/projects/${project.id}/revisions`, {
          method: 'POST',
          headers: authHeaders(clientAdmin.sessionToken, clientAdmin.csrfToken),
          body: JSON.stringify({ message: 'Initial snapshot' }),
        }),
        ctx.env
      );
      expect(revRes.status).toBe(201);
      revRow = await ctx.env.DB.prepare(
        `SELECT id FROM project_revisions WHERE project_id = ? LIMIT 1`
      )
        .bind(project.id)
        .first<{ id: string }>();
    }
    const revisionId = revRow!.id;

    const batchId = crypto.randomUUID();
    await ctx.env.DB.prepare(
      `INSERT INTO deployment_batches (
        id, organization_id, project_id, revision_id, environment_name, mode, status,
        total_jobs, succeeded_jobs, initiated_by, created_at, updated_at
      ) VALUES (?, ?, ?, ?, 'production', 'update-existing', 'Success', 1, 1, ?, ?, ?)`
    )
      .bind(batchId, clientAdmin.user.organizationId, project.id, revisionId, clientAdmin.user.id, now, now)
      .run();

    const deploymentId = crypto.randomUUID();
    await ctx.env.DB.prepare(
      `INSERT INTO deployments (
        id, organization_id, batch_id, project_id, revision_id, cloudflare_account_id,
        target_script_name, environment_name, mode, status, idempotency_key, initiated_by, created_at, updated_at
      ) VALUES (?, ?, ?, ?, ?, ?, ?, 'production', 'update-existing', 'Success', ?, ?, ?, ?)`
    )
      .bind(
        deploymentId,
        clientAdmin.user.organizationId,
        batchId,
        project.id,
        revisionId,
        accountId,
        project.slug,
        `seed-${deploymentId}`,
        clientAdmin.user.id,
        now,
        now
      )
      .run();

    return {
      accountId,
      cfAccountId,
      projectId: project.id,
      projectSlug: project.slug,
      plainBindingId: plainJson.id,
      secretBindingId: secretJson.id,
      deploymentId,
    };
  }

  function createMockCloudflareFetch() {
    return (async (input: RequestInfo | URL) => {
      const url = typeof input === 'string' ? input : input.toString();
      if (url.includes('/d1/database') && url.endsWith('/query')) {
        return new Response(JSON.stringify({ success: true, result: [{ success: true, results: [{ ok: 1 }] }] }), {
          status: 200,
          headers: { 'Content-Type': 'application/json' },
        });
      }
      if (url.includes('/d1/database')) {
        return new Response(JSON.stringify({ success: true, result: [] }), {
          status: 200,
          headers: { 'Content-Type': 'application/json' },
        });
      }
      if (url.includes('/zones')) {
        return new Response(
          JSON.stringify({
            success: true,
            result: [{ id: 'zone-1', name: 'client-example.com', status: 'active' }],
          }),
          { status: 200, headers: { 'Content-Type': 'application/json' } }
        );
      }
      if (url.includes('/user/tokens/verify')) {
        return new Response(JSON.stringify({ success: true, result: { id: 'tok-1', status: 'active' } }), {
          status: 200,
          headers: { 'Content-Type': 'application/json' },
        });
      }
      return new Response(JSON.stringify({ success: true, result: [] }), {
        status: 200,
        headers: { 'Content-Type': 'application/json' },
      });
    }) as typeof fetch;
  }

  // =========================================================================
  // 1 & 2. Session Lifecycle & Context Switching Audit
  // =========================================================================
  it('enforces end-to-end session isolation across home->client->client->home, home org switches, rotation, revocation, and expiry', async () => {
    const ctx = createTestEnv();
    cleanups.push(ctx.cleanup);

    const agencyAdmin = await registerTestUser(ctx.app, ctx.env, { organizationName: 'Alpha Agency' });
    const clientB = await registerTestUser(ctx.app, ctx.env, { organizationName: 'Bravo Client' });
    const clientC = await registerTestUser(ctx.app, ctx.env, { organizationName: 'Charlie Client' });
    const secondHomeOrg = await registerTestUser(ctx.app, ctx.env, { organizationName: 'Second Home Org' });
    await Promise.all([
      verifyUserEmail(ctx, agencyAdmin.user.id),
      verifyUserEmail(ctx, clientB.user.id),
      verifyUserEmail(ctx, clientC.user.id),
      verifyUserEmail(ctx, secondHomeOrg.user.id),
    ]);

    // Make agencyAdmin also a member of secondHomeOrg so they can switch home orgs
    const now = new Date().toISOString();
    await ctx.env.DB.prepare(
      `INSERT INTO organization_members (id, organization_id, user_id, role, custom_permissions_json, created_at, updated_at)
       VALUES (?, ?, ?, 'org_admin', '{}', ?, ?)`
    )
      .bind(crypto.randomUUID(), secondHomeOrg.user.organizationId, agencyAdmin.user.id, now, now)
      .run();

    const relB = await createAgencyProfileAndLinkClient({
      ctx,
      agencyAdmin,
      clientAdmin: clientB,
      requestedLevels: ['overview', 'deployments', 'infrastructure'],
    });
    await createAgencyProfileAndLinkClient({
      ctx,
      agencyAdmin,
      clientAdmin: clientC,
      requestedLevels: ['overview', 'deployments', 'infrastructure'],
      skipProfileCreate: true,
    });

    // Seed unique project per client
    await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/projects', {
        method: 'POST',
        headers: authHeaders(clientB.sessionToken, clientB.csrfToken),
        body: JSON.stringify({ name: 'Bravo Unique Worker', mainModule: 'src/index.ts' }),
      }),
      ctx.env
    );
    await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/projects', {
        method: 'POST',
        headers: authHeaders(clientC.sessionToken, clientC.csrfToken),
        body: JSON.stringify({ name: 'Charlie Unique Worker', mainModule: 'src/index.ts' }),
      }),
      ctx.env
    );

    // Home -> Client B
    const swB = await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/agency/context/switch', {
        method: 'POST',
        headers: authHeaders(agencyAdmin.sessionToken, agencyAdmin.csrfToken),
        body: JSON.stringify({ clientOrganizationId: clientB.user.organizationId }),
      }),
      ctx.env
    );
    expect(swB.status).toBe(200);

    const projB = (await (
      await ctx.app.fetch(
        new Request('https://test.worker-manager.local/api/projects', {
          headers: authHeaders(agencyAdmin.sessionToken, agencyAdmin.csrfToken),
        }),
        ctx.env
      )
    ).json()) as { projects: Array<{ name: string }> };
    expect(projB.projects.map((p) => p.name)).toEqual(['Bravo Unique Worker']);

    // Client B -> Client C directly
    const swC = await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/agency/context/switch', {
        method: 'POST',
        headers: authHeaders(agencyAdmin.sessionToken, agencyAdmin.csrfToken),
        body: JSON.stringify({ clientOrganizationId: clientC.user.organizationId }),
      }),
      ctx.env
    );
    expect(swC.status).toBe(200);

    const projC = (await (
      await ctx.app.fetch(
        new Request('https://test.worker-manager.local/api/projects', {
          headers: authHeaders(agencyAdmin.sessionToken, agencyAdmin.csrfToken),
        }),
        ctx.env
      )
    ).json()) as { projects: Array<{ name: string }> };
    expect(projC.projects.map((p) => p.name)).toEqual(['Charlie Unique Worker']);

    // Session rotation preserves active valid client context and invalidates old session token
    const rotRes = await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/auth/sessions/rotate', {
        method: 'POST',
        headers: authHeaders(agencyAdmin.sessionToken, agencyAdmin.csrfToken),
        body: JSON.stringify({}),
      }),
      ctx.env
    );
    expect(rotRes.status).toBe(200);
    const rotatedSession = extractSessionCookie(rotRes);
    const rotJson = (await rotRes.json()) as { csrfToken: string };
    expect(rotatedSession).toBeTruthy();
    expect(rotatedSession).not.toBe(agencyAdmin.sessionToken);

    // Old session token must be rejected after rotation
    const oldSessionReuse = await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/projects', {
        headers: authHeaders(agencyAdmin.sessionToken, agencyAdmin.csrfToken),
      }),
      ctx.env
    );
    expect(oldSessionReuse.status).toBe(401);

    // Rotated session keeps Client C context
    const meRot = (await (
      await ctx.app.fetch(
        new Request('https://test.worker-manager.local/api/auth/me', {
          headers: authHeaders(rotatedSession, rotJson.csrfToken),
        }),
        ctx.env
      )
    ).json()) as { user: { organizationId: string; agencyContext: { clientOrganizationId: string } | null } };
    expect(meRot.user.organizationId).toBe(clientC.user.organizationId);
    expect(meRot.user.agencyContext?.clientOrganizationId).toBe(clientC.user.organizationId);

    // Return to home organization
    const clearRes = await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/agency/context/clear', {
        method: 'POST',
        headers: authHeaders(rotatedSession, rotJson.csrfToken),
        body: JSON.stringify({}),
      }),
      ctx.env
    );
    expect(clearRes.status).toBe(200);

    const meHome = (await (
      await ctx.app.fetch(
        new Request('https://test.worker-manager.local/api/auth/me', {
          headers: authHeaders(rotatedSession, rotJson.csrfToken),
        }),
        ctx.env
      )
    ).json()) as { user: { organizationId: string; agencyContext: unknown } };
    expect(meHome.user.organizationId).toBe(agencyAdmin.user.organizationId);
    expect(meHome.user.agencyContext).toBeNull();

    // Switch to Client B, then switch home organization while client context is active -> clears client context & rotates session
    await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/agency/context/switch', {
        method: 'POST',
        headers: authHeaders(rotatedSession, rotJson.csrfToken),
        body: JSON.stringify({ clientOrganizationId: clientB.user.organizationId }),
      }),
      ctx.env
    );

    const switchOrgRes = await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/auth/switch-organization', {
        method: 'POST',
        headers: authHeaders(rotatedSession, rotJson.csrfToken),
        body: JSON.stringify({ organizationId: secondHomeOrg.user.organizationId }),
      }),
      ctx.env
    );
    expect(switchOrgRes.status).toBe(200);
    const secondHomeSession = extractSessionCookie(switchOrgRes);
    const switchOrgJson = (await switchOrgRes.json()) as { csrfToken: string; user: { organizationId: string } };
    expect(switchOrgJson.user.organizationId).toBe(secondHomeOrg.user.organizationId);

    const meSecondHome = (await (
      await ctx.app.fetch(
        new Request('https://test.worker-manager.local/api/auth/me', {
          headers: authHeaders(secondHomeSession, switchOrgJson.csrfToken),
        }),
        ctx.env
      )
    ).json()) as { user: { organizationId: string; agencyContext: unknown } };
    expect(meSecondHome.user.organizationId).toBe(secondHomeOrg.user.organizationId);
    expect(meSecondHome.user.agencyContext).toBeNull();

    // Passing stale X-ClareOS-Client-Org for Client B from Second Home Org fails with 403
    const staleHeaderAttempt = await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/projects', {
        headers: authHeaders(secondHomeSession, switchOrgJson.csrfToken, {
          'X-ClareOS-Client-Org': clientB.user.organizationId,
        }),
      }),
      ctx.env
    );
    expect(staleHeaderAttempt.status).toBe(403);

    // Switch back to Alpha Agency, switch into Client B, then Client B revokes relationship mid-session
    const backAlpha = await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/auth/switch-organization', {
        method: 'POST',
        headers: authHeaders(secondHomeSession, switchOrgJson.csrfToken),
        body: JSON.stringify({ organizationId: agencyAdmin.user.organizationId }),
      }),
      ctx.env
    );
    const alphaSession = extractSessionCookie(backAlpha);
    const alphaJson = (await backAlpha.json()) as { csrfToken: string };

    const swB2 = await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/agency/context/switch', {
        method: 'POST',
        headers: authHeaders(alphaSession, alphaJson.csrfToken),
        body: JSON.stringify({ clientOrganizationId: clientB.user.organizationId }),
      }),
      ctx.env
    );
    expect(swB2.status).toBe(200);

    // Client B revokes the relationship
    const revokeRes = await ctx.app.fetch(
      new Request(`https://test.worker-manager.local/api/agency/client/relationships/${relB.relationshipId}/revoke`, {
        method: 'POST',
        headers: authHeaders(clientB.sessionToken, clientB.csrfToken),
        body: JSON.stringify({ reason: 'Contract ended' }),
      }),
      ctx.env
    );
    expect(revokeRes.status).toBe(200);

    // Subsequent API call with stale X-ClareOS-Client-Org is rejected immediately (403)
    const afterRevokeWithHeader = await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/projects', {
        headers: authHeaders(alphaSession, alphaJson.csrfToken, {
          'X-ClareOS-Client-Org': clientB.user.organizationId,
        }),
      }),
      ctx.env
    );
    expect(afterRevokeWithHeader.status).toBe(403);

    // If session columns still held Client B (simulate race), /api/auth/me self-recovers with notice and clears active_client_*
    await ctx.env.DB.prepare(
      `UPDATE sessions SET active_client_relationship_id = ?, active_client_organization_id = ? WHERE organization_id = ? AND revoked_at IS NULL`
    )
      .bind(relB.relationshipId, clientB.user.organizationId, agencyAdmin.user.organizationId)
      .run();

    const meRecovered = (await (
      await ctx.app.fetch(
        new Request('https://test.worker-manager.local/api/auth/me', {
          headers: authHeaders(alphaSession, alphaJson.csrfToken),
        }),
        ctx.env
      )
    ).json()) as {
      revokedClientContextNotice: string | null;
      user: { organizationId: string; agencyContext: unknown };
    };
    expect(meRecovered.user.organizationId).toBe(agencyAdmin.user.organizationId);
    expect(meRecovered.user.agencyContext).toBeNull();
    expect(meRecovered.revokedClientContextNotice).toBeTruthy();

    // Expired underlying session rejects even with valid relationship header
    await ctx.env.DB.prepare(`UPDATE sessions SET expires_at = ? WHERE user_id = ?`)
      .bind('2020-01-01T00:00:00.000Z', agencyAdmin.user.id)
      .run();

    const expiredSessionCall = await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/projects', {
        headers: authHeaders(alphaSession, alphaJson.csrfToken, {
          'X-ClareOS-Client-Org': clientC.user.organizationId,
        }),
      }),
      ctx.env
    );
    expect(expiredSessionCall.status).toBe(401);
  });

  // =========================================================================
  // 3. Exhaustive Permission Escalation Matrix Across All 6 Delegated Levels
  // =========================================================================
  it('blocks privilege escalation across all 6 delegated levels independently, enforces 3-way intersection, and keeps client admin permissions intact', async () => {
    const ctx = createTestEnv(createMockCloudflareFetch());
    cleanups.push(ctx.cleanup);

    const agencyAdmin = await registerTestUser(ctx.app, ctx.env, { organizationName: 'Matrix Agency' });
    const clientAdmin = await registerTestUser(ctx.app, ctx.env, { organizationName: 'Matrix Client' });
    await Promise.all([verifyUserEmail(ctx, agencyAdmin.user.id), verifyUserEmail(ctx, clientAdmin.user.id)]);

    // agencyAdmin is super_admin in their home org; verify super_admin shortcut NEVER bypasses delegation
    expect(agencyAdmin.user.role).toBe('super_admin');

    const { relationshipId } = await createAgencyProfileAndLinkClient({
      ctx,
      agencyAdmin,
      clientAdmin,
      requestedLevels: ['overview', 'monitoring', 'deployments', 'domains', 'infrastructure', 'admin'],
      grantedLevels: ['overview'],
    });

    const seeded = await seedClientResources(ctx, clientAdmin);

    // Client admin retains full permissions in their own org
    const clientControlsOk = await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/agency/client/controls', {
        headers: authHeaders(clientAdmin.sessionToken, clientAdmin.csrfToken),
      }),
      ctx.env
    );
    expect(clientControlsOk.status).toBe(200);

    const clientSecretView = await ctx.app.fetch(
      new Request(`https://test.worker-manager.local/api/projects/${seeded.projectId}`, {
        headers: authHeaders(clientAdmin.sessionToken, clientAdmin.csrfToken),
      }),
      ctx.env
    );
    expect(clientSecretView.status).toBe(200);
    const clientSecretJson = (await clientSecretView.json()) as {
      bindings: Array<{ binding_type: string; binding_name: string; plain_value: string | null }>;
    };
    const secretRow = clientSecretJson.bindings.find((b) => b.binding_name === 'CLIENT_PAYMENT_SECRET');
    expect(secretRow?.plain_value).toBeNull(); // Secrets are encrypted at rest and never returned in plaintext

    // Switch agencyAdmin into clientAdmin org
    const sw = await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/agency/context/switch', {
        method: 'POST',
        headers: authHeaders(agencyAdmin.sessionToken, agencyAdmin.csrfToken),
        body: JSON.stringify({ clientOrganizationId: clientAdmin.user.organizationId }),
      }),
      ctx.env
    );
    expect(sw.status).toBe(200);

    const setClientGrantedLevels = async (levels: DelegatedAccessLevel[]) => {
      const res = await ctx.app.fetch(
        new Request(`https://test.worker-manager.local/api/agency/client/relationships/${relationshipId}/permissions`, {
          method: 'PATCH',
          headers: authHeaders(clientAdmin.sessionToken, clientAdmin.csrfToken),
          body: JSON.stringify({ grantedLevels: levels }),
        }),
        ctx.env
      );
      expect(res.status).toBe(200);
    };

    const probe = async (method: string, path: string, body?: unknown) => {
      return ctx.app.fetch(
        new Request(`https://test.worker-manager.local${path}`, {
          method,
          headers: authHeaders(agencyAdmin.sessionToken, agencyAdmin.csrfToken),
          body: body !== undefined ? JSON.stringify(body) : undefined,
        }),
        ctx.env
      );
    };

    // --- Level 1: overview only ---
    await setClientGrantedLevels(['overview']);
    expect((await probe('GET', `/api/agency/clients/${clientAdmin.user.organizationId}/summary`)).status).toBe(200);
    expect((await probe('GET', '/api/monitoring/overview')).status).toBe(403);
    expect((await probe('GET', '/api/projects')).status).toBe(403);
    expect((await probe('GET', '/api/deployments')).status).toBe(403);
    expect((await probe('GET', '/api/accounts')).status).toBe(403);
    expect((await probe('GET', `/api/resources?accountId=${seeded.accountId}`)).status).toBe(403);
    expect((await probe('GET', `/api/security/${seeded.accountId}/posture`)).status).toBe(403);

    // --- Level 2: monitoring only (plus overview) ---
    await setClientGrantedLevels(['monitoring']);
    expect((await probe('GET', '/api/monitoring/overview')).status).toBe(200);
    // Audit logs stay hidden when audit.read is not delegated
    const monActRes = await probe('GET', '/api/monitoring/activity');
    expect(monActRes.status).toBe(200);
    const monActJson = (await monActRes.json()) as { auditLogs: unknown[] };
    expect(monActJson.auditLogs).toHaveLength(0);
    // Blocked on projects, deployments, domains, resources, security, secrets, delegation, team
    expect((await probe('GET', '/api/projects')).status).toBe(403);
    expect((await probe('GET', '/api/deployments')).status).toBe(403);
    expect((await probe('PUT', `/api/monitoring/monitors/${seeded.projectId}`, { enabled: true })).status).toBe(403);
    expect((await probe('GET', `/api/resources?accountId=${seeded.accountId}`)).status).toBe(403);
    expect((await probe('GET', `/api/security/${seeded.accountId}/posture`)).status).toBe(403);

    // --- Level 3: deployments only ---
    await setClientGrantedLevels(['deployments']);
    expect((await probe('GET', '/api/projects')).status).toBe(200);
    expect((await probe('GET', '/api/deployments')).status).toBe(200);
    // Read-only deployments level cannot modify env vars, deploy, rollback, or touch monitoring/resources/security
    expect(
      (
        await probe('POST', `/api/projects/${seeded.projectId}/bindings`, {
          environmentName: 'production',
          bindingType: 'plain_text',
          bindingName: 'ROGUE_VAR',
          value: 'x',
        })
      ).status
    ).toBe(403);
    expect(
      (
        await probe('POST', '/api/deployments', {
          projectId: seeded.projectId,
          cloudflareAccountId: seeded.accountId,
          environmentName: 'production',
        })
      ).status
    ).toBe(403);
    expect(
      (
        await probe('POST', `/api/projects/${seeded.projectId}/rollback`, {
          deploymentId: seeded.deploymentId,
        })
      ).status
    ).toBe(403);
    expect((await probe('GET', '/api/monitoring/overview')).status).toBe(403);
    expect((await probe('GET', `/api/resources?accountId=${seeded.accountId}`)).status).toBe(403);

    // --- Level 4: domains only ---
    await setClientGrantedLevels(['domains']);
    expect((await probe('GET', '/api/accounts')).status).toBe(200);
    expect((await probe('GET', `/api/resources/${seeded.accountId}/zones/zone-1/routes`)).status).toBe(200);
    expect((await probe('GET', '/api/proxy/routes')).status).toBe(200);
    // CRITICAL REGRESSION CHECK: domains level MUST NOT escalate to D1/R2/KV/Queues/Provisioning/AI Providers/Account mutation
    expect((await probe('GET', `/api/resources?accountId=${seeded.accountId}`)).status).toBe(403);
    expect((await probe('POST', `/api/resources/${seeded.accountId}/d1`, { name: 'escalated-db' })).status).toBe(403);
    expect(
      (await probe('POST', `/api/resources/${seeded.accountId}/d1/db-1/query`, { sql: 'SELECT 1' })).status
    ).toBe(403);
    expect((await probe('GET', `/api/resources/${seeded.accountId}/d1/db-1/export`)).status).toBe(403);
    expect((await probe('GET', `/api/resources/${seeded.accountId}/kv/ns-1/keys`)).status).toBe(403);
    expect((await probe('GET', `/api/resources/${seeded.accountId}/r2/my-bucket/objects`)).status).toBe(403);
    expect(
      (await probe('GET', `/api/wrangler/projects/${seeded.projectId}/resources/discover?accountId=${seeded.accountId}`))
        .status
    ).toBe(403);
    expect(
      (
        await probe('POST', `/api/wrangler/projects/${seeded.projectId}/provisioning/plan`, {
          cloudflareAccountId: seeded.accountId,
        })
      ).status
    ).toBe(403);
    expect(
      (
        await probe('POST', `/api/wrangler/projects/${seeded.projectId}/provisioning/execute`, {
          cloudflareAccountId: seeded.accountId,
          confirm: true,
        })
      ).status
    ).toBe(403);
    expect(
      (
        await probe('POST', `/api/wrangler/projects/${seeded.projectId}/queues/consumer`, {
          cloudflareAccountId: seeded.accountId,
          queueNameOrId: 'q-1',
          confirm: true,
        })
      ).status
    ).toBe(403);
    expect(
      (
        await probe('POST', `/api/ai/cloudflare/${seeded.accountId}/providers`, {
          provider: 'openai',
          label: 'Escalated',
          secret: 'sk-rogue-1234567890',
        })
      ).status
    ).toBe(403);
    expect((await probe('POST', `/api/accounts/${seeded.accountId}/permissions/recheck`, {})).status).toBe(403);
    expect((await probe('GET', '/api/projects')).status).toBe(403);
    expect((await probe('GET', `/api/security/${seeded.accountId}/posture`)).status).toBe(403);

    // --- Level 5: infrastructure only ---
    await setClientGrantedLevels(['infrastructure']);
    // Infrastructure can read/edit non-secret env vars and inspect resources
    expect((await probe('GET', `/api/resources?accountId=${seeded.accountId}`)).status).toBe(200);
    expect(
      (
        await probe('POST', `/api/projects/${seeded.projectId}/bindings`, {
          environmentName: 'production',
          bindingType: 'plain_text',
          bindingName: 'INFRA_FLAG',
          value: 'enabled',
        })
      ).status
    ).toBe(201);
    // Infrastructure STILL CANNOT read/write secrets, audit logs, security center, account credentials, team, delegation, or destructive deletes!
    expect(
      (
        await probe('POST', `/api/projects/${seeded.projectId}/bindings`, {
          environmentName: 'production',
          bindingType: 'secret_text',
          bindingName: 'FORBIDDEN_SECRET',
          value: 'secret-value-123',
        })
      ).status
    ).toBe(403);
    expect(
      (
        await probe('PATCH', `/api/wrangler/projects/${seeded.projectId}/bindings/${seeded.secretBindingId}`, {
          secretValue: 'overwrite-attempt',
        })
      ).status
    ).toBe(403);
    expect(
      (await probe('DELETE', `/api/wrangler/projects/${seeded.projectId}/bindings/${seeded.secretBindingId}`)).status
    ).toBe(403);
    expect((await probe('DELETE', `/api/projects/${seeded.projectId}`)).status).toBe(403);
    expect((await probe('DELETE', `/api/resources/${seeded.accountId}/d1/db-1`)).status).toBe(403);
    expect((await probe('DELETE', `/api/workers/${seeded.accountId}/${seeded.projectSlug}`)).status).toBe(403);
    expect((await probe('DELETE', `/api/accounts/${seeded.accountId}`)).status).toBe(403);
    expect((await probe('POST', `/api/accounts/${seeded.accountId}/permissions/recheck`, {})).status).toBe(403);
    expect((await probe('GET', `/api/security/${seeded.accountId}/posture`)).status).toBe(403);
    expect((await probe('GET', '/api/monitoring/logs?source=audit')).status).toBe(200); // query filters out audit logs when audit.read missing
    const infraMonAct = (await (await probe('GET', '/api/monitoring/activity')).json()) as { auditLogs: unknown[] };
    expect(infraMonAct.auditLogs).toHaveLength(0);
    expect((await probe('POST', '/api/team/invitations', { email: 'x@example.com', role: 'viewer' })).status).toBe(403);
    expect((await probe('GET', '/api/agency/client/controls')).status).toBe(403);

    // --- Level 6: admin delegated level ---
    await setClientGrantedLevels(['admin']);
    // Admin delegated can inspect client audit logs, manage security center, modify secrets, org settings, and destructive ops
    const adminActRes = await probe('GET', '/api/monitoring/activity');
    expect(adminActRes.status).toBe(200);
    expect(((await adminActRes.json()) as { auditLogs: unknown[] }).auditLogs.length).toBeGreaterThan(0);
    expect((await probe('GET', `/api/security/${seeded.accountId}/posture`)).status).toBe(200);
    expect((await probe('POST', `/api/accounts/${seeded.accountId}/permissions/recheck`, {})).status).toBe(200);
    // Encrypted CF credentials must NEVER be returned in accounts list even at admin delegated level
    const acctRes = (await (await probe('GET', '/api/accounts')).json()) as { accounts: Array<Record<string, unknown>> };
    expect(JSON.stringify(acctRes.accounts)).not.toContain('cf-super-secret-token-value');
    expect(acctRes.accounts[0].encrypted_api_token).toBeUndefined();
    expect(acctRes.accounts[0].encrypted_access_token).toBeUndefined();
    // CRITICAL INVARIANTS even at 'admin' delegated level:
    // 1) team.write is NEVER delegated
    expect((await probe('POST', '/api/team/invitations', { email: 'rogue@example.com', role: 'org_admin' })).status).toBe(403);
    // 2) Client delegation controls ALWAYS reject delegated sessions
    expect((await probe('GET', '/api/agency/client/controls')).status).toBe(403);
    expect(
      (
        await probe('PATCH', `/api/agency/client/relationships/${relationshipId}/permissions`, {
          grantedLevels: ['overview', 'admin'],
        })
      ).status
    ).toBe(403);
    // 3) Agency home audit endpoint rejects delegated sessions
    expect((await probe('GET', '/api/agency/audit')).status).toBe(403);

    // Verify client admin retains full project delete permission in their own org
    const clientDelRes = await ctx.app.fetch(
      new Request(`https://test.worker-manager.local/api/projects/${seeded.projectId}`, {
        method: 'DELETE',
        headers: authHeaders(clientAdmin.sessionToken, clientAdmin.csrfToken),
      }),
      ctx.env
    );
    expect(clientDelRes.status).toBe(200);
  });

  // =========================================================================
  // 4. Cross-Organisation Isolation (Agency A, Client B, Unrelated Org C, Agency D)
  // =========================================================================
  it('enforces strict 3-way+ cross-organisation isolation against forged headers, URL/body IDs, and foreign relationships', async () => {
    const ctx = createTestEnv();
    cleanups.push(ctx.cleanup);

    const agencyA = await registerTestUser(ctx.app, ctx.env, { organizationName: 'Agency A' });
    const clientB = await registerTestUser(ctx.app, ctx.env, { organizationName: 'Client B' });
    const orgC = await registerTestUser(ctx.app, ctx.env, { organizationName: 'Unrelated Org C Private' });
    const agencyD = await registerTestUser(ctx.app, ctx.env, { organizationName: 'Agency D' });
    await Promise.all([
      verifyUserEmail(ctx, agencyA.user.id),
      verifyUserEmail(ctx, clientB.user.id),
      verifyUserEmail(ctx, orgC.user.id),
      verifyUserEmail(ctx, agencyD.user.id),
    ]);

    // Private resource in Org C
    await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/projects', {
        method: 'POST',
        headers: authHeaders(orgC.sessionToken, orgC.csrfToken),
        body: JSON.stringify({ name: 'Org C Ultra Confidential Project', mainModule: 'src/index.ts' }),
      }),
      ctx.env
    );

    const relAB = await createAgencyProfileAndLinkClient({
      ctx,
      agencyAdmin: agencyA,
      clientAdmin: clientB,
      agencyName: 'Agency A Ops',
      requestedLevels: ['overview', 'infrastructure'],
    });

    const relDB = await createAgencyProfileAndLinkClient({
      ctx,
      agencyAdmin: agencyD,
      clientAdmin: clientB,
      agencyName: 'Agency D Ops',
      requestedLevels: ['overview', 'monitoring'],
    });

    // Forged X-ClareOS-Client-Org targeting Org C
    const forgedHeaderC = await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/projects', {
        headers: authHeaders(agencyA.sessionToken, agencyA.csrfToken, {
          'X-ClareOS-Client-Org': orgC.user.organizationId,
        }),
      }),
      ctx.env
    );
    expect(forgedHeaderC.status).toBe(403);
    expect(await forgedHeaderC.text()).not.toContain('Unrelated Org C Private');

    // Forged organization ID in URL (/api/agency/clients/:clientOrgId/summary)
    const forgedUrlC = await ctx.app.fetch(
      new Request(`https://test.worker-manager.local/api/agency/clients/${orgC.user.organizationId}/summary`, {
        headers: authHeaders(agencyA.sessionToken, agencyA.csrfToken),
      }),
      ctx.env
    );
    expect(forgedUrlC.status).toBe(403);
    expect(await forgedUrlC.text()).not.toContain('Org C Ultra Confidential Project');

    // Forged organization ID in request body (context/switch & switch-organization)
    const forgedBodySwitch = await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/agency/context/switch', {
        method: 'POST',
        headers: authHeaders(agencyA.sessionToken, agencyA.csrfToken),
        body: JSON.stringify({ clientOrganizationId: orgC.user.organizationId }),
      }),
      ctx.env
    );
    expect(forgedBodySwitch.status).toBe(403);

    const forgedOrgSwitch = await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/auth/switch-organization', {
        method: 'POST',
        headers: authHeaders(agencyA.sessionToken, agencyA.csrfToken),
        body: JSON.stringify({ organizationId: orgC.user.organizationId }),
      }),
      ctx.env
    );
    expect(forgedOrgSwitch.status).toBe(403);

    // Agency A cannot manipulate Agency D's relationship ID with Client B
    const foreignRelSuspend = await ctx.app.fetch(
      new Request(`https://test.worker-manager.local/api/agency/relationships/${relDB.relationshipId}/suspend`, {
        method: 'POST',
        headers: authHeaders(agencyA.sessionToken, agencyA.csrfToken),
        body: JSON.stringify({}),
      }),
      ctx.env
    );
    expect(foreignRelSuspend.status).toBe(404);

    // Agency A team member assigned ONLY to B cannot use another user's assignment or access C
    const memberA = await createOrgMember(ctx, agencyA.user.organizationId, 'developer');
    const otherUserAssignAttempt = await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/agency/context/switch', {
        method: 'POST',
        headers: authHeaders(memberA.sessionToken, memberA.csrfToken),
        body: JSON.stringify({ clientOrganizationId: clientB.user.organizationId }),
      }),
      ctx.env
    );
    expect(otherUserAssignAttempt.status).toBe(403);

    // Dashboard, workspace, invitations, and notifications stay strictly tenant-scoped
    const dashA = (await (
      await ctx.app.fetch(
        new Request('https://test.worker-manager.local/api/agency/dashboard', {
          headers: authHeaders(agencyA.sessionToken, agencyA.csrfToken),
        }),
        ctx.env
      )
    ).json()) as { clients: Array<{ clientOrganizationId: string }> };
    expect(dashA.clients.map((c) => c.clientOrganizationId)).toEqual([clientB.user.organizationId]);

    const dashC = (await (
      await ctx.app.fetch(
        new Request('https://test.worker-manager.local/api/agency/dashboard', {
          headers: authHeaders(orgC.sessionToken, orgC.csrfToken),
        }),
        ctx.env
      )
    ).json()) as { clients: unknown[] };
    expect(dashC.clients).toHaveLength(0);

    // Revoke Agency A <-> Client B, confirm revoked relationship ID cannot be reused
    await ctx.app.fetch(
      new Request(`https://test.worker-manager.local/api/agency/client/relationships/${relAB.relationshipId}/revoke`, {
        method: 'POST',
        headers: authHeaders(clientB.sessionToken, clientB.csrfToken),
        body: JSON.stringify({}),
      }),
      ctx.env
    );

    const postRevokeSwitch = await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/agency/context/switch', {
        method: 'POST',
        headers: authHeaders(agencyA.sessionToken, agencyA.csrfToken),
        body: JSON.stringify({ clientOrganizationId: clientB.user.organizationId }),
      }),
      ctx.env
    );
    expect(postRevokeSwitch.status).toBe(403);
  });

  // =========================================================================
  // 5. Audit Integrity & Non-Duplication
  // =========================================================================
  it('records complete delegated audit metadata, logs denied escalations/context switches, and produces zero duplicate org audit entries', async () => {
    const ctx = createTestEnv();
    cleanups.push(ctx.cleanup);

    const agencyAdmin = await registerTestUser(ctx.app, ctx.env, { organizationName: 'Audit Agency' });
    const clientAdmin = await registerTestUser(ctx.app, ctx.env, { organizationName: 'Audit Client' });
    const orgC = await registerTestUser(ctx.app, ctx.env, { organizationName: 'Audit Unrelated' });
    await Promise.all([
      verifyUserEmail(ctx, agencyAdmin.user.id),
      verifyUserEmail(ctx, clientAdmin.user.id),
      verifyUserEmail(ctx, orgC.user.id),
    ]);

    await createAgencyProfileAndLinkClient({
      ctx,
      agencyAdmin,
      clientAdmin,
      requestedLevels: ['overview', 'infrastructure'],
    });

    // Denied context switch -> recorded
    const deniedSwitch = await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/agency/context/switch', {
        method: 'POST',
        headers: authHeaders(agencyAdmin.sessionToken, agencyAdmin.csrfToken),
        body: JSON.stringify({ clientOrganizationId: orgC.user.organizationId }),
      }),
      ctx.env
    );
    expect(deniedSwitch.status).toBe(403);

    // Forged header denial -> recorded
    const deniedHeader = await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/projects', {
        headers: authHeaders(agencyAdmin.sessionToken, agencyAdmin.csrfToken, {
          'X-ClareOS-Client-Org': orgC.user.organizationId,
        }),
      }),
      ctx.env
    );
    expect(deniedHeader.status).toBe(403);

    // Switch into Client
    await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/agency/context/switch', {
        method: 'POST',
        headers: authHeaders(agencyAdmin.sessionToken, agencyAdmin.csrfToken),
        body: JSON.stringify({ clientOrganizationId: clientAdmin.user.organizationId }),
      }),
      ctx.env
    );

    // Perform a valid delegated mutation
    const projCreate = await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/projects', {
        method: 'POST',
        headers: authHeaders(agencyAdmin.sessionToken, agencyAdmin.csrfToken),
        body: JSON.stringify({ name: 'Audited Delegated Worker', mainModule: 'src/index.ts' }),
      }),
      ctx.env
    );
    expect(projCreate.status).toBe(201);

    // Perform a denied permission escalation mutation
    const deniedEscalation = await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/team/invitations', {
        method: 'POST',
        headers: authHeaders(agencyAdmin.sessionToken, agencyAdmin.csrfToken),
        body: JSON.stringify({ email: 'escalate@example.com', role: 'org_admin' }),
      }),
      ctx.env
    );
    expect(deniedEscalation.status).toBe(403);

    // Inspect home agency audit rows directly
    const agencyAudits = await ctx.env.DB.prepare(
      `SELECT action, actor_user_id, status, details_json, created_at
       FROM audit_logs WHERE organization_id = ?`
    )
      .bind(agencyAdmin.user.organizationId)
      .all<{ action: string; actor_user_id: string; status: string; details_json: string; created_at: string }>();

    const agencyActions = agencyAudits.results.map((r) => r.action);
    expect(agencyActions).toContain('agency.context_switch_denied');
    expect(agencyActions).toContain('authorization.delegated_context_denied');

    const delegatedSuccess = agencyAudits.results.filter((r) => r.action === 'agency.delegated_action' && r.status === 'success');
    expect(delegatedSuccess).toHaveLength(1); // Zero duplicates in home org
    const successDetails = JSON.parse(delegatedSuccess[0].details_json);
    expect(delegatedSuccess[0].actor_user_id).toBe(agencyAdmin.user.id);
    expect(successDetails.clientOrganizationId).toBe(clientAdmin.user.organizationId);
    expect(successDetails.effectiveLevels).toEqual([
      'overview',
      'monitoring',
      'deployments',
      'domains',
      'infrastructure',
    ]);
    expect(successDetails.method).toBe('POST');
    expect(successDetails.path).toBe('/api/projects');
    expect(delegatedSuccess[0].created_at).toBeTruthy();

    const delegatedDenied = agencyAudits.results.filter((r) => r.action === 'agency.delegated_action' && r.status === 'denied');
    expect(delegatedDenied).toHaveLength(1);

    // Inspect client org audit rows directly: 1 domain creation log + 1 permission_denied log, no duplicate delegated_action
    const clientAudits = await ctx.env.DB.prepare(
      `SELECT action, actor_user_id, status FROM audit_logs WHERE organization_id = ?`
    )
      .bind(clientAdmin.user.organizationId)
      .all<{ action: string; actor_user_id: string; status: string }>();

    expect(clientAudits.results.filter((r) => r.action === 'project.created')).toHaveLength(1);
    expect(clientAudits.results.filter((r) => r.action === 'authorization.permission_denied')).toHaveLength(1);
    expect(clientAudits.results.filter((r) => r.action === 'agency.delegated_action')).toHaveLength(0);
  });

  // =========================================================================
  // 6. Invitation & Relationship Security
  // =========================================================================
  it('enforces hashed single-use invite tokens, concurrency safety, reject/revoke blocks, permission reduction, and non-restorable revocation', async () => {
    const ctx = createTestEnv();
    cleanups.push(ctx.cleanup);

    const agency = await registerTestUser(ctx.app, ctx.env, { organizationName: 'Invite Agency' });
    const client1 = await registerTestUser(ctx.app, ctx.env, { organizationName: 'Invite Client One' });
    const client2 = await registerTestUser(ctx.app, ctx.env, { organizationName: 'Invite Client Two' });
    const client3 = await registerTestUser(ctx.app, ctx.env, { organizationName: 'Invite Client Three' });
    await Promise.all([
      verifyUserEmail(ctx, agency.user.id),
      verifyUserEmail(ctx, client1.user.id),
      verifyUserEmail(ctx, client2.user.id),
      verifyUserEmail(ctx, client3.user.id),
    ]);

    await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/agency/profile', {
        method: 'POST',
        headers: authHeaders(agency.sessionToken, agency.csrfToken),
        body: JSON.stringify({ agencyName: 'Invite Agency Ops' }),
      }),
      ctx.env
    );

    const slug1 = await getOrgSlug(ctx, client1.user.organizationId);
    const slug2 = await getOrgSlug(ctx, client2.user.organizationId);
    const slug3 = await getOrgSlug(ctx, client3.user.organizationId);

    // 1) Before acceptance: zero access
    const preAcceptSwitch = await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/agency/context/switch', {
        method: 'POST',
        headers: authHeaders(agency.sessionToken, agency.csrfToken),
        body: JSON.stringify({ clientOrganizationId: client1.user.organizationId }),
      }),
      ctx.env
    );
    expect(preAcceptSwitch.status).toBe(403);

    // Create invite to client1
    const inv1Res = await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/agency/invitations', {
        method: 'POST',
        headers: authHeaders(agency.sessionToken, agency.csrfToken),
        body: JSON.stringify({ targetIdentifier: slug1, requestedLevels: ['overview', 'monitoring'] }),
      }),
      ctx.env
    );
    expect(inv1Res.status).toBe(201);
    const inv1 = ((await inv1Res.json()) as { invitation: { id: string; inviteToken: string } }).invitation;

    // Verify token is stored hashed (token_hash === sha256(inviteToken)), never plaintext
    const invDbRow = await ctx.env.DB.prepare(`SELECT token_hash FROM agency_client_invitations WHERE id = ?`)
      .bind(inv1.id)
      .first<{ token_hash: string }>();
    expect(invDbRow?.token_hash).toBe(sha256Hex(inv1.inviteToken));
    expect(invDbRow?.token_hash).not.toBe(inv1.inviteToken);

    // Concurrent acceptance attempts on same invitation -> exactly 1 succeeds, 1 fails cleanly
    const [accA, accB] = await Promise.all([
      ctx.app.fetch(
        new Request(`https://test.worker-manager.local/api/agency/invitations/${inv1.id}/accept`, {
          method: 'POST',
          headers: authHeaders(client1.sessionToken, client1.csrfToken),
          body: JSON.stringify({ grantedLevels: ['overview', 'monitoring'] }),
        }),
        ctx.env
      ),
      ctx.app.fetch(
        new Request('https://test.worker-manager.local/api/agency/invitations/accept', {
          method: 'POST',
          headers: authHeaders(client1.sessionToken, client1.csrfToken),
          body: JSON.stringify({ inviteToken: inv1.inviteToken }),
        }),
        ctx.env
      ),
    ]);
    const statuses = [accA.status, accB.status].sort();
    expect(statuses).toEqual([200, 409]);

    const acceptedBody = (await (accA.status === 200 ? accA : accB).json()) as {
      relationship: { relationshipId: string };
    };
    const rel1Id = acceptedBody.relationship.relationshipId;

    // Client-side permission reduction immediately narrows active delegated session
    await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/agency/context/switch', {
        method: 'POST',
        headers: authHeaders(agency.sessionToken, agency.csrfToken),
        body: JSON.stringify({ clientOrganizationId: client1.user.organizationId }),
      }),
      ctx.env
    );
    expect(
      (
        await ctx.app.fetch(
          new Request('https://test.worker-manager.local/api/monitoring/overview', {
            headers: authHeaders(agency.sessionToken, agency.csrfToken),
          }),
          ctx.env
        )
      ).status
    ).toBe(200);

    const reduceRes = await ctx.app.fetch(
      new Request(`https://test.worker-manager.local/api/agency/client/relationships/${rel1Id}/permissions`, {
        method: 'PATCH',
        headers: authHeaders(client1.sessionToken, client1.csrfToken),
        body: JSON.stringify({ grantedLevels: ['overview'] }),
      }),
      ctx.env
    );
    expect(reduceRes.status).toBe(200);

    expect(
      (
        await ctx.app.fetch(
          new Request('https://test.worker-manager.local/api/monitoring/overview', {
            headers: authHeaders(agency.sessionToken, agency.csrfToken),
          }),
          ctx.env
        )
      ).status
    ).toBe(403);

    // Clear context back to home
    await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/agency/context/clear', {
        method: 'POST',
        headers: authHeaders(agency.sessionToken, agency.csrfToken),
        body: JSON.stringify({}),
      }),
      ctx.env
    );

    // Suspend -> Agency cannot restore -> Client restores -> Revoke -> Neither client nor agency can restore
    await ctx.app.fetch(
      new Request(`https://test.worker-manager.local/api/agency/client/relationships/${rel1Id}/suspend`, {
        method: 'POST',
        headers: authHeaders(client1.sessionToken, client1.csrfToken),
        body: JSON.stringify({}),
      }),
      ctx.env
    );
    expect(
      (
        await ctx.app.fetch(
          new Request(`https://test.worker-manager.local/api/agency/client/relationships/${rel1Id}/restore`, {
            method: 'POST',
            headers: authHeaders(agency.sessionToken, agency.csrfToken),
            body: JSON.stringify({}),
          }),
          ctx.env
        )
      ).status
    ).toBe(403);
    expect(
      (
        await ctx.app.fetch(
          new Request(`https://test.worker-manager.local/api/agency/client/relationships/${rel1Id}/restore`, {
            method: 'POST',
            headers: authHeaders(client1.sessionToken, client1.csrfToken),
            body: JSON.stringify({}),
          }),
          ctx.env
        )
      ).status
    ).toBe(200);

    await ctx.app.fetch(
      new Request(`https://test.worker-manager.local/api/agency/client/relationships/${rel1Id}/revoke`, {
        method: 'POST',
        headers: authHeaders(client1.sessionToken, client1.csrfToken),
        body: JSON.stringify({}),
      }),
      ctx.env
    );

    // Revoked relationship cannot be restored by agency admin OR client admin without new invitation
    expect(
      (
        await ctx.app.fetch(
          new Request(`https://test.worker-manager.local/api/agency/client/relationships/${rel1Id}/restore`, {
            method: 'POST',
            headers: authHeaders(agency.sessionToken, agency.csrfToken),
            body: JSON.stringify({}),
          }),
          ctx.env
        )
      ).status
    ).toBe(403);
    expect(
      (
        await ctx.app.fetch(
          new Request(`https://test.worker-manager.local/api/agency/client/relationships/${rel1Id}/restore`, {
            method: 'POST',
            headers: authHeaders(client1.sessionToken, client1.csrfToken),
            body: JSON.stringify({}),
          }),
          ctx.env
        )
      ).status
    ).toBe(400);

    // 2) Rejected invitation cannot be accepted later
    const inv2Res = await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/agency/invitations', {
        method: 'POST',
        headers: authHeaders(agency.sessionToken, agency.csrfToken),
        body: JSON.stringify({ targetIdentifier: slug2, requestedLevels: ['overview'] }),
      }),
      ctx.env
    );
    const inv2 = ((await inv2Res.json()) as { invitation: { id: string; inviteToken: string } }).invitation;

    const rejRes = await ctx.app.fetch(
      new Request(`https://test.worker-manager.local/api/agency/invitations/${inv2.id}/reject`, {
        method: 'POST',
        headers: authHeaders(client2.sessionToken, client2.csrfToken),
        body: JSON.stringify({}),
      }),
      ctx.env
    );
    expect(rejRes.status).toBe(200);

    const acceptRejected = await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/agency/invitations/accept', {
        method: 'POST',
        headers: authHeaders(client2.sessionToken, client2.csrfToken),
        body: JSON.stringify({ inviteToken: inv2.inviteToken }),
      }),
      ctx.env
    );
    expect(acceptRejected.status).toBe(409);

    // 3) Revoked invitation cannot be accepted later; client-initiated grant limits agency acceptance
    const clientInvRes = await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/agency/client/invitations', {
        method: 'POST',
        headers: authHeaders(client3.sessionToken, client3.csrfToken),
        body: JSON.stringify({ targetIdentifier: agency.user.organizationId, requestedLevels: ['overview', 'monitoring'] }),
      }),
      ctx.env
    );
    expect(clientInvRes.status).toBe(201);
    const inv3 = ((await clientInvRes.json()) as { invitation: { id: string; inviteToken: string } }).invitation;

    const revInvRes = await ctx.app.fetch(
      new Request(`https://test.worker-manager.local/api/agency/invitations/${inv3.id}/revoke`, {
        method: 'POST',
        headers: authHeaders(client3.sessionToken, client3.csrfToken),
        body: JSON.stringify({}),
      }),
      ctx.env
    );
    expect(revInvRes.status).toBe(200);

    const acceptRevoked = await ctx.app.fetch(
      new Request(`https://test.worker-manager.local/api/agency/invitations/${inv3.id}/accept`, {
        method: 'POST',
        headers: authHeaders(agency.sessionToken, agency.csrfToken),
        body: JSON.stringify({ grantedLevels: ['overview', 'admin'] }),
      }),
      ctx.env
    );
    expect(acceptRevoked.status).toBe(409);

    // Fresh client-initiated invite: agency tries to widen grantedLevels to ['admin'] during acceptance -> clamped to client's requested ['overview', 'monitoring']
    const clientInvRes2 = await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/agency/client/invitations', {
        method: 'POST',
        headers: authHeaders(client3.sessionToken, client3.csrfToken),
        body: JSON.stringify({ targetIdentifier: agency.user.organizationId, requestedLevels: ['overview', 'monitoring'] }),
      }),
      ctx.env
    );
    expect(clientInvRes2.status).toBe(201);
    const inv3b = ((await clientInvRes2.json()) as { invitation: { id: string } }).invitation;

    const agencyAcceptWidened = await ctx.app.fetch(
      new Request(`https://test.worker-manager.local/api/agency/invitations/${inv3b.id}/accept`, {
        method: 'POST',
        headers: authHeaders(agency.sessionToken, agency.csrfToken),
        body: JSON.stringify({ grantedLevels: ['overview', 'monitoring', 'admin'] }),
      }),
      ctx.env
    );
    expect(agencyAcceptWidened.status).toBe(200);
    const widenJson = (await agencyAcceptWidened.json()) as { relationship: { grantedLevels: string[] } };
    expect(widenJson.relationship.grantedLevels).toEqual(['overview', 'monitoring']);
  });
});

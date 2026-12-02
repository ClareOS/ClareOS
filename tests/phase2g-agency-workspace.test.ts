import { afterEach, describe, expect, it } from 'vitest';
import { hashPasswordArgon2id } from '../src/worker/crypto';
import type { Role } from '../src/worker/types';
import { createTestEnv, extractSessionCookie, registerTestUser } from './test-harness';

describe('Phase 2G — Agency & Multi-Client Workspace, Delegated RBAC, Context Switching & Tenant Isolation', () => {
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
      .bind(userId, email, `Agency ${role}`, hashPasswordArgon2id(password), now, now, now)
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

  async function getOrgSlug(ctx: ReturnType<typeof createTestEnv>, orgId: string): Promise<string> {
    const row = await ctx.env.DB.prepare(`SELECT slug FROM organizations WHERE id = ?`)
      .bind(orgId)
      .first<{ slug: string }>();
    return row!.slug;
  }

  async function setupAgencyAndClient(opts?: {
    requestedLevels?: string[];
    grantedLevels?: string[];
  }) {
    const ctx = createTestEnv();
    cleanups.push(ctx.cleanup);

    const agencyAdmin = await registerTestUser(ctx.app, ctx.env, {
      organizationName: 'Northstar Agency',
      fullName: 'Northstar Owner',
    });
    const clientAdmin = await registerTestUser(ctx.app, ctx.env, {
      organizationName: 'Acme Client Org',
      fullName: 'Acme Owner',
    });
    const unrelatedAdmin = await registerTestUser(ctx.app, ctx.env, {
      organizationName: 'Unrelated Org',
      fullName: 'Unrelated Owner',
    });

    await Promise.all([
      verifyUserEmail(ctx, agencyAdmin.user.id),
      verifyUserEmail(ctx, clientAdmin.user.id),
      verifyUserEmail(ctx, unrelatedAdmin.user.id),
    ]);

    const profileRes = await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/agency/profile', {
        method: 'POST',
        headers: authHeaders(agencyAdmin.sessionToken, agencyAdmin.csrfToken),
        body: JSON.stringify({
          agencyName: 'Northstar Cloud Ops',
          contactEmail: agencyAdmin.user.email,
          description: 'Managed Cloudflare operations',
        }),
      }),
      ctx.env
    );
    expect(profileRes.status).toBe(201);

    const clientSlug = await getOrgSlug(ctx, clientAdmin.user.organizationId);
    const inviteRes = await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/agency/invitations', {
        method: 'POST',
        headers: authHeaders(agencyAdmin.sessionToken, agencyAdmin.csrfToken),
        body: JSON.stringify({
          targetIdentifier: clientSlug,
          requestedLevels: opts?.requestedLevels || ['overview', 'monitoring', 'deployments'],
          notifyEmail: clientAdmin.user.email,
          message: 'Operations onboarding',
        }),
      }),
      ctx.env
    );
    expect(inviteRes.status).toBe(201);
    const inviteData = (await inviteRes.json()) as {
      invitation: { id: string; inviteToken: string; notificationStatus: { inAppCreated: boolean; emailDelivered: boolean } };
    };

    const acceptRes = await ctx.app.fetch(
      new Request(`https://test.worker-manager.local/api/agency/invitations/${inviteData.invitation.id}/accept`, {
        method: 'POST',
        headers: authHeaders(clientAdmin.sessionToken, clientAdmin.csrfToken),
        body: JSON.stringify({
          grantedLevels: opts?.grantedLevels || opts?.requestedLevels || ['overview', 'monitoring', 'deployments'],
        }),
      }),
      ctx.env
    );
    expect(acceptRes.status).toBe(200);
    const acceptData = (await acceptRes.json()) as {
      relationship: { relationshipId: string; grantedLevels: string[] };
    };

    return {
      ctx,
      agencyAdmin,
      clientAdmin,
      unrelatedAdmin,
      clientSlug,
      invitation: inviteData.invitation,
      relationshipId: acceptData.relationship.relationshipId,
    };
  }

  it('creates an agency profile without merging or exposing client organizations and blocks duplicates', async () => {
    const ctx = createTestEnv();
    cleanups.push(ctx.cleanup);

    const agency = await registerTestUser(ctx.app, ctx.env, { organizationName: 'Atlas Partners' });
    const otherClient = await registerTestUser(ctx.app, ctx.env, { organizationName: 'Secret Client Co' });
    await verifyUserEmail(ctx, agency.user.id);

    const createRes = await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/agency/profile', {
        method: 'POST',
        headers: authHeaders(agency.sessionToken, agency.csrfToken),
        body: JSON.stringify({ agencyName: 'Atlas Partners Ops' }),
      }),
      ctx.env
    );
    expect(createRes.status).toBe(201);

    const dupRes = await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/agency/profile', {
        method: 'POST',
        headers: authHeaders(agency.sessionToken, agency.csrfToken),
        body: JSON.stringify({ agencyName: 'Atlas Duplicate' }),
      }),
      ctx.env
    );
    expect(dupRes.status).toBe(409);

    const dashRes = await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/agency/dashboard', {
        headers: authHeaders(agency.sessionToken, agency.csrfToken),
      }),
      ctx.env
    );
    expect(dashRes.status).toBe(200);
    const dashBody = (await dashRes.json()) as { clients: Array<{ clientOrganizationId: string }> };
    expect(dashBody.clients).toHaveLength(0);

    // Other client remains completely isolated and unmerged
    const switchAttempt = await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/agency/context/switch', {
        method: 'POST',
        headers: authHeaders(agency.sessionToken, agency.csrfToken),
        body: JSON.stringify({ clientOrganizationId: otherClient.user.organizationId }),
      }),
      ctx.env
    );
    expect(switchAttempt.status).toBe(403);
  });

  it('enforces invitation lifecycle, honest notification status, narrowing on accept, expiry, and single-use tokens', async () => {
    const ctx = createTestEnv();
    cleanups.push(ctx.cleanup);

    const agency = await registerTestUser(ctx.app, ctx.env, { organizationName: 'Beacon Agency' });
    const client = await registerTestUser(ctx.app, ctx.env, { organizationName: 'Beacon Client' });
    await verifyUserEmail(ctx, agency.user.id);
    await verifyUserEmail(ctx, client.user.id);

    await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/agency/profile', {
        method: 'POST',
        headers: authHeaders(agency.sessionToken, agency.csrfToken),
        body: JSON.stringify({ agencyName: 'Beacon Agency' }),
      }),
      ctx.env
    );

    const clientSlug = await getOrgSlug(ctx, client.user.organizationId);
    const invRes = await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/agency/invitations', {
        method: 'POST',
        headers: authHeaders(agency.sessionToken, agency.csrfToken),
        body: JSON.stringify({
          targetIdentifier: clientSlug,
          requestedLevels: ['overview', 'monitoring', 'infrastructure'],
          notifyEmail: client.user.email,
        }),
      }),
      ctx.env
    );
    expect(invRes.status).toBe(201);
    const invJson = (await invRes.json()) as {
      invitation: {
        id: string;
        inviteToken: string;
        notificationStatus: { inAppCreated: boolean; emailDelivered: boolean; emailConfigured: boolean };
      };
    };

    // Email provider is not configured in test env: must honestly report emailDelivered: false
    expect(invJson.invitation.notificationStatus.inAppCreated).toBe(true);
    expect(invJson.invitation.notificationStatus.emailConfigured).toBe(false);
    expect(invJson.invitation.notificationStatus.emailDelivered).toBe(false);

    // Duplicate pending invitation must be rejected
    const dupInvRes = await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/agency/invitations', {
        method: 'POST',
        headers: authHeaders(agency.sessionToken, agency.csrfToken),
        body: JSON.stringify({
          targetIdentifier: clientSlug,
          requestedLevels: ['overview'],
        }),
      }),
      ctx.env
    );
    expect(dupInvRes.status).toBe(409);

    // Client accepts by token and narrows grant to overview + monitoring only
    const acceptRes = await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/agency/invitations/accept', {
        method: 'POST',
        headers: authHeaders(client.sessionToken, client.csrfToken),
        body: JSON.stringify({
          inviteToken: invJson.invitation.inviteToken,
          grantedLevels: ['overview', 'monitoring'],
        }),
      }),
      ctx.env
    );
    expect(acceptRes.status).toBe(200);
    const acceptJson = (await acceptRes.json()) as { relationship: { grantedLevels: string[] } };
    expect(acceptJson.relationship.grantedLevels).toEqual(['overview', 'monitoring']);

    // Reusing the same token must fail
    const reuseRes = await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/agency/invitations/accept', {
        method: 'POST',
        headers: authHeaders(client.sessionToken, client.csrfToken),
        body: JSON.stringify({ inviteToken: invJson.invitation.inviteToken }),
      }),
      ctx.env
    );
    expect(reuseRes.status).toBe(409);

    // Expired invitation cannot be accepted
    const client2 = await registerTestUser(ctx.app, ctx.env, { organizationName: 'Expired Client' });
    await verifyUserEmail(ctx, client2.user.id);
    const client2Slug = await getOrgSlug(ctx, client2.user.organizationId);
    const expInvRes = await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/agency/invitations', {
        method: 'POST',
        headers: authHeaders(agency.sessionToken, agency.csrfToken),
        body: JSON.stringify({ targetIdentifier: client2Slug, requestedLevels: ['overview'] }),
      }),
      ctx.env
    );
    const expInv = (await expInvRes.json()) as { invitation: { id: string } };
    await ctx.env.DB.prepare(`UPDATE agency_client_invitations SET expires_at = ? WHERE id = ?`)
      .bind('2020-01-01T00:00:00.000Z', expInv.invitation.id)
      .run();

    const expAccept = await ctx.app.fetch(
      new Request(`https://test.worker-manager.local/api/agency/invitations/${expInv.invitation.id}/accept`, {
        method: 'POST',
        headers: authHeaders(client2.sessionToken, client2.csrfToken),
        body: JSON.stringify({}),
      }),
      ctx.env
    );
    expect(expAccept.status).toBe(400);
  });

  it('enforces strict delegated access boundaries across overview, monitoring, infrastructure, and admin without super_admin bypass', async () => {
    const { ctx, agencyAdmin, clientAdmin, relationshipId } = await setupAgencyAndClient({
      requestedLevels: ['overview', 'monitoring', 'infrastructure', 'admin'],
      grantedLevels: ['overview'],
    });

    // Seed a client project + secret + audit event on client org
    const projRes = await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/projects', {
        method: 'POST',
        headers: authHeaders(clientAdmin.sessionToken, clientAdmin.csrfToken),
        body: JSON.stringify({
          name: 'Acme Billing Worker',
          mainModule: 'src/index.ts',
          compatibilityDate: '2026-02-01',
        }),
      }),
      ctx.env
    );
    expect(projRes.status).toBe(201);
    const { project } = (await projRes.json()) as { project: { id: string } };

    // 1) Overview-only: summary shows overview counts, restricts monitoring/deployments/domains; switched session blocked on /api/projects & /api/monitoring/overview
    const summaryOverview = await ctx.app.fetch(
      new Request(`https://test.worker-manager.local/api/agency/clients/${clientAdmin.user.organizationId}/summary`, {
        headers: authHeaders(agencyAdmin.sessionToken, agencyAdmin.csrfToken),
      }),
      ctx.env
    );
    expect(summaryOverview.status).toBe(200);
    const summaryJson = (await summaryOverview.json()) as {
      client: {
        overview: { authorized: boolean; appsCount: number };
        monitoring: { authorized: boolean };
        deployments: { authorized: boolean };
        domains: { authorized: boolean };
      };
    };
    expect(summaryJson.client.overview.authorized).toBe(true);
    expect(summaryJson.client.overview.appsCount).toBe(1);
    expect(summaryJson.client.monitoring.authorized).toBe(false);
    expect(summaryJson.client.deployments.authorized).toBe(false);
    expect(summaryJson.client.domains.authorized).toBe(false);

    const switchRes = await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/agency/context/switch', {
        method: 'POST',
        headers: authHeaders(agencyAdmin.sessionToken, agencyAdmin.csrfToken),
        body: JSON.stringify({ clientOrganizationId: clientAdmin.user.organizationId }),
      }),
      ctx.env
    );
    expect(switchRes.status).toBe(200);

    // Even though agencyAdmin is super_admin in their home org, delegated overview context MUST block projects & monitoring
    const deniedProj = await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/projects', {
        headers: authHeaders(agencyAdmin.sessionToken, agencyAdmin.csrfToken),
      }),
      ctx.env
    );
    expect(deniedProj.status).toBe(403);

    const deniedMon = await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/monitoring/overview', {
        headers: authHeaders(agencyAdmin.sessionToken, agencyAdmin.csrfToken),
      }),
      ctx.env
    );
    expect(deniedMon.status).toBe(403);

    // 2) Client upgrades agency grant to 'monitoring': monitoring routes work, projects & audit logs still blocked
    const permMonRes = await ctx.app.fetch(
      new Request(`https://test.worker-manager.local/api/agency/client/relationships/${relationshipId}/permissions`, {
        method: 'PATCH',
        headers: authHeaders(clientAdmin.sessionToken, clientAdmin.csrfToken),
        body: JSON.stringify({ grantedLevels: ['overview', 'monitoring'] }),
      }),
      ctx.env
    );
    expect(permMonRes.status).toBe(200);

    const okMon = await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/monitoring/overview', {
        headers: authHeaders(agencyAdmin.sessionToken, agencyAdmin.csrfToken),
      }),
      ctx.env
    );
    expect(okMon.status).toBe(200);

    const activityRes = await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/monitoring/activity', {
        headers: authHeaders(agencyAdmin.sessionToken, agencyAdmin.csrfToken),
      }),
      ctx.env
    );
    expect(activityRes.status).toBe(200);
    const activityJson = (await activityRes.json()) as { auditLogs: unknown[] };
    expect(activityJson.auditLogs).toHaveLength(0);

    // 3) Client upgrades to 'infrastructure': can read/edit project code, STILL blocked from secrets & audit logs
    await ctx.app.fetch(
      new Request(`https://test.worker-manager.local/api/agency/client/relationships/${relationshipId}/permissions`, {
        method: 'PATCH',
        headers: authHeaders(clientAdmin.sessionToken, clientAdmin.csrfToken),
        body: JSON.stringify({ grantedLevels: ['overview', 'infrastructure'] }),
      }),
      ctx.env
    );

    const okProjects = await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/projects', {
        headers: authHeaders(agencyAdmin.sessionToken, agencyAdmin.csrfToken),
      }),
      ctx.env
    );
    expect(okProjects.status).toBe(200);

    const secretDenied = await ctx.app.fetch(
      new Request(`https://test.worker-manager.local/api/projects/${project.id}/bindings`, {
        method: 'POST',
        headers: authHeaders(agencyAdmin.sessionToken, agencyAdmin.csrfToken),
        body: JSON.stringify({
          environmentName: 'production',
          bindingType: 'secret_text',
          bindingName: 'STRIPE_KEY',
          bindingValue: 'sk_live_blocked',
        }),
      }),
      ctx.env
    );
    expect(secretDenied.status).toBe(403);

    // 4) Client upgrades to 'admin': secrets & audit logs allowed, BUT client delegation controls & client team.write STILL forbidden
    await ctx.app.fetch(
      new Request(`https://test.worker-manager.local/api/agency/client/relationships/${relationshipId}/permissions`, {
        method: 'PATCH',
        headers: authHeaders(clientAdmin.sessionToken, clientAdmin.csrfToken),
        body: JSON.stringify({ grantedLevels: ['overview', 'admin'] }),
      }),
      ctx.env
    );

    const activityAdminRes = await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/monitoring/activity', {
        headers: authHeaders(agencyAdmin.sessionToken, agencyAdmin.csrfToken),
      }),
      ctx.env
    );
    expect(activityAdminRes.status).toBe(200);
    const activityAdminJson = (await activityAdminRes.json()) as { auditLogs: unknown[] };
    expect(activityAdminJson.auditLogs.length).toBeGreaterThan(0);

    // Delegated admin session still CANNOT access client delegation controls or modify client team
    const delegationControlsForbidden = await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/agency/client/controls', {
        headers: authHeaders(agencyAdmin.sessionToken, agencyAdmin.csrfToken),
      }),
      ctx.env
    );
    expect(delegationControlsForbidden.status).toBe(403);

    const clientTeamWriteForbidden = await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/team/invitations', {
        method: 'POST',
        headers: authHeaders(agencyAdmin.sessionToken, agencyAdmin.csrfToken),
        body: JSON.stringify({ email: 'rogue@example.com', role: 'org_admin' }),
      }),
      ctx.env
    );
    expect(clientTeamWriteForbidden.status).toBe(403);

    // Even from home agency context, agency admin CANNOT modify client permissions directly
    await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/agency/context/clear', {
        method: 'POST',
        headers: authHeaders(agencyAdmin.sessionToken, agencyAdmin.csrfToken),
        body: JSON.stringify({}),
      }),
      ctx.env
    );
    const agencyExpandAttempt = await ctx.app.fetch(
      new Request(`https://test.worker-manager.local/api/agency/client/relationships/${relationshipId}/permissions`, {
        method: 'PATCH',
        headers: authHeaders(agencyAdmin.sessionToken, agencyAdmin.csrfToken),
        body: JSON.stringify({ grantedLevels: ['overview', 'admin'] }),
      }),
      ctx.env
    );
    expect(agencyExpandAttempt.status).toBe(403);
  });

  it('requires explicit member assignment, bounds access by home role and maxLevels, and revokes on unassign or member removal', async () => {
    const { ctx, agencyAdmin, clientAdmin, relationshipId } = await setupAgencyAndClient({
      requestedLevels: ['overview', 'monitoring', 'infrastructure'],
      grantedLevels: ['overview', 'monitoring', 'infrastructure'],
    });

    const operator = await createOrgMember(ctx, agencyAdmin.user.organizationId, 'operator');
    const viewer = await createOrgMember(ctx, agencyAdmin.user.organizationId, 'viewer');

    // Unassigned operator cannot see client in dashboard or switch into client
    const unassignedSwitch = await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/agency/context/switch', {
        method: 'POST',
        headers: authHeaders(operator.sessionToken, operator.csrfToken),
        body: JSON.stringify({ clientOrganizationId: clientAdmin.user.organizationId }),
      }),
      ctx.env
    );
    expect(unassignedSwitch.status).toBe(403);

    // Assign operator with maxLevels=['overview', 'monitoring']
    const assignOp = await ctx.app.fetch(
      new Request(`https://test.worker-manager.local/api/agency/relationships/${relationshipId}/assignments`, {
        method: 'POST',
        headers: authHeaders(agencyAdmin.sessionToken, agencyAdmin.csrfToken),
        body: JSON.stringify({
          agencyUserId: operator.userId,
          maxLevels: ['overview', 'monitoring'],
        }),
      }),
      ctx.env
    );
    expect(assignOp.status).toBe(200);

    // Operator can switch and read monitoring, but cannot access projects (outside maxLevels)
    const opSwitch = await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/agency/context/switch', {
        method: 'POST',
        headers: authHeaders(operator.sessionToken, operator.csrfToken),
        body: JSON.stringify({ clientOrganizationId: clientAdmin.user.organizationId }),
      }),
      ctx.env
    );
    expect(opSwitch.status).toBe(200);

    const opMon = await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/monitoring/overview', {
        headers: authHeaders(operator.sessionToken, operator.csrfToken),
      }),
      ctx.env
    );
    expect(opMon.status).toBe(200);

    const opProj = await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/projects', {
        headers: authHeaders(operator.sessionToken, operator.csrfToken),
      }),
      ctx.env
    );
    expect(opProj.status).toBe(403);

    // Assign viewer with full client grant maxLevels, verify home viewer role still blocks projects.write
    await ctx.app.fetch(
      new Request(`https://test.worker-manager.local/api/agency/relationships/${relationshipId}/assignments`, {
        method: 'POST',
        headers: authHeaders(agencyAdmin.sessionToken, agencyAdmin.csrfToken),
        body: JSON.stringify({
          agencyUserId: viewer.userId,
          maxLevels: ['overview', 'infrastructure'],
        }),
      }),
      ctx.env
    );

    const viewerSwitch = await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/agency/context/switch', {
        method: 'POST',
        headers: authHeaders(viewer.sessionToken, viewer.csrfToken),
        body: JSON.stringify({ clientOrganizationId: clientAdmin.user.organizationId }),
      }),
      ctx.env
    );
    expect(viewerSwitch.status).toBe(200);
    const viewerProjCreate = await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/projects', {
        method: 'POST',
        headers: authHeaders(viewer.sessionToken, viewer.csrfToken),
        body: JSON.stringify({ name: 'Blocked Viewer Project', mainModule: 'src/index.ts' }),
      }),
      ctx.env
    );
    expect(viewerProjCreate.status).toBe(403);

    // Unassigning operator immediately invalidates active delegated session
    const unassignRes = await ctx.app.fetch(
      new Request(`https://test.worker-manager.local/api/agency/relationships/${relationshipId}/assignments/${operator.userId}`, {
        method: 'DELETE',
        headers: authHeaders(agencyAdmin.sessionToken, agencyAdmin.csrfToken),
      }),
      ctx.env
    );
    expect(unassignRes.status).toBe(200);

    const opMeAfterUnassign = await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/auth/me', {
        headers: authHeaders(operator.sessionToken, operator.csrfToken),
      }),
      ctx.env
    );
    expect(opMeAfterUnassign.status).toBe(200);
    const opMeJson = (await opMeAfterUnassign.json()) as {
      user: { organizationId: string; agencyContext: unknown };
    };
    expect(opMeJson.user.organizationId).toBe(agencyAdmin.user.organizationId);
    expect(opMeJson.user.agencyContext).toBeNull();

    // Removing viewer from agency org via DELETE /api/team/members/:id revokes all assignments immediately
    const viewerMembersRow = await ctx.env.DB.prepare(
      `SELECT id FROM organization_members WHERE organization_id = ? AND user_id = ?`
    )
      .bind(agencyAdmin.user.organizationId, viewer.userId)
      .first<{ id: string }>();

    const removeMemberRes = await ctx.app.fetch(
      new Request(`https://test.worker-manager.local/api/team/members/${viewerMembersRow!.id}`, {
        method: 'DELETE',
        headers: authHeaders(agencyAdmin.sessionToken, agencyAdmin.csrfToken),
      }),
      ctx.env
    );
    expect(removeMemberRes.status).toBe(200);

    const activeAssignCount = await ctx.env.DB.prepare(
      `SELECT COUNT(*) AS cnt FROM agency_client_assignments WHERE agency_user_id = ? AND revoked_at IS NULL`
    )
      .bind(viewer.userId)
      .first<{ cnt: number }>();
    expect(activeAssignCount?.cnt).toBe(0);
  });

  it('prevents forged client headers, cross-client leakage, and handles client suspension/revocation safely', async () => {
    const { ctx, agencyAdmin, clientAdmin, unrelatedAdmin, relationshipId } = await setupAgencyAndClient({
      requestedLevels: ['overview', 'monitoring', 'deployments', 'infrastructure'],
      grantedLevels: ['overview', 'monitoring', 'deployments', 'infrastructure'],
    });

    // Establish a second independent client B
    const clientB = await registerTestUser(ctx.app, ctx.env, { organizationName: 'Beta Client Org' });
    await verifyUserEmail(ctx, clientB.user.id);
    const clientBSlug = await getOrgSlug(ctx, clientB.user.organizationId);

    const invB = await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/agency/invitations', {
        method: 'POST',
        headers: authHeaders(agencyAdmin.sessionToken, agencyAdmin.csrfToken),
        body: JSON.stringify({ targetIdentifier: clientBSlug, requestedLevels: ['overview', 'deployments'] }),
      }),
      ctx.env
    );
    const invBJson = (await invB.json()) as { invitation: { id: string } };
    await ctx.app.fetch(
      new Request(`https://test.worker-manager.local/api/agency/invitations/${invBJson.invitation.id}/accept`, {
        method: 'POST',
        headers: authHeaders(clientB.sessionToken, clientB.csrfToken),
        body: JSON.stringify({ grantedLevels: ['overview', 'deployments'] }),
      }),
      ctx.env
    );

    // Seed project exclusively in Client B
    await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/projects', {
        method: 'POST',
        headers: authHeaders(clientB.sessionToken, clientB.csrfToken),
        body: JSON.stringify({ name: 'Beta Only Project', mainModule: 'src/index.ts' }),
      }),
      ctx.env
    );

    // Forged X-ClareOS-Client-Org header targeting unrelated org must return 403
    const forgedHeaderRes = await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/projects', {
        headers: authHeaders(agencyAdmin.sessionToken, agencyAdmin.csrfToken, {
          'X-ClareOS-Client-Org': unrelatedAdmin.user.organizationId,
        }),
      }),
      ctx.env
    );
    expect(forgedHeaderRes.status).toBe(403);

    // Switch into Client A and verify Client B project never leaks
    await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/agency/context/switch', {
        method: 'POST',
        headers: authHeaders(agencyAdmin.sessionToken, agencyAdmin.csrfToken),
        body: JSON.stringify({ clientOrganizationId: clientAdmin.user.organizationId }),
      }),
      ctx.env
    );

    const clientAProjects = await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/projects', {
        headers: authHeaders(agencyAdmin.sessionToken, agencyAdmin.csrfToken),
      }),
      ctx.env
    );
    expect(clientAProjects.status).toBe(200);
    const clientAProjJson = (await clientAProjects.json()) as { projects: Array<{ name: string }> };
    expect(clientAProjJson.projects.some((p) => p.name === 'Beta Only Project')).toBe(false);

    // Mutating client project under delegated context records agency.delegated_action in home agency audit log
    const createInClientA = await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/projects', {
        method: 'POST',
        headers: authHeaders(agencyAdmin.sessionToken, agencyAdmin.csrfToken),
        body: JSON.stringify({ name: 'Acme Delegated Worker', mainModule: 'src/index.ts' }),
      }),
      ctx.env
    );
    expect(createInClientA.status).toBe(201);

    // Client suspends relationship; agency user must immediately lose delegated access
    const suspendRes = await ctx.app.fetch(
      new Request(`https://test.worker-manager.local/api/agency/client/relationships/${relationshipId}/suspend`, {
        method: 'POST',
        headers: authHeaders(clientAdmin.sessionToken, clientAdmin.csrfToken),
        body: JSON.stringify({ reason: 'Maintenance pause' }),
      }),
      ctx.env
    );
    expect(suspendRes.status).toBe(200);

    // Agency cannot restore a client-suspended relationship
    const agencyRestoreDenied = await ctx.app.fetch(
      new Request(`https://test.worker-manager.local/api/agency/client/relationships/${relationshipId}/restore`, {
        method: 'POST',
        headers: authHeaders(agencyAdmin.sessionToken, agencyAdmin.csrfToken),
        body: JSON.stringify({}),
      }),
      ctx.env
    );
    expect(agencyRestoreDenied.status).toBe(403);

    // /api/auth/me safely recovers back to home org (session cleared on suspend)
    const meRecovered = await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/auth/me', {
        headers: authHeaders(agencyAdmin.sessionToken, agencyAdmin.csrfToken),
      }),
      ctx.env
    );
    expect(meRecovered.status).toBe(200);
    const meJson = (await meRecovered.json()) as { user: { organizationId: string; agencyContext: unknown } };
    expect(meJson.user.organizationId).toBe(agencyAdmin.user.organizationId);
    expect(meJson.user.agencyContext).toBeNull();

    // Audit trail in home agency contains lifecycle & delegated action logs
    const auditRes = await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/agency/audit', {
        headers: authHeaders(agencyAdmin.sessionToken, agencyAdmin.csrfToken),
      }),
      ctx.env
    );
    expect(auditRes.status).toBe(200);
    const auditJson = (await auditRes.json()) as { events: Array<{ action: string }> };
    const actions = auditJson.events.map((e) => e.action);
    expect(actions).toContain('agency.profile_created');
    expect(actions).toContain('agency.context_switched');
    expect(actions).toContain('agency.delegated_action');
    expect(actions).toContain('agency.relationship_suspended');
  });
});

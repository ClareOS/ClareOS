import crypto from 'node:crypto';
import { afterEach, describe, expect, it } from 'vitest';
import { validateConfigEntryValue } from '../scripts/deployment/config-manifest';
import {
  CLOUDFLARE_ACCESS_CATEGORY_ORDER,
  CLOUDFLARE_BUILT_IN_PROFILES,
  CLOUDFLARE_CANONICAL_SCOPES,
  CLOUDFLARE_OAUTH_FEATURES,
  CLOUDFLARE_PERMISSION_GROUPS,
  CLOUDFLARE_SCOPE_SET,
  CloudflareScopeAggregationError,
  aggregateCloudflareOAuthScopes,
  buildCloudflareAuthorizeUrl,
  resolveCloudflareFeatureScopes,
} from '../src/integrations/cloudflare/oauth';
import { decryptSecret } from '../src/worker/crypto';
import { createTestEnv, extractSessionCookie, registerTestUser } from './test-harness';

async function addOrgMember(
  ctx: ReturnType<typeof createTestEnv>,
  organizationId: string,
  email: string,
  role: 'viewer' | 'operator' | 'developer' | 'org_admin'
) {
  const reg = await registerTestUser(ctx.app, ctx.env, {
    email,
    organizationName: `PermTempOrg-${Math.random().toString(36).slice(2, 7)}`,
  });
  await ctx.env.DB.prepare(
    `INSERT INTO organization_members (id, organization_id, user_id, role, created_at, updated_at)
     VALUES (?, ?, ?, ?, ?, ?)`
  )
    .bind(
      crypto.randomUUID(),
      organizationId,
      reg.user.id,
      role,
      new Date().toISOString(),
      new Date().toISOString()
    )
    .run();

  const switchRes = await ctx.app.fetch(
    new Request('https://test.worker-manager.local/api/auth/switch-organization', {
      method: 'POST',
      headers: {
        Cookie: `wm_session=${reg.sessionToken}`,
        'X-CSRF-Token': reg.csrfToken,
        'Content-Type': 'application/json',
      },
      body: JSON.stringify({ organizationId }),
    }),
    ctx.env
  );
  expect(switchRes.status).toBe(200);
  const switched = (await switchRes.json()) as { csrfToken: string };
  const rotatedSessionToken = extractSessionCookie(switchRes) || reg.sessionToken;
  return {
    userId: reg.user.id,
    email: reg.user.email,
    sessionToken: rotatedSessionToken,
    csrfToken: switched.csrfToken,
  };
}

describe('Cloudflare OAuth 384-Scope Permission Management System', () => {
  const cleanups: Array<() => void> = [];

  afterEach(() => {
    while (cleanups.length > 0) {
      cleanups.pop()?.();
    }
  });

  it('registers exactly 384 unique canonical Cloudflare OAuth scopes arranged by access category across all 10 functional groups', () => {
    expect(CLOUDFLARE_CANONICAL_SCOPES).toHaveLength(384);
    expect(CLOUDFLARE_SCOPE_SET.size).toBe(384);
    expect(CLOUDFLARE_PERMISSION_GROUPS).toHaveLength(10);

    const removedWrongScopes = [
      'ai-search.metadata_read',
      'aig.metadata_read',
      'd1.metadata_read',
      'flagship.evaluate',
      'http-applications.read',
      'images.metadata_read',
      'l4-ddos-managed-ruleset.write',
      'messaging.metadata_read',
      'pages.metadata_read',
      'pipelines.read',
      'queues.metadata_read',
      'stream.metadata_read',
      'websearch.metadata_read',
      'workers-kv-storage.metadata_read',
      'workers-r2.metadata_read',
      'workers-routes.read',
      'workers-scripts.bind',
      'workers-scripts.read',
      'workers-scripts.write',
      'workers_ai.metadata_read',
    ];
    for (const wrong of removedWrongScopes) {
      expect(CLOUDFLARE_SCOPE_SET.has(wrong)).toBe(false);
    }

    const addedCanonicalScopes = [
      'account-api-tokens.write',
      'scim-provisioning.write',
      'audit-logs.read',
      'custom-dashboards.read',
      'custom-dashboards.write',
      'observability.read',
      'observability.write',
      'cws.read',
      'cws.write',
      'zone-security-center-partner-assets.read',
      'trust-api-assessments.write',
      'account-security-center-partner-integrations.write',
      'ai-model.read',
      'ai-model.write',
      'workers-scripts.content_read',
      'workers-scripts.metadata_read',
      'workers-scripts.edit',
      'workers-scripts.admin',
      'cfspeed.read',
      'cfspeed.write',
    ];
    for (const valid of addedCanonicalScopes) {
      expect(CLOUDFLARE_SCOPE_SET.has(valid)).toBe(true);
    }

    const groupIdSet = new Set(CLOUDFLARE_PERMISSION_GROUPS.map((g) => g.id));
    const groupNameSet = new Set(CLOUDFLARE_PERMISSION_GROUPS.map((g) => g.name));
    const countsByGroup = new Map<string, number>();
    const countsByCategory = { read: 0, write: 0, admin: 0 };
    let prevCategoryOrder = -1;

    for (const entry of CLOUDFLARE_CANONICAL_SCOPES) {
      expect(entry.scope.trim()).toBe(entry.scope);
      expect(entry.scope.length).toBeGreaterThan(2);
      expect(groupIdSet.has(entry.groupId)).toBe(true);
      expect(groupNameSet.has(entry.group)).toBe(true);
      expect(entry.service.trim().length).toBeGreaterThan(0);
      expect(entry.description.trim().length).toBeGreaterThan(10);
      expect(entry.accessType.trim().length).toBeGreaterThan(0);
      countsByGroup.set(entry.groupId, (countsByGroup.get(entry.groupId) ?? 0) + 1);
      countsByCategory[entry.accessCategory] += 1;
      const catOrder = CLOUDFLARE_ACCESS_CATEGORY_ORDER[entry.accessCategory];
      expect(catOrder).toBeGreaterThanOrEqual(prevCategoryOrder);
      prevCategoryOrder = catOrder;
    }

    expect(countsByCategory).toEqual({
      read: 185,
      write: 188,
      admin: 11,
    });

    expect(Object.fromEntries(countsByGroup)).toEqual({
      account_identity: 20,
      dns_domains: 30,
      workers_compute: 20,
      network_connectivity: 55,
      security_zero_trust: 143,
      analytics_observability: 23,
      storage_data: 26,
      media_communications: 25,
      developer_platform_ai: 28,
      advanced_specialized: 14,
    });

    const totalSum = Array.from(countsByGroup.values()).reduce((sum, n) => sum + n, 0);
    expect(totalSum).toBe(384);
  });

  it('resolves all 7 built-in profiles strictly against canonical scopes with exact counts and no OIDC auto-injection', () => {
    expect(CLOUDFLARE_BUILT_IN_PROFILES.map((p) => p.id)).toEqual([
      'basic_account_management',
      'dns_manager',
      'developer_platform',
      'security_manager',
      'network_manager',
      'analytics_manager',
      'full_cloudflare_management',
    ]);

    const expectedCounts: Record<string, number> = {
      basic_account_management: 8,
      dns_manager: 30,
      developer_platform: 58,
      security_manager: 50,
      network_manager: 47,
      analytics_manager: 20,
      full_cloudflare_management: 384,
    };

    for (const profile of CLOUDFLARE_BUILT_IN_PROFILES) {
      const res = aggregateCloudflareOAuthScopes({ profileIds: [profile.id] });
      expect(res.scopeCount).toBe(expectedCounts[profile.id]);
      expect(res.scopes).not.toContain('openid');
      expect(res.scopes).not.toContain('profile');
      expect(res.scopes).not.toContain('email');
      expect(res.scopes).not.toContain('offline');
      expect(res.scopes).not.toContain('offline_access');
      for (const s of res.scopes) {
        expect(CLOUDFLARE_SCOPE_SET.has(s)).toBe(true);
      }
    }

    // Legacy feature resolution also emits only canonical scopes arranged by access category (read -> write) and zero OIDC placeholders
    const legacyResolved = resolveCloudflareFeatureScopes({
      featureIds: ['account_identity', 'workers_read', 'dns_edit'],
    });
    expect(legacyResolved.scopes).toEqual([
      'account-settings.read',
      'dns.read',
      'memberships.read',
      'user-details.read',
      'workers-scripts.content_read',
      'workers-scripts.metadata_read',
      'zone.read',
      'dns.write',
    ]);
    expect(CLOUDFLARE_OAUTH_FEATURES.length).toBeGreaterThanOrEqual(6);
  });

  it('combines multiple profiles, groups, custom profiles, and include/exclude overrides without duplicates', () => {
    const combined = aggregateCloudflareOAuthScopes({
      profileIds: ['basic_account_management', 'dns_manager'],
      groupIds: ['storage_data'],
      includedScopes: ['workers-scripts.metadata_read', 'dns.read'], // dns.read overlaps dns_manager
      excludedScopes: ['dns-firewall.write'],
    });

    expect(combined.scopes).toContain('account-settings.read');
    expect(combined.scopes).toContain('d1.read');
    expect(combined.scopes).toContain('workers-scripts.metadata_read');
    expect(combined.scopes).toContain('dns.read');
    expect(combined.scopes).not.toContain('dns-firewall.write');
    expect(new Set(combined.scopes).size).toBe(combined.scopeCount);
    expect(combined.profileIds).toEqual(['basic_account_management', 'dns_manager']);
    expect(combined.groupIds).toEqual(['storage_data']);

    const customCombined = aggregateCloudflareOAuthScopes({
      customProfiles: [
        {
          id: 'custom-1',
          name: 'Edge SRE',
          baseProfileIds: ['analytics_manager'],
          includedScopes: ['workers-scripts.edit'],
          excludedScopes: ['zone-observability.write'],
        },
      ],
    });
    expect(customCombined.scopes).toContain('workers-scripts.edit');
    expect(customCombined.scopes).toContain('analytics.read');
    expect(customCombined.scopes).not.toContain('zone-observability.write');
  });

  it('rejects unsupported OIDC scopes, group names, unknown scopes, unregistered client scopes, and oversized URLs without truncation', () => {
    for (const oidcScope of ['openid', 'profile', 'email', 'offline', 'offline_access']) {
      expect(() =>
        aggregateCloudflareOAuthScopes({ includedScopes: ['account-settings.read', oidcScope] })
      ).toThrowError(CloudflareScopeAggregationError);
      try {
        aggregateCloudflareOAuthScopes({ includedScopes: [oidcScope] });
      } catch (err) {
        expect((err as CloudflareScopeAggregationError).code).toBe('UNSUPPORTED_OIDC_SCOPE');
      }
    }

    for (const grp of ['account_identity', 'DNS & Domains', 'security_zero_trust']) {
      try {
        aggregateCloudflareOAuthScopes({ includedScopes: [grp] });
        throw new Error('Expected error');
      } catch (err) {
        expect(err).toBeInstanceOf(CloudflareScopeAggregationError);
        expect((err as CloudflareScopeAggregationError).code).toBe('GROUP_NAME_NOT_SCOPE');
      }
    }

    try {
      aggregateCloudflareOAuthScopes({ includedScopes: ['nonexistent.fake_scope'] });
      throw new Error('Expected error');
    } catch (err) {
      expect((err as CloudflareScopeAggregationError).code).toBe('UNKNOWN_SCOPE');
    }

    try {
      aggregateCloudflareOAuthScopes({
        profileIds: ['basic_account_management'],
        registeredClientScopes: ['account-settings.read'],
      });
      throw new Error('Expected error');
    } catch (err) {
      expect((err as CloudflareScopeAggregationError).code).toBe('UNREGISTERED_CLIENT_SCOPE');
    }

    // Oversized URL / byte limit must reject explicitly with OAUTH_SCOPE_LIMIT_EXCEEDED + split suggestions, never truncate
    try {
      aggregateCloudflareOAuthScopes({
        profileIds: ['full_cloudflare_management'],
        maxAuthorizeUrlLength: 4096,
      });
      throw new Error('Expected limit error');
    } catch (err) {
      const aggErr = err as CloudflareScopeAggregationError;
      expect(aggErr.code).toBe('OAUTH_SCOPE_LIMIT_EXCEEDED');
      expect(Array.isArray(aggErr.details.suggestedSplitByGroup)).toBe(true);
      expect((aggErr.details.suggestedSplitByGroup as unknown[]).length).toBe(10);
    }

    expect(() =>
      buildCloudflareAuthorizeUrl({
        clientId: 'cf-client-1',
        redirectUri: 'https://test.worker-manager.local/api/integrations/cloudflare/callback',
        scopes: aggregateCloudflareOAuthScopes({ profileIds: ['full_cloudflare_management'] }).scopeString,
        state: 's'.repeat(43),
        codeChallenge: 'c'.repeat(43),
        maxUrlLength: 4096,
      })
    ).toThrowError(CloudflareScopeAggregationError);
  });

  it('persists permission configs and custom profiles in D1, enforces RBAC and multi-org isolation, and connects full 384-scope PKCE OAuth flows', async () => {
    let capturedTokenScopes: string | null = null;
    const acctId = 'a'.repeat(32);

    const ctx = createTestEnv(async (input, init) => {
      const u = typeof input === 'string' ? input : input instanceof URL ? input.toString() : input.url;
      if (u === 'https://dash.cloudflare.com/oauth2/token') {
        const body = new URLSearchParams(String(init?.body || ''));
        expect(body.get('code_verifier')).toBeTruthy();
        return new Response(
          JSON.stringify({
            access_token: 'cfat_384_full_access_token_xyz',
            refresh_token: 'cfrt_384_refresh_token_abc',
            expires_in: 3600,
            scope: capturedTokenScopes || 'account-settings.read memberships.read user-details.read',
          }),
          { status: 200, headers: { 'Content-Type': 'application/json' } }
        );
      }
      if (u === 'https://dash.cloudflare.com/oauth2/userinfo') {
        return new Response(
          JSON.stringify({ sub: 'cf-sub-384', email: 'cf-384@example.com', name: 'CF 384 Admin' }),
          { status: 200, headers: { 'Content-Type': 'application/json' } }
        );
      }
      if (u.includes('/client/v4/accounts')) {
        return new Response(
          JSON.stringify({
            success: true,
            result: [{ id: acctId, name: 'All-Scope Production Edge', type: 'standard' }],
          }),
          { status: 200, headers: { 'Content-Type': 'application/json' } }
        );
      }
      return new Response('{}', { status: 200 });
    });
    cleanups.push(ctx.cleanup);

    const owner = await registerTestUser(ctx.app, ctx.env, { email: 'perm-owner@example.com' });
    const viewer = await addOrgMember(ctx, owner.user.organizationId, 'perm-viewer@example.com', 'viewer');
    const otherOrgOwner = await registerTestUser(ctx.app, ctx.env, { email: 'perm-other-org@example.com' });

    // 1. Registry endpoint exposes all 384 canonical scopes, 10 groups, and 7 built-in profiles
    const regRes = await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/integrations/cloudflare/permissions/registry', {
        headers: { Cookie: `wm_session=${owner.sessionToken}` },
      }),
      ctx.env
    );
    expect(regRes.status).toBe(200);
    const regJson = (await regRes.json()) as {
      totalCanonicalScopes: number;
      groups: Array<{ id: string; totalCount: number }>;
      scopes: Array<{ scope: string; enabled: boolean }>;
      builtInProfiles: Array<{ id: string; scopeCount: number }>;
      activeConfig: { isDefault: boolean; defaultProfileId: string };
      resolution: { scopeCount: number };
    };
    expect(regJson.totalCanonicalScopes).toBe(384);
    expect(regJson.groups).toHaveLength(10);
    expect(regJson.scopes).toHaveLength(384);
    expect(regJson.builtInProfiles).toHaveLength(7);
    expect(regJson.activeConfig.isDefault).toBe(true);
    expect(regJson.activeConfig.defaultProfileId).toBe('basic_account_management');
    expect(regJson.resolution.scopeCount).toBe(8);

    // 2. RBAC: viewer is read-only and blocked (403) on config/profile mutations
    const viewerPut = await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/integrations/cloudflare/permissions/config', {
        method: 'PUT',
        headers: {
          Cookie: `wm_session=${viewer.sessionToken}`,
          'X-CSRF-Token': viewer.csrfToken,
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({ activeProfileIds: ['dns_manager'] }),
      }),
      ctx.env
    );
    expect(viewerPut.status).toBe(403);

    const viewerCreate = await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/integrations/cloudflare/permissions/profiles', {
        method: 'POST',
        headers: {
          Cookie: `wm_session=${viewer.sessionToken}`,
          'X-CSRF-Token': viewer.csrfToken,
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({ name: 'Blocked Profile', baseProfileIds: ['dns_manager'] }),
      }),
      ctx.env
    );
    expect(viewerCreate.status).toBe(403);

    // 3. Preview validates limits & detects unsupported OIDC scopes
    const badPreview = await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/integrations/cloudflare/permissions/preview', {
        method: 'POST',
        headers: {
          Cookie: `wm_session=${owner.sessionToken}`,
          'X-CSRF-Token': owner.csrfToken,
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({
          activeProfileIds: ['basic_account_management'],
          includedScopes: ['openid'],
        }),
      }),
      ctx.env
    );
    expect(badPreview.status).toBe(400);
    const badPreviewJson = (await badPreview.json()) as { code: string };
    expect(badPreviewJson.code).toBe('UNSUPPORTED_OIDC_SCOPE');

    const limitPreview = await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/integrations/cloudflare/permissions/preview', {
        method: 'POST',
        headers: {
          Cookie: `wm_session=${owner.sessionToken}`,
          'X-CSRF-Token': owner.csrfToken,
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({
          activeProfileIds: ['full_cloudflare_management'],
          maxAuthorizeUrlLength: 4096,
        }),
      }),
      ctx.env
    );
    expect(limitPreview.status).toBe(400);
    expect(((await limitPreview.json()) as { code: string }).code).toBe('OAUTH_SCOPE_LIMIT_EXCEEDED');

    // 4. Custom profile CRUD persisted in D1 + strict org isolation
    const createProfileRes = await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/integrations/cloudflare/permissions/profiles', {
        method: 'POST',
        headers: {
          Cookie: `wm_session=${owner.sessionToken}`,
          'X-CSRF-Token': owner.csrfToken,
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({
          name: 'DNS & Workers Ops',
          description: 'Combined DNS + Workers scripts without AI',
          baseProfileIds: ['dns_manager'],
          includedScopes: ['workers-scripts.metadata_read', 'workers-scripts.edit'],
          excludedScopes: ['dns-firewall.write'],
        }),
      }),
      ctx.env
    );
    expect(createProfileRes.status).toBe(201);
    const createdProfile = ((await createProfileRes.json()) as { profile: { id: string; resolvedScopeCount: number } }).profile;
    expect(createdProfile.resolvedScopeCount).toBe(31); // 30 dns_manager - 1 + 2 workers

    // Cross-org isolation on PATCH and DELETE
    const crossOrgPatch = await ctx.app.fetch(
      new Request(`https://test.worker-manager.local/api/integrations/cloudflare/permissions/profiles/${createdProfile.id}`, {
        method: 'PATCH',
        headers: {
          Cookie: `wm_session=${otherOrgOwner.sessionToken}`,
          'X-CSRF-Token': otherOrgOwner.csrfToken,
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({ name: 'Hijacked Profile' }),
      }),
      ctx.env
    );
    expect(crossOrgPatch.status).toBe(404);

    const crossOrgDelete = await ctx.app.fetch(
      new Request(`https://test.worker-manager.local/api/integrations/cloudflare/permissions/profiles/${createdProfile.id}`, {
        method: 'DELETE',
        headers: {
          Cookie: `wm_session=${otherOrgOwner.sessionToken}`,
          'X-CSRF-Token': otherOrgOwner.csrfToken,
        },
      }),
      ctx.env
    );
    expect(crossOrgDelete.status).toBe(404);

    // Save active permission config using custom profile + additional profile
    const saveCfgRes = await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/integrations/cloudflare/permissions/config', {
        method: 'PUT',
        headers: {
          Cookie: `wm_session=${owner.sessionToken}`,
          'X-CSRF-Token': owner.csrfToken,
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({
          activeProfileIds: ['basic_account_management'],
          customProfileIds: [createdProfile.id],
          selectedGroups: [],
          includedScopes: [],
          excludedScopes: [],
          maxAuthorizeUrlLength: 16384,
        }),
      }),
      ctx.env
    );
    expect(saveCfgRes.status).toBe(200);

    // /status and /connect reflect saved D1 permission config automatically
    const statusRes = await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/integrations/cloudflare/status', {
        headers: { Cookie: `wm_session=${owner.sessionToken}` },
      }),
      ctx.env
    );
    const statusJson = (await statusRes.json()) as {
      activePermissionSummary: { source: string; customProfileIds: string[]; scopeCount: number };
      defaultScopes: string[];
    };
    expect(statusJson.activePermissionSummary.source).toBe('d1_config');
    expect(statusJson.activePermissionSummary.customProfileIds).toEqual([createdProfile.id]);
    expect(statusJson.defaultScopes).toContain('workers-scripts.edit');
    expect(statusJson.defaultScopes).not.toContain('dns-firewall.write');

    // Deleting custom profile scrubs its ID cleanly from saved active config
    const deleteRes = await ctx.app.fetch(
      new Request(`https://test.worker-manager.local/api/integrations/cloudflare/permissions/profiles/${createdProfile.id}`, {
        method: 'DELETE',
        headers: {
          Cookie: `wm_session=${owner.sessionToken}`,
          'X-CSRF-Token': owner.csrfToken,
        },
      }),
      ctx.env
    );
    expect(deleteRes.status).toBe(200);

    const cfgAfterDelete = await ctx.env.DB.prepare(
      `SELECT custom_profile_ids_json FROM cloudflare_oauth_permission_configs WHERE organization_id = ? AND user_id = ?`
    )
      .bind(owner.user.organizationId, owner.user.id)
      .first<{ custom_profile_ids_json: string }>();
    expect(JSON.parse(cfgAfterDelete!.custom_profile_ids_json)).toEqual([]);

    // 5. Save full_cloudflare_management (all 384 scopes) and execute complete PKCE connect -> callback -> encrypted storage flow
    const saveFullRes = await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/integrations/cloudflare/permissions/config', {
        method: 'PUT',
        headers: {
          Cookie: `wm_session=${owner.sessionToken}`,
          'X-CSRF-Token': owner.csrfToken,
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({
          activeProfileIds: ['full_cloudflare_management'],
          customProfileIds: [],
          selectedGroups: [],
          includedScopes: [],
          excludedScopes: [],
          maxAuthorizeUrlLength: 16384,
        }),
      }),
      ctx.env
    );
    expect(saveFullRes.status).toBe(200);
    const saveFullJson = (await saveFullRes.json()) as {
      resolution: { scopeCount: number; scopeBytes: number; scopeString: string };
    };
    expect(saveFullJson.resolution.scopeCount).toBe(384);
    expect(saveFullJson.resolution.scopeBytes).toBe(7769);

    // Both /api/integrations/cloudflare/connect and /api/accounts/oauth/start emit all 384 canonical scopes without OIDC scopes
    const connectFull = await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/integrations/cloudflare/connect?mode=json', {
        headers: { Cookie: `wm_session=${owner.sessionToken}` },
      }),
      ctx.env
    );
    expect(connectFull.status).toBe(200);
    const connectJson = (await connectFull.json()) as {
      url: string;
      scopeCount: number;
      scopeList: string[];
      scopes: string;
    };
    expect(connectJson.scopeCount).toBe(384);
    expect(connectJson.scopeList).toHaveLength(384);
    const authUrl = new URL(connectJson.url);
    expect(authUrl.searchParams.get('code_challenge_method')).toBe('S256');
    const urlScopes = authUrl.searchParams.get('scope')!.split(' ');
    expect(urlScopes).toHaveLength(384);
    expect(urlScopes).not.toContain('openid');
    expect(urlScopes).not.toContain('offline_access');

    const accountsStartRes = await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/accounts/oauth/start', {
        method: 'POST',
        headers: {
          Cookie: `wm_session=${owner.sessionToken}`,
          'X-CSRF-Token': owner.csrfToken,
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({ profiles: ['dns_manager'] }),
      }),
      ctx.env
    );
    expect(accountsStartRes.status).toBe(200);
    const accountsStartJson = (await accountsStartRes.json()) as { scopeCount: number; scopes: string };
    expect(accountsStartJson.scopeCount).toBe(30);
    expect(accountsStartJson.scopes.split(' ')).not.toContain('openid');

    const txSetCookie = connectFull.headers.get('set-cookie') || '';
    const txMatch = txSetCookie.match(/clareos_cf_oauth_tx=([^;]+)/);
    expect(txMatch?.[1]).toBeTruthy();

    // Complete callback for all 384 scopes using browser-bound transaction cookie and confirm encrypted token storage in D1
    capturedTokenScopes = connectJson.scopes;
    const stateParam = authUrl.searchParams.get('state')!;
    const cbRes = await ctx.app.fetch(
      new Request(
        `https://test.worker-manager.local/api/integrations/cloudflare/callback?code=cf_full_384_code&state=${encodeURIComponent(stateParam)}`,
        { headers: { Cookie: `clareos_cf_oauth_tx=${txMatch![1]}` } }
      ),
      ctx.env
    );
    expect(cbRes.status).toBe(200);

    const connRow = await ctx.env.DB.prepare(
      `SELECT encrypted_access_token, access_token_iv, granted_scopes_json
       FROM cloudflare_oauth_connections
       WHERE user_id = ? AND organization_id = ?`
    )
      .bind(owner.user.id, owner.user.organizationId)
      .first<{ encrypted_access_token: string; access_token_iv: string; granted_scopes_json: string }>();

    expect(connRow).toBeTruthy();
    expect(JSON.parse(connRow!.granted_scopes_json)).toHaveLength(384);
    const decryptedToken = await decryptSecret(
      connRow!.encrypted_access_token,
      connRow!.access_token_iv,
      ctx.env.ENCRYPTION_KEY!
    );
    expect(decryptedToken).toBe('cfat_384_full_access_token_xyz');
  });

  it('validates CLOUDFLARE_OAUTH_DEFAULT_PROFILE and rejects large or non-canonical CLOUDFLARE_OAUTH_SCOPES plain_text bindings', () => {
    expect(
      validateConfigEntryValue('CLOUDFLARE_OAUTH_DEFAULT_PROFILE', 'basic_account_management', 'production').valid
    ).toBe(true);
    expect(
      validateConfigEntryValue('CLOUDFLARE_OAUTH_DEFAULT_PROFILE', 'full_cloudflare_management', 'production').valid
    ).toBe(true);
    expect(
      validateConfigEntryValue('CLOUDFLARE_OAUTH_DEFAULT_PROFILE', 'invented_profile', 'production').valid
    ).toBe(false);

    // Valid small canonical subset accepted for deprecated variable
    expect(
      validateConfigEntryValue('CLOUDFLARE_OAUTH_SCOPES', 'account-settings.read user-details.read', 'production').valid
    ).toBe(true);

    // Unsupported OIDC/non-canonical scope rejected
    expect(
      validateConfigEntryValue('CLOUDFLARE_OAUTH_SCOPES', 'openid profile email account:read', 'production').valid
    ).toBe(false);

    // Large >2048-byte plain_text scope string rejected in favor of D1 storage
    const allScopes = aggregateCloudflareOAuthScopes({ profileIds: ['full_cloudflare_management'] }).scopeString;
    expect(new TextEncoder().encode(allScopes).length).toBeGreaterThan(2048);
    expect(validateConfigEntryValue('CLOUDFLARE_OAUTH_SCOPES', allScopes, 'production').valid).toBe(false);
  });
});

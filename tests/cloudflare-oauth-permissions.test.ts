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
import { resolveAccountToken, type CloudflareAccountRow } from '../src/worker/services/credentials';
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
    const txMatch = txSetCookie.match(/(clareos_cf_oauth_tx_[A-Za-z0-9_-]+=[^;]+)/);
    expect(txMatch?.[1]).toBeTruthy();

    // Complete callback for all 384 scopes using browser-bound transaction cookie and confirm encrypted token storage in D1
    capturedTokenScopes = connectJson.scopes;
    const stateParam = authUrl.searchParams.get('state')!;
    const cbRes = await ctx.app.fetch(
      new Request(
        `https://test.worker-manager.local/api/integrations/cloudflare/callback?code=cf_full_384_code&state=${encodeURIComponent(stateParam)}`,
        { headers: { Cookie: txMatch![1] } }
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

  it('Phase 1F-A (F1): keeps default preview parity across /status and /connect and reconciles 11-scope legacy /accounts/oauth/* fallback', async () => {
    const ctx = createTestEnv();
    cleanups.push(ctx.cleanup);

    const owner = await registerTestUser(ctx.app, ctx.env, { email: 'f1-parity@example.com' });

    // 1. Default integrations /status and /connect resolve to exact 8 canonical basic_account_management scopes
    const statusRes = await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/integrations/cloudflare/status', {
        headers: { Cookie: `wm_session=${owner.sessionToken}` },
      }),
      ctx.env
    );
    expect(statusRes.status).toBe(200);
    const statusJson = (await statusRes.json()) as {
      defaultProfileId: string;
      defaultProfile: { id: string; scopeCount: number; scopes: string[] };
      defaultFeatures: string[];
      defaultScopes: string[];
      effectivePermissionPreview: {
        mode: string;
        source: string;
        isDefault: boolean;
        scopeCount: number;
        scopes: string[];
        nonFeatureScopes: string[];
        accountsConnectLegacyExtraScopes: string[];
      };
      activePermissionSummary: {
        mode: string;
        source: string;
        isDefault: boolean;
        scopeCount: number;
        featureIds: string[];
      };
    };

    const expectedDefault = aggregateCloudflareOAuthScopes({ profileIds: ['basic_account_management'] });
    expect(statusJson.defaultProfileId).toBe('basic_account_management');
    expect(statusJson.defaultProfile.scopeCount).toBe(8);
    expect(statusJson.defaultFeatures).toEqual(['account_identity']);
    expect(statusJson.defaultScopes).toEqual(expectedDefault.scopes);
    expect(statusJson.effectivePermissionPreview.mode).toBe('default_configuration');
    expect(statusJson.effectivePermissionPreview.source).toBe('default_profile');
    expect(statusJson.effectivePermissionPreview.isDefault).toBe(true);
    expect(statusJson.effectivePermissionPreview.scopeCount).toBe(8);
    expect(statusJson.effectivePermissionPreview.scopes).toEqual(expectedDefault.scopes);
    expect(statusJson.effectivePermissionPreview.nonFeatureScopes).toHaveLength(5);
    expect(statusJson.activePermissionSummary.mode).toBe('default_configuration');
    expect(statusJson.activePermissionSummary.featureIds).toEqual(['account_identity']);

    // /connect (features omitted AND features=) matches /status defaultScopes exactly
    for (const url of [
      'https://test.worker-manager.local/api/integrations/cloudflare/connect?mode=json',
      'https://test.worker-manager.local/api/integrations/cloudflare/connect?mode=json&features=',
    ]) {
      const connectRes = await ctx.app.fetch(
        new Request(url, { headers: { Cookie: `wm_session=${owner.sessionToken}` } }),
        ctx.env
      );
      expect(connectRes.status).toBe(200);
      const connectJson = (await connectRes.json()) as {
        scopeCount: number;
        scopeList: string[];
        features: string[];
        resolutionMode: string;
        source: string;
      };
      expect(connectJson.scopeCount).toBe(8);
      expect(connectJson.scopeList).toEqual(statusJson.defaultScopes);
      expect(connectJson.features).toEqual(['account_identity']);
      expect(connectJson.resolutionMode).toBe('default_configuration');
      expect(connectJson.source).toBe('default_profile');
    }

    // 2. Legacy /api/accounts/oauth/* resolves 11 scopes (8 + 3 Workers Scripts scopes) when isDefault = true
    const legacyCfgRes = await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/accounts/oauth/config', {
        headers: { Cookie: `wm_session=${owner.sessionToken}` },
      }),
      ctx.env
    );
    expect(legacyCfgRes.status).toBe(200);
    const legacyCfg = (await legacyCfgRes.json()) as {
      scopeCount: number;
      scopeList: string[];
      isDefault: boolean;
      fallbackStrategy: string;
      legacyDefaultExtraScopes: string[];
    };
    expect(legacyCfg.isDefault).toBe(true);
    expect(legacyCfg.fallbackStrategy).toBe('accounts_connect_default');
    expect(legacyCfg.scopeCount).toBe(11);
    expect(legacyCfg.legacyDefaultExtraScopes).toEqual([
      'workers-scripts.metadata_read',
      'workers-scripts.content_read',
      'workers-scripts.edit',
    ]);
    for (const extra of legacyCfg.legacyDefaultExtraScopes) {
      expect(legacyCfg.scopeList).toContain(extra);
    }

    const legacyStartRes = await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/accounts/oauth/start', {
        method: 'POST',
        headers: {
          Cookie: `wm_session=${owner.sessionToken}`,
          'X-CSRF-Token': owner.csrfToken,
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({}),
      }),
      ctx.env
    );
    expect(legacyStartRes.status).toBe(200);
    const legacyStart = (await legacyStartRes.json()) as { scopeCount: number; scopes: string };
    expect(legacyStart.scopeCount).toBe(11);
    expect(legacyStart.scopes.split(' ').sort()).toEqual([...legacyCfg.scopeList].sort());

    // 3. Once user saves explicit D1 permission configuration, both integrations and legacy endpoints converge
    const saveCfgRes = await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/integrations/cloudflare/permissions/config', {
        method: 'PUT',
        headers: {
          Cookie: `wm_session=${owner.sessionToken}`,
          'X-CSRF-Token': owner.csrfToken,
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({
          activeProfileIds: ['dns_manager'],
          customProfileIds: [],
          selectedGroups: [],
          includedScopes: [],
          excludedScopes: ['dns-firewall.write'],
        }),
      }),
      ctx.env
    );
    expect(saveCfgRes.status).toBe(200);

    const statusAfterSave = (await (
      await ctx.app.fetch(
        new Request('https://test.worker-manager.local/api/integrations/cloudflare/status', {
          headers: { Cookie: `wm_session=${owner.sessionToken}` },
        }),
        ctx.env
      )
    ).json()) as {
      defaultScopes: string[];
      activePermissionSummary: { mode: string; source: string; isDefault: boolean; scopeCount: number };
    };
    expect(statusAfterSave.activePermissionSummary.mode).toBe('saved_configuration');
    expect(statusAfterSave.activePermissionSummary.source).toBe('d1_config');
    expect(statusAfterSave.activePermissionSummary.isDefault).toBe(false);
    expect(statusAfterSave.activePermissionSummary.scopeCount).toBe(29);

    // Empty features= / { features: [] } must NOT clear or override saved configuration
    const connectEmptyPost = await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/integrations/cloudflare/connect', {
        method: 'POST',
        headers: {
          Cookie: `wm_session=${owner.sessionToken}`,
          'X-CSRF-Token': owner.csrfToken,
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({ features: [] }),
      }),
      ctx.env
    );
    expect(connectEmptyPost.status).toBe(200);
    const connectEmptyJson = (await connectEmptyPost.json()) as {
      scopeCount: number;
      scopeList: string[];
      resolutionMode: string;
    };
    expect(connectEmptyJson.resolutionMode).toBe('saved_configuration');
    expect(connectEmptyJson.scopeCount).toBe(29);
    expect(connectEmptyJson.scopeList).toEqual(statusAfterSave.defaultScopes);

    const legacyCfgAfterSave = (await (
      await ctx.app.fetch(
        new Request('https://test.worker-manager.local/api/accounts/oauth/config', {
          headers: { Cookie: `wm_session=${owner.sessionToken}` },
        }),
        ctx.env
      )
    ).json()) as { scopeCount: number; legacyDefaultExtraScopes: string[]; isDefault: boolean };
    expect(legacyCfgAfterSave.isDefault).toBe(false);
    expect(legacyCfgAfterSave.scopeCount).toBe(29);
    expect(legacyCfgAfterSave.legacyDefaultExtraScopes).toEqual([]);
  });

  it('Phase 1F-A (F2): preserves 58 and 384 granted scopes during additive upgrades, supports config-driven reauthorization, validates inputs, enforces ownership, and reports callback discrepancies', async () => {
    const acctId = 'a'.repeat(32);
    let nextTokenScopeOverride: string | undefined;

    const ctx = createTestEnv(async (input) => {
      const u = typeof input === 'string' ? input : input instanceof URL ? input.toString() : input.url;
      if (u === 'https://dash.cloudflare.com/oauth2/token') {
        return new Response(
          JSON.stringify({
            access_token: 'cfat_phase1fa_tok',
            refresh_token: 'cfrt_phase1fa_ref',
            expires_in: 3600,
            ...(nextTokenScopeOverride !== undefined ? { scope: nextTokenScopeOverride } : {}),
          }),
          { status: 200, headers: { 'Content-Type': 'application/json' } }
        );
      }
      if (u === 'https://dash.cloudflare.com/oauth2/userinfo') {
        return new Response(
          JSON.stringify({ sub: 'cf-sub-1fa', email: 'cf-1fa@example.com', name: 'CF 1F-A' }),
          { status: 200, headers: { 'Content-Type': 'application/json' } }
        );
      }
      if (u.includes('/client/v4/accounts')) {
        return new Response(
          JSON.stringify({
            success: true,
            result: [{ id: acctId, name: 'Phase 1FA Edge', type: 'standard' }],
          }),
          { status: 200, headers: { 'Content-Type': 'application/json' } }
        );
      }
      return new Response('{}', { status: 200 });
    });
    cleanups.push(ctx.cleanup);

    const owner = await registerTestUser(ctx.app, ctx.env, { email: 'f2-owner@example.com' });
    const sameOrgMember = await addOrgMember(ctx, owner.user.organizationId, 'f2-colleague@example.com', 'org_admin');
    const otherOrgUser = await registerTestUser(ctx.app, ctx.env, { email: 'f2-otherorg@example.com' });

    const extractTx = (res: Response) => {
      const sc = res.headers.get('set-cookie') || '';
      const m = sc.match(/(clareos_cf_oauth_tx_[A-Za-z0-9_-]+=[^;]+)/);
      return m?.[1] || '';
    };

    // 1. Seed a 58-scope connection via developer_platform saved config
    const devScopes = aggregateCloudflareOAuthScopes({ profileIds: ['developer_platform'] });
    expect(devScopes.scopeCount).toBe(58);

    const putDevRes = await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/integrations/cloudflare/permissions/config', {
        method: 'PUT',
        headers: {
          Cookie: `wm_session=${owner.sessionToken}`,
          'X-CSRF-Token': owner.csrfToken,
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({
          activeProfileIds: ['developer_platform'],
          customProfileIds: [],
          selectedGroups: [],
          includedScopes: [],
          excludedScopes: [],
        }),
      }),
      ctx.env
    );
    expect(putDevRes.status).toBe(200);

    const initConnect = await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/integrations/cloudflare/connect?mode=json', {
        headers: { Cookie: `wm_session=${owner.sessionToken}` },
      }),
      ctx.env
    );
    expect(initConnect.status).toBe(200);
    const initTx = extractTx(initConnect);
    const initJson = (await initConnect.json()) as { url: string; scopeCount: number };
    expect(initJson.scopeCount).toBe(58);
    const initState = new URL(initJson.url).searchParams.get('state')!;
    nextTokenScopeOverride = devScopes.scopeString;

    const initCb = await ctx.app.fetch(
      new Request(
        `https://test.worker-manager.local/api/integrations/cloudflare/callback?code=c58&state=${encodeURIComponent(initState)}`,
        { headers: { Cookie: initTx } }
      ),
      ctx.env
    );
    expect(initCb.status).toBe(200);

    const status1 = (await (
      await ctx.app.fetch(
        new Request('https://test.worker-manager.local/api/integrations/cloudflare/status', {
          headers: { Cookie: `wm_session=${owner.sessionToken}` },
        }),
        ctx.env
      )
    ).json()) as { activeConnection: { id: string; grantedScopes: string[] } };
    const connId = status1.activeConnection.id;
    expect(status1.activeConnection.grantedScopes).toHaveLength(58);

    // Narrow saved D1 config to analytics_manager (20 scopes) to prove Operation A STILL preserves all 58 granted scopes
    const putAnalyticsRes = await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/integrations/cloudflare/permissions/config', {
        method: 'PUT',
        headers: {
          Cookie: `wm_session=${owner.sessionToken}`,
          'X-CSRF-Token': owner.csrfToken,
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({
          activeProfileIds: ['analytics_manager'],
          customProfileIds: [],
          selectedGroups: [],
          includedScopes: [],
          excludedScopes: [],
        }),
      }),
      ctx.env
    );
    expect(putAnalyticsRes.status).toBe(200);

    // 2. Operation A (Grant Additional Scopes): 58 existing ∪ 20 saved analytics ∪ dns_edit (with duplicate features!)
    const addRes = await ctx.app.fetch(
      new Request(
        `https://test.worker-manager.local/api/integrations/cloudflare/connect?mode=json&connectionId=${encodeURIComponent(connId)}&features=dns_edit,dns_edit,zones_read`,
        { headers: { Cookie: `wm_session=${owner.sessionToken}` } }
      ),
      ctx.env
    );
    expect(addRes.status).toBe(200);
    const addJson = (await addRes.json()) as {
      resolutionMode: string;
      scopeCount: number;
      scopeList: string[];
      additiveDetails: { preservedExistingScopes: string[]; addedScopes: string[] } | null;
    };
    expect(addJson.resolutionMode).toBe('additional_scopes');
    expect(new Set(addJson.scopeList).size).toBe(addJson.scopeCount);
    // All 58 existing developer_platform scopes preserved
    for (const s of devScopes.scopes) {
      expect(addJson.scopeList).toContain(s);
    }
    // Saved analytics_manager scopes + dns_edit scopes merged
    expect(addJson.scopeList).toContain('analytics.read');
    expect(addJson.scopeList).toContain('zone.read');
    expect(addJson.scopeList).toContain('dns.read');
    expect(addJson.scopeList).toContain('dns.write');
    expect(addJson.scopeCount).toBeGreaterThan(58);
    expect(addJson.additiveDetails?.preservedExistingScopes).toHaveLength(58);

    // Saved D1 config MUST remain unchanged (still analytics_manager = 20 scopes)
    const cfgAfterAdd = (await (
      await ctx.app.fetch(
        new Request('https://test.worker-manager.local/api/integrations/cloudflare/permissions/config', {
          headers: { Cookie: `wm_session=${owner.sessionToken}` },
        }),
        ctx.env
      )
    ).json()) as { activeConfig: { activeProfileIds: string[] }; resolution: { scopeCount: number } };
    expect(cfgAfterAdd.activeConfig.activeProfileIds).toEqual(['analytics_manager']);
    expect(cfgAfterAdd.resolution.scopeCount).toBe(20);

    // 3. Input validation & ownership checks
    const badFeature = await ctx.app.fetch(
      new Request(
        `https://test.worker-manager.local/api/integrations/cloudflare/connect?mode=json&connectionId=${encodeURIComponent(connId)}&features=nonexistent_feature`,
        { headers: { Cookie: `wm_session=${owner.sessionToken}` } }
      ),
      ctx.env
    );
    expect(badFeature.status).toBe(400);
    expect(((await badFeature.json()) as { code: string }).code).toBe('UNKNOWN_FEATURE');

    const malformedCommaFeature = await ctx.app.fetch(
      new Request(
        `https://test.worker-manager.local/api/integrations/cloudflare/connect?mode=json&connectionId=${encodeURIComponent(connId)}&features=account_identity,,dns_edit`,
        { headers: { Cookie: `wm_session=${owner.sessionToken}` } }
      ),
      ctx.env
    );
    expect(malformedCommaFeature.status).toBe(400);
    expect(((await malformedCommaFeature.json()) as { code: string }).code).toBe('UNKNOWN_FEATURE');

    const badOidcScope = await ctx.app.fetch(
      new Request(
        `https://test.worker-manager.local/api/integrations/cloudflare/connect?mode=json&connectionId=${encodeURIComponent(connId)}&scopes=openid`,
        { headers: { Cookie: `wm_session=${owner.sessionToken}` } }
      ),
      ctx.env
    );
    expect(badOidcScope.status).toBe(400);
    expect(((await badOidcScope.json()) as { code: string }).code).toBe('UNSUPPORTED_OIDC_SCOPE');

    const conflictingReauth = await ctx.app.fetch(
      new Request(
        `https://test.worker-manager.local/api/integrations/cloudflare/connect?mode=json&connectionId=${encodeURIComponent(connId)}&intent=reauthorize&features=dns_edit`,
        { headers: { Cookie: `wm_session=${owner.sessionToken}` } }
      ),
      ctx.env
    );
    expect(conflictingReauth.status).toBe(400);
    expect(((await conflictingReauth.json()) as { code: string }).code).toBe('CONFLICTING_OAUTH_PARAMETERS');

    // Ownership enforcement across same-org user and different-org user
    for (const intruder of [sameOrgMember, otherOrgUser]) {
      const forbiddenAdd = await ctx.app.fetch(
        new Request(
          `https://test.worker-manager.local/api/integrations/cloudflare/connect?mode=json&connectionId=${encodeURIComponent(connId)}&features=dns_edit`,
          { headers: { Cookie: `wm_session=${intruder.sessionToken}` } }
        ),
        ctx.env
      );
      expect(forbiddenAdd.status).toBe(404);
    }

    // 4. Existing 384-scope connection does NOT shrink on Grant Additional Scopes
    const full384 = aggregateCloudflareOAuthScopes({ profileIds: ['full_cloudflare_management'] });
    expect(full384.scopeCount).toBe(384);
    await ctx.env.DB.prepare(
      `UPDATE cloudflare_oauth_connections SET granted_scopes_json = ? WHERE id = ?`
    )
      .bind(JSON.stringify(full384.scopes), connId)
      .run();

    const add384Res = await ctx.app.fetch(
      new Request(
        `https://test.worker-manager.local/api/integrations/cloudflare/connect?mode=json&connectionId=${encodeURIComponent(connId)}&features=account_identity`,
        { headers: { Cookie: `wm_session=${owner.sessionToken}` } }
      ),
      ctx.env
    );
    expect(add384Res.status).toBe(200);
    const add384Json = (await add384Res.json()) as {
      resolutionMode: string;
      scopeCount: number;
      scopeList: string[];
    };
    expect(add384Json.resolutionMode).toBe('additional_scopes');
    expect(add384Json.scopeCount).toBe(384);
    expect(add384Json.scopeList).toHaveLength(384);

    // 5. Callback downgrade protection: if Cloudflare only returns a small subset instead of 384 scopes
    // during an additive upgrade on a working connection, reject with 409 and preserve all 384 existing scopes & tokens.
    const add384WithUrl = await ctx.app.fetch(
      new Request(
        `https://test.worker-manager.local/api/integrations/cloudflare/connect?mode=json&connectionId=${encodeURIComponent(connId)}&features=dns_edit`,
        { headers: { Cookie: `wm_session=${owner.sessionToken}` } }
      ),
      ctx.env
    );
    const upgrade384Tx = extractTx(add384WithUrl);
    const upgrade384Json = (await add384WithUrl.json()) as { url: string; scopeCount: number };
    expect(upgrade384Json.scopeCount).toBe(384);
    const upgrade384State = new URL(upgrade384Json.url).searchParams.get('state')!;

    const subsetGranted = ['account-settings.read', 'memberships.read', 'user-details.read'];
    nextTokenScopeOverride = subsetGranted.join(' ');
    const discrepancyCb = await ctx.app.fetch(
      new Request(
        `https://test.worker-manager.local/api/integrations/cloudflare/callback?code=c_subset&state=${encodeURIComponent(upgrade384State)}`,
        { headers: { Cookie: upgrade384Tx } }
      ),
      ctx.env
    );
    expect(discrepancyCb.status).toBe(409);
    const discrepancyHtml = await discrepancyCb.text();
    expect(discrepancyHtml).toContain('omitted 381 previously granted scope(s)');
    expect(discrepancyHtml).toContain('downgradeBlocked');

    const connAfterSubset = await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/integrations/cloudflare/status', {
        headers: { Cookie: `wm_session=${owner.sessionToken}` },
      }),
      ctx.env
    );
    const connSubsetStatus = (await connAfterSubset.json()) as {
      activeConnection: {
        status: string;
        grantedScopes: string[];
        missingRequestedScopes: string[];
      };
    };
    expect(connSubsetStatus.activeConnection.status).toBe('connected');
    expect(connSubsetStatus.activeConnection.grantedScopes).toHaveLength(384);
    expect(connSubsetStatus.activeConnection.missingRequestedScopes).toEqual([]);

    nextTokenScopeOverride = undefined;

    // 5b. Historical connection with mixed legacy/OIDC + valid canonical scopes preserves valid canonical scopes and drops OIDC/non-canonical ones
    await ctx.env.DB.prepare(
      `UPDATE cloudflare_oauth_connections SET granted_scopes_json = ? WHERE id = ?`
    )
      .bind(
        JSON.stringify(['openid', 'offline_access', 'account:read', 'workers-scripts.metadata_read', 'd1.read']),
        connId
      )
      .run();

    const mixedAddRes = await ctx.app.fetch(
      new Request(
        `https://test.worker-manager.local/api/integrations/cloudflare/connect?mode=json&connectionId=${encodeURIComponent(connId)}&intent=grant_additional_scopes&features=zones_read`,
        { headers: { Cookie: `wm_session=${owner.sessionToken}` } }
      ),
      ctx.env
    );
    expect(mixedAddRes.status).toBe(200);
    const mixedAddJson = (await mixedAddRes.json()) as {
      scopeList: string[];
      additiveDetails: { droppedNonCanonicalExistingScopes: string[]; preservedExistingScopes: string[] };
    };
    expect(mixedAddJson.scopeList).toContain('workers-scripts.metadata_read');
    expect(mixedAddJson.scopeList).toContain('d1.read');
    expect(mixedAddJson.scopeList).toContain('zone.read');
    expect(mixedAddJson.scopeList).not.toContain('openid');
    expect(mixedAddJson.scopeList).not.toContain('account:read');
    expect(mixedAddJson.additiveDetails.droppedNonCanonicalExistingScopes).toEqual([
      'openid',
      'offline_access',
      'account:read',
    ]);

    // Validate POST empty array vs blank element and missing connectionId for explicit intent
    const blankElementPost = await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/integrations/cloudflare/connect', {
        method: 'POST',
        headers: {
          Cookie: `wm_session=${owner.sessionToken}`,
          'X-CSRF-Token': owner.csrfToken,
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({ connectionId: connId, features: [''] }),
      }),
      ctx.env
    );
    expect(blankElementPost.status).toBe(400);
    expect(((await blankElementPost.json()) as { code: string }).code).toBe('UNKNOWN_FEATURE');

    const missingConnIntent = await ctx.app.fetch(
      new Request(
        'https://test.worker-manager.local/api/integrations/cloudflare/connect?mode=json&intent=grant_additional_scopes',
        { headers: { Cookie: `wm_session=${owner.sessionToken}` } }
      ),
      ctx.env
    );
    expect(missingConnIntent.status).toBe(400);
    expect(((await missingConnIntent.json()) as { code: string }).code).toBe('CONNECTION_ID_REQUIRED');

    // 6. Operation B (Re-authorize Account): purely config-driven, supports intentional reduction & excludedScopes
    await ctx.env.DB.prepare(
      `UPDATE cloudflare_oauth_connections SET granted_scopes_json = ? WHERE id = ?`
    )
      .bind(JSON.stringify(devScopes.scopes), connId)
      .run();

    // Update saved D1 config to basic_account_management minus account-settings.write (7 scopes)
    const reduceCfgRes = await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/integrations/cloudflare/permissions/config', {
        method: 'PUT',
        headers: {
          Cookie: `wm_session=${owner.sessionToken}`,
          'X-CSRF-Token': owner.csrfToken,
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({
          activeProfileIds: ['basic_account_management'],
          customProfileIds: [],
          selectedGroups: [],
          includedScopes: [],
          excludedScopes: ['account-settings.write'],
        }),
      }),
      ctx.env
    );
    expect(reduceCfgRes.status).toBe(200);

    for (const reauthUrl of [
      `https://test.worker-manager.local/api/integrations/cloudflare/connect?mode=json&connectionId=${encodeURIComponent(connId)}&intent=reauthorize`,
      `https://test.worker-manager.local/api/integrations/cloudflare/connect?mode=json&connectionId=${encodeURIComponent(connId)}`,
    ]) {
      const reauthRes = await ctx.app.fetch(
        new Request(reauthUrl, { headers: { Cookie: `wm_session=${owner.sessionToken}` } }),
        ctx.env
      );
      expect(reauthRes.status).toBe(200);
      const reauthJson = (await reauthRes.json()) as {
        resolutionMode: string;
        scopeCount: number;
        scopeList: string[];
      };
      expect(reauthJson.resolutionMode).toBe('saved_configuration');
      expect(reauthJson.scopeCount).toBe(7);
      expect(reauthJson.scopeList).not.toContain('account-settings.write');
      expect(reauthJson.scopeList).not.toContain('workers-scripts.edit');
    }
  });
});

describe('Phase 1F-A.2: OAuth Scope Integrity Remediation', () => {
  const cleanups: Array<() => void> = [];

  afterEach(() => {
    while (cleanups.length > 0) {
      cleanups.pop()?.();
    }
  });

  function extractTxCookieHeader(res: Response): string {
    const sc = res.headers.get('set-cookie') || '';
    const match = sc.match(/(clareos_cf_oauth_tx_[A-Za-z0-9_-]+=[^;]+)/);
    return match?.[1] || '';
  }

  function createOAuthMockEnv(opts?: {
    initialScope?: unknown;
    refreshScope?: unknown;
    hasScopeOnExchange?: boolean;
    hasScopeOnRefresh?: boolean;
    accounts?: Array<{ id: string; name: string; type?: string }>;
  }) {
    const state = {
      nextExchangeScope: opts?.initialScope as unknown,
      includeExchangeScope: opts?.hasScopeOnExchange ?? true,
      nextRefreshScope: opts?.refreshScope as unknown,
      includeRefreshScope: opts?.hasScopeOnRefresh ?? true,
      exchangeCounter: 0,
      refreshCounter: 0,
      accounts: opts?.accounts ?? [{ id: 'a'.repeat(32), name: 'Primary Edge', type: 'standard' }],
      lastAccessToken: '',
      lastRefreshToken: '',
    };

    const ctx = createTestEnv(async (input, init) => {
      const url = typeof input === 'string' ? input : input instanceof URL ? input.toString() : input.url;
      if (url === 'https://dash.cloudflare.com/oauth2/token') {
        const params = new URLSearchParams(String(init?.body || ''));
        if (params.get('grant_type') === 'refresh_token') {
          state.refreshCounter++;
          const access = `cfat_secret_ref_${state.refreshCounter}_xyz`;
          const refresh = `cfrt_secret_ref_${state.refreshCounter}_xyz`;
          state.lastAccessToken = access;
          state.lastRefreshToken = refresh;
          const payload: Record<string, unknown> = {
            access_token: access,
            refresh_token: refresh,
            expires_in: 3600,
          };
          if (state.includeRefreshScope && state.nextRefreshScope !== undefined) {
            payload.scope = state.nextRefreshScope;
          }
          return new Response(JSON.stringify(payload), {
            status: 200,
            headers: { 'Content-Type': 'application/json' },
          });
        }

        state.exchangeCounter++;
        const access = `cfat_secret_ex_${state.exchangeCounter}_abc`;
        const refresh = `cfrt_secret_ex_${state.exchangeCounter}_abc`;
        state.lastAccessToken = access;
        state.lastRefreshToken = refresh;
        const payload: Record<string, unknown> = {
          access_token: access,
          refresh_token: refresh,
          expires_in: 3600,
        };
        if (state.includeExchangeScope && state.nextExchangeScope !== undefined) {
          payload.scope = state.nextExchangeScope;
        }
        return new Response(JSON.stringify(payload), {
          status: 200,
          headers: { 'Content-Type': 'application/json' },
        });
      }

      if (url === 'https://dash.cloudflare.com/oauth2/userinfo') {
        return new Response(
          JSON.stringify({ sub: 'cf-sub-remed', email: 'cf-remed@example.com', name: 'Remediation Owner' }),
          { status: 200, headers: { 'Content-Type': 'application/json' } }
        );
      }

      if (url.includes('/client/v4/accounts?')) {
        return new Response(
          JSON.stringify({ success: true, errors: [], result: state.accounts }),
          { status: 200, headers: { 'Content-Type': 'application/json' } }
        );
      }

      if (url.includes('/workers/scripts')) {
        return new Response(JSON.stringify({ success: true, errors: [], result: [] }), {
          status: 200,
          headers: { 'Content-Type': 'application/json' },
        });
      }

      return new Response(JSON.stringify({ success: true, result: [] }), { status: 200 });
    });

    cleanups.push(ctx.cleanup);
    return { ctx, state };
  }

  it('integrations callback: handles explicit full, explicit partial, omitted inferred, explicit empty, extra canonical, and non-canonical scopes consistently across D1 and DTOs', async () => {
    const identityScopes = ['account-settings.read', 'memberships.read', 'user-details.read'];
    const dnsReadScope = 'dns.read';
    const extraCanonicalScope = 'd1.read';
    const requestedForPartial = [...identityScopes, dnsReadScope];

    // 1. Explicit full grant
    {
      const { ctx, state } = createOAuthMockEnv({
        initialScope: identityScopes.join(' '),
      });
      const owner = await registerTestUser(ctx.app, ctx.env, { email: 'full-grant@example.com' });
      const connectRes = await ctx.app.fetch(
        new Request(
          'https://test.worker-manager.local/api/integrations/cloudflare/connect?mode=json&features=account_identity',
          { headers: { Cookie: `wm_session=${owner.sessionToken}` } }
        ),
        ctx.env
      );
      const tx = extractTxCookieHeader(connectRes);
      const { url } = (await connectRes.json()) as { url: string };
      const oauthState = new URL(url).searchParams.get('state')!;

      const cbRes = await ctx.app.fetch(
        new Request(
          `https://test.worker-manager.local/api/integrations/cloudflare/callback?code=c1&state=${encodeURIComponent(oauthState)}`,
          { headers: { Cookie: tx } }
        ),
        ctx.env
      );
      expect(cbRes.status).toBe(200);
      const html = await cbRes.text();
      expect(html).not.toContain(state.lastAccessToken);
      expect(html).not.toContain(state.lastRefreshToken);

      const statusRes = await ctx.app.fetch(
        new Request('https://test.worker-manager.local/api/integrations/cloudflare/status', {
          headers: { Cookie: `wm_session=${owner.sessionToken}` },
        }),
        ctx.env
      );
      const statusJson = (await statusRes.json()) as { activeConnection: Record<string, unknown> };
      expect(statusJson.activeConnection.scopeGrantStatus).toBe('provider_confirmed_full');
      expect(statusJson.activeConnection.scopeResponseProvenance).toBe('provider_explicit');
      expect(statusJson.activeConnection.scopeConfirmedByProvider).toBe(true);
      expect(statusJson.activeConnection.needsUserAttention).toBe(false);
      expect(statusJson.activeConnection.missingRequestedScopes).toEqual([]);
      expect(statusJson.activeConnection.grantedScopes).toEqual(identityScopes);

      const acctListJson = (await (
        await ctx.app.fetch(
          new Request('https://test.worker-manager.local/api/accounts', {
            headers: { Cookie: `wm_session=${owner.sessionToken}` },
          }),
          ctx.env
        )
      ).json()) as { accounts: Array<Record<string, unknown>> };
      expect(acctListJson.accounts[0].scopeGrantStatus).toBe('provider_confirmed_full');
      expect(acctListJson.accounts[0].scopeResponseProvenance).toBe('provider_explicit');
      expect(acctListJson.accounts[0].scopeConfirmedByProvider).toBe(true);
      expect(acctListJson.accounts[0].needsUserAttention).toBe(false);
      expect(acctListJson.accounts[0].missingRequestedScopes).toEqual([]);
    }

    // 2. Explicit partial grant + extra canonical + non-canonical OIDC/unknown filtered out
    {
      const { ctx, state } = createOAuthMockEnv({
        initialScope: [
          ...identityScopes,
          extraCanonicalScope,
          'openid',
          'offline_access',
          'unknown.fake.scope',
        ].join(' '),
      });
      const owner = await registerTestUser(ctx.app, ctx.env, { email: 'partial-grant@example.com' });
      const connectRes = await ctx.app.fetch(
        new Request(
          `https://test.worker-manager.local/api/integrations/cloudflare/connect?mode=json&scopes=${encodeURIComponent(requestedForPartial.join(','))}`,
          { headers: { Cookie: `wm_session=${owner.sessionToken}` } }
        ),
        ctx.env
      );
      const tx = extractTxCookieHeader(connectRes);
      const { url } = (await connectRes.json()) as { url: string };
      const oauthState = new URL(url).searchParams.get('state')!;

      const cbRes = await ctx.app.fetch(
        new Request(
          `https://test.worker-manager.local/api/integrations/cloudflare/callback?code=c2&state=${encodeURIComponent(oauthState)}`,
          { headers: { Cookie: tx } }
        ),
        ctx.env
      );
      expect(cbRes.status).toBe(200);
      const cbText = await cbRes.text();
      expect(cbText).toContain('provider_confirmed_partial');
      expect(cbText).not.toContain(state.lastAccessToken);

      const connRow = await ctx.env.DB.prepare(
        `SELECT requested_scopes_json, granted_scopes_json FROM cloudflare_oauth_connections WHERE organization_id = ?`
      )
        .bind(owner.user.organizationId)
        .first<{ requested_scopes_json: string; granted_scopes_json: string }>();
      const acctRow = await ctx.env.DB.prepare(
        `SELECT requested_scopes_json, granted_scopes_json, missing_scopes_json, scope_grant_status, permissions_json FROM cloudflare_accounts WHERE organization_id = ?`
      )
        .bind(owner.user.organizationId)
        .first<{
          requested_scopes_json: string;
          granted_scopes_json: string;
          missing_scopes_json: string;
          scope_grant_status: string;
          permissions_json: string;
        }>();

      expect(JSON.parse(connRow!.granted_scopes_json)).toEqual([...identityScopes, extraCanonicalScope]);
      expect(JSON.parse(connRow!.granted_scopes_json)).not.toContain('openid');
      expect(JSON.parse(connRow!.granted_scopes_json)).not.toContain('unknown.fake.scope');
      expect(JSON.parse(acctRow!.granted_scopes_json)).toEqual([...identityScopes, extraCanonicalScope]);
      expect(JSON.parse(acctRow!.missing_scopes_json)).toEqual([dnsReadScope]);
      expect(acctRow!.scope_grant_status).toBe('provider_confirmed_partial');
      expect(JSON.parse(acctRow!.permissions_json)).toEqual([...identityScopes, extraCanonicalScope]);

      // DTO parity between /integrations/cloudflare/status, /integrations/cloudflare/accounts, and /api/accounts
      const [statusRes, intAcctRes, acctRes] = await Promise.all([
        ctx.app.fetch(
          new Request('https://test.worker-manager.local/api/integrations/cloudflare/status', {
            headers: { Cookie: `wm_session=${owner.sessionToken}` },
          }),
          ctx.env
        ),
        ctx.app.fetch(
          new Request('https://test.worker-manager.local/api/integrations/cloudflare/accounts', {
            headers: { Cookie: `wm_session=${owner.sessionToken}` },
          }),
          ctx.env
        ),
        ctx.app.fetch(
          new Request('https://test.worker-manager.local/api/accounts', {
            headers: { Cookie: `wm_session=${owner.sessionToken}` },
          }),
          ctx.env
        ),
      ]);
      const statusBody = (await statusRes.json()) as { activeConnection: Record<string, unknown> };
      const intAcctBody = (await intAcctRes.json()) as { accounts: Array<Record<string, unknown>> };
      const acctBody = (await acctRes.json()) as { accounts: Array<Record<string, unknown>> };

      for (const dto of [statusBody.activeConnection, intAcctBody.accounts[0], acctBody.accounts[0]]) {
        expect(dto.scopeGrantStatus).toBe('provider_confirmed_partial');
        expect(dto.scopeResponseProvenance).toBe('provider_explicit');
        expect(dto.scopeConfirmedByProvider).toBe(true);
        expect(dto.needsUserAttention).toBe(true);
        expect(dto.missingRequestedScopes).toEqual([dnsReadScope]);
        expect(dto.grantedScopes).toEqual([...identityScopes, extraCanonicalScope]);
      }

      // Extra granted scope recorded in audit_logs
      const auditRows = await ctx.env.DB.prepare(
        `SELECT details_json FROM audit_logs WHERE organization_id = ? AND action = 'cloudflare_integration.connected'`
      )
        .bind(owner.user.organizationId)
        .all<{ details_json: string }>();
      const details = JSON.parse(auditRows.results[0].details_json);
      expect(details.extraGrantedScopes).toEqual([extraCanonicalScope]);
      expect(details.rejectedProviderScopes).toEqual(['openid', 'offline_access', 'unknown.fake.scope']);
    }

    // 3. Omitted `scope` -> omitted_identical_inferred (NOT provider-confirmed)
    {
      const { ctx } = createOAuthMockEnv({ hasScopeOnExchange: false });
      const owner = await registerTestUser(ctx.app, ctx.env, { email: 'omitted-scope@example.com' });
      const connectRes = await ctx.app.fetch(
        new Request(
          'https://test.worker-manager.local/api/integrations/cloudflare/connect?mode=json&features=account_identity',
          { headers: { Cookie: `wm_session=${owner.sessionToken}` } }
        ),
        ctx.env
      );
      const tx = extractTxCookieHeader(connectRes);
      const { url } = (await connectRes.json()) as { url: string };
      const oauthState = new URL(url).searchParams.get('state')!;

      const cbRes = await ctx.app.fetch(
        new Request(
          `https://test.worker-manager.local/api/integrations/cloudflare/callback?code=c3&state=${encodeURIComponent(oauthState)}`,
          { headers: { Cookie: tx } }
        ),
        ctx.env
      );
      expect(cbRes.status).toBe(200);

      const statusJson = (await (
        await ctx.app.fetch(
          new Request('https://test.worker-manager.local/api/integrations/cloudflare/status', {
            headers: { Cookie: `wm_session=${owner.sessionToken}` },
          }),
          ctx.env
        )
      ).json()) as { activeConnection: Record<string, unknown> };
      expect(statusJson.activeConnection.scopeGrantStatus).toBe('omitted_identical_inferred');
      expect(statusJson.activeConnection.scopeResponseProvenance).toBe('omitted_inferred');
      expect(statusJson.activeConnection.scopeConfirmedByProvider).toBe(false);
      expect(statusJson.activeConnection.needsUserAttention).toBe(true);
      expect(statusJson.activeConnection.grantedScopes).toEqual(identityScopes);

      const acctRow = await ctx.env.DB.prepare(
        `SELECT scope_grant_status FROM cloudflare_accounts WHERE organization_id = ?`
      )
        .bind(owner.user.organizationId)
        .first<{ scope_grant_status: string }>();
      expect(acctRow?.scope_grant_status).toBe('omitted_identical_inferred');
    }

    // 4. Explicit empty ("", "   ") and pure non-canonical scopes fail closed (status='error', granted_scopes_json='[]', wiped tokens)
    for (const [label, badScope] of [
      ['empty', ''],
      ['whitespace', '   '],
      ['oidc_only', 'openid profile email offline_access account:read'],
    ] as const) {
      const { ctx, state } = createOAuthMockEnv({
        initialScope: badScope,
        hasScopeOnExchange: true,
      });
      const owner = await registerTestUser(ctx.app, ctx.env, { email: `fail-closed-${label}@example.com` });
      const connectRes = await ctx.app.fetch(
        new Request(
          'https://test.worker-manager.local/api/integrations/cloudflare/connect?mode=json&features=account_identity',
          { headers: { Cookie: `wm_session=${owner.sessionToken}` } }
        ),
        ctx.env
      );
      const tx = extractTxCookieHeader(connectRes);
      const { url } = (await connectRes.json()) as { url: string };
      const oauthState = new URL(url).searchParams.get('state')!;

      const cbRes = await ctx.app.fetch(
        new Request(
          `https://test.worker-manager.local/api/integrations/cloudflare/callback?code=c_bad&state=${encodeURIComponent(oauthState)}`,
          { headers: { Cookie: tx } }
        ),
        ctx.env
      );
      expect(cbRes.status).toBe(400);
      const html = await cbRes.text();
      expect(html).not.toContain(state.lastAccessToken);
      expect(html).not.toContain(state.lastRefreshToken);

      const connRow = await ctx.env.DB.prepare(
        `SELECT status, granted_scopes_json, encrypted_access_token, encrypted_refresh_token FROM cloudflare_oauth_connections WHERE organization_id = ?`
      )
        .bind(owner.user.organizationId)
        .first<{
          status: string;
          granted_scopes_json: string;
          encrypted_access_token: string | null;
          encrypted_refresh_token: string | null;
        }>();
      expect(connRow).not.toBeNull();
      expect(connRow!.status).toBe('error');
      expect(JSON.parse(connRow!.granted_scopes_json)).toEqual([]);
      expect(connRow!.encrypted_access_token).toBeNull();
      expect(connRow!.encrypted_refresh_token).toBeNull();

      const expectedStatus =
        label === 'oidc_only' ? 'invalid_provider_scope' : 'explicit_empty_unconfirmed';
      const statusJson = (await (
        await ctx.app.fetch(
          new Request('https://test.worker-manager.local/api/integrations/cloudflare/status', {
            headers: { Cookie: `wm_session=${owner.sessionToken}` },
          }),
          ctx.env
        )
      ).json()) as {
        activeConnection: Record<string, unknown> | null;
        connections: Array<Record<string, unknown>>;
      };
      expect(statusJson.activeConnection).toBeNull();
      expect(statusJson.connections[0].status).toBe('error');
      expect(statusJson.connections[0].scopeGrantStatus).toBe(expectedStatus);
      expect(statusJson.connections[0].scopeConfirmedByProvider).toBe(false);
      expect(statusJson.connections[0].needsUserAttention).toBe(true);
    }
  });

  it('accounts OAuth callback, pending selectAccounts/confirm, upgrade downgrade protection, and cross-tenant isolation work end-to-end', async () => {
    const acctOne = '1'.repeat(32);
    const acctTwo = '2'.repeat(32);
    const { ctx, state } = createOAuthMockEnv({
      accounts: [
        { id: acctOne, name: 'Account One', type: 'standard' },
        { id: acctTwo, name: 'Account Two', type: 'standard' },
      ],
    });
    const owner = await registerTestUser(ctx.app, ctx.env, { email: 'acct-flow-owner@example.com' });
    const otherOrgUser = await registerTestUser(ctx.app, ctx.env, { email: 'acct-flow-intruder@example.com' });

    const startAccountsOAuth = async (body: Record<string, unknown>) => {
      const res = await ctx.app.fetch(
        new Request('https://test.worker-manager.local/api/accounts/oauth/start', {
          method: 'POST',
          headers: {
            Cookie: `wm_session=${owner.sessionToken}`,
            'X-CSRF-Token': owner.csrfToken,
            'Content-Type': 'application/json',
          },
          body: JSON.stringify(body),
        }),
        ctx.env
      );
      expect(res.status).toBe(200);
      const { url } = (await res.json()) as { url: string };
      return new URL(url).searchParams.get('state')!;
    };

    // 1. Explicit empty scope fails closed BEFORE storing pending row
    state.includeExchangeScope = true;
    state.nextExchangeScope = '';
    const stEmpty = await startAccountsOAuth({ selectAccounts: true });
    const cbEmpty = await ctx.app.fetch(
      new Request(
        `https://test.worker-manager.local/api/accounts/oauth/callback?code=c_emp&state=${encodeURIComponent(stEmpty)}`,
        { headers: { Cookie: `wm_session=${owner.sessionToken}` } }
      ),
      ctx.env
    );
    expect(cbEmpty.status).toBe(400);
    const emptyHtml = await cbEmpty.text();
    expect(emptyHtml).not.toContain(state.lastAccessToken);
    const pendingEmptyCount = await ctx.env.DB.prepare(
      `SELECT COUNT(*) AS cnt FROM cloudflare_oauth_pending WHERE organization_id = ?`
    )
      .bind(owner.user.organizationId)
      .first<{ cnt: number }>();
    expect(pendingEmptyCount?.cnt).toBe(0);

    // 2. selectAccounts=true with partial + extra canonical + OIDC rejected scope preserves discrepancy in /pending/:token & /confirm
    const partialGranted = [
      'account-settings.read',
      'memberships.read',
      'user-details.read',
      'd1.read',
      'openid',
    ];
    state.includeExchangeScope = true;
    state.nextExchangeScope = partialGranted.join(' ');
    const stPending = await startAccountsOAuth({ selectAccounts: true });
    const cbPending = await ctx.app.fetch(
      new Request(
        `https://test.worker-manager.local/api/accounts/oauth/callback?code=c_pend&state=${encodeURIComponent(stPending)}`,
        { headers: { Cookie: `wm_session=${owner.sessionToken}` } }
      ),
      ctx.env
    );
    expect(cbPending.status).toBe(200);
    const pendHtml = await cbPending.text();
    const pendingTokenMatch = pendHtml.match(/"pendingToken"\s*:\s*"([^"]+)"/);
    expect(pendingTokenMatch).not.toBeNull();
    const pendingToken = pendingTokenMatch![1];

    // Cross-tenant isolation on pending/:token and confirm
    const intruderPending = await ctx.app.fetch(
      new Request(`https://test.worker-manager.local/api/accounts/oauth/pending/${encodeURIComponent(pendingToken)}`, {
        headers: { Cookie: `wm_session=${otherOrgUser.sessionToken}` },
      }),
      ctx.env
    );
    expect(intruderPending.status).toBe(404);

    const intruderConfirm = await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/accounts/oauth/confirm', {
        method: 'POST',
        headers: {
          Cookie: `wm_session=${otherOrgUser.sessionToken}`,
          'X-CSRF-Token': otherOrgUser.csrfToken,
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({ pendingToken, selectedCfAccountIds: [acctOne] }),
      }),
      ctx.env
    );
    expect(intruderConfirm.status).toBe(404);

    const ownerPendingRes = await ctx.app.fetch(
      new Request(`https://test.worker-manager.local/api/accounts/oauth/pending/${encodeURIComponent(pendingToken)}`, {
        headers: { Cookie: `wm_session=${owner.sessionToken}` },
      }),
      ctx.env
    );
    expect(ownerPendingRes.status).toBe(200);
    const ownerPendingJson = (await ownerPendingRes.json()) as {
      accounts: Array<{ id: string; name: string }>;
      scopeDiscrepancy: {
        scopeGrantStatus: string;
        grantedScopes: string[];
        missingRequestedScopes: string[];
        extraGrantedScopes: string[];
        rejectedProviderScopes: string[];
      };
    };
    expect(ownerPendingJson.accounts).toHaveLength(2);
    expect(ownerPendingJson.scopeDiscrepancy.scopeGrantStatus).toBe('provider_confirmed_partial');
    expect(ownerPendingJson.scopeDiscrepancy.extraGrantedScopes).toEqual(['d1.read']);
    expect(ownerPendingJson.scopeDiscrepancy.rejectedProviderScopes).toEqual(['openid']);
    expect(ownerPendingJson.scopeDiscrepancy.missingRequestedScopes.length).toBeGreaterThan(0);

    const confirmRes = await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/accounts/oauth/confirm', {
        method: 'POST',
        headers: {
          Cookie: `wm_session=${owner.sessionToken}`,
          'X-CSRF-Token': owner.csrfToken,
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({ pendingToken, selectedCfAccountIds: [acctOne] }),
      }),
      ctx.env
    );
    expect(confirmRes.status).toBe(201);
    const confirmJson = (await confirmRes.json()) as {
      accounts: Array<Record<string, unknown>>;
      scopeDiscrepancy: { scopeGrantStatus: string };
    };
    expect(confirmJson.scopeDiscrepancy.scopeGrantStatus).toBe('provider_confirmed_partial');
    const createdAcctId = confirmJson.accounts[0].id as string;
    expect(confirmJson.accounts[0].scopeGrantStatus).toBe('provider_confirmed_partial');
    expect(confirmJson.accounts[0].grantedScopes).toEqual([
      'account-settings.read',
      'memberships.read',
      'user-details.read',
      'd1.read',
    ]);

    // 3. Reconnect/upgrade on existing connected targetAccountId blocks downgrade (409) and preserves existing tokens/scopes
    const beforeTokenRow = await ctx.env.DB.prepare(
      `SELECT encrypted_access_token, granted_scopes_json FROM cloudflare_accounts WHERE id = ?`
    )
      .bind(createdAcctId)
      .first<{ encrypted_access_token: string; granted_scopes_json: string }>();

    state.includeExchangeScope = true;
    state.nextExchangeScope = 'account-settings.read'; // loses memberships.read, user-details.read, d1.read
    const stDowngrade = await startAccountsOAuth({
      targetAccountId: createdAcctId,
      scopes: ['dns.read'],
    });
    const cbDowngrade = await ctx.app.fetch(
      new Request(
        `https://test.worker-manager.local/api/accounts/oauth/callback?code=c_down&state=${encodeURIComponent(stDowngrade)}`,
        { headers: { Cookie: `wm_session=${owner.sessionToken}` } }
      ),
      ctx.env
    );
    expect(cbDowngrade.status).toBe(409);

    const afterTokenRow = await ctx.env.DB.prepare(
      `SELECT encrypted_access_token, granted_scopes_json, status FROM cloudflare_accounts WHERE id = ?`
    )
      .bind(createdAcctId)
      .first<{ encrypted_access_token: string; granted_scopes_json: string; status: string }>();
    expect(afterTokenRow?.status).toBe('connected');
    expect(afterTokenRow?.encrypted_access_token).toBe(beforeTokenRow?.encrypted_access_token);
    expect(afterTokenRow?.granted_scopes_json).toBe(beforeTokenRow?.granted_scopes_json);

    // 4. Legacy /accounts/oauth/callback omitted scope -> omitted_identical_inferred on new account
    state.includeExchangeScope = false;
    state.nextExchangeScope = undefined;
    const stOmitted = await startAccountsOAuth({ selectAccounts: false });
    const cbOmitted = await ctx.app.fetch(
      new Request(
        `https://test.worker-manager.local/api/accounts/oauth/callback?code=c_omit&state=${encodeURIComponent(stOmitted)}`,
        { headers: { Cookie: `wm_session=${owner.sessionToken}` } }
      ),
      ctx.env
    );
    expect(cbOmitted.status).toBe(200);
    const acctTwoRow = await ctx.env.DB.prepare(
      `SELECT scope_grant_status, status_message FROM cloudflare_accounts WHERE organization_id = ? AND cf_account_id = ?`
    )
      .bind(owner.user.organizationId, acctTwo)
      .first<{ scope_grant_status: string; status_message: string }>();
    expect(acctTwoRow?.scope_grant_status).toBe('omitted_identical_inferred');
    expect(acctTwoRow?.status_message).toContain('omitted scope');
  });

  it('token refresh handles omitted, partial, empty/invalid scope responses consistently across /integrations/cloudflare/refresh, performOAuthTokenRefresh, and quick-connect', async () => {
    const acctOne = 'c'.repeat(32);
    const { ctx, state } = createOAuthMockEnv({
      accounts: [{ id: acctOne, name: 'Refresh Edge', type: 'standard' }],
      initialScope: 'account-settings.read memberships.read user-details.read',
      hasScopeOnExchange: true,
    });
    const owner = await registerTestUser(ctx.app, ctx.env, { email: 'refresh-owner@example.com' });
    const sameOrgOther = await addOrgMember(ctx, owner.user.organizationId, 'refresh-colleague@example.com', 'org_admin');

    // Request 4 scopes, get 3 back -> partial connection (missing dns.read)
    const connectRes = await ctx.app.fetch(
      new Request(
        'https://test.worker-manager.local/api/integrations/cloudflare/connect?mode=json&scopes=account-settings.read,memberships.read,user-details.read,dns.read',
        { headers: { Cookie: `wm_session=${owner.sessionToken}` } }
      ),
      ctx.env
    );
    const tx = extractTxCookieHeader(connectRes);
    const { url } = (await connectRes.json()) as { url: string };
    const oauthState = new URL(url).searchParams.get('state')!;
    const cbRes = await ctx.app.fetch(
      new Request(
        `https://test.worker-manager.local/api/integrations/cloudflare/callback?code=c_init&state=${encodeURIComponent(oauthState)}`,
        { headers: { Cookie: tx } }
      ),
      ctx.env
    );
    expect(cbRes.status).toBe(200);

    const statusJson = (await (
      await ctx.app.fetch(
        new Request('https://test.worker-manager.local/api/integrations/cloudflare/status', {
          headers: { Cookie: `wm_session=${owner.sessionToken}` },
        }),
        ctx.env
      )
    ).json()) as { activeConnection: { id: string } };
    const connId = statusJson.activeConnection.id;

    // Cross-tenant/ownership blocked on /refresh
    const forbiddenRefresh = await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/integrations/cloudflare/refresh', {
        method: 'POST',
        headers: {
          Cookie: `wm_session=${sameOrgOther.sessionToken}`,
          'X-CSRF-Token': sameOrgOther.csrfToken,
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({ connectionId: connId }),
      }),
      ctx.env
    );
    expect(forbiddenRefresh.status).toBe(404);

    // 1. /refresh with omitted `scope` preserves prior granted 3 scopes AND preserves missing dns.read
    state.includeRefreshScope = false;
    state.nextRefreshScope = undefined;
    const refreshOmitted = await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/integrations/cloudflare/refresh', {
        method: 'POST',
        headers: {
          Cookie: `wm_session=${owner.sessionToken}`,
          'X-CSRF-Token': owner.csrfToken,
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({ connectionId: connId }),
      }),
      ctx.env
    );
    expect(refreshOmitted.status).toBe(200);
    const refreshOmittedJson = (await refreshOmitted.json()) as {
      connection: {
        grantedScopes: string[];
        missingRequestedScopes: string[];
        scopeGrantStatus: string;
        scopeConfirmedByProvider: boolean;
        needsUserAttention: boolean;
      };
    };
    expect(refreshOmittedJson.connection.grantedScopes).toEqual([
      'account-settings.read',
      'memberships.read',
      'user-details.read',
    ]);
    expect(refreshOmittedJson.connection.missingRequestedScopes).toEqual(['dns.read']);
    expect(refreshOmittedJson.connection.scopeGrantStatus).toBe('omitted_identical_inferred');
    expect(refreshOmittedJson.connection.scopeConfirmedByProvider).toBe(false);
    expect(refreshOmittedJson.connection.needsUserAttention).toBe(true);

    // 2. performOAuthTokenRefresh via resolveAccountToken with partial subset shrinks grantedScopes accurately
    await ctx.env.DB.prepare(
      `UPDATE cloudflare_accounts SET token_expires_at = ? WHERE organization_id = ?`
    )
      .bind(new Date(Date.now() - 60_000).toISOString(), owner.user.organizationId)
      .run();
    const acctRowBeforeRefresh = await ctx.env.DB.prepare(
      `SELECT * FROM cloudflare_accounts WHERE organization_id = ?`
    )
      .bind(owner.user.organizationId)
      .first<CloudflareAccountRow>();

    state.includeRefreshScope = true;
    state.nextRefreshScope = 'account-settings.read memberships.read'; // drops user-details.read too
    const resolvedAccess = await resolveAccountToken(ctx.env, acctRowBeforeRefresh!);
    expect(resolvedAccess).toBe(state.lastAccessToken);

    const acctAfterPartial = await ctx.env.DB.prepare(
      `SELECT granted_scopes_json, missing_scopes_json, scope_grant_status FROM cloudflare_accounts WHERE id = ?`
    )
      .bind(acctRowBeforeRefresh!.id)
      .first<{ granted_scopes_json: string; missing_scopes_json: string; scope_grant_status: string }>();
    expect(JSON.parse(acctAfterPartial!.granted_scopes_json)).toEqual([
      'account-settings.read',
      'memberships.read',
    ]);
    expect(JSON.parse(acctAfterPartial!.missing_scopes_json).sort()).toEqual([
      'dns.read',
      'user-details.read',
    ]);
    expect(acctAfterPartial!.scope_grant_status).toBe('provider_confirmed_partial');

    // 3. quick-connect refresh with omitted scope retains partial scopes & missing scopes
    state.includeRefreshScope = false;
    state.nextRefreshScope = undefined;
    const qcOmitRes = await ctx.app.fetch(
      new Request(`https://test.worker-manager.local/api/accounts/${acctRowBeforeRefresh!.id}/quick-connect`, {
        method: 'POST',
        headers: {
          Cookie: `wm_session=${owner.sessionToken}`,
          'X-CSRF-Token': owner.csrfToken,
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({ mode: 'refresh' }),
      }),
      ctx.env
    );
    expect(qcOmitRes.status).toBe(200);
    const qcOmitJson = (await qcOmitRes.json()) as {
      account: {
        grantedScopes: string[];
        missingRequestedScopes: string[];
        scopeGrantStatus: string;
        scopeConfirmedByProvider: boolean;
      };
    };
    expect(qcOmitJson.account.grantedScopes).toEqual(['account-settings.read', 'memberships.read']);
    expect([...qcOmitJson.account.missingRequestedScopes].sort()).toEqual(['dns.read', 'user-details.read']);
    expect(qcOmitJson.account.scopeGrantStatus).toBe('omitted_identical_inferred');
    expect(qcOmitJson.account.scopeConfirmedByProvider).toBe(false);

    // 4. Refresh returning explicit empty scope fails closed (422), wipes tokens, sets status='error'
    state.includeRefreshScope = true;
    state.nextRefreshScope = '';
    const refreshEmptyRes = await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/integrations/cloudflare/refresh', {
        method: 'POST',
        headers: {
          Cookie: `wm_session=${owner.sessionToken}`,
          'X-CSRF-Token': owner.csrfToken,
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({ connectionId: connId }),
      }),
      ctx.env
    );
    expect(refreshEmptyRes.status).toBe(422);
    const refreshEmptyJson = (await refreshEmptyRes.json()) as { code: string };
    expect(refreshEmptyJson.code).toBe('INVALID_REFRESH_SCOPE');

    const failedConn = await ctx.env.DB.prepare(
      `SELECT status, granted_scopes_json, encrypted_access_token, encrypted_refresh_token FROM cloudflare_oauth_connections WHERE id = ?`
    )
      .bind(connId)
      .first<{
        status: string;
        granted_scopes_json: string;
        encrypted_access_token: string | null;
        encrypted_refresh_token: string | null;
      }>();
    expect(failedConn?.status).toBe('error');
    expect(JSON.parse(failedConn!.granted_scopes_json)).toEqual([]);
    expect(failedConn?.encrypted_access_token).toBeNull();
    expect(failedConn?.encrypted_refresh_token).toBeNull();

    const failedAcct = await ctx.env.DB.prepare(
      `SELECT * FROM cloudflare_accounts WHERE id = ?`
    )
      .bind(acctRowBeforeRefresh!.id)
      .first<CloudflareAccountRow>();
    expect(failedAcct?.status).toBe('error');
    expect(failedAcct?.scope_grant_status).toBe('explicit_empty_unconfirmed');
    expect(JSON.parse(failedAcct!.granted_scopes_json!)).toEqual([]);
    expect(failedAcct?.encrypted_access_token).toBeNull();
    await expect(resolveAccountToken(ctx.env, failedAcct!)).rejects.toThrow(
      /explicit empty scope field|Reauthorization required/i
    );

    // Verify zero secret leakage in audit_logs across all test runs in this org
    const auditLogs = await ctx.env.DB.prepare(
      `SELECT details_json FROM audit_logs WHERE organization_id = ?`
    )
      .bind(owner.user.organizationId)
      .all<{ details_json: string }>();
    const combinedAudit = auditLogs.results.map((r) => r.details_json).join('\n');
    expect(combinedAudit).not.toContain('cfat_secret_');
    expect(combinedAudit).not.toContain('cfrt_secret_');
  });

  it('reauthorization allows intentional scope reduction driven by updated saved D1 config and direct refresh fails closed on empty scope', async () => {
    const { ctx, state } = createOAuthMockEnv({
      initialScope: 'account-settings.read memberships.read user-details.read dns.read',
      hasScopeOnExchange: true,
    });
    const owner = await registerTestUser(ctx.app, ctx.env, { email: 'reauth-reduce@example.com' });

    await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/integrations/cloudflare/permissions/config', {
        method: 'PUT',
        headers: {
          Cookie: `wm_session=${owner.sessionToken}`,
          'X-CSRF-Token': owner.csrfToken,
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({
          activeProfileIds: [],
          customProfileIds: [],
          selectedGroups: [],
          includedScopes: [
            'account-settings.read',
            'memberships.read',
            'user-details.read',
            'dns.read',
          ],
          excludedScopes: [],
        }),
      }),
      ctx.env
    );

    const initConnect = await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/integrations/cloudflare/connect?mode=json', {
        headers: { Cookie: `wm_session=${owner.sessionToken}` },
      }),
      ctx.env
    );
    const tx1 = extractTxCookieHeader(initConnect);
    const state1 = new URL(((await initConnect.json()) as { url: string }).url).searchParams.get('state')!;
    const cb1 = await ctx.app.fetch(
      new Request(
        `https://test.worker-manager.local/api/integrations/cloudflare/callback?code=c_init&state=${encodeURIComponent(state1)}`,
        { headers: { Cookie: tx1 } }
      ),
      ctx.env
    );
    expect(cb1.status).toBe(200);

    const connId = (
      (await (
        await ctx.app.fetch(
          new Request('https://test.worker-manager.local/api/integrations/cloudflare/status', {
            headers: { Cookie: `wm_session=${owner.sessionToken}` },
          }),
          ctx.env
        )
      ).json()) as { activeConnection: { id: string } }
    ).activeConnection.id;

    // Reduce saved D1 config to 3 scopes and run intent=reauthorize
    await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/integrations/cloudflare/permissions/config', {
        method: 'PUT',
        headers: {
          Cookie: `wm_session=${owner.sessionToken}`,
          'X-CSRF-Token': owner.csrfToken,
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({
          activeProfileIds: [],
          customProfileIds: [],
          selectedGroups: [],
          includedScopes: ['account-settings.read', 'memberships.read', 'user-details.read'],
          excludedScopes: [],
        }),
      }),
      ctx.env
    );

    const reauthStart = await ctx.app.fetch(
      new Request(
        `https://test.worker-manager.local/api/integrations/cloudflare/connect?mode=json&connectionId=${encodeURIComponent(connId)}&intent=reauthorize`,
        { headers: { Cookie: `wm_session=${owner.sessionToken}` } }
      ),
      ctx.env
    );
    const tx2 = extractTxCookieHeader(reauthStart);
    const state2 = new URL(((await reauthStart.json()) as { url: string }).url).searchParams.get('state')!;

    state.includeExchangeScope = true;
    state.nextExchangeScope = 'account-settings.read memberships.read user-details.read';
    const cb2 = await ctx.app.fetch(
      new Request(
        `https://test.worker-manager.local/api/integrations/cloudflare/callback?code=c_reauth&state=${encodeURIComponent(state2)}`,
        { headers: { Cookie: tx2 } }
      ),
      ctx.env
    );
    expect(cb2.status).toBe(200);

    const statusAfterReauth = (await (
      await ctx.app.fetch(
        new Request('https://test.worker-manager.local/api/integrations/cloudflare/status', {
          headers: { Cookie: `wm_session=${owner.sessionToken}` },
        }),
        ctx.env
      )
    ).json()) as { activeConnection: Record<string, unknown> };
    expect(statusAfterReauth.activeConnection.status).toBe('connected');
    expect(statusAfterReauth.activeConnection.grantedScopes).toEqual([
      'account-settings.read',
      'memberships.read',
      'user-details.read',
    ]);
    expect(statusAfterReauth.activeConnection.missingRequestedScopes).toEqual([]);
    expect(statusAfterReauth.activeConnection.scopeGrantStatus).toBe('provider_confirmed_full');

    // Direct performOAuthTokenRefresh via resolveAccountToken fails closed when refresh returns invalid/non-canonical scope
    await ctx.env.DB.prepare(
      `UPDATE cloudflare_accounts SET token_expires_at = ? WHERE organization_id = ?`
    )
      .bind(new Date(Date.now() - 60_000).toISOString(), owner.user.organizationId)
      .run();
    const expiringAcct = await ctx.env.DB.prepare(
      `SELECT * FROM cloudflare_accounts WHERE organization_id = ?`
    )
      .bind(owner.user.organizationId)
      .first<CloudflareAccountRow>();

    state.includeRefreshScope = true;
    state.nextRefreshScope = 'openid profile invalid_scope';
    await expect(resolveAccountToken(ctx.env, expiringAcct!)).rejects.toThrow(/no valid canonical permission scopes/i);

    const brokenConn = await ctx.env.DB.prepare(
      `SELECT status, granted_scopes_json, encrypted_access_token FROM cloudflare_oauth_connections WHERE id = ?`
    )
      .bind(connId)
      .first<{ status: string; granted_scopes_json: string; encrypted_access_token: string | null }>();
    expect(brokenConn?.status).toBe('error');
    expect(JSON.parse(brokenConn!.granted_scopes_json)).toEqual([]);
    expect(brokenConn?.encrypted_access_token).toBeNull();
  });
});

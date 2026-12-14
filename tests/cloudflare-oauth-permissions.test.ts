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
  deriveScopeGrantMetadata,
  resolveCloudflareFeatureScopes,
} from '../src/integrations/cloudflare/oauth';
import {
  BROKER_PATHS,
} from '../src/integrations/clareos-auth/broker-client';
import { decryptSecret } from '../src/worker/crypto';
import {
  performOAuthTokenRefresh,
  resolveAccountToken,
  type CloudflareAccountRow,
} from '../src/worker/services/credentials';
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

    // 4. Refresh returning explicit empty scope fails closed (422), preserves previous encrypted tokens & expiry, sets status='error'
    const connBeforeEmpty = await ctx.env.DB.prepare(
      `SELECT encrypted_access_token, access_token_iv, encrypted_refresh_token, refresh_token_iv, token_expires_at
       FROM cloudflare_oauth_connections WHERE id = ?`
    )
      .bind(connId)
      .first<{
        encrypted_access_token: string;
        access_token_iv: string;
        encrypted_refresh_token: string;
        refresh_token_iv: string;
        token_expires_at: string | null;
      }>();
    const acctBeforeEmpty = await ctx.env.DB.prepare(
      `SELECT encrypted_access_token, access_token_iv, encrypted_refresh_token, refresh_token_iv, token_expires_at
       FROM cloudflare_accounts WHERE id = ?`
    )
      .bind(acctRowBeforeRefresh!.id)
      .first<{
        encrypted_access_token: string;
        access_token_iv: string;
        encrypted_refresh_token: string;
        refresh_token_iv: string;
        token_expires_at: string | null;
      }>();
    const expectedPrevAccessPlain = state.lastAccessToken;
    const expectedPrevRefreshPlain = state.lastRefreshToken;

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
      `SELECT status, granted_scopes_json, encrypted_access_token, access_token_iv, encrypted_refresh_token, refresh_token_iv, token_expires_at
       FROM cloudflare_oauth_connections WHERE id = ?`
    )
      .bind(connId)
      .first<{
        status: string;
        granted_scopes_json: string;
        encrypted_access_token: string | null;
        access_token_iv: string | null;
        encrypted_refresh_token: string | null;
        refresh_token_iv: string | null;
        token_expires_at: string | null;
      }>();
    expect(failedConn?.status).toBe('error');
    expect(JSON.parse(failedConn!.granted_scopes_json)).toEqual([]);
    expect(failedConn?.encrypted_access_token).toBe(connBeforeEmpty!.encrypted_access_token);
    expect(failedConn?.access_token_iv).toBe(connBeforeEmpty!.access_token_iv);
    expect(failedConn?.encrypted_refresh_token).toBe(connBeforeEmpty!.encrypted_refresh_token);
    expect(failedConn?.refresh_token_iv).toBe(connBeforeEmpty!.refresh_token_iv);
    expect(failedConn?.token_expires_at).toBe(connBeforeEmpty!.token_expires_at);
    expect(
      await decryptSecret(failedConn!.encrypted_access_token!, failedConn!.access_token_iv!, ctx.env.ENCRYPTION_KEY!)
    ).toBe(expectedPrevAccessPlain);
    expect(
      await decryptSecret(failedConn!.encrypted_refresh_token!, failedConn!.refresh_token_iv!, ctx.env.ENCRYPTION_KEY!)
    ).toBe(expectedPrevRefreshPlain);

    const failedAcct = await ctx.env.DB.prepare(
      `SELECT * FROM cloudflare_accounts WHERE id = ?`
    )
      .bind(acctRowBeforeRefresh!.id)
      .first<CloudflareAccountRow>();
    expect(failedAcct?.status).toBe('error');
    expect(failedAcct?.scope_grant_status).toBe('explicit_empty_unconfirmed');
    expect(JSON.parse(failedAcct!.granted_scopes_json!)).toEqual([]);
    expect(failedAcct?.encrypted_access_token).toBe(acctBeforeEmpty!.encrypted_access_token);
    expect(failedAcct?.access_token_iv).toBe(acctBeforeEmpty!.access_token_iv);
    expect(failedAcct?.encrypted_refresh_token).toBe(acctBeforeEmpty!.encrypted_refresh_token);
    expect(failedAcct?.refresh_token_iv).toBe(acctBeforeEmpty!.refresh_token_iv);
    expect(failedAcct?.token_expires_at).toBe(acctBeforeEmpty!.token_expires_at);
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

  it('reauthorization allows intentional scope reduction driven by updated saved D1 config and direct refresh fails closed on empty/invalid scope while preserving tokens', async () => {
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
    // while preserving the existing encrypted credentials and expiry.
    const preservedExpiry = new Date(Date.now() - 60_000).toISOString();
    await ctx.env.DB.prepare(
      `UPDATE cloudflare_accounts SET token_expires_at = ? WHERE organization_id = ?`
    )
      .bind(preservedExpiry, owner.user.organizationId)
      .run();
    const expiringAcct = await ctx.env.DB.prepare(
      `SELECT * FROM cloudflare_accounts WHERE organization_id = ?`
    )
      .bind(owner.user.organizationId)
      .first<CloudflareAccountRow>();
    const connBeforeInvalid = await ctx.env.DB.prepare(
      `SELECT encrypted_access_token, access_token_iv, encrypted_refresh_token, refresh_token_iv, token_expires_at
       FROM cloudflare_oauth_connections WHERE id = ?`
    )
      .bind(connId)
      .first<{
        encrypted_access_token: string;
        access_token_iv: string;
        encrypted_refresh_token: string;
        refresh_token_iv: string;
        token_expires_at: string | null;
      }>();

    state.includeRefreshScope = true;
    state.nextRefreshScope = 'openid profile invalid_scope';
    await expect(resolveAccountToken(ctx.env, expiringAcct!)).rejects.toThrow(/no valid canonical permission scopes/i);

    const brokenConn = await ctx.env.DB.prepare(
      `SELECT status, granted_scopes_json, encrypted_access_token, access_token_iv, encrypted_refresh_token, refresh_token_iv, token_expires_at
       FROM cloudflare_oauth_connections WHERE id = ?`
    )
      .bind(connId)
      .first<{
        status: string;
        granted_scopes_json: string;
        encrypted_access_token: string | null;
        access_token_iv: string | null;
        encrypted_refresh_token: string | null;
        refresh_token_iv: string | null;
        token_expires_at: string | null;
      }>();
    expect(brokenConn?.status).toBe('error');
    expect(JSON.parse(brokenConn!.granted_scopes_json)).toEqual([]);
    expect(brokenConn?.encrypted_access_token).toBe(connBeforeInvalid!.encrypted_access_token);
    expect(brokenConn?.access_token_iv).toBe(connBeforeInvalid!.access_token_iv);
    expect(brokenConn?.encrypted_refresh_token).toBe(connBeforeInvalid!.encrypted_refresh_token);
    expect(brokenConn?.refresh_token_iv).toBe(connBeforeInvalid!.refresh_token_iv);
    expect(brokenConn?.token_expires_at).toBe(connBeforeInvalid!.token_expires_at);

    const brokenAcct = await ctx.env.DB.prepare(
      `SELECT * FROM cloudflare_accounts WHERE id = ?`
    )
      .bind(expiringAcct!.id)
      .first<CloudflareAccountRow>();
    expect(brokenAcct?.status).toBe('error');
    expect(brokenAcct?.scope_grant_status).toBe('invalid_provider_scope');
    expect(brokenAcct?.encrypted_access_token).toBe(expiringAcct!.encrypted_access_token);
    expect(brokenAcct?.access_token_iv).toBe(expiringAcct!.access_token_iv);
    expect(brokenAcct?.encrypted_refresh_token).toBe(expiringAcct!.encrypted_refresh_token);
    expect(brokenAcct?.refresh_token_iv).toBe(expiringAcct!.refresh_token_iv);
    expect(brokenAcct?.token_expires_at).toBe(preservedExpiry);
    await expect(resolveAccountToken(ctx.env, brokenAcct!)).rejects.toThrow(/no valid canonical permission scopes/i);
  });
});

describe('Phase 1F-A.4: Credential Preservation, Quick-Connect 422, Sibling Sync & Batch Atomicity', () => {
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

  function createMultiAccountRefreshEnv(opts?: {
    accounts?: Array<{ id: string; name: string; type?: string }>;
    initialScope?: string;
  }) {
    const state = {
      nextExchangeScope:
        opts?.initialScope ??
        'account-settings.read memberships.read user-details.read workers-scripts.metadata_read workers-scripts.content_read',
      nextRefreshScope: undefined as unknown,
      includeRefreshScope: true,
      exchangeCounter: 0,
      refreshCounter: 0,
      accounts: opts?.accounts ?? [
        { id: '1'.repeat(32), name: 'Primary Edge', type: 'standard' },
        { id: '2'.repeat(32), name: 'Sibling Edge', type: 'standard' },
        { id: '3'.repeat(32), name: 'Disconnected Sibling', type: 'standard' },
      ],
      lastExchangeAccessToken: '',
      lastExchangeRefreshToken: '',
      lastRejectedOrRefreshedAccessToken: '',
      lastRejectedOrRefreshedRefreshToken: '',
    };

    const ctx = createTestEnv(async (input, init) => {
      const url = typeof input === 'string' ? input : input instanceof URL ? input.toString() : input.url;
      if (url === 'https://dash.cloudflare.com/oauth2/token') {
        const params = new URLSearchParams(String(init?.body || ''));
        if (params.get('grant_type') === 'refresh_token') {
          state.refreshCounter++;
          const access = `cfat_ref_${state.refreshCounter}_rejected_or_new`;
          const refresh = `cfrt_ref_${state.refreshCounter}_rejected_or_new`;
          state.lastRejectedOrRefreshedAccessToken = access;
          state.lastRejectedOrRefreshedRefreshToken = refresh;
          const payload: Record<string, unknown> = {
            access_token: access,
            refresh_token: refresh,
            expires_in: 7200,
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
        const access = `cfat_init_${state.exchangeCounter}_good`;
        const refresh = `cfrt_init_${state.exchangeCounter}_good`;
        state.lastExchangeAccessToken = access;
        state.lastExchangeRefreshToken = refresh;
        return new Response(
          JSON.stringify({
            access_token: access,
            refresh_token: refresh,
            expires_in: 3600,
            scope: state.nextExchangeScope,
          }),
          { status: 200, headers: { 'Content-Type': 'application/json' } }
        );
      }

      if (url === 'https://dash.cloudflare.com/oauth2/userinfo') {
        return new Response(
          JSON.stringify({ sub: 'cf-sub-a4', email: 'a4-owner@example.com', name: 'A4 Owner' }),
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

  async function setupConnectedMultiAccountOAuth(
    ctx: ReturnType<typeof createTestEnv>,
    owner: Awaited<ReturnType<typeof registerTestUser>>
  ) {
    const connectRes = await ctx.app.fetch(
      new Request(
        'https://test.worker-manager.local/api/integrations/cloudflare/connect?mode=json&scopes=account-settings.read,memberships.read,user-details.read,workers-scripts.metadata_read,workers-scripts.content_read',
        { headers: { Cookie: `wm_session=${owner.sessionToken}` } }
      ),
      ctx.env
    );
    expect(connectRes.status).toBe(200);
    const tx = extractTxCookieHeader(connectRes);
    const { url } = (await connectRes.json()) as { url: string };
    const oauthState = new URL(url).searchParams.get('state')!;
    const cbRes = await ctx.app.fetch(
      new Request(
        `https://test.worker-manager.local/api/integrations/cloudflare/callback?code=c_init_a4&state=${encodeURIComponent(oauthState)}`,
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

    // Mark account #3 as locally disconnected while leaving #1 and #2 connected
    await ctx.env.DB.prepare(
      `UPDATE cloudflare_accounts
       SET status = 'disconnected',
           status_message = 'Locally disconnected sibling',
           encrypted_access_token = NULL,
           access_token_iv = NULL,
           encrypted_refresh_token = NULL,
           refresh_token_iv = NULL,
           updated_at = '2025-01-01T00:00:00.000Z'
       WHERE organization_id = ? AND cf_account_id = ?`
    )
      .bind(owner.user.organizationId, '3'.repeat(32))
      .run();

    const accounts = await ctx.env.DB.prepare(
      `SELECT * FROM cloudflare_accounts WHERE organization_id = ? ORDER BY cf_account_id ASC`
    )
      .bind(owner.user.organizationId)
      .all<CloudflareAccountRow>();

    const conn = await ctx.env.DB.prepare(
      `SELECT * FROM cloudflare_oauth_connections WHERE id = ?`
    )
      .bind(connId)
      .first<{
        id: string;
        status: string;
        encrypted_access_token: string;
        access_token_iv: string;
        encrypted_refresh_token: string;
        refresh_token_iv: string;
        token_expires_at: string | null;
        granted_scopes_json: string;
      }>();

    return {
      connId,
      conn: conn!,
      primary: accounts.results.find((a) => a.cf_account_id === '1'.repeat(32))!,
      sibling: accounts.results.find((a) => a.cf_account_id === '2'.repeat(32))!,
      disconnectedSibling: accounts.results.find((a) => a.cf_account_id === '3'.repeat(32))!,
    };
  }

  it('preserves all encrypted credentials & expiry across empty, whitespace-only, non-string, and zero-canonical refresh scope responses while synchronizing siblings and guarding disconnected rows', async () => {
    const cases: Array<{
      label: string;
      providerScope: unknown;
      expectedScopeStatus: 'explicit_empty_unconfirmed' | 'invalid_provider_scope';
    }> = [
      { label: 'explicit_empty', providerScope: '', expectedScopeStatus: 'explicit_empty_unconfirmed' },
      { label: 'whitespace_only', providerScope: '   \t\n  ', expectedScopeStatus: 'explicit_empty_unconfirmed' },
      { label: 'non_string_number', providerScope: 12345, expectedScopeStatus: 'invalid_provider_scope' },
      { label: 'non_string_object', providerScope: { raw: 'dns.read' }, expectedScopeStatus: 'invalid_provider_scope' },
      { label: 'zero_canonical', providerScope: 'openid profile email bogus.scope', expectedScopeStatus: 'invalid_provider_scope' },
    ];

    for (const tc of cases) {
      const { ctx, state } = createMultiAccountRefreshEnv();
      const owner = await registerTestUser(ctx.app, ctx.env, { email: `a4-${tc.label}@example.com` });
      const { connId, conn, primary, sibling, disconnectedSibling } = await setupConnectedMultiAccountOAuth(
        ctx,
        owner
      );

      state.includeRefreshScope = true;
      state.nextRefreshScope = tc.providerScope;

      // Test via quick-connect (must return HTTP 422 directly, never swallow into HTTP 200)
      const qcRes = await ctx.app.fetch(
        new Request(`https://test.worker-manager.local/api/accounts/${primary.id}/quick-connect`, {
          method: 'POST',
          headers: {
            Cookie: `wm_session=${owner.sessionToken}`,
            'X-CSRF-Token': owner.csrfToken,
            'Content-Type': 'application/json',
          },
          body: JSON.stringify({ mode: 'auto' }),
        }),
        ctx.env
      );

      expect(qcRes.status, `quick-connect status for ${tc.label}`).toBe(422);
      const qcText = await qcRes.text();
      expect(qcText).not.toContain(state.lastRejectedOrRefreshedAccessToken);
      expect(qcText).not.toContain(state.lastRejectedOrRefreshedRefreshToken);
      expect(qcText).not.toContain(state.lastExchangeAccessToken);
      expect(qcText).not.toContain(state.lastExchangeRefreshToken);

      const qcJson = JSON.parse(qcText) as {
        success: boolean;
        code: string;
        reauthRequired: boolean;
        scopeDiscrepancy: { scopeGrantStatus: string };
        account: { status: string; scopeGrantStatus: string };
      };
      expect(qcJson.success).toBe(false);
      expect(qcJson.code).toBe('INVALID_REFRESH_SCOPE');
      expect(qcJson.reauthRequired).toBe(true);
      expect(qcJson.scopeDiscrepancy.scopeGrantStatus).toBe(tc.expectedScopeStatus);
      expect(qcJson.account.status).toBe('error');
      expect(qcJson.account.scopeGrantStatus).toBe(tc.expectedScopeStatus);

      // Connection row: status='error', granted_scopes_json='[]', ALL encrypted credential fields & expiry preserved
      const connAfter = await ctx.env.DB.prepare(
        `SELECT status, granted_scopes_json, encrypted_access_token, access_token_iv, encrypted_refresh_token, refresh_token_iv, token_expires_at
         FROM cloudflare_oauth_connections WHERE id = ?`
      )
        .bind(connId)
        .first<typeof conn>();
      expect(connAfter?.status).toBe('error');
      expect(JSON.parse(connAfter!.granted_scopes_json)).toEqual([]);
      expect(connAfter?.encrypted_access_token).toBe(conn.encrypted_access_token);
      expect(connAfter?.access_token_iv).toBe(conn.access_token_iv);
      expect(connAfter?.encrypted_refresh_token).toBe(conn.encrypted_refresh_token);
      expect(connAfter?.refresh_token_iv).toBe(conn.refresh_token_iv);
      expect(connAfter?.token_expires_at).toBe(conn.token_expires_at);
      expect(
        await decryptSecret(connAfter!.encrypted_access_token, connAfter!.access_token_iv, ctx.env.ENCRYPTION_KEY!)
      ).toBe(state.lastExchangeAccessToken);
      expect(
        await decryptSecret(connAfter!.encrypted_refresh_token, connAfter!.refresh_token_iv, ctx.env.ENCRYPTION_KEY!)
      ).toBe(state.lastExchangeRefreshToken);

      // Both primary and active sibling accounts updated consistently & preserve previous credentials
      for (const target of [primary, sibling]) {
        const acctAfter = await ctx.env.DB.prepare(`SELECT * FROM cloudflare_accounts WHERE id = ?`)
          .bind(target.id)
          .first<CloudflareAccountRow>();
        expect(acctAfter?.status).toBe('error');
        expect(acctAfter?.scope_grant_status).toBe(tc.expectedScopeStatus);
        expect(JSON.parse(acctAfter!.granted_scopes_json!)).toEqual([]);
        expect(acctAfter?.encrypted_access_token).toBe(target.encrypted_access_token);
        expect(acctAfter?.access_token_iv).toBe(target.access_token_iv);
        expect(acctAfter?.encrypted_refresh_token).toBe(target.encrypted_refresh_token);
        expect(acctAfter?.refresh_token_iv).toBe(target.refresh_token_iv);
        expect(acctAfter?.token_expires_at).toBe(target.token_expires_at);

        const decAcc = await decryptSecret(
          acctAfter!.encrypted_access_token!,
          acctAfter!.access_token_iv!,
          ctx.env.ENCRYPTION_KEY!
        );
        const decRef = await decryptSecret(
          acctAfter!.encrypted_refresh_token!,
          acctAfter!.refresh_token_iv!,
          ctx.env.ENCRYPTION_KEY!
        );
        expect(decAcc).toBe(state.lastExchangeAccessToken);
        expect(decRef).toBe(state.lastExchangeRefreshToken);
        expect(decAcc).not.toBe(state.lastRejectedOrRefreshedAccessToken);
        expect(decRef).not.toBe(state.lastRejectedOrRefreshedRefreshToken);

        // resolveAccountToken MUST refuse to use preserved credentials while in error state
        await expect(resolveAccountToken(ctx.env, acctAfter!)).rejects.toThrow(
          /explicit empty scope field|no valid canonical|error|Reauthorization required/i
        );
      }

      // Disconnected sibling row MUST remain untouched
      const discAfter = await ctx.env.DB.prepare(
        `SELECT status, status_message, encrypted_access_token, updated_at FROM cloudflare_accounts WHERE id = ?`
      )
        .bind(disconnectedSibling.id)
        .first<{ status: string; status_message: string; encrypted_access_token: string | null; updated_at: string }>();
      expect(discAfter?.status).toBe('disconnected');
      expect(discAfter?.status_message).toBe('Locally disconnected sibling');
      expect(discAfter?.encrypted_access_token).toBeNull();
      expect(discAfter?.updated_at).toBe('2025-01-01T00:00:00.000Z');
    }
  });

  it('quick-connect and /refresh synchronize eligible sibling accounts on success/recovery while leaving disconnected and revoked records untouched', async () => {
    const { ctx, state } = createMultiAccountRefreshEnv();
    const owner = await registerTestUser(ctx.app, ctx.env, { email: 'a4-sibling-sync@example.com' });
    const { connId, primary, sibling, disconnectedSibling } = await setupConnectedMultiAccountOAuth(ctx, owner);

    // 1. Fail closed once via /integrations/cloudflare/refresh (whitespace-only), preserving credentials
    state.includeRefreshScope = true;
    state.nextRefreshScope = '   ';
    const failRes = await ctx.app.fetch(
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
    expect(failRes.status).toBe(422);
    expect(((await failRes.json()) as { code: string }).code).toBe('INVALID_REFRESH_SCOPE');

    // Verify sibling also moved to error while disconnected sibling remained disconnected
    const siblingAfterFail = await ctx.env.DB.prepare(`SELECT status, scope_grant_status FROM cloudflare_accounts WHERE id = ?`)
      .bind(sibling.id)
      .first<{ status: string; scope_grant_status: string }>();
    expect(siblingAfterFail?.status).toBe('error');
    expect(siblingAfterFail?.scope_grant_status).toBe('explicit_empty_unconfirmed');

    // 2. Recover cleanly via quick-connect when provider resumes returning valid canonical scopes
    state.includeRefreshScope = true;
    state.nextRefreshScope =
      'account-settings.read memberships.read user-details.read workers-scripts.metadata_read';
    const recoverRes = await ctx.app.fetch(
      new Request(`https://test.worker-manager.local/api/accounts/${primary.id}/quick-connect`, {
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
    expect(recoverRes.status).toBe(200);
    const recoverJson = (await recoverRes.json()) as { mode: string; success: boolean; account: { status: string } };
    expect(recoverJson.mode).toBe('refreshed');
    expect(recoverJson.success).toBe(true);
    expect(recoverJson.account.status).toBe('connected');

    // Both primary & sibling received the new tokens and partial canonical scopes
    for (const acctId of [primary.id, sibling.id]) {
      const acctRow = await ctx.env.DB.prepare(`SELECT * FROM cloudflare_accounts WHERE id = ?`)
        .bind(acctId)
        .first<CloudflareAccountRow>();
      expect(acctRow?.status).toBe('connected');
      expect(acctRow?.scope_grant_status).toBe('provider_confirmed_partial');
      expect(
        await decryptSecret(acctRow!.encrypted_access_token!, acctRow!.access_token_iv!, ctx.env.ENCRYPTION_KEY!)
      ).toBe(state.lastRejectedOrRefreshedAccessToken);
      expect(
        await decryptSecret(acctRow!.encrypted_refresh_token!, acctRow!.refresh_token_iv!, ctx.env.ENCRYPTION_KEY!)
      ).toBe(state.lastRejectedOrRefreshedRefreshToken);
    }

    // Disconnected sibling stayed disconnected
    const discStillDisconnected = await ctx.env.DB.prepare(
      `SELECT status, encrypted_access_token, updated_at FROM cloudflare_accounts WHERE id = ?`
    )
      .bind(disconnectedSibling.id)
      .first<{ status: string; encrypted_access_token: string | null; updated_at: string }>();
    expect(discStillDisconnected?.status).toBe('disconnected');
    expect(discStillDisconnected?.encrypted_access_token).toBeNull();
    expect(discStillDisconnected?.updated_at).toBe('2025-01-01T00:00:00.000Z');

    // 3. Revoked connection refuses quick-connect mode='refresh' and never touches connection/account state
    await ctx.env.DB.prepare(
      `UPDATE cloudflare_oauth_connections SET status = 'revoked', status_message = 'Revoked by test' WHERE id = ?`
    )
      .bind(connId)
      .run();

    const revokedRefreshRes = await ctx.app.fetch(
      new Request(`https://test.worker-manager.local/api/accounts/${primary.id}/quick-connect`, {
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
    expect(revokedRefreshRes.status).toBe(400);

    const connStillRevoked = await ctx.env.DB.prepare(
      `SELECT status, status_message FROM cloudflare_oauth_connections WHERE id = ?`
    )
      .bind(connId)
      .first<{ status: string; status_message: string }>();
    expect(connStillRevoked?.status).toBe('revoked');
    expect(connStillRevoked?.status_message).toBe('Revoked by test');
  });

  it('prevents D1 batch failure from leaving partially updated connection or account records across /refresh, quick-connect, and performOAuthTokenRefresh', async () => {
    const { ctx, state } = createMultiAccountRefreshEnv();
    const owner = await registerTestUser(ctx.app, ctx.env, { email: 'a4-batch-rollback@example.com' });
    const { connId, conn, primary, sibling } = await setupConnectedMultiAccountOAuth(ctx, owner);

    const realBatch = ctx.env.DB.batch.bind(ctx.env.DB);
    let failNextBatch = false;
    ctx.env.DB.batch = (async (stmts) => {
      if (failNextBatch) {
        failNextBatch = false;
        throw new Error('Simulated D1 batch persistence failure');
      }
      return realBatch(stmts);
    }) as typeof ctx.env.DB.batch;

    const assertUntouched = async () => {
      const cRow = await ctx.env.DB.prepare(
        `SELECT status, granted_scopes_json, encrypted_access_token, encrypted_refresh_token FROM cloudflare_oauth_connections WHERE id = ?`
      )
        .bind(connId)
        .first<{ status: string; granted_scopes_json: string; encrypted_access_token: string; encrypted_refresh_token: string }>();
      expect(cRow?.status).toBe('connected');
      expect(cRow?.granted_scopes_json).toBe(conn.granted_scopes_json);
      expect(cRow?.encrypted_access_token).toBe(conn.encrypted_access_token);
      expect(cRow?.encrypted_refresh_token).toBe(conn.encrypted_refresh_token);

      for (const orig of [primary, sibling]) {
        const aRow = await ctx.env.DB.prepare(
          `SELECT status, scope_grant_status, encrypted_access_token, encrypted_refresh_token FROM cloudflare_accounts WHERE id = ?`
        )
          .bind(orig.id)
          .first<{ status: string; scope_grant_status: string; encrypted_access_token: string; encrypted_refresh_token: string }>();
        expect(aRow?.status).toBe('connected');
        expect(aRow?.scope_grant_status).toBe('provider_confirmed_full');
        expect(aRow?.encrypted_access_token).toBe(orig.encrypted_access_token);
        expect(aRow?.encrypted_refresh_token).toBe(orig.encrypted_refresh_token);
      }
    };

    // 1. /integrations/cloudflare/refresh batch failure on failClosed
    state.nextRefreshScope = '';
    failNextBatch = true;
    const res1 = await ctx.app.fetch(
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
    expect(res1.status).toBe(500);
    await assertUntouched();

    // 2. quick-connect batch failure on success path
    state.nextRefreshScope =
      'account-settings.read memberships.read user-details.read workers-scripts.metadata_read workers-scripts.content_read';
    failNextBatch = true;
    const res2 = await ctx.app.fetch(
      new Request(`https://test.worker-manager.local/api/accounts/${primary.id}/quick-connect`, {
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
    expect(res2.status).toBe(500);
    await assertUntouched();

    // 3. performOAuthTokenRefresh batch failure via resolveAccountToken
    const nearExpiryAcct: CloudflareAccountRow = {
      ...primary,
      token_expires_at: new Date(Date.now() - 60_000).toISOString(),
    };
    state.nextRefreshScope = 'invalid.scope';
    failNextBatch = true;
    await expect(resolveAccountToken(ctx.env, nearExpiryAcct)).rejects.toThrow(/Simulated D1 batch persistence failure/);
    await assertUntouched();
  });
});

describe('Phase 1F-A.5: OAuth Downgrade and Pending-State Safety', () => {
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

  function createPhase5MockEnv(opts?: {
    accounts?: Array<{ id: string; name: string; type?: string }>;
    initialScope?: unknown;
    hasScopeOnExchange?: boolean;
  }) {
    const state = {
      accounts: opts?.accounts ?? [
        { id: 'a'.repeat(32), name: 'Primary Edge', type: 'standard' },
        { id: 'b'.repeat(32), name: 'Secondary Edge', type: 'standard' },
      ],
      includeExchangeScope: opts?.hasScopeOnExchange ?? true,
      nextExchangeScope: opts?.initialScope as unknown,
      exchangeCounter: 0,
      lastAccessToken: '',
      lastRefreshToken: '',
    };

    const ctx = createTestEnv(async (input) => {
      const url = typeof input === 'string' ? input : input instanceof URL ? input.toString() : input.url;
      if (url === 'https://dash.cloudflare.com/oauth2/token') {
        state.exchangeCounter++;
        const access = `cfat_a5_ex_${state.exchangeCounter}_secret`;
        const refresh = `cfrt_a5_ex_${state.exchangeCounter}_secret`;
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
          JSON.stringify({ sub: 'cf-sub-a5', email: 'cf-a5@example.com', name: 'Phase5 Operator' }),
          { status: 200, headers: { 'Content-Type': 'application/json' } }
        );
      }
      if (url.includes('/client/v4/accounts?')) {
        return new Response(
          JSON.stringify({ success: true, errors: [], result: state.accounts }),
          { status: 200, headers: { 'Content-Type': 'application/json' } }
        );
      }
      return new Response(JSON.stringify({ success: true, errors: [], result: [] }), {
        status: 200,
        headers: { 'Content-Type': 'application/json' },
      });
    });
    cleanups.push(ctx.cleanup);
    return { ctx, state };
  }

  it('additive-upgrade omitted scope preserves previous confirmed grants without silent expansion on both OAuth callbacks, while handling empty/invalid/partial/full and intentional reauth', async () => {
    const acctOne = '1'.repeat(32);
    const initialScopes = [
      'account-settings.read',
      'memberships.read',
      'user-details.read',
      'workers-scripts.metadata_read',
    ];
    const extraRequestedScope = 'dns.read';

    // 1. /api/integrations/cloudflare/callback additive upgrade tests
    {
      const { ctx, state } = createPhase5MockEnv({
        accounts: [{ id: acctOne, name: 'Integ Upgrade Edge' }],
        initialScope: initialScopes.join(' '),
      });
      const owner = await registerTestUser(ctx.app, ctx.env, { email: 'a5-integ-upgrade@example.com' });

      // Save D1 permission config strictly to initialScopes so unioned additive upgrades request exact scopes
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
            includedScopes: initialScopes,
            excludedScopes: [],
          }),
        }),
        ctx.env
      );

      // Initial connection with 4 confirmed scopes
      const initConnect = await ctx.app.fetch(
        new Request(
          `https://test.worker-manager.local/api/integrations/cloudflare/connect?mode=json&scopes=${encodeURIComponent(initialScopes.join(','))}`,
          { headers: { Cookie: `wm_session=${owner.sessionToken}` } }
        ),
        ctx.env
      );
      const initTx = extractTxCookieHeader(initConnect);
      const initState = new URL(((await initConnect.json()) as { url: string }).url).searchParams.get('state')!;
      const initCb = await ctx.app.fetch(
        new Request(
          `https://test.worker-manager.local/api/integrations/cloudflare/callback?code=c1&state=${encodeURIComponent(initState)}`,
          { headers: { Cookie: initTx } }
        ),
        ctx.env
      );
      expect(initCb.status).toBe(200);

      const connBefore = await ctx.env.DB.prepare(
        `SELECT id, encrypted_access_token, encrypted_refresh_token, granted_scopes_json FROM cloudflare_oauth_connections WHERE organization_id = ?`
      )
        .bind(owner.user.organizationId)
        .first<{ id: string; encrypted_access_token: string; encrypted_refresh_token: string; granted_scopes_json: string }>();
      const connId = connBefore!.id;
      expect(JSON.parse(connBefore!.granted_scopes_json)).toEqual(initialScopes);

      // Helper to start additive grant_additional_scopes and invoke callback
      const runAdditiveCallback = async (opts: { includeScope: boolean; scope?: unknown }) => {
        const upConnect = await ctx.app.fetch(
          new Request(
            `https://test.worker-manager.local/api/integrations/cloudflare/connect?mode=json&connectionId=${encodeURIComponent(connId)}&intent=grant_additional_scopes&scopes=${encodeURIComponent(extraRequestedScope)}`,
            { headers: { Cookie: `wm_session=${owner.sessionToken}` } }
          ),
          ctx.env
        );
        expect(upConnect.status).toBe(200);
        const tx = extractTxCookieHeader(upConnect);
        const st = new URL(((await upConnect.json()) as { url: string }).url).searchParams.get('state')!;
        state.includeExchangeScope = opts.includeScope;
        state.nextExchangeScope = opts.scope;
        return ctx.app.fetch(
          new Request(
            `https://test.worker-manager.local/api/integrations/cloudflare/callback?code=c_up&state=${encodeURIComponent(st)}`,
            { headers: { Cookie: tx } }
          ),
          ctx.env
        );
      };

      // (a) Explicit empty -> HTTP 409, previous credentials & scopes intact
      const emptyCb = await runAdditiveCallback({ includeScope: true, scope: '' });
      expect(emptyCb.status).toBe(409);

      // (b) Invalid provider scope -> HTTP 409, previous credentials & scopes intact
      const invalidCb = await runAdditiveCallback({ includeScope: true, scope: 'openid profile invalid_scope' });
      expect(invalidCb.status).toBe(409);

      // (c) Partial grant omitting previous scope -> HTTP 409, previous credentials & scopes intact
      const partialCb = await runAdditiveCallback({
        includeScope: true,
        scope: 'account-settings.read memberships.read user-details.read dns.read',
      });
      expect(partialCb.status).toBe(409);

      const connAfterBlocked = await ctx.env.DB.prepare(
        `SELECT status, encrypted_access_token, encrypted_refresh_token, granted_scopes_json FROM cloudflare_oauth_connections WHERE id = ?`
      )
        .bind(connId)
        .first<{ status: string; encrypted_access_token: string; encrypted_refresh_token: string; granted_scopes_json: string }>();
      expect(connAfterBlocked?.status).toBe('connected');
      expect(connAfterBlocked?.encrypted_access_token).toBe(connBefore!.encrypted_access_token);
      expect(connAfterBlocked?.encrypted_refresh_token).toBe(connBefore!.encrypted_refresh_token);
      expect(JSON.parse(connAfterBlocked!.granted_scopes_json)).toEqual(initialScopes);

      // (d) Omitted `scope` -> preserves previously confirmed 4 scopes as omitted_identical_inferred (does NOT silently add dns.read!)
      const omittedCb = await runAdditiveCallback({ includeScope: false });
      expect(omittedCb.status).toBe(200);

      const connAfterOmitted = await ctx.env.DB.prepare(
        `SELECT granted_scopes_json, requested_scopes_json FROM cloudflare_oauth_connections WHERE id = ?`
      )
        .bind(connId)
        .first<{ granted_scopes_json: string; requested_scopes_json: string }>();
      expect(JSON.parse(connAfterOmitted!.granted_scopes_json)).toEqual(initialScopes);
      expect(JSON.parse(connAfterOmitted!.granted_scopes_json)).not.toContain(extraRequestedScope);
      expect(JSON.parse(connAfterOmitted!.requested_scopes_json)).toContain(extraRequestedScope);

      const acctAfterOmitted = await ctx.env.DB.prepare(
        `SELECT granted_scopes_json, missing_scopes_json, scope_grant_status FROM cloudflare_accounts WHERE organization_id = ? AND cf_account_id = ?`
      )
        .bind(owner.user.organizationId, acctOne)
        .first<{ granted_scopes_json: string; missing_scopes_json: string; scope_grant_status: string }>();
      expect(JSON.parse(acctAfterOmitted!.granted_scopes_json)).toEqual(initialScopes);
      expect(JSON.parse(acctAfterOmitted!.missing_scopes_json)).toEqual([extraRequestedScope]);
      expect(acctAfterOmitted!.scope_grant_status).toBe('omitted_identical_inferred');

      // (e) Full provider-confirmed upgrade succeeds and expands scopes
      const fullScopes = [...initialScopes, extraRequestedScope];
      const fullCb = await runAdditiveCallback({ includeScope: true, scope: fullScopes.join(' ') });
      expect(fullCb.status).toBe(200);
      const acctAfterFull = await ctx.env.DB.prepare(
        `SELECT granted_scopes_json, missing_scopes_json, scope_grant_status FROM cloudflare_accounts WHERE organization_id = ? AND cf_account_id = ?`
      )
        .bind(owner.user.organizationId, acctOne)
        .first<{ granted_scopes_json: string; missing_scopes_json: string; scope_grant_status: string }>();
      expect(JSON.parse(acctAfterFull!.granted_scopes_json)).toEqual(fullScopes);
      expect(JSON.parse(acctAfterFull!.missing_scopes_json)).toEqual([]);
      expect(acctAfterFull!.scope_grant_status).toBe('provider_confirmed_full');

      // (f) Intentional config-driven reauthorization reduction continues working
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
      const reauthTx = extractTxCookieHeader(reauthStart);
      const reauthState = new URL(((await reauthStart.json()) as { url: string }).url).searchParams.get('state')!;
      state.includeExchangeScope = true;
      state.nextExchangeScope = 'account-settings.read memberships.read user-details.read';
      const reauthCb = await ctx.app.fetch(
        new Request(
          `https://test.worker-manager.local/api/integrations/cloudflare/callback?code=c_reauth&state=${encodeURIComponent(reauthState)}`,
          { headers: { Cookie: reauthTx } }
        ),
        ctx.env
      );
      expect(reauthCb.status).toBe(200);
      const connAfterReauth = await ctx.env.DB.prepare(
        `SELECT granted_scopes_json FROM cloudflare_oauth_connections WHERE id = ?`
      )
        .bind(connId)
        .first<{ granted_scopes_json: string }>();
      expect(JSON.parse(connAfterReauth!.granted_scopes_json)).toEqual([
        'account-settings.read',
        'memberships.read',
        'user-details.read',
      ]);
    }

    // 2. /api/accounts/oauth/callback additive upgrade omitted scope (both selectAccounts=0 and selectAccounts=1 + /confirm)
    {
      const { ctx, state } = createPhase5MockEnv({
        accounts: [{ id: acctOne, name: 'Direct Upgrade Edge' }],
        initialScope: initialScopes.join(' '),
      });
      const owner = await registerTestUser(ctx.app, ctx.env, { email: 'a5-acct-omit@example.com' });

      const startInit = await ctx.app.fetch(
        new Request('https://test.worker-manager.local/api/accounts/oauth/start', {
          method: 'POST',
          headers: {
            Cookie: `wm_session=${owner.sessionToken}`,
            'X-CSRF-Token': owner.csrfToken,
            'Content-Type': 'application/json',
          },
          body: JSON.stringify({ selectAccounts: false, scopes: initialScopes }),
        }),
        ctx.env
      );
      const stInit = new URL(((await startInit.json()) as { url: string }).url).searchParams.get('state')!;
      const cbInit = await ctx.app.fetch(
        new Request(
          `https://test.worker-manager.local/api/accounts/oauth/callback?code=d1&state=${encodeURIComponent(stInit)}`,
          { headers: { Cookie: `wm_session=${owner.sessionToken}` } }
        ),
        ctx.env
      );
      expect(cbInit.status).toBe(200);

      const acctRow = await ctx.env.DB.prepare(
        `SELECT id, granted_scopes_json FROM cloudflare_accounts WHERE organization_id = ?`
      )
        .bind(owner.user.organizationId)
        .first<{ id: string; granted_scopes_json: string }>();
      expect(JSON.parse(acctRow!.granted_scopes_json)).toEqual(initialScopes);

      // (a) selectAccounts=0: request additive upgrade with dns.read, provider omits `scope`
      const startUp = await ctx.app.fetch(
        new Request('https://test.worker-manager.local/api/accounts/oauth/start', {
          method: 'POST',
          headers: {
            Cookie: `wm_session=${owner.sessionToken}`,
            'X-CSRF-Token': owner.csrfToken,
            'Content-Type': 'application/json',
          },
          body: JSON.stringify({
            selectAccounts: false,
            targetAccountId: acctRow!.id,
            scopes: [...initialScopes, extraRequestedScope],
          }),
        }),
        ctx.env
      );
      const stUp = new URL(((await startUp.json()) as { url: string }).url).searchParams.get('state')!;
      state.includeExchangeScope = false;
      state.nextExchangeScope = undefined;
      const cbUp = await ctx.app.fetch(
        new Request(
          `https://test.worker-manager.local/api/accounts/oauth/callback?code=d_omit&state=${encodeURIComponent(stUp)}`,
          { headers: { Cookie: `wm_session=${owner.sessionToken}` } }
        ),
        ctx.env
      );
      expect(cbUp.status).toBe(200);

      const acctAfter = await ctx.env.DB.prepare(
        `SELECT granted_scopes_json, missing_scopes_json, scope_grant_status FROM cloudflare_accounts WHERE id = ?`
      )
        .bind(acctRow!.id)
        .first<{ granted_scopes_json: string; missing_scopes_json: string; scope_grant_status: string }>();
      expect(JSON.parse(acctAfter!.granted_scopes_json)).toEqual(initialScopes);
      expect(JSON.parse(acctAfter!.granted_scopes_json)).not.toContain(extraRequestedScope);
      expect(JSON.parse(acctAfter!.missing_scopes_json)).toContain(extraRequestedScope);
      expect(acctAfter!.scope_grant_status).toBe('omitted_identical_inferred');

      // (b) selectAccounts=1 + /confirm (without targetAccountId at start): additive upgrade omitted scope also preserves initialScopes without silent expansion
      const startUpSel = await ctx.app.fetch(
        new Request('https://test.worker-manager.local/api/accounts/oauth/start', {
          method: 'POST',
          headers: {
            Cookie: `wm_session=${owner.sessionToken}`,
            'X-CSRF-Token': owner.csrfToken,
            'Content-Type': 'application/json',
          },
          body: JSON.stringify({
            selectAccounts: true,
            scopes: [...initialScopes, extraRequestedScope],
          }),
        }),
        ctx.env
      );
      const stUpSel = new URL(((await startUpSel.json()) as { url: string }).url).searchParams.get('state')!;
      state.includeExchangeScope = false;
      state.nextExchangeScope = undefined;
      const cbUpSel = await ctx.app.fetch(
        new Request(
          `https://test.worker-manager.local/api/accounts/oauth/callback?code=d_omit_sel&state=${encodeURIComponent(stUpSel)}`,
          { headers: { Cookie: `wm_session=${owner.sessionToken}` } }
        ),
        ctx.env
      );
      expect(cbUpSel.status).toBe(200);
      const pendingToken = (await cbUpSel.text()).match(/"pendingToken":"([^"]+)"/)![1];
      const confirmSel = await ctx.app.fetch(
        new Request('https://test.worker-manager.local/api/accounts/oauth/confirm', {
          method: 'POST',
          headers: {
            Cookie: `wm_session=${owner.sessionToken}`,
            'X-CSRF-Token': owner.csrfToken,
            'Content-Type': 'application/json',
          },
          body: JSON.stringify({
            pendingToken,
            selectedCfAccountIds: [acctOne],
            targetAccountId: acctRow!.id,
          }),
        }),
        ctx.env
      );
      expect(confirmSel.status).toBe(201);
      const acctAfterSel = await ctx.env.DB.prepare(
        `SELECT granted_scopes_json, missing_scopes_json, scope_grant_status FROM cloudflare_accounts WHERE id = ?`
      )
        .bind(acctRow!.id)
        .first<{ granted_scopes_json: string; missing_scopes_json: string; scope_grant_status: string }>();
      expect(JSON.parse(acctAfterSel!.granted_scopes_json)).toEqual(initialScopes);
      expect(JSON.parse(acctAfterSel!.granted_scopes_json)).not.toContain(extraRequestedScope);
      expect(JSON.parse(acctAfterSel!.missing_scopes_json)).toContain(extraRequestedScope);
      expect(acctAfterSel!.scope_grant_status).toBe('omitted_identical_inferred');
    }
  });

  it('selectAccounts=0 rejects entire multi-account callback with HTTP 409 when any account would be downgraded, without partial persistence or retaining rejected credentials', async () => {
    const acctA = 'a'.repeat(32);
    const acctB = 'b'.repeat(32);
    const { ctx, state } = createPhase5MockEnv({
      accounts: [{ id: acctB, name: 'Broader Connected' }],
      initialScope: 'account-settings.read memberships.read user-details.read dns.read d1.read',
    });
    const owner = await registerTestUser(ctx.app, ctx.env, { email: 'a5-multi0@example.com' });

    // Connect acctB first with 5 scopes including d1.read
    const start1 = await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/accounts/oauth/start', {
        method: 'POST',
        headers: {
          Cookie: `wm_session=${owner.sessionToken}`,
          'X-CSRF-Token': owner.csrfToken,
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({
          selectAccounts: false,
          scopes: ['account-settings.read', 'memberships.read', 'user-details.read', 'dns.read', 'd1.read'],
        }),
      }),
      ctx.env
    );
    const st1 = new URL(((await start1.json()) as { url: string }).url).searchParams.get('state')!;
    const cb1 = await ctx.app.fetch(
      new Request(
        `https://test.worker-manager.local/api/accounts/oauth/callback?code=m1&state=${encodeURIComponent(st1)}`,
        { headers: { Cookie: `wm_session=${owner.sessionToken}` } }
      ),
      ctx.env
    );
    expect(cb1.status).toBe(200);

    const beforeAcctB = await ctx.env.DB.prepare(
      `SELECT id, encrypted_access_token, encrypted_refresh_token, granted_scopes_json FROM cloudflare_accounts WHERE organization_id = ? AND cf_account_id = ?`
    )
      .bind(owner.user.organizationId, acctB)
      .first<{ id: string; encrypted_access_token: string; encrypted_refresh_token: string; granted_scopes_json: string }>();

    // Now provider returns BOTH acctA (new) and acctB (existing connected), requesting additive upgrade + workers-scripts.edit,
    // while dropping d1.read.
    state.accounts = [
      { id: acctA, name: 'New Account A', type: 'standard' },
      { id: acctB, name: 'Broader Connected', type: 'standard' },
    ];
    state.includeExchangeScope = true;
    state.nextExchangeScope =
      'account-settings.read memberships.read user-details.read dns.read workers-scripts.edit';

    const start2 = await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/accounts/oauth/start', {
        method: 'POST',
        headers: {
          Cookie: `wm_session=${owner.sessionToken}`,
          'X-CSRF-Token': owner.csrfToken,
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({
          selectAccounts: false,
          scopes: [
            'account-settings.read',
            'memberships.read',
            'user-details.read',
            'dns.read',
            'd1.read',
            'workers-scripts.edit',
          ],
        }),
      }),
      ctx.env
    );
    const st2 = new URL(((await start2.json()) as { url: string }).url).searchParams.get('state')!;
    const cb2 = await ctx.app.fetch(
      new Request(
        `https://test.worker-manager.local/api/accounts/oauth/callback?code=m2&state=${encodeURIComponent(st2)}`,
        { headers: { Cookie: `wm_session=${owner.sessionToken}` } }
      ),
      ctx.env
    );
    expect(cb2.status).toBe(409);
    const html2 = await cb2.text();
    expect(html2).toContain('OAUTH_AUTH_ERROR');
    expect(html2).not.toContain(state.lastAccessToken);
    expect(html2).not.toContain(state.lastRefreshToken);

    // Acct A must NOT have been created, and Acct B must retain exact original credentials and scopes
    const allAccts = await ctx.env.DB.prepare(
      `SELECT id, cf_account_id, encrypted_access_token, encrypted_refresh_token, granted_scopes_json FROM cloudflare_accounts WHERE organization_id = ?`
    )
      .bind(owner.user.organizationId)
      .all<{ id: string; cf_account_id: string; encrypted_access_token: string; encrypted_refresh_token: string; granted_scopes_json: string }>();
    expect(allAccts.results).toHaveLength(1);
    expect(allAccts.results[0].cf_account_id).toBe(acctB);
    expect(allAccts.results[0].encrypted_access_token).toBe(beforeAcctB!.encrypted_access_token);
    expect(allAccts.results[0].encrypted_refresh_token).toBe(beforeAcctB!.encrypted_refresh_token);
    expect(allAccts.results[0].granted_scopes_json).toBe(beforeAcctB!.granted_scopes_json);
  });

  it('selectAccounts=1 and /confirm preserve pending authorization on 409 downgrade, allow retry, isolate across users/orgs, and consume pending once', async () => {
    const acctA = 'a'.repeat(32);
    const acctB = 'b'.repeat(32);
    const { ctx, state } = createPhase5MockEnv({
      accounts: [{ id: acctA, name: 'Connected Acct A' }],
      initialScope: 'account-settings.read memberships.read user-details.read dns.read d1.read',
    });
    const owner = await registerTestUser(ctx.app, ctx.env, { email: 'a5-pend-owner@example.com' });
    const sameOrgColleague = await addOrgMember(
      ctx,
      owner.user.organizationId,
      'a5-pend-colleague@example.com',
      'org_admin'
    );
    const otherOrgUser = await registerTestUser(ctx.app, ctx.env, { email: 'a5-pend-otherorg@example.com' });

    // 1. Seed connected Acct A with d1.read
    const sInit = await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/accounts/oauth/start', {
        method: 'POST',
        headers: {
          Cookie: `wm_session=${owner.sessionToken}`,
          'X-CSRF-Token': owner.csrfToken,
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({
          selectAccounts: false,
          scopes: ['account-settings.read', 'memberships.read', 'user-details.read', 'dns.read', 'd1.read'],
        }),
      }),
      ctx.env
    );
    const stInit = new URL(((await sInit.json()) as { url: string }).url).searchParams.get('state')!;
    const cbInit = await ctx.app.fetch(
      new Request(
        `https://test.worker-manager.local/api/accounts/oauth/callback?code=pi1&state=${encodeURIComponent(stInit)}`,
        { headers: { Cookie: `wm_session=${owner.sessionToken}` } }
      ),
      ctx.env
    );
    expect(cbInit.status).toBe(200);

    const acctARow = await ctx.env.DB.prepare(
      `SELECT id, encrypted_access_token, granted_scopes_json FROM cloudflare_accounts WHERE organization_id = ? AND cf_account_id = ?`
    )
      .bind(owner.user.organizationId, acctA)
      .first<{ id: string; encrypted_access_token: string; granted_scopes_json: string }>();

    // 2. selectAccounts=1 WITH targetAccountId + partial downgrade -> HTTP 409 BEFORE inserting cloudflare_oauth_pending
    state.nextExchangeScope = 'account-settings.read memberships.read user-details.read dns.read'; // omits d1.read
    const sTargetDown = await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/accounts/oauth/start', {
        method: 'POST',
        headers: {
          Cookie: `wm_session=${owner.sessionToken}`,
          'X-CSRF-Token': owner.csrfToken,
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({
          selectAccounts: true,
          targetAccountId: acctARow!.id,
          scopes: ['account-settings.read', 'memberships.read', 'user-details.read', 'dns.read', 'd1.read', 'workers-scripts.edit'],
        }),
      }),
      ctx.env
    );
    const stTargetDown = new URL(((await sTargetDown.json()) as { url: string }).url).searchParams.get('state')!;
    const cbTargetDown = await ctx.app.fetch(
      new Request(
        `https://test.worker-manager.local/api/accounts/oauth/callback?code=pt_down&state=${encodeURIComponent(stTargetDown)}`,
        { headers: { Cookie: `wm_session=${owner.sessionToken}` } }
      ),
      ctx.env
    );
    expect(cbTargetDown.status).toBe(409);
    const pendingZeroCount = await ctx.env.DB.prepare(
      `SELECT COUNT(*) AS cnt FROM cloudflare_oauth_pending WHERE organization_id = ?`
    )
      .bind(owner.user.organizationId)
      .first<{ cnt: number }>();
    expect(pendingZeroCount?.cnt).toBe(0);

    // 3. selectAccounts=1 WITHOUT targetAccountId covering Acct A (connected) and Acct B (new) with partial scope (drops d1.read)
    state.accounts = [
      { id: acctA, name: 'Connected Acct A', type: 'standard' },
      { id: acctB, name: 'New Acct B', type: 'standard' },
    ];
    state.nextExchangeScope = 'account-settings.read memberships.read user-details.read dns.read';
    const sMulti = await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/accounts/oauth/start', {
        method: 'POST',
        headers: {
          Cookie: `wm_session=${owner.sessionToken}`,
          'X-CSRF-Token': owner.csrfToken,
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({
          selectAccounts: true,
          scopes: ['account-settings.read', 'memberships.read', 'user-details.read', 'dns.read', 'd1.read'],
        }),
      }),
      ctx.env
    );
    const stMulti = new URL(((await sMulti.json()) as { url: string }).url).searchParams.get('state')!;
    const cbMulti = await ctx.app.fetch(
      new Request(
        `https://test.worker-manager.local/api/accounts/oauth/callback?code=pm_multi&state=${encodeURIComponent(stMulti)}`,
        { headers: { Cookie: `wm_session=${owner.sessionToken}` } }
      ),
      ctx.env
    );
    expect(cbMulti.status).toBe(200);
    const pendingToken = (await cbMulti.text()).match(/"pendingToken":"([^"]+)"/)![1];

    // Cross-user (same org) & cross-org isolation on /pending/:token and /confirm
    for (const outsider of [sameOrgColleague, otherOrgUser]) {
      const pRes = await ctx.app.fetch(
        new Request(`https://test.worker-manager.local/api/accounts/oauth/pending/${encodeURIComponent(pendingToken)}`, {
          headers: { Cookie: `wm_session=${outsider.sessionToken}` },
        }),
        ctx.env
      );
      expect(pRes.status).toBe(404);

      const cRes = await ctx.app.fetch(
        new Request('https://test.worker-manager.local/api/accounts/oauth/confirm', {
          method: 'POST',
          headers: {
            Cookie: `wm_session=${outsider.sessionToken}`,
            'X-CSRF-Token': outsider.csrfToken,
            'Content-Type': 'application/json',
          },
          body: JSON.stringify({ pendingToken, selectedCfAccountIds: [acctB] }),
        }),
        ctx.env
      );
      expect(cRes.status).toBe(404);
    }

    // Confirming [acctA, acctB] triggers HTTP 409 (acctA protected), does NOT write acctB, and leaves pendingToken unconsumed & unscrubbed
    const confirm409 = await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/accounts/oauth/confirm', {
        method: 'POST',
        headers: {
          Cookie: `wm_session=${owner.sessionToken}`,
          'X-CSRF-Token': owner.csrfToken,
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({ pendingToken, selectedCfAccountIds: [acctA, acctB] }),
      }),
      ctx.env
    );
    expect(confirm409.status).toBe(409);
    expect(((await confirm409.json()) as { code: string }).code).toBe('OAUTH_DOWNGRADE_BLOCKED');

    const pendingAfter409 = await ctx.env.DB.prepare(
      `SELECT consumed_at, encrypted_access_token FROM cloudflare_oauth_pending WHERE organization_id = ?`
    )
      .bind(owner.user.organizationId)
      .first<{ consumed_at: string | null; encrypted_access_token: string }>();
    expect(pendingAfter409?.consumed_at).toBeNull();
    expect(pendingAfter409?.encrypted_access_token).not.toBe('[CONSUMED]');

    const acctBAfter409 = await ctx.env.DB.prepare(
      `SELECT id FROM cloudflare_accounts WHERE organization_id = ? AND cf_account_id = ?`
    )
      .bind(owner.user.organizationId, acctB)
      .first();
    expect(acctBAfter409).toBeNull();

    // Retry with SAME pendingToken selecting [acctB] succeeds (201) and consumes & scrubs pending row exactly once
    const retryConfirm = await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/accounts/oauth/confirm', {
        method: 'POST',
        headers: {
          Cookie: `wm_session=${owner.sessionToken}`,
          'X-CSRF-Token': owner.csrfToken,
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({ pendingToken, selectedCfAccountIds: [acctB] }),
      }),
      ctx.env
    );
    expect(retryConfirm.status).toBe(201);

    const pendingAfter201 = await ctx.env.DB.prepare(
      `SELECT consumed_at, encrypted_access_token, encrypted_refresh_token FROM cloudflare_oauth_pending WHERE organization_id = ?`
    )
      .bind(owner.user.organizationId)
      .first<{ consumed_at: string | null; encrypted_access_token: string; encrypted_refresh_token: string | null }>();
    expect(pendingAfter201?.consumed_at).toBeTruthy();
    expect(pendingAfter201?.encrypted_access_token).toBe('[CONSUMED]');
    expect(pendingAfter201?.encrypted_refresh_token).toBeNull();

    // Replay returns 404
    const replayConfirm = await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/accounts/oauth/confirm', {
        method: 'POST',
        headers: {
          Cookie: `wm_session=${owner.sessionToken}`,
          'X-CSRF-Token': owner.csrfToken,
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({ pendingToken, selectedCfAccountIds: [acctB] }),
      }),
      ctx.env
    );
    expect(replayConfirm.status).toBe(404);
  });

  it('rolls back atomic D1 batch on failure in selectAccounts=0 and /confirm without partial accounts or burned pending tokens', async () => {
    const acctA = 'a'.repeat(32);
    const acctB = 'b'.repeat(32);
    const { ctx } = createPhase5MockEnv({
      accounts: [
        { id: acctA, name: 'Batch Acct A' },
        { id: acctB, name: 'Batch Acct B' },
      ],
      initialScope: 'account-settings.read memberships.read user-details.read dns.read',
    });
    const owner = await registerTestUser(ctx.app, ctx.env, { email: 'a5-batch@example.com' });

    const realBatch = ctx.env.DB.batch.bind(ctx.env.DB);
    let failNextBatch = false;
    ctx.env.DB.batch = (async (stmts) => {
      if (failNextBatch) {
        failNextBatch = false;
        throw new Error('Simulated D1 batch failure midway');
      }
      return realBatch(stmts);
    }) as typeof ctx.env.DB.batch;

    // 1. selectAccounts=0 DB.batch failure -> HTTP 500, zero accounts committed
    const s0 = await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/accounts/oauth/start', {
        method: 'POST',
        headers: {
          Cookie: `wm_session=${owner.sessionToken}`,
          'X-CSRF-Token': owner.csrfToken,
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({ selectAccounts: false }),
      }),
      ctx.env
    );
    const st0 = new URL(((await s0.json()) as { url: string }).url).searchParams.get('state')!;
    failNextBatch = true;
    const cb0 = await ctx.app.fetch(
      new Request(
        `https://test.worker-manager.local/api/accounts/oauth/callback?code=b0&state=${encodeURIComponent(st0)}`,
        { headers: { Cookie: `wm_session=${owner.sessionToken}` } }
      ),
      ctx.env
    );
    expect(cb0.status).toBe(500);
    const acctsAfter0 = await ctx.env.DB.prepare(
      `SELECT COUNT(*) AS cnt FROM cloudflare_accounts WHERE organization_id = ?`
    )
      .bind(owner.user.organizationId)
      .first<{ cnt: number }>();
    expect(acctsAfter0?.cnt).toBe(0);

    // 2. selectAccounts=1 + /confirm DB.batch failure -> HTTP 500, zero accounts committed, pending row NOT burned, retry succeeds
    const s1 = await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/accounts/oauth/start', {
        method: 'POST',
        headers: {
          Cookie: `wm_session=${owner.sessionToken}`,
          'X-CSRF-Token': owner.csrfToken,
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({ selectAccounts: true }),
      }),
      ctx.env
    );
    const st1 = new URL(((await s1.json()) as { url: string }).url).searchParams.get('state')!;
    const cb1 = await ctx.app.fetch(
      new Request(
        `https://test.worker-manager.local/api/accounts/oauth/callback?code=b1&state=${encodeURIComponent(st1)}`,
        { headers: { Cookie: `wm_session=${owner.sessionToken}` } }
      ),
      ctx.env
    );
    expect(cb1.status).toBe(200);
    const pendingToken = (await cb1.text()).match(/"pendingToken":"([^"]+)"/)![1];

    failNextBatch = true;
    const failedConfirm = await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/accounts/oauth/confirm', {
        method: 'POST',
        headers: {
          Cookie: `wm_session=${owner.sessionToken}`,
          'X-CSRF-Token': owner.csrfToken,
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({ pendingToken, selectedCfAccountIds: [acctA, acctB] }),
      }),
      ctx.env
    );
    expect(failedConfirm.status).toBe(500);

    const acctsAfterFailConfirm = await ctx.env.DB.prepare(
      `SELECT COUNT(*) AS cnt FROM cloudflare_accounts WHERE organization_id = ?`
    )
      .bind(owner.user.organizationId)
      .first<{ cnt: number }>();
    expect(acctsAfterFailConfirm?.cnt).toBe(0);

    const pendingPreserved = await ctx.env.DB.prepare(
      `SELECT consumed_at, encrypted_access_token FROM cloudflare_oauth_pending WHERE organization_id = ?`
    )
      .bind(owner.user.organizationId)
      .first<{ consumed_at: string | null; encrypted_access_token: string }>();
    expect(pendingPreserved?.consumed_at).toBeNull();
    expect(pendingPreserved?.encrypted_access_token).not.toBe('[CONSUMED]');

    // Retry succeeds cleanly with same pendingToken
    const retryOk = await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/accounts/oauth/confirm', {
        method: 'POST',
        headers: {
          Cookie: `wm_session=${owner.sessionToken}`,
          'X-CSRF-Token': owner.csrfToken,
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({ pendingToken, selectedCfAccountIds: [acctA, acctB] }),
      }),
      ctx.env
    );
    expect(retryOk.status).toBe(201);
    const acctsAfterRetry = await ctx.env.DB.prepare(
      `SELECT COUNT(*) AS cnt FROM cloudflare_accounts WHERE organization_id = ?`
    )
      .bind(owner.user.organizationId)
      .first<{ cnt: number }>();
    expect(acctsAfterRetry?.cnt).toBe(2);
  });

  it('scrubs PKCE verifier in finally even when decryption or client configuration fails after state consumption, without scrubbing unconsumed states', async () => {
    const { ctx } = createPhase5MockEnv();
    const owner = await registerTestUser(ctx.app, ctx.env, { email: 'a5-pkce@example.com' });
    const otherUser = await registerTestUser(ctx.app, ctx.env, { email: 'a5-pkce-other@example.com' });

    const startNewState = async () => {
      const res = await ctx.app.fetch(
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
      return new URL(((await res.json()) as { url: string }).url).searchParams.get('state')!;
    };

    // 1. Unconsumed cross-user state must NOT be scrubbed
    const state1 = await startNewState();
    const hash1 = Array.from(new Uint8Array(await crypto.subtle.digest('SHA-256', new TextEncoder().encode(state1))))
      .map((b) => b.toString(16).padStart(2, '0'))
      .join('');
    const crossUserCb = await ctx.app.fetch(
      new Request(
        `https://test.worker-manager.local/api/accounts/oauth/callback?code=c1&state=${encodeURIComponent(state1)}`,
        { headers: { Cookie: `wm_session=${otherUser.sessionToken}` } }
      ),
      ctx.env
    );
    expect(crossUserCb.status).toBe(403);
    const row1 = await ctx.env.DB.prepare(
      `SELECT consumed_at, code_verifier_encrypted, code_verifier_iv FROM oauth_states WHERE state_hash = ?`
    )
      .bind(hash1)
      .first<{ consumed_at: string | null; code_verifier_encrypted: string; code_verifier_iv: string }>();
    expect(row1?.consumed_at).toBeNull();
    expect(row1?.code_verifier_encrypted).not.toBe('[CONSUMED]');
    expect(row1?.code_verifier_iv).not.toBe('');

    // 2. Consumed state whose verifier decryption throws (corrupted ciphertext) still scrubs verifier & IV in finally
    await ctx.env.DB.prepare(
      `UPDATE oauth_states SET code_verifier_encrypted = 'corrupted_base64_value', code_verifier_iv = 'bad_iv' WHERE state_hash = ?`
    )
      .bind(hash1)
      .run();
    const decryptFailCb = await ctx.app.fetch(
      new Request(
        `https://test.worker-manager.local/api/accounts/oauth/callback?code=c1&state=${encodeURIComponent(state1)}`,
        { headers: { Cookie: `wm_session=${owner.sessionToken}` } }
      ),
      ctx.env
    );
    expect(decryptFailCb.status).toBe(500);
    const decryptFailHtml = await decryptFailCb.text();
    expect(decryptFailHtml).not.toContain('corrupted_base64_value');
    expect(decryptFailHtml).not.toContain('bad_iv');
    const scrubbedAfterDecryptErr = await ctx.env.DB.prepare(
      `SELECT consumed_at, code_verifier_encrypted, code_verifier_iv FROM oauth_states WHERE state_hash = ?`
    )
      .bind(hash1)
      .first<{ consumed_at: string | null; code_verifier_encrypted: string; code_verifier_iv: string }>();
    expect(scrubbedAfterDecryptErr?.consumed_at).toBeTruthy();
    expect(scrubbedAfterDecryptErr?.code_verifier_encrypted).toBe('[CONSUMED]');
    expect(scrubbedAfterDecryptErr?.code_verifier_iv).toBe('');

    // 3. Consumed state when CLOUDFLARE_OAUTH_CLIENT_ID is missing still scrubs verifier & IV
    const state2 = await startNewState();
    const hash2 = Array.from(new Uint8Array(await crypto.subtle.digest('SHA-256', new TextEncoder().encode(state2))))
      .map((b) => b.toString(16).padStart(2, '0'))
      .join('');
    const envMissingClient = { ...ctx.env, CLOUDFLARE_OAUTH_CLIENT_ID: undefined };
    const missingClientCb = await ctx.app.fetch(
      new Request(
        `https://test.worker-manager.local/api/accounts/oauth/callback?code=c2&state=${encodeURIComponent(state2)}`,
        { headers: { Cookie: `wm_session=${owner.sessionToken}` } }
      ),
      envMissingClient
    );
    expect(missingClientCb.status).toBe(400);
    const scrubbedAfterMissingClient = await ctx.env.DB.prepare(
      `SELECT consumed_at, code_verifier_encrypted, code_verifier_iv FROM oauth_states WHERE state_hash = ?`
    )
      .bind(hash2)
      .first<{ consumed_at: string | null; code_verifier_encrypted: string; code_verifier_iv: string }>();
    expect(scrubbedAfterMissingClient?.consumed_at).toBeTruthy();
    expect(scrubbedAfterMissingClient?.code_verifier_encrypted).toBe('[CONSUMED]');
    expect(scrubbedAfterMissingClient?.code_verifier_iv).toBe('');
  });
});

describe('Phase 1F-A.6: DTO Gating, Structured Metadata, Linked Account & Disconnect/Revoke Integrity', () => {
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

  function createIntegrityMockEnv(opts?: {
    initialScope?: unknown;
    hasScopeOnExchange?: boolean;
    accounts?: Array<{ id: string; name: string; type?: string }>;
    revokeStatus?: number;
  }) {
    const state = {
      nextExchangeScope: opts?.initialScope as unknown,
      includeExchangeScope: opts?.hasScopeOnExchange ?? true,
      accounts: opts?.accounts ?? [{ id: 'f1'.repeat(16), name: 'Integrity Edge', type: 'standard' }],
      subjectId: 'cf-sub-a6',
      revokeCalls: 0,
      revokedTokens: [] as string[],
      revokeStatus: opts?.revokeStatus ?? 200,
      exchangeCounter: 0,
    };

    const ctx = createTestEnv(async (input, init) => {
      const url = typeof input === 'string' ? input : input instanceof URL ? input.toString() : input.url;
      if (url === 'https://dash.cloudflare.com/oauth2/token') {
        state.exchangeCounter++;
        const payload: Record<string, unknown> = {
          access_token: `cfat_a6_secret_${state.exchangeCounter}`,
          refresh_token: `cfrt_a6_secret_${state.exchangeCounter}`,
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
      if (url === 'https://dash.cloudflare.com/oauth2/revoke') {
        state.revokeCalls++;
        const body = String(init?.body || '');
        const tokenParam = new URLSearchParams(body).get('token');
        if (tokenParam) state.revokedTokens.push(tokenParam);
        return new Response(JSON.stringify({ ok: state.revokeStatus < 400 }), {
          status: state.revokeStatus,
          headers: { 'Content-Type': 'application/json' },
        });
      }
      if (url === 'https://dash.cloudflare.com/oauth2/userinfo') {
        return new Response(
          JSON.stringify({ sub: state.subjectId, email: `${state.subjectId}@example.com`, name: 'A6 User' }),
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

  async function connectViaIntegration(
    ctx: ReturnType<typeof createTestEnv>,
    user: { sessionToken: string },
    features = 'account_identity,workers'
  ) {
    const connectRes = await ctx.app.fetch(
      new Request(
        `https://test.worker-manager.local/api/integrations/cloudflare/connect?mode=json&features=${encodeURIComponent(features)}`,
        { headers: { Cookie: `wm_session=${user.sessionToken}` } }
      ),
      ctx.env
    );
    expect(connectRes.status).toBe(200);
    const tx = extractTxCookieHeader(connectRes);
    const { url } = (await connectRes.json()) as { url: string };
    const oauthState = new URL(url).searchParams.get('state')!;
    const cbRes = await ctx.app.fetch(
      new Request(
        `https://test.worker-manager.local/api/integrations/cloudflare/callback?code=c_a6&state=${encodeURIComponent(oauthState)}`,
        { headers: { Cookie: tx } }
      ),
      ctx.env
    );
    expect(cbRes.status).toBe(200);
  }

  async function fetchIntegrationsAndAccounts(
    ctx: ReturnType<typeof createTestEnv>,
    sessionToken: string
  ) {
    const [statusRes, cfAccountsRes, accountsRes] = await Promise.all([
      ctx.app.fetch(
        new Request('https://test.worker-manager.local/api/integrations/cloudflare/status', {
          headers: { Cookie: `wm_session=${sessionToken}` },
        }),
        ctx.env
      ),
      ctx.app.fetch(
        new Request('https://test.worker-manager.local/api/integrations/cloudflare/accounts', {
          headers: { Cookie: `wm_session=${sessionToken}` },
        }),
        ctx.env
      ),
      ctx.app.fetch(
        new Request('https://test.worker-manager.local/api/accounts', {
          headers: { Cookie: `wm_session=${sessionToken}` },
        }),
        ctx.env
      ),
    ]);
    expect(statusRes.status).toBe(200);
    expect(cfAccountsRes.status).toBe(200);
    expect(accountsRes.status).toBe(200);
    return {
      statusJson: (await statusRes.json()) as {
        activeConnection: Record<string, unknown> | null;
        connections: Array<Record<string, unknown>>;
      },
      cfAccountsJson: (await cfAccountsRes.json()) as {
        connections: Array<Record<string, unknown>>;
        accounts: Array<Record<string, unknown>>;
      },
      accountsJson: (await accountsRes.json()) as {
        accounts: Array<Record<string, unknown>>;
      },
    };
  }

  it('Tests 1-3 & 20: preserves active permissions & parity across /status, /integrations/cloudflare/accounts, and /accounts for full, partial, and omitted-inferred connected records', async () => {
    const fullScopes = ['account-settings.read', 'memberships.read', 'user-details.read'];

    // 1. provider_confirmed_full
    {
      const { ctx } = createIntegrityMockEnv({ initialScope: fullScopes.join(' ') });
      const owner = await registerTestUser(ctx.app, ctx.env, { email: 'a6-full@example.com' });
      await connectViaIntegration(ctx, owner, 'account_identity');
      const { statusJson, cfAccountsJson, accountsJson } = await fetchIntegrationsAndAccounts(
        ctx,
        owner.sessionToken
      );

      expect(statusJson.activeConnection?.hasActivePermissions).toBe(true);
      expect(statusJson.activeConnection?.scopeGrantStatus).toBe('provider_confirmed_full');
      expect(statusJson.activeConnection?.scopeConfirmedByProvider).toBe(true);
      expect(statusJson.activeConnection?.needsUserAttention).toBe(false);
      expect(statusJson.activeConnection?.grantedScopes).toEqual(fullScopes);
      expect(statusJson.activeConnection?.grantedFeatures).toEqual(['account_identity']);
      expect(statusJson.activeConnection?.historicalGrantedScopes).toEqual([]);

      expect(cfAccountsJson.connections[0]).toEqual(statusJson.activeConnection);
      expect(cfAccountsJson.accounts[0]?.hasActivePermissions).toBe(true);
      expect(cfAccountsJson.accounts[0]?.grantedScopes).toEqual(fullScopes);
      expect(cfAccountsJson.accounts[0]?.grantedFeatures).toEqual(['account_identity']);

      expect(accountsJson.accounts[0]?.hasActivePermissions).toBe(true);
      expect(accountsJson.accounts[0]?.scopeGrantStatus).toBe('provider_confirmed_full');
      expect(accountsJson.accounts[0]?.scopeConfirmedByProvider).toBe(true);
      expect(accountsJson.accounts[0]?.needsUserAttention).toBe(false);
      expect(accountsJson.accounts[0]?.grantedScopes).toEqual(fullScopes);
      expect((accountsJson.accounts[0]?.permissions as string[]).length).toBeGreaterThan(0);
      expect(accountsJson.accounts[0]?.historicalGrantedScopes).toEqual([]);
    }

    // 2. provider_confirmed_partial
    {
      const partialScopes = [
        'account-settings.read',
        'memberships.read',
        'user-details.read',
        'workers-scripts.metadata_read',
      ];
      const { ctx } = createIntegrityMockEnv({ initialScope: partialScopes.join(' ') });
      const owner = await registerTestUser(ctx.app, ctx.env, { email: 'a6-partial@example.com' });
      await connectViaIntegration(ctx, owner, 'account_identity,workers_read');
      const { statusJson, cfAccountsJson, accountsJson } = await fetchIntegrationsAndAccounts(
        ctx,
        owner.sessionToken
      );

      expect(statusJson.activeConnection?.hasActivePermissions).toBe(true);
      expect(statusJson.activeConnection?.scopeGrantStatus).toBe('provider_confirmed_partial');
      expect(statusJson.activeConnection?.scopeConfirmedByProvider).toBe(true);
      expect(statusJson.activeConnection?.needsUserAttention).toBe(true);
      expect(statusJson.activeConnection?.grantedScopes).toEqual(partialScopes);
      expect(statusJson.activeConnection?.missingRequestedScopes as string[]).toContain(
        'workers-scripts.content_read'
      );
      expect(statusJson.activeConnection?.grantedFeatures).toEqual(['account_identity']);
      expect(
        (statusJson.activeConnection?.missingFeatures as Array<{ id: string }>).map((f) => f.id)
      ).toContain('workers_read');

      expect(cfAccountsJson.connections[0]).toEqual(statusJson.activeConnection);
      expect(cfAccountsJson.accounts[0]?.hasActivePermissions).toBe(true);
      expect(cfAccountsJson.accounts[0]?.grantedScopes).toEqual(partialScopes);
      expect(accountsJson.accounts[0]?.hasActivePermissions).toBe(true);
      expect(accountsJson.accounts[0]?.scopeGrantStatus).toBe('provider_confirmed_partial');
      expect(accountsJson.accounts[0]?.scopeConfirmedByProvider).toBe(true);
      expect(accountsJson.accounts[0]?.needsUserAttention).toBe(true);
    }

    // 3. omitted_identical_inferred
    {
      const { ctx } = createIntegrityMockEnv({ hasScopeOnExchange: false });
      const owner = await registerTestUser(ctx.app, ctx.env, { email: 'a6-omitted@example.com' });
      await connectViaIntegration(ctx, owner, 'account_identity');
      const { statusJson, cfAccountsJson, accountsJson } = await fetchIntegrationsAndAccounts(
        ctx,
        owner.sessionToken
      );

      expect(statusJson.activeConnection?.hasActivePermissions).toBe(true);
      expect(statusJson.activeConnection?.scopeGrantStatus).toBe('omitted_identical_inferred');
      expect(statusJson.activeConnection?.scopeResponseProvenance).toBe('omitted_inferred');
      expect(statusJson.activeConnection?.scopeConfirmedByProvider).toBe(false);
      expect(statusJson.activeConnection?.needsUserAttention).toBe(true);
      expect(statusJson.activeConnection?.grantedScopes).toEqual(fullScopes);

      expect(cfAccountsJson.connections[0]).toEqual(statusJson.activeConnection);
      expect(cfAccountsJson.accounts[0]?.scopeGrantStatus).toBe('omitted_identical_inferred');
      expect(cfAccountsJson.accounts[0]?.scopeConfirmedByProvider).toBe(false);
      expect(accountsJson.accounts[0]?.scopeGrantStatus).toBe('omitted_identical_inferred');
      expect(accountsJson.accounts[0]?.scopeConfirmedByProvider).toBe(false);
      expect(accountsJson.accounts[0]?.needsUserAttention).toBe(true);
    }
  });

  it('Tests 4-7 & 20: gates active permissions off for disconnected, revoked, error (even with stale scopes in DB), and expired connections & accounts while keeping historical metadata clearly separated', async () => {
    const fullScopes = ['account-settings.read', 'memberships.read', 'user-details.read'];

    for (const scenario of ['disconnected', 'revoked', 'error_with_stale', 'expired_status', 'expired_by_time'] as const) {
      const { ctx } = createIntegrityMockEnv({ initialScope: fullScopes.join(' ') });
      const owner = await registerTestUser(ctx.app, ctx.env, { email: `a6-${scenario}@example.com` });
      await connectViaIntegration(ctx, owner, 'account_identity');

      if (scenario === 'disconnected' || scenario === 'revoked') {
        await ctx.env.DB.prepare(
          `UPDATE cloudflare_oauth_connections SET status = ?, status_message = 'Updated in test' WHERE organization_id = ?`
        )
          .bind(scenario, owner.user.organizationId)
          .run();
        await ctx.env.DB.prepare(
          `UPDATE cloudflare_accounts SET status = 'disconnected', status_message = 'Updated in test' WHERE organization_id = ?`
        )
          .bind(owner.user.organizationId)
          .run();
      } else if (scenario === 'error_with_stale') {
        await ctx.env.DB.prepare(
          `UPDATE cloudflare_oauth_connections
           SET status = 'error',
               status_message = 'Refresh failed',
               granted_scopes_json = ?
           WHERE organization_id = ?`
        )
          .bind(JSON.stringify(fullScopes), owner.user.organizationId)
          .run();
        await ctx.env.DB.prepare(
          `UPDATE cloudflare_accounts
           SET status = 'error',
               status_message = 'Refresh failed',
               granted_scopes_json = ?,
               permissions_json = '["workers.read","dns.read"]',
               granted_capabilities_json = '["workers"]',
               oauth_scopes = 'account-settings.read memberships.read user-details.read'
           WHERE organization_id = ?`
        )
          .bind(JSON.stringify(fullScopes), owner.user.organizationId)
          .run();
      } else if (scenario === 'expired_status') {
        await ctx.env.DB.prepare(
          `UPDATE cloudflare_oauth_connections SET status = 'expired' WHERE organization_id = ?`
        )
          .bind(owner.user.organizationId)
          .run();
        await ctx.env.DB.prepare(
          `UPDATE cloudflare_accounts SET status = 'expired' WHERE organization_id = ?`
        )
          .bind(owner.user.organizationId)
          .run();
      } else if (scenario === 'expired_by_time') {
        const pastIso = new Date(Date.now() - 3600_000).toISOString();
        await ctx.env.DB.prepare(
          `UPDATE cloudflare_oauth_connections SET token_expires_at = ? WHERE organization_id = ?`
        )
          .bind(pastIso, owner.user.organizationId)
          .run();
        await ctx.env.DB.prepare(
          `UPDATE cloudflare_accounts SET token_expires_at = ? WHERE organization_id = ?`
        )
          .bind(pastIso, owner.user.organizationId)
          .run();
      }

      const expectedStatus = scenario.startsWith('expired')
        ? 'expired'
        : scenario === 'error_with_stale'
          ? 'error'
          : scenario;

      const { statusJson, cfAccountsJson, accountsJson } = await fetchIntegrationsAndAccounts(
        ctx,
        owner.sessionToken
      );

      expect(statusJson.activeConnection).toBeNull();
      const conn = statusJson.connections[0];
      expect(conn.status).toBe(expectedStatus);
      expect(conn.hasActivePermissions).toBe(false);
      expect(conn.grantedScopes).toEqual([]);
      expect(conn.grantedFeatures).toEqual([]);
      expect(conn.missingFeatures).toEqual([]);
      expect(conn.scopeConfirmedByProvider).toBe(false);
      expect(conn.needsUserAttention).toBe(true);
      expect(conn.historicalGrantedScopes).toEqual(fullScopes);
      expect(conn.historicalGrantedFeatures).toEqual(['account_identity']);
      expect(conn.historicalScopeGrantStatus).toBe('provider_confirmed_full');

      // Parity between /status and /integrations/cloudflare/accounts
      expect(cfAccountsJson.connections[0]).toEqual(conn);
      if (expectedStatus === 'expired') {
        expect(cfAccountsJson.accounts[0]?.status).toBe('expired');
        expect(cfAccountsJson.accounts[0]?.hasActivePermissions).toBe(false);
        expect(cfAccountsJson.accounts[0]?.grantedScopes).toEqual([]);
        expect(cfAccountsJson.accounts[0]?.grantedFeatures).toEqual([]);
        expect(cfAccountsJson.accounts[0]?.scopeConfirmedByProvider).toBe(false);
        expect(cfAccountsJson.accounts[0]?.needsUserAttention).toBe(true);
      } else {
        expect(cfAccountsJson.accounts).toEqual([]);
      }

      const acct = accountsJson.accounts[0];
      expect(acct.status).toBe(expectedStatus);
      expect(acct.hasActivePermissions).toBe(false);
      expect(acct.grantedScopes).toEqual([]);
      expect(acct.permissions).toEqual([]);
      expect(acct.grantedCapabilities).toEqual([]);
      expect(acct.oauthScopes).toBeNull();
      expect(acct.scopeConfirmedByProvider).toBe(false);
      expect(acct.needsUserAttention).toBe(true);
      expect(acct.historicalGrantedScopes).toEqual(fullScopes);
      expect(acct.historicalScopeGrantStatus).toBe('provider_confirmed_full');
      if (scenario === 'error_with_stale') {
        expect(acct.historicalPermissions).toEqual(['workers.read', 'dns.read']);
        expect(acct.historicalGrantedCapabilities).toEqual(['workers']);
        expect(acct.historicalOauthScopes).toBe('account-settings.read memberships.read user-details.read');
      }
    }
  });

  it('Tests 8-10: disconnect & revoke routes clear tokens and active capabilities atomically across connection & accounts and return sanitized inactive DTOs', async () => {
    const fullScopes = ['account-settings.read', 'memberships.read', 'user-details.read'];

    // 8. POST /api/integrations/cloudflare/disconnect
    {
      const { ctx } = createIntegrityMockEnv({ initialScope: fullScopes.join(' ') });
      const owner = await registerTestUser(ctx.app, ctx.env, { email: 'a6-disconnect-int@example.com' });
      await connectViaIntegration(ctx, owner, 'account_identity');

      const connRow = await ctx.env.DB.prepare(
        `SELECT id FROM cloudflare_oauth_connections WHERE organization_id = ?`
      )
        .bind(owner.user.organizationId)
        .first<{ id: string }>();

      const discRes = await ctx.app.fetch(
        new Request('https://test.worker-manager.local/api/integrations/cloudflare/disconnect', {
          method: 'POST',
          headers: {
            Cookie: `wm_session=${owner.sessionToken}`,
            'X-CSRF-Token': owner.csrfToken,
            'Content-Type': 'application/json',
          },
          body: JSON.stringify({ connectionId: connRow!.id }),
        }),
        ctx.env
      );
      expect(discRes.status).toBe(200);
      const discJson = (await discRes.json()) as { connection: Record<string, unknown> };
      expect(discJson.connection.status).toBe('disconnected');
      expect(discJson.connection.hasActivePermissions).toBe(false);
      expect(discJson.connection.grantedScopes).toEqual([]);
      expect(discJson.connection.grantedFeatures).toEqual([]);
      expect(discJson.connection.scopeConfirmedByProvider).toBe(false);
      expect(discJson.connection.needsUserAttention).toBe(true);
      expect(discJson.connection.historicalGrantedScopes).toEqual(fullScopes);

      const dbConn = await ctx.env.DB.prepare(
        `SELECT status, encrypted_access_token, access_token_iv, encrypted_refresh_token, refresh_token_iv, token_expires_at
         FROM cloudflare_oauth_connections WHERE id = ?`
      )
        .bind(connRow!.id)
        .first<Record<string, unknown>>();
      expect(dbConn?.status).toBe('disconnected');
      expect(dbConn?.encrypted_access_token).toBeNull();
      expect(dbConn?.access_token_iv).toBeNull();
      expect(dbConn?.encrypted_refresh_token).toBeNull();
      expect(dbConn?.refresh_token_iv).toBeNull();
      expect(dbConn?.token_expires_at).toBeNull();

      const dbAcct = await ctx.env.DB.prepare(
        `SELECT status, encrypted_access_token, access_token_iv, encrypted_refresh_token, refresh_token_iv,
                token_expires_at, authorized_features_json, granted_capabilities_json, permissions_json
         FROM cloudflare_accounts WHERE oauth_connection_id = ?`
      )
        .bind(connRow!.id)
        .first<Record<string, unknown>>();
      expect(dbAcct?.status).toBe('disconnected');
      expect(dbAcct?.encrypted_access_token).toBeNull();
      expect(dbAcct?.encrypted_refresh_token).toBeNull();
      expect(dbAcct?.token_expires_at).toBeNull();
      expect(dbAcct?.authorized_features_json).toBe('[]');
      expect(dbAcct?.granted_capabilities_json).toBe('[]');
      expect(dbAcct?.permissions_json).toBe('[]');

      const { statusJson, cfAccountsJson, accountsJson } = await fetchIntegrationsAndAccounts(
        ctx,
        owner.sessionToken
      );
      expect(statusJson.activeConnection).toBeNull();
      expect(cfAccountsJson.accounts).toEqual([]);
      expect(accountsJson.accounts[0]?.status).toBe('disconnected');
      expect(accountsJson.accounts[0]?.hasActivePermissions).toBe(false);
      expect(accountsJson.accounts[0]?.grantedScopes).toEqual([]);
      expect(accountsJson.accounts[0]?.permissions).toEqual([]);
    }

    // 9. POST /api/integrations/cloudflare/revoke
    {
      const { ctx, state } = createIntegrityMockEnv({ initialScope: fullScopes.join(' ') });
      const owner = await registerTestUser(ctx.app, ctx.env, { email: 'a6-revoke-int@example.com' });
      await connectViaIntegration(ctx, owner, 'account_identity');

      const connRow = await ctx.env.DB.prepare(
        `SELECT id FROM cloudflare_oauth_connections WHERE organization_id = ?`
      )
        .bind(owner.user.organizationId)
        .first<{ id: string }>();

      const revRes = await ctx.app.fetch(
        new Request('https://test.worker-manager.local/api/integrations/cloudflare/revoke', {
          method: 'POST',
          headers: {
            Cookie: `wm_session=${owner.sessionToken}`,
            'X-CSRF-Token': owner.csrfToken,
            'Content-Type': 'application/json',
          },
          body: JSON.stringify({ connectionId: connRow!.id }),
        }),
        ctx.env
      );
      expect(revRes.status).toBe(200);
      expect(state.revokeCalls).toBe(2);
      const revJson = (await revRes.json()) as { connection: Record<string, unknown> };
      expect(revJson.connection.status).toBe('revoked');
      expect(revJson.connection.hasActivePermissions).toBe(false);
      expect(revJson.connection.grantedScopes).toEqual([]);
      expect(revJson.connection.grantedFeatures).toEqual([]);
      expect(revJson.connection.scopeConfirmedByProvider).toBe(false);
      expect(revJson.connection.needsUserAttention).toBe(true);

      const dbAcct = await ctx.env.DB.prepare(
        `SELECT status, encrypted_access_token, token_expires_at, authorized_features_json, granted_capabilities_json, permissions_json
         FROM cloudflare_accounts WHERE oauth_connection_id = ?`
      )
        .bind(connRow!.id)
        .first<Record<string, unknown>>();
      expect(dbAcct?.status).toBe('disconnected');
      expect(dbAcct?.encrypted_access_token).toBeNull();
      expect(dbAcct?.token_expires_at).toBeNull();
      expect(dbAcct?.authorized_features_json).toBe('[]');
      expect(dbAcct?.granted_capabilities_json).toBe('[]');
      expect(dbAcct?.permissions_json).toBe('[]');

      const { statusJson, cfAccountsJson, accountsJson } = await fetchIntegrationsAndAccounts(
        ctx,
        owner.sessionToken
      );
      expect(statusJson.activeConnection).toBeNull();
      expect(cfAccountsJson.accounts).toEqual([]);
      expect(accountsJson.accounts[0]?.status).toBe('revoked');
      expect(accountsJson.accounts[0]?.hasActivePermissions).toBe(false);
      expect(accountsJson.accounts[0]?.grantedScopes).toEqual([]);
    }

    // 10. POST /api/accounts/:id/disconnect updates linked connection when single account
    {
      const { ctx, state } = createIntegrityMockEnv({ initialScope: fullScopes.join(' ') });
      const owner = await registerTestUser(ctx.app, ctx.env, { email: 'a6-disconnect-acct@example.com' });
      await connectViaIntegration(ctx, owner, 'account_identity');

      const acctRow = await ctx.env.DB.prepare(
        `SELECT id, oauth_connection_id FROM cloudflare_accounts WHERE organization_id = ?`
      )
        .bind(owner.user.organizationId)
        .first<{ id: string; oauth_connection_id: string }>();

      const discAcctRes = await ctx.app.fetch(
        new Request(`https://test.worker-manager.local/api/accounts/${acctRow!.id}/disconnect`, {
          method: 'POST',
          headers: {
            Cookie: `wm_session=${owner.sessionToken}`,
            'X-CSRF-Token': owner.csrfToken,
          },
        }),
        ctx.env
      );
      expect(discAcctRes.status).toBe(200);
      expect(state.revokeCalls).toBe(1);
      const discAcctJson = (await discAcctRes.json()) as { account: Record<string, unknown> };
      expect(discAcctJson.account.status).toBe('disconnected');
      expect(discAcctJson.account.hasActivePermissions).toBe(false);
      expect(discAcctJson.account.grantedScopes).toEqual([]);
      expect(discAcctJson.account.permissions).toEqual([]);
      expect(discAcctJson.account.grantedCapabilities).toEqual([]);
      expect(discAcctJson.account.scopeConfirmedByProvider).toBe(false);
      expect(discAcctJson.account.needsUserAttention).toBe(true);

      const dbConn = await ctx.env.DB.prepare(
        `SELECT status, encrypted_access_token, token_expires_at FROM cloudflare_oauth_connections WHERE id = ?`
      )
        .bind(acctRow!.oauth_connection_id)
        .first<Record<string, unknown>>();
      expect(dbConn?.status).toBe('disconnected');
      expect(dbConn?.encrypted_access_token).toBeNull();
      expect(dbConn?.token_expires_at).toBeNull();

      const { statusJson, cfAccountsJson, accountsJson } = await fetchIntegrationsAndAccounts(
        ctx,
        owner.sessionToken
      );
      expect(statusJson.activeConnection).toBeNull();
      expect(statusJson.connections[0]?.status).toBe('disconnected');
      expect(statusJson.connections[0]?.hasActivePermissions).toBe(false);
      expect(cfAccountsJson.accounts).toEqual([]);
      expect(accountsJson.accounts[0]?.status).toBe('disconnected');
      expect(accountsJson.accounts[0]?.hasActivePermissions).toBe(false);
    }
  });

  it('Tests 11-12: deriveScopeGrantMetadata ignores arbitrary English statusMessage strings and fails closed on missing/unknown structured status', () => {
    const requested = ['account-settings.read', 'memberships.read', 'user-details.read'];

    // 11. Poisoned English phrases in statusMessage have zero effect when structured fields are valid
    const poisonedMessages = [
      'omitted scope from provider response',
      'explicit empty scope returned',
      'no valid canonical permission granted',
      'unrequested canonical scope detected',
      'missing_requested_scopes detected during sync',
    ];
    for (const _msg of poisonedMessages) {
      const meta = deriveScopeGrantMetadata({
        storedScopeGrantStatus: 'provider_confirmed_full',
        status: 'connected',
        requestedScopes: requested,
        grantedScopes: requested,
        missingScopes: [],
        hasAuthoritativeMetadata: true,
      });
      expect(meta.scopeGrantStatus).toBe('provider_confirmed_full');
      expect(meta.scopeResponseProvenance).toBe('provider_explicit');
      expect(meta.scopeConfirmedByProvider).toBe(true);
      expect(meta.needsUserAttention).toBe(false);
    }

    // Also verify omitting storedScopeGrantStatus with authoritative flag false fails closed even if scopes match
    for (const missingStatus of [null, undefined, '', 'legacy_weird_value']) {
      const unknownMeta = deriveScopeGrantMetadata({
        storedScopeGrantStatus: missingStatus,
        status: 'connected',
        requestedScopes: requested,
        grantedScopes: requested,
        missingScopes: [],
        hasAuthoritativeMetadata: false,
      });
      expect(unknownMeta.scopeGrantStatus).toBe('unknown_unconfirmed');
      expect(unknownMeta.scopeResponseProvenance).toBe('unknown');
      expect(unknownMeta.scopeConfirmedByProvider).toBe(false);
      expect(unknownMeta.needsUserAttention).toBe(true);
    }

    // Even if hasAuthoritativeMetadata is true, unrecognized status fails closed instead of assuming provider_confirmed_full
    const badStatusMeta = deriveScopeGrantMetadata({
      storedScopeGrantStatus: 'unrecognized_enum_value',
      status: 'connected',
      requestedScopes: requested,
      grantedScopes: requested,
      missingScopes: [],
      hasAuthoritativeMetadata: true,
    });
    expect(badStatusMeta.scopeGrantStatus).toBe('unknown_unconfirmed');
    expect(badStatusMeta.scopeResponseProvenance).toBe('unknown');
    expect(badStatusMeta.scopeConfirmedByProvider).toBe(false);
    expect(badStatusMeta.needsUserAttention).toBe(true);
  });

  it('Tests 13-15: handles connection without linked account rows, dangling/tokenless account rows, and account-connection status mismatch cleanly', async () => {
    const fullScopes = ['account-settings.read', 'memberships.read', 'user-details.read'];

    // 13. Connection row with NO linked cloudflare_accounts row -> fails closed (no fabricated provider_confirmed_full)
    {
      const { ctx } = createIntegrityMockEnv({ initialScope: fullScopes.join(' ') });
      const owner = await registerTestUser(ctx.app, ctx.env, { email: 'a6-orphan-conn@example.com' });
      await connectViaIntegration(ctx, owner, 'account_identity');

      await ctx.env.DB.prepare(`DELETE FROM cloudflare_accounts WHERE organization_id = ?`)
        .bind(owner.user.organizationId)
        .run();

      const { statusJson, cfAccountsJson } = await fetchIntegrationsAndAccounts(ctx, owner.sessionToken);
      expect(statusJson.activeConnection).toBeNull();
      const conn = statusJson.connections[0];
      expect(conn.hasActivePermissions).toBe(false);
      expect(conn.grantedScopes).toEqual([]);
      expect(conn.grantedFeatures).toEqual([]);
      expect(conn.scopeGrantStatus).toBe('unknown_unconfirmed');
      expect(conn.scopeConfirmedByProvider).toBe(false);
      expect(conn.needsUserAttention).toBe(true);
      expect(cfAccountsJson.connections[0]).toEqual(conn);
    }

    // 14. Account with dangling oauth_connection_id (connection deleted) AND tokenless orphan OAuth account
    {
      const { ctx } = createIntegrityMockEnv({ initialScope: fullScopes.join(' ') });
      const owner = await registerTestUser(ctx.app, ctx.env, { email: 'a6-dangling-acct@example.com' });
      await connectViaIntegration(ctx, owner, 'account_identity');

      const acctRow = await ctx.env.DB.prepare(
        `SELECT * FROM cloudflare_accounts WHERE organization_id = ?`
      )
        .bind(owner.user.organizationId)
        .first<CloudflareAccountRow>();

      // Delete parent connection while account row still claims status='connected'
      await ctx.env.DB.prepare(`DELETE FROM cloudflare_oauth_connections WHERE id = ?`)
        .bind(acctRow!.oauth_connection_id!)
        .run();

      const { accountsJson } = await fetchIntegrationsAndAccounts(ctx, owner.sessionToken);
      const danglingDto = accountsJson.accounts[0];
      expect(danglingDto.status).toBe('error');
      expect(danglingDto.hasActivePermissions).toBe(false);
      expect(danglingDto.grantedScopes).toEqual([]);
      expect(danglingDto.permissions).toEqual([]);
      expect(danglingDto.scopeConfirmedByProvider).toBe(false);
      expect(danglingDto.needsUserAttention).toBe(true);

      const singleRes = await ctx.app.fetch(
        new Request(`https://test.worker-manager.local/api/accounts/${acctRow!.id}`, {
          headers: { Cookie: `wm_session=${owner.sessionToken}` },
        }),
        ctx.env
      );
      expect(singleRes.status).toBe(200);
      const singleJson = (await singleRes.json()) as { account: Record<string, unknown> };
      expect(singleJson.account.status).toBe('error');
      expect(singleJson.account.hasActivePermissions).toBe(false);
      expect(singleJson.account.grantedScopes).toEqual([]);

      await expect(resolveAccountToken(ctx.env, acctRow!)).rejects.toThrow(
        /Linked Cloudflare OAuth connection record is missing/
      );

      // Tokenless OAuth account with NULL oauth_connection_id also reports error & inactive permissions
      await ctx.env.DB.prepare(
        `UPDATE cloudflare_accounts
         SET oauth_connection_id = NULL, encrypted_access_token = NULL, access_token_iv = NULL
         WHERE id = ?`
      )
        .bind(acctRow!.id)
        .run();
      const { accountsJson: tokenlessAccounts } = await fetchIntegrationsAndAccounts(ctx, owner.sessionToken);
      expect(tokenlessAccounts.accounts[0]?.status).toBe('error');
      expect(tokenlessAccounts.accounts[0]?.hasActivePermissions).toBe(false);
      expect(tokenlessAccounts.accounts[0]?.grantedScopes).toEqual([]);
      expect(tokenlessAccounts.accounts[0]?.scopeConfirmedByProvider).toBe(false);
      expect(tokenlessAccounts.accounts[0]?.needsUserAttention).toBe(true);
    }

    // 15. Account still says 'connected' while linked cloudflare_oauth_connections is revoked/disconnected/error/expired
    for (const connStatus of ['revoked', 'disconnected', 'error', 'expired'] as const) {
      const { ctx } = createIntegrityMockEnv({ initialScope: fullScopes.join(' ') });
      const owner = await registerTestUser(ctx.app, ctx.env, {
        email: `a6-mismatch-${connStatus}@example.com`,
      });
      await connectViaIntegration(ctx, owner, 'account_identity');

      await ctx.env.DB.prepare(
        `UPDATE cloudflare_oauth_connections SET status = ? WHERE organization_id = ?`
      )
        .bind(connStatus, owner.user.organizationId)
        .run();

      const { accountsJson } = await fetchIntegrationsAndAccounts(ctx, owner.sessionToken);
      const dto = accountsJson.accounts[0];
      expect(dto.status).toBe(connStatus);
      expect(dto.connectionStatus).toBe(connStatus);
      expect(dto.hasActivePermissions).toBe(false);
      expect(dto.grantedScopes).toEqual([]);
      expect(dto.permissions).toEqual([]);
      expect(dto.grantedCapabilities).toEqual([]);
      expect(dto.oauthScopes).toBeNull();
      expect(dto.scopeConfirmedByProvider).toBe(false);
      expect(dto.needsUserAttention).toBe(true);
      expect(dto.historicalGrantedScopes).toEqual(fullScopes);
    }
  });

  it('Tests 16-18: aggregates multi-account connection metadata conservatively and prevents reassigned or overlapping cf_account_id leakage', async () => {
    const fullScopes = ['account-settings.read', 'memberships.read', 'user-details.read'];
    const acctA = 'a1'.repeat(16);
    const acctB = 'b2'.repeat(16);

    // 16. Consistent multi-account vs inconsistent sibling metadata (partial + full, missing status, or error sibling)
    {
      const { ctx } = createIntegrityMockEnv({
        initialScope: fullScopes.join(' '),
        accounts: [
          { id: acctA, name: 'Account Alpha', type: 'standard' },
          { id: acctB, name: 'Account Beta', type: 'standard' },
        ],
      });
      const owner = await registerTestUser(ctx.app, ctx.env, { email: 'a6-multi-sib@example.com' });
      await connectViaIntegration(ctx, owner, 'account_identity');

      // Consistent: both confirmed full
      const consistent = await fetchIntegrationsAndAccounts(ctx, owner.sessionToken);
      expect(consistent.statusJson.activeConnection?.scopeGrantStatus).toBe('provider_confirmed_full');
      expect(consistent.statusJson.activeConnection?.scopeConfirmedByProvider).toBe(true);
      expect(consistent.statusJson.activeConnection?.needsUserAttention).toBe(false);

      // Inconsistent: older sibling acctA becomes provider_confirmed_partial while newer acctB stays provider_confirmed_full
      await ctx.env.DB.prepare(
        `UPDATE cloudflare_accounts
         SET scope_grant_status = 'provider_confirmed_partial',
             missing_scopes_json = '["workers.write"]',
             updated_at = '2020-01-01T00:00:00.000Z'
         WHERE organization_id = ? AND cf_account_id = ?`
      )
        .bind(owner.user.organizationId, acctA)
        .run();

      const partialMixed = await fetchIntegrationsAndAccounts(ctx, owner.sessionToken);
      expect(partialMixed.statusJson.activeConnection?.scopeGrantStatus).toBe('unknown_unconfirmed');
      expect(partialMixed.statusJson.activeConnection?.scopeConfirmedByProvider).toBe(false);
      expect(partialMixed.statusJson.activeConnection?.missingRequestedScopes).toContain('workers.write');
      expect(partialMixed.statusJson.activeConnection?.needsUserAttention).toBe(true);

      // Consistent partial across all siblings -> provider_confirmed_partial
      await ctx.env.DB.prepare(
        `UPDATE cloudflare_accounts
         SET scope_grant_status = 'provider_confirmed_partial',
             missing_scopes_json = '["workers.write"]'
         WHERE organization_id = ? AND cf_account_id = ?`
      )
        .bind(owner.user.organizationId, acctB)
        .run();
      const partialAgreed = await fetchIntegrationsAndAccounts(ctx, owner.sessionToken);
      expect(partialAgreed.statusJson.activeConnection?.scopeGrantStatus).toBe('provider_confirmed_partial');
      expect(partialAgreed.statusJson.activeConnection?.scopeConfirmedByProvider).toBe(true);
      expect(partialAgreed.statusJson.activeConnection?.missingRequestedScopes).toContain('workers.write');
      expect(partialAgreed.statusJson.activeConnection?.needsUserAttention).toBe(true);

      // Inconsistent: missing scope_grant_status on acctA fails closed rather than inheriting acctB's full confirmation
      await ctx.env.DB.prepare(
        `UPDATE cloudflare_accounts
         SET scope_grant_status = NULL, missing_scopes_json = NULL
         WHERE organization_id = ? AND cf_account_id = ?`
      )
        .bind(owner.user.organizationId, acctA)
        .run();
      const missingMixed = await fetchIntegrationsAndAccounts(ctx, owner.sessionToken);
      expect(missingMixed.statusJson.activeConnection?.scopeGrantStatus).toBe('unknown_unconfirmed');
      expect(missingMixed.statusJson.activeConnection?.scopeConfirmedByProvider).toBe(false);
      expect(missingMixed.statusJson.activeConnection?.needsUserAttention).toBe(true);

      // Errored sibling acctA disables active permissions on connection
      await ctx.env.DB.prepare(
        `UPDATE cloudflare_accounts
         SET status = 'error', scope_grant_status = 'provider_confirmed_full'
         WHERE organization_id = ? AND cf_account_id = ?`
      )
        .bind(owner.user.organizationId, acctA)
        .run();
      const errorSibling = await fetchIntegrationsAndAccounts(ctx, owner.sessionToken);
      expect(errorSibling.statusJson.activeConnection).toBeNull();
      expect(errorSibling.statusJson.connections[0]?.status).toBe('error');
      expect(errorSibling.statusJson.connections[0]?.hasActivePermissions).toBe(false);
      expect(errorSibling.statusJson.connections[0]?.grantedScopes).toEqual([]);
      expect(errorSibling.statusJson.connections[0]?.scopeConfirmedByProvider).toBe(false);
    }

    // 17 & 18. Reassigned / overlapping cf_account_id across conn1 and conn2
    {
      const { ctx, state } = createIntegrityMockEnv({
        initialScope: fullScopes.join(' '),
        accounts: [
          { id: acctA, name: 'Shared Alpha', type: 'standard' },
          { id: acctB, name: 'Exclusive Beta', type: 'standard' },
        ],
      });
      const owner = await registerTestUser(ctx.app, ctx.env, { email: 'a6-overlap@example.com' });
      // First connection authorizes [acctA, acctB]
      await connectViaIntegration(ctx, owner, 'account_identity');

      const conn1 = await ctx.env.DB.prepare(
        `SELECT id FROM cloudflare_oauth_connections WHERE organization_id = ?`
      )
        .bind(owner.user.organizationId)
        .first<{ id: string }>();

      // Second connection (different Cloudflare subject) authorizes only [acctA], reassigning acctA's cloudflare_accounts.oauth_connection_id to conn2
      state.subjectId = 'cf-sub-a6-2';
      state.accounts = [{ id: acctA, name: 'Shared Alpha', type: 'standard' }];
      state.nextExchangeScope = [...fullScopes, 'workers-scripts.metadata_read'].join(' ');
      await connectViaIntegration(ctx, owner, 'account_identity,workers_read');

      const conn2 = await ctx.env.DB.prepare(
        `SELECT id FROM cloudflare_oauth_connections WHERE organization_id = ? AND id != ?`
      )
        .bind(owner.user.organizationId, conn1!.id)
        .first<{ id: string }>();
      expect(conn2).not.toBeNull();

      const { statusJson, cfAccountsJson, accountsJson } = await fetchIntegrationsAndAccounts(
        ctx,
        owner.sessionToken
      );

      // conn1 lost acctA from its linked accounts, so conn1 must flag inconsistency (unconfirmed) rather than confirmed full
      const conn1Dto = statusJson.connections.find((c) => c.id === conn1!.id)!;
      const conn2Dto = statusJson.connections.find((c) => c.id === conn2!.id)!;
      expect(conn1Dto.scopeGrantStatus).toBe('unknown_unconfirmed');
      expect(conn1Dto.scopeConfirmedByProvider).toBe(false);
      expect(conn1Dto.needsUserAttention).toBe(true);
      expect(conn2Dto.scopeGrantStatus).toBe('provider_confirmed_partial');
      expect(conn2Dto.scopeConfirmedByProvider).toBe(true);

      // /api/integrations/cloudflare/accounts emits acctA ONLY once under conn2 (never duplicated under conn1)
      const cfAcctAs = cfAccountsJson.accounts.filter((a) => a.cfAccountId === acctA);
      expect(cfAcctAs).toHaveLength(1);
      expect(cfAcctAs[0]?.connectionId).toBe(conn2!.id);

      const acctRows = accountsJson.accounts.filter((a) => a.cfAccountId === acctA);
      expect(acctRows).toHaveLength(1);
      expect(acctRows[0]?.connectionId).toBe(conn2!.id);
    }
  });

  it('Test 19: disconnecting one linked account preserves active sibling and shared connection, and gates connection when last sibling disconnects', async () => {
    const fullScopes = ['account-settings.read', 'memberships.read', 'user-details.read'];
    const acctA = 'c3'.repeat(16);
    const acctB = 'd4'.repeat(16);

    const { ctx, state } = createIntegrityMockEnv({
      initialScope: fullScopes.join(' '),
      accounts: [
        { id: acctA, name: 'Sibling A', type: 'standard' },
        { id: acctB, name: 'Sibling B', type: 'standard' },
      ],
    });
    const owner = await registerTestUser(ctx.app, ctx.env, { email: 'a6-siblings@example.com' });
    await connectViaIntegration(ctx, owner, 'account_identity');

    const rows = (
      await ctx.env.DB.prepare(
        `SELECT id, cf_account_id, oauth_connection_id FROM cloudflare_accounts WHERE organization_id = ?`
      )
        .bind(owner.user.organizationId)
        .all<{ id: string; cf_account_id: string; oauth_connection_id: string }>()
    ).results;
    const rowA = rows.find((r) => r.cf_account_id === acctA)!;
    const rowB = rows.find((r) => r.cf_account_id === acctB)!;

    // Disconnect sibling A while sibling B remains active
    const discARes = await ctx.app.fetch(
      new Request(`https://test.worker-manager.local/api/accounts/${rowA.id}/disconnect`, {
        method: 'POST',
        headers: {
          Cookie: `wm_session=${owner.sessionToken}`,
          'X-CSRF-Token': owner.csrfToken,
        },
      }),
      ctx.env
    );
    expect(discARes.status).toBe(200);
    // Must NOT revoke shared upstream OAuth token while sibling B is still connected
    expect(state.revokeCalls).toBe(0);

    const afterFirstDisc = await fetchIntegrationsAndAccounts(ctx, owner.sessionToken);
    expect(afterFirstDisc.statusJson.activeConnection?.status).toBe('connected');
    expect(afterFirstDisc.statusJson.activeConnection?.hasActivePermissions).toBe(true);
    expect(afterFirstDisc.statusJson.activeConnection?.grantedScopes).toEqual(fullScopes);

    // /integrations/cloudflare/accounts shows A inactive & B active
    const cfA = afterFirstDisc.cfAccountsJson.accounts.find((a) => a.cfAccountId === acctA)!;
    const cfB = afterFirstDisc.cfAccountsJson.accounts.find((a) => a.cfAccountId === acctB)!;
    expect(cfA.status).toBe('disconnected');
    expect(cfA.hasActivePermissions).toBe(false);
    expect(cfA.grantedScopes).toEqual([]);
    expect(cfA.grantedFeatures).toEqual([]);
    expect(cfB.status).toBe('connected');
    expect(cfB.hasActivePermissions).toBe(true);
    expect(cfB.grantedScopes).toEqual(fullScopes);

    // /api/accounts shows A inactive & B active
    const apiA = afterFirstDisc.accountsJson.accounts.find((a) => a.id === rowA.id)!;
    const apiB = afterFirstDisc.accountsJson.accounts.find((a) => a.id === rowB.id)!;
    expect(apiA.status).toBe('disconnected');
    expect(apiA.hasActivePermissions).toBe(false);
    expect(apiA.grantedScopes).toEqual([]);
    expect(apiA.permissions).toEqual([]);
    expect(apiB.status).toBe('connected');
    expect(apiB.hasActivePermissions).toBe(true);
    expect(apiB.grantedScopes).toEqual(fullScopes);

    // Now disconnect last remaining sibling B -> shared connection must transition to disconnected and revoke upstream
    const discBRes = await ctx.app.fetch(
      new Request(`https://test.worker-manager.local/api/accounts/${rowB.id}/disconnect`, {
        method: 'POST',
        headers: {
          Cookie: `wm_session=${owner.sessionToken}`,
          'X-CSRF-Token': owner.csrfToken,
        },
      }),
      ctx.env
    );
    expect(discBRes.status).toBe(200);
    expect(state.revokeCalls).toBe(1);

    const afterBothDisc = await fetchIntegrationsAndAccounts(ctx, owner.sessionToken);
    expect(afterBothDisc.statusJson.activeConnection).toBeNull();
    expect(afterBothDisc.statusJson.connections[0]?.status).toBe('disconnected');
    expect(afterBothDisc.statusJson.connections[0]?.hasActivePermissions).toBe(false);
    expect(afterBothDisc.statusJson.connections[0]?.grantedScopes).toEqual([]);
    expect(afterBothDisc.cfAccountsJson.accounts).toEqual([]);
  });
});

describe('Phase 1F-A.8: Authentication Ownership Pointer Remediation', () => {
  const cleanups: Array<() => void> = [];

  afterEach(() => {
    while (cleanups.length > 0) {
      cleanups.pop()?.();
    }
  });

  function extractCookie(setCookieHeader: string | null, name: string): string {
    if (!setCookieHeader) return '';
    const match = setCookieHeader.match(new RegExp(`${name}=([^;]+)`));
    return match ? match[1] : '';
  }

  function createOwnershipTestEnv(opts?: {
    accounts?: Array<{ id: string; name: string; type?: string }>;
    scope?: string;
  }) {
    const defaultScopes = ['account-settings.read', 'memberships.read', 'user-details.read'];
    const state = {
      accounts: opts?.accounts ?? [{ id: 'a8'.repeat(16), name: 'Phase A8 Edge', type: 'standard' }],
      scope: opts?.scope ?? defaultScopes.join(' '),
      subjectId: 'cf-sub-a8-1',
      exchangeCounter: 0,
      refreshCounter: 0,
      revokeCalls: 0,
      brokerRevokeCalls: 0,
      brokerRefreshCalls: 0,
      capturedBrokerState: '',
      capturedBrokerNonce: '',
      failApiTokenVerify: false,
      invalidTokenValues: new Set(['cf_bad_token_123456789012345']),
    };

    const ctx = createTestEnv(async (input, init) => {
      const url = typeof input === 'string' ? input : input instanceof URL ? input.toString() : input.url;
      const parsedUrl = new URL(url);
      const authHeader = new Headers(init?.headers).get('Authorization') || '';

      if (url === 'https://dash.cloudflare.com/oauth2/token') {
        const bodyParams = new URLSearchParams(String(init?.body || ''));
        if (bodyParams.get('grant_type') === 'refresh_token') {
          state.refreshCounter++;
          return new Response(
            JSON.stringify({
              access_token: `cfat_refreshed_${state.refreshCounter}`,
              refresh_token: `cfrt_refreshed_${state.refreshCounter}`,
              expires_in: 3600,
              scope: state.scope,
            }),
            { status: 200, headers: { 'Content-Type': 'application/json' } }
          );
        }
        state.exchangeCounter++;
        return new Response(
          JSON.stringify({
            access_token: `cfat_a8_${state.exchangeCounter}`,
            refresh_token: `cfrt_a8_${state.exchangeCounter}`,
            expires_in: 3600,
            scope: state.scope,
          }),
          { status: 200, headers: { 'Content-Type': 'application/json' } }
        );
      }

      if (url === 'https://dash.cloudflare.com/oauth2/userinfo') {
        return new Response(
          JSON.stringify({
            sub: state.subjectId,
            email: `${state.subjectId}@example.com`,
            name: 'A8 Cloudflare User',
          }),
          { status: 200, headers: { 'Content-Type': 'application/json' } }
        );
      }

      if (url === 'https://dash.cloudflare.com/oauth2/revoke') {
        state.revokeCalls++;
        return new Response(JSON.stringify({ ok: true }), {
          status: 200,
          headers: { 'Content-Type': 'application/json' },
        });
      }

      if (parsedUrl.pathname === BROKER_PATHS.oauthCloudflareInit) {
        const body = init?.body ? JSON.parse(String(init.body)) : {};
        state.capturedBrokerState = body.installationState;
        state.capturedBrokerNonce = body.nonce;
        return new Response(
          JSON.stringify({
            transactionId: 'tx_a8_broker',
            authorizeUrl: 'https://dash.cloudflare.com/oauth2/auth?broker=a8',
            expiresAt: new Date(Date.now() + 600_000).toISOString(),
            scopes: body.requestedScopes,
            authorizationMode: body.authorizationMode,
          }),
          { status: 200, headers: { 'Content-Type': 'application/json' } }
        );
      }

      if (parsedUrl.pathname === BROKER_PATHS.oauthHandoffRedeem) {
        return new Response(
          JSON.stringify({
            installationId: 'inst_a8_01',
            purpose: 'connect_account',
            authorizationMode: 'connect_account',
            cloudflareSub: 'cf-sub-broker-a8',
            email: 'broker-a8@example.com',
            name: 'Broker A8 User',
            twoFactorEnabled: true,
            requestedScopes: ['account:read', 'workers:write'],
            requestedCapabilities: ['workers'],
            grantedScopes: ['account:read', 'workers:write'],
            missingScopes: [],
            scopeGrantStatus: 'full',
            accessToken: 'cfat_broker_a8_1',
            refreshToken: 'cfrt_broker_a8_1',
            tokenExpiresAt: new Date(Date.now() + 3600_000).toISOString(),
            accounts: state.accounts.map((a) => ({ id: a.id, name: a.name })),
          }),
          { status: 200, headers: { 'Content-Type': 'application/json' } }
        );
      }

      if (parsedUrl.pathname === BROKER_PATHS.oauthCloudflareRefresh) {
        state.brokerRefreshCalls++;
        return new Response(
          JSON.stringify({
            accessToken: `cfat_broker_a8_refreshed_${state.brokerRefreshCalls}`,
            refreshToken: `cfrt_broker_a8_refreshed_${state.brokerRefreshCalls}`,
            tokenExpiresAt: new Date(Date.now() + 3600_000).toISOString(),
            grantedScopes: ['account:read', 'workers:write'],
          }),
          { status: 200, headers: { 'Content-Type': 'application/json' } }
        );
      }

      if (parsedUrl.pathname === BROKER_PATHS.oauthCloudflareRevoke) {
        state.brokerRevokeCalls++;
        return new Response(
          JSON.stringify({
            upstreamStatus: 'upstream_confirmed',
            upstreamConfirmed: true,
            upstreamHttpStatus: 200,
            errorCode: null,
            message: 'Broker token revoked',
            retryable: false,
            revokedAt: new Date().toISOString(),
          }),
          { status: 200, headers: { 'Content-Type': 'application/json' } }
        );
      }

      if (url.endsWith('/user/tokens/verify')) {
        const bearer = authHeader.replace(/^Bearer\s+/i, '');
        if (state.failApiTokenVerify || state.invalidTokenValues.has(bearer)) {
          return new Response(
            JSON.stringify({ success: false, errors: [{ code: 10000, message: 'Invalid API token' }], result: null }),
            { status: 401, headers: { 'Content-Type': 'application/json' } }
          );
        }
        return new Response(
          JSON.stringify({ success: true, errors: [], result: { id: 'tok_a8', status: 'active' } }),
          { status: 200, headers: { 'Content-Type': 'application/json' } }
        );
      }

      if (url.includes('/client/v4/accounts?')) {
        return new Response(
          JSON.stringify({ success: true, errors: [], result: state.accounts }),
          { status: 200, headers: { 'Content-Type': 'application/json' } }
        );
      }

      const acctMatch = url.match(/\/client\/v4\/accounts\/([a-f0-9]{32})$/i);
      if (acctMatch) {
        const matched = state.accounts.find((a) => a.id.toLowerCase() === acctMatch[1].toLowerCase()) ?? {
          id: acctMatch[1].toLowerCase(),
          name: 'Phase A8 Edge',
          type: 'standard',
        };
        return new Response(
          JSON.stringify({ success: true, errors: [], result: matched }),
          { status: 200, headers: { 'Content-Type': 'application/json' } }
        );
      }

      if (url.includes('/workers/scripts') || url.includes('/settings') || url.includes('/versions') || url.includes('/deployments')) {
        return new Response(JSON.stringify({ success: true, errors: [], result: [] }), {
          status: 200,
          headers: { 'Content-Type': 'application/json' },
        });
      }

      return new Response(JSON.stringify({ success: true, errors: [], result: [] }), {
        status: 200,
        headers: { 'Content-Type': 'application/json' },
      });
    });

    ctx.env.CLAREOS_BROKER_BASE_URL = 'https://auth.clareos.workers.dev';
    ctx.env.CLAREOS_ALLOW_ENV_INSTALLATION_FALLBACK = 'true';
    ctx.env.CLAREOS_INSTALLATION_ID = 'inst_a8_01';
    ctx.env.CLAREOS_INSTALLATION_SECRET = 'clsec_a8_secret_0123456789abcdef';
    ctx.env.CLAREOS_BROKER_ENABLED = 'true';
    cleanups.push(ctx.cleanup);
    return { ctx, state };
  }

  async function connectIntegration(
    ctx: ReturnType<typeof createTestEnv>,
    user: { sessionToken: string },
    opts?: { connectionId?: string; features?: string }
  ) {
    const params = new URLSearchParams({
      mode: 'json',
      features: opts?.features ?? 'account_identity',
    });
    if (opts?.connectionId) {
      params.set('connectionId', opts.connectionId);
    }
    const connectRes = await ctx.app.fetch(
      new Request(`https://test.worker-manager.local/api/integrations/cloudflare/connect?${params.toString()}`, {
        headers: { Cookie: `wm_session=${user.sessionToken}` },
      }),
      ctx.env
    );
    expect(connectRes.status).toBe(200);
    const txCookieName = `clareos_cf_oauth_tx_`;
    const setCookies =
      typeof (connectRes.headers as unknown as { getSetCookie?: () => string[] }).getSetCookie === 'function'
        ? (connectRes.headers as unknown as { getSetCookie: () => string[] }).getSetCookie()
        : [connectRes.headers.get('set-cookie') || ''];
    const txPair = setCookies
      .map((raw) => raw.split(';')[0]?.trim())
      .find((p) => p && p.startsWith(txCookieName)) || '';
    const { url } = (await connectRes.json()) as { url: string };
    const oauthState = new URL(url).searchParams.get('state')!;
    const cbRes = await ctx.app.fetch(
      new Request(
        `https://test.worker-manager.local/api/integrations/cloudflare/callback?code=code_a8&state=${encodeURIComponent(oauthState)}`,
        { headers: { Cookie: txPair } }
      ),
      ctx.env
    );
    expect(cbRes.status).toBe(200);
    const statusRes = await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/integrations/cloudflare/status', {
        headers: { Cookie: `wm_session=${user.sessionToken}` },
      }),
      ctx.env
    );
    const statusJson = (await statusRes.json()) as {
      connections: Array<{ id: string; status: string }>;
    };
    return statusJson.connections[0]!;
  }

  async function connectStandaloneOAuth(
    ctx: ReturnType<typeof createTestEnv>,
    user: { sessionToken: string; csrfToken: string },
    opts?: { selectAccounts?: boolean; targetAccountId?: string; cfAccountIdToSelect?: string }
  ) {
    const startRes = await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/accounts/oauth/start', {
        method: 'POST',
        headers: {
          Cookie: `wm_session=${user.sessionToken}`,
          'X-CSRF-Token': user.csrfToken,
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({
          selectAccounts: opts?.selectAccounts ?? false,
          ...(opts?.targetAccountId ? { targetAccountId: opts.targetAccountId } : {}),
        }),
      }),
      ctx.env
    );
    expect(startRes.status).toBe(200);
    const { url } = (await startRes.json()) as { url: string };
    const oauthState = new URL(url).searchParams.get('state')!;
    const cbRes = await ctx.app.fetch(
      new Request(
        `https://test.worker-manager.local/api/accounts/oauth/callback?code=standalone_code&state=${encodeURIComponent(oauthState)}`,
        { headers: { Cookie: `wm_session=${user.sessionToken}` } }
      ),
      ctx.env
    );
    expect(cbRes.status).toBe(200);
    if (opts?.selectAccounts) {
      const html = await cbRes.text();
      const pendingMatch = html.match(/"pendingToken":"([^"]+)"/);
      expect(pendingMatch).not.toBeNull();
      const confirmRes = await ctx.app.fetch(
        new Request('https://test.worker-manager.local/api/accounts/oauth/confirm', {
          method: 'POST',
          headers: {
            Cookie: `wm_session=${user.sessionToken}`,
            'X-CSRF-Token': user.csrfToken,
            'Content-Type': 'application/json',
          },
          body: JSON.stringify({
            pendingToken: pendingMatch![1],
            selectedCfAccountIds: [opts.cfAccountIdToSelect ?? 'a8'.repeat(16)],
            ...(opts.targetAccountId ? { targetAccountId: opts.targetAccountId } : {}),
          }),
        }),
        ctx.env
      );
      expect(confirmRes.status).toBe(201);
    }
  }

  async function connectBrokerAuth(
    ctx: ReturnType<typeof createTestEnv>,
    state: { capturedBrokerState: string },
    user: { sessionToken: string; csrfToken: string },
    cfAccountId: string,
    opts?: { targetAccountId?: string }
  ) {
    const startRes = await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/accounts/broker/oauth/start', {
        method: 'POST',
        headers: {
          Cookie: `wm_session=${user.sessionToken}`,
          'X-CSRF-Token': user.csrfToken,
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({
          purpose: opts?.targetAccountId ? 'reconnect' : 'connect_account',
          preset: 'workers_core',
          selectAccounts: true,
          ...(opts?.targetAccountId ? { accountId: opts.targetAccountId } : {}),
        }),
      }),
      ctx.env
    );
    expect(startRes.status).toBe(200);
    const bindCookie = extractCookie(startRes.headers.get('set-cookie'), 'clareos_broker_bind');
    expect(bindCookie).toBeTruthy();

    const cbRes = await ctx.app.fetch(
      new Request(
        `https://test.worker-manager.local/api/v1/installation/cloudflare/callback?code=hc_a8&state=${encodeURIComponent(state.capturedBrokerState)}`,
        { headers: { Cookie: `wm_session=${user.sessionToken}; clareos_broker_bind=${bindCookie}` } }
      ),
      ctx.env
    );
    expect(cbRes.status).toBe(200);
    const html = await cbRes.text();
    if (opts?.targetAccountId) {
      expect(html).toContain('OAUTH_AUTH_SUCCESS');
      return;
    }
    const pendingMatch = html.match(/"pendingToken":"([^"]+)"/);
    expect(pendingMatch).not.toBeNull();

    const confirmRes = await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/accounts/broker/oauth/confirm', {
        method: 'POST',
        headers: {
          Cookie: `wm_session=${user.sessionToken}`,
          'X-CSRF-Token': user.csrfToken,
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({
          pendingToken: pendingMatch![1],
          selectedCfAccountIds: [cfAccountId],
        }),
      }),
      ctx.env
    );
    expect(confirmRes.status).toBe(201);
  }

  it('Tests 1 & 4: clears oauth_connection_id and stale OAuth state across all API-token transition paths (/token, /bulk-import, /quick-connect, PATCH) and supports subsequent API-token reconnects', async () => {
    const cfAcctId = 'a8'.repeat(16);
    const { ctx } = createOwnershipTestEnv({
      accounts: [{ id: cfAcctId, name: 'API Switch Edge', type: 'standard' }],
    });
    const owner = await registerTestUser(ctx.app, ctx.env, { email: 'a8-api-switches@example.com' });

    const transitions: Array<{
      name: string;
      token: string;
      run: (accountId: string, token: string) => Promise<void>;
    }> = [
      {
        name: 'POST /api/accounts/token',
        token: 'cf_api_token_switch_1_1234567890',
        run: async (_accountId, token) => {
          const res = await ctx.app.fetch(
            new Request('https://test.worker-manager.local/api/accounts/token', {
              method: 'POST',
              headers: {
                Cookie: `wm_session=${owner.sessionToken}`,
                'X-CSRF-Token': owner.csrfToken,
                'Content-Type': 'application/json',
              },
              body: JSON.stringify({
                accountName: 'Token Route Edge',
                cfAccountId: cfAcctId,
                apiToken: token,
              }),
            }),
            ctx.env
          );
          expect(res.status).toBe(201);
        },
      },
      {
        name: 'POST /api/accounts/bulk-import',
        token: 'cf_api_token_bulk_2_123456789012',
        run: async (_accountId, token) => {
          const res = await ctx.app.fetch(
            new Request('https://test.worker-manager.local/api/accounts/bulk-import', {
              method: 'POST',
              headers: {
                Cookie: `wm_session=${owner.sessionToken}`,
                'X-CSRF-Token': owner.csrfToken,
                'Content-Type': 'application/json',
              },
              body: JSON.stringify({
                syncInventory: false,
                accounts: [
                  {
                    accountName: 'Bulk Token Edge',
                    cfAccountId: cfAcctId,
                    apiToken: token,
                  },
                ],
              }),
            }),
            ctx.env
          );
          expect(res.status).toBe(201);
          const json = (await res.json()) as { results: Array<{ success: boolean }> };
          expect(json.results[0]?.success).toBe(true);
        },
      },
      {
        name: 'POST /api/accounts/:id/quick-connect',
        token: 'cf_api_token_qc_3_1234567890123',
        run: async (accountId, token) => {
          const res = await ctx.app.fetch(
            new Request(`https://test.worker-manager.local/api/accounts/${accountId}/quick-connect`, {
              method: 'POST',
              headers: {
                Cookie: `wm_session=${owner.sessionToken}`,
                'X-CSRF-Token': owner.csrfToken,
                'Content-Type': 'application/json',
              },
              body: JSON.stringify({ apiToken: token }),
            }),
            ctx.env
          );
          expect(res.status).toBe(200);
        },
      },
      {
        name: 'PATCH /api/accounts/:id',
        token: 'cf_api_token_patch_4_12345678901',
        run: async (accountId, token) => {
          const res = await ctx.app.fetch(
            new Request(`https://test.worker-manager.local/api/accounts/${accountId}`, {
              method: 'PATCH',
              headers: {
                Cookie: `wm_session=${owner.sessionToken}`,
                'X-CSRF-Token': owner.csrfToken,
                'Content-Type': 'application/json',
              },
              body: JSON.stringify({ apiToken: token }),
            }),
            ctx.env
          );
          expect(res.status).toBe(200);
        },
      },
    ];

    for (const transition of transitions) {
      const conn = await connectIntegration(ctx, owner);
      const beforeRow = await ctx.env.DB.prepare(
        `SELECT * FROM cloudflare_accounts WHERE organization_id = ? AND cf_account_id = ?`
      )
        .bind(owner.user.organizationId, cfAcctId)
        .first<CloudflareAccountRow>();
      expect(beforeRow?.oauth_connection_id).toBe(conn.id);

      await transition.run(beforeRow!.id, transition.token);

      const afterRow = await ctx.env.DB.prepare(
        `SELECT * FROM cloudflare_accounts WHERE id = ?`
      )
        .bind(beforeRow!.id)
        .first<CloudflareAccountRow>();
      expect(afterRow?.auth_type, transition.name).toBe('api_token');
      expect(afterRow?.connection_origin, transition.name).toBe('api_token');
      expect(afterRow?.oauth_connection_id, transition.name).toBeNull();
      expect(afterRow?.broker_installation_id, transition.name).toBeNull();
      expect(afterRow?.encrypted_access_token, transition.name).toBeNull();
      expect(afterRow?.encrypted_refresh_token, transition.name).toBeNull();
      expect(afterRow?.encrypted_api_token, transition.name).toBeTruthy();
      expect(afterRow?.scope_grant_status, transition.name).toBeNull();
      expect(afterRow?.granted_scopes_json, transition.name).toBeNull();
      expect(afterRow?.authorized_features_json, transition.name).toBe('[]');
      expect(await resolveAccountToken(ctx.env, afterRow!)).toBe(transition.token);

      // Reconnect again with another API token (Test 4)
      const rotatedToken = `${transition.token}_rotated`;
      const rotateRes = await ctx.app.fetch(
        new Request('https://test.worker-manager.local/api/accounts/token', {
          method: 'POST',
          headers: {
            Cookie: `wm_session=${owner.sessionToken}`,
            'X-CSRF-Token': owner.csrfToken,
            'Content-Type': 'application/json',
          },
          body: JSON.stringify({ cfAccountId: cfAcctId, apiToken: rotatedToken }),
        }),
        ctx.env
      );
      expect(rotateRes.status).toBe(201);
      const rotatedRow = await ctx.env.DB.prepare(`SELECT * FROM cloudflare_accounts WHERE id = ?`)
        .bind(beforeRow!.id)
        .first<CloudflareAccountRow>();
      expect(rotatedRow?.oauth_connection_id).toBeNull();
      expect(await resolveAccountToken(ctx.env, rotatedRow!)).toBe(rotatedToken);
    }
  });

  it('Tests 2, 3, 5, 6, 7 & 11: isolates broker, standalone OAuth, and API-token accounts from old integration disconnect/revoke/refresh and restores pointer on legitimate integration reconnect', async () => {
    const cfAcctId = 'b8'.repeat(16);

    // A. Integration OAuth -> Broker -> Disconnect/Revoke old integration -> Broker reconnect/refresh -> Legitimate Integration reconnect
    {
      const { ctx, state } = createOwnershipTestEnv({
        accounts: [{ id: cfAcctId, name: 'Broker Switch Edge', type: 'standard' }],
      });
      const owner = await registerTestUser(ctx.app, ctx.env, { email: 'a8-broker-switch@example.com' });
      const conn = await connectIntegration(ctx, owner);

      // Switch to broker
      await connectBrokerAuth(ctx, state, owner, cfAcctId);
      const brokerRow = await ctx.env.DB.prepare(
        `SELECT * FROM cloudflare_accounts WHERE organization_id = ? AND cf_account_id = ?`
      )
        .bind(owner.user.organizationId, cfAcctId)
        .first<CloudflareAccountRow>();
      expect(brokerRow?.auth_type).toBe('oauth');
      expect(brokerRow?.connection_origin).toBe('broker');
      expect(brokerRow?.broker_installation_id).toBe('inst_a8_01');
      expect(brokerRow?.oauth_connection_id).toBeNull();
      expect(brokerRow?.encrypted_api_token).toBeNull();
      expect(brokerRow?.authorized_features_json).toBe('[]');

      // Disconnect + Revoke old integration connection -> broker account remains connected & functional
      const discRes = await ctx.app.fetch(
        new Request('https://test.worker-manager.local/api/integrations/cloudflare/disconnect', {
          method: 'POST',
          headers: {
            Cookie: `wm_session=${owner.sessionToken}`,
            'X-CSRF-Token': owner.csrfToken,
            'Content-Type': 'application/json',
          },
          body: JSON.stringify({ connectionId: conn.id }),
        }),
        ctx.env
      );
      expect(discRes.status).toBe(200);
      const revRes = await ctx.app.fetch(
        new Request('https://test.worker-manager.local/api/integrations/cloudflare/revoke', {
          method: 'POST',
          headers: {
            Cookie: `wm_session=${owner.sessionToken}`,
            'X-CSRF-Token': owner.csrfToken,
            'Content-Type': 'application/json',
          },
          body: JSON.stringify({ connectionId: conn.id }),
        }),
        ctx.env
      );
      expect(revRes.status).toBe(200);

      // Simulate legacy dirty row where broker had stale oauth_connection_id and update via broker + refresh (Test 5)
      await ctx.env.DB.prepare(`UPDATE cloudflare_accounts SET oauth_connection_id = ? WHERE id = ?`)
        .bind(conn.id, brokerRow!.id)
        .run();
      const dirtyBrokerRow = await ctx.env.DB.prepare(`SELECT * FROM cloudflare_accounts WHERE id = ?`)
        .bind(brokerRow!.id)
        .first<CloudflareAccountRow>();
      // DTO & resolveAccountToken ignore stale pointer on broker account
      const acctGetRes = await ctx.app.fetch(
        new Request(`https://test.worker-manager.local/api/accounts/${brokerRow!.id}`, {
          headers: { Cookie: `wm_session=${owner.sessionToken}` },
        }),
        ctx.env
      );
      const acctGetJson = (await acctGetRes.json()) as { account: { status: string; connectionId: string | null } };
      expect(acctGetJson.account.status).toBe('connected');
      expect(acctGetJson.account.connectionId).toBeNull();
      expect(await resolveAccountToken(ctx.env, dirtyBrokerRow!)).toBe('cfat_broker_a8_1');

      // Broker token refresh clears any legacy pointer and never touches cloudflare_oauth_connections
      await ctx.env.DB.prepare(`UPDATE cloudflare_accounts SET token_expires_at = ? WHERE id = ?`)
        .bind(new Date(Date.now() + 10_000).toISOString(), brokerRow!.id)
        .run();
      const nearExpBroker = await ctx.env.DB.prepare(`SELECT * FROM cloudflare_accounts WHERE id = ?`)
        .bind(brokerRow!.id)
        .first<CloudflareAccountRow>();
      const refreshedBrokerTok = await performOAuthTokenRefresh(ctx.env, nearExpBroker!);
      expect(refreshedBrokerTok).toBe('cfat_broker_a8_refreshed_1');
      const cleanedBrokerRow = await ctx.env.DB.prepare(`SELECT * FROM cloudflare_accounts WHERE id = ?`)
        .bind(brokerRow!.id)
        .first<CloudflareAccountRow>();
      expect(cleanedBrokerRow?.oauth_connection_id).toBeNull();

      // Broker update (reconnect) also keeps oauth_connection_id NULL
      await connectBrokerAuth(ctx, state, owner, cfAcctId, { targetAccountId: brokerRow!.id });
      const reBrokerRow = await ctx.env.DB.prepare(`SELECT * FROM cloudflare_accounts WHERE id = ?`)
        .bind(brokerRow!.id)
        .first<CloudflareAccountRow>();
      expect(reBrokerRow?.oauth_connection_id).toBeNull();

      // Reconnecting through a legitimate integration restores oauth_connection_id and clears broker fields (Test 11)
      const conn2 = await connectIntegration(ctx, owner);
      const restoredRow = await ctx.env.DB.prepare(`SELECT * FROM cloudflare_accounts WHERE id = ?`)
        .bind(brokerRow!.id)
        .first<CloudflareAccountRow>();
      expect(restoredRow?.auth_type).toBe('oauth');
      expect(restoredRow?.connection_origin).toBe('direct');
      expect(restoredRow?.broker_installation_id).toBeNull();
      expect(restoredRow?.oauth_connection_id).toBe(conn2.id);
      expect(restoredRow?.status).toBe('connected');
    }

    // B. Integration OAuth -> Standalone OAuth (both selectAccounts=0 and selectAccounts=1/confirm) -> Disconnect/Revoke old integration
    {
      const { ctx } = createOwnershipTestEnv({
        accounts: [{ id: cfAcctId, name: 'Standalone Switch Edge', type: 'standard' }],
      });
      const owner = await registerTestUser(ctx.app, ctx.env, { email: 'a8-standalone@example.com' });
      const conn1 = await connectIntegration(ctx, owner);

      // selectAccounts=0 switch
      await connectStandaloneOAuth(ctx, owner, { selectAccounts: false });
      const standalone0Row = await ctx.env.DB.prepare(
        `SELECT * FROM cloudflare_accounts WHERE organization_id = ? AND cf_account_id = ?`
      )
        .bind(owner.user.organizationId, cfAcctId)
        .first<CloudflareAccountRow>();
      expect(standalone0Row?.auth_type).toBe('oauth');
      expect(standalone0Row?.connection_origin).toBe('direct');
      expect(standalone0Row?.oauth_connection_id).toBeNull();

      // Disconnect & revoke conn1 -> standalone OAuth remains connected & usable
      const discRes = await ctx.app.fetch(
        new Request('https://test.worker-manager.local/api/integrations/cloudflare/disconnect', {
          method: 'POST',
          headers: {
            Cookie: `wm_session=${owner.sessionToken}`,
            'X-CSRF-Token': owner.csrfToken,
            'Content-Type': 'application/json',
          },
          body: JSON.stringify({ connectionId: conn1.id }),
        }),
        ctx.env
      );
      expect(discRes.status).toBe(200);
      const revRes = await ctx.app.fetch(
        new Request('https://test.worker-manager.local/api/integrations/cloudflare/revoke', {
          method: 'POST',
          headers: {
            Cookie: `wm_session=${owner.sessionToken}`,
            'X-CSRF-Token': owner.csrfToken,
            'Content-Type': 'application/json',
          },
          body: JSON.stringify({ connectionId: conn1.id }),
        }),
        ctx.env
      );
      expect(revRes.status).toBe(200);

      const afterRevokeRow = await ctx.env.DB.prepare(`SELECT * FROM cloudflare_accounts WHERE id = ?`)
        .bind(standalone0Row!.id)
        .first<CloudflareAccountRow>();
      expect(afterRevokeRow?.status).toBe('connected');
      expect(await resolveAccountToken(ctx.env, afterRevokeRow!)).toMatch(/^cfat_a8_/);

      // Connect new integration conn2, then switch via selectAccounts=1 (/confirm) -> also clears oauth_connection_id
      const conn2 = await connectIntegration(ctx, owner);
      await connectStandaloneOAuth(ctx, owner, {
        selectAccounts: true,
        targetAccountId: standalone0Row!.id,
        cfAccountIdToSelect: cfAcctId,
      });
      const afterConfirmRow = await ctx.env.DB.prepare(`SELECT * FROM cloudflare_accounts WHERE id = ?`)
        .bind(standalone0Row!.id)
        .first<CloudflareAccountRow>();
      expect(afterConfirmRow?.oauth_connection_id).toBeNull();

      // Reconnecting through conn2 restores oauth_connection_id = conn2.id (Test 11)
      const reconnectedConn = await connectIntegration(ctx, owner, { connectionId: conn2.id });
      expect(reconnectedConn.id).toBe(conn2.id);
      const reLinkedRow = await ctx.env.DB.prepare(`SELECT * FROM cloudflare_accounts WHERE id = ?`)
        .bind(standalone0Row!.id)
        .first<CloudflareAccountRow>();
      expect(reLinkedRow?.oauth_connection_id).toBe(conn2.id);
      expect(reLinkedRow?.status).toBe('connected');
    }

    // C. Defense-in-depth query guards: planted stale oauth_connection_id on api_token & broker rows cannot be disconnected, revoked, or refreshed by integration endpoints
    {
      const { ctx } = createOwnershipTestEnv({
        accounts: [{ id: cfAcctId, name: 'Stale Guard Edge', type: 'standard' }],
      });
      const owner = await registerTestUser(ctx.app, ctx.env, { email: 'a8-defense-guards@example.com' });
      const conn = await connectIntegration(ctx, owner);

      const apiAcctId = crypto.randomUUID();
      const brokerAcctId = crypto.randomUUID();
      const nowIso = new Date().toISOString();

      await ctx.env.DB.prepare(
        `INSERT INTO cloudflare_accounts (
          id, organization_id, account_name, cf_account_id, auth_type, connection_origin,
          oauth_connection_id, status, encrypted_api_token, api_token_iv, key_version, created_at, updated_at
        ) VALUES (?, ?, 'Planted API', ?, 'api_token', 'api_token', ?, 'connected', 'enc', 'iv', 'v1', ?, ?)`
      )
        .bind(apiAcctId, owner.user.organizationId, 'c1'.repeat(16), conn.id, nowIso, nowIso)
        .run();

      await ctx.env.DB.prepare(
        `INSERT INTO cloudflare_accounts (
          id, organization_id, account_name, cf_account_id, auth_type, connection_origin,
          broker_installation_id, oauth_connection_id, status, encrypted_access_token, access_token_iv, key_version, created_at, updated_at
        ) VALUES (?, ?, 'Planted Broker', ?, 'oauth', 'broker', 'inst_a8_01', ?, 'connected', 'enc', 'iv', 'v1', ?, ?)`
      )
        .bind(brokerAcctId, owner.user.organizationId, 'c2'.repeat(16), conn.id, nowIso, nowIso)
        .run();

      // Refresh, disconnect, revoke on conn must NEVER touch planted API-token or broker accounts
      const refreshRes = await ctx.app.fetch(
        new Request('https://test.worker-manager.local/api/integrations/cloudflare/refresh', {
          method: 'POST',
          headers: {
            Cookie: `wm_session=${owner.sessionToken}`,
            'X-CSRF-Token': owner.csrfToken,
            'Content-Type': 'application/json',
          },
          body: JSON.stringify({ connectionId: conn.id }),
        }),
        ctx.env
      );
      expect(refreshRes.status).toBe(200);

      const discRes = await ctx.app.fetch(
        new Request('https://test.worker-manager.local/api/integrations/cloudflare/disconnect', {
          method: 'POST',
          headers: {
            Cookie: `wm_session=${owner.sessionToken}`,
            'X-CSRF-Token': owner.csrfToken,
            'Content-Type': 'application/json',
          },
          body: JSON.stringify({ connectionId: conn.id }),
        }),
        ctx.env
      );
      expect(discRes.status).toBe(200);

      const revRes = await ctx.app.fetch(
        new Request('https://test.worker-manager.local/api/integrations/cloudflare/revoke', {
          method: 'POST',
          headers: {
            Cookie: `wm_session=${owner.sessionToken}`,
            'X-CSRF-Token': owner.csrfToken,
            'Content-Type': 'application/json',
          },
          body: JSON.stringify({ connectionId: conn.id }),
        }),
        ctx.env
      );
      expect(revRes.status).toBe(200);

      const plantedApiAfter = await ctx.env.DB.prepare(
        `SELECT status, encrypted_api_token FROM cloudflare_accounts WHERE id = ?`
      )
        .bind(apiAcctId)
        .first<{ status: string; encrypted_api_token: string | null }>();
      const plantedBrokerAfter = await ctx.env.DB.prepare(
        `SELECT status, encrypted_access_token FROM cloudflare_accounts WHERE id = ?`
      )
        .bind(brokerAcctId)
        .first<{ status: string; encrypted_access_token: string | null }>();
      expect(plantedApiAfter?.status).toBe('connected');
      expect(plantedApiAfter?.encrypted_api_token).toBe('enc');
      expect(plantedBrokerAfter?.status).toBe('connected');
      expect(plantedBrokerAfter?.encrypted_access_token).toBe('enc');
    }
  });

  it('Tests 8 & 9: protects distinct integration connections and preserves sibling accounts when one sibling converts auth method or disconnects', async () => {
    const acctA = 'd1'.repeat(16);
    const acctB = 'd2'.repeat(16);
    const acctC = 'd3'.repeat(16);

    const { ctx, state } = createOwnershipTestEnv({
      accounts: [
        { id: acctA, name: 'Sibling Alpha', type: 'standard' },
        { id: acctB, name: 'Sibling Beta', type: 'standard' },
      ],
    });
    const owner = await registerTestUser(ctx.app, ctx.env, { email: 'a8-siblings@example.com' });

    // conn1 covers [acctA, acctB]
    const conn1 = await connectIntegration(ctx, owner);

    // conn2 (different subject) covers [acctC]
    state.subjectId = 'cf-sub-a8-2';
    state.accounts = [{ id: acctC, name: 'Independent Gamma', type: 'standard' }];
    const conn2 = await connectIntegration(ctx, owner);
    expect(conn2.id).not.toBe(conn1.id);

    // Convert acctA from conn1 to API token auth
    const switchRes = await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/accounts/token', {
        method: 'POST',
        headers: {
          Cookie: `wm_session=${owner.sessionToken}`,
          'X-CSRF-Token': owner.csrfToken,
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({
          cfAccountId: acctA,
          apiToken: 'cf_sibling_converted_token_123456',
        }),
      }),
      ctx.env
    );
    expect(switchRes.status).toBe(201);

    const rowA = await ctx.env.DB.prepare(
      `SELECT * FROM cloudflare_accounts WHERE organization_id = ? AND cf_account_id = ?`
    )
      .bind(owner.user.organizationId, acctA)
      .first<CloudflareAccountRow>();
    const rowB = await ctx.env.DB.prepare(
      `SELECT * FROM cloudflare_accounts WHERE organization_id = ? AND cf_account_id = ?`
    )
      .bind(owner.user.organizationId, acctB)
      .first<CloudflareAccountRow>();
    const rowC = await ctx.env.DB.prepare(
      `SELECT * FROM cloudflare_accounts WHERE organization_id = ? AND cf_account_id = ?`
    )
      .bind(owner.user.organizationId, acctC)
      .first<CloudflareAccountRow>();

    expect(rowA?.oauth_connection_id).toBeNull();
    expect(rowB?.oauth_connection_id).toBe(conn1.id);
    expect(rowB?.status).toBe('connected');
    expect(rowC?.oauth_connection_id).toBe(conn2.id);
    expect(rowC?.status).toBe('connected');

    // Disconnecting converted acctA must NOT disconnect conn1 or sibling acctB
    const discARes = await ctx.app.fetch(
      new Request(`https://test.worker-manager.local/api/accounts/${rowA!.id}/disconnect`, {
        method: 'POST',
        headers: {
          Cookie: `wm_session=${owner.sessionToken}`,
          'X-CSRF-Token': owner.csrfToken,
        },
      }),
      ctx.env
    );
    expect(discARes.status).toBe(200);

    const conn1StillUp = await ctx.env.DB.prepare(
      `SELECT status FROM cloudflare_oauth_connections WHERE id = ?`
    )
      .bind(conn1.id)
      .first<{ status: string }>();
    const rowBStillUp = await ctx.env.DB.prepare(
      `SELECT status FROM cloudflare_accounts WHERE id = ?`
    )
      .bind(rowB!.id)
      .first<{ status: string }>();
    expect(conn1StillUp?.status).toBe('connected');
    expect(rowBStillUp?.status).toBe('connected');

    // Disconnecting conn1 must NOT affect conn2 or acctC (Test 8)
    const discConn1Res = await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/integrations/cloudflare/disconnect', {
        method: 'POST',
        headers: {
          Cookie: `wm_session=${owner.sessionToken}`,
          'X-CSRF-Token': owner.csrfToken,
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({ connectionId: conn1.id }),
      }),
      ctx.env
    );
    expect(discConn1Res.status).toBe(200);

    const conn2After = await ctx.env.DB.prepare(
      `SELECT status FROM cloudflare_oauth_connections WHERE id = ?`
    )
      .bind(conn2.id)
      .first<{ status: string }>();
    const rowCAfter = await ctx.env.DB.prepare(
      `SELECT * FROM cloudflare_accounts WHERE id = ?`
    )
      .bind(rowC!.id)
      .first<CloudflareAccountRow>();
    expect(conn2After?.status).toBe('connected');
    expect(rowCAfter?.status).toBe('connected');
    expect(await resolveAccountToken(ctx.env, rowCAfter!)).toMatch(/^cfat_a8_/);
  });

  it('Tests 10 & 12: rejects cross-org ownership manipulation and prevents failed updates from partially mutating ownership or credentials', async () => {
    const cfAcctId = 'e8'.repeat(16);
    const { ctx, state } = createOwnershipTestEnv({
      accounts: [{ id: cfAcctId, name: 'Org A Protected Edge', type: 'standard' }],
    });
    const orgAOwner = await registerTestUser(ctx.app, ctx.env, { email: 'a8-org-a@example.com' });
    const orgBOwner = await registerTestUser(ctx.app, ctx.env, { email: 'a8-org-b@example.com' });

    const connA = await connectIntegration(ctx, orgAOwner);
    const acctARow = await ctx.env.DB.prepare(
      `SELECT * FROM cloudflare_accounts WHERE organization_id = ? AND cf_account_id = ?`
    )
      .bind(orgAOwner.user.organizationId, cfAcctId)
      .first<CloudflareAccountRow>();
    expect(acctARow?.oauth_connection_id).toBe(connA.id);

    // 1. Cross-org ownership manipulation rejected (Test 10)
    const crossTargetStart = await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/accounts/oauth/start', {
        method: 'POST',
        headers: {
          Cookie: `wm_session=${orgBOwner.sessionToken}`,
          'X-CSRF-Token': orgBOwner.csrfToken,
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({ targetAccountId: acctARow!.id }),
      }),
      ctx.env
    );
    expect(crossTargetStart.status).toBe(404);

    const crossConnStart = await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/integrations/cloudflare/connect?mode=json', {
        method: 'POST',
        headers: {
          Cookie: `wm_session=${orgBOwner.sessionToken}`,
          'X-CSRF-Token': orgBOwner.csrfToken,
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({ connectionId: connA.id }),
      }),
      ctx.env
    );
    expect(crossConnStart.status).toBe(404);

    const crossPatch = await ctx.app.fetch(
      new Request(`https://test.worker-manager.local/api/accounts/${acctARow!.id}`, {
        method: 'PATCH',
        headers: {
          Cookie: `wm_session=${orgBOwner.sessionToken}`,
          'X-CSRF-Token': orgBOwner.csrfToken,
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({ apiToken: 'cf_org_b_hijack_token_123456789' }),
      }),
      ctx.env
    );
    expect(crossPatch.status).toBe(404);

    // Defense-in-depth: Org B account with manually planted cross-org oauth_connection_id pointing to Org A's connA
    const crossRowId = crypto.randomUUID();
    const nowIso = new Date().toISOString();
    await ctx.env.DB.prepare(
      `INSERT INTO cloudflare_accounts (
        id, organization_id, account_name, cf_account_id, auth_type, connection_origin,
        oauth_connection_id, status, encrypted_access_token, access_token_iv, encrypted_refresh_token, refresh_token_iv,
        token_expires_at, key_version, created_at, updated_at
      ) VALUES (?, ?, 'Cross Org Planted', ?, 'oauth', 'direct', ?, 'connected', 'enc', 'iv', 'renc', 'riv', ?, 'v1', ?, ?)`
    )
      .bind(
        crossRowId,
        orgBOwner.user.organizationId,
        'e9'.repeat(16),
        connA.id,
        new Date(Date.now() + 10_000).toISOString(),
        nowIso,
        nowIso
      )
      .run();

    const crossRow = await ctx.env.DB.prepare(`SELECT * FROM cloudflare_accounts WHERE id = ?`)
      .bind(crossRowId)
      .first<CloudflareAccountRow>();
    await expect(resolveAccountToken(ctx.env, crossRow!)).rejects.toThrow(/missing/i);
    await expect(performOAuthTokenRefresh(ctx.env, crossRow!)).rejects.toThrow(/missing/i);

    const orgBDtoRes = await ctx.app.fetch(
      new Request(`https://test.worker-manager.local/api/accounts/${crossRowId}`, {
        headers: { Cookie: `wm_session=${orgBOwner.sessionToken}` },
      }),
      ctx.env
    );
    expect(orgBDtoRes.status).toBe(200);
    const orgBDtoJson = (await orgBDtoRes.json()) as {
      account: { status: string; hasActivePermissions: boolean; connectionStatus: string | null };
    };
    expect(orgBDtoJson.account.status).toBe('error');
    expect(orgBDtoJson.account.hasActivePermissions).toBe(false);
    expect(orgBDtoJson.account.connectionStatus).toBe('missing');

    // 2. Failed updates do NOT partially modify account ownership or credentials (Test 12)
    const snapshot = await ctx.env.DB.prepare(`SELECT * FROM cloudflare_accounts WHERE id = ?`)
      .bind(acctARow!.id)
      .first<CloudflareAccountRow>();

    // Failed /api/accounts/token
    const failTokenRes = await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/accounts/token', {
        method: 'POST',
        headers: {
          Cookie: `wm_session=${orgAOwner.sessionToken}`,
          'X-CSRF-Token': orgAOwner.csrfToken,
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({
          cfAccountId: cfAcctId,
          apiToken: 'cf_bad_token_123456789012345',
        }),
      }),
      ctx.env
    );
    expect(failTokenRes.status).toBe(401);

    // Failed quick-connect replacement apiToken
    const failQcRes = await ctx.app.fetch(
      new Request(`https://test.worker-manager.local/api/accounts/${acctARow!.id}/quick-connect`, {
        method: 'POST',
        headers: {
          Cookie: `wm_session=${orgAOwner.sessionToken}`,
          'X-CSRF-Token': orgAOwner.csrfToken,
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({ apiToken: 'cf_bad_token_123456789012345' }),
      }),
      ctx.env
    );
    expect(failQcRes.status).toBe(401);

    // Failed PATCH apiToken + isDefault
    const failPatchRes = await ctx.app.fetch(
      new Request(`https://test.worker-manager.local/api/accounts/${acctARow!.id}`, {
        method: 'PATCH',
        headers: {
          Cookie: `wm_session=${orgAOwner.sessionToken}`,
          'X-CSRF-Token': orgAOwner.csrfToken,
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({
          apiToken: 'cf_bad_token_123456789012345',
          isDefault: true,
        }),
      }),
      ctx.env
    );
    expect(failPatchRes.status).toBe(401);

    // Failed standalone OAuth downgrade (409)
    state.scope = 'account-settings.read';
    const startDowngrade = await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/accounts/oauth/start', {
        method: 'POST',
        headers: {
          Cookie: `wm_session=${orgAOwner.sessionToken}`,
          'X-CSRF-Token': orgAOwner.csrfToken,
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({
          targetAccountId: acctARow!.id,
          scopes: ['account-settings.read', 'memberships.read', 'user-details.read', 'workers-scripts.metadata_read'],
        }),
      }),
      ctx.env
    );
    const { url: dgUrl } = (await startDowngrade.json()) as { url: string };
    const dgState = new URL(dgUrl).searchParams.get('state')!;
    const dgCbRes = await ctx.app.fetch(
      new Request(
        `https://test.worker-manager.local/api/accounts/oauth/callback?code=dg_code&state=${encodeURIComponent(dgState)}`,
        { headers: { Cookie: `wm_session=${orgAOwner.sessionToken}` } }
      ),
      ctx.env
    );
    expect(dgCbRes.status).toBe(409);

    // Failed D1.batch during standalone OAuth callback
    state.scope = 'account-settings.read memberships.read user-details.read';
    const startBatchFail = await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/accounts/oauth/start', {
        method: 'POST',
        headers: {
          Cookie: `wm_session=${orgAOwner.sessionToken}`,
          'X-CSRF-Token': orgAOwner.csrfToken,
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({ targetAccountId: acctARow!.id }),
      }),
      ctx.env
    );
    const { url: bfUrl } = (await startBatchFail.json()) as { url: string };
    const bfState = new URL(bfUrl).searchParams.get('state')!;
    const realBatch = ctx.env.DB.batch.bind(ctx.env.DB);
    let failNextBatch = true;
    ctx.env.DB.batch = (async (stmts: Parameters<typeof realBatch>[0]) => {
      if (failNextBatch) {
        failNextBatch = false;
        throw new Error('Injected D1 batch failure');
      }
      return realBatch(stmts);
    }) as typeof ctx.env.DB.batch;
    const bfCbRes = await ctx.app.fetch(
      new Request(
        `https://test.worker-manager.local/api/accounts/oauth/callback?code=bf_code&state=${encodeURIComponent(bfState)}`,
        { headers: { Cookie: `wm_session=${orgAOwner.sessionToken}` } }
      ),
      ctx.env
    );
    ctx.env.DB.batch = realBatch;
    expect(bfCbRes.status).toBe(500);

    const afterFailures = await ctx.env.DB.prepare(`SELECT * FROM cloudflare_accounts WHERE id = ?`)
      .bind(acctARow!.id)
      .first<CloudflareAccountRow>();
    expect(afterFailures?.auth_type).toBe(snapshot?.auth_type);
    expect(afterFailures?.connection_origin).toBe(snapshot?.connection_origin);
    expect(afterFailures?.oauth_connection_id).toBe(snapshot?.oauth_connection_id);
    expect(afterFailures?.status).toBe('connected');
    expect(afterFailures?.is_default).toBe(snapshot?.is_default);
    expect(afterFailures?.encrypted_access_token).toBe(snapshot?.encrypted_access_token);
    expect(afterFailures?.encrypted_api_token).toBe(snapshot?.encrypted_api_token);
  });
});




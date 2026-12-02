import { afterEach, describe, expect, it } from 'vitest';
import { hashPasswordArgon2id } from '../src/worker/crypto';
import { createTestEnv, registerTestUser } from './test-harness';

describe('Phase 2B — Security Center', () => {
  const cleanups: Array<() => void> = [];

  afterEach(() => {
    while (cleanups.length > 0) {
      cleanups.pop()?.();
    }
  });

  async function seedAccount(
    ctx: ReturnType<typeof createTestEnv>,
    reg: Awaited<ReturnType<typeof registerTestUser>>,
    cfAccountId: string,
    token = 'cfat_secret_phase2b_token_9876543210'
  ): Promise<string> {
    await ctx.env.DB.prepare(`UPDATE users SET email_verified = 1 WHERE id = ?`).bind(reg.user.id).run();
    const res = await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/accounts/token', {
        method: 'POST',
        headers: {
          Cookie: `wm_session=${reg.sessionToken}`,
          'X-CSRF-Token': reg.csrfToken,
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({
          accountName: `Account-${cfAccountId.slice(0, 6)}`,
          cfAccountId,
          apiToken: token,
        }),
      }),
      ctx.env
    );
    expect(res.status).toBe(201);
    const data = (await res.json()) as { account: { id: string } };
    return data.account.id;
  }

  function createSecurityCloudflareHarness(options?: {
    denyManagedWaf?: boolean;
    denyGraphqlEvents?: boolean;
    graphqlStatus?: number;
    leakTokenInError?: string;
    emptyEvents?: boolean;
    siteverifyHostname?: string;
  }) {
    const cfAcctA = 'aa'.repeat(16);
    const cfAcctB = 'bb'.repeat(16);

    const zones = new Map<string, { id: string; name: string; status: string; account: { id: string; name: string } }>([
      ['zone-a1', { id: 'zone-a1', name: 'shield.example.com', status: 'active', account: { id: cfAcctA, name: 'Acct A' } }],
      ['zone-b1', { id: 'zone-b1', name: 'other.example.org', status: 'active', account: { id: cfAcctB, name: 'Acct B' } }],
    ]);

    let customRules: Array<{ id: string; expression: string; action: string; description?: string; enabled?: boolean }> = [
      {
        id: 'waf-rule-existing',
        expression: '(http.request.uri.path contains "/wp-admin")',
        action: 'block',
        description: 'Block WP Admin',
        enabled: true,
      },
    ];

    let fwRules: Array<{
      id: string;
      mode: string;
      configuration: { target: string; value: string };
      notes?: string;
    }> = [
      {
        id: 'fw-rule-1',
        mode: 'whitelist',
        configuration: { target: 'ip', value: '198.51.100.10' },
        notes: 'Trusted HQ',
      },
    ];

    const accessApps = new Map<
      string,
      { id: string; name: string; domain: string; type: string; session_duration: string }
    >([
      [
        'app-1',
        {
          id: 'app-1',
          name: 'Internal Ops',
          domain: 'ops.shield.example.com',
          type: 'self_hosted',
          session_duration: '12h',
        },
      ],
    ]);

    const accessPoliciesByApp = new Map<
      string,
      Array<{
        id: string;
        name: string;
        decision: string;
        precedence?: number;
        include: Array<Record<string, unknown>>;
      }>
    >([['app-1', []]]);

    const widgets = new Map<
      string,
      { sitekey: string; name: string; mode: string; domains: string[]; secret?: string }
    >([
      [
        '0x4AAAAAA_SITEKEY_1',
        {
          sitekey: '0x4AAAAAA_SITEKEY_1',
          name: 'Default Login Widget',
          mode: 'managed',
          domains: ['shield.example.com'],
          secret: '0x4AAAAAA_RAW_WIDGET_SECRET_SHOULD_BE_REDACTED',
        },
      ],
    ]);

    let seq = 1;

    const jsonRes = (body: unknown, status = 200) =>
      new Response(JSON.stringify(body), {
        status,
        headers: { 'Content-Type': 'application/json' },
      });

    const fetchImpl: typeof fetch = async (input, init) => {
      const url = typeof input === 'string' ? input : input instanceof URL ? input.toString() : input.url;
      const pathname = new URL(url).pathname;
      const method = (init?.method || 'GET').toUpperCase();
      let bodyObj: Record<string, unknown> | null = null;
      let formParams: URLSearchParams | null = null;
      if (init?.body && typeof init.body === 'string') {
        const trimmed = init.body.trim();
        if (trimmed.startsWith('{') || trimmed.startsWith('[')) {
          try {
            bodyObj = JSON.parse(trimmed) as Record<string, unknown>;
          } catch {
            bodyObj = null;
          }
        } else {
          formParams = new URLSearchParams(trimmed);
        }
      }

      if (url.includes('/user/tokens/verify')) {
        return new Response(JSON.stringify({ success: true, errors: [], result: { id: 'tok-1', status: 'active' } }), {
          status: 200,
        });
      }

      const acctMatch = url.match(/\/accounts\/([a-f0-9]{32})$/);
      if (acctMatch && method === 'GET') {
        return new Response(JSON.stringify({ success: true, errors: [], result: { id: acctMatch[1], name: 'Acct' } }), {
          status: 200,
        });
      }

      // Turnstile siteverify
      if (pathname.endsWith('/turnstile/v0/siteverify') && method === 'POST') {
        const token = String(formParams?.get('response') || bodyObj?.response || '');
        if (token.startsWith('valid-')) {
          return new Response(
            JSON.stringify({
              success: true,
              challenge_ts: new Date().toISOString(),
              hostname: options?.siteverifyHostname || 'shield.example.com',
              action: 'login',
            }),
            { status: 200 }
          );
        }
        return new Response(
          JSON.stringify({
            success: false,
            'error-codes': ['invalid-input-response'],
          }),
          { status: 200 }
        );
      }

      // Zones list & detail
      if (pathname.endsWith('/zones') && method === 'GET') {
        return new Response(JSON.stringify({ success: true, errors: [], result: Array.from(zones.values()) }), {
          status: 200,
        });
      }
      const zoneDetailMatch = url.match(/\/zones\/([^/?]+)$/);
      if (zoneDetailMatch && method === 'GET') {
        const z = zones.get(zoneDetailMatch[1]);
        if (!z) {
          return new Response(JSON.stringify({ success: false, errors: [{ code: 1003, message: 'Zone not found' }] }), {
            status: 404,
          });
        }
        return new Response(JSON.stringify({ success: true, errors: [], result: z }), { status: 200 });
      }

      // Account rulesets
      if (url.includes(`/accounts/${cfAcctA}/rulesets`) && method === 'GET') {
        if (options?.leakTokenInError) {
          return new Response(
            JSON.stringify({
              success: false,
              errors: [{ code: 9109, message: `Unauthorized Bearer ${options.leakTokenInError}` }],
            }),
            { status: 403 }
          );
        }
        return new Response(
          JSON.stringify({
            success: true,
            errors: [],
            result: [{ id: 'acct-rs-1', name: 'Account Baseline', phase: 'http_request_firewall_custom', kind: 'custom' }],
          }),
          { status: 200 }
        );
      }

      // Zone rulesets
      if (url.includes('/zones/zone-a1/rulesets/phases/http_request_firewall_custom/entrypoint')) {
        if (method === 'GET') {
          return new Response(
            JSON.stringify({
              success: true,
              errors: [],
              result: { id: 'custom-rs-1', phase: 'http_request_firewall_custom', rules: customRules },
            }),
            { status: 200 }
          );
        }
        if (method === 'PUT') {
          const incoming = Array.isArray(bodyObj?.rules) ? bodyObj.rules : [];
          customRules = incoming.map((r: Record<string, unknown>, i: number) => ({
            id: typeof r.id === 'string' && r.id ? r.id : `waf-rule-${seq++}-${i}`,
            expression: String(r.expression || ''),
            action: String(r.action || 'block'),
            description: typeof r.description === 'string' ? r.description : undefined,
            enabled: typeof r.enabled === 'boolean' ? r.enabled : true,
          }));
          return new Response(
            JSON.stringify({
              success: true,
              errors: [],
              result: { id: 'custom-rs-1', phase: 'http_request_firewall_custom', rules: customRules },
            }),
            { status: 200 }
          );
        }
      }

      if (url.includes('/zones/zone-a1/rulesets/phases/http_request_firewall_managed/entrypoint') && method === 'GET') {
        if (options?.denyManagedWaf) {
          return new Response(
            JSON.stringify({ success: false, errors: [{ code: 10000, message: 'Forbidden managed WAF scope' }] }),
            { status: 403 }
          );
        }
        return new Response(
          JSON.stringify({
            success: true,
            errors: [],
            result: {
              id: 'managed-rs-1',
              phase: 'http_request_firewall_managed',
              rules: [{ id: 'cf-managed-1', description: 'Cloudflare Managed Ruleset', action: 'execute', enabled: true }],
            },
          }),
          { status: 200 }
        );
      }

      if (pathname.endsWith('/zones/zone-a1/rulesets') && method === 'GET') {
        return new Response(
          JSON.stringify({
            success: true,
            errors: [],
            result: [
              { id: 'custom-rs-1', name: 'Zone Custom Rules', phase: 'http_request_firewall_custom', kind: 'zone' },
              ...(options?.denyManagedWaf
                ? []
                : [{ id: 'managed-rs-1', name: 'Cloudflare Managed', phase: 'http_request_firewall_managed', kind: 'managed' }]),
            ],
          }),
          { status: 200 }
        );
      }

      // Firewall access rules
      if (pathname.endsWith('/zones/zone-a1/firewall/access_rules/rules')) {
        if (method === 'GET') {
          return new Response(JSON.stringify({ success: true, errors: [], result: fwRules }), { status: 200 });
        }
        if (method === 'POST') {
          const created = {
            id: `fw-rule-${++seq}`,
            mode: String(bodyObj?.mode),
            configuration: bodyObj?.configuration as { target: string; value: string },
            notes: (bodyObj?.notes as string) || '',
          };
          fwRules.push(created);
          return new Response(JSON.stringify({ success: true, errors: [], result: created }), { status: 200 });
        }
      }

      const fwSingleMatch = pathname.match(/\/zones\/zone-a1\/firewall\/access_rules\/rules\/([^/?]+)$/);
      if (fwSingleMatch) {
        const id = fwSingleMatch[1];
        const idx = fwRules.findIndex((r) => r.id === id);
        if (idx === -1) {
          return new Response(JSON.stringify({ success: false, errors: [{ code: 10001, message: 'Rule not found' }] }), {
            status: 404,
          });
        }
        if (method === 'PATCH') {
          fwRules[idx] = {
            ...fwRules[idx],
            mode: bodyObj.mode ?? fwRules[idx].mode,
            notes: bodyObj.notes ?? fwRules[idx].notes,
          };
          return new Response(JSON.stringify({ success: true, errors: [], result: fwRules[idx] }), { status: 200 });
        }
        if (method === 'DELETE') {
          fwRules = fwRules.filter((r) => r.id !== id);
          return new Response(JSON.stringify({ success: true, errors: [], result: { id } }), { status: 200 });
        }
      }

      // GraphQL Security Events
      if (url.includes('/graphql') && method === 'POST') {
        if (options?.denyGraphqlEvents) {
          return new Response(
            JSON.stringify({
              data: null,
              errors: [{ message: 'Authentication error or insufficient Analytics permissions for firewallEventsAdaptiveGroups.' }],
            }),
            { status: options?.graphqlStatus || 403 }
          );
        }
        const events = options?.emptyEvents
          ? []
          : [
              {
                action: 'block',
                clientCountryName: 'RU',
                clientIP: '198.51.100.77',
                clientRequestHTTPMethodName: 'POST',
                clientRequestPath: '/wp-login.php',
                datetime: new Date().toISOString(),
                rayName: 'ray-test-1',
                ruleId: 'waf-rule-existing',
                source: 'firewallCustom',
              },
              {
                action: 'managed_challenge',
                clientCountryName: 'US',
                clientIP: '203.0.113.88',
                clientRequestHTTPMethodName: 'GET',
                clientRequestPath: '/api/login',
                datetime: new Date().toISOString(),
                rayName: 'ray-test-2',
                ruleId: 'fw-rule-1',
                source: 'bic',
              },
            ];
        return new Response(
          JSON.stringify({
            data: { viewer: { zones: [{ firewallEventsAdaptive: events }] } },
            errors: [],
          }),
          { status: 200 }
        );
      }

      // Zero Trust Identity Providers
      if (pathname.endsWith(`/accounts/${cfAcctA}/access/identity_providers`) && method === 'GET') {
        return new Response(
          JSON.stringify({
            success: true,
            errors: [],
            result: [
              {
                id: 'idp-1',
                name: 'Okta Enterprise',
                type: 'okta',
                config: {
                  client_id: 'okta-client-public',
                  client_secret: 'SUPER_SECRET_OKTA_CLIENT_SECRET_1234',
                  okta_account: 'https://acme.okta.com',
                },
                scim_config: {
                  enabled: true,
                  secret: 'SUPER_SECRET_SCIM_BEARER_TOKEN_5678',
                },
              },
            ],
          }),
          { status: 200 }
        );
      }

      // Access Apps CRUD
      if (pathname.endsWith(`/accounts/${cfAcctA}/access/apps`)) {
        if (method === 'GET') {
          return jsonRes({
            success: true,
            errors: [],
            result: Array.from(accessApps.values()),
            result_info: { page: 1, per_page: 50, count: accessApps.size, total_count: accessApps.size },
          });
        }
        if (method === 'POST') {
          const id = `app-${++seq}`;
          const created = {
            id,
            name: String(bodyObj?.name),
            domain: String(bodyObj?.domain),
            type: String(bodyObj?.type || 'self_hosted'),
            session_duration: String(bodyObj?.session_duration || '24h'),
          };
          accessApps.set(id, created);
          accessPoliciesByApp.set(id, []);
          return new Response(JSON.stringify({ success: true, errors: [], result: created }), { status: 200 });
        }
      }

      const accessPolicySingleMatch = pathname.match(/\/accounts\/([a-f0-9]{32})\/access\/apps\/([^/]+)\/policies\/([^/?]+)$/);
      if (accessPolicySingleMatch) {
        const appId = accessPolicySingleMatch[2];
        const polId = accessPolicySingleMatch[3];
        const list = accessPoliciesByApp.get(appId) || [];
        const idx = list.findIndex((p) => p.id === polId);
        if (idx === -1) {
          return new Response(JSON.stringify({ success: false, errors: [{ message: 'Policy not found' }] }), {
            status: 404,
          });
        }
        if (method === 'PUT') {
          list[idx] = {
            ...list[idx],
            name: String(bodyObj?.name ?? list[idx].name),
            decision: String(bodyObj?.decision ?? list[idx].decision),
            precedence: (bodyObj?.precedence as number) ?? list[idx].precedence,
            include: (bodyObj?.include as Array<Record<string, unknown>>) ?? list[idx].include,
          };
          accessPoliciesByApp.set(appId, list);
          return new Response(JSON.stringify({ success: true, errors: [], result: list[idx] }), { status: 200 });
        }
        if (method === 'DELETE') {
          accessPoliciesByApp.set(
            appId,
            list.filter((p) => p.id !== polId)
          );
          return new Response(JSON.stringify({ success: true, errors: [], result: { id: polId } }), { status: 200 });
        }
      }

      const accessPoliciesListMatch = pathname.match(/\/accounts\/([a-f0-9]{32})\/access\/apps\/([^/]+)\/policies$/);
      if (accessPoliciesListMatch) {
        const appId = accessPoliciesListMatch[2];
        const list = accessPoliciesByApp.get(appId) || [];
        if (method === 'GET') {
          return new Response(JSON.stringify({ success: true, errors: [], result: list }), { status: 200 });
        }
        if (method === 'POST') {
          const created = {
            id: `pol-${++seq}`,
            name: String(bodyObj?.name),
            decision: String(bodyObj?.decision),
            precedence: Number(bodyObj?.precedence || 1),
            include: (bodyObj?.include as Array<Record<string, unknown>>) || [],
          };
          list.push(created);
          accessPoliciesByApp.set(appId, list);
          return new Response(JSON.stringify({ success: true, errors: [], result: created }), { status: 200 });
        }
      }

      const accessAppSingleMatch = pathname.match(/\/accounts\/([a-f0-9]{32})\/access\/apps\/([^/?]+)$/);
      if (accessAppSingleMatch) {
        const appId = accessAppSingleMatch[2];
        const existing = accessApps.get(appId);
        if (!existing) {
          return new Response(JSON.stringify({ success: false, errors: [{ message: 'Access app not found' }] }), {
            status: 404,
          });
        }
        if (method === 'GET') {
          return new Response(JSON.stringify({ success: true, errors: [], result: existing }), { status: 200 });
        }
        if (method === 'PUT') {
          const updated = {
            ...existing,
            name: (bodyObj?.name as string) ?? existing.name,
            domain: (bodyObj?.domain as string) ?? existing.domain,
            type: (bodyObj?.type as string) ?? existing.type,
            session_duration: (bodyObj?.session_duration as string) ?? existing.session_duration,
          };
          accessApps.set(appId, updated);
          return new Response(JSON.stringify({ success: true, errors: [], result: updated }), { status: 200 });
        }
        if (method === 'DELETE') {
          accessApps.delete(appId);
          return new Response(JSON.stringify({ success: true, errors: [], result: { id: appId } }), { status: 200 });
        }
      }

      // Turnstile Widgets CRUD
      if (pathname.endsWith(`/accounts/${cfAcctA}/challenges/widgets`)) {
        if (method === 'GET') {
          return new Response(JSON.stringify({ success: true, errors: [], result: Array.from(widgets.values()) }), {
            status: 200,
          });
        }
        if (method === 'POST') {
          const sitekey = `0x4AAAAAA_NEW_${++seq}`;
          const created = {
            sitekey,
            name: String(bodyObj?.name),
            mode: String(bodyObj?.mode || 'managed'),
            domains: (bodyObj?.domains as string[]) || [],
            secret: `0x4AAAAAA_CREATED_SECRET_${seq}`,
          };
          widgets.set(sitekey, created);
          return new Response(JSON.stringify({ success: true, errors: [], result: created }), { status: 200 });
        }
      }

      const widgetSingleMatch = pathname.match(/\/accounts\/([a-f0-9]{32})\/challenges\/widgets\/([^/?]+)$/);
      if (widgetSingleMatch) {
        const sitekey = widgetSingleMatch[2];
        const existing = widgets.get(sitekey);
        if (!existing) {
          return new Response(JSON.stringify({ success: false, errors: [{ message: 'Widget not found' }] }), {
            status: 404,
          });
        }
        if (method === 'PUT') {
          const updated = {
            ...existing,
            name: bodyObj.name ?? existing.name,
            domains: bodyObj.domains ?? existing.domains,
            mode: bodyObj.mode ?? existing.mode,
          };
          widgets.set(sitekey, updated);
          return new Response(JSON.stringify({ success: true, errors: [], result: updated }), { status: 200 });
        }
        if (method === 'DELETE') {
          widgets.delete(sitekey);
          return new Response(JSON.stringify({ success: true, errors: [], result: { sitekey } }), { status: 200 });
        }
      }

      return new Response(JSON.stringify({ success: true, errors: [], result: [] }), { status: 200 });
    };

    return { cfAcctA, cfAcctB, fetchImpl };
  }

  it('enforces multi-tenant org isolation, account-zone ownership, RBAC permissions, and verified email on security endpoints', async () => {
    const harness = createSecurityCloudflareHarness();
    const ctx = createTestEnv(harness.fetchImpl);
    cleanups.push(ctx.cleanup);

    const orgA = await registerTestUser(ctx.app, ctx.env, { email: 'orgA-sec@example.com' });
    const orgB = await registerTestUser(ctx.app, ctx.env, { email: 'orgB-sec@example.com' });
    const accountA = await seedAccount(ctx, orgA, harness.cfAcctA);

    // Cross-org access to Org A's accountId -> 404
    const crossOrg = await ctx.app.fetch(
      new Request(`https://test.worker-manager.local/api/security/${accountA}/posture?zoneId=zone-a1`, {
        headers: { Cookie: `wm_session=${orgB.sessionToken}` },
      }),
      ctx.env
    );
    expect([403, 404]).toContain(crossOrg.status);

    // Account A trying to access Zone B owned by cfAcctB -> 403
    const wrongZone = await ctx.app.fetch(
      new Request(`https://test.worker-manager.local/api/security/${accountA}/firewall/zones/zone-b1/rules`, {
        headers: { Cookie: `wm_session=${orgA.sessionToken}` },
      }),
      ctx.env
    );
    expect(wrongZone.status).toBe(403);

    // Unverified org admin blocked on sensitive mutation
    const unverifiedAdmin = await registerTestUser(ctx.app, ctx.env, { email: 'unverified-sec@example.com' });
    const unverifiedRes = await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/security/turnstile-config', {
        method: 'PUT',
        headers: {
          Cookie: `wm_session=${unverifiedAdmin.sessionToken}`,
          'X-CSRF-Token': unverifiedAdmin.csrfToken,
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({ siteKey: '0x4AAAAA_TEST', enabled: false }),
      }),
      { ...ctx.env, REQUIRE_EMAIL_VERIFICATION: 'true' }
    );
    expect(unverifiedRes.status).toBe(403);

    // Viewer user inside Org A -> 403 on security.manage endpoints
    const viewerUserId = 'viewer-sec-1';
    const hash = hashPasswordArgon2id('ViewerPass123!');
    await ctx.env.DB.prepare(
      `INSERT INTO users (id, email, full_name, password_hash, email_verified, created_at, updated_at)
       VALUES (?, 'viewer-sec@example.com', 'Viewer', ?, 1, datetime('now'), datetime('now'))`
    )
      .bind(viewerUserId, hash)
      .run();
    await ctx.env.DB.prepare(
      `INSERT INTO organization_members (id, organization_id, user_id, role, custom_permissions_json, created_at, updated_at)
       VALUES ('om-viewer-sec-1', ?, ?, 'viewer', '{}', datetime('now'), datetime('now'))`
    )
      .bind(orgA.user.organizationId, viewerUserId)
      .run();

    const viewerLogin = await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/auth/login', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ email: 'viewer-sec@example.com', password: 'ViewerPass123!' }),
      }),
      ctx.env
    );
    expect(viewerLogin.status).toBe(200);
    const viewerCookie = (viewerLogin.headers.get('set-cookie') || '').match(/wm_session=([^;]+)/)?.[1] || '';

    const viewerRes = await ctx.app.fetch(
      new Request(`https://test.worker-manager.local/api/security/${accountA}/waf/rulesets?zoneId=zone-a1`, {
        headers: { Cookie: `wm_session=${viewerCookie}` },
      }),
      ctx.env
    );
    expect(viewerRes.status).toBe(403);
  });

  it('validates WAF expressions, preserves existing custom rules on add/edit/delete, and reports unavailable managed rulesets truthfully', async () => {
    const harness = createSecurityCloudflareHarness({ denyManagedWaf: true });
    const ctx = createTestEnv(harness.fetchImpl);
    cleanups.push(ctx.cleanup);

    const admin = await registerTestUser(ctx.app, ctx.env);
    const accountA = await seedAccount(ctx, admin, harness.cfAcctA);

    // Inspect rulesets: managed should report unavailable rather than pretending active
    const inspectRes = await ctx.app.fetch(
      new Request(`https://test.worker-manager.local/api/security/${accountA}/waf/rulesets?zoneId=zone-a1`, {
        headers: { Cookie: `wm_session=${admin.sessionToken}` },
      }),
      ctx.env
    );
    expect(inspectRes.status).toBe(200);
    const inspectBody = (await inspectRes.json()) as {
      availability: { managedRulesetsAvailable: boolean; customRulesetAvailable: boolean };
      customRuleset: { rules: Array<{ id: string; description?: string }> };
    };
    expect(inspectBody.availability.customRulesetAvailable).toBe(true);
    expect(inspectBody.availability.managedRulesetsAvailable).toBe(false);
    expect(inspectBody.customRuleset.rules).toHaveLength(1);

    // Expression validator rejects invalid syntax
    const badExprRes = await ctx.app.fetch(
      new Request(`https://test.worker-manager.local/api/security/${accountA}/waf/validate-expression`, {
        method: 'POST',
        headers: {
          Cookie: `wm_session=${admin.sessionToken}`,
          'X-CSRF-Token': admin.csrfToken,
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({ expression: '(http.request.uri.path contains "/admin" and' }),
      }),
      ctx.env
    );
    expect(badExprRes.status).toBe(200);
    const badExpr = (await badExprRes.json()) as { validation: { valid: boolean; errors: string[] } };
    expect(badExpr.validation.valid).toBe(false);
    expect(badExpr.validation.errors.length).toBeGreaterThan(0);

    // Adding a single rule preserves the pre-existing rule
    const addRuleRes = await ctx.app.fetch(
      new Request(`https://test.worker-manager.local/api/security/${accountA}/waf/zones/zone-a1/custom-rules/rules`, {
        method: 'POST',
        headers: {
          Cookie: `wm_session=${admin.sessionToken}`,
          'X-CSRF-Token': admin.csrfToken,
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({
          description: 'Challenge login burst',
          action: 'managed_challenge',
          expression: '(http.request.uri.path eq "/login" and ip.geoip.country ne "US")',
          enabled: true,
        }),
      }),
      ctx.env
    );
    expect(addRuleRes.status).toBe(201);
    const addedBody = (await addRuleRes.json()) as {
      ruleset: { rules: Array<{ id: string; description?: string; enabled?: boolean }> };
    };
    expect(addedBody.ruleset.rules).toHaveLength(2);
    expect(addedBody.ruleset.rules[0].id).toBe('waf-rule-existing');
    const createdRuleId = addedBody.ruleset.rules[1].id;

    // PATCH toggles only the created rule
    const patchRes = await ctx.app.fetch(
      new Request(
        `https://test.worker-manager.local/api/security/${accountA}/waf/zones/zone-a1/custom-rules/rules/${createdRuleId}`,
        {
          method: 'PATCH',
          headers: {
            Cookie: `wm_session=${admin.sessionToken}`,
            'X-CSRF-Token': admin.csrfToken,
            'Content-Type': 'application/json',
          },
          body: JSON.stringify({
            description: 'Challenge login burst',
            action: 'managed_challenge',
            expression: '(http.request.uri.path eq "/login" and ip.geoip.country ne "US")',
            enabled: false,
          }),
        }
      ),
      ctx.env
    );
    expect(patchRes.status).toBe(200);
    const patchedBody = (await patchRes.json()) as {
      ruleset: { rules: Array<{ id: string; enabled?: boolean }> };
    };
    expect(patchedBody.ruleset.rules.find((r) => r.id === 'waf-rule-existing')?.enabled).toBe(true);
    expect(patchedBody.ruleset.rules.find((r) => r.id === createdRuleId)?.enabled).toBe(false);

    // DELETE requires confirm: true
    const unconfirmedDel = await ctx.app.fetch(
      new Request(
        `https://test.worker-manager.local/api/security/${accountA}/waf/zones/zone-a1/custom-rules/rules/${createdRuleId}`,
        {
          method: 'DELETE',
          headers: {
            Cookie: `wm_session=${admin.sessionToken}`,
            'X-CSRF-Token': admin.csrfToken,
            'Content-Type': 'application/json',
          },
          body: JSON.stringify({ confirm: false }),
        }
      ),
      ctx.env
    );
    expect(unconfirmedDel.status).toBe(400);

    const confirmedDel = await ctx.app.fetch(
      new Request(
        `https://test.worker-manager.local/api/security/${accountA}/waf/zones/zone-a1/custom-rules/rules/${createdRuleId}`,
        {
          method: 'DELETE',
          headers: {
            Cookie: `wm_session=${admin.sessionToken}`,
            'X-CSRF-Token': admin.csrfToken,
            'Content-Type': 'application/json',
          },
          body: JSON.stringify({ confirm: true }),
        }
      ),
      ctx.env
    );
    expect(confirmedDel.status).toBe(200);
    const delBody = (await confirmedDel.json()) as { ruleset: { rules: Array<{ id: string }> } };
    expect(delBody.ruleset.rules).toHaveLength(1);
    expect(delBody.ruleset.rules[0].id).toBe('waf-rule-existing');
  });

  it('validates IP/CIDR/Country/ASN firewall rules, blocks duplicates, and supports PATCH & confirmed DELETE', async () => {
    const harness = createSecurityCloudflareHarness();
    const ctx = createTestEnv(harness.fetchImpl);
    cleanups.push(ctx.cleanup);

    const admin = await registerTestUser(ctx.app, ctx.env);
    const accountA = await seedAccount(ctx, admin, harness.cfAcctA);

    // Invalid IP & invalid country rejected
    const badIp = await ctx.app.fetch(
      new Request(`https://test.worker-manager.local/api/security/${accountA}/firewall/zones/zone-a1/rules`, {
        method: 'POST',
        headers: {
          Cookie: `wm_session=${admin.sessionToken}`,
          'X-CSRF-Token': admin.csrfToken,
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({ mode: 'block', target: 'ip', value: '999.999.1.1' }),
      }),
      ctx.env
    );
    expect(badIp.status).toBe(400);

    const badCountry = await ctx.app.fetch(
      new Request(`https://test.worker-manager.local/api/security/${accountA}/firewall/zones/zone-a1/rules`, {
        method: 'POST',
        headers: {
          Cookie: `wm_session=${admin.sessionToken}`,
          'X-CSRF-Token': admin.csrfToken,
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({ mode: 'block', target: 'country', value: 'USA' }),
      }),
      ctx.env
    );
    expect(badCountry.status).toBe(400);

    // Duplicate IP blocked with 409
    const dupRes = await ctx.app.fetch(
      new Request(`https://test.worker-manager.local/api/security/${accountA}/firewall/zones/zone-a1/rules`, {
        method: 'POST',
        headers: {
          Cookie: `wm_session=${admin.sessionToken}`,
          'X-CSRF-Token': admin.csrfToken,
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({ mode: 'block', target: 'ip', value: '198.51.100.10' }),
      }),
      ctx.env
    );
    expect(dupRes.status).toBe(409);

    // Valid country creation normalizes lowercase 'de' -> 'DE'
    const countryRes = await ctx.app.fetch(
      new Request(`https://test.worker-manager.local/api/security/${accountA}/firewall/zones/zone-a1/rules`, {
        method: 'POST',
        headers: {
          Cookie: `wm_session=${admin.sessionToken}`,
          'X-CSRF-Token': admin.csrfToken,
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({ mode: 'managed_challenge', target: 'country', value: 'de', notes: 'Challenge DE' }),
      }),
      ctx.env
    );
    expect(countryRes.status).toBe(201);
    const created = (await countryRes.json()) as {
      rule: { id: string; configuration: { target: string; value: string } };
    };
    expect(created.rule.configuration.value).toBe('DE');

    // PATCH updates mode
    const patchRes = await ctx.app.fetch(
      new Request(
        `https://test.worker-manager.local/api/security/${accountA}/firewall/zones/zone-a1/rules/${created.rule.id}`,
        {
          method: 'PATCH',
          headers: {
            Cookie: `wm_session=${admin.sessionToken}`,
            'X-CSRF-Token': admin.csrfToken,
            'Content-Type': 'application/json',
          },
          body: JSON.stringify({ mode: 'block', notes: 'Escalated to block' }),
        }
      ),
      ctx.env
    );
    expect(patchRes.status).toBe(200);
    const patched = (await patchRes.json()) as { rule: { mode: string; notes: string } };
    expect(patched.rule.mode).toBe('block');

    // DELETE requires confirm: true
    const delFail = await ctx.app.fetch(
      new Request(
        `https://test.worker-manager.local/api/security/${accountA}/firewall/zones/zone-a1/rules/${created.rule.id}`,
        {
          method: 'DELETE',
          headers: {
            Cookie: `wm_session=${admin.sessionToken}`,
            'X-CSRF-Token': admin.csrfToken,
          },
        }
      ),
      ctx.env
    );
    expect(delFail.status).toBe(400);

    const delOk = await ctx.app.fetch(
      new Request(
        `https://test.worker-manager.local/api/security/${accountA}/firewall/zones/zone-a1/rules/${created.rule.id}`,
        {
          method: 'DELETE',
          headers: {
            Cookie: `wm_session=${admin.sessionToken}`,
            'X-CSRF-Token': admin.csrfToken,
            'Content-Type': 'application/json',
          },
          body: JSON.stringify({ confirm: true }),
        }
      ),
      ctx.env
    );
    expect(delOk.status).toBe(200);
  });

  it('filters Security Events and clearly distinguishes unavailable telemetry from zero matching events', async () => {
    // Case 1: Live telemetry with filters
    const liveHarness = createSecurityCloudflareHarness();
    const ctxLive = createTestEnv(liveHarness.fetchImpl);
    cleanups.push(ctxLive.cleanup);
    const admin1 = await registerTestUser(ctxLive.app, ctxLive.env);
    const acct1 = await seedAccount(ctxLive, admin1, liveHarness.cfAcctA);

    const filteredRes = await ctxLive.app.fetch(
      new Request(
        `https://test.worker-manager.local/api/security/${acct1}/events?zoneId=zone-a1&action=block&search=wp-login`,
        { headers: { Cookie: `wm_session=${admin1.sessionToken}` } }
      ),
      ctxLive.env
    );
    expect(filteredRes.status).toBe(200);
    const filteredBody = (await filteredRes.json()) as {
      available: boolean;
      availabilityStatus: string;
      events: Array<{ rayName: string; category: string }>;
    };
    expect(filteredBody.available).toBe(true);
    expect(filteredBody.availabilityStatus).toBe('available');
    expect(filteredBody.events).toHaveLength(1);
    expect(filteredBody.events[0].rayName).toBe('ray-test-1');
    expect(filteredBody.events[0].category).toBe('Custom WAF Rule');

    // Case 2: GraphQL 403 permission error -> available: false (never misreported as 0 events)
    const deniedHarness = createSecurityCloudflareHarness({ denyGraphqlEvents: true, graphqlStatus: 403 });
    const ctxDenied = createTestEnv(deniedHarness.fetchImpl);
    cleanups.push(ctxDenied.cleanup);
    const admin2 = await registerTestUser(ctxDenied.app, ctxDenied.env);
    const acct2 = await seedAccount(ctxDenied, admin2, deniedHarness.cfAcctA);

    const deniedRes = await ctxDenied.app.fetch(
      new Request(`https://test.worker-manager.local/api/security/${acct2}/events?zoneId=zone-a1`, {
        headers: { Cookie: `wm_session=${admin2.sessionToken}` },
      }),
      ctxDenied.env
    );
    expect(deniedRes.status).toBe(200);
    const deniedBody = (await deniedRes.json()) as {
      available: boolean;
      availabilityStatus: string;
      unavailableReason: string | null;
      events: unknown[];
    };
    expect(deniedBody.available).toBe(false);
    expect(deniedBody.availabilityStatus).toBe('unavailable');
    expect(deniedBody.unavailableReason).toBeTruthy();

    // Case 3: GraphQL 200 empty -> available: true, events: []
    const emptyHarness = createSecurityCloudflareHarness({ emptyEvents: true });
    const ctxEmpty = createTestEnv(emptyHarness.fetchImpl);
    cleanups.push(ctxEmpty.cleanup);
    const admin3 = await registerTestUser(ctxEmpty.app, ctxEmpty.env);
    const acct3 = await seedAccount(ctxEmpty, admin3, emptyHarness.cfAcctA);

    const emptyRes = await ctxEmpty.app.fetch(
      new Request(`https://test.worker-manager.local/api/security/${acct3}/events?zoneId=zone-a1`, {
        headers: { Cookie: `wm_session=${admin3.sessionToken}` },
      }),
      ctxEmpty.env
    );
    expect(emptyRes.status).toBe(200);
    const emptyBody = (await emptyRes.json()) as { available: boolean; availabilityStatus: string; events: unknown[] };
    expect(emptyBody.available).toBe(true);
    expect(emptyBody.availabilityStatus).toBe('available');
    expect(emptyBody.events).toEqual([]);
  });

  it('redacts Zero Trust IdP secrets, manages Access apps/policies, and verifies protection state before claiming protected', async () => {
    const harness = createSecurityCloudflareHarness();
    const ctx = createTestEnv(harness.fetchImpl);
    cleanups.push(ctx.cleanup);

    const admin = await registerTestUser(ctx.app, ctx.env);
    const accountA = await seedAccount(ctx, admin, harness.cfAcctA);

    // 1. Discover Access apps & verify IdP secrets are stripped
    const listRes = await ctx.app.fetch(
      new Request(`https://test.worker-manager.local/api/security/${accountA}/access/apps`, {
        headers: { Cookie: `wm_session=${admin.sessionToken}` },
      }),
      ctx.env
    );
    expect(listRes.status).toBe(200);
    const rawListText = await listRes.text();
    expect(rawListText).not.toContain('SUPER_SECRET_OKTA_CLIENT_SECRET_1234');
    expect(rawListText).not.toContain('SUPER_SECRET_SCIM_BEARER_TOKEN_5678');

    const listBody = JSON.parse(rawListText) as {
      applications: Array<{ id: string; verificationStatus: string }>;
      identityProviders: Array<{ id: string; hasClientSecret: boolean; hasScimSecret: boolean; scimEnabled: boolean }>;
    };
    expect(listBody.applications[0].verificationStatus).toBe('not_configured');
    expect(listBody.identityProviders[0].hasClientSecret).toBe(true);
    expect(listBody.identityProviders[0].hasScimSecret).toBe(true);
    expect(listBody.identityProviders[0].scimEnabled).toBe(true);

    // 2. Verifying app with 0 policies returns not_configured (never claims protected)
    const verifyEmptyRes = await ctx.app.fetch(
      new Request(`https://test.worker-manager.local/api/security/${accountA}/access/apps/app-1/verify`, {
        method: 'POST',
        headers: {
          Cookie: `wm_session=${admin.sessionToken}`,
          'X-CSRF-Token': admin.csrfToken,
        },
      }),
      ctx.env
    );
    expect(verifyEmptyRes.status).toBe(200);
    const verifyEmptyBody = (await verifyEmptyRes.json()) as {
      verification: { status: string; policyCount: number; issues: string[] };
    };
    expect(verifyEmptyBody.verification.status).toBe('not_configured');
    expect(verifyEmptyBody.verification.policyCount).toBe(0);

    // 3. Invalid policy selector rejected
    const badPolRes = await ctx.app.fetch(
      new Request(`https://test.worker-manager.local/api/security/${accountA}/access/apps/app-1/policies`, {
        method: 'POST',
        headers: {
          Cookie: `wm_session=${admin.sessionToken}`,
          'X-CSRF-Token': admin.csrfToken,
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({
          name: 'Bad Email Domain',
          decision: 'allow',
          include: [{ email_domain: { domain: '@invalid-with-at.com' } }],
        }),
      }),
      ctx.env
    );
    expect(badPolRes.status).toBe(400);

    // 4. Create valid Allow policy and verify protection -> protected
    const goodPolRes = await ctx.app.fetch(
      new Request(`https://test.worker-manager.local/api/security/${accountA}/access/apps/app-1/policies`, {
        method: 'POST',
        headers: {
          Cookie: `wm_session=${admin.sessionToken}`,
          'X-CSRF-Token': admin.csrfToken,
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({
          name: 'Staff Email Allow',
          decision: 'allow',
          precedence: 1,
          include: [{ email_domain: { domain: 'example.com' } }],
        }),
      }),
      ctx.env
    );
    expect(goodPolRes.status).toBe(201);
    const createdPolicy = (await goodPolRes.json()) as { policy: { id: string } };

    const verifyProtectedRes = await ctx.app.fetch(
      new Request(`https://test.worker-manager.local/api/security/${accountA}/access/apps/app-1/verify`, {
        method: 'POST',
        headers: {
          Cookie: `wm_session=${admin.sessionToken}`,
          'X-CSRF-Token': admin.csrfToken,
        },
      }),
      ctx.env
    );
    expect(verifyProtectedRes.status).toBe(200);
    const verifyProtected = (await verifyProtectedRes.json()) as {
      verification: { status: string; policyCount: number };
    };
    expect(verifyProtected.verification.status).toBe('protected');
    expect(verifyProtected.verification.policyCount).toBe(1);

    // 5. Update Access app & policy, then delete policy requiring confirm: true
    const editAppRes = await ctx.app.fetch(
      new Request(`https://test.worker-manager.local/api/security/${accountA}/access/apps/app-1`, {
        method: 'PUT',
        headers: {
          Cookie: `wm_session=${admin.sessionToken}`,
          'X-CSRF-Token': admin.csrfToken,
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({
          name: 'Internal Ops Updated',
          domain: 'ops.shield.example.com',
          type: 'self_hosted',
          sessionDuration: '8h',
        }),
      }),
      ctx.env
    );
    expect(editAppRes.status).toBe(200);

    const delPolicyFail = await ctx.app.fetch(
      new Request(
        `https://test.worker-manager.local/api/security/${accountA}/access/apps/app-1/policies/${createdPolicy.policy.id}`,
        {
          method: 'DELETE',
          headers: {
            Cookie: `wm_session=${admin.sessionToken}`,
            'X-CSRF-Token': admin.csrfToken,
          },
        }
      ),
      ctx.env
    );
    expect(delPolicyFail.status).toBe(400);
  });

  it('encrypts Turnstile org secret keys at rest, redacts widget secrets, verifies tokens with replay lock, and computes honest security posture', async () => {
    const rawToken = 'cfat_super_sensitive_api_token_must_never_leak';
    const harness = createSecurityCloudflareHarness();
    const ctx = createTestEnv(harness.fetchImpl);
    cleanups.push(ctx.cleanup);

    const admin = await registerTestUser(ctx.app, ctx.env);
    const accountA = await seedAccount(ctx, admin, harness.cfAcctA, rawToken);

    // Save org Turnstile config with secret key
    const tsSecret = '0x4AAAAAA_ORG_TURNSTILE_SECRET_KEY_VALUE';
    const saveTsRes = await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/security/turnstile-config', {
        method: 'PUT',
        headers: {
          Cookie: `wm_session=${admin.sessionToken}`,
          'X-CSRF-Token': admin.csrfToken,
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({
          siteKey: '0x4AAAAAA_SITEKEY_1',
          secretKey: tsSecret,
          enabled: true,
          allowedHostnames: ['shield.example.com'],
          enforceOnLogin: true,
        }),
      }),
      ctx.env
    );
    expect(saveTsRes.status).toBe(200);
    const saveTsText = await saveTsRes.text();
    expect(saveTsText).not.toContain(tsSecret);
    const saveTsBody = JSON.parse(saveTsText) as { config: { secretConfigured: boolean; enabled: boolean } };
    expect(saveTsBody.config.secretConfigured).toBe(true);
    expect(saveTsBody.config.enabled).toBe(true);

    // Verify encrypted at rest in D1 (ciphertext does NOT match plaintext secret)
    const dbRow = await ctx.env.DB.prepare(
      `SELECT encrypted_secret_key, secret_key_iv FROM cloudflare_turnstile_configs WHERE organization_id = ?`
    )
      .bind(admin.user.organizationId)
      .first<{ encrypted_secret_key: string; secret_key_iv: string }>();
    expect(dbRow?.encrypted_secret_key).toBeTruthy();
    expect(dbRow?.secret_key_iv).toBeTruthy();
    expect(dbRow?.encrypted_secret_key).not.toContain(tsSecret);

    // List Turnstile widgets: raw widget secrets must be redacted
    const widgetsRes = await ctx.app.fetch(
      new Request(`https://test.worker-manager.local/api/security/${accountA}/turnstile/widgets`, {
        headers: { Cookie: `wm_session=${admin.sessionToken}` },
      }),
      ctx.env
    );
    expect(widgetsRes.status).toBe(200);
    const widgetsText = await widgetsRes.text();
    expect(widgetsText).not.toContain('0x4AAAAAA_RAW_WIDGET_SECRET_SHOULD_BE_REDACTED');

    // Verify Turnstile token succeeds once, then replay fails
    const verify1 = await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/security/turnstile/verify', {
        method: 'POST',
        headers: {
          Cookie: `wm_session=${admin.sessionToken}`,
          'X-CSRF-Token': admin.csrfToken,
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({ token: 'valid-token-abc', expectedHostname: 'shield.example.com' }),
      }),
      ctx.env
    );
    expect(verify1.status).toBe(200);

    const verifyReplay = await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/security/turnstile/verify', {
        method: 'POST',
        headers: {
          Cookie: `wm_session=${admin.sessionToken}`,
          'X-CSRF-Token': admin.csrfToken,
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({ token: 'valid-token-abc', expectedHostname: 'shield.example.com' }),
      }),
      ctx.env
    );
    expect(verifyReplay.status).toBe(400);
    const replayBody = (await verifyReplay.json()) as { result: { verified: boolean; reason: string } };
    expect(replayBody.result.verified).toBe(false);
    expect(replayBody.result.reason.toLowerCase()).toContain('already been consumed');

    // Security Posture Report accurately summarizes all 5 pillars
    const postureRes = await ctx.app.fetch(
      new Request(`https://test.worker-manager.local/api/security/${accountA}/posture?zoneId=zone-a1`, {
        headers: { Cookie: `wm_session=${admin.sessionToken}` },
      }),
      ctx.env
    );
    expect(postureRes.status).toBe(200);
    const postureBody = (await postureRes.json()) as {
      posture: {
        overallStatus: string;
        pillars: Array<{ key: string; status: string }>;
      };
    };
    expect(postureBody.posture.pillars).toHaveLength(5);
    expect(postureBody.posture.pillars.find((p) => p.key === 'waf')?.status).toBe('protected');
    expect(postureBody.posture.pillars.find((p) => p.key === 'turnstile')?.status).toBe('protected');
    // Access app exists but hasn't been verified yet -> must NOT be reported 'protected'
    expect(postureBody.posture.pillars.find((p) => p.key === 'access')?.status).toBe('partially_configured');
  });

  it('redacts Cloudflare API tokens from error responses', async () => {
    const rawToken = 'cfat_secret_token_never_leak_99999999';
    const harness = createSecurityCloudflareHarness({ leakTokenInError: rawToken });
    const ctx = createTestEnv(harness.fetchImpl);
    cleanups.push(ctx.cleanup);

    const admin = await registerTestUser(ctx.app, ctx.env);
    const accountA = await seedAccount(ctx, admin, harness.cfAcctA, rawToken);

    const res = await ctx.app.fetch(
      new Request(`https://test.worker-manager.local/api/security/${accountA}/waf/rulesets?zoneId=zone-a1`, {
        headers: { Cookie: `wm_session=${admin.sessionToken}` },
      }),
      ctx.env
    );
    expect(res.status).toBe(200);
    const text = await res.text();
    expect(text).not.toContain(rawToken);
  });
});

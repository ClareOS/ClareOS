import JSZip from 'jszip';
import { afterEach, describe, expect, it } from 'vitest';
import { createTestEnv, extractSessionCookie, registerTestUser } from './test-harness';

describe('ClareOS Control Plane Extensions (Phases 3-6)', () => {
  const cleanups: Array<() => void> = [];

  afterEach(() => {
    while (cleanups.length > 0) {
      cleanups.pop()?.();
    }
  });

  it('supports account metadata, default uniqueness, health overview, and bulk import', async () => {
    const cfId1 = '11'.repeat(16);
    const cfId2 = '22'.repeat(16);
    const cfId3 = '33'.repeat(16);

    const mockFetch: typeof fetch = async (input, init) => {
      const url = typeof input === 'string' ? input : input.toString();
      const auth = new Headers(init?.headers).get('Authorization') || '';

      if (auth.includes('bad-token')) {
        return new Response(
          JSON.stringify({ success: false, errors: [{ code: 10000, message: 'Invalid token' }], result: null }),
          { status: 401 }
        );
      }
      if (url.endsWith('/user/tokens/verify')) {
        return new Response(JSON.stringify({ success: true, errors: [], result: { id: 'tok', status: 'active' } }));
      }
      if (url.match(/\/accounts\/[a-f0-9]{32}$/)) {
        const id = url.split('/').pop()!;
        return new Response(
          JSON.stringify({ success: true, errors: [], result: { id, name: `CF-${id.slice(0, 4)}`, type: 'standard' } })
        );
      }
      if (url.endsWith('/workers/scripts')) {
        return new Response(JSON.stringify({ success: true, errors: [], result: [] }));
      }
      return new Response(JSON.stringify({ success: true, errors: [], result: [] }));
    };

    const ctx = createTestEnv(mockFetch);
    cleanups.push(ctx.cleanup);
    const admin = await registerTestUser(ctx.app, ctx.env);

    // Connect account 1 as default with alias, group, labels
    const res1 = await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/accounts/token', {
        method: 'POST',
        headers: { Authorization: `Bearer ${admin.sessionToken}`, 'Content-Type': 'application/json' },
        body: JSON.stringify({
          accountName: 'Primary Edge',
          alias: 'US-East Core',
          accountGroup: 'production',
          labels: ['tier-1', 'edge'],
          isDefault: true,
          cfAccountId: cfId1,
          apiToken: 'valid-token-account-one-123456',
        }),
      }),
      ctx.env
    );
    expect(res1.status).toBe(201);
    const acct1 = ((await res1.json()) as { account: { id: string; isDefault: boolean; accountGroup: string } }).account;
    expect(acct1.isDefault).toBe(true);
    expect(acct1.accountGroup).toBe('production');

    // Bulk import account 2 (valid) + account 3 (invalid token)
    const bulkRes = await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/accounts/bulk-import', {
        method: 'POST',
        headers: { Authorization: `Bearer ${admin.sessionToken}`, 'Content-Type': 'application/json' },
        body: JSON.stringify({
          accounts: [
            {
              accountName: 'EU Staging',
              alias: 'EU-West',
              accountGroup: 'staging',
              labels: ['eu'],
              cfAccountId: cfId2,
              apiToken: 'valid-token-account-two-123456',
            },
            {
              accountName: 'Broken Acct',
              accountGroup: 'staging',
              cfAccountId: cfId3,
              apiToken: 'bad-token-should-fail-123456',
            },
          ],
          syncInventory: false,
        }),
      }),
      ctx.env
    );
    expect(bulkRes.status).toBe(201);
    const bulkJson = (await bulkRes.json()) as {
      results: Array<{ success: boolean; accountId?: string; error?: string }>;
    };
    expect(bulkJson.results.filter((r) => r.success)).toHaveLength(1);
    expect(bulkJson.results.filter((r) => !r.success)).toHaveLength(1);
    const acct2Id = bulkJson.results.find((r) => r.success)!.accountId!;

    // Switch default to account 2 via PATCH and ensure account 1 is unset
    const patchRes = await ctx.app.fetch(
      new Request(`https://test.worker-manager.local/api/accounts/${acct2Id}`, {
        method: 'PATCH',
        headers: { Authorization: `Bearer ${admin.sessionToken}`, 'Content-Type': 'application/json' },
        body: JSON.stringify({ isDefault: true, labels: ['eu', 'canary'] }),
      }),
      ctx.env
    );
    expect(patchRes.status).toBe(200);

    // Filter by group=staging
    const filterRes = await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/accounts?accountGroup=staging', {
        headers: { Authorization: `Bearer ${admin.sessionToken}` },
      }),
      ctx.env
    );
    const filterJson = (await filterRes.json()) as {
      accounts: Array<{ id: string; isDefault: boolean; labels: string[] }>;
    };
    expect(filterJson.accounts).toHaveLength(1);
    expect(filterJson.accounts[0].id).toBe(acct2Id);
    expect(filterJson.accounts[0].isDefault).toBe(true);
    expect(filterJson.accounts[0].labels).toEqual(['eu', 'canary']);

    // Health endpoint reflects unique default = acct2Id and groups
    const healthRes = await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/accounts/health', {
        headers: { Authorization: `Bearer ${admin.sessionToken}` },
      }),
      ctx.env
    );
    expect(healthRes.status).toBe(200);
    const healthJson = (await healthRes.json()) as {
      summary: { total: number; connected: number; defaultAccountId: string; groups: string[] };
    };
    expect(healthJson.summary.total).toBe(2);
    expect(healthJson.summary.connected).toBe(2);
    expect(healthJson.summary.defaultAccountId).toBe(acct2Id);
    expect(healthJson.summary.groups).toEqual(expect.arrayContaining(['production', 'staging']));
  });

  it('supports D1 SQL console (with read/write RBAC), KV browser, R2 browser, and GitHub repo zipball import', async () => {
    const cfId = '44'.repeat(16);
    const r2Store = new Map<string, { body: string; contentType: string }>();
    const kvStore = new Map<string, string>([['feature:flag', 'enabled']]);

    // Build mock GitHub zipball buffer with top-level folder prefix and a disallowed traversal file
    const ghZip = new JSZip();
    ghZip.file('acme-edge-worker-abc1234/src/index.ts', 'export default { fetch: () => new Response("from github") };');
    ghZip.file('acme-edge-worker-abc1234/src/util.ts', 'export const ok = true;');
    ghZip.file('acme-edge-worker-abc1234/node_modules/pkg/index.js', 'ignored');
    const ghZipBuf = await ghZip.generateAsync({ type: 'uint8array' });

    const mockFetch: typeof fetch = async (input, init) => {
      const url = typeof input === 'string' ? input : input.toString();
      const method = (init?.method || 'GET').toUpperCase();

      if (url.startsWith('https://api.github.com/repos/acme/edge-worker/zipball/')) {
        return new Response(ghZipBuf as unknown as BodyInit, {
          status: 200,
          headers: { 'Content-Type': 'application/zip' },
        });
      }

      if (url.endsWith('/user/tokens/verify')) {
        return new Response(JSON.stringify({ success: true, errors: [], result: { id: 'tok', status: 'active' } }));
      }
      if (url.match(/\/accounts\/[a-f0-9]{32}$/)) {
        return new Response(JSON.stringify({ success: true, errors: [], result: { id: cfId, name: 'Data Account' } }));
      }
      if (url.endsWith('/workers/scripts')) {
        return new Response(JSON.stringify({ success: true, errors: [], result: [] }));
      }
      if (url.includes('/d1/database/db-1/query')) {
        const body = JSON.parse(String(init?.body || '{}')) as { sql: string };
        if (body.sql.includes('sqlite_master')) {
          return new Response(
            JSON.stringify({
              success: true,
              errors: [],
              result: [{ results: [{ name: 'users', type: 'table', sql: 'CREATE TABLE users (id TEXT)' }], success: true }],
            })
          );
        }
        return new Response(
          JSON.stringify({
            success: true,
            errors: [],
            result: [{ results: [{ id: 'u1' }], success: true, meta: { changes: 1 } }],
          })
        );
      }
      if (url.includes('/storage/kv/namespaces/kv-1/keys')) {
        const keys = Array.from(kvStore.keys()).map((name) => ({ name }));
        return new Response(JSON.stringify({ success: true, errors: [], result: keys, result_info: { cursor: '' } }));
      }
      if (url.includes('/storage/kv/namespaces/kv-1/values/')) {
        const key = decodeURIComponent(url.split('/values/')[1]);
        if (method === 'GET') {
          if (!kvStore.has(key)) return new Response('Not Found', { status: 404 });
          return new Response(kvStore.get(key)!, { status: 200, headers: { 'Content-Type': 'text/plain' } });
        }
        if (method === 'PUT') {
          kvStore.set(key, String(init?.body || ''));
          return new Response(JSON.stringify({ success: true, errors: [], result: {} }));
        }
        if (method === 'DELETE') {
          kvStore.delete(key);
          return new Response(JSON.stringify({ success: true, errors: [], result: {} }));
        }
      }
      if (url.includes('/r2/buckets/media-bucket/objects?')) {
        const objects = Array.from(r2Store.entries()).map(([key, val]) => ({
          key,
          size: val.body.length,
        }));
        return new Response(
          JSON.stringify({ success: true, errors: [], result: objects, result_info: { truncated: false } })
        );
      }
      if (url.includes('/r2/buckets/media-bucket/objects/')) {
        const key = decodeURIComponent(url.split('/objects/')[1]);
        if (method === 'PUT') {
          const text =
            typeof init?.body === 'string' ? init.body : new TextDecoder().decode(init?.body as ArrayBuffer);
          r2Store.set(key, { body: text, contentType: 'application/json' });
          return new Response(JSON.stringify({ success: true, errors: [], result: { key } }));
        }
        if (method === 'GET') {
          const obj = r2Store.get(key);
          if (!obj) return new Response('Not Found', { status: 404 });
          return new Response(obj.body, { status: 200, headers: { 'Content-Type': obj.contentType } });
        }
        if (method === 'DELETE') {
          r2Store.delete(key);
          return new Response(JSON.stringify({ success: true, errors: [], result: {} }));
        }
      }
      if (url.includes('/workers/durable_objects/namespaces')) {
        return new Response(
          JSON.stringify({ success: true, errors: [], result: [{ id: 'do-1', name: 'ChatRoom', class: 'ChatRoom' }] })
        );
      }
      if (url.includes('/zones/zone-1/workers/routes')) {
        return new Response(
          JSON.stringify({
            success: true,
            errors: [],
            result: [{ id: 'rt-1', pattern: 'api.example.com/*', script: 'edge-api' }],
          })
        );
      }
      return new Response(JSON.stringify({ success: true, errors: [], result: [] }));
    };

    const ctx = createTestEnv(mockFetch);
    cleanups.push(ctx.cleanup);
    const admin = await registerTestUser(ctx.app, ctx.env);

    // Connect account
    const acctRes = await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/accounts/token', {
        method: 'POST',
        headers: { Authorization: `Bearer ${admin.sessionToken}`, 'Content-Type': 'application/json' },
        body: JSON.stringify({
          accountName: 'Data CF Account',
          cfAccountId: cfId,
          apiToken: 'valid-data-token-12345678901234',
        }),
      }),
      ctx.env
    );
    const accountId = ((await acctRes.json()) as { account: { id: string } }).account.id;

    // Create a viewer in the same org to verify read vs write D1 SQL permission + AI permission
    const viewerAddRes = await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/team/members', {
        method: 'POST',
        headers: { Authorization: `Bearer ${admin.sessionToken}`, 'Content-Type': 'application/json' },
        body: JSON.stringify({
          email: 'viewer@example.com',
          fullName: 'Viewer User',
          password: 'ViewerPassword123!',
          role: 'viewer',
        }),
      }),
      ctx.env
    );
    expect(viewerAddRes.status).toBe(201);
    const viewerLoginRes = await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/auth/login', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ email: 'viewer@example.com', password: 'ViewerPassword123!' }),
      }),
      ctx.env
    );
    expect(viewerLoginRes.status).toBe(200);
    const viewerCookie = extractSessionCookie(viewerLoginRes);

    // 1. Resources summary returns Durable Objects
    const summaryRes = await ctx.app.fetch(
      new Request(`https://test.worker-manager.local/api/resources?accountId=${accountId}`, {
        headers: { Authorization: `Bearer ${admin.sessionToken}` },
      }),
      ctx.env
    );
    expect(summaryRes.status).toBe(200);
    const summaryJson = (await summaryRes.json()) as { durableObjects: Array<{ name: string }> };
    expect(summaryJson.durableObjects).toHaveLength(1);

    // 2. D1 tables & SQL console RBAC
    const tablesRes = await ctx.app.fetch(
      new Request(`https://test.worker-manager.local/api/resources/${accountId}/d1/db-1/tables`, {
        headers: { Authorization: `Bearer ${viewerCookie}` },
      }),
      ctx.env
    );
    expect(tablesRes.status).toBe(200);
    expect(((await tablesRes.json()) as { tables: Array<{ name: string }> }).tables[0].name).toBe('users');

    const viewerSelect = await ctx.app.fetch(
      new Request(`https://test.worker-manager.local/api/resources/${accountId}/d1/db-1/query`, {
        method: 'POST',
        headers: { Authorization: `Bearer ${viewerCookie}`, 'Content-Type': 'application/json' },
        body: JSON.stringify({ sql: 'SELECT * FROM users;' }),
      }),
      ctx.env
    );
    expect(viewerSelect.status).toBe(200);

    const viewerMutate = await ctx.app.fetch(
      new Request(`https://test.worker-manager.local/api/resources/${accountId}/d1/db-1/query`, {
        method: 'POST',
        headers: { Authorization: `Bearer ${viewerCookie}`, 'Content-Type': 'application/json' },
        body: JSON.stringify({ sql: 'DELETE FROM users;' }),
      }),
      ctx.env
    );
    expect(viewerMutate.status).toBe(403);

    const adminMutate = await ctx.app.fetch(
      new Request(`https://test.worker-manager.local/api/resources/${accountId}/d1/db-1/query`, {
        method: 'POST',
        headers: { Authorization: `Bearer ${admin.sessionToken}`, 'Content-Type': 'application/json' },
        body: JSON.stringify({ sql: "INSERT INTO users (id) VALUES ('u2');" }),
      }),
      ctx.env
    );
    expect(adminMutate.status).toBe(200);

    // 3. KV keys CRUD
    const kvPut = await ctx.app.fetch(
      new Request(`https://test.worker-manager.local/api/resources/${accountId}/kv/kv-1/value`, {
        method: 'PUT',
        headers: { Authorization: `Bearer ${admin.sessionToken}`, 'Content-Type': 'application/json' },
        body: JSON.stringify({ key: 'config:env', value: 'prod' }),
      }),
      ctx.env
    );
    expect(kvPut.status).toBe(200);

    const kvGet = await ctx.app.fetch(
      new Request(`https://test.worker-manager.local/api/resources/${accountId}/kv/kv-1/value?key=config%3Aenv`, {
        headers: { Authorization: `Bearer ${admin.sessionToken}` },
      }),
      ctx.env
    );
    expect(((await kvGet.json()) as { value: string }).value).toBe('prod');

    const kvDel = await ctx.app.fetch(
      new Request(`https://test.worker-manager.local/api/resources/${accountId}/kv/kv-1/value?key=config%3Aenv`, {
        method: 'DELETE',
        headers: { Authorization: `Bearer ${admin.sessionToken}` },
      }),
      ctx.env
    );
    expect(kvDel.status).toBe(200);

    // 4. R2 objects CRUD
    const r2Put = await ctx.app.fetch(
      new Request(`https://test.worker-manager.local/api/resources/${accountId}/r2/media-bucket/object`, {
        method: 'PUT',
        headers: { Authorization: `Bearer ${admin.sessionToken}`, 'Content-Type': 'application/json' },
        body: JSON.stringify({ key: 'manifests/v1.json', contentText: '{"ok":true}', contentType: 'application/json' }),
      }),
      ctx.env
    );
    expect(r2Put.status).toBe(200);

    const r2List = await ctx.app.fetch(
      new Request(`https://test.worker-manager.local/api/resources/${accountId}/r2/media-bucket/objects`, {
        headers: { Authorization: `Bearer ${admin.sessionToken}` },
      }),
      ctx.env
    );
    expect(((await r2List.json()) as { objects: Array<{ key: string }> }).objects[0].key).toBe('manifests/v1.json');

    const r2Get = await ctx.app.fetch(
      new Request(
        `https://test.worker-manager.local/api/resources/${accountId}/r2/media-bucket/object?key=${encodeURIComponent('manifests/v1.json')}`,
        { headers: { Authorization: `Bearer ${admin.sessionToken}` } }
      ),
      ctx.env
    );
    expect(await r2Get.text()).toBe('{"ok":true}');

    const r2Del = await ctx.app.fetch(
      new Request(
        `https://test.worker-manager.local/api/resources/${accountId}/r2/media-bucket/object?key=${encodeURIComponent('manifests/v1.json')}`,
        { method: 'DELETE', headers: { Authorization: `Bearer ${admin.sessionToken}` } }
      ),
      ctx.env
    );
    expect(r2Del.status).toBe(200);

    // 5. Zone Worker Routes inspection
    const routesRes = await ctx.app.fetch(
      new Request(`https://test.worker-manager.local/api/resources/${accountId}/zones/zone-1/routes`, {
        headers: { Authorization: `Bearer ${admin.sessionToken}` },
      }),
      ctx.env
    );
    expect(((await routesRes.json()) as { routes: Array<{ pattern: string }> }).routes[0].pattern).toBe(
      'api.example.com/*'
    );

    // 6. GitHub Repository Zipball import
    const projRes = await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/projects', {
        method: 'POST',
        headers: { Authorization: `Bearer ${admin.sessionToken}`, 'Content-Type': 'application/json' },
        body: JSON.stringify({ name: 'gh-imported-worker' }),
      }),
      ctx.env
    );
    const projectId = ((await projRes.json()) as { id: string }).id;

    const ghImportRes = await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/git/import-repo', {
        method: 'POST',
        headers: { Authorization: `Bearer ${admin.sessionToken}`, 'Content-Type': 'application/json' },
        body: JSON.stringify({ projectId, repoFullName: 'acme/edge-worker', ref: 'main' }),
      }),
      ctx.env
    );
    expect(ghImportRes.status).toBe(201);
    const ghImportJson = (await ghImportRes.json()) as { importedCount: number; files: Array<{ filePath: string }> };
    expect(ghImportJson.importedCount).toBe(2);
    expect(ghImportJson.files.map((f) => f.filePath)).toEqual(
      expect.arrayContaining(['src/index.ts', 'src/util.ts'])
    );

    // 7. Notifications endpoint & AI permission/key gating
    const notifRes = await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/monitoring/notifications', {
        headers: { Authorization: `Bearer ${admin.sessionToken}` },
      }),
      ctx.env
    );
    expect(notifRes.status).toBe(200);
    expect(Array.isArray(((await notifRes.json()) as { notifications: unknown[] }).notifications)).toBe(true);

    const aiStatus = await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/ai/status', {
        headers: { Authorization: `Bearer ${admin.sessionToken}` },
      }),
      ctx.env
    );
    expect(aiStatus.status).toBe(200);
    expect(await aiStatus.json()).toEqual({ configured: false, model: 'gemini-4-hydrogen' });

    const viewerAi = await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/ai/code-assist', {
        method: 'POST',
        headers: { Authorization: `Bearer ${viewerCookie}`, 'Content-Type': 'application/json' },
        body: JSON.stringify({ instruction: 'Create health check worker', mode: 'generate' }),
      }),
      ctx.env
    );
    expect(viewerAi.status).toBe(403);

    const adminAiNoKey = await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/ai/diagnose', {
        method: 'POST',
        headers: { Authorization: `Bearer ${admin.sessionToken}`, 'Content-Type': 'application/json' },
        body: JSON.stringify({ contextType: 'deployment', errorMessage: 'SyntaxError' }),
      }),
      ctx.env
    );
    expect(adminAiNoKey.status).toBe(503);
  });
});

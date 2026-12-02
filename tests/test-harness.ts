import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { LocalD1Database } from '../src/runtime/d1-sqlite';
import { LocalKVNamespace } from '../src/runtime/kv-local';
import { LocalR2Bucket } from '../src/runtime/r2-local';
import { createWorkerApp } from '../src/worker/index';
import type { DeployQueueMessage, QueueLike, WorkerEnv } from '../src/worker/types';

export class TestQueue implements QueueLike<DeployQueueMessage> {
  public readonly messages: Array<{ body: DeployQueueMessage; delaySeconds?: number }> = [];

  async send(message: DeployQueueMessage, options?: { delaySeconds?: number }): Promise<void> {
    this.messages.push({ body: message, delaySeconds: options?.delaySeconds });
  }
}

export function createTestEnv(fetchImpl?: typeof fetch) {
  const tempDir = fs.mkdtempSync(path.join(os.tmpdir(), 'wm-test-'));
  const db = new LocalD1Database(':memory:');
  db.applyMigrations(path.resolve(process.cwd(), 'migrations'));
  const bucket = new LocalR2Bucket(path.join(tempDir, 'r2'));
  const kv = new LocalKVNamespace();
  const queue = new TestQueue();

  const env: WorkerEnv = {
    DB: db,
    SOURCE_BUCKET: bucket,
    APP_KV: kv,
    DEPLOY_QUEUE: queue,
    APP_URL: 'https://test.worker-manager.local',
    SESSION_SECRET: 'test-session-secret-0123456789abcdef',
    ENCRYPTION_KEY: 'MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY=',
    ENCRYPTION_KEY_VERSION: 'v1',
    CLOUDFLARE_OAUTH_CLIENT_ID: 'cf-test-client-id',
    CLOUDFLARE_OAUTH_CLIENT_SECRET: 'cf-test-client-secret',
    DEPLOY_MAX_RETRIES: '3',
    fetchImpl,
  };

  const app = createWorkerApp();

  return {
    app,
    env,
    db,
    bucket,
    kv,
    queue,
    cleanup: () => fs.rmSync(tempDir, { recursive: true, force: true }),
  };
}

export function extractSessionCookie(res: Response): string {
  const setCookie = res.headers.get('set-cookie') || '';
  const match = setCookie.match(/wm_session=([^;]+)/);
  return match ? decodeURIComponent(match[1]) : '';
}

export async function registerTestUser(
  app: ReturnType<typeof createWorkerApp>,
  env: WorkerEnv,
  overrides?: { email?: string; fullName?: string; organizationName?: string }
) {
  const res = await app.fetch(
    new Request('https://test.worker-manager.local/api/auth/register', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        email: overrides?.email || `admin-${Math.random().toString(36).slice(2)}@example.com`,
        fullName: overrides?.fullName || 'Test Admin',
        password: 'SuperSecurePassword123!',
        organizationName: overrides?.organizationName || `Org-${Math.random().toString(36).slice(2, 8)}`,
      }),
    }),
    env
  );
  const body = (await res.json()) as {
    user: { id: string; organizationId: string; email: string; role: string };
    csrfToken: string;
    sessionToken?: string;
  };
  const sessionToken = extractSessionCookie(res);
  return { res, ...body, sessionToken };
}

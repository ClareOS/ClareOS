import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { LocalD1Database } from '../runtime/d1-sqlite';
import { LocalKVNamespace } from '../runtime/kv-local';
import { LocalQueue } from '../runtime/queue-local';
import { LocalR2Bucket } from '../runtime/r2-local';
import { createWorkerApp } from './index';
import { ensureAutoEncryptionKey, getEncryptionKey } from './security';
import type { WorkerEnv } from './types';

function createProdAutoKeyTestEnv(): { env: WorkerEnv; cleanup: () => void } {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'clareos-autokey-'));
  const db = new LocalD1Database(path.join(tmpDir, 'test.db'));
  db.applyMigrations(path.resolve(process.cwd(), 'migrations'));
  const bucket = new LocalR2Bucket(path.join(tmpDir, 'r2'));
  const kv = new LocalKVNamespace();
  const queue = new LocalQueue();

  const env: WorkerEnv = {
    DB: db,
    SOURCE_BUCKET: bucket,
    APP_KV: kv,
    DEPLOY_QUEUE: queue,
    ENVIRONMENT: 'production',
    ALLOW_AUTO_ENCRYPTION_KEY: 'true',
  };

  return {
    env,
    cleanup: () => {
      queue.shutdown();
      try {
        db.raw.close();
      } catch {
        // ignore
      }
      fs.rmSync(tmpDir, { recursive: true, force: true });
      globalThis.__wmFallbackEncKey = undefined;
      globalThis.__wmFallbackEncKeyStore = undefined;
      globalThis.__wmFallbackEncKeyDb = undefined;
      globalThis.__wmAutoEncKeyLoaded = false;
    },
  };
}

test('production runtime auto-generates durable D1/KV encryption key and allows register + login', async () => {
  const { env, cleanup } = createProdAutoKeyTestEnv();
  try {
    await ensureAutoEncryptionKey(env);
    const key = getEncryptionKey(env);
    assert.equal(key.length, 64);

    const app = createWorkerApp();

    // Register without organizationName (should auto-create workspace) and without ENCRYPTION_KEY / APP_URL
    const regRes = await app.fetch(
      new Request('https://clareos.example.workers.dev/api/auth/register', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', Origin: 'https://clareos.example.workers.dev' },
        body: JSON.stringify({
          email: 'founder@example.com',
          fullName: 'WenDoro',
          password: 'Password1234!',
        }),
      }),
      env
    );
    assert.equal(regRes.status, 201);
    const regJson = (await regRes.json()) as { user: { email: string; organizationName: string } };
    assert.equal(regJson.user.email, 'founder@example.com');
    assert.equal(regJson.user.organizationName, "WenDoro's Workspace");

    // Login with the registered account
    const loginRes = await app.fetch(
      new Request('https://clareos.example.workers.dev/api/auth/login', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', Origin: 'https://clareos.example.workers.dev' },
        body: JSON.stringify({
          email: 'founder@example.com',
          password: 'Password1234!',
        }),
      }),
      env
    );
    assert.equal(loginRes.status, 200);
    const setCookie = loginRes.headers.get('Set-Cookie') || '';
    assert.match(setCookie, /wm_session=/);
    assert.match(setCookie, /SameSite=None/);
  } finally {
    cleanup();
  }
});

test('explicit ALLOW_AUTO_ENCRYPTION_KEY=false still fails closed when ENCRYPTION_KEY is missing', async () => {
  const { env, cleanup } = createProdAutoKeyTestEnv();
  try {
    env.ALLOW_AUTO_ENCRYPTION_KEY = 'false';
    await assert.rejects(ensureAutoEncryptionKey(env), /ALLOW_AUTO_ENCRYPTION_KEY=false/);
    assert.throws(() => getEncryptionKey(env), /ALLOW_AUTO_ENCRYPTION_KEY=false/);
  } finally {
    cleanup();
  }
});

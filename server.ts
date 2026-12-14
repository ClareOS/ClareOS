import 'dotenv/config';
import express from 'express';
import fs from 'node:fs';
import http from 'node:http';
import path from 'node:path';
import { createServer as createViteServer, type ViteDevServer } from 'vite';
import { LocalD1Database } from './src/runtime/d1-sqlite';
import { LocalKVNamespace } from './src/runtime/kv-local';
import {
  resolveOrInitializeLocalEncryptionKey,
  resolveOrInitializeLocalSessionSecret,
} from './src/runtime/local-secrets';
import { LocalQueue } from './src/runtime/queue-local';
import { LocalR2Bucket } from './src/runtime/r2-local';
import { ensurePrivateDirectory } from './src/runtime/sqlite-security';
import { createWorkerApp, handleQueueBatch, handleScheduledSync } from './src/worker/index';
import { redactSecrets } from './src/worker/crypto';
import { logWorkerEvent } from './src/worker/logger';
import { ensureAutoEncryptionKey } from './src/worker/security';
import { recoverSelfHostedDeploymentState } from './src/worker/services/deployment-engine';
import {
  applySecurityHeadersToExpress,
  generateCspNonce,
  injectCspNonceIntoHtml,
} from './src/worker/security-headers';
import {
  buildSanitizedExpressBridgeRequest,
  resolveExpressSecurityContext,
  resolveServerBindHost,
} from './src/worker/trusted-proxy';
import type { WorkerEnv } from './src/worker/types';

async function bootstrap() {
  const port = Number(process.env.PORT) || 3000;
  const isProd = process.env.NODE_ENV === 'production';

  const dataDir = process.env.CLAREOS_DATA_DIR
    ? path.resolve(process.env.CLAREOS_DATA_DIR)
    : path.resolve(process.cwd(), '.data');
  ensurePrivateDirectory(dataDir);

  const db = new LocalD1Database(path.join(dataDir, 'worker-manager.db'));
  db.applyMigrations(path.resolve(process.cwd(), 'migrations'));

  const bucket = new LocalR2Bucket(path.join(dataDir, 'r2'));
  const kv = new LocalKVNamespace(path.join(dataDir, 'local-kv.db'));
  const queue = new LocalQueue({
    dbPath: path.join(dataDir, 'local-queue.db'),
    maxDeliveryAttempts: Number(process.env.DEPLOY_MAX_RETRIES || '3') || 3,
    reclaimOrphanedLocks: true,
    resolvePersistedJobAvailability: async (job) => {
      const row = await db
        .prepare(`SELECT status, lease_expires_at FROM deployments WHERE id = ? AND organization_id = ?`)
        .bind(job.deploymentId, job.organizationId)
        .first<{ status: string; lease_expires_at: string | null }>();
      if (!row || row.status === 'Success' || row.status === 'Cancelled' || row.status === 'Failed') {
        return { action: 'drop' };
      }
      if ((row.status === 'Validating' || row.status === 'Running') && row.lease_expires_at) {
        const leaseExpiresMs = Date.parse(row.lease_expires_at);
        if (Number.isFinite(leaseExpiresMs) && leaseExpiresMs > Date.now()) {
          return { action: 'defer', availableAtMs: leaseExpiresMs + 250 };
        }
      }
      return { action: 'ready' };
    },
  });

  const env: WorkerEnv = {
    DB: db,
    SOURCE_BUCKET: bucket,
    APP_KV: kv,
    DEPLOY_QUEUE: queue,
    APP_URL: process.env.APP_URL,
    ALLOWED_HOSTS: process.env.ALLOWED_HOSTS,
    ALLOWED_CORS_ORIGINS: process.env.ALLOWED_CORS_ORIGINS,
    TRUSTED_PROXIES: process.env.TRUSTED_PROXIES,
    ENVIRONMENT: process.env.ENVIRONMENT || (isProd ? 'production' : 'development'),
    SESSION_SECRET: process.env.SESSION_SECRET,
    ENCRYPTION_KEY: process.env.ENCRYPTION_KEY,
    ENCRYPTION_KEY_VERSION: process.env.ENCRYPTION_KEY_VERSION || 'v1',
    ENCRYPTION_KEY_PREVIOUS: process.env.ENCRYPTION_KEY_PREVIOUS,
    ALLOW_AUTO_ENCRYPTION_KEY: process.env.ALLOW_AUTO_ENCRYPTION_KEY ?? 'true',
    PROXY_STRICT_RATE_LIMIT: process.env.PROXY_STRICT_RATE_LIMIT,
    RATE_LIMIT_STRICT: process.env.RATE_LIMIT_STRICT,
    CSP_FRAME_ANCESTORS: process.env.CSP_FRAME_ANCESTORS,
    RESEND_API_KEY: process.env.RESEND_API_KEY,
    EMAIL_FROM: process.env.EMAIL_FROM,
    EMAIL_WEBHOOK_URL: process.env.EMAIL_WEBHOOK_URL,
    EMAIL_WEBHOOK_SECRET: process.env.EMAIL_WEBHOOK_SECRET,
    CLOUDFLARE_OAUTH_CLIENT_ID: process.env.CLOUDFLARE_OAUTH_CLIENT_ID,
    CLOUDFLARE_OAUTH_CLIENT_SECRET: process.env.CLOUDFLARE_OAUTH_CLIENT_SECRET,
    CLOUDFLARE_OAUTH_DEFAULT_PROFILE: process.env.CLOUDFLARE_OAUTH_DEFAULT_PROFILE,
    CLOUDFLARE_OAUTH_REDIRECT_URI: process.env.CLOUDFLARE_OAUTH_REDIRECT_URI,
    AUTH_GOOGLE_CLIENT_ID: process.env.AUTH_GOOGLE_CLIENT_ID,
    AUTH_GOOGLE_CLIENT_SECRET: process.env.AUTH_GOOGLE_CLIENT_SECRET,
    AUTH_GOOGLE_REDIRECT_URI: process.env.AUTH_GOOGLE_REDIRECT_URI,
    AUTH_GITHUB_CLIENT_ID: process.env.AUTH_GITHUB_CLIENT_ID,
    AUTH_GITHUB_CLIENT_SECRET: process.env.AUTH_GITHUB_CLIENT_SECRET,
    AUTH_GITHUB_REDIRECT_URI: process.env.AUTH_GITHUB_REDIRECT_URI,
    AUTH_MICROSOFT_CLIENT_ID: process.env.AUTH_MICROSOFT_CLIENT_ID,
    AUTH_MICROSOFT_CLIENT_SECRET: process.env.AUTH_MICROSOFT_CLIENT_SECRET,
    AUTH_MICROSOFT_REDIRECT_URI: process.env.AUTH_MICROSOFT_REDIRECT_URI,
    GITHUB_INTEGRATION_CLIENT_ID:
      process.env.GITHUB_INTEGRATION_CLIENT_ID || process.env.INTEGRATION_CLIENT_ID_GITHUB,
    GITHUB_INTEGRATION_CLIENT_SECRET:
      process.env.GITHUB_INTEGRATION_CLIENT_SECRET || process.env.INTEGRATION_CLIENT_SECRET_GITHUB,
    APP_ID_GITHUB: process.env.APP_ID_GITHUB,
    APP_PRIVATE_KEY_GITHUB: process.env.APP_PRIVATE_KEY_GITHUB,
    GITHUB_CATALOG_AUTO_DISCOVER: process.env.GITHUB_CATALOG_AUTO_DISCOVER,
    GITHUB_CATALOG_TOKEN: process.env.GITHUB_CATALOG_TOKEN,
    PLATFORM_CURATOR_USER_IDS: process.env.PLATFORM_CURATOR_USER_IDS,
    REQUIRE_EMAIL_VERIFICATION: process.env.REQUIRE_EMAIL_VERIFICATION,
    GEMINI_API_KEY: process.env.GEMINI_API_KEY,
    CLAREOS_BROKER_BASE_URL: process.env.CLAREOS_BROKER_BASE_URL,
    CLAREOS_BROKER_ENABLED: process.env.CLAREOS_BROKER_ENABLED,
    CLAREOS_BROKER_ALLOW_LOCAL_HTTP: process.env.CLAREOS_BROKER_ALLOW_LOCAL_HTTP,
    DEPLOY_MAX_CONCURRENCY: process.env.DEPLOY_MAX_CONCURRENCY || '5',
    DEPLOY_MAX_RETRIES: process.env.DEPLOY_MAX_RETRIES || '3',
  };

  const resolvedEnc = resolveOrInitializeLocalEncryptionKey({
    dataDir,
    configuredKey: env.ENCRYPTION_KEY,
    strictProduction: isProd,
  });
  env.ENCRYPTION_KEY = resolvedEnc.value;
  process.env.ENCRYPTION_KEY = resolvedEnc.value;
  if (resolvedEnc.source === 'generated') {
    logWorkerEvent(
      {
        level: 'info',
        event: 'server.encryption_key.generated',
        details: { path: '.data/local-encryption.key' },
      },
      env
    );
  }

  const resolvedSession = resolveOrInitializeLocalSessionSecret({
    dataDir,
    configuredSecret: env.SESSION_SECRET,
  });
  env.SESSION_SECRET = resolvedSession.value;
  process.env.SESSION_SECRET = resolvedSession.value;
  if (resolvedSession.source === 'generated') {
    logWorkerEvent(
      {
        level: 'info',
        event: 'server.session_secret.generated',
        details: { path: '.data/local-session.secret' },
      },
      env
    );
  }

  // Fail closed on startup if encryption key cannot be validated/initialized
  await ensureAutoEncryptionKey(env);

  queue.setConsumer(
    async (messages, controls) => {
      await handleQueueBatch(
        {
          messages: messages.map((body) => ({
            body,
            ack: () => controls.ack(body),
            retry: (opts) => controls.retry(body, opts),
            defer: (opts) => controls.defer(body, opts),
          })),
        },
        env
      );
    },
    { autoRecover: false }
  );

  // Deterministic startup recovery: evaluate D1 lease eligibility and outbox FIRST,
  // then arm persisted LocalQueue jobs while respecting active lease_expires_at timestamps.
  try {
    await recoverSelfHostedDeploymentState(env);
    await queue.recoverPersistedJobs();
  } catch (err) {
    logWorkerEvent(
      {
        level: 'warn',
        event: 'server.startup_recovery.warning',
        error: redactSecrets(err instanceof Error ? err.message : String(err)),
      },
      env
    );
  }

  const workerApp = createWorkerApp();
  const expressApp = express();
  expressApp.disable('x-powered-by');
  const httpServer = http.createServer(expressApp);

  // Bridge /api/* and /_proxy-gateway/* requests directly to the Hono Cloudflare Worker app
  const MAX_BRIDGE_BODY_BYTES = 15 * 1024 * 1024;
  const bridgeToWorker: express.RequestHandler = async (req, res, next) => {
    try {
      let bodyBuffer: Buffer | undefined;
      if (!['GET', 'HEAD'].includes(req.method.toUpperCase())) {
        const declaredLen = Number(req.headers['content-length'] || 0);
        if (Number.isFinite(declaredLen) && declaredLen > MAX_BRIDGE_BODY_BYTES) {
          res.status(413).json({ error: 'Payload Too Large' });
          return;
        }
        const chunks: Buffer[] = [];
        let totalBytes = 0;
        for await (const chunk of req) {
          const buf = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
          totalBytes += buf.length;
          if (totalBytes > MAX_BRIDGE_BODY_BYTES) {
            res.status(413).json({ error: 'Payload Too Large' });
            return;
          }
          chunks.push(buf);
        }
        if (chunks.length > 0) {
          bodyBuffer = Buffer.concat(chunks);
        }
      }

      const bridged = buildSanitizedExpressBridgeRequest({
        method: req.method,
        originalUrl: req.originalUrl,
        headers: req.headers,
        remoteAddress: req.socket?.remoteAddress,
        socketEncrypted: Boolean((req.socket as { encrypted?: boolean } | undefined)?.encrypted),
        port,
        bodyBuffer,
        env,
      });
      if (bridged.ok === false) {
        res.status(bridged.status).json({ error: bridged.error });
        return;
      }

      const webResponse = await workerApp.fetch(bridged.request, env);
      res.status(webResponse.status);

      webResponse.headers.forEach((value, key) => {
        if (key.toLowerCase() === 'set-cookie') {
          res.append('Set-Cookie', value);
        } else {
          res.setHeader(key, value);
        }
      });

      const contentType = (webResponse.headers.get('content-type') || '').toLowerCase();
      if (contentType.includes('text/event-stream') && webResponse.body) {
        res.flushHeaders?.();
        const reader = webResponse.body.getReader();
        let clientClosed = false;
        const onClose = () => {
          clientClosed = true;
          reader.cancel().catch(() => undefined);
        };
        req.on('close', onClose);
        try {
          while (!clientClosed) {
            const { value, done } = await reader.read();
            if (done) break;
            if (value && value.byteLength > 0 && !clientClosed) {
              res.write(Buffer.from(value));
            }
          }
        } catch {
          // Stream aborted by client or upstream
        } finally {
          req.off('close', onClose);
          if (!res.writableEnded) {
            res.end();
          }
        }
        return;
      }

      const arrayBuf = await webResponse.arrayBuffer();
      res.send(Buffer.from(arrayBuf));
    } catch (err) {
      next(err);
    }
  };
  expressApp.use('/api', bridgeToWorker);
  expressApp.use('/_proxy-gateway', bridgeToWorker);

  expressApp.use((req, res, next) => {
    const secCtx = resolveExpressSecurityContext(req, env);
    if (!secCtx.hostValid) {
      res.status(403).json({ error: 'Invalid or disallowed Host header' });
      return;
    }
    next();
  });

  let viteServer: ViteDevServer | null = null;
  if (!isProd) {
    expressApp.use((req, res, next) => {
      applySecurityHeadersToExpress(req, res, {
        isDevViteServer: true,
        frameAncestorsOverride: process.env.CSP_FRAME_ANCESTORS,
      });
      next();
    });
    const vite = await createViteServer({
      server: {
        middlewareMode: true,
        hmr: process.env.DISABLE_HMR === 'true' ? false : { server: httpServer },
      },
      appType: 'spa',
    });
    viteServer = vite;
    expressApp.use(async (req, res, next) => {
      if (
        req.method === 'GET' &&
        !req.path.startsWith('/api/') &&
        !req.path.startsWith('/_proxy-gateway/') &&
        !req.path.startsWith('/@') &&
        !req.path.startsWith('/src/') &&
        !req.path.startsWith('/node_modules/')
      ) {
        try {
          decodeURIComponent(req.path);
        } catch {
          try {
            const rawHtml = fs.readFileSync(path.resolve(process.cwd(), 'index.html'), 'utf8');
            const html = await vite.transformIndexHtml('/', rawHtml);
            res.status(200).type('html').send(html);
            return;
          } catch (err) {
            next(err);
            return;
          }
        }
      }
      next();
    });
    expressApp.use(vite.middlewares);
  } else {
    const distDir = path.resolve(process.cwd(), 'dist');
    const sendProdSpa = (req: express.Request, res: express.Response) => {
      const indexFile = path.join(distDir, 'index.html');
      if (fs.existsSync(indexFile)) {
        const nonce = generateCspNonce();
        applySecurityHeadersToExpress(req, res, {
          isDevViteServer: false,
          styleNonce: nonce,
          frameAncestorsOverride: process.env.CSP_FRAME_ANCESTORS,
        });
        const html = injectCspNonceIntoHtml(fs.readFileSync(indexFile, 'utf8'), nonce);
        res.status(200).type('html').send(html);
      } else {
        res.status(404).send('Production build not found. Run npm run build.');
      }
    };
    expressApp.use((req, res, next) => {
      if (req.method === 'GET' && !req.path.startsWith('/api/') && !req.path.startsWith('/_proxy-gateway/')) {
        try {
          decodeURIComponent(req.path);
        } catch {
          sendProdSpa(req, res);
          return;
        }
      }
      next();
    });
    expressApp.use(
      express.static(distDir, {
        index: false,
        setHeaders: (res, _filePath) => {
          applySecurityHeadersToExpress(res.req, res, {
            isDevViteServer: false,
            frameAncestorsOverride: process.env.CSP_FRAME_ANCESTORS,
          });
        },
      })
    );
    expressApp.get('*', sendProdSpa);
  }

  const bindHost = resolveServerBindHost({
    ...process.env,
    HOST: process.env.HOST || (process.env.ALLOW_LAN_ACCESS === 'false' ? '127.0.0.1' : '0.0.0.0'),
  });
  httpServer.listen(port, bindHost, () => {
    console.log(`ClareOS running on http://${bindHost}:${port} (${isProd ? 'production' : 'development'})`);
  });

  // Periodic background synchronization every 15 minutes
  const syncTimer = setInterval(() => {
    handleScheduledSync(env).catch((err) => {
      console.error('[Scheduled Sync Error]', err);
    });
  }, 15 * 60 * 1000);
  syncTimer.unref?.();

  let shutdownStarted = false;
  const shutdown = () => {
    if (shutdownStarted) return;
    shutdownStarted = true;
    clearInterval(syncTimer);

    const forceTimer = setTimeout(() => {
      console.error('[Shutdown] Forced exit after timeout before all databases checkpointed.');
      process.exit(1);
    }, 6000);
    forceTimer.unref?.();

    const closeHttpServer = new Promise<void>((resolve, reject) => {
      httpServer.close((err) => {
        if (err) reject(err);
        else resolve();
      });
      httpServer.closeIdleConnections?.();
    });

    (async () => {
      const failures: Array<{ step: string; error: unknown }> = [];

      try {
        await closeHttpServer;
      } catch (err) {
        failures.push({ step: 'httpServer.close', error: err });
      }

      if (viteServer) {
        try {
          await viteServer.close();
        } catch (err) {
          failures.push({ step: 'viteServer.close', error: err });
        }
      }

      try {
        await queue.shutdown({ drainTimeoutMs: 3000 });
      } catch (err) {
        failures.push({ step: 'queue.shutdown', error: err });
      }

      try {
        await kv.close();
      } catch (err) {
        failures.push({ step: 'kv.close', error: err });
      }

      try {
        await db.close();
      } catch (err) {
        failures.push({ step: 'db.close', error: err });
      }

      clearTimeout(forceTimer);
      if (failures.length > 0) {
        for (const f of failures) {
          console.error(`[Shutdown Error] ${f.step}:`, f.error);
        }
        process.exit(1);
      }
      process.exit(0);
    })();
  };

  process.on('SIGTERM', shutdown);
  process.on('SIGINT', shutdown);
}

bootstrap().catch((err) => {
  console.error('Failed to start ClareOS server:', err);
  process.exit(1);
});

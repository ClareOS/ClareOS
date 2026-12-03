import { D1SchemaNotReadyError, ensureD1SchemaBootstrapped } from './d1-bootstrap';
import { createWorkerApp, handleQueueBatch, handleScheduledSync } from './index';
import { logWorkerEvent, toSafePublicError } from './logger';
import { generateCspNonce, injectCspNonceIntoHtml, withSecurityHeaders } from './security-headers';
import type { DeployQueueMessage, WorkerEnv } from './types';

interface CloudflareExecutionEnv extends WorkerEnv {
  ASSETS?: { fetch: (req: Request) => Promise<Response> };
}

interface CloudflareExecutionContext {
  waitUntil(promise: Promise<unknown>): void;
  passThroughOnException?(): void;
}

const app = createWorkerApp();

export default {
  async fetch(
    request: Request,
    env: CloudflareExecutionEnv,
    ctx?: CloudflareExecutionContext
  ): Promise<Response> {
    const url = new URL(request.url);
    const isBackendRoute =
      url.pathname.startsWith('/api/') ||
      url.pathname.startsWith('/_proxy-gateway/') ||
      url.pathname.startsWith('/.well-known/');

    if (isBackendRoute || !env.ASSETS) {
      try {
        await ensureD1SchemaBootstrapped(env.DB, {
          disableRuntimeMutations: env.DISABLE_RUNTIME_MIGRATIONS === 'true',
        });
      } catch (err) {
        const requestId = crypto.randomUUID();
        const safeErr = toSafePublicError(err, { requestId, env });
        const schemaStatus = err instanceof D1SchemaNotReadyError ? err.migrationStatus : null;
        const migrationBypassDetected = Boolean(
          schemaStatus && env.DISABLE_RUNTIME_MIGRATIONS === 'true' && schemaStatus.missing.length > 0
        );
        logWorkerEvent(
          {
            level: 'error',
            event: migrationBypassDetected
              ? 'worker.d1_migration_bypass_detected'
              : 'worker.d1_bootstrap_failed',
            requestId,
            method: request.method,
            path: url.pathname,
            status: 503,
            code: safeErr.code,
            error: err instanceof Error ? err.message : String(err),
            details: schemaStatus
              ? {
                  environment: env.ENVIRONMENT || 'unknown',
                  requiredMigrations: schemaStatus.required.length,
                  appliedMigrations: schemaStatus.applied.length,
                  missingCount: schemaStatus.missing.length,
                  missingMigrations: schemaStatus.missing.slice(0, 10),
                  bypassDetected: migrationBypassDetected,
                }
              : undefined,
          },
          env
        );
        const body = JSON.stringify({
          ok: false,
          status: 'unhealthy',
          database: 'not_ready',
          error: safeErr.error,
          code: safeErr.code,
          requestId,
          ...(schemaStatus
            ? {
                migrationBypassDetected,
                migrations: {
                  required: schemaStatus.required.length,
                  applied: schemaStatus.applied.length,
                  missingCount: schemaStatus.missing.length,
                },
              }
            : {}),
        });
        return withSecurityHeaders(
          new Response(body, {
            status: 503,
            headers: {
              'Content-Type': 'application/json; charset=utf-8',
              'Retry-After': '10',
              'X-Request-Id': requestId,
            },
          }),
          request,
          {
            isApiOrDynamic: true,
            frameAncestorsOverride: env.CSP_FRAME_ANCESTORS,
            env,
          }
        );
      }
      const boundEnv: CloudflareExecutionEnv = ctx
        ? { ...env, waitUntil: (p) => ctx.waitUntil(p) }
        : env;
      return app.fetch(request, boundEnv);
    }

    const assetResponse = await env.ASSETS.fetch(request);
    const contentType = (assetResponse.headers.get('content-type') || '').toLowerCase();
    if (contentType.includes('text/html') && request.method === 'GET') {
      const nonce = generateCspNonce();
      const rawHtml = await assetResponse.text();
      const noncedHtml = injectCspNonceIntoHtml(rawHtml, nonce);
      const headers = new Headers(assetResponse.headers);
      headers.delete('content-length');
      const rewritten = new Response(noncedHtml, {
        status: assetResponse.status,
        statusText: assetResponse.statusText,
        headers,
      });
      return withSecurityHeaders(rewritten, request, {
        isApiOrDynamic: false,
        styleNonce: nonce,
        frameAncestorsOverride: env.CSP_FRAME_ANCESTORS,
        env,
      });
    }

    return withSecurityHeaders(assetResponse, request, {
      isApiOrDynamic: false,
      frameAncestorsOverride: env.CSP_FRAME_ANCESTORS,
      env,
    });
  },

  async queue(
    batch: { messages: Array<{ body: DeployQueueMessage; ack: () => void; retry: () => void }> },
    env: CloudflareExecutionEnv
  ): Promise<void> {
    await ensureD1SchemaBootstrapped(env.DB, {
      disableRuntimeMutations: env.DISABLE_RUNTIME_MIGRATIONS === 'true',
    });
    await handleQueueBatch(batch, env);
  },

  async scheduled(_controller: unknown, env: CloudflareExecutionEnv): Promise<void> {
    await ensureD1SchemaBootstrapped(env.DB, {
      disableRuntimeMutations: env.DISABLE_RUNTIME_MIGRATIONS === 'true',
    });
    await handleScheduledSync(env);
  },
};

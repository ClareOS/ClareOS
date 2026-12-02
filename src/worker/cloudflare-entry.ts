import { ensureD1SchemaBootstrapped } from './d1-bootstrap';
import { createWorkerApp, handleQueueBatch, handleScheduledSync } from './index';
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
    const isBackendRoute = url.pathname.startsWith('/api/') || url.pathname.startsWith('/_proxy-gateway/');

    if (isBackendRoute || !env.ASSETS) {
      await ensureD1SchemaBootstrapped(env.DB, {
        disableRuntimeMutations: env.DISABLE_RUNTIME_MIGRATIONS === 'true',
      });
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

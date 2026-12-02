import { generateUuid } from '../worker/crypto';
import { applyGatewayResponseHeaders, enforceGatewayPolicy } from './gateway-policy';
import { resolveProxyTarget, type ProxyEnvBindings } from './hostname-resolver';
import { normalizeHostname } from './proxy-config';
import { createProxyErrorResponse, ProxyError } from './proxy-errors';
import { recordProxyLog, sanitizeRequestPathForLog } from './proxy-logging';
import { forwardToUpstream } from './upstream-fetch';

export interface ProxyRuntimeEnv extends ProxyEnvBindings {
  fetchImpl?: typeof fetch;
}

/**
 * Primary Proxy Worker Fetch Router.
 * Incoming request (e.g. https://api.sub.example.com/users?active=true)
 * -> resolves hostname mapping
 * -> forwards to https://api-worker.account-b-subdomain.workers.dev/users?active=true
 * -> returns upstream response with sanitized headers & records safe metadata log.
 */
export async function handleProxyRequest(
  request: Request,
  env: ProxyRuntimeEnv,
  options?: {
    overrideHostname?: string;
    organizationIdHint?: string;
    timeoutMs?: number;
  }
): Promise<Response> {
  const correlationId = request.headers.get('x-correlation-id') || generateUuid();
  const incomingUrl = new URL(request.url);
  const publicHostname = normalizeHostname(
    options?.overrideHostname || request.headers.get('host') || incomingUrl.hostname
  );
  const startedAt = Date.now();
  const safeLoggedPath = sanitizeRequestPathForLog(`${incomingUrl.pathname}${incomingUrl.search}`);

  if (
    incomingUrl.pathname === '/_clareos/proxy-health' ||
    incomingUrl.pathname === '/_flareos/proxy-health' ||
    incomingUrl.pathname === '/_worker-manager/proxy-health'
  ) {
    return new Response(
      JSON.stringify({
        ok: true,
        service: 'clareos-primary-proxy',
        hostname: publicHostname,
        correlationId,
        timestamp: new Date().toISOString(),
      }),
      {
        status: 200,
        headers: {
          'Content-Type': 'application/json; charset=utf-8',
          'X-Correlation-ID': correlationId,
        },
      }
    );
  }

  let resolvedMappingId: string | null = null;
  let resolvedOrgId: string = options?.organizationIdHint || 'unknown';
  let resolvedUpstreamHost: string | null = null;

  try {
    const target = await resolveProxyTarget(publicHostname, env);
    if (
      options?.organizationIdHint &&
      target.organizationId &&
      target.organizationId !== 'unknown' &&
      target.organizationId !== 'standalone' &&
      target.organizationId !== options.organizationIdHint
    ) {
      throw new ProxyError(
        'UNKNOWN_HOSTNAME',
        `No Worker Proxy mapping is configured for hostname "${publicHostname}".`,
        404
      );
    }
    resolvedMappingId = target.mappingId;
    resolvedOrgId = target.organizationId;
    resolvedUpstreamHost = target.upstreamHostname;

    const gatewayEval = await enforceGatewayPolicy(
      request,
      publicHostname,
      target.gatewayPolicy,
      env.PROXY_KV ?? env.APP_KV,
      correlationId,
      env.DB,
      env.RATE_LIMITER_DO,
      {
        environment: env.ENVIRONMENT,
        rateLimitStrict: env.RATE_LIMIT_STRICT,
        proxyStrictRateLimit: env.PROXY_STRICT_RATE_LIMIT,
      }
    );
    if (gatewayEval.preflightResponse) {
      return gatewayEval.preflightResponse;
    }

    const result = await forwardToUpstream(request, target, incomingUrl, correlationId, {
      fetchImpl: env.fetchImpl,
      dnsLookup: env.dnsLookup,
      timeoutMs: options?.timeoutMs,
    });

    const finalResponse = applyGatewayResponseHeaders(result.response, gatewayEval);

    await recordProxyLog(env.DB, {
      organizationId: resolvedOrgId,
      mappingId: resolvedMappingId,
      correlationId,
      publicHostname,
      httpMethod: request.method,
      requestPath: safeLoggedPath,
      upstreamHostname: resolvedUpstreamHost,
      responseStatus: result.status,
      latencyMs: result.latencyMs,
      errorCategory: result.status >= 500 ? 'UPSTREAM_5XX' : null,
      errorMessage: null,
    });

    return finalResponse;
  } catch (err) {
    const formatted = createProxyErrorResponse(err, correlationId);
    await recordProxyLog(env.DB, {
      organizationId: resolvedOrgId,
      mappingId: resolvedMappingId,
      correlationId,
      publicHostname,
      httpMethod: request.method,
      requestPath: safeLoggedPath,
      upstreamHostname: resolvedUpstreamHost,
      responseStatus: formatted.status,
      latencyMs: Date.now() - startedAt,
      errorCategory: formatted.category,
      errorMessage: formatted.safeMessage,
    });
    return formatted.response;
  }
}

export default {
  async fetch(request: Request, env: ProxyRuntimeEnv): Promise<Response> {
    return handleProxyRequest(request, env);
  },
};

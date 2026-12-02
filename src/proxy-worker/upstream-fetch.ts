import {
  ALLOWED_HTTP_METHODS,
  DEFAULT_PROXY_TIMEOUT_MS,
  MAX_PROXY_BODY_BYTES,
  isDisallowedIpAddress,
  isPrivateOrLoopbackHost,
  isValidPublicHostname,
  normalizeHostname,
  validateUpstreamUrl,
} from './proxy-config';
import { ProxyError } from './proxy-errors';
import { buildClientResponseHeaders, buildUpstreamHeaders } from './proxy-headers';
import type { DnsLookupFn, ProxyRouteTarget } from './hostname-resolver';

const NATIVE_FETCH = typeof globalThis !== 'undefined' ? globalThis.fetch : undefined;

export interface DnsRecord {
  address: string;
  family?: number;
}

export interface DnsResolutionResult {
  hostname: string;
  records: DnsRecord[];
}

export interface UpstreamFetchResult {
  response: Response;
  upstreamUrl: string;
  status: number;
  latencyMs: number;
}

function isCloudflareWorkersRuntime(): boolean {
  try {
    if (typeof navigator !== 'undefined' && navigator.userAgent === 'Cloudflare-Workers') {
      return true;
    }
    if (typeof (globalThis as { WebSocketPair?: unknown }).WebSocketPair !== 'undefined') {
      return true;
    }
  } catch {
    // Ignore runtime probe errors
  }
  return false;
}

function isUnsupportedNodeCompatError(err: unknown): boolean {
  if (!(err instanceof Error)) return false;
  const msg = err.message.toLowerCase();
  return msg.includes('not implemented') || msg.includes('options.lookup');
}

function isNativeFetchImpl(fn: unknown): boolean {
  if (typeof fn !== 'function') return false;
  try {
    const src = Function.prototype.toString.call(fn);
    return src.includes('[native code]') || src.includes('internal/deps/undici');
  } catch {
    return false;
  }
}

async function resolveViaCloudflareDoH(hostname: string, fetchFn: typeof fetch): Promise<DnsRecord[]> {
  const queryTypes = ['A', 'AAAA'] as const;
  const records: DnsRecord[] = [];
  let anyQuerySucceeded = false;

  const responses = await Promise.all(
    queryTypes.map(async (rrType) => {
      try {
        const controller = new AbortController();
        const timer = setTimeout(() => controller.abort(), 4000);
        const res = await fetchFn(
          `https://cloudflare-dns.com/dns-query?name=${encodeURIComponent(hostname)}&type=${rrType}`,
          {
            headers: { Accept: 'application/dns-json' },
            redirect: 'manual',
            signal: controller.signal,
          }
        ).finally(() => clearTimeout(timer));
        if (!res.ok) return null;
        const payload = (await res.json()) as {
          Status?: number;
          Answer?: Array<{ type?: number; data?: string }>;
        };
        return { rrType, payload };
      } catch {
        return null;
      }
    })
  );

  for (const item of responses) {
    if (!item) continue;
    anyQuerySucceeded = true;
    if (item.payload.Status !== 0 && item.payload.Status !== undefined) continue;
    const expectedType = item.rrType === 'A' ? 1 : 28;
    for (const ans of item.payload.Answer || []) {
      if (ans.type === expectedType && typeof ans.data === 'string' && ans.data.trim()) {
        records.push({ address: ans.data.trim(), family: item.rrType === 'A' ? 4 : 6 });
      }
    }
  }

  if (!anyQuerySucceeded || records.length === 0) {
    throw new ProxyError('UPSTREAM_UNREACHABLE', `Failed to resolve upstream hostname "${hostname}".`, 502);
  }
  return records;
}

/**
 * Resolves DNS and rejects hostnames returning private, loopback,
 * link-local, multicast, unspecified, or IPv4-mapped non-public IP addresses.
 * Fails closed when DNS resolution is enforced and fails or is unavailable.
 */
export async function resolveAndValidateUpstreamDns(
  hostname: string,
  options?: {
    dnsLookup?: DnsLookupFn;
    enforceDnsResolution?: boolean;
  }
): Promise<DnsResolutionResult | null> {
  const cleanHost = normalizeHostname(hostname);
  if (!cleanHost || isPrivateOrLoopbackHost(cleanHost) || !isValidPublicHostname(cleanHost)) {
    throw new ProxyError(
      'INVALID_UPSTREAM_URL',
      'Upstream hostname resolves to a disallowed internal or non-public destination.',
      502
    );
  }

  let records: DnsRecord[] | null = null;

  if (options?.dnsLookup) {
    try {
      records = await options.dnsLookup(cleanHost);
    } catch {
      throw new ProxyError('UPSTREAM_UNREACHABLE', `Failed to resolve upstream hostname "${cleanHost}".`, 502);
    }
  } else if (options?.enforceDnsResolution) {
    type NodeLookupAllFn = (
      host: string,
      opts: { all: true }
    ) => Promise<Array<{ address: string; family: number }>>;
    let lookupFn: NodeLookupAllFn | null = null;
    try {
      const dnsMod = await import('node:dns/promises');
      lookupFn = dnsMod.lookup as unknown as NodeLookupAllFn;
    } catch {
      lookupFn = null;
    }

    if (lookupFn) {
      try {
        records = await lookupFn(cleanHost, { all: true });
      } catch (dnsErr) {
        if (isUnsupportedNodeCompatError(dnsErr) && NATIVE_FETCH && isNativeFetchImpl(NATIVE_FETCH)) {
          records = await resolveViaCloudflareDoH(cleanHost, NATIVE_FETCH);
        } else {
          throw new ProxyError('UPSTREAM_UNREACHABLE', `Failed to resolve upstream hostname "${cleanHost}".`, 502);
        }
      }
    } else if (NATIVE_FETCH && isNativeFetchImpl(NATIVE_FETCH)) {
      // Non-Node runtime (e.g. Cloudflare Workers): enforce fail-closed DoH resolution
      records = await resolveViaCloudflareDoH(cleanHost, NATIVE_FETCH);
    } else {
      throw new ProxyError(
        'UPSTREAM_UNREACHABLE',
        `DNS resolution unavailable to verify upstream hostname "${cleanHost}".`,
        502
      );
    }
  }

  if (records !== null) {
    if (records.length === 0 || records.some((rec) => !rec.address || isDisallowedIpAddress(rec.address))) {
      throw new ProxyError(
        'INVALID_UPSTREAM_URL',
        'Upstream hostname resolved to a disallowed internal or non-public IP address.',
        502
      );
    }
    return {
      hostname: cleanHost,
      records: records.map((r) => ({
        address: r.address,
        family: r.family ?? (r.address.includes(':') ? 6 : 4),
      })),
    };
  }

  return null;
}

async function tryLoadNodeHttp(): Promise<{
  https: typeof import('node:https');
  http: typeof import('node:http');
  Readable: typeof import('node:stream').Readable;
} | null> {
  // Cloudflare Workers nodejs_compat exposes node:http/https without options.lookup support
  if (isCloudflareWorkersRuntime()) {
    return null;
  }
  try {
    const [httpsMod, httpMod, streamMod] = await Promise.all([
      import('node:https'),
      import('node:http'),
      import('node:stream'),
    ]);
    if (typeof httpsMod.request !== 'function' || typeof httpMod.request !== 'function') {
      return null;
    }
    return { https: httpsMod, http: httpMod, Readable: streamMod.Readable };
  } catch {
    return null;
  }
}

async function pinnedNodeHttpRequest(
  targetUrl: string,
  init: {
    method: string;
    headers: Headers;
    body?: ArrayBuffer | Uint8Array | string;
    signal: AbortSignal;
  },
  pinnedRecords: DnsRecord[],
  fallbackFetch: typeof fetch
): Promise<Response> {
  const parsed = new URL(targetUrl);
  if (parsed.protocol !== 'https:' && parsed.protocol !== 'http:') {
    throw new ProxyError('INVALID_UPSTREAM_URL', 'Unsupported outbound protocol.', 502);
  }

  // Re-verify pinned IPs right at socket connect time to eliminate DNS rebinding TOCTOU
  const validated = pinnedRecords.filter((rec) => rec.address && !isDisallowedIpAddress(rec.address));
  if (validated.length === 0) {
    throw new ProxyError(
      'INVALID_UPSTREAM_URL',
      'No valid public IP records available for upstream connection.',
      502
    );
  }

  const executeNativeFallback = () =>
    fallbackFetch(targetUrl, {
      method: init.method,
      headers: init.headers,
      body: init.body as BodyInit | undefined,
      redirect: 'manual',
      signal: init.signal,
    });

  const nodeNet = await tryLoadNodeHttp();
  if (!nodeNet) {
    // Non-Node runtime (Cloudflare Workers): DNS/DoH IP validation already passed; execute native Worker fetch with manual redirects
    return executeNativeFallback();
  }

  const { https, http, Readable } = nodeNet;
  const transport = parsed.protocol === 'https:' ? https : http;
  const plainHeaders: Record<string, string> = {};
  init.headers.forEach((value, key) => {
    plainHeaders[key] = value;
  });

  const pinnedLookup = (
    _hostname: string,
    optsOrCb: unknown,
    maybeCb?: (...args: unknown[]) => void
  ) => {
    const cb = (typeof optsOrCb === 'function' ? optsOrCb : maybeCb) as (
      err: Error | null,
      address: string | Array<{ address: string; family: number }>,
      family?: number
    ) => void;
    const opts = typeof optsOrCb === 'object' && optsOrCb !== null ? (optsOrCb as { all?: boolean }) : {};
    const normalized = validated.map((r) => ({
      address: r.address,
      family: r.family === 6 || r.address.includes(':') ? 6 : 4,
    }));
    if (opts.all) {
      cb(null, normalized);
    } else {
      cb(null, normalized[0].address, normalized[0].family);
    }
  };

  return new Promise<Response>((resolve, reject) => {
    let settled = false;
    const settleFallback = () => {
      if (settled) return;
      settled = true;
      executeNativeFallback().then(resolve, reject);
    };

    let req: ReturnType<typeof transport.request>;
    try {
      req = transport.request(
        parsed,
        {
          method: init.method,
          headers: plainHeaders,
          lookup: pinnedLookup as unknown as typeof import('node:dns').lookup,
          signal: init.signal,
          servername: parsed.protocol === 'https:' ? parsed.hostname : undefined,
        },
        (res) => {
          if (settled) return;
          settled = true;
          const resHeaders = new Headers();
          for (const [k, v] of Object.entries(res.headers)) {
            if (v === undefined) continue;
            if (Array.isArray(v)) {
              for (const item of v) resHeaders.append(k, item);
            } else {
              resHeaders.set(k, v);
            }
          }
          const status = res.statusCode ?? 502;
          const bodyStream =
            status === 204 || status === 304 || init.method.toUpperCase() === 'HEAD'
              ? null
              : (Readable.toWeb(res) as ReadableStream);
          resolve(
            new Response(bodyStream, {
              status,
              statusText: res.statusMessage || '',
              headers: resHeaders,
            })
          );
        }
      );
    } catch (syncErr) {
      if (isUnsupportedNodeCompatError(syncErr)) {
        settleFallback();
        return;
      }
      if (!settled) {
        settled = true;
        reject(syncErr);
      }
      return;
    }

    req.on('error', (err) => {
      if (!settled && isUnsupportedNodeCompatError(err)) {
        settleFallback();
        return;
      }
      if (!settled) {
        settled = true;
        reject(err);
      }
    });

    if (init.body !== undefined) {
      if (typeof init.body === 'string') {
        req.write(init.body);
      } else if (init.body instanceof Uint8Array) {
        req.write(Buffer.from(init.body.buffer, init.body.byteOffset, init.body.byteLength));
      } else {
        req.write(Buffer.from(init.body));
      }
    }
    req.end();
  });
}

async function sanitizeUnsafeRedirectLocation(
  responseHeaders: Headers,
  baseUrl: string,
  options?: { dnsLookup?: DnsLookupFn; enforceDnsResolution?: boolean }
): Promise<void> {
  const loc = responseHeaders.get('location');
  if (!loc) return;
  try {
    const resolved = new URL(loc, baseUrl);
    const check = validateUpstreamUrl(resolved.toString(), { allowCustomHttpsOrigin: true });
    if (!check.valid || !check.hostname) {
      responseHeaders.delete('location');
      return;
    }
    if (options?.dnsLookup || options?.enforceDnsResolution) {
      await resolveAndValidateUpstreamDns(check.hostname, {
        dnsLookup: options.dnsLookup,
        enforceDnsResolution: options.enforceDnsResolution,
      });
    }
  } catch {
    responseHeaders.delete('location');
  }
}

export interface SafeOutboundFetchOptions {
  method?: string;
  headers?: HeadersInit;
  body?: ArrayBuffer | Uint8Array | string;
  timeoutMs?: number;
  maxRedirects?: number;
  allowRedirects?: boolean;
  fetchImpl?: typeof fetch;
  dnsLookup?: DnsLookupFn;
  enforceDnsResolution?: boolean;
  validateUrl?: (rawUrl: string) => {
    valid: boolean;
    normalizedUrl?: string;
    hostname?: string;
    error?: string;
  };
  stripHeadersOnCrossOriginRedirect?: string[];
}

/**
 * Shared fail-closed outbound HTTP client for webhooks, probes, and archive fetches.
 * Enforces URL validation, DNS resolution validation, pinned-IP transport on Node,
 * per-hop redirect validation, cross-origin sensitive header stripping, and timeouts.
 */
export async function safeOutboundFetch(
  rawUrl: string,
  options?: SafeOutboundFetchOptions
): Promise<{ response: Response; finalUrl: string; redirectCount: number }> {
  const validateUrl =
    options?.validateUrl ?? ((u: string) => validateUpstreamUrl(u, { allowCustomHttpsOrigin: true }));
  const maxRedirects = options?.allowRedirects === false ? 0 : Math.max(0, Math.min(5, options?.maxRedirects ?? 3));
  const timeoutMs = options?.timeoutMs ?? 8000;
  const fetchFn = options?.fetchImpl ?? fetch;
  const usingLiveNetwork = !options?.fetchImpl && isNativeFetchImpl(fetchFn);
  const enforceDns = options?.enforceDnsResolution ?? usingLiveNetwork;

  const initialHeaders = new Headers(options?.headers);
  let currentHeaders = new Headers(initialHeaders);
  let currentUrl = rawUrl;
  let currentMethod = (options?.method || 'GET').toUpperCase();
  let currentBody = options?.body;

  for (let hop = 0; hop <= maxRedirects; hop++) {
    const check = validateUrl(currentUrl);
    if (!check.valid || !check.normalizedUrl || !check.hostname) {
      throw new ProxyError(
        'INVALID_UPSTREAM_URL',
        check.error || 'Blocked unsafe outbound destination URL.',
        400
      );
    }

    const dnsRes = await resolveAndValidateUpstreamDns(check.hostname, {
      dnsLookup: options?.dnsLookup,
      enforceDnsResolution: enforceDns,
    });

    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), timeoutMs);

    let res: Response;
    try {
      if (usingLiveNetwork && dnsRes && dnsRes.records.length > 0) {
        try {
          res = await pinnedNodeHttpRequest(
            check.normalizedUrl,
            {
              method: currentMethod,
              headers: currentHeaders,
              body: currentBody,
              signal: controller.signal,
            },
            dnsRes.records,
            fetchFn
          );
        } catch (nodeErr) {
          if (nodeErr instanceof ProxyError) throw nodeErr;
          throw nodeErr;
        }
      } else {
        res = await fetchFn(check.normalizedUrl, {
          method: currentMethod,
          headers: currentHeaders,
          body: currentBody as BodyInit | undefined,
          redirect: 'manual',
          signal: controller.signal,
        });
      }
    } finally {
      clearTimeout(timer);
    }

    if (res.status >= 300 && res.status < 400) {
      if (options?.allowRedirects === false) {
        const location = res.headers.get('location');
        if (location) {
          const nextUrl = new URL(location, check.normalizedUrl);
          const nextCheck = validateUrl(nextUrl.toString());
          if (!nextCheck.valid || !nextCheck.hostname) {
            throw new ProxyError('INVALID_UPSTREAM_URL', 'Blocked unsafe redirect destination.', 400);
          }
          await resolveAndValidateUpstreamDns(nextCheck.hostname, {
            dnsLookup: options?.dnsLookup,
            enforceDnsResolution: enforceDns,
          });
        }
        return { response: res, finalUrl: check.normalizedUrl, redirectCount: hop };
      }

      if (hop >= maxRedirects) {
        throw new ProxyError('UPSTREAM_UNREACHABLE', 'Exceeded maximum redirect hops for outbound request.', 400);
      }

      const location = res.headers.get('location');
      if (!location) {
        throw new ProxyError('UPSTREAM_UNREACHABLE', 'Outbound redirect missing Location header.', 400);
      }

      const resolvedNext = new URL(location, check.normalizedUrl);
      const nextCheck = validateUrl(resolvedNext.toString());
      if (!nextCheck.valid || !nextCheck.normalizedUrl || !nextCheck.hostname) {
        throw new ProxyError(
          'INVALID_UPSTREAM_URL',
          nextCheck.error || 'Blocked unsafe redirect destination.',
          400
        );
      }

      if (resolvedNext.origin !== new URL(check.normalizedUrl).origin) {
        const stripList = options?.stripHeadersOnCrossOriginRedirect ?? [
          'authorization',
          'cookie',
          'x-api-key',
          'x-clareos-signature-256',
        ];
        for (const hdr of stripList) {
          currentHeaders.delete(hdr);
        }
      }

      if (res.status === 301 || res.status === 302 || res.status === 303) {
        if (currentMethod !== 'GET' && currentMethod !== 'HEAD') {
          currentMethod = 'GET';
          currentBody = undefined;
          currentHeaders.delete('content-type');
          currentHeaders.delete('content-length');
        }
      }

      currentUrl = nextCheck.normalizedUrl;
      continue;
    }

    return {
      response: res,
      finalUrl: check.normalizedUrl,
      redirectCount: hop,
    };
  }

  throw new ProxyError('UPSTREAM_UNREACHABLE', 'Exceeded maximum redirect hops for outbound request.', 400);
}

/**
 * Forwards an incoming HTTP request cleanly to the resolved secondary Worker URL.
 * - Re-validates the full constructed destination URL immediately before fetch.
 * - Enforces fail-closed DNS pre-flight validation + pinned-IP socket resolution in Node.
 * - Uses redirect: 'manual' and strips unsafe 3xx Location targets (including DNS-rebinding redirects).
 */
export async function forwardToUpstream(
  request: Request,
  target: ProxyRouteTarget,
  incomingUrl: URL,
  correlationId: string,
  options?: {
    fetchImpl?: typeof fetch;
    dnsLookup?: DnsLookupFn;
    enforceDnsResolution?: boolean;
    timeoutMs?: number;
  }
): Promise<UpstreamFetchResult> {
  const method = request.method.toUpperCase();
  if (!ALLOWED_HTTP_METHODS.has(method)) {
    throw new ProxyError('METHOD_NOT_ALLOWED', `HTTP method "${method}" is not permitted by Worker Proxy.`, 405);
  }

  const contentLengthHeader = request.headers.get('content-length');
  if (contentLengthHeader && Number(contentLengthHeader) > MAX_PROXY_BODY_BYTES) {
    throw new ProxyError('PAYLOAD_TOO_LARGE', 'Request payload exceeds the 10 MB proxy limit.', 413);
  }

  let bodyBuffer: ArrayBuffer | undefined;
  if (method !== 'GET' && method !== 'HEAD') {
    bodyBuffer = await request.arrayBuffer();
    if (bodyBuffer.byteLength > MAX_PROXY_BODY_BYTES) {
      throw new ProxyError('PAYLOAD_TOO_LARGE', 'Request payload exceeds the 10 MB proxy limit.', 413);
    }
  }

  // Construct upstream URL preserving safe path & query string, then re-validate destination before connect
  const upstreamBase = new URL(target.upstreamUrl);
  const basePath = upstreamBase.pathname === '/' ? '' : upstreamBase.pathname.replace(/\/+$/, '');
  const fullTargetUrl = `${upstreamBase.origin}${basePath}${incomingUrl.pathname}${incomingUrl.search}`;

  const preFetchValidation = validateUpstreamUrl(fullTargetUrl, { allowCustomHttpsOrigin: true });
  if (!preFetchValidation.valid || !preFetchValidation.hostname) {
    throw new ProxyError(
      'INVALID_UPSTREAM_URL',
      preFetchValidation.error || 'Upstream destination URL failed pre-flight validation.',
      502
    );
  }

  const fetchFn = options?.fetchImpl ?? fetch;
  const usingLiveNetworkFetch = !options?.fetchImpl && isNativeFetchImpl(fetchFn);
  const enforceDns = options?.enforceDnsResolution ?? usingLiveNetworkFetch;

  const dnsResult = await resolveAndValidateUpstreamDns(preFetchValidation.hostname, {
    dnsLookup: options?.dnsLookup,
    enforceDnsResolution: enforceDns,
  });

  const outboundHeaders = buildUpstreamHeaders(
    request.headers,
    target.publicHostname,
    incomingUrl.protocol,
    correlationId,
    target.headerPolicy
  );

  const timeoutMs = options?.timeoutMs ?? DEFAULT_PROXY_TIMEOUT_MS;
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  const startedAt = Date.now();

  try {
    let upstreamResponse: Response;
    if (usingLiveNetworkFetch && dnsResult && dnsResult.records.length > 0) {
      try {
        upstreamResponse = await pinnedNodeHttpRequest(
          fullTargetUrl,
          {
            method,
            headers: outboundHeaders,
            body: bodyBuffer && bodyBuffer.byteLength > 0 ? bodyBuffer : undefined,
            signal: controller.signal,
          },
          dnsResult.records,
          fetchFn
        );
      } catch (nodeErr) {
        if (nodeErr instanceof ProxyError) throw nodeErr;
        throw nodeErr;
      }
    } else {
      upstreamResponse = await fetchFn(fullTargetUrl, {
        method,
        headers: outboundHeaders,
        body: bodyBuffer && bodyBuffer.byteLength > 0 ? bodyBuffer : undefined,
        redirect: 'manual',
        signal: controller.signal,
      });
    }

    const latencyMs = Date.now() - startedAt;
    const responseHeaders = buildClientResponseHeaders(
      upstreamResponse.headers,
      correlationId,
      target.headerPolicy
    );
    if (upstreamResponse.status >= 300 && upstreamResponse.status < 400) {
      await sanitizeUnsafeRedirectLocation(responseHeaders, fullTargetUrl, {
        dnsLookup: options?.dnsLookup,
        enforceDnsResolution: enforceDns,
      });
    }

    const response = new Response(upstreamResponse.body, {
      status: upstreamResponse.status,
      statusText: upstreamResponse.statusText,
      headers: responseHeaders,
    });

    return {
      response,
      upstreamUrl: fullTargetUrl,
      status: upstreamResponse.status,
      latencyMs,
    };
  } catch (err) {
    if (err instanceof ProxyError) {
      throw err;
    }
    if (err instanceof Error && err.name === 'AbortError') {
      throw new ProxyError(
        'UPSTREAM_TIMEOUT',
        `Upstream Worker "${target.upstreamHostname}" timed out after ${timeoutMs}ms.`,
        504
      );
    }
    const reason =
      err instanceof Error && err.message
        ? ` (${err.message.replace(/[\r\n]+/g, ' ').slice(0, 120)})`
        : '';
    throw new ProxyError(
      'UPSTREAM_UNREACHABLE',
      `Failed to connect to upstream Worker "${target.upstreamHostname}"${reason}.`,
      502
    );
  } finally {
    clearTimeout(timer);
  }
}

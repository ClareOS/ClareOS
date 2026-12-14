import type { Context } from 'hono';
import type { Request as ExpressRequest } from 'express';
import { isProductionRuntime } from './security';
import type { WorkerEnv } from './types';

export interface PeerRequestMetadata {
  remoteAddress: string | null;
  trustedProxy: boolean;
  rawProtocol: 'http' | 'https';
}

const requestPeerMetaMap = new WeakMap<Request, PeerRequestMetadata>();

export function attachRequestPeerMeta(request: Request, meta: PeerRequestMetadata): void {
  requestPeerMetaMap.set(request, meta);
}

export function getRequestPeerMeta(request: Request): PeerRequestMetadata | undefined {
  return requestPeerMetaMap.get(request);
}

function getEnvVar(
  env: Partial<WorkerEnv> | Record<string, string | undefined> | undefined,
  key: string
): string | undefined {
  if (env && key in env) {
    const fromEnv = (env as Record<string, unknown>)[key];
    return typeof fromEnv === 'string' ? fromEnv : undefined;
  }
  if (typeof process !== 'undefined' && process.env) {
    return process.env[key];
  }
  return undefined;
}

export function parseCsvConfig(raw?: string | null): string[] {
  if (!raw || typeof raw !== 'string') return [];
  return raw
    .split(',')
    .map((entry) => entry.trim())
    .filter(Boolean);
}

export function normalizeIpAddress(raw?: string | null): string | null {
  if (!raw || typeof raw !== 'string') return null;
  let ip = raw.trim().toLowerCase();
  if (!ip) return null;

  // Strip IPv6 zone ID if present (e.g., fe80::1%eth0)
  const zoneIdx = ip.indexOf('%');
  if (zoneIdx !== -1) {
    ip = ip.slice(0, zoneIdx);
  }

  // Handle [ipv6]:port
  if (ip.startsWith('[')) {
    const closeIdx = ip.indexOf(']');
    if (closeIdx === -1) return null;
    ip = ip.slice(1, closeIdx);
  } else if (ip.includes('.') && !ip.includes(':')) {
    // Strip IPv4 :port if present
    const colonIdx = ip.indexOf(':');
    if (colonIdx !== -1) {
      ip = ip.slice(0, colonIdx);
    }
  }

  // Map IPv4-mapped IPv6 ::ffff:a.b.c.d -> a.b.c.d
  const v4Mapped = ip.match(/^::ffff:(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})$/);
  if (v4Mapped) {
    ip = v4Mapped[1];
  }

  return ip || null;
}

function parseIpv4Int(ip: string): number | null {
  const parts = ip.split('.');
  if (parts.length !== 4) return null;
  let num = 0;
  for (const part of parts) {
    if (!/^\d{1,3}$/.test(part)) return null;
    const n = Number(part);
    if (n < 0 || n > 255) return null;
    num = ((num << 8) | n) >>> 0;
  }
  return num >>> 0;
}

function parseIpv6BigInt(ip: string): bigint | null {
  let clean = ip.toLowerCase();
  const lastColon = clean.lastIndexOf(':');
  if (lastColon === -1) return null;
  const tail = clean.slice(lastColon + 1);
  if (tail.includes('.')) {
    const v4 = parseIpv4Int(tail);
    if (v4 === null) return null;
    const hi = ((v4 >>> 16) & 0xffff).toString(16);
    const lo = (v4 & 0xffff).toString(16);
    clean = `${clean.slice(0, lastColon + 1)}${hi}:${lo}`;
  }

  const halves = clean.split('::');
  if (halves.length > 2) return null;
  let groups: string[];
  if (halves.length === 2) {
    const left = halves[0] ? halves[0].split(':') : [];
    const right = halves[1] ? halves[1].split(':') : [];
    const missing = 8 - (left.length + right.length);
    if (missing < 1) return null;
    groups = [...left, ...Array(missing).fill('0'), ...right];
  } else {
    groups = clean.split(':');
  }

  if (groups.length !== 8 || groups.some((g) => !/^[0-9a-f]{1,4}$/.test(g))) {
    return null;
  }

  let acc = 0n;
  for (const g of groups) {
    acc = (acc << 16n) | BigInt(parseInt(g, 16));
  }
  return acc;
}

export function isIpInCidrOrList(rawIp: string | null | undefined, entries: string[]): boolean {
  const normalizedIp = normalizeIpAddress(rawIp);
  if (!normalizedIp || entries.length === 0) return false;

  const expandedEntries = entries.flatMap((entry) =>
    entry.toLowerCase() === 'loopback' ? ['127.0.0.0/8', '::1/128'] : [entry]
  );

  for (const rawEntry of expandedEntries) {
    const entry = rawEntry.trim();
    if (!entry) continue;

    const slashIdx = entry.indexOf('/');
    if (slashIdx === -1) {
      const normalizedEntry = normalizeIpAddress(entry);
      if (!normalizedEntry) continue;
      if (normalizedEntry === normalizedIp) return true;
      const ip6 = normalizedIp.includes(':') ? parseIpv6BigInt(normalizedIp) : null;
      const entry6 = normalizedEntry.includes(':') ? parseIpv6BigInt(normalizedEntry) : null;
      if (ip6 !== null && entry6 !== null && ip6 === entry6) return true;
      continue;
    }

    const baseRaw = normalizeIpAddress(entry.slice(0, slashIdx));
    const prefix = Number(entry.slice(slashIdx + 1));
    if (!baseRaw || !Number.isInteger(prefix) || prefix < 0) continue;

    if (!baseRaw.includes(':') && !normalizedIp.includes(':')) {
      if (prefix > 32) continue;
      const baseInt = parseIpv4Int(baseRaw);
      const ipInt = parseIpv4Int(normalizedIp);
      if (baseInt === null || ipInt === null) continue;
      const mask = prefix === 0 ? 0 : (0xffffffff << (32 - prefix)) >>> 0;
      if ((baseInt & mask) === (ipInt & mask)) return true;
    } else if (baseRaw.includes(':') && normalizedIp.includes(':')) {
      if (prefix > 128) continue;
      const baseBig = parseIpv6BigInt(baseRaw);
      const ipBig = parseIpv6BigInt(normalizedIp);
      if (baseBig === null || ipBig === null) continue;
      const shift = BigInt(128 - prefix);
      if (prefix === 0 || (baseBig >> shift) === (ipBig >> shift)) return true;
    }
  }

  return false;
}

export function getTrustedProxyList(
  env?: Partial<WorkerEnv> | Record<string, string | undefined>
): string[] {
  return parseCsvConfig(getEnvVar(env, 'TRUSTED_PROXIES'));
}

export function isTrustedProxyPeer(
  remoteAddress: string | null | undefined,
  env?: Partial<WorkerEnv> | Record<string, string | undefined>
): boolean {
  const trusted = getTrustedProxyList(env);
  if (trusted.length === 0) return false;
  if (!remoteAddress) return false;
  return isIpInCidrOrList(remoteAddress, trusted);
}

export function isValidHostHeaderValue(rawHost?: string | null): boolean {
  if (!rawHost || typeof rawHost !== 'string') return false;
  const host = rawHost.trim().toLowerCase();
  if (!host || host.length > 255) return false;
  if (/[\s/@\\?#\x00-\x1f\x7f]/.test(host)) return false;

  if (host.startsWith('[')) {
    const m = host.match(/^(\[[0-9a-f:]+\])(?::(\d{1,5}))?$/);
    if (!m) return false;
    if (m[2]) {
      const port = Number(m[2]);
      if (port < 1 || port > 65535) return false;
    }
    return true;
  }

  const m = host.match(/^([a-z0-9.-]+)(?::(\d{1,5}))?$/);
  if (!m) return false;
  if (m[1].startsWith('.') || m[1].endsWith('.') || m[1].includes('..')) return false;
  if (m[2]) {
    const port = Number(m[2]);
    if (port < 1 || port > 65535) return false;
  }
  return true;
}

export function extractHostnameFromHost(host: string): string {
  const clean = host.trim().toLowerCase();
  if (clean.startsWith('[')) {
    const end = clean.indexOf(']');
    return end !== -1 ? clean.slice(0, end + 1) : clean;
  }
  return clean.replace(/:\d+$/, '');
}

export function getAllowedHosts(
  env?: Partial<WorkerEnv> | Record<string, string | undefined>
): string[] {
  return parseCsvConfig(getEnvVar(env, 'ALLOWED_HOSTS')).map((h) => h.toLowerCase());
}

export function isHostAllowed(
  rawHost: string,
  env?: Partial<WorkerEnv> | Record<string, string | undefined>
): boolean {
  if (!isValidHostHeaderValue(rawHost)) return false;
  const allowlist = getAllowedHosts(env);
  if (allowlist.length === 0) return true;

  const cleanHost = rawHost.trim().toLowerCase();
  const hostnameOnly = extractHostnameFromHost(cleanHost);

  for (const allowed of allowlist) {
    if (allowed === cleanHost || allowed === hostnameOnly) {
      return true;
    }
    if (allowed.startsWith('*.') && allowed.length > 2) {
      const suffix = allowed.slice(1); // '.example.com'
      if (hostnameOnly.endsWith(suffix) && hostnameOnly.length > suffix.length) {
        return true;
      }
    }
  }
  return false;
}

function readHeaderValue(
  headers: Headers | Record<string, string | string[] | undefined>,
  name: string
): string | undefined {
  if (headers instanceof Headers) {
    return headers.get(name) ?? undefined;
  }
  const lower = name.toLowerCase();
  const raw = headers[lower] ?? headers[name];
  if (Array.isArray(raw)) return raw[0];
  return raw;
}

function isValidIpLiteral(ip: string): boolean {
  const norm = normalizeIpAddress(ip);
  if (!norm) return false;
  if (norm.includes(':')) return parseIpv6BigInt(norm) !== null;
  return parseIpv4Int(norm) !== null;
}

export function resolveRequestTransport(params: {
  request?: Request;
  url: string;
  headers: Headers | Record<string, string | string[] | undefined>;
  remoteAddress?: string | null;
  env?: Partial<WorkerEnv> | Record<string, string | undefined>;
}): {
  protocol: 'http' | 'https';
  host: string;
  isHttps: boolean;
  trustedProxy: boolean;
  clientIp: string;
} {
  const peerMeta = params.request ? getRequestPeerMeta(params.request) : undefined;
  const effectiveRemote = params.remoteAddress ?? peerMeta?.remoteAddress ?? null;

  // Determine whether forwarded headers may be trusted:
  // - When running behind Node/Express bridge (peerMeta or remoteAddress present),
  //   only trust forwarded headers when the direct socket peer matches TRUSTED_PROXIES.
  // - When running directly on Cloudflare Workers (!peerMeta && !effectiveRemote),
  //   trust TRUSTED_PROXIES only if cf-connecting-ip matches TRUSTED_PROXIES (or edge-native HTTPS).
  const cfConnectingIp = readHeaderValue(params.headers, 'cf-connecting-ip')?.trim();
  const trustedProxy =
    peerMeta !== undefined
      ? peerMeta.trustedProxy
      : effectiveRemote !== null
        ? isTrustedProxyPeer(effectiveRemote, params.env)
        : Boolean(cfConnectingIp && isTrustedProxyPeer(cfConnectingIp, params.env));

  let parsedUrlProtocol: 'http' | 'https' = 'http';
  let parsedUrlHost = 'localhost:3000';
  try {
    const parsed = new URL(params.url);
    parsedUrlProtocol = parsed.protocol === 'https:' ? 'https' : 'http';
    if (parsed.host) parsedUrlHost = parsed.host.toLowerCase();
  } catch {
    // Keep safe defaults
  }

  let protocol: 'http' | 'https' = peerMeta?.rawProtocol ?? parsedUrlProtocol;
  if (trustedProxy) {
    const fwdProto = readHeaderValue(params.headers, 'x-forwarded-proto')
      ?.split(',')[0]
      ?.trim()
      .toLowerCase();
    if (fwdProto === 'https' || fwdProto === 'http') {
      protocol = fwdProto;
    }
  } else if (!peerMeta) {
    protocol = parsedUrlProtocol;
  }

  const directHostHeader = readHeaderValue(params.headers, 'host')?.split(',')[0]?.trim().toLowerCase();
  let host = isValidHostHeaderValue(directHostHeader) ? directHostHeader! : parsedUrlHost;
  if (trustedProxy) {
    const fwdHost = readHeaderValue(params.headers, 'x-forwarded-host')?.split(',')[0]?.trim().toLowerCase();
    if (isValidHostHeaderValue(fwdHost)) {
      host = fwdHost!;
    }
  }

  let clientIp = 'unknown';
  if (peerMeta !== undefined || effectiveRemote !== null) {
    if (trustedProxy) {
      const fwdFor = readHeaderValue(params.headers, 'x-forwarded-for')?.split(',')[0]?.trim();
      const cand = cfConnectingIp || fwdFor || effectiveRemote || '';
      clientIp = isValidIpLiteral(cand) ? normalizeIpAddress(cand)! : normalizeIpAddress(effectiveRemote) || 'unknown';
    } else {
      clientIp = normalizeIpAddress(effectiveRemote) || 'unknown';
    }
  } else {
    // Cloudflare Workers runtime / Hono test harness
    if (cfConnectingIp && isValidIpLiteral(cfConnectingIp)) {
      clientIp = normalizeIpAddress(cfConnectingIp)!;
    } else if (trustedProxy) {
      const fwdFor = readHeaderValue(params.headers, 'x-forwarded-for')?.split(',')[0]?.trim();
      if (fwdFor && isValidIpLiteral(fwdFor)) {
        clientIp = normalizeIpAddress(fwdFor)!;
      }
    }
  }

  return {
    protocol,
    host,
    isHttps: protocol === 'https',
    trustedProxy,
    clientIp,
  };
}

export function buildSanitizedExpressBridgeRequest(params: {
  method: string;
  originalUrl: string;
  headers: Record<string, string | string[] | undefined>;
  remoteAddress?: string | null;
  socketEncrypted?: boolean;
  port: number;
  bodyBuffer?: Buffer;
  env?: Partial<WorkerEnv> | Record<string, string | undefined>;
}): { ok: true; request: Request } | { ok: false; status: number; error: string } {
  const rawHostHeader = readHeaderValue(params.headers, 'host')?.split(',')[0]?.trim().toLowerCase();
  if (rawHostHeader && !isValidHostHeaderValue(rawHostHeader)) {
    return { ok: false, status: 400, error: 'Invalid Host header' };
  }

  const trustedProxy = isTrustedProxyPeer(params.remoteAddress, params.env);
  const rawProtocol: 'http' | 'https' = params.socketEncrypted ? 'https' : 'http';

  let effectiveProto: 'http' | 'https' = rawProtocol;
  let effectiveHost = rawHostHeader || `localhost:${params.port}`;

  if (trustedProxy) {
    const fwdProto = readHeaderValue(params.headers, 'x-forwarded-proto')
      ?.split(',')[0]
      ?.trim()
      .toLowerCase();
    if (fwdProto === 'https' || fwdProto === 'http') {
      effectiveProto = fwdProto;
    }
    const fwdHost = readHeaderValue(params.headers, 'x-forwarded-host')
      ?.split(',')[0]
      ?.trim()
      .toLowerCase();
    if (fwdHost) {
      if (!isValidHostHeaderValue(fwdHost)) {
        return { ok: false, status: 400, error: 'Invalid X-Forwarded-Host header' };
      }
      effectiveHost = fwdHost;
    }
  }

  if (getAllowedHosts(params.env).length > 0 && !isHostAllowed(effectiveHost, params.env)) {
    return { ok: false, status: 403, error: 'Host not permitted by ALLOWED_HOSTS policy' };
  }

  const pathPart = params.originalUrl.startsWith('/') ? params.originalUrl : `/${params.originalUrl}`;
  const fullUrl = `${effectiveProto}://${effectiveHost}${pathPart}`;

  const webHeaders = new Headers();
  const spoofableForwardHeaders = new Set([
    'x-forwarded-host',
    'x-forwarded-proto',
    'x-forwarded-for',
    'x-real-ip',
    'forwarded',
    'cf-connecting-ip',
  ]);

  for (const [key, val] of Object.entries(params.headers)) {
    if (val === undefined) continue;
    const lowerKey = key.toLowerCase();
    if (!trustedProxy && spoofableForwardHeaders.has(lowerKey)) {
      continue;
    }
    if (Array.isArray(val)) {
      for (const v of val) webHeaders.append(key, v);
    } else {
      webHeaders.set(key, val);
    }
  }

  const request = new Request(fullUrl, {
    method: params.method,
    headers: webHeaders,
    body: params.bodyBuffer ? new Uint8Array(params.bodyBuffer) : undefined,
  });

  attachRequestPeerMeta(request, {
    remoteAddress: params.remoteAddress ?? null,
    trustedProxy,
    rawProtocol,
  });

  return { ok: true, request };
}

export function resolveExpressSecurityContext(
  req: ExpressRequest,
  env?: Partial<WorkerEnv> | Record<string, string | undefined>
): { protocol: 'http' | 'https'; host: string; trustedProxy: boolean; hostValid: boolean } {
  const remoteAddress = req.socket?.remoteAddress ?? null;
  const trustedProxy = isTrustedProxyPeer(remoteAddress, env);
  const socketEncrypted = Boolean((req.socket as { encrypted?: boolean } | undefined)?.encrypted);
  const rawProtocol: 'http' | 'https' = socketEncrypted ? 'https' : 'http';

  let protocol: 'http' | 'https' = rawProtocol;
  const directHost = typeof req.headers.host === 'string' ? req.headers.host.split(',')[0].trim().toLowerCase() : '';
  let host = directHost || 'localhost:3000';

  if (trustedProxy) {
    const fwdProto = String(req.headers['x-forwarded-proto'] || '').split(',')[0].trim().toLowerCase();
    if (fwdProto === 'https' || fwdProto === 'http') {
      protocol = fwdProto;
    }
    const fwdHost = String(req.headers['x-forwarded-host'] || '').split(',')[0].trim().toLowerCase();
    if (fwdHost) {
      host = fwdHost;
    }
  }

  const hostValid = isValidHostHeaderValue(host) && isHostAllowed(host, env);
  return {
    protocol,
    host: isValidHostHeaderValue(host) ? host : 'localhost:3000',
    trustedProxy,
    hostValid,
  };
}

export function isTrustedWorkersDevRequestUrl(rawUrl: string): string | null {
  try {
    const parsed = new URL(rawUrl);
    const host = parsed.hostname.toLowerCase();
    if (
      parsed.protocol === 'https:' &&
      host.endsWith('.workers.dev') &&
      host.length > '.workers.dev'.length &&
      isValidHostHeaderValue(parsed.host)
    ) {
      return parsed.origin;
    }
  } catch {
    // Ignore invalid URL
  }
  return null;
}

export function resolveCanonicalAppBaseUrl(
  c: { env: Partial<WorkerEnv>; req: { url: string; raw?: Request; header: (name: string) => string | undefined } },
  options?: { requireInProduction?: boolean }
): string {
  const configured = getEnvVar(c.env, 'APP_URL')?.trim();
  if (configured && !configured.includes('MY_APP_URL')) {
    try {
      const parsed = new URL(configured);
      if (parsed.protocol === 'http:' || parsed.protocol === 'https:') {
        return parsed.origin;
      }
    } catch {
      // Ignore invalid APP_URL and fall through to strict validation
    }
  }

  const headers = c.req.raw?.headers ?? new Headers();
  const transport = resolveRequestTransport({
    request: c.req.raw,
    url: c.req.url,
    headers,
    env: c.env,
  });

  const prod = isProductionRuntime(c.env as WorkerEnv);
  if (prod && options?.requireInProduction !== false) {
    const allowlist = getAllowedHosts(c.env);
    if (allowlist.length > 0 && isHostAllowed(transport.host, c.env)) {
      return `https://${transport.host}`;
    }
    const peerMeta = c.req.raw ? getRequestPeerMeta(c.req.raw) : undefined;
    if (!peerMeta) {
      const workersDevOrigin = isTrustedWorkersDevRequestUrl(c.req.url);
      if (workersDevOrigin) {
        return workersDevOrigin;
      }
    }
    throw new Error('APP_URL or ALLOWED_HOSTS must be configured in production for trusted origin resolution.');
  }

  if (getAllowedHosts(c.env).length > 0 && !isHostAllowed(transport.host, c.env)) {
    throw new Error('Request Host is not permitted by ALLOWED_HOSTS policy.');
  }

  const originHeader = readHeaderValue(headers, 'origin');
  if (originHeader) {
    try {
      const parsedOrigin = new URL(originHeader);
      if (parsedOrigin.host.toLowerCase() === transport.host) {
        return parsedOrigin.origin;
      }
    } catch {
      // ignore invalid origin header
    }
  }

  const hostOnly = extractHostnameFromHost(transport.host);
  const isLocalHost = hostOnly === 'localhost' || hostOnly === '127.0.0.1' || hostOnly === '0.0.0.0' || hostOnly.endsWith('.local');
  const proto = transport.isHttps || (prod && !isLocalHost) ? 'https' : transport.protocol;
  return `${proto}://${transport.host}`;
}

export function tryResolveCanonicalAppBaseUrl(
  c: { env: Partial<WorkerEnv>; req: { url: string; raw?: Request; header: (name: string) => string | undefined } },
  options?: { requireInProduction?: boolean }
): { ok: true; origin: string } | { ok: false; error: string } {
  try {
    return { ok: true, origin: resolveCanonicalAppBaseUrl(c, options) };
  } catch (err) {
    return { ok: false, error: err instanceof Error ? err.message : 'Unable to resolve canonical APP_URL' };
  }
}

export function isLocalDevHostname(hostname: string): boolean {
  const clean = hostname.trim().toLowerCase();
  return (
    clean === 'localhost' ||
    clean === '127.0.0.1' ||
    clean === '[::1]' ||
    clean === '::1' ||
    clean === '0.0.0.0' ||
    clean.endsWith('.local')
  );
}

export function parseStrictHttpOrigin(raw?: string | null): string | null {
  if (!raw || typeof raw !== 'string') return null;
  const trimmed = raw.trim();
  if (!trimmed || /[\s\\\x00-\x1f\x7f]/.test(trimmed)) return null;
  try {
    const parsed = new URL(trimmed);
    if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') return null;
    if (parsed.username || parsed.password) return null;
    if (!isValidHostHeaderValue(parsed.host)) return null;
    return parsed.origin;
  } catch {
    return null;
  }
}

export function getConfiguredAppOrigin(
  env?: Partial<WorkerEnv> | Record<string, string | undefined>
): string | null {
  const configured = getEnvVar(env, 'APP_URL')?.trim();
  if (!configured || configured.includes('MY_APP_URL')) return null;
  return parseStrictHttpOrigin(configured);
}

export function parseAllowedCorsOrigins(
  env?: Partial<WorkerEnv> | Record<string, string | undefined>
): Set<string> {
  const raw = getEnvVar(env, 'ALLOWED_CORS_ORIGINS') || '';
  const origins = new Set<string>();
  for (const part of raw.split(',')) {
    const origin = parseStrictHttpOrigin(part);
    if (origin) {
      origins.add(origin);
    }
  }
  return origins;
}

export function isTrustedAppOrigin(
  candidateOrigin: string | null | undefined,
  c: { env: Partial<WorkerEnv>; req: { url: string; raw?: Request; header: (name: string) => string | undefined } }
): boolean {
  const origin = parseStrictHttpOrigin(candidateOrigin);
  if (!origin) return false;

  let parsed: URL;
  try {
    parsed = new URL(origin);
  } catch {
    return false;
  }

  const prod = isProductionRuntime(c.env as WorkerEnv);
  const configuredOrigin = getConfiguredAppOrigin(c.env);
  if (configuredOrigin && origin === configuredOrigin) {
    return true;
  }

  if (prod && parsed.protocol !== 'https:') {
    return false;
  }

  if (parseAllowedCorsOrigins(c.env).has(origin)) {
    return true;
  }

  const allowedHosts = getAllowedHosts(c.env);
  if (allowedHosts.length > 0 && isHostAllowed(parsed.host, c.env)) {
    return true;
  }

  const canonical = tryResolveCanonicalAppBaseUrl(c, { requireInProduction: true });
  if (canonical.ok && origin === canonical.origin) {
    return true;
  }

  if (!prod && isLocalDevHostname(parsed.hostname)) {
    if (allowedHosts.length === 0 || isHostAllowed(parsed.host, c.env)) {
      return true;
    }
  }

  return false;
}

export interface CloudflareOAuthRedirectResolution {
  redirectUri: string;
  redirectUriOverridden: boolean;
  source: 'explicit' | 'env' | 'dynamic';
}

export function parseStrictOAuthCallbackUrl(
  raw: string,
  requireHttps: boolean,
  label: string
): URL {
  const trimmed = raw.trim();
  if (!trimmed || /[\s\\\x00-\x1f\x7f]/.test(trimmed) || trimmed.includes('MY_APP_URL')) {
    throw new Error(`Invalid ${label}`);
  }
  let parsed: URL;
  try {
    parsed = new URL(trimmed);
  } catch {
    throw new Error(`Invalid ${label}`);
  }
  if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
    throw new Error(`${label} must use HTTP or HTTPS`);
  }
  if (parsed.username || parsed.password) {
    throw new Error(`${label} must not contain credentials`);
  }
  if (parsed.hash) {
    throw new Error(`${label} must not contain a fragment`);
  }
  if (!isValidHostHeaderValue(parsed.host)) {
    throw new Error(`Invalid ${label}`);
  }
  if (requireHttps && parsed.protocol !== 'https:') {
    throw new Error(`${label} must use HTTPS in production`);
  }
  return parsed;
}

export function resolveCloudflareOAuthRedirectUri(
  c: { env: Partial<WorkerEnv>; req: { url: string; raw?: Request; header: (name: string) => string | undefined } },
  options: {
    defaultCallbackPath: string;
    allowedExplicitPaths: readonly string[];
    explicitRedirectUri?: string;
  }
): CloudflareOAuthRedirectResolution {
  const prod = isProductionRuntime(c.env as WorkerEnv);
  const envRedirectRaw = (getEnvVar(c.env, 'CLOUDFLARE_OAUTH_REDIRECT_URI') || '').trim();
  const parsedEnv = envRedirectRaw
    ? parseStrictOAuthCallbackUrl(envRedirectRaw, prod, 'CLOUDFLARE_OAUTH_REDIRECT_URI')
    : null;

  // Resolve canonical base lazily/non-throwing so explicit CLOUDFLARE_OAUTH_REDIRECT_URI works without APP_URL/ALLOWED_HOSTS.
  const baseResolution = tryResolveCanonicalAppBaseUrl(c, { requireInProduction: true });

  if (options.explicitRedirectUri !== undefined) {
    const explicitRaw = options.explicitRedirectUri.trim();
    if (!explicitRaw) {
      throw new Error('Invalid OAuth redirectUri');
    }
    const parsedExplicit = parseStrictOAuthCallbackUrl(explicitRaw, prod, 'OAuth redirectUri');

    const allowedPathSet = new Set<string>();
    for (const p of options.allowedExplicitPaths) {
      const clean = p.endsWith('/') && p.length > 1 ? p.slice(0, -1) : p;
      allowedPathSet.add(clean);
      allowedPathSet.add(`${clean}/`);
    }
    const envPathClean = parsedEnv
      ? parsedEnv.pathname.endsWith('/') && parsedEnv.pathname.length > 1
        ? parsedEnv.pathname.slice(0, -1)
        : parsedEnv.pathname
      : null;
    const matchesConfiguredEnvPath = Boolean(
      parsedEnv &&
        parsedExplicit.origin === parsedEnv.origin &&
        envPathClean !== null &&
        (parsedExplicit.pathname === envPathClean || parsedExplicit.pathname === `${envPathClean}/`)
    );
    if (!allowedPathSet.has(parsedExplicit.pathname) && !matchesConfiguredEnvPath) {
      throw new Error('Untrusted OAuth redirectUri');
    }

    const matchesEnvOrigin = Boolean(parsedEnv && parsedExplicit.origin === parsedEnv.origin);
    const matchesCanonicalOrigin = Boolean(baseResolution.ok && parsedExplicit.origin === baseResolution.origin);
    const matchesAllowedHost = Boolean(
      getAllowedHosts(c.env).length > 0 &&
        (!prod || parsedExplicit.protocol === 'https:') &&
        isHostAllowed(parsedExplicit.host, c.env)
    );
    const matchesAllowedCorsOrigin = Boolean(
      (!prod || parsedExplicit.protocol === 'https:') &&
        parseAllowedCorsOrigins(c.env).has(parsedExplicit.origin)
    );
    let matchesDevRequestOrigin = false;
    if (!prod) {
      try {
        const reqOrigin = new URL(c.req.url).origin;
        matchesDevRequestOrigin =
          parsedExplicit.origin === reqOrigin &&
          (getAllowedHosts(c.env).length === 0 || isHostAllowed(parsedExplicit.host, c.env));
      } catch {
        matchesDevRequestOrigin = false;
      }
    }

    if (
      !matchesEnvOrigin &&
      !matchesCanonicalOrigin &&
      !matchesAllowedHost &&
      !matchesAllowedCorsOrigin &&
      !matchesDevRequestOrigin
    ) {
      throw new Error('Untrusted OAuth redirectUri');
    }

    const resolvedStr = parsedExplicit.toString();
    return {
      redirectUri: resolvedStr,
      redirectUriOverridden: Boolean(parsedEnv && resolvedStr === parsedEnv.toString()),
      source: 'explicit',
    };
  }

  if (parsedEnv) {
    return {
      redirectUri: parsedEnv.toString(),
      redirectUriOverridden: true,
      source: 'env',
    };
  }

  if (!baseResolution.ok) {
    throw new Error(baseResolution.error);
  }

  return {
    redirectUri: `${baseResolution.origin}${options.defaultCallbackPath}`,
    redirectUriOverridden: false,
    source: 'dynamic',
  };
}

const STRIPPED_RETURN_PARAMS = new Set([
  'code',
  'state',
  'error',
  'error_description',
  'csrftoken',
  'token',
  'access_token',
  'id_token',
  'refresh_token',
  'orgselectiontoken',
  'sso_error',
  'sso_org_select',
  'mfa',
]);

export function sanitizeOAuthReturnTo(
  rawReturnTo?: string | null,
  trustedAppOrigin?: string | null
): string {
  if (!rawReturnTo || typeof rawReturnTo !== 'string') return '/';
  const trimmed = rawReturnTo.trim();
  if (!trimmed || /[\x00-\x1f\x7f\\]/.test(trimmed)) return '/';

  let parsed: URL | null = null;
  if (trimmed.startsWith('/')) {
    if (trimmed.startsWith('//') || trimmed.startsWith('/\\')) return '/';
    try {
      const candidate = new URL(trimmed, 'https://clareos-return.local');
      if (candidate.origin !== 'https://clareos-return.local') return '/';
      parsed = candidate;
    } catch {
      return '/';
    }
  } else if (trustedAppOrigin) {
    const trustedOriginNormalized = parseStrictHttpOrigin(trustedAppOrigin);
    if (!trustedOriginNormalized) return '/';
    try {
      const candidate = new URL(trimmed);
      if (candidate.origin !== trustedOriginNormalized || candidate.username || candidate.password) {
        return '/';
      }
      parsed = candidate;
    } catch {
      return '/';
    }
  } else {
    return '/';
  }

  if (!parsed) return '/';

  if (parsed.pathname.startsWith('/api/') || parsed.pathname === '/api') {
    return '/';
  }

  for (const key of Array.from(parsed.searchParams.keys())) {
    if (STRIPPED_RETURN_PARAMS.has(key.toLowerCase())) {
      parsed.searchParams.delete(key);
    }
  }

  const search = parsed.searchParams.toString();
  const hash = parsed.hash || '';
  return `${parsed.pathname || '/'}${search ? `?${search}` : ''}${hash}`;
}

export interface StoredOAuthTransaction {
  provider: 'google' | 'github' | 'microsoft';
  appOrigin?: string | null;
  returnTo?: string | null;
  responseMode?: 'popup' | 'redirect';
  pollTokenHash?: string | null;
}

export function resolveOAuthAppDestination(
  c: { env: Partial<WorkerEnv>; req: { url: string; raw?: Request; header: (name: string) => string | undefined } },
  storedTx?: StoredOAuthTransaction | null
): {
  appOrigin: string | null;
  returnTo: string;
  destinationUrl: string;
  buildAppUrl: (pathAndQuery: string) => string;
} {
  let appOrigin: string | null = null;

  // Priority 1: Validated application origin bound to the OAuth transaction
  if (storedTx?.appOrigin && isTrustedAppOrigin(storedTx.appOrigin, c)) {
    appOrigin = parseStrictHttpOrigin(storedTx.appOrigin);
  }

  // Priority 2: Configured canonical APP_URL
  if (!appOrigin) {
    appOrigin = getConfiguredAppOrigin(c.env);
  }

  // Priority 3: Validated request origin (ALLOWED_HOSTS / *.workers.dev / local dev / trusted Origin header)
  if (!appOrigin) {
    const canonical = tryResolveCanonicalAppBaseUrl(c, { requireInProduction: true });
    if (canonical.ok) {
      appOrigin = canonical.origin;
    } else {
      const reqOrigin = c.req.header('Origin');
      if (reqOrigin && isTrustedAppOrigin(reqOrigin, c)) {
        appOrigin = parseStrictHttpOrigin(reqOrigin);
      }
    }
  }

  // Priority 4: Safe deployment-agnostic relative fallback (never hardcodes app.clareos.in)
  const returnTo = sanitizeOAuthReturnTo(storedTx?.returnTo, appOrigin);
  const buildAppUrl = (pathAndQuery: string): string => {
    const safePath = pathAndQuery.startsWith('/') && !pathAndQuery.startsWith('//') ? pathAndQuery : '/';
    return appOrigin ? `${appOrigin}${safePath}` : safePath;
  };

  return {
    appOrigin,
    returnTo,
    destinationUrl: buildAppUrl(returnTo),
    buildAppUrl,
  };
}

export function resolveServerBindHost(env: Record<string, string | undefined> = process.env): string {
  const explicit = env.HOST?.trim();
  if (explicit) return explicit;
  if (env.ALLOW_LAN_ACCESS?.trim().toLowerCase() === 'true') {
    return '0.0.0.0';
  }
  return '127.0.0.1';
}


import type { HeaderForwardPolicy, ProxyGatewayPolicy } from './proxy-config';

export interface ProxyMappingBindingEntry {
  mappingId: string;
  organizationId: string;
  upstreamUrl: string;
  status: 'active' | 'disabled' | 'pending' | 'error';
  updatedAt?: string;
  headerPolicy: HeaderForwardPolicy;
  gatewayPolicy?: ProxyGatewayPolicy;
}

export interface ProxyWorkerDeployModule {
  filePath: string;
  content: string;
  contentType: string;
}

/**
 * Produces modular ES Module JavaScript source files deployed directly to the
 * Primary Cloudflare Account (Account A) as the Primary Proxy Worker.
 * Strictly mirrors security rules enforced in src/proxy-worker/*.ts.
 */
export function buildPrimaryProxyWorkerModules(): {
  mainModule: string;
  files: ProxyWorkerDeployModule[];
} {
  const proxyConfigJs = `export const DEFAULT_HEADER_POLICY = {
  forwardAuthorization: false,
  forwardCookies: false,
  addForwardedHost: true,
};

export const ALLOWED_HTTP_METHODS = new Set(['GET', 'POST', 'PUT', 'PATCH', 'DELETE', 'OPTIONS', 'HEAD']);
export const DEFAULT_PROXY_TIMEOUT_MS = 15000;
export const MAX_PROXY_BODY_BYTES = 10 * 1024 * 1024;

export const RESTRICTED_REQUEST_HEADERS = new Set([
  'host', 'connection', 'keep-alive', 'proxy-authenticate', 'proxy-authorization',
  'te', 'trailer', 'transfer-encoding', 'upgrade', 'content-length',
  'x-forwarded-host', 'x-forwarded-for', 'x-forwarded-proto', 'x-real-ip',
  'cf-connecting-ip', 'cf-ipcountry', 'cf-ray', 'cf-visitor', 'cf-worker',
]);

export const SENSITIVE_AUTH_HEADERS = new Set([
  'authorization', 'proxy-authorization', 'cookie', 'x-api-key', 'cf-access-jwt-assertion',
]);

export const HOP_BY_HOP_RESPONSE_HEADERS = new Set([
  'connection', 'keep-alive', 'proxy-authenticate', 'proxy-authorization',
  'te', 'trailer', 'transfer-encoding', 'upgrade',
]);

export function isValidSha256Hex(value) {
  return typeof value === 'string' && /^[a-f0-9]{64}$/i.test(value.trim());
}

export function normalizeHostname(raw) {
  const trimmed = String(raw || '').trim().toLowerCase().replace(/\\.$/, '');
  if (trimmed.startsWith('[')) {
    const endIdx = trimmed.indexOf(']');
    if (endIdx !== -1) return trimmed.slice(0, endIdx + 1);
  }
  return trimmed.replace(/:\\d+$/, '');
}

export function isValidPublicHostname(hostname) {
  const clean = normalizeHostname(hostname);
  if (!clean || clean.length > 253 || !clean.includes('.')) return false;
  if (clean.includes('*') || clean.includes('/') || clean.includes(' ') || clean.includes('\\\\')) return false;
  return clean.split('.').every((l) => l.length >= 1 && l.length <= 63 && /^[a-z0-9](?:[a-z0-9-]*[a-z0-9])?$/.test(l));
}

function isDisallowedIpv4Tuple(a, b, c, d) {
  if (a < 0 || a > 255 || b < 0 || b > 255 || c < 0 || c > 255 || d < 0 || d > 255) return true;
  if (a === 0 || a === 10 || a === 127) return true;
  if (a === 100 && b >= 64 && b <= 127) return true;
  if (a === 169 && b === 254) return true;
  if (a === 172 && b >= 16 && b <= 31) return true;
  if (a === 192 && b === 0 && (c === 0 || c === 2)) return true;
  if (a === 192 && b === 88 && c === 99) return true;
  if (a === 192 && b === 168) return true;
  if (a === 198 && (b === 18 || b === 19)) return true;
  if (a === 198 && b === 51 && c === 100) return true;
  if (a === 203 && b === 0 && c === 113) return true;
  if (a >= 224) return true;
  return false;
}

function parseIpv6ToWords(rawIp) {
  let clean = String(rawIp || '').trim().toLowerCase();
  if (clean.startsWith('[') && clean.endsWith(']')) clean = clean.slice(1, -1);
  const zIdx = clean.indexOf('%');
  if (zIdx !== -1) clean = clean.slice(0, zIdx);
  if (!clean || !clean.includes(':')) return null;
  const lastColon = clean.lastIndexOf(':');
  const tail = clean.slice(lastColon + 1);
  if (tail.includes('.')) {
    const m = tail.match(/^(\\d{1,3})\\.(\\d{1,3})\\.(\\d{1,3})\\.(\\d{1,3})$/);
    if (!m) return null;
    const o = [Number(m[1]), Number(m[2]), Number(m[3]), Number(m[4])];
    if (o.some((n) => n < 0 || n > 255)) return null;
    clean = clean.slice(0, lastColon + 1) + ((o[0] << 8) | o[1]).toString(16) + ':' + ((o[2] << 8) | o[3]).toString(16);
  }
  const dbl = clean.split('::');
  if (dbl.length > 2) return null;
  let full;
  if (dbl.length === 2) {
    const left = dbl[0] ? dbl[0].split(':') : [];
    const right = dbl[1] ? dbl[1].split(':') : [];
    const missing = 8 - (left.length + right.length);
    if (missing < 1) return null;
    full = [...left, ...Array(missing).fill('0'), ...right];
  } else {
    full = clean.split(':');
  }
  if (full.length !== 8 || full.some((h) => !/^[0-9a-f]{1,4}$/.test(h))) return null;
  return full.map((h) => parseInt(h, 16));
}

export function isDisallowedIpAddress(rawIp) {
  const ip = String(rawIp || '').trim().toLowerCase().replace(/^\\[|\\]$/g, '');
  if (!ip) return true;
  if (ip.includes(':')) {
    const w = parseIpv6ToWords(ip);
    if (!w) return true;
    if (w.every((x) => x === 0)) return true;
    if (w.slice(0, 7).every((x) => x === 0) && w[7] === 1) return true;
    if ((w[0] & 0xffc0) === 0xfe80 || (w[0] & 0xfe00) === 0xfc00 || (w[0] & 0xff00) === 0xff00 || (w[0] & 0xff00) === 0xfe00) return true;
    if (w[0] === 0x0100 && w[1] === 0 && w[2] === 0 && w[3] === 0) return true;
    if (w[0] === 0x2001 && w[1] === 0x0000) return true;
    if (w[0] === 0x2001 && w[1] === 0x0002 && w[2] === 0) return true;
    if (w[0] === 0x2001 && w[1] === 0x0db8) return true;
    if (w[0] === 0x2002) return true;
    if (w.slice(0, 5).every((x) => x === 0) && w[5] === 0xffff) {
      return isDisallowedIpv4Tuple(w[6] >> 8, w[6] & 0xff, w[7] >> 8, w[7] & 0xff);
    }
    if (w.slice(0, 4).every((x) => x === 0) && w[4] === 0xffff && w[5] === 0) {
      return isDisallowedIpv4Tuple(w[6] >> 8, w[6] & 0xff, w[7] >> 8, w[7] & 0xff);
    }
    if (w.slice(0, 6).every((x) => x === 0)) {
      return isDisallowedIpv4Tuple(w[6] >> 8, w[6] & 0xff, w[7] >> 8, w[7] & 0xff);
    }
    if (w[0] === 0x0064 && w[1] === 0xff9b && w[2] === 0x0001) {
      return true;
    }
    if (w[0] === 0x0064 && w[1] === 0xff9b && w.slice(2, 6).every((x) => x === 0)) {
      return isDisallowedIpv4Tuple(w[6] >> 8, w[6] & 0xff, w[7] >> 8, w[7] & 0xff);
    }
    return false;
  }
  const m = ip.match(/^(\\d{1,3})\\.(\\d{1,3})\\.(\\d{1,3})\\.(\\d{1,3})$/);
  if (!m || m.slice(1).some((p) => p.length > 1 && p.startsWith('0'))) return true;
  return isDisallowedIpv4Tuple(Number(m[1]), Number(m[2]), Number(m[3]), Number(m[4]));
}

export function isPrivateOrLoopbackHost(hostname) {
  const h = normalizeHostname(hostname);
  const unbracketed = h.startsWith('[') && h.endsWith(']') ? h.slice(1, -1) : h;
  if (
    !unbracketed ||
    unbracketed === 'localhost' ||
    unbracketed === 'metadata' ||
    unbracketed === 'metadata.google.internal' ||
    unbracketed.endsWith('.localhost') ||
    unbracketed.endsWith('.local') ||
    unbracketed.endsWith('.localdomain') ||
    unbracketed.endsWith('.internal') ||
    unbracketed.endsWith('.arpa') ||
    unbracketed === '0.0.0.0' ||
    unbracketed === '::' ||
    unbracketed === '::1'
  ) {
    return true;
  }
  if (unbracketed.includes(':')) return true;
  if (/^\\d+$/.test(unbracketed) || /^0x[0-9a-f.]+$/i.test(unbracketed)) return true;
  if (/^[0-9a-fx.]+$/i.test(unbracketed) && unbracketed.includes('.')) {
    return isDisallowedIpAddress(unbracketed);
  }
  return false;
}

export function validateUpstreamUrl(rawUrl, options = {}) {
  if (typeof rawUrl !== 'string' || !rawUrl || /[\\x00-\\x1f\\x7f\\s\\\\]/.test(rawUrl) || rawUrl.includes('@') || rawUrl.includes('#')) {
    return { valid: false, error: 'Upstream URL contains disallowed characters, credentials, or fragments.' };
  }
  const raw = rawUrl;
  let parsed;
  try {
    parsed = new URL(raw);
  } catch {
    return { valid: false, error: 'Upstream URL is invalid.' };
  }
  if (parsed.protocol !== 'https:') return { valid: false, error: 'Upstream URL must use HTTPS.' };
  if (parsed.username || parsed.password || parsed.hash) return { valid: false, error: 'Credentials and fragments are not allowed in upstream URL.' };
  if (parsed.port && parsed.port !== '443') return { valid: false, error: 'Custom non-443 ports are not permitted on upstream URLs.' };
  if (!parsed.hostname || isPrivateOrLoopbackHost(parsed.hostname)) {
    return { valid: false, error: 'Private or loopback upstream addresses are blocked.' };
  }
  const host = normalizeHostname(parsed.hostname);
  if (!isValidPublicHostname(host)) {
    return { valid: false, error: 'Upstream hostname must be a valid public DNS hostname.' };
  }
  const isWorkersDev = host.endsWith('.workers.dev') && host.split('.').length >= 4;
  if (!isWorkersDev && !options.allowCustomHttpsOrigin) {
    return { valid: false, error: 'Upstream origin must be a verified *.workers.dev hostname unless explicitly allowed.' };
  }
  const basePath = parsed.pathname === '/' ? '' : parsed.pathname.replace(/\\/+$/, '');
  return { valid: true, normalizedUrl: 'https://' + host + basePath + parsed.search, hostname: host };
}

const SENSITIVE_QS_KEYS = new Set([
  'token', 'access_token', 'id_token', 'refresh_token', 'api_key', 'apikey', 'key',
  'secret', 'client_secret', 'password', 'passwd', 'pwd', 'code', 'oauth_code',
  'signature', 'sig', 'auth', 'session', 'session_id', 'sid', 'jwt', 'bearer',
  'credential', 'private_key', 'x-amz-signature', 'x-amz-security-token', 'x-api-key',
]);

export function sanitizeRequestPathForLog(rawPath) {
  try {
    const u = new URL(String(rawPath || '/'), 'https://log.local');
    const qs = [];
    u.searchParams.forEach((v, k) => {
      const l = k.trim().toLowerCase();
      const sensitive = SENSITIVE_QS_KEYS.has(l) || /_(token|key|secret|password|signature|auth|session)$/.test(l);
      qs.push(encodeURIComponent(k) + '=' + (sensitive ? '[REDACTED]' : encodeURIComponent(v)));
    });
    return (u.pathname + (qs.length ? '?' + qs.join('&') : '')).slice(0, 500);
  } catch {
    return '/';
  }
}
`;

  const proxyErrorsJs = `export class ProxyError extends Error {
  constructor(category, message, status) {
    super(message);
    this.name = 'ProxyError';
    this.category = category;
    this.status = status;
  }
}

export function createProxyErrorResponse(err, correlationId) {
  if (err instanceof ProxyError) {
    return new Response(JSON.stringify({ error: err.category, message: err.message, correlationId }), {
      status: err.status,
      headers: {
        'Content-Type': 'application/json; charset=utf-8',
        'X-Correlation-ID': correlationId,
        'X-Proxy-Error': err.category,
        'Cache-Control': 'no-store',
      },
    });
  }
  return new Response(JSON.stringify({ error: 'INTERNAL_PROXY_ERROR', message: 'Proxy routing error.', correlationId }), {
    status: 500,
    headers: {
      'Content-Type': 'application/json; charset=utf-8',
      'X-Correlation-ID': correlationId,
      'X-Proxy-Error': 'INTERNAL_PROXY_ERROR',
      'Cache-Control': 'no-store',
    },
  });
}
`;

  const proxyHeadersJs = `import { DEFAULT_HEADER_POLICY, HOP_BY_HOP_RESPONSE_HEADERS, RESTRICTED_REQUEST_HEADERS, SENSITIVE_AUTH_HEADERS } from './proxy-config.js';

export function buildUpstreamHeaders(incoming, publicHostname, originalProto, correlationId, policy = DEFAULT_HEADER_POLICY) {
  const outbound = new Headers();
  incoming.forEach((value, rawName) => {
    const name = rawName.toLowerCase();
    if (RESTRICTED_REQUEST_HEADERS.has(name)) return;
    if (SENSITIVE_AUTH_HEADERS.has(name)) {
      if ((name === 'authorization' || name === 'x-api-key') && policy.forwardAuthorization) outbound.set(rawName, value);
      else if (name === 'cookie' && policy.forwardCookies) outbound.set(rawName, value);
      return;
    }
    outbound.set(rawName, value);
  });
  if (policy.addForwardedHost) {
    outbound.set('X-Forwarded-Host', publicHostname);
    outbound.set('X-Forwarded-Proto', String(originalProto || 'https').replace(/:$/, '') || 'https');
  }
  outbound.set('X-Correlation-ID', correlationId);
  return outbound;
}

export function buildClientResponseHeaders(upstream, correlationId, policy = DEFAULT_HEADER_POLICY) {
  const out = new Headers();
  upstream.forEach((value, rawName) => {
    const name = rawName.toLowerCase();
    if (HOP_BY_HOP_RESPONSE_HEADERS.has(name)) return;
    if (name === 'set-cookie' && !policy.forwardCookies) return;
    out.append(rawName, value);
  });
  out.set('X-Correlation-ID', correlationId);
  out.set('X-Proxy-By', 'ClareOS');
  return out;
}
`;

  const hostnameResolverJs = `import { DEFAULT_HEADER_POLICY, isValidPublicHostname, normalizeHostname, validateUpstreamUrl } from './proxy-config.js';
import { ProxyError } from './proxy-errors.js';

function parseMs(val) {
  if (typeof val !== 'string' || !val) return NaN;
  return Date.parse(val);
}

export async function resolveProxyTarget(rawHostname, env) {
  const hostname = normalizeHostname(rawHostname);
  if (!isValidPublicHostname(hostname)) {
    throw new ProxyError('INVALID_HOSTNAME', 'Invalid request hostname.', 400);
  }
  const nowMs = Date.now();
  let entry = null;
  let kvUpdatedMs = NaN;
  let kvAuthoritativeReject = null;
  if (env.PROXY_KV) {
    let cached = null;
    try {
      cached = await env.PROXY_KV.get('proxy:host:' + hostname);
    } catch {
      throw new ProxyError('PROXY_CACHE_UNAVAILABLE', 'Proxy routing cache is temporarily unavailable.', 503);
    }
    if (cached) {
      let parsed = null;
      try {
        parsed = JSON.parse(cached);
      } catch {
        parsed = null;
      }
      if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
        throw new ProxyError('PROXY_CACHE_INVALID', 'Proxy routing cache record is malformed.', 503);
      }
      if (parsed.publicHostname && parsed.publicHostname !== hostname) {
        kvAuthoritativeReject = 'deleted';
      } else {
        const expMs = parsed.cacheExpiresAt !== undefined ? parseMs(parsed.cacheExpiresAt) : NaN;
        const expired = parsed.cacheExpiresAt !== undefined && (Number.isNaN(expMs) || expMs <= nowMs);
        if (!expired) {
          if (parsed.deleted === true) {
            kvAuthoritativeReject = 'deleted';
          } else if (parsed.status && parsed.status !== 'active') {
            kvAuthoritativeReject = 'disabled';
          } else if (typeof parsed.upstreamUrl === 'string' && parsed.upstreamUrl) {
            entry = parsed;
            kvUpdatedMs = parseMs(parsed.updatedAt);
          } else {
            throw new ProxyError('PROXY_CACHE_INVALID', 'Proxy routing cache entry is missing an upstream URL.', 503);
          }
        }
      }
    }
  }
  if (kvAuthoritativeReject === 'deleted') {
    throw new ProxyError('UNKNOWN_HOSTNAME', 'No Worker Proxy mapping found for hostname ' + hostname, 404);
  }
  if (kvAuthoritativeReject === 'disabled') {
    throw new ProxyError('MAPPING_DISABLED', 'Proxy mapping is disabled for ' + hostname, 503);
  }
  if (env.PROXY_MAPPINGS_JSON) {
    try {
      const map = JSON.parse(env.PROXY_MAPPINGS_JSON);
      if (map && typeof map === 'object' && !Array.isArray(map)) {
        const staticEntry = map[hostname] || null;
        if (staticEntry) {
          const staticUpdatedMs = parseMs(staticEntry.updatedAt);
          if (!entry || (!Number.isNaN(staticUpdatedMs) && (Number.isNaN(kvUpdatedMs) || staticUpdatedMs > kvUpdatedMs))) {
            entry = staticEntry;
          }
        }
      }
    } catch {}
  }
  if (!entry || typeof entry !== 'object') {
    throw new ProxyError('UNKNOWN_HOSTNAME', 'No Worker Proxy mapping found for hostname ' + hostname, 404);
  }
  if (entry.status !== 'active') {
    throw new ProxyError('MAPPING_DISABLED', 'Proxy mapping is disabled for ' + hostname, 503);
  }
  const check = validateUpstreamUrl(entry.upstreamUrl, { allowCustomHttpsOrigin: true });
  if (!check.valid) {
    throw new ProxyError('INVALID_UPSTREAM_URL', check.error, 502);
  }
  const gw = entry.gatewayPolicy ? { ...entry.gatewayPolicy } : null;
  if (gw && gw.requireJwt) {
    if (!gw.jwtSecret && gw.jwtSecretBinding && typeof env[gw.jwtSecretBinding] === 'string') {
      gw.jwtSecret = env[gw.jwtSecretBinding];
    }
    if (!gw.jwtPreviousSecret && gw.jwtPreviousSecretBinding && typeof env[gw.jwtPreviousSecretBinding] === 'string') {
      gw.jwtPreviousSecret = env[gw.jwtPreviousSecretBinding];
    }
  }
  return {
    publicHostname: hostname,
    upstreamUrl: check.normalizedUrl,
    upstreamHostname: check.hostname,
    headerPolicy: entry.headerPolicy || DEFAULT_HEADER_POLICY,
    gatewayPolicy: gw,
  };
}
`;

  const gatewayPolicyJs = `import { isValidSha256Hex } from './proxy-config.js';
import { ProxyError } from './proxy-errors.js';

const enc = new TextEncoder();

function ctEqual(a, b) {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
  return diff === 0;
}

async function sha256Hex(str) {
  const buf = await crypto.subtle.digest('SHA-256', enc.encode(str));
  return Array.from(new Uint8Array(buf)).map((b) => b.toString(16).padStart(2, '0')).join('');
}

function b64uToBytes(str) {
  if (!/^[A-Za-z0-9_-]+$/.test(str)) throw new Error('Invalid base64url segment');
  const pad = str.replace(/-/g, '+').replace(/_/g, '/') + '==='.slice((str.length + 3) % 4);
  const bin = atob(pad);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

function bytesToB64u(bytes) {
  let bin = '';
  for (let i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]);
  return btoa(bin).replace(/\\+/g, '-').replace(/\\//g, '_').replace(/=+$/, '');
}

function isPlainObject(v) {
  return Boolean(v) && typeof v === 'object' && !Array.isArray(v);
}

const MAX_JWT_SKEW_MS = 60000;

async function verifySig(signingInput, sigB64, secret) {
  if (!secret || !String(secret).trim()) return false;
  const key = await crypto.subtle.importKey('raw', enc.encode(secret), { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']);
  const mac = await crypto.subtle.sign('HMAC', key, enc.encode(signingInput));
  return ctEqual(bytesToB64u(new Uint8Array(mac)), sigB64);
}

async function verifyJwt(token, secrets, policy) {
  const parts = token.split('.');
  if (parts.length !== 3 || !parts[0] || !parts[1] || !parts[2]) return false;
  try {
    const hdr = JSON.parse(new TextDecoder().decode(b64uToBytes(parts[0])));
    if (!isPlainObject(hdr)) return false;
    if (hdr.crit !== undefined) return false;
    if (hdr.typ !== undefined && (typeof hdr.typ !== 'string' || hdr.typ.toUpperCase() !== 'JWT')) return false;
    if (hdr.alg !== 'HS256') return false;
    const signingInput = parts[0] + '.' + parts[1];
    let sigOk = false;
    for (const s of secrets) {
      if (await verifySig(signingInput, parts[2], s)) {
        sigOk = true;
        break;
      }
    }
    if (!sigOk) return false;
    const payload = JSON.parse(new TextDecoder().decode(b64uToBytes(parts[1])));
    if (!isPlainObject(payload)) return false;
    const nowMs = Date.now();
    if (typeof payload.exp !== 'number' || !Number.isFinite(payload.exp) || payload.exp <= 0) return false;
    if (payload.exp * 1000 <= nowMs) return false;
    if (payload.nbf !== undefined) {
      if (typeof payload.nbf !== 'number' || !Number.isFinite(payload.nbf) || payload.nbf < 0) return false;
      if (payload.nbf >= payload.exp || payload.nbf * 1000 > nowMs + MAX_JWT_SKEW_MS) return false;
    }
    if (payload.iat !== undefined) {
      if (typeof payload.iat !== 'number' || !Number.isFinite(payload.iat) || payload.iat < 0) return false;
      if (payload.iat >= payload.exp || payload.iat * 1000 > nowMs + MAX_JWT_SKEW_MS) return false;
    }
    if (payload.iss !== undefined && (typeof payload.iss !== 'string' || !payload.iss.trim())) return false;
    if (policy && policy.jwtIssuer && String(policy.jwtIssuer).trim()) {
      if (typeof payload.iss !== 'string' || payload.iss !== String(policy.jwtIssuer).trim()) return false;
    }
    if (policy && policy.jwtAudience && String(policy.jwtAudience).trim()) {
      const expAud = String(policy.jwtAudience).trim();
      const audOk = (typeof payload.aud === 'string' && payload.aud === expAud) || (Array.isArray(payload.aud) && payload.aud.some((a) => typeof a === 'string' && a === expAud));
      if (!audOk) return false;
    }
    return true;
  } catch { return false; }
}

function parseIpv4(ip) {
  const parts = ip.trim().split('.');
  if (parts.length !== 4) return null;
  let num = 0;
  for (const p of parts) {
    if (!/^\\d+$/.test(p)) return null;
    const o = Number(p);
    if (o < 0 || o > 255) return null;
    num = ((num << 8) | o) >>> 0;
  }
  return num >>> 0;
}
function ipMatches(clientIp, entry) {
  const e = String(entry || '').trim();
  const c = String(clientIp || '').trim();
  if (!e) return false;
  if (e === c) return true;
  const idx = e.indexOf('/');
  if (idx === -1) return false;
  const base = parseIpv4(e.slice(0, idx));
  const cli = parseIpv4(c);
  const pfx = Number(e.slice(idx + 1));
  if (base === null || cli === null || !Number.isInteger(pfx) || pfx < 0 || pfx > 32) return false;
  const mask = pfx === 0 ? 0 : (0xffffffff << (32 - pfx)) >>> 0;
  return (base & mask) === (cli & mask);
}
function safeCorsOrigin(raw) {
  if (!raw) return null;
  const t = String(raw).trim();
  if (!t || /[\\r\\n\\0]/.test(t)) return null;
  if (t === '*') return '*';
  try {
    const u = new URL(t);
    if (u.username || u.password) return null;
    return (u.protocol === 'http:' || u.protocol === 'https:') ? u.origin : null;
  } catch { return null; }
}
export function enforceGatewayPolicy(request, hostname, policy, kv, correlationId, rateLimiterDo, env) {
  return _enforceGatewayPolicy(request, hostname, policy, kv, correlationId, rateLimiterDo, env);
}
async function _enforceGatewayPolicy(request, hostname, policy, kv, correlationId, rateLimiterDo, env) {
  if (!policy) return {};
  const strictRateLimit = Boolean(policy.strictRateLimit) || Boolean(
    env && (
      env.RATE_LIMIT_STRICT === 'true' ||
      env.PROXY_STRICT_RATE_LIMIT === 'true' ||
      String(env.ENVIRONMENT || '').trim().toLowerCase() === 'production'
    )
  );
  const corsOrigin = policy.corsEnabled
    ? (policy.corsAllowOrigin && String(policy.corsAllowOrigin).trim().length > 0
        ? (safeCorsOrigin(policy.corsAllowOrigin) || undefined)
        : '*')
    : undefined;
  const clientIp = request.headers.get('cf-connecting-ip') || (request.headers.get('x-forwarded-for') || '').split(',')[0].trim() || '0.0.0.0';
  if (Array.isArray(policy.ipAllowlist) && policy.ipAllowlist.length > 0) {
    if (!policy.ipAllowlist.some((entry) => ipMatches(clientIp, entry))) {
      throw new ProxyError('IP_NOT_ALLOWED', 'Client IP blocked by Edge Gateway allowlist.', 403);
    }
  }
  if (policy.corsEnabled && request.method.toUpperCase() === 'OPTIONS') {
    const preflightHeaders = {
      'Access-Control-Allow-Methods': 'GET, POST, PUT, PATCH, DELETE, OPTIONS, HEAD',
      'Access-Control-Allow-Headers': 'Content-Type, Authorization, X-API-Key, X-Correlation-ID',
      'Access-Control-Max-Age': '86400',
      'X-Correlation-ID': correlationId,
    };
    if (corsOrigin) {
      preflightHeaders['Access-Control-Allow-Origin'] = corsOrigin;
      if (corsOrigin !== '*') preflightHeaders['Vary'] = 'Origin';
    }
    return {
      preflightResponse: new Response(null, {
        status: 204,
        headers: preflightHeaders,
      }),
      corsOrigin,
    };
  }
  if (policy.requireApiKey) {
    if (!isValidSha256Hex(policy.apiKeyHashSha256)) {
      throw new ProxyError('UNAUTHORIZED_API_KEY', 'API key authentication is required but not configured.', 401);
    }
    const auth = request.headers.get('authorization') || '';
    const bearer = auth.match(/^Bearer\\s+(\\S+)$/i);
    const key = (request.headers.get('x-api-key') || '').trim() || (bearer ? bearer[1] : '');
    if (!key || !ctEqual(await sha256Hex(key), policy.apiKeyHashSha256.trim().toLowerCase())) {
      throw new ProxyError('UNAUTHORIZED_API_KEY', 'Missing or invalid API key.', 401);
    }
  }
  if (policy.requireJwt) {
    const jwtSecret = typeof policy.jwtSecret === 'string' ? policy.jwtSecret.trim() : '';
    const jwtPreviousSecret = typeof policy.jwtPreviousSecret === 'string' ? policy.jwtPreviousSecret.trim() : '';
    const secrets = [jwtSecret, jwtPreviousSecret].filter(Boolean);
    if (secrets.length === 0) {
      throw new ProxyError('UNAUTHORIZED_JWT', 'JWT authentication is required but signing secret is unavailable.', 401);
    }
    const auth = request.headers.get('authorization') || '';
    const bearer = auth.match(/^Bearer\\s+(\\S+)$/i);
    const tok = bearer ? bearer[1] : '';
    if (!tok || !(await verifyJwt(tok, secrets, policy))) {
      throw new ProxyError('UNAUTHORIZED_JWT', 'Missing or invalid JWT.', 401);
    }
  }
  let rateLimitRemaining;
  let rateLimitMode;
  let rateLimitWarning;
  if (typeof policy.rateLimitPerMinute === 'number' && policy.rateLimitPerMinute > 0) {
    const limit = Math.min(10000, Math.floor(policy.rateLimitPerMinute));
    const rlScope = 'gw_rl:' + hostname + ':' + clientIp;
    if (rateLimiterDo) {
      try {
        const stub = rateLimiterDo.get(rateLimiterDo.idFromName(rlScope));
        const doReq = new Request('https://rate-limiter.internal/check', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ key: rlScope, limit, windowSeconds: 60 }),
        });
        const doRes = await stub.fetch(doReq);
        const data = await doRes.json().catch(() => null);
        if (!data || typeof data.allowed !== 'boolean' || typeof data.remaining !== 'number') {
          throw new Error('Invalid DO rate limit response');
        }
        if (!data.allowed || doRes.status === 429) {
          throw new ProxyError('RATE_LIMIT_EXCEEDED', 'Rate limit of ' + limit + ' req/min exceeded for ' + hostname + '.', 429);
        }
        if (!doRes.ok) throw new Error('DO rate limit error');
        rateLimitRemaining = Math.max(0, data.remaining);
        rateLimitMode = 'durable-object-atomic';
      } catch (err) {
        if (err instanceof ProxyError) throw err;
        throw new ProxyError('RATE_LIMIT_UNAVAILABLE', 'Rate limiting enforcement is temporarily unavailable.', 503);
      }
    } else {
      if (strictRateLimit) {
        throw new ProxyError(
          'RATE_LIMIT_STRICT_DO_REQUIRED',
          'Strict atomic rate limiting requires RATE_LIMITER_DO (Durable Objects); refusing non-atomic KV fallback.',
          503
        );
      }
      if (!kv) {
        throw new ProxyError('RATE_LIMIT_UNAVAILABLE', 'Rate limiting is required by policy but storage is unavailable.', 503);
      }
      // Explicitly marked non-atomic KV fallback for non-strict/dev environments without RATE_LIMITER_DO.
      try {
        const minuteBucket = Math.floor(Date.now() / 60000);
        const rlKey = rlScope + ':' + minuteBucket;
        const raw = await kv.get(rlKey);
        const current = raw ? Number(raw) : 0;
        if (!Number.isFinite(current) || current < 0) {
          throw new Error('Corrupt KV rate limit state');
        }
        if (current >= limit) {
          throw new ProxyError('RATE_LIMIT_EXCEEDED', 'Rate limit of ' + limit + ' req/min exceeded for ' + hostname + '.', 429);
        }
        const rlTtl = 65;
        if (!Number.isFinite(rlTtl) || Math.floor(rlTtl) < 60) {
          throw new Error('Invalid KV expiration_ttl: must be at least 60 seconds');
        }
        await kv.put(rlKey, String(current + 1), { expirationTtl: Math.floor(rlTtl) });
        rateLimitRemaining = Math.max(0, limit - current - 1);
        rateLimitMode = 'kv-non-atomic';
        rateLimitWarning = 'Non-atomic KV rate-limit fallback active; bind RATE_LIMITER_DO for strict atomic limits.';
      } catch (err) {
        if (err instanceof ProxyError) throw err;
        throw new ProxyError('RATE_LIMIT_UNAVAILABLE', 'Rate limiting enforcement is temporarily unavailable.', 503);
      }
    }
  }
  return { rateLimitRemaining, rateLimitMode, rateLimitWarning, corsOrigin };
}
`;

  const upstreamFetchJs = `import {
  ALLOWED_HTTP_METHODS,
  DEFAULT_PROXY_TIMEOUT_MS,
  MAX_PROXY_BODY_BYTES,
  isDisallowedIpAddress,
  isPrivateOrLoopbackHost,
  isValidPublicHostname,
  normalizeHostname,
  validateUpstreamUrl,
} from './proxy-config.js';
import { ProxyError } from './proxy-errors.js';
import { buildClientResponseHeaders, buildUpstreamHeaders } from './proxy-headers.js';

function isNativeFetchImpl(fn) {
  if (typeof fn !== 'function') return false;
  try {
    const src = Function.prototype.toString.call(fn);
    return src.includes('[native code]') || src.includes('internal/deps/undici');
  } catch {
    return false;
  }
}

async function resolveViaDoH(hostname) {
  const records = [];
  let anyOk = false;
  const responses = await Promise.all(
    ['A', 'AAAA'].map(async (rr) => {
      try {
        const controller = new AbortController();
        const timer = setTimeout(() => controller.abort(), 4000);
        const res = await fetch(
          'https://cloudflare-dns.com/dns-query?name=' + encodeURIComponent(hostname) + '&type=' + rr,
          { headers: { Accept: 'application/dns-json' }, redirect: 'manual', signal: controller.signal }
        ).finally(() => clearTimeout(timer));
        if (!res.ok) return null;
        const data = await res.json();
        return { rr, data };
      } catch {
        return null;
      }
    })
  );
  for (const item of responses) {
    if (!item) continue;
    anyOk = true;
    const { rr, data } = item;
    if (data.Status !== 0 && data.Status !== undefined) continue;
    const expected = rr === 'A' ? 1 : 28;
    for (const ans of data.Answer || []) {
      if (ans.type === expected && typeof ans.data === 'string' && ans.data.trim()) {
        records.push({ address: ans.data.trim(), family: rr === 'A' ? 4 : 6 });
      }
    }
  }
  if (!anyOk || records.length === 0) {
    throw new ProxyError('UPSTREAM_UNREACHABLE', 'Failed to resolve upstream hostname.', 502);
  }
  return records;
}

export async function resolveAndValidateUpstreamDns(hostname, options = {}) {
  const cleanHost = normalizeHostname(hostname);
  if (!cleanHost || isPrivateOrLoopbackHost(cleanHost) || !isValidPublicHostname(cleanHost)) {
    throw new ProxyError('INVALID_UPSTREAM_URL', 'Blocked internal or non-public upstream hostname.', 502);
  }
  let records = null;
  if (options.dnsLookup) {
    try {
      records = await options.dnsLookup(cleanHost);
    } catch {
      throw new ProxyError('UPSTREAM_UNREACHABLE', 'Failed to resolve upstream hostname.', 502);
    }
  } else if (options.enforceDnsResolution) {
    records = await resolveViaDoH(cleanHost);
  }
  if (records !== null) {
    if (records.length === 0 || records.some((r) => !r.address || isDisallowedIpAddress(r.address))) {
      throw new ProxyError('INVALID_UPSTREAM_URL', 'Upstream hostname resolved to a disallowed non-public IP address.', 502);
    }
  }
}

async function sanitizeRedirectLocation(headers, baseUrl, options = {}) {
  const loc = headers.get('location');
  if (!loc) return;
  try {
    const resolved = new URL(loc, baseUrl);
    const check = validateUpstreamUrl(resolved.toString(), { allowCustomHttpsOrigin: true });
    if (!check.valid || !check.hostname) {
      headers.delete('location');
      return;
    }
    if (options.dnsLookup || options.enforceDnsResolution) {
      await resolveAndValidateUpstreamDns(check.hostname, options);
    }
  } catch {
    headers.delete('location');
  }
}

export async function forwardToUpstream(request, target, incomingUrl, correlationId, options = {}) {
  const method = request.method.toUpperCase();
  if (!ALLOWED_HTTP_METHODS.has(method)) {
    throw new ProxyError('METHOD_NOT_ALLOWED', 'Method not allowed.', 405);
  }
  const cl = request.headers.get('content-length');
  if (cl && Number(cl) > MAX_PROXY_BODY_BYTES) {
    throw new ProxyError('PAYLOAD_TOO_LARGE', 'Payload exceeds 10 MB limit.', 413);
  }
  let body;
  if (method !== 'GET' && method !== 'HEAD') {
    body = await request.arrayBuffer();
    if (body.byteLength > MAX_PROXY_BODY_BYTES) {
      throw new ProxyError('PAYLOAD_TOO_LARGE', 'Payload exceeds 10 MB limit.', 413);
    }
  }
  const base = new URL(target.upstreamUrl);
  const basePath = base.pathname === '/' ? '' : base.pathname.replace(/\\/+$/, '');
  const fullTargetUrl = base.origin + basePath + incomingUrl.pathname + incomingUrl.search;
  const preCheck = validateUpstreamUrl(fullTargetUrl, { allowCustomHttpsOrigin: true });
  if (!preCheck.valid || !preCheck.hostname) {
    throw new ProxyError('INVALID_UPSTREAM_URL', preCheck.error || 'Blocked upstream destination.', 502);
  }

  const enforceDns = Boolean(options.dnsLookup) || isNativeFetchImpl(globalThis.fetch);
  await resolveAndValidateUpstreamDns(preCheck.hostname, {
    dnsLookup: options.dnsLookup,
    enforceDnsResolution: enforceDns,
  });

  const headers = buildUpstreamHeaders(request.headers, target.publicHostname, incomingUrl.protocol, correlationId, target.headerPolicy);

  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), DEFAULT_PROXY_TIMEOUT_MS);
  try {
    const upstreamRes = await fetch(fullTargetUrl, {
      method,
      headers,
      body: body && body.byteLength > 0 ? body : undefined,
      redirect: 'manual',
      signal: controller.signal,
    });
    const clientHeaders = buildClientResponseHeaders(upstreamRes.headers, correlationId, target.headerPolicy);
    if (upstreamRes.status >= 300 && upstreamRes.status < 400) {
      await sanitizeRedirectLocation(clientHeaders, fullTargetUrl, {
        dnsLookup: options.dnsLookup,
        enforceDnsResolution: enforceDns,
      });
    }
    return new Response(upstreamRes.body, {
      status: upstreamRes.status,
      statusText: upstreamRes.statusText,
      headers: clientHeaders,
    });
  } catch (err) {
    if (err instanceof ProxyError) throw err;
    if (err && err.name === 'AbortError') {
      throw new ProxyError('UPSTREAM_TIMEOUT', 'Upstream Worker timed out.', 504);
    }
    const reason =
      err && typeof err.message === 'string' && err.message
        ? ' (' + err.message.replace(/[\\r\\n]+/g, ' ').slice(0, 120) + ')'
        : '';
    throw new ProxyError('UPSTREAM_UNREACHABLE', 'Upstream Worker unreachable' + reason + '.', 502);
  } finally {
    clearTimeout(timer);
  }
}
`;

  const indexJs = `import { enforceGatewayPolicy } from './gateway-policy.js';
import { resolveProxyTarget } from './hostname-resolver.js';
import { normalizeHostname } from './proxy-config.js';
import { createProxyErrorResponse } from './proxy-errors.js';
import { forwardToUpstream } from './upstream-fetch.js';

export class RateLimiterDurableObject {
  constructor(state) {
    this.state = state;
    this.buckets = new Map();
    this.queue = Promise.resolve();
    this.lastCleanedBucket = null;
    this.lastWindowSeconds = 60;
  }

  async cleanupExpiredBuckets(activeBucket) {
    for (const key of Array.from(this.buckets.keys())) {
      const m = key.match(/^b:(\\d+)$/);
      if (m && Number(m[1]) < activeBucket) {
        this.buckets.delete(key);
      }
    }
    const storage = this.state && this.state.storage;
    if (!storage || typeof storage.list !== 'function') {
      return { deleted: 0, remainingKeys: [] };
    }
    const listed = await storage.list({ prefix: 'b:' });
    const keys = listed instanceof Map
      ? Array.from(listed.keys())
      : Array.isArray(listed)
        ? listed
        : Object.keys(listed || {});
    const staleKeys = [];
    const remainingKeys = [];
    for (const k of keys) {
      const m = String(k).match(/^b:(\\d+)$/);
      if (!m) continue;
      const bNum = Number(m[1]);
      if (Number.isFinite(bNum) && bNum < activeBucket) {
        staleKeys.push(String(k));
      } else {
        remainingKeys.push(String(k));
      }
    }
    if (staleKeys.length > 0 && typeof storage.delete === 'function') {
      for (let i = 0; i < staleKeys.length; i += 128) {
        await storage.delete(staleKeys.slice(i, i + 128));
      }
    }
    return { deleted: staleKeys.length, remainingKeys };
  }

  async alarm() {
    const runAlarm = async () => {
      try {
        const storage = this.state && this.state.storage;
        let windowSeconds = this.lastWindowSeconds || 60;
        if (storage && typeof storage.get === 'function') {
          const persistedWin = await storage.get('meta:win_sec').catch(() => null);
          if (typeof persistedWin === 'number' && Number.isFinite(persistedWin) && persistedWin >= 1) {
            windowSeconds = Math.floor(persistedWin);
          }
        }
        const activeBucket = Math.floor(Date.now() / (windowSeconds * 1000));
        const res = await this.cleanupExpiredBuckets(activeBucket);
        this.lastCleanedBucket = activeBucket;
        if (res.remainingKeys.length > 0 && storage && typeof storage.setAlarm === 'function') {
          await storage.setAlarm(Date.now() + windowSeconds * 2000);
        }
      } catch {
        // Retry via next alarm or request rollover cleanup
      }
    };
    const next = this.queue.then(runAlarm, runAlarm);
    this.queue = next.catch(() => {});
    return next;
  }

  fetch(request, init) {
    const run = async () => {
      try {
        let body = null;
        if (request && typeof request.json === 'function') {
          body = await request.json().catch(() => null);
        } else if (init && typeof init.body === 'string') {
          try { body = JSON.parse(init.body); } catch {}
        }
        const limit = body && typeof body.limit === 'number' ? Math.max(1, Math.min(10000, Math.floor(body.limit))) : 60;
        const windowSeconds = body && typeof body.windowSeconds === 'number' ? Math.max(1, Math.floor(body.windowSeconds)) : 60;
        this.lastWindowSeconds = windowSeconds;
        const bucket = Math.floor(Date.now() / (windowSeconds * 1000));
        const bucketKey = 'b:' + bucket;
        const storage = this.state && this.state.storage;

        if (this.lastCleanedBucket !== bucket) {
          await this.cleanupExpiredBuckets(bucket);
        }

        let currentCount = this.buckets.get(bucketKey);
        if (currentCount === undefined && storage) {
          currentCount = await storage.get(bucketKey);
        }
        const numericCount = currentCount === undefined || currentCount === null ? 0 : Number(currentCount);
        if (!Number.isFinite(numericCount) || numericCount < 0) {
          throw new Error('Invalid persisted rate-limit bucket state');
        }
        const nextCount = numericCount + 1;

        if (storage) {
          await storage.put(bucketKey, nextCount);
          if (this.lastCleanedBucket !== bucket && typeof storage.list === 'function') {
            await storage.put('meta:win_sec', windowSeconds);
          }
          if (typeof storage.setAlarm === 'function') {
            const existingAlarm = typeof storage.getAlarm === 'function' ? await storage.getAlarm() : null;
            if (!existingAlarm) {
              await storage.setAlarm(Date.now() + windowSeconds * 2000);
            }
          }
        }

        this.lastCleanedBucket = bucket;
        for (const k of Array.from(this.buckets.keys())) {
          if (k !== bucketKey) {
            this.buckets.delete(k);
          }
        }
        this.buckets.set(bucketKey, nextCount);

        const allowed = nextCount <= limit;
        const remaining = Math.max(0, limit - nextCount);
        return new Response(JSON.stringify({ allowed, count: nextCount, remaining }), {
          status: allowed ? 200 : 429,
          headers: { 'Content-Type': 'application/json', 'Cache-Control': 'no-store' },
        });
      } catch {
        return new Response(
          JSON.stringify({
            allowed: false,
            error: 'RATE_LIMIT_UNAVAILABLE',
            message: 'Rate limiter storage failure.',
          }),
          {
            status: 503,
            headers: { 'Content-Type': 'application/json', 'Cache-Control': 'no-store' },
          }
        );
      }
    };
    const next = this.queue.then(run, run);
    this.queue = next.catch(() => {});
    return next;
  }
}

export default {
  async fetch(request, env) {
    const correlationId = request.headers.get('x-correlation-id') || crypto.randomUUID();
    const url = new URL(request.url);
    const hostname = normalizeHostname(request.headers.get('host') || url.hostname);
    if (
      url.pathname === '/_clareos/proxy-health' ||
      url.pathname === '/_flareos/proxy-health' ||
      url.pathname === '/_worker-manager/proxy-health'
    ) {
      const hasDurableLimiter = Boolean(env && env.RATE_LIMITER_DO);
      const strictRateLimit = Boolean(
        env && (
          env.RATE_LIMIT_STRICT === 'true' ||
          env.PROXY_STRICT_RATE_LIMIT === 'true' ||
          String(env.ENVIRONMENT || '').trim().toLowerCase() === 'production'
        )
      );
      return new Response(JSON.stringify({
        ok: true,
        service: 'clareos-primary-proxy',
        hostname,
        correlationId,
        rateLimitBackend: hasDurableLimiter ? 'durable-object-atomic' : 'kv-non-atomic',
        strictRateLimit,
      }), {
        status: 200,
        headers: { 'Content-Type': 'application/json', 'X-Correlation-ID': correlationId },
      });
    }
    try {
      const target = await resolveProxyTarget(hostname, env);
      const gw = await enforceGatewayPolicy(request, hostname, target.gatewayPolicy, env.PROXY_KV, correlationId, env.RATE_LIMITER_DO, env);
      if (gw.preflightResponse) return gw.preflightResponse;
      const res = await forwardToUpstream(request, target, url, correlationId, { dnsLookup: env && env.dnsLookup });
      if (gw.corsOrigin || gw.rateLimitRemaining !== undefined || gw.rateLimitMode || gw.rateLimitWarning) {
        const h = new Headers(res.headers);
        if (gw.corsOrigin) {
          h.set('Access-Control-Allow-Origin', gw.corsOrigin);
          h.set('Vary', 'Origin');
        }
        if (gw.rateLimitRemaining !== undefined) {
          h.set('X-RateLimit-Remaining', String(gw.rateLimitRemaining));
        }
        if (gw.rateLimitMode) {
          h.set('X-RateLimit-Mode', gw.rateLimitMode);
        }
        if (gw.rateLimitWarning) {
          h.set('X-RateLimit-Warning', gw.rateLimitWarning);
        }
        return new Response(res.body, { status: res.status, statusText: res.statusText, headers: h });
      }
      return res;
    } catch (err) {
      return createProxyErrorResponse(err, correlationId);
    }
  },
};
`;

  return {
    mainModule: 'index.js',
    files: [
      { filePath: 'index.js', content: indexJs, contentType: 'application/javascript+module' },
      { filePath: 'proxy-config.js', content: proxyConfigJs, contentType: 'application/javascript+module' },
      { filePath: 'proxy-errors.js', content: proxyErrorsJs, contentType: 'application/javascript+module' },
      { filePath: 'proxy-headers.js', content: proxyHeadersJs, contentType: 'application/javascript+module' },
      { filePath: 'gateway-policy.js', content: gatewayPolicyJs, contentType: 'application/javascript+module' },
      { filePath: 'hostname-resolver.js', content: hostnameResolverJs, contentType: 'application/javascript+module' },
      { filePath: 'upstream-fetch.js', content: upstreamFetchJs, contentType: 'application/javascript+module' },
    ],
  };
}

export function buildPrimaryProxyWranglerToml(options?: {
  scriptName?: string;
  kvNamespaceId?: string;
  strictRateLimit?: boolean;
}): string {
  const scriptName = (options?.scriptName || 'clareos-proxy').replace(/[^a-z0-9-]/gi, '-').toLowerCase() || 'clareos-proxy';
  const kvId = options?.kvNamespaceId || '<YOUR_PROXY_KV_NAMESPACE_ID>';
  const strictValue = options?.strictRateLimit === false ? 'false' : 'true';
  return [
    `name = "${scriptName}"`,
    `main = "index.js"`,
    `compatibility_date = "2025-02-01"`,
    `compatibility_flags = ["nodejs_compat"]`,
    ``,
    `[vars]`,
    `ENVIRONMENT = "production"`,
    `RATE_LIMIT_STRICT = "${strictValue}"`,
    ``,
    `# Optional KV namespace for cached mapping lookup (KV rate-limit fallback is non-atomic and disabled when strict)`,
    `[[kv_namespaces]]`,
    `binding = "PROXY_KV"`,
    `id = "${kvId}"`,
    ``,
    `# Required for strict atomic rate limiting`,
    `[[durable_objects.bindings]]`,
    `name = "RATE_LIMITER_DO"`,
    `class_name = "RateLimiterDurableObject"`,
    ``,
    `[[migrations]]`,
    `tag = "v1"`,
    `new_sqlite_classes = ["RateLimiterDurableObject"]`,
    ``,
  ].join('\n');
}

export function buildPrimaryProxyDeploymentManifest(scriptName = 'clareos-proxy') {
  return {
    scriptName,
    mainModule: 'index.js',
    durableObjectBinding: {
      type: 'durable_object_namespace',
      name: 'RATE_LIMITER_DO',
      class_name: 'RateLimiterDurableObject',
    },
    migration: {
      tag: 'v1',
      new_sqlite_classes: ['RateLimiterDurableObject'],
    },
    requiredVars: {
      ENVIRONMENT: 'production',
      RATE_LIMIT_STRICT: 'true',
    },
    nonAtomicFallbackBehavior:
      'KV fallback is non-atomic under concurrent bursts and is refused with HTTP 503 (RATE_LIMIT_STRICT_DO_REQUIRED) in production/strict mode unless RATE_LIMITER_DO is bound.',
    wranglerToml: buildPrimaryProxyWranglerToml({ scriptName, strictRateLimit: true }),
    deployCommands: [
      'npx wrangler kv namespace create PROXY_KV',
      `npx wrangler deploy --config wrangler.proxy.toml`,
    ],
  };
}


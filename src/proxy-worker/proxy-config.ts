export interface HeaderForwardPolicy {
  forwardAuthorization: boolean;
  forwardCookies: boolean;
  addForwardedHost: boolean;
}

export const DEFAULT_HEADER_POLICY: HeaderForwardPolicy = {
  forwardAuthorization: false,
  forwardCookies: false,
  addForwardedHost: true,
};

export interface ProxyGatewayPolicy {
  rateLimitPerMinute?: number | null;
  strictRateLimit?: boolean;
  requireApiKey?: boolean;
  apiKeyHashSha256?: string | null;
  apiKeyHint?: string | null;
  requireJwt?: boolean;
  jwtSecret?: string | null;
  jwtPreviousSecret?: string | null;
  jwtSecretBinding?: string | null;
  jwtPreviousSecretBinding?: string | null;
  jwtIssuer?: string | null;
  jwtAudience?: string | null;
  corsEnabled?: boolean;
  corsAllowOrigin?: string | null;
  ipAllowlist?: string[];
}

export const DEFAULT_GATEWAY_POLICY: ProxyGatewayPolicy = {
  rateLimitPerMinute: null,
  strictRateLimit: false,
  requireApiKey: false,
  apiKeyHashSha256: null,
  apiKeyHint: null,
  requireJwt: false,
  jwtSecret: null,
  jwtPreviousSecret: null,
  jwtSecretBinding: null,
  jwtPreviousSecretBinding: null,
  jwtIssuer: null,
  jwtAudience: null,
  corsEnabled: false,
  corsAllowOrigin: '*',
  ipAllowlist: [],
};

export const ALLOWED_HTTP_METHODS = new Set([
  'GET',
  'POST',
  'PUT',
  'PATCH',
  'DELETE',
  'OPTIONS',
  'HEAD',
]);

export const DEFAULT_PROXY_TIMEOUT_MS = 15_000;
export const MAX_PROXY_BODY_BYTES = 10 * 1024 * 1024; // 10 MB

/**
 * Headers that MUST never be forwarded blindly from client requests.
 * Host is omitted so Fetch derives the exact upstream Host from target URL.
 */
export const RESTRICTED_REQUEST_HEADERS = new Set([
  'host',
  'connection',
  'keep-alive',
  'proxy-authenticate',
  'proxy-authorization',
  'te',
  'trailer',
  'transfer-encoding',
  'upgrade',
  'content-length',
  'x-forwarded-host',
  'x-forwarded-for',
  'x-forwarded-proto',
  'x-real-ip',
  'cf-connecting-ip',
  'cf-ipcountry',
  'cf-ray',
  'cf-visitor',
  'cf-worker',
]);

export const SENSITIVE_AUTH_HEADERS = new Set([
  'authorization',
  'proxy-authorization',
  'cookie',
  'x-api-key',
  'cf-access-jwt-assertion',
]);

export const HOP_BY_HOP_RESPONSE_HEADERS = new Set([
  'connection',
  'keep-alive',
  'proxy-authenticate',
  'proxy-authorization',
  'te',
  'trailer',
  'transfer-encoding',
  'upgrade',
]);

export function isValidSha256Hex(value: unknown): value is string {
  return typeof value === 'string' && /^[a-f0-9]{64}$/i.test(value.trim());
}

export function normalizeHostname(raw: string): string {
  const trimmed = raw.trim().toLowerCase().replace(/\.$/, '');
  if (trimmed.startsWith('[')) {
    const endIdx = trimmed.indexOf(']');
    if (endIdx !== -1) {
      return trimmed.slice(0, endIdx + 1);
    }
  }
  return trimmed.replace(/:\d+$/, '');
}

export function isValidPublicHostname(hostname: string): boolean {
  const clean = normalizeHostname(hostname);
  if (!clean || clean.length > 253) return false;
  if (!clean.includes('.')) return false;
  if (clean.includes('*') || clean.includes('/') || clean.includes(' ') || clean.includes('\\')) return false;
  // Standard DNS label check
  const labels = clean.split('.');
  return labels.every(
    (label) =>
      label.length >= 1 &&
      label.length <= 63 &&
      /^[a-z0-9](?:[a-z0-9-]*[a-z0-9])?$/.test(label)
  );
}

function isDisallowedIpv4Tuple(a: number, b: number, c: number, d: number): boolean {
  if (a < 0 || a > 255 || b < 0 || b > 255 || c < 0 || c > 255 || d < 0 || d > 255) return true;
  if (a === 0) return true; // 0.0.0.0/8 "this network"
  if (a === 10) return true; // 10.0.0.0/8 RFC1918
  if (a === 100 && b >= 64 && b <= 127) return true; // 100.64.0.0/10 CGNAT
  if (a === 127) return true; // 127.0.0.0/8 loopback
  if (a === 169 && b === 254) return true; // 169.254.0.0/16 link-local / cloud metadata
  if (a === 172 && b >= 16 && b <= 31) return true; // 172.16.0.0/12 RFC1918
  if (a === 192 && b === 0 && c === 0) return true; // 192.0.0.0/24 IETF protocol assignments
  if (a === 192 && b === 0 && c === 2) return true; // 192.0.2.0/24 TEST-NET-1
  if (a === 192 && b === 88 && c === 99) return true; // 192.88.99.0/24 deprecated 6to4 relay
  if (a === 192 && b === 168) return true; // 192.168.0.0/16 RFC1918
  if (a === 198 && (b === 18 || b === 19)) return true; // 198.18.0.0/15 benchmarking
  if (a === 198 && b === 51 && c === 100) return true; // 198.51.100.0/24 TEST-NET-2
  if (a === 203 && b === 0 && c === 113) return true; // 203.0.113.0/24 TEST-NET-3
  if (a >= 224) return true; // 224.0.0.0/4 multicast + 240.0.0.0/4 reserved + 255.255.255.255
  return false;
}

function parseIpv6ToWords(rawIp: string): number[] | null {
  let clean = rawIp.trim().toLowerCase();
  if (clean.startsWith('[') && clean.endsWith(']')) {
    clean = clean.slice(1, -1);
  }
  const zoneIdx = clean.indexOf('%');
  if (zoneIdx !== -1) {
    clean = clean.slice(0, zoneIdx);
  }
  if (!clean || !clean.includes(':')) return null;

  // Handle embedded trailing IPv4 notation (e.g. ::ffff:127.0.0.1)
  const lastColon = clean.lastIndexOf(':');
  const tail = clean.slice(lastColon + 1);
  if (tail.includes('.')) {
    const m = tail.match(/^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/);
    if (!m) return null;
    const octets = m.slice(1).map(Number);
    if (octets.some((n) => n < 0 || n > 255)) return null;
    const hi = ((octets[0] << 8) | octets[1]).toString(16);
    const lo = ((octets[2] << 8) | octets[3]).toString(16);
    clean = `${clean.slice(0, lastColon + 1)}${hi}:${lo}`;
  }

  const dblSplit = clean.split('::');
  if (dblSplit.length > 2) return null;
  if (dblSplit.length === 2) {
    const left = dblSplit[0] ? dblSplit[0].split(':') : [];
    const right = dblSplit[1] ? dblSplit[1].split(':') : [];
    const missing = 8 - (left.length + right.length);
    if (missing < 1) return null;
    const full = [...left, ...Array(missing).fill('0'), ...right];
    if (full.length !== 8 || full.some((h) => !/^[0-9a-f]{1,4}$/.test(h))) return null;
    return full.map((h) => parseInt(h, 16));
  }

  const parts = clean.split(':');
  if (parts.length !== 8 || parts.some((h) => !/^[0-9a-f]{1,4}$/.test(h))) return null;
  return parts.map((h) => parseInt(h, 16));
}

/**
 * Validates any raw IP address (IPv4 or IPv6, e.g. from DNS lookup).
 * Blocks loopback, RFC1918, link-local, CGNAT, multicast, unspecified, ULA,
 * TEST-NET, documentation, and IPv4-mapped/compatible IPv6 internal addresses.
 */
export function isDisallowedIpAddress(rawIp: string): boolean {
  const ip = rawIp.trim().toLowerCase().replace(/^\[|\]$/g, '');
  if (!ip) return true;

  if (ip.includes(':')) {
    const words = parseIpv6ToWords(ip);
    if (!words) return true;
    const isAllZero = words.every((w) => w === 0);
    const isLoopback = words.slice(0, 7).every((w) => w === 0) && words[7] === 1;
    if (isAllZero || isLoopback) return true; // :: and ::1
    if ((words[0] & 0xffc0) === 0xfe80) return true; // fe80::/10 link-local
    if ((words[0] & 0xfe00) === 0xfc00) return true; // fc00::/7 unique local
    if ((words[0] & 0xff00) === 0xff00) return true; // ff00::/8 multicast
    if (words[0] === 0x0100 && words[1] === 0 && words[2] === 0 && words[3] === 0) return true; // 100::/64 discard
    if (words[0] === 0x2001 && words[1] === 0x0000) return true; // 2001::/32 Teredo tunneling
    if (words[0] === 0x2001 && words[1] === 0x0002 && words[2] === 0) return true; // 2001:2::/48 benchmarking
    if (words[0] === 0x2001 && words[1] === 0x0db8) return true; // 2001:db8::/32 documentation
    if (words[0] === 0x2002) return true; // 2002::/16 deprecated 6to4 IPv4-embedded tunneling
    if ((words[0] & 0xff00) === 0xfe00) return true; // reserved fe00::/8
    // IPv4-mapped ::ffff:a.b.c.d (0:0:0:0:0:ffff:w6:w7)
    if (words.slice(0, 5).every((w) => w === 0) && words[5] === 0xffff) {
      return isDisallowedIpv4Tuple(words[6] >> 8, words[6] & 0xff, words[7] >> 8, words[7] & 0xff);
    }
    // IPv4-translated ::ffff:0:a.b.c.d (0:0:0:0:ffff:0:w6:w7)
    if (words.slice(0, 4).every((w) => w === 0) && words[4] === 0xffff && words[5] === 0) {
      return isDisallowedIpv4Tuple(words[6] >> 8, words[6] & 0xff, words[7] >> 8, words[7] & 0xff);
    }
    // IPv4-compatible ::a.b.c.d (0:0:0:0:0:0:w6:w7)
    if (words.slice(0, 6).every((w) => w === 0)) {
      return isDisallowedIpv4Tuple(words[6] >> 8, words[6] & 0xff, words[7] >> 8, words[7] & 0xff);
    }
    // NAT64 local-use prefix 64:ff9b:1::/48
    if (words[0] === 0x0064 && words[1] === 0xff9b && words[2] === 0x0001) {
      return true;
    }
    // NAT64 well-known prefix 64:ff9b::/96
    if (words[0] === 0x0064 && words[1] === 0xff9b && words.slice(2, 6).every((w) => w === 0)) {
      return isDisallowedIpv4Tuple(words[6] >> 8, words[6] & 0xff, words[7] >> 8, words[7] & 0xff);
    }
    return false;
  }

  const ipv4Match = ip.match(/^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/);
  if (!ipv4Match) return true;
  if (ipv4Match.slice(1).some((p) => p.length > 1 && p.startsWith('0'))) return true;
  return isDisallowedIpv4Tuple(
    Number(ipv4Match[1]),
    Number(ipv4Match[2]),
    Number(ipv4Match[3]),
    Number(ipv4Match[4])
  );
}

export function isPrivateOrLoopbackHost(hostname: string): boolean {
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

  // Block all IPv6 literals for upstream URLs (including ::1, ::ffff:*, ULA fc00::/7, link-local fe80::/10)
  if (unbracketed.includes(':')) {
    return true;
  }

  // Block alternative IPv4 encodings (single integer IP, hex 0x..., shorthand dotted numbers, leading-zero octal)
  if (/^\d+$/.test(unbracketed) || /^0x[0-9a-f.]+$/i.test(unbracketed)) {
    return true;
  }
  if (/^[0-9a-fx.]+$/i.test(unbracketed) && unbracketed.includes('.')) {
    const parts = unbracketed.split('.');
    if (parts.length !== 4 || parts.some((p) => !/^\d{1,3}$/.test(p) || (p.length > 1 && p.startsWith('0')))) {
      return true;
    }
    return isDisallowedIpAddress(unbracketed);
  }

  return false;
}

export function validateCorsAllowOrigin(raw?: string | null): string | null {
  if (!raw) return null;
  const trimmed = raw.trim();
  if (!trimmed || /[\r\n\0]/.test(trimmed)) return null;
  if (trimmed === '*') return '*';
  try {
    const parsed = new URL(trimmed);
    if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') return null;
    if (parsed.username || parsed.password) return null;
    return parsed.origin;
  } catch {
    return null;
  }
}

export interface UpstreamValidationResult {
  valid: boolean;
  normalizedUrl?: string;
  hostname?: string;
  error?: string;
}

/**
 * Validates that a target upstream Worker URL uses strict HTTPS, targets a public
 * valid DNS hostname (not IP literals, loopback, private, link-local, or metadata hosts),
 * and does not include credentials, backslashes, non-443 ports, or fragments.
 */
export function validateUpstreamUrl(
  rawUrl: string,
  options?: { allowCustomHttpsOrigin?: boolean }
): UpstreamValidationResult {
  if (
    typeof rawUrl !== 'string' ||
    !rawUrl ||
    /[\x00-\x1f\x7f\s\\]/.test(rawUrl) ||
    rawUrl.includes('@') ||
    rawUrl.includes('#')
  ) {
    return { valid: false, error: 'Upstream URL contains disallowed characters, credentials, or fragments.' };
  }
  const raw = rawUrl;

  let parsed: URL;
  try {
    parsed = new URL(raw);
  } catch {
    return { valid: false, error: 'Upstream URL is not a valid URL.' };
  }

  if (parsed.protocol !== 'https:') {
    return { valid: false, error: 'Upstream Worker URL must use HTTPS.' };
  }
  if (parsed.username || parsed.password || parsed.hash) {
    return { valid: false, error: 'Upstream URL must not embed credentials or fragments.' };
  }
  if (parsed.port && parsed.port !== '443') {
    return { valid: false, error: 'Custom non-443 ports are not permitted on upstream Worker URLs.' };
  }
  if (!parsed.hostname || isPrivateOrLoopbackHost(parsed.hostname)) {
    return { valid: false, error: 'Upstream hostname resolves to a disallowed internal or loopback address.' };
  }

  const host = normalizeHostname(parsed.hostname);
  if (!isValidPublicHostname(host)) {
    return { valid: false, error: 'Upstream hostname must be a valid public DNS hostname.' };
  }

  const isWorkersDev = host.endsWith('.workers.dev') && host.split('.').length >= 4;
  if (!isWorkersDev && !options?.allowCustomHttpsOrigin) {
    return {
      valid: false,
      error: 'Upstream origin must be a verified *.workers.dev hostname unless an explicit custom HTTPS origin is configured.',
    };
  }

  // Normalize without trailing slash
  const basePath = parsed.pathname === '/' ? '' : parsed.pathname.replace(/\/+$/, '');
  return {
    valid: true,
    normalizedUrl: `https://${host}${basePath}${parsed.search}`,
    hostname: host,
  };
}

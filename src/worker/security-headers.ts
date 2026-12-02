import type { Context } from 'hono';
import type { Request as ExpressRequest, Response as ExpressResponse } from 'express';
import { resolveExpressSecurityContext, resolveRequestTransport } from './trusted-proxy';
import type { WorkerEnv } from './types';

export interface SecurityHeaderOptions {
  requestUrl: string;
  forwardedProto?: string | null;
  trustedProxy?: boolean;
  isApiOrDynamic?: boolean;
  scriptNonce?: string;
  styleNonce?: string;
  isDevViteServer?: boolean;
  frameAncestorsOverride?: string;
}

function isProductionHttpsRequest(
  requestUrl: string,
  forwardedProto?: string | null,
  trustedProxy = false
): boolean {
  const protoHeader = trustedProxy ? forwardedProto?.split(',')[0]?.trim().toLowerCase() : undefined;
  let parsed: URL | null = null;
  try {
    parsed = new URL(requestUrl);
  } catch {
    return false;
  }
  const hostname = parsed.hostname.toLowerCase();
  const isLocalHost =
    hostname === 'localhost' ||
    hostname === '127.0.0.1' ||
    hostname === '0.0.0.0' ||
    hostname === '::1' ||
    hostname.endsWith('.local');

  if (isLocalHost) {
    return false;
  }

  if (protoHeader) {
    return protoHeader === 'https';
  }
  return parsed.protocol === 'https:';
}

function sanitizeDirectiveValue(raw: string | undefined): string | null {
  if (!raw) return null;
  const trimmed = raw.trim();
  if (!trimmed || /[;\r\n\0]/.test(trimmed)) return null;
  return trimmed;
}

export function generateCspNonce(): string {
  const bytes = new Uint8Array(16);
  crypto.getRandomValues(bytes);
  let bin = '';
  for (let i = 0; i < bytes.length; i++) {
    bin += String.fromCharCode(bytes[i]);
  }
  return btoa(bin).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

export function injectCspNonceIntoHtml(html: string, nonce: string): string {
  const metaTag = `<meta name="csp-nonce" content="${nonce}" />`;
  if (/<meta\s+name=["']csp-nonce["']/i.test(html)) {
    return html.replace(
      /<meta\s+name=["']csp-nonce["'][^>]*>/i,
      metaTag
    );
  }
  if (/<head[^>]*>/i.test(html)) {
    return html.replace(/<head[^>]*>/i, (match) => `${match}\n    ${metaTag}`);
  }
  return `${metaTag}\n${html}`;
}

export function buildContentSecurityPolicy(options: SecurityHeaderOptions): string {
  const frameAncestors =
    sanitizeDirectiveValue(options.frameAncestorsOverride) || "'none'";

  const scriptSrc = options.scriptNonce
    ? `'self' 'nonce-${options.scriptNonce}'`
    : options.isDevViteServer
      ? "'self' 'unsafe-inline'"
      : "'self'";

  // API/JSON responses and nonced OAuth popups never permit 'unsafe-inline'.
  // For the compiled React SPA in production:
  // - style-src & style-src-elem omit 'unsafe-inline' completely; CodeMirror's style-mod reads <meta name="csp-nonce"> via EditorView.cspNonce.
  // - style-src-attr retains 'unsafe-inline' strictly because @codemirror/view writes `dom.style.cssText` directly on editor DOM elements.
  const isOAuthNoncedPopup = Boolean(options.scriptNonce && options.styleNonce);
  const styleDirectives: string[] = [];

  if (isOAuthNoncedPopup) {
    styleDirectives.push(`style-src 'self' 'nonce-${options.styleNonce}'`);
  } else if (options.isApiOrDynamic) {
    styleDirectives.push("style-src 'self'");
  } else if (options.isDevViteServer) {
    styleDirectives.push("style-src 'self' 'unsafe-inline' https://fonts.googleapis.com");
  } else {
    styleDirectives.push("style-src 'self' https://fonts.googleapis.com");
    styleDirectives.push(
      options.styleNonce
        ? `style-src-elem 'self' 'nonce-${options.styleNonce}' https://fonts.googleapis.com`
        : "style-src-elem 'self' https://fonts.googleapis.com"
    );
    styleDirectives.push("style-src-attr 'unsafe-inline'");
  }

  const connectSrc = options.isDevViteServer ? "'self' ws: wss:" : "'self'";

  const directives = [
    "default-src 'self'",
    `script-src ${scriptSrc}`,
    ...styleDirectives,
    "font-src 'self' https://fonts.gstatic.com data:",
    "img-src 'self' data: blob: https:",
    `connect-src ${connectSrc}`,
    "object-src 'none'",
    "base-uri 'self'",
    "form-action 'self'",
    `frame-ancestors ${frameAncestors}`,
  ];

  return directives.join('; ');
}

export function buildSecurityHeadersMap(options: SecurityHeaderOptions): Record<string, string> {
  const headers: Record<string, string> = {
    'X-Content-Type-Options': 'nosniff',
    'Referrer-Policy': 'strict-origin-when-cross-origin',
    'Permissions-Policy': 'camera=(), microphone=(), geolocation=(), payment=()',
    'Cross-Origin-Opener-Policy': options.isApiOrDynamic ? 'same-origin-allow-popups' : 'same-origin',
    'X-Permitted-Cross-Domain-Policies': 'none',
  };

  if (!options.isDevViteServer) {
    headers['Content-Security-Policy'] = buildContentSecurityPolicy(options);
    const frameAncestors = sanitizeDirectiveValue(options.frameAncestorsOverride);
    headers['X-Frame-Options'] = frameAncestors === "'self'" ? 'SAMEORIGIN' : 'DENY';
  } else {
    // Preserve Vite React dev-refresh & AI Studio preview iframe in non-prod dev mode while retaining baseline CSP
    headers['Content-Security-Policy'] = buildContentSecurityPolicy({
      ...options,
      frameAncestorsOverride: options.frameAncestorsOverride || "'self' https://*.google.com https://*.googleusercontent.com",
    });
  }

  if (isProductionHttpsRequest(options.requestUrl, options.forwardedProto, options.trustedProxy)) {
    headers['Strict-Transport-Security'] = 'max-age=31536000; includeSubDomains';
  }

  return headers;
}

export function applySecurityHeadersToHonoContext<E extends { Bindings: WorkerEnv }>(
  c: Context<E, any, any>,
  options?: { isApiOrDynamic?: boolean }
): void {
  const transport = resolveRequestTransport({
    request: c.req.raw,
    url: c.req.url,
    headers: c.req.raw.headers,
    env: c.env,
  });
  const map = buildSecurityHeadersMap({
    requestUrl: c.req.url,
    forwardedProto: transport.protocol,
    trustedProxy: transport.trustedProxy,
    isApiOrDynamic: options?.isApiOrDynamic ?? true,
    frameAncestorsOverride: c.env?.CSP_FRAME_ANCESTORS,
  });

  for (const [name, value] of Object.entries(map)) {
    // Respect route-specific CSP/Cache headers when already explicitly set (e.g. OAuth nonced popup HTML)
    if (name === 'Content-Security-Policy' && c.res.headers.has('Content-Security-Policy')) {
      continue;
    }
    c.header(name, value);
  }
}

export function setNoncedHtmlSecurityHeaders<E extends { Bindings: WorkerEnv }>(
  c: Context<E, any, any>,
  nonce: string
): void {
  const transport = resolveRequestTransport({
    request: c.req.raw,
    url: c.req.url,
    headers: c.req.raw.headers,
    env: c.env,
  });
  const csp = buildContentSecurityPolicy({
    requestUrl: c.req.url,
    forwardedProto: transport.protocol,
    trustedProxy: transport.trustedProxy,
    isApiOrDynamic: true,
    scriptNonce: nonce,
    styleNonce: nonce,
  });
  c.header('Content-Security-Policy', csp);
  c.header('Cache-Control', 'no-store');
  c.header('Pragma', 'no-cache');
}

export function withSecurityHeaders(
  response: Response,
  request: Request,
  options?: { isApiOrDynamic?: boolean; frameAncestorsOverride?: string; styleNonce?: string; env?: Partial<WorkerEnv> }
): Response {
  const headers = new Headers(response.headers);
  const transport = resolveRequestTransport({
    request,
    url: request.url,
    headers: request.headers,
    env: options?.env,
  });
  const map = buildSecurityHeadersMap({
    requestUrl: request.url,
    forwardedProto: transport.protocol,
    trustedProxy: transport.trustedProxy,
    isApiOrDynamic: options?.isApiOrDynamic ?? false,
    frameAncestorsOverride: options?.frameAncestorsOverride,
    styleNonce: options?.styleNonce,
  });

  for (const [name, value] of Object.entries(map)) {
    if (!headers.has(name)) {
      headers.set(name, value);
    }
  }

  return new Response(response.body, {
    status: response.status,
    statusText: response.statusText,
    headers,
  });
}

export function applySecurityHeadersToExpress(
  req: ExpressRequest,
  res: ExpressResponse,
  options: { isDevViteServer: boolean; frameAncestorsOverride?: string; styleNonce?: string }
): void {
  const ctx = resolveExpressSecurityContext(req);
  const requestUrl = `${ctx.protocol}://${ctx.host}${req.originalUrl || '/'}`;

  const map = buildSecurityHeadersMap({
    requestUrl,
    forwardedProto: ctx.protocol,
    trustedProxy: ctx.trustedProxy,
    isApiOrDynamic: false,
    isDevViteServer: options.isDevViteServer,
    frameAncestorsOverride: options.frameAncestorsOverride,
    styleNonce: options.styleNonce,
  });

  for (const [name, value] of Object.entries(map)) {
    if (!res.getHeader(name)) {
      res.setHeader(name, value);
    }
  }
}

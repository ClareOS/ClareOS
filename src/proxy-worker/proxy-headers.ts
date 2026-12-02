import {
  DEFAULT_HEADER_POLICY,
  HOP_BY_HOP_RESPONSE_HEADERS,
  RESTRICTED_REQUEST_HEADERS,
  SENSITIVE_AUTH_HEADERS,
  type HeaderForwardPolicy,
} from './proxy-config';

/**
 * Constructs safe outbound request headers for upstream Fetch.
 * - Never blindly copies incoming Host header (Fetch derives Host from target URL).
 * - Sanitizes and explicitly sets X-Forwarded-Host, X-Forwarded-Proto, and X-Correlation-ID.
 * - Strips Authorization / Cookie headers unless explicitly permitted by mapping headerPolicy.
 */
export function buildUpstreamHeaders(
  incoming: Headers,
  publicHostname: string,
  originalProto: string,
  correlationId: string,
  policy: HeaderForwardPolicy = DEFAULT_HEADER_POLICY
): Headers {
  const outbound = new Headers();

  incoming.forEach((value, rawName) => {
    const name = rawName.toLowerCase();
    if (RESTRICTED_REQUEST_HEADERS.has(name)) {
      return;
    }

    if (SENSITIVE_AUTH_HEADERS.has(name)) {
      if ((name === 'authorization' || name === 'x-api-key') && policy.forwardAuthorization) {
        outbound.set(rawName, value);
      } else if (name === 'cookie' && policy.forwardCookies) {
        outbound.set(rawName, value);
      }
      return;
    }

    outbound.set(rawName, value);
  });

  if (policy.addForwardedHost) {
    outbound.set('X-Forwarded-Host', publicHostname);
    outbound.set('X-Forwarded-Proto', originalProto.replace(/:$/, '') || 'https');
  }
  outbound.set('X-Correlation-ID', correlationId);

  return outbound;
}

/**
 * Filters upstream response headers before returning to the public client.
 */
export function buildClientResponseHeaders(
  upstream: Headers,
  correlationId: string,
  policy: HeaderForwardPolicy = DEFAULT_HEADER_POLICY
): Headers {
  const out = new Headers();

  upstream.forEach((value, rawName) => {
    const name = rawName.toLowerCase();
    if (HOP_BY_HOP_RESPONSE_HEADERS.has(name)) {
      return;
    }
    if (name === 'set-cookie' && !policy.forwardCookies) {
      return;
    }
    out.append(rawName, value);
  });

  out.set('X-Correlation-ID', correlationId);
  out.set('X-Proxy-By', 'ClareOS');
  return out;
}

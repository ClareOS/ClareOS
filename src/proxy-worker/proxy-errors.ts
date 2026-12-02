export type ProxyErrorCategory =
  | 'INVALID_HOSTNAME'
  | 'UNKNOWN_HOSTNAME'
  | 'MAPPING_DISABLED'
  | 'INVALID_UPSTREAM_URL'
  | 'METHOD_NOT_ALLOWED'
  | 'PAYLOAD_TOO_LARGE'
  | 'IP_NOT_ALLOWED'
  | 'UNAUTHORIZED_API_KEY'
  | 'UNAUTHORIZED_JWT'
  | 'RATE_LIMIT_EXCEEDED'
  | 'RATE_LIMIT_UNAVAILABLE'
  | 'RATE_LIMIT_STRICT_DO_REQUIRED'
  | 'PROXY_CACHE_UNAVAILABLE'
  | 'PROXY_CACHE_INVALID'
  | 'PROXY_REGISTRY_UNAVAILABLE'
  | 'UPSTREAM_TIMEOUT'
  | 'UPSTREAM_UNREACHABLE'
  | 'INTERNAL_PROXY_ERROR';

export class ProxyError extends Error {
  public readonly status: number;
  public readonly category: ProxyErrorCategory;

  constructor(category: ProxyErrorCategory, message: string, status: number) {
    super(message);
    this.name = 'ProxyError';
    this.category = category;
    this.status = status;
  }
}

/**
 * Generates a sanitized JSON error response for the client with correlation ID.
 * Never leaks Cloudflare API credentials, D1 SQL, or internal stack traces.
 */
export function createProxyErrorResponse(
  err: unknown,
  correlationId: string
): { response: Response; status: number; category: ProxyErrorCategory; safeMessage: string } {
  if (err instanceof ProxyError) {
    const body = JSON.stringify({
      error: err.category,
      message: err.message,
      correlationId,
    });
    return {
      response: new Response(body, {
        status: err.status,
        headers: {
          'Content-Type': 'application/json; charset=utf-8',
          'X-Correlation-ID': correlationId,
          'X-Proxy-Error': err.category,
          'Cache-Control': 'no-store',
        },
      }),
      status: err.status,
      category: err.category,
      safeMessage: err.message,
    };
  }

  const safeMessage = 'Proxy encountered an unexpected error while routing this request.';
  return {
    response: new Response(
      JSON.stringify({
        error: 'INTERNAL_PROXY_ERROR',
        message: safeMessage,
        correlationId,
      }),
      {
        status: 500,
        headers: {
          'Content-Type': 'application/json; charset=utf-8',
          'X-Correlation-ID': correlationId,
          'X-Proxy-Error': 'INTERNAL_PROXY_ERROR',
          'Cache-Control': 'no-store',
        },
      }
    ),
    status: 500,
    category: 'INTERNAL_PROXY_ERROR',
    safeMessage,
  };
}

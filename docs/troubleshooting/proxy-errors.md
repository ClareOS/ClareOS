# Troubleshooting: Worker Proxy Errors

Resolve DNS, zone route conflicts, gateway authentication errors (`401`/`403`), rate limiter `503`s, and SSRF validation blocks.

---

## Route Conflict (409)

- **Error**: `HTTP 409` (`ROUTE_CONFLICT`) when creating a proxy mapping.
- **Cause**: The Primary Cloudflare Zone already has a Cloudflare Worker Route matching your `routePattern` (e.g., `*.example.com/*`) pointing to another script.
- **Resolution**:
  1. Click **Inspect DNS & Zone Routes** in the Create Wizard (`GET /api/proxy/zones/:zoneId/routes`) to see which script currently owns that pattern.
  2. Choose a narrower hostname subdomain/pattern (e.g., `*.apps.example.com/*`), **or** if you intend for ClareOS's proxy worker to take over that route, confirm **Allow Takeover Existing Route** (`allowTakeoverExistingRoute: true`).

---

## Rate Limit Validation Error (400)

- **Symptom**: Entering a value above `10000` (such as `25000`) in the **Rate Limit (req/min)** UI input returns an HTTP `400` validation error on submit.
- **Cause**: The HTML form input in `WorkerProxyView.tsx` currently sets `max={100000}`, whereas backend Zod validation (`src/worker/routes/proxy.ts`) enforces `.min(1).max(10000)`.
- **Resolution**: Set `rateLimitPerMinute` between `1` and `10000`.

---

## Strict Rate Limit Unavailable (503)

- **Error**: Proxy traffic returns `HTTP 503` when `rateLimitPerMinute` is enabled.
- **Cause**: Either `PROXY_STRICT_RATE_LIMIT="true"` globally or `gatewayPolicy.strictRateLimit = true` on the mapping requires strict limiter evaluation, and the backing limiter store (`RATE_LIMITER_DO`, `PROXY_KV`, or `APP_KV`) threw an error or was unbound.
- **Resolution**:
  - Verify `RATE_LIMITER_DO` (recommended for Workers) or `PROXY_KV` / `APP_KV` is properly bound on the Primary Proxy Worker (`GET /api/proxy/deployment-config`).
  - Disable `strictRateLimit` temporarily only if best-effort availability is preferred over fail-closed throttling.

---

## Gateway Authentication & Policy Rejections (`401` / `403`)

| Status | Cause | Fix |
| :--- | :--- | :--- |
| `401 Unauthorized` | `requireApiKey: true` and `X-API-Key` header is missing or mismatched | Pass the exact API key configured for the mapping in the `X-API-Key` request header. |
| `401 Unauthorized` | `requireJwt: true` and Bearer token signature, `exp`, `iss` (`jwtIssuer`), or `aud` (`jwtAudience`) failed | Verify HS256 secret matches `jwtSecret` (or active/previous rotation key), token is unexpired, and `iss`/`aud` claims match exactly. |
| `403 Forbidden` | `ipAllowlist` is non-empty and client IP (`CF-Connecting-IP` / `X-Forwarded-For`) is not matched | Add your client IP or CIDR range (up to 50 entries) to `ipAllowlist`. |

---

## SSRF or Upstream Origin Validation Errors (`400` / `502`)

- **Blocked Upstream URL**:
  - By default, upstreams **must** match `https://<script>.<subdomain>.workers.dev`.
  - Enabling `allowCustomHttpsOrigin` permits other public `https://` domains, **never** HTTP, custom non-443 ports, `localhost`, loopback (`127.0.0.1`, `::1`), RFC 1918 private IPs (`10.x`, `172.16-31.x`, `192.168.x`), link-local (`169.254.x`), or CGNAT (`100.64.x`), and blocks DNS responses resolving to private IPs (`resolveAndValidateUpstreamDns`).
- **`workers.dev` Subdomain Disabled (`502` / Inactive Upstream)**:
  - Secondary Workers with `workers.dev` disabled cannot be reached by the Primary Proxy Worker unless `allowCustomHttpsOrigin` is used. Use **Enable `workers.dev` Subdomain** (`POST /api/proxy/enable-workers-dev`) right inside the wizard.

---

## Upstream Worker Missing Auth Headers / Cookies

- **Symptom**: Requests reach your Secondary Worker, but the Secondary Worker sees no `Authorization` header or `Cookie`.
- **Cause**: By default, `headerPolicy.forwardAuthorization` and `headerPolicy.forwardCookies` are **`false`** (security default so proxy gateway credentials aren't forwarded upstream).
- **Resolution**: Edit the proxy mapping and explicitly enable **Forward `Authorization`** or **Forward `Cookie`** only if your Secondary Worker expects them.

---

## Related Guides

- [Configure the Worker Proxy Tutorial](../tutorials/configure-proxy.md)
- [Worker Proxy Management Guide](../user-guide/proxy-management.md)
- [API & Proxy Gateway Configuration](../configuration/api-configuration.md)

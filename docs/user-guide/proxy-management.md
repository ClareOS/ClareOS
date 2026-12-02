# Worker Proxy Management

The **Worker Proxy** system lets you expose Cloudflare Workers running in **Secondary Accounts** (`https://<script>.<subdomain>.workers.dev` or approved HTTPS origins) through custom hostnames and wildcard Worker Routes hosted in a single **Primary Account**.

---

## 1. How the Multi-Account Proxy Works

```text
Client Browser / API Caller
   │  https://api.apps.example.com/v1/users
   ▼
Primary Cloudflare Zone (Primary Account)
   │  Wildcard Worker Route: *.apps.example.com/* -> Primary Proxy Worker (`clareos-proxy`)
   ▼
Primary Proxy Worker Gateway Checks
   │  IP Allowlist -> Rate Limit (RATE_LIMITER_DO / KV) -> API Key -> JWT (HS256) -> CORS
   ▼
Upstream Fetch (SSRF-hardened, HTTPS port 443 only, DNS IP rebinding checks)
   │  https://my-api.secondary-acct.workers.dev/v1/users
   ▼
Secondary Account Worker Response -> Safe Header Filter -> Proxy Metadata Log
```

---

## 2. Sub-Tabs in Worker Proxy

- **Overview**: KPI totals (total/active/disabled/error mappings, healthy/unhealthy checks, active wildcard routes, logged requests, average latency, error rate), recent proxy errors, and recent control-plane operations.
- **Create Proxy Mapping Wizard**: Guided workflow to select Primary Account + Zone, inspect/create proxied DNS records (`A`/`AAAA`/`CNAME`), pick Secondary Account + Worker script (and enable its `*.workers.dev` subdomain if needed), configure `HeaderPolicy` + `GatewayPolicy`, and confirm remote deployment.
- **Mappings & Routes**: Filter/search existing hostname mappings, enable/disable/retry failed mappings, delete unused Zone Worker Routes (blocked with HTTP `409` while active mappings depend on them), or open the mapping **Details** panel.
- **Details & Live Test**: Edit hostname, upstream target, health check path, header forwarding rules, or gateway security policy; rotate JWT secrets cleanly; inspect health probe history; or run an HTTP/end-to-end test probe (`POST /api/proxy/mappings/:id/test`).
- **Logs & Analytics**: View metadata logs (`worker_proxy_logs`, capped at `5,000` rows per organization) and aggregated request/error/latency metrics grouped by `public_hostname` and `upstream_hostname`.

---

## 3. Security Policies You Configure Per Mapping

### Header Forwarding Policy (`header_policy_json`)
- **Forward `Authorization` header** (`forwardAuthorization`, default `false`): Disabled by default to avoid leaking client credentials to third-party or shared upstreams unless required.
- **Forward `Cookie` header** (`forwardCookies`, default `false`): Strips cookies by default.
- **Add `X-Forwarded-Host`** (`addForwardedHost`, default `true`): Passes original `publicHostname` to upstream via `X-Forwarded-Host`, while stripping spoofed `CF-*` and hop-by-hop headers (`RESTRICTED_REQUEST_HEADERS`).

### Gateway Policy (`gateway_policy_json`)
- **Rate Limit (requests/min)**: Integer `1–10000` enforced per client IP and hostname (`RATE_LIMITER_DO` Durable Object on deployed Proxy Workers, or D1/KV fallback). *Note: While the UI number input currently sets HTML `max=100000`, the API strictly rejects values above `10000`.*
- **Strict Rate Limit (`strictRateLimit`)**: Fail-closed `503` if the rate-limit backend is unavailable (also enforced globally when `RATE_LIMIT_STRICT="true"` / `PROXY_STRICT_RATE_LIMIT="true"`, which defaults to strict in standalone proxy production deployments).
- **Require API Key (`requireApiKey`)**: Validates `X-API-Key` against stored SHA-256 hash using constant-time comparison.
- **Require JWT (`requireJwt`)**: Verifies **HS256** Bearer JWTs against encrypted `jwtSecret` (plus optional `jwtPreviousSecret` during rotation), with optional `jwtIssuer` (`iss`) and `jwtAudience` (`aud`) validation.
- **CORS (`corsEnabled` / `corsAllowOrigin`)**: Responds to `OPTIONS` preflights and sets `Access-Control-Allow-Origin` (`*` or validated `http(s)` origin).
- **IP Allowlist (`ipAllowlist`)**: Up to `50` client IPs or CIDR ranges (max `64` chars each).

---

## 4. Built-In Hard Limits (`src/proxy-worker/proxy-config.ts`)

- **Allowed HTTP Methods**: `GET`, `POST`, `PUT`, `PATCH`, `DELETE`, `OPTIONS`, `HEAD`.
- **Max Request Payload**: `10 MB` (`MAX_PROXY_BODY_BYTES`).
- **Upstream Timeout**: `15 seconds` (`DEFAULT_PROXY_TIMEOUT_MS`).
- **SSRF & DNS Protection**: Only public DNS hostnames on `https://` port `443` (`*.workers.dev` unless `allowCustomHttpsOrigin` is explicitly enabled); blocks localhost, RFC1918 private networks, CGNAT, link-local/metadata (`169.254.169.254`), IPv6 literals, and internal DNS answers.
- **Embedded Local Gateway Test Route**: `/_proxy-gateway/*` allows authenticated testing inside ClareOS (`X-Proxy-Target-Host` header or `?host=` query param).
- **Proxy Health Endpoint**: `/_clareos/proxy-health` (aliases `/_flareos/proxy-health`, `/_worker-manager/proxy-health`) returns `200 OK` JSON directly from the proxy worker.

---

## Related Documentation

- [Tutorial: Configure the Worker Proxy](../tutorials/configure-proxy.md)
- [Troubleshooting Proxy Errors](../troubleshooting/proxy-errors.md)
- [API & Proxy Gateway Configuration](../configuration/api-configuration.md)

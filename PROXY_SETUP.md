# Worker Proxy Setup & Operations Guide

## 1. Required Cloudflare Permissions

### Primary Gateway Account (Account A)
Your API Token or OAuth connection for Account A requires:
- **Account → Workers Scripts → Edit**: Deploy and update `clareos-proxy`.
- **Zone → Zone → Read**: List available zones in Account A.
- **Zone → Workers Routes → Edit**: Create, reassign, and delete wildcard Worker Routes (`*.sub.example.com/*`).
- **Zone → DNS → Read** *(Optional)*: Allows ClareOS to check if a proxied DNS record exists for your public hostname.
- **Zone → DNS → Edit** *(Optional)*: Allows one-click creation of a proxied `A` placeholder record (`192.0.2.1`) if missing.

### Secondary Worker Accounts (Account B, C, ...)
Your connection for each secondary account requires:
- **Account → Workers Scripts → Read** *(or Edit if deploying from ClareOS)*: List Worker scripts and inspect `workers.dev` subdomain status.

## 2. Step-by-Step Setup

1. **Connect Primary and Secondary Accounts**: Add Account A and Accounts B/C in **Cloudflare Accounts** using scoped API Tokens or Cloudflare OAuth.
2. **Verify Secondary Worker URL**: Ensure your target Worker in Account B has its `workers.dev` route enabled (or use the **Enable workers.dev Route on Worker** action in the Create Proxy wizard). Never guess `*.workers.dev` hostnames—ClareOS reads the actual account subdomain and script status from Cloudflare API v4.
3. **Open Worker Proxy → Create Proxy**:
   - Select **Primary Account (Account A)** and **Primary Zone** (e.g. `example.com`).
   - Select **Secondary Account (Account B)** and **Target Worker Script** (e.g. `api-worker`).
   - Enter **Public Proxy Hostname** (e.g. `api.sub.example.com`) and verify or customize the **Wildcard Worker Route Pattern** (default: `*.sub.example.com/*`).
   - Click **Check DNS** to inspect whether a proxied DNS record exists in Account A. If missing, either click **Create Proxied DNS A Record** (if `Zone:DNS:Edit` is granted) or create a proxied (`orange-cloud`) `A` (`192.0.2.1`), `AAAA` (`100::`), or `CNAME` record manually in Cloudflare DNS.
   - Review header forwarding policies (default strips `Authorization`, `Cookie`, and `Set-Cookie`, and sets sanitized `X-Forwarded-Host`).
   - Confirm remote deployment and click **Save, Deploy Proxy & Verify**.

## 3. Standalone Proxy Worker Durable Object (`RATE_LIMITER_DO`) Deployment

The standalone Primary Proxy Worker exports `RateLimiterDurableObject` to enforce strict, serialized, per-minute rate limits with automatic bucket expiration and `alarm()` cleanup.

When ClareOS deploys or syncs `clareos-proxy` via Cloudflare API v4, it automatically attaches:
- `RATE_LIMITER_DO` (`durable_object_namespace` -> `RateLimiterDurableObject`)
- Migration tag `v1` (`new_sqlite_classes = ["RateLimiterDurableObject"]`)
- `ENVIRONMENT = "production"` and `RATE_LIMIT_STRICT = "true"`

If you deploy the standalone proxy bundle manually with Wrangler, fetch the ready-to-use `wrangler.proxy.toml` and migration manifest from `GET /api/proxy/deployment-config?scriptName=clareos-proxy`:

```toml
name = "clareos-proxy"
main = "index.js"
compatibility_date = "2025-02-01"
compatibility_flags = ["nodejs_compat"]

[vars]
ENVIRONMENT = "production"
RATE_LIMIT_STRICT = "true"

[[kv_namespaces]]
binding = "PROXY_KV"
id = "<YOUR_PROXY_KV_NAMESPACE_ID>"

[[durable_objects.bindings]]
name = "RATE_LIMITER_DO"
class_name = "RateLimiterDurableObject"

[[migrations]]
tag = "v1"
new_sqlite_classes = ["RateLimiterDurableObject"]
```

- **Strict mode / production behavior**: When `RATE_LIMITER_DO` is missing in production (`ENVIRONMENT = "production"`) or when `RATE_LIMIT_STRICT = "true"` / `strictRateLimit = true`, rate-limited routes fail closed with HTTP `503 RATE_LIMIT_STRICT_DO_REQUIRED` rather than silently using non-atomic KV counters.
- **Dev KV fallback**: In non-strict local/dev setups without `RATE_LIMITER_DO`, KV fallback explicitly emits `X-RateLimit-Mode: kv-non-atomic` and `X-RateLimit-Warning` response headers.

## 4. Adding Additional Secondary Accounts on the Same Wildcard Route

To expose `billing.sub.example.com` backed by `billing-worker` in Account C:
1. Create a second mapping using the same **Primary Account**, **Zone**, **Proxy Script (`clareos-proxy`)**, and **Wildcard Route (`*.sub.example.com/*`)**.
2. ClareOS detects the existing shared route, reuses it without duplicating Cloudflare routes, updates `clareos-proxy` bindings and KV, and routes `billing.sub.example.com` independently.

## 5. Troubleshooting

| Symptom | Cause | Resolution |
|---|---|---|
| Browser cannot resolve `api.sub.example.com` (`NXDOMAIN`) | Wildcard Worker Route exists, but no proxied DNS record was created in Account A. | Create an orange-cloud proxied `A` (`192.0.2.1`) or `CNAME` record for `api.sub.example.com` or `*.sub` in Cloudflare DNS. |
| `403` when checking/creating DNS | Primary API Token lacks `Zone:DNS:Read` or `Zone:DNS:Edit`. | Add the record manually in the Cloudflare Dashboard or expand the token's Zone DNS permissions. |
| `503 RATE_LIMIT_STRICT_DO_REQUIRED` | Rate limiting is enabled in production/strict mode without `RATE_LIMITER_DO` bound. | Deploy via ClareOS sync or add `[[durable_objects.bindings]]` and `[[migrations]]` from `/api/proxy/deployment-config`. |
| `503 Proxy Mapping Disabled` | Mapping was explicitly disabled in Worker Proxy. | Click **Enable** on the mapping row. Sibling mappings remain unaffected. |
| `502` or `504` from proxy | Secondary `workers.dev` Worker is unreachable, disabled, or timed out (`15s`). | Verify the Secondary Worker's `workers.dev` URL in **Proxy Details → Run Proxy Test** and inspect `Proxy Logs`. |
| `409 Conflict` when deleting route | One or more mappings still reference the wildcard route. | Delete dependent mappings first; the final deletion can automatically remove the unused Cloudflare route. |

# Tutorial: Configure the Worker Proxy

The **Worker Proxy** lets you expose Workers hosted across many **Secondary Cloudflare Accounts** (`*.workers.dev` URLs) behind clean custom hostnames on a single **Primary Cloudflare Account** zone (e.g., `app1.apps.example.com` -> `secondary-worker.acct2.workers.dev`).

> **Offline Verification Note**: Live zone lookups, DNS CNAME creation, Cloudflare Workers Route updates, and Primary Proxy Worker uploads (`proxy-service.ts`) cannot reach live Cloudflare APIs in this offline workspace and remain **UNVERIFIED** against live Cloudflare. End-to-end gateway routing and policy logic (`/proxy-gateway/*` and `/_proxy-gateway/*`) are verified locally via automated tests (`tests/worker-proxy.test.ts`).

---

## Prerequisites

- **Primary Cloudflare Account** connected with **Zone: Read**, **Workers Routes: Edit**, **Workers Scripts: Edit**, and **DNS: Edit** permissions, plus an active domain Zone (`example.com`).
- **Secondary Cloudflare Account** connected with the target Worker already deployed.
- Role with `proxy.write` (`operator`, `developer`, `org_admin`, or `super_admin`). *(Deleting mappings/routes later requires `org_admin` or `super_admin`.)*

---

## Step 1: Open the Proxy Create Wizard

1. Navigate to **Delivery & Traffic -> Worker Proxy** (`WorkerProxyView`).
2. Switch to the **Create Mapping** tab.

## Step 2: Select Primary Account, Zone & Route Pattern

1. Pick your **Primary Cloudflare Account**. ClareOS loads active zones (`GET /api/proxy/accounts/:accountId/zones`).
2. Choose the **Primary Zone** (e.g., `example.com`).
3. Enter your **Public Hostname** (e.g., `api.apps.example.com`).
4. Review the **Wildcard Route Pattern** (defaults to `*.apps.example.com/*` or `*.example.com/*`) and **Primary Proxy Script Name** (default `clareos-proxy`, lowercase alphanumeric + hyphens).
5. Click **Inspect DNS & Zone Routes** (`POST /api/proxy/check-dns` / `GET /api/proxy/zones/:zoneId/routes`):
   - Checks whether a proxied DNS record exists for `publicHostname` and whether an existing Worker Route conflicts (`409 ROUTE_CONFLICT` unless `allowTakeoverExistingRoute` is confirmed).
   - Enable **Auto-Create Proxied DNS Record** if no record exists yet.

## Step 3: Select Secondary Account & Upstream Worker

1. Pick the **Secondary Cloudflare Account**.
2. Select the **Secondary Worker Script** (`GET /api/proxy/accounts/:accountId/workers`).
3. Check the `workers.dev` status:
   - By default, ClareOS routes to the secondary Worker's `https://<script>.<subdomain>.workers.dev` URL.
   - If `workers.dev` is disabled for that script, click **Enable `workers.dev` Subdomain** (`POST /api/proxy/enable-workers-dev`) right inside the wizard.
   - *(Optional Advanced)* To route to an explicit custom HTTPS endpoint instead of `*.workers.dev`, check **Allow Custom HTTPS Origin** and supply a public `https://` URL (SSRF validation still blocks private/loopback IPs and non-HTTPS ports).

## Step 4: Configure Header & Gateway Security Policies

Choose only the protections each exposed Worker needs:

- **Header Policy**:
  - **Forward `Authorization` Header**: Keep OFF unless the upstream Worker validates bearer credentials itself (prevents leaking ClareOS gateway credentials unnecessarily).
  - **Forward `Cookie` Header**: Keep OFF unless the upstream application relies on cookies.
  - **Add `X-Forwarded-Host`**: Adds original client hostname metadata.
- **Gateway Policy (`gatewayPolicy`)**:
  - **Rate Limit (req/min)**: `1–10000` (Note: the browser form input permits up to `100000`, while backend Zod validation caps `rateLimitPerMinute` at `10000` — keep values `<= 10000`). Toggle **Strict Rate Limit** to fail closed (`503`) if limiter storage is unavailable.
  - **Require API Key (`requireApiKey`)**: Supply a custom key or leave blank to auto-generate one (stored hashed; checked via `X-API-Key` header).
  - **Require JWT (`requireJwt`)**: Enforce HS256 JWT validation using `jwtSecret`, optional `jwtIssuer`, and `jwtAudience`.
  - **CORS (`corsEnabled` + `corsAllowOrigin`)**: Exact origin or `*` (never combine `*` with credentials).
  - **IP Allowlist (`ipAllowlist`)**: Up to 50 IPv4/IPv6 CIDR or exact IP entries.

## Step 5: Confirm Remote Changes & Deploy

1. Check the **Confirm Remote Deployment** box (`confirmRemoteChanges: true` is enforced by the API).
2. Click **Deploy Proxy Mapping** (`POST /api/proxy/mappings`).
   - ClareOS persists the mapping and deploys `clareos-proxy` + the Zone Route onto your Primary Cloudflare Account.

## Step 6: Test & Verify Health

1. Switch to the **Mappings** tab, click **Test Upstream** (`POST /api/proxy/mappings/:id/test`), and confirm `health_status: healthy` + response latency.
2. Inspect live request metadata and latency in the **Logs** tab (metadata only — headers, tokens, cookies, and bodies are never logged).

---

## Standalone Primary Proxy Hardening (Recommended for High Traffic)

Open **Proxy Deployment Config** (`GET /api/proxy/deployment-config`) to copy the standalone Primary Proxy Worker Wrangler bindings, which add **Durable Object `RATE_LIMITER_DO`** (`RateLimiterDO`) for strictly atomic distributed rate limiting and **`PROXY_KV`** for fast edge route lookups.

---

## Next Steps

- [Worker Proxy Management Guide](../user-guide/proxy-management.md)
- [Proxy Errors Troubleshooting](../troubleshooting/proxy-errors.md)
- [API & Proxy Gateway Configuration](../configuration/api-configuration.md)

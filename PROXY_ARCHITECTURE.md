# Centralized Worker Proxy Architecture

## Overview

ClareOS enables organizations to expose Cloudflare Workers deployed across multiple independent Secondary Cloudflare Accounts (`Account B`, `Account C`, `Account D`, ...) through custom hostnames managed inside a single Primary Cloudflare Account (`Account A`).

```text
Client
  │  https://api.sub.example.com/users?page=2
  ▼
Primary Cloudflare Account (Account A)
  ├── Proxied DNS Record (api.sub.example.com -> 192.0.2.1 [Proxied])
  ├── Wildcard Worker Route (*.sub.example.com/*)
  └── Primary Proxy Worker (clareos-proxy)
        │  1. Normalize Host header
        │  2. Resolve mapping (KV cache -> D1 -> PROXY_MAPPINGS_JSON binding)
        │  3. Validate HTTPS upstream & sanitize headers
        ▼
Secondary Cloudflare Account (Account B / C / D)
  └── Target Worker (https://api-worker.<subdomain>.workers.dev/users?page=2)
```

## Core Components

### 1. Primary Proxy Worker (`src/proxy-worker/`)
Deployed automatically to Account A via `buildPrimaryProxyWorkerModules()` (with `buildPrimaryProxyDeploymentManifest()` / `buildPrimaryProxyWranglerToml()` providing Durable Object bindings and SQLite migrations):
- `proxy-router.ts`: Main `fetch()` handler supporting `GET, POST, PUT, PATCH, DELETE, OPTIONS, HEAD`, request streaming, timeouts, correlation IDs (`X-Correlation-ID`), and structured metadata logging.
- `gateway-policy.ts` & `RateLimiterDurableObject`: Enforces API keys, HS256 JWTs, IP allowlists, CORS, and serialized per-minute rate limits via `RATE_LIMITER_DO` with rollover pruning and `alarm()` cleanup of expired `b:<bucket>` entries. Production/strict mode refuses non-atomic KV fallback (`503 RATE_LIMIT_STRICT_DO_REQUIRED`).
- `hostname-resolver.ts`: Resolves incoming `Host` against KV (`proxy:host:<hostname>`), D1 (`worker_proxy_mappings`), and the static `PROXY_MAPPINGS_JSON` Worker plain-text binding generated during sync.
- `proxy-config.ts`: Hostname syntax validation, upstream URL validation (`https://` only, verified `*.workers.dev` default with explicit opt-in required for custom public HTTPS origins), and private/loopback/link-local IP + DoH DNS validation.
- `proxy-headers.ts`: Strips hop-by-hop headers, strips `Authorization`, `Cookie`, and `Set-Cookie` by default unless explicitly enabled per mapping, strips untrusted `X-Forwarded-*` headers, sets sanitized `X-Forwarded-Host` and `X-Forwarded-Proto`, and never copies the public `Host` header blindly onto the upstream request.
- `upstream-fetch.ts`: Executes outbound `fetch()` with `redirect: 'manual'` and an `AbortController` timeout (`15000ms`), cleanly distinguishing `504` timeouts from `502` upstream connectivity failures.

### 2. Wildcard Worker Routes vs. Custom Domains
- **Wildcard Worker Routes (Supported)**: Routes such as `*.sub.example.com/*` match any subdomain under `sub.example.com` and forward requests to the shared `clareos-proxy` script in Account A. Multiple secondary accounts and hostnames share a single Cloudflare Worker Route.
- **Custom Domains (Not Wildcard-Capable)**: Cloudflare Workers Custom Domains require individual hostnames and do not accept wildcards. ClareOS uses Zone Worker Routes for wildcard multi-tenant routing.
- **DNS Prerequisite**: Worker Routes do not create DNS records automatically. Traffic only reaches Cloudflare's edge when a proxied (`orange-cloud`) A, AAAA, or CNAME DNS record exists in the Primary Zone.

### 3. Operation State Machine & Persistence (`migrations/0002_worker_proxy.sql`, `0003_proxy_operations_and_metrics.sql`)
- `worker_proxy_mappings`: Tracks primary account/zone, route pattern, Cloudflare route ID, secondary account/script, verified upstream URL, header policy, mapping status (`active` / `disabled` / `error`), operation status (`Draft`, `Validating`, `Deploying Proxy`, `Configuring Route`, `Configuring DNS`, `Verifying`, `Active`, `Failed`, `Disabled`), and health check summary.
- `worker_proxy_routes`: Tracks managed zone Worker Routes so shared routes are preserved if one mapping is deleted while siblings remain.
- `worker_proxy_operations`: Records step-by-step execution history and created Cloudflare resource IDs for retries and auditing.
- `worker_proxy_health_checks`: Stores historical upstream probe and end-to-end simulation results.
- `worker_proxy_logs`: Stores metadata-only proxy logs (request ID, timestamp, public hostname, method, path, upstream hostname, status, latency, error category).

### 4. Logs & Observability Boundary
- **Application-Level Proxy Metrics & Logs**: Recorded directly into D1 (`worker_proxy_logs`) when requests flow through the Worker Proxy router or embedded `/_proxy-gateway/*` simulator, powering per-hostname and per-upstream metrics.
- **Cloudflare Edge Runtime Logs**: For live edge invocations hitting `*.sub.example.com` directly in Account A outside the control-plane simulator, attach `wrangler tail clareos-proxy` or configure Cloudflare Workers Logpush in Account A.

# Worker Proxy REST API Reference

All endpoints require an authenticated session (`Authorization: Bearer <token>`) and are strictly scoped to the authenticated user's `organizationId`. Mutation endpoints require `developer` or higher (`org_admin` for direct route deletion); `viewer` users receive `403 Forbidden`.

## Endpoints

### Overview & Discovery
- `GET /api/proxy/overview` — Returns proxy KPIs (`totalMappings`, `activeMappings`, `disabledMappings`, `errorMappings`, `healthyMappings`, `unhealthyMappings`, `activeWildcardRoutes`, `totalRequests`, `successfulRequests`, `failedRequests`, `avgLatencyMs`, `upstreamErrorRate`), `recentErrors`, and `recentOperations`.
- `GET /api/proxy/upstreams` — Lists synchronized Worker inventory items and verified `workers.dev` URLs across connected accounts.
- `GET /api/proxy/accounts/:accountId/workers` — Lists Workers in a Secondary account directly from Cloudflare API v4 along with `workers.dev` enablement status and verified URLs.
- `GET /api/proxy/accounts/:accountId/workers/:scriptName/url` — Inspects a specific Secondary Worker's `workers.dev` URL.
- `POST /api/proxy/accounts/:accountId/workers/:scriptName/enable-subdomain` — Enables the `workers.dev` route on a Secondary Worker.

### Primary Zones, Routes & DNS
- `GET /api/proxy/accounts/:accountId/zones` — Lists Cloudflare zones available in the Primary Account.
- `GET /api/proxy/accounts/:accountId/zones/:zoneId/routes` — Lists Cloudflare Worker Routes, custom domains, and dependent mapping counts for a Primary Zone.
- `GET /api/proxy/accounts/:accountId/zones/:zoneId/dns-check?hostname=...` — Checks whether a proxied DNS record exists for a hostname in the Primary Zone.
- `POST /api/proxy/accounts/:accountId/zones/:zoneId/dns-records` — Creates a proxied DNS record (`A`, `AAAA`, or `CNAME`) in the Primary Zone (requires `Zone:DNS:Edit` on token).
- `GET /api/proxy/routes` — Lists managed wildcard Worker Routes with `dependent_mappings_count`.
- `POST /api/proxy/routes` — Creates or registers a Worker Route in a Primary Zone.
- `DELETE /api/proxy/routes/:id` — Deletes an unused Worker Route (`409 Conflict` if any mappings still depend on it; requires `org_admin`).
- `DELETE /api/proxy/accounts/:accountId/zones/:zoneId/routes/:routeId` — Direct Cloudflare route removal with the same `409 Conflict` dependency protection.

### Proxy Mappings & Lifecycle
- `GET /api/proxy/mappings` — Lists proxy mappings (supports `?status=` and `?search=`).
- `GET /api/proxy/mappings/:id` — Returns full mapping details, `operations` history, `healthChecks` history, and per-mapping request `metrics`.
- `POST /api/proxy/mappings` — Validates accounts, zone, `workers.dev`/HTTPS origin, deploys Primary Proxy Worker, creates/reuses wildcard route, optionally creates DNS record, and runs initial verification. Requires `confirmRemoteChanges: true`.
- `PATCH /api/proxy/mappings/:id` — Updates `publicHostname`, `secondaryCloudflareAccountId`, `secondaryWorkerScriptName`, `upstreamWorkerUrl`, `healthCheckPath`, `headerPolicy`, or `status`, and re-syncs the Primary Proxy Worker.
- `POST /api/proxy/mappings/:id/enable` — Enables a disabled mapping and syncs KV/Proxy Worker.
- `POST /api/proxy/mappings/:id/disable` — Disables a mapping (`503` on public traffic) without affecting sibling mappings on the same wildcard route.
- `POST /api/proxy/mappings/:id/retry` — Retries a failed proxy mapping setup operation.
- `POST /api/proxy/mappings/:id/test` — Executes an upstream probe or end-to-end simulated proxy forward (`testE2EForward: true`), rate-limited to 20/min per mapping, and appends to `worker_proxy_health_checks`.
- `DELETE /api/proxy/mappings/:id?deleteUnusedRoute=true` — Deletes a mapping, preserves shared wildcard routes when siblings remain, and removes the Cloudflare route only when 0 dependents remain.

### Logs & Simulator
- `GET /api/proxy/logs` — Returns metadata-only request logs (`correlation_id`, `public_hostname`, `http_method`, `request_path`, `upstream_hostname`, `response_status`, `latency_ms`, `error_category`) plus `metricsByHostname` and `metricsByUpstream`.
- `ALL /_proxy-gateway/*` — Authenticated control-plane proxy simulation route (`X-Proxy-Target-Host` header or `?host=`) for live testing inside ClareOS.

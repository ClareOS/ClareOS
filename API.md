# REST API Reference

All authenticated routes require either a valid `wm_session` HTTP-only cookie (with `X-CSRF-Token` on mutations) or `Authorization: Bearer <sessionToken>`. Every route enforces organization isolation and role permissions.

## Authentication & Team

| Method | Endpoint | Role | Description |
| --- | --- | --- | --- |
| `POST` | `/api/auth/register` | Public | Register user + create organization (`super_admin`) |
| `POST` | `/api/auth/login` | Public | Authenticate with email + Argon2id password |
| `POST` | `/api/auth/logout` | Auth | Revoke active session and clear cookie |
| `GET` | `/api/auth/me` | Auth | Get current user, org, role, and CSRF token |
| `POST` | `/api/auth/forgot-password` | Public | Request expiring password reset token |
| `POST` | `/api/auth/reset-password` | Public | Complete password reset and revoke sessions |
| `GET` | `/api/team/members` | Auth | List organization members |
| `POST` | `/api/team/members` | `org_admin` | Add member with assigned role |
| `PATCH` | `/api/team/members/:id` | `org_admin` | Update member role |
| `DELETE` | `/api/team/members/:id` | `org_admin` | Remove member |

## Cloudflare Accounts

| Method | Endpoint | Role | Description |
| --- | --- | --- | --- |
| `GET` | `/api/accounts` | Auth | Search, filter, sort, paginate connected accounts |
| `POST` | `/api/accounts/token` | `developer` | Validate API token + permissions, encrypt, and sync |
| `GET` | `/api/accounts/oauth/config` | Auth | Inspect OAuth configuration status and redirect URI |
| `POST` | `/api/accounts/oauth/start` | `developer` | Generate state + PKCE URL for Cloudflare OAuth |
| `GET` | `/api/accounts/oauth/callback` | Public | Verify state/PKCE, exchange code, connect accounts |
| `GET` | `/api/accounts/:id` | Auth | Get sanitized account metadata |
| `POST` | `/api/accounts/:id/test` | `developer` | Live test account token and permissions |
| `POST` | `/api/accounts/:id/sync` | `developer` | Synchronize Worker inventory for account |
| `PATCH` | `/api/accounts/:id` | `developer` | Rename account or rotate encrypted API token |
| `DELETE` | `/api/accounts/:id` | `org_admin` | Revoke OAuth if applicable and disconnect account |

## Workers Inventory

| Method | Endpoint | Role | Description |
| --- | --- | --- | --- |
| `GET` | `/api/workers` | Auth | List synchronized Workers across accounts |
| `GET` | `/api/workers/:id` | Auth | Get Worker inventory details |
| `POST` | `/api/workers/sync` | `developer` | Sync all connected or selected accounts |

## Worker Projects & Source Packages

| Method | Endpoint | Role | Description |
| --- | --- | --- | --- |
| `GET` | `/api/projects` | Auth | List organization Worker projects |
| `POST` | `/api/projects` | `developer` | Create Worker project with starter module |
| `GET` | `/api/projects/:id` | Auth | Get project, files, and redacted bindings |
| `PATCH` | `/api/projects/:id` | `developer` | Update main module, compatibility date/flags |
| `DELETE` | `/api/projects/:id` | `org_admin` | Delete Worker project |
| `GET` | `/api/projects/:id/files` | Auth | List project modules |
| `POST` | `/api/projects/:id/files` | `developer` | Upsert file JSON or upload `.zip` archive |
| `DELETE` | `/api/projects/:id/files/:fileId` | `developer` | Delete project module |
| `POST` | `/api/projects/:id/validate` | Auth | Validate source files and entry module |
| `POST` | `/api/projects/:id/revisions` | `developer` | Create immutable R2 source snapshot |
| `POST` | `/api/projects/:id/bindings` | `developer` | Save env var, encrypted secret, or resource binding |
| `DELETE` | `/api/projects/:id/bindings/:bindingId` | `developer` | Delete binding |

## Bulk Deployments & Rollbacks

| Method | Endpoint | Role | Description |
| --- | --- | --- | --- |
| `POST` | `/api/deployments` | `developer` | Create bulk/single deployment batch & enqueue jobs |
| `GET` | `/api/deployments` | Auth | List deployment batches and per-account jobs |
| `GET` | `/api/deployments/:id` | Auth | Get job status, attempts, and logs |
| `POST` | `/api/deployments/:id/retry` | `developer` | Retry a failed or cancelled deployment job |
| `POST` | `/api/deployments/:id/cancel` | `developer` | Cancel a queued/draft/retrying job |
| `GET` | `/api/deployments/:id/logs` | Auth | Retrieve per-account execution logs |
| `GET` | `/api/deployments/batches/:batchId/export` | Auth | Export batch report (`format=csv` or `json`) |
| `GET` | `/api/projects/:id/versions` | Auth | List R2 snapshots & account deployed versions |
| `POST` | `/api/projects/:id/rollback` | `developer` | Roll back selected accounts to R2 snapshot |

## Monitoring

| Method | Endpoint | Role | Description |
| --- | --- | --- | --- |
| `GET` | `/api/monitoring/overview` | Auth | Live account, Worker, and deployment KPIs |
| `GET` | `/api/monitoring/activity` | Auth | Audit logs, deployment errors, sync failures, queue attempts |

## Centralized Worker Proxy

| Method | Endpoint | Role | Description |
| --- | --- | --- | --- |
| `GET` | `/api/proxy/overview` | Auth | Proxy KPIs (active mappings, upstream health, wildcard routes, recent errors) |
| `GET` | `/api/proxy/accounts/:accountId/zones` | Auth | List Cloudflare zones for a connected Primary Account |
| `GET` | `/api/proxy/accounts/:accountId/zones/:zoneId/routes` | Auth | List Worker Routes and Custom Domains in a Primary Zone |
| `DELETE` | `/api/proxy/accounts/:accountId/zones/:zoneId/routes/:routeId` | `org_admin` | Delete an unused Zone Worker Route (blocked if active mappings depend on it) |
| `GET` | `/api/proxy/accounts/:accountId/workers/:scriptName/url` | Auth | Inspect verified `workers.dev` subdomain & enablement status |
| `POST` | `/api/proxy/accounts/:accountId/workers/:scriptName/enable-subdomain` | `developer` | Enable `workers.dev` route on Secondary Worker |
| `GET` | `/api/proxy/mappings` | Auth | List organization hostname-to-Worker proxy mappings |
| `POST` | `/api/proxy/mappings` | `developer` | Deploy/update Primary Proxy Worker, create/reuse wildcard Worker Route, validate upstream, and save mapping |
| `PATCH` | `/api/proxy/mappings/:id` | `developer` | Update mapping status (enable/disable), upstream URL, health check path, or header forwarding policy |
| `POST` | `/api/proxy/mappings/:id/test` | `developer` | Run upstream health check or end-to-end simulated proxy forwarding test |
| `DELETE` | `/api/proxy/mappings/:id` | `developer` | Delete proxy mapping (preserves shared wildcard Worker Routes when other mappings still depend on them) |
| `GET` | `/api/proxy/logs` | Auth | Query sanitized metadata-only proxy request logs |
| `ALL` | `/_proxy-gateway/*` | Auth | Embedded gateway endpoint to test live proxy forwarding against registered hostnames |

# Troubleshooting: Cloudflare API & Account Errors

Resolve token permission denials, expired credentials, OAuth callback errors, and resource access failures against Cloudflare.

> **Offline Verification Note**: Live calls to Cloudflare APIs (`api.cloudflare.com`) cannot be tested in this offline workspace (`UNVERIFIED` locally).

---

## Required Cloudflare API Token Permissions

Most Cloudflare API failures (`HTTP 401` / `403` `Authentication error` / `Unable to authenticate request` from Cloudflare) come from missing scopes on a custom API Token. Verify your token includes every permission needed for the features you use:

| ClareOS Feature | Required Cloudflare Token Scope | Access Level |
| :--- | :--- | :--- |
| Connect & Verify Account | `Account Settings` | Read |
| Sync & List Workers | `Workers Scripts` | Read |
| Deploy, Canary, Delete Workers | `Workers Scripts` | Edit |
| R2 Buckets & Object Browser | `Workers R2 Storage` | Edit (Read for list only) |
| KV Namespaces & Key Browser | `Workers KV Storage` | Edit (Read for list only) |
| D1 Databases & SQL Console | `D1` | Edit (Read for list only) |
| Queues | `Queues` | Edit |
| Worker Proxy Zone & Routes | `Zone`, `Workers Routes`, `DNS` | `Zone: Read`, `Workers Routes: Edit`, `DNS: Edit` |
| GraphQL Edge Analytics | `Account Analytics` | Read |
| Live Tail Sessions | `Workers Tail` | Read |

---

## Account Health Badges (`Token Expired` / `Verify Needed`)

- **Token Expired (`expired`)**: The token's `expires_on` timestamp passed or Cloudflare returned an invalid-token error during verification/sync.
  - **Fix**: Generate a fresh scoped token in Cloudflare and use **Cloudflare Accounts -> Rotate Token** (`POST /api/accounts/:id/rotate-token`).
- **Expires <24h (`expiring_soon`)**: ClareOS detected the token expires within 24 hours and raises both a Workspace Notification and an `account.token_expiring` webhook alert (if subscribed). Rotate proactively to avoid failed scheduled syncs or deployments.
- **OAuth Token Revoked**: If connected via Cloudflare OAuth 2.0 (`CLOUDFLARE_OAUTH_*`), refresh failures (`invalid_grant`) mark the account `error` / `expired`. Re-authorize via **Connect Account -> Cloudflare OAuth**.

---

## D1, R2 & KV Operation Errors (`src/worker/routes/resources.ts`)

### `R2 bucket name invalid`
- Bucket names must be `3–63` characters matching `^[a-z0-9][a-z0-9-]{1,61}[a-z0-9]$` (lowercase letters, digits, hyphens; no uppercase, underscores, or dots).

### `KV TTL must be >= 60 seconds`
- Cloudflare Workers KV rejects positive `expirationTtl` values below `60` seconds. Leave TTL empty for non-expiring keys, or set `>= 60`.

### `D1 SQL Console: Only one statement permitted / max 50000 chars`
- Execute one SQL statement per query in the D1 Console, or use schema migrations (`wrangler d1 migrations apply`) for multi-statement DDL changes.

### `Blocked Upload Extension / Content Mismatch` on R2
- ClareOS blocks `.exe`, `.dll`, `.bat`, `.sh`, `.ps1`, `.jar`, etc., and validates file magic bytes for `.png`, `.jpg`, `.gif`, `.webp`, `.pdf`, `.wasm`, `.zip`, `.json`, as well as active HTML/SVG masquerading under non-HTML extensions.

---

## Cloudflare OAuth Setup Failures (Domain B)

- **`redirect_uri_mismatch`**: Check that `<APP_URL>/api/accounts/oauth/callback` matches the exact Redirect URI registered in your Cloudflare OAuth App (and ensure `APP_URL` has no trailing slash).
- **`Cloudflare OAuth is not configured`**: Ensure both `CLOUDFLARE_OAUTH_CLIENT_ID` and `CLOUDFLARE_OAUTH_CLIENT_SECRET` are set in `.env` or Worker Secrets (`npx wrangler secret put`).

---

## Related Guides

- [Connect a Cloudflare Account Tutorial](../tutorials/connect-cloudflare.md)
- [Configure Resources Tutorial](../tutorials/configure-resources.md)
- [Complete Settings Reference](../configuration/complete-settings-reference.md)

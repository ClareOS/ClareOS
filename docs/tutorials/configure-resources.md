# Tutorial: Configure Resources (D1, R2, KV)

This tutorial walks through provisioning D1 databases, R2 object buckets, and KV namespaces on a connected Cloudflare account, inspecting or modifying live data, and binding resources directly to your Worker Projects.

> **Offline Verification Note**: Resource provisioning and browsing endpoints (`src/worker/routes/resources.ts`) proxy live requests to Cloudflare's REST API (`api.cloudflare.com`). Live Cloudflare calls remain **UNVERIFIED** offline in this sandbox.

---

## Prerequisites

- At least one **Connected** Cloudflare account with `D1: Edit`, `Workers R2 Storage: Edit`, `Workers KV Storage: Edit`, and/or `Queues: Edit` API Token scopes.
- Permissions: `resources.read` to view; `resources.write` to create resources, query D1, write KV keys, or upload R2 objects (`developer`, `org_admin`, `super_admin`); `resources.destructive` to drop databases/buckets/namespaces or delete keys/objects.

---

## Step 1: Select Your Account & Inspect Existing Resources

1. Open **Data & Domains -> Resources (D1/R2/KV)** (`ResourcesView`).
2. Select a connected Cloudflare account from the top dropdown (`GET /api/resources?accountId=...`).
3. Browse the tabs:
   - **D1 Databases**
   - **R2 Buckets**
   - **KV Namespaces**
   - **Queues**
   - **Durable Objects** (lists namespaces discovered in the account)
   - **Domains & Routes** (inspects zone Worker Routes)

---

## Step 2: Create a Resource & Bind It to a Project

1. On the **D1**, **R2**, **KV**, or **Queues** tab, click **Create**.
2. Enter the resource name:
   - **R2 Bucket Names**: Must match `^[a-z0-9][a-z0-9-]{1,61}[a-z0-9]$` (lowercase letters, digits, hyphens; `3–63` chars).
   - **D1 / KV / Queue**: `1–64` characters.
3. Once created, click **Bind to Project** (`POST /api/resources/bind`):
   - Choose your **Project**, target **Environment** (default `production`), and **Binding Variable Name** (e.g., `DB`, `ASSETS_BUCKET`, `CACHE_KV`, `EVENTS_QUEUE`).
   - ClareOS adds the binding to `project_bindings` so future deployments wire it automatically onto Cloudflare.

---

## Step 3: Run SQL Queries in the D1 Console

1. On **D1 Databases**, click **Open SQL Console** on a database.
2. Inspect schema tables (`SELECT name, type FROM sqlite_master WHERE type='table' ORDER BY name;`).
3. Enter your SQL statement (single statement, max `50,000` characters) or use the **AI SQL Draft** helper (`POST /api/ai/generate-sql`) to draft safe queries from plain English, then review carefully before running (`POST /api/resources/d1/:databaseId/query`).

> **Warning**: The D1 SQL Console executes directly against the selected Cloudflare D1 database. Double-check `WHERE` clauses before executing `UPDATE` or `DELETE` statements.

---

## Step 4: Write KV Keys & Upload R2 Objects Safely

### Writing KV Keys
1. Open a KV namespace, enter a key name (`max 512` chars) and string value (`max 256 KB`).
2. Optional TTL: If you set an expiration TTL, Cloudflare requires a **minimum of `60` seconds** (`expirationTtl >= 60`).

### Uploading R2 Objects
1. Open an R2 bucket (`POST /api/resources/r2/:bucketName/objects`).
2. Keys (`max 1024` chars) must not contain path traversal segments (`..`), control characters, backslashes, or blocked executable extensions (`.exe`, `.dll`, `.bat`, `.sh`, `.ps1`, `.jar`, etc.).
3. Maximum upload size in ClareOS R2 browser: **10 MB** (`MAX_UPLOAD_BYTES`). Magic bytes and MIME types (`.png`, `.jpg`, `.gif`, `.webp`, `.pdf`, `.wasm`, `.zip`, `.json`) are validated automatically.

---

## Next Steps

- [Manage Worker Secrets & Bindings](./manage-secrets.md)
- [Resources Reference](../user-guide/resources.md)
- [Cloudflare API Errors Troubleshooting](../troubleshooting/cloudflare-errors.md)

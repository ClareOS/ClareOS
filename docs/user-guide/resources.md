# Resources (D1, R2, KV, Queues, Domains)

Under **Data & Domains → Resources (D1/R2/KV)**, ClareOS connects directly to a selected Cloudflare account so you can inspect, create, delete, browse data in, and bind Cloudflare storage and messaging resources to your Worker Projects.

---

## 1. Account Scope & Permissions

- Select any **connected** Cloudflare account from the top-right account selector in the Resources view (defaults to your organization's default account, or the first connected account).
- **Read (`resources.read`)**: Required to list resources, inspect D1 schemas, run read-only SQL queries, browse KV keys/values, and list/download R2 objects.
- **Write (`resources.write`)**: Required to create D1/R2/KV/Queues, bind resources to projects, run write/multi-statement D1 SQL, upload/delete R2 objects, and write/delete KV entries.
- **Destructive (`resources.destructive`)**: Required to delete an entire D1 database, R2 bucket, KV namespace, or Queue.

---

## 2. Managing Each Resource Type

### D1 Databases & SQL Console
- **Create D1 Database**: Name (`2–64` chars, `[a-zA-Z0-9_-]+`) + optional `primaryLocationHint`.
- **Schema Explorer & SQL Console**: Click a database to inspect `sqlite_master` tables/views/indexes (`GET /api/resources/:accountId/d1/:databaseId/tables`) and run SQL (`max 32,000` chars, optional up to `100` bound parameters).
- **Read-Only vs. Write SQL Guard**: `SELECT`, `EXPLAIN`, single `WITH`, and read-only `PRAGMA` statements without `=` execute under `resources.read`. Multi-statement SQL or mutations (`INSERT`, `UPDATE`, `DELETE`, `DROP`, `ALTER`, `CREATE`, `ATTACH`, etc.) require `resources.write` + email verification policy clearance and are audit logged (`resource.d1.query_write`).
- **AI SQL Assist**: When `GEMINI_API_KEY` is configured and you have `ai.use`, describe a query in plain English to draft SQLite/D1 SQL (`POST /api/ai/sql-assist`).

### R2 Object Storage & Object Browser
- **Create R2 Bucket**: Name (`3–63` chars, lowercase `[a-z0-9-]+`) + optional `locationHint`.
- **Upload Limits & Safety (`src/worker/security.ts`)**:
  - Multipart file upload limit: `10 MB` (`MAX_UPLOAD_BYTES`).
  - Inline JSON text upload limit: `5 MB` (no null bytes).
  - R2 object keys: `1–1024` chars, no control characters, backslashes, or `.`/`..` traversal segments.
  - **Blocked executable/script extensions**: `.exe`, `.dll`, `.bat`, `.cmd`, `.com`, `.msi`, `.msp`, `.scr`, `.pif`, `.cpl`, `.hta`, `.vbs`, `.vbe`, `.wsf`, `.wsh`, `.ps1`, `.psm1`, `.sh`, `.bash`, `.app`, `.dmg`, `.pkg`, `.deb`, `.rpm`, `.jar`.
  - **Magic-byte & MIME checks**: `.png`, `.jpg`/`.jpeg`, `.gif`, `.webp`, `.pdf`, `.wasm`, `.zip`, and `.json` files are verified against binary/JSON headers; active HTML/SVG markup masquerading under non-HTML extensions is blocked.
- **Downloads**: Objects download with `Content-Security-Policy: sandbox`, `X-Content-Type-Options: nosniff`, and `Cache-Control: no-store`.

### KV Namespaces & Key-Value Browser
- **Create KV Namespace**: Title (`2–64` chars).
- **Read/Write Entries**: Keys (`1–512` chars), values up to `1 MB`, optional `expirationTtl` (minimum `60` seconds per Cloudflare KV requirements). Lists return up to `100` keys per page with prefix filter.

### Queues, Durable Objects & Domains Workspace
- **Queues**: Create (`2–63` chars, `[a-z0-9-]+`) or delete Queues, or bind them as producer bindings to Worker projects.
- **Durable Objects**: Inspect existing Durable Object namespaces.
- **Domains & DNS Management (`Data & Domains → Domains & DNS`)**:
  - **Multi-Account Zone Discovery & Activation**: List zones across connected Cloudflare accounts (`GET /api/domains`), add a Cloudflare DNS zone (`POST /api/domains` — domains remain registered at your external registrar), inspect nameservers and SSL certificate status (`GET /api/domains/:accountId/zones/:zoneId`), and trigger activation verification (`POST /api/domains/:accountId/zones/:zoneId/verify`).
  - **DNS Records**: Full CRUD for `A`, `AAAA`, `CNAME`, `MX`, `TXT`, `NS`, `SRV`, and `CAA` records (`/api/dns/:accountId/zones/:zoneId/records`), Automatic (`1`) or numeric TTL, Cloudflare Proxy toggle restricted to `A`/`AAAA`/`CNAME`, CNAME/duplicate conflict checks (`409`), destructive confirmation (`confirm: true`), and BIND zone export/import.
  - **Safe Domain Connection Wizard**: Plan (`/api/domains/wizard/plan`) and apply (`/api/domains/wizard/apply`) connections to a ClareOS application (`custom_domain`, path-based `worker_route`, or `cname_workers_dev`), an SSRF-checked external origin, or DNS management only — with explicit conflict review and zero placeholder IPs (`192.0.2.1` / `100::`).
  - **Website Destinations & Domain Health Diagnostics**: Attach custom domains or Worker Routes (`/api/domains/mappings`), safely clean up removed mappings (`DELETE /api/domains/mappings/:mappingId`), and run multi-stage diagnostics (`POST /api/domains/:accountId/zones/:zoneId/diagnostics`) distinguishing DNS configuration, Cloudflare routing, origin reachability, and public HTTPS availability without masking unavailable checks as healthy.

---

## 3. Binding to Projects, Guided Provisioning & Safe Detach

- For D1, R2, KV, or Queues, click **Bind to Project** (`POST /api/resources/:accountId/bind`), choose the target Project, environment (`production`, etc.), and JavaScript binding identifier (`^[A-Za-z_][A-Za-z0-9_]*$`, e.g., `DB`, `CACHE`, `UPLOADS`). ClareOS saves an account-scoped binding directly on that Project.
- Inside **Worker Projects → Bindings & Provisioning**, you can also discover existing account resources, diagnose unlinked or missing bindings, run an idempotent provisioning plan with `confirm: true` and Cloudflare read-after-write verification, attach Queue consumers (`POST /api/wrangler/projects/:projectId/queues/consumer`), or safely detach bindings without deleting remote Cloudflare infrastructure.

---

## Related Documentation

- [Tutorial: Configure Resources (D1, R2, KV)](../tutorials/configure-resources.md)
- [AI Features](./ai-features.md)
- [Troubleshooting Cloudflare API Errors](../troubleshooting/cloudflare-errors.md)

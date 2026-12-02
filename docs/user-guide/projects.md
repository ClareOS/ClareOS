# Projects & Multi-Module Editor

A **Project** in ClareOS is a multi-module Cloudflare Worker workspace stored in D1 (`worker_projects`, `project_files`) and R2 (`SOURCE_BUCKET`), complete with environment-specific bindings, secrets, and immutable revisions.

---

## 1. Supported Project Files & Upload Limits

The **Projects** view includes an embedded **CodeMirror 6** editor with syntax highlighting for JavaScript, TypeScript, JSON, HTML, CSS, and SQL.

### Security & Validation Limits (`src/worker/security.ts`)
- **Permitted file extensions**: `.js`, `.mjs`, `.cjs`, `.ts`, `.mts`, `.jsx`, `.tsx`, `.json`, `.jsonc`, `.txt`, `.html`, `.css`, `.sql`, `.wasm`, `.toml`.
- **Path sanitization (`sanitizeModulePath`)**: Rejects null bytes, backslashes, leading `/`, Windows drive letters (`C:`), `.` or `..` traversal segments (Zip Slip protection), and characters outside `[a-zA-Z0-9._-]`.
- **Single-file payload limit**: `2 MB` via editor JSON upsert (`upsertFileSchema`).
- **ZIP archive upload limit**: `10 MB` (`MAX_UPLOAD_BYTES`) total compressed/extracted size and max `300` file entries (`MAX_ZIP_ENTRIES`), validated against ZIP magic headers (`PK\x03\x04` etc.) and valid UTF-8 for text modules / WebAssembly magic header for `.wasm`.

---

## 2. Project Configuration Settings

Each project defines:
- **Name & Description**: Human-readable label (`2–100` chars) and auto-generated default `slug`.
- **Main Module**: Entrypoint module path (defaults to `src/index.ts`).
- **Compatibility Date**: Cloudflare Workers `YYYY-MM-DD` date (defaults to `2026-01-01`).
- **Compatibility Flags**: Array of Cloudflare runtime flags (e.g., `nodejs_compat`).
- **Observability Enabled**: Controls whether `observability: { enabled: true/false }` metadata is attached on upload.

---

## 3. Bindings & Write-Only Secrets

Under a Project's **Bindings & Secrets** panel, you configure runtime bindings per `environmentName` (default `production`) and optionally scoped to a specific `cloudflareAccountId` (or shared across all targets when `cloudflareAccountId` is unset):

| Binding Type | Purpose | Client Read Behavior |
| --- | --- | --- |
| `plain_text` | Non-sensitive environment variable (`vars`) | Plain value returned to authorized project readers |
| `secret_text` | Encrypted Worker secret (`ENCRYPTION_KEY` AES-256-GCM) | **Write-only** — `GET /api/projects/:id` returns `plain_value: null` and `isSecretConfigured: true` |
| `kv_namespace` | Cloudflare KV Namespace binding (`id`) | Shows binding name and resource ID |
| `r2_bucket` | Cloudflare R2 Bucket binding (`bucket_name`) | Shows binding name and bucket name |
| `d1` | Cloudflare D1 Database binding (`id`) | Shows binding name and database UUID |
| `durable_object_namespace` | Durable Object binding (`class_name`, optional `script_name`) | Shows metadata JSON |
| `service` | Worker-to-Worker Service Binding | Shows target service metadata |
| `queue` | Cloudflare Queue producer binding | Shows target queue metadata |

- Editing `secret_text` bindings requires the `projects.secrets` permission.
- Creating or editing `d1`, `r2_bucket`, or `kv_namespace` bindings requires **explicit remote approval** (`approved: true` in API / checkbox confirmation) so operators consciously authorize remote Cloudflare infrastructure references.

---

## 4. Wrangler Configuration Workspace (`wrangler.toml` & `wrangler.jsonc`)

Under **Wrangler Config** (`/api/wrangler/projects/:projectId/*`), ClareOS supports both **Guided Mode** (plain-language runtime, route, variable, and build/assets controls) and **Advanced TOML / JSONC Mode**:

- **Parse, Validate & Preview Diff**: Inspect `wrangler.toml` or `wrangler.jsonc` (`POST /api/wrangler/projects/:projectId/parse`), check developer and plain-language diagnostics (duplicate bindings, Durable Object class exports, Queue consumer bounds, secret-in-vars warnings, unsafe paths), and review line-by-line diffs before saving.
- **Round-Trip Preservation**: Unknown/custom keys (`triggers`, `placement`, `limits`, etc.) and JSONC comments are preserved across edits.
- **Saved vs. Deployed Tracking**: ClareOS explicitly distinguishes `saved_only`, `deployed`, and `drift` states with separate timestamps (`lastSavedAt` vs. `lastDeployedAt`) and never claims fields like `[routes]`, `[custom_domains]`, `[queues.consumers]`, or `[build]`/`[assets]` are automatically applied on raw script upload unless explicitly synced or built.
- **Generate & Sync**: Generate configuration from an existing project (`POST /api/wrangler/projects/:projectId/generate`) and optionally sync `wrangler.toml` or `wrangler.jsonc` back into project files.

---

## 5. Guided Resource Provisioning, Diagnostics & Safe Detach

Under **Bindings & Provisioning**:

- **Account Discovery & Binding Diagnostics**: Discover existing D1, KV, R2, Queues, Durable Objects, and Worker services on any connected account (`GET /api/wrangler/projects/:projectId/resources/discover`) and inspect binding status (`valid`, `unlinked`, `missing_resource`, `duplicate`, `warning`).
- **Provisioning Plan & Explicit Confirmation**: Preview a per-binding plan (`POST /api/wrangler/projects/:projectId/provisioning/plan`) choosing `use_existing`, `create_new`, or `skip` per resource, verify account token permissions, require `confirm: true` (`POST /api/wrangler/projects/:projectId/provisioning/execute`), and confirm newly created resources with Cloudflare read-after-write verification.
- **Safe Binding Detach**: Removing or detaching a binding (`DELETE /api/wrangler/projects/:projectId/bindings/:bindingId`) removes the project declaration only — underlying D1, KV, R2, or Queue resources in Cloudflare are **never** deleted here.
- **Queue Consumer Sync**: Explicitly attach a Worker script as a Queue consumer via `POST /api/wrangler/projects/:projectId/queues/consumer`.

---

## 6. Build Inspection & External Build Runner Lifecycle

Under **Build Lifecycle** (`/api/wrangler/projects/:projectId/builds*`):

- **Safe Manifest Inspection**: Parses `package.json`, lockfiles (`pnpm-lock.yaml`, `yarn.lock`, `bun.lock`, `package-lock.json`), `[build]`, and `[assets]` strictly as inert data without executing untrusted shell commands inside the ClareOS runtime.
- **External Runner Execution**: Configure an SSRF-validated HTTPS Build Runner Webhook or GitHub Actions `workflow_dispatch` runner with an AES-256-GCM write-only token, preview a build plan, require `confirm: true`, track persisted logs/status/cancellation, or honestly record `runner_unavailable` if no runner is configured.

---

## 7. Revisions & Source Validation

- Click **Validate** to verify the project has a valid main module present and passes structural checks before deploying.
- Saving commits or deploying creates an immutable snapshot in `project_revisions` + R2 (`orgs/<orgId>/projects/<projectId>/revisions/<rev>/`) that can be restored later in **Versions & Rollbacks**.

---

## Related Documentation

- [Tutorial: Create Your First Worker](../tutorials/create-first-worker.md)
- [Tutorial: Manage Worker Secrets](../tutorials/manage-secrets.md)
- [Deployments & Canary Rollouts](./deployments.md)

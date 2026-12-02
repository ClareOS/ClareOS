# Tutorial: Create Your First Worker Project

This tutorial walks through creating a Worker project in ClareOS, editing multi-module ES modules in CodeMirror, uploading `.zip` bundles safely, and configuring Cloudflare compatibility dates.

---

## Prerequisites

- Role with `projects.write` permission (`developer`, `org_admin`, or `super_admin`).
- Optional: Gemini API key (`GEMINI_API_KEY`) configured if you want to generate starter code via AI Studio Assistant inside the editor.

---

## Step 1: Create a Project

1. Open **Projects** (`ProjectsView`) in the sidebar.
2. Click **New Project** (`POST /api/projects`).
3. Enter the required settings:
   - **Project Name**: Human-readable name (e.g., `Edge Auth Gateway`).
   - **Slug / Script Name**: Lowercase alphanumeric and hyphens (`^[a-z0-9-]+$`, max 63 chars, e.g., `edge-auth-gateway`). This becomes the default Cloudflare Worker script name during deployment.
   - **Entrypoint (`main_module`)**: Default `src/index.ts` (or `src/index.js`).
   - **Compatibility Date**: Default `2025-01-01` (`YYYY-MM-DD`).
   - **Compatibility Flags**: Optional comma-separated Cloudflare flags such as `nodejs_compat`.
4. Click **Create Project**.

---

## Step 2: Edit Source Modules in CodeMirror

1. Select your new project in the left list to open the **Source Files** tab.
2. Click **`src/index.ts`** (or add another file via **New File**, e.g., `src/router.ts`, `config.json`, `schema.sql`, `index.html`).
   - **Allowed File Extensions**: `.js`, `.mjs`, `.cjs`, `.ts`, `.mts`, `.jsx`, `.tsx`, `.json`, `.txt`, `.html`, `.css`, `.sql`, `.wasm`, `.toml`.
3. Write a standard ES Module Worker:
   ```ts
   export default {
     async fetch(request: Request, env: Record<string, unknown>): Promise<Response> {
       const url = new URL(request.url);
       return Response.json({
         service: 'edge-auth-gateway',
         path: url.pathname,
         ok: true,
       });
     },
   };
   ```
4. Click **Save Files** (`PUT /api/projects/:id/files`).

---

## Step 3: Optional — Upload a `.zip` Bundle

If you build locally (or keep multi-file templates as an archive):
1. Switch to the **Upload ZIP** action on the project (`POST /api/projects/:id/upload-zip`).
2. Select your `.zip` package respecting ClareOS's archive limits (`src/worker/security.ts`):
   - **Maximum Archive / Uncompressed Size**: `10 MB` (`10,485,760` bytes).
   - **Maximum File Count**: `300` entries.
   - **Path Hygiene**: Relative paths only — absolute paths (`/etc/...`), Windows backslashes, `..` traversal segments (`Zip Slip`), null bytes, non-UTF-8 text files, and unsupported extensions are rejected with HTTP `400`/`413`.
3. Confirm the main module path matches a file inside the uploaded archive.

---

## Step 4: Inspect Validation & Snapshots

- Click **Validate** before deploying (`POST /api/projects/:id/validate`) to catch missing entrypoint files, syntax warnings, or malformed binding names early.
- Every deployment automatically archives a snapshot in `project_revisions` + R2 (`SOURCE_BUCKET`), or you can inspect revisions under **Versions & Rollbacks**.

---

## Next Steps

- [Manage Worker Secrets & Bindings](./manage-secrets.md)
- [Deploy a Worker Across Accounts](./deploy-worker.md)
- [Projects & Multi-Module Editor Reference](../user-guide/projects.md)

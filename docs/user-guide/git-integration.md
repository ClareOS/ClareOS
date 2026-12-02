# Git Import & Auto-Deploy Triggers

Under **Delivery & Traffic → Git Auto-Deploy** (`src/components/GitTriggersView.tsx` and `src/worker/routes/git.ts`), you can import Worker source code from GitHub repositories or configure HMAC-signed webhooks to auto-deploy Projects whenever matching branches receive pushes.

> **Important Domain Separation:** Social login via GitHub (`AUTH_GITHUB_*`) and GitHub repository/CI-CD integration (`GITHUB_INTEGRATION_*`) are intentionally separated in ClareOS so user identity SSO never automatically grants access to source repositories.

---

## 1. Importing a GitHub Repository Into a Project

Endpoint: `POST /api/git/import-repo` (requires `projects.write` and verified email policy clearance).

1. Open **Git Auto-Deploy** (or the import option for an existing Project).
2. Enter:
   - **Target Project**: The ClareOS Project to populate.
   - **Repository (`owner/repo`)**: Validated against `^[A-Za-z0-9_.-]+\/[A-Za-z0-9_.-]+$` (rejecting `.` or `..` segments).
   - **Branch / Tag / Ref**: Defaults to `main` (1–120 chars).
   - **Subdirectory (optional)**: Imports only files beneath a subfolder (e.g., `workers/api`), stripping the subdirectory prefix.
   - **GitHub Token (optional)**: Supply a GitHub PAT for private repositories (used strictly for that archive download request and stripped before cross-origin redirects).
3. ClareOS fetches `https://api.github.com/repos/<owner>/<repo>/zipball/<ref>` with strict SSRF & host allowlisting (`github.com`, `api.github.com`, `codeload.github.com`, `*.github.com`, `*.githubusercontent.com`), validates archive size (`<= 10 MB`) and ZIP magic bytes, skips `node_modules/` and `.git/`, and imports matching source files (`.ts`, `.tsx`, `.js`, `.mjs`, `.cjs`, `.json`, `.html`, `.css`, `.sql`, `.toml`) into R2 + D1.

---

## 2. Creating an Auto-Deploy Webhook Trigger

Endpoint: `POST /api/git/triggers` (requires `projects.write`).

Each trigger binds:
- **Project**: ClareOS Project to deploy when triggered.
- **Repository (`owner/repo`)**: Expected GitHub repository full name.
- **Branch Pattern**: E.g., `main`, `release/*`, or comma-separated branch patterns (defaults to `main`).
- **Target Environment**: E.g., `production`.
- **Deploy Mode**: `update-existing` (default) or `create-new`.
- **Target Accounts**: `1` to `200` connected Cloudflare accounts.
- **Script Name Override (optional)**: Override target Cloudflare script name (`^[a-z0-9-]+$`).
- **Webhook Secret**: Secret (`8–256` chars, or auto-generated) encrypted with AES-256-GCM at rest.

Once created, ClareOS gives you a unique **Webhook Receiver URL** (`/api/webhooks/git/<webhook_token>`) and your **Webhook Secret** (displayed once upon creation or rotation).

### Configuring GitHub
In your GitHub repository → **Settings → Webhooks → Add webhook**:
- **Payload URL**: `https://<YOUR_APP_URL>/api/webhooks/git/<webhook_token>`
- **Content type**: `application/json`
- **Secret**: The Webhook Secret from ClareOS
- **Events**: `Just the push event`

---

## 3. Security, Delivery Logs & Testing

- **Signature Verification**: Incoming `POST /api/webhooks/git/:token` requests (max `2 MB` body) are authenticated using constant-time **HMAC-SHA256** verification against `X-Hub-Signature-256`.
- **Test Dispatch**: Click **Test** (`POST /api/git/triggers/:id/test`) inside ClareOS to simulate a push deployment using the trigger's first branch and configured target accounts.
- **Rotate Secret / Pause / Delete**: Update via `PATCH /api/git/triggers/:id` (`enabled`, `rotateSecret: true`); deleting a trigger requires `org_admin` or `super_admin` (`requireRole('org_admin')`).
- **Alert Integration**: Successful webhook dispatches emit a `git.deploy_triggered` event to configured Alerting Webhooks.

---

## Related Documentation

- [Projects & Multi-Module Editor](./projects.md)
- [Deployments & Canary Rollouts](./deployments.md)
- [Environment Variables](../configuration/environment-variables.md)

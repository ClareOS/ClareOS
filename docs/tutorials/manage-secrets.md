# Tutorial: Manage Worker Secrets

This tutorial shows how to store encrypted Worker runtime secrets (`secret_text`) and plaintext configuration variables (`plain_text`) inside ClareOS projects and rotate them safely across environments and Cloudflare accounts.

---

## Prerequisites

- A Worker Project ([Create Your First Worker Project](./create-first-worker.md)).
- Role with `projects.secrets` (and `projects.write` for project bindings): `developer`, `org_admin`, or `super_admin`.

---

## `plain_text` vs. `secret_text` Variables

ClareOS distinguishes two environment variable types (`project_env_vars` in `src/worker/routes/projects.ts`):

| Variable Type | Stored in D1 As | Returned to Browser UI? | Use Case |
| :--- | :--- | :--- | :--- |
| `plain_text` | Plain string (`value_plain`) | Yes (visible to readers) | Non-sensitive flags: `LOG_LEVEL`, `PUBLIC_API_BASE`, `FEATURE_FLAG_X` |
| `secret_text` | AES-256-GCM ciphertext + IV (`value_encrypted`, `value_iv`) | **Never** (write-only; API returns `hasSecret: true`) | API keys, Stripe keys, webhook signing secrets, third-party tokens |

---

## Step 1: Add Environment Variables & Secrets

1. Open **Compute & Edge Code -> Projects** (`ProjectsView`).
2. Select your project and click the **Env & Secrets** tab.
3. Click **Add Variable / Secret**:
   - **Key Name**: Standard identifier (e.g., `STRIPE_SECRET_KEY`, `API_BASE_URL`).
   - **Type**: Select **`secret_text`** for sensitive credentials, or **`plain_text`** for public configuration.
   - **Environment**: Choose `production`, `staging`, or `default` (any alphanumeric/dash/underscore environment label).
   - **Scope**: Leave **All Accounts (Global)** or pick a **Specific Cloudflare Account** override so staging vs. production accounts receive distinct credentials even when deploying from one project!
   - **Value**: Enter the secret string.
4. Click **Save** (`PUT /api/projects/:id/env-vars`).

---

## Step 2: Deploy Secrets Safely

When you launch a bulk deployment (`DeploymentsView`), ClareOS:
1. Decrypts applicable `secret_text` values inside the Worker runtime strictly in memory (`decryptSecretWithEnv`).
2. Filters bindings by `environment_name` and optional `cloudflare_account_id` override (account-specific variables override global project defaults of the same key).
3. Sends them inside Cloudflare Worker script metadata bindings and redacts all secrets before recording audit logs, attempt errors, or UI responses.

---

## Step 3: Rotating a Secret Without Reading Old Values

Because `secret_text` is strictly **write-only**:
1. Open the project's **Env & Secrets** tab.
2. Locate the secret key (shown as `•••••• (Encrypted)` with no reveal button).
3. Enter the **new** secret value, save, and deploy the project across target accounts so Cloudflare replaces the runtime binding atomically.

---

## Security Best Practices

- Never store secrets inside `src/index.ts`, `wrangler.toml` `[vars]`, or `plain_text` entries.
- Back up your ClareOS master `ENCRYPTION_KEY` in a separate secrets manager so `project_env_vars` ciphertexts remain decryptable across infrastructure rebuilds (see [Backups & Disaster Recovery](../administration/backups-and-recovery.md)).

---

## Next Steps

- [Secrets & Credential Management Reference](../configuration/secrets.md)
- [Deploy a Worker Across Accounts](./deploy-worker.md)

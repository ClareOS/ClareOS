# Workers Inventory & Sync

The **Workers** view displays all Workers discovered across your connected Cloudflare accounts (`account_worker_inventory`) and keeps ClareOS in sync with changes made directly in the Cloudflare Dashboard or via Wrangler CLI.

---

## 1. Viewing & Filtering Workers

From **Compute & Edge Code → Workers**, you can:
- Filter by connected Cloudflare account, search by script name, or filter by inventory state.
- View each script's `workers.dev` route status, compatibility date/flags, last modified timestamp on Cloudflare, and whether it is linked to a managed ClareOS **Project**.

---

## 2. Manual & Scheduled Synchronization

### Manual Sync
- Click **Sync All Accounts** (or trigger sync on an individual account in **Cloudflare Accounts**) to call `POST /api/workers/sync`.
- ClareOS pulls the live list of Worker scripts, script settings, deployments, versions, and `workers.dev` subdomains from Cloudflare for every connected account in the organization.

### Scheduled Background Sync
- **Cloudflare Workers runtime** (`wrangler.toml`): A Cron Trigger (`*/15 * * * *`) invokes `handleScheduledSync` every 15 minutes.
- **Node.js server** (`server.ts`): A background interval invokes `handleScheduledSync` every 15 minutes.
- Each organization configures its target `syncIntervalMinutes` (`5–1440`, default `15`) under **Settings**.

---

## 3. Drift Detection & Remote Deletion Safety

ClareOS intentionally protects against accidental overwrites when an operator edits a script directly in Cloudflare:

- **External Modification (`drift`)**: Inventory sync compares Cloudflare's remote metadata/version against the last deployment recorded by ClareOS. If drift is detected, ClareOS flags the discrepancy and dispatches a `worker.drift_detected` alert (if webhooks are configured) **without** overwriting your local ClareOS Project code.
- **Remote Deletion (`is_deleted_remote = 1`)**: If a Worker is deleted in Cloudflare outside ClareOS, inventory sync marks `is_deleted_remote = 1` in D1 so historical logs remain intact while hiding the deleted script from active deployment pickers.

---

## 4. Importing an Existing Worker Into a Project

You can bring an existing unmanaged Worker into ClareOS management:

1. Locate the script in the **Workers** inventory table.
2. Click **Import to Project** (requires `projects.write` permission and verified email if strict mode applies).
3. ClareOS downloads the remote Worker script modules and metadata from Cloudflare, saves the files to R2 (`SOURCE_BUCKET`) and D1 (`project_files`), and creates a managed Project ready for multi-account editing and deployment.

> **Verification Note:** Live remote Worker fetching, syncing, and deletion call the Cloudflare REST API and require a live connected Cloudflare token (`UNVERIFIED` against live Cloudflare in offline test runs; verified via mock Cloudflare HTTP contract tests in `tests/`).

---

## Related Documentation

- [Projects & Multi-Module Editor](./projects.md)
- [Deployments & Canary Rollouts](./deployments.md)
- [Troubleshooting Cloudflare API Errors](../troubleshooting/cloudflare-errors.md)

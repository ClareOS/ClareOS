# Tutorial: Deploy a Worker Across Accounts

This tutorial shows how to run a centralized bulk deployment across one or many Cloudflare accounts, configure per-account script overrides, inspect attempt telemetry, and manage Canary percentage rollouts.

> **Offline Verification Note**: Live script uploads to Cloudflare (`PUT /accounts/:cfAccountId/workers/scripts/:name`) and Versioned Percentage Deployments (`createPercentageWorkerDeployment`) are **UNVERIFIED** against live Cloudflare APIs in this offline workspace.

---

## Prerequisites

- At least one **Connected** Cloudflare account ([Connect a Cloudflare Account](./connect-cloudflare.md)).
- A saved Worker project ([Create Your First Worker Project](./create-first-worker.md)).
- Role with `workers.deploy` permission (`operator`, `developer`, `org_admin`, or `super_admin`).

---

## Part 1: Bulk Multi-Account Deployment

### Step 1: Open Deployments & Configure Target Matrix
1. Navigate to **Delivery & Traffic -> Deployments & Canary** (`DeploymentsView`).
2. Select your **Project** and **Environment** (e.g., `production` or `staging`).
3. Choose **Deployment Mode**:
   - **`update-existing`**: Updates scripts if they already exist (or deploys cleanly).
   - **`create-new`**: Fails fast on accounts where the target script name already exists, preventing accidental overwrites.
4. Select one or more connected Cloudflare accounts in the target list.
5. *(Optional)* Enter per-account **Script Name Overrides** (must match `^[a-z0-9-]+$`, max 63 chars) if different accounts use distinct script names (for example, `tenant-eu-api` vs `tenant-us-api`).
6. Add an optional **Commit / Release Note**.

### Step 2: Launch & Monitor the Batch
1. Click **Deploy to Selected Accounts** (`POST /api/deployments/bulk`).
2. ClareOS snapshots the current project source into R2 (`project_revisions`), enqueues individual jobs (up to **50 accounts per batch**, using `DEPLOY_QUEUE` on Paid plans or direct async execution on Free plans), and transitions each job through:
   `Queued -> Validating -> Running -> Success` (or `Retrying` / `Failed`).
3. Click **Inspect** on any deployment row to view:
   - Exact attempt history (`deployment_attempts`), HTTP status codes, and Cloudflare Ray IDs.
   - If a job fails and `ai.use` + `GEMINI_API_KEY` are available, click **Diagnose Failure** (`POST /api/ai/diagnose-deployment`) for structured remediation guidance.
4. Use **Deployment History** (`HistoryView`) to download **CSV** or **JSON** deployment reports, or **Cancel** pending/running jobs.

---

## Part 2: Canary Percentage Rollouts

When deploying a gradual traffic split (`1–99%`) onto an existing Worker:

1. Switch to the **Canary Rollouts** tab inside **Deployments & Canary**.
2. Pick the target **Account**, enter the **Script Name**, and click **Load Versions** (`GET /api/canary/versions`) to fetch recent Worker Version IDs.
3. Choose:
   - **Stable Version ID** (existing version).
   - **Canary Version ID** (newly uploaded version).
   - **Canary Traffic %** (`1–99%`, default `10%`).
   - **Auto-Rollback Enabled** & **Error Threshold %** (`0.1–100%`, default `5%`).
   - *(Optional)* **Linked Proxy Mapping** for proxy health correlation.
4. Click **Start Canary Rollout** (`POST /api/canary/rollouts`).
5. As traffic runs, use:
   - **Update Split %** (`action: "split"`) to ramp traffic (e.g., `10% -> 25% -> 50%`).
   - **Evaluate Health** (`POST /api/canary/rollouts/:id/evaluate`) to check recent error rates against `errorThresholdPercent` (triggers automatic rollback if exceeded when Auto-Rollback is enabled, dispatching a `canary.auto_rollback` webhook alert).
   - **Promote to 100%** (`action: "promote"`) to complete the rollout, or **Rollback to Stable** (`action: "rollback"`) immediately.

---

## Next Steps

- [Configure the Worker Proxy](./configure-proxy.md)
- [Deployment Errors Troubleshooting](../troubleshooting/deployment-errors.md)
- [Versions & Rollbacks Guide](../user-guide/deployments.md)

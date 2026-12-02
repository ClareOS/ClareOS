# Tutorial: Set Up Monitoring & Alerts

This tutorial covers querying Cloudflare GraphQL edge analytics, launching ephemeral Live Tail sessions, and configuring Slack, Discord, or signed HTTPS Alert Webhooks.

> **Offline Verification Note**: Cloudflare GraphQL Analytics API queries (`/graphql`) and Live Tail sessions (`POST /accounts/:id/workers/scripts/:script/tails`) require live Cloudflare API access and remain **UNVERIFIED** offline in this sandbox. Outbound Alert Webhook SSRF rules, HMAC signing, and audit logs are verified locally.

---

## Prerequisites

- Viewing Monitoring & Analytics requires `monitoring.read` (all roles).
- Starting Live Tail sessions requires `monitoring.write` (`operator`+).
- Creating, testing, toggling, or deleting Alert Webhooks requires `security.manage` (`org_admin` or `super_admin`).

---

## Step 1: Query Edge Analytics

1. Open **Governance & Security -> Monitoring & Alerts** (`MonitoringView`).
2. Switch to the **Edge Analytics & Tail** tab (`analytics`).
3. Choose:
   - **Cloudflare Account** (`accountId`)
   - **Worker Script Name** *(optional — filter a single script or inspect account-wide totals)*
   - **Time Window (`hours`)**: `1` to `168` hours (default `24h`).
4. Click **Query Analytics** (`GET /api/observability/analytics`) to view:
   - **Requests, Errors & Error Rate %**
   - **Subrequests, CPU Time P99 (µs), Duration P99 (µs)**
   - **ClareOS Proxy Telemetry** (`worker_proxy_logs` volume & average latency)

---

## Step 2: Start & Close a Live Tail Session

1. In the **Edge Analytics & Tail** tab, enter a Worker script name under **Live Tail Session** (`^[a-z0-9-]+$`).
2. Click **Start Live Tail** (`POST /api/observability/tails`).
3. ClareOS requests an ephemeral tail WebSocket URL from Cloudflare and logs `tail.session_created` in the audit trail.
4. Connect using `websocat`, `wscat`, or your CLI tooling against the returned `tail_url`.
5. When finished, click **Close Tail** (`DELETE /api/observability/tails/:id`) to stop the session on Cloudflare cleanly (sessions also expire automatically on Cloudflare).

---

## Step 3: Register & Test an Alert Webhook

1. Switch to the **Alert Webhooks** tab (`alerts`).
2. Fill out **Register Alert Webhook** (`POST /api/observability/alerts`):
   - **Name**: e.g., `Ops Slack Channel`.
   - **Provider**: `slack`, `discord`, or `webhook` (generic JSON).
   - **Target URL**: Must be **public `https://` on default port `443`** — private IPs, `localhost`, credentials in URLs, fragments, and HTTP URLs are blocked by SSRF guards (`validateAlertWebhookUrl` in `src/worker/services/alerts.ts`).
   - **Signing Secret *(optional)***: Min `8` chars (`max 256`), encrypted at rest with AES-256-GCM. When set, ClareOS adds `X-ClareOS-Signature-256: sha256=<hex>` (HMAC-SHA256 over the raw JSON body) plus `X-ClareOS-Event`.
   - **Subscribed Events**: Choose any combination of:
     - `deployment.failed`
     - `worker.drift_detected`
     - `proxy.unhealthy`
     - `canary.auto_rollback`
     - `git.deploy_triggered`
     - `account.token_expiring`
     *(Leaving empty subscribes to all 6 event types.)*
3. Click **Register Webhook**.
4. Click **Send Test Alert** (`POST /api/observability/alerts/:id/test`) and confirm HTTP `200` delivery in the **Delivery History** table below.

---

## Step 4: Verify Audit Logs & Deployment Errors

Use the **Deployment Errors**, **Audit Logs**, and **Sync Errors** tabs on the same view (or the top-header **Bell** notification drawer) to investigate failed jobs, denied permissions, or token expiry warnings.

---

## Next Steps

- [Monitoring & Alerting User Guide](../user-guide/monitoring.md)
- [Logs, Audit Trail & History](../user-guide/logs.md)
- [Common Problems Troubleshooting](../troubleshooting/common-problems.md)

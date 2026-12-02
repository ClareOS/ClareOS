# Dashboard Tour

Once signed in, ClareOS organizes every feature into six collapsible sidebar sections plus integrated sidebar utility and account controls so main workspace content starts cleanly at the top of the viewport.

---

## 1. Sidebar Utility & Account Controls

Inside the left sidebar (`src/App.tsx`, and mirrored inside the mobile/tablet slide-over navigation drawer):

- **Sidebar Mode & Restore (`Ctrl+B` / `Cmd+B`)**: Collapse the sidebar to compact icons, hide it completely to reclaim full viewport width, or restore it at any time via the floating **Sidebar** control in the bottom-left corner (or **Menu** in the bottom-right corner on mobile/tablet).
- **Quick Jump (`Cmd+K` / `Ctrl+K`)**: Opens the global Command Palette to jump directly to any view, connected Cloudflare account, project, recent deployment batch, setting, or documentation guide.
- **Organization Switcher**: Appears automatically in the sidebar whenever your user belongs to multiple organizations, allowing one-click workspace switching.
- **Alerts / Notification Center (`Bell` icon)**: Opens a slide-over drawer aggregating live alerts from `/api/monitoring/notifications`:
  - Failed or retrying deployments
  - Expired or `<24h` expiring Cloudflare tokens and sync errors
  - Unhealthy Worker Proxy mappings
  - Rolled-back or failed canary deployments
  - Failed alert webhook deliveries
  *(Dismissed alert IDs persist locally in browser `localStorage` under `wm_dismissed_notifications`, capped at the 200 most recent IDs.)*
- **Theme Switcher & Account Footer**: Switch between Light, Dark, and System themes (`wm_theme`), open **Documentation**, jump to **Security & Identity** or **Settings**, or **Sign Out** from the bottom of the sidebar.

---

## 2. Sidebar Navigation Sections

### Control Plane
- **Overview**: KPI summary cards (connected accounts, inventory workers, projects, deployment success/failures/running/retries), fleet health breakdown, recent activity feed, and quick-action buttons.
- **Cloudflare Accounts**: Connect accounts via API Token or OAuth 2.0, bulk-import CSV/JSON lists, set aliases/groups/labels, mark a default account, rotate tokens, and inspect token health (`Healthy`, `Expires <24h`, `Token Expired`, `Verify Needed`).
- **Organizations**: Create additional tenant organizations, switch workspaces, or review your membership role across organizations.

### Compute & Edge Code
- **Workers**: Browse synchronized `account_worker_inventory` across all accounts, search/filter by drift/remote deletion status, import remote scripts into editable Projects, trigger manual inventory syncs, or delete remote scripts (admin/permitted roles).
- **Projects**: Full multi-module CodeMirror IDE (`TS`/`JS`/`JSON`/`SQL`/`HTML`/`CSS`), file tree, `.zip` package upload, source validation, environment bindings & write-only `secret_text` management, and immutable revision commits.

### Data & Domains
- **Resources (D1/R2/KV)**: Inspect and provision account-scoped **D1 databases** (with built-in SQL console & AI SQL assist), **R2 buckets** (with object browser & inline/file upload), **KV namespaces** (with key/value/TTL browser), **Queues**, **Durable Objects**, and **Zone DNS / Worker Routes** — plus a one-click **Bind to Project** workflow.

### Delivery & Traffic
- **Deployments & Canary**: Launch bulk multi-account deployments (`create-new` or `update-existing` with per-account script name overrides), inspect per-job Cloudflare Ray IDs/logs, run AI failure diagnosis, or manage Cloudflare gradual **Canary Rollouts** with percentage splitting and auto-rollback thresholds.
- **Git Auto-Deploy**: Import files from GitHub repositories or configure HMAC-SHA256-verified GitHub webhook triggers that auto-deploy on matching branch pushes.
- **Worker Proxy**: Configure Primary Account wildcard routes (`*.sub.example.com/*`) that forward traffic securely to Secondary Account Workers (`*.workers.dev` or approved custom HTTPS origins) with gateway auth (API Key, JWT HS256, CORS, IP allowlist, Durable Object rate limiting), DNS readiness checks, end-to-end health probing, and request logs.
- **Deployment History**: Review past batch runs, filter individual deployment jobs, and export execution reports as CSV or JSON.
- **Versions & Rollbacks**: Inspect immutable project revisions stored in R2 and roll back selected accounts or an entire fleet to a previous revision.

### Governance & Security
- **Monitoring & Alerts**: View deployment/queue attempts, organization audit logs, sync errors, Cloudflare GraphQL Edge Analytics, ephemeral Workers Live Tail WebSocket URLs, and Slack/Discord/JSON alerting webhooks.
- **Team & Permissions**: Add members directly, issue one-time invite tokens, assign roles (`super_admin`, `org_admin`, `developer`, `operator`, `viewer`), and tune per-member overrides across 24 granular permission keys.
- **Security & Identity**: Update profile name, rotate passwords, verify email, configure TOTP 2FA + recovery codes, register/manage WebAuthn Passkeys, link/unlink Social SSO accounts, inspect login history (with new-IP flags), and revoke active sessions.
- **Settings**: Switch Light/Dark theme, set Organization name and scheduled inventory sync interval (`5–1440` minutes), and inspect Cloudflare OAuth Redirect URI and vault status.
- **Documentation** *(added in Help & Docs)*: Search and read all ClareOS guides directly inside the workspace.

---

## Next Steps

- Learn keyboard shortcuts and workspace tips in [Navigation & Workspace Shell](../user-guide/navigation.md).
- Connect your first account in [Connect a Cloudflare Account](../tutorials/connect-cloudflare.md).

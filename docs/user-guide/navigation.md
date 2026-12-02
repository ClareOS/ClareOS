# Navigation & Workspace Shell

ClareOS is a Single-Page Application (SPA) served by Vite/Cloudflare Workers Assets (`src/App.tsx`). All views run inside a single authenticated shell without page reloads so switching between accounts, editors, and deployments stays fast and preserves workspace state.

---

## 1. Sidebar & Collapsible Sections

The left navigation rail groups views into expandable sections (`Control Plane`, `Compute & Edge Code`, `Data & Domains`, `Delivery & Traffic`, `Governance & Security`, and `Help & Docs`).

- Click any section title to collapse or expand its links.
- Numeric counters next to **Cloudflare Accounts**, **Workers**, and **Projects** automatically show live totals for the currently active organization.
- On mobile or narrow viewports, use the floating **Menu** button in the bottom-right corner to open the slide-over navigation drawer; on desktop, you can collapse or hide the sidebar and restore it anytime from the floating **Sidebar** control or with **`Cmd+B`** / **`Ctrl+B`**.

---

## 2. Global Command Palette (`Cmd+K` / `Ctrl+K`)

Press **`Cmd+K`** (macOS) or **`Ctrl+K`** (Windows/Linux), or click **Quick Jump...** in the sidebar, to search across:

- **Navigation Views**: Any screen in ClareOS (e.g., `Proxy`, `Canary`, `Passkeys`, `D1`).
- **Cloudflare Accounts**: Matches by alias, account name, 32-character CF Account ID, account group, or labels.
- **Projects**: Matches by project name, slug, main module, or description.
- **Recent Deployment Batches**: Matches by project name, environment, or batch status (up to the 12 most recent batches).
- **Quick Actions**:
  - `Sync All Accounts & Workers`
  - `Switch to Light Mode` / `Switch to Dark Mode`
  - `Open Notification Center`
  - `Open Documentation Center`

Use `ArrowUp` / `ArrowDown` to highlight a result, `Enter` to open it, and `Esc` to close.

---

## 3. Multi-Organization Context

Every API query, deployment, proxy mapping, and R2 artifact is strictly scoped to your session's active `organizationId`:

- If you belong to multiple organizations, use the **Active Organization** dropdown inside the sidebar (or inside the mobile drawer) to switch context.
- Switching organizations calls `POST /api/auth/switch-organization`, updates the server-side session record, rotates your in-memory `csrfToken`, and refreshes all workspace data.

---

## 4. Notification Center

The **Alerts** badge in the sidebar (and mobile drawer) counts active alerts from `/api/monitoring/notifications`. Alerts include:
- Deployment jobs in `Failed` or `Retrying` status
- Accounts with expired tokens, tokens expiring within 24 hours, or sync errors
- Unhealthy or error-state Worker Proxy mappings
- Auto-rolled-back or failed canary rollouts
- Failed alert webhook deliveries

Clicking an alert jumps directly to its target view; dismissing an alert stores its ID in `localStorage` (`wm_dismissed_notifications`) on that browser.

---

## Related Documentation

- [Dashboard Tour](../getting-started/dashboard-tour.md)
- [Organizations & Multi-Tenancy](../administration/organizations.md)

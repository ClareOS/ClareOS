# Organizations & Multi-Tenancy

Every Cloudflare account, Worker project, secret, deployment batch, proxy mapping, alert webhook, and audit log entry in ClareOS is isolated by `organization_id` (`src/worker/routes/*`). A single user account (`users`) can belong to one or many organizations via `organization_members`.

---

## Creating an Organization

### 1. First Registration
Registering a new user via `POST /api/auth/register` automatically creates your first organization and assigns you as `super_admin` (owner).

### 2. Creating Additional Workspaces
Signed-in users can create additional organizations from the **Organizations** view (`POST /api/organizations`):
- **Policy Enforcement**: Protected by `requireVerifiedEmail('delegation')`. In production or when email delivery / `REQUIRE_EMAIL_VERIFICATION` is enabled, your email must be verified first.
- **Slug Generation**: ClareOS derives a URL-safe slug (`slugify(name)` + 6-char UUID prefix) automatically.
- **Optional Immediate Switch**: Selecting immediate switch rotates your active HTTP-only session cookie (`wm_session`) and CSRF token (`X-CSRF-Token`) into the newly created workspace.

---

## Switching Organizations Safely

When you belong to multiple organizations:

- **In the Workspace**: Use the **Active Organization** dropdown in the sidebar (or mobile drawer), or click **Switch Workspace** inside the **Organizations** view (`POST /api/auth/switch-organization`).
- **Session Rotation on Switch**: Switching organizations explicitly **revokes your previous session row** and issues a fresh session token + CSRF token bound solely to the target organization. This prevents cross-tenant session confusion or stale state across browser tabs.
- **Multi-Organization Sign-In Prompt (`requiresOrgSelection`)**: When a user belonging to two or more organizations signs in via password, Passkey, or SSO without specifying `organizationId`, ClareOS does **not** guess a default workspace. Instead, `completeSignIn` stores a 5-minute single-use `org_select:<sha256>` challenge in `APP_KV` and returns the list of organizations so the user explicitly chooses which workspace to enter (`POST /api/auth/select-organization`).

---

## Organization-Level Settings

Administrators holding `org.settings` (`org_admin` or `super_admin`) can update workspace settings via **Settings** -> **Organization Configuration** (`PATCH /api/organization`):

- **Organization Name**: Display name (`2–120` characters).
- **Scheduled Inventory Sync Interval (`syncIntervalMinutes`)**: Controls the desired background Worker sync cadence (`5–1440` minutes; default `15` minutes). See [Complete Settings Reference](../configuration/complete-settings-reference.md#6-organization--browser-ui-settings) for full details.

---

## Cross-Tenant Isolation Guarantees

All database queries for `/api/accounts`, `/api/workers`, `/api/projects`, `/api/deployments`, `/api/proxy`, `/api/resources`, `/api/git`, `/api/canary`, `/api/observability`, `/api/monitoring`, and `/api/team` bind `auth.organizationId` derived strictly from the server-side `sessions` record — never from an unverified request header or client payload.

---

## Agency & Multi-Client Workspace

Organizations acting as agencies, consultants, or MSPs can enable an **Agency Workspace** (`POST /api/agency/profile`) without merging or modifying existing client organizations.

- **Client-Controlled Delegation**: Client administrators approve, narrow, update, suspend, restore, or revoke agency access levels (`overview`, `monitoring`, `deployments`, `domains`, `infrastructure`, `admin`). Agency administrators cannot expand their own permissions on a client organization.
- **Per-User Assignments**: Agency membership alone never grants access to a client organization. An agency administrator must explicitly assign specific agency members to an active client relationship (`POST /api/agency/relationships/:id/assignments`), and effective permissions are intersected across the client's grant, assignment cap, and the member's home agency role.
- **Verified Client Context Switching**: Switching into a client context (`POST /api/agency/context/switch` or `X-ClareOS-Client-Org`) revalidates the active agency profile, active client relationship, and active member assignment on the backend for every request. Suspensions, revocations, or member removals immediately block access and invalidate active delegated sessions.
- **Secrets & Audit Protection**: Client environment secrets (`projects.secrets`) and audit logs (`audit.read`) remain restricted unless the client explicitly grants `admin` delegation and the agency user holds those capabilities in their home agency role.

---

## Related Guides

- [Users, Roles & Permissions](./users-and-roles.md)
- [Authentication & SSO](./authentication.md)
- [Backups & Disaster Recovery](./backups-and-recovery.md)

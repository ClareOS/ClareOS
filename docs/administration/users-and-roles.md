# Users, Roles & Permissions

ClareOS enforces Role-Based Access Control (RBAC) across every API route in the control plane. Access is scoped per **Organization** (`organization_members`), meaning a single user can hold different roles across multiple workspaces.

---

## The Five Roles

ClareOS defines five hierarchical roles (`ROLE_HIERARCHY` in `src/worker/types.ts`):

| Role | Tier | Intended Audience | Summary |
| :--- | :--- | :--- | :--- |
| `viewer` | 1 | Auditors, stakeholders, read-only observers | Inspect accounts, Workers, projects, proxy configs, resources, monitoring, and team roster. Zero mutating actions. |
| `operator` | 2 | SREs, release operators | Viewer access plus triggering deployments/canary changes, modifying proxy routes/policies, writing monitoring/tails, viewing audit logs, using AI tools, and managing automations. Cannot edit project code, manage secrets, create/delete accounts, or mutate R2/D1/KV data. |
| `developer` | 3 | Application & edge engineers | Operator access plus connecting/editing Cloudflare accounts, creating/editing/deleting Workers and Projects, managing Worker secrets, and reading/writing/deleting Cloudflare resources (D1/R2/KV/Queues). Cannot delete Cloudflare accounts, edit team permissions, manage org settings, or register alert webhooks. |
| `org_admin` | 4 | Workspace administrators | All **24 permissions** enabled by default: adds `accounts.delete`, `team.write`, `org.settings`, and `security.manage`. Cannot grant or modify `super_admin` memberships. |
| `super_admin` | 5 | Organization owner / platform root admin | All **24 permissions** unconditionally. Custom permission overrides (`customPermissions`) are ignored for `super_admin` so a root owner cannot be accidentally downgraded (`computeEffectivePermissions`). |

---

## Complete 24-Permission Matrix

Every API route checks either a specific `PermissionKey` via `requirePermission(...)` or a minimum tier via `requireRole(...)`. Here is the exact `DEFAULT_ROLE_PERMISSIONS` mapping from `src/worker/types.ts`:

| Permission Key | Category | `viewer` | `operator` | `developer` | `org_admin` | `super_admin` |
| :--- | :--- | :---: | :---: | :---: | :---: | :---: |
| `accounts.read` | Accounts | Yes | Yes | Yes | Yes | Yes |
| `accounts.write` | Accounts | No | No | Yes | Yes | Yes |
| `accounts.delete` | Accounts | No | No | No | Yes | Yes |
| `workers.read` | Workers | Yes | Yes | Yes | Yes | Yes |
| `workers.write` | Workers | No | No | Yes | Yes | Yes |
| `workers.deploy` | Workers | No | Yes | Yes | Yes | Yes |
| `workers.delete` | Workers | No | No | Yes | Yes | Yes |
| `projects.read` | Projects | Yes | Yes | Yes | Yes | Yes |
| `projects.write` | Projects | No | No | Yes | Yes | Yes |
| `projects.secrets` | Projects | No | No | Yes | Yes | Yes |
| `proxy.read` | Proxy | Yes | Yes | Yes | Yes | Yes |
| `proxy.write` | Proxy | No | Yes | Yes | Yes | Yes |
| `resources.read` | Resources | Yes | Yes | Yes | Yes | Yes |
| `resources.write` | Resources | No | No | Yes | Yes | Yes |
| `resources.destructive` | Resources | No | No | Yes | Yes | Yes |
| `monitoring.read` | Monitoring | Yes | Yes | Yes | Yes | Yes |
| `monitoring.write` | Monitoring | No | Yes | Yes | Yes | Yes |
| `team.read` | Governance | Yes | Yes | Yes | Yes | Yes |
| `team.write` | Governance | No | No | No | Yes | Yes |
| `org.settings` | Governance | No | No | No | Yes | Yes |
| `audit.read` | Governance | No | Yes | Yes | Yes | Yes |
| `security.manage` | Governance | No | No | No | Yes | Yes |
| `ai.use` | AI & Automation | No | Yes | Yes | Yes | Yes |
| `automation.manage` | AI & Automation | No | Yes | Yes | Yes | Yes |

> **Important Note on Proxy Deletion (`DELETE /api/proxy/...`)**: While `POST`/`PATCH` proxy mapping endpoints require `proxy.write`, deleting proxy mappings or wildcard routes additionally requires `requireRole('org_admin')`.

---

## Per-Member Custom Permission Overrides

In **Team & Permissions**, administrators (`team.write`) can layer granular boolean overrides (`customPermissions`) on top of any non-`super_admin` member's base role (`viewer` through `org_admin`):

- **`true` (Allow)**: Grants a specific permission above the base role (for example, granting `audit.read` or `ai.use` to a `viewer`, or `workers.write` to an `operator`).
- **`false` (Deny)**: Explicitly strips a permission from a member's base role (for example, denying `resources.destructive` for a `developer`).
- **Inherited**: Leaves the permission governed by the member's base role default.

### Anti-Privilege-Escalation Guardloads

`src/worker/routes/auth.ts` enforces strict safeguards whenever creating or updating members and invitations:
1. **No Self-Modification**: You cannot change your own active role or your own `customPermissions`.
2. **Peer / Super-Admin Protection**: Only a `super_admin` can assign the `super_admin` role, modify a `super_admin` member, or remove a `super_admin`.
3. **Grant Ceiling (`findUnauthorizedPermissionGrants`)**: Any caller other than `super_admin` cannot grant (`true`) a custom permission key that they do not personally hold.

---

## Onboarding New Team Members

Users with `team.write` (and satisfied email verification under `delegation` mode) have two ways to add team members inside **Team & Permissions**:

### Option A: Share an Invitation Token (`POST /api/team/invitations`)
1. Enter the invitee's email, base role, and any custom permission overrides.
2. ClareOS generates a single-use invitation token valid for **7 days** and displays the token **once** to the creating administrator (ClareOS hashes the token with SHA-256 before storing it in `organization_invitations` and does not send invite emails automatically).
3. Send the token securely to the teammate. They must sign in to their ClareOS account with the **exact matching email address**, verify their email (`email_verified = 1`), and submit the token via **Organizations -> Accept Team Invitation** (`POST /api/team/invitations/accept`).

### Option B: Direct Provisioning (`POST /api/team/members`)
1. Enter email, full name, initial password (`8–128` chars, hashed with Argon2id), role, and optional custom overrides.
2. This works **only if the email is not already registered** in ClareOS (`users` table). If the email already exists (`HTTP 409`), use **Option A** instead so the existing user explicitly consents to join the workspace.
3. If outbound email delivery is configured (`RESEND_API_KEY` or `EMAIL_WEBHOOK_URL`), ClareOS sends an email verification link to the new user automatically.

---

## Session Revocation on Role or Removal Changes

Whenever an administrator updates a member's role/permissions (`PATCH /api/team/members/:id`) or removes a member (`DELETE /api/team/members/:id`), ClareOS immediately revokes **all active sessions** for that user inside that organization (`UPDATE sessions SET revoked_at = ...`), forcing re-authentication so stale permissions never persist.

---

## Related Guides

- [Organizations & Multi-Tenancy](./organizations.md)
- [Admin Bootstrap & Recovery](./admin-bootstrap.md)
- [Authentication Issues Troubleshooting](../troubleshooting/authentication.md)

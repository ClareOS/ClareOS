# Admin Bootstrap & Email Verification Policy

This guide explains how initial administrator accounts are created in ClareOS, what actions require a verified email address, and how the built-in emergency admin recovery policy operates when outbound email delivery is unconfigured.

---

## How First Admin Accounts Are Created (Bootstrap)

ClareOS does **not** use a separate CLI script, environment seed variable, or bootstrap secret to create administrators.

Instead, every self-service registration through `POST /api/auth/register` (accessible on the **Create Account** tab of the sign-in screen):
1. Creates a new user in `users` with `email_verified = 0`.
2. Creates a new organization in `organizations`.
3. Assigns that user as `super_admin` (`organization_members.role = 'super_admin'`) inside their organization.

> **Multi-Tenant Registration Note**: Because registration creates a fresh organization owned by the registrant, registering a second user via `POST /api/auth/register` creates a second **separate workspace**, not an admin inside your first organization. To add administrators to an existing workspace, an existing `org_admin` or `super_admin` must invite or provision them inside **Team & Permissions** (see [Users, Roles & Permissions](./users-and-roles.md)).

---

## Email Verification Policy (`evaluateEmailVerificationPolicy`)

ClareOS checks `auth.emailVerified` via `requireVerifiedEmail(mode)` (`src/worker/security.ts`). Depending on the route sensitivity, one of three enforcement modes applies:

### 1. `'sensitive'` Mode (Core Infrastructure & User Security)
Used on mutating routes across `/api/accounts`, `/api/projects`, `/api/deployments`, `/api/canary`, `/api/proxy`, `/api/resources`, `/api/git`, `/api/observability`, `/api/workers`, `/api/organization`, MFA setup/disable, and passkey management.

| Runtime State | Email Provider Configured? (`RESEND_API_KEY` or `EMAIL_WEBHOOK_URL`) | `REQUIRE_EMAIL_VERIFICATION` | User Email Verified? | Outcome |
| :--- | :--- | :--- | :--- | :--- |
| Any | Any | Any | **Yes** | **Allowed** |
| Development / Test | No | Unset / `false` | No | **Allowed** (`X-Email-Verification-Status: unverified-dev-unconfigured`) |
| Development / Test | Yes **or** `true` | — | No | **Blocked (`403 EMAIL_VERIFICATION_REQUIRED`)** |
| Production | Yes **or** `true` | — | No | **Blocked (`403 EMAIL_VERIFICATION_REQUIRED`)** |
| Production | No | Unset / `false` | No (`super_admin` or `org_admin`) | **Allowed** emergency recovery (`X-Email-Verification-Status: unverified-provider-unconfigured`) |
| Production | No | Unset / `false` | No (`developer`, `operator`, `viewer`) | **Blocked (`403 EMAIL_VERIFICATION_UNAVAILABLE`)** |

### 2. `'delegation'` Mode (Team & Workspace Expansion)
Used on `POST /api/organizations`, `POST /api/team/members`, `PATCH /api/team/members/:id`, `DELETE /api/team/members/:id`, `POST /api/team/invitations`, and `DELETE /api/team/invitations/:id`.

- **Development (email unconfigured & flag off)**: Allowed (`unconfigured_dev`).
- **Email configured OR `REQUIRE_EMAIL_VERIFICATION="true"`**: Blocked (`403 EMAIL_VERIFICATION_REQUIRED`) until verified.
- **Production with email unconfigured**: **Always blocked** for everyone — including `super_admin` (`403 EMAIL_VERIFICATION_UNAVAILABLE`). You must configure transactional email before inviting teammates or creating additional organizations in production.

### 3. `'always'` Mode (Invitation Acceptance)
Used on `POST /api/team/invitations/accept`.

- **Always requires `email_verified = 1`**, regardless of `ENVIRONMENT`, email configuration, or admin role.

---

## Avoiding Accidental Admin Lockout

Keep these rules in mind when hardening production settings:

1. **Never set `REQUIRE_EMAIL_VERIFICATION="true"` without an email provider or pre-verified SSO account**:
   Setting `REQUIRE_EMAIL_VERIFICATION="true"` while `RESEND_API_KEY` and `EMAIL_WEBHOOK_URL` are both empty disables the `unconfigured_admin_recovery` fallback. Unverified `super_admin` users will be locked out of all sensitive operations (`403 EMAIL_VERIFICATION_REQUIRED`) with no way to receive verification emails.
2. **Verify Admin Email Immediately After Configuring Email**:
   If you bootstrapped your `super_admin` before setting up `RESEND_API_KEY` or `EMAIL_WEBHOOK_URL`, open **Security & Identity** and click the verification resend action (sending `POST /api/auth/resend-verification`) right after deploying your email secrets.
3. **Note on Social SSO Bootstrap**:
   Signing in for the first time with **Google, GitHub, or Microsoft SSO** creates your initial user with `email_verified = 1` immediately because the provider verified your address during OAuth.

---

## Platform Catalog Curators (Phase C Governance)

Organization-scoped roles (`org_admin`, `super_admin`) and delegated agency sessions **never** grant platform catalog curator access. There is no default curator, no hardcoded user, and no self-service curator registration API.

### Authorization Requirements

A user is recognized as a platform catalog curator (`isCatalogCurator = true`) **only** when **all** of the following hold:
1. Valid authenticated session with a stable `userId` (`users.id`).
2. Verified identity email (`users.email_verified = 1`).
3. Completed MFA verification (`session.mfa_verified = 1`) whenever MFA is enabled on the account.
4. **Not** operating inside a delegated agency client context (`!auth.agencyContext?.isDelegatedContext`).
5. Active platform curator grant in `platform_catalog_curators` (`status = 'active'`) **or** explicit inclusion of `userId` in the operator-configured `PLATFORM_CURATOR_USER_IDS` allowlist (with any `status = 'revoked'` database record overriding the env allowlist immediately).

### Provisioning the First Curator

After the operator signs in and completes email verification (and MFA if enabled), provision their stable `userId` via the trusted CLI against the local or D1 database:

```bash
# Provision by verified account email or explicit user UUID
npm run curators:manage -- grant --email=curator@example.com --by="platform-operator" --notes="Initial catalog governance curator"
# Or by stable user ID
npm run curators:manage -- grant --user-id=<USER_UUID> --by="platform-operator"
```

Alternatively, operators may configure `PLATFORM_CURATOR_USER_IDS` (comma-separated stable user UUIDs) via `wrangler secret put PLATFORM_CURATOR_USER_IDS` or `.env`.

### Revoking Curator Access

Revocation takes effect immediately across all catalog curator routes and UI views, and overrides `PLATFORM_CURATOR_USER_IDS`:

```bash
npm run curators:manage -- revoke --email=curator@example.com --by="platform-operator" --reason="Role rotation completed"
```

List current grants and audit status anytime:

```bash
npm run curators:manage -- list
```

> **CLI Operator Identity Note**: `scripts/manage-curators.ts` relies on host OS / deployment / D1 database access control. The `--by` argument (which defaults to `$USER` or `platform_operator_cli`) is caller-supplied operator metadata and is **not** a cryptographically verified or ClareOS-authenticated operator identity.

Every curator access denial, review start, decision, and verification revocation is recorded in `audit_logs` via authenticated sessions. CLI curator grants and revocations record state in `platform_catalog_curators` and append a `catalog.curator_granted` or `catalog.curator_revoked` entry to `audit_logs` under the target user's primary organization (marked with `operatorIdentityVerified: false`) whenever the user belongs to an organization.

---

## Related Guides

- [Password Recovery](./password-recovery.md)
- [Environment Variables](../configuration/environment-variables.md)
- [Authentication Issues Troubleshooting](../troubleshooting/authentication.md)

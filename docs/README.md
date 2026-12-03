# ClareOS Documentation

Welcome to the official documentation for **ClareOS** — a multi-tenant control plane for connecting multiple Cloudflare accounts, editing Worker source modules, orchestrating bulk and canary deployments, managing D1/R2/KV/Queue/Domain resources, and running a centralized multi-account Worker Proxy.

---

## Learning Paths

### For First-Time Users
1. [Prerequisites](./getting-started/prerequisites.md) — Required runtimes, Cloudflare accounts, permissions, and bindings
2. [Installation](./getting-started/installation.md) — Step-by-step local setup and optional Cloudflare deployment preparation
3. [First-Time Setup](./getting-started/first-setup.md) — Generating keys, configuring `.env`, and verifying your database
4. [First Login & Registration](./getting-started/first-login.md) — Creating your initial organization and Super Admin user
5. [Dashboard Tour](./getting-started/dashboard-tour.md) — Understanding the sidebar, Command Palette (`Cmd/Ctrl+K`), notifications, and views

### For Operators & Developers
1. [Connect a Cloudflare Account](./tutorials/connect-cloudflare.md) — API Tokens vs. Cloudflare OAuth 2.0
2. [Create Your First Worker Project](./tutorials/create-first-worker.md) — CodeMirror IDE, ZIP uploads, and compatibility settings
3. [Deploy a Worker Across Accounts](./tutorials/deploy-worker.md) — Bulk deployments, script overrides, and canary rollouts
4. [Manage Worker Secrets & Bindings](./tutorials/manage-secrets.md) — Safe write-only `secret_text` handling
5. [Configure D1, R2 & KV Resources](./tutorials/configure-resources.md) — Provisioning and binding storage resources
6. [Configure the Worker Proxy](./tutorials/configure-proxy.md) — Exposing secondary Workers behind custom hostnames
7. [Set Up Monitoring & Alerts](./tutorials/setup-monitoring.md) — GraphQL analytics, live tailing, and Slack/Discord/HMAC webhooks

### For Administrators & Security Teams
1. [Complete Settings Reference](./configuration/complete-settings-reference.md) — Every environment variable, binding, policy toggle, and limit explained in full
2. [Users, Roles & Granular Permissions](./administration/users-and-roles.md) — The 5 roles and 24 permission keys
3. [Admin Bootstrap & Email Verification Policy](./administration/admin-bootstrap.md) — How first admins are created and how verification fallback works
4. [Security Hardening](./administration/security-hardening.md) — Encryption keys, CSP, CSRF, SSRF protection, and fail-closed guards

---

## Complete Documentation Map

### Getting Started
- [Prerequisites](./getting-started/prerequisites.md)
- [Installation](./getting-started/installation.md)
- [First-Time Setup](./getting-started/first-setup.md)
- [First Login & Registration](./getting-started/first-login.md)
- [Dashboard Tour](./getting-started/dashboard-tour.md)

### User Guide
- [Navigation & Workspace Shell](./user-guide/navigation.md)
- [Workers Inventory & Sync](./user-guide/workers.md)
- [Projects & Multi-Module Editor](./user-guide/projects.md)
- [Application Templates & Blueprints](./user-guide/templates.md)
- [Deployments & Canary Rollouts](./user-guide/deployments.md)
- [Worker Proxy Management](./user-guide/proxy-management.md)
- [Resources (D1, R2, KV, Queues, Domains)](./user-guide/resources.md)
- [Monitoring & Alerting](./user-guide/monitoring.md)
- [Logs, Audit Trail & History](./user-guide/logs.md)
- [AI Code, SQL & Error Diagnosis](./user-guide/ai-features.md)
- [Git Import & Auto-Deploy Triggers](./user-guide/git-integration.md)

### Configuration
- [Settings Overview](./configuration/settings-overview.md)
- [Complete Settings Reference](./configuration/complete-settings-reference.md)
- [Environment Variables](./configuration/environment-variables.md)
- [Cloudflare Bindings & Infrastructure](./configuration/cloudflare-bindings.md)
- [Secrets & Credential Management](./configuration/secrets.md)
- [API & Proxy Gateway Configuration](./configuration/api-configuration.md)

### Administration
- [Users, Roles & Permissions](./administration/users-and-roles.md)
- [Organizations & Multi-Tenancy](./administration/organizations.md)
- [Authentication & SSO](./administration/authentication.md)
- [MFA (TOTP) & WebAuthn Passkeys](./administration/mfa-and-passkeys.md)
- [Admin Bootstrap & Recovery](./administration/admin-bootstrap.md)
- [Password Recovery](./administration/password-recovery.md)
- [Security Hardening](./administration/security-hardening.md)
- [Backups & Disaster Recovery](./administration/backups-and-recovery.md)
- [Maintenance & Cleanup](./administration/maintenance.md)

### Tutorials
- [Connect a Cloudflare Account](./tutorials/connect-cloudflare.md)
- [Create Your First Worker](./tutorials/create-first-worker.md)
- [Deploy a Worker](./tutorials/deploy-worker.md)
- [Configure the Worker Proxy](./tutorials/configure-proxy.md)
- [Configure Resources (D1, R2, KV)](./tutorials/configure-resources.md)
- [Manage Worker Secrets](./tutorials/manage-secrets.md)
- [Set Up Monitoring & Webhooks](./tutorials/setup-monitoring.md)

### Troubleshooting & Reference
- [Common Problems](./troubleshooting/common-problems.md)
- [Authentication Issues](./troubleshooting/authentication.md)
- [Deployment Errors](./troubleshooting/deployment-errors.md)
- [Proxy Errors](./troubleshooting/proxy-errors.md)
- [Cloudflare API Errors](./troubleshooting/cloudflare-errors.md)
- [Configuration & Startup Errors](./troubleshooting/configuration-errors.md)
- [Frequently Asked Questions (FAQ)](./faq.md)
- [Glossary](./glossary.md)
- [Security Model & Threat Overview](./security.md)

### Architecture
- [Authentication Architecture](./architecture/authentication-architecture.md)
- [Cloudflare Integration Audit](./architecture/cloudflare-integration-audit.md)
- [Cloudflare OAuth 2.0 + PKCE Architecture](./architecture/cloudflare-oauth-architecture.md)
- [Cloudflare Service Matrix](./architecture/cloudflare-service-matrix.md)

### Database & Migration Audits
- [D1 Migration Audit (`0001`–`0037`)](./audits/D1_MIGRATION_AUDIT.md)
- [D1 Migration Dependency Map](./audits/D1_MIGRATION_DEPENDENCY_MAP.md)
- [D1 Migration Remediation Report](./audits/D1_MIGRATION_REMEDIATION_REPORT.md)
- [D1 Production Readiness Report](./audits/D1_PRODUCTION_READINESS.md)
- [D1 Deployment Pipeline & Schema Initialization Repair (Phase 10)](./audits/D1_DEPLOYMENT_PIPELINE_REPAIR.md)

> **Note on Legacy Root Docs:** Earlier standalone Markdown files at the repository root (`API.md`, `DATABASE.md`, `SECURITY.md`, etc.) document the initial release (`0001`–`0003` migrations). This `docs/` guide covers the complete current codebase including migrations `0001`–`0017` (RBAC overrides, WebAuthn passkeys, canary rollouts, Git auto-deploy triggers, observability live tail, alerting webhooks, hardened proxy gateway policies, and Cloudflare OAuth 2.0 + PKCE account integrations).

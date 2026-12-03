<div align="center">
  <img src="./public/assets/aistudio/4b9ee5cb-daea-4ebb-90e4-0a2686a8d349-removebg-preview__1__bb9695c6.png" alt="ClareOS" height="72" />

  <h3>Centralized Cloudflare Worker Control Plane</h3>
  <p><em>One dashboard. Multiple Cloudflare accounts. Centralized Worker deployments.</em></p>

  <p>
    <img src="https://img.shields.io/badge/Runtime-Cloudflare%20Workers%20%7C%20Node.js-F38020?style=for-the-badge&logo=cloudflare&logoColor=white" alt="Runtime: Cloudflare Workers and Node.js" />
    <img src="https://img.shields.io/badge/Backend-Hono%20%2B%20D1%20%2B%20R2%20%2B%20KV-E36002?style=for-the-badge" alt="Backend: Hono + D1 + R2 + KV" />
    <img src="https://img.shields.io/badge/Frontend-React%2019%20%2B%20TypeScript-3178C6?style=for-the-badge&logo=react&logoColor=white" alt="Frontend: React 19 + TypeScript" />
    <img src="https://img.shields.io/badge/Security-AES--256--GCM%20%7C%20WebAuthn%20%7C%20RBAC-10B981?style=for-the-badge" alt="Security: AES-256-GCM, WebAuthn, RBAC" />
  </p>

  <p>
    <a href="#screenshots">Screenshots</a> •
    <a href="#core-capabilities">Capabilities</a> •
    <a href="#security-architecture">Security</a> •
    <a href="#quick-start-local-development">Quick Start</a> •
    <a href="#one-click-deploy-to-cloudflare">Deploy</a> •
    <a href="#documentation">Documentation</a>
  </p>
</div>

---

**ClareOS** is a multi-tenant control plane that connects independent Cloudflare accounts via scoped API Tokens or Cloudflare OAuth 2.0, synchronizes Worker inventories, manages multi-module JS/TS source packages, and orchestrates isolated bulk & canary deployments across 1 to 100+ Cloudflare accounts.

## Screenshots

### Multi-Account Control Plane Dashboard

Manage connected Cloudflare accounts, monitor token health, organize environment deployment tiers, and navigate Workers, Resources (D1/R2/KV), Deployments, Proxy Gateways, and Security from a unified light or dark workspace.

![ClareOS Cloudflare Multi-Account Center Dashboard](./docs/screenshots/dashboard-multi-account.png)

### Landing Hero & Control Plane Architecture

Public overview showcasing ClareOS's tenant-isolated architecture across the Identity & RBAC Gate, AES-256-GCM Secret Vault, D1/R2/KV/Queues bindings, and Multi-Account Workers with Primary Wildcard Proxy routing.

![ClareOS Landing Hero and Control Plane Architecture](./docs/screenshots/landing-hero-architecture.jpg)

### Core Platform Capabilities

Six integrated modules covering fleet sync, concurrent bulk & canary rollouts, custom-hostname Worker proxy gateways, the CodeMirror multi-module IDE & Git auto-deploy, GraphQL observability & live tailing, and multi-organization RBAC.

![ClareOS Core Capabilities Bento Grid](./docs/screenshots/landing-core-capabilities.jpg)

### Security Architecture & Getting Started Workflow

Defense-in-depth security controls paired with a four-step workflow from local startup or edge deployment to your first multi-account Worker rollout.

![ClareOS Security Architecture and Getting Started Workflow](./docs/screenshots/landing-security-getting-started.jpg)

### Public Documentation Center & FAQ

Complete built-in documentation hub and searchable FAQ accessible without signing in—covering installation, environment variables, Cloudflare bindings, proxy routing, RBAC, and troubleshooting.

| Public Documentation Center | Frequently Asked Questions |
| :---: | :---: |
| ![ClareOS Public Documentation Center](./docs/screenshots/landing-documentation-center.jpg) | ![ClareOS Frequently Asked Questions](./docs/screenshots/landing-faq.jpg) |

## Core Capabilities

| Module | What It Delivers |
| --- | --- |
| **Multi-Account Connectivity** | Connect independent accounts via scoped Cloudflare API Tokens or Cloudflare OAuth 2.0 (Authorization Code + PKCE), assign environment groups/aliases, and bulk-import fleets. |
| **Worker Inventory Sync** | Manual and scheduled (15-minute Cron Trigger) sync fetching scripts, versions, deployments, and settings while detecting remote deletions and external edits without overwriting local projects. |
| **Multi-Module Project Workspace** | Edit multi-file JS/TS/JSON/SQL/HTML packages in CodeMirror, upload `.zip` archives (with Zip-Slip traversal protection) or GitHub repos, and manage compatibility dates, bindings, and encrypted secrets. |
| **Bulk & Canary Deployments** | Deploy a project to selected or all accounts concurrently with per-account script name overrides, `create-new` / `update-existing` modes, Cloudflare Queues concurrency, idempotency keys, exponential retries, percentage canary splits, and CSV/JSON audit exports. |
| **Centralized Worker Proxy** | Expose Workers deployed in secondary accounts (`*.workers.dev`) behind custom hostnames and a Primary Account wildcard route (`*.sub.example.com/*`) with SSRF protection, IP allowlists, CORS, API keys, HS256 JWT checks, and live metadata logging. |
| **Version History & R2 Rollback** | Immutable source and configuration snapshots preserved in R2 with one-click per-account or fleet-wide rollback. |
| **Observability & Alerts** | Query Cloudflare GraphQL Edge Analytics, open live-tail logging sessions, and route signed HMAC-SHA256 webhook alerts on failed batches or threshold breaches. |
| **Multi-Organization RBAC** | Operate multiple isolated organizations from a single user account with 5 built-in roles, 24 granular permission keys, email invitations, and downloadable audit logs. |

## Security Architecture

- **AES-256-GCM Credential Vault**: All Cloudflare API tokens, OAuth access/refresh tokens, and Worker secrets are encrypted server-side via Web Crypto AES-256-GCM with versioned key rotation (`ENCRYPTION_KEY_PREVIOUS`) and are never returned to browser clients.
- **Identity, MFA & Passkeys**: Argon2id password hashing, TOTP two-factor authentication with single-use recovery codes, WebAuthn FIDO2 passkeys, and optional Google/GitHub/Microsoft SSO.
- **Session & Request Hardening**: HttpOnly cookies with idle/absolute TTLs, device-level session revocation, mandatory CSRF validation on mutations, nonce-based CSP headers, and strict SSRF + Zip-Slip guards.

## Quick Start (Local Development)

```bash
bun install --frozen-lockfile
bun run test
bun run dev
```

Open `http://localhost:3000` and register an organization and Super Admin user.

## One-Click Deploy to Cloudflare

ClareOS is pre-configured for installation-independent Cloudflare deployment with automatic discovery and safe provisioning of **D1 (`DB`)**, **R2 (`SOURCE_BUCKET`)**, and **KV (`APP_KV`)** — compatible with both **Workers Free** and **Workers Paid** plans, and supporting self-hosted Node.js (`npm run build && npm run start`) out of the box:

[![Deploy to Cloudflare](https://deploy.workers.cloudflare.com/button)](https://deploy.workers.cloudflare.com/?url=https://github.com/ClareOS/ClareOS)

> **Important Workers Builds Settings:** When deploying via **Deploy to Cloudflare** (or **Cloudflare Workers Builds** from `ClareOS/ClareOS` or your fork), set **Build command** to `npm run build`, **Deploy command** to `npm run deploy`, and **Production branch** to `main`. Bare `wrangler deploy` is intentionally blocked so D1 migrations and Stage 5 schema verification always complete before Worker rollout.

**Local deployment:**

```bash
npm install
npm run build
npm run deploy
```

**Cloudflare Workers Builds (native Git integration):**
- **Build command:** `npm run build`
- **Deploy command:** `npm run deploy`
- **Production branch:** `main`
- **Preview / Staging branches:** `npm run deploy -- --env=preview` / `npm run deploy -- --env=staging`

`npm run build` validates TypeScript, local D1 migrations, `wrangler.toml`, frontend assets (`dist/`), and the Worker bundle (`build/worker/cloudflare-entry.js`) with **zero** Cloudflare credentials. `npm run deploy` authenticates with Cloudflare, inspects live Worker bindings (safely provisioning missing `clareos-db` / `clareos-app-kv` when a fresh Worker or an unbound Worker stub lacks a `DB` binding, while refusing to overwrite an existing bound D1 database), activates automatic D1/KV source storage fallback when R2 is disabled on the account, binds resolved IDs strictly into an ephemeral config (never mutating `wrangler.toml`), runs ordered D1 migrations + Stage 5 schema verification, deploys the Worker, provisions any missing secrets without overwriting existing keys, and verifies `GET /api/health`.

On Cloudflare Workers, `/api/*`, `/_proxy-gateway/*`, and `/.well-known/*` always execute before SPA static assets (`run_worker_first`), `APP_URL` is auto-detected for `*.workers.dev` deployments when unset, and optional integrations (AI, email delivery, external OAuth, broker) degrade cleanly without blocking user registration or sign-in. See [DEPLOYMENT.md](./DEPLOYMENT.md) and [docs/getting-started/installation.md](./docs/getting-started/installation.md) for full Cloudflare and self-hosted setup details.

## Documentation

### Complete ClareOS User & Admin Guide (`docs/`)

- **[Documentation Home](./docs/README.md)** — Full learning paths for first-time users, operators, developers, and administrators
- [Prerequisites & Installation](./docs/getting-started/installation.md) — Step-by-step local setup and optional Cloudflare deployment guide
- [Complete Settings Reference](./docs/configuration/complete-settings-reference.md) — Every environment variable, encryption key, Cloudflare binding, organization preference, project option, and proxy policy field
- [Connect a Cloudflare Account](./docs/tutorials/connect-cloudflare.md) — Scoped API tokens, OAuth 2.0, and bulk fleet import
- [Users, Roles & Permissions](./docs/administration/users-and-roles.md) — The 5 roles, 24 permission keys, and admin bootstrap/recovery policy
- [Troubleshooting Guides](./docs/troubleshooting/common-problems.md) — Diagnosing auth, deployment, proxy, Cloudflare API, and config issues
- [FAQ](./docs/faq.md) & [Glossary](./docs/glossary.md)

### Root Technical Reference Docs

*Note: Consult [docs/README.md](./docs/README.md) alongside the architecture documents below for full schema coverage across migrations `0001`–`0037`.*

- [ARCHITECTURE.md](./ARCHITECTURE.md) — System architecture, module boundaries, and queue pipeline
- [DATABASE.md](./DATABASE.md) — D1 relational schema and migration guide
- [SECURITY.md](./SECURITY.md) — Threat model, encryption, RBAC, and security checklist
- [DEPLOYMENT.md](./DEPLOYMENT.md) — Exact Cloudflare D1, R2, Queues, KV, OAuth, and Worker deployment commands
- [API.md](./API.md) — Documented REST API endpoints
- [PROXY_ARCHITECTURE.md](./PROXY_ARCHITECTURE.md) — Multi-account Worker Proxy architecture, wildcard routes, and observability boundaries
- [PROXY_SETUP.md](./PROXY_SETUP.md) — Token permissions, DNS prerequisites, setup steps, and troubleshooting
- [PROXY_API.md](./PROXY_API.md) — Worker Proxy REST API reference
- [PROXY_SECURITY.md](./PROXY_SECURITY.md) — Multi-tenant proxy security model and protections
- [CONTRIBUTING.md](./CONTRIBUTING.md) — Development workflow and testing standards

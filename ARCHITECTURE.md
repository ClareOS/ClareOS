# Architecture

## High-Level Topology

```
Browser (React + Vite + Tailwind)
  │
  ▼ HTTPS (Session Cookie + CSRF / Bearer)
Cloudflare Application Worker (Hono + Zod)
  ├── D1 Database (Relational state, encrypted credentials, jobs, audit logs)
  ├── R2 Bucket (Module source files & immutable revision snapshots)
  ├── KV Namespace (Rate limiting & ephemeral notices)
  ├── Cloudflare Queues (DEPLOY_QUEUE + clareos-deploy-dlq)
  └── Cron Triggers (*/15 * * * * scheduled account sync)
        │
        ▼ Independent REST calls (Bearer API Token / OAuth Token)
  [Cloudflare Account A]  [Cloudflare Account B]  [Cloudflare Account N]
```

## Backend Modules (`src/worker/`)

| Module | Responsibility |
| --- | --- |
| `src/worker/index.ts` | Hono application, strict CORS, security headers, queue batch consumer, scheduled cron entry |
| `src/worker/cloudflare-entry.ts` | Native Cloudflare Workers export (`fetch`, `queue`, `scheduled`, `ASSETS`) |
| `src/worker/crypto.ts` | Argon2id password hashing, Web Crypto AES-256-GCM encryption, PKCE S256, secret redaction |
| `src/worker/security.ts` | Session middleware, CSRF validation, KV sliding-window rate limiter, RBAC, ZIP path sanitizer, audit logger |
| `src/worker/cloudflare-api.ts` | Official Cloudflare API v4 & OAuth 2.0 HTTP client with `429 Retry-After` handling |
| `src/worker/services/credentials.ts` | Backend-only token decryption and automatic OAuth refresh |
| `src/worker/services/inventory.ts` | Account Worker inventory sync with remote deletion & external change detection |
| `src/worker/services/projects.ts` | Source validation, R2 immutable revision snapshots, and encrypted binding storage |
| `src/worker/services/deployment-engine.ts` | Bulk batch creation, idempotency, isolated queue job execution, retries with jitter, rollback |

## Local Runtime Adapters (`src/runtime/` & `server.ts`)

For local development and self-hosted Node execution (Node 22+), `server.ts` bridges Express + Vite middleware directly to the Hono `createWorkerApp()` using:
- `LocalD1Database` (`node:sqlite`) executing `migrations/` (`0001_initial.sql` through `0037_phaseE_integrity_closeout.sql`)
- `LocalR2Bucket` (filesystem-backed with `path.resolve` confinement)
- `LocalKVNamespace` (TTL-aware store)
- `LocalQueue` (async queue consumer with retry timers and DLQ tracking)

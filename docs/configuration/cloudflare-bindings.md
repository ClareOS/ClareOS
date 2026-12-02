# Cloudflare Bindings & Infrastructure

ClareOS runs identically against Cloudflare Workers bindings (`wrangler.toml`) in production or local Node.js emulators (`src/runtime/*`) during local development and Vitest runs.

---

## 1. Control Plane Bindings (`wrangler.toml`)

| Binding Name | Cloudflare Type | Local Emulator (`server.ts`) | Required? | Purpose |
| --- | --- | --- | --- | --- |
| `DB` | `[[d1_databases]]` | `LocalD1Database` (`.data/worker-manager.db`) | **Yes** | Primary relational database for all orgs, users, encrypted credentials, projects, deployments, proxy mappings, and audit logs |
| `SOURCE_BUCKET` | `[[r2_buckets]]` | `LocalR2Bucket` (`.data/r2/`) | **Yes** | Stores Worker source files, immutable project revisions, and snapshots |
| `APP_KV` | `[[kv_namespaces]]` | `LocalKVNamespace` (`.data/local-kv.db`) | **Yes** | Stores temporary OAuth PKCE/state tokens, MFA setup tokens, multi-org selection challenges, proxy cache, and KV rate-limit fallback |
| `ASSETS` | `[assets]` | Vite middleware / `./dist` static | **Yes** (Worker SPA) | Serves SPA assets (`not_found_handling = "single-page-application"`, `run_worker_first = ["/api/*", "/_proxy-gateway/*"]`) |
| `DEPLOY_QUEUE` | `[[queues.producers]]` & `consumers` | `LocalQueue` (`.data/local-queue.db`) | **Optional** (Paid plan) | Queues bulk deployment jobs; omitted by default in `wrangler.toml` so Workers Free plans fall back cleanly to `ctx.waitUntil` |

### Enabling Optional `DEPLOY_QUEUE` (Workers Paid Plan)
Uncomment lines 27–36 in `wrangler.toml` (`clareos-deploy-queue`, `max_batch_size = 5`, `max_batch_timeout = 5`, `max_retries = 3`, `dead_letter_queue = "clareos-deploy-dlq"`) and create the queues in Cloudflare before deploying.

---

## 2. Cron Trigger Configuration (`wrangler.toml`)

```toml
[triggers]
crons = ["*/15 * * * *"]
```

Runs `handleScheduledSync(env)` every 15 minutes (`src/worker/index.ts`), performing:
1. `syncAllConnectedAccounts(env)` — Syncs Worker inventory for connected accounts whose organization's `sync_interval_minutes` has elapsed.
2. `cleanupExpiredAuthRecords(env)` — Prunes expired sessions, challenges, verification tokens, password resets, OAuth states, rate-limit buckets, and aged login history.

---

## 3. Standalone Primary Proxy Worker Bindings

When ClareOS deploys a **Primary Proxy Worker** (`clareos-proxy`) via **Worker Proxy** (`src/proxy-worker/bundle-builder.ts`), the standalone edge proxy accepts:

| Binding Name | Type | Purpose |
| --- | --- | --- |
| `PROXY_KV` (or `APP_KV`) | KV Namespace | Caches resolved hostname mappings (`30s` positive TTL, `120s` negative tombstone) and fallback rate limiting |
| `RATE_LIMITER_DO` | Durable Object (`RateLimiterDurableObject`) | Strongly consistent atomic per-IP/per-hostname rate limiting across edge PoPs |
| `PROXY_MAPPINGS_JSON` | Optional Worker Variable | Static/fallback JSON mapping map if `DB`/`PROXY_KV` lookup is supplemented |
| `DB` | Optional D1 | Optional central telemetry & mapping lookup if bound directly |
| `ENVIRONMENT`, `RATE_LIMIT_STRICT`, `PROXY_STRICT_RATE_LIMIT` | Vars | Controls fail-closed `503` rate-limiter enforcement (strict by default in standalone proxy manifests unless `'false'`) |

Use `GET /api/proxy/deployment-config?scriptName=clareos-proxy` to inspect the generated Durable Object migration & Wrangler manifest for any Primary Proxy script name.

---

## 4. Compatibility Settings (`wrangler.toml`)

- `main = "src/worker/cloudflare-entry.ts"`
- `compatibility_date = "2026-01-01"`
- `compatibility_flags = ["nodejs_compat"]` (required for `@noble/hashes` Argon2id and Node compatibility helpers inside Workers)

---

## Related Documentation

- [Prerequisites](../getting-started/prerequisites.md)
- [Environment Variables](./environment-variables.md)
- [Complete Settings Reference](./complete-settings-reference.md)

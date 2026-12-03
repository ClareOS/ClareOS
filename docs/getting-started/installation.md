# Installation

This guide walks through installing ClareOS locally using Node.js (`server.ts`), initializing the local SQLite/D1 database, verifying tests, and preparing an optional Cloudflare build.

---

## 1. Obtain the Source Code

Clone the repository or unpack the project workspace into your working directory:

```bash
git clone <YOUR_REPOSITORY_URL> clareos
cd clareos
```

---

## 2. Install Dependencies

Install all frontend, worker, and runtime dependencies declared in `package.json`:

```bash
bun install --frozen-lockfile
```

> **Note:** ClareOS uses **Bun** (`bun.lock`, `packageManager: "bun@1.4.4"`) across CI, deployment, and local scripts, with Node.js 22+ runtime support for `server.ts` and `tsx`.

---

## 3. Configure Local Environment Variables

Copy `.env.example` to `.env`:

```bash
cp .env.example .env
```

By default, `.env.example` sets `ENVIRONMENT="development"` and `APP_URL="http://localhost:3000"`. In development mode:

- If `ENCRYPTION_KEY` is left empty, `ensureAutoEncryptionKey` automatically generates and persists a durable key into local SQLite (`_wm_system_secrets`) and local KV on first boot.
- For consistent restarts or staging/production parity, it is best practice to generate and set explicit `ENCRYPTION_KEY` and `SESSION_SECRET` values right away (see [First-Time Setup](./first-setup.md)).

---

## 4. Database Initialization & Migrations

### Local Development (`server.ts`)

No separate database command is needed for local development. When `bun run dev` or `bun run start` runs `server.ts`, it automatically:

1. Creates `.data/worker-manager.db` (`LocalD1Database`), `.data/local-kv.db` (`LocalKVNamespace`), `.data/local-queue.db` (`LocalQueue`), and `.data/r2/` (`LocalR2Bucket`).
2. Executes all SQL migrations in `migrations/` (`0001_initial.sql` through `0037_phaseE_integrity_closeout.sql`) in order.

### Remote Cloudflare D1 & Cloudflare Workers Builds

When deploying **ClareOS** to Cloudflare Workers via **Cloudflare Workers Builds** (native Git integration), configure the dashboard settings as:

- **Build command:** `bun install --frozen-lockfile && bun run build:ci`
- **Deploy command:** `bun run deploy:workers-ci`

Do **not** configure bare `wrangler deploy` as the Workers Builds Deploy command (`scripts/wrangler-build-guard.ts` blocks unverified `wrangler deploy` because it bypasses D1 migrations and Stage 5 schema verification). See [DEPLOYMENT.md](../../DEPLOYMENT.md) for the full production checklist.

When targeting a real Cloudflare D1 binding (`DB`) manually from a local CLI session, migrations can be applied with:

```bash
bun run deploy:migrate -- --approve-migrations
```

*(Runs the guarded migration pipeline against remote D1.)* On Cloudflare Worker runtime requests, `ensureD1SchemaBootstrapped` also verifies schema readiness without running runtime DDL mutations (`DISABLE_RUNTIME_MIGRATIONS="true"`).

---

## 5. Run the Verification Suite

Confirm the test suite and TypeScript type-checker pass before starting the server:

```bash
bun run test
bun run lint
```

You should see all Vitest suites pass (`tests/*.test.ts`) and zero TypeScript errors from `tsc --noEmit`.

---

## 6. Start the Development Server

Start the combined Express + Hono Worker + Vite middleware server on port `3000`:

```bash
bun run dev
```

Or build the static frontend bundle and run in production-compiled Node mode:

```bash
bun run build
bun run start
```

> **Port configuration:** By default `server.ts` listens on `http://0.0.0.0:3000` (controlled by `PORT`).

---

## 7. Verify Installation

1. Check the API health endpoint:
   ```bash
   curl http://localhost:3000/api/health
   ```
   Expected JSON response:
   ```json
   {"ok":true,"service":"clareos","timestamp":"..."}
   ```
2. Open `http://localhost:3000` in your browser. You should see the **ClareOS** sign-in and organization registration screen.

---

## Next Steps

- Configure your secrets and email/OAuth options in [First-Time Setup](./first-setup.md).
- Register your initial Super Admin account in [First Login & Registration](./first-login.md).

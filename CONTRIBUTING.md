# Contributing to Worker Manager

## Development Workflow

1. Install dependencies:
   ```bash
   bun install --frozen-lockfile
   ```
2. Run TypeScript type checking:
   ```bash
   bun run lint
   ```
3. Run the Vitest automated test suite:
   ```bash
   bun run test
   ```
4. Start the full-stack local server (port 3000):
   ```bash
   bun run dev
   ```
5. Build production frontend assets:
   ```bash
   bun run build
   ```

## Engineering Standards

- Keep all Cloudflare Workers backend code in `src/worker/` free of Node-only APIs so it deploys cleanly to Cloudflare Workers.
- Put local Node adapters (SQLite D1, local R2, local KV, local Queue) strictly inside `src/runtime/`.
- Never commit secrets, API tokens, or `.data/` state.
- All automated tests must mock Cloudflare REST APIs (`fetchImpl`) rather than deploying to live Cloudflare accounts.
- Add D1 schema updates as incremental SQL files in `migrations/`.

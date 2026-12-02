# Frequently Asked Questions (FAQ)

---

### What is the difference between ClareOS and Cloudflare Dashboard?
Cloudflare's built-in dashboard manages one account at a time. **ClareOS** is a unified multi-tenant control plane that connects **many independent Cloudflare accounts** (1 to 100+), lets teams edit multi-module Worker projects with write-only encrypted secrets, deploys to selected accounts in a single batch with retries/rollbacks, and fronts secondary `*.workers.dev` Workers behind custom hostnames via the centralized **Worker Proxy**.

### Can I run ClareOS locally without a Cloudflare account?
Yes, for exploring the UI, authentication, RBAC, organizations, local SQLite D1 (`server.ts`), local R2 (`.data/r2/`), project editing, and ZIP validation. Operations that mutate live Cloudflare resources (connecting live tokens, syncing remote Workers, deploying scripts, querying GraphQL analytics, or managing remote D1/R2/KV) require at least one connected Cloudflare account with appropriate API Token scopes.

### Does ClareOS require a Workers Paid plan to deploy to Cloudflare?
**No.** ClareOS supports both **Workers Free** and **Workers Paid** plans (`wrangler.toml`). On Workers Free plans, keep `[[queues.*]]` commented out in `wrangler.toml`; ClareOS executes deployment batches asynchronously via `ctx.waitUntil` without needing `DEPLOY_QUEUE`.

### How do I create the first administrator user?
Open `/`, click **Create Account**, and register (`POST /api/auth/register`). The first user who registers creates an organization and is automatically granted the `super_admin` role. There is no separate CLI bootstrap script or seed password. See [Admin Bootstrap & Recovery](./administration/admin-bootstrap.md).

### Why can't I invite teammates or create a second organization in production?
Delegation actions (`POST /api/team/invitations`, `POST /api/team/members`, `POST /api/organizations`) enforce `requireVerifiedEmail('delegation')`, which **blocks all unverified users in production** — including `super_admin` — if outbound email delivery (`RESEND_API_KEY` or `EMAIL_WEBHOOK_URL`) is not configured. Configure outbound email and verify your email address first.

### Why did `REQUIRE_EMAIL_VERIFICATION="true"` lock me out?
Setting `REQUIRE_EMAIL_VERIFICATION="true"` disables the production emergency admin bypass (`unconfigured_admin_recovery`). If no email provider is configured (and you didn't sign in via SSO), unverified admins cannot verify their email and will get `403 EMAIL_VERIFICATION_REQUIRED`. Clear `REQUIRE_EMAIL_VERIFICATION` or configure `RESEND_API_KEY` / `EMAIL_WEBHOOK_URL`.

### Can I view a `secret_text` Worker secret after saving it?
**No.** Worker secrets (`secret_text`), Cloudflare API tokens, OAuth tokens, TOTP MFA secrets, and webhook signing secrets are write-only once encrypted with AES-256-GCM. The UI displays `hasSecret: true` so you can overwrite/rotate them anytime, but plaintext secrets are never sent back to browsers.

### What happens if I lose `ENCRYPTION_KEY`?
All previously encrypted Cloudflare tokens, `secret_text` variables, TOTP secrets, and webhook signing secrets become permanently unreadable. Always store `ENCRYPTION_KEY` in a separate secrets manager and use `ENCRYPTION_KEY_PREVIOUS` when rotating keys cleanly.

### How does the difference between `operator` and `developer` work?
Both can deploy existing projects (`workers.deploy`), adjust proxy mappings (`proxy.write`), and run live tails (`monitoring.write`), **but** `operator` intentionally cannot edit Worker code/projects (`projects.write`), modify Worker secrets (`projects.secrets`), add Cloudflare accounts (`accounts.write`), or access/modify D1/R2/KV resources (`resources.write`). Admins can fine-tune individual permissions per member in **Team & Permissions**.

### What's the difference between Domain A SSO and Domain B Cloudflare OAuth?
- **Domain A (`AUTH_GOOGLE_*`, `AUTH_GITHUB_*`, `AUTH_MICROSOFT_*`)** signs users into **ClareOS** itself.
- **Domain B (`CLOUDFLARE_OAUTH_*`)** connects a **Cloudflare account** as a deployment/resource target inside ClareOS.

### Why did `npm run build` fail mentioning a forbidden filename?
`vite.config.ts` performs a pre-build safety check to block accidental bundling of private keys (`.pem`, `.key`), local databases (`.db`, `.sqlite`), `.env*` secrets, `credentials.json`, or scratch artifact filenames (`prompt`, `walkthrough`, `implementation_plan`, `chat_history`). Remove the matching file before building.

---

## Still Stuck?
Browse the [Complete Documentation Map](./README.md#complete-documentation-map) or [Troubleshooting Guides](./troubleshooting/common-problems.md).

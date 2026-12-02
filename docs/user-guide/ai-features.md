# Cloudflare AI, AI Gateway & Engineering Assistants

ClareOS unifies Cloudflare Workers AI, Cloudflare AI Gateway management, encrypted provider credential storage, gateway analytics, a controlled testing playground, and AI-assisted workflow advisors (`src/worker/routes/ai.ts`, `src/worker/routes/cloudflare-ai.ts`).

---

## 1. Prerequisites, Org Toggle & Quotas

- **Connected Cloudflare Account**: Required for Workers AI model discovery, AI Gateway management, provider credential storage, and playground execution.
- **Optional Server Secret (`GEMINI_API_KEY`)**: When configured on the backend server (`.env` for Node.js, or `wrangler secret put GEMINI_API_KEY` for Cloudflare Workers), powers Gemini engineering helpers (`code-assist`, `diagnose`, `sql-assist`, and workflow advisor). The key stays strictly server-side and is never exposed to browsers. When unset, the AI Workflow Advisor can fall back to a connected account's Workers AI text-generation model.
- **Organization Toggle**: Org admins (`org_admin` / `super_admin`) can disable or enable AI across the entire organization via **Settings → Organization Preferences** (`PATCH /api/organization` `{ aiEnabled: boolean }`). When disabled, AI generation endpoints return `HTTP 403`.
- **Permissions**:
  - Reading AI status, model catalogs, gateways, analytics, and running controlled tests requires `ai.use` (enabled on `operator`, `developer`, `org_admin`, `super_admin`; disabled on `viewer`).
  - Creating/updating AI Gateways and provider credentials requires `resources.write` + `requireVerifiedEmail('sensitive')`.
  - Deleting AI Gateways or provider credentials requires `resources.destructive`, `requireVerifiedEmail('sensitive')`, and explicit confirmation (`confirm: true`).
  - Executing AI-proposed infrastructure changes always enforces the target domain permission (`resources.write` for DNS/AI Gateway, `proxy.write` for Proxy, `security.manage` for WAF/Firewall).
- **Rate Limits & Daily Org Quotas**:
  - Per-user burst rate limits: `30` requests per `60` seconds on `/api/ai/*` workflow helpers and `25` requests per `60` seconds on `/api/ai/cloudflare/:accountId/run` and `/playground/run`.
  - Daily organization quota (`ai_usage_daily`): Defaults to `200` requests/day (`AI_DAILY_ORG_REQUEST_LIMIT`) and `500,000` input characters/day (`AI_DAILY_ORG_CHAR_LIMIT`); exceeding either returns `HTTP 429`. Inspect usage via `GET /api/ai/quota`.
- **Secret Redaction**: `redactAiPayload()` and `redactSecrets()` strip API keys, Bearer tokens, PEM blocks, and connection strings from prompts, errors, and audit records.
- **Status Check**: `GET /api/ai/status` and `GET /api/ai/quota` report configuration, policy enablement, and daily usage without consuming quota.

---

## 2. Cloudflare AI & AI Gateway Workspace

Navigate to **Cloudflare AI & Gateway** in the sidebar (`src/components/CloudflareAiView.tsx`):

### A. AI Overview & Capability Diagnostics
- Runs live availability checks (`GET /api/ai/cloudflare/:accountId/overview` & `/availability`) distinguishing `available`, `permission_denied` (`401`/`403` with token scope hints), and `unavailable`.
- Summarizes connected gateways, encrypted provider keys, organization AI policy, and local vs Cloudflare sync posture.

### B. Workers AI Catalog & Schema Discovery
- Queries live Cloudflare account models (`GET /api/ai/cloudflare/:accountId/models`) rather than a static hardcoded catalog.
- Groups discovered models dynamically by Cloudflare task category (e.g., Text Generation, Text Embeddings, Text-to-Image) and inspects live model input/output schemas (`GET /api/ai/cloudflare/:accountId/models/detail`).

### C. AI Gateway Management
- Discovers existing Cloudflare AI Gateways and merges them with ClareOS desired-state profiles (`ai_gateway_profiles`), clearly distinguishing:
  - `saved_only` — staged in ClareOS, not yet pushed to Cloudflare
  - `applied` — applied and verified in Cloudflare
  - `drift` — live Cloudflare gateway settings differ from saved ClareOS desired config
  - `cloudflare_only` — discovered in Cloudflare without a ClareOS profile
- Supports caching (`cacheTtl`, `cacheInvalidateOnUpdate`), log collection (`collectLogs`), gateway auth enforcement (`authentication`), rate limiting (`rateLimitingLimit`, `rateLimitingInterval`, `fixed`/`sliding` technique), ClareOS retry/routing metadata (`retryPolicy`, `routingNotes`), non-destructive updates (`PUT`/`PATCH`), log filtering (`/logs`), and confirmed deletion (`DELETE` with `confirm: true`).

### D. Encrypted Provider Credentials
- Stores third-party AI Gateway provider credentials (`OpenAI`, `Anthropic`, `Google AI Studio`, `Groq`, `Mistral`, `Cohere`, `Perplexity`, `Azure OpenAI`, `AWS Bedrock`, `Custom`, or custom `Workers AI` tokens) encrypted at rest with AES-256-GCM (`ai_provider_credentials`).
- Enforces HTTPS-only SSRF validation (`validateProviderBaseUrl`) for custom/enterprise base URLs.
- Supports key rotation, confirmed deletion, and non-billable verification (`Workers AI`, `OpenAI`, `Google AI Studio`; providers without a non-billable endpoint report `unsupported` honestly). Raw secrets are never returned in API responses or stored in browser storage.

### E. Usage & Analytics
- Aggregates real Cloudflare AI Gateway logs (`GET /api/ai/cloudflare/:accountId/gateways/:gatewayId/analytics`) with time-range, provider, and model filters.
- Displays request volume, success/failure counts, avg & P95 latency, cache hits/misses, provider/model breakdowns, and HTTP/gateway error categories.
- Reports missing telemetry honestly: when Cloudflare logs omit tokens or cost (or when logs return `403`), ClareOS marks metrics as `Unavailable` and never invents token counts or cost estimates.

### F. Controlled AI Playground
- Requires explicit user submission (`POST /api/ai/cloudflare/:accountId/playground/run`)—no automatic inference runs on page load.
- Enforces `32,768`-byte payload limit (`413`), burst rate limits & org daily quota (`429`), configurable `AbortController` timeouts (`504`), server-side secret decryption/redaction, and audit logging.

---

## 3. Integrated ClareOS AI Workflows

### A. AI Workflow Advisor (`Domains / DNS`, `Security Center`, `Worker Proxy`, `AI Gateway`)
- Powered by `POST /api/ai/workflows/diagnose-and-propose`, `POST /api/ai/workflows/proposals/:id/confirm`, and `POST /api/ai/workflows/proposals/:id/reject` (`ai_proposed_changes`).
- AI suggestions never mutate infrastructure automatically: every proposed action is validated deterministically on the backend (e.g., DNS validation rejects private/loopback IPs, WAF validation checks rule expressions), previewed to the user, requires explicit confirmation (`confirm: true`), enforces target RBAC permissions, prevents replay (`409`), and logs audit events.

### B. Engineering Helpers
- **Worker Code Assist (`Projects → Editor`)**: `POST /api/ai/code-assist` supports `generate`, `refactor`, and `explain` modes (`4,000`-char instruction, `40,000`-char file limit).
- **Deployment Failure Diagnosis (`Deployments & Canary → Failed Job`)**: `POST /api/ai/diagnose` analyzes error messages (`8,000` chars) and sanitized logs (`16,000` chars) into structured `summary`, `rootCause`, and `remediationSteps`.
- **D1 SQL Assist (`Resources → D1 SQL Console`)**: `POST /api/ai/sql-assist` drafts SQLite/D1 SQL from schema DDL (`sqlite_master`) with an `isWriteOperation` indicator for manual review prior to execution.

---

## Related Documentation

- [Projects & Multi-Module Editor](./projects.md)
- [Resources (D1, R2, KV, Queues, Domains)](./resources.md)
- [Secrets & Credential Management](../configuration/secrets.md)

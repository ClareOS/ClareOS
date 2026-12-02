# Cloudflare Service Integration Matrix

This matrix documents every Cloudflare service supported by ClareOS, its integration mechanism, required Cloudflare permissions, and multi-tenant RBAC guards.

| Service | Integration Layer | SDK / API Coverage | Required CF Permission(s) | ClareOS RBAC Permission |
|---|---|---|---|---|
| **Accounts & OAuth** | `src/integrations/cloudflare/accounts/`, `oauth/` | Official `cloudflare` SDK (`accounts.list`, `accounts.get`) + CF OAuth 2.0 endpoints | `Account Settings:Read`, `User Details:Read` | `accounts.read`, `accounts.write`, `accounts.delete` |
| **Workers Scripts, Versions & Deployments** | `src/integrations/cloudflare/workers/` + `Wrangler` | `cloudflare` SDK (`workers.scripts.*`, `workers.beta.*`) + multipart upload & Wrangler CLI workflow | `Workers Scripts:Read/Edit`, `Workers Routes:Edit` | `workers.read`, `workers.write`, `workers.deploy`, `workers.delete` |
| **DNS & Zones** | `src/integrations/cloudflare/dns/` | `cloudflare` SDK (`zones.list`, `zones.create`, `dns.records.*`, import/export) | `Zone:Read`, `DNS:Read/Edit` | `resources.read`, `resources.write`, `resources.destructive` |
| **D1 Databases** | `src/integrations/cloudflare/d1/` | `cloudflare` SDK (`d1.database.*`) + SQL console + schema export | `D1:Read/Edit` | `resources.read`, `resources.write`, `resources.destructive` |
| **Workers KV** | `src/integrations/cloudflare/kv/` | `cloudflare` SDK (`kv.namespaces.*`) + bulk key operations | `Workers KV Storage:Read/Edit` | `resources.read`, `resources.write`, `resources.destructive` |
| **R2 Storage** | `src/integrations/cloudflare/r2/` | `cloudflare` SDK (`r2.buckets.*`) + object operations, lifecycle & usage | `Workers R2 Storage:Read/Edit` | `resources.read`, `resources.write`, `resources.destructive` |
| **Queues** | `src/integrations/cloudflare/queues/` | `cloudflare` SDK (`queues.*`) + consumer/producer/DLQ config | `Queues:Read/Edit` | `resources.read`, `resources.write`, `resources.destructive` |
| **Durable Objects** | `src/integrations/cloudflare/durable-objects/` | `cloudflare` SDK (`durableObjects.namespaces.*`) + binding/migration metadata | `Workers Scripts:Read` | `resources.read` |
| **Analytics & Analytics Engine** | `src/integrations/cloudflare/analytics/` | GraphQL `workersInvocationsAdaptive` + Analytics Engine SQL (`/analytics_engine/sql`) | `Account Analytics:Read` | `monitoring.read` |
| **Security Center (WAF & Firewall)** | `src/integrations/cloudflare/security/` | `cloudflare` SDK (`rulesets.*`, `firewall.*`, `securityCenter.*`) | `Firewall Services:Read/Edit`, `Zone WAF:Read/Edit` | `security.manage` |
| **Cloudflare Access (Zero Trust)** | `src/integrations/cloudflare/access/` | `Cf-Access-Jwt-Assertion` JWKS verification + `zeroTrust.access.*` apps/policies | `Access: Apps and Policies:Read/Edit` | `security.manage` |
| **Cloudflare Turnstile** | `src/integrations/cloudflare/turnstile/` | Siteverify API (`challenges.cloudflare.com/turnstile/v0/siteverify`) + Turnstile widget API | `Turnstile:Read/Edit` | `security.manage` |
| **Workers AI & AI Gateway** | `src/integrations/cloudflare/ai/` | `cloudflare` SDK (`ai.models.*`, `ai.run`, `aiGateway.*`) | `Workers AI:Read/Edit`, `AI Gateway:Read/Edit` | `ai.use`, `resources.write` |

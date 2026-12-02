# Worker Proxy Security Model

## Plain-Language Security Guarantees

1. **Multi-Tenant Organization Isolation**: Every proxy mapping, route record, operation history row, health check, and proxy log is strictly scoped to the organization that created it. Users in one organization cannot view, test, modify, or delete proxy routes belonging to another organization.
2. **Role-Based Access Control (RBAC)**:
   - `viewer` users can inspect proxy status, mappings, and metadata logs, but are blocked (`403`) from creating, editing, testing, enabling, disabling, retrying, or deleting proxy mappings or routes.
   - `developer` users can manage proxy mappings and run health tests.
   - `org_admin` and `super_admin` users can additionally delete unused Cloudflare zone routes.
3. **Encrypted Account Credentials**: Primary and Secondary Cloudflare API tokens and OAuth tokens are encrypted at rest with AES-256-GCM inside ClareOS and are never sent to browser clients, embedded into the deployed Primary Proxy Worker, or written to proxy logs.
4. **Upstream Destination & SSRF Safeguards**:
   - Upstream targets must use `https://` (`http://`, embedded credentials, and non-standard protocols are rejected) and default to verified `*.workers.dev` origins; non-`workers.dev` custom HTTPS origins require explicit opt-in (`allowCustomHttpsOrigin: true`) on both creation and updates.
   - Loopback (`127.0.0.1`, `::1`, `localhost`), link-local / cloud metadata addresses (`169.254.169.254`), and private network ranges (`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`, `fc00::/7`) are blocked, and custom HTTPS hostnames are resolved against public DNS (A/AAAA) on save/update to mitigate DNS rebinding and SSRF.
   - Outbound proxy requests disable automatic redirects (`redirect: 'manual'`) so upstream redirects cannot bounce traffic to disallowed internal addresses.
   - Strict upstream timeouts (`15s` for proxied traffic, `8s` for health probes) prevent hung upstream Workers from exhausting gateway resources.
5. **Safe Header Forwarding & Sanitization**:
   - The public `Host` header is never blindly forwarded to the upstream `*.workers.dev` origin (preventing host-routing mismatches and TLS SNI issues).
   - Untrusted client `X-Forwarded-Host`, `X-Forwarded-Proto`, and hop-by-hop headers (`Connection`, `Transfer-Encoding`, `Upgrade`, etc.) are stripped and replaced with sanitized values derived from the verified request host.
   - Sensitive request headers (`Authorization`, `Cookie`) and response headers (`Set-Cookie`) are stripped by default unless explicitly enabled per mapping.
6. **Metadata-Only Logging & Secret Redaction**:
   - Proxy logs store only request metadata (correlation ID, hostname, method, path without sensitive query values redacted if needed, upstream hostname, status code, latency, and error category). Request bodies, response bodies, cookies, authorization headers, and API tokens are never stored.
7. **Abuse & Rate Limiting**:
   - Mapping creation/mutations and health check probes (`/api/proxy/mappings/:id/test`) use fail-closed D1 atomic sliding-window counters per organization and mapping.
   - Edge gateway rate limits use `RateLimiterDurableObject` (`RATE_LIMITER_DO`) with serialized storage, rollover + `alarm()` bucket expiration, and fail-closed `503` on storage failures. Production/strict mode refuses non-atomic KV fallback (`503 RATE_LIMIT_STRICT_DO_REQUIRED`), while non-strict dev KV fallback emits `X-RateLimit-Mode: kv-non-atomic` and `X-RateLimit-Warning`.
   - Shared Cloudflare Worker Routes cannot be deleted while active mappings depend on them (`409 Conflict`).

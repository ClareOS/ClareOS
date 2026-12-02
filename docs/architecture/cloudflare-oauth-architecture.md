# Cloudflare OAuth Architecture

## Separation of Concerns

ClareOS maintains a strict boundary between **ClareOS User Authentication** (who is signed into ClareOS) and **Cloudflare Account OAuth** (which external Cloudflare accounts an organization has authorized ClareOS to manage).

| Concern | Mechanism | Storage |
| --- | --- | --- |
| ClareOS User Sign-In | Email/Password (Argon2id), Magic Link, Email OTP, Google/GitHub/Microsoft OAuth, Passkeys (WebAuthn), TOTP, `wm_session` | `users`, `sessions`, `user_oauth_accounts`, `organizations`, `organization_members` |
| Central Broker OAuth (`CLAREOS_BROKER_BASE_URL`) | Installation-bound S2S broker (configured via `CLAREOS_BROKER_BASE_URL`) with domain verification, HKDF-SHA256 HMAC signing, PKCE `S256`, and `clareos_broker_bind` CSRF binding | `broker_installations`, `broker_oauth_states`, `broker_oauth_pending`, `cloudflare_accounts` |
| Direct Cloudflare OAuth 2.0 (Fallback) | Self-hosted Cloudflare OAuth app (`dash.cloudflare.com/oauth2/*`) with PKCE `S256` | `cloudflare_accounts`, `oauth_states`, `cloudflare_oauth_connections` |
| Scoped API Tokens | Cloudflare account-scoped API tokens (`verifyTokenAndAccount`) | `cloudflare_accounts` |
| Zero Trust Admin Gate (Optional) | Cloudflare Access (`Cf-Access-Jwt-Assertion` verified via team JWKS) | Request-scoped Zero Trust context |

**Identity Separation Rules**:
- Cloudflare OAuth (`purpose: 'login'`) is strictly prohibited (`403 IDENTITY_SEPARATION_FORBIDDEN`) and never creates ClareOS users, mints `wm_session`, auto-links users by email, or handles local ClareOS sign-in.
- Local ClareOS authentication never depends on `CLAREOS_BROKER_ENABLED` or `CLAREOS_BROKER_BASE_URL` reachability.

---

## Central Broker (`ClareOS/auth`) Integration Architecture

### 1. Installation Ownership, Registration & Domain Verification

A broker installation is bound **once per deployment origin** (`https://<app-origin>`):

1. **Registration (`POST /api/integrations/broker/register`, `org_admin` + `security.manage`)**:
   - Registers the canonical origin and exact callback URL (`${origin}/api/v1/installation/cloudflare/callback`) with your configured `CLAREOS_BROKER_BASE_URL` (no maintainer URL is hardcoded by default).
   - Encrypts the issued `installationSecret` (`clsec_*`) and `verificationToken` using AES-256-GCM before storing them in `broker_installations`.
   - Any existing `verified` installation for the same origin **remains operational** while a new registration is `pending_verification`; superseded only after the new registration passes domain verification.
2. **Proof of Domain Control**:
   - **HTTP Well-Known**: `GET /.well-known/clareos-auth-verification` returns `{ service: 'clareos-auth', installationId, domain, challengeToken }` with `Cache-Control: no-store` while an unexpired challenge is active.
   - **DNS TXT**: `_clareos-auth-challenge.<domain>` TXT record verification.
   - Triggered via `POST /api/integrations/broker/verify-domain`.

### 2. S2S Request Signing & Transport Hardening

- **HKDF-SHA256 HMAC Signing (`signClareOsBrokerRequest`)**:
  - Derives a 256-bit HMAC-SHA256 key from `SHA256(installationSecret)` using HKDF salt `clareos-auth-hkdf-v1` and info `clareos-auth/v1/broker-signed-request-v1`.
  - Canonical payload: `METHOD\nPATHNAME\nINSTALLATION_ID\nTIMESTAMP\nNONCE\nSHA256_HEX(BODY)`.
  - Pathname canonicalization rejects query strings, fragments, and non-root paths prior to signing.
  - Sends `X-ClareOS-Installation-Id`, `X-ClareOS-Timestamp`, `X-ClareOS-Nonce`, and `X-ClareOS-Signature`.
- **Upstream Signing Coverage in `ClareOS/auth`**:
  - Verified S2S HMAC-signed endpoints: `POST /api/v1/broker/installations/:id/rotate-secret`, `/api/v1/broker/oauth/cloudflare/init`, `/api/v1/broker/oauth/handoff/redeem`, `/api/v1/broker/oauth/cloudflare/refresh`, `/api/v1/broker/oauth/cloudflare/revoke`.
  - Unsigned upstream endpoint (header secret check only): `POST /api/v1/broker/installations/:id/verify-domain`.
- **SSRF & Transport Policy (`normalizeBrokerBaseUrl`)**:
  - HTTPS is mandatory in production (`ENVIRONMENT=production`), redirects are rejected (`redirect: 'manual'`), and loopback/private/link-local/CGNAT IP literals and `.internal` hostnames are blocked.

### 3. Installation & Connection Lifecycle States

- **Installation States (`broker_installations.status`)**: `unregistered`, `pending_verification`, `verified`, `revoked`, `migrated`.
- **Rotation States (`broker_installations.rotation_state`)**: `idle`, `in_progress` (D1 lease `rotation_lock_id` / `rotation_lock_until`), `recovery_required`.
- **Account Connection States (`cloudflare_accounts.status`)**: `pending`, `connected`, `expired`, `error`, `disconnected`, accompanied by `scope_grant_status` (`full`, `partial`, `unknown_omitted`) and `upstream_revocation_status` (`upstream_confirmed`, `upstream_unsupported`, `upstream_failed`).

### 4. Secret Rotation, Recovery & Deactivation

- **Concurrency-Safe Rotation (`POST /api/integrations/broker/rotate-secret`)**:
  - Acquires an atomic 30-second D1 rotation lease (`acquireBrokerRotationLock`, returning `409 Conflict` if already held).
  - Preserves the previous secret ciphertext in `previous_installation_secret_encrypted` before storing the new secret.
  - On pre-mutation `4xx` errors, releases the lease cleanly back to `idle`; on ambiguous `5xx`/network failures, marks `rotation_state = 'recovery_required'` without losing the previous snapshot.
- **Secret Recovery (`POST /api/integrations/broker/recover-secret`)**:
  - Supports `mode: 'restore_previous'` (re-promotes encrypted snapshot) or `mode: 'set_secret'` (stores a manually verified replacement secret).
- **Installation Deactivation (`POST /api/integrations/broker/deactivate`)**:
  - Transitions active installations for the deployment origin to `revoked`, scrubs `installation_secret_encrypted` / `iv` to `[REVOKED]`, clears verification tokens, and flags broker-managed `cloudflare_accounts` (`status = 'error'`) for explicit operator reconnection.

### 5. Callback Anti-State-Burning & Concurrent Refresh Safety

1. **Broker OAuth Initiation (`POST /api/accounts/broker/oauth/start`)**:
   - Generates cryptographic `installationState`, `nonce`, PKCE `codeVerifier`/`codeChallenge` (`S256`), and `browserBindSecret`.
   - Sets `clareos_broker_bind` cookie (`HttpOnly; SameSite=Lax; Path=/api/v1/installation/cloudflare/callback`, plus `Secure` in production).
2. **Callback Verification (`GET /api/v1/installation/cloudflare/callback`)**:
   - Verifies active `wm_session` cookie and `clareos_broker_bind` cookie.
   - Looks up `broker_oauth_states` and validates expiration, `consumed_at IS NULL`, `user_id`, `organization_id`, and `browser_binding_hash` **before** consuming the state row or scrubbing secrets (preventing cross-session state burning).
   - Atomically marks `consumed_at`, scrubs `nonce_encrypted` and `code_verifier_encrypted`, redeems the handoff code with the broker, verifies matching `installationId`, and either connects directly or issues a single-use `broker_oauth_pending` selector token (`POST /api/accounts/broker/oauth/confirm`, which re-verifies that the issuing installation is not revoked).
3. **Single-Flight Token Refresh (`resolveAccountToken`)**:
   - Deduplicates near-expiry refreshes within an isolate (`inFlightTokenRefreshes`) and across isolates via a 15-second D1 lease (`refresh_lock_id` / `refresh_lock_until`).
   - Preserves valid unexpired tokens on transient broker failures and marks accounts `expired` on `401`/`403` `OAUTH_REVOKED`.

### 6. Production Activation Gate (`CLAREOS_BROKER_ENABLED`)

- `CLAREOS_BROKER_ENABLED` defaults to `"false"` (fail-closed) in `wrangler.toml` and `.env.example`.
- Run `npm run broker:check` (`scripts/check-broker-health.ts`) to inspect live broker readiness (`/health`, `/ready`, `/api/v1/integrations/config`, `/api/v1/integrations/openapi.json`) non-destructively; note `/.well-known/openid-configuration` returning HTTP `404` is expected because `ClareOS/auth` does not act as a ClareOS user OIDC IdP.

---

## Cloudflare Self-Managed Direct OAuth 2.0 + PKCE Flow

ClareOS implements the official Cloudflare OAuth 2.0 Authorization Code + PKCE (`S256`) public client flow in `src/worker/routes/cloudflare-integrations.ts` (alongside legacy `/api/accounts/oauth/*` compatibility in `src/worker/routes/accounts.ts`):

1. **Endpoints & Client Mode (`token_endpoint_auth_method: 'none'`)**:
   - Authorization: `https://dash.cloudflare.com/oauth2/auth`
   - Token: `https://dash.cloudflare.com/oauth2/token`
   - Revoke: `https://dash.cloudflare.com/oauth2/revoke`
   - UserInfo: `https://dash.cloudflare.com/oauth2/userinfo`
   - OpenID Discovery: `https://dash.cloudflare.com/.well-known/openid-configuration`
   - Only `CLOUDFLARE_OAUTH_CLIENT_ID` and `CLOUDFLARE_OAUTH_REDIRECT_URI` (or derived `${APP_URL}/api/integrations/cloudflare/callback`) are required; `CLOUDFLARE_OAUTH_CLIENT_SECRET` is optional and never exposed to browsers.
2. **Initiation (`GET/POST /api/integrations/cloudflare/connect`)**:
   - Requires authenticated ClareOS user with `accounts.write` permission, CSRF/Origin validation, and verified email (`sensitive` mode).
   - Resolves least-privilege scopes from selected features (`CLOUDFLARE_OAUTH_FEATURES` in `src/integrations/cloudflare/oauth/index.ts`), generates a 32-byte cryptographic `state` (stored as SHA-256 hash in `oauth_states` with 10-minute TTL) and PKCE `code_verifier` / `code_challenge` (`S256`, encrypted at rest).
   - Validates `redirectUri` against trusted origins and allowed callback paths before redirecting or returning `{ url }`.
3. **Callback & Explicit Account Consent (`GET /api/integrations/cloudflare/callback`)**:
   - Atomically consumes `oauth_states` (`consumed_at IS NULL AND expires_at > now` + `code_verifier_encrypted = '[CONSUMED]'`) to prevent replay and race conditions, and validates optional `wm_session` binding.
   - Performs server-side `POST https://dash.cloudflare.com/oauth2/token` exchange using `client_id`, `code`, `redirect_uri`, and `code_verifier` (omitting `client_secret` for public PKCE clients).
   - Discovers authorized accounts via `GET /accounts`. If zero accounts were granted, stores nothing and returns an explicit error. Never trusts frontend-supplied account IDs as proof of authorization.
   - Encrypts access and refresh tokens via AES-256-GCM into `cloudflare_oauth_connections` and reconciles explicitly authorized rows in `cloudflare_accounts`.
4. **User + Organization Isolation & Token Lifecycle**:
   - Every `cloudflare_oauth_connections` row is keyed by `(user_id, organization_id)` and all status, account-listing, refresh, disconnect, and revoke queries filter by `WHERE id = ? AND user_id = ? AND organization_id = ?`.
   - `POST /api/integrations/cloudflare/refresh`: Refreshes access tokens via `grant_type=refresh_token` and transitions connections to `expired` if rejected upstream.
   - `POST /api/integrations/cloudflare/disconnect`: Wipes local encrypted tokens and stops sync without calling Cloudflare's revoke endpoint or deleting unrelated projects/deployments.
   - `POST /api/integrations/cloudflare/revoke`: Calls `https://dash.cloudflare.com/oauth2/revoke` (tolerating already-expired/revoked upstream tokens) and wipes all local tokens.

## Multi-Tenancy & Credential Isolation

- Every `cloudflare_accounts` row is keyed by `organization_id`, and every `cloudflare_oauth_connections` row is keyed by both `user_id` and `organization_id`.
- All resource, worker, DNS, deployment, and AI routes filter by `WHERE id = ? AND organization_id = ?` using the authenticated session's active `organizationId`.

## Evaluation of `@cloudflare/workers-oauth-provider`

`@cloudflare/workers-oauth-provider` is an OAuth 2.1 **Authorization Server** library built for Cloudflare Workers that expose protected APIs or remote Model Context Protocol (MCP) servers to external third-party OAuth clients.

ClareOS intentionally defers installing `@cloudflare/workers-oauth-provider` because ClareOS acts as a **confidential OAuth 2.0 Client** (both for Direct Cloudflare OAuth and Central Broker OAuth via `ClareOS/auth`) and already enforces first-party Argon2id/MFA/WebAuthn/Access authentication for ClareOS users.

import crypto from 'node:crypto';
import {
  isBuiltInPermissionProfileId,
  CLOUDFLARE_SCOPE_SET,
} from '../../src/integrations/cloudflare/oauth';
import { redactSecrets, validateEncryptionKeyMaterial } from '../../src/worker/crypto';
import {
  type DeployEnvironment,
  isPlaceholderValue,
  type WranglerEnvironmentConfig,
} from './validation';

export type ConfigClassification = 'secret' | 'var' | 'deployment_meta';
export type ConfigRequirement = 'required' | 'recommended' | 'optional' | 'invariant';
export type ConfigConflictPolicy = 'preserve-cloudflare' | 'prefer-github';
export type ConfigSyncScope = 'hosted_and_self_hosted' | 'hosted_only' | 'deployment_only';

export interface ConfigManifestEntry {
  /** Canonical runtime binding name on Cloudflare Worker / WorkerEnv */
  workerBindingName: string;
  /** Ordered list of GitHub Environment / CI input names mapped to this binding */
  githubSourceNames: readonly string[];
  /** Whether GitHub stores the input primarily as secret vs variable (or either) */
  githubSourceKind: 'secret' | 'var' | 'secret_or_var' | 'none';
  classification: ConfigClassification;
  requirement: ConfigRequirement;
  hostedSupported: boolean;
  selfHostedSupported: boolean;
  syncScope: ConfigSyncScope;
  /** True for keys that must NEVER be silently rotated/overwritten on ordinary rebuilds */
  immutableOnRebuild: boolean;
  /** True for wrangler.toml structural invariants that must not be overridden by dashboard drift */
  wranglerInvariantValue?: string;
  description: string;
}

/**
 * Single Canonical Configuration Ownership Manifest for ClareOS.
 * Strictly separates Domain A user authentication OAuth (`AUTH_GITHUB_*`)
 * from Domain B GitHub App & repository integration (`APP_ID_GITHUB`,
 * `APP_PRIVATE_KEY_GITHUB`, `GITHUB_INTEGRATION_CLIENT_ID/SECRET`).
 */
export const CONFIG_MANIFEST: readonly ConfigManifestEntry[] = [
  // Core security & runtime configuration
  {
    workerBindingName: 'ENVIRONMENT',
    githubSourceNames: ['ENVIRONMENT'],
    githubSourceKind: 'var',
    classification: 'var',
    requirement: 'invariant',
    hostedSupported: true,
    selfHostedSupported: true,
    syncScope: 'hosted_and_self_hosted',
    immutableOnRebuild: false,
    description: 'Target Worker runtime environment (production, staging, preview, development).',
  },
  {
    workerBindingName: 'APP_URL',
    githubSourceNames: ['APP_URL'],
    githubSourceKind: 'secret_or_var',
    classification: 'secret',
    requirement: 'required',
    hostedSupported: true,
    selfHostedSupported: true,
    syncScope: 'hosted_and_self_hosted',
    immutableOnRebuild: true,
    description: 'Canonical HTTPS origin for OAuth redirects, WebAuthn RP ID, and transactional email links.',
  },
  {
    workerBindingName: 'ENCRYPTION_KEY',
    githubSourceNames: ['ENCRYPTION_KEY'],
    githubSourceKind: 'secret',
    classification: 'secret',
    requirement: 'required',
    hostedSupported: true,
    selfHostedSupported: true,
    syncScope: 'hosted_and_self_hosted',
    immutableOnRebuild: true,
    description: 'Master AES-256-GCM key protecting stored API tokens, TOTP secrets, and OAuth state.',
  },
  {
    workerBindingName: 'ENCRYPTION_KEY_VERSION',
    githubSourceNames: ['ENCRYPTION_KEY_VERSION'],
    githubSourceKind: 'var',
    classification: 'var',
    requirement: 'recommended',
    hostedSupported: true,
    selfHostedSupported: true,
    syncScope: 'hosted_and_self_hosted',
    immutableOnRebuild: false,
    description: 'Active encryption key version tag (e.g., v1, v2); dashboard changes must persist across rebuilds.',
  },
  {
    workerBindingName: 'ENCRYPTION_KEY_PREVIOUS',
    githubSourceNames: ['ENCRYPTION_KEY_PREVIOUS'],
    githubSourceKind: 'secret',
    classification: 'secret',
    requirement: 'optional',
    hostedSupported: true,
    selfHostedSupported: true,
    syncScope: 'hosted_and_self_hosted',
    immutableOnRebuild: true,
    description: 'Comma-separated legacy master key(s) retained read-only during zero-downtime key rotation.',
  },
  {
    workerBindingName: 'SESSION_SECRET',
    githubSourceNames: ['SESSION_SECRET'],
    githubSourceKind: 'secret',
    classification: 'secret',
    requirement: 'recommended',
    hostedSupported: true,
    selfHostedSupported: true,
    syncScope: 'hosted_and_self_hosted',
    immutableOnRebuild: true,
    description: 'HMAC-SHA256 signing secret for session & state integrity.',
  },
  {
    workerBindingName: 'ALLOW_AUTO_ENCRYPTION_KEY',
    githubSourceNames: ['ALLOW_AUTO_ENCRYPTION_KEY'],
    githubSourceKind: 'var',
    classification: 'var',
    requirement: 'invariant',
    hostedSupported: true,
    selfHostedSupported: true,
    syncScope: 'hosted_and_self_hosted',
    immutableOnRebuild: false,
    wranglerInvariantValue: 'false',
    description: 'Fail-closed guard preventing implicit key generation in production Workers.',
  },
  {
    workerBindingName: 'DISABLE_RUNTIME_MIGRATIONS',
    githubSourceNames: ['DISABLE_RUNTIME_MIGRATIONS'],
    githubSourceKind: 'var',
    classification: 'var',
    requirement: 'invariant',
    hostedSupported: true,
    selfHostedSupported: true,
    syncScope: 'hosted_and_self_hosted',
    immutableOnRebuild: false,
    wranglerInvariantValue: 'true',
    description: 'Requires pre-deploy D1 SQL migrations before Worker serving.',
  },
  {
    workerBindingName: 'ALLOWED_HOSTS',
    githubSourceNames: ['ALLOWED_HOSTS'],
    githubSourceKind: 'var',
    classification: 'var',
    requirement: 'optional',
    hostedSupported: true,
    selfHostedSupported: true,
    syncScope: 'hosted_and_self_hosted',
    immutableOnRebuild: false,
    description: 'Comma-separated allowlist of trusted Host headers for hosted & custom domains.',
  },
  {
    workerBindingName: 'ALLOWED_CORS_ORIGINS',
    githubSourceNames: ['ALLOWED_CORS_ORIGINS'],
    githubSourceKind: 'var',
    classification: 'var',
    requirement: 'optional',
    hostedSupported: true,
    selfHostedSupported: true,
    syncScope: 'hosted_and_self_hosted',
    immutableOnRebuild: false,
    description: 'Comma-separated trusted CORS origins.',
  },
  {
    workerBindingName: 'TRUSTED_PROXIES',
    githubSourceNames: ['TRUSTED_PROXIES'],
    githubSourceKind: 'var',
    classification: 'var',
    requirement: 'optional',
    hostedSupported: true,
    selfHostedSupported: true,
    syncScope: 'hosted_and_self_hosted',
    immutableOnRebuild: false,
    description: 'Trusted reverse-proxy IP addresses or CIDRs allowed to forward client IPs.',
  },
  {
    workerBindingName: 'CSP_FRAME_ANCESTORS',
    githubSourceNames: ['CSP_FRAME_ANCESTORS'],
    githubSourceKind: 'var',
    classification: 'var',
    requirement: 'optional',
    hostedSupported: true,
    selfHostedSupported: true,
    syncScope: 'hosted_and_self_hosted',
    immutableOnRebuild: false,
    description: 'Optional Content-Security-Policy frame-ancestors directive.',
  },
  {
    workerBindingName: 'REQUIRE_EMAIL_VERIFICATION',
    githubSourceNames: ['REQUIRE_EMAIL_VERIFICATION'],
    githubSourceKind: 'var',
    classification: 'var',
    requirement: 'optional',
    hostedSupported: true,
    selfHostedSupported: true,
    syncScope: 'hosted_and_self_hosted',
    immutableOnRebuild: false,
    description: 'Require email verification before sensitive account actions.',
  },

  // Transactional email
  {
    workerBindingName: 'RESEND_API_KEY',
    githubSourceNames: ['RESEND_API_KEY'],
    githubSourceKind: 'secret',
    classification: 'secret',
    requirement: 'optional',
    hostedSupported: true,
    selfHostedSupported: true,
    syncScope: 'hosted_and_self_hosted',
    immutableOnRebuild: true,
    description: 'Resend API key for transactional verification & password recovery emails.',
  },
  {
    workerBindingName: 'EMAIL_FROM',
    githubSourceNames: ['EMAIL_FROM'],
    githubSourceKind: 'var',
    classification: 'var',
    requirement: 'optional',
    hostedSupported: true,
    selfHostedSupported: true,
    syncScope: 'hosted_and_self_hosted',
    immutableOnRebuild: false,
    description: 'Sender email address for transactional messages.',
  },
  {
    workerBindingName: 'EMAIL_WEBHOOK_URL',
    githubSourceNames: ['EMAIL_WEBHOOK_URL'],
    githubSourceKind: 'var',
    classification: 'var',
    requirement: 'optional',
    hostedSupported: true,
    selfHostedSupported: true,
    syncScope: 'hosted_and_self_hosted',
    immutableOnRebuild: false,
    description: 'Optional HTTPS webhook endpoint for outbound transactional email.',
  },
  {
    workerBindingName: 'EMAIL_WEBHOOK_SECRET',
    githubSourceNames: ['EMAIL_WEBHOOK_SECRET'],
    githubSourceKind: 'secret',
    classification: 'secret',
    requirement: 'optional',
    hostedSupported: true,
    selfHostedSupported: true,
    syncScope: 'hosted_and_self_hosted',
    immutableOnRebuild: true,
    description: 'Optional Bearer secret authenticating outbound email webhook requests.',
  },

  // Domain A: User SSO authentication
  {
    workerBindingName: 'AUTH_GOOGLE_CLIENT_ID',
    githubSourceNames: ['AUTH_GOOGLE_CLIENT_ID'],
    githubSourceKind: 'var',
    classification: 'var',
    requirement: 'optional',
    hostedSupported: true,
    selfHostedSupported: true,
    syncScope: 'hosted_and_self_hosted',
    immutableOnRebuild: false,
    description: 'Domain A Google SSO OAuth client ID.',
  },
  {
    workerBindingName: 'AUTH_GOOGLE_CLIENT_SECRET',
    githubSourceNames: ['AUTH_GOOGLE_CLIENT_SECRET'],
    githubSourceKind: 'secret',
    classification: 'secret',
    requirement: 'optional',
    hostedSupported: true,
    selfHostedSupported: true,
    syncScope: 'hosted_and_self_hosted',
    immutableOnRebuild: true,
    description: 'Domain A Google SSO OAuth client secret.',
  },
  {
    workerBindingName: 'AUTH_GOOGLE_REDIRECT_URI',
    githubSourceNames: ['AUTH_GOOGLE_REDIRECT_URI'],
    githubSourceKind: 'var',
    classification: 'var',
    requirement: 'optional',
    hostedSupported: true,
    selfHostedSupported: true,
    syncScope: 'hosted_and_self_hosted',
    immutableOnRebuild: false,
    description: 'Optional explicit custom callback URL override for Google SSO.',
  },
  {
    workerBindingName: 'AUTH_GITHUB_CLIENT_ID',
    githubSourceNames: ['AUTH_GITHUB_CLIENT_ID'],
    githubSourceKind: 'var',
    classification: 'var',
    requirement: 'optional',
    hostedSupported: true,
    selfHostedSupported: true,
    syncScope: 'hosted_and_self_hosted',
    immutableOnRebuild: false,
    description: 'Domain A GitHub SSO login OAuth client ID (distinct from Domain B repository integration).',
  },
  {
    workerBindingName: 'AUTH_GITHUB_CLIENT_SECRET',
    githubSourceNames: ['AUTH_GITHUB_CLIENT_SECRET'],
    githubSourceKind: 'secret',
    classification: 'secret',
    requirement: 'optional',
    hostedSupported: true,
    selfHostedSupported: true,
    syncScope: 'hosted_and_self_hosted',
    immutableOnRebuild: true,
    description: 'Domain A GitHub SSO login OAuth client secret.',
  },
  {
    workerBindingName: 'AUTH_GITHUB_REDIRECT_URI',
    githubSourceNames: ['AUTH_GITHUB_REDIRECT_URI'],
    githubSourceKind: 'var',
    classification: 'var',
    requirement: 'optional',
    hostedSupported: true,
    selfHostedSupported: true,
    syncScope: 'hosted_and_self_hosted',
    immutableOnRebuild: false,
    description: 'Optional explicit custom callback URL override for GitHub SSO.',
  },
  {
    workerBindingName: 'AUTH_MICROSOFT_CLIENT_ID',
    githubSourceNames: ['AUTH_MICROSOFT_CLIENT_ID'],
    githubSourceKind: 'var',
    classification: 'var',
    requirement: 'optional',
    hostedSupported: true,
    selfHostedSupported: true,
    syncScope: 'hosted_and_self_hosted',
    immutableOnRebuild: false,
    description: 'Domain A Microsoft Entra SSO OAuth client ID.',
  },
  {
    workerBindingName: 'AUTH_MICROSOFT_CLIENT_SECRET',
    githubSourceNames: ['AUTH_MICROSOFT_CLIENT_SECRET'],
    githubSourceKind: 'secret',
    classification: 'secret',
    requirement: 'optional',
    hostedSupported: true,
    selfHostedSupported: true,
    syncScope: 'hosted_and_self_hosted',
    immutableOnRebuild: true,
    description: 'Domain A Microsoft Entra SSO OAuth client secret.',
  },
  {
    workerBindingName: 'AUTH_MICROSOFT_REDIRECT_URI',
    githubSourceNames: ['AUTH_MICROSOFT_REDIRECT_URI'],
    githubSourceKind: 'var',
    classification: 'var',
    requirement: 'optional',
    hostedSupported: true,
    selfHostedSupported: true,
    syncScope: 'hosted_and_self_hosted',
    immutableOnRebuild: false,
    description: 'Optional explicit custom callback URL override for Microsoft SSO.',
  },

  // Domain B: GitHub App & repository integration (strictly separate from Domain A AUTH_GITHUB_*)
  {
    workerBindingName: 'GITHUB_INTEGRATION_CLIENT_ID',
    githubSourceNames: ['GITHUB_INTEGRATION_CLIENT_ID', 'INTEGRATION_CLIENT_ID_GITHUB'],
    githubSourceKind: 'var',
    classification: 'var',
    requirement: 'optional',
    hostedSupported: true,
    selfHostedSupported: true,
    syncScope: 'hosted_and_self_hosted',
    immutableOnRebuild: false,
    description: 'Domain B GitHub App/OAuth repository integration client ID.',
  },
  {
    workerBindingName: 'GITHUB_INTEGRATION_CLIENT_SECRET',
    githubSourceNames: ['GITHUB_INTEGRATION_CLIENT_SECRET', 'INTEGRATION_CLIENT_SECRET_GITHUB'],
    githubSourceKind: 'secret',
    classification: 'secret',
    requirement: 'optional',
    hostedSupported: true,
    selfHostedSupported: true,
    syncScope: 'hosted_and_self_hosted',
    immutableOnRebuild: true,
    description: 'Domain B GitHub App/OAuth repository integration client secret.',
  },
  {
    workerBindingName: 'APP_ID_GITHUB',
    githubSourceNames: ['APP_ID_GITHUB'],
    githubSourceKind: 'var',
    classification: 'var',
    requirement: 'optional',
    hostedSupported: true,
    selfHostedSupported: true,
    syncScope: 'hosted_and_self_hosted',
    immutableOnRebuild: false,
    description: 'Domain B GitHub App numeric identifier.',
  },
  {
    workerBindingName: 'APP_PRIVATE_KEY_GITHUB',
    githubSourceNames: ['APP_PRIVATE_KEY_GITHUB'],
    githubSourceKind: 'secret',
    classification: 'secret',
    requirement: 'optional',
    hostedSupported: true,
    selfHostedSupported: true,
    syncScope: 'hosted_and_self_hosted',
    immutableOnRebuild: true,
    description: 'Domain B GitHub App PEM private key for installation token signing.',
  },
  {
    workerBindingName: 'GITHUB_CATALOG_AUTO_DISCOVER',
    githubSourceNames: ['GITHUB_CATALOG_AUTO_DISCOVER'],
    githubSourceKind: 'var',
    classification: 'var',
    requirement: 'optional',
    hostedSupported: true,
    selfHostedSupported: true,
    syncScope: 'hosted_and_self_hosted',
    immutableOnRebuild: false,
    description: 'Enable GitHub starter catalog auto-discovery.',
  },
  {
    workerBindingName: 'GITHUB_CATALOG_TOKEN',
    githubSourceNames: ['GITHUB_CATALOG_TOKEN'],
    githubSourceKind: 'secret',
    classification: 'secret',
    requirement: 'optional',
    hostedSupported: true,
    selfHostedSupported: true,
    syncScope: 'hosted_and_self_hosted',
    immutableOnRebuild: true,
    description: 'Optional GitHub API token raising rate limits for catalog discovery.',
  },
  {
    workerBindingName: 'PLATFORM_CURATOR_USER_IDS',
    githubSourceNames: ['PLATFORM_CURATOR_USER_IDS'],
    githubSourceKind: 'var',
    classification: 'var',
    requirement: 'optional',
    hostedSupported: true,
    selfHostedSupported: true,
    syncScope: 'hosted_and_self_hosted',
    immutableOnRebuild: false,
    description: 'Comma-separated user UUIDs granted platform catalog curator access.',
  },

  // Cloudflare OAuth & Edge Security
  {
    workerBindingName: 'CLOUDFLARE_OAUTH_CLIENT_ID',
    githubSourceNames: ['CLOUDFLARE_OAUTH_CLIENT_ID'],
    githubSourceKind: 'var',
    classification: 'var',
    requirement: 'optional',
    hostedSupported: true,
    selfHostedSupported: true,
    syncScope: 'hosted_and_self_hosted',
    immutableOnRebuild: false,
    description: 'Cloudflare Account OAuth 2.0 PKCE client ID.',
  },
  {
    workerBindingName: 'CLOUDFLARE_OAUTH_CLIENT_SECRET',
    githubSourceNames: ['CLOUDFLARE_OAUTH_CLIENT_SECRET'],
    githubSourceKind: 'secret',
    classification: 'secret',
    requirement: 'optional',
    hostedSupported: true,
    selfHostedSupported: true,
    syncScope: 'hosted_and_self_hosted',
    immutableOnRebuild: true,
    description: 'Optional Cloudflare OAuth confidential client secret (not needed for public PKCE clients).',
  },
  {
    workerBindingName: 'CLOUDFLARE_OAUTH_REDIRECT_URI',
    githubSourceNames: ['CLOUDFLARE_OAUTH_REDIRECT_URI'],
    githubSourceKind: 'var',
    classification: 'var',
    requirement: 'optional',
    hostedSupported: true,
    selfHostedSupported: true,
    syncScope: 'hosted_and_self_hosted',
    immutableOnRebuild: false,
    description: 'Optional explicit override for Cloudflare OAuth callback URI.',
  },
  {
    workerBindingName: 'CLOUDFLARE_OAUTH_DEFAULT_PROFILE',
    githubSourceNames: ['CLOUDFLARE_OAUTH_DEFAULT_PROFILE'],
    githubSourceKind: 'var',
    classification: 'var',
    requirement: 'optional',
    hostedSupported: true,
    selfHostedSupported: true,
    syncScope: 'hosted_and_self_hosted',
    immutableOnRebuild: false,
    description:
      'Default built-in Cloudflare OAuth permission profile ID when no D1 permission configuration is saved (full 384-scope catalog and selections live in D1).',
  },
  {
    workerBindingName: 'CLOUDFLARE_OAUTH_SCOPES',
    githubSourceNames: ['CLOUDFLARE_OAUTH_SCOPES'],
    githubSourceKind: 'var',
    classification: 'var',
    requirement: 'optional',
    hostedSupported: true,
    selfHostedSupported: true,
    syncScope: 'hosted_and_self_hosted',
    immutableOnRebuild: false,
    description:
      'Deprecated legacy binding. Cloudflare OAuth scope configurations must be managed via ClareOS D1 Permissions Manager rather than large Worker plain_text bindings.',
  },
  {
    workerBindingName: 'CF_ACCESS_ENABLED',
    githubSourceNames: ['CF_ACCESS_ENABLED'],
    githubSourceKind: 'var',
    classification: 'var',
    requirement: 'optional',
    hostedSupported: true,
    selfHostedSupported: true,
    syncScope: 'hosted_and_self_hosted',
    immutableOnRebuild: false,
    description: 'Enable Cloudflare Access JWT verification.',
  },
  {
    workerBindingName: 'CF_ACCESS_TEAM_DOMAIN',
    githubSourceNames: ['CF_ACCESS_TEAM_DOMAIN'],
    githubSourceKind: 'var',
    classification: 'var',
    requirement: 'optional',
    hostedSupported: true,
    selfHostedSupported: true,
    syncScope: 'hosted_and_self_hosted',
    immutableOnRebuild: false,
    description: 'Cloudflare Zero Trust Access team domain.',
  },
  {
    workerBindingName: 'CF_ACCESS_AUD',
    githubSourceNames: ['CF_ACCESS_AUD'],
    githubSourceKind: 'var',
    classification: 'var',
    requirement: 'optional',
    hostedSupported: true,
    selfHostedSupported: true,
    syncScope: 'hosted_and_self_hosted',
    immutableOnRebuild: false,
    description: 'Cloudflare Access application audience tag.',
  },
  {
    workerBindingName: 'TURNSTILE_ENABLED',
    githubSourceNames: ['TURNSTILE_ENABLED'],
    githubSourceKind: 'var',
    classification: 'var',
    requirement: 'optional',
    hostedSupported: true,
    selfHostedSupported: true,
    syncScope: 'hosted_and_self_hosted',
    immutableOnRebuild: false,
    description: 'Enable Cloudflare Turnstile verification.',
  },
  {
    workerBindingName: 'CLOUDFLARE_TURNSTILE_SITE_KEY',
    githubSourceNames: ['CLOUDFLARE_TURNSTILE_SITE_KEY'],
    githubSourceKind: 'var',
    classification: 'var',
    requirement: 'optional',
    hostedSupported: true,
    selfHostedSupported: true,
    syncScope: 'hosted_and_self_hosted',
    immutableOnRebuild: false,
    description: 'Cloudflare Turnstile public site key.',
  },
  {
    workerBindingName: 'CLOUDFLARE_TURNSTILE_SECRET_KEY',
    githubSourceNames: ['CLOUDFLARE_TURNSTILE_SECRET_KEY'],
    githubSourceKind: 'secret',
    classification: 'secret',
    requirement: 'optional',
    hostedSupported: true,
    selfHostedSupported: true,
    syncScope: 'hosted_and_self_hosted',
    immutableOnRebuild: true,
    description: 'Cloudflare Turnstile server-side verification secret.',
  },
  {
    workerBindingName: 'TURNSTILE_ALLOWED_HOSTNAMES',
    githubSourceNames: ['TURNSTILE_ALLOWED_HOSTNAMES'],
    githubSourceKind: 'var',
    classification: 'var',
    requirement: 'optional',
    hostedSupported: true,
    selfHostedSupported: true,
    syncScope: 'hosted_and_self_hosted',
    immutableOnRebuild: false,
    description: 'Allowed Turnstile verification hostnames.',
  },

  // AI, Queues, Proxy, Broker & Retention
  {
    workerBindingName: 'GEMINI_API_KEY',
    githubSourceNames: ['GEMINI_API_KEY'],
    githubSourceKind: 'secret',
    classification: 'secret',
    requirement: 'optional',
    hostedSupported: true,
    selfHostedSupported: true,
    syncScope: 'hosted_and_self_hosted',
    immutableOnRebuild: true,
    description: 'Optional Gemini API key for AI workflows and error diagnostics.',
  },
  {
    workerBindingName: 'AI_DAILY_ORG_REQUEST_LIMIT',
    githubSourceNames: ['AI_DAILY_ORG_REQUEST_LIMIT'],
    githubSourceKind: 'var',
    classification: 'var',
    requirement: 'optional',
    hostedSupported: true,
    selfHostedSupported: true,
    syncScope: 'hosted_and_self_hosted',
    immutableOnRebuild: false,
    description: 'Daily per-organization AI request quota.',
  },
  {
    workerBindingName: 'AI_DAILY_ORG_CHAR_LIMIT',
    githubSourceNames: ['AI_DAILY_ORG_CHAR_LIMIT'],
    githubSourceKind: 'var',
    classification: 'var',
    requirement: 'optional',
    hostedSupported: true,
    selfHostedSupported: true,
    syncScope: 'hosted_and_self_hosted',
    immutableOnRebuild: false,
    description: 'Daily per-organization AI character quota.',
  },
  {
    workerBindingName: 'DEPLOY_MAX_CONCURRENCY',
    githubSourceNames: ['DEPLOY_MAX_CONCURRENCY'],
    githubSourceKind: 'var',
    classification: 'var',
    requirement: 'optional',
    hostedSupported: true,
    selfHostedSupported: true,
    syncScope: 'hosted_and_self_hosted',
    immutableOnRebuild: false,
    description: 'Max concurrent deployment queue jobs.',
  },
  {
    workerBindingName: 'DEPLOY_MAX_RETRIES',
    githubSourceNames: ['DEPLOY_MAX_RETRIES'],
    githubSourceKind: 'var',
    classification: 'var',
    requirement: 'optional',
    hostedSupported: true,
    selfHostedSupported: true,
    syncScope: 'hosted_and_self_hosted',
    immutableOnRebuild: false,
    description: 'Max deployment retry attempts.',
  },
  {
    workerBindingName: 'ALLOW_NON_DURABLE_QUEUE',
    githubSourceNames: ['ALLOW_NON_DURABLE_QUEUE'],
    githubSourceKind: 'var',
    classification: 'var',
    requirement: 'optional',
    hostedSupported: true,
    selfHostedSupported: true,
    syncScope: 'hosted_and_self_hosted',
    immutableOnRebuild: false,
    description: 'Allow ctx.waitUntil fallback when DEPLOY_QUEUE is unbound.',
  },
  {
    workerBindingName: 'ENABLE_LOCAL_WRANGLER_DEPLOY',
    githubSourceNames: ['ENABLE_LOCAL_WRANGLER_DEPLOY'],
    githubSourceKind: 'var',
    classification: 'var',
    requirement: 'optional',
    hostedSupported: false,
    selfHostedSupported: true,
    syncScope: 'hosted_and_self_hosted',
    immutableOnRebuild: false,
    description: 'Self-hosted Node.js local Wrangler deploy toggle.',
  },
  {
    workerBindingName: 'RATE_LIMIT_STRICT',
    githubSourceNames: ['RATE_LIMIT_STRICT'],
    githubSourceKind: 'var',
    classification: 'var',
    requirement: 'optional',
    hostedSupported: true,
    selfHostedSupported: true,
    syncScope: 'hosted_and_self_hosted',
    immutableOnRebuild: false,
    description: 'Fail closed when proxy rate limiter storage is unavailable.',
  },
  {
    workerBindingName: 'PROXY_STRICT_RATE_LIMIT',
    githubSourceNames: ['PROXY_STRICT_RATE_LIMIT'],
    githubSourceKind: 'var',
    classification: 'var',
    requirement: 'optional',
    hostedSupported: true,
    selfHostedSupported: true,
    syncScope: 'hosted_and_self_hosted',
    immutableOnRebuild: false,
    description: 'Proxy strict rate-limit alias.',
  },
  {
    workerBindingName: 'PROXY_CACHE_REFRESH_SECONDS',
    githubSourceNames: ['PROXY_CACHE_REFRESH_SECONDS'],
    githubSourceKind: 'var',
    classification: 'var',
    requirement: 'optional',
    hostedSupported: true,
    selfHostedSupported: true,
    syncScope: 'hosted_and_self_hosted',
    immutableOnRebuild: false,
    description: 'Proxy mapping cache refresh interval in seconds.',
  },
  {
    workerBindingName: 'PROXY_CACHE_TTL_SECONDS',
    githubSourceNames: ['PROXY_CACHE_TTL_SECONDS'],
    githubSourceKind: 'var',
    classification: 'var',
    requirement: 'optional',
    hostedSupported: true,
    selfHostedSupported: true,
    syncScope: 'hosted_and_self_hosted',
    immutableOnRebuild: false,
    description: 'Proxy mapping cache TTL in seconds.',
  },
  {
    workerBindingName: 'PROXY_TOMBSTONE_TTL_SECONDS',
    githubSourceNames: ['PROXY_TOMBSTONE_TTL_SECONDS'],
    githubSourceKind: 'var',
    classification: 'var',
    requirement: 'optional',
    hostedSupported: true,
    selfHostedSupported: true,
    syncScope: 'hosted_and_self_hosted',
    immutableOnRebuild: false,
    description: 'Proxy mapping tombstone TTL in seconds.',
  },
  {
    workerBindingName: 'AUTH_LOGIN_HISTORY_RETENTION_DAYS',
    githubSourceNames: ['AUTH_LOGIN_HISTORY_RETENTION_DAYS'],
    githubSourceKind: 'var',
    classification: 'var',
    requirement: 'optional',
    hostedSupported: true,
    selfHostedSupported: true,
    syncScope: 'hosted_and_self_hosted',
    immutableOnRebuild: false,
    description: 'Login history retention window in days.',
  },
  {
    workerBindingName: 'OPERATIONAL_RETENTION_DAYS',
    githubSourceNames: ['OPERATIONAL_RETENTION_DAYS'],
    githubSourceKind: 'var',
    classification: 'var',
    requirement: 'optional',
    hostedSupported: true,
    selfHostedSupported: true,
    syncScope: 'hosted_and_self_hosted',
    immutableOnRebuild: false,
    description: 'Operational log/batch retention window in days.',
  },
  {
    workerBindingName: 'WEBHOOK_RETENTION_DAYS',
    githubSourceNames: ['WEBHOOK_RETENTION_DAYS'],
    githubSourceKind: 'var',
    classification: 'var',
    requirement: 'optional',
    hostedSupported: true,
    selfHostedSupported: true,
    syncScope: 'hosted_and_self_hosted',
    immutableOnRebuild: false,
    description: 'Webhook delivery deduplication retention window in days.',
  },
  {
    workerBindingName: 'PROXY_LOG_RETENTION_DAYS',
    githubSourceNames: ['PROXY_LOG_RETENTION_DAYS'],
    githubSourceKind: 'var',
    classification: 'var',
    requirement: 'optional',
    hostedSupported: true,
    selfHostedSupported: true,
    syncScope: 'hosted_and_self_hosted',
    immutableOnRebuild: false,
    description: 'Proxy telemetry log retention window in days.',
  },
  {
    workerBindingName: 'INCIDENT_RETENTION_HOLD',
    githubSourceNames: ['INCIDENT_RETENTION_HOLD'],
    githubSourceKind: 'var',
    classification: 'var',
    requirement: 'optional',
    hostedSupported: true,
    selfHostedSupported: true,
    syncScope: 'hosted_and_self_hosted',
    immutableOnRebuild: false,
    description: 'Pause cleanup pruning during active security/reliability incidents.',
  },
  {
    workerBindingName: 'CLAREOS_BROKER_ENABLED',
    githubSourceNames: ['CLAREOS_BROKER_ENABLED'],
    githubSourceKind: 'var',
    classification: 'var',
    requirement: 'invariant',
    hostedSupported: true,
    selfHostedSupported: true,
    syncScope: 'hosted_and_self_hosted',
    immutableOnRebuild: false,
    wranglerInvariantValue: 'false',
    description: 'Central OAuth broker toggle (disabled by default in canonical wrangler.toml).',
  },
  {
    workerBindingName: 'CLAREOS_BROKER_ALLOW_LOCAL_HTTP',
    githubSourceNames: ['CLAREOS_BROKER_ALLOW_LOCAL_HTTP'],
    githubSourceKind: 'var',
    classification: 'var',
    requirement: 'optional',
    hostedSupported: false,
    selfHostedSupported: true,
    syncScope: 'hosted_and_self_hosted',
    immutableOnRebuild: false,
    description: 'Local HTTP development toggle for broker testing.',
  },
  {
    workerBindingName: 'CLAREOS_BROKER_BASE_URL',
    githubSourceNames: ['CLAREOS_BROKER_BASE_URL'],
    githubSourceKind: 'var',
    classification: 'var',
    requirement: 'optional',
    hostedSupported: true,
    selfHostedSupported: true,
    syncScope: 'hosted_and_self_hosted',
    immutableOnRebuild: false,
    description: 'Optional external ClareOS broker base URL.',
  },
  {
    workerBindingName: 'CLAREOS_ALLOW_ENV_INSTALLATION_FALLBACK',
    githubSourceNames: ['CLAREOS_ALLOW_ENV_INSTALLATION_FALLBACK'],
    githubSourceKind: 'var',
    classification: 'var',
    requirement: 'invariant',
    hostedSupported: true,
    selfHostedSupported: true,
    syncScope: 'hosted_and_self_hosted',
    immutableOnRebuild: false,
    wranglerInvariantValue: 'false',
    description: 'Fail-closed guard preventing implicit installation secret fallback.',
  },
  {
    workerBindingName: 'CLAREOS_INSTALLATION_ID',
    githubSourceNames: ['CLAREOS_INSTALLATION_ID'],
    githubSourceKind: 'var',
    classification: 'var',
    requirement: 'optional',
    hostedSupported: true,
    selfHostedSupported: true,
    syncScope: 'hosted_and_self_hosted',
    immutableOnRebuild: false,
    description: 'Optional broker installation ID.',
  },
  {
    workerBindingName: 'CLAREOS_INSTALLATION_SECRET',
    githubSourceNames: ['CLAREOS_INSTALLATION_SECRET'],
    githubSourceKind: 'secret',
    classification: 'secret',
    requirement: 'optional',
    hostedSupported: true,
    selfHostedSupported: true,
    syncScope: 'hosted_and_self_hosted',
    immutableOnRebuild: true,
    description: 'Optional broker installation shared secret.',
  },
  {
    workerBindingName: 'CLAREOS_INSTALLATION_VERIFICATION_TOKEN',
    githubSourceNames: ['CLAREOS_INSTALLATION_VERIFICATION_TOKEN'],
    githubSourceKind: 'secret',
    classification: 'secret',
    requirement: 'optional',
    hostedSupported: true,
    selfHostedSupported: true,
    syncScope: 'hosted_and_self_hosted',
    immutableOnRebuild: true,
    description: 'Optional broker installation verification token.',
  },

  // Deployment / CLI Infrastructure Metadata (not synced as Worker runtime bindings)
  {
    workerBindingName: 'CLOUDFLARE_ACCOUNT_ID',
    githubSourceNames: ['CLOUDFLARE_ACCOUNT_ID'],
    githubSourceKind: 'var',
    classification: 'deployment_meta',
    requirement: 'optional',
    hostedSupported: true,
    selfHostedSupported: true,
    syncScope: 'deployment_only',
    immutableOnRebuild: false,
    description: 'Target 32-char Cloudflare account ID verified during deployment.',
  },
];

export const CONFIG_MANIFEST_BY_BINDING = new Map<string, ConfigManifestEntry>(
  CONFIG_MANIFEST.map((entry) => [entry.workerBindingName, entry])
);

/** Worker structural/invariant keys owned by wrangler.toml rather than mutable dashboard sync */
export const WRANGLER_INVARIANT_KEYS = new Set<string>(
  CONFIG_MANIFEST.filter((e) => e.requirement === 'invariant' && e.classification === 'var').map(
    (e) => e.workerBindingName
  )
);

export interface ResolvedCanonicalInputs {
  values: Record<string, { value: string; sourceName: string }>;
  aliasConflicts: Array<{ workerBindingName: string; sourceNames: string[]; message: string }>;
  ignoredEmptyNames: string[];
}

/**
 * Resolves GitHub Environment / CI / CLI variables into canonical Cloudflare Worker binding names,
 * ignoring empty strings and placeholder values cleanly.
 */
export function resolveCanonicalInputsFromEnv(
  envVars: Record<string, string | undefined>
): ResolvedCanonicalInputs {
  const values: Record<string, { value: string; sourceName: string }> = {};
  const aliasConflicts: Array<{ workerBindingName: string; sourceNames: string[]; message: string }> = [];
  const ignoredEmptyNames: string[] = [];

  for (const entry of CONFIG_MANIFEST) {
    if (entry.classification === 'deployment_meta') continue;

    const candidates: Array<{ sourceName: string; value: string }> = [];
    for (const srcName of entry.githubSourceNames) {
      const raw = envVars[srcName];
      if (raw === undefined) continue;
      const trimmed = raw.trim();
      if (!trimmed || isPlaceholderValue(trimmed)) {
        ignoredEmptyNames.push(srcName);
        continue;
      }
      candidates.push({ sourceName: srcName, value: trimmed });
    }

    if (candidates.length === 0) continue;

    const distinctValues = new Set(candidates.map((c) => c.value));
    if (distinctValues.size > 1) {
      aliasConflicts.push({
        workerBindingName: entry.workerBindingName,
        sourceNames: candidates.map((c) => c.sourceName),
        message: `[config-manifest] Conflicting input aliases for "${entry.workerBindingName}" (${candidates.map((c) => c.sourceName).join(' vs ')}); rejecting ambiguous update cleanly.`,
      });
      continue;
    }

    values[entry.workerBindingName] = candidates[0];
  }

  return { values, aliasConflicts, ignoredEmptyNames };
}

export function hasSyncableConfigInputs(envVars: Record<string, string | undefined>): boolean {
  const resolved = resolveCanonicalInputsFromEnv(envVars);
  for (const key of Object.keys(resolved.values)) {
    if (!WRANGLER_INVARIANT_KEYS.has(key)) {
      return true;
    }
  }
  return resolved.aliasConflicts.length > 0;
}

const EMAIL_SIMPLE_RE = /^[^@\s\r\n\0<>]+@[^@\s\r\n\0<>]+\.[^@\s\r\n\0<>]+$/;
const SAFE_KEY_VERSION_RE = /^[a-zA-Z0-9._-]{1,32}$/;

/**
 * Validates a configuration value without ever exposing plaintext secrets in error messages.
 */
export function validateConfigEntryValue(
  workerBindingName: string,
  value: string,
  env: DeployEnvironment
): { valid: boolean; normalizedValue?: string; error?: string } {
  const trimmed = value.trim();
  if (!trimmed || isPlaceholderValue(trimmed)) {
    return { valid: false, error: `[${env}] "${workerBindingName}" is empty or a placeholder value.` };
  }
  if (/[\0]/.test(trimmed)) {
    return { valid: false, error: `[${env}] "${workerBindingName}" contains null characters.` };
  }

  switch (workerBindingName) {
    case 'ENCRYPTION_KEY': {
      const check = validateEncryptionKeyMaterial(trimmed, { strictProduction: true });
      if (!check.valid) {
        return {
          valid: false,
          error: `[${env}] Supplied ENCRYPTION_KEY is invalid (${check.error || 'must be 32-byte base64 or 64-char hex'}).`,
        };
      }
      return { valid: true, normalizedValue: trimmed };
    }
    case 'ENCRYPTION_KEY_PREVIOUS': {
      const keys = trimmed
        .split(',')
        .map((k) => k.trim())
        .filter(Boolean);
      if (keys.length === 0) {
        return { valid: false, error: `[${env}] ENCRYPTION_KEY_PREVIOUS must contain at least one key.` };
      }
      for (const k of keys) {
        const check = validateEncryptionKeyMaterial(k, { strictProduction: false });
        if (!check.valid) {
          return {
            valid: false,
            error: `[${env}] Supplied ENCRYPTION_KEY_PREVIOUS contains an invalid key entry.`,
          };
        }
      }
      return { valid: true, normalizedValue: trimmed };
    }
    case 'ENCRYPTION_KEY_VERSION': {
      if (!SAFE_KEY_VERSION_RE.test(trimmed)) {
        return {
          valid: false,
          error: `[${env}] ENCRYPTION_KEY_VERSION must match /^[a-zA-Z0-9._-]{1,32}$/.`,
        };
      }
      return { valid: true, normalizedValue: trimmed };
    }
    case 'SESSION_SECRET': {
      if (trimmed.length < 16 || /[\r\n]/.test(trimmed)) {
        return {
          valid: false,
          error: `[${env}] Supplied SESSION_SECRET must be at least 16 characters with no newlines.`,
        };
      }
      return { valid: true, normalizedValue: trimmed };
    }
    case 'APP_URL': {
      let parsed: URL;
      try {
        parsed = new URL(trimmed);
      } catch {
        return { valid: false, error: `[${env}] Candidate APP_URL is not a valid URL.` };
      }
      if (parsed.username || parsed.password || parsed.search || parsed.hash) {
        return {
          valid: false,
          error: `[${env}] APP_URL must be an origin only (no credentials, query, or fragment).`,
        };
      }
      if (env === 'production' && parsed.protocol !== 'https:') {
        return {
          valid: false,
          error: `[production] APP_URL must use https:// (got ${parsed.protocol}).`,
        };
      }
      if (parsed.protocol !== 'https:' && parsed.protocol !== 'http:') {
        return { valid: false, error: `[${env}] APP_URL must use http:// or https://.` };
      }
      return { valid: true, normalizedValue: parsed.origin };
    }
    case 'EMAIL_WEBHOOK_URL':
    case 'CLAREOS_BROKER_BASE_URL': {
      let parsed: URL;
      try {
        parsed = new URL(trimmed);
      } catch {
        return { valid: false, error: `[${env}] ${workerBindingName} is not a valid URL.` };
      }
      if (env === 'production' && parsed.protocol !== 'https:') {
        return { valid: false, error: `[production] ${workerBindingName} must use https://.` };
      }
      if (parsed.protocol !== 'https:' && parsed.protocol !== 'http:') {
        return { valid: false, error: `[${env}] ${workerBindingName} must use http:// or https://.` };
      }
      return { valid: true, normalizedValue: parsed.toString().replace(/\/$/, '') };
    }
    case 'CLOUDFLARE_OAUTH_REDIRECT_URI': {
      let parsed: URL;
      try {
        parsed = new URL(trimmed);
      } catch {
        return { valid: false, error: `[${env}] CLOUDFLARE_OAUTH_REDIRECT_URI is not a valid URL.` };
      }
      if (env === 'production' && parsed.protocol !== 'https:') {
        return {
          valid: false,
          error: `[production] CLOUDFLARE_OAUTH_REDIRECT_URI must use https://.`,
        };
      }
      return { valid: true, normalizedValue: parsed.toString() };
    }
    case 'CLOUDFLARE_OAUTH_DEFAULT_PROFILE': {
      if (!isBuiltInPermissionProfileId(trimmed)) {
        return {
          valid: false,
          error: `[${env}] CLOUDFLARE_OAUTH_DEFAULT_PROFILE "${trimmed}" is not a valid built-in profile ID.`,
        };
      }
      return { valid: true, normalizedValue: trimmed };
    }
    case 'CLOUDFLARE_OAUTH_SCOPES': {
      if (new TextEncoder().encode(trimmed).length > 2048) {
        return {
          valid: false,
          error: `[${env}] CLOUDFLARE_OAUTH_SCOPES exceeds Worker plain_text size limits (>2048 bytes). Store multi-scope configurations in D1 via ClareOS Cloudflare OAuth Permissions Manager instead.`,
        };
      }
      const tokens = trimmed.split(/[\s,]+/).filter(Boolean);
      const invalid = tokens.filter((t) => !CLOUDFLARE_SCOPE_SET.has(t));
      if (invalid.length > 0) {
        return {
          valid: false,
          error: `[${env}] CLOUDFLARE_OAUTH_SCOPES contains unsupported or non-canonical scope(s): ${invalid.slice(0, 5).join(', ')}. Use canonical scopes in D1 Permissions Manager.`,
        };
      }
      return { valid: true, normalizedValue: tokens.join(' ') };
    }
    case 'EMAIL_FROM': {
      if (/[\r\n]/.test(trimmed)) {
        return { valid: false, error: `[${env}] EMAIL_FROM must not contain newline characters.` };
      }
      const angleMatch = trimmed.match(/<([^<>]+)>$/);
      const addr = angleMatch ? angleMatch[1].trim() : trimmed;
      if (!EMAIL_SIMPLE_RE.test(addr)) {
        return { valid: false, error: `[${env}] EMAIL_FROM must be a valid email address.` };
      }
      return { valid: true, normalizedValue: trimmed };
    }
    case 'APP_ID_GITHUB': {
      if (!/^[1-9][0-9]{0,19}$/.test(trimmed)) {
        return { valid: false, error: `[${env}] APP_ID_GITHUB must be a positive numeric GitHub App ID.` };
      }
      return { valid: true, normalizedValue: trimmed };
    }
    case 'APP_PRIVATE_KEY_GITHUB': {
      const normalizedPem = trimmed.replace(/\\n/g, '\n');
      if (
        !/-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]+-----END [A-Z0-9 ]*PRIVATE KEY-----/.test(
          normalizedPem
        )
      ) {
        return {
          valid: false,
          error: `[${env}] Supplied APP_PRIVATE_KEY_GITHUB must be a valid PEM private key.`,
        };
      }
      return { valid: true, normalizedValue: normalizedPem };
    }
    case 'ENVIRONMENT': {
      if (!['production', 'staging', 'preview', 'development'].includes(trimmed)) {
        return { valid: false, error: `[${env}] ENVIRONMENT has unsupported value "${trimmed}".` };
      }
      return { valid: true, normalizedValue: trimmed };
    }
    case 'ALLOWED_CORS_ORIGINS': {
      const origins = trimmed
        .split(',')
        .map((o) => o.trim())
        .filter(Boolean);
      for (const origin of origins) {
        try {
          const parsed = new URL(origin);
          if (parsed.protocol !== 'https:' && parsed.protocol !== 'http:') {
            return { valid: false, error: `[${env}] ALLOWED_CORS_ORIGINS contains invalid origin protocol.` };
          }
        } catch {
          return { valid: false, error: `[${env}] ALLOWED_CORS_ORIGINS contains a malformed origin.` };
        }
      }
      return { valid: true, normalizedValue: trimmed };
    }
    default: {
      const entry = CONFIG_MANIFEST_BY_BINDING.get(workerBindingName);
      if (entry?.classification === 'var' && /[\r\n]/.test(trimmed)) {
        return { valid: false, error: `[${env}] Variable "${workerBindingName}" must not contain newlines.` };
      }
      return { valid: true, normalizedValue: trimmed };
    }
  }
}

export type ConfigReconciliationActionType =
  | 'provision_secret'
  | 'generate_initial_secret'
  | 'provision_var'
  | 'preserve_cloudflare_var'
  | 'preserve_cloudflare_secret'
  | 'preserve_identical'
  | 'conflict_preserved_cloudflare'
  | 'conflict_updated_from_github'
  | 'ignored_empty'
  | 'rejected_invalid'
  | 'optional_missing_ok'
  | 'wrangler_invariant';

export interface ConfigConflictRecord {
  workerBindingName: string;
  classification: 'secret' | 'var';
  policyApplied: ConfigConflictPolicy;
  resolution: 'kept_cloudflare' | 'updated_from_github';
  message: string;
}

export interface ConfigReconciliationAction {
  workerBindingName: string;
  classification: ConfigClassification;
  action: ConfigReconciliationActionType;
  sourceName?: string;
  detail: string;
}

export interface ReconcileConfigurationInput {
  env: DeployEnvironment;
  wranglerConfig: WranglerEnvironmentConfig;
  /** Existing Worker secret names from Cloudflare (secret_text) */
  cloudflareSecretNames: string[];
  /** Existing Worker plaintext dashboard variables from Cloudflare (plain_text), when inspected */
  cloudflarePlainTextVars?: Record<string, string>;
  /** Values supplied from GitHub Environment or local deploy env (optional for self-hosted) */
  envVars: Record<string, string | undefined>;
  /** Explicit --app-url flag override */
  appUrlOverride?: string | null;
  /** Deployed *.workers.dev URL fallback when APP_URL is missing */
  deployedWorkerUrl?: string | null;
  /** True only on initial install or explicit --auto-secrets */
  allowKeyGeneration: boolean;
  /** Ownership conflict policy (defaults to non-destructive 'preserve-cloudflare') */
  conflictPolicy?: ConfigConflictPolicy;
  /** Explicit allowlist of secret names permitted for intentional rotation (never default on rebuild) */
  explicitSecretRotations?: string[];
  /** Optional known secret source values already tracked (never required; used only if caller tests identical secret comparisons) */
  knownCloudflareSecretValues?: Record<string, string>;
}

export interface ReconcileConfigurationResult {
  policy: ConfigConflictPolicy;
  /** Plaintext variables to write into ephemeral Wrangler [vars] (preserves dashboard edits + adds missing GH vars) */
  varsToInject: Record<string, string>;
  /** Secrets to write via `wrangler secret put` (only missing or explicitly rotated secrets) */
  secretsToProvision: Array<{
    name: string;
    value: string;
    source: 'env' | 'generated' | 'deployed-url';
  }>;
  /** Dashboard-only plaintext variables preserved via keep_vars = true */
  preservedDashboardOnlyVars: string[];
  conflicts: ConfigConflictRecord[];
  actions: ConfigReconciliationAction[];
  errors: string[];
  resolvedAppUrl: string | null;
}

export function reconcileDeploymentConfiguration(
  input: ReconcileConfigurationInput
): ReconcileConfigurationResult {
  const policy: ConfigConflictPolicy = input.conflictPolicy ?? 'preserve-cloudflare';
  const secretSet = new Set(input.cloudflareSecretNames);
  const liveVars = input.cloudflarePlainTextVars ?? {};
  const wranglerVars = input.wranglerConfig.vars ?? {};
  const rotationAllowlist = new Set(input.explicitSecretRotations ?? []);

  const resolvedInputs = resolveCanonicalInputsFromEnv(input.envVars);
  const varsToInject: Record<string, string> = {};
  const secretsToProvision: Array<{
    name: string;
    value: string;
    source: 'env' | 'generated' | 'deployed-url';
  }> = [];
  const conflicts: ConfigConflictRecord[] = [];
  const actions: ConfigReconciliationAction[] = [];
  const errors: string[] = [];

  for (const aliasErr of resolvedInputs.aliasConflicts) {
    errors.push(aliasErr.message);
    actions.push({
      workerBindingName: aliasErr.workerBindingName,
      classification: CONFIG_MANIFEST_BY_BINDING.get(aliasErr.workerBindingName)?.classification ?? 'var',
      action: 'rejected_invalid',
      detail: aliasErr.message,
    });
  }

  for (const emptyName of resolvedInputs.ignoredEmptyNames) {
    actions.push({
      workerBindingName: emptyName,
      classification: 'var',
      action: 'ignored_empty',
      sourceName: emptyName,
      detail: `Ignored empty or placeholder input "${emptyName}".`,
    });
  }

  let resolvedAppUrl: string | null = liveVars.APP_URL ?? null;

  for (const entry of CONFIG_MANIFEST) {
    if (entry.classification === 'deployment_meta') continue;

    const key = entry.workerBindingName;
    const hasCfSecret = secretSet.has(key);
    const hasCfVar = Object.prototype.hasOwnProperty.call(liveVars, key);
    const cfVarVal = liveVars[key];
    const hasWranglerVar = Object.prototype.hasOwnProperty.call(wranglerVars, key);
    const wranglerVal = wranglerVars[key];
    const ghInput = resolvedInputs.values[key];

    // Special handling for wrangler.toml structural invariants
    if (entry.requirement === 'invariant') {
      actions.push({
        workerBindingName: key,
        classification: entry.classification,
        action: 'wrangler_invariant',
        detail: `Invariant managed by wrangler.toml (${key}=${wranglerVal ?? entry.wranglerInvariantValue ?? input.env}).`,
      });
      continue;
    }

    // Special handling for APP_URL (supports --app-url, GitHub APP_URL, live secret/var, or deployed URL fallback)
    if (key === 'APP_URL') {
      const candidateOverride = input.appUrlOverride?.trim() || null;
      const ghAppUrl = ghInput?.value || null;
      const suppliedRaw = candidateOverride || ghAppUrl || null;
      const fallbackUrl = input.deployedWorkerUrl?.trim() || null;

      if (hasCfSecret || hasCfVar) {
        if (suppliedRaw) {
          const check = validateConfigEntryValue('APP_URL', suppliedRaw, input.env);
          if (!check.valid) {
            errors.push(check.error!);
            actions.push({
              workerBindingName: key,
              classification: 'secret',
              action: 'rejected_invalid',
              sourceName: candidateOverride ? '--app-url' : ghInput?.sourceName,
              detail: check.error!,
            });
            continue;
          }
          if (hasCfVar && cfVarVal === check.normalizedValue) {
            resolvedAppUrl = cfVarVal;
            actions.push({
              workerBindingName: key,
              classification: 'var',
              action: 'preserve_identical',
              detail: 'APP_URL matches live Cloudflare plain_text variable.',
            });
            continue;
          }
          if (hasCfSecret && input.knownCloudflareSecretValues?.APP_URL === check.normalizedValue) {
            resolvedAppUrl = check.normalizedValue!;
            actions.push({
              workerBindingName: key,
              classification: 'secret',
              action: 'preserve_identical',
              detail: 'APP_URL matches live Cloudflare secret.',
            });
            continue;
          }
          if (policy === 'prefer-github' && rotationAllowlist.has('APP_URL')) {
            secretsToProvision.push({ name: 'APP_URL', value: check.normalizedValue!, source: 'env' });
            resolvedAppUrl = check.normalizedValue!;
            conflicts.push({
              workerBindingName: 'APP_URL',
              classification: hasCfSecret ? 'secret' : 'var',
              policyApplied: policy,
              resolution: 'updated_from_github',
              message: 'APP_URL conflict detected; updated from explicit override policy.',
            });
            actions.push({
              workerBindingName: key,
              classification: 'secret',
              action: 'conflict_updated_from_github',
              detail: 'APP_URL updated via explicit override policy.',
            });
          } else {
            if (hasCfVar) resolvedAppUrl = cfVarVal;
            conflicts.push({
              workerBindingName: 'APP_URL',
              classification: hasCfSecret ? 'secret' : 'var',
              policyApplied: policy,
              resolution: 'kept_cloudflare',
              message:
                'APP_URL differs or cannot overwrite live Cloudflare binding under non-destructive policy; preserving existing Cloudflare APP_URL.',
            });
            actions.push({
              workerBindingName: key,
              classification: hasCfSecret ? 'secret' : 'var',
              action: 'conflict_preserved_cloudflare',
              detail: 'Preserved existing Cloudflare APP_URL.',
            });
          }
        } else {
          actions.push({
            workerBindingName: key,
            classification: hasCfSecret ? 'secret' : 'var',
            action: hasCfSecret ? 'preserve_cloudflare_secret' : 'preserve_cloudflare_var',
            detail: 'Preserved existing Cloudflare APP_URL.',
          });
        }
        continue;
      }

      const candidate = suppliedRaw || fallbackUrl;
      if (candidate) {
        const check = validateConfigEntryValue('APP_URL', candidate, input.env);
        if (!check.valid) {
          errors.push(check.error!);
          actions.push({
            workerBindingName: key,
            classification: 'secret',
            action: 'rejected_invalid',
            detail: check.error!,
          });
        } else {
          resolvedAppUrl = check.normalizedValue!;
          secretsToProvision.push({
            name: 'APP_URL',
            value: check.normalizedValue!,
            source: suppliedRaw ? 'env' : 'deployed-url',
          });
          actions.push({
            workerBindingName: key,
            classification: 'secret',
            action: 'provision_secret',
            sourceName: candidateOverride ? '--app-url' : ghInput?.sourceName ?? 'deployedWorkerUrl',
            detail: `Queued missing APP_URL from ${suppliedRaw ? 'environment' : 'deployed Worker URL'}.`,
          });
        }
      } else if (input.env === 'production') {
        errors.push(
          `[production] Could not determine canonical APP_URL for Worker setup. Set APP_URL or pass --app-url=https://your-domain.com.`
        );
      } else {
        actions.push({
          workerBindingName: key,
          classification: 'secret',
          action: 'optional_missing_ok',
          detail: `APP_URL not configured in ${input.env}.`,
        });
      }
      continue;
    }

    // Secrets (never overwrite existing live Cloudflare secrets during ordinary rebuilds)
    if (entry.classification === 'secret') {
      if (hasCfSecret || hasCfVar) {
        if (ghInput) {
          const check = validateConfigEntryValue(key, ghInput.value, input.env);
          if (!check.valid) {
            errors.push(check.error!);
            actions.push({
              workerBindingName: key,
              classification: 'secret',
              action: 'rejected_invalid',
              sourceName: ghInput.sourceName,
              detail: check.error!,
            });
            continue;
          }

          const knownVal = hasCfVar ? cfVarVal : input.knownCloudflareSecretValues?.[key];
          if (knownVal !== undefined && knownVal === check.normalizedValue) {
            actions.push({
              workerBindingName: key,
              classification: 'secret',
              action: 'preserve_identical',
              sourceName: ghInput.sourceName,
              detail: `Existing Cloudflare secret "${key}" matches supplied value; preserved (no-op).`,
            });
            continue;
          }

          // Never silently overwrite ENCRYPTION_KEY / SESSION_SECRET / OAuth secrets / APP_PRIVATE_KEY_GITHUB
          if (policy === 'prefer-github' && !entry.immutableOnRebuild) {
            secretsToProvision.push({
              name: key,
              value: check.normalizedValue!,
              source: 'env',
            });
            conflicts.push({
              workerBindingName: key,
              classification: 'secret',
              policyApplied: policy,
              resolution: 'updated_from_github',
              message: `Secret "${key}" updated from GitHub source under prefer-github policy.`,
            });
          } else if (policy === 'prefer-github' && rotationAllowlist.has(key)) {
            secretsToProvision.push({
              name: key,
              value: check.normalizedValue!,
              source: 'env',
            });
            conflicts.push({
              workerBindingName: key,
              classification: 'secret',
              policyApplied: policy,
              resolution: 'updated_from_github',
              message: `Secret "${key}" rotated via explicit rotation allowlist.`,
            });
          } else {
            // Non-destructive default: Cloudflare secret already exists -> preserve & report conflict cleanly if source supplied different/unverified secret
            conflicts.push({
              workerBindingName: key,
              classification: 'secret',
              policyApplied: policy,
              resolution: 'kept_cloudflare',
              message: `Cloudflare already holds secret "${key}"; preserving live Cloudflare secret rather than overwriting during rebuild.`,
            });
            actions.push({
              workerBindingName: key,
              classification: 'secret',
              action: 'conflict_preserved_cloudflare',
              sourceName: ghInput.sourceName,
              detail: `Preserved existing Cloudflare secret "${key}".`,
            });
          }
        } else {
          actions.push({
            workerBindingName: key,
            classification: 'secret',
            action: 'preserve_cloudflare_secret',
            detail: `Preserved existing Cloudflare secret "${key}".`,
          });
        }
        continue;
      }

      // Secret missing from Cloudflare
      if (ghInput) {
        const check = validateConfigEntryValue(key, ghInput.value, input.env);
        if (!check.valid) {
          errors.push(check.error!);
          actions.push({
            workerBindingName: key,
            classification: 'secret',
            action: 'rejected_invalid',
            sourceName: ghInput.sourceName,
            detail: check.error!,
          });
        } else {
          secretsToProvision.push({
            name: key,
            value: check.normalizedValue!,
            source: 'env',
          });
          actions.push({
            workerBindingName: key,
            classification: 'secret',
            action: 'provision_secret',
            sourceName: ghInput.sourceName,
            detail: `Provisioning missing Cloudflare secret "${key}" from ${ghInput.sourceName}.`,
          });
        }
        continue;
      }

      if (key === 'ENCRYPTION_KEY') {
        if (input.allowKeyGeneration) {
          secretsToProvision.push({
            name: 'ENCRYPTION_KEY',
            value: crypto.randomBytes(32).toString('base64'),
            source: 'generated',
          });
          actions.push({
            workerBindingName: 'ENCRYPTION_KEY',
            classification: 'secret',
            action: 'generate_initial_secret',
            detail: 'Generated initial 256-bit ENCRYPTION_KEY.',
          });
        } else {
          errors.push(
            `[${input.env}] Missing required Cloudflare Worker secret ENCRYPTION_KEY. Provide ENCRYPTION_KEY in the environment or allow initial auto-provisioning.`
          );
        }
      } else if (key === 'SESSION_SECRET') {
        if (input.allowKeyGeneration) {
          secretsToProvision.push({
            name: 'SESSION_SECRET',
            value: crypto.randomBytes(32).toString('base64'),
            source: 'generated',
          });
          actions.push({
            workerBindingName: 'SESSION_SECRET',
            classification: 'secret',
            action: 'generate_initial_secret',
            detail: 'Generated initial 256-bit SESSION_SECRET.',
          });
        } else {
          actions.push({
            workerBindingName: 'SESSION_SECRET',
            classification: 'secret',
            action: 'optional_missing_ok',
            detail: 'SESSION_SECRET not provisioned on upgrade.',
          });
        }
      } else {
        actions.push({
          workerBindingName: key,
          classification: 'secret',
          action: 'optional_missing_ok',
          detail: `Optional secret "${key}" is unset in both sources; allowed cleanly.`,
        });
      }
      continue;
    }

    // Plaintext Variables (`plain_text`)
    // If legacy Worker already stored it as `secret_text`, never duplicate as `plain_text` var!
    if (hasCfSecret) {
      if (ghInput) {
        conflicts.push({
          workerBindingName: key,
          classification: 'secret',
          policyApplied: policy,
          resolution: 'kept_cloudflare',
          message: `Binding "${key}" already exists on Cloudflare as secret_text; skipping plain_text variable injection to prevent binding conflict.`,
        });
        actions.push({
          workerBindingName: key,
          classification: 'var',
          action: 'conflict_preserved_cloudflare',
          sourceName: ghInput.sourceName,
          detail: `Preserved existing Cloudflare secret binding "${key}".`,
        });
      } else {
        actions.push({
          workerBindingName: key,
          classification: 'var',
          action: 'preserve_cloudflare_secret',
          detail: `Preserved existing Cloudflare secret binding "${key}".`,
        });
      }
      continue;
    }

    if (hasCfVar) {
      if (ghInput) {
        const check = validateConfigEntryValue(key, ghInput.value, input.env);
        if (!check.valid) {
          errors.push(check.error!);
          actions.push({
            workerBindingName: key,
            classification: 'var',
            action: 'rejected_invalid',
            sourceName: ghInput.sourceName,
            detail: check.error!,
          });
          // Still preserve Cloudflare value in ephemeral TOML if key exists in wrangler.toml
          if (hasWranglerVar) {
            varsToInject[key] = cfVarVal;
          }
          continue;
        }
        if (cfVarVal === check.normalizedValue) {
          actions.push({
            workerBindingName: key,
            classification: 'var',
            action: 'preserve_identical',
            sourceName: ghInput.sourceName,
            detail: `Variable "${key}" matches live Cloudflare value; preserved.`,
          });
        } else if (policy === 'prefer-github') {
          varsToInject[key] = check.normalizedValue!;
          conflicts.push({
            workerBindingName: key,
            classification: 'var',
            policyApplied: policy,
            resolution: 'updated_from_github',
            message: `Variable "${key}" differs between Cloudflare ("${redactSecrets(cfVarVal)}") and GitHub; updated from GitHub under prefer-github policy.`,
          });
          actions.push({
            workerBindingName: key,
            classification: 'var',
            action: 'conflict_updated_from_github',
            sourceName: ghInput.sourceName,
            detail: `Updated "${key}" from GitHub under prefer-github policy.`,
          });
        } else {
          // Non-destructive default: keep live Cloudflare value.
          // If wrangler.toml also declares this key with a stale default, inject live Cloudflare value into ephemeral [vars] so deploy won't overwrite it!
          if (hasWranglerVar && wranglerVal !== cfVarVal) {
            varsToInject[key] = cfVarVal;
          }
          conflicts.push({
            workerBindingName: key,
            classification: 'var',
            policyApplied: policy,
            resolution: 'kept_cloudflare',
            message: `Variable "${key}" differs between Cloudflare dashboard and GitHub/input; preserving live Cloudflare value under "${policy}" policy.`,
          });
          actions.push({
            workerBindingName: key,
            classification: 'var',
            action: 'conflict_preserved_cloudflare',
            sourceName: ghInput.sourceName,
            detail: `Preserved live Cloudflare variable "${key}".`,
          });
        }
      } else {
        // Only exists on Cloudflare (dashboard edit or dashboard-only var)
        if (hasWranglerVar && wranglerVal !== cfVarVal) {
          varsToInject[key] = cfVarVal;
        }
        actions.push({
          workerBindingName: key,
          classification: 'var',
          action: 'preserve_cloudflare_var',
          detail: `Preserved Cloudflare dashboard variable "${key}".`,
        });
      }
      continue;
    }

    // Missing from Cloudflare `plain_text` & `secret_text`
    if (ghInput) {
      const check = validateConfigEntryValue(key, ghInput.value, input.env);
      if (!check.valid) {
        errors.push(check.error!);
        actions.push({
          workerBindingName: key,
          classification: 'var',
          action: 'rejected_invalid',
          sourceName: ghInput.sourceName,
          detail: check.error!,
        });
      } else if (!hasWranglerVar || wranglerVal !== check.normalizedValue) {
        varsToInject[key] = check.normalizedValue!;
        actions.push({
          workerBindingName: key,
          classification: 'var',
          action: 'provision_var',
          sourceName: ghInput.sourceName,
          detail: `Syncing missing variable "${key}" from ${ghInput.sourceName}.`,
        });
      }
    } else if (!hasWranglerVar) {
      actions.push({
        workerBindingName: key,
        classification: 'var',
        action: 'optional_missing_ok',
        detail: `Optional variable "${key}" is unset; allowed cleanly.`,
      });
    }
  }

  // Track dashboard-only plaintext variables not in manifest or not in wrangler.toml (protected by keep_vars = true)
  const preservedDashboardOnlyVars: string[] = [];
  for (const cfKey of Object.keys(liveVars)) {
    if (!Object.prototype.hasOwnProperty.call(wranglerVars, cfKey)) {
      preservedDashboardOnlyVars.push(cfKey);
    }
  }

  return {
    policy,
    varsToInject,
    secretsToProvision,
    preservedDashboardOnlyVars,
    conflicts,
    actions,
    errors,
    resolvedAppUrl,
  };
}

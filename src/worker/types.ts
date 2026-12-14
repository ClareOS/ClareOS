export type Role = 'super_admin' | 'org_admin' | 'developer' | 'operator' | 'viewer';

export type PermissionKey =
  | 'accounts.read'
  | 'accounts.write'
  | 'accounts.delete'
  | 'workers.read'
  | 'workers.write'
  | 'workers.deploy'
  | 'workers.delete'
  | 'projects.read'
  | 'projects.write'
  | 'projects.secrets'
  | 'proxy.read'
  | 'proxy.write'
  | 'resources.read'
  | 'resources.write'
  | 'resources.destructive'
  | 'monitoring.read'
  | 'monitoring.write'
  | 'team.read'
  | 'team.write'
  | 'org.settings'
  | 'audit.read'
  | 'security.manage'
  | 'ai.use'
  | 'automation.manage';

export const ALL_PERMISSIONS: PermissionKey[] = [
  'accounts.read',
  'accounts.write',
  'accounts.delete',
  'workers.read',
  'workers.write',
  'workers.deploy',
  'workers.delete',
  'projects.read',
  'projects.write',
  'projects.secrets',
  'proxy.read',
  'proxy.write',
  'resources.read',
  'resources.write',
  'resources.destructive',
  'monitoring.read',
  'monitoring.write',
  'team.read',
  'team.write',
  'org.settings',
  'audit.read',
  'security.manage',
  'ai.use',
  'automation.manage',
];

export const DEFAULT_ROLE_PERMISSIONS: Record<Role, PermissionKey[]> = {
  viewer: [
    'accounts.read',
    'workers.read',
    'projects.read',
    'proxy.read',
    'resources.read',
    'monitoring.read',
    'team.read',
  ],
  operator: [
    'accounts.read',
    'workers.read',
    'workers.deploy',
    'projects.read',
    'proxy.read',
    'proxy.write',
    'resources.read',
    'monitoring.read',
    'monitoring.write',
    'team.read',
    'audit.read',
    'ai.use',
    'automation.manage',
  ],
  developer: [
    'accounts.read',
    'accounts.write',
    'workers.read',
    'workers.write',
    'workers.deploy',
    'workers.delete',
    'projects.read',
    'projects.write',
    'projects.secrets',
    'proxy.read',
    'proxy.write',
    'resources.read',
    'resources.write',
    'resources.destructive',
    'monitoring.read',
    'monitoring.write',
    'team.read',
    'audit.read',
    'ai.use',
    'automation.manage',
  ],
  org_admin: [
    'accounts.read',
    'accounts.write',
    'accounts.delete',
    'workers.read',
    'workers.write',
    'workers.deploy',
    'workers.delete',
    'projects.read',
    'projects.write',
    'projects.secrets',
    'proxy.read',
    'proxy.write',
    'resources.read',
    'resources.write',
    'resources.destructive',
    'monitoring.read',
    'monitoring.write',
    'team.read',
    'team.write',
    'org.settings',
    'audit.read',
    'security.manage',
    'ai.use',
    'automation.manage',
  ],
  super_admin: [...ALL_PERMISSIONS],
};

export function computeEffectivePermissions(
  role: Role,
  customPermissions?: Record<string, boolean> | null
): PermissionKey[] {
  const base = new Set<PermissionKey>(DEFAULT_ROLE_PERMISSIONS[role] || DEFAULT_ROLE_PERMISSIONS.viewer);
  if (customPermissions && role !== 'super_admin') {
    for (const [key, allowed] of Object.entries(customPermissions)) {
      if ((ALL_PERMISSIONS as string[]).includes(key)) {
        if (allowed) {
          base.add(key as PermissionKey);
        } else {
          base.delete(key as PermissionKey);
        }
      }
    }
  }
  return Array.from(base);
}

export type DeploymentStatus =
  | 'Draft'
  | 'Queued'
  | 'Validating'
  | 'Running'
  | 'Success'
  | 'Failed'
  | 'Cancelled'
  | 'Retrying';

export type BatchStatus =
  | 'Draft'
  | 'Queued'
  | 'Validating'
  | 'Running'
  | 'Success'
  | 'Partial'
  | 'Failed'
  | 'Cancelled';

export type AuthType = 'api_token' | 'oauth';
export type AccountStatus = 'connected' | 'disconnected' | 'error' | 'expired' | 'pending';

export type BindingType =
  | 'plain_text'
  | 'secret_text'
  | 'kv_namespace'
  | 'r2_bucket'
  | 'd1'
  | 'durable_object_namespace'
  | 'service'
  | 'queue';

export interface D1PreparedStatementLike {
  bind(...values: unknown[]): D1PreparedStatementLike;
  first<T = Record<string, unknown>>(colName?: string): Promise<T | null>;
  all<T = Record<string, unknown>>(): Promise<{ results: T[]; success: boolean; meta?: Record<string, unknown> }>;
  run(): Promise<{ success: boolean; meta?: { changes?: number; last_row_id?: number } }>;
}

export interface D1DatabaseLike {
  prepare(query: string): D1PreparedStatementLike;
  batch<T = unknown>(statements: D1PreparedStatementLike[]): Promise<T[]>;
  exec(query: string): Promise<unknown>;
}

export interface R2ObjectBodyLike {
  text(): Promise<string>;
  arrayBuffer(): Promise<ArrayBuffer>;
}

export interface R2BucketLike {
  put(key: string, value: string | ArrayBuffer | Uint8Array, options?: { httpMetadata?: { contentType?: string } }): Promise<unknown>;
  get(key: string): Promise<R2ObjectBodyLike | null>;
  delete(key: string): Promise<void>;
  list(options?: { prefix?: string }): Promise<{ objects: Array<{ key: string; size: number; uploaded?: string }> }>;
}

export interface KVNamespaceLike {
  get(key: string): Promise<string | null>;
  put(key: string, value: string, options?: { expirationTtl?: number; expiration?: number }): Promise<void>;
  delete(key: string): Promise<void>;
  list?(options?: { prefix?: string; limit?: number; cursor?: string }): Promise<{
    keys: Array<{ name: string; expiration?: number }>;
    list_complete: boolean;
    cursor?: string;
  }>;
}

export interface DurableObjectStubLike {
  fetch(input: RequestInfo | URL, init?: RequestInit): Promise<Response>;
}

export interface DurableObjectNamespaceLike {
  idFromName(name: string): unknown;
  get(id: unknown): DurableObjectStubLike;
}

export interface DeployQueueMessage {
  type: 'deploy_worker';
  deploymentId: string;
  organizationId: string;
  attempt: number;
}

export interface QueueLike<T = DeployQueueMessage> {
  send(message: T, options?: { delaySeconds?: number }): Promise<void>;
  sendBatch?(messages: Array<{ body: T; delaySeconds?: number }>): Promise<void>;
}

export interface WorkerEnv {
  DB: D1DatabaseLike;
  SOURCE_BUCKET: R2BucketLike;
  APP_KV: KVNamespaceLike;
  PROXY_KV?: KVNamespaceLike;
  RATE_LIMITER_DO?: DurableObjectNamespaceLike;
  DEPLOY_QUEUE?: QueueLike<DeployQueueMessage>;
  waitUntil?: (promise: Promise<unknown>) => void;
  APP_URL?: string;
  ALLOWED_HOSTS?: string;
  TRUSTED_PROXIES?: string;
  SESSION_SECRET?: string;
  ENCRYPTION_KEY?: string;
  ENCRYPTION_KEY_VERSION?: string;
  ENCRYPTION_KEY_PREVIOUS?: string;
  ALLOW_AUTO_ENCRYPTION_KEY?: string;
  ENVIRONMENT?: string;
  REQUIRE_EMAIL_VERIFICATION?: string;
  AUTH_LOGIN_HISTORY_RETENTION_DAYS?: string;
  PROXY_STRICT_RATE_LIMIT?: string;
  PROXY_CACHE_REFRESH_SECONDS?: string | number;
  PROXY_CACHE_TTL_SECONDS?: string | number;
  PROXY_TOMBSTONE_TTL_SECONDS?: string | number;
  RATE_LIMIT_STRICT?: string;
  CSP_FRAME_ANCESTORS?: string;
  RESEND_API_KEY?: string;
  EMAIL_FROM?: string;
  EMAIL_WEBHOOK_URL?: string;
  EMAIL_WEBHOOK_SECRET?: string;
  CLOUDFLARE_OAUTH_CLIENT_ID?: string;
  CLOUDFLARE_OAUTH_CLIENT_SECRET?: string;
  CLOUDFLARE_OAUTH_DEFAULT_PROFILE?: string;
  CLOUDFLARE_OAUTH_SCOPES?: string;
  CLOUDFLARE_OAUTH_REDIRECT_URI?: string;
  CF_ACCESS_ENABLED?: string;
  CF_ACCESS_TEAM_DOMAIN?: string;
  CF_ACCESS_AUD?: string;
  TURNSTILE_ENABLED?: string;
  CLOUDFLARE_TURNSTILE_SITE_KEY?: string;
  CLOUDFLARE_TURNSTILE_SECRET_KEY?: string;
  TURNSTILE_ALLOWED_HOSTNAMES?: string;
  ENABLE_LOCAL_WRANGLER_DEPLOY?: string;
  CLAREOS_BROKER_ENABLED?: string;
  CLAREOS_BROKER_ALLOW_LOCAL_HTTP?: string;
  CLAREOS_BROKER_BASE_URL?: string;
  CLAREOS_ALLOW_ENV_INSTALLATION_FALLBACK?: string;
  CLAREOS_INSTALLATION_ID?: string;
  CLAREOS_INSTALLATION_SECRET?: string;
  CLAREOS_INSTALLATION_VERIFICATION_TOKEN?: string;
  AUTH_GOOGLE_CLIENT_ID?: string;
  AUTH_GOOGLE_CLIENT_SECRET?: string;
  AUTH_GOOGLE_REDIRECT_URI?: string;
  AUTH_GITHUB_CLIENT_ID?: string;
  AUTH_GITHUB_CLIENT_SECRET?: string;
  AUTH_GITHUB_REDIRECT_URI?: string;
  AUTH_MICROSOFT_CLIENT_ID?: string;
  AUTH_MICROSOFT_CLIENT_SECRET?: string;
  AUTH_MICROSOFT_REDIRECT_URI?: string;
  GITHUB_INTEGRATION_CLIENT_ID?: string;
  GITHUB_INTEGRATION_CLIENT_SECRET?: string;
  APP_ID_GITHUB?: string;
  APP_PRIVATE_KEY_GITHUB?: string;
  GITHUB_CATALOG_AUTO_DISCOVER?: string;
  GITHUB_CATALOG_TOKEN?: string;
  PLATFORM_CURATOR_USER_IDS?: string;
  GEMINI_API_KEY?: string;
  AI_DAILY_ORG_REQUEST_LIMIT?: string;
  AI_DAILY_ORG_CHAR_LIMIT?: string;
  DEPLOY_MAX_CONCURRENCY?: string;
  DEPLOY_MAX_RETRIES?: string;
  ALLOW_NON_DURABLE_QUEUE?: string;
  DISABLE_RUNTIME_MIGRATIONS?: string;
  ALLOWED_CORS_ORIGINS?: string;
  OPERATIONAL_RETENTION_DAYS?: string;
  WEBHOOK_RETENTION_DAYS?: string;
  PROXY_LOG_RETENTION_DAYS?: string;
  INCIDENT_RETENTION_HOLD?: string;
  fetchImpl?: typeof fetch;
  dnsLookup?: (hostname: string) => Promise<Array<{ address: string; family?: number }>>;
  tailWebSocketImpl?: (url: string, protocols?: string | string[]) => {
    readyState: number;
    addEventListener(type: string, listener: (event: unknown) => void): void;
    removeEventListener?(type: string, listener: (event: unknown) => void): void;
    close(code?: number, reason?: string): void;
  };
}

export type DelegatedAccessLevel =
  | 'overview'
  | 'monitoring'
  | 'deployments'
  | 'domains'
  | 'infrastructure'
  | 'admin';

export interface AgencyContextMetadata {
  isDelegatedContext: boolean;
  homeOrganizationId: string;
  homeOrganizationName: string;
  homeOrganizationSlug: string;
  homeRole: Role;
  agencyProfileId: string;
  agencyName: string;
  agencySlug: string;
  relationshipId: string;
  clientOrganizationId: string;
  clientOrganizationName: string;
  clientOrganizationSlug: string;
  grantedLevels: DelegatedAccessLevel[];
  effectiveLevels: DelegatedAccessLevel[];
  accessPreset: string;
}

export interface AuthContext {
  userId: string;
  email: string;
  fullName: string;
  organizationId: string;
  organizationName: string;
  organizationSlug: string;
  role: Role;
  customPermissions: Record<string, boolean>;
  permissions: PermissionKey[];
  mfaEnabled: boolean;
  mfaVerified: boolean;
  emailVerified: boolean;
  sessionId: string;
  csrfToken: string;
  agencyContext?: AgencyContextMetadata | null;
  isCatalogCurator?: boolean;
}

export interface AppVariables {
  auth: AuthContext;
  requestId: string;
}

export const ROLE_HIERARCHY: Record<Role, number> = {
  viewer: 1,
  operator: 2,
  developer: 3,
  org_admin: 4,
  super_admin: 5,
};

export function hasMinRole(userRole: Role, requiredRole: Role): boolean {
  return (ROLE_HIERARCHY[userRole] ?? 0) >= (ROLE_HIERARCHY[requiredRole] ?? 99);
}

export function hasPermission(auth: AuthContext | undefined, permission: PermissionKey): boolean {
  if (!auth) return false;
  if (auth.agencyContext?.isDelegatedContext) {
    return auth.permissions.includes(permission);
  }
  if (auth.role === 'super_admin') return true;
  return auth.permissions.includes(permission);
}

export function hasDelegatedAccessLevel(
  auth: AuthContext | undefined,
  allowedLevels: readonly DelegatedAccessLevel[]
): boolean {
  if (!auth) return false;
  if (!auth.agencyContext?.isDelegatedContext) {
    return true;
  }
  return allowedLevels.some((level) => auth.agencyContext!.effectiveLevels.includes(level));
}


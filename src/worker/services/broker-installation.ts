import type { Context } from 'hono';
import {
  ClareOsBrokerClient,
  DEFAULT_CLAREOS_BROKER_BASE_URL,
  normalizeBrokerBaseUrl,
  type BrokerCredentials,
} from '../../integrations/clareos-auth/broker-client';
import { encryptSecret, generateUuid } from '../crypto';
import { decryptSecretWithEnv, getEncryptionKey, isProductionRuntime } from '../security';
import { resolveCanonicalAppBaseUrl } from '../trusted-proxy';
import type { AppVariables, WorkerEnv } from '../types';

export const BROKER_CALLBACK_PATH = '/api/v1/installation/cloudflare/callback';
export const BROKER_WELL_KNOWN_PATH = '/.well-known/clareos-auth-verification';

export interface BrokerInstallationRow {
  id: string;
  installation_id: string;
  organization_id?: string | null;
  origin: string;
  callback_url: string;
  broker_base_url: string;
  domain: string;
  label: string | null;
  status: 'unregistered' | 'pending_verification' | 'verified' | 'revoked' | 'migrated';
  verification_method: 'http_well_known' | 'dns_txt' | null;
  installation_secret_encrypted: string;
  installation_secret_iv: string;
  previous_installation_secret_encrypted?: string | null;
  previous_installation_secret_iv?: string | null;
  pending_installation_secret_encrypted?: string | null;
  pending_installation_secret_iv?: string | null;
  rotation_state?: 'idle' | 'in_progress' | 'recovery_required' | null;
  rotation_started_at?: string | null;
  rotation_lock_id?: string | null;
  rotation_lock_until?: string | null;
  revoked_at?: string | null;
  deactivated_by?: string | null;
  deactivation_reason?: string | null;
  key_version: string;
  verification_token_encrypted: string | null;
  verification_token_iv: string | null;
  challenge_expires_at: string | null;
  verified_at: string | null;
  last_secret_rotated_at: string | null;
  updated_by: string | null;
  created_at: string;
  updated_at: string;
}

export interface BrokerPublicStatus {
  enabled: boolean;
  brokerBaseUrl: string;
  installed: boolean;
  verified: boolean;
  ready: boolean;
  installationId: string | null;
  ownershipModel: 'deployment_origin';
  ownerOrganizationId: string | null;
  ownedByCurrentOrganization: boolean;
  label: string | null;
  origin: string;
  domain: string;
  callbackUrl: string;
  wellKnownUrl: string;
  status: 'unregistered' | 'pending_verification' | 'verified' | 'revoked' | 'migrated';
  verificationMethod: 'http_well_known' | 'dns_txt' | null;
  challengeExpiresAt: string | null;
  verifiedAt: string | null;
  lastSecretRotatedAt: string | null;
  rotationState: 'idle' | 'in_progress' | 'recovery_required';
  hasPreviousSecret: boolean;
  revokedAt: string | null;
  credentialSource: 'database' | 'env' | 'none';
  dnsChallengeRecordName: string;
  securityGates: {
    installationSignedRequestsEnabled: boolean;
    upstreamS2sSigningComplete: boolean;
    brokerLiveVerified: boolean;
    unsignedUpstreamEndpoints: string[];
  };
}

export class BrokerInstallationError extends Error {
  public readonly status: number;
  public readonly code: string;

  constructor(message: string, status = 400, code = 'BROKER_INSTALLATION_ERROR') {
    super(message);
    this.name = 'BrokerInstallationError';
    this.status = status;
    this.code = code;
  }
}

export function isBrokerIntegrationEnabled(env: Partial<WorkerEnv> | undefined): boolean {
  const procVal = typeof process !== 'undefined' ? process.env?.CLAREOS_BROKER_ENABLED : undefined;
  const raw = env?.CLAREOS_BROKER_ENABLED ?? procVal ?? 'false';
  return String(raw).trim().toLowerCase() === 'true';
}

export function isBrokerLocalHttpAllowed(env: Partial<WorkerEnv> | undefined): boolean {
  if (isProductionRuntime(env)) return false;
  const procVal = typeof process !== 'undefined' ? process.env?.CLAREOS_BROKER_ALLOW_LOCAL_HTTP : undefined;
  const raw = env?.CLAREOS_BROKER_ALLOW_LOCAL_HTTP ?? procVal ?? 'false';
  return String(raw).trim().toLowerCase() === 'true';
}

export function resolveBrokerEndpointBaseUrl(env: Partial<WorkerEnv> | undefined): string {
  const procVal = typeof process !== 'undefined' ? process.env?.CLAREOS_BROKER_BASE_URL : undefined;
  const raw = env?.CLAREOS_BROKER_BASE_URL || procVal || DEFAULT_CLAREOS_BROKER_BASE_URL;
  if (!raw || !raw.trim()) {
    throw new BrokerInstallationError(
      'CLAREOS_BROKER_BASE_URL must be configured before using central broker integration.',
      500,
      'BROKER_URL_NOT_CONFIGURED'
    );
  }
  return normalizeBrokerBaseUrl(raw, {
    allowLocalHttp: isBrokerLocalHttpAllowed(env),
    isProduction: isProductionRuntime(env),
  });
}

export function createBrokerClient(env: WorkerEnv, correlationId?: string): ClareOsBrokerClient {
  return new ClareOsBrokerClient({
    baseUrl: resolveBrokerEndpointBaseUrl(env),
    allowLocalHttp: isBrokerLocalHttpAllowed(env),
    isProduction: isProductionRuntime(env),
    fetchFn: env.fetchImpl,
    correlationId,
  });
}

export function resolveInstallationUrls(
  c: Context<{ Bindings: WorkerEnv; Variables: AppVariables }>,
  explicitOrigin?: string
): { origin: string; domain: string; callbackUrl: string; wellKnownUrl: string } {
  const canonicalOrigin = resolveCanonicalAppBaseUrl(c, { requireInProduction: true });
  let targetOrigin = canonicalOrigin;
  if (explicitOrigin) {
    const parsed = new URL(explicitOrigin);
    if (isProductionRuntime(c.env) && parsed.protocol !== 'https:') {
      throw new Error('Installation origin must use HTTPS in production');
    }
    if (parsed.origin !== new URL(canonicalOrigin).origin && isProductionRuntime(c.env)) {
      throw new Error('Installation origin must match canonical APP_URL in production');
    }
    targetOrigin = parsed.origin;
  }

  const parsedTarget = new URL(targetOrigin);
  if (isProductionRuntime(c.env) && parsedTarget.protocol !== 'https:') {
    throw new Error('Canonical installation origin must use HTTPS in production');
  }

  return {
    origin: parsedTarget.origin,
    domain: parsedTarget.hostname.toLowerCase(),
    callbackUrl: `${parsedTarget.origin}${BROKER_CALLBACK_PATH}`,
    wellKnownUrl: `${parsedTarget.origin}${BROKER_WELL_KNOWN_PATH}`,
  };
}

export function isEnvInstallationFallbackEnabled(env: Partial<WorkerEnv> | undefined): boolean {
  const procVal =
    typeof process !== 'undefined' ? process.env?.CLAREOS_ALLOW_ENV_INSTALLATION_FALLBACK : undefined;
  const raw = env?.CLAREOS_ALLOW_ENV_INSTALLATION_FALLBACK ?? procVal ?? 'false';
  return String(raw).trim().toLowerCase() === 'true';
}

async function runBrokerDbQuery<T>(fn: () => Promise<T>): Promise<T> {
  try {
    return await fn();
  } catch (err) {
    if (err instanceof BrokerInstallationError) throw err;
    throw new BrokerInstallationError(
      'Broker installation database storage is temporarily unavailable.',
      503,
      'DATABASE_UNAVAILABLE'
    );
  }
}

export async function getBrokerInstallationById(
  env: WorkerEnv,
  installationId: string
): Promise<BrokerInstallationRow | null> {
  return runBrokerDbQuery(async () => {
    const row = await env.DB.prepare(
      `SELECT * FROM broker_installations WHERE installation_id = ? LIMIT 1`
    )
      .bind(installationId)
      .first<BrokerInstallationRow>();
    return row ?? null;
  });
}

export async function getActiveBrokerInstallationRow(
  env: WorkerEnv,
  options?: { expectedOrigin?: string; organizationId?: string; preferPending?: boolean }
): Promise<BrokerInstallationRow | null> {
  const primaryStatus = options?.preferPending ? 'pending_verification' : 'verified';
  const expectedOrigin = options?.expectedOrigin?.trim();
  if (!expectedOrigin) {
    return null;
  }

  return runBrokerDbQuery(async () => {
    if (options?.organizationId) {
      const byOriginAndOrg = await env.DB.prepare(
        `SELECT * FROM broker_installations
         WHERE origin = ? AND organization_id = ? AND status IN ('verified', 'pending_verification')
         ORDER BY CASE WHEN status = ? THEN 0 ELSE 1 END, updated_at DESC
         LIMIT 1`
      )
        .bind(expectedOrigin, options.organizationId, primaryStatus)
        .first<BrokerInstallationRow>();
      return byOriginAndOrg ?? null;
    }

    const byOrigin = await env.DB.prepare(
      `SELECT * FROM broker_installations
       WHERE origin = ? AND status IN ('verified', 'pending_verification')
       ORDER BY CASE WHEN status = ? THEN 0 ELSE 1 END, updated_at DESC
       LIMIT 1`
    )
      .bind(expectedOrigin, primaryStatus)
      .first<BrokerInstallationRow>();
    return byOrigin ?? null;
  });
}

export function resolveEnvAppOrigin(env: Partial<WorkerEnv> | undefined): string | null {
  const raw = env?.APP_URL || (typeof process !== 'undefined' ? process.env?.APP_URL : undefined);
  if (!raw) return null;
  try {
    return new URL(raw).origin;
  } catch {
    return null;
  }
}

export function getValidatedEnvInstallationConfig(
  env: Partial<WorkerEnv> | undefined,
  options?: { requireSecret?: boolean; requireVerificationToken?: boolean }
): {
  installationId: string;
  installationSecret: string | null;
  verificationToken: string | null;
  origin: string;
} | null {
  if (!isEnvInstallationFallbackEnabled(env)) {
    return null;
  }

  const envId = (
    env?.CLAREOS_INSTALLATION_ID ||
    (typeof process !== 'undefined' ? process.env?.CLAREOS_INSTALLATION_ID : undefined) ||
    ''
  ).trim();
  const envSecret = (
    env?.CLAREOS_INSTALLATION_SECRET ||
    (typeof process !== 'undefined' ? process.env?.CLAREOS_INSTALLATION_SECRET : undefined) ||
    ''
  ).trim();
  const envVerifyToken = (
    env?.CLAREOS_INSTALLATION_VERIFICATION_TOKEN ||
    (typeof process !== 'undefined' ? process.env?.CLAREOS_INSTALLATION_VERIFICATION_TOKEN : undefined) ||
    ''
  ).trim();
  const envOrigin = resolveEnvAppOrigin(env);

  if (!envOrigin) {
    throw new BrokerInstallationError(
      'Environment broker installation fallback requires a valid APP_URL origin.',
      500,
      'INVALID_ENV_INSTALLATION_CONFIG'
    );
  }
  if (isProductionRuntime(env) && new URL(envOrigin).protocol !== 'https:') {
    throw new BrokerInstallationError(
      'Environment broker installation fallback requires an HTTPS APP_URL origin in production.',
      500,
      'INVALID_ENV_INSTALLATION_CONFIG'
    );
  }
  if (envId.length < 4 || envId === '[REVOKED]' || envId === '[REDACTED]') {
    throw new BrokerInstallationError(
      'Environment broker installation fallback is enabled, but CLAREOS_INSTALLATION_ID is missing or invalid.',
      500,
      'INVALID_ENV_INSTALLATION_CONFIG'
    );
  }
  if (options?.requireSecret !== false) {
    if (
      envSecret.length < 16 ||
      envSecret === '[REVOKED]' ||
      envSecret === '[REDACTED]' ||
      envSecret === '[CONSUMED]'
    ) {
      throw new BrokerInstallationError(
        'Environment broker installation fallback is enabled, but CLAREOS_INSTALLATION_SECRET is missing or invalid.',
        500,
        'INVALID_ENV_INSTALLATION_CONFIG'
      );
    }
  }
  if (options?.requireVerificationToken && !envVerifyToken) {
    return null;
  }

  return {
    installationId: envId,
    installationSecret: envSecret || null,
    verificationToken: envVerifyToken || null,
    origin: envOrigin,
  };
}

function assertUsableInstallationRow(
  row: BrokerInstallationRow,
  options?: {
    requireVerified?: boolean;
    expectedOrigin?: string;
    expectedOrganizationId?: string;
  }
): void {
  if (options?.expectedOrigin && row.origin !== options.expectedOrigin) {
    throw new BrokerInstallationError(
      'Broker installation origin does not match expected deployment origin.',
      403,
      'BROKER_ORIGIN_MISMATCH'
    );
  }
  if (
    options?.expectedOrganizationId &&
    row.organization_id !== options.expectedOrganizationId
  ) {
    throw new BrokerInstallationError(
      'Broker installation is owned by another organization.',
      403,
      'BROKER_OWNERSHIP_FORBIDDEN'
    );
  }
  if (
    row.status === 'revoked' ||
    row.status === 'unregistered' ||
    row.status === 'migrated' ||
    Boolean(row.revoked_at) ||
    Boolean(row.deactivated_by)
  ) {
    throw new BrokerInstallationError(
      `Broker installation ${row.installation_id} is ${row.status === 'verified' ? 'revoked' : row.status} and cannot be used.`,
      403,
      'BROKER_INSTALLATION_INACTIVE'
    );
  }
  if (row.rotation_state === 'recovery_required') {
    throw new BrokerInstallationError(
      'Broker installation secret rotation requires recovery before credentials can be used.',
      409,
      'BROKER_RECOVERY_REQUIRED'
    );
  }
  if (options?.requireVerified && row.status !== 'verified') {
    throw new BrokerInstallationError(
      'ClareOS installation domain ownership is not verified with the central broker yet',
      400,
      'BROKER_UNVERIFIED'
    );
  }
  if (
    !row.installation_secret_encrypted ||
    !row.installation_secret_iv ||
    row.installation_secret_encrypted === '[REVOKED]'
  ) {
    throw new BrokerInstallationError(
      'Installation secret has been revoked and cleared',
      403,
      'BROKER_SECRET_REVOKED'
    );
  }
}

export async function resolveInstallationCredentials(
  env: WorkerEnv,
  options?: {
    requireVerified?: boolean;
    expectedInstallationId?: string | null;
    expectedOrigin?: string;
    expectedOrganizationId?: string;
    preferPending?: boolean;
  }
): Promise<{
  installationId: string;
  installationSecret: string;
  origin: string | null;
  callbackUrl: string | null;
  organizationId: string | null;
  status: BrokerInstallationRow['status'];
  source: 'database' | 'env';
}> {
  if (options?.expectedInstallationId) {
    const byId = await getBrokerInstallationById(env, options.expectedInstallationId);
    if (byId) {
      assertUsableInstallationRow(byId, options);
      const secret = await decryptSecretWithEnv(
        byId.installation_secret_encrypted,
        byId.installation_secret_iv,
        env
      );
      return {
        installationId: byId.installation_id,
        installationSecret: secret,
        origin: byId.origin,
        callbackUrl: byId.callback_url,
        organizationId: byId.organization_id ?? null,
        status: byId.status,
        source: 'database',
      };
    }

    if (!options.expectedOrganizationId) {
      const envConfig = getValidatedEnvInstallationConfig(env, { requireSecret: true });
      if (envConfig && envConfig.installationId === options.expectedInstallationId) {
        if (options.expectedOrigin && envConfig.origin !== options.expectedOrigin) {
          throw new BrokerInstallationError(
            'Environment broker installation does not match expected deployment origin.',
            403,
            'BROKER_ORIGIN_MISMATCH'
          );
        }
        return {
          installationId: envConfig.installationId,
          installationSecret: envConfig.installationSecret!,
          origin: envConfig.origin,
          callbackUrl: `${envConfig.origin}${BROKER_CALLBACK_PATH}`,
          organizationId: null,
          status: 'verified',
          source: 'env',
        };
      }
    }

    throw new BrokerInstallationError(
      'Installation ID does not match active installation registration',
      404,
      'BROKER_NOT_FOUND'
    );
  }

  const effectiveOrigin = options?.expectedOrigin || resolveEnvAppOrigin(env) || undefined;
  const row = await getActiveBrokerInstallationRow(env, {
    expectedOrigin: effectiveOrigin,
    organizationId: options?.expectedOrganizationId,
    preferPending: options?.preferPending,
  });

  if (row) {
    assertUsableInstallationRow(row, options);
    const secret = await decryptSecretWithEnv(
      row.installation_secret_encrypted,
      row.installation_secret_iv,
      env
    );
    return {
      installationId: row.installation_id,
      installationSecret: secret,
      origin: row.origin,
      callbackUrl: row.callback_url,
      organizationId: row.organization_id ?? null,
      status: row.status,
      source: 'database',
    };
  }

  if (options?.expectedOrganizationId && effectiveOrigin) {
    const anyOwnerOnOrigin = await getActiveBrokerInstallationRow(env, {
      expectedOrigin: effectiveOrigin,
      preferPending: options?.preferPending,
    });
    if (anyOwnerOnOrigin && anyOwnerOnOrigin.organization_id !== options.expectedOrganizationId) {
      throw new BrokerInstallationError(
        'Broker installation for this deployment origin belongs to another organization.',
        403,
        'BROKER_OWNERSHIP_FORBIDDEN'
      );
    }
  }

  // Env fallback is NEVER permitted to satisfy org-owned admin lifecycle lookups
  // or bypass D1 failures / revoked / recovery_required database records.
  if (!options?.expectedOrganizationId) {
    const envConfig = getValidatedEnvInstallationConfig(env, { requireSecret: true });
    if (envConfig) {
      const dbEnvRow = await getBrokerInstallationById(env, envConfig.installationId);
      if (dbEnvRow) {
        assertUsableInstallationRow(dbEnvRow, {
          ...options,
          expectedOrigin: effectiveOrigin ?? envConfig.origin,
        });
      }
      if (effectiveOrigin && envConfig.origin !== effectiveOrigin) {
        throw new BrokerInstallationError(
          'ClareOS installation is not registered for this deployment origin.',
          404,
          'BROKER_NOT_FOUND'
        );
      }
      return {
        installationId: envConfig.installationId,
        installationSecret: envConfig.installationSecret!,
        origin: envConfig.origin,
        callbackUrl: `${envConfig.origin}${BROKER_CALLBACK_PATH}`,
        organizationId: null,
        status: 'verified',
        source: 'env',
      };
    }
  }

  throw new BrokerInstallationError(
    'ClareOS installation is not registered with the central broker for this deployment origin. Register this installation in Settings first.',
    404,
    'BROKER_NOT_FOUND'
  );
}

export async function assertOriginAvailableForRegistration(
  env: WorkerEnv,
  origin: string,
  organizationId: string
): Promise<void> {
  const existing = await runBrokerDbQuery(async () =>
    env.DB.prepare(
      `SELECT installation_id, organization_id FROM broker_installations
       WHERE origin = ? AND status IN ('verified', 'pending_verification')
       ORDER BY updated_at DESC LIMIT 1`
    )
      .bind(origin)
      .first<{ installation_id: string; organization_id: string | null }>()
  );

  if (existing && existing.organization_id && existing.organization_id !== organizationId) {
    throw new BrokerInstallationError(
      'This deployment origin already has an active broker installation owned by another organization.',
      403,
      'BROKER_OWNERSHIP_FORBIDDEN'
    );
  }
}

export async function saveRegisteredInstallation(
  env: WorkerEnv,
  params: {
    installationId: string;
    installationSecret: string;
    origin: string;
    callbackUrl: string;
    brokerBaseUrl: string;
    domain: string;
    label?: string | null;
    verificationToken: string;
    challengeExpiresAt: string;
    updatedBy: string;
    organizationId: string;
  }
): Promise<void> {
  await assertOriginAvailableForRegistration(env, params.origin, params.organizationId);

  const encKey = getEncryptionKey(env);
  const keyVersion = env.ENCRYPTION_KEY_VERSION || 'v1';
  const encSecret = await encryptSecret(params.installationSecret, encKey, keyVersion);
  const encToken = await encryptSecret(params.verificationToken, encKey, keyVersion);
  const nowIso = new Date().toISOString();

  // Only supersede unverified pending registrations owned by this organization on the same origin.
  // An existing 'verified' installation stays operational until the new registration
  // completes domain verification in markInstallationVerified().
  await env.DB.prepare(
    `UPDATE broker_installations
     SET status = 'migrated', updated_at = ?
     WHERE status = 'pending_verification'
       AND origin = ?
       AND (organization_id = ? OR organization_id IS NULL)
       AND installation_id != ?`
  )
    .bind(nowIso, params.origin, params.organizationId, params.installationId)
    .run();

  await env.DB.prepare(
    `INSERT INTO broker_installations (
      id, installation_id, organization_id, origin, callback_url, broker_base_url, domain, label,
      status, verification_method, installation_secret_encrypted, installation_secret_iv,
      key_version, verification_token_encrypted, verification_token_iv, challenge_expires_at,
      verified_at, last_secret_rotated_at, rotation_state, updated_by, created_at, updated_at
    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'pending_verification', NULL, ?, ?, ?, ?, ?, ?, NULL, NULL, 'idle', ?, ?, ?)
    ON CONFLICT(installation_id) DO UPDATE SET
      organization_id = excluded.organization_id,
      origin = excluded.origin,
      callback_url = excluded.callback_url,
      broker_base_url = excluded.broker_base_url,
      domain = excluded.domain,
      label = excluded.label,
      status = 'pending_verification',
      installation_secret_encrypted = excluded.installation_secret_encrypted,
      installation_secret_iv = excluded.installation_secret_iv,
      key_version = excluded.key_version,
      verification_token_encrypted = excluded.verification_token_encrypted,
      verification_token_iv = excluded.verification_token_iv,
      challenge_expires_at = excluded.challenge_expires_at,
      rotation_state = 'idle',
      rotation_lock_id = NULL,
      rotation_lock_until = NULL,
      updated_by = excluded.updated_by,
      updated_at = excluded.updated_at
    WHERE broker_installations.organization_id = excluded.organization_id
       OR broker_installations.organization_id IS NULL`
  )
    .bind(
      generateUuid(),
      params.installationId,
      params.organizationId,
      params.origin,
      params.callbackUrl,
      params.brokerBaseUrl,
      params.domain,
      params.label ?? null,
      encSecret.ciphertext,
      encSecret.iv,
      keyVersion,
      encToken.ciphertext,
      encToken.iv,
      params.challengeExpiresAt,
      params.updatedBy,
      nowIso,
      nowIso
    )
    .run();
}

export async function markInstallationVerified(
  env: WorkerEnv,
  params: {
    installationId: string;
    organizationId: string;
    method: 'http_well_known' | 'dns_txt';
    verifiedAt: string;
    updatedBy: string;
  }
): Promise<void> {
  const nowIso = new Date().toISOString();
  const target = await getBrokerInstallationById(env, params.installationId);
  if (!target || target.organization_id !== params.organizationId) {
    throw new BrokerInstallationError(
      'Broker installation not found or not owned by your organization.',
      403,
      'BROKER_OWNERSHIP_FORBIDDEN'
    );
  }

  await env.DB.prepare(
    `UPDATE broker_installations SET
      status = 'verified',
      verification_method = ?,
      verified_at = ?,
      updated_by = ?,
      updated_at = ?
     WHERE installation_id = ? AND organization_id = ?`
  )
    .bind(
      params.method,
      params.verifiedAt,
      params.updatedBy,
      nowIso,
      params.installationId,
      params.organizationId
    )
    .run();

  await env.DB.prepare(
    `UPDATE broker_installations
     SET status = 'migrated', updated_at = ?
     WHERE origin = ?
       AND organization_id = ?
       AND status IN ('verified', 'pending_verification')
       AND installation_id != ?`
  )
    .bind(nowIso, target.origin, params.organizationId, params.installationId)
    .run();
}

export async function acquireBrokerRotationLock(
  env: WorkerEnv,
  params: { installationId: string; organizationId: string; lockId: string; ttlSeconds?: number }
): Promise<boolean> {
  const now = new Date();
  const nowIso = now.toISOString();
  const lockUntil = new Date(now.getTime() + (params.ttlSeconds ?? 30) * 1000).toISOString();
  const res = await env.DB.prepare(
    `UPDATE broker_installations SET
      rotation_state = 'in_progress',
      rotation_started_at = ?,
      rotation_lock_id = ?,
      rotation_lock_until = ?,
      updated_at = ?
     WHERE installation_id = ?
       AND organization_id = ?
       AND status IN ('verified', 'pending_verification')
       AND (rotation_lock_until IS NULL OR rotation_lock_until <= ?)`
  )
    .bind(
      nowIso,
      params.lockId,
      lockUntil,
      nowIso,
      params.installationId,
      params.organizationId,
      nowIso
    )
    .run();
  return Number(res.meta?.changes ?? 0) > 0;
}

export async function releaseBrokerRotationLock(
  env: WorkerEnv,
  params: {
    installationId: string;
    organizationId: string;
    lockId: string;
    nextState?: 'idle' | 'recovery_required';
  }
): Promise<void> {
  const nowIso = new Date().toISOString();
  await env.DB.prepare(
    `UPDATE broker_installations SET
      rotation_state = ?,
      rotation_lock_id = NULL,
      rotation_lock_until = NULL,
      updated_at = ?
     WHERE installation_id = ? AND organization_id = ? AND rotation_lock_id = ?`
  )
    .bind(
      params.nextState ?? 'idle',
      nowIso,
      params.installationId,
      params.organizationId,
      params.lockId
    )
    .run();
}

export async function updateRotatedInstallationSecret(
  env: WorkerEnv,
  params: {
    installationId: string;
    organizationId: string;
    newSecret: string;
    rotatedAt: string;
    updatedBy: string;
    lockId?: string;
  }
): Promise<void> {
  const existing = await getBrokerInstallationById(env, params.installationId);
  if (!existing || existing.organization_id !== params.organizationId) {
    throw new BrokerInstallationError(
      'Broker installation not found or not owned by your organization.',
      403,
      'BROKER_OWNERSHIP_FORBIDDEN'
    );
  }
  const encKey = getEncryptionKey(env);
  const keyVersion = env.ENCRYPTION_KEY_VERSION || 'v1';
  const encSecret = await encryptSecret(params.newSecret, encKey, keyVersion);
  const nowIso = new Date().toISOString();

  const whereLockClause = params.lockId ? ' AND rotation_lock_id = ?' : '';
  const bindValues: unknown[] = [
    existing.installation_secret_encrypted !== '[REVOKED]'
      ? existing.installation_secret_encrypted
      : null,
    existing.installation_secret_encrypted !== '[REVOKED]'
      ? existing.installation_secret_iv
      : null,
    encSecret.ciphertext,
    encSecret.iv,
    keyVersion,
    params.rotatedAt,
    params.updatedBy,
    nowIso,
    params.installationId,
    params.organizationId,
  ];
  if (params.lockId) {
    bindValues.push(params.lockId);
  }

  const res = await env.DB.prepare(
    `UPDATE broker_installations SET
      previous_installation_secret_encrypted = ?,
      previous_installation_secret_iv = ?,
      installation_secret_encrypted = ?,
      installation_secret_iv = ?,
      pending_installation_secret_encrypted = NULL,
      pending_installation_secret_iv = NULL,
      rotation_state = 'idle',
      rotation_lock_id = NULL,
      rotation_lock_until = NULL,
      key_version = ?,
      last_secret_rotated_at = ?,
      updated_by = ?,
      updated_at = ?
     WHERE installation_id = ? AND organization_id = ?${whereLockClause}`
  )
    .bind(...bindValues)
    .run();

  if (Number(res.meta?.changes ?? 0) === 0) {
    throw new BrokerInstallationError(
      'Rotation lock expired or ownership check failed while updating rotated secret.',
      409,
      'BROKER_ROTATION_CONFLICT'
    );
  }
}

export async function recoverBrokerInstallationSecret(
  env: WorkerEnv,
  params: {
    expectedOrigin: string;
    organizationId: string;
    mode: 'restore_previous' | 'set_secret';
    secret?: string;
    updatedBy: string;
  }
): Promise<{ installationId: string; mode: 'restore_previous' | 'set_secret' }> {
  const existing = await getActiveBrokerInstallationRow(env, {
    expectedOrigin: params.expectedOrigin,
    organizationId: params.organizationId,
  });

  if (!existing) {
    const anyOnOrigin = await getActiveBrokerInstallationRow(env, {
      expectedOrigin: params.expectedOrigin,
    });
    if (anyOnOrigin) {
      throw new BrokerInstallationError(
        'Broker installation is owned by another organization.',
        403,
        'BROKER_OWNERSHIP_FORBIDDEN'
      );
    }
    throw new BrokerInstallationError(
      'No active broker installation owned by your organization was found for secret recovery.',
      404,
      'BROKER_NOT_FOUND'
    );
  }

  if (existing.organization_id !== params.organizationId || existing.status === 'revoked') {
    throw new BrokerInstallationError(
      'Broker installation not found or not owned by your organization.',
      403,
      'BROKER_OWNERSHIP_FORBIDDEN'
    );
  }

  const nowIso = new Date().toISOString();

  if (params.mode === 'restore_previous') {
    if (!existing.previous_installation_secret_encrypted || !existing.previous_installation_secret_iv) {
      throw new BrokerInstallationError(
        'No previous installation secret snapshot is available to restore.',
        400,
        'NO_PREVIOUS_SECRET'
      );
    }
    // Verify previous ciphertext decrypts before committing swap
    await decryptSecretWithEnv(
      existing.previous_installation_secret_encrypted,
      existing.previous_installation_secret_iv,
      env
    );
    const res = await env.DB.prepare(
      `UPDATE broker_installations SET
        installation_secret_encrypted = ?,
        installation_secret_iv = ?,
        previous_installation_secret_encrypted = ?,
        previous_installation_secret_iv = ?,
        rotation_state = 'idle',
        rotation_lock_id = NULL,
        rotation_lock_until = NULL,
        updated_by = ?,
        updated_at = ?
       WHERE installation_id = ? AND organization_id = ? AND origin = ? AND status != 'revoked'`
    )
      .bind(
        existing.previous_installation_secret_encrypted,
        existing.previous_installation_secret_iv,
        existing.installation_secret_encrypted,
        existing.installation_secret_iv,
        params.updatedBy,
        nowIso,
        existing.installation_id,
        params.organizationId,
        params.expectedOrigin
      )
      .run();

    if (Number(res.meta?.changes ?? 0) === 0) {
      throw new BrokerInstallationError(
        'Failed to restore installation secret due to ownership or status conflict.',
        409,
        'BROKER_RECOVERY_CONFLICT'
      );
    }
    return { installationId: existing.installation_id, mode: 'restore_previous' };
  }

  if (!params.secret || params.secret.trim().length < 16) {
    throw new BrokerInstallationError(
      'A valid installation secret (minimum 16 characters) is required for manual recovery.',
      400,
      'INVALID_RECOVERY_SECRET'
    );
  }
  const encKey = getEncryptionKey(env);
  const keyVersion = env.ENCRYPTION_KEY_VERSION || 'v1';
  const encNew = await encryptSecret(params.secret.trim(), encKey, keyVersion);

  const res = await env.DB.prepare(
    `UPDATE broker_installations SET
      previous_installation_secret_encrypted = ?,
      previous_installation_secret_iv = ?,
      installation_secret_encrypted = ?,
      installation_secret_iv = ?,
      key_version = ?,
      rotation_state = 'idle',
      rotation_lock_id = NULL,
      rotation_lock_until = NULL,
      last_secret_rotated_at = ?,
      updated_by = ?,
      updated_at = ?
     WHERE installation_id = ? AND organization_id = ? AND origin = ? AND status != 'revoked'`
  )
    .bind(
      existing.installation_secret_encrypted,
      existing.installation_secret_iv,
      encNew.ciphertext,
      encNew.iv,
      keyVersion,
      nowIso,
      params.updatedBy,
      nowIso,
      existing.installation_id,
      params.organizationId,
      params.expectedOrigin
    )
    .run();

  if (Number(res.meta?.changes ?? 0) === 0) {
    throw new BrokerInstallationError(
      'Failed to apply recovery secret due to ownership or status conflict.',
      409,
      'BROKER_RECOVERY_CONFLICT'
    );
  }

  return { installationId: existing.installation_id, mode: 'set_secret' };
}

export async function deactivateBrokerInstallation(
  env: WorkerEnv,
  params: {
    expectedOrigin: string;
    organizationId: string;
    userId: string;
    reason?: string;
  }
): Promise<{ deactivatedIds: string[]; affectedAccounts: number }> {
  const nowIso = new Date().toISOString();
  const reason = params.reason?.trim() || 'Deactivated by organization administrator';

  const rows = await env.DB.prepare(
    `SELECT installation_id FROM broker_installations
     WHERE origin = ? AND organization_id = ? AND status IN ('verified', 'pending_verification')`
  )
    .bind(params.expectedOrigin, params.organizationId)
    .all<{ installation_id: string }>();

  const deactivatedIds = rows.results.map((r) => r.installation_id);
  if (deactivatedIds.length === 0) {
    const anyOnOrigin = await getActiveBrokerInstallationRow(env, {
      expectedOrigin: params.expectedOrigin,
    });
    if (anyOnOrigin && anyOnOrigin.organization_id !== params.organizationId) {
      throw new BrokerInstallationError(
        'Broker installation is owned by another organization.',
        403,
        'BROKER_OWNERSHIP_FORBIDDEN'
      );
    }
    return { deactivatedIds: [], affectedAccounts: 0 };
  }

  let affectedAccounts = 0;
  for (const instId of deactivatedIds) {
    await env.DB.prepare(
      `UPDATE broker_installations SET
        status = 'revoked',
        installation_secret_encrypted = '[REVOKED]',
        installation_secret_iv = '[REVOKED]',
        previous_installation_secret_encrypted = NULL,
        previous_installation_secret_iv = NULL,
        pending_installation_secret_encrypted = NULL,
        pending_installation_secret_iv = NULL,
        verification_token_encrypted = NULL,
        verification_token_iv = NULL,
        rotation_state = 'idle',
        rotation_lock_id = NULL,
        rotation_lock_until = NULL,
        revoked_at = ?,
        deactivated_by = ?,
        deactivation_reason = ?,
        updated_by = ?,
        updated_at = ?
       WHERE installation_id = ? AND organization_id = ?`
    )
      .bind(nowIso, params.userId, reason, params.userId, nowIso, instId, params.organizationId)
      .run();

    // Scrub and invalidate any unconsumed OAuth states / pending account selections tied to the deactivated installation
    await env.DB.prepare(
      `UPDATE broker_oauth_states SET
        consumed_at = ?,
        nonce_encrypted = '[REVOKED]',
        code_verifier_encrypted = '[REVOKED]'
       WHERE installation_id = ? AND consumed_at IS NULL`
    )
      .bind(nowIso, instId)
      .run();

    await env.DB.prepare(
      `UPDATE broker_oauth_pending SET
        consumed_at = ?,
        encrypted_access_token = '[REVOKED]',
        encrypted_refresh_token = NULL
       WHERE installation_id = ? AND consumed_at IS NULL`
    )
      .bind(nowIso, instId)
      .run();

    const acctRes = await env.DB.prepare(
      `UPDATE cloudflare_accounts SET
        status = 'error',
        status_message = 'Broker installation deactivated — reconnection required.',
        updated_at = ?
       WHERE broker_installation_id = ? AND organization_id = ?
         AND auth_type = 'oauth' AND connection_origin = 'broker'
         AND status != 'disconnected'`
    )
      .bind(nowIso, instId, params.organizationId)
      .run();
    affectedAccounts += Number(acctRes.meta?.changes ?? 0);
  }

  return { deactivatedIds, affectedAccounts };
}

export async function getWellKnownVerificationDocument(
  env: WorkerEnv,
  fallbackDomain: string,
  expectedOrigin?: string
): Promise<{
  service: 'clareos-auth';
  installationId: string;
  domain: string;
  challengeToken: string;
} | null> {
  const effectiveOrigin = expectedOrigin || resolveEnvAppOrigin(env) || undefined;
  // Always serve the latest pending verification challenge for domain verification proof first
  const row = await getActiveBrokerInstallationRow(env, {
    expectedOrigin: effectiveOrigin,
    preferPending: true,
  });
  if (row && row.verification_token_encrypted && row.verification_token_iv) {
    if (row.challenge_expires_at && new Date(row.challenge_expires_at).getTime() <= Date.now()) {
      return null;
    }
    const challengeToken = await decryptSecretWithEnv(
      row.verification_token_encrypted,
      row.verification_token_iv,
      env
    );
    return {
      service: 'clareos-auth',
      installationId: row.installation_id,
      domain: row.domain,
      challengeToken,
    };
  }

  let envConfig: ReturnType<typeof getValidatedEnvInstallationConfig> = null;
  try {
    envConfig = getValidatedEnvInstallationConfig(env, {
      requireSecret: false,
      requireVerificationToken: true,
    });
  } catch {
    envConfig = null;
  }

  if (envConfig?.verificationToken && (!effectiveOrigin || envConfig.origin === effectiveOrigin)) {
    const dbEnvRow = await getBrokerInstallationById(env, envConfig.installationId);
    if (
      dbEnvRow &&
      (dbEnvRow.status === 'revoked' ||
        dbEnvRow.status === 'unregistered' ||
        dbEnvRow.status === 'migrated' ||
        Boolean(dbEnvRow.revoked_at))
    ) {
      return null;
    }
    return {
      service: 'clareos-auth',
      installationId: envConfig.installationId,
      domain: fallbackDomain.toLowerCase(),
      challengeToken: envConfig.verificationToken,
    };
  }

  return null;
}

export async function getBrokerIntegrationStatus(
  env: WorkerEnv,
  urls: { origin: string; domain: string; callbackUrl: string; wellKnownUrl: string },
  viewerOrganizationId?: string
): Promise<BrokerPublicStatus> {
  const enabled = isBrokerIntegrationEnabled(env);
  let brokerBaseUrl = '';
  try {
    brokerBaseUrl = resolveBrokerEndpointBaseUrl(env);
  } catch {
    brokerBaseUrl = '';
  }

  const row = await getActiveBrokerInstallationRow(env, { expectedOrigin: urls.origin });
  const latestRevoked = !row
    ? await runBrokerDbQuery(async () =>
        env.DB.prepare(
          `SELECT * FROM broker_installations
           WHERE origin = ? AND status = 'revoked'
           ORDER BY updated_at DESC LIMIT 1`
        )
          .bind(urls.origin)
          .first<BrokerInstallationRow>()
      )
    : null;

  let envConfig: ReturnType<typeof getValidatedEnvInstallationConfig> = null;
  try {
    envConfig = getValidatedEnvInstallationConfig(env, { requireSecret: true });
  } catch {
    envConfig = null;
  }
  const envMatchesOrigin = Boolean(envConfig && envConfig.origin === urls.origin);
  const envDbRow =
    envMatchesOrigin && envConfig ? await getBrokerInstallationById(env, envConfig.installationId) : null;
  const envBlockedByDb = Boolean(
    envDbRow &&
      (envDbRow.status === 'revoked' ||
        envDbRow.status === 'unregistered' ||
        envDbRow.status === 'migrated' ||
        Boolean(envDbRow.revoked_at) ||
        envDbRow.rotation_state === 'recovery_required')
  );

  let installationId: string | null = null;
  let status: BrokerPublicStatus['status'] = 'unregistered';
  let credentialSource: BrokerPublicStatus['credentialSource'] = 'none';

  const effectiveRow = row ?? latestRevoked;

  if (row) {
    installationId = row.installation_id;
    status = row.status;
    credentialSource = 'database';
  } else if (
    envMatchesOrigin &&
    envConfig &&
    !envBlockedByDb &&
    (!latestRevoked || latestRevoked.installation_id !== envConfig.installationId)
  ) {
    installationId = envConfig.installationId;
    status = 'verified';
    credentialSource = 'env';
  } else if (latestRevoked) {
    installationId = latestRevoked.installation_id;
    status = 'revoked';
    credentialSource = 'none';
  }

  const installed = Boolean(row || (credentialSource === 'env'));
  const verified = status === 'verified' && effectiveRow?.rotation_state !== 'recovery_required';
  const ownedByCurrentOrganization = Boolean(
    effectiveRow?.organization_id &&
      viewerOrganizationId &&
      effectiveRow.organization_id === viewerOrganizationId
  );

  return {
    enabled,
    brokerBaseUrl: effectiveRow?.broker_base_url || brokerBaseUrl,
    installed,
    verified,
    ready: enabled && installed && verified,
    installationId,
    ownershipModel: 'deployment_origin',
    ownerOrganizationId: ownedByCurrentOrganization ? (effectiveRow?.organization_id ?? null) : null,
    ownedByCurrentOrganization,
    label: effectiveRow?.label ?? null,
    origin: effectiveRow?.origin || urls.origin,
    domain: effectiveRow?.domain || urls.domain,
    callbackUrl: effectiveRow?.callback_url || urls.callbackUrl,
    wellKnownUrl: urls.wellKnownUrl,
    status,
    verificationMethod: effectiveRow?.verification_method ?? null,
    challengeExpiresAt: effectiveRow?.challenge_expires_at ?? null,
    verifiedAt: effectiveRow?.verified_at ?? null,
    lastSecretRotatedAt: effectiveRow?.last_secret_rotated_at ?? null,
    rotationState: ownedByCurrentOrganization ? (effectiveRow?.rotation_state ?? 'idle') : 'idle',
    hasPreviousSecret: ownedByCurrentOrganization
      ? Boolean(effectiveRow?.previous_installation_secret_encrypted)
      : false,
    revokedAt: effectiveRow?.revoked_at ?? null,
    credentialSource,
    dnsChallengeRecordName: `_clareos-auth-challenge.${effectiveRow?.domain || urls.domain}`,
    securityGates: {
      installationSignedRequestsEnabled: true,
      upstreamS2sSigningComplete: false,
      brokerLiveVerified: false,
      unsignedUpstreamEndpoints: [
        '/api/v1/broker/installations/:installationId/verify-domain',
      ],
    },
  };
}

export function toBrokerCredentials(creds: {
  installationId: string;
  installationSecret: string;
}): BrokerCredentials {
  return {
    installationId: creds.installationId,
    installationSecret: creds.installationSecret,
  };
}

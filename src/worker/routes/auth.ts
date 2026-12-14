import { Hono, type Context } from 'hono';
import { z } from 'zod';
import { putKvWithValidatedTtl } from '../../proxy-worker/kv-ttl';
import {
  buildTotpUri,
  encryptSecret,
  fromBase64Url,
  generatePkcePair,
  generateRecoveryCodes,
  generateSecureToken,
  generateTotpSecret,
  generateUuid,
  hashPasswordArgon2id,
  needsPasswordRehash,
  parseAuthenticatorData,
  sha256Hex,
  verifyPasswordArgon2id,
  verifyTotpCodeWithCounter,
  verifyWebAuthnRegistrationCeremony,
  verifyWebAuthnSignature,
  WebAuthnRegistrationError,
} from '../crypto';
import {
  authMiddleware,
  checkRateLimit,
  clearOrgSelectCookie,
  clearSessionCookie,
  decryptSecretWithEnv,
  getClientIp,
  getEncryptionKey,
  getOrgSelectCookie,
  isProductionRuntime,
  parseCustomPermissions,
  recordAuditLog,
  requirePermission,
  requireVerifiedEmail,
  SESSION_ABSOLUTE_TTL_MS,
  SESSION_IDLE_TTL_MS,
  setOrgSelectCookie,
  setSessionCookie,
} from '../security';
import { setNoncedHtmlSecurityHeaders } from '../security-headers';
import { logWorkerEvent } from '../logger';
import {
  getAllowedHosts,
  isHostAllowed,
  isTrustedAppOrigin,
  isValidHostHeaderValue,
  parseStrictHttpOrigin,
  resolveCanonicalAppBaseUrl,
  resolveOAuthAppDestination,
  sanitizeOAuthReturnTo,
  tryResolveCanonicalAppBaseUrl,
  type StoredOAuthTransaction,
} from '../trusted-proxy';
import { isEmailDeliveryConfigured, sendTransactionalEmail } from '../services/email';
import {
  clearDelegatedSessionsForAgencyUser,
  getHomeOrganizationId,
  revokeAllAgencyAssignmentsForUser,
} from '../services/agency-service';
import { resolveIsCatalogCurator } from '../services/catalog-curator-service';
import {
  isTurnstileConfigured,
  verifyTurnstileToken,
  verifyCloudflareAccessJwt,
} from '../../integrations/cloudflare';
import {
  ALL_PERMISSIONS,
  computeEffectivePermissions,
  DEFAULT_ROLE_PERMISSIONS,
  hasPermission,
  type AppVariables,
  type AuthContext,
  type PermissionKey,
  type Role,
  type WorkerEnv,
} from '../types';

const ALLOWED_PERMISSION_SET = new Set<string>(ALL_PERMISSIONS);

function sanitizeCustomPermissionsInput(raw?: Record<string, boolean>): Record<string, boolean> {
  if (!raw) return {};
  const clean: Record<string, boolean> = {};
  for (const [k, v] of Object.entries(raw)) {
    if (ALLOWED_PERMISSION_SET.has(k) && typeof v === 'boolean') {
      clean[k] = v;
    }
  }
  return clean;
}

function findUnauthorizedPermissionGrants(auth: AuthContext, perms: Record<string, boolean>): string[] {
  if (auth.role === 'super_admin') return [];
  const blocked: string[] = [];
  for (const [k, allowed] of Object.entries(perms)) {
    if (allowed && !hasPermission(auth, k as PermissionKey)) {
      blocked.push(k);
    }
  }
  return blocked;
}

const authRoutes = new Hono<{ Bindings: WorkerEnv; Variables: AppVariables }>();
let dummyPasswordHash: string | null = null;
function getDummyArgon2Hash(): string {
  if (!dummyPasswordHash) {
    dummyPasswordHash = hashPasswordArgon2id('ClareOS-Timing-Equalizer-Placeholder-2026!');
  }
  return dummyPasswordHash;
}

const ROLE_ENUM = z.enum(['super_admin', 'org_admin', 'developer', 'operator', 'viewer']);
const SSO_PROVIDER_ENUM = z.enum(['google', 'github', 'microsoft']);

const registerSchema = z.object({
  email: z.string().trim().email('Please enter a valid email address').max(255),
  fullName: z.string().trim().min(2, 'Full name must be at least 2 characters').max(120),
  password: z.string().min(8, 'Password must be at least 8 characters').max(128),
  organizationName: z.string().trim().max(120).optional(),
});

const loginSchema = z.object({
  email: z.string().trim().email('Please enter a valid email address'),
  password: z.string().min(1, 'Password is required'),
  organizationId: z.string().uuid().optional(),
});

const forgotSchema = z.object({
  email: z.string().email(),
});

const resetSchema = z.object({
  token: z.string().min(16),
  newPassword: z.string().min(8).max(128),
});

function slugify(input: string): string {
  return (
    input
      .toLowerCase()
      .replace(/[^a-z0-9]+/g, '-')
      .replace(/^-+|-+$/g, '')
      .slice(0, 48) || 'org'
  );
}

function parseDeviceLabel(ua: string): string {
  const browser = ua.includes('Edg/')
    ? 'Edge'
    : ua.includes('Chrome/')
      ? 'Chrome'
      : ua.includes('Firefox/')
        ? 'Firefox'
        : ua.includes('Safari/')
          ? 'Safari'
          : 'Browser/API';
  const os = ua.includes('Mac OS')
    ? 'macOS'
    : ua.includes('Windows')
      ? 'Windows'
      : ua.includes('Linux')
        ? 'Linux'
        : ua.includes('iPhone') || ua.includes('iPad')
          ? 'iOS'
          : ua.includes('Android')
            ? 'Android'
            : 'Device';
  return `${browser} on ${os}`;
}

function getBaseAppUrl(c: Context<{ Bindings: WorkerEnv; Variables: AppVariables }>): string {
  return resolveCanonicalAppBaseUrl(c, { requireInProduction: true });
}

function getRpId(c: Context<{ Bindings: WorkerEnv; Variables: AppVariables }>): string {
  return new URL(getBaseAppUrl(c)).hostname;
}

function getOptionalRpId(c: Context<{ Bindings: WorkerEnv; Variables: AppVariables }>): string | undefined {
  const res = tryResolveCanonicalAppBaseUrl(c, { requireInProduction: true });
  if (!res.ok) return undefined;
  try {
    return new URL(res.origin).hostname;
  } catch {
    return undefined;
  }
}

async function createSessionForUser(
  env: WorkerEnv,
  params: {
    userId: string;
    organizationId: string;
    ipAddress: string;
    userAgent: string;
    mfaVerified?: boolean;
    authMethod?: string;
    activeClientRelationshipId?: string | null;
    activeClientOrganizationId?: string | null;
  }
) {
  const rawToken = generateSecureToken(32);
  const tokenHash = sha256Hex(rawToken);
  const csrfToken = generateSecureToken(24);
  const sessionId = generateUuid();
  const nowMs = Date.now();
  const nowIso = new Date(nowMs).toISOString();
  const expiresAt = new Date(nowMs + SESSION_ABSOLUTE_TTL_MS).toISOString();
  const idleExpiresAt = new Date(nowMs + SESSION_IDLE_TTL_MS).toISOString();
  const deviceLabel = parseDeviceLabel(params.userAgent);

  await env.DB.prepare(
    `INSERT INTO sessions (
      id, user_id, organization_id, token_hash, csrf_token, ip_address, user_agent,
      device_label, auth_method, mfa_verified, last_active_at, idle_expires_at, expires_at,
      active_client_relationship_id, active_client_organization_id, created_at
    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
  )
    .bind(
      sessionId,
      params.userId,
      params.organizationId,
      tokenHash,
      csrfToken,
      params.ipAddress,
      params.userAgent.slice(0, 255),
      deviceLabel,
      params.authMethod || 'password',
      params.mfaVerified === false ? 0 : 1,
      nowIso,
      idleExpiresAt,
      expiresAt,
      params.activeClientRelationshipId ?? null,
      params.activeClientOrganizationId ?? null,
      nowIso
    )
    .run();

  return { rawToken, csrfToken, expiresAt, sessionId };
}

async function recordLoginEvent(
  db: WorkerEnv['DB'],
  params: {
    userId?: string | null;
    organizationId?: string | null;
    email: string;
    method: string;
    status: 'success' | 'failure' | 'mfa_pending' | 'locked';
    failureReason?: string | null;
    ipAddress: string;
    userAgent: string;
  }
): Promise<boolean> {
  let isSuspicious = false;
  try {
    if (params.userId && params.status === 'success') {
      const prior = await db.prepare(
        `SELECT ip_address FROM login_history
         WHERE user_id = ? AND status = 'success'
         ORDER BY created_at DESC LIMIT 10`
      )
        .bind(params.userId)
        .all<{ ip_address: string | null }>();
      if (prior.results.length > 0 && !prior.results.some((r) => r.ip_address === params.ipAddress)) {
        isSuspicious = true;
      }
    }
    await db.prepare(
      `INSERT INTO login_history (
        id, user_id, organization_id, email, method, status, failure_reason,
        ip_address, user_agent, is_suspicious, created_at
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
    )
      .bind(
        generateUuid(),
        params.userId ?? null,
        params.organizationId ?? null,
        params.email,
        params.method,
        params.status,
        params.failureReason ?? null,
        params.ipAddress,
        params.userAgent.slice(0, 255),
        isSuspicious ? 1 : 0,
        new Date().toISOString()
      )
      .run();

    if (isSuspicious && params.userId && params.organizationId) {
      await db.prepare(
        `INSERT INTO notifications (id, organization_id, user_id, level, title, message, created_at)
         VALUES (?, ?, ?, 'warning', ?, ?, ?)`
      )
        .bind(
          generateUuid(),
          params.organizationId,
          params.userId,
          'Sign-in from new IP address',
          `A ${params.method} sign-in occurred from ${params.ipAddress} (${parseDeviceLabel(params.userAgent)}).`,
          new Date().toISOString()
        )
        .run();
    }
  } catch {
    // Non-fatal
  }
  return isSuspicious;
}

interface OrgMembershipRow {
  organization_id: string;
  role: Role;
  custom_permissions_json: string | null;
  org_name: string;
  org_slug: string;
}

async function getUserMemberships(db: WorkerEnv['DB'], userId: string): Promise<OrgMembershipRow[]> {
  const rows = await db
    .prepare(
      `SELECT m.organization_id, m.role, m.custom_permissions_json, o.name AS org_name, o.slug AS org_slug
       FROM organization_members m
       JOIN organizations o ON o.id = m.organization_id
       WHERE m.user_id = ?
       ORDER BY m.created_at ASC`
    )
    .bind(userId)
    .all<OrgMembershipRow>();
  return rows.results;
}

function buildClientUserPayload(params: {
  id: string;
  email: string;
  fullName: string;
  membership: OrgMembershipRow;
  mfaEnabled: boolean;
  mfaVerified: boolean;
  emailVerified: boolean;
  syncIntervalMinutes?: number;
  isCatalogCurator?: boolean;
}) {
  const customPermissions = parseCustomPermissions(params.membership.custom_permissions_json);
  return {
    id: params.id,
    email: params.email,
    fullName: params.fullName,
    role: params.membership.role,
    customPermissions,
    permissions: computeEffectivePermissions(params.membership.role, customPermissions),
    mfaEnabled: params.mfaEnabled,
    mfaVerified: params.mfaVerified,
    emailVerified: params.emailVerified,
    organizationId: params.membership.organization_id,
    organizationName: params.membership.org_name,
    organizationSlug: params.membership.org_slug,
    syncIntervalMinutes: params.syncIntervalMinutes ?? 15,
    isCatalogCurator: Boolean(params.isCatalogCurator),
  };
}

async function completeSignIn(
  c: Context<{ Bindings: WorkerEnv; Variables: AppVariables }>,
  params: {
    user: {
      id: string;
      email: string;
      full_name: string;
      mfa_enabled: number;
      email_verified: number;
    };
    preferredOrganizationId?: string;
    authMethod: string;
    bypassMfa?: boolean;
  }
) {
  const ip = getClientIp(c);
  const ua = c.req.header('User-Agent') || 'unknown';
  let memberships = await getUserMemberships(c.env.DB, params.user.id);

  // Recover gracefully if a user somehow has no org membership yet
  if (memberships.length === 0) {
    const orgId = generateUuid();
    const now = new Date().toISOString();
    const orgName = `${params.user.full_name}'s Workspace`;
    const orgSlug = `${slugify(orgName)}-${params.user.id.slice(0, 6)}`;
    await c.env.DB.batch([
      c.env.DB.prepare(
        `INSERT INTO organizations (id, name, slug, owner_user_id, created_at, updated_at)
         VALUES (?, ?, ?, ?, ?, ?)`
      ).bind(orgId, orgName, orgSlug, params.user.id, now, now),
      c.env.DB.prepare(
        `INSERT INTO organization_members (id, organization_id, user_id, role, custom_permissions_json, created_at, updated_at)
         VALUES (?, ?, ?, 'super_admin', '{}', ?, ?)`
      ).bind(generateUuid(), orgId, params.user.id, now, now),
    ]);
    memberships = await getUserMemberships(c.env.DB, params.user.id);
  }

  let selectedMembership: OrgMembershipRow | undefined;
  if (params.preferredOrganizationId) {
    selectedMembership = memberships.find((m) => m.organization_id === params.preferredOrganizationId);
    if (!selectedMembership) {
      return c.json({ error: 'You do not belong to the requested organization' }, 403);
    }
  } else if (memberships.length > 1) {
    // Multi-org users MUST explicitly choose an organization instead of silently defaulting to LIMIT 1
    const challengeToken = generateSecureToken(32);
    await putKvWithValidatedTtl(
      c.env.APP_KV,
      `org_select:${sha256Hex(challengeToken)}`,
      JSON.stringify({
        userId: params.user.id,
        authMethod: params.authMethod,
        bypassMfa: Boolean(params.bypassMfa),
      }),
      300,
      'auth org_select challenge'
    );
    return c.json({
      requiresOrgSelection: true,
      orgSelectionToken: challengeToken,
      organizations: memberships.map((m) => ({
        organizationId: m.organization_id,
        organizationName: m.org_name,
        organizationSlug: m.org_slug,
        role: m.role,
      })),
    });
  } else {
    selectedMembership = memberships[0];
  }

  const mfaEnabled = params.user.mfa_enabled === 1;
  const needsMfa = mfaEnabled && !params.bypassMfa;
  const now = new Date().toISOString();

  await c.env.DB.prepare(`UPDATE users SET last_login_at = ?, updated_at = ? WHERE id = ?`)
    .bind(now, now, params.user.id)
    .run();

  const session = await createSessionForUser(c.env, {
    userId: params.user.id,
    organizationId: selectedMembership.organization_id,
    ipAddress: ip,
    userAgent: ua,
    mfaVerified: !needsMfa,
    authMethod: params.authMethod,
  });

  setSessionCookie(c, session.rawToken, session.expiresAt);

  if (needsMfa) {
    await recordLoginEvent(c.env.DB, {
      userId: params.user.id,
      organizationId: selectedMembership.organization_id,
      email: params.user.email,
      method: params.authMethod,
      status: 'mfa_pending',
      ipAddress: ip,
      userAgent: ua,
    });

    return c.json({
      mfaRequired: true,
      methods: ['totp', 'recovery_code'],
      csrfToken: session.csrfToken,
      user: buildClientUserPayload({
        id: params.user.id,
        email: params.user.email,
        fullName: params.user.full_name,
        membership: selectedMembership,
        mfaEnabled: true,
        mfaVerified: false,
        emailVerified: params.user.email_verified === 1,
      }),
    });
  }

  await recordLoginEvent(c.env.DB, {
    userId: params.user.id,
    organizationId: selectedMembership.organization_id,
    email: params.user.email,
    method: params.authMethod,
    status: 'success',
    ipAddress: ip,
    userAgent: ua,
  });

  await recordAuditLog(c.env, {
    organizationId: selectedMembership.organization_id,
    actorUserId: params.user.id,
    action: 'auth.login',
    resourceType: 'session',
    resourceId: session.sessionId,
    status: 'success',
    ipAddress: ip,
    details: { method: params.authMethod },
  });

  const isCatalogCurator = await resolveIsCatalogCurator(c.env, {
    userId: params.user.id,
    email: params.user.email,
    fullName: params.user.full_name,
    organizationId: selectedMembership.organization_id,
    organizationName: selectedMembership.org_name,
    organizationSlug: selectedMembership.org_slug,
    role: selectedMembership.role,
    customPermissions: {},
    permissions: [],
    mfaEnabled,
    mfaVerified: true,
    emailVerified: params.user.email_verified === 1,
    sessionId: session.sessionId,
    csrfToken: session.csrfToken,
    agencyContext: null,
  });

  return c.json({
    user: buildClientUserPayload({
      id: params.user.id,
      email: params.user.email,
      fullName: params.user.full_name,
      membership: selectedMembership,
      mfaEnabled,
      mfaVerified: true,
      emailVerified: params.user.email_verified === 1,
      isCatalogCurator,
    }),
    organizations: memberships.map((m) => ({
      organizationId: m.organization_id,
      organizationName: m.org_name,
      organizationSlug: m.org_slug,
      role: m.role,
    })),
    csrfToken: session.csrfToken,
  });
}

// ---------------------------------------------------------------------------
// Registration & Core Auth
// ---------------------------------------------------------------------------
authRoutes.post('/api/auth/register', async (c) => {
  const ip = getClientIp(c);
  const rl = await checkRateLimit(c.env, `register:${ip}`, 10, 300);
  if (rl.unavailable) {
    return c.json({ error: 'Rate limiting service is temporarily unavailable.' }, 503);
  }
  if (!rl.allowed) {
    return c.json({ error: 'Too many registration attempts. Please try again later.' }, 429);
  }

  const body = await c.req.json().catch(() => null);
  const parsed = registerSchema.safeParse(body);
  if (!parsed.success) {
    const firstMsg = parsed.error.issues[0]?.message || 'Validation failed';
    return c.json({ error: firstMsg, issues: parsed.error.flatten() }, 400);
  }

  const rawOrgName = parsed.data.organizationName?.trim() || '';
  if (rawOrgName.length === 1) {
    return c.json({ error: 'Organization name must be at least 2 characters' }, 400);
  }
  const effectiveOrgName = rawOrgName || `${parsed.data.fullName}'s Workspace`;

  const email = parsed.data.email.trim().toLowerCase();
  const existing = await c.env.DB.prepare(`SELECT id FROM users WHERE email = ?`)
    .bind(email)
    .first<{ id: string }>();

  if (existing) {
    return c.json({ error: 'An account with this email already exists' }, 409);
  }

  const userId = generateUuid();
  const orgId = generateUuid();
  const memberId = generateUuid();
  const now = new Date().toISOString();
  const passwordHash = hashPasswordArgon2id(parsed.data.password);
  const orgSlug = `${slugify(effectiveOrgName)}-${userId.slice(0, 6)}`;

  try {
    await c.env.DB.batch([
      c.env.DB.prepare(
        `INSERT INTO users (id, email, full_name, password_hash, email_verified, last_login_at, password_updated_at, created_at, updated_at)
         VALUES (?, ?, ?, ?, 0, ?, ?, ?, ?)`
      ).bind(userId, email, parsed.data.fullName.trim(), passwordHash, now, now, now, now),
      c.env.DB.prepare(
        `INSERT INTO organizations (id, name, slug, owner_user_id, created_at, updated_at)
         VALUES (?, ?, ?, ?, ?, ?)`
      ).bind(orgId, effectiveOrgName, orgSlug, userId, now, now),
      c.env.DB.prepare(
        `INSERT INTO organization_members (id, organization_id, user_id, role, custom_permissions_json, created_at, updated_at)
         VALUES (?, ?, ?, 'super_admin', '{}', ?, ?)`
      ).bind(memberId, orgId, userId, now, now),
    ]);
  } catch (err) {
    const msg = err instanceof Error ? err.message.toLowerCase() : '';
    if (msg.includes('unique')) {
      return c.json({ error: 'An account with this email already exists' }, 409);
    }
    throw err;
  }

  const emailConfigured = isEmailDeliveryConfigured(c.env);
  let emailVerificationSent = false;
  let emailDeliveryFailed = false;
  if (emailConfigured) {
    let verifyRowId: string | null = null;
    try {
      const originRes = tryResolveCanonicalAppBaseUrl(c, { requireInProduction: true });
      if (!originRes.ok) {
        throw new Error(originRes.error);
      }
      const verifyToken = generateSecureToken(24);
      const verifyExpires = new Date(Date.now() + 24 * 60 * 60 * 1000).toISOString();
      verifyRowId = generateUuid();
      await c.env.DB.prepare(
        `INSERT INTO email_verifications (id, user_id, email, token_hash, expires_at, created_at)
         VALUES (?, ?, ?, ?, ?, ?)`
      )
        .bind(verifyRowId, userId, email, sha256Hex(verifyToken), verifyExpires, now)
        .run();

      const verifyUrl = `${originRes.origin}/?verifyToken=${encodeURIComponent(verifyToken)}`;
      await sendTransactionalEmail(c.env, {
        to: email,
        subject: 'Verify your ClareOS email address',
        text: `Welcome to ClareOS.\n\nVerify your email address using this link (expires in 24 hours):\n${verifyUrl}\n`,
        html: `<p>Welcome to ClareOS.</p><p><a href="${verifyUrl.replace(/&/g, '&amp;')}">Verify your email address</a> (expires in 24 hours).</p>`,
      });
      emailVerificationSent = true;
    } catch (emailErr) {
      emailDeliveryFailed = true;
      if (verifyRowId) {
        await c.env.DB.prepare(`DELETE FROM email_verifications WHERE id = ?`)
          .bind(verifyRowId)
          .run()
          .catch(() => undefined);
      }
      logWorkerEvent(
        {
          level: 'warn',
          event: 'auth.register.verification_email_skipped',
          requestId: c.get('requestId'),
          error: emailErr instanceof Error ? emailErr.message : 'Verification email delivery failed',
          details: { userId },
        },
        c.env
      );
    }
  }

  const session = await createSessionForUser(c.env, {
    userId,
    organizationId: orgId,
    ipAddress: ip,
    userAgent: c.req.header('User-Agent') || 'unknown',
    mfaVerified: true,
    authMethod: 'password',
  });

  setSessionCookie(c, session.rawToken, session.expiresAt);

  await recordAuditLog(c.env, {
    organizationId: orgId,
    actorUserId: userId,
    action: 'auth.register',
    resourceType: 'user',
    resourceId: userId,
    status: 'success',
    ipAddress: ip,
  });

  const membership: OrgMembershipRow = {
    organization_id: orgId,
    role: 'super_admin',
    custom_permissions_json: '{}',
    org_name: effectiveOrgName,
    org_slug: orgSlug,
  };

  return c.json(
    {
      user: buildClientUserPayload({
        id: userId,
        email,
        fullName: parsed.data.fullName.trim(),
        membership,
        mfaEnabled: false,
        mfaVerified: true,
        emailVerified: false,
      }),
      csrfToken: session.csrfToken,
      emailDeliveryConfigured: emailConfigured,
      emailVerificationSent,
      emailDeliveryFailed,
    },
    201
  );
});

authRoutes.post('/api/auth/login', async (c) => {
  const ip = getClientIp(c);
  const ua = c.req.header('User-Agent') || 'unknown';
  const rl = await checkRateLimit(c.env, `login:${ip}`, 20, 300);
  if (rl.unavailable) {
    return c.json({ error: 'Rate limiting service is temporarily unavailable.' }, 503);
  }
  if (!rl.allowed) {
    return c.json({ error: 'Too many login attempts from this network. Please wait a few minutes.' }, 429);
  }

  const body = await c.req.json().catch(() => null);
  const parsed = loginSchema.safeParse(body);
  if (!parsed.success) {
    return c.json({ error: 'Email and password are required' }, 400);
  }

  const email = parsed.data.email.trim().toLowerCase();
  const emailRl = await checkRateLimit(c.env, `login_email:${sha256Hex(email)}`, 12, 300);
  if (emailRl.unavailable) {
    return c.json({ error: 'Rate limiting service is temporarily unavailable.' }, 503);
  }
  if (!emailRl.allowed) {
    return c.json({ error: 'Too many login attempts for this account. Please wait a few minutes.' }, 429);
  }

  const user = await c.env.DB.prepare(
    `SELECT id, email, full_name, password_hash, mfa_enabled, email_verified, failed_login_attempts, locked_until
     FROM users WHERE email = ?`
  )
    .bind(email)
    .first<{
      id: string;
      email: string;
      full_name: string;
      password_hash: string;
      mfa_enabled: number;
      email_verified: number;
      failed_login_attempts: number;
      locked_until: string | null;
    }>();

  if (user?.locked_until && new Date(user.locked_until).getTime() > Date.now()) {
    await recordLoginEvent(c.env.DB, {
      userId: user.id,
      email,
      method: 'password',
      status: 'locked',
      failureReason: 'Account temporarily locked after repeated failures',
      ipAddress: ip,
      userAgent: ua,
    });
    return c.json(
      { error: 'Account temporarily locked due to repeated failed attempts. Try again in 15 minutes.' },
      429
    );
  }

  const passwordMatches = user
    ? verifyPasswordArgon2id(parsed.data.password, user.password_hash)
    : (verifyPasswordArgon2id(parsed.data.password, getDummyArgon2Hash()), false);

  if (!user || !passwordMatches) {
    if (user) {
      const nextAttempts = (user.failed_login_attempts || 0) + 1;
      const shouldLock = nextAttempts >= 5;
      const lockedUntil = shouldLock ? new Date(Date.now() + 15 * 60 * 1000).toISOString() : null;
      await c.env.DB.prepare(
        `UPDATE users SET failed_login_attempts = ?, locked_until = ?, updated_at = ? WHERE id = ?`
      )
        .bind(nextAttempts, lockedUntil, new Date().toISOString(), user.id)
        .run();

      await recordLoginEvent(c.env.DB, {
        userId: user.id,
        email,
        method: 'password',
        status: shouldLock ? 'locked' : 'failure',
        failureReason: 'Invalid credentials',
        ipAddress: ip,
        userAgent: ua,
      });
    }
    return c.json({ error: 'Invalid email or password' }, 401);
  }

  // Clear failure counters and transparently upgrade password hash parameters if outdated (F-13)
  const loginNow = new Date().toISOString();
  if (needsPasswordRehash(user.password_hash)) {
    const upgradedHash = hashPasswordArgon2id(parsed.data.password);
    await c.env.DB.prepare(
      `UPDATE users SET password_hash = ?, password_updated_at = ?, failed_login_attempts = 0, locked_until = NULL, updated_at = ? WHERE id = ?`
    )
      .bind(upgradedHash, loginNow, loginNow, user.id)
      .run();
  } else {
    await c.env.DB.prepare(
      `UPDATE users SET failed_login_attempts = 0, locked_until = NULL, updated_at = ? WHERE id = ?`
    )
      .bind(loginNow, user.id)
      .run();
  }

  return completeSignIn(c, {
    user,
    preferredOrganizationId: parsed.data.organizationId,
    authMethod: 'password',
  });
});

authRoutes.post('/api/auth/select-organization', async (c) => {
  const ip = getClientIp(c);
  const rl = await checkRateLimit(c.env, `org_select:${ip}`, 15, 300);
  if (rl.unavailable) {
    return c.json({ error: 'Rate limiting service is temporarily unavailable.' }, 503);
  }
  if (!rl.allowed) {
    return c.json({ error: 'Too many organization selection attempts. Try again later.' }, 429);
  }
  const body = await c.req.json().catch(() => null);
  const parsed = z
    .object({
      orgSelectionToken: z.string().min(16),
      organizationId: z.string().uuid(),
    })
    .safeParse(body);
  if (!parsed.success) {
    return c.json({ error: 'orgSelectionToken and organizationId are required' }, 400);
  }

  const kvKey = `org_select:${sha256Hex(parsed.data.orgSelectionToken)}`;
  const raw = await c.env.APP_KV.get(kvKey);
  if (!raw) {
    return c.json({ error: 'Organization selection session expired. Please sign in again.' }, 401);
  }
  await c.env.APP_KV.delete(kvKey);

  const challenge = JSON.parse(raw) as { userId: string; authMethod: string; bypassMfa?: boolean };
  const user = await c.env.DB.prepare(
    `SELECT id, email, full_name, mfa_enabled, email_verified FROM users WHERE id = ?`
  )
    .bind(challenge.userId)
    .first<{
      id: string;
      email: string;
      full_name: string;
      mfa_enabled: number;
      email_verified: number;
    }>();

  if (!user) {
    return c.json({ error: 'User account not found' }, 404);
  }

  clearOrgSelectCookie(c);

  return completeSignIn(c, {
    user,
    preferredOrganizationId: parsed.data.organizationId,
    authMethod: challenge.authMethod,
    bypassMfa: challenge.bypassMfa,
  });
});

authRoutes.post('/api/auth/logout', authMiddleware({ allowUnverifiedMfa: true }), async (c) => {
  const auth = c.get('auth');
  await c.env.DB.prepare(`UPDATE sessions SET revoked_at = ? WHERE id = ?`)
    .bind(new Date().toISOString(), auth.sessionId)
    .run();
  clearSessionCookie(c);
  await recordAuditLog(c.env, {
    organizationId: getHomeOrganizationId(auth),
    actorUserId: auth.userId,
    action: 'auth.logout',
    resourceType: 'session',
    resourceId: auth.sessionId,
    status: 'success',
    ipAddress: getClientIp(c),
    details: auth.agencyContext?.isDelegatedContext
      ? { delegatedClientOrganizationId: auth.agencyContext.clientOrganizationId }
      : undefined,
  });
  return c.json({ success: true });
});

authRoutes.get('/api/auth/me', authMiddleware({ allowUnverifiedMfa: true }), async (c) => {
  const auth = c.get('auth');
  const org = await c.env.DB.prepare(`SELECT sync_interval_minutes, ai_enabled FROM organizations WHERE id = ?`)
    .bind(auth.organizationId)
    .first<{ sync_interval_minutes: number; ai_enabled?: number }>();

  const memberships = await getUserMemberships(c.env.DB, auth.userId);
  const revokedClientContextNotice =
    (c.get('revokedClientContextNotice' as never) as string | undefined) || null;
  const isCatalogCurator = await resolveIsCatalogCurator(c.env, auth);

  return c.json({
    mfaRequired: auth.mfaEnabled && !auth.mfaVerified,
    emailDeliveryConfigured: isEmailDeliveryConfigured(c.env),
    revokedClientContextNotice,
    user: {
      id: auth.userId,
      email: auth.email,
      fullName: auth.fullName,
      role: auth.role,
      customPermissions: auth.customPermissions,
      permissions: auth.permissions,
      mfaEnabled: auth.mfaEnabled,
      mfaVerified: auth.mfaVerified,
      emailVerified: auth.emailVerified,
      organizationId: auth.organizationId,
      organizationName: auth.organizationName,
      organizationSlug: auth.organizationSlug,
      syncIntervalMinutes: org?.sync_interval_minutes ?? 15,
      aiEnabled: (org?.ai_enabled ?? 1) === 1,
      agencyContext: auth.agencyContext ?? null,
      isCatalogCurator,
    },
    organizations: memberships.map((m) => ({
      organizationId: m.organization_id,
      organizationName: m.org_name,
      organizationSlug: m.org_slug,
      role: m.role,
    })),
    csrfToken: auth.csrfToken,
  });
});

// ---------------------------------------------------------------------------
// Multi-Organization Management & Instant Switching
// ---------------------------------------------------------------------------
authRoutes.get('/api/organizations', authMiddleware(), async (c) => {
  const auth = c.get('auth');
  const rows = await c.env.DB.prepare(
    `SELECT
       o.id AS organizationId,
       o.name AS organizationName,
       o.slug AS organizationSlug,
       o.sync_interval_minutes AS syncIntervalMinutes,
       o.ai_enabled AS aiEnabledRaw,
       o.created_at AS createdAt,
       m.role,
       (SELECT COUNT(*) FROM organization_members om WHERE om.organization_id = o.id) AS memberCount,
       (SELECT COUNT(*) FROM cloudflare_accounts ca WHERE ca.organization_id = o.id) AS accountCount
     FROM organization_members m
     JOIN organizations o ON o.id = m.organization_id
     WHERE m.user_id = ?
     ORDER BY o.created_at ASC`
  )
    .bind(auth.userId)
    .all<Record<string, unknown>>();

  return c.json({
    organizations: rows.results.map(({ aiEnabledRaw, ...rest }) => ({
      ...rest,
      aiEnabled: Number(aiEnabledRaw ?? 1) === 1,
    })),
    activeOrganizationId: auth.organizationId,
  });
});

authRoutes.post('/api/organizations', authMiddleware(), requireVerifiedEmail('delegation'), async (c) => {
  const auth = c.get('auth');
  const body = await c.req.json().catch(() => null);
  const parsed = z.object({ name: z.string().min(2).max(120), switchImmediately: z.boolean().optional() }).safeParse(body);
  if (!parsed.success) {
    return c.json({ error: 'Organization name must be 2-120 characters' }, 400);
  }

  const orgId = generateUuid();
  const memberId = generateUuid();
  const now = new Date().toISOString();
  const slug = `${slugify(parsed.data.name)}-${orgId.slice(0, 6)}`;

  await c.env.DB.prepare(
    `INSERT INTO organizations (id, name, slug, owner_user_id, created_at, updated_at)
     VALUES (?, ?, ?, ?, ?, ?)`
  )
    .bind(orgId, parsed.data.name.trim(), slug, auth.userId, now, now)
    .run();

  await c.env.DB.prepare(
    `INSERT INTO organization_members (id, organization_id, user_id, role, custom_permissions_json, created_at, updated_at)
     VALUES (?, ?, ?, 'super_admin', '{}', ?, ?)`
  )
    .bind(memberId, orgId, auth.userId, now, now)
    .run();

  await recordAuditLog(c.env, {
    organizationId: orgId,
    actorUserId: auth.userId,
    action: 'organization.created',
    resourceType: 'organization',
    resourceId: orgId,
    status: 'success',
    ipAddress: getClientIp(c),
  });

  if (parsed.data.switchImmediately) {
    // Rotate session into the newly created org
    await c.env.DB.prepare(`UPDATE sessions SET revoked_at = ? WHERE id = ?`)
      .bind(now, auth.sessionId)
      .run();
    const newSession = await createSessionForUser(c.env, {
      userId: auth.userId,
      organizationId: orgId,
      ipAddress: getClientIp(c),
      userAgent: c.req.header('User-Agent') || 'unknown',
      mfaVerified: auth.mfaVerified,
      authMethod: 'org_switch',
    });
    setSessionCookie(c, newSession.rawToken, newSession.expiresAt);
    return c.json(
      {
        organization: { organizationId: orgId, organizationName: parsed.data.name.trim(), organizationSlug: slug, role: 'super_admin' },
        csrfToken: newSession.csrfToken,
        switched: true,
      },
      201
    );
  }

  return c.json(
    {
      organization: { organizationId: orgId, organizationName: parsed.data.name.trim(), organizationSlug: slug, role: 'super_admin' },
      switched: false,
    },
    201
  );
});

authRoutes.post('/api/auth/switch-organization', authMiddleware(), async (c) => {
  const auth = c.get('auth');
  const body = await c.req.json().catch(() => null);
  const parsed = z.object({ organizationId: z.string().uuid() }).safeParse(body);
  if (!parsed.success) {
    return c.json({ error: 'Valid organizationId required' }, 400);
  }

  const membership = await c.env.DB.prepare(
    `SELECT m.organization_id, m.role, m.custom_permissions_json, o.name AS org_name, o.slug AS org_slug, o.sync_interval_minutes
     FROM organization_members m
     JOIN organizations o ON o.id = m.organization_id
     WHERE m.user_id = ? AND m.organization_id = ?`
  )
    .bind(auth.userId, parsed.data.organizationId)
    .first<OrgMembershipRow & { sync_interval_minutes: number }>();

  if (!membership) {
    return c.json({ error: 'Not a member of the requested organization' }, 403);
  }

  const now = new Date().toISOString();
  // Rotate session on organization context switch to prevent session fixation/stale context
  await c.env.DB.prepare(`UPDATE sessions SET revoked_at = ? WHERE id = ?`)
    .bind(now, auth.sessionId)
    .run();

  const newSession = await createSessionForUser(c.env, {
    userId: auth.userId,
    organizationId: membership.organization_id,
    ipAddress: getClientIp(c),
    userAgent: c.req.header('User-Agent') || 'unknown',
    mfaVerified: auth.mfaVerified,
    authMethod: 'org_switch',
  });

  setSessionCookie(c, newSession.rawToken, newSession.expiresAt);

  await recordAuditLog(c.env, {
    organizationId: membership.organization_id,
    actorUserId: auth.userId,
    action: 'auth.switch_organization',
    resourceType: 'organization',
    resourceId: membership.organization_id,
    status: 'success',
    ipAddress: getClientIp(c),
  });

  const isCatalogCurator = await resolveIsCatalogCurator(c.env, {
    ...auth,
    organizationId: membership.organization_id,
    organizationName: membership.org_name,
    organizationSlug: membership.org_slug,
    role: membership.role,
    sessionId: newSession.sessionId,
    csrfToken: newSession.csrfToken,
    agencyContext: null,
  });

  return c.json({
    user: buildClientUserPayload({
      id: auth.userId,
      email: auth.email,
      fullName: auth.fullName,
      membership,
      mfaEnabled: auth.mfaEnabled,
      mfaVerified: auth.mfaVerified,
      emailVerified: auth.emailVerified,
      syncIntervalMinutes: membership.sync_interval_minutes,
      isCatalogCurator,
    }),
    csrfToken: newSession.csrfToken,
  });
});

// ---------------------------------------------------------------------------
// Password Reset & Email Verification
// ---------------------------------------------------------------------------
authRoutes.post('/api/auth/forgot-password', async (c) => {
  const ip = getClientIp(c);
  const rl = await checkRateLimit(c.env, `forgot:${ip}`, 5, 300);
  if (rl.unavailable) {
    return c.json({ error: 'Rate limiting service is temporarily unavailable.' }, 503);
  }
  if (!rl.allowed) {
    return c.json({ error: 'Too many password reset requests' }, 429);
  }

  const body = await c.req.json().catch(() => null);
  const parsed = forgotSchema.safeParse(body);
  if (!parsed.success) {
    return c.json({ error: 'Valid email is required' }, 400);
  }

  const email = parsed.data.email.trim().toLowerCase();
  const emailRl = await checkRateLimit(c.env, `forgot_email:${sha256Hex(email)}`, 5, 300);
  if (emailRl.unavailable) {
    return c.json({ error: 'Rate limiting service is temporarily unavailable.' }, 503);
  }
  if (!emailRl.allowed) {
    return c.json({ error: 'Too many password reset requests for this email' }, 429);
  }

  if (!isEmailDeliveryConfigured(c.env)) {
    return c.json(
      {
        error:
          'Password reset email delivery is not configured on this server. Contact an administrator to configure RESEND_API_KEY + EMAIL_FROM or EMAIL_WEBHOOK_URL.',
        emailDeliveryConfigured: false,
      },
      503
    );
  }

  const originRes = tryResolveCanonicalAppBaseUrl(c, { requireInProduction: true });
  if (!originRes.ok) {
    return c.json(
      {
        error: 'Canonical APP_URL must be configured before sending password reset links.',
        code: 'APP_URL_REQUIRED',
      },
      503
    );
  }

  const user = await c.env.DB.prepare(`SELECT id FROM users WHERE email = ?`)
    .bind(email)
    .first<{ id: string }>();

  if (user) {
    const rawResetToken = generateSecureToken(24);
    const tokenHash = sha256Hex(rawResetToken);
    const now = new Date();
    const expiresAt = new Date(now.getTime() + 30 * 60 * 1000).toISOString();
    const resetId = generateUuid();

    await c.env.DB.prepare(`DELETE FROM password_resets WHERE user_id = ? AND used_at IS NULL`)
      .bind(user.id)
      .run();

    await c.env.DB.prepare(
      `INSERT INTO password_resets (id, user_id, token_hash, expires_at, created_at)
       VALUES (?, ?, ?, ?, ?)`
    )
      .bind(resetId, user.id, tokenHash, expiresAt, now.toISOString())
      .run();

    const resetUrl = `${originRes.origin}/?resetToken=${encodeURIComponent(rawResetToken)}`;
    try {
      await sendTransactionalEmail(c.env, {
        to: email,
        subject: 'ClareOS Password Reset Request',
        text: `A password reset was requested for your ClareOS account.\n\nUse this link within 30 minutes to set a new password:\n${resetUrl}\n\nIf you did not request this, you can safely ignore this email.`,
        html: `<p>A password reset was requested for your ClareOS account.</p><p><a href="${resetUrl.replace(/&/g, '&amp;')}">Reset your password</a> (valid for 30 minutes).</p><p>If you did not request this, you can safely ignore this email.</p>`,
      });
    } catch {
      await c.env.DB.prepare(`DELETE FROM password_resets WHERE id = ?`).bind(resetId).run();
      return c.json({ error: 'Unable to deliver password reset email. Please try again later.' }, 502);
    }
  }

  return c.json({
    success: true,
    message: 'If an account matches that email, a password reset link has been sent.',
  });
});

authRoutes.post('/api/auth/reset-password', async (c) => {
  const ip = getClientIp(c);
  const rl = await checkRateLimit(c.env, `reset_pw:${ip}`, 10, 300);
  if (rl.unavailable) {
    return c.json({ error: 'Rate limiting service is temporarily unavailable.' }, 503);
  }
  if (!rl.allowed) {
    return c.json({ error: 'Too many password reset confirmation attempts' }, 429);
  }
  const body = await c.req.json().catch(() => null);
  const parsed = resetSchema.safeParse(body);
  if (!parsed.success) {
    return c.json({ error: 'Valid reset token and new password (min 8 chars) required' }, 400);
  }

  const tokenHash = sha256Hex(parsed.data.token);
  const existingReset = await c.env.DB.prepare(
    `SELECT pr.id, pr.user_id, pr.expires_at, pr.used_at, u.password_hash AS current_password_hash
     FROM password_resets pr
     JOIN users u ON u.id = pr.user_id
     WHERE pr.token_hash = ?`
  )
    .bind(tokenHash)
    .first<{
      id: string;
      user_id: string;
      expires_at: string;
      used_at: string | null;
      current_password_hash: string;
    }>();

  const nowMs = Date.now();
  if (!existingReset || existingReset.used_at || new Date(existingReset.expires_at).getTime() <= nowMs) {
    return c.json({ error: 'Invalid or expired reset token' }, 400);
  }

  const now = new Date(nowMs).toISOString();
  const newHash = hashPasswordArgon2id(parsed.data.newPassword);

  let batchResults: unknown[];
  try {
    // Execute conditional password update FIRST, followed by conditional token consumption,
    // session revocation, and stale-token cleanup inside a single atomic D1 batch transaction.
    // Because each subsequent statement requires `users.password_hash = newHash` (which carries
    // a unique 16-byte random salt), zero-row password updates CANNOT consume the reset token,
    // and any SQL failure rolls back the entire batch.
    batchResults = await c.env.DB.batch([
      c.env.DB.prepare(
        `UPDATE users
         SET password_hash = ?, password_updated_at = ?, failed_login_attempts = 0, locked_until = NULL, updated_at = ?
         WHERE id = ?
           AND password_hash = ?
           AND EXISTS (
             SELECT 1 FROM password_resets
             WHERE id = ? AND user_id = ? AND token_hash = ? AND used_at IS NULL AND julianday(expires_at) > julianday(?)
           )`
      ).bind(
        newHash,
        now,
        now,
        existingReset.user_id,
        existingReset.current_password_hash,
        existingReset.id,
        existingReset.user_id,
        tokenHash,
        now
      ),
      c.env.DB.prepare(
        `UPDATE password_resets
         SET used_at = ?
         WHERE id = ? AND user_id = ? AND token_hash = ? AND used_at IS NULL AND julianday(expires_at) > julianday(?)
           AND EXISTS (
             SELECT 1 FROM users WHERE id = ? AND password_hash = ?
           )`
      ).bind(now, existingReset.id, existingReset.user_id, tokenHash, now, existingReset.user_id, newHash),
      c.env.DB.prepare(
        `UPDATE sessions
         SET revoked_at = ?
         WHERE user_id = ? AND revoked_at IS NULL
           AND EXISTS (SELECT 1 FROM users WHERE id = ? AND password_hash = ?)
           AND EXISTS (SELECT 1 FROM password_resets WHERE id = ? AND user_id = ? AND used_at = ?)`
      ).bind(now, existingReset.user_id, existingReset.user_id, newHash, existingReset.id, existingReset.user_id, now),
      c.env.DB.prepare(
        `DELETE FROM password_resets
         WHERE user_id = ? AND id != ? AND used_at IS NULL
           AND EXISTS (SELECT 1 FROM users WHERE id = ? AND password_hash = ?)`
      ).bind(existingReset.user_id, existingReset.id, existingReset.user_id, newHash),
    ]);
  } catch {
    return c.json({ error: 'Failed to reset password. Please try again.' }, 500);
  }

  const userChanges = (batchResults?.[0] as { meta?: { changes?: number } } | undefined)?.meta?.changes ?? 0;
  const resetChanges = (batchResults?.[1] as { meta?: { changes?: number } } | undefined)?.meta?.changes ?? 0;

  if (userChanges !== 1 || resetChanges !== 1) {
    return c.json({ error: 'Invalid or expired reset token' }, 400);
  }

  const memberships = await getUserMemberships(c.env.DB, existingReset.user_id);
  if (memberships[0]?.organization_id) {
    await recordAuditLog(c.env, {
      organizationId: memberships[0].organization_id,
      actorUserId: existingReset.user_id,
      action: 'auth.password_reset',
      resourceType: 'user',
      resourceId: existingReset.user_id,
      status: 'success',
      ipAddress: ip,
    });
  }

  return c.json({ success: true });
});

authRoutes.post('/api/auth/verify-email', async (c) => {
  const ip = getClientIp(c);
  const rl = await checkRateLimit(c.env, `verify_email:${ip}`, 10, 300);
  if (rl.unavailable) {
    return c.json({ error: 'Rate limiting service is temporarily unavailable.' }, 503);
  }
  if (!rl.allowed) {
    return c.json({ error: 'Too many email verification attempts' }, 429);
  }
  const body = await c.req.json().catch(() => null);
  const parsed = z
    .object({
      token: z
        .string()
        .trim()
        .min(16, 'Valid verification token required')
        .max(256, 'Malformed verification token')
        .regex(/^[A-Za-z0-9_-]+$/, 'Malformed verification token'),
    })
    .safeParse(body);
  if (!parsed.success) {
    return c.json({ error: 'Valid verification token required', code: 'TOKEN_MALFORMED' }, 400);
  }

  const tokenHash = sha256Hex(parsed.data.token);
  const row = await c.env.DB.prepare(
    `SELECT id, user_id, expires_at, verified_at FROM email_verifications WHERE token_hash = ?`
  )
    .bind(tokenHash)
    .first<{ id: string; user_id: string; expires_at: string; verified_at: string | null }>();

  if (!row) {
    return c.json({ error: 'Invalid verification token', code: 'TOKEN_INVALID' }, 400);
  }
  if (row.verified_at) {
    return c.json({ error: 'Verification token has already been used', code: 'TOKEN_ALREADY_USED' }, 400);
  }
  const nowMs = Date.now();
  if (new Date(row.expires_at).getTime() <= nowMs) {
    return c.json({ error: 'Verification token has expired', code: 'TOKEN_EXPIRED' }, 400);
  }

  const now = new Date(nowMs).toISOString();
  const batchResults = await c.env.DB.batch([
    c.env.DB.prepare(
      `UPDATE email_verifications
       SET verified_at = ?
       WHERE id = ? AND token_hash = ? AND verified_at IS NULL AND expires_at > ?`
    ).bind(now, row.id, tokenHash, now),
    c.env.DB.prepare(
      `UPDATE users
       SET email_verified = 1, email_verified_at = ?, updated_at = ?
       WHERE id = ? AND EXISTS (
         SELECT 1 FROM email_verifications WHERE id = ? AND verified_at = ? AND expires_at > ?
       )`
    ).bind(now, now, row.user_id, row.id, now, now),
  ]);

  const consumeChanges = (batchResults?.[0] as { meta?: { changes?: number } } | undefined)?.meta?.changes ?? 0;
  if (consumeChanges !== 1) {
    return c.json({ error: 'Verification token has already been used', code: 'TOKEN_ALREADY_USED' }, 400);
  }

  const memberships = await getUserMemberships(c.env.DB, row.user_id);
  if (memberships[0]?.organization_id) {
    await recordAuditLog(c.env, {
      organizationId: memberships[0].organization_id,
      actorUserId: row.user_id,
      action: 'auth.email_verified',
      resourceType: 'user',
      resourceId: row.user_id,
      status: 'success',
      ipAddress: ip,
    });
  }

  return c.json({ success: true, verified: true });
});

authRoutes.post('/api/auth/resend-verification', authMiddleware(), async (c) => {
  const auth = c.get('auth');
  const rl = await checkRateLimit(c.env, `email_verify:${auth.userId}`, 5, 300);
  if (rl.unavailable) {
    return c.json({ error: 'Rate limiting service is temporarily unavailable.' }, 503);
  }
  if (!rl.allowed) {
    return c.json({ error: 'Please wait before requesting another verification email.' }, 429);
  }
  if (auth.emailVerified) {
    return c.json({ success: true, alreadyVerified: true });
  }
  if (!isEmailDeliveryConfigured(c.env)) {
    return c.json(
      {
        error:
          'Verification email delivery is not configured on this server. Configure RESEND_API_KEY + EMAIL_FROM or EMAIL_WEBHOOK_URL.',
        emailDeliveryConfigured: false,
      },
      503
    );
  }

  const originRes = tryResolveCanonicalAppBaseUrl(c, { requireInProduction: true });
  if (!originRes.ok) {
    return c.json(
      {
        error: 'Canonical APP_URL must be configured before sending email verification links.',
        code: 'APP_URL_REQUIRED',
      },
      503
    );
  }

  const now = new Date().toISOString();
  const expiresAt = new Date(Date.now() + 24 * 60 * 60 * 1000).toISOString();
  const token = generateSecureToken(24);
  const verifyId = generateUuid();

  await c.env.DB.prepare(`DELETE FROM email_verifications WHERE user_id = ? AND verified_at IS NULL`)
    .bind(auth.userId)
    .run();

  await c.env.DB.prepare(
    `INSERT INTO email_verifications (id, user_id, email, token_hash, expires_at, created_at)
     VALUES (?, ?, ?, ?, ?, ?)`
  )
    .bind(verifyId, auth.userId, auth.email, sha256Hex(token), expiresAt, now)
    .run();

  const verifyUrl = `${originRes.origin}/?verifyToken=${encodeURIComponent(token)}`;
  try {
    await sendTransactionalEmail(c.env, {
      to: auth.email,
      subject: 'Verify your ClareOS email address',
      text: `Verify your ClareOS email address using this link (expires in 24 hours):\n${verifyUrl}\n`,
      html: `<p>Verify your ClareOS email address by clicking below (expires in 24 hours):</p><p><a href="${verifyUrl.replace(/&/g, '&amp;')}">Verify Email</a></p>`,
    });
  } catch {
    await c.env.DB.prepare(`DELETE FROM email_verifications WHERE id = ?`).bind(verifyId).run();
    return c.json({ error: 'Unable to deliver verification email. Please try again later.' }, 502);
  }

  return c.json({
    success: true,
    message: 'Verification email sent.',
  });
});

// ---------------------------------------------------------------------------
// Profile, Password Change, Session & Device Management, Login History
// ---------------------------------------------------------------------------
authRoutes.patch('/api/auth/profile', authMiddleware(), async (c) => {
  const auth = c.get('auth');
  const body = await c.req.json().catch(() => null);
  const parsed = z.object({ fullName: z.string().min(2).max(120) }).safeParse(body);
  if (!parsed.success) {
    return c.json({ error: 'Valid full name required' }, 400);
  }
  await c.env.DB.prepare(`UPDATE users SET full_name = ?, updated_at = ? WHERE id = ?`)
    .bind(parsed.data.fullName.trim(), new Date().toISOString(), auth.userId)
    .run();
  return c.json({ success: true, fullName: parsed.data.fullName.trim() });
});

authRoutes.post('/api/auth/change-password', authMiddleware(), async (c) => {
  const auth = c.get('auth');
  const rl = await checkRateLimit(c.env, `change_pw:${auth.userId}`, 10, 300);
  if (rl.unavailable) {
    return c.json({ error: 'Rate limiting service is temporarily unavailable.' }, 503);
  }
  if (!rl.allowed) {
    return c.json({ error: 'Too many password change attempts. Try again later.' }, 429);
  }
  const body = await c.req.json().catch(() => null);
  const parsed = z
    .object({
      currentPassword: z.string().min(1),
      newPassword: z.string().min(8).max(128),
    })
    .safeParse(body);
  if (!parsed.success) {
    return c.json({ error: 'Current password and new password (min 8 chars) required' }, 400);
  }

  const user = await c.env.DB.prepare(`SELECT password_hash FROM users WHERE id = ?`)
    .bind(auth.userId)
    .first<{ password_hash: string }>();

  if (!user || !verifyPasswordArgon2id(parsed.data.currentPassword, user.password_hash)) {
    return c.json({ error: 'Current password is incorrect' }, 401);
  }

  const now = new Date().toISOString();
  await c.env.DB.prepare(
    `UPDATE users SET password_hash = ?, password_updated_at = ?, updated_at = ? WHERE id = ?`
  )
    .bind(hashPasswordArgon2id(parsed.data.newPassword), now, now, auth.userId)
    .run();

  // Revoke all other sessions on password rotation
  await c.env.DB.prepare(
    `UPDATE sessions SET revoked_at = ? WHERE user_id = ? AND id != ? AND revoked_at IS NULL`
  )
    .bind(now, auth.userId, auth.sessionId)
    .run();

  await recordAuditLog(c.env, {
    organizationId: getHomeOrganizationId(auth),
    actorUserId: auth.userId,
    action: 'auth.password_changed',
    resourceType: 'user',
    resourceId: auth.userId,
    status: 'success',
    ipAddress: getClientIp(c),
    details: auth.agencyContext?.isDelegatedContext
      ? { delegatedClientOrganizationId: auth.agencyContext.clientOrganizationId }
      : undefined,
  });

  return c.json({ success: true });
});

authRoutes.get('/api/auth/sessions', authMiddleware(), async (c) => {
  const auth = c.get('auth');
  const rows = await c.env.DB.prepare(
    `SELECT s.id, s.organization_id, o.name AS organization_name, s.ip_address, s.user_agent,
            s.device_label, s.auth_method, s.mfa_verified, s.last_active_at, s.idle_expires_at,
            s.expires_at, s.created_at
     FROM sessions s
     JOIN organizations o ON o.id = s.organization_id
     WHERE s.user_id = ? AND s.revoked_at IS NULL AND s.expires_at > ?
     ORDER BY COALESCE(s.last_active_at, s.created_at) DESC`
  )
    .bind(auth.userId, new Date().toISOString())
    .all<Record<string, unknown>>();

  return c.json({
    sessions: rows.results.map((r) => ({
      ...r,
      isCurrent: r.id === auth.sessionId,
    })),
  });
});

authRoutes.post('/api/auth/sessions/rotate', authMiddleware(), async (c) => {
  const auth = c.get('auth');
  const now = new Date().toISOString();
  const homeOrgId = getHomeOrganizationId(auth);
  const existingSession = await c.env.DB.prepare(
    `SELECT active_client_relationship_id, active_client_organization_id
     FROM sessions WHERE id = ?`
  )
    .bind(auth.sessionId)
    .first<{
      active_client_relationship_id: string | null;
      active_client_organization_id: string | null;
    }>();

  const preserveDelegated =
    Boolean(auth.agencyContext?.isDelegatedContext) &&
    Boolean(existingSession?.active_client_organization_id) &&
    existingSession?.active_client_organization_id === auth.agencyContext?.clientOrganizationId;

  await c.env.DB.prepare(`UPDATE sessions SET revoked_at = ? WHERE id = ?`).bind(now, auth.sessionId).run();
  const next = await createSessionForUser(c.env, {
    userId: auth.userId,
    organizationId: homeOrgId,
    ipAddress: getClientIp(c),
    userAgent: c.req.header('User-Agent') || 'unknown',
    mfaVerified: auth.mfaVerified,
    authMethod: 'session_rotate',
    activeClientRelationshipId: preserveDelegated ? auth.agencyContext!.relationshipId : null,
    activeClientOrganizationId: preserveDelegated ? auth.agencyContext!.clientOrganizationId : null,
  });
  setSessionCookie(c, next.rawToken, next.expiresAt);
  return c.json({ success: true, csrfToken: next.csrfToken, expiresAt: next.expiresAt });
});

authRoutes.delete('/api/auth/sessions/:id', authMiddleware(), async (c) => {
  const auth = c.get('auth');
  const id = c.req.param('id');
  const res = await c.env.DB.prepare(
    `UPDATE sessions SET revoked_at = ? WHERE id = ? AND user_id = ? AND revoked_at IS NULL`
  )
    .bind(new Date().toISOString(), id, auth.userId)
    .run();
  if ((res.meta?.changes ?? 0) === 0) {
    return c.json({ error: 'Active session not found' }, 404);
  }
  if (id === auth.sessionId) {
    clearSessionCookie(c);
  }
  return c.json({ success: true, revokedCurrent: id === auth.sessionId });
});

authRoutes.delete('/api/auth/sessions', authMiddleware(), async (c) => {
  const auth = c.get('auth');
  await c.env.DB.prepare(
    `UPDATE sessions SET revoked_at = ? WHERE user_id = ? AND id != ? AND revoked_at IS NULL`
  )
    .bind(new Date().toISOString(), auth.userId, auth.sessionId)
    .run();
  return c.json({ success: true });
});

authRoutes.get('/api/auth/login-history', authMiddleware(), async (c) => {
  const auth = c.get('auth');
  const rows = await c.env.DB.prepare(
    `SELECT id, email, method, status, failure_reason, ip_address, user_agent, is_suspicious, created_at
     FROM login_history
     WHERE user_id = ?
     ORDER BY created_at DESC
     LIMIT 50`
  )
    .bind(auth.userId)
    .all<Record<string, unknown>>();
  return c.json({ history: rows.results });
});

// ---------------------------------------------------------------------------
// TOTP Multi-Factor Authentication (MFA) + Recovery Codes
// ---------------------------------------------------------------------------
authRoutes.post('/api/auth/mfa/setup', authMiddleware(), requireVerifiedEmail('sensitive'), async (c) => {
  const auth = c.get('auth');
  const rl = await checkRateLimit(c.env, `mfa_setup:${auth.userId}`, 10, 300);
  if (rl.unavailable) {
    return c.json({ error: 'Rate limiting service is temporarily unavailable.' }, 503);
  }
  if (!rl.allowed) {
    return c.json({ error: 'Too many MFA setup attempts. Please wait a moment.' }, 429);
  }

  const existingUser = await c.env.DB.prepare(`SELECT mfa_enabled FROM users WHERE id = ?`)
    .bind(auth.userId)
    .first<{ mfa_enabled: number }>();
  if (existingUser?.mfa_enabled === 1) {
    return c.json({ error: 'Disable existing MFA before reconfiguring.' }, 400);
  }

  const secret = generateTotpSecret();
  const encKey = getEncryptionKey(c.env);
  const enc = await encryptSecret(secret, encKey, c.env.ENCRYPTION_KEY_VERSION || 'v1');

  await putKvWithValidatedTtl(
    c.env.APP_KV,
    `mfa_pending:${auth.userId}`,
    JSON.stringify({ ciphertext: enc.ciphertext, iv: enc.iv, keyVersion: enc.keyVersion }),
    600,
    'auth mfa_pending challenge'
  );

  return c.json({
    secret,
    otpauthUri: buildTotpUri(secret, auth.email, 'ClareOS'),
    issuer: 'ClareOS',
    account: auth.email,
  });
});

authRoutes.post('/api/auth/mfa/enable', authMiddleware(), requireVerifiedEmail('sensitive'), async (c) => {
  const auth = c.get('auth');
  const rl = await checkRateLimit(c.env, `mfa_enable:${auth.userId}`, 10, 300);
  if (rl.unavailable) {
    return c.json({ error: 'Rate limiting service is temporarily unavailable.' }, 503);
  }
  if (!rl.allowed) {
    return c.json({ error: 'Too many MFA activation attempts. Try again later.' }, 429);
  }

  const body = await c.req.json().catch(() => null);
  const parsed = z.object({ code: z.string().min(6).max(12) }).safeParse(body);
  if (!parsed.success) {
    return c.json({ error: '6-digit verification code required' }, 400);
  }

  const user = await c.env.DB.prepare(
    `SELECT mfa_enabled, mfa_secret_encrypted, mfa_secret_iv FROM users WHERE id = ?`
  )
    .bind(auth.userId)
    .first<{ mfa_enabled: number; mfa_secret_encrypted: string | null; mfa_secret_iv: string | null }>();

  if (user?.mfa_enabled === 1) {
    return c.json({ error: 'MFA is already enabled on this account' }, 400);
  }

  let encCipher: string | null = null;
  let encIv: string | null = null;
  const pendingRaw = await c.env.APP_KV.get(`mfa_pending:${auth.userId}`);
  if (pendingRaw) {
    try {
      const pending = JSON.parse(pendingRaw) as { ciphertext?: string; iv?: string };
      if (pending.ciphertext && pending.iv) {
        encCipher = pending.ciphertext;
        encIv = pending.iv;
      }
    } catch {
      encCipher = null;
    }
  } else if (user?.mfa_secret_encrypted && user.mfa_secret_iv) {
    encCipher = user.mfa_secret_encrypted;
    encIv = user.mfa_secret_iv;
  }

  if (!encCipher || !encIv) {
    return c.json(
      { error: 'Pending MFA setup has expired or was not started. Please start a new Authenticator App setup.' },
      400
    );
  }

  const secret = await decryptSecretWithEnv(encCipher, encIv, c.env);
  const totpCheck = await verifyTotpCodeWithCounter(secret, parsed.data.code);
  if (!totpCheck.valid || totpCheck.counter === undefined) {
    return c.json({ error: 'Invalid TOTP verification code' }, 400);
  }

  await c.env.APP_KV.delete(`mfa_pending:${auth.userId}`);
  const recoveryCodes = generateRecoveryCodes(8);
  const now = new Date().toISOString();

  await c.env.DB.prepare(`DELETE FROM totp_recovery_codes WHERE user_id = ?`).bind(auth.userId).run();
  for (const rc of recoveryCodes) {
    await c.env.DB.prepare(
      `INSERT INTO totp_recovery_codes (id, user_id, code_hash, created_at) VALUES (?, ?, ?, ?)`
    )
      .bind(generateUuid(), auth.userId, sha256Hex(rc.toUpperCase()), now)
      .run();
  }

  await c.env.DB.prepare(
    `UPDATE users SET mfa_enabled = 1, mfa_secret_encrypted = ?, mfa_secret_iv = ?, totp_last_counter = ?, updated_at = ? WHERE id = ?`
  )
    .bind(encCipher, encIv, totpCheck.counter, now, auth.userId)
    .run();
  await c.env.DB.prepare(`UPDATE sessions SET mfa_verified = 1 WHERE id = ?`).bind(auth.sessionId).run();

  await recordAuditLog(c.env, {
    organizationId: getHomeOrganizationId(auth),
    actorUserId: auth.userId,
    action: 'auth.mfa_enabled',
    resourceType: 'user',
    resourceId: auth.userId,
    status: 'success',
    ipAddress: getClientIp(c),
    details: auth.agencyContext?.isDelegatedContext
      ? { delegatedClientOrganizationId: auth.agencyContext.clientOrganizationId }
      : undefined,
  });

  return c.json({ enabled: true, recoveryCodes });
});

authRoutes.post('/api/auth/mfa/verify', authMiddleware({ allowUnverifiedMfa: true }), async (c) => {
  const auth = c.get('auth');
  const ip = getClientIp(c);
  const rl = await checkRateLimit(c.env, `mfa_verify:${auth.userId}`, 10, 300);
  if (rl.unavailable) {
    return c.json({ error: 'Rate limiting service is temporarily unavailable.' }, 503);
  }
  if (!rl.allowed) {
    return c.json({ error: 'Too many MFA verification attempts. Try again later.' }, 429);
  }

  const body = await c.req.json().catch(() => null);
  const parsed = z.object({ code: z.string().min(6).max(24) }).safeParse(body);
  if (!parsed.success) {
    return c.json({ error: 'TOTP or recovery code required' }, 400);
  }

  const user = await c.env.DB.prepare(
    `SELECT mfa_secret_encrypted, mfa_secret_iv, totp_last_counter FROM users WHERE id = ?`
  )
    .bind(auth.userId)
    .first<{ mfa_secret_encrypted: string | null; mfa_secret_iv: string | null; totp_last_counter: number | null }>();

  if (!user?.mfa_secret_encrypted || !user.mfa_secret_iv) {
    return c.json({ error: 'MFA secret is not configured' }, 400);
  }

  const secret = await decryptSecretWithEnv(user.mfa_secret_encrypted, user.mfa_secret_iv, c.env);
  const totpCheck = await verifyTotpCodeWithCounter(secret, parsed.data.code);
  let verified = false;
  let replayedTotp = false;
  let usedRecoveryCode = false;

  if (totpCheck.valid && totpCheck.counter !== undefined) {
    if (user.totp_last_counter !== null && totpCheck.counter <= user.totp_last_counter) {
      replayedTotp = true;
    } else {
      const claimTotp = await c.env.DB.prepare(
        `UPDATE users SET totp_last_counter = ?, updated_at = ?
         WHERE id = ? AND (totp_last_counter IS NULL OR totp_last_counter < ?)`
      )
        .bind(totpCheck.counter, new Date().toISOString(), auth.userId, totpCheck.counter)
        .run();
      if ((claimTotp.meta?.changes ?? 0) === 1) {
        verified = true;
      } else {
        replayedTotp = true;
      }
    }
  } else {
    const codeHash = sha256Hex(parsed.data.code.trim().toUpperCase());
    const rec = await c.env.DB.prepare(
      `UPDATE totp_recovery_codes SET used_at = ?
       WHERE user_id = ? AND code_hash = ? AND used_at IS NULL
       RETURNING id`
    )
      .bind(new Date().toISOString(), auth.userId, codeHash)
      .first<{ id: string }>();
    if (rec) {
      verified = true;
      usedRecoveryCode = true;
    }
  }

  const homeOrgId = getHomeOrganizationId(auth);

  if (!verified) {
    await recordLoginEvent(c.env.DB, {
      userId: auth.userId,
      organizationId: homeOrgId,
      email: auth.email,
      method: 'mfa_totp',
      status: 'failure',
      failureReason: replayedTotp ? 'TOTP code replay rejected' : 'Invalid MFA code',
      ipAddress: ip,
      userAgent: c.req.header('User-Agent') || 'unknown',
    });
    return c.json(
      { error: replayedTotp ? 'TOTP code has already been used. Wait for the next code.' : 'Invalid authenticator or recovery code' },
      401
    );
  }

  const now = new Date().toISOString();
  await c.env.DB.prepare(`UPDATE sessions SET revoked_at = ? WHERE id = ?`).bind(now, auth.sessionId).run();
  const upgraded = await createSessionForUser(c.env, {
    userId: auth.userId,
    organizationId: homeOrgId,
    ipAddress: ip,
    userAgent: c.req.header('User-Agent') || 'unknown',
    mfaVerified: true,
    authMethod: usedRecoveryCode ? 'mfa_recovery' : 'mfa_totp',
  });
  setSessionCookie(c, upgraded.rawToken, upgraded.expiresAt);

  await recordLoginEvent(c.env.DB, {
    userId: auth.userId,
    organizationId: homeOrgId,
    email: auth.email,
    method: usedRecoveryCode ? 'mfa_recovery' : 'mfa_totp',
    status: 'success',
    ipAddress: ip,
    userAgent: c.req.header('User-Agent') || 'unknown',
  });

  const memberships = await getUserMemberships(c.env.DB, auth.userId);
  const currentOrg = memberships.find((m) => m.organization_id === homeOrgId) || memberships[0];
  const isCatalogCurator = await resolveIsCatalogCurator(c.env, {
    ...auth,
    organizationId: currentOrg.organization_id,
    organizationName: currentOrg.org_name,
    organizationSlug: currentOrg.org_slug,
    role: currentOrg.role,
    mfaEnabled: true,
    mfaVerified: true,
    agencyContext: null,
  });

  return c.json({
    user: buildClientUserPayload({
      id: auth.userId,
      email: auth.email,
      fullName: auth.fullName,
      membership: currentOrg,
      mfaEnabled: true,
      mfaVerified: true,
      emailVerified: auth.emailVerified,
      isCatalogCurator,
    }),
    organizations: memberships.map((m) => ({
      organizationId: m.organization_id,
      organizationName: m.org_name,
      organizationSlug: m.org_slug,
      role: m.role,
    })),
    csrfToken: upgraded.csrfToken,
    usedRecoveryCode,
  });
});

authRoutes.post('/api/auth/mfa/disable', authMiddleware(), requireVerifiedEmail('sensitive'), async (c) => {
  const auth = c.get('auth');
  const rl = await checkRateLimit(c.env, `mfa_disable:${auth.userId}`, 10, 300);
  if (rl.unavailable) {
    return c.json({ error: 'Rate limiting service is temporarily unavailable.' }, 503);
  }
  if (!rl.allowed) {
    return c.json({ error: 'Too many MFA disable attempts. Try again later.' }, 429);
  }

  const body = await c.req.json().catch(() => null);
  const parsed = z.object({ password: z.string().min(1), code: z.string().min(6).max(24) }).safeParse(body);
  if (!parsed.success) {
    return c.json({ error: 'Password and MFA code are required' }, 400);
  }

  const user = await c.env.DB.prepare(
    `SELECT password_hash, mfa_enabled, mfa_secret_encrypted, mfa_secret_iv, totp_last_counter FROM users WHERE id = ?`
  )
    .bind(auth.userId)
    .first<{
      password_hash: string;
      mfa_enabled: number;
      mfa_secret_encrypted: string | null;
      mfa_secret_iv: string | null;
      totp_last_counter: number | null;
    }>();

  if (!user || !verifyPasswordArgon2id(parsed.data.password, user.password_hash)) {
    return c.json({ error: 'Invalid password' }, 401);
  }

  if (user.mfa_enabled === 1 && (!user.mfa_secret_encrypted || !user.mfa_secret_iv)) {
    return c.json({ error: 'MFA secret state is invalid' }, 400);
  }

  if (user.mfa_secret_encrypted && user.mfa_secret_iv) {
    const secret = await decryptSecretWithEnv(user.mfa_secret_encrypted, user.mfa_secret_iv, c.env);
    const totpCheck = await verifyTotpCodeWithCounter(secret, parsed.data.code);
    if (!totpCheck.valid || totpCheck.counter === undefined) {
      return c.json({ error: 'Invalid TOTP verification code' }, 401);
    }
    if (user.totp_last_counter !== null && totpCheck.counter <= user.totp_last_counter) {
      return c.json({ error: 'TOTP code has already been used. Wait for the next code.' }, 401);
    }
    const claimDisable = await c.env.DB.prepare(
      `UPDATE users SET totp_last_counter = ? WHERE id = ? AND (totp_last_counter IS NULL OR totp_last_counter < ?)`
    )
      .bind(totpCheck.counter, auth.userId, totpCheck.counter)
      .run();
    if ((claimDisable.meta?.changes ?? 0) !== 1) {
      return c.json({ error: 'TOTP code has already been used. Wait for the next code.' }, 401);
    }
  }

  await c.env.APP_KV.delete(`mfa_pending:${auth.userId}`);
  const now = new Date().toISOString();
  await c.env.DB.prepare(
    `UPDATE users SET mfa_enabled = 0, mfa_secret_encrypted = NULL, mfa_secret_iv = NULL, totp_last_counter = NULL, updated_at = ? WHERE id = ?`
  )
    .bind(now, auth.userId)
    .run();
  await c.env.DB.prepare(`DELETE FROM totp_recovery_codes WHERE user_id = ?`).bind(auth.userId).run();

  await recordAuditLog(c.env, {
    organizationId: getHomeOrganizationId(auth),
    actorUserId: auth.userId,
    action: 'auth.mfa_disabled',
    resourceType: 'user',
    resourceId: auth.userId,
    status: 'success',
    ipAddress: getClientIp(c),
    details: auth.agencyContext?.isDelegatedContext
      ? { delegatedClientOrganizationId: auth.agencyContext.clientOrganizationId }
      : undefined,
  });

  return c.json({ disabled: true });
});

authRoutes.post('/api/auth/mfa/recovery-codes/regenerate', authMiddleware(), requireVerifiedEmail('sensitive'), async (c) => {
  const auth = c.get('auth');
  const rl = await checkRateLimit(c.env, `mfa_regen:${auth.userId}`, 5, 300);
  if (rl.unavailable) {
    return c.json({ error: 'Rate limiting service is temporarily unavailable.' }, 503);
  }
  if (!rl.allowed) {
    return c.json({ error: 'Too many recovery code regeneration attempts. Try again later.' }, 429);
  }

  const body = await c.req.json().catch(() => null);
  const parsed = z.object({ code: z.string().min(6).max(12) }).safeParse(body);
  if (!parsed.success) {
    return c.json({ error: 'Current 6-digit TOTP code required' }, 400);
  }

  const user = await c.env.DB.prepare(
    `SELECT mfa_enabled, mfa_secret_encrypted, mfa_secret_iv, totp_last_counter FROM users WHERE id = ?`
  )
    .bind(auth.userId)
    .first<{
      mfa_enabled: number;
      mfa_secret_encrypted: string | null;
      mfa_secret_iv: string | null;
      totp_last_counter: number | null;
    }>();

  if (!user || user.mfa_enabled !== 1 || !user.mfa_secret_encrypted || !user.mfa_secret_iv) {
    return c.json({ error: 'TOTP MFA is not enabled' }, 400);
  }

  const secret = await decryptSecretWithEnv(user.mfa_secret_encrypted, user.mfa_secret_iv, c.env);
  const totpCheck = await verifyTotpCodeWithCounter(secret, parsed.data.code);
  if (!totpCheck.valid || totpCheck.counter === undefined) {
    return c.json({ error: 'Invalid TOTP code' }, 401);
  }
  if (user.totp_last_counter !== null && totpCheck.counter <= user.totp_last_counter) {
    return c.json({ error: 'TOTP code has already been used. Wait for the next code.' }, 401);
  }
  const claimRegen = await c.env.DB.prepare(
    `UPDATE users SET totp_last_counter = ? WHERE id = ? AND (totp_last_counter IS NULL OR totp_last_counter < ?)`
  )
    .bind(totpCheck.counter, auth.userId, totpCheck.counter)
    .run();
  if ((claimRegen.meta?.changes ?? 0) !== 1) {
    return c.json({ error: 'TOTP code has already been used. Wait for the next code.' }, 401);
  }

  const recoveryCodes = generateRecoveryCodes(8);
  const now = new Date().toISOString();
  await c.env.DB.prepare(`DELETE FROM totp_recovery_codes WHERE user_id = ?`).bind(auth.userId).run();
  for (const rc of recoveryCodes) {
    await c.env.DB.prepare(
      `INSERT INTO totp_recovery_codes (id, user_id, code_hash, created_at) VALUES (?, ?, ?, ?)`
    )
      .bind(generateUuid(), auth.userId, sha256Hex(rc.toUpperCase()), now)
      .run();
  }

  return c.json({ recoveryCodes });
});

// ---------------------------------------------------------------------------
// WebAuthn / Passkeys (Pure WebCrypto ES256 & RS256)
// ---------------------------------------------------------------------------
authRoutes.get('/api/auth/passkeys', authMiddleware(), async (c) => {
  const auth = c.get('auth');
  const rows = await c.env.DB.prepare(
    `SELECT id, credential_id, device_name, algorithm, transports_json, last_used_at, created_at
     FROM webauthn_credentials
     WHERE user_id = ?
     ORDER BY created_at DESC`
  )
    .bind(auth.userId)
    .all<Record<string, unknown>>();
  return c.json({ passkeys: rows.results });
});

authRoutes.post('/api/auth/passkeys/register-options', authMiddleware(), requireVerifiedEmail('sensitive'), async (c) => {
  const auth = c.get('auth');
  const rl = await checkRateLimit(c.env, `passkey_reg_opts:${auth.userId}`, 20, 300);
  if (rl.unavailable) {
    return c.json({ error: 'Rate limiting service is temporarily unavailable.' }, 503);
  }
  if (!rl.allowed) {
    return c.json({ error: 'Too many passkey registration requests. Try again later.' }, 429);
  }

  let requestedUv: 'required' | 'preferred' | 'discouraged' | undefined;
  const rawBody = await c.req.text();
  if (rawBody.trim().length > 0) {
    let parsedJson: unknown;
    try {
      parsedJson = JSON.parse(rawBody);
    } catch {
      return c.json({ error: 'Invalid JSON request body' }, 400);
    }
    const optsParsed = z
      .object({
        userVerification: z.enum(['required', 'preferred', 'discouraged']).optional(),
      })
      .safeParse(parsedJson);
    if (!optsParsed.success) {
      return c.json({ error: 'Invalid passkey registration options payload' }, 400);
    }
    requestedUv = optsParsed.data.userVerification;
  }

  const userRow = await c.env.DB.prepare(`SELECT mfa_enabled FROM users WHERE id = ?`)
    .bind(auth.userId)
    .first<{ mfa_enabled: number }>();

  // If MFA is enabled on the account (or explicitly requested), require User Verification (UV)
  const resolvedUv: 'required' | 'preferred' | 'discouraged' =
    userRow?.mfa_enabled ? 'required' : (requestedUv ?? 'preferred');

  const originRes = tryResolveCanonicalAppBaseUrl(c, { requireInProduction: true });
  if (!originRes.ok) {
    return c.json(
      {
        error: 'Canonical APP_URL or ALLOWED_HOSTS must be configured for WebAuthn passkeys.',
        code: 'APP_URL_REQUIRED',
      },
      503
    );
  }

  const challenge = generateSecureToken(32);
  const rpId = new URL(originRes.origin).hostname;
  const now = new Date();
  const expiresAt = new Date(now.getTime() + 5 * 60 * 1000).toISOString();

  await c.env.DB.prepare(
    `INSERT INTO webauthn_challenges (id, user_id, email, challenge, flow_type, user_verification, expires_at, created_at)
     VALUES (?, ?, ?, ?, 'registration', ?, ?, ?)`
  )
    .bind(generateUuid(), auth.userId, auth.email, challenge, resolvedUv, expiresAt, now.toISOString())
    .run();

  const existing = await c.env.DB.prepare(
    `SELECT credential_id FROM webauthn_credentials WHERE user_id = ?`
  )
    .bind(auth.userId)
    .all<{ credential_id: string }>();

  return c.json({
    challenge,
    rp: { name: 'ClareOS Control Plane', id: rpId },
    user: {
      id: auth.userId,
      name: auth.email,
      displayName: auth.fullName,
    },
    pubKeyCredParams: [
      { type: 'public-key', alg: -7 },
      { type: 'public-key', alg: -257 },
    ],
    excludeCredentials: existing.results.map((r) => ({ id: r.credential_id, type: 'public-key' })),
    authenticatorSelection: {
      residentKey: 'preferred',
      userVerification: resolvedUv,
    },
    attestation: 'none',
    timeout: 60000,
  });
});

authRoutes.post('/api/auth/passkeys/register-verify', authMiddleware(), requireVerifiedEmail('sensitive'), async (c) => {
  const auth = c.get('auth');
  const rl = await checkRateLimit(c.env, `passkey_reg_verify:${auth.userId}`, 20, 300);
  if (rl.unavailable) {
    return c.json({ error: 'Rate limiting service is temporarily unavailable.' }, 503);
  }
  if (!rl.allowed) {
    return c.json({ error: 'Too many passkey registration verification attempts. Try again later.' }, 429);
  }
  const body = await c.req.json().catch(() => null);
  const parsed = z
    .object({
      attestationObject: z.string().min(16).max(16384),
      clientDataJSON: z.string().min(16).max(8192),
      // Optional cross-check fields only; server strictly extracts credentialId, SPKI, and algorithm from attestationObject
      credentialId: z.string().min(1).max(1024).optional(),
      publicKeySpki: z.string().min(16).max(4096).optional(),
      algorithm: z.number().int().optional(),
      authenticatorData: z.string().min(16).max(16384).optional(),
      deviceName: z.string().min(1).max(80).optional(),
      transports: z.array(z.string().max(32)).max(10).optional(),
    })
    .safeParse(body);

  if (!parsed.success) {
    return c.json({ error: 'Invalid passkey registration payload (attestationObject and clientDataJSON are required)', issues: parsed.error.flatten() }, 400);
  }

  let submittedChallenge: string | undefined;
  try {
    const clientRaw = new TextDecoder('utf-8', { fatal: true }).decode(fromBase64Url(parsed.data.clientDataJSON));
    const parsedClient = JSON.parse(clientRaw) as { challenge?: unknown };
    if (typeof parsedClient.challenge === 'string') {
      submittedChallenge = parsedClient.challenge;
    }
  } catch {
    return c.json({ error: 'Malformed WebAuthn clientDataJSON' }, 400);
  }

  if (!submittedChallenge) {
    return c.json({ error: 'Missing challenge in WebAuthn clientDataJSON' }, 400);
  }

  const challengeRow = await c.env.DB.prepare(
    `SELECT id, user_id, flow_type, expires_at, consumed_at, user_verification
     FROM webauthn_challenges
     WHERE challenge = ?`
  )
    .bind(submittedChallenge)
    .first<{
      id: string;
      user_id: string | null;
      flow_type: string;
      expires_at: string;
      consumed_at: string | null;
      user_verification: string | null;
    }>();

  if (
    !challengeRow ||
    challengeRow.flow_type !== 'registration' ||
    challengeRow.user_id !== auth.userId ||
    challengeRow.consumed_at !== null ||
    new Date(challengeRow.expires_at).getTime() <= Date.now()
  ) {
    return c.json({ error: 'Expired or invalid WebAuthn registration challenge' }, 400);
  }

  let regProof: Awaited<ReturnType<typeof verifyWebAuthnRegistrationCeremony>>;
  try {
    regProof = await verifyWebAuthnRegistrationCeremony({
      attestationObjectBase64Url: parsed.data.attestationObject,
      clientDataJsonBase64Url: parsed.data.clientDataJSON,
      expectedChallenge: submittedChallenge,
      expectedOrigin: getBaseAppUrl(c),
      expectedRpId: getRpId(c),
      requireUserVerification: challengeRow.user_verification === 'required',
      clientProvidedCredentialId: parsed.data.credentialId,
      clientProvidedAuthenticatorDataBase64Url: parsed.data.authenticatorData,
      clientProvidedPublicKeySpkiBase64Url: parsed.data.publicKeySpki,
      clientProvidedAlgorithm: parsed.data.algorithm,
    });
  } catch (err) {
    if (err instanceof WebAuthnRegistrationError) {
      return c.json({ error: err.message }, err.status as 400);
    }
    return c.json({ error: 'Failed to verify WebAuthn credential registration proof' }, 400);
  }

  const existingCred = await c.env.DB.prepare(
    `SELECT id FROM webauthn_credentials WHERE credential_id = ?`
  )
    .bind(regProof.credentialId)
    .first<{ id: string }>();

  if (existingCred) {
    return c.json({ error: 'Passkey credential is already registered' }, 409);
  }

  const now = new Date().toISOString();
  const consumeResult = await c.env.DB.prepare(
    `UPDATE webauthn_challenges
     SET consumed_at = ?
     WHERE id = ? AND challenge = ? AND flow_type = 'registration' AND user_id = ? AND consumed_at IS NULL AND julianday(expires_at) > julianday(?)`
  )
    .bind(now, challengeRow.id, submittedChallenge, auth.userId, now)
    .run();

  if ((consumeResult.meta?.changes ?? 0) !== 1) {
    return c.json({ error: 'Expired or invalid WebAuthn registration challenge' }, 400);
  }

  const id = generateUuid();
  try {
    await c.env.DB.prepare(
      `INSERT INTO webauthn_credentials (
        id, user_id, credential_id, public_key_spki, algorithm, transports_json, device_name, sign_count, created_at
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`
    )
      .bind(
        id,
        auth.userId,
        regProof.credentialId,
        regProof.publicKeySpki,
        regProof.algorithm,
        JSON.stringify(parsed.data.transports ?? []),
        parsed.data.deviceName?.trim() || 'Platform Passkey',
        regProof.signCount,
        now
      )
      .run();
  } catch (err) {
    const msg = err instanceof Error ? err.message.toLowerCase() : '';
    if (msg.includes('unique')) {
      return c.json({ error: 'Passkey credential is already registered' }, 409);
    }
    throw err;
  }

  await recordAuditLog(c.env, {
    organizationId: getHomeOrganizationId(auth),
    actorUserId: auth.userId,
    action: 'auth.passkey_registered',
    resourceType: 'webauthn_credential',
    resourceId: id,
    status: 'success',
    ipAddress: getClientIp(c),
    details: auth.agencyContext?.isDelegatedContext
      ? { delegatedClientOrganizationId: auth.agencyContext.clientOrganizationId }
      : undefined,
  });

  return c.json({ id, deviceName: parsed.data.deviceName?.trim() || 'Platform Passkey' }, 201);
});

authRoutes.post('/api/auth/passkeys/login-options', async (c) => {
  const ip = getClientIp(c);
  const rl = await checkRateLimit(c.env, `passkey_opts:${ip}`, 30, 300);
  if (rl.unavailable) {
    return c.json({ error: 'Rate limiting service is temporarily unavailable.' }, 503);
  }
  if (!rl.allowed) {
    return c.json({ error: 'Too many passkey option requests. Try again later.' }, 429);
  }

  const body = await c.req.json().catch(() => ({}));
  const optsSchema = z.object({
    email: z.string().trim().email().max(255).optional().or(z.literal('')),
    userVerification: z.enum(['required', 'preferred', 'discouraged']).optional(),
  });
  const optsParsed = optsSchema.safeParse(body ?? {});
  if (!optsParsed.success) {
    return c.json({ error: 'Invalid passkey options request payload' }, 400);
  }
  const rawEmail = optsParsed.data.email ? optsParsed.data.email.trim().toLowerCase() : null;
  const resolvedUv: 'required' | 'preferred' | 'discouraged' = optsParsed.data.userVerification ?? 'preferred';

  const originRes = tryResolveCanonicalAppBaseUrl(c, { requireInProduction: true });
  if (!originRes.ok) {
    return c.json(
      {
        error: 'Canonical APP_URL or ALLOWED_HOSTS must be configured for WebAuthn passkeys.',
        code: 'APP_URL_REQUIRED',
      },
      503
    );
  }

  const challenge = generateSecureToken(32);
  const rpId = new URL(originRes.origin).hostname;
  const now = new Date();
  const expiresAt = new Date(now.getTime() + 5 * 60 * 1000).toISOString();

  let targetUserId: string | null = null;
  if (rawEmail) {
    const targetUser = await c.env.DB.prepare(`SELECT id FROM users WHERE email = ?`)
      .bind(rawEmail)
      .first<{ id: string }>();
    targetUserId = targetUser?.id ?? null;
  }

  // Persist internal user binding when email is provided, but ALWAYS return allowCredentials: []
  // publicly so unauthenticated callers cannot enumerate registered accounts or harvest credential IDs (F-15).
  await c.env.DB.prepare(
    `INSERT INTO webauthn_challenges (id, user_id, email, challenge, flow_type, user_verification, expires_at, created_at)
     VALUES (?, ?, ?, ?, 'authentication', ?, ?, ?)`
  )
    .bind(generateUuid(), targetUserId, rawEmail, challenge, resolvedUv, expiresAt, now.toISOString())
    .run();

  return c.json({
    challenge,
    rpId,
    allowCredentials: [] as Array<{ id: string; type: 'public-key' }>,
    userVerification: resolvedUv,
    timeout: 60000,
  });
});

authRoutes.post('/api/auth/passkeys/login-verify', async (c) => {
  const ip = getClientIp(c);
  const rl = await checkRateLimit(c.env, `passkey_login:${ip}`, 20, 300);
  if (rl.unavailable) {
    return c.json({ error: 'Rate limiting service is temporarily unavailable.' }, 503);
  }
  if (!rl.allowed) {
    return c.json({ error: 'Too many passkey authentication attempts. Try again later.' }, 429);
  }

  const body = await c.req.json().catch(() => null);
  const parsed = z
    .object({
      credentialId: z.string().min(8).max(512),
      clientDataJSON: z.string().min(16).max(8192),
      authenticatorData: z.string().min(16).max(8192),
      signature: z.string().min(16).max(2048),
    })
    .safeParse(body);
  if (!parsed.success) {
    return c.json({ error: 'Invalid passkey assertion payload' }, 400);
  }

  let clientDataBytes: Uint8Array;
  let authDataBytes: Uint8Array;
  let signatureBytes: Uint8Array;
  let clientJson: { type?: string; challenge?: string; origin?: string };
  let authInfo: ReturnType<typeof parseAuthenticatorData>;
  try {
    clientDataBytes = fromBase64Url(parsed.data.clientDataJSON);
    authDataBytes = fromBase64Url(parsed.data.authenticatorData);
    signatureBytes = fromBase64Url(parsed.data.signature);
    clientJson = JSON.parse(new TextDecoder().decode(clientDataBytes)) as {
      type?: string;
      challenge?: string;
      origin?: string;
    };
    authInfo = parseAuthenticatorData(authDataBytes);
  } catch {
    return c.json({ error: 'Malformed WebAuthn assertion payload' }, 400);
  }

  if (clientJson.type !== 'webauthn.get' || !clientJson.challenge || !clientJson.origin) {
    return c.json({ error: 'Invalid WebAuthn assertion type or origin' }, 400);
  }

  try {
    if (new URL(clientJson.origin).origin !== new URL(getBaseAppUrl(c)).origin) {
      return c.json({ error: 'WebAuthn origin mismatch' }, 401);
    }
  } catch {
    return c.json({ error: 'Invalid WebAuthn origin' }, 400);
  }

  const challengeRow = await c.env.DB.prepare(
    `SELECT id, user_id, email, user_verification, expires_at, consumed_at FROM webauthn_challenges
     WHERE challenge = ? AND flow_type = 'authentication'`
  )
    .bind(clientJson.challenge)
    .first<{
      id: string;
      user_id: string | null;
      email: string | null;
      user_verification: string | null;
      expires_at: string;
      consumed_at: string | null;
    }>();

  if (!challengeRow || challengeRow.consumed_at || new Date(challengeRow.expires_at).getTime() <= Date.now()) {
    return c.json({ error: 'Expired or invalid WebAuthn login challenge' }, 400);
  }

  if (challengeRow.user_verification === 'required' && !authInfo.userVerified) {
    return c.json({ error: 'WebAuthn user verification (UV) is required by policy' }, 401);
  }

  const cred = await c.env.DB.prepare(
    `SELECT wc.*, u.email, u.full_name, u.mfa_enabled, u.email_verified
     FROM webauthn_credentials wc
     JOIN users u ON u.id = wc.user_id
     WHERE wc.credential_id = ?`
  )
    .bind(parsed.data.credentialId)
    .first<{
      id: string;
      user_id: string;
      public_key_spki: string;
      algorithm: number;
      sign_count: number;
      email: string;
      full_name: string;
      mfa_enabled: number;
      email_verified: number;
    }>();

  if (!cred) {
    return c.json({ error: 'Passkey credential not recognized' }, 401);
  }

  if (
    (challengeRow.user_id && cred.user_id !== challengeRow.user_id) ||
    (challengeRow.email && cred.email.toLowerCase() !== challengeRow.email.toLowerCase())
  ) {
    return c.json({ error: 'Passkey credential does not match challenge account' }, 401);
  }

  if (cred.algorithm !== -7 && cred.algorithm !== -257) {
    return c.json({ error: 'Unsupported passkey algorithm' }, 401);
  }

  const expectedRpHash = sha256Hex(getRpId(c));
  if (!authInfo.userPresent || authInfo.rpIdHashHex !== expectedRpHash) {
    return c.json({ error: 'Passkey RP ID or user presence verification failed' }, 401);
  }

  if (cred.sign_count > 0 && authInfo.signCount <= cred.sign_count) {
    await recordLoginEvent(c.env.DB, {
      userId: cred.user_id,
      email: cred.email,
      method: 'passkey',
      status: 'failure',
      failureReason: 'Sign counter regression (possible cloned passkey)',
      ipAddress: ip,
      userAgent: c.req.header('User-Agent') || 'unknown',
    });
    return c.json({ error: 'Passkey sign counter regression detected' }, 401);
  }

  const sigValid = await verifyWebAuthnSignature({
    publicKeySpkiBase64Url: cred.public_key_spki,
    algorithm: cred.algorithm,
    authenticatorData: authDataBytes,
    clientDataJsonBytes: clientDataBytes,
    signatureBytes,
  });

  if (!sigValid) {
    await recordLoginEvent(c.env.DB, {
      userId: cred.user_id,
      email: cred.email,
      method: 'passkey',
      status: 'failure',
      failureReason: 'Invalid cryptographic assertion signature',
      ipAddress: ip,
      userAgent: c.req.header('User-Agent') || 'unknown',
    });
    return c.json({ error: 'Passkey signature verification failed' }, 401);
  }

  // Atomically consume the challenge so concurrent replay requests cannot both succeed
  const now = new Date().toISOString();
  const consumeResult = await c.env.DB.prepare(
    `UPDATE webauthn_challenges
     SET consumed_at = ?
     WHERE id = ? AND challenge = ? AND flow_type = 'authentication' AND consumed_at IS NULL AND expires_at > ?`
  )
    .bind(now, challengeRow.id, clientJson.challenge, now)
    .run();

  if ((consumeResult.meta?.changes ?? 0) !== 1) {
    return c.json({ error: 'Expired or already used WebAuthn login challenge' }, 400);
  }

  // Enforce atomic sign-counter monotonicity across concurrent authentication flows using the same credential
  const credUpdate = await c.env.DB.prepare(
    `UPDATE webauthn_credentials
     SET sign_count = CASE WHEN sign_count > ? THEN sign_count ELSE ? END, last_used_at = ?
     WHERE id = ? AND (sign_count < ? OR (sign_count = 0 AND ? = 0))`
  )
    .bind(authInfo.signCount, authInfo.signCount, now, cred.id, authInfo.signCount, authInfo.signCount)
    .run();

  if ((credUpdate.meta?.changes ?? 0) !== 1) {
    await recordLoginEvent(c.env.DB, {
      userId: cred.user_id,
      email: cred.email,
      method: 'passkey',
      status: 'failure',
      failureReason: 'Concurrent or regressed passkey sign counter detected',
      ipAddress: ip,
      userAgent: c.req.header('User-Agent') || 'unknown',
    });
    return c.json({ error: 'Passkey sign counter regression detected' }, 401);
  }

  return completeSignIn(c, {
    user: {
      id: cred.user_id,
      email: cred.email,
      full_name: cred.full_name,
      mfa_enabled: cred.mfa_enabled,
      email_verified: cred.email_verified,
    },
    authMethod: 'passkey',
    bypassMfa: authInfo.userVerified,
  });
});

authRoutes.delete('/api/auth/passkeys/:id', authMiddleware(), requireVerifiedEmail('sensitive'), async (c) => {
  const auth = c.get('auth');
  const id = c.req.param('id');
  const res = await c.env.DB.prepare(`DELETE FROM webauthn_credentials WHERE id = ? AND user_id = ?`)
    .bind(id, auth.userId)
    .run();
  if ((res.meta?.changes ?? 0) === 0) {
    return c.json({ error: 'Passkey not found' }, 404);
  }
  return c.json({ success: true });
});

// ---------------------------------------------------------------------------
// Identity Domain A: Social Login (Google, GitHub, Microsoft — SSO Identity ONLY)
// ---------------------------------------------------------------------------
function getSsoProviderCredentials(env: WorkerEnv, provider: 'google' | 'github' | 'microsoft') {
  const proc = typeof process !== 'undefined' ? process.env : undefined;
  if (provider === 'google') {
    return {
      clientId: env.AUTH_GOOGLE_CLIENT_ID || proc?.AUTH_GOOGLE_CLIENT_ID,
      clientSecret: env.AUTH_GOOGLE_CLIENT_SECRET || proc?.AUTH_GOOGLE_CLIENT_SECRET,
      redirectUriEnv: env.AUTH_GOOGLE_REDIRECT_URI || proc?.AUTH_GOOGLE_REDIRECT_URI,
      authUrl: 'https://accounts.google.com/o/oauth2/v2/auth',
      tokenUrl: 'https://oauth2.googleapis.com/token',
      scopes: 'openid email profile',
    };
  }
  if (provider === 'github') {
    return {
      clientId: env.AUTH_GITHUB_CLIENT_ID || proc?.AUTH_GITHUB_CLIENT_ID,
      clientSecret: env.AUTH_GITHUB_CLIENT_SECRET || proc?.AUTH_GITHUB_CLIENT_SECRET,
      redirectUriEnv: env.AUTH_GITHUB_REDIRECT_URI || proc?.AUTH_GITHUB_REDIRECT_URI,
      authUrl: 'https://github.com/login/oauth/authorize',
      tokenUrl: 'https://github.com/login/oauth/access_token',
      scopes: 'read:user user:email',
    };
  }
  return {
    clientId: env.AUTH_MICROSOFT_CLIENT_ID || proc?.AUTH_MICROSOFT_CLIENT_ID,
    clientSecret: env.AUTH_MICROSOFT_CLIENT_SECRET || proc?.AUTH_MICROSOFT_CLIENT_SECRET,
    redirectUriEnv: env.AUTH_MICROSOFT_REDIRECT_URI || proc?.AUTH_MICROSOFT_REDIRECT_URI,
    authUrl: 'https://login.microsoftonline.com/common/oauth2/v2.0/authorize',
    tokenUrl: 'https://login.microsoftonline.com/common/oauth2/v2.0/token',
    scopes: 'openid email profile User.Read',
  };
}

function parseStrictCallbackUrl(raw: string, requireHttps: boolean, label: string): URL {
  const trimmed = raw.trim();
  if (!trimmed || /[\s\\\x00-\x1f\x7f]/.test(trimmed)) {
    throw new Error(`Invalid ${label}`);
  }
  let parsed: URL;
  try {
    parsed = new URL(trimmed);
  } catch {
    throw new Error(`Invalid ${label}`);
  }
  if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
    throw new Error(`${label} must use HTTP or HTTPS`);
  }
  if (parsed.username || parsed.password || !isValidHostHeaderValue(parsed.host)) {
    throw new Error(`Invalid ${label}`);
  }
  if (requireHttps && parsed.protocol !== 'https:') {
    throw new Error(`${label} must use HTTPS in production`);
  }
  return parsed;
}

function resolveSsoRedirectUri(
  c: { env: WorkerEnv; req: { url: string; raw?: Request; header: (name: string) => string | undefined } },
  provider: 'google' | 'github' | 'microsoft',
  explicitRedirectUri?: string
): {
  redirectUri: string | null;
  source: 'explicit' | 'env' | 'dynamic' | 'unconfigured';
  baseResolution: { ok: true; origin: string } | { ok: false; error: string };
} {
  const creds = getSsoProviderCredentials(c.env, provider);
  const prod = isProductionRuntime(c.env);
  const envVarName = `AUTH_${provider.toUpperCase()}_REDIRECT_URI`;
  const envRedirectRaw = (creds.redirectUriEnv || '').trim();
  const parsedEnv = envRedirectRaw ? parseStrictCallbackUrl(envRedirectRaw, prod, envVarName) : null;
  const baseResolution = tryResolveCanonicalAppBaseUrl(c, { requireInProduction: true });

  if (explicitRedirectUri) {
    const parsedExplicit = parseStrictCallbackUrl(explicitRedirectUri, prod, 'OAuth redirectUri');
    const defaultPath = `/api/auth/oauth/${provider}/callback`;
    const validPath =
      parsedExplicit.pathname === defaultPath ||
      parsedExplicit.pathname === `${defaultPath}/` ||
      Boolean(parsedEnv && parsedExplicit.pathname === parsedEnv.pathname);
    if (!validPath) {
      throw new Error('Untrusted OAuth redirectUri');
    }

    const matchesEnvOrigin = Boolean(parsedEnv && parsedExplicit.origin === parsedEnv.origin);
    const trustedOrigin = isTrustedAppOrigin(parsedExplicit.origin, c);
    let devRequestOriginMatch = false;
    if (!prod) {
      try {
        const reqOrigin = new URL(c.req.url).origin;
        devRequestOriginMatch =
          parsedExplicit.origin === reqOrigin &&
          (getAllowedHosts(c.env).length === 0 || isHostAllowed(parsedExplicit.host, c.env));
      } catch {
        devRequestOriginMatch = false;
      }
    }

    if (!matchesEnvOrigin && !trustedOrigin && !devRequestOriginMatch) {
      throw new Error('Untrusted OAuth redirectUri');
    }

    return {
      redirectUri: parsedExplicit.toString(),
      source: 'explicit',
      baseResolution,
    };
  }

  if (parsedEnv) {
    return {
      redirectUri: parsedEnv.toString(),
      source: 'env',
      baseResolution,
    };
  }

  if (baseResolution.ok) {
    return {
      redirectUri: `${baseResolution.origin}/api/auth/oauth/${provider}/callback`,
      source: 'dynamic',
      baseResolution,
    };
  }

  return {
    redirectUri: null,
    source: 'unconfigured',
    baseResolution,
  };
}

authRoutes.get('/api/auth/oauth/providers', (c) => {
  const baseResolution = tryResolveCanonicalAppBaseUrl(c, { requireInProduction: true });
  const providers = (['google', 'github', 'microsoft'] as const).map((p) => {
    const cfg = getSsoProviderCredentials(c.env, p);
    let redirectUri: string | null = null;
    let redirectUriOverridden = false;
    try {
      const resolved = resolveSsoRedirectUri(c, p);
      redirectUri = resolved.redirectUri;
      redirectUriOverridden = resolved.source === 'env';
    } catch {
      redirectUri = baseResolution.ok ? `${baseResolution.origin}/api/auth/oauth/${p}/callback` : null;
    }
    return {
      provider: p,
      configured: Boolean(cfg.clientId && cfg.clientSecret),
      redirectUri,
      redirectUriOverridden,
    };
  });
  return c.json({
    providers,
    emailDeliveryConfigured: isEmailDeliveryConfigured(c.env),
    appUrlConfigured: baseResolution.ok,
  });
});

authRoutes.get('/api/auth/oauth/pending-org-select', async (c) => {
  const rawToken = getOrgSelectCookie(c);
  if (!rawToken || !c.env.APP_KV) {
    return c.json({ pending: false });
  }
  const raw = await c.env.APP_KV.get(`org_select:${sha256Hex(rawToken)}`);
  if (!raw) {
    clearOrgSelectCookie(c);
    return c.json({ pending: false });
  }
  let challenge: { userId?: string };
  try {
    challenge = JSON.parse(raw) as { userId?: string };
  } catch {
    clearOrgSelectCookie(c);
    return c.json({ pending: false });
  }
  if (!challenge.userId) {
    clearOrgSelectCookie(c);
    return c.json({ pending: false });
  }
  const memberships = await getUserMemberships(c.env.DB, challenge.userId);
  if (memberships.length <= 1) {
    clearOrgSelectCookie(c);
    return c.json({ pending: false });
  }
  return c.json({
    pending: true,
    orgSelectionToken: rawToken,
    organizations: memberships.map((m) => ({
      organizationId: m.organization_id,
      organizationName: m.org_name,
      organizationSlug: m.org_slug,
      role: m.role,
    })),
  });
});

authRoutes.get('/api/auth/oauth/linked', authMiddleware(), async (c) => {
  const auth = c.get('auth');
  const rows = await c.env.DB.prepare(
    `SELECT id, provider, email, display_name, created_at FROM user_oauth_accounts WHERE user_id = ? ORDER BY created_at DESC`
  )
    .bind(auth.userId)
    .all<Record<string, unknown>>();
  return c.json({ linkedAccounts: rows.results });
});

authRoutes.delete('/api/auth/oauth/linked/:id', authMiddleware(), requireVerifiedEmail('sensitive'), async (c) => {
  const auth = c.get('auth');
  const id = c.req.param('id');

  const existing = await c.env.DB.prepare(
    `SELECT id FROM user_oauth_accounts WHERE id = ? AND user_id = ?`
  )
    .bind(id, auth.userId)
    .first<{ id: string }>();
  if (!existing) {
    return c.json({ error: 'Linked SSO account not found' }, 404);
  }

  const [userRow, passkeyCountRow, oauthCountRow] = await Promise.all([
    c.env.DB.prepare(`SELECT password_updated_at FROM users WHERE id = ?`)
      .bind(auth.userId)
      .first<{ password_updated_at: string | null }>(),
    c.env.DB.prepare(`SELECT COUNT(*) AS cnt FROM webauthn_credentials WHERE user_id = ?`)
      .bind(auth.userId)
      .first<{ cnt: number }>(),
    c.env.DB.prepare(`SELECT COUNT(*) AS cnt FROM user_oauth_accounts WHERE user_id = ?`)
      .bind(auth.userId)
      .first<{ cnt: number }>(),
  ]);

  const hasPassword = Boolean(userRow?.password_updated_at);
  const passkeyCount = Number(passkeyCountRow?.cnt ?? 0);
  const oauthCount = Number(oauthCountRow?.cnt ?? 0);

  if (!hasPassword && passkeyCount === 0 && oauthCount <= 1) {
    return c.json(
      { error: 'Cannot unlink your last sign-in method without a password or passkey configured.' },
      400
    );
  }

  await c.env.DB.prepare(`DELETE FROM user_oauth_accounts WHERE id = ? AND user_id = ?`)
    .bind(id, auth.userId)
    .run();
  return c.json({ success: true });
});

const oauthStartSchema = z
  .object({
    returnTo: z.string().max(1024).optional(),
    appOrigin: z.string().max(512).optional(),
    redirectUri: z.string().max(1024).optional(),
    responseMode: z.enum(['popup', 'redirect']).optional(),
  })
  .optional();

authRoutes.post('/api/auth/oauth/:provider/start', async (c) => {
  const ip = getClientIp(c);
  const rl = await checkRateLimit(c.env, `oauth_start:${ip}`, 20, 300);
  if (rl.unavailable) {
    return c.json({ error: 'Rate limiting service is temporarily unavailable.' }, 503);
  }
  if (!rl.allowed) {
    return c.json({ error: 'Too many SSO authentication requests. Try again later.' }, 429);
  }
  const parsedProv = SSO_PROVIDER_ENUM.safeParse(c.req.param('provider'));
  if (!parsedProv.success) {
    return c.json({ error: 'Unsupported OAuth provider' }, 400);
  }
  const provider = parsedProv.data;
  const creds = getSsoProviderCredentials(c.env, provider);

  const rawBody = await c.req.json().catch(() => undefined);
  const parsedBody = oauthStartSchema.safeParse(rawBody);
  if (!parsedBody.success) {
    return c.json({ error: 'Invalid OAuth initiation parameters' }, 400);
  }

  let resolvedRedirect: ReturnType<typeof resolveSsoRedirectUri>;
  try {
    resolvedRedirect = resolveSsoRedirectUri(c, provider, parsedBody.data?.redirectUri);
  } catch (err) {
    return c.json({ error: err instanceof Error ? err.message : 'Invalid OAuth redirectUri' }, 400);
  }

  const { redirectUri, baseResolution } = resolvedRedirect;

  if (!creds.clientId || !creds.clientSecret) {
    const envPrefix = `AUTH_${provider.toUpperCase()}`;
    return c.json(
      {
        error: `${provider} SSO is not configured. Set ${envPrefix}_CLIENT_ID and ${envPrefix}_CLIENT_SECRET.`,
        configured: false,
        redirectUri,
      },
      400
    );
  }

  if (!redirectUri) {
    return c.json(
      {
        error: 'Canonical APP_URL or ALLOWED_HOSTS must be configured before starting OAuth single sign-on.',
        code: 'APP_URL_REQUIRED',
      },
      503
    );
  }

  const callbackOrigin = new URL(redirectUri).origin;

  let validatedAppOrigin: string | null = null;
  if (parsedBody.data?.appOrigin) {
    const parsedAppOrigin = parseStrictHttpOrigin(parsedBody.data.appOrigin);
    if (!isTrustedAppOrigin(parsedBody.data.appOrigin, c) && parsedAppOrigin !== callbackOrigin) {
      return c.json({ error: 'Untrusted application origin for OAuth redirect' }, 400);
    }
    validatedAppOrigin = parsedAppOrigin;
  } else {
    const originHeader = c.req.header('Origin');
    if (originHeader && isTrustedAppOrigin(originHeader, c)) {
      validatedAppOrigin = parseStrictHttpOrigin(originHeader);
    } else {
      const referer = c.req.header('Referer');
      if (referer) {
        const refOrigin = parseStrictHttpOrigin(referer);
        if (refOrigin && isTrustedAppOrigin(refOrigin, c)) {
          validatedAppOrigin = refOrigin;
        }
      }
    }
  }

  const resolvedAppOrigin = validatedAppOrigin ?? (baseResolution.ok ? baseResolution.origin : callbackOrigin);
  const safeReturnTo = sanitizeOAuthReturnTo(parsedBody.data?.returnTo, resolvedAppOrigin);

  const state = generateSecureToken(24);
  const stateHash = sha256Hex(state);
  const pkce = await generatePkcePair();
  const encVerifier = await encryptSecret(pkce.codeVerifier, getEncryptionKey(c.env), c.env.ENCRYPTION_KEY_VERSION || 'v1');
  const now = new Date();
  const expiresAt = new Date(now.getTime() + 10 * 60 * 1000).toISOString();

  await c.env.DB.prepare(
    `INSERT INTO user_oauth_states (
      id, provider, mode, state_hash, code_verifier_encrypted, code_verifier_iv,
      redirect_uri, expires_at, created_at
    ) VALUES (?, ?, 'login', ?, ?, ?, ?, ?, ?)`
  )
    .bind(generateUuid(), provider, stateHash, encVerifier.ciphertext, encVerifier.iv, redirectUri, expiresAt, now.toISOString())
    .run();

  let pollToken: string | undefined;
  let pollTokenHash: string | undefined;
  if (c.env.APP_KV) {
    pollToken = generateSecureToken(24);
    pollTokenHash = sha256Hex(pollToken);
    const txMetadata: StoredOAuthTransaction = {
      provider,
      appOrigin: resolvedAppOrigin,
      returnTo: safeReturnTo,
      responseMode: parsedBody.data?.responseMode,
      pollTokenHash,
    };
    await putKvWithValidatedTtl(
      c.env.APP_KV,
      `oauth_tx:${stateHash}`,
      JSON.stringify(txMetadata),
      600,
      'auth sso oauth_tx metadata'
    );
    await putKvWithValidatedTtl(
      c.env.APP_KV,
      `oauth_poll:${pollTokenHash}`,
      JSON.stringify({ status: 'pending', provider }),
      600,
      'auth sso oauth_poll pending'
    );
  }

  const params = new URLSearchParams({
    client_id: creds.clientId,
    redirect_uri: redirectUri,
    response_type: 'code',
    scope: creds.scopes,
    state,
    code_challenge: pkce.codeChallenge,
    code_challenge_method: 'S256',
  });

  return c.json({
    url: `${creds.authUrl}?${params.toString()}`,
    redirectUri,
    appOrigin: resolvedAppOrigin,
    callbackOrigin,
    returnTo: safeReturnTo,
    pollToken,
  });
});

type StoredOAuthExchangeTicket =
  | {
      kind: 'session';
      sessionId: string;
      rawTokenEncrypted: string;
      rawTokenIv: string;
      expiresAt: string;
      csrfToken: string;
      mfaRequired: boolean;
      user: ReturnType<typeof buildClientUserPayload>;
    }
  | {
      kind: 'org_select';
      orgSelectionTokenEncrypted: string;
      orgSelectionTokenIv: string;
      organizations: Array<{
        organizationId: string;
        organizationName: string;
        organizationSlug: string;
        role: Role;
      }>;
    };

const inflightOAuthExchanges = new Set<string>();

async function consumeOAuthExchangeTicket(
  c: Context<{ Bindings: WorkerEnv; Variables: AppVariables }>,
  exchangeCode: string
): Promise<
  | { ok: true; body: Record<string, unknown> }
  | { ok: false; status: 404 | 409 | 410 | 503; error: string; alreadyExchanged?: boolean }
> {
  if (!c.env.APP_KV) {
    return { ok: false, status: 503, error: 'Session exchange store unavailable.' };
  }
  const exchangeHash = sha256Hex(exchangeCode);
  if (inflightOAuthExchanges.has(exchangeHash)) {
    return { ok: false, status: 409, error: 'OAuth handoff is already being processed.', alreadyExchanged: true };
  }
  inflightOAuthExchanges.add(exchangeHash);
  try {
    const key = `oauth_exchange:${exchangeHash}`;
    const raw = await c.env.APP_KV.get(key).catch(() => null);
    if (!raw) {
      return { ok: false, status: 410, error: 'OAuth handoff code expired or already used.', alreadyExchanged: true };
    }
    await c.env.APP_KV.delete(key).catch(() => undefined);

    let ticket: StoredOAuthExchangeTicket;
    try {
      ticket = JSON.parse(raw) as StoredOAuthExchangeTicket;
    } catch {
      return { ok: false, status: 410, error: 'Invalid OAuth handoff payload.' };
    }

    if (ticket.kind === 'org_select') {
      const orgSelectionToken = await decryptSecretWithEnv(
        ticket.orgSelectionTokenEncrypted,
        ticket.orgSelectionTokenIv,
        c.env
      );
      setOrgSelectCookie(c, orgSelectionToken, 300);
      return {
        ok: true,
        body: {
          kind: 'org_select',
          orgSelectionToken,
          organizations: ticket.organizations,
        },
      };
    }

    const sessionRow = await c.env.DB.prepare(
      `SELECT id, revoked_at, expires_at FROM sessions WHERE id = ?`
    )
      .bind(ticket.sessionId)
      .first<{ id: string; revoked_at: string | null; expires_at: string }>();

    if (!sessionRow || sessionRow.revoked_at || new Date(sessionRow.expires_at).getTime() <= Date.now()) {
      return { ok: false, status: 410, error: 'Session expired or revoked.' };
    }

    const rawToken = await decryptSecretWithEnv(ticket.rawTokenEncrypted, ticket.rawTokenIv, c.env);
    setSessionCookie(c, rawToken, ticket.expiresAt);
    return {
      ok: true,
      body: {
        kind: 'session',
        mfaRequired: ticket.mfaRequired,
        csrfToken: ticket.csrfToken,
        user: ticket.user,
      },
    };
  } finally {
    inflightOAuthExchanges.delete(exchangeHash);
  }
}

const oauthPollSchema = z.object({
  pollToken: z.string().min(16).max(256),
});

const oauthExchangeSchema = z.object({
  exchangeCode: z.string().min(16).max(256),
});

authRoutes.post('/api/auth/oauth/same-window', async (c) => {
  const rawBody = await c.req.json().catch(() => undefined);
  const parsed = oauthPollSchema.safeParse(rawBody);
  if (!parsed.success || !c.env.APP_KV) {
    return c.json({ ok: false }, 400);
  }
  const pollKey = `oauth_poll:${sha256Hex(parsed.data.pollToken)}`;
  const raw = await c.env.APP_KV.get(pollKey).catch(() => null);
  if (!raw) {
    return c.json({ ok: false }, 404);
  }
  try {
    const current = JSON.parse(raw) as { status?: string; provider?: string };
    if (current.status === 'pending') {
      await putKvWithValidatedTtl(
        c.env.APP_KV,
        pollKey,
        JSON.stringify({ ...current, status: 'redirect' }),
        600,
        'auth sso oauth_poll redirect'
      );
    }
  } catch {
    return c.json({ ok: false }, 400);
  }
  return c.json({ ok: true });
});

authRoutes.post('/api/auth/oauth/exchange-session', async (c) => {
  const ip = getClientIp(c);
  const rl = await checkRateLimit(c.env, `oauth_exchange:${ip}`, 60, 300);
  if (rl.unavailable) {
    return c.json({ error: 'Rate limiting service is temporarily unavailable.' }, 503);
  }
  if (!rl.allowed) {
    return c.json({ error: 'Too many OAuth exchange requests.' }, 429);
  }

  const rawBody = await c.req.json().catch(() => undefined);
  const parsed = oauthExchangeSchema.safeParse(rawBody);
  if (!parsed.success) {
    return c.json({ error: 'Invalid exchange code' }, 400);
  }

  const result = await consumeOAuthExchangeTicket(c, parsed.data.exchangeCode);
  if (!result.ok) {
    return c.json(
      { error: result.error, alreadyExchanged: result.alreadyExchanged ?? false },
      result.status
    );
  }
  return c.json(result.body);
});

authRoutes.post('/api/auth/oauth/poll', async (c) => {
  const ip = getClientIp(c);
  const rl = await checkRateLimit(c.env, `oauth_poll:${ip}`, 360, 300);
  if (rl.unavailable) {
    return c.json({ error: 'Rate limiting service is temporarily unavailable.' }, 503);
  }
  if (!rl.allowed) {
    return c.json({ error: 'Too many OAuth polling requests.' }, 429);
  }

  if (!c.env.APP_KV) {
    return c.json({ status: 'expired' });
  }

  const rawBody = await c.req.json().catch(() => undefined);
  const parsed = oauthPollSchema.safeParse(rawBody);
  if (!parsed.success) {
    return c.json({ error: 'Invalid poll token' }, 400);
  }

  const pollKey = `oauth_poll:${sha256Hex(parsed.data.pollToken)}`;
  const raw = await c.env.APP_KV.get(pollKey).catch(() => null);
  if (!raw) {
    return c.json({ status: 'expired' });
  }

  let pollState: { status?: string; exchangeCode?: string; error?: string };
  try {
    pollState = JSON.parse(raw) as { status?: string; exchangeCode?: string; error?: string };
  } catch {
    return c.json({ status: 'expired' });
  }

  if (pollState.status === 'pending' || pollState.status === 'redirect') {
    return c.json({ status: 'pending' });
  }

  if (pollState.status === 'error') {
    await c.env.APP_KV.delete(pollKey).catch(() => undefined);
    return c.json({ status: 'error', error: pollState.error || 'Single sign-on failed' });
  }

  if (pollState.status === 'completed' && pollState.exchangeCode) {
    await c.env.APP_KV.delete(pollKey).catch(() => undefined);
    const exchanged = await consumeOAuthExchangeTicket(c, pollState.exchangeCode);
    if (!exchanged.ok) {
      return c.json({ status: exchanged.alreadyExchanged ? 'already_exchanged' : 'expired' });
    }
    return c.json({
      status: 'completed',
      ...exchanged.body,
    });
  }

  return c.json({ status: 'pending' });
});

async function handleSsoCallback(c: Context<{ Bindings: WorkerEnv; Variables: AppVariables }>) {
  const parsedProv = SSO_PROVIDER_ENUM.safeParse(c.req.param('provider'));
  const code = c.req.query('code');
  const state = c.req.query('state');
  const errorDesc = c.req.query('error_description') || c.req.query('error');

  let consumedTx: StoredOAuthTransaction | null = null;
  let effectiveResponseMode: 'popup' | 'redirect' | undefined;
  if (parsedProv.success && state && c.env.APP_KV) {
    const txKey = `oauth_tx:${sha256Hex(state)}`;
    const rawTx = await c.env.APP_KV.get(txKey).catch(() => null);
    await c.env.APP_KV.delete(txKey).catch(() => undefined);
    if (rawTx) {
      try {
        const parsedTx = JSON.parse(rawTx) as StoredOAuthTransaction;
        if (parsedTx.provider === parsedProv.data) {
          consumedTx = parsedTx;
          effectiveResponseMode = parsedTx.responseMode;
          if (parsedTx.pollTokenHash) {
            const pollRaw = await c.env.APP_KV.get(`oauth_poll:${parsedTx.pollTokenHash}`).catch(() => null);
            if (pollRaw) {
              try {
                const pollJson = JSON.parse(pollRaw) as { status?: string };
                if (pollJson.status === 'redirect') {
                  effectiveResponseMode = 'redirect';
                }
              } catch {
                // ignore malformed poll record
              }
            }
          }
        }
      } catch {
        consumedTx = null;
      }
    }
  }

  const destination = resolveOAuthAppDestination(c, consumedTx);
  const isPopupMode = effectiveResponseMode === 'popup';

  const recordPollError = async (errMessage: string) => {
    if (!consumedTx?.pollTokenHash || !c.env.APP_KV) return;
    await putKvWithValidatedTtl(
      c.env.APP_KV,
      `oauth_poll:${consumedTx.pollTokenHash}`,
      JSON.stringify({ status: 'error', error: errMessage }),
      120,
      'auth sso oauth_poll error'
    ).catch(() => undefined);
  };

  const issueExchangeTicket = async (ticket: StoredOAuthExchangeTicket): Promise<string | undefined> => {
    if (!c.env.APP_KV) return undefined;
    const exchangeCode = generateSecureToken(24);
    await putKvWithValidatedTtl(
      c.env.APP_KV,
      `oauth_exchange:${sha256Hex(exchangeCode)}`,
      JSON.stringify(ticket),
      120,
      'auth sso oauth_exchange ticket'
    );
    if (consumedTx?.pollTokenHash) {
      await putKvWithValidatedTtl(
        c.env.APP_KV,
        `oauth_poll:${consumedTx.pollTokenHash}`,
        JSON.stringify({ status: 'completed', exchangeCode }),
        120,
        'auth sso oauth_poll completed'
      );
    }
    return exchangeCode;
  };

  const escapeHtmlAttr = (val: string) =>
    val.replace(/[<>&"']/g, (ch) => ({ '<': '&lt;', '>': '&gt;', '&': '&amp;', '"': '&quot;', "'": '&#39;' }[ch] || ch));
  const safeJsonInline = (val: unknown) =>
    JSON.stringify(val)
      .replace(/</g, '\\u003c')
      .replace(/>/g, '\\u003e')
      .replace(/&/g, '\\u0026');

  const renderSsoPopup = (
    payload: Record<string, unknown>,
    message: string,
    ok: boolean,
    opts?: { redirectTo?: string }
  ) => {
    const safeMsg = escapeHtmlAttr(message);
    const errorReturnUrl = destination.buildAppUrl(
      `/login?sso_error=${encodeURIComponent(message.slice(0, 180))}`
    );
    const redirectTarget = opts?.redirectTo || (ok ? destination.destinationUrl : errorReturnUrl);
    const safeHref = escapeHtmlAttr(redirectTarget);
    const jsonPayload = safeJsonInline(payload);
    const jsonTargetOrigin = safeJsonInline(destination.appOrigin);
    const jsonRedirectTarget = safeJsonInline(redirectTarget);
    const jsonIsPopupMode = safeJsonInline(isPopupMode);
    const nonce = generateSecureToken(16);
    setNoncedHtmlSecurityHeaders(c, nonce);
    return c.html(`<!doctype html>
<html>
  <head>
    <meta charset="utf-8" />
    <title>ClareOS Sign-In</title>
    <style nonce="${nonce}">
      body{font-family:system-ui,-apple-system,sans-serif;padding:32px;background:#0f172a;color:#f8fafc;line-height:1.5;}
      .card{max-width:440px;margin:24px auto;padding:24px;border-radius:14px;border:1px solid #1e293b;background:#1e293b66;}
      h2{margin:0 0 8px;font-size:18px;}
      p{margin:0 0 18px;color:#cbd5e1;font-size:14px;}
      .btn{display:inline-block;padding:10px 16px;border-radius:8px;background:#ea580c;color:#fff;text-decoration:none;font-size:13px;font-weight:600;border:none;cursor:pointer;}
    </style>
  </head>
  <body>
    <div class="card">
      <h2>${ok ? 'Sign-In Verified' : 'Sign-In Failed'}</h2>
      <p id="sso-status-msg">${safeMsg}</p>
      <a id="sso-continue-link" class="btn" href="${safeHref}">${ok ? 'Continue to ClareOS' : 'Return to ClareOS'}</a>
    </div>
    <script nonce="${nonce}">
      (function () {
        var payload = ${jsonPayload};
        var targetOrigin = ${jsonTargetOrigin} || window.location.origin;
        var destinationUrl = ${jsonRedirectTarget};
        var isPopupMode = ${jsonIsPopupMode};
        var navigated = false;
        function navigateToApp() {
          if (navigated) return;
          navigated = true;
          window.location.replace(destinationUrl);
        }
        function tryClosePopup() {
          try { window.close(); } catch (e) {}
        }
        var hasOpener = false;
        try {
          hasOpener = Boolean(window.opener && !window.opener.closed);
        } catch (e) {
          hasOpener = false;
        }
        if (hasOpener) {
          try {
            window.opener.postMessage(payload, targetOrigin);
          } catch (e) {
            if (!isPopupMode) {
              navigateToApp();
              return;
            }
          }
          setTimeout(tryClosePopup, 120);
          setTimeout(function () {
            try {
              if (!window.closed) {
                tryClosePopup();
                if (!isPopupMode) {
                  navigateToApp();
                }
              }
            } catch (e) {
              if (!isPopupMode) {
                navigateToApp();
              }
            }
          }, 1400);
        } else if (isPopupMode) {
          tryClosePopup();
          setTimeout(tryClosePopup, 200);
          setTimeout(function () {
            try {
              if (!window.closed) {
                var msgEl = typeof document !== 'undefined' && document.getElementById('sso-status-msg');
                var linkEl = typeof document !== 'undefined' && document.getElementById('sso-continue-link');
                if (msgEl) {
                  msgEl.textContent = ${ok ? "'Authentication complete — your main ClareOS window is signing in automatically. You may close this window.'" : "'Sign-in failed. You may close this window and try again in ClareOS.'"};
                }
                if (linkEl) {
                  linkEl.textContent = 'Close Window';
                  linkEl.setAttribute('href', '#');
                  linkEl.onclick = function (ev) { ev.preventDefault(); tryClosePopup(); };
                }
              }
            } catch (e) {}
          }, 500);
        } else {
          navigateToApp();
        }
      })();
    </script>
  </body>
</html>`);
  };

  if (!parsedProv.success) {
    await recordPollError('Unsupported OAuth provider.');
    return renderSsoPopup({ type: 'SSO_AUTH_ERROR', error: 'Unsupported provider' }, 'Unsupported OAuth provider.', false);
  }
  const provider = parsedProv.data;

  if (errorDesc) {
    if (state) {
      await c.env.DB.prepare(
        `UPDATE user_oauth_states SET consumed_at = ? WHERE state_hash = ? AND provider = ? AND consumed_at IS NULL`
      )
        .bind(new Date().toISOString(), sha256Hex(state), provider)
        .run()
        .catch(() => undefined);
    }
    await recordPollError(errorDesc);
    return renderSsoPopup({ type: 'SSO_AUTH_ERROR', error: errorDesc }, errorDesc, false);
  }
  if (!code || !state) {
    await recordPollError('Missing OAuth code or state.');
    return renderSsoPopup({ type: 'SSO_AUTH_ERROR', error: 'Missing code or state' }, 'Missing OAuth code or state.', false);
  }

  const nowIso = new Date().toISOString();
  const stateRow = await c.env.DB.prepare(
    `UPDATE user_oauth_states
     SET consumed_at = ?
     WHERE state_hash = ? AND provider = ? AND consumed_at IS NULL AND expires_at > ?
     RETURNING id, code_verifier_encrypted, code_verifier_iv, redirect_uri, expires_at`
  )
    .bind(nowIso, sha256Hex(state), provider, nowIso)
    .first<{
      id: string;
      code_verifier_encrypted: string;
      code_verifier_iv: string;
      redirect_uri: string;
      expires_at: string;
    }>();

  if (!stateRow) {
    await recordPollError('OAuth state is invalid or expired.');
    return renderSsoPopup({ type: 'SSO_AUTH_ERROR', error: 'Invalid or expired state' }, 'OAuth state is invalid or expired.', false);
  }

  const creds = getSsoProviderCredentials(c.env, provider);
  if (!creds.clientId || !creds.clientSecret) {
    await recordPollError('SSO credentials missing.');
    return renderSsoPopup({ type: 'SSO_AUTH_ERROR', error: 'Provider not configured' }, 'SSO credentials missing.', false);
  }

  const fetchImpl = c.env.fetchImpl || fetch;
  const codeVerifier = await decryptSecretWithEnv(stateRow.code_verifier_encrypted, stateRow.code_verifier_iv, c.env);

  try {
    const tokenRes = await fetchImpl(creds.tokenUrl, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/x-www-form-urlencoded',
        Accept: 'application/json',
      },
      body: new URLSearchParams({
        client_id: creds.clientId,
        client_secret: creds.clientSecret,
        code,
        redirect_uri: stateRow.redirect_uri,
        grant_type: 'authorization_code',
        code_verifier: codeVerifier,
      }).toString(),
    });
    const tokenJson = (await tokenRes.json()) as { access_token?: string; id_token?: string; error_description?: string };
    if (!tokenRes.ok || !tokenJson.access_token) {
      throw new Error(tokenJson.error_description || 'Token exchange failed');
    }

    let providerUserId = '';
    let email = '';
    let displayName = '';
    let providerEmailVerified = false;

    if (provider === 'google') {
      const profileRes = await fetchImpl('https://openidconnect.googleapis.com/v1/userinfo', {
        headers: { Authorization: `Bearer ${tokenJson.access_token}` },
      });
      const profile = (await profileRes.json()) as { sub: string; email?: string; email_verified?: boolean; name?: string };
      if (!profile.email_verified) {
        throw new Error('Google did not verify this email address.');
      }
      providerUserId = profile.sub;
      email = (profile.email || '').toLowerCase();
      displayName = profile.name || email.split('@')[0];
      providerEmailVerified = Boolean(profile.email_verified);
    } else if (provider === 'github') {
      const profileRes = await fetchImpl('https://api.github.com/user', {
        headers: { Authorization: `Bearer ${tokenJson.access_token}`, 'User-Agent': 'ClareOS-Auth' },
      });
      const profile = (await profileRes.json()) as { id: number; name?: string; login: string };
      providerUserId = String(profile.id);
      displayName = profile.name || profile.login;
      const emailsRes = await fetchImpl('https://api.github.com/user/emails', {
        headers: { Authorization: `Bearer ${tokenJson.access_token}`, 'User-Agent': 'ClareOS-Auth' },
      });
      if (emailsRes.ok) {
        const emails = (await emailsRes.json()) as Array<{ email: string; primary: boolean; verified: boolean }>;
        const verifiedPrimary = emails.find((e) => e.primary && e.verified) || emails.find((e) => e.verified);
        email = (verifiedPrimary?.email || '').toLowerCase();
        providerEmailVerified = Boolean(verifiedPrimary?.verified);
      }
    } else {
      const profileRes = await fetchImpl('https://graph.microsoft.com/v1.0/me', {
        headers: { Authorization: `Bearer ${tokenJson.access_token}` },
      });
      const profile = (await profileRes.json()) as { id: string; mail?: string; userPrincipalName?: string; displayName?: string };
      providerUserId = profile.id;
      const upn = profile.userPrincipalName && !profile.userPrincipalName.includes('#EXT#') ? profile.userPrincipalName : '';
      email = (profile.mail || upn || '').toLowerCase();
      displayName = profile.displayName || email.split('@')[0];
      if (tokenJson.id_token) {
        try {
          const idParts = tokenJson.id_token.split('.');
          if (idParts.length >= 2) {
            const claims = JSON.parse(new TextDecoder().decode(fromBase64Url(idParts[1]))) as {
              email?: string;
              xms_edov?: boolean | string;
              email_verified?: boolean;
            };
            const claimEmail = (claims.email || '').toLowerCase();
            if ((claims.xms_edov === true || claims.xms_edov === 'true' || claims.email_verified === true) && (!claimEmail || claimEmail === email)) {
              providerEmailVerified = true;
            }
          }
        } catch {
          providerEmailVerified = false;
        }
      }
    }

    if (!providerUserId || !email) {
      throw new Error('Identity provider did not return a verified email address.');
    }

    const now = new Date().toISOString();
    let linked = await c.env.DB.prepare(
      `SELECT user_id FROM user_oauth_accounts WHERE provider = ? AND provider_user_id = ?`
    )
      .bind(provider, providerUserId)
      .first<{ user_id: string }>();

    let user = linked
      ? await c.env.DB.prepare(`SELECT id, email, full_name, mfa_enabled, email_verified FROM users WHERE id = ?`)
          .bind(linked.user_id)
          .first<{ id: string; email: string; full_name: string; mfa_enabled: number; email_verified: number }>()
      : await c.env.DB.prepare(`SELECT id, email, full_name, mfa_enabled, email_verified FROM users WHERE email = ?`)
          .bind(email)
          .first<{ id: string; email: string; full_name: string; mfa_enabled: number; email_verified: number }>();

    if (!linked && user) {
      if (user.email_verified !== 1) {
        throw new Error('An unverified account with this email already exists. Verify your email and sign in with your password first.');
      }
      if (!providerEmailVerified) {
        throw new Error('Cannot auto-link SSO account without verified email ownership from the provider.');
      }
    }

    if (!user) {
      const userId = generateUuid();
      const orgId = generateUuid();
      const orgName = `${displayName}'s Workspace`;
      const orgSlug = `${slugify(orgName)}-${userId.slice(0, 6)}`;
      await c.env.DB.prepare(
        `INSERT INTO users (id, email, full_name, password_hash, email_verified, email_verified_at, last_login_at, created_at, updated_at)
         VALUES (?, ?, ?, ?, 1, ?, ?, ?, ?)`
      )
        .bind(userId, email, displayName, hashPasswordArgon2id(generateSecureToken(32)), now, now, now, now)
        .run();
      await c.env.DB.prepare(
        `INSERT INTO organizations (id, name, slug, owner_user_id, created_at, updated_at)
         VALUES (?, ?, ?, ?, ?, ?)`
      )
        .bind(orgId, orgName, orgSlug, userId, now, now)
        .run();
      await c.env.DB.prepare(
        `INSERT INTO organization_members (id, organization_id, user_id, role, custom_permissions_json, created_at, updated_at)
         VALUES (?, ?, ?, 'super_admin', '{}', ?, ?)`
      )
        .bind(generateUuid(), orgId, userId, now, now)
        .run();
      user = { id: userId, email, full_name: displayName, mfa_enabled: 0, email_verified: 1 };
    }

    if (!linked) {
      await c.env.DB.prepare(
        `INSERT OR IGNORE INTO user_oauth_accounts (id, user_id, provider, provider_user_id, email, display_name, created_at, updated_at)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?)`
      )
        .bind(generateUuid(), user.id, provider, providerUserId, email, displayName, now, now)
        .run();
    }

    // Complete session via cookie (or request org picker if multi-org)
    const memberships = await getUserMemberships(c.env.DB, user.id);
    if (memberships.length > 1) {
      const challengeToken = generateSecureToken(32);
      await putKvWithValidatedTtl(
        c.env.APP_KV,
        `org_select:${sha256Hex(challengeToken)}`,
        JSON.stringify({ userId: user.id, authMethod: `sso_${provider}` }),
        300,
        'auth sso org_select challenge'
      );
      setOrgSelectCookie(c, challengeToken, 300);

      const orgList = memberships.map((m) => ({
        organizationId: m.organization_id,
        organizationName: m.org_name,
        organizationSlug: m.org_slug,
        role: m.role,
      }));
      const encOrgTok = await encryptSecret(
        challengeToken,
        getEncryptionKey(c.env),
        c.env.ENCRYPTION_KEY_VERSION || 'v1'
      );
      const exchangeCode = await issueExchangeTicket({
        kind: 'org_select',
        orgSelectionTokenEncrypted: encOrgTok.ciphertext,
        orgSelectionTokenIv: encOrgTok.iv,
        organizations: orgList,
      });

      return renderSsoPopup(
        {
          type: 'SSO_ORG_SELECTION',
          exchangeCode,
          orgSelectionToken: challengeToken,
          organizations: orgList,
        },
        'Select your active organization in the ClareOS window.',
        true,
        { redirectTo: destination.buildAppUrl('/login?sso_org_select=1') }
      );
    }

    const membership = memberships[0];
    const mfaRequired = user.mfa_enabled === 1;
    const session = await createSessionForUser(c.env, {
      userId: user.id,
      organizationId: membership.organization_id,
      ipAddress: getClientIp(c),
      userAgent: c.req.header('User-Agent') || 'unknown',
      mfaVerified: !mfaRequired,
      authMethod: `sso_${provider}`,
    });
    setSessionCookie(c, session.rawToken, session.expiresAt);

    await recordLoginEvent(c.env.DB, {
      userId: user.id,
      organizationId: membership.organization_id,
      email: user.email,
      method: `sso_${provider}`,
      status: mfaRequired ? 'mfa_pending' : 'success',
      ipAddress: getClientIp(c),
      userAgent: c.req.header('User-Agent') || 'unknown',
    });

    const isCatalogCurator = !mfaRequired
      ? await resolveIsCatalogCurator(c.env, {
          userId: user.id,
          email: user.email,
          fullName: user.full_name,
          organizationId: membership.organization_id,
          organizationName: membership.org_name,
          organizationSlug: membership.org_slug,
          role: membership.role,
          customPermissions: {},
          permissions: [],
          mfaEnabled: mfaRequired,
          mfaVerified: !mfaRequired,
          emailVerified: user.email_verified === 1,
          sessionId: session.sessionId,
          csrfToken: session.csrfToken,
          agencyContext: null,
        })
      : false;

    const clientUser = buildClientUserPayload({
      id: user.id,
      email: user.email,
      fullName: user.full_name,
      membership,
      mfaEnabled: mfaRequired,
      mfaVerified: !mfaRequired,
      emailVerified: user.email_verified === 1,
      isCatalogCurator,
    });
    const encRawTok = await encryptSecret(
      session.rawToken,
      getEncryptionKey(c.env),
      c.env.ENCRYPTION_KEY_VERSION || 'v1'
    );
    const exchangeCode = await issueExchangeTicket({
      kind: 'session',
      sessionId: session.sessionId,
      rawTokenEncrypted: encRawTok.ciphertext,
      rawTokenIv: encRawTok.iv,
      expiresAt: session.expiresAt,
      csrfToken: session.csrfToken,
      mfaRequired,
      user: clientUser,
    });

    return renderSsoPopup(
      {
        type: 'SSO_AUTH_SUCCESS',
        exchangeCode,
        mfaRequired,
        csrfToken: session.csrfToken,
        user: clientUser,
      },
      'Signed in successfully. Returning to ClareOS...',
      true
    );
  } catch (err) {
    const msg = err instanceof Error ? err.message : 'OAuth verification failed';
    await recordPollError(msg);
    return renderSsoPopup({ type: 'SSO_AUTH_ERROR', error: msg }, msg, false);
  }
}

authRoutes.get('/api/auth/oauth/:provider/callback', handleSsoCallback);
authRoutes.get('/api/auth/oauth/:provider/callback/', handleSsoCallback);

// ---------------------------------------------------------------------------
// Team, Roles, Granular Permissions, & Invitations
// ---------------------------------------------------------------------------
authRoutes.get('/api/team/permissions-catalog', authMiddleware(), (c) => {
  return c.json({
    permissions: ALL_PERMISSIONS,
    roles: DEFAULT_ROLE_PERMISSIONS,
  });
});

authRoutes.get('/api/team/members', authMiddleware(), requirePermission('team.read'), async (c) => {
  const auth = c.get('auth');
  const rows = await c.env.DB.prepare(
    `SELECT m.id, m.user_id, m.role, m.custom_permissions_json, m.created_at, u.email, u.full_name, u.last_login_at, u.mfa_enabled, u.email_verified
     FROM organization_members m
     JOIN users u ON u.id = m.user_id
     WHERE m.organization_id = ?
     ORDER BY m.created_at ASC`
  )
    .bind(auth.organizationId)
    .all<{
      id: string;
      user_id: string;
      role: Role;
      custom_permissions_json: string | null;
      created_at: string;
      email: string;
      full_name: string;
      last_login_at: string | null;
      mfa_enabled: number;
      email_verified: number;
    }>();

  return c.json({
    members: rows.results.map((r) => {
      const customPermissions = parseCustomPermissions(r.custom_permissions_json);
      return {
        id: r.id,
        user_id: r.user_id,
        role: r.role,
        customPermissions,
        effectivePermissions: computeEffectivePermissions(r.role, customPermissions),
        created_at: r.created_at,
        email: r.email,
        full_name: r.full_name,
        last_login_at: r.last_login_at,
        mfa_enabled: r.mfa_enabled,
        email_verified: r.email_verified,
      };
    }),
  });
});

const addMemberSchema = z.object({
  email: z.string().email(),
  fullName: z.string().min(2).max(120),
  password: z.string().min(8).max(128),
  role: ROLE_ENUM,
  customPermissions: z.record(z.string(), z.boolean()).optional(),
});

authRoutes.post('/api/team/members', authMiddleware(), requireVerifiedEmail('delegation'), requirePermission('team.write'), async (c) => {
  const auth = c.get('auth');
  const body = await c.req.json().catch(() => null);
  const parsed = addMemberSchema.safeParse(body);
  if (!parsed.success) {
    return c.json({ error: 'Invalid member input', issues: parsed.error.flatten() }, 400);
  }

  if (parsed.data.role === 'super_admin' && auth.role !== 'super_admin') {
    return c.json({ error: 'Only Super Admins can assign the super_admin role' }, 403);
  }

  const sanitizedCustom = sanitizeCustomPermissionsInput(parsed.data.customPermissions);
  const unauthorizedGrants = findUnauthorizedPermissionGrants(auth, sanitizedCustom);
  if (unauthorizedGrants.length > 0) {
    return c.json(
      { error: `Cannot grant permissions beyond your own role: ${unauthorizedGrants.join(', ')}` },
      403
    );
  }

  const email = parsed.data.email.trim().toLowerCase();
  const now = new Date().toISOString();

  const existingUser = await c.env.DB.prepare(`SELECT id FROM users WHERE email = ?`)
    .bind(email)
    .first<{ id: string }>();

  if (existingUser) {
    return c.json(
      {
        error:
          'Unable to provision member directly because an account with this email already exists. Send a Team Invitation so the user can accept membership.',
      },
      409
    );
  }

  const newUserId = generateUuid();
  await c.env.DB.prepare(
    `INSERT INTO users (id, email, full_name, password_hash, created_at, updated_at)
     VALUES (?, ?, ?, ?, ?, ?)`
  )
    .bind(newUserId, email, parsed.data.fullName.trim(), hashPasswordArgon2id(parsed.data.password), now, now)
    .run();
  const user = { id: newUserId };

  const memberId = generateUuid();
  await c.env.DB.prepare(
    `INSERT INTO organization_members (id, organization_id, user_id, role, custom_permissions_json, invited_by, created_at, updated_at)
     VALUES (?, ?, ?, ?, ?, ?, ?, ?)`
  )
    .bind(
      memberId,
      auth.organizationId,
      user.id,
      parsed.data.role,
      JSON.stringify(sanitizedCustom),
      auth.userId,
      now,
      now
    )
    .run();

  const emailConfigured = isEmailDeliveryConfigured(c.env);
  let emailVerificationSent = false;
  if (emailConfigured) {
    let verifyRowId: string | null = null;
    try {
      const originRes = tryResolveCanonicalAppBaseUrl(c, { requireInProduction: true });
      if (!originRes.ok) {
        throw new Error(originRes.error);
      }
      const verifyToken = generateSecureToken(24);
      const verifyExpires = new Date(Date.now() + 24 * 60 * 60 * 1000).toISOString();
      verifyRowId = generateUuid();
      await c.env.DB.prepare(
        `INSERT INTO email_verifications (id, user_id, email, token_hash, expires_at, created_at)
         VALUES (?, ?, ?, ?, ?, ?)`
      )
        .bind(verifyRowId, user.id, email, sha256Hex(verifyToken), verifyExpires, now)
        .run();

      const verifyUrl = `${originRes.origin}/?verifyToken=${encodeURIComponent(verifyToken)}`;
      await sendTransactionalEmail(c.env, {
        to: email,
        subject: 'Verify your ClareOS email address',
        text: `Your ClareOS account was provisioned.\n\nVerify your email address using this link (expires in 24 hours):\n${verifyUrl}\n`,
        html: `<p>Your ClareOS account was provisioned.</p><p><a href="${verifyUrl.replace(/&/g, '&amp;')}">Verify your email address</a> (expires in 24 hours).</p>`,
      });
      emailVerificationSent = true;
    } catch {
      if (verifyRowId) {
        await c.env.DB.prepare(`DELETE FROM email_verifications WHERE id = ?`)
          .bind(verifyRowId)
          .run()
          .catch(() => undefined);
      }
    }
  }

  await recordAuditLog(c.env, {
    organizationId: auth.organizationId,
    actorUserId: auth.userId,
    action: 'team.member_added',
    resourceType: 'organization_member',
    resourceId: memberId,
    status: 'success',
    ipAddress: getClientIp(c),
    details: { email, role: parsed.data.role },
  });

  return c.json(
    {
      id: memberId,
      userId: user.id,
      email,
      role: parsed.data.role,
      emailVerificationSent,
    },
    201
  );
});

authRoutes.patch('/api/team/members/:id', authMiddleware(), requireVerifiedEmail('delegation'), requirePermission('team.write'), async (c) => {
  const auth = c.get('auth');
  const memberId = c.req.param('id');
  const body = await c.req.json().catch(() => null);
  const parsed = z
    .object({
      role: ROLE_ENUM.optional(),
      customPermissions: z.record(z.string(), z.boolean()).optional(),
    })
    .safeParse(body);
  if (!parsed.success || (!parsed.data.role && !parsed.data.customPermissions)) {
    return c.json({ error: 'Invalid role or customPermissions payload' }, 400);
  }

  if (parsed.data.role === 'super_admin' && auth.role !== 'super_admin') {
    return c.json({ error: 'Only Super Admins can assign super_admin' }, 403);
  }

  const target = await c.env.DB.prepare(
    `SELECT id, user_id, role, custom_permissions_json FROM organization_members WHERE id = ? AND organization_id = ?`
  )
    .bind(memberId, auth.organizationId)
    .first<{ id: string; user_id: string; role: Role; custom_permissions_json: string | null }>();

  if (!target) {
    return c.json({ error: 'Member not found' }, 404);
  }

  if (target.role === 'super_admin' && auth.role !== 'super_admin') {
    return c.json({ error: 'Only Super Admins can modify a Super Admin member' }, 403);
  }

  if (target.user_id === auth.userId) {
    if (parsed.data.role && parsed.data.role !== target.role) {
      return c.json({ error: 'You cannot change your own active session role' }, 400);
    }
    if (parsed.data.customPermissions) {
      return c.json({ error: 'You cannot modify your own custom permissions' }, 400);
    }
  }

  const sanitizedCustom = parsed.data.customPermissions
    ? sanitizeCustomPermissionsInput(parsed.data.customPermissions)
    : undefined;

  if (sanitizedCustom) {
    const unauthorizedGrants = findUnauthorizedPermissionGrants(auth, sanitizedCustom);
    if (unauthorizedGrants.length > 0) {
      return c.json(
        { error: `Cannot grant permissions beyond your own role: ${unauthorizedGrants.join(', ')}` },
        403
      );
    }
  }

  const now = new Date().toISOString();
  const nextRole = parsed.data.role || target.role;
  const nextCustom = sanitizedCustom
    ? JSON.stringify(sanitizedCustom)
    : target.custom_permissions_json || '{}';

  await c.env.DB.prepare(
    `UPDATE organization_members SET role = ?, custom_permissions_json = ?, updated_at = ? WHERE id = ? AND organization_id = ?`
  )
    .bind(nextRole, nextCustom, now, memberId, auth.organizationId)
    .run();

  // Revoke existing sessions and clear delegated client context for target user in this org when role or permissions change
  if (target.user_id !== auth.userId) {
    await c.env.DB.prepare(
      `UPDATE sessions SET revoked_at = ? WHERE user_id = ? AND organization_id = ? AND revoked_at IS NULL`
    )
      .bind(now, target.user_id, auth.organizationId)
      .run();
    await clearDelegatedSessionsForAgencyUser(c.env, auth.organizationId, target.user_id);
  }

  await recordAuditLog(c.env, {
    organizationId: auth.organizationId,
    actorUserId: auth.userId,
    action: 'team.role_updated',
    resourceType: 'organization_member',
    resourceId: memberId,
    status: 'success',
    ipAddress: getClientIp(c),
    details: { previousRole: target.role, newRole: nextRole },
  });

  return c.json({ success: true });
});

authRoutes.delete('/api/team/members/:id', authMiddleware(), requireVerifiedEmail('delegation'), requirePermission('team.write'), async (c) => {
  const auth = c.get('auth');
  const memberId = c.req.param('id');

  const target = await c.env.DB.prepare(
    `SELECT id, user_id, role FROM organization_members WHERE id = ? AND organization_id = ?`
  )
    .bind(memberId, auth.organizationId)
    .first<{ id: string; user_id: string; role: Role }>();

  if (!target) {
    return c.json({ error: 'Member not found' }, 404);
  }
  if (target.role === 'super_admin' && auth.role !== 'super_admin') {
    return c.json({ error: 'Only Super Admins can remove a Super Admin member' }, 403);
  }
  if (target.user_id === auth.userId) {
    return c.json({ error: 'Cannot remove yourself from your active organization' }, 400);
  }

  const now = new Date().toISOString();
  await c.env.DB.prepare(
    `UPDATE sessions SET revoked_at = ? WHERE user_id = ? AND organization_id = ? AND revoked_at IS NULL`
  )
    .bind(now, target.user_id, auth.organizationId)
    .run();

  await revokeAllAgencyAssignmentsForUser(c.env, auth.organizationId, target.user_id);

  await c.env.DB.prepare(`DELETE FROM organization_members WHERE id = ? AND organization_id = ?`)
    .bind(memberId, auth.organizationId)
    .run();

  await recordAuditLog(c.env, {
    organizationId: auth.organizationId,
    actorUserId: auth.userId,
    action: 'team.member_removed',
    resourceType: 'organization_member',
    resourceId: memberId,
    status: 'success',
    ipAddress: getClientIp(c),
  });

  return c.json({ success: true });
});

authRoutes.get('/api/team/invitations', authMiddleware(), requirePermission('team.read'), async (c) => {
  const auth = c.get('auth');
  const rows = await c.env.DB.prepare(
    `SELECT id, email, role, expires_at, accepted_at, created_at
     FROM organization_invitations
     WHERE organization_id = ?
     ORDER BY created_at DESC`
  )
    .bind(auth.organizationId)
    .all<Record<string, unknown>>();
  return c.json({ invitations: rows.results });
});

authRoutes.post('/api/team/invitations', authMiddleware(), requireVerifiedEmail('delegation'), requirePermission('team.write'), async (c) => {
  const auth = c.get('auth');
  const body = await c.req.json().catch(() => null);
  const parsed = z
    .object({
      email: z.string().email(),
      role: ROLE_ENUM,
      customPermissions: z.record(z.string(), z.boolean()).optional(),
    })
    .safeParse(body);
  if (!parsed.success) {
    return c.json({ error: 'Valid email and role required' }, 400);
  }
  if (parsed.data.role === 'super_admin' && auth.role !== 'super_admin') {
    return c.json({ error: 'Only Super Admins can invite a super_admin' }, 403);
  }

  const sanitizedCustom = sanitizeCustomPermissionsInput(parsed.data.customPermissions);
  const unauthorizedGrants = findUnauthorizedPermissionGrants(auth, sanitizedCustom);
  if (unauthorizedGrants.length > 0) {
    return c.json(
      { error: `Cannot grant permissions beyond your own role: ${unauthorizedGrants.join(', ')}` },
      403
    );
  }

  const email = parsed.data.email.trim().toLowerCase();
  const inviteToken = generateSecureToken(24);
  const id = generateUuid();
  const now = new Date();
  const expiresAt = new Date(now.getTime() + 7 * 24 * 60 * 60 * 1000).toISOString();

  await c.env.DB.prepare(
    `INSERT INTO organization_invitations (
      id, organization_id, email, role, custom_permissions_json, token_hash, invited_by, expires_at, created_at
    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`
  )
    .bind(
      id,
      auth.organizationId,
      email,
      parsed.data.role,
      JSON.stringify(sanitizedCustom),
      sha256Hex(inviteToken),
      auth.userId,
      expiresAt,
      now.toISOString()
    )
    .run();

  await recordAuditLog(c.env, {
    organizationId: auth.organizationId,
    actorUserId: auth.userId,
    action: 'team.invitation_created',
    resourceType: 'organization_invitation',
    resourceId: id,
    status: 'success',
    ipAddress: getClientIp(c),
    details: { email, role: parsed.data.role },
  });

  return c.json(
    {
      id,
      email,
      role: parsed.data.role,
      expiresAt,
      inviteToken, // Returned once to the admin who created it so they can share the invite link
    },
    201
  );
});

authRoutes.post('/api/team/invitations/accept', authMiddleware(), requireVerifiedEmail('always'), async (c) => {
  const auth = c.get('auth');
  const body = await c.req.json().catch(() => null);
  const parsed = z.object({ inviteToken: z.string().min(16) }).safeParse(body);
  if (!parsed.success) {
    return c.json({ error: 'Valid inviteToken required' }, 400);
  }

  const inv = await c.env.DB.prepare(
    `SELECT * FROM organization_invitations WHERE token_hash = ?`
  )
    .bind(sha256Hex(parsed.data.inviteToken))
    .first<{
      id: string;
      organization_id: string;
      email: string;
      role: Role;
      custom_permissions_json: string;
      invited_by: string | null;
      expires_at: string;
      accepted_at: string | null;
    }>();

  if (!inv || inv.accepted_at || new Date(inv.expires_at).getTime() <= Date.now()) {
    return c.json({ error: 'Invitation is invalid, expired, or already accepted' }, 400);
  }

  if (inv.email.toLowerCase() !== auth.email.toLowerCase()) {
    return c.json({ error: 'Invitation email does not match your signed-in account' }, 403);
  }

  const now = new Date().toISOString();
  const existingMember = await c.env.DB.prepare(
    `SELECT id FROM organization_members WHERE organization_id = ? AND user_id = ?`
  )
    .bind(inv.organization_id, auth.userId)
    .first<{ id: string }>();

  if (!existingMember) {
    await c.env.DB.prepare(
      `INSERT INTO organization_members (id, organization_id, user_id, role, custom_permissions_json, invited_by, created_at, updated_at)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?)`
    )
      .bind(generateUuid(), inv.organization_id, auth.userId, inv.role, inv.custom_permissions_json || '{}', inv.invited_by, now, now)
      .run();
  }

  await c.env.DB.prepare(`UPDATE organization_invitations SET accepted_at = ? WHERE id = ?`)
    .bind(now, inv.id)
    .run();

  return c.json({ success: true, organizationId: inv.organization_id });
});

authRoutes.delete('/api/team/invitations/:id', authMiddleware(), requireVerifiedEmail('delegation'), requirePermission('team.write'), async (c) => {
  const auth = c.get('auth');
  const id = c.req.param('id');
  await c.env.DB.prepare(`DELETE FROM organization_invitations WHERE id = ? AND organization_id = ?`)
    .bind(id, auth.organizationId)
    .run();
  return c.json({ success: true });
});

authRoutes.patch('/api/organization', authMiddleware(), requireVerifiedEmail('sensitive'), requirePermission('org.settings'), async (c) => {
  const auth = c.get('auth');
  const body = await c.req.json().catch(() => null);
  const parsed = z
    .object({
      name: z.string().min(2).max(120).optional(),
      syncIntervalMinutes: z.number().int().min(5).max(1440).optional(),
      aiEnabled: z.boolean().optional(),
    })
    .safeParse(body);

  if (!parsed.success) {
    return c.json({ error: 'Invalid organization settings' }, 400);
  }

  const aiEnabledVal =
    parsed.data.aiEnabled === undefined ? null : parsed.data.aiEnabled ? 1 : 0;

  await c.env.DB.prepare(
    `UPDATE organizations SET
      name = COALESCE(?, name),
      sync_interval_minutes = COALESCE(?, sync_interval_minutes),
      ai_enabled = COALESCE(?, ai_enabled),
      updated_at = ?
    WHERE id = ?`
  )
    .bind(
      parsed.data.name ?? null,
      parsed.data.syncIntervalMinutes ?? null,
      aiEnabledVal,
      new Date().toISOString(),
      auth.organizationId
    )
    .run();

  await recordAuditLog(c.env, {
    organizationId: auth.organizationId,
    actorUserId: auth.userId,
    action: 'organization.settings_updated',
    resourceType: 'organization',
    resourceId: auth.organizationId,
    status: 'success',
    ipAddress: getClientIp(c),
    details: {
      nameUpdated: Boolean(parsed.data.name),
      syncIntervalMinutes: parsed.data.syncIntervalMinutes,
      aiEnabled: parsed.data.aiEnabled,
    },
  });

  return c.json({ success: true });
});

// ---------------------------------------------------------------------------
// Platform Security Config, Magic Link, Email OTP & Cloudflare Zero Trust Access
// ---------------------------------------------------------------------------

authRoutes.get('/api/auth/security-config', (c) => {
  const ts = isTurnstileConfigured(c.env);
  const emailReady = isEmailDeliveryConfigured(c.env);
  return c.json({
    turnstileEnabled: ts.enabled,
    turnstileSiteKey: ts.siteKey,
    cloudflareAccessEnabled: c.env.CF_ACCESS_ENABLED === 'true',
    magicLinkEnabled: emailReady,
    emailOtpEnabled: emailReady,
  });
});

authRoutes.get('/api/auth/better/ok', (c) => {
  return c.json({ ok: true, adapter: 'better-auth-d1' });
});

const magicLinkStartSchema = z.object({
  email: z.string().email().max(254),
  turnstileToken: z.string().max(4096).optional(),
});

authRoutes.post('/api/auth/magic-link/start', async (c) => {
  const ip = getClientIp(c);
  const limit = await checkRateLimit(c.env, `magic-link-start:${ip}`, 20, 300);
  if (limit.unavailable) {
    return c.json({ error: 'Rate limiting service is temporarily unavailable.' }, 503);
  }
  if (!limit.allowed) {
    return c.json({ error: 'Too many magic link requests. Please wait and retry.' }, 429);
  }

  const body = await c.req.json().catch(() => null);
  const parsed = magicLinkStartSchema.safeParse(body);
  if (!parsed.success) {
    return c.json({ error: 'Valid email address is required' }, 400);
  }

  const email = parsed.data.email.trim().toLowerCase();
  const tsResult = await verifyTurnstileToken(c.env, {
    token: parsed.data.turnstileToken,
    expectedAction: 'magic_link',
    expectedHostname: getOptionalRpId(c),
    remoteIp: ip,
  });
  if (!tsResult.verified) {
    return c.json({ error: tsResult.reason || 'Turnstile verification failed' }, 403);
  }

  const user = await c.env.DB.prepare(`SELECT id, email FROM users WHERE lower(email) = ?`)
    .bind(email)
    .first<{ id: string; email: string }>();

  if (user && isEmailDeliveryConfigured(c.env)) {
    const originRes = tryResolveCanonicalAppBaseUrl(c, { requireInProduction: true });
    if (originRes.ok) {
      const rawToken = generateSecureToken(32);
      const tokenHash = sha256Hex(rawToken);
      const tokenId = generateUuid();
      const now = new Date().toISOString();
      const expiresAt = new Date(Date.now() + 15 * 60 * 1000).toISOString();

      await c.env.DB.prepare(
        `INSERT INTO auth_tokens (id, user_id, email, purpose, token_hash, otp_hash, attempts, max_attempts, expires_at, ip_address, created_at)
         VALUES (?, ?, ?, 'magic_link', ?, NULL, 0, 1, ?, ?, ?)`
      )
        .bind(tokenId, user.id, email, tokenHash, expiresAt, ip, now)
        .run();

      const magicUrl = `${originRes.origin}/?magicToken=${encodeURIComponent(rawToken)}`;
      try {
        await sendTransactionalEmail(c.env, {
          to: email,
          subject: 'Your ClareOS sign-in link',
          text: `Use this single-use sign-in link to access ClareOS (expires in 15 minutes):\n${magicUrl}\n`,
          html: `<p>Use this single-use sign-in link to access ClareOS (expires in 15 minutes):</p><p><a href="${magicUrl.replace(/&/g, '&amp;')}">Sign in to ClareOS</a></p>`,
        });
      } catch {
        await c.env.DB.prepare(`DELETE FROM auth_tokens WHERE id = ?`).bind(tokenId).run();
      }
    }
  }

  return c.json({ sent: true });
});

authRoutes.post('/api/auth/magic-link/verify', async (c) => {
  const body = await c.req.json().catch(() => null);
  const parsed = z.object({ token: z.string().min(16).max(512) }).safeParse(body);
  if (!parsed.success) {
    return c.json({ error: 'Valid magic link token required' }, 400);
  }

  const now = new Date().toISOString();
  const tokenHash = sha256Hex(parsed.data.token.trim());

  const consumed = await c.env.DB.prepare(
    `UPDATE auth_tokens
     SET consumed_at = ?
     WHERE token_hash = ? AND purpose = 'magic_link' AND consumed_at IS NULL AND expires_at > ?
     RETURNING id, user_id, email`
  )
    .bind(now, tokenHash, now)
    .first<{ id: string; user_id: string | null; email: string }>();

  if (!consumed) {
    return c.json({ error: 'Magic link is invalid, expired, or has already been used' }, 400);
  }

  const user = consumed.user_id
    ? await c.env.DB.prepare(
        `SELECT id, email, full_name, mfa_enabled, email_verified FROM users WHERE id = ?`
      )
        .bind(consumed.user_id)
        .first<{ id: string; email: string; full_name: string; mfa_enabled: number; email_verified: number }>()
    : await c.env.DB.prepare(
        `SELECT id, email, full_name, mfa_enabled, email_verified FROM users WHERE lower(email) = ?`
      )
        .bind(consumed.email.toLowerCase())
        .first<{ id: string; email: string; full_name: string; mfa_enabled: number; email_verified: number }>();

  if (!user) {
    return c.json({ error: 'User account not found' }, 400);
  }

  if (user.email_verified !== 1) {
    await c.env.DB.prepare(`UPDATE users SET email_verified = 1, updated_at = ? WHERE id = ?`)
      .bind(now, user.id)
      .run();
    user.email_verified = 1;
  }

  return completeSignIn(c, { user, authMethod: 'magic_link' });
});

const emailOtpSendSchema = z.object({
  email: z.string().email().max(254),
  turnstileToken: z.string().max(4096).optional(),
});

authRoutes.post('/api/auth/email-otp/send', async (c) => {
  const ip = getClientIp(c);
  const limit = await checkRateLimit(c.env, `email-otp-send:${ip}`, 20, 300);
  if (limit.unavailable) {
    return c.json({ error: 'Rate limiting service is temporarily unavailable.' }, 503);
  }
  if (!limit.allowed) {
    return c.json({ error: 'Too many verification code requests. Please wait and retry.' }, 429);
  }

  const body = await c.req.json().catch(() => null);
  const parsed = emailOtpSendSchema.safeParse(body);
  if (!parsed.success) {
    return c.json({ error: 'Valid email address is required' }, 400);
  }

  const email = parsed.data.email.trim().toLowerCase();
  const tsResult = await verifyTurnstileToken(c.env, {
    token: parsed.data.turnstileToken,
    expectedAction: 'email_otp',
    expectedHostname: getOptionalRpId(c),
    remoteIp: ip,
  });
  if (!tsResult.verified) {
    return c.json({ error: tsResult.reason || 'Turnstile verification failed' }, 403);
  }

  const user = await c.env.DB.prepare(`SELECT id, email FROM users WHERE lower(email) = ?`)
    .bind(email)
    .first<{ id: string; email: string }>();

  if (user && isEmailDeliveryConfigured(c.env)) {
    const now = new Date().toISOString();
    // Invalidate prior active OTP codes for this email so only the latest code is valid
    await c.env.DB.prepare(
      `UPDATE auth_tokens SET consumed_at = ? WHERE email = ? AND purpose = 'email_otp' AND consumed_at IS NULL`
    )
      .bind(now, email)
      .run();

    const rand = new Uint32Array(1);
    crypto.getRandomValues(rand);
    const code = String(rand[0] % 1_000_000).padStart(6, '0');

    const tokenId = generateUuid();
    const uniqueTokenHash = sha256Hex(`${generateUuid()}:${email}:${code}`);
    const otpHash = sha256Hex(`${email}:${code}`);
    const expiresAt = new Date(Date.now() + 10 * 60 * 1000).toISOString();

    await c.env.DB.prepare(
      `INSERT INTO auth_tokens (id, user_id, email, purpose, token_hash, otp_hash, attempts, max_attempts, expires_at, ip_address, created_at)
       VALUES (?, ?, ?, 'email_otp', ?, ?, 0, 5, ?, ?, ?)`
    )
      .bind(tokenId, user.id, email, uniqueTokenHash, otpHash, expiresAt, ip, now)
      .run();

    try {
      await sendTransactionalEmail(c.env, {
        to: email,
        subject: 'Your ClareOS sign-in verification code',
        text: `Your single-use ClareOS verification code is ${code}. It expires in 10 minutes.\n`,
        html: `<p>Your single-use ClareOS verification code is <strong>${code}</strong>. It expires in 10 minutes.</p>`,
      });
    } catch {
      await c.env.DB.prepare(`DELETE FROM auth_tokens WHERE id = ?`).bind(tokenId).run();
    }
  }

  return c.json({ sent: true });
});

const emailOtpVerifySchema = z.object({
  email: z.string().email().max(254),
  code: z.string().regex(/^\d{6}$/, '6-digit verification code required'),
});

authRoutes.post('/api/auth/email-otp/verify', async (c) => {
  const body = await c.req.json().catch(() => null);
  const parsed = emailOtpVerifySchema.safeParse(body);
  if (!parsed.success) {
    return c.json({ error: 'Valid email and 6-digit verification code are required' }, 400);
  }

  const email = parsed.data.email.trim().toLowerCase();
  const code = parsed.data.code.trim();
  const now = new Date().toISOString();

  const tokenRow = await c.env.DB.prepare(
    `SELECT id, user_id, otp_hash, attempts, max_attempts, expires_at
     FROM auth_tokens
     WHERE email = ? AND purpose = 'email_otp' AND consumed_at IS NULL AND expires_at > ?
     ORDER BY created_at DESC
     LIMIT 1`
  )
    .bind(email, now)
    .first<{
      id: string;
      user_id: string | null;
      otp_hash: string | null;
      attempts: number;
      max_attempts: number;
      expires_at: string;
    }>();

  if (!tokenRow) {
    return c.json({ error: 'Invalid or expired verification code' }, 401);
  }

  if (tokenRow.attempts >= tokenRow.max_attempts) {
    return c.json({ error: 'Too many invalid OTP attempts. Please request a new code.' }, 429);
  }

  const expectedHash = sha256Hex(`${email}:${code}`);
  if (!tokenRow.otp_hash || tokenRow.otp_hash !== expectedHash) {
    await c.env.DB.prepare(`UPDATE auth_tokens SET attempts = attempts + 1 WHERE id = ?`)
      .bind(tokenRow.id)
      .run();
    return c.json({ error: 'Invalid verification code' }, 401);
  }

  const consumed = await c.env.DB.prepare(
    `UPDATE auth_tokens
     SET consumed_at = ?
     WHERE id = ? AND consumed_at IS NULL AND attempts < max_attempts AND expires_at > ?
     RETURNING id, user_id`
  )
    .bind(now, tokenRow.id, now)
    .first<{ id: string; user_id: string | null }>();

  if (!consumed) {
    return c.json({ error: 'Verification code could not be consumed' }, 401);
  }

  const user = consumed.user_id
    ? await c.env.DB.prepare(
        `SELECT id, email, full_name, mfa_enabled, email_verified FROM users WHERE id = ?`
      )
        .bind(consumed.user_id)
        .first<{ id: string; email: string; full_name: string; mfa_enabled: number; email_verified: number }>()
    : await c.env.DB.prepare(
        `SELECT id, email, full_name, mfa_enabled, email_verified FROM users WHERE lower(email) = ?`
      )
        .bind(email)
        .first<{ id: string; email: string; full_name: string; mfa_enabled: number; email_verified: number }>();

  if (!user) {
    return c.json({ error: 'User account not found' }, 401);
  }

  if (user.email_verified !== 1) {
    await c.env.DB.prepare(`UPDATE users SET email_verified = 1, updated_at = ? WHERE id = ?`)
      .bind(now, user.id)
      .run();
    user.email_verified = 1;
  }

  return completeSignIn(c, { user, authMethod: 'email_otp' });
});

async function verifyIncomingAccessAssertion(
  c: Context<{ Bindings: WorkerEnv; Variables: AppVariables }>
) {
  const jwt = c.req.header('Cf-Access-Jwt-Assertion') || c.req.header('cf-access-jwt-assertion');
  if (!jwt) {
    return null;
  }
  if (c.env.CF_ACCESS_ENABLED !== 'true') {
    return null;
  }
  const teamDomain = c.env.CF_ACCESS_TEAM_DOMAIN?.trim();
  const audienceTag = c.env.CF_ACCESS_AUD?.trim();
  if (!teamDomain || !audienceTag) {
    return null;
  }

  try {
    return await verifyCloudflareAccessJwt(jwt, {
      teamDomain,
      audienceTag,
      env: c.env,
    });
  } catch {
    return null;
  }
}

authRoutes.get('/api/auth/access/status', async (c) => {
  const claims = await verifyIncomingAccessAssertion(c);
  if (!claims || !claims.email) {
    return c.json({ error: 'Valid Cloudflare Access JWT assertion required' }, 401);
  }
  return c.json({
    authenticated: true,
    email: claims.email,
    sub: claims.sub,
  });
});

authRoutes.post('/api/auth/access/login', async (c) => {
  const claims = await verifyIncomingAccessAssertion(c);
  if (!claims || !claims.email) {
    return c.json({ error: 'Valid Cloudflare Access JWT assertion required' }, 401);
  }

  const user = await c.env.DB.prepare(
    `SELECT id, email, full_name, mfa_enabled, email_verified FROM users WHERE lower(email) = ?`
  )
    .bind(claims.email.toLowerCase())
    .first<{ id: string; email: string; full_name: string; mfa_enabled: number; email_verified: number }>();

  if (!user) {
    return c.json({ error: 'No ClareOS user account matches Cloudflare Access identity' }, 401);
  }

  return completeSignIn(c, { user, authMethod: 'cloudflare_access' });
});

export { authRoutes };

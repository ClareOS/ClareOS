import { generateSecureToken, generateUuid, redactSecrets, sha256Hex } from '../crypto';
import { recordAuditLog } from '../security';
import { isEmailDeliveryConfigured, sendTransactionalEmail } from './email';
import {
  computeEffectivePermissions,
  type AgencyContextMetadata,
  type AuthContext,
  type DelegatedAccessLevel,
  type PermissionKey,
  type Role,
  type WorkerEnv,
} from '../types';

export interface DelegatedLevelDefinition {
  key: DelegatedAccessLevel;
  label: string;
  summary: string;
  permissions: PermissionKey[];
  sensitiveWarning?: string;
}

export const DELEGATED_ACCESS_LEVEL_ORDER: DelegatedAccessLevel[] = [
  'overview',
  'monitoring',
  'deployments',
  'domains',
  'infrastructure',
  'admin',
];

const INFRASTRUCTURE_PERMISSIONS: PermissionKey[] = [
  'accounts.read',
  'projects.read',
  'projects.write',
  'workers.read',
  'workers.write',
  'workers.deploy',
  'resources.read',
  'resources.write',
  'monitoring.read',
  'monitoring.write',
  'proxy.read',
  'proxy.write',
  'ai.use',
  'automation.manage',
];

export const DELEGATED_ACCESS_LEVEL_CATALOG: DelegatedLevelDefinition[] = [
  {
    key: 'overview',
    label: 'Overview Access',
    summary:
      'View high-level operational counts and relationship status in the multi-client dashboard. Excludes credentials, secrets, infrastructure edits, and audit logs.',
    permissions: [],
  },
  {
    key: 'monitoring',
    label: 'Monitoring & Incident Visibility',
    summary:
      'Inspect website health monitors, uptime checks, incident timelines, analytics, alerts, and read-only telemetry.',
    permissions: ['monitoring.read'],
  },
  {
    key: 'deployments',
    label: 'Project & Deployment Visibility',
    summary:
      'View Sites & Apps, worker projects, deployment runs, build statuses, and revision history.',
    permissions: ['projects.read', 'workers.read'],
  },
  {
    key: 'domains',
    label: 'Domain Management',
    summary:
      'View and configure DNS zones, DNS records, domain health checks, custom domain bindings, and Worker Proxy routes.',
    permissions: ['accounts.read', 'resources.read', 'resources.write', 'proxy.read', 'proxy.write'],
  },
  {
    key: 'infrastructure',
    label: 'Infrastructure Configuration',
    summary:
      'Modify Worker code and Wrangler configs, launch deployments, manage D1/R2/KV resources, acknowledge incidents, and stream Live Tail. Secrets and audit logs remain restricted.',
    permissions: INFRASTRUCTURE_PERMISSIONS,
  },
  {
    key: 'admin',
    label: 'Administrative Management',
    summary:
      'Full operational delegation including client audit records, secret environment variables, organization settings, Edge Security Center, and destructive actions. Client admins still exclusively control agency delegation.',
    permissions: [
      ...INFRASTRUCTURE_PERMISSIONS,
      'accounts.write',
      'accounts.delete',
      'workers.delete',
      'resources.destructive',
      'team.read',
      'org.settings',
      'audit.read',
      'security.manage',
      'projects.secrets',
    ],
    sensitiveWarning:
      'Grants access to client secret environment variables, Edge Security controls, and audit logs.',
  },
];

const LEVEL_MAP = new Map<DelegatedAccessLevel, DelegatedLevelDefinition>(
  DELEGATED_ACCESS_LEVEL_CATALOG.map((def) => [def.key, def])
);

export function normalizeDelegatedLevels(
  input: readonly string[] | null | undefined,
  options?: { ensureOverview?: boolean }
): DelegatedAccessLevel[] {
  const validSet = new Set<DelegatedAccessLevel>();
  for (const raw of input || []) {
    if (LEVEL_MAP.has(raw as DelegatedAccessLevel)) {
      validSet.add(raw as DelegatedAccessLevel);
    }
  }
  if (validSet.has('admin')) {
    for (const lvl of DELEGATED_ACCESS_LEVEL_ORDER) {
      validSet.add(lvl);
    }
  } else if (validSet.has('infrastructure')) {
    validSet.add('overview');
    validSet.add('monitoring');
    validSet.add('deployments');
    validSet.add('domains');
  }
  if (options?.ensureOverview !== false) {
    validSet.add('overview');
  }
  return DELEGATED_ACCESS_LEVEL_ORDER.filter((lvl) => validSet.has(lvl));
}

export function parseDelegatedLevelsJson(
  rawJson: string | null | undefined,
  options?: { ensureOverview?: boolean }
): DelegatedAccessLevel[] {
  try {
    const parsed = JSON.parse(rawJson || '[]');
    if (Array.isArray(parsed)) {
      return normalizeDelegatedLevels(
        parsed.filter((v): v is string => typeof v === 'string'),
        options
      );
    }
  } catch {
    // ignore malformed json
  }
  return options?.ensureOverview === false ? [] : ['overview'];
}

export function permissionsForDelegatedLevels(levels: readonly DelegatedAccessLevel[]): PermissionKey[] {
  const perms = new Set<PermissionKey>();
  for (const lvl of levels) {
    const def = LEVEL_MAP.get(lvl);
    if (!def) continue;
    for (const p of def.permissions) {
      perms.add(p);
    }
  }
  return Array.from(perms).sort();
}

export function deriveAccessPreset(levels: readonly DelegatedAccessLevel[]): string {
  const normalized = normalizeDelegatedLevels(levels);
  if (normalized.includes('admin')) return 'full_admin';
  if (normalized.includes('infrastructure')) return 'infrastructure_ops';
  if (normalized.length === 1 && normalized[0] === 'overview') return 'overview_only';
  if (normalized.length === 2 && normalized.includes('monitoring')) return 'monitoring_support';
  if (normalized.length === 2 && normalized.includes('deployments')) return 'deployments_visibility';
  if (normalized.length === 2 && normalized.includes('domains')) return 'domains_management';
  return 'custom';
}

export function intersectDelegatedLevels(
  grantedLevels: readonly DelegatedAccessLevel[],
  maxLevels: readonly DelegatedAccessLevel[]
): DelegatedAccessLevel[] {
  const maxSet = new Set(normalizeDelegatedLevels(maxLevels, { ensureOverview: false }));
  return normalizeDelegatedLevels(grantedLevels, { ensureOverview: false }).filter((lvl) => maxSet.has(lvl));
}

export function computeDelegatedScope(params: {
  homeRole: Role;
  homePermissions: readonly PermissionKey[];
  grantedLevels: readonly DelegatedAccessLevel[];
  assignmentMaxLevels: readonly DelegatedAccessLevel[];
}): {
  effectiveLevels: DelegatedAccessLevel[];
  effectivePermissions: PermissionKey[];
  delegatedRole: Role;
} {
  const effectiveLevels = intersectDelegatedLevels(params.grantedLevels, params.assignmentMaxLevels);
  const levelPermissions = new Set<PermissionKey>(permissionsForDelegatedLevels(effectiveLevels));
  const homePermSet = new Set<PermissionKey>(params.homePermissions);
  const effectivePermissions = Array.from(levelPermissions).filter((p) => homePermSet.has(p));

  let delegatedRole: Role = 'viewer';
  if (effectiveLevels.includes('admin') && (params.homeRole === 'super_admin' || params.homeRole === 'org_admin')) {
    delegatedRole = 'org_admin';
  } else if (
    effectiveLevels.includes('infrastructure') &&
    (params.homeRole === 'super_admin' || params.homeRole === 'org_admin' || params.homeRole === 'developer')
  ) {
    delegatedRole = 'developer';
  } else if (
    (effectiveLevels.includes('domains') || effectivePermissions.includes('monitoring.write')) &&
    params.homeRole !== 'viewer'
  ) {
    delegatedRole = 'operator';
  }

  return {
    effectiveLevels,
    effectivePermissions,
    delegatedRole,
  };
}

function slugifyAgency(name: string): string {
  return (
    name
      .toLowerCase()
      .replace(/[^a-z0-9]+/g, '-')
      .replace(/^-+|-+$/g, '')
      .slice(0, 48) || 'agency'
  );
}

export interface AgencyProfileRow {
  id: string;
  organization_id: string;
  agency_name: string;
  slug: string;
  status: 'active' | 'suspended';
  contact_email: string | null;
  description: string;
  created_by: string | null;
  created_at: string;
  updated_at: string;
}

export interface AgencyRelationshipRow {
  id: string;
  agency_organization_id: string;
  client_organization_id: string;
  status: 'active' | 'suspended' | 'revoked';
  access_preset: string;
  granted_levels_json: string;
  granted_permissions_json: string;
  created_by: string | null;
  approved_by: string | null;
  approved_at: string | null;
  suspended_by: string | null;
  suspended_at: string | null;
  suspension_reason: string | null;
  revoked_by: string | null;
  revoked_at: string | null;
  revocation_reason: string | null;
  notes: string;
  created_at: string;
  updated_at: string;
}

export type DelegatedResolutionResult =
  | {
      ok: true;
      agencyContext: AgencyContextMetadata;
      effectivePermissions: PermissionKey[];
      delegatedRole: Role;
    }
  | {
      ok: false;
      code: 'NO_AGENCY_PROFILE' | 'RELATIONSHIP_NOT_ACTIVE' | 'NOT_ASSIGNED' | 'CLIENT_NOT_FOUND' | 'NO_EFFECTIVE_ACCESS';
      error: string;
    };

export async function resolveDelegatedClientContext(
  env: WorkerEnv,
  params: {
    userId: string;
    homeOrganizationId: string;
    homeOrganizationName: string;
    homeOrganizationSlug: string;
    homeRole: Role;
    homePermissions: PermissionKey[];
    targetClientOrganizationId: string;
  }
): Promise<DelegatedResolutionResult> {
  if (params.homeOrganizationId === params.targetClientOrganizationId) {
    return {
      ok: false,
      code: 'RELATIONSHIP_NOT_ACTIVE',
      error: 'Cannot switch into your own home organization as a delegated client.',
    };
  }

  const agency = await env.DB.prepare(
    `SELECT * FROM agency_profiles WHERE organization_id = ? AND status = 'active'`
  )
    .bind(params.homeOrganizationId)
    .first<AgencyProfileRow>();

  if (!agency) {
    return {
      ok: false,
      code: 'NO_AGENCY_PROFILE',
      error: 'An active agency workspace is required before switching into a client context.',
    };
  }

  const rel = await env.DB.prepare(
    `SELECT r.*, o.name AS client_name, o.slug AS client_slug
     FROM agency_client_relationships r
     JOIN organizations o ON o.id = r.client_organization_id
     WHERE r.agency_organization_id = ? AND r.client_organization_id = ?`
  )
    .bind(params.homeOrganizationId, params.targetClientOrganizationId)
    .first<AgencyRelationshipRow & { client_name: string; client_slug: string }>();

  if (!rel || rel.status !== 'active') {
    return {
      ok: false,
      code: 'RELATIONSHIP_NOT_ACTIVE',
      error:
        rel?.status === 'suspended'
          ? 'This client relationship is currently suspended.'
          : rel?.status === 'revoked'
            ? 'Delegated access to this client organization has been revoked.'
            : 'No active agency relationship exists with the requested client organization.',
    };
  }

  const assignment = await env.DB.prepare(
    `SELECT id, max_levels_json
     FROM agency_client_assignments
     WHERE relationship_id = ? AND agency_organization_id = ? AND agency_user_id = ? AND revoked_at IS NULL`
  )
    .bind(rel.id, params.homeOrganizationId, params.userId)
    .first<{ id: string; max_levels_json: string }>();

  if (!assignment) {
    return {
      ok: false,
      code: 'NOT_ASSIGNED',
      error: 'You are not assigned to this client relationship.',
    };
  }

  const grantedLevels = parseDelegatedLevelsJson(rel.granted_levels_json);
  const assignmentMaxLevels = parseDelegatedLevelsJson(assignment.max_levels_json);
  const scoped = computeDelegatedScope({
    homeRole: params.homeRole,
    homePermissions: params.homePermissions,
    grantedLevels,
    assignmentMaxLevels,
  });

  if (scoped.effectiveLevels.length === 0) {
    return {
      ok: false,
      code: 'NO_EFFECTIVE_ACCESS',
      error: 'Your agency assignment has no remaining delegated access levels for this client.',
    };
  }

  return {
    ok: true,
    effectivePermissions: scoped.effectivePermissions,
    delegatedRole: scoped.delegatedRole,
    agencyContext: {
      isDelegatedContext: true,
      homeOrganizationId: params.homeOrganizationId,
      homeOrganizationName: params.homeOrganizationName,
      homeOrganizationSlug: params.homeOrganizationSlug,
      homeRole: params.homeRole,
      agencyProfileId: agency.id,
      agencyName: agency.agency_name,
      agencySlug: agency.slug,
      relationshipId: rel.id,
      clientOrganizationId: rel.client_organization_id,
      clientOrganizationName: rel.client_name,
      clientOrganizationSlug: rel.client_slug,
      grantedLevels,
      effectiveLevels: scoped.effectiveLevels,
      accessPreset: rel.access_preset,
    },
  };
}

export async function clearDelegatedSessionsForRelationship(env: WorkerEnv, relationshipId: string): Promise<void> {
  await env.DB.prepare(
    `UPDATE sessions
     SET active_client_relationship_id = NULL, active_client_organization_id = NULL
     WHERE active_client_relationship_id = ?`
  )
    .bind(relationshipId)
    .run();
}

export async function clearDelegatedSessionsForAgencyUser(
  env: WorkerEnv,
  agencyOrganizationId: string,
  userId: string,
  clientOrganizationId?: string
): Promise<void> {
  if (clientOrganizationId) {
    await env.DB.prepare(
      `UPDATE sessions
       SET active_client_relationship_id = NULL, active_client_organization_id = NULL
       WHERE organization_id = ? AND user_id = ? AND active_client_organization_id = ?`
    )
      .bind(agencyOrganizationId, userId, clientOrganizationId)
      .run();
    return;
  }
  await env.DB.prepare(
    `UPDATE sessions
     SET active_client_relationship_id = NULL, active_client_organization_id = NULL
     WHERE organization_id = ? AND user_id = ? AND active_client_organization_id IS NOT NULL`
  )
    .bind(agencyOrganizationId, userId)
    .run();
}

export function getHomeOrganizationId(auth: AuthContext): string {
  return auth.agencyContext?.isDelegatedContext ? auth.agencyContext.homeOrganizationId : auth.organizationId;
}

export async function createAgencyProfile(
  env: WorkerEnv,
  auth: AuthContext,
  input: {
    agencyName: string;
    contactEmail?: string | null;
    description?: string;
    ipAddress?: string;
  }
) {
  if (auth.agencyContext?.isDelegatedContext) {
    throw new Error('Exit delegated client context before creating an agency workspace.');
  }

  const existing = await env.DB.prepare(`SELECT * FROM agency_profiles WHERE organization_id = ?`)
    .bind(auth.organizationId)
    .first<AgencyProfileRow>();

  if (existing) {
    throw new Error('This organization already has an agency workspace.');
  }

  const id = generateUuid();
  const now = new Date().toISOString();
  const cleanName = input.agencyName.trim();
  const slug = `${slugifyAgency(cleanName)}-${auth.organizationId.slice(0, 6)}`;
  const contactEmail = input.contactEmail?.trim().toLowerCase() || auth.email;
  const description = (input.description || '').trim();

  await env.DB.prepare(
    `INSERT INTO agency_profiles (id, organization_id, agency_name, slug, status, contact_email, description, created_by, created_at, updated_at)
     VALUES (?, ?, ?, ?, 'active', ?, ?, ?, ?, ?)`
  )
    .bind(id, auth.organizationId, cleanName, slug, contactEmail, description, auth.userId, now, now)
    .run();

  await recordAuditLog(env, {
    organizationId: auth.organizationId,
    actorUserId: auth.userId,
    action: 'agency.profile_created',
    resourceType: 'agency_profile',
    resourceId: id,
    status: 'success',
    ipAddress: input.ipAddress,
    details: { agencyName: cleanName, slug },
  });

  return env.DB.prepare(`SELECT * FROM agency_profiles WHERE id = ?`).bind(id).first<AgencyProfileRow>();
}

export async function updateAgencyProfile(
  env: WorkerEnv,
  auth: AuthContext,
  input: {
    agencyName?: string;
    contactEmail?: string | null;
    description?: string;
    status?: 'active' | 'suspended';
    ipAddress?: string;
  }
) {
  if (auth.agencyContext?.isDelegatedContext) {
    throw new Error('Exit delegated client context before modifying your agency profile.');
  }

  const existing = await env.DB.prepare(`SELECT * FROM agency_profiles WHERE organization_id = ?`)
    .bind(auth.organizationId)
    .first<AgencyProfileRow>();

  if (!existing) {
    throw new Error('Agency profile not found for this organization.');
  }

  const now = new Date().toISOString();
  const nextName = input.agencyName?.trim() || existing.agency_name;
  const nextEmail = input.contactEmail === undefined ? existing.contact_email : input.contactEmail?.trim().toLowerCase() || null;
  const nextDesc = input.description === undefined ? existing.description : input.description.trim();
  const nextStatus = input.status || existing.status;

  await env.DB.prepare(
    `UPDATE agency_profiles
     SET agency_name = ?, contact_email = ?, description = ?, status = ?, updated_at = ?
     WHERE id = ? AND organization_id = ?`
  )
    .bind(nextName, nextEmail, nextDesc, nextStatus, now, existing.id, auth.organizationId)
    .run();

  if (nextStatus === 'suspended') {
    await env.DB.prepare(
      `UPDATE sessions
       SET active_client_relationship_id = NULL, active_client_organization_id = NULL
       WHERE organization_id = ? AND active_client_organization_id IS NOT NULL`
    )
      .bind(auth.organizationId)
      .run();
  }

  await recordAuditLog(env, {
    organizationId: auth.organizationId,
    actorUserId: auth.userId,
    action: 'agency.profile_updated',
    resourceType: 'agency_profile',
    resourceId: existing.id,
    status: 'success',
    ipAddress: input.ipAddress,
    details: { status: nextStatus, nameUpdated: Boolean(input.agencyName) },
  });

  return env.DB.prepare(`SELECT * FROM agency_profiles WHERE id = ?`).bind(existing.id).first<AgencyProfileRow>();
}

async function deliverAgencyInvitationNotification(
  env: WorkerEnv,
  params: {
    targetOrgId: string | null;
    recipientEmail: string | null;
    title: string;
    message: string;
    inviteUrl?: string;
  }
): Promise<{
  inAppCreated: boolean;
  emailConfigured: boolean;
  emailAttempted: boolean;
  emailDelivered: boolean;
  provider?: string;
  error?: string;
}> {
  let inAppCreated = false;
  if (params.targetOrgId) {
    try {
      await env.DB.prepare(
        `INSERT INTO notifications (id, organization_id, user_id, level, title, message, created_at)
         VALUES (?, ?, NULL, 'info', ?, ?, ?)`
      )
        .bind(generateUuid(), params.targetOrgId, params.title, params.message, new Date().toISOString())
        .run();
      inAppCreated = true;
    } catch {
      inAppCreated = false;
    }
  }

  const emailConfigured = isEmailDeliveryConfigured(env);
  if (!emailConfigured || !params.recipientEmail) {
    return {
      inAppCreated,
      emailConfigured,
      emailAttempted: false,
      emailDelivered: false,
      error: !params.recipientEmail
        ? 'No notification email provided.'
        : 'Transactional email provider is not configured; notification recorded in ClareOS.',
    };
  }

  try {
    const res = await sendTransactionalEmail(env, {
      to: params.recipientEmail,
      subject: params.title,
      text: `${params.message}${params.inviteUrl ? `\n\nOpen ClareOS: ${params.inviteUrl}` : ''}`,
      html: `<p>${params.message.replace(/</g, '&lt;')}</p>${
        params.inviteUrl ? `<p><a href="${params.inviteUrl.replace(/&/g, '&amp;')}">Review invitation in ClareOS</a></p>` : ''
      }`,
    });
    return {
      inAppCreated,
      emailConfigured: true,
      emailAttempted: true,
      emailDelivered: res.sent,
      provider: res.provider,
    };
  } catch (err) {
    return {
      inAppCreated,
      emailConfigured: true,
      emailAttempted: true,
      emailDelivered: false,
      error: redactSecrets(err instanceof Error ? err.message : 'Notification delivery failed'),
    };
  }
}

export async function createAgencyClientInvitation(
  env: WorkerEnv,
  auth: AuthContext,
  input: {
    side: 'agency' | 'client';
    targetIdentifier: string;
    requestedLevels?: DelegatedAccessLevel[];
    notifyEmail?: string | null;
    message?: string;
    expiresInDays?: number;
    ipAddress?: string;
  }
) {
  if (auth.agencyContext?.isDelegatedContext) {
    throw new Error('Exit delegated client context before creating agency invitations.');
  }

  const cleanTarget = input.targetIdentifier.trim();
  if (!cleanTarget) {
    throw new Error('Target organization slug, ID, or contact email is required.');
  }

  const requestedLevels = normalizeDelegatedLevels(input.requestedLevels || ['overview']);
  const now = new Date();
  const expiresDays = Math.min(30, Math.max(1, Number(input.expiresInDays || 7)));
  const expiresAt = new Date(now.getTime() + expiresDays * 24 * 60 * 60 * 1000).toISOString();
  const nowIso = now.toISOString();

  let agencyOrgId: string;
  let agencyProfile: AgencyProfileRow | null = null;
  let targetClientOrgId: string | null = null;
  let recipientEmail: string | null = input.notifyEmail?.trim().toLowerCase() || null;

  if (input.side === 'agency') {
    agencyOrgId = auth.organizationId;
    agencyProfile = await env.DB.prepare(
      `SELECT * FROM agency_profiles WHERE organization_id = ? AND status = 'active'`
    )
      .bind(agencyOrgId)
      .first<AgencyProfileRow>();
    if (!agencyProfile) {
      throw new Error('Create and activate your agency workspace before inviting client organizations.');
    }

    const matchedOrg = await env.DB.prepare(
      `SELECT id, slug FROM organizations WHERE id = ? OR lower(slug) = lower(?) LIMIT 1`
    )
      .bind(cleanTarget, cleanTarget)
      .first<{ id: string; slug: string }>();

    if (matchedOrg) {
      if (matchedOrg.id === agencyOrgId) {
        throw new Error('An agency organization cannot invite itself as a client.');
      }
      targetClientOrgId = matchedOrg.id;
    } else if (/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(cleanTarget) && !recipientEmail) {
      recipientEmail = cleanTarget.toLowerCase();
    }
  } else {
    // Client org invites an agency by agency slug, profile ID, or agency org ID
    targetClientOrgId = auth.organizationId;
    const matchedAgency = await env.DB.prepare(
      `SELECT * FROM agency_profiles
       WHERE status = 'active' AND (organization_id = ? OR id = ? OR lower(slug) = lower(?))
       LIMIT 1`
    )
      .bind(cleanTarget, cleanTarget, cleanTarget)
      .first<AgencyProfileRow>();

    if (!matchedAgency) {
      throw new Error('Target active agency workspace not found for the supplied identifier.');
    }
    if (matchedAgency.organization_id === auth.organizationId) {
      throw new Error('An organization cannot establish an agency relationship with itself.');
    }
    agencyProfile = matchedAgency;
    agencyOrgId = matchedAgency.organization_id;
    if (!recipientEmail && matchedAgency.contact_email) {
      recipientEmail = matchedAgency.contact_email;
    }
  }

  // Prevent duplicate active or suspended relationships
  if (targetClientOrgId) {
    const existingRel = await env.DB.prepare(
      `SELECT id, status FROM agency_client_relationships
       WHERE agency_organization_id = ? AND client_organization_id = ?`
    )
      .bind(agencyOrgId, targetClientOrgId)
      .first<{ id: string; status: string }>();

    if (existingRel && existingRel.status !== 'revoked') {
      throw new Error(
        existingRel.status === 'active'
          ? 'An active relationship already exists between this agency and client organization.'
          : 'A suspended relationship already exists between these organizations; restore or revoke it first.'
      );
    }

    const duplicatePending = await env.DB.prepare(
      `SELECT id FROM agency_client_invitations
       WHERE agency_organization_id = ? AND target_client_organization_id = ? AND status = 'pending' AND expires_at > ?`
    )
      .bind(agencyOrgId, targetClientOrgId, nowIso)
      .first<{ id: string }>();

    if (duplicatePending) {
      throw new Error('A pending invitation already exists for this agency-client pair.');
    }
  } else {
    const duplicateByIdentifier = await env.DB.prepare(
      `SELECT id FROM agency_client_invitations
       WHERE agency_organization_id = ? AND lower(target_client_identifier) = lower(?) AND status = 'pending' AND expires_at > ?`
    )
      .bind(agencyOrgId, cleanTarget, nowIso)
      .first<{ id: string }>();

    if (duplicateByIdentifier) {
      throw new Error('A pending invitation already exists for this target identifier.');
    }
  }

  const id = generateUuid();
  const inviteToken = generateSecureToken(24);
  const tokenHash = sha256Hex(inviteToken);

  const notificationResult = await deliverAgencyInvitationNotification(env, {
    targetOrgId: input.side === 'agency' ? targetClientOrgId : agencyOrgId,
    recipientEmail,
    title:
      input.side === 'agency'
        ? `Agency access invitation from ${agencyProfile.agency_name}`
        : `Client delegation invitation from ${auth.organizationName}`,
    message:
      input.side === 'agency'
        ? `${agencyProfile.agency_name} invited your organization to connect in ClareOS with requested access: ${requestedLevels.join(', ')}. Review and approve or reject in Agency & Clients.`
        : `${auth.organizationName} invited your agency (${agencyProfile.agency_name}) to manage their workspace with initial levels: ${requestedLevels.join(', ')}.`,
  });

  await env.DB.prepare(
    `INSERT INTO agency_client_invitations (
      id, agency_organization_id, target_client_organization_id, target_client_identifier, target_client_email,
      initiated_by_side, requested_levels_json, token_hash, status, expires_at,
      notification_status_json, invited_by, message, created_at, updated_at
    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'pending', ?, ?, ?, ?, ?, ?)`
  )
    .bind(
      id,
      agencyOrgId,
      targetClientOrgId,
      cleanTarget,
      recipientEmail,
      input.side,
      JSON.stringify(requestedLevels),
      tokenHash,
      expiresAt,
      JSON.stringify(notificationResult),
      auth.userId,
      (input.message || '').trim(),
      nowIso,
      nowIso
    )
    .run();

  await recordAuditLog(env, {
    organizationId: auth.organizationId,
    actorUserId: auth.userId,
    action: 'agency.invitation_created',
    resourceType: 'agency_client_invitation',
    resourceId: id,
    status: 'success',
    ipAddress: input.ipAddress,
    details: {
      side: input.side,
      requestedLevels,
      targetResolved: Boolean(targetClientOrgId),
      notificationDelivered: notificationResult.emailDelivered,
    },
  });

  return {
    id,
    agencyOrganizationId: agencyOrgId,
    targetClientIdentifier: cleanTarget,
    initiatedBySide: input.side,
    requestedLevels,
    status: 'pending' as const,
    expiresAt,
    inviteToken,
    notificationStatus: notificationResult,
    createdAt: nowIso,
  };
}

interface InvitationRow {
  id: string;
  agency_organization_id: string;
  target_client_organization_id: string | null;
  target_client_identifier: string;
  target_client_email: string | null;
  initiated_by_side: 'agency' | 'client';
  requested_levels_json: string;
  token_hash: string;
  status: 'pending' | 'accepted' | 'rejected' | 'revoked' | 'expired';
  expires_at: string;
  accepted_at: string | null;
  accepted_by: string | null;
  rejected_at: string | null;
  rejected_by: string | null;
  revoked_at: string | null;
  revoked_by: string | null;
  notification_status_json: string;
  invited_by: string | null;
  message: string;
  created_at: string;
  updated_at: string;
}

export async function acceptAgencyClientInvitation(
  env: WorkerEnv,
  auth: AuthContext,
  input: {
    invitationId?: string;
    inviteToken?: string;
    grantedLevels?: DelegatedAccessLevel[];
    ipAddress?: string;
  }
) {
  if (auth.agencyContext?.isDelegatedContext) {
    throw new Error('Exit delegated client context before accepting an agency invitation.');
  }

  let inv: InvitationRow | null = null;
  if (input.inviteToken) {
    inv = await env.DB.prepare(`SELECT * FROM agency_client_invitations WHERE token_hash = ?`)
      .bind(sha256Hex(input.inviteToken.trim()))
      .first<InvitationRow>();
  } else if (input.invitationId) {
    inv = await env.DB.prepare(`SELECT * FROM agency_client_invitations WHERE id = ?`)
      .bind(input.invitationId)
      .first<InvitationRow>();
  }

  if (!inv) {
    throw new Error('Agency invitation not found.');
  }

  const nowIso = new Date().toISOString();
  if (inv.status !== 'pending') {
    throw new Error(`Invitation has already been ${inv.status}.`);
  }

  if (new Date(inv.expires_at).getTime() <= Date.now()) {
    await env.DB.prepare(
      `UPDATE agency_client_invitations SET status = 'expired', updated_at = ? WHERE id = ? AND status = 'pending'`
    )
      .bind(nowIso, inv.id)
      .run();
    throw new Error('Invitation has expired.');
  }

  let clientOrgId: string;
  const agencyOrgId = inv.agency_organization_id;

  if (inv.initiated_by_side === 'agency') {
    if (auth.organizationId === agencyOrgId) {
      throw new Error('The inviting agency cannot accept its own client invitation.');
    }
    if (inv.target_client_organization_id && inv.target_client_organization_id !== auth.organizationId) {
      throw new Error('This invitation belongs to a different client organization.');
    }
    clientOrgId = auth.organizationId;
  } else {
    if (auth.organizationId !== agencyOrgId) {
      throw new Error('Only an administrator of the invited agency organization can accept this invitation.');
    }
    if (!inv.target_client_organization_id) {
      throw new Error('Client organization reference is missing on this invitation.');
    }
    clientOrgId = inv.target_client_organization_id;
  }

  // Ensure agency profile is still active
  const agencyProfile = await env.DB.prepare(
    `SELECT * FROM agency_profiles WHERE organization_id = ? AND status = 'active'`
  )
    .bind(agencyOrgId)
    .first<AgencyProfileRow>();

  if (!agencyProfile) {
    throw new Error('The agency workspace for this invitation is no longer active.');
  }

  // Client controls granted levels; if agency is accepting a client-initiated invite, agency CANNOT expand beyond client's requested_levels
  const requestedLevels = parseDelegatedLevelsJson(inv.requested_levels_json);
  let grantedLevels: DelegatedAccessLevel[];
  if (inv.initiated_by_side === 'agency') {
    grantedLevels = input.grantedLevels
      ? normalizeDelegatedLevels(input.grantedLevels)
      : requestedLevels;
  } else {
    // Client already specified the initial grant; agency accepting can only accept or narrow, never expand
    grantedLevels = input.grantedLevels
      ? intersectDelegatedLevels(requestedLevels, normalizeDelegatedLevels(input.grantedLevels))
      : requestedLevels;
    if (grantedLevels.length === 0) {
      grantedLevels = ['overview'];
    }
  }

  const grantedPermissions = permissionsForDelegatedLevels(grantedLevels);
  const accessPreset = deriveAccessPreset(grantedLevels);

  const existingRel = await env.DB.prepare(
    `SELECT * FROM agency_client_relationships WHERE agency_organization_id = ? AND client_organization_id = ?`
  )
    .bind(agencyOrgId, clientOrgId)
    .first<AgencyRelationshipRow>();

  let relationshipId: string;
  if (existingRel && existingRel.status !== 'revoked') {
    throw new Error('A relationship between this agency and client already exists.');
  }

  // Atomically consume invitation
  const consumed = await env.DB.prepare(
    `UPDATE agency_client_invitations
     SET status = 'accepted', target_client_organization_id = ?, accepted_at = ?, accepted_by = ?, updated_at = ?
     WHERE id = ? AND status = 'pending' AND expires_at > ?`
  )
    .bind(clientOrgId, nowIso, auth.userId, nowIso, inv.id, nowIso)
    .run();

  if ((consumed.meta?.changes ?? 0) !== 1) {
    throw new Error('Invitation could not be accepted because it was already processed or expired.');
  }

  if (existingRel) {
    relationshipId = existingRel.id;
    await env.DB.prepare(
      `UPDATE agency_client_relationships
       SET status = 'active',
           access_preset = ?,
           granted_levels_json = ?,
           granted_permissions_json = ?,
           approved_by = ?,
           approved_at = ?,
           suspended_by = NULL,
           suspended_at = NULL,
           suspension_reason = NULL,
           revoked_by = NULL,
           revoked_at = NULL,
           revocation_reason = NULL,
           updated_at = ?
       WHERE id = ?`
    )
      .bind(
        accessPreset,
        JSON.stringify(grantedLevels),
        JSON.stringify(grantedPermissions),
        inv.initiated_by_side === 'agency' ? auth.userId : inv.invited_by,
        nowIso,
        nowIso,
        relationshipId
      )
      .run();
  } else {
    relationshipId = generateUuid();
    await env.DB.prepare(
      `INSERT INTO agency_client_relationships (
        id, agency_organization_id, client_organization_id, status, access_preset,
        granted_levels_json, granted_permissions_json, created_by, approved_by, approved_at,
        created_at, updated_at
      ) VALUES (?, ?, ?, 'active', ?, ?, ?, ?, ?, ?, ?, ?)`
    )
      .bind(
        relationshipId,
        agencyOrgId,
        clientOrgId,
        accessPreset,
        JSON.stringify(grantedLevels),
        JSON.stringify(grantedPermissions),
        inv.invited_by ?? auth.userId,
        inv.initiated_by_side === 'agency' ? auth.userId : inv.invited_by,
        nowIso,
        nowIso,
        nowIso
      )
      .run();
  }

  // Assign ONLY the initiating agency user (when agency-initiated) or accepting agency admin (when client-initiated),
  // never granting blanket access to all agency members.
  const initialAssigneeUserId = inv.initiated_by_side === 'agency' ? inv.invited_by : auth.userId;
  if (initialAssigneeUserId) {
    const activeAgencyMember = await env.DB.prepare(
      `SELECT id FROM organization_members WHERE organization_id = ? AND user_id = ?`
    )
      .bind(agencyOrgId, initialAssigneeUserId)
      .first<{ id: string }>();

    if (activeAgencyMember) {
      await env.DB.prepare(
        `INSERT INTO agency_client_assignments (
          id, relationship_id, agency_organization_id, client_organization_id, agency_user_id,
          max_levels_json, assigned_by, created_at, updated_at, revoked_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, NULL)
        ON CONFLICT(relationship_id, agency_user_id) DO UPDATE SET
          max_levels_json = excluded.max_levels_json,
          assigned_by = excluded.assigned_by,
          updated_at = excluded.updated_at,
          revoked_at = NULL`
      )
        .bind(
          generateUuid(),
          relationshipId,
          agencyOrgId,
          clientOrgId,
          initialAssigneeUserId,
          JSON.stringify(DELEGATED_ACCESS_LEVEL_ORDER),
          auth.userId,
          nowIso,
          nowIso
        )
        .run();
    }
  }

  await Promise.all([
    recordAuditLog(env, {
      organizationId: clientOrgId,
      actorUserId: auth.userId,
      action: 'agency.relationship_established',
      resourceType: 'agency_client_relationship',
      resourceId: relationshipId,
      status: 'success',
      ipAddress: input.ipAddress,
      details: {
        agencyOrganizationId: agencyOrgId,
        agencyName: agencyProfile.agency_name,
        grantedLevels,
      },
    }),
    recordAuditLog(env, {
      organizationId: agencyOrgId,
      actorUserId: auth.userId,
      action: 'agency.invitation_accepted',
      resourceType: 'agency_client_relationship',
      resourceId: relationshipId,
      status: 'success',
      ipAddress: input.ipAddress,
      details: {
        clientOrganizationId: clientOrgId,
        grantedLevels,
      },
    }),
  ]);

  return {
    relationshipId,
    agencyOrganizationId: agencyOrgId,
    clientOrganizationId: clientOrgId,
    grantedLevels,
    grantedPermissions,
    accessPreset,
    status: 'active' as const,
  };
}

export async function rejectOrRevokeAgencyInvitation(
  env: WorkerEnv,
  auth: AuthContext,
  params: { invitationId: string; mode: 'reject' | 'revoke'; ipAddress?: string }
) {
  if (auth.agencyContext?.isDelegatedContext) {
    throw new Error('Exit delegated client context before modifying invitations.');
  }

  const inv = await env.DB.prepare(`SELECT * FROM agency_client_invitations WHERE id = ?`)
    .bind(params.invitationId)
    .first<InvitationRow>();

  if (!inv) {
    throw new Error('Invitation not found.');
  }
  if (inv.status !== 'pending') {
    throw new Error(`Invitation is already ${inv.status}.`);
  }

  const isAgencySide = auth.organizationId === inv.agency_organization_id;
  const isClientSide = inv.target_client_organization_id === auth.organizationId;

  if (params.mode === 'revoke') {
    const allowedSender =
      (inv.initiated_by_side === 'agency' && isAgencySide) ||
      (inv.initiated_by_side === 'client' && isClientSide);
    if (!allowedSender) {
      throw new Error('Only the organization that sent this invitation can revoke it.');
    }
  } else {
    const allowedReceiver =
      (inv.initiated_by_side === 'agency' && isClientSide) ||
      (inv.initiated_by_side === 'client' && isAgencySide);
    if (!allowedReceiver) {
      throw new Error('Only the receiving organization can reject this invitation.');
    }
  }

  const nowIso = new Date().toISOString();
  const nextStatus = params.mode === 'reject' ? 'rejected' : 'revoked';
  const res = await env.DB.prepare(
    `UPDATE agency_client_invitations
     SET status = ?,
         rejected_at = CASE WHEN ? = 'rejected' THEN ? ELSE rejected_at END,
         rejected_by = CASE WHEN ? = 'rejected' THEN ? ELSE rejected_by END,
         revoked_at = CASE WHEN ? = 'revoked' THEN ? ELSE revoked_at END,
         revoked_by = CASE WHEN ? = 'revoked' THEN ? ELSE revoked_by END,
         updated_at = ?
     WHERE id = ? AND status = 'pending'`
  )
    .bind(nextStatus, nextStatus, nowIso, nextStatus, auth.userId, nextStatus, nowIso, nextStatus, auth.userId, nowIso, inv.id)
    .run();

  if ((res.meta?.changes ?? 0) !== 1) {
    throw new Error('Invitation state changed concurrently; please refresh.');
  }

  await recordAuditLog(env, {
    organizationId: auth.organizationId,
    actorUserId: auth.userId,
    action: nextStatus === 'rejected' ? 'agency.invitation_rejected' : 'agency.invitation_revoked',
    resourceType: 'agency_client_invitation',
    resourceId: inv.id,
    status: 'success',
    ipAddress: params.ipAddress,
    details: { agencyOrganizationId: inv.agency_organization_id, clientOrganizationId: inv.target_client_organization_id },
  });

  return { id: inv.id, status: nextStatus };
}

export async function updateClientRelationshipPermissions(
  env: WorkerEnv,
  auth: AuthContext,
  params: {
    relationshipId: string;
    grantedLevels: DelegatedAccessLevel[];
    notes?: string;
    ipAddress?: string;
  }
) {
  if (auth.agencyContext?.isDelegatedContext) {
    throw new Error('Agency sessions cannot modify client delegation permissions.');
  }

  const rel = await env.DB.prepare(
    `SELECT * FROM agency_client_relationships WHERE id = ? AND client_organization_id = ?`
  )
    .bind(params.relationshipId, auth.organizationId)
    .first<AgencyRelationshipRow>();

  if (!rel) {
    const asAgency = await env.DB.prepare(
      `SELECT id FROM agency_client_relationships WHERE id = ? AND agency_organization_id = ?`
    )
      .bind(params.relationshipId, auth.organizationId)
      .first<{ id: string }>();
    if (asAgency) {
      throw new Error('Only the client organization administrator can modify delegated permissions.');
    }
    throw new Error('Agency relationship not found for this client organization.');
  }
  if (rel.status === 'revoked') {
    throw new Error('Cannot modify permissions on a revoked agency relationship.');
  }

  const grantedLevels = normalizeDelegatedLevels(params.grantedLevels);
  const grantedPermissions = permissionsForDelegatedLevels(grantedLevels);
  const accessPreset = deriveAccessPreset(grantedLevels);
  const nowIso = new Date().toISOString();

  await env.DB.prepare(
    `UPDATE agency_client_relationships
     SET granted_levels_json = ?,
         granted_permissions_json = ?,
         access_preset = ?,
         notes = COALESCE(?, notes),
         updated_at = ?
     WHERE id = ? AND client_organization_id = ?`
  )
    .bind(
      JSON.stringify(grantedLevels),
      JSON.stringify(grantedPermissions),
      accessPreset,
      params.notes !== undefined ? params.notes.trim() : null,
      nowIso,
      rel.id,
      auth.organizationId
    )
    .run();

  await Promise.all([
    recordAuditLog(env, {
      organizationId: auth.organizationId,
      actorUserId: auth.userId,
      action: 'agency.relationship_permissions_updated',
      resourceType: 'agency_client_relationship',
      resourceId: rel.id,
      status: 'success',
      ipAddress: params.ipAddress,
      details: { grantedLevels, accessPreset, agencyOrganizationId: rel.agency_organization_id },
    }),
    recordAuditLog(env, {
      organizationId: rel.agency_organization_id,
      actorUserId: auth.userId,
      action: 'agency.client_updated_delegation',
      resourceType: 'agency_client_relationship',
      resourceId: rel.id,
      status: 'success',
      ipAddress: params.ipAddress,
      details: { clientOrganizationId: auth.organizationId, grantedLevels, accessPreset },
    }),
  ]);

  return {
    id: rel.id,
    grantedLevels,
    grantedPermissions,
    accessPreset,
    updatedAt: nowIso,
  };
}

export async function transitionAgencyRelationshipStatus(
  env: WorkerEnv,
  auth: AuthContext,
  params: {
    relationshipId: string;
    side: 'client' | 'agency';
    action: 'suspend' | 'restore' | 'revoke';
    reason?: string;
    ipAddress?: string;
  }
) {
  if (auth.agencyContext?.isDelegatedContext) {
    throw new Error('Exit delegated client context before changing relationship lifecycle status.');
  }

  const orgColumn = params.side === 'client' ? 'client_organization_id' : 'agency_organization_id';
  const rel = await env.DB.prepare(
    `SELECT * FROM agency_client_relationships WHERE id = ? AND ${orgColumn} = ?`
  )
    .bind(params.relationshipId, auth.organizationId)
    .first<AgencyRelationshipRow>();

  if (!rel) {
    if (params.side === 'client') {
      const asAgency = await env.DB.prepare(
        `SELECT id FROM agency_client_relationships WHERE id = ? AND agency_organization_id = ?`
      )
        .bind(params.relationshipId, auth.organizationId)
        .first<{ id: string }>();
      if (asAgency) {
        throw new Error('Only the client organization administrator can manage client-side relationship controls.');
      }
    }
    throw new Error('Agency relationship not found for this organization.');
  }

  if (params.action === 'restore') {
    if (params.side !== 'client') {
      throw new Error('Only the client organization administrator can restore suspended agency access.');
    }
    if (rel.status !== 'suspended') {
      throw new Error('Only suspended relationships can be restored.');
    }
  } else if (params.action === 'suspend') {
    if (rel.status !== 'active') {
      throw new Error('Only active relationships can be suspended.');
    }
  } else if (rel.status === 'revoked') {
    throw new Error('Relationship is already revoked.');
  }

  const nowIso = new Date().toISOString();
  const cleanReason = params.reason?.trim() || null;

  if (params.action === 'suspend') {
    await env.DB.prepare(
      `UPDATE agency_client_relationships
       SET status = 'suspended', suspended_by = ?, suspended_at = ?, suspension_reason = ?, updated_at = ?
       WHERE id = ?`
    )
      .bind(auth.userId, nowIso, cleanReason, nowIso, rel.id)
      .run();
    await clearDelegatedSessionsForRelationship(env, rel.id);
  } else if (params.action === 'restore') {
    await env.DB.prepare(
      `UPDATE agency_client_relationships
       SET status = 'active', suspended_by = NULL, suspended_at = NULL, suspension_reason = NULL, updated_at = ?
       WHERE id = ?`
    )
      .bind(nowIso, rel.id)
      .run();
  } else {
    await env.DB.prepare(
      `UPDATE agency_client_relationships
       SET status = 'revoked', revoked_by = ?, revoked_at = ?, revocation_reason = ?, updated_at = ?
       WHERE id = ?`
    )
      .bind(auth.userId, nowIso, cleanReason, nowIso, rel.id)
      .run();
    await env.DB.prepare(
      `UPDATE agency_client_assignments SET revoked_at = ?, updated_at = ? WHERE relationship_id = ? AND revoked_at IS NULL`
    )
      .bind(nowIso, nowIso, rel.id)
      .run();
    await clearDelegatedSessionsForRelationship(env, rel.id);
  }

  const auditAction =
    params.action === 'suspend'
      ? 'agency.relationship_suspended'
      : params.action === 'restore'
        ? 'agency.relationship_restored'
        : 'agency.relationship_revoked';

  await Promise.all([
    recordAuditLog(env, {
      organizationId: rel.client_organization_id,
      actorUserId: auth.userId,
      action: auditAction,
      resourceType: 'agency_client_relationship',
      resourceId: rel.id,
      status: 'success',
      ipAddress: params.ipAddress,
      details: { initiatedBySide: params.side, reason: cleanReason },
    }),
    recordAuditLog(env, {
      organizationId: rel.agency_organization_id,
      actorUserId: auth.userId,
      action: auditAction,
      resourceType: 'agency_client_relationship',
      resourceId: rel.id,
      status: 'success',
      ipAddress: params.ipAddress,
      details: { initiatedBySide: params.side, clientOrganizationId: rel.client_organization_id, reason: cleanReason },
    }),
  ]);

  return {
    id: rel.id,
    status: params.action === 'suspend' ? 'suspended' : params.action === 'restore' ? 'active' : 'revoked',
    updatedAt: nowIso,
  };
}

export async function assignAgencyMemberToRelationship(
  env: WorkerEnv,
  auth: AuthContext,
  params: {
    relationshipId: string;
    agencyUserId: string;
    maxLevels?: DelegatedAccessLevel[];
    ipAddress?: string;
  }
) {
  if (auth.agencyContext?.isDelegatedContext) {
    throw new Error('Exit delegated client context before modifying agency team assignments.');
  }

  const rel = await env.DB.prepare(
    `SELECT * FROM agency_client_relationships WHERE id = ? AND agency_organization_id = ?`
  )
    .bind(params.relationshipId, auth.organizationId)
    .first<AgencyRelationshipRow>();

  if (!rel || rel.status !== 'active') {
    throw new Error('Only active client relationships can be assigned to agency members.');
  }

  const member = await env.DB.prepare(
    `SELECT m.id, m.user_id, m.role, u.email, u.full_name
     FROM organization_members m
     JOIN users u ON u.id = m.user_id
     WHERE m.organization_id = ? AND m.user_id = ?`
  )
    .bind(auth.organizationId, params.agencyUserId)
    .first<{ id: string; user_id: string; role: Role; email: string; full_name: string }>();

  if (!member) {
    throw new Error('Target user is not a member of this agency organization.');
  }

  const maxLevels = normalizeDelegatedLevels(params.maxLevels || DELEGATED_ACCESS_LEVEL_ORDER);
  const nowIso = new Date().toISOString();
  const assignmentId = generateUuid();

  await env.DB.prepare(
    `INSERT INTO agency_client_assignments (
      id, relationship_id, agency_organization_id, client_organization_id, agency_user_id,
      max_levels_json, assigned_by, created_at, updated_at, revoked_at
    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, NULL)
    ON CONFLICT(relationship_id, agency_user_id) DO UPDATE SET
      max_levels_json = excluded.max_levels_json,
      assigned_by = excluded.assigned_by,
      updated_at = excluded.updated_at,
      revoked_at = NULL`
  )
    .bind(
      assignmentId,
      rel.id,
      auth.organizationId,
      rel.client_organization_id,
      member.user_id,
      JSON.stringify(maxLevels),
      auth.userId,
      nowIso,
      nowIso
    )
    .run();

  await recordAuditLog(env, {
    organizationId: auth.organizationId,
    actorUserId: auth.userId,
    action: 'agency.member_assigned',
    resourceType: 'agency_client_assignment',
    resourceId: rel.id,
    status: 'success',
    ipAddress: params.ipAddress,
    details: {
      agencyUserId: member.user_id,
      email: member.email,
      clientOrganizationId: rel.client_organization_id,
      maxLevels,
    },
  });

  return {
    relationshipId: rel.id,
    clientOrganizationId: rel.client_organization_id,
    agencyUserId: member.user_id,
    email: member.email,
    fullName: member.full_name,
    maxLevels,
    updatedAt: nowIso,
  };
}

export async function removeAgencyMemberFromRelationship(
  env: WorkerEnv,
  auth: AuthContext,
  params: {
    relationshipId: string;
    agencyUserId: string;
    ipAddress?: string;
  }
) {
  if (auth.agencyContext?.isDelegatedContext) {
    throw new Error('Exit delegated client context before removing agency team assignments.');
  }

  const rel = await env.DB.prepare(
    `SELECT id, client_organization_id FROM agency_client_relationships WHERE id = ? AND agency_organization_id = ?`
  )
    .bind(params.relationshipId, auth.organizationId)
    .first<{ id: string; client_organization_id: string }>();

  if (!rel) {
    throw new Error('Client relationship not found for this agency organization.');
  }

  const nowIso = new Date().toISOString();
  const res = await env.DB.prepare(
    `UPDATE agency_client_assignments
     SET revoked_at = ?, updated_at = ?
     WHERE relationship_id = ? AND agency_organization_id = ? AND agency_user_id = ? AND revoked_at IS NULL`
  )
    .bind(nowIso, nowIso, rel.id, auth.organizationId, params.agencyUserId)
    .run();

  await clearDelegatedSessionsForAgencyUser(env, auth.organizationId, params.agencyUserId, rel.client_organization_id);

  await recordAuditLog(env, {
    organizationId: auth.organizationId,
    actorUserId: auth.userId,
    action: 'agency.member_unassigned',
    resourceType: 'agency_client_assignment',
    resourceId: rel.id,
    status: 'success',
    ipAddress: params.ipAddress,
    details: {
      agencyUserId: params.agencyUserId,
      clientOrganizationId: rel.client_organization_id,
      removed: (res.meta?.changes ?? 0) > 0,
    },
  });

  return { success: true };
}

export async function revokeAllAgencyAssignmentsForUser(
  env: WorkerEnv,
  agencyOrganizationId: string,
  userId: string
): Promise<void> {
  const nowIso = new Date().toISOString();
  await env.DB.prepare(
    `UPDATE agency_client_assignments
     SET revoked_at = ?, updated_at = ?
     WHERE agency_organization_id = ? AND agency_user_id = ? AND revoked_at IS NULL`
  )
    .bind(nowIso, nowIso, agencyOrganizationId, userId)
    .run();
  await clearDelegatedSessionsForAgencyUser(env, agencyOrganizationId, userId);
}

export async function getAgencyWorkspaceOverview(env: WorkerEnv, auth: AuthContext) {
  const homeOrgId = getHomeOrganizationId(auth);
  const homeMember = await env.DB.prepare(
    `SELECT m.role, m.custom_permissions_json, o.name AS org_name, o.slug AS org_slug
     FROM organization_members m
     JOIN organizations o ON o.id = m.organization_id
     WHERE m.organization_id = ? AND m.user_id = ?`
  )
    .bind(homeOrgId, auth.userId)
    .first<{ role: Role; custom_permissions_json: string | null; org_name: string; org_slug: string }>();

  let homePerms: PermissionKey[] = auth.permissions;
  if (homeMember) {
    let custom: Record<string, boolean> = {};
    try {
      custom = JSON.parse(homeMember.custom_permissions_json || '{}');
    } catch {
      custom = {};
    }
    homePerms = computeEffectivePermissions(homeMember.role, custom);
  }

  const agency = await env.DB.prepare(`SELECT * FROM agency_profiles WHERE organization_id = ?`)
    .bind(homeOrgId)
    .first<AgencyProfileRow>();

  const canAdminAgency = homePerms.includes('org.settings') || homePerms.includes('team.write');
  const canReadTeam = homePerms.includes('team.read');

  // Assigned active clients usable in context switcher for this user
  const assignedClientsRows = agency
    ? await env.DB.prepare(
        `SELECT r.id AS relationship_id,
                r.client_organization_id,
                r.status,
                r.access_preset,
                r.granted_levels_json,
                o.name AS client_name,
                o.slug AS client_slug,
                a.max_levels_json
         FROM agency_client_relationships r
         JOIN organizations o ON o.id = r.client_organization_id
         JOIN agency_client_assignments a
           ON a.relationship_id = r.id
          AND a.agency_user_id = ?
          AND a.revoked_at IS NULL
         WHERE r.agency_organization_id = ? AND r.status = 'active'
         ORDER BY o.name ASC`
      )
        .bind(auth.userId, homeOrgId)
        .all<{
          relationship_id: string;
          client_organization_id: string;
          status: string;
          access_preset: string;
          granted_levels_json: string;
          client_name: string;
          client_slug: string;
          max_levels_json: string;
        }>()
    : { results: [] };

  const switchableClients = assignedClientsRows.results
    .map((row) => {
      const grantedLevels = parseDelegatedLevelsJson(row.granted_levels_json);
      const maxLevels = parseDelegatedLevelsJson(row.max_levels_json);
      const scoped = computeDelegatedScope({
        homeRole: homeMember?.role || auth.role,
        homePermissions: homePerms,
        grantedLevels,
        assignmentMaxLevels: maxLevels,
      });
      return {
        relationshipId: row.relationship_id,
        clientOrganizationId: row.client_organization_id,
        clientOrganizationName: row.client_name,
        clientOrganizationSlug: row.client_slug,
        accessPreset: row.access_preset,
        grantedLevels,
        effectiveLevels: scoped.effectiveLevels,
      };
    })
    .filter((item) => item.effectiveLevels.length > 0);

  // Relationships list (admins see all for management; non-admins see only assigned active)
  const relationshipsRows =
    agency && (canAdminAgency || canReadTeam)
      ? await env.DB.prepare(
          `SELECT r.*, o.name AS client_name, o.slug AS client_slug
           FROM agency_client_relationships r
           JOIN organizations o ON o.id = r.client_organization_id
           WHERE r.agency_organization_id = ?
           ORDER BY r.updated_at DESC`
        )
          .bind(homeOrgId)
          .all<AgencyRelationshipRow & { client_name: string; client_slug: string }>()
      : { results: [] };

  const assignmentsRows =
    agency && (canAdminAgency || canReadTeam)
      ? await env.DB.prepare(
          `SELECT a.id, a.relationship_id, a.agency_user_id, a.max_levels_json, a.created_at,
                  u.email, u.full_name, m.role AS agency_role
           FROM agency_client_assignments a
           JOIN users u ON u.id = a.agency_user_id
           JOIN organization_members m ON m.organization_id = a.agency_organization_id AND m.user_id = a.agency_user_id
           WHERE a.agency_organization_id = ? AND a.revoked_at IS NULL
           ORDER BY u.full_name ASC`
        )
          .bind(homeOrgId)
          .all<{
            id: string;
            relationship_id: string;
            agency_user_id: string;
            max_levels_json: string;
            created_at: string;
            email: string;
            full_name: string;
            agency_role: Role;
          }>()
      : { results: [] };

  const assignmentsByRel = new Map<
    string,
    Array<{
      id: string;
      agencyUserId: string;
      email: string;
      fullName: string;
      agencyRole: Role;
      maxLevels: DelegatedAccessLevel[];
      createdAt: string;
    }>
  >();
  for (const a of assignmentsRows.results) {
    const list = assignmentsByRel.get(a.relationship_id) || [];
    list.push({
      id: a.id,
      agencyUserId: a.agency_user_id,
      email: a.email,
      fullName: a.full_name,
      agencyRole: a.agency_role,
      maxLevels: parseDelegatedLevelsJson(a.max_levels_json),
      createdAt: a.created_at,
    });
    assignmentsByRel.set(a.relationship_id, list);
  }

  const relationships =
    canAdminAgency || canReadTeam
      ? relationshipsRows.results.map((r) => {
          const grantedLevels = parseDelegatedLevelsJson(r.granted_levels_json);
          const assignedMembers = assignmentsByRel.get(r.id) || [];
          const assignedToMe = switchableClients.some((c) => c.relationshipId === r.id);
          return {
            id: r.id,
            agencyOrganizationId: r.agency_organization_id,
            clientOrganizationId: r.client_organization_id,
            clientOrganizationName: r.client_name,
            clientOrganizationSlug: r.client_slug,
            status: r.status,
            accessPreset: r.access_preset,
            grantedLevels,
            assignedToMe,
            assignedMembers,
            suspendedAt: r.suspended_at,
            suspensionReason: r.suspension_reason,
            revokedAt: r.revoked_at,
            revocationReason: r.revocation_reason,
            approvedAt: r.approved_at,
            createdAt: r.created_at,
            updatedAt: r.updated_at,
          };
        })
      : switchableClients.map((c) => ({
          id: c.relationshipId,
          agencyOrganizationId: homeOrgId,
          clientOrganizationId: c.clientOrganizationId,
          clientOrganizationName: c.clientOrganizationName,
          clientOrganizationSlug: c.clientOrganizationSlug,
          status: 'active' as const,
          accessPreset: c.accessPreset,
          grantedLevels: c.grantedLevels,
          assignedToMe: true,
          assignedMembers: [],
          suspendedAt: null,
          suspensionReason: null,
          revokedAt: null,
          revocationReason: null,
          approvedAt: null,
          createdAt: '',
          updatedAt: '',
        }));

  // Agency-side invitations (only shown to agency admins when agency exists; do NOT expose client org internal data)
  const agencyInvitationsRows =
    agency && canAdminAgency
      ? await env.DB.prepare(
          `SELECT id, target_client_identifier, initiated_by_side, requested_levels_json, status,
                  expires_at, accepted_at, rejected_at, revoked_at, notification_status_json, message, created_at
           FROM agency_client_invitations
           WHERE agency_organization_id = ?
           ORDER BY created_at DESC
           LIMIT 50`
        )
          .bind(homeOrgId)
          .all<Record<string, unknown>>()
      : { results: [] };

  return {
    homeOrganization: {
      organizationId: homeOrgId,
      organizationName: homeMember?.org_name || auth.organizationName,
      organizationSlug: homeMember?.org_slug || auth.organizationSlug,
      role: homeMember?.role || auth.role,
      canAdminAgency,
      canReadTeam,
    },
    agencyProfile: agency
      ? {
          id: agency.id,
          organizationId: agency.organization_id,
          agencyName: agency.agency_name,
          slug: agency.slug,
          status: agency.status,
          contactEmail: agency.contact_email,
          description: agency.description,
          createdAt: agency.created_at,
          updatedAt: agency.updated_at,
        }
      : null,
    activeAgencyContext: auth.agencyContext || null,
    switchableClients,
    relationships,
    invitations: agencyInvitationsRows.results.map((inv) => ({
      id: String(inv.id),
      targetClientIdentifier: String(inv.target_client_identifier),
      initiatedBySide: String(inv.initiated_by_side) as 'agency' | 'client',
      requestedLevels: parseDelegatedLevelsJson(String(inv.requested_levels_json || '["overview"]')),
      status: String(inv.status),
      expiresAt: String(inv.expires_at),
      acceptedAt: inv.accepted_at ? String(inv.accepted_at) : null,
      rejectedAt: inv.rejected_at ? String(inv.rejected_at) : null,
      revokedAt: inv.revoked_at ? String(inv.revoked_at) : null,
      notificationStatus: (() => {
        try {
          return JSON.parse(String(inv.notification_status_json || '{}'));
        } catch {
          return {};
        }
      })(),
      message: String(inv.message || ''),
      createdAt: String(inv.created_at),
    })),
    accessLevelsCatalog: DELEGATED_ACCESS_LEVEL_CATALOG,
  };
}

export async function getClientDelegationControls(env: WorkerEnv, auth: AuthContext) {
  if (auth.agencyContext?.isDelegatedContext) {
    throw new Error('Client delegation controls cannot be accessed from a delegated agency session.');
  }

  const clientOrgId = auth.organizationId;
  const relRows = await env.DB.prepare(
    `SELECT r.*, ap.agency_name, ap.slug AS agency_slug, ap.contact_email AS agency_contact_email, ap.status AS agency_status
     FROM agency_client_relationships r
     JOIN agency_profiles ap ON ap.organization_id = r.agency_organization_id
     WHERE r.client_organization_id = ?
     ORDER BY r.updated_at DESC`
  )
    .bind(clientOrgId)
    .all<
      AgencyRelationshipRow & {
        agency_name: string;
        agency_slug: string;
        agency_contact_email: string | null;
        agency_status: string;
      }
    >();

  const invRows = await env.DB.prepare(
    `SELECT i.*, ap.agency_name, ap.slug AS agency_slug
     FROM agency_client_invitations i
     JOIN agency_profiles ap ON ap.organization_id = i.agency_organization_id
     WHERE i.target_client_organization_id = ?
     ORDER BY i.created_at DESC
     LIMIT 50`
  )
    .bind(clientOrgId)
    .all<InvitationRow & { agency_name: string; agency_slug: string }>();

  return {
    organizationId: clientOrgId,
    organizationName: auth.organizationName,
    relationships: relRows.results.map((r) => ({
      id: r.id,
      agencyOrganizationId: r.agency_organization_id,
      agencyName: r.agency_name,
      agencySlug: r.agency_slug,
      agencyContactEmail: r.agency_contact_email,
      agencyStatus: r.agency_status,
      status: r.status,
      accessPreset: r.access_preset,
      grantedLevels: parseDelegatedLevelsJson(r.granted_levels_json),
      notes: r.notes,
      approvedAt: r.approved_at,
      suspendedAt: r.suspended_at,
      suspensionReason: r.suspension_reason,
      revokedAt: r.revoked_at,
      revocationReason: r.revocation_reason,
      updatedAt: r.updated_at,
    })),
    invitations: invRows.results.map((i) => ({
      id: i.id,
      agencyOrganizationId: i.agency_organization_id,
      agencyName: i.agency_name,
      agencySlug: i.agency_slug,
      initiatedBySide: i.initiated_by_side,
      requestedLevels: parseDelegatedLevelsJson(i.requested_levels_json),
      status: i.status,
      expiresAt: i.expires_at,
      message: i.message,
      createdAt: i.created_at,
    })),
    accessLevelsCatalog: DELEGATED_ACCESS_LEVEL_CATALOG,
  };
}

export async function buildClientOperationalSummary(
  env: WorkerEnv,
  params: {
    agencyOrganizationId: string;
    clientOrganizationId: string;
    userId: string;
    homeRole: Role;
    homePermissions: PermissionKey[];
  }
) {
  const resolution = await resolveDelegatedClientContext(env, {
    userId: params.userId,
    homeOrganizationId: params.agencyOrganizationId,
    homeOrganizationName: '',
    homeOrganizationSlug: '',
    homeRole: params.homeRole,
    homePermissions: params.homePermissions,
    targetClientOrganizationId: params.clientOrganizationId,
  });

  if (!resolution.ok) {
    return null;
  }

  const { agencyContext, effectivePermissions } = resolution;
  const effPermSet = new Set(effectivePermissions);
  const effLevelSet = new Set(agencyContext.effectiveLevels);

  // Overview-level safe counts (no secrets, no tokens, no audit logs)
  const [projectsCountRow, activeMonitorsRow] = await Promise.all([
    env.DB.prepare(`SELECT COUNT(*) AS count FROM worker_projects WHERE organization_id = ?`)
      .bind(params.clientOrganizationId)
      .first<{ count: number }>(),
    env.DB.prepare(
      `SELECT COUNT(*) AS enabled_monitors FROM application_monitoring_configs WHERE organization_id = ? AND enabled = 1`
    )
      .bind(params.clientOrganizationId)
      .first<{ enabled_monitors: number }>(),
  ]);

  const canViewMonitoring = effLevelSet.has('monitoring') || effLevelSet.has('infrastructure') || effLevelSet.has('admin');
  const canViewDeployments = effLevelSet.has('deployments') || effLevelSet.has('infrastructure') || effLevelSet.has('admin');
  const canViewDomains = effLevelSet.has('domains') || effLevelSet.has('infrastructure') || effLevelSet.has('admin');

  let monitoring: Record<string, unknown> = {
    authorized: false,
    reason: 'Monitoring & incident visibility is not delegated by this client.',
  };
  if (canViewMonitoring && effPermSet.has('monitoring.read')) {
    const [healthStates, openIncidents, recentIncidents] = await Promise.all([
      env.DB.prepare(
        `SELECT
           COUNT(*) AS total_configs,
           SUM(CASE WHEN enabled = 1 THEN 1 ELSE 0 END) AS enabled_count,
           SUM(CASE WHEN current_state = 'healthy' THEN 1 ELSE 0 END) AS healthy_count,
           SUM(CASE WHEN current_state = 'degraded' THEN 1 ELSE 0 END) AS degraded_count,
           SUM(CASE WHEN current_state IN ('failed', 'unavailable') THEN 1 ELSE 0 END) AS failing_count
         FROM application_monitoring_configs
         WHERE organization_id = ?`
      )
        .bind(params.clientOrganizationId)
        .first<Record<string, number>>(),
      env.DB.prepare(
        `SELECT
           COUNT(*) AS open_incidents,
           SUM(CASE WHEN severity = 'critical' THEN 1 ELSE 0 END) AS critical_incidents
         FROM monitoring_incidents
         WHERE organization_id = ? AND status != 'resolved'`
      )
        .bind(params.clientOrganizationId)
        .first<Record<string, number>>(),
      env.DB.prepare(
        `SELECT id, title, severity, status, target_url, last_seen_at
         FROM monitoring_incidents
         WHERE organization_id = ? AND status != 'resolved'
         ORDER BY last_seen_at DESC
         LIMIT 5`
      )
        .bind(params.clientOrganizationId)
        .all<Record<string, unknown>>(),
    ]);

    monitoring = {
      authorized: true,
      enabledMonitors: Number(healthStates?.enabled_count ?? 0),
      healthyCount: Number(healthStates?.healthy_count ?? 0),
      degradedCount: Number(healthStates?.degraded_count ?? 0),
      failingCount: Number(healthStates?.failing_count ?? 0),
      openIncidentsCount: Number(openIncidents?.open_incidents ?? 0),
      criticalIncidentsCount: Number(openIncidents?.critical_incidents ?? 0),
      recentIncidents: recentIncidents.results,
    };
  }

  let deployments: Record<string, unknown> = {
    authorized: false,
    reason: 'Project & deployment visibility is not delegated by this client.',
  };
  if (canViewDeployments && effPermSet.has('projects.read') && effPermSet.has('workers.read')) {
    const [deployAgg, recentDeploys, workersCountRow] = await Promise.all([
      env.DB.prepare(
        `SELECT
           COUNT(*) AS total_deployments,
           SUM(CASE WHEN status = 'Success' THEN 1 ELSE 0 END) AS success_count,
           SUM(CASE WHEN status = 'Failed' THEN 1 ELSE 0 END) AS failed_count,
           SUM(CASE WHEN status IN ('Queued', 'Validating', 'Running', 'Retrying') THEN 1 ELSE 0 END) AS running_count,
           MAX(updated_at) AS last_deployment_at
         FROM deployments
         WHERE organization_id = ?`
      )
        .bind(params.clientOrganizationId)
        .first<Record<string, unknown>>(),
      env.DB.prepare(
        `SELECT id, target_script_name, environment_name, status, updated_at
         FROM deployments
         WHERE organization_id = ?
         ORDER BY updated_at DESC
         LIMIT 5`
      )
        .bind(params.clientOrganizationId)
        .all<Record<string, unknown>>(),
      env.DB.prepare(
        `SELECT COUNT(*) AS count FROM account_worker_inventory WHERE organization_id = ? AND is_deleted_remote = 0`
      )
        .bind(params.clientOrganizationId)
        .first<{ count: number }>(),
    ]);

    deployments = {
      authorized: true,
      projectsCount: Number(projectsCountRow?.count ?? 0),
      workersCount: Number(workersCountRow?.count ?? 0),
      totalDeployments: Number(deployAgg?.total_deployments ?? 0),
      successfulDeployments: Number(deployAgg?.success_count ?? 0),
      failedDeployments: Number(deployAgg?.failed_count ?? 0),
      runningDeployments: Number(deployAgg?.running_count ?? 0),
      lastDeploymentAt: deployAgg?.last_deployment_at ? String(deployAgg.last_deployment_at) : null,
      recentDeployments: recentDeploys.results,
    };
  }

  let domains: Record<string, unknown> = {
    authorized: false,
    reason: 'Domain management access is not delegated by this client.',
  };
  if (canViewDomains && effPermSet.has('resources.read')) {
    const [domainAgg, proxyAgg] = await Promise.all([
      env.DB.prepare(
        `SELECT
           COUNT(*) AS total_domains,
           SUM(CASE WHEN status = 'active' THEN 1 ELSE 0 END) AS verified_count,
           SUM(CASE WHEN status IN ('warning', 'error') THEN 1 ELSE 0 END) AS warning_count
         FROM domain_mappings
         WHERE organization_id = ?`
      )
        .bind(params.clientOrganizationId)
        .first<Record<string, number>>(),
      env.DB.prepare(
        `SELECT COUNT(*) AS total_proxies FROM worker_proxy_mappings WHERE organization_id = ?`
      )
        .bind(params.clientOrganizationId)
        .first<{ total_proxies: number }>(),
    ]);

    domains = {
      authorized: true,
      domainMappingsCount: Number(domainAgg?.total_domains ?? 0),
      verifiedDomainsCount: Number(domainAgg?.verified_count ?? 0),
      warningDomainsCount: Number(domainAgg?.warning_count ?? 0),
      proxyMappingsCount: Number(proxyAgg?.total_proxies ?? 0),
    };
  }

  return {
    relationshipId: agencyContext.relationshipId,
    clientOrganizationId: agencyContext.clientOrganizationId,
    clientOrganizationName: agencyContext.clientOrganizationName,
    clientOrganizationSlug: agencyContext.clientOrganizationSlug,
    accessPreset: agencyContext.accessPreset,
    grantedLevels: agencyContext.grantedLevels,
    effectiveLevels: agencyContext.effectiveLevels,
    overview: {
      authorized: true,
      appsCount: Number(projectsCountRow?.count ?? 0),
      enabledMonitorsCount: Number(activeMonitorsRow?.enabled_monitors ?? 0),
    },
    monitoring,
    deployments,
    domains,
    infrastructureAuthorized: effLevelSet.has('infrastructure') && effPermSet.has('projects.write'),
    adminAuthorized: effLevelSet.has('admin'),
    secretsAuthorized: effPermSet.has('projects.secrets'),
    auditAuthorized: effPermSet.has('audit.read'),
  };
}

export async function getMultiClientDashboard(
  env: WorkerEnv,
  auth: AuthContext,
  options?: { search?: string }
) {
  const homeOrgId = getHomeOrganizationId(auth);
  const homeMember = await env.DB.prepare(
    `SELECT role, custom_permissions_json FROM organization_members WHERE organization_id = ? AND user_id = ?`
  )
    .bind(homeOrgId, auth.userId)
    .first<{ role: Role; custom_permissions_json: string | null }>();

  if (!homeMember) {
    throw new Error('Active organization membership is required.');
  }

  let custom: Record<string, boolean> = {};
  try {
    custom = JSON.parse(homeMember.custom_permissions_json || '{}');
  } catch {
    custom = {};
  }
  const homePermissions = computeEffectivePermissions(homeMember.role, custom);

  const agency = await env.DB.prepare(`SELECT * FROM agency_profiles WHERE organization_id = ?`)
    .bind(homeOrgId)
    .first<AgencyProfileRow>();

  if (!agency) {
    return {
      agencyEnabled: false,
      clients: [],
      totals: {
        assignedClients: 0,
        openIncidents: 0,
        degradedOrFailingMonitors: 0,
        failedDeployments: 0,
      },
    };
  }

  const assignedRows = await env.DB.prepare(
    `SELECT r.client_organization_id, o.name AS client_name, o.slug AS client_slug
     FROM agency_client_relationships r
     JOIN organizations o ON o.id = r.client_organization_id
     JOIN agency_client_assignments a
       ON a.relationship_id = r.id
      AND a.agency_user_id = ?
      AND a.revoked_at IS NULL
     WHERE r.agency_organization_id = ? AND r.status = 'active'
     ORDER BY o.name ASC`
  )
    .bind(auth.userId, homeOrgId)
    .all<{ client_organization_id: string; client_name: string; client_slug: string }>();

  const q = (options?.search || '').trim().toLowerCase();
  const filteredRows = q
    ? assignedRows.results.filter(
        (r) => r.client_name.toLowerCase().includes(q) || r.client_slug.toLowerCase().includes(q)
      )
    : assignedRows.results;

  const clientSummaries = (
    await Promise.all(
      filteredRows.map((row) =>
        buildClientOperationalSummary(env, {
          agencyOrganizationId: homeOrgId,
          clientOrganizationId: row.client_organization_id,
          userId: auth.userId,
          homeRole: homeMember.role,
          homePermissions,
        })
      )
    )
  ).filter((s): s is NonNullable<typeof s> => s !== null);

  let openIncidents = 0;
  let degradedOrFailingMonitors = 0;
  let failedDeployments = 0;

  for (const item of clientSummaries) {
    const mon = item.monitoring as { authorized?: boolean; openIncidentsCount?: number; degradedCount?: number; failingCount?: number };
    if (mon.authorized) {
      openIncidents += Number(mon.openIncidentsCount || 0);
      degradedOrFailingMonitors += Number(mon.degradedCount || 0) + Number(mon.failingCount || 0);
    }
    const dep = item.deployments as { authorized?: boolean; failedDeployments?: number };
    if (dep.authorized) {
      failedDeployments += Number(dep.failedDeployments || 0);
    }
  }

  return {
    agencyEnabled: true,
    agencyStatus: agency.status,
    clients: clientSummaries,
    totals: {
      assignedClients: clientSummaries.length,
      openIncidents,
      degradedOrFailingMonitors,
      failedDeployments,
    },
  };
}

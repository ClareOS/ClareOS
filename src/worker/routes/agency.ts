import { Hono } from 'hono';
import { z } from 'zod';
import { redactSecrets } from '../crypto';
import {
  authMiddleware,
  checkRateLimit,
  getClientIp,
  parseCustomPermissions,
  recordAuditLog,
  requirePermission,
  requireVerifiedEmail,
} from '../security';
import {
  acceptAgencyClientInvitation,
  assignAgencyMemberToRelationship,
  buildClientOperationalSummary,
  createAgencyClientInvitation,
  createAgencyProfile,
  DELEGATED_ACCESS_LEVEL_CATALOG,
  getAgencyWorkspaceOverview,
  getClientDelegationControls,
  getHomeOrganizationId,
  getMultiClientDashboard,
  rejectOrRevokeAgencyInvitation,
  removeAgencyMemberFromRelationship,
  resolveDelegatedClientContext,
  transitionAgencyRelationshipStatus,
  updateAgencyProfile,
  updateClientRelationshipPermissions,
} from '../services/agency-service';
import {
  computeEffectivePermissions,
  hasPermission,
  type AppVariables,
  type DelegatedAccessLevel,
  type Role,
  type WorkerEnv,
} from '../types';

export const agencyRoutes = new Hono<{ Bindings: WorkerEnv; Variables: AppVariables }>();

const delegatedLevelSchema = z.enum([
  'overview',
  'monitoring',
  'deployments',
  'domains',
  'infrastructure',
  'admin',
]);

const profileCreateSchema = z.object({
  agencyName: z.string().trim().min(2).max(120),
  contactEmail: z.string().trim().email().nullable().optional(),
  description: z.string().trim().max(500).optional(),
});

const profileUpdateSchema = z.object({
  agencyName: z.string().trim().min(2).max(120).optional(),
  contactEmail: z.string().trim().email().nullable().optional(),
  description: z.string().trim().max(500).optional(),
  status: z.enum(['active', 'suspended']).optional(),
});

const invitationCreateSchema = z.object({
  targetIdentifier: z.string().trim().min(2).max(200),
  requestedLevels: z.array(delegatedLevelSchema).min(1).max(6).default(['overview']),
  notifyEmail: z.string().trim().email().nullable().optional(),
  message: z.string().trim().max(500).optional(),
  expiresInDays: z.number().int().min(1).max(30).optional(),
});

const invitationAcceptSchema = z.object({
  inviteToken: z.string().trim().min(16).optional(),
  grantedLevels: z.array(delegatedLevelSchema).min(1).max(6).optional(),
});

const updatePermissionsSchema = z.object({
  grantedLevels: z.array(delegatedLevelSchema).min(1).max(6),
  notes: z.string().trim().max(500).optional(),
});

const reasonSchema = z.object({
  reason: z.string().trim().max(400).optional(),
});

const assignmentSchema = z.object({
  agencyUserId: z.string().uuid(),
  maxLevels: z.array(delegatedLevelSchema).min(1).max(6).optional(),
});

function classifyServiceErrorStatus(message: string): 400 | 403 | 404 | 409 {
  const lower = message.toLowerCase();
  if (
    lower.includes('exit delegated client context') ||
    lower.includes('cannot access') ||
    lower.includes('cannot modify') ||
    lower.includes('only the') ||
    lower.includes('only an administrator') ||
    lower.includes('belongs to a different') ||
    lower.includes('agency sessions cannot')
  ) {
    return 403;
  }
  if (lower.includes('not found') || lower.includes('missing')) {
    return 404;
  }
  if (lower.includes('already')) {
    return 409;
  }
  return 400;
}

function handleAgencyError(c: any, err: unknown) {
  const msg = redactSecrets(err instanceof Error ? err.message : 'Agency operation failed');
  return c.json({ error: msg }, classifyServiceErrorStatus(msg));
}

function blockDelegatedContext(c: any, actionDescription: string) {
  const auth = c.get('auth');
  if (auth?.agencyContext?.isDelegatedContext) {
    return c.json(
      {
        error: `Delegated agency sessions cannot ${actionDescription}. Switch back to your agency workspace first.`,
        code: 'DELEGATED_CONTEXT_FORBIDDEN',
      },
      403
    );
  }
  return null;
}

agencyRoutes.get('/api/agency/access-levels', authMiddleware(), (c) => {
  return c.json({ levels: DELEGATED_ACCESS_LEVEL_CATALOG });
});

agencyRoutes.get('/api/agency/workspace', authMiddleware(), async (c) => {
  const auth = c.get('auth');
  try {
    const overview = await getAgencyWorkspaceOverview(c.env, auth);
    return c.json(overview);
  } catch (err) {
    return handleAgencyError(c, err);
  }
});

agencyRoutes.get('/api/agency/dashboard', authMiddleware(), async (c) => {
  const auth = c.get('auth');
  try {
    const search = c.req.query('search') || undefined;
    const dashboard = await getMultiClientDashboard(c.env, auth, { search });
    return c.json(dashboard);
  } catch (err) {
    return handleAgencyError(c, err);
  }
});

agencyRoutes.get('/api/agency/clients/:clientOrgId/summary', authMiddleware(), async (c) => {
  const auth = c.get('auth');
  const clientOrgId = c.req.param('clientOrgId') || '';
  const homeOrgId = getHomeOrganizationId(auth);

  const homeMember = await c.env.DB.prepare(
    `SELECT role, custom_permissions_json FROM organization_members WHERE organization_id = ? AND user_id = ?`
  )
    .bind(homeOrgId, auth.userId)
    .first<{ role: Role; custom_permissions_json: string | null }>();

  if (!homeMember) {
    return c.json({ error: 'Active agency organization membership is required.' }, 403);
  }

  const homePermissions = computeEffectivePermissions(
    homeMember.role,
    parseCustomPermissions(homeMember.custom_permissions_json)
  );

  const summary = await buildClientOperationalSummary(c.env, {
    agencyOrganizationId: homeOrgId,
    clientOrganizationId: clientOrgId,
    userId: auth.userId,
    homeRole: homeMember.role,
    homePermissions,
  });

  if (!summary) {
    return c.json(
      { error: 'Delegated access to this client organization is not authorized or has been revoked.' },
      403
    );
  }

  return c.json({ client: summary });
});

agencyRoutes.post(
  '/api/agency/profile',
  authMiddleware(),
  requirePermission('org.settings'),
  requireVerifiedEmail('delegation'),
  async (c) => {
    const blocked = blockDelegatedContext(c, 'create an agency workspace');
    if (blocked) return blocked;

    const body = await c.req.json().catch(() => null);
    const parsed = profileCreateSchema.safeParse(body);
    if (!parsed.success) {
      return c.json({ error: parsed.error.issues[0]?.message || 'Invalid agency profile payload' }, 400);
    }

    const auth = c.get('auth');
    try {
      const profile = await createAgencyProfile(c.env, auth, {
        agencyName: parsed.data.agencyName,
        contactEmail: parsed.data.contactEmail,
        description: parsed.data.description,
        ipAddress: getClientIp(c),
      });
      return c.json({ profile }, 201);
    } catch (err) {
      return handleAgencyError(c, err);
    }
  }
);

agencyRoutes.patch(
  '/api/agency/profile',
  authMiddleware(),
  requirePermission('org.settings'),
  requireVerifiedEmail('sensitive'),
  async (c) => {
    const blocked = blockDelegatedContext(c, 'update agency profile settings');
    if (blocked) return blocked;

    const body = await c.req.json().catch(() => null);
    const parsed = profileUpdateSchema.safeParse(body);
    if (!parsed.success) {
      return c.json({ error: parsed.error.issues[0]?.message || 'Invalid agency profile update' }, 400);
    }

    const auth = c.get('auth');
    try {
      const profile = await updateAgencyProfile(c.env, auth, {
        agencyName: parsed.data.agencyName,
        contactEmail: parsed.data.contactEmail,
        description: parsed.data.description,
        status: parsed.data.status,
        ipAddress: getClientIp(c),
      });
      return c.json({ profile });
    } catch (err) {
      return handleAgencyError(c, err);
    }
  }
);

agencyRoutes.post('/api/agency/context/switch', authMiddleware(), async (c) => {
  const auth = c.get('auth');
  const body = await c.req.json().catch(() => null);
  const parsed = z.object({ clientOrganizationId: z.string().uuid() }).safeParse(body);
  if (!parsed.success) {
    return c.json({ error: 'Valid clientOrganizationId UUID is required.' }, 400);
  }

  const homeOrgId = getHomeOrganizationId(auth);
  const homeMember = await c.env.DB.prepare(
    `SELECT m.role, m.custom_permissions_json, o.name AS org_name, o.slug AS org_slug
     FROM organization_members m
     JOIN organizations o ON o.id = m.organization_id
     WHERE m.organization_id = ? AND m.user_id = ?`
  )
    .bind(homeOrgId, auth.userId)
    .first<{ role: Role; custom_permissions_json: string | null; org_name: string; org_slug: string }>();

  if (!homeMember) {
    return c.json({ error: 'Home agency organization membership not found.' }, 403);
  }

  const homePermissions = computeEffectivePermissions(
    homeMember.role,
    parseCustomPermissions(homeMember.custom_permissions_json)
  );

  const resolution = await resolveDelegatedClientContext(c.env, {
    userId: auth.userId,
    homeOrganizationId: homeOrgId,
    homeOrganizationName: homeMember.org_name,
    homeOrganizationSlug: homeMember.org_slug,
    homeRole: homeMember.role,
    homePermissions,
    targetClientOrganizationId: parsed.data.clientOrganizationId,
  });

  if (!resolution.ok) {
    await recordAuditLog(c.env, {
      organizationId: homeOrgId,
      actorUserId: auth.userId,
      action: 'agency.context_switch_denied',
      resourceType: 'organization',
      resourceId: parsed.data.clientOrganizationId,
      status: 'denied',
      ipAddress: getClientIp(c),
      details: { code: resolution.code, reason: resolution.error },
    });
    return c.json(
      { error: resolution.error, code: resolution.code, clientContextDenied: true },
      403
    );
  }

  await c.env.DB.prepare(
    `UPDATE sessions
     SET active_client_relationship_id = ?, active_client_organization_id = ?
     WHERE id = ?`
  )
    .bind(
      resolution.agencyContext.relationshipId,
      resolution.agencyContext.clientOrganizationId,
      auth.sessionId
    )
    .run();

  await Promise.all([
    recordAuditLog(c.env, {
      organizationId: homeOrgId,
      actorUserId: auth.userId,
      action: 'agency.context_switched',
      resourceType: 'agency_client_relationship',
      resourceId: resolution.agencyContext.relationshipId,
      status: 'success',
      ipAddress: getClientIp(c),
      details: {
        clientOrganizationId: resolution.agencyContext.clientOrganizationId,
        clientOrganizationName: resolution.agencyContext.clientOrganizationName,
        effectiveLevels: resolution.agencyContext.effectiveLevels,
      },
    }),
    recordAuditLog(c.env, {
      organizationId: resolution.agencyContext.clientOrganizationId,
      actorUserId: auth.userId,
      action: 'agency.delegated_session_started',
      resourceType: 'agency_client_relationship',
      resourceId: resolution.agencyContext.relationshipId,
      status: 'success',
      ipAddress: getClientIp(c),
      details: {
        agencyOrganizationId: homeOrgId,
        agencyName: resolution.agencyContext.agencyName,
        effectiveLevels: resolution.agencyContext.effectiveLevels,
      },
    }),
  ]);

  return c.json({
    agencyContext: resolution.agencyContext,
    delegatedRole: resolution.delegatedRole,
    effectivePermissions: resolution.effectivePermissions,
  });
});

agencyRoutes.post('/api/agency/context/clear', authMiddleware(), async (c) => {
  const auth = c.get('auth');
  await c.env.DB.prepare(
    `UPDATE sessions
     SET active_client_relationship_id = NULL, active_client_organization_id = NULL
     WHERE id = ?`
  )
    .bind(auth.sessionId)
    .run();

  if (auth.agencyContext?.isDelegatedContext) {
    await recordAuditLog(c.env, {
      organizationId: auth.agencyContext.homeOrganizationId,
      actorUserId: auth.userId,
      action: 'agency.context_cleared',
      resourceType: 'agency_client_relationship',
      resourceId: auth.agencyContext.relationshipId,
      status: 'success',
      ipAddress: getClientIp(c),
      details: { clientOrganizationId: auth.agencyContext.clientOrganizationId },
    });
  }

  return c.json({ success: true });
});

agencyRoutes.post(
  '/api/agency/invitations',
  authMiddleware(),
  requirePermission('org.settings'),
  requireVerifiedEmail('delegation'),
  async (c) => {
    const blocked = blockDelegatedContext(c, 'invite client organizations');
    if (blocked) return blocked;

    const auth = c.get('auth');
    const rl = await checkRateLimit(c.env, `agency_invite:${auth.organizationId}`, 25, 3600);
    if (rl.unavailable) {
      return c.json({ error: 'Rate limiting service is temporarily unavailable.' }, 503);
    }
    if (!rl.allowed) {
      return c.json({ error: 'Too many agency invitation attempts. Try again later.' }, 429);
    }

    const body = await c.req.json().catch(() => null);
    const parsed = invitationCreateSchema.safeParse(body);
    if (!parsed.success) {
      return c.json({ error: parsed.error.issues[0]?.message || 'Invalid invitation payload' }, 400);
    }

    try {
      const invitation = await createAgencyClientInvitation(c.env, auth, {
        side: 'agency',
        targetIdentifier: parsed.data.targetIdentifier,
        requestedLevels: parsed.data.requestedLevels as DelegatedAccessLevel[],
        notifyEmail: parsed.data.notifyEmail,
        message: parsed.data.message,
        expiresInDays: parsed.data.expiresInDays,
        ipAddress: getClientIp(c),
      });
      return c.json({ invitation }, 201);
    } catch (err) {
      return handleAgencyError(c, err);
    }
  }
);

agencyRoutes.post(
  '/api/agency/client/invitations',
  authMiddleware(),
  requirePermission('org.settings'),
  requireVerifiedEmail('delegation'),
  async (c) => {
    const blocked = blockDelegatedContext(c, 'invite an agency organization');
    if (blocked) return blocked;

    const auth = c.get('auth');
    const rl = await checkRateLimit(c.env, `client_agency_invite:${auth.organizationId}`, 25, 3600);
    if (rl.unavailable) {
      return c.json({ error: 'Rate limiting service is temporarily unavailable.' }, 503);
    }
    if (!rl.allowed) {
      return c.json({ error: 'Too many agency invitation attempts. Try again later.' }, 429);
    }

    const body = await c.req.json().catch(() => null);
    const parsed = invitationCreateSchema.safeParse(body);
    if (!parsed.success) {
      return c.json({ error: parsed.error.issues[0]?.message || 'Invalid invitation payload' }, 400);
    }

    try {
      const invitation = await createAgencyClientInvitation(c.env, auth, {
        side: 'client',
        targetIdentifier: parsed.data.targetIdentifier,
        requestedLevels: parsed.data.requestedLevels as DelegatedAccessLevel[],
        notifyEmail: parsed.data.notifyEmail,
        message: parsed.data.message,
        expiresInDays: parsed.data.expiresInDays,
        ipAddress: getClientIp(c),
      });
      return c.json({ invitation }, 201);
    } catch (err) {
      return handleAgencyError(c, err);
    }
  }
);

agencyRoutes.post(
  '/api/agency/invitations/accept',
  authMiddleware(),
  requirePermission('org.settings'),
  requireVerifiedEmail('delegation'),
  async (c) => {
    const blocked = blockDelegatedContext(c, 'accept an agency invitation');
    if (blocked) return blocked;

    const body = await c.req.json().catch(() => null);
    const parsed = invitationAcceptSchema
      .extend({ inviteToken: z.string().trim().min(16) })
      .safeParse(body);
    if (!parsed.success) {
      return c.json({ error: parsed.error.issues[0]?.message || 'Valid inviteToken is required' }, 400);
    }

    const auth = c.get('auth');
    try {
      const relationship = await acceptAgencyClientInvitation(c.env, auth, {
        inviteToken: parsed.data.inviteToken,
        grantedLevels: parsed.data.grantedLevels as DelegatedAccessLevel[] | undefined,
        ipAddress: getClientIp(c),
      });
      return c.json({ relationship });
    } catch (err) {
      return handleAgencyError(c, err);
    }
  }
);

agencyRoutes.post(
  '/api/agency/invitations/:id/accept',
  authMiddleware(),
  requirePermission('org.settings'),
  requireVerifiedEmail('delegation'),
  async (c) => {
    const blocked = blockDelegatedContext(c, 'accept an agency invitation');
    if (blocked) return blocked;

    const invitationId = c.req.param('id') || '';
    const body = await c.req.json().catch(() => ({}));
    const parsed = invitationAcceptSchema.safeParse(body ?? {});
    if (!parsed.success) {
      return c.json({ error: parsed.error.issues[0]?.message || 'Invalid acceptance payload' }, 400);
    }

    const auth = c.get('auth');
    try {
      const relationship = await acceptAgencyClientInvitation(c.env, auth, {
        invitationId,
        grantedLevels: parsed.data.grantedLevels as DelegatedAccessLevel[] | undefined,
        ipAddress: getClientIp(c),
      });
      return c.json({ relationship });
    } catch (err) {
      return handleAgencyError(c, err);
    }
  }
);

agencyRoutes.post(
  '/api/agency/invitations/:id/reject',
  authMiddleware(),
  requirePermission('org.settings'),
  requireVerifiedEmail('delegation'),
  async (c) => {
    const blocked = blockDelegatedContext(c, 'reject an agency invitation');
    if (blocked) return blocked;

    const auth = c.get('auth');
    try {
      const result = await rejectOrRevokeAgencyInvitation(c.env, auth, {
        invitationId: c.req.param('id') || '',
        mode: 'reject',
        ipAddress: getClientIp(c),
      });
      return c.json({ invitation: result });
    } catch (err) {
      return handleAgencyError(c, err);
    }
  }
);

agencyRoutes.post(
  '/api/agency/invitations/:id/revoke',
  authMiddleware(),
  requirePermission('org.settings'),
  requireVerifiedEmail('delegation'),
  async (c) => {
    const blocked = blockDelegatedContext(c, 'revoke an agency invitation');
    if (blocked) return blocked;

    const auth = c.get('auth');
    try {
      const result = await rejectOrRevokeAgencyInvitation(c.env, auth, {
        invitationId: c.req.param('id') || '',
        mode: 'revoke',
        ipAddress: getClientIp(c),
      });
      return c.json({ invitation: result });
    } catch (err) {
      return handleAgencyError(c, err);
    }
  }
);

agencyRoutes.get('/api/agency/client/controls', authMiddleware(), requirePermission('org.settings'), async (c) => {
  const blocked = blockDelegatedContext(c, 'view client delegation controls');
  if (blocked) return blocked;

  const auth = c.get('auth');
  try {
    const controls = await getClientDelegationControls(c.env, auth);
    return c.json(controls);
  } catch (err) {
    return handleAgencyError(c, err);
  }
});

agencyRoutes.patch(
  '/api/agency/client/relationships/:id/permissions',
  authMiddleware(),
  requirePermission('org.settings'),
  requireVerifiedEmail('sensitive'),
  async (c) => {
    const blocked = blockDelegatedContext(c, 'modify client delegation permissions');
    if (blocked) return blocked;

    const body = await c.req.json().catch(() => null);
    const parsed = updatePermissionsSchema.safeParse(body);
    if (!parsed.success) {
      return c.json({ error: parsed.error.issues[0]?.message || 'Invalid permissions payload' }, 400);
    }

    const auth = c.get('auth');
    try {
      const relationship = await updateClientRelationshipPermissions(c.env, auth, {
        relationshipId: c.req.param('id') || '',
        grantedLevels: parsed.data.grantedLevels as DelegatedAccessLevel[],
        notes: parsed.data.notes,
        ipAddress: getClientIp(c),
      });
      return c.json({ relationship });
    } catch (err) {
      return handleAgencyError(c, err);
    }
  }
);

agencyRoutes.post(
  '/api/agency/client/relationships/:id/suspend',
  authMiddleware(),
  requirePermission('org.settings'),
  requireVerifiedEmail('sensitive'),
  async (c) => {
    const blocked = blockDelegatedContext(c, 'suspend an agency relationship');
    if (blocked) return blocked;

    const body = await c.req.json().catch(() => ({}));
    const parsed = reasonSchema.safeParse(body ?? {});
    const auth = c.get('auth');
    try {
      const relationship = await transitionAgencyRelationshipStatus(c.env, auth, {
        relationshipId: c.req.param('id') || '',
        side: 'client',
        action: 'suspend',
        reason: parsed.success ? parsed.data.reason : undefined,
        ipAddress: getClientIp(c),
      });
      return c.json({ relationship });
    } catch (err) {
      return handleAgencyError(c, err);
    }
  }
);

agencyRoutes.post(
  '/api/agency/client/relationships/:id/restore',
  authMiddleware(),
  requirePermission('org.settings'),
  requireVerifiedEmail('sensitive'),
  async (c) => {
    const blocked = blockDelegatedContext(c, 'restore an agency relationship');
    if (blocked) return blocked;

    const auth = c.get('auth');
    try {
      const relationship = await transitionAgencyRelationshipStatus(c.env, auth, {
        relationshipId: c.req.param('id') || '',
        side: 'client',
        action: 'restore',
        ipAddress: getClientIp(c),
      });
      return c.json({ relationship });
    } catch (err) {
      return handleAgencyError(c, err);
    }
  }
);

agencyRoutes.post(
  '/api/agency/client/relationships/:id/revoke',
  authMiddleware(),
  requirePermission('org.settings'),
  requireVerifiedEmail('sensitive'),
  async (c) => {
    const blocked = blockDelegatedContext(c, 'revoke an agency relationship');
    if (blocked) return blocked;

    const body = await c.req.json().catch(() => ({}));
    const parsed = reasonSchema.safeParse(body ?? {});
    const auth = c.get('auth');
    try {
      const relationship = await transitionAgencyRelationshipStatus(c.env, auth, {
        relationshipId: c.req.param('id') || '',
        side: 'client',
        action: 'revoke',
        reason: parsed.success ? parsed.data.reason : undefined,
        ipAddress: getClientIp(c),
      });
      return c.json({ relationship });
    } catch (err) {
      return handleAgencyError(c, err);
    }
  }
);

agencyRoutes.post(
  '/api/agency/relationships/:id/suspend',
  authMiddleware(),
  requirePermission('org.settings'),
  requireVerifiedEmail('sensitive'),
  async (c) => {
    const blocked = blockDelegatedContext(c, 'suspend a client relationship');
    if (blocked) return blocked;

    const body = await c.req.json().catch(() => ({}));
    const parsed = reasonSchema.safeParse(body ?? {});
    const auth = c.get('auth');
    try {
      const relationship = await transitionAgencyRelationshipStatus(c.env, auth, {
        relationshipId: c.req.param('id') || '',
        side: 'agency',
        action: 'suspend',
        reason: parsed.success ? parsed.data.reason : undefined,
        ipAddress: getClientIp(c),
      });
      return c.json({ relationship });
    } catch (err) {
      return handleAgencyError(c, err);
    }
  }
);

agencyRoutes.post(
  '/api/agency/relationships/:id/revoke',
  authMiddleware(),
  requirePermission('org.settings'),
  requireVerifiedEmail('sensitive'),
  async (c) => {
    const blocked = blockDelegatedContext(c, 'remove a client relationship');
    if (blocked) return blocked;

    const body = await c.req.json().catch(() => ({}));
    const parsed = reasonSchema.safeParse(body ?? {});
    const auth = c.get('auth');
    try {
      const relationship = await transitionAgencyRelationshipStatus(c.env, auth, {
        relationshipId: c.req.param('id') || '',
        side: 'agency',
        action: 'revoke',
        reason: parsed.success ? parsed.data.reason : undefined,
        ipAddress: getClientIp(c),
      });
      return c.json({ relationship });
    } catch (err) {
      return handleAgencyError(c, err);
    }
  }
);

agencyRoutes.post(
  '/api/agency/relationships/:id/assignments',
  authMiddleware(),
  requirePermission('team.write'),
  requireVerifiedEmail('delegation'),
  async (c) => {
    const blocked = blockDelegatedContext(c, 'assign agency team members');
    if (blocked) return blocked;

    const body = await c.req.json().catch(() => null);
    const parsed = assignmentSchema.safeParse(body);
    if (!parsed.success) {
      return c.json({ error: parsed.error.issues[0]?.message || 'Invalid assignment payload' }, 400);
    }

    const auth = c.get('auth');
    try {
      const assignment = await assignAgencyMemberToRelationship(c.env, auth, {
        relationshipId: c.req.param('id') || '',
        agencyUserId: parsed.data.agencyUserId,
        maxLevels: parsed.data.maxLevels as DelegatedAccessLevel[] | undefined,
        ipAddress: getClientIp(c),
      });
      return c.json({ assignment });
    } catch (err) {
      return handleAgencyError(c, err);
    }
  }
);

agencyRoutes.delete(
  '/api/agency/relationships/:id/assignments/:userId',
  authMiddleware(),
  requirePermission('team.write'),
  requireVerifiedEmail('delegation'),
  async (c) => {
    const blocked = blockDelegatedContext(c, 'unassign agency team members');
    if (blocked) return blocked;

    const auth = c.get('auth');
    try {
      const result = await removeAgencyMemberFromRelationship(c.env, auth, {
        relationshipId: c.req.param('id') || '',
        agencyUserId: c.req.param('userId') || '',
        ipAddress: getClientIp(c),
      });
      return c.json(result);
    } catch (err) {
      return handleAgencyError(c, err);
    }
  }
);

agencyRoutes.get('/api/agency/team', authMiddleware(), async (c) => {
  const blocked = blockDelegatedContext(c, 'inspect agency team membership');
  if (blocked) return blocked;

  const auth = c.get('auth');
  if (!hasPermission(auth, 'team.read') && !hasPermission(auth, 'org.settings')) {
    return c.json({ error: 'Forbidden: requires team.read or org.settings permission' }, 403);
  }

  const rows = await c.env.DB.prepare(
    `SELECT u.id AS user_id, u.email, u.full_name, u.mfa_enabled, m.role, m.created_at
     FROM organization_members m
     JOIN users u ON u.id = m.user_id
     WHERE m.organization_id = ?
     ORDER BY m.created_at ASC`
  )
    .bind(auth.organizationId)
    .all<{
      user_id: string;
      email: string;
      full_name: string;
      mfa_enabled: number;
      role: Role;
      created_at: string;
    }>();

  return c.json({
    members: rows.results.map((r) => ({
      userId: r.user_id,
      email: r.email,
      fullName: r.full_name,
      role: r.role,
      mfaEnabled: r.mfa_enabled === 1,
      createdAt: r.created_at,
    })),
  });
});

agencyRoutes.get('/api/agency/audit', authMiddleware(), async (c) => {
  const blocked = blockDelegatedContext(c, 'inspect home organization agency audit records');
  if (blocked) return blocked;

  const auth = c.get('auth');
  if (!hasPermission(auth, 'audit.read') && !hasPermission(auth, 'org.settings')) {
    return c.json({ error: 'Forbidden: requires audit.read or org.settings permission' }, 403);
  }

  const rows = await c.env.DB.prepare(
    `SELECT a.id, a.action, a.resource_type, a.resource_id, a.status, a.ip_address, a.details_json, a.created_at,
            u.email AS actor_email, u.full_name AS actor_name
     FROM audit_logs a
     LEFT JOIN users u ON u.id = a.actor_user_id
     WHERE a.organization_id = ? AND a.action LIKE 'agency.%'
     ORDER BY a.created_at DESC
     LIMIT 60`
  )
    .bind(auth.organizationId)
    .all<Record<string, unknown>>();

  return c.json({
    events: rows.results.map((r) => ({
      id: String(r.id),
      action: String(r.action),
      resourceType: String(r.resource_type),
      resourceId: r.resource_id ? String(r.resource_id) : null,
      status: String(r.status),
      actorEmail: r.actor_email ? String(r.actor_email) : null,
      actorName: r.actor_name ? String(r.actor_name) : null,
      details: (() => {
        try {
          return JSON.parse(String(r.details_json || '{}'));
        } catch {
          return {};
        }
      })(),
      createdAt: String(r.created_at),
    })),
  });
});

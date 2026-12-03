import { Hono } from 'hono';
import { z } from 'zod';
import { redactSecrets } from '../crypto';
import {
  ZipValidationError,
  authMiddleware,
  checkRateLimit,
  getClientIp,
  recordAuditLog,
  requirePermission,
  requireRole,
  requireVerifiedEmail,
} from '../security';
import {
  GitTriggerConflictError,
  createGitTrigger,
  executeGitTriggerDeployment,
  listGitDeliveries,
  listGitTriggers,
  processGithubWebhook,
  updateGitTrigger,
  type GitTriggerRow,
} from '../services/git-deploy';
import {
  ArchiveLimitExceededError,
  GitSyncError,
  isSafeRepoFullName,
  syncProjectFilesFromGithub,
} from '../services/git-source';
import type { AppVariables, WorkerEnv } from '../types';

const gitRoutes = new Hono<{ Bindings: WorkerEnv; Variables: AppVariables }>();
const MAX_WEBHOOK_BYTES = 2 * 1024 * 1024;

const createTriggerSchema = z.object({
  projectId: z.string().uuid(),
  repoFullName: z
    .string()
    .min(3)
    .max(200)
    .regex(/^[A-Za-z0-9_.-]+\/[A-Za-z0-9_.-]+$/, 'Repository must be in owner/repo format'),
  branchPattern: z.string().min(1).max(160).default('main'),
  environmentName: z.string().min(1).max(60).default('production'),
  deployMode: z.enum(['create-new', 'update-existing']).default('update-existing'),
  targetAccountIds: z.array(z.string().uuid()).min(1).max(200),
  scriptNameOverride: z
    .string()
    .max(63)
    .regex(/^[a-z0-9-]+$/)
    .nullable()
    .optional(),
  webhookSecret: z.string().min(8).max(256).optional(),
  githubToken: z.string().min(1).max(512).optional(),
});

const patchTriggerSchema = z.object({
  enabled: z.boolean().optional(),
  branchPattern: z.string().min(1).max(160).optional(),
  environmentName: z.string().min(1).max(60).optional(),
  deployMode: z.enum(['create-new', 'update-existing']).optional(),
  targetAccountIds: z.array(z.string().uuid()).min(1).max(200).optional(),
  scriptNameOverride: z
    .string()
    .max(63)
    .regex(/^[a-z0-9-]+$/)
    .nullable()
    .optional(),
  rotateSecret: z.boolean().optional(),
  githubToken: z.string().max(512).nullable().optional(),
});

// Public GitHub Webhook Receiver (authenticated via webhook_token + HMAC-SHA256 X-Hub-Signature-256)
gitRoutes.post('/api/webhooks/git/:token', async (c) => {
  const webhookToken = c.req.param('token') || '';
  const ip = getClientIp(c);

  const [tokRl, ipRl] = await Promise.all([
    checkRateLimit(c.env, `git_webhook_tok:${webhookToken}`, 60, 60),
    checkRateLimit(c.env, `git_webhook_ip:${ip}`, 120, 60),
  ]);
  if (tokRl.unavailable || ipRl.unavailable) {
    return c.json({ error: 'Rate limiting service is temporarily unavailable' }, 503);
  }
  if (!tokRl.allowed || !ipRl.allowed) {
    return c.json({ error: 'Too many webhook requests' }, 429);
  }

  const contentLength = Number(c.req.header('content-length') || 0);
  if (Number.isFinite(contentLength) && contentLength > MAX_WEBHOOK_BYTES) {
    return c.json({ error: `Webhook payload exceeds maximum size (${MAX_WEBHOOK_BYTES} bytes)` }, 413);
  }
  const rawBody = await c.req.text();
  if (new TextEncoder().encode(rawBody).length > MAX_WEBHOOK_BYTES) {
    return c.json({ error: `Webhook payload exceeds maximum size (${MAX_WEBHOOK_BYTES} bytes)` }, 413);
  }
  const signatureHeader = c.req.header('X-Hub-Signature-256') || c.req.header('x-hub-signature-256');
  const eventType = (c.req.header('X-GitHub-Event') || c.req.header('x-github-event') || '').trim();
  const deliveryId = c.req.header('X-GitHub-Delivery') || c.req.header('x-github-delivery');

  if (!eventType) {
    return c.json({ error: 'Missing X-GitHub-Event header' }, 400);
  }

  const result = await processGithubWebhook(c.env, {
    webhookToken,
    rawBody,
    signatureHeader,
    eventType,
    deliveryId,
  });

  return c.json(result.body, result.httpStatus as 200 | 202 | 400 | 401 | 403 | 404 | 413 | 502);
});

gitRoutes.get('/api/git/triggers', authMiddleware(), requirePermission('projects.read'), async (c) => {
  const auth = c.get('auth');
  const [triggers, deliveries] = await Promise.all([
    listGitTriggers(c.env, auth.organizationId),
    listGitDeliveries(c.env, auth.organizationId),
  ]);
  const ghClientId = c.env.GITHUB_INTEGRATION_CLIENT_ID || process.env.GITHUB_INTEGRATION_CLIENT_ID;
  const ghClientSecret = c.env.GITHUB_INTEGRATION_CLIENT_SECRET || process.env.GITHUB_INTEGRATION_CLIENT_SECRET;
  const ghAppId = c.env.APP_ID_GITHUB || process.env.APP_ID_GITHUB;
  const ghAppPrivateKey = c.env.APP_PRIVATE_KEY_GITHUB || process.env.APP_PRIVATE_KEY_GITHUB;
  return c.json({
    triggers,
    deliveries,
    githubIntegrationConfigured: Boolean((ghClientId && ghClientSecret) || (ghAppId && ghAppPrivateKey)),
  });
});

// Domain B: Import source files from a GitHub repository into a Worker Project
gitRoutes.post('/api/git/import-repo', authMiddleware(), requireVerifiedEmail('sensitive'), requirePermission('projects.write'), async (c) => {
  const auth = c.get('auth');
  const body = await c.req.json().catch(() => null);
  const parsed = z
    .object({
      projectId: z.string().uuid(),
      repoFullName: z
        .string()
        .min(3)
        .max(200)
        .regex(/^[A-Za-z0-9_.-]+\/[A-Za-z0-9_.-]+$/),
      ref: z.string().min(1).max(120).optional().default('main'),
      subdir: z.string().max(160).optional(),
      githubToken: z.string().max(512).optional(),
    })
    .safeParse(body);

  if (!parsed.success || !isSafeRepoFullName(parsed.data.repoFullName)) {
    return c.json({ error: 'Invalid GitHub repository import payload' }, 400);
  }

  const project = await c.env.DB.prepare(
    `SELECT id, name, main_module FROM worker_projects WHERE id = ? AND organization_id = ?`
  )
    .bind(parsed.data.projectId, auth.organizationId)
    .first<{ id: string; name: string; main_module: string }>();

  if (!project) {
    return c.json({ error: 'Worker project not found' }, 404);
  }

  try {
    const syncRes = await syncProjectFilesFromGithub(c.env, {
      organizationId: auth.organizationId,
      projectId: project.id,
      mainModule: project.main_module,
      repoFullName: parsed.data.repoFullName,
      ref: parsed.data.ref,
      subdir: parsed.data.subdir,
      githubToken: parsed.data.githubToken,
      pruneDeletedGitFiles: false,
      validateAgainstMainModule: false,
      managedSource: 'git',
    });

    await recordAuditLog(c.env, {
      organizationId: auth.organizationId,
      actorUserId: auth.userId,
      action: 'project.github_imported',
      resourceType: 'worker_project',
      resourceId: project.id,
      status: 'success',
      ipAddress: getClientIp(c),
      details: { repo: parsed.data.repoFullName, ref: parsed.data.ref, fileCount: syncRes.syncedCount },
    });

    return c.json({ importedCount: syncRes.syncedCount, files: syncRes.files }, 201);
  } catch (err) {
    if (err instanceof ArchiveLimitExceededError || err instanceof ZipValidationError) {
      return c.json({ error: err.message }, err.status);
    }
    if (err instanceof GitSyncError) {
      return c.json({ error: redactSecrets(err.message) }, err.httpStatus as 400 | 404 | 413 | 502);
    }
    return c.json({ error: redactSecrets(err instanceof Error ? err.message : 'GitHub import failed') }, 400);
  }
});

gitRoutes.post('/api/git/triggers', authMiddleware(), requireVerifiedEmail('sensitive'), requirePermission('projects.write'), async (c) => {
  const auth = c.get('auth');
  const body = await c.req.json().catch(() => null);
  const parsed = createTriggerSchema.safeParse(body);
  if (!parsed.success || !isSafeRepoFullName(parsed.data.repoFullName)) {
    return c.json({ error: 'Invalid Git trigger configuration' }, 400);
  }

  try {
    const created = await createGitTrigger(c.env, {
      organizationId: auth.organizationId,
      userId: auth.userId,
      ...parsed.data,
    });

    await recordAuditLog(c.env, {
      organizationId: auth.organizationId,
      actorUserId: auth.userId,
      action: 'git_trigger.created',
      resourceType: 'project_git_trigger',
      resourceId: created.trigger?.id,
      status: 'success',
      ipAddress: getClientIp(c),
      details: { repo: parsed.data.repoFullName, branch: parsed.data.branchPattern },
    });

    return c.json(created, 201);
  } catch (err) {
    if (err instanceof GitTriggerConflictError) {
      return c.json({ error: redactSecrets(err.message) }, 409);
    }
    return c.json({ error: redactSecrets(err instanceof Error ? err.message : 'Failed to create Git trigger') }, 400);
  }
});

gitRoutes.patch('/api/git/triggers/:id', authMiddleware(), requireVerifiedEmail('sensitive'), requirePermission('projects.write'), async (c) => {
  const auth = c.get('auth');
  const id = c.req.param('id') || '';
  const body = await c.req.json().catch(() => null);
  const parsed = patchTriggerSchema.safeParse(body);
  if (!parsed.success) {
    return c.json({ error: 'Invalid trigger update payload', issues: parsed.error.flatten() }, 400);
  }

  try {
    const updated = await updateGitTrigger(c.env, {
      organizationId: auth.organizationId,
      triggerId: id,
      ...parsed.data,
    });

    await recordAuditLog(c.env, {
      organizationId: auth.organizationId,
      actorUserId: auth.userId,
      action: 'git_trigger.updated',
      resourceType: 'project_git_trigger',
      resourceId: id,
      status: 'success',
      ipAddress: getClientIp(c),
      details: { rotatedSecret: Boolean(parsed.data.rotateSecret), enabled: parsed.data.enabled },
    });

    return c.json(updated);
  } catch (err) {
    if (err instanceof GitTriggerConflictError) {
      return c.json({ error: redactSecrets(err.message) }, 409);
    }
    return c.json({ error: redactSecrets(err instanceof Error ? err.message : 'Failed to update Git trigger') }, 400);
  }
});

gitRoutes.post('/api/git/triggers/:id/test', authMiddleware(), requireVerifiedEmail('sensitive'), requirePermission('projects.write'), async (c) => {
  const auth = c.get('auth');
  const id = c.req.param('id');
  const trigger = await c.env.DB.prepare(
    `SELECT * FROM project_git_triggers WHERE id = ? AND organization_id = ?`
  )
    .bind(id, auth.organizationId)
    .first<GitTriggerRow>();

  if (!trigger) {
    return c.json({ error: 'Git trigger not found' }, 404);
  }

  const branch = trigger.branch_pattern.split(',')[0]?.trim().replace(/\*/g, 'main') || 'main';
  const result = await executeGitTriggerDeployment(c.env, trigger, {
    deliveryId: `manual-${Date.now()}`,
    eventType: 'manual_test',
    branch,
    commitSha: 'manual-dispatch',
    commitMessage: 'Manual test trigger from ClareOS dashboard',
    pusher: auth.email,
    overrideUserId: auth.userId,
  });

  return c.json(result.body, result.httpStatus as 200 | 202 | 400 | 404 | 409);
});

gitRoutes.delete('/api/git/triggers/:id', authMiddleware(), requireVerifiedEmail('sensitive'), requirePermission('projects.write'), requireRole('org_admin'), async (c) => {
  const auth = c.get('auth');
  const id = c.req.param('id') || '';
  const res = await c.env.DB.prepare(
    `DELETE FROM project_git_triggers WHERE id = ? AND organization_id = ?`
  )
    .bind(id, auth.organizationId)
    .run();

  if (!res.meta?.changes) {
    return c.json({ error: 'Git trigger not found' }, 404);
  }

  await recordAuditLog(c.env, {
    organizationId: auth.organizationId,
    actorUserId: auth.userId,
    action: 'git_trigger.deleted',
    resourceType: 'project_git_trigger',
    resourceId: id,
    status: 'success',
    ipAddress: getClientIp(c),
  });

  return c.json({ success: true });
});

export { gitRoutes };

import { Hono } from 'hono';
import { z } from 'zod';
import { redactSecrets } from '../crypto';
import {
  authMiddleware,
  checkRateLimit,
  getClientIp,
  recordAuditLog,
  requireDelegatedAccessLevel,
  requirePermission,
  requireVerifiedEmail,
} from '../security';
import {
  applyTemplateToCreateApplication,
  applyTemplateUpdateProposal,
  buildTemplateApplicationPlan,
  compareApplicationWithTemplate,
  createOrganizationTemplate,
  deleteOrganizationTemplate,
  deriveTemplateBlueprintFromProject,
  duplicateTemplate,
  getTemplateDetail,
  listTemplates,
  proposeTemplateUpdateForApplication,
  publishNewTemplateVersion,
  setTemplateArchiveState,
  TemplateServiceError,
  validateTemplateBlueprint,
} from '../services/templates-service';
import { hasPermission, type AppVariables, type WorkerEnv } from '../types';
import type { TemplateBlueprint } from '../../types/api';

const templateRoutes = new Hono<{ Bindings: WorkerEnv; Variables: AppVariables }>();

const parameterSchema = z.object({
  key: z.string().min(1).max(64),
  label: z.string().min(1).max(120),
  description: z.string().max(400).optional(),
  type: z.enum(['string', 'select', 'boolean', 'resource_name', 'hostname', 'command']),
  required: z.boolean(),
  defaultValue: z.union([z.string(), z.boolean()]).optional(),
  allowedValues: z.array(z.string().max(120)).max(40).optional(),
  pattern: z.string().max(240).optional(),
  minLength: z.number().int().min(0).max(500).optional(),
  maxLength: z.number().int().min(1).max(5000).optional(),
  target: z
    .enum([
      'app_name',
      'slug',
      'framework',
      'compatibility_date',
      'resource_name',
      'domain',
      'route_pattern',
      'build_command',
      'assets_directory',
      'var',
    ])
    .optional(),
});

const resourceDeclSchema = z.object({
  bindingName: z.string().min(1).max(64),
  bindingType: z.enum(['d1', 'kv_namespace', 'r2_bucket', 'queue', 'durable_object_namespace', 'service']),
  defaultNameTemplate: z.string().max(120),
  parameterKey: z.string().max(64).optional(),
  description: z.string().max(400).optional(),
  required: z.boolean(),
  className: z.string().max(120).optional(),
  scriptName: z.string().max(120).optional(),
  environment: z.string().max(64).optional(),
});

const envVarDeclSchema = z.object({
  name: z.string().min(1).max(64),
  defaultValue: z.string().max(5000),
  parameterKey: z.string().max(64).optional(),
  description: z.string().max(400).optional(),
  required: z.boolean(),
});

const secretDeclSchema = z.object({
  name: z.string().min(1).max(64),
  description: z.string().max(400).default(''),
  required: z.boolean(),
  placeholderHint: z.string().max(240).optional(),
});

const starterFileSchema = z.object({
  filePath: z.string().min(1).max(240),
  contentText: z.string().max(250_000),
});

const blueprintSchema: z.ZodType<TemplateBlueprint> = z.object({
  category: z.enum(['api', 'full-stack', 'async-workers', 'automation', 'gateway-proxy', 'custom']),
  applicationType: z.enum([
    'worker-api',
    'full-stack-app',
    'queue-worker',
    'scheduled-worker',
    'proxy-service',
    'custom',
  ]),
  compatibility: z.object({
    runtime: z.literal('cloudflare-workers'),
    framework: z.string().min(1).max(120),
    minCompatibilityDate: z.string().min(4).max(20),
    previewCompatible: z.boolean(),
    previewNotes: z.string().max(500).optional(),
    requiredCapabilities: z.array(z.string().max(80)).max(20).optional(),
  }),
  runtime: z.object({
    mainModule: z.string().min(1).max(240),
    compatibilityDate: z.string().min(4).max(20),
    compatibilityFlags: z.array(z.string().max(80)).max(32),
    observabilityEnabled: z.boolean(),
  }),
  wrangler: z.object({
    format: z.enum(['toml', 'jsonc']),
    build: z
      .object({
        command: z.string().max(500).optional(),
        cwd: z.string().max(240).optional(),
        watch_dir: z.union([z.string().max(240), z.array(z.string().max(240))]).optional(),
      })
      .nullable()
      .optional(),
    assets: z
      .object({
        directory: z.string().max(240).optional(),
        binding: z.string().max(64).optional(),
        html_handling: z.string().max(80).optional(),
        not_found_handling: z.string().max(80).optional(),
      })
      .nullable()
      .optional(),
    queuesConsumers: z
      .array(
        z.object({
          queue: z.string().max(120),
          max_batch_size: z.number().optional(),
          max_batch_timeout: z.number().optional(),
          max_retries: z.number().optional(),
          dead_letter_queue: z.string().max(120).optional(),
        })
      )
      .optional(),
    durableObjects: z
      .array(
        z.object({
          name: z.string().max(64),
          class_name: z.string().max(120),
          script_name: z.string().max(120).optional(),
        })
      )
      .optional(),
    migrations: z
      .array(
        z.object({
          tag: z.string().max(80),
          new_classes: z.array(z.string().max(120)).optional(),
          new_sqlite_classes: z.array(z.string().max(120)).optional(),
        })
      )
      .optional(),
    services: z
      .array(
        z.object({
          binding: z.string().max(64),
          service: z.string().max(120),
          environment: z.string().max(64).optional(),
        })
      )
      .optional(),
    preservedUnknown: z.record(z.string(), z.unknown()).optional(),
  }),
  resources: z.array(resourceDeclSchema).max(40),
  envVars: z.array(envVarDeclSchema).max(80),
  secretDeclarations: z.array(secretDeclSchema).max(50),
  routing: z.object({
    mode: z.enum(['workers_dev', 'custom_domain', 'worker_route', 'none']),
    supportsWorkersDev: z.boolean(),
    hostnameTemplate: z.string().max(255).optional(),
    routePatternTemplate: z.string().max(320).optional(),
    notes: z.string().max(500).optional(),
  }),
  deploymentSettings: z.object({
    defaultEnvironment: z.string().min(1).max(64),
    deployMode: z.enum(['create-new', 'update-existing']),
    autoCreateInitialRevision: z.boolean(),
    healthCheckPath: z.string().max(240).optional(),
  }),
  gitReference: z
    .object({
      repoFullName: z.string().max(200).optional(),
      branch: z.string().max(120).optional(),
      subdir: z.string().max(200).optional(),
      notes: z.string().max(500).optional(),
    })
    .nullable()
    .optional(),
  parameters: z.array(parameterSchema).max(60),
  starterFiles: z.array(starterFileSchema).max(40),
  setupInstructions: z.string().max(8000),
});

const createTemplateSchema = z.object({
  name: z.string().min(2).max(100),
  slug: z.string().max(64).optional(),
  description: z.string().max(1000).optional(),
  sourceProjectId: z.string().max(120).nullable().optional(),
  changelog: z.string().max(500).optional(),
  blueprint: blueprintSchema,
});

const publishVersionSchema = z.object({
  name: z.string().min(2).max(100).optional(),
  description: z.string().max(1000).optional(),
  changelog: z.string().max(500).optional(),
  blueprint: blueprintSchema,
});

const duplicateTemplateSchema = z.object({
  name: z.string().min(2).max(100).optional(),
  versionId: z.string().max(120).nullable().optional(),
});

const archiveTemplateSchema = z.object({
  archived: z.boolean(),
});

const deriveFromProjectSchema = z.object({
  name: z.string().min(2).max(100).optional(),
  description: z.string().max(1000).optional(),
  changelog: z.string().max(500).optional(),
  environmentName: z.string().max(64).optional(),
  includeStarterFiles: z.boolean().optional().default(true),
  category: z.enum(['api', 'full-stack', 'async-workers', 'automation', 'gateway-proxy', 'custom']).optional(),
  applicationType: z
    .enum(['worker-api', 'full-stack-app', 'queue-worker', 'scheduled-worker', 'proxy-service', 'custom'])
    .optional(),
  saveAsTemplate: z.boolean().optional().default(true),
});

const resourceOverrideSchema = z.object({
  action: z.enum(['create_new', 'use_existing', 'skip']),
  desiredName: z.string().max(120).optional(),
  selectedResourceId: z.string().max(200).optional(),
  approvedUseExisting: z.boolean().optional(),
});

const planTemplateSchema = z.object({
  versionId: z.string().max(120).nullable().optional(),
  appName: z.string().max(100).optional(),
  environmentName: z.string().max(64).optional(),
  cloudflareAccountId: z.string().max(120).nullable().optional(),
  parameters: z.record(z.string(), z.union([z.string(), z.boolean()])).optional(),
  secrets: z.record(z.string(), z.string()).optional(),
  resourceOverrides: z.record(z.string(), resourceOverrideSchema).optional(),
  gitRepository: z
    .object({
      repoFullName: z.string().max(200).optional(),
      branch: z.string().max(120).optional(),
      subdir: z.string().max(200).optional(),
      syncNow: z.boolean().optional(),
    })
    .nullable()
    .optional(),
  deferMissingSecrets: z.boolean().optional(),
  deployNow: z.boolean().optional(),
});

const applyTemplateSchema = planTemplateSchema.extend({
  appName: z.string().min(2).max(100),
  description: z.string().max(1000).optional(),
  provisionResources: z.boolean().optional().default(false),
  deployNow: z.boolean().optional().default(false),
  idempotencyKey: z.string().max(120).optional(),
});

const proposeUpdateSchema = z.object({
  targetVersionId: z.string().max(120).nullable().optional(),
});

const applyUpdateSchema = z.object({
  confirm: z.boolean(),
  confirmationDigest: z.string().min(16).max(128),
  resolutions: z.record(z.string(), z.enum(['keep_app', 'accept_template'])).optional(),
});

function handleTemplateError(err: unknown) {
  if (err instanceof TemplateServiceError) {
    return {
      status: err.status as 400 | 403 | 404 | 409 | 500,
      body: {
        error: redactSecrets(err.message),
        ...(err.details ? { details: err.details } : {}),
      },
    };
  }
  const msg = redactSecrets(err instanceof Error ? err.message : 'Template operation failed');
  const status: 404 | 400 | 500 = /not found/i.test(msg) ? 404 : /invalid|required|cannot|conflict/i.test(msg) ? 400 : 500;
  return { status, body: { error: msg } };
}

templateRoutes.get(
  '/api/templates',
  authMiddleware(),
  requirePermission('projects.read'),
  requireDelegatedAccessLevel(['deployments', 'infrastructure', 'admin']),
  async (c) => {
    const auth = c.get('auth');
    const includeArchived = c.req.query('includeArchived') === 'true';
    const sourceTypeParam = c.req.query('sourceType');
    const sourceType =
      sourceTypeParam === 'builtin' ||
      sourceTypeParam === 'organization' ||
      sourceTypeParam === 'platform_catalog'
        ? sourceTypeParam
        : undefined;
    const category = (c.req.query('category') || '').trim() || undefined;

    try {
      const result = await listTemplates(c.env, auth.organizationId, {
        includeArchived,
        sourceType,
        category,
      });
      return c.json(result);
    } catch (err) {
      const { status, body } = handleTemplateError(err);
      return c.json(body, status);
    }
  }
);

templateRoutes.post(
  '/api/templates/validate',
  authMiddleware(),
  requirePermission('projects.read'),
  requireDelegatedAccessLevel(['deployments', 'infrastructure', 'admin']),
  async (c) => {
    const auth = c.get('auth');
    const body = await c.req.json().catch(() => null);
    const parsed = z.object({ blueprint: blueprintSchema }).safeParse(body);
    if (!parsed.success) {
      await recordAuditLog(c.env, {
        organizationId: auth.organizationId,
        actorUserId: auth.userId,
        action: 'template.validation_failed',
        resourceType: 'application_template',
        status: 'failure',
        ipAddress: getClientIp(c),
        details: { operation: 'validate', reason: 'Invalid blueprint structure' },
      }).catch(() => undefined);
      return c.json({ error: 'Invalid blueprint structure', issues: parsed.error.flatten() }, 400);
    }
    const validation = validateTemplateBlueprint(parsed.data.blueprint);
    if (!validation.valid) {
      await recordAuditLog(c.env, {
        organizationId: auth.organizationId,
        actorUserId: auth.userId,
        action: 'template.validation_failed',
        resourceType: 'application_template',
        status: 'failure',
        ipAddress: getClientIp(c),
        details: {
          operation: 'validate',
          errorCodes: validation.errors.map((e) => e.code),
          errorPaths: validation.errors.map((e) => e.path),
        },
      }).catch(() => undefined);
    }
    return c.json({ validation });
  }
);

templateRoutes.get(
  '/api/templates/:templateId',
  authMiddleware(),
  requirePermission('projects.read'),
  requireDelegatedAccessLevel(['deployments', 'infrastructure', 'admin']),
  async (c) => {
    const auth = c.get('auth');
    const templateId = c.req.param('templateId') || '';
    try {
      const detail = await getTemplateDetail(c.env, auth.organizationId, templateId);
      return c.json(detail);
    } catch (err) {
      const { status, body } = handleTemplateError(err);
      return c.json(body, status);
    }
  }
);

templateRoutes.post(
  '/api/templates',
  authMiddleware(),
  requireVerifiedEmail('sensitive'),
  requirePermission('projects.write'),
  requireDelegatedAccessLevel(['infrastructure', 'admin']),
  async (c) => {
    const auth = c.get('auth');
    const rl = await checkRateLimit(c.env, `tpl-create:${auth.organizationId}`, 30, 60);
    if (!rl.allowed) {
      return c.json({ error: 'Too many template creation requests. Please slow down.' }, rl.unavailable ? 503 : 429);
    }

    const body = await c.req.json().catch(() => null);
    const parsed = createTemplateSchema.safeParse(body);
    if (!parsed.success) {
      return c.json({ error: 'Invalid template payload', issues: parsed.error.flatten() }, 400);
    }

    try {
      const created = await createOrganizationTemplate(c.env, {
        organizationId: auth.organizationId,
        userId: auth.userId,
        name: parsed.data.name,
        slug: parsed.data.slug,
        description: parsed.data.description,
        sourceProjectId: parsed.data.sourceProjectId ?? null,
        changelog: parsed.data.changelog,
        blueprint: parsed.data.blueprint,
        ipAddress: getClientIp(c),
      });
      return c.json(created, 201);
    } catch (err) {
      const { status, body: errBody } = handleTemplateError(err);
      return c.json(errBody, status);
    }
  }
);

templateRoutes.post(
  '/api/templates/:templateId/versions',
  authMiddleware(),
  requireVerifiedEmail('sensitive'),
  requirePermission('projects.write'),
  requireDelegatedAccessLevel(['infrastructure', 'admin']),
  async (c) => {
    const auth = c.get('auth');
    const templateId = c.req.param('templateId') || '';
    const body = await c.req.json().catch(() => null);
    const parsed = publishVersionSchema.safeParse(body);
    if (!parsed.success) {
      return c.json({ error: 'Invalid template version payload', issues: parsed.error.flatten() }, 400);
    }

    try {
      const updated = await publishNewTemplateVersion(c.env, {
        organizationId: auth.organizationId,
        userId: auth.userId,
        templateId,
        name: parsed.data.name,
        description: parsed.data.description,
        changelog: parsed.data.changelog,
        blueprint: parsed.data.blueprint,
        ipAddress: getClientIp(c),
      });
      return c.json(updated, 201);
    } catch (err) {
      const { status, body: errBody } = handleTemplateError(err);
      return c.json(errBody, status);
    }
  }
);

templateRoutes.post(
  '/api/templates/:templateId/duplicate',
  authMiddleware(),
  requireVerifiedEmail('sensitive'),
  requirePermission('projects.write'),
  requireDelegatedAccessLevel(['infrastructure', 'admin']),
  async (c) => {
    const auth = c.get('auth');
    const templateId = c.req.param('templateId') || '';
    const body = await c.req.json().catch(() => ({}));
    const parsed = duplicateTemplateSchema.safeParse(body ?? {});
    if (!parsed.success) {
      return c.json({ error: 'Invalid duplicate template payload', issues: parsed.error.flatten() }, 400);
    }

    try {
      const created = await duplicateTemplate(c.env, {
        organizationId: auth.organizationId,
        userId: auth.userId,
        templateId,
        name: parsed.data.name,
        versionId: parsed.data.versionId ?? null,
        ipAddress: getClientIp(c),
      });
      return c.json(created, 201);
    } catch (err) {
      const { status, body: errBody } = handleTemplateError(err);
      return c.json(errBody, status);
    }
  }
);

templateRoutes.post(
  '/api/templates/:templateId/archive',
  authMiddleware(),
  requireVerifiedEmail('sensitive'),
  requirePermission('projects.write'),
  requireDelegatedAccessLevel(['infrastructure', 'admin']),
  async (c) => {
    const auth = c.get('auth');
    const templateId = c.req.param('templateId') || '';
    const body = await c.req.json().catch(() => null);
    const parsed = archiveTemplateSchema.safeParse(body);
    if (!parsed.success) {
      return c.json({ error: 'Invalid archive payload', issues: parsed.error.flatten() }, 400);
    }

    try {
      const template = await setTemplateArchiveState(c.env, {
        organizationId: auth.organizationId,
        userId: auth.userId,
        templateId,
        archived: parsed.data.archived,
        ipAddress: getClientIp(c),
      });
      return c.json({ template });
    } catch (err) {
      const { status, body: errBody } = handleTemplateError(err);
      return c.json(errBody, status);
    }
  }
);

templateRoutes.delete(
  '/api/templates/:templateId',
  authMiddleware(),
  requireVerifiedEmail('sensitive'),
  requirePermission('projects.write'),
  requireDelegatedAccessLevel(['infrastructure', 'admin']),
  async (c) => {
    const auth = c.get('auth');
    const templateId = c.req.param('templateId') || '';
    try {
      await deleteOrganizationTemplate(c.env, {
        organizationId: auth.organizationId,
        userId: auth.userId,
        templateId,
        ipAddress: getClientIp(c),
      });
      return c.json({ success: true });
    } catch (err) {
      const { status, body: errBody } = handleTemplateError(err);
      return c.json(errBody, status);
    }
  }
);

templateRoutes.post(
  '/api/sites-apps/:projectId/create-template',
  authMiddleware(),
  requireVerifiedEmail('sensitive'),
  requirePermission('projects.write'),
  requireDelegatedAccessLevel(['infrastructure', 'admin']),
  async (c) => {
    const auth = c.get('auth');
    const projectId = c.req.param('projectId') || '';
    const body = await c.req.json().catch(() => ({}));
    const parsed = deriveFromProjectSchema.safeParse(body ?? {});
    if (!parsed.success) {
      return c.json({ error: 'Invalid template derivation payload', issues: parsed.error.flatten() }, 400);
    }

    try {
      const derived = await deriveTemplateBlueprintFromProject(c.env, {
        organizationId: auth.organizationId,
        projectId,
        environmentName: parsed.data.environmentName,
        includeStarterFiles: parsed.data.includeStarterFiles,
        category: parsed.data.category,
        applicationType: parsed.data.applicationType,
      });

      const validation = validateTemplateBlueprint(derived.blueprint);
      if (!parsed.data.saveAsTemplate) {
        return c.json({
          derived,
          validation,
          saved: false,
        });
      }

      const created = await createOrganizationTemplate(c.env, {
        organizationId: auth.organizationId,
        userId: auth.userId,
        name: parsed.data.name || derived.suggestedName,
        description: parsed.data.description ?? derived.suggestedDescription,
        sourceProjectId: projectId,
        changelog: parsed.data.changelog || `Derived from application ${projectId}`,
        blueprint: derived.blueprint,
        ipAddress: getClientIp(c),
      });

      return c.json(
        {
          saved: true,
          template: created.template,
          version: created.version,
          sanitizedSummary: derived.sanitizedSummary,
          validation,
        },
        201
      );
    } catch (err) {
      const { status, body: errBody } = handleTemplateError(err);
      return c.json(errBody, status);
    }
  }
);

templateRoutes.post(
  '/api/templates/:templateId/plan',
  authMiddleware(),
  requirePermission('projects.read'),
  requireDelegatedAccessLevel(['deployments', 'infrastructure', 'admin']),
  async (c) => {
    const auth = c.get('auth');
    const templateId = c.req.param('templateId') || '';
    const body = await c.req.json().catch(() => ({}));
    const parsed = planTemplateSchema.safeParse(body ?? {});
    if (!parsed.success) {
      return c.json({ error: 'Invalid template plan payload', issues: parsed.error.flatten() }, 400);
    }

    try {
      const plan = await buildTemplateApplicationPlan(c.env, {
        organizationId: auth.organizationId,
        templateId,
        versionId: parsed.data.versionId ?? null,
        appName: parsed.data.appName,
        environmentName: parsed.data.environmentName,
        cloudflareAccountId: parsed.data.cloudflareAccountId ?? null,
        parameters: parsed.data.parameters,
        secrets: parsed.data.secrets,
        resourceOverrides: parsed.data.resourceOverrides,
        gitRepository: parsed.data.gitRepository ?? null,
        deferMissingSecrets: parsed.data.deferMissingSecrets,
        deployNow: parsed.data.deployNow,
      });
      return c.json({ plan });
    } catch (err) {
      const { status, body: errBody } = handleTemplateError(err);
      return c.json(errBody, status);
    }
  }
);

templateRoutes.post(
  '/api/templates/:templateId/apply',
  authMiddleware(),
  requireVerifiedEmail('sensitive'),
  requirePermission('projects.write'),
  requireDelegatedAccessLevel(['infrastructure', 'admin']),
  async (c) => {
    const auth = c.get('auth');
    const templateId = c.req.param('templateId') || '';

    const rl = await checkRateLimit(c.env, `tpl-apply:${auth.organizationId}`, 20, 60);
    if (!rl.allowed) {
      return c.json({ error: 'Too many application creation requests. Please wait briefly.' }, rl.unavailable ? 503 : 429);
    }

    const body = await c.req.json().catch(() => null);
    const parsed = applyTemplateSchema.safeParse(body);
    if (!parsed.success) {
      return c.json({ error: 'Invalid template application payload', issues: parsed.error.flatten() }, 400);
    }

    const hasProvidedSecret = Object.values(parsed.data.secrets || {}).some(
      (val) => typeof val === 'string' && val.trim().length > 0
    );
    if (hasProvidedSecret) {
      const secretAllowed =
        hasPermission(auth, 'projects.secrets') &&
        (!auth.agencyContext?.isDelegatedContext || auth.agencyContext.effectiveLevels.includes('admin'));
      if (!secretAllowed) {
        await recordAuditLog(c.env, {
          organizationId: auth.organizationId,
          actorUserId: auth.userId,
          action: 'authorization.permission_denied',
          resourceType: 'application_template',
          resourceId: templateId,
          status: 'denied',
          ipAddress: getClientIp(c),
          details: { reason: 'Setting secrets during template application requires projects.secrets and admin delegation level.' },
        });
        return c.json(
          {
            error:
              'Forbidden: setting application secrets during template creation requires projects.secrets permission (and admin access level in delegated workspaces).',
          },
          403
        );
      }
    }

    if (parsed.data.provisionResources && !hasPermission(auth, 'resources.write')) {
      await recordAuditLog(c.env, {
        organizationId: auth.organizationId,
        actorUserId: auth.userId,
        action: 'authorization.permission_denied',
        resourceType: 'application_template',
        resourceId: templateId,
        status: 'denied',
        ipAddress: getClientIp(c),
        details: { reason: 'Provisioning Cloudflare resources requires resources.write permission.' },
      });
      return c.json(
        { error: 'Forbidden: provisioning Cloudflare resources requires resources.write permission.' },
        403
      );
    }

    if (parsed.data.deployNow && !hasPermission(auth, 'workers.deploy')) {
      await recordAuditLog(c.env, {
        organizationId: auth.organizationId,
        actorUserId: auth.userId,
        action: 'authorization.permission_denied',
        resourceType: 'application_template',
        resourceId: templateId,
        status: 'denied',
        ipAddress: getClientIp(c),
        details: { reason: 'Immediate deployment requires workers.deploy permission.' },
      });
      return c.json(
        { error: 'Forbidden: immediate deployment requires workers.deploy permission.' },
        403
      );
    }

    try {
      const result = await applyTemplateToCreateApplication(c.env, {
        organizationId: auth.organizationId,
        userId: auth.userId,
        templateId,
        versionId: parsed.data.versionId ?? null,
        appName: parsed.data.appName,
        description: parsed.data.description,
        environmentName: parsed.data.environmentName,
        cloudflareAccountId: parsed.data.cloudflareAccountId ?? null,
        parameters: parsed.data.parameters,
        secrets: parsed.data.secrets,
        resourceOverrides: parsed.data.resourceOverrides,
        gitRepository: parsed.data.gitRepository ?? null,
        provisionResources: parsed.data.provisionResources,
        deployNow: parsed.data.deployNow,
        deferMissingSecrets: parsed.data.deferMissingSecrets,
        idempotencyKey: parsed.data.idempotencyKey,
        ipAddress: getClientIp(c),
      });
      return c.json(result, result.idempotentReplay ? 200 : 201);
    } catch (err) {
      const { status, body: errBody } = handleTemplateError(err);
      return c.json(errBody, status);
    }
  }
);

templateRoutes.get(
  '/api/sites-apps/:projectId/template-drift',
  authMiddleware(),
  requirePermission('projects.read'),
  requireDelegatedAccessLevel(['deployments', 'infrastructure', 'admin']),
  async (c) => {
    const auth = c.get('auth');
    const projectId = c.req.param('projectId') || '';
    const targetVersionId = (c.req.query('targetVersionId') || '').trim() || null;
    const environmentName = (c.req.query('environment') || 'production').trim() || 'production';

    try {
      const drift = await compareApplicationWithTemplate(c.env, {
        organizationId: auth.organizationId,
        projectId,
        targetVersionId,
        environmentName,
      });
      return c.json({ drift });
    } catch (err) {
      const { status, body: errBody } = handleTemplateError(err);
      return c.json(bodyOrErr(errBody), status);
    }
  }
);

function bodyOrErr(b: Record<string, unknown>) {
  return b;
}

templateRoutes.post(
  '/api/sites-apps/:projectId/template-updates/propose',
  authMiddleware(),
  requireVerifiedEmail('sensitive'),
  requirePermission('projects.write'),
  requireDelegatedAccessLevel(['infrastructure', 'admin']),
  async (c) => {
    const auth = c.get('auth');
    const projectId = c.req.param('projectId') || '';
    const body = await c.req.json().catch(() => ({}));
    const parsed = proposeUpdateSchema.safeParse(body ?? {});
    if (!parsed.success) {
      return c.json({ error: 'Invalid template update proposal payload', issues: parsed.error.flatten() }, 400);
    }

    try {
      const proposal = await proposeTemplateUpdateForApplication(c.env, {
        organizationId: auth.organizationId,
        userId: auth.userId,
        projectId,
        targetVersionId: parsed.data.targetVersionId ?? null,
        ipAddress: getClientIp(c),
      });
      return c.json({ proposal }, 201);
    } catch (err) {
      const { status, body: errBody } = handleTemplateError(err);
      return c.json(errBody, status);
    }
  }
);

templateRoutes.post(
  '/api/sites-apps/:projectId/template-updates/:proposalId/apply',
  authMiddleware(),
  requireVerifiedEmail('sensitive'),
  requirePermission('projects.write'),
  requireDelegatedAccessLevel(['infrastructure', 'admin']),
  async (c) => {
    const auth = c.get('auth');
    const projectId = c.req.param('projectId') || '';
    const proposalId = c.req.param('proposalId') || '';
    const body = await c.req.json().catch(() => null);
    const parsed = applyUpdateSchema.safeParse(body);
    if (!parsed.success) {
      return c.json({ error: 'Invalid template update confirmation payload', issues: parsed.error.flatten() }, 400);
    }

    try {
      const result = await applyTemplateUpdateProposal(c.env, {
        organizationId: auth.organizationId,
        userId: auth.userId,
        projectId,
        proposalId,
        confirmationDigest: parsed.data.confirmationDigest,
        confirm: parsed.data.confirm,
        resolutions: parsed.data.resolutions,
        ipAddress: getClientIp(c),
      });
      return c.json(result);
    } catch (err) {
      const { status, body: errBody } = handleTemplateError(err);
      return c.json(errBody, status);
    }
  }
);

export { templateRoutes };

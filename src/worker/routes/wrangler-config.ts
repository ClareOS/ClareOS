import { Hono } from 'hono';
import { z } from 'zod';
import { encryptSecret, generateUuid, redactSecrets, sha256Hex } from '../crypto';
import {
  authMiddleware,
  checkRateLimit,
  getClientIp,
  getEncryptionKey,
  inferModuleContentType,
  recordAuditLog,
  requireDelegatedAccessLevel,
  requirePermission,
  requireVerifiedEmail,
  sanitizeModulePath,
} from '../security';
import { getSourceBucket } from '../source-bucket';
import {
  cancelBuildRun,
  executeBuildRun,
  getBuildRunnerConfig,
  inspectProjectBuildManifest,
  listBuildRuns,
  saveBuildRunnerConfig,
} from '../services/build-execution';
import {
  assembleNormalizedWranglerState,
  applyNormalizedWranglerConfig,
  buildProvisioningPlan,
  detectProjectDependencies,
  diagnoseProjectBindings,
  discoverAccountResources,
  loadProjectFilesForAnalysis,
  provisionMissingResources,
  syncQueueConsumerForAccount,
  type ProvisioningSelectionOverride,
} from '../services/wrangler-config';
import {
  WRANGLER_FIELD_SUPPORT_MATRIX,
  computeWranglerDiff,
  detectWranglerFormat,
  parseWranglerConfig,
  serializeWranglerConfig,
  validateNormalizedWranglerConfig,
  type NormalizedWranglerConfig,
  type WranglerFormat,
} from '../services/wrangler-parser';
import { hasPermission, type AppVariables, type WorkerEnv } from '../types';

const wranglerConfigRoutes = new Hono<{ Bindings: WorkerEnv; Variables: AppVariables }>();

const safeIdent = z.string().regex(/^[A-Za-z_][A-Za-z0-9_]*$/, 'Binding name must be a valid JS identifier');

const selectionOverrideSchema = z.object({
  action: z.enum(['use_existing', 'create_new', 'skip']),
  selectedResourceId: z.string().max(200).optional(),
  desiredName: z.string().max(120).optional(),
});

const parseConfigSchema = z.object({
  rawText: z.string().min(1).max(256_000),
  format: z.enum(['toml', 'jsonc']).optional(),
  fileName: z.string().max(200).optional(),
  environmentName: z.string().min(1).max(60).optional().default('production'),
  cloudflareAccountId: z.string().nullable().optional(),
});

const importConfigSchema = z.object({
  rawText: z.string().max(256_000).optional(),
  fromProjectFile: z.boolean().optional().default(false),
  filePath: z.string().max(200).optional(),
  format: z.enum(['toml', 'jsonc']).optional(),
  environmentName: z.string().min(1).max(60).optional().default('production'),
  cloudflareAccountId: z.string().nullable().optional(),
  replaceBindings: z.boolean().optional().default(false),
  confirm: z.boolean().optional().default(false),
  secretsToSet: z.record(z.string(), z.string()).optional(),
  saveAsFile: z.boolean().optional().default(false),
});

const structuredConfigSchema = z.object({
  environmentName: z.string().min(1).max(60).optional().default('production'),
  cloudflareAccountId: z.string().nullable().optional(),
  format: z.enum(['toml', 'jsonc']).optional(),
  previewOnly: z.boolean().optional().default(false),
  replaceBindings: z.boolean().optional().default(false),
  confirm: z.boolean().optional().default(false),
  saveAsFile: z.boolean().optional().default(false),
  main: z.string().min(1).max(200).optional(),
  compatibilityDate: z.string().regex(/^\d{4}-\d{2}-\d{2}$/).optional(),
  compatibilityFlags: z.array(z.string().max(64)).optional(),
  observabilityEnabled: z.boolean().optional(),
  routes: z
    .array(
      z.object({
        pattern: z.string().min(1).max(300),
        zone_name: z.string().max(253).optional(),
        zone_id: z.string().max(100).optional(),
        custom_domain: z.boolean().optional(),
      })
    )
    .optional(),
  customDomains: z.array(z.string().min(1).max(253)).optional(),
  d1Databases: z
    .array(
      z.object({
        binding: safeIdent,
        database_name: z.string().max(120).optional(),
        database_id: z.string().max(120).optional(),
        preview_database_id: z.string().max(120).optional(),
      })
    )
    .optional(),
  kvNamespaces: z
    .array(
      z.object({
        binding: safeIdent,
        id: z.string().max(120).optional(),
        preview_id: z.string().max(120).optional(),
      })
    )
    .optional(),
  r2Buckets: z
    .array(
      z.object({
        binding: safeIdent,
        bucket_name: z.string().max(120).optional(),
        preview_bucket_name: z.string().max(120).optional(),
      })
    )
    .optional(),
  durableObjects: z
    .array(
      z.object({
        name: safeIdent,
        class_name: z.string().min(1).max(120),
        script_name: z.string().max(120).optional(),
        environment: z.string().max(60).optional(),
      })
    )
    .optional(),
  migrations: z
    .array(
      z.object({
        tag: z.string().min(1).max(100),
        new_classes: z.array(z.string()).optional(),
        new_sqlite_classes: z.array(z.string()).optional(),
        renamed_classes: z.array(z.object({ from: z.string(), to: z.string() })).optional(),
        deleted_classes: z.array(z.string()).optional(),
      })
    )
    .optional(),
  queuesProducers: z
    .array(
      z.object({
        binding: safeIdent,
        queue: z.string().min(1).max(120),
        delivery_delay: z.number().int().min(0).max(43200).optional(),
      })
    )
    .optional(),
  queuesConsumers: z
    .array(
      z.object({
        queue: z.string().min(1).max(120),
        max_batch_size: z.number().int().min(1).max(100).optional(),
        max_batch_timeout: z.number().int().min(0).max(60).optional(),
        max_retries: z.number().int().min(0).max(100).optional(),
        dead_letter_queue: z.string().max(120).optional(),
        retry_delay: z.number().int().min(0).max(43200).optional(),
      })
    )
    .optional(),
  services: z
    .array(
      z.object({
        binding: safeIdent,
        service: z.string().min(1).max(120),
        environment: z.string().max(60).optional(),
      })
    )
    .optional(),
  vars: z.record(z.string(), z.string()).optional(),
  build: z
    .object({
      command: z.string().max(400).optional(),
      cwd: z.string().max(200).optional(),
      watch_dir: z.union([z.string().max(200), z.array(z.string().max(200))]).optional(),
    })
    .nullable()
    .optional(),
  assets: z
    .object({
      directory: z.string().max(200).optional(),
      binding: z.string().max(120).optional(),
      html_handling: z.string().max(60).optional(),
      not_found_handling: z.string().max(60).optional(),
      run_worker_first: z.union([z.boolean(), z.array(z.string().max(200))]).optional(),
    })
    .nullable()
    .optional(),
  secretsToSet: z.record(z.string(), z.string()).optional(),
});

const patchBindingSchema = z.object({
  bindingName: safeIdent.optional(),
  environmentName: z.string().min(1).max(60).optional(),
  cloudflareAccountId: z.string().nullable().optional(),
  resourceId: z.string().max(200).nullable().optional(),
  plainValue: z.string().max(64_000).nullable().optional(),
  secretValue: z.string().max(64_000).optional(),
  metadata: z.record(z.string(), z.unknown()).optional(),
});

const provisioningPlanSchema = z.object({
  cloudflareAccountId: z.string().min(1),
  environmentName: z.string().min(1).max(60).optional().default('production'),
  targetScriptName: z.string().max(120).optional(),
  selectionOverrides: z.record(z.string(), selectionOverrideSchema).optional(),
  recordRun: z.boolean().optional().default(true),
});

const provisioningExecuteSchema = z.object({
  cloudflareAccountId: z.string().min(1),
  environmentName: z.string().min(1).max(60).optional().default('production'),
  targetScriptName: z.string().max(120).optional(),
  selectionOverrides: z.record(z.string(), selectionOverrideSchema).optional(),
  idempotencyKey: z.string().min(6).max(120).optional(),
  confirm: z.literal(true),
});

const queueConsumerSyncSchema = z.object({
  cloudflareAccountId: z.string().min(1),
  queueNameOrId: z.string().min(1).max(120),
  scriptName: z.string().max(120).optional(),
  batchSize: z.number().int().min(1).max(100).optional(),
  maxRetries: z.number().int().min(0).max(100).optional(),
  maxWaitTimeMs: z.number().int().min(0).max(60000).optional(),
  deadLetterQueue: z.string().max(120).optional(),
  confirm: z.literal(true),
});

const buildRunnerConfigSchema = z.object({
  runnerType: z.enum(['external_webhook', 'github_actions']),
  webhookUrl: z.string().max(500).nullable().optional(),
  githubRepo: z.string().max(200).nullable().optional(),
  githubWorkflowId: z.string().max(120).nullable().optional(),
  githubRef: z.string().max(120).nullable().optional(),
  authToken: z.string().max(4000).nullable().optional(),
  clearToken: z.boolean().optional().default(false),
});

const buildExecuteSchema = z.object({
  environmentName: z.string().min(1).max(60).optional().default('production'),
  buildCommandOverride: z.string().max(400).optional(),
  outputDirectoryOverride: z.string().max(200).optional(),
  timeoutSeconds: z.number().int().min(15).max(3600).optional(),
  idempotencyKey: z.string().min(6).max(120).optional(),
  confirm: z.literal(true),
});

async function assertProjectInOrg(env: WorkerEnv, projectId: string, organizationId: string) {
  return env.DB.prepare(
    `SELECT id, name, slug, main_module FROM worker_projects WHERE id = ? AND organization_id = ?`
  )
    .bind(projectId, organizationId)
    .first<{ id: string; name: string; slug: string; main_module: string }>();
}

async function upsertProjectConfigFile(
  env: WorkerEnv,
  params: {
    organizationId: string;
    projectId: string;
    format: WranglerFormat;
    contentText: string;
  }
): Promise<string> {
  const filePath = sanitizeModulePath(params.format === 'jsonc' ? 'wrangler.jsonc' : 'wrangler.toml');
  const now = new Date().toISOString();
  const bytes = new TextEncoder().encode(params.contentText);
  const checksum = sha256Hex(params.contentText);
  const contentType = inferModuleContentType(filePath);
  const r2Key = `orgs/${params.organizationId}/projects/${params.projectId}/files/${filePath}`;

  await getSourceBucket(env).put(r2Key, params.contentText, {
    httpMetadata: { contentType },
  });

  const existing = await env.DB.prepare(
    `SELECT id FROM project_files WHERE project_id = ? AND organization_id = ? AND file_path = ?`
  )
    .bind(params.projectId, params.organizationId, filePath)
    .first<{ id: string }>();

  if (existing) {
    await env.DB.prepare(
      `UPDATE project_files SET content_type = ?, size_bytes = ?, checksum_sha256 = ?, content_text = ?, r2_key = ?, updated_at = ?
       WHERE id = ? AND organization_id = ?`
    )
      .bind(contentType, bytes.byteLength, checksum, params.contentText, r2Key, now, existing.id, params.organizationId)
      .run();
  } else {
    await env.DB.prepare(
      `INSERT INTO project_files (
        id, organization_id, project_id, file_path, content_type,
        size_bytes, checksum_sha256, content_text, r2_key, created_at, updated_at
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
    )
      .bind(
        generateUuid(),
        params.organizationId,
        params.projectId,
        filePath,
        contentType,
        bytes.byteLength,
        checksum,
        params.contentText,
        r2Key,
        now,
        now
      )
      .run();
  }

  return filePath;
}

function collectIncomingBindingNames(config: NormalizedWranglerConfig, environmentName: string): Set<string> {
  const envOverride = config.environments[environmentName];
  const names = new Set<string>();
  const d1List = envOverride?.d1_databases.length ? envOverride.d1_databases : config.d1_databases;
  const kvList = envOverride?.kv_namespaces.length ? envOverride.kv_namespaces : config.kv_namespaces;
  const r2List = envOverride?.r2_buckets.length ? envOverride.r2_buckets : config.r2_buckets;
  const doList = envOverride?.durable_objects.length ? envOverride.durable_objects : config.durable_objects;
  const qProducers = envOverride?.queues_producers.length ? envOverride.queues_producers : config.queues_producers;
  const svcList = envOverride?.services.length ? envOverride.services : config.services;
  const varsObj = envOverride && Object.keys(envOverride.vars).length > 0 ? envOverride.vars : config.vars;

  for (const item of d1List) names.add(item.binding);
  for (const item of kvList) names.add(item.binding);
  for (const item of r2List) names.add(item.binding);
  for (const item of doList) names.add(item.name);
  for (const item of qProducers) names.add(item.binding);
  for (const item of svcList) names.add(item.binding);
  for (const key of Object.keys(varsObj)) names.add(key);
  return names;
}

async function listBindingsToRemove(
  env: WorkerEnv,
  params: {
    organizationId: string;
    projectId: string;
    environmentName: string;
    cloudflareAccountId?: string | null;
    incomingNames: Set<string>;
  }
): Promise<Array<{ id: string; bindingName: string; bindingType: string }>> {
  const rows = await env.DB.prepare(
    `SELECT id, binding_name, binding_type FROM worker_bindings
     WHERE project_id = ? AND organization_id = ? AND environment_name = ?
       AND (cloudflare_account_id IS ? OR (? IS NULL AND cloudflare_account_id IS NULL))`
  )
    .bind(
      params.projectId,
      params.organizationId,
      params.environmentName,
      params.cloudflareAccountId || null,
      params.cloudflareAccountId || null
    )
    .all<{ id: string; binding_name: string; binding_type: string }>();

  return rows.results
    .filter((r) => r.binding_type !== 'secret_text' && !params.incomingNames.has(r.binding_name))
    .map((r) => ({ id: r.id, bindingName: r.binding_name, bindingType: r.binding_type }));
}

async function loadWorkspacePayload(
  env: WorkerEnv,
  params: {
    organizationId: string;
    projectId: string;
    environmentName: string;
    cloudflareAccountId?: string | null;
    format?: WranglerFormat;
  }
) {
  const assembled = await assembleNormalizedWranglerState(env, params);
  const runnerConfig = await getBuildRunnerConfig(env, params.organizationId, params.projectId);
  const [recentBuildRuns, recentProvisioningRows] = await Promise.all([
    listBuildRuns(env, params.organizationId, params.projectId, 12),
    env.DB.prepare(
      `SELECT id, cloudflare_account_id, environment_name, status, results_json, verification_json, created_at, completed_at
       FROM deployment_provisioning_runs
       WHERE organization_id = ? AND project_id = ?
       ORDER BY created_at DESC LIMIT 10`
    )
      .bind(params.organizationId, params.projectId)
      .all<Record<string, unknown>>(),
  ]);

  const manifest = inspectProjectBuildManifest(assembled.files, {
    mainModule: assembled.project.main_module,
    buildConfig: assembled.normalized.build,
    assetsConfig: assembled.normalized.assets,
    runnerConfigured: runnerConfig.configured,
  });

  const dependencyDetection = detectProjectDependencies(
    assembled.files,
    assembled.bindings,
    params.environmentName
  );

  const bindingDiagnostics = diagnoseProjectBindings({
    bindings: assembled.bindings,
    environmentName: params.environmentName,
    cloudflareAccountId: params.cloudflareAccountId,
  });

  const repoConfigFiles = assembled.files
    .filter((f) => /^(wrangler\.(toml|jsonc|json))$/i.test(f.filePath))
    .map((f) => ({
      filePath: f.filePath,
      format: detectWranglerFormat(f.contentText, f.filePath),
      sizeBytes: f.contentText.length,
    }));

  return {
    project: {
      id: assembled.project.id,
      name: assembled.project.name,
      slug: assembled.project.slug,
      mainModule: assembled.project.main_module,
      compatibilityDate: assembled.project.compatibility_date,
    },
    environmentName: params.environmentName,
    cloudflareAccountId: params.cloudflareAccountId || null,
    normalized: assembled.normalized,
    renderedText: assembled.renderedText,
    renderedToml: assembled.renderedToml,
    renderedJsonc: assembled.renderedJsonc,
    validation: assembled.validation,
    syncState: assembled.syncState,
    dependencyDetection,
    bindingDiagnostics,
    fieldSupportMatrix: WRANGLER_FIELD_SUPPORT_MATRIX,
    manifest,
    runnerConfig,
    recentBuildRuns,
    recentProvisioningRuns: recentProvisioningRows.results.map((r) => ({
      id: String(r.id),
      cloudflareAccountId: String(r.cloudflare_account_id),
      environmentName: String(r.environment_name),
      status: String(r.status),
      results: safeJsonParse(r.results_json),
      verifications: safeJsonParse(r.verification_json),
      createdAt: String(r.created_at),
      completedAt: r.completed_at ? String(r.completed_at) : null,
    })),
    repoConfigFiles,
  };
}

function safeJsonParse(raw: unknown): Record<string, unknown> {
  if (typeof raw !== 'string' || !raw) return {};
  try {
    const parsed = JSON.parse(raw);
    return parsed && typeof parsed === 'object' && !Array.isArray(parsed) ? (parsed as Record<string, unknown>) : {};
  } catch {
    return {};
  }
}

wranglerConfigRoutes.get(
  '/api/wrangler/projects/:projectId/workspace',
  authMiddleware(),
  requirePermission('projects.read'),
  async (c) => {
    const auth = c.get('auth');
    const projectId = c.req.param('projectId') || '';
    const environmentName = (c.req.query('environment') || 'production').trim() || 'production';
    const cloudflareAccountId = (c.req.query('accountId') || '').trim() || null;
    const rawFormat = (c.req.query('format') || '').trim().toLowerCase();
    const format: WranglerFormat | undefined =
      rawFormat === 'toml' || rawFormat === 'jsonc' ? rawFormat : undefined;

    try {
      const payload = await loadWorkspacePayload(c.env, {
        organizationId: auth.organizationId,
        projectId,
        environmentName,
        cloudflareAccountId,
        format,
      });
      return c.json(payload);
    } catch (err) {
      const msg = redactSecrets(err instanceof Error ? err.message : 'Failed to load Wrangler workspace');
      return c.json({ error: msg }, msg.includes('not found') ? 404 : 400);
    }
  }
);

wranglerConfigRoutes.post(
  '/api/wrangler/projects/:projectId/parse',
  authMiddleware(),
  requirePermission('projects.read'),
  async (c) => {
    const auth = c.get('auth');
    const projectId = c.req.param('projectId') || '';
    const project = await assertProjectInOrg(c.env, projectId, auth.organizationId);
    if (!project) {
      return c.json({ error: 'Project not found' }, 404);
    }

    const body = await c.req.json().catch(() => null);
    const parsedBody = parseConfigSchema.safeParse(body);
    if (!parsedBody.success) {
      return c.json({ error: 'Invalid parse payload', issues: parsedBody.error.flatten() }, 400);
    }

    const detectedFormat =
      parsedBody.data.format || detectWranglerFormat(parsedBody.data.rawText, parsedBody.data.fileName);

    try {
      const files = await loadProjectFilesForAnalysis(c.env, auth.organizationId, projectId);
      const parsedResult = parseWranglerConfig(parsedBody.data.rawText, {
        format: detectedFormat,
        fileName: parsedBody.data.fileName,
      });
      if (!parsedResult.ok) {
        return c.json({ error: redactSecrets(parsedResult.error), format: parsedResult.format }, 400);
      }
      const parsedConfig = parsedResult.config;
      const validation = validateNormalizedWranglerConfig(parsedConfig, {
        projectFiles: files,
        targetEnvironment: parsedBody.data.environmentName,
      });

      const currentState = await assembleNormalizedWranglerState(c.env, {
        organizationId: auth.organizationId,
        projectId,
        environmentName: parsedBody.data.environmentName,
        cloudflareAccountId: parsedBody.data.cloudflareAccountId || null,
        format: detectedFormat,
      });

      const renderedPreview = serializeWranglerConfig(parsedConfig, {
        format: detectedFormat,
        existingRawText: detectedFormat === 'jsonc' ? parsedBody.data.rawText : null,
        secretNames: currentState.normalized.secret_names,
      });
      const diff = computeWranglerDiff(currentState.renderedText, renderedPreview);

      return c.json({
        format: detectedFormat,
        parsed: parsedConfig,
        validation,
        renderedPreview,
        diff,
      });
    } catch (err) {
      return c.json(
        {
          error: redactSecrets(err instanceof Error ? err.message : 'Unable to parse Wrangler configuration'),
          format: detectedFormat,
        },
        400
      );
    }
  }
);

wranglerConfigRoutes.post(
  '/api/wrangler/projects/:projectId/import',
  authMiddleware(),
  requireVerifiedEmail('sensitive'),
  requirePermission('projects.write'),
  async (c) => {
    const auth = c.get('auth');
    const projectId = c.req.param('projectId') || '';
    const project = await assertProjectInOrg(c.env, projectId, auth.organizationId);
    if (!project) {
      return c.json({ error: 'Project not found' }, 404);
    }

    const body = await c.req.json().catch(() => null);
    const parsedBody = importConfigSchema.safeParse(body);
    if (!parsedBody.success) {
      return c.json({ error: 'Invalid Wrangler import payload', issues: parsedBody.error.flatten() }, 400);
    }

    if (/^preview-/i.test((parsedBody.data.environmentName || '').trim())) {
      return c.json(
        { error: 'Preview environments ("preview-*") are isolated and must be configured through /api/previews.' },
        400
      );
    }

    if (parsedBody.data.secretsToSet && Object.keys(parsedBody.data.secretsToSet).length > 0) {
      if (!hasPermission(auth, 'projects.secrets')) {
        return c.json({ error: 'Permission "projects.secrets" is required to save secret bindings' }, 403);
      }
    }

    const files = await loadProjectFilesForAnalysis(c.env, auth.organizationId, projectId);
    let rawText = parsedBody.data.rawText || '';
    let fileName = parsedBody.data.filePath;

    if (parsedBody.data.fromProjectFile) {
      const targetFile = parsedBody.data.filePath
        ? files.find((f) => f.filePath === parsedBody.data.filePath)
        : files.find((f) => /^(wrangler\.jsonc|wrangler\.toml|wrangler\.json)$/i.test(f.filePath));
      if (!targetFile) {
        return c.json({ error: 'No wrangler.toml or wrangler.jsonc file found in project files' }, 404);
      }
      rawText = targetFile.contentText;
      fileName = targetFile.filePath;
    }

    if (!rawText.trim()) {
      return c.json({ error: 'Wrangler configuration content is required' }, 400);
    }

    const format = parsedBody.data.format || detectWranglerFormat(rawText, fileName);

    const parsedResult = parseWranglerConfig(rawText, { format, fileName });
    if (!parsedResult.ok) {
      return c.json(
        { error: redactSecrets(parsedResult.error), format: parsedResult.format },
        400
      );
    }
    const normalized: NormalizedWranglerConfig = parsedResult.config;

    const validation = validateNormalizedWranglerConfig(normalized, {
      projectFiles: files,
      targetEnvironment: parsedBody.data.environmentName,
    });
    if (!validation.valid) {
      return c.json(
        {
          error: `Configuration validation failed: ${validation.errors.join(' ')}`,
          validation,
        },
        400
      );
    }

    if (parsedBody.data.replaceBindings) {
      const incomingNames = collectIncomingBindingNames(normalized, parsedBody.data.environmentName);
      const bindingsToRemove = await listBindingsToRemove(c.env, {
        organizationId: auth.organizationId,
        projectId,
        environmentName: parsedBody.data.environmentName,
        cloudflareAccountId: parsedBody.data.cloudflareAccountId || null,
        incomingNames,
      });
      if (bindingsToRemove.length > 0 && !parsedBody.data.confirm) {
        return c.json(
          {
            error:
              'Explicit confirmation (confirm: true) is required when replacing or removing existing bindings.',
            requiresConfirmation: true,
            bindingsToRemove,
          },
          400
        );
      }
    }

    try {
      const result = await applyNormalizedWranglerConfig(c.env, {
        organizationId: auth.organizationId,
        projectId,
        userId: auth.userId,
        environmentName: parsedBody.data.environmentName,
        cloudflareAccountId: parsedBody.data.cloudflareAccountId || null,
        config: normalized,
        rawConfigText: rawText,
        replaceBindings: parsedBody.data.replaceBindings,
        secretsToSet: parsedBody.data.secretsToSet,
        ipAddress: getClientIp(c),
        canWriteSecrets: hasPermission(auth, 'projects.secrets'),
      });

      let savedFilePath: string | null = null;
      if (parsedBody.data.saveAsFile) {
        const sanitizedRaw = serializeWranglerConfig(normalized, {
          format,
          existingRawText: format === 'jsonc' ? rawText : null,
          secretNames: normalized.secret_names,
        });
        savedFilePath = await upsertProjectConfigFile(c.env, {
          organizationId: auth.organizationId,
          projectId,
          format,
          contentText: sanitizedRaw,
        });
      }

      const workspace = await loadWorkspacePayload(c.env, {
        organizationId: auth.organizationId,
        projectId,
        environmentName: parsedBody.data.environmentName,
        cloudflareAccountId: parsedBody.data.cloudflareAccountId || null,
        format,
      });

      return c.json({
        importResult: result,
        savedFilePath,
        workspace,
      });
    } catch (err) {
      return c.json(
        { error: redactSecrets(err instanceof Error ? err.message : 'Failed to import Wrangler configuration') },
        400
      );
    }
  }
);

wranglerConfigRoutes.put(
  '/api/wrangler/projects/:projectId/config',
  authMiddleware(),
  requireVerifiedEmail('sensitive'),
  requirePermission('projects.write'),
  async (c) => {
    const auth = c.get('auth');
    const projectId = c.req.param('projectId') || '';
    const project = await assertProjectInOrg(c.env, projectId, auth.organizationId);
    if (!project) {
      return c.json({ error: 'Project not found' }, 404);
    }

    const body = await c.req.json().catch(() => null);
    const parsedBody = structuredConfigSchema.safeParse(body);
    if (!parsedBody.success) {
      return c.json({ error: 'Invalid configuration update payload', issues: parsedBody.error.flatten() }, 400);
    }

    const data = parsedBody.data;
    if (/^preview-/i.test((data.environmentName || '').trim())) {
      return c.json(
        { error: 'Preview environments ("preview-*") are isolated and must be configured through /api/previews.' },
        400
      );
    }
    if (data.secretsToSet && Object.keys(data.secretsToSet).length > 0 && !hasPermission(auth, 'projects.secrets')) {
      return c.json({ error: 'Permission "projects.secrets" is required to manage secret bindings' }, 403);
    }

    const current = await assembleNormalizedWranglerState(c.env, {
      organizationId: auth.organizationId,
      projectId,
      environmentName: data.environmentName,
      cloudflareAccountId: data.cloudflareAccountId || null,
      format: data.format,
    });

    const targetFormat: WranglerFormat = data.format || current.normalized.format;
    const merged: NormalizedWranglerConfig = {
      ...current.normalized,
      format: targetFormat,
      main: data.main ?? current.normalized.main,
      compatibility_date: data.compatibilityDate ?? current.normalized.compatibility_date,
      compatibility_flags: data.compatibilityFlags ?? current.normalized.compatibility_flags,
      observability_enabled:
        data.observabilityEnabled !== undefined
          ? data.observabilityEnabled
          : current.normalized.observability_enabled,
      routes: data.routes ?? current.normalized.routes,
      custom_domains: data.customDomains ?? current.normalized.custom_domains,
      d1_databases: data.d1Databases ?? current.normalized.d1_databases,
      kv_namespaces: data.kvNamespaces ?? current.normalized.kv_namespaces,
      r2_buckets: data.r2Buckets ?? current.normalized.r2_buckets,
      durable_objects: data.durableObjects ?? current.normalized.durable_objects,
      migrations: data.migrations ?? current.normalized.migrations,
      queues_producers: data.queuesProducers ?? current.normalized.queues_producers,
      queues_consumers: data.queuesConsumers ?? current.normalized.queues_consumers,
      services: data.services ?? current.normalized.services,
      vars: data.vars ?? current.normalized.vars,
      build: data.build !== undefined ? data.build : current.normalized.build,
      assets: data.assets !== undefined ? data.assets : current.normalized.assets,
    };

    const validation = validateNormalizedWranglerConfig(merged, {
      projectFiles: current.files,
      targetEnvironment: data.environmentName,
    });

    const renderedPreview = serializeWranglerConfig(merged, {
      format: targetFormat,
      existingRawText:
        targetFormat === 'jsonc' && current.configRow?.config_format === 'jsonc'
          ? current.configRow.raw_config_text
          : null,
      secretNames: merged.secret_names,
    });
    const beforeText = targetFormat === 'jsonc' ? current.renderedJsonc : current.renderedToml;
    const diff = computeWranglerDiff(beforeText, renderedPreview);

    if (data.previewOnly) {
      return c.json({
        previewOnly: true,
        format: targetFormat,
        normalized: merged,
        renderedText: renderedPreview,
        validation,
        diff,
      });
    }

    if (!validation.valid) {
      return c.json(
        {
          error: `Configuration validation failed: ${validation.errors.join(' ')}`,
          validation,
        },
        400
      );
    }

    if (data.replaceBindings) {
      const incomingNames = collectIncomingBindingNames(merged, data.environmentName);
      const bindingsToRemove = await listBindingsToRemove(c.env, {
        organizationId: auth.organizationId,
        projectId,
        environmentName: data.environmentName,
        cloudflareAccountId: data.cloudflareAccountId || null,
        incomingNames,
      });
      if (bindingsToRemove.length > 0 && !data.confirm) {
        return c.json(
          {
            error: 'Explicit confirmation (confirm: true) is required before removing existing bindings.',
            requiresConfirmation: true,
            bindingsToRemove,
          },
          400
        );
      }
    }

    try {
      const applyRes = await applyNormalizedWranglerConfig(c.env, {
        organizationId: auth.organizationId,
        projectId,
        userId: auth.userId,
        environmentName: data.environmentName,
        cloudflareAccountId: data.cloudflareAccountId || null,
        config: merged,
        rawConfigText: renderedPreview,
        replaceBindings: data.replaceBindings,
        secretsToSet: data.secretsToSet,
        ipAddress: getClientIp(c),
        canWriteSecrets: hasPermission(auth, 'projects.secrets'),
      });

      let savedFilePath: string | null = null;
      if (data.saveAsFile) {
        savedFilePath = await upsertProjectConfigFile(c.env, {
          organizationId: auth.organizationId,
          projectId,
          format: targetFormat,
          contentText: renderedPreview,
        });
      }

      const workspace = await loadWorkspacePayload(c.env, {
        organizationId: auth.organizationId,
        projectId,
        environmentName: data.environmentName,
        cloudflareAccountId: data.cloudflareAccountId || null,
        format: targetFormat,
      });

      return c.json({
        saveResult: applyRes,
        savedFilePath,
        diff,
        workspace,
      });
    } catch (err) {
      return c.json(
        { error: redactSecrets(err instanceof Error ? err.message : 'Failed to save Wrangler configuration') },
        400
      );
    }
  }
);

wranglerConfigRoutes.post(
  '/api/wrangler/projects/:projectId/generate',
  authMiddleware(),
  requirePermission('projects.read'),
  async (c) => {
    const auth = c.get('auth');
    const projectId = c.req.param('projectId') || '';
    const body = await c.req.json().catch(() => ({}));
    const environmentName =
      typeof body?.environmentName === 'string' && body.environmentName.trim()
        ? body.environmentName.trim()
        : 'production';
    const cloudflareAccountId =
      typeof body?.cloudflareAccountId === 'string' && body.cloudflareAccountId.trim()
        ? body.cloudflareAccountId.trim()
        : null;
    const format: WranglerFormat = body?.format === 'jsonc' ? 'jsonc' : 'toml';
    const scriptName = typeof body?.scriptName === 'string' && body.scriptName.trim() ? body.scriptName.trim() : null;

    try {
      const state = await assembleNormalizedWranglerState(c.env, {
        organizationId: auth.organizationId,
        projectId,
        environmentName,
        cloudflareAccountId,
        format,
      });
      const normalized = scriptName ? { ...state.normalized, name: scriptName } : state.normalized;
      const renderedToml = serializeWranglerConfig(normalized, {
        format: 'toml',
        secretNames: normalized.secret_names,
      });
      const renderedJsonc = serializeWranglerConfig(normalized, {
        format: 'jsonc',
        existingRawText: state.configRow?.config_format === 'jsonc' ? state.configRow.raw_config_text : null,
        secretNames: normalized.secret_names,
      });
      return c.json({
        format,
        renderedText: format === 'jsonc' ? renderedJsonc : renderedToml,
        renderedToml,
        renderedJsonc,
        normalized,
        validation: state.validation,
      });
    } catch (err) {
      return c.json(
        { error: redactSecrets(err instanceof Error ? err.message : 'Failed to generate Wrangler configuration') },
        400
      );
    }
  }
);

wranglerConfigRoutes.get(
  '/api/wrangler/projects/:projectId/resources/discover',
  authMiddleware(),
  requirePermission('resources.read'),
  requirePermission('projects.read'),
  requireDelegatedAccessLevel(['infrastructure', 'admin']),
  async (c) => {
    const auth = c.get('auth');
    const projectId = c.req.param('projectId') || '';
    const environmentName = (c.req.query('environment') || 'production').trim() || 'production';
    let accountId = (c.req.query('accountId') || '').trim();

    const project = await assertProjectInOrg(c.env, projectId, auth.organizationId);
    if (!project) {
      return c.json({ error: 'Project not found' }, 404);
    }

    if (!accountId) {
      const first = await c.env.DB.prepare(
        `SELECT id FROM cloudflare_accounts WHERE organization_id = ? AND status = 'connected' ORDER BY is_default DESC, account_name ASC LIMIT 1`
      )
        .bind(auth.organizationId)
        .first<{ id: string }>();
      if (!first) {
        return c.json({
          noConnectedAccount: true,
          discovered: null,
          diagnostics: [],
        });
      }
      accountId = first.id;
    }

    try {
      const [discovered, bindingsRes] = await Promise.all([
        discoverAccountResources(c.env, {
          organizationId: auth.organizationId,
          cloudflareAccountId: accountId,
        }),
        c.env.DB.prepare(
          `SELECT id, environment_name, cloudflare_account_id, binding_type, binding_name,
                  CASE WHEN binding_type = 'secret_text' THEN NULL ELSE plain_value END AS plain_value,
                  resource_id, metadata_json
           FROM worker_bindings WHERE project_id = ? AND organization_id = ?`
        )
          .bind(projectId, auth.organizationId)
          .all<{
            id: string;
            environment_name: string;
            cloudflare_account_id: string | null;
            binding_type: string;
            binding_name: string;
            plain_value: string | null;
            resource_id: string | null;
            metadata_json: string;
          }>(),
      ]);

      const diagnostics = diagnoseProjectBindings({
        bindings: bindingsRes.results,
        environmentName,
        cloudflareAccountId: accountId,
        discovered,
      });

      return c.json({
        noConnectedAccount: false,
        discovered,
        diagnostics,
      });
    } catch (err) {
      return c.json(
        { error: redactSecrets(err instanceof Error ? err.message : 'Failed to discover Cloudflare resources') },
        400
      );
    }
  }
);

wranglerConfigRoutes.post(
  '/api/wrangler/projects/:projectId/provisioning/plan',
  authMiddleware(),
  requirePermission('resources.read'),
  requirePermission('projects.read'),
  requireDelegatedAccessLevel(['infrastructure', 'admin']),
  async (c) => {
    const auth = c.get('auth');
    const projectId = c.req.param('projectId') || '';
    const body = await c.req.json().catch(() => null);
    const parsed = provisioningPlanSchema.safeParse(body);
    if (!parsed.success) {
      return c.json({ error: 'Invalid provisioning plan request', issues: parsed.error.flatten() }, 400);
    }

    if (/^preview-/i.test((parsed.data.environmentName || '').trim())) {
      return c.json(
        { error: 'Preview provisioning must run through /api/previews.' },
        400
      );
    }

    try {
      const res = await buildProvisioningPlan(c.env, {
        organizationId: auth.organizationId,
        cloudflareAccountId: parsed.data.cloudflareAccountId,
        projectId,
        environmentName: parsed.data.environmentName,
        targetScriptName: parsed.data.targetScriptName,
        userId: auth.userId,
        recordRun: parsed.data.recordRun,
        selectionOverrides: parsed.data.selectionOverrides as Record<string, ProvisioningSelectionOverride> | undefined,
      });
      return c.json(res);
    } catch (err) {
      return c.json(
        { error: redactSecrets(err instanceof Error ? err.message : 'Failed to build provisioning plan') },
        400
      );
    }
  }
);

wranglerConfigRoutes.post(
  '/api/wrangler/projects/:projectId/provisioning/execute',
  authMiddleware(),
  requireVerifiedEmail('sensitive'),
  requirePermission('resources.write'),
  requirePermission('projects.write'),
  requireDelegatedAccessLevel(['infrastructure', 'admin']),
  async (c) => {
    const auth = c.get('auth');
    const projectId = c.req.param('projectId') || '';

    const rl = await checkRateLimit(c.env, `prov:${auth.organizationId}`, 20, 60);
    if (!rl.allowed) {
      return c.json({ error: 'Provisioning rate limit exceeded. Please wait before retrying.' }, 429);
    }

    const body = await c.req.json().catch(() => null);
    const parsed = provisioningExecuteSchema.safeParse(body);
    if (!parsed.success) {
      return c.json(
        {
          error:
            'Explicit confirmation (confirm: true) and a valid cloudflareAccountId are required before creating Cloudflare resources.',
          issues: parsed.error.flatten(),
        },
        400
      );
    }

    if (/^preview-/i.test((parsed.data.environmentName || '').trim())) {
      return c.json(
        { error: 'Preview provisioning must run through /api/previews.' },
        400
      );
    }

    if (parsed.data.targetScriptName) {
      const previewOwner = await c.env.DB.prepare(
        `SELECT slug FROM preview_environments
         WHERE organization_id = ? AND cloudflare_account_id = ?
           AND LOWER(target_script_name) = LOWER(?)
           AND deleted_at IS NULL AND status != 'deleted'
         LIMIT 1`
      )
        .bind(auth.organizationId, parsed.data.cloudflareAccountId, parsed.data.targetScriptName.trim())
        .first<{ slug: string }>();
      if (previewOwner) {
        return c.json(
          { error: `Script "${parsed.data.targetScriptName}" is reserved for active preview "${previewOwner.slug}".` },
          409
        );
      }
    }

    try {
      const result = await provisionMissingResources(c.env, {
        organizationId: auth.organizationId,
        userId: auth.userId,
        cloudflareAccountId: parsed.data.cloudflareAccountId,
        projectId,
        environmentName: parsed.data.environmentName,
        targetScriptName: parsed.data.targetScriptName,
        ipAddress: getClientIp(c),
        idempotencyKey: parsed.data.idempotencyKey,
        selectionOverrides: parsed.data.selectionOverrides as Record<string, ProvisioningSelectionOverride> | undefined,
      });
      return c.json(result);
    } catch (err) {
      return c.json(
        { error: redactSecrets(err instanceof Error ? err.message : 'Cloudflare resource provisioning failed') },
        400
      );
    }
  }
);

wranglerConfigRoutes.post(
  '/api/wrangler/projects/:projectId/queues/consumer',
  authMiddleware(),
  requireVerifiedEmail('sensitive'),
  requirePermission('resources.write'),
  requireDelegatedAccessLevel(['infrastructure', 'admin']),
  async (c) => {
    const auth = c.get('auth');
    const projectId = c.req.param('projectId') || '';
    const project = await assertProjectInOrg(c.env, projectId, auth.organizationId);
    if (!project) {
      return c.json({ error: 'Project not found' }, 404);
    }

    const body = await c.req.json().catch(() => null);
    const parsed = queueConsumerSyncSchema.safeParse(body);
    if (!parsed.success) {
      return c.json(
        {
          error: 'Explicit confirmation (confirm: true), cloudflareAccountId, and queueNameOrId are required.',
          issues: parsed.error.flatten(),
        },
        400
      );
    }

    const consumerScriptName = (parsed.data.scriptName?.trim() || project.slug).trim();
    const [previewScriptOwner, previewQueueOwner] = await Promise.all([
      c.env.DB.prepare(
        `SELECT slug FROM preview_environments
         WHERE organization_id = ? AND cloudflare_account_id = ?
           AND LOWER(target_script_name) = LOWER(?)
           AND deleted_at IS NULL AND status != 'deleted'
         LIMIT 1`
      )
        .bind(auth.organizationId, parsed.data.cloudflareAccountId, consumerScriptName)
        .first<{ slug: string }>(),
      c.env.DB.prepare(
        `SELECT pe.slug
         FROM preview_environment_resources per
         JOIN preview_environments pe ON pe.id = per.preview_environment_id
         WHERE per.organization_id = ? AND per.cloudflare_account_id = ?
           AND per.binding_type = 'queue' AND per.ownership_mode = 'preview_owned'
           AND per.cleanup_status = 'active'
           AND (LOWER(COALESCE(per.resource_id, '')) = LOWER(?) OR LOWER(COALESCE(per.resource_name, '')) = LOWER(?))
           AND pe.deleted_at IS NULL AND pe.status != 'deleted'
         LIMIT 1`
      )
        .bind(
          auth.organizationId,
          parsed.data.cloudflareAccountId,
          parsed.data.queueNameOrId.trim(),
          parsed.data.queueNameOrId.trim()
        )
        .first<{ slug: string }>(),
    ]);

    if (previewScriptOwner) {
      return c.json(
        { error: `Script "${consumerScriptName}" is reserved for active preview "${previewScriptOwner.slug}".` },
        409
      );
    }
    if (previewQueueOwner) {
      return c.json(
        { error: `Queue "${parsed.data.queueNameOrId}" is isolated and owned by active preview "${previewQueueOwner.slug}".` },
        409
      );
    }

    try {
      const result = await syncQueueConsumerForAccount(c.env, {
        organizationId: auth.organizationId,
        cloudflareAccountId: parsed.data.cloudflareAccountId,
        queueNameOrId: parsed.data.queueNameOrId,
        scriptName: parsed.data.scriptName?.trim() || project.slug,
        batchSize: parsed.data.batchSize,
        maxRetries: parsed.data.maxRetries,
        maxWaitTimeMs: parsed.data.maxWaitTimeMs,
        deadLetterQueue: parsed.data.deadLetterQueue,
        userId: auth.userId,
        ipAddress: getClientIp(c),
      });
      return c.json({ success: true, ...result });
    } catch (err) {
      return c.json(
        { error: redactSecrets(err instanceof Error ? err.message : 'Failed to attach Queue consumer') },
        400
      );
    }
  }
);

wranglerConfigRoutes.patch(
  '/api/wrangler/projects/:projectId/bindings/:bindingId',
  authMiddleware(),
  requireVerifiedEmail('sensitive'),
  requirePermission('projects.write'),
  async (c) => {
    const auth = c.get('auth');
    const { projectId, bindingId } = c.req.param();

    const existing = await c.env.DB.prepare(
      `SELECT id, environment_name, cloudflare_account_id, binding_type, binding_name, plain_value, resource_id, metadata_json
       FROM worker_bindings
       WHERE id = ? AND project_id = ? AND organization_id = ?`
    )
      .bind(bindingId, projectId, auth.organizationId)
      .first<{
        id: string;
        environment_name: string;
        cloudflare_account_id: string | null;
        binding_type: string;
        binding_name: string;
        plain_value: string | null;
        resource_id: string | null;
        metadata_json: string;
      }>();

    if (!existing) {
      return c.json({ error: 'Binding not found' }, 404);
    }

    if (/^preview-/i.test(existing.environment_name.trim())) {
      return c.json(
        { error: 'Preview environment bindings are isolated and must be modified via /api/previews.' },
        409
      );
    }

    const body = await c.req.json().catch(() => null);
    const parsed = patchBindingSchema.safeParse(body);
    if (!parsed.success) {
      return c.json({ error: 'Invalid binding update payload', issues: parsed.error.flatten() }, 400);
    }

    if (parsed.data.environmentName && /^preview-/i.test(parsed.data.environmentName.trim())) {
      return c.json(
        { error: 'Bindings cannot be reassigned into a preview-* environment via /api/wrangler.' },
        409
      );
    }

    if (
      (existing.binding_type === 'secret_text' || parsed.data.secretValue !== undefined) &&
      !hasPermission(auth, 'projects.secrets')
    ) {
      return c.json({ error: 'Permission "projects.secrets" is required to modify secret bindings' }, 403);
    }

    const now = new Date().toISOString();
    const nextName = parsed.data.bindingName || existing.binding_name;
    const nextEnv = parsed.data.environmentName || existing.environment_name;
    const nextAcct =
      parsed.data.cloudflareAccountId !== undefined
        ? parsed.data.cloudflareAccountId
        : existing.cloudflare_account_id;
    const nextResourceId =
      parsed.data.resourceId !== undefined ? parsed.data.resourceId : existing.resource_id;
    const nextPlain =
      existing.binding_type === 'secret_text'
        ? null
        : parsed.data.plainValue !== undefined
          ? parsed.data.plainValue
          : existing.plain_value;
    const existingMeta = safeJsonParse(existing.metadata_json);
    const nextMeta = parsed.data.metadata ? { ...existingMeta, ...parsed.data.metadata } : existingMeta;

    if (existing.binding_type === 'secret_text' && parsed.data.secretValue) {
      const enc = await encryptSecret(parsed.data.secretValue, getEncryptionKey(c.env));
      await c.env.DB.prepare(
        `UPDATE worker_bindings
         SET binding_name = ?, environment_name = ?, cloudflare_account_id = ?,
             encrypted_value = ?, value_iv = ?, key_version = ?, metadata_json = ?, updated_at = ?
         WHERE id = ? AND organization_id = ?`
      )
        .bind(
          nextName,
          nextEnv,
          nextAcct,
          enc.ciphertext,
          enc.iv,
          c.env.ENCRYPTION_KEY_VERSION || 'v1',
          JSON.stringify(nextMeta),
          now,
          bindingId,
          auth.organizationId
        )
        .run();
    } else {
      await c.env.DB.prepare(
        `UPDATE worker_bindings
         SET binding_name = ?, environment_name = ?, cloudflare_account_id = ?,
             resource_id = ?, plain_value = ?, metadata_json = ?, updated_at = ?
         WHERE id = ? AND organization_id = ?`
      )
        .bind(
          nextName,
          nextEnv,
          nextAcct,
          nextResourceId,
          nextPlain,
          JSON.stringify(nextMeta),
          now,
          bindingId,
          auth.organizationId
        )
        .run();
    }

    await recordAuditLog(c.env, {
      organizationId: auth.organizationId,
      actorUserId: auth.userId,
      action: 'project.binding_updated',
      resourceType: 'worker_binding',
      resourceId: bindingId,
      status: 'success',
      ipAddress: getClientIp(c),
      details: {
        projectId,
        bindingName: nextName,
        bindingType: existing.binding_type,
        environmentName: nextEnv,
      },
    });

    return c.json({
      binding: {
        id: bindingId,
        binding_name: nextName,
        binding_type: existing.binding_type,
        environment_name: nextEnv,
        cloudflare_account_id: nextAcct,
        resource_id: nextResourceId,
        plain_value: existing.binding_type === 'secret_text' ? null : nextPlain,
        isSecretConfigured: existing.binding_type === 'secret_text',
        metadata: nextMeta,
        updated_at: now,
      },
    });
  }
);

wranglerConfigRoutes.delete(
  '/api/wrangler/projects/:projectId/bindings/:bindingId',
  authMiddleware(),
  requireVerifiedEmail('sensitive'),
  requirePermission('projects.write'),
  async (c) => {
    const auth = c.get('auth');
    const { projectId, bindingId } = c.req.param();

    const existing = await c.env.DB.prepare(
      `SELECT id, binding_name, binding_type, environment_name, resource_id
       FROM worker_bindings WHERE id = ? AND project_id = ? AND organization_id = ?`
    )
      .bind(bindingId, projectId, auth.organizationId)
      .first<{
        id: string;
        binding_name: string;
        binding_type: string;
        environment_name: string;
        resource_id: string | null;
      }>();

    if (!existing) {
      return c.json({ error: 'Binding not found' }, 404);
    }

    if (/^preview-/i.test(existing.environment_name.trim())) {
      return c.json(
        { error: 'Preview environment bindings are isolated and must be removed via /api/previews.' },
        409
      );
    }

    if (existing.binding_type === 'secret_text' && !hasPermission(auth, 'projects.secrets')) {
      return c.json({ error: 'Permission "projects.secrets" is required to remove secret bindings' }, 403);
    }

    // Safely detach binding from project ONLY — never delete remote Cloudflare resources
    await c.env.DB.prepare(
      `DELETE FROM worker_bindings WHERE id = ? AND project_id = ? AND organization_id = ?`
    )
      .bind(bindingId, projectId, auth.organizationId)
      .run();

    await recordAuditLog(c.env, {
      organizationId: auth.organizationId,
      actorUserId: auth.userId,
      action: 'project.binding_detached',
      resourceType: 'worker_binding',
      resourceId: bindingId,
      status: 'success',
      ipAddress: getClientIp(c),
      details: {
        projectId,
        bindingName: existing.binding_name,
        bindingType: existing.binding_type,
        environmentName: existing.environment_name,
        remoteResourceDeleted: false,
      },
    });

    return c.json({
      success: true,
      detachedBindingId: bindingId,
      remoteResourceDeleted: false,
      message: 'Binding detached from project. The underlying Cloudflare resource was NOT deleted.',
    });
  }
);

wranglerConfigRoutes.get(
  '/api/wrangler/projects/:projectId/builds',
  authMiddleware(),
  requirePermission('projects.read'),
  async (c) => {
    const auth = c.get('auth');
    const projectId = c.req.param('projectId') || '';
    const environmentName = (c.req.query('environment') || 'production').trim() || 'production';

    try {
      const state = await assembleNormalizedWranglerState(c.env, {
        organizationId: auth.organizationId,
        projectId,
        environmentName,
      });
      const runnerConfig = await getBuildRunnerConfig(c.env, auth.organizationId, projectId);
      const runs = await listBuildRuns(c.env, auth.organizationId, projectId, 20);
      const manifest = inspectProjectBuildManifest(state.files, {
        mainModule: state.project.main_module,
        buildConfig: state.normalized.build,
        assetsConfig: state.normalized.assets,
        runnerConfigured: runnerConfig.configured,
      });
      return c.json({ manifest, runnerConfig, runs });
    } catch (err) {
      return c.json(
        { error: redactSecrets(err instanceof Error ? err.message : 'Failed to load build lifecycle') },
        400
      );
    }
  }
);

wranglerConfigRoutes.put(
  '/api/wrangler/projects/:projectId/builds/runner',
  authMiddleware(),
  requireVerifiedEmail('sensitive'),
  requirePermission('projects.write'),
  async (c) => {
    const auth = c.get('auth');
    const projectId = c.req.param('projectId') || '';
    const project = await assertProjectInOrg(c.env, projectId, auth.organizationId);
    if (!project) {
      return c.json({ error: 'Project not found' }, 404);
    }

    const body = await c.req.json().catch(() => null);
    const parsed = buildRunnerConfigSchema.safeParse(body);
    if (!parsed.success) {
      return c.json({ error: 'Invalid build runner configuration', issues: parsed.error.flatten() }, 400);
    }

    if (
      (parsed.data.authToken && parsed.data.authToken.trim().length > 0) ||
      parsed.data.clearToken
    ) {
      if (!hasPermission(auth, 'projects.secrets')) {
        return c.json({ error: 'Permission "projects.secrets" is required to modify build runner credentials' }, 403);
      }
    }

    try {
      const runnerConfig = await saveBuildRunnerConfig(c.env, {
        organizationId: auth.organizationId,
        projectId,
        userId: auth.userId,
        runnerType: parsed.data.runnerType,
        webhookUrl: parsed.data.webhookUrl,
        githubRepo: parsed.data.githubRepo,
        githubWorkflowId: parsed.data.githubWorkflowId,
        githubRef: parsed.data.githubRef,
        authToken: parsed.data.authToken,
        clearToken: parsed.data.clearToken,
        ipAddress: getClientIp(c),
      });
      return c.json({ runnerConfig });
    } catch (err) {
      return c.json(
        { error: redactSecrets(err instanceof Error ? err.message : 'Failed to save build runner configuration') },
        400
      );
    }
  }
);

wranglerConfigRoutes.delete(
  '/api/wrangler/projects/:projectId/builds/runner',
  authMiddleware(),
  requireVerifiedEmail('sensitive'),
  requirePermission('projects.write'),
  async (c) => {
    const auth = c.get('auth');
    const projectId = c.req.param('projectId') || '';
    const project = await assertProjectInOrg(c.env, projectId, auth.organizationId);
    if (!project) {
      return c.json({ error: 'Project not found' }, 404);
    }

    await c.env.DB.prepare(
      `DELETE FROM project_build_runners WHERE organization_id = ? AND project_id = ?`
    )
      .bind(auth.organizationId, projectId)
      .run();

    await recordAuditLog(c.env, {
      organizationId: auth.organizationId,
      actorUserId: auth.userId,
      action: 'project.build_runner_removed',
      resourceType: 'worker_project',
      resourceId: projectId,
      status: 'success',
      ipAddress: getClientIp(c),
    });

    const runnerConfig = await getBuildRunnerConfig(c.env, auth.organizationId, projectId);
    return c.json({ success: true, runnerConfig });
  }
);

wranglerConfigRoutes.post(
  '/api/wrangler/projects/:projectId/builds/plan',
  authMiddleware(),
  requirePermission('projects.read'),
  async (c) => {
    const auth = c.get('auth');
    const projectId = c.req.param('projectId') || '';
    const body = await c.req.json().catch(() => ({}));
    const environmentName =
      typeof body?.environmentName === 'string' && body.environmentName.trim()
        ? body.environmentName.trim()
        : 'production';

    try {
      const state = await assembleNormalizedWranglerState(c.env, {
        organizationId: auth.organizationId,
        projectId,
        environmentName,
      });
      const runnerConfig = await getBuildRunnerConfig(c.env, auth.organizationId, projectId);
      const manifest = inspectProjectBuildManifest(state.files, {
        mainModule: state.project.main_module,
        buildConfig: state.normalized.build,
        assetsConfig: state.normalized.assets,
        runnerConfigured: runnerConfig.configured,
      });

      const buildCommand =
        typeof body?.buildCommandOverride === 'string' && body.buildCommandOverride.trim()
          ? body.buildCommandOverride.trim()
          : manifest.suggestedBuildCommand;
      const outputDirectory =
        typeof body?.outputDirectoryOverride === 'string' && body.outputDirectoryOverride.trim()
          ? body.outputDirectoryOverride.trim()
          : manifest.configuredAssetsDirectory;

      return c.json({
        manifest,
        runnerConfig,
        plan: {
          environmentName,
          packageManager: manifest.packageManager,
          buildCommand,
          outputDirectory,
          requiresExternalBuild: manifest.requiresExternalBuild,
          canDispatch: runnerConfig.configured,
          readiness: manifest.readiness,
          blockers: manifest.blockers,
          warnings: manifest.warnings,
          confirmationRequired: true,
        },
      });
    } catch (err) {
      return c.json(
        { error: redactSecrets(err instanceof Error ? err.message : 'Failed to build plan') },
        400
      );
    }
  }
);

wranglerConfigRoutes.post(
  '/api/wrangler/projects/:projectId/builds/execute',
  authMiddleware(),
  requireVerifiedEmail('sensitive'),
  requirePermission('workers.deploy'),
  async (c) => {
    const auth = c.get('auth');
    const projectId = c.req.param('projectId') || '';

    const rl = await checkRateLimit(c.env, `build:${auth.organizationId}:${projectId}`, 15, 60);
    if (!rl.allowed) {
      return c.json({ error: 'Build trigger rate limit exceeded. Please wait before retrying.' }, 429);
    }

    const body = await c.req.json().catch(() => null);
    const parsed = buildExecuteSchema.safeParse(body);
    if (!parsed.success) {
      return c.json(
        { error: 'Explicit confirmation (confirm: true) is required to trigger a build run.', issues: parsed.error.flatten() },
        400
      );
    }

    if (/^preview-/i.test((parsed.data.environmentName || '').trim())) {
      return c.json(
        { error: 'Preview builds must be dispatched through /api/previews.' },
        400
      );
    }

    try {
      const state = await assembleNormalizedWranglerState(c.env, {
        organizationId: auth.organizationId,
        projectId,
        environmentName: parsed.data.environmentName,
      });
      const runnerConfig = await getBuildRunnerConfig(c.env, auth.organizationId, projectId);
      const manifest = inspectProjectBuildManifest(state.files, {
        mainModule: state.project.main_module,
        buildConfig: state.normalized.build,
        assetsConfig: state.normalized.assets,
        runnerConfigured: runnerConfig.configured,
      });

      const res = await executeBuildRun(c.env, {
        organizationId: auth.organizationId,
        projectId,
        userId: auth.userId,
        environmentName: parsed.data.environmentName,
        manifest,
        buildCommandOverride: parsed.data.buildCommandOverride,
        outputDirectoryOverride: parsed.data.outputDirectoryOverride,
        timeoutSeconds: parsed.data.timeoutSeconds,
        idempotencyKey: parsed.data.idempotencyKey,
        ipAddress: getClientIp(c),
      });
      return c.json(res, res.run.status === 'runner_unavailable' ? 200 : 201);
    } catch (err) {
      return c.json(
        { error: redactSecrets(err instanceof Error ? err.message : 'Build execution failed') },
        400
      );
    }
  }
);

wranglerConfigRoutes.post(
  '/api/wrangler/projects/:projectId/builds/:buildId/cancel',
  authMiddleware(),
  requireVerifiedEmail('sensitive'),
  requirePermission('workers.deploy'),
  async (c) => {
    const auth = c.get('auth');
    const { projectId, buildId } = c.req.param();
    try {
      const run = await cancelBuildRun(c.env, {
        organizationId: auth.organizationId,
        projectId,
        buildId,
        userId: auth.userId,
        ipAddress: getClientIp(c),
      });
      return c.json({ run });
    } catch (err) {
      const msg = redactSecrets(err instanceof Error ? err.message : 'Failed to cancel build run');
      return c.json({ error: msg }, msg.includes('not found') ? 404 : 400);
    }
  }
);

export { wranglerConfigRoutes };

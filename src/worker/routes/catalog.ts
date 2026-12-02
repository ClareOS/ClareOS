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
import { getHomeOrganizationId } from '../services/agency-service';
import {
  CatalogCuratorError,
  getCuratorRepositoryReview,
  getCuratorReviewQueue,
  getPublicCatalogVerifications,
  resolveCatalogCuratorAccess,
  revokeCuratorVerification,
  startCuratorReview,
  submitCuratorVerification,
} from '../services/catalog-curator-service';
import {
  CatalogDiscoveryError,
  getCatalogRepositoryDetail,
  listCatalogRepositories,
  syncCatalogDiscoverySource,
} from '../services/catalog-discovery-service';
import {
  CatalogEvaluationError,
  evaluateCatalogRepository,
  getCatalogEvaluationRun,
  listCatalogRepositoryEvaluations,
} from '../services/catalog-evaluation-service';
import {
  CatalogPromotionError,
  createPromotionCandidate,
  getCuratorPromotionDetail,
  getPublicPromotionSummaryForRepo,
  listCuratorPromotionQueue,
  revalidatePromotionCandidate,
  setPlatformCatalogTemplateArchiveState,
  submitPromotionReviewAction,
} from '../services/catalog-promotion-service';
import type { AppVariables, AuthContext, WorkerEnv } from '../types';
import type {
  CatalogClassification,
  CatalogEvaluationStatus,
  CatalogVerificationLifecycleStatus,
} from '../../types/api';

const catalogRoutes = new Hono<{ Bindings: WorkerEnv; Variables: AppVariables }>();

const triggerEvaluationBodySchema = z
  .object({
    refreshCommit: z.boolean().optional(),
  })
  .strict();

const triggerSyncBodySchema = z
  .object({
    sourceType: z.enum(['cloudflare_org', 'github_search']).optional(),
    query: z.string().min(1).max(120).optional(),
    maxPages: z.number().int().min(1).max(3).optional(),
    perPage: z.number().int().min(1).max(30).optional(),
    discoverMonorepoSubdirs: z.boolean().optional(),
  })
  .strict();

const VALID_CLASSIFICATIONS = new Set<string>([
  'all',
  'ready_to_deploy',
  'deployable_with_config',
  'requires_external_services',
  'requires_manual_migration',
  'framework_or_library',
  'example_or_starter',
  'not_deployable',
  'needs_review',
  'deprecated',
]);

const VALID_EVAL_STATUSES = new Set<string>([
  'all',
  'not_evaluated',
  'pending',
  'running',
  'completed',
  'incomplete',
  'failed',
]);

const VALID_TARGETS = new Set<string>([
  'all',
  'cloudflare_workers',
  'cloudflare_pages',
  'workers_with_static_assets',
  'hybrid_framework',
  'unsupported_or_unclear',
]);

const VALID_VERIFICATION_STATUSES = new Set<string>([
  'all',
  'not_reviewed',
  'in_review',
  'approved',
  'rejected',
  'changes_requested',
  'revoked',
  'stale',
]);

const CHECKLIST_KEY_ENUM = z.enum([
  'repository_identity',
  'commit_and_subdir',
  'license_and_redistribution',
  'runtime_compatibility',
  'required_bindings',
  'build_and_dependencies',
  'external_services',
  'security_findings',
  'deployment_limitations',
  'documentation_maintenance',
]);

const submitVerificationBodySchema = z
  .object({
    decision: z.enum(['approved', 'rejected', 'changes_requested']),
    evaluationRunId: z.string().min(8).max(80).optional(),
    expectedCommitSha: z.string().min(7).max(64).optional(),
    policyVersion: z.string().min(3).max(64).optional(),
    checklist: z
      .array(
        z
          .object({
            key: CHECKLIST_KEY_ENUM,
            title: z.string().max(160).optional(),
            status: z.enum(['passed', 'failed', 'not_applicable', 'needs_attention']),
            notes: z.string().max(2000).default(''),
          })
          .strict()
      )
      .min(10)
      .max(10),
    publicSummary: z.string().trim().min(10).max(2000),
    privateNotes: z.string().trim().max(4000).optional(),
  })
  .strict();

const revokeVerificationBodySchema = z
  .object({
    reason: z.string().trim().min(8).max(1000),
    repositoryId: z.string().min(8).max(80).optional(),
  })
  .strict();

const startReviewBodySchema = z.object({}).strict();

const createPromotionCandidateBodySchema = z
  .object({
    templateName: z.string().trim().min(2).max(100).optional(),
    templateSlug: z.string().trim().min(2).max(64).optional(),
    templateDescription: z.string().trim().max(1000).optional(),
    category: z.enum(['api', 'full-stack', 'async-workers', 'automation', 'gateway-proxy', 'custom']).optional(),
    applicationType: z
      .enum(['worker-api', 'full-stack-app', 'queue-worker', 'scheduled-worker', 'proxy-service', 'custom'])
      .optional(),
    changelog: z.string().trim().max(1000).optional(),
    publicReviewSummary: z.string().trim().max(2000).optional(),
  })
  .strict();

const submitPromotionReviewBodySchema = z
  .object({
    action: z.enum(['publish', 'request_changes', 'reject', 'withdraw']),
    publicReviewSummary: z.string().trim().max(2000).optional(),
    reviewNotes: z.string().trim().max(4000).optional(),
    reason: z.string().trim().max(1000).optional(),
    idempotencyKey: z.string().trim().min(8).max(120).optional(),
  })
  .strict();

const archivePlatformTemplateBodySchema = z
  .object({
    archived: z.boolean(),
  })
  .strict();

function isValidCatalogId(id: string | undefined): id is string {
  return typeof id === 'string' && /^[a-zA-Z0-9_-]{8,80}$/.test(id);
}

async function authorizeCuratorRequest(
  c: { env: WorkerEnv; get: (key: 'auth') => AuthContext; req: { path: string; method: string }; json: any },
  resourceId: string
): Promise<
  | { allowed: true; source: 'db_allowlist' | 'env_allowlist' }
  | { allowed: false; response: Response }
> {
  const auth = c.get('auth');
  const decision = await resolveCatalogCuratorAccess(c.env, auth);
  if (!decision.allowed) {
    await recordAuditLog(c.env, {
      organizationId: getHomeOrganizationId(auth),
      actorUserId: auth.userId,
      action: 'catalog.curator_access_denied',
      resourceType: 'catalog_curator',
      resourceId,
      status: 'denied',
      ipAddress: getClientIp(c as any),
      details: {
        reason: decision.reason || 'not_platform_curator',
        role: auth.role,
        activeOrganizationId: auth.organizationId,
        isDelegatedContext: Boolean(auth.agencyContext?.isDelegatedContext),
        method: c.req.method,
        path: c.req.path,
      },
    });
    return {
      allowed: false,
      response: c.json(
        {
          error: decision.message || 'Forbidden: platform catalog curator privileges required.',
          code: decision.reason?.toUpperCase() || 'CURATOR_FORBIDDEN',
        },
        403
      ),
    };
  }
  return { allowed: true, source: decision.source || 'db_allowlist' };
}

catalogRoutes.get(
  '/api/catalog/repositories',
  authMiddleware(),
  requirePermission('projects.read'),
  requireDelegatedAccessLevel(['deployments', 'infrastructure', 'admin']),
  async (c) => {
    const auth = c.get('auth');
    const rl = await checkRateLimit(c.env, `catalog-read:${auth.organizationId}:${auth.userId}`, 120, 60);
    if (!rl.allowed) {
      return c.json(
        { error: rl.unavailable ? 'Rate limiter unavailable.' : 'Catalog read rate limit exceeded. Please wait before retrying.' },
        rl.unavailable ? 503 : 429
      );
    }

    const search = c.req.query('search') || '';
    const classificationRaw = c.req.query('classification') || 'all';
    const evaluationStatusRaw = c.req.query('evaluationStatus') || 'all';
    const verificationStatusRaw = c.req.query('verificationStatus') || 'all';
    const deploymentTargetRaw = c.req.query('deploymentTarget') || 'all';
    const officialOnly = c.req.query('officialOnly') === 'true' || c.req.query('officialOnly') === '1';
    const limit = Number(c.req.query('limit') || '30');
    const offset = Number(c.req.query('offset') || '0');

    const classification = VALID_CLASSIFICATIONS.has(classificationRaw)
      ? (classificationRaw as CatalogClassification | 'all')
      : 'all';
    const evaluationStatus = VALID_EVAL_STATUSES.has(evaluationStatusRaw)
      ? (evaluationStatusRaw as CatalogEvaluationStatus | 'all')
      : 'all';
    const verificationStatus = VALID_VERIFICATION_STATUSES.has(verificationStatusRaw)
      ? (verificationStatusRaw as CatalogVerificationLifecycleStatus | 'all')
      : 'all';
    const deploymentTarget = VALID_TARGETS.has(deploymentTargetRaw) ? deploymentTargetRaw : 'all';

    try {
      const payload = await listCatalogRepositories(c.env, {
        search,
        classification,
        evaluationStatus,
        verificationStatus,
        deploymentTarget,
        officialOnly,
        limit: Number.isFinite(limit) ? limit : 30,
        offset: Number.isFinite(offset) ? offset : 0,
      });
      return c.json(payload);
    } catch (err) {
      const msg = redactSecrets(err instanceof Error ? err.message : 'Failed to list catalog repositories');
      return c.json({ error: msg }, 500);
    }
  }
);

catalogRoutes.get(
  '/api/catalog/repositories/:id',
  authMiddleware(),
  requirePermission('projects.read'),
  requireDelegatedAccessLevel(['deployments', 'infrastructure', 'admin']),
  async (c) => {
    const auth = c.get('auth');
    const rl = await checkRateLimit(c.env, `catalog-read:${auth.organizationId}:${auth.userId}`, 120, 60);
    if (!rl.allowed) {
      return c.json(
        { error: rl.unavailable ? 'Rate limiter unavailable.' : 'Catalog read rate limit exceeded.' },
        rl.unavailable ? 503 : 429
      );
    }

    const id = c.req.param('id') || '';
    if (!isValidCatalogId(id)) {
      return c.json({ error: 'Invalid catalog repository ID' }, 400);
    }
    try {
      const detail = await getCatalogRepositoryDetail(c.env, id);
      return c.json(detail);
    } catch (err) {
      if (err instanceof CatalogDiscoveryError) {
        return c.json({ error: redactSecrets(err.message) }, err.status as 400 | 404);
      }
      return c.json({ error: redactSecrets(err instanceof Error ? err.message : 'Failed to load repository detail') }, 500);
    }
  }
);

catalogRoutes.get(
  '/api/catalog/repositories/:id/evaluations',
  authMiddleware(),
  requirePermission('projects.read'),
  requireDelegatedAccessLevel(['deployments', 'infrastructure', 'admin']),
  async (c) => {
    const auth = c.get('auth');
    const rl = await checkRateLimit(c.env, `catalog-read:${auth.organizationId}:${auth.userId}`, 120, 60);
    if (!rl.allowed) {
      return c.json(
        { error: rl.unavailable ? 'Rate limiter unavailable.' : 'Catalog read rate limit exceeded.' },
        rl.unavailable ? 503 : 429
      );
    }

    const id = c.req.param('id') || '';
    if (!isValidCatalogId(id)) {
      return c.json({ error: 'Invalid catalog repository ID' }, 400);
    }
    const limit = Number(c.req.query('limit') || '25');
    try {
      const evaluations = await listCatalogRepositoryEvaluations(c.env, id, Number.isFinite(limit) ? limit : 25);
      return c.json({ repositoryId: id, evaluations });
    } catch (err) {
      if (err instanceof CatalogEvaluationError) {
        return c.json({ error: redactSecrets(err.message) }, err.status as 400 | 404);
      }
      return c.json({ error: redactSecrets(err instanceof Error ? err.message : 'Failed to list evaluations') }, 500);
    }
  }
);

catalogRoutes.get(
  '/api/catalog/repositories/:id/evaluations/:evaluationId',
  authMiddleware(),
  requirePermission('projects.read'),
  requireDelegatedAccessLevel(['deployments', 'infrastructure', 'admin']),
  async (c) => {
    const auth = c.get('auth');
    const rl = await checkRateLimit(c.env, `catalog-read:${auth.organizationId}:${auth.userId}`, 120, 60);
    if (!rl.allowed) {
      return c.json(
        { error: rl.unavailable ? 'Rate limiter unavailable.' : 'Catalog read rate limit exceeded.' },
        rl.unavailable ? 503 : 429
      );
    }

    const id = c.req.param('id') || '';
    const evaluationId = c.req.param('evaluationId') || '';
    if (!isValidCatalogId(id) || !isValidCatalogId(evaluationId)) {
      return c.json({ error: 'Invalid repository or evaluation ID' }, 400);
    }
    try {
      const evaluation = await getCatalogEvaluationRun(c.env, id, evaluationId);
      return c.json({ evaluation });
    } catch (err) {
      if (err instanceof CatalogEvaluationError) {
        return c.json({ error: redactSecrets(err.message) }, err.status as 400 | 404);
      }
      return c.json({ error: redactSecrets(err instanceof Error ? err.message : 'Failed to load evaluation run') }, 500);
    }
  }
);

catalogRoutes.post(
  '/api/catalog/repositories/:id/evaluate',
  authMiddleware(),
  requireVerifiedEmail('sensitive'),
  requirePermission('projects.write'),
  async (c) => {
    const auth = c.get('auth');
    if (auth.agencyContext?.isDelegatedContext) {
      await recordAuditLog(c.env, {
        organizationId: auth.agencyContext.homeOrganizationId,
        actorUserId: auth.userId,
        action: 'catalog.evaluation_denied_delegated_context',
        resourceType: 'catalog_repository',
        resourceId: c.req.param('id'),
        status: 'denied',
        ipAddress: getClientIp(c),
        details: { reason: 'Delegated agency sessions cannot trigger or alter global catalog evaluations.' },
      });
      return c.json(
        { error: 'Forbidden: delegated agency contexts cannot trigger or modify global catalog evaluations.' },
        403
      );
    }

    const id = c.req.param('id') || '';
    if (!isValidCatalogId(id)) {
      return c.json({ error: 'Invalid catalog repository ID' }, 400);
    }

    let rawBody: unknown = {};
    try {
      const text = await c.req.text();
      if (text.trim()) {
        rawBody = JSON.parse(text);
      }
    } catch {
      return c.json({ error: 'Invalid JSON request body.' }, 400);
    }

    const parsedBody = triggerEvaluationBodySchema.safeParse(rawBody);
    if (!parsedBody.success) {
      return c.json(
        {
          error:
            'Invalid evaluation trigger payload. Automated evaluation results and classifications cannot be supplied or overridden by callers.',
        },
        400
      );
    }

    const rl = await checkRateLimit(c.env, `catalog-eval:${auth.organizationId}:${auth.userId}`, 30, 300);
    if (!rl.allowed) {
      return c.json(
        { error: rl.unavailable ? 'Rate limiter unavailable.' : 'Catalog evaluation rate limit exceeded. Please wait before retrying.' },
        rl.unavailable ? 503 : 429
      );
    }

    try {
      const evaluation = await evaluateCatalogRepository(c.env, id, {
        refreshCommit: parsedBody.data.refreshCommit ?? false,
        githubToken: c.env.GITHUB_CATALOG_TOKEN || null,
      });

      await recordAuditLog(c.env, {
        organizationId: auth.organizationId,
        actorUserId: auth.userId,
        action: 'catalog.evaluation_triggered',
        resourceType: 'catalog_repository',
        resourceId: id,
        status: 'success',
        ipAddress: getClientIp(c),
        details: {
          evaluationId: evaluation.id,
          commitSha: evaluation.repositoryCommitSha,
          evaluationStatus: evaluation.evaluationStatus,
          suggestedClassification: evaluation.suggestedClassification,
        },
      });

      return c.json({ evaluation });
    } catch (err) {
      if (err instanceof CatalogEvaluationError) {
        return c.json({ error: redactSecrets(err.message) }, err.status as 400 | 404 | 409);
      }
      return c.json(
        { error: redactSecrets(err instanceof Error ? err.message : 'Static evaluation failed') },
        500
      );
    }
  }
);

catalogRoutes.post(
  '/api/catalog/discovery/sync',
  authMiddleware(),
  requireVerifiedEmail('sensitive'),
  requirePermission('projects.write'),
  async (c) => {
    const auth = c.get('auth');
    if (auth.agencyContext?.isDelegatedContext) {
      await recordAuditLog(c.env, {
        organizationId: auth.agencyContext.homeOrganizationId,
        actorUserId: auth.userId,
        action: 'catalog.discovery_sync_denied_delegated_context',
        resourceType: 'catalog_discovery_cursor',
        resourceId: 'global',
        status: 'denied',
        ipAddress: getClientIp(c),
        details: { reason: 'Delegated agency sessions cannot trigger global catalog discovery sync.' },
      });
      return c.json(
        { error: 'Forbidden: delegated agency contexts cannot trigger global catalog discovery sync.' },
        403
      );
    }

    let rawBody: unknown = {};
    try {
      const text = await c.req.text();
      if (text.trim()) {
        rawBody = JSON.parse(text);
      }
    } catch {
      return c.json({ error: 'Invalid JSON request body.' }, 400);
    }

    const parsedBody = triggerSyncBodySchema.safeParse(rawBody);
    if (!parsedBody.success) {
      return c.json({ error: 'Invalid catalog discovery sync parameters.' }, 400);
    }

    const rl = await checkRateLimit(c.env, `catalog-sync:${auth.organizationId}:${auth.userId}`, 10, 300);
    if (!rl.allowed) {
      return c.json(
        { error: rl.unavailable ? 'Rate limiter unavailable.' : 'Catalog discovery sync rate limit exceeded.' },
        rl.unavailable ? 503 : 429
      );
    }

    try {
      const result = await syncCatalogDiscoverySource(c.env, {
        sourceType: parsedBody.data.sourceType || 'cloudflare_org',
        query: parsedBody.data.query,
        maxPages: parsedBody.data.maxPages ?? 1,
        perPage: parsedBody.data.perPage ?? 15,
        discoverMonorepoSubdirs: parsedBody.data.discoverMonorepoSubdirs ?? true,
        githubToken: c.env.GITHUB_CATALOG_TOKEN || null,
      });

      await recordAuditLog(c.env, {
        organizationId: auth.organizationId,
        actorUserId: auth.userId,
        action: 'catalog.discovery_synced',
        resourceType: 'catalog_discovery_cursor',
        resourceId: result.sourceKey,
        status: result.status === 'failed' ? 'failure' : 'success',
        ipAddress: getClientIp(c),
        details: result,
      });

      return c.json({ sync: result });
    } catch (err) {
      return c.json(
        { error: redactSecrets(err instanceof Error ? err.message : 'Catalog discovery sync failed') },
        500
      );
    }
  }
);

catalogRoutes.get(
  '/api/catalog/repositories/:id/verifications',
  authMiddleware(),
  requirePermission('projects.read'),
  requireDelegatedAccessLevel(['deployments', 'infrastructure', 'admin']),
  async (c) => {
    const auth = c.get('auth');
    const rl = await checkRateLimit(c.env, `catalog-read:${auth.organizationId}:${auth.userId}`, 120, 60);
    if (!rl.allowed) {
      return c.json(
        { error: rl.unavailable ? 'Rate limiter unavailable.' : 'Catalog read rate limit exceeded.' },
        rl.unavailable ? 503 : 429
      );
    }

    const id = c.req.param('id') || '';
    if (!isValidCatalogId(id)) {
      return c.json({ error: 'Invalid catalog repository ID' }, 400);
    }

    try {
      const result = await getPublicCatalogVerifications(c.env, id);
      return c.json(result);
    } catch (err) {
      if (err instanceof CatalogCuratorError) {
        return c.json({ error: redactSecrets(err.message) }, err.status);
      }
      return c.json(
        { error: redactSecrets(err instanceof Error ? err.message : 'Failed to load catalog verifications') },
        500
      );
    }
  }
);

// ---------------------------------------------------------------------------
// Platform Curator Governance Endpoints (independent of tenant RBAC)
// ---------------------------------------------------------------------------

catalogRoutes.get('/api/catalog/curator/queue', authMiddleware(), async (c) => {
  const auth = c.get('auth');
  const rl = await checkRateLimit(c.env, `catalog-curator-read:${auth.userId}`, 60, 60);
  if (!rl.allowed) {
    return c.json(
      { error: rl.unavailable ? 'Rate limiter unavailable.' : 'Curator queue rate limit exceeded.' },
      rl.unavailable ? 503 : 429
    );
  }

  const authz = await authorizeCuratorRequest(c, 'queue');
  if (!authz.allowed) return authz.response;

  try {
    const payload = await getCuratorReviewQueue(c.env);
    await recordAuditLog(c.env, {
      organizationId: getHomeOrganizationId(auth),
      actorUserId: auth.userId,
      action: 'catalog.curator_queue_viewed',
      resourceType: 'catalog_curator',
      resourceId: 'queue',
      status: 'success',
      ipAddress: getClientIp(c),
      details: { authSource: authz.source, queueCount: payload.queue.length },
    });
    return c.json(payload);
  } catch (err) {
    return c.json(
      { error: redactSecrets(err instanceof Error ? err.message : 'Failed to load curator queue') },
      500
    );
  }
});

catalogRoutes.get('/api/catalog/curator/repositories/:id/review', authMiddleware(), async (c) => {
  const auth = c.get('auth');
  const rl = await checkRateLimit(c.env, `catalog-curator-read:${auth.userId}`, 60, 60);
  if (!rl.allowed) {
    return c.json(
      { error: rl.unavailable ? 'Rate limiter unavailable.' : 'Curator review rate limit exceeded.' },
      rl.unavailable ? 503 : 429
    );
  }

  const id = c.req.param('id') || '';
  const authz = await authorizeCuratorRequest(c, id || 'unknown');
  if (!authz.allowed) return authz.response;

  if (!isValidCatalogId(id)) {
    return c.json({ error: 'Invalid catalog repository ID' }, 400);
  }

  try {
    const detail = await getCuratorRepositoryReview(c.env, id);
    await recordAuditLog(c.env, {
      organizationId: getHomeOrganizationId(auth),
      actorUserId: auth.userId,
      action: 'catalog.curator_review_viewed',
      resourceType: 'catalog_repository',
      resourceId: id,
      status: 'success',
      ipAddress: getClientIp(c),
      details: {
        authSource: authz.source,
        effectiveStatus: detail.verificationSummary.effectiveStatus,
        eligible: detail.eligibility.eligible,
      },
    });
    return c.json(detail);
  } catch (err) {
    if (err instanceof CatalogCuratorError) {
      return c.json({ error: redactSecrets(err.message) }, err.status);
    }
    return c.json(
      { error: redactSecrets(err instanceof Error ? err.message : 'Failed to load curator review') },
      500
    );
  }
});

catalogRoutes.post('/api/catalog/curator/repositories/:id/start-review', authMiddleware(), async (c) => {
  const auth = c.get('auth');
  const id = c.req.param('id') || '';
  const authz = await authorizeCuratorRequest(c, id || 'unknown');
  if (!authz.allowed) return authz.response;

  if (!isValidCatalogId(id)) {
    return c.json({ error: 'Invalid catalog repository ID' }, 400);
  }

  let rawBody: unknown = {};
  try {
    const text = await c.req.text();
    if (text.trim()) {
      rawBody = JSON.parse(text);
    }
  } catch {
    return c.json({ error: 'Invalid JSON request body.' }, 400);
  }

  const parsed = startReviewBodySchema.safeParse(rawBody);
  if (!parsed.success) {
    return c.json({ error: 'Unexpected parameters in start-review request.' }, 400);
  }

  const rl = await checkRateLimit(c.env, `catalog-curator-write:${auth.userId}`, 30, 300);
  if (!rl.allowed) {
    return c.json(
      { error: rl.unavailable ? 'Rate limiter unavailable.' : 'Curator action rate limit exceeded.' },
      rl.unavailable ? 503 : 429
    );
  }

  try {
    const claim = await startCuratorReview(c.env, auth, id);
    await recordAuditLog(c.env, {
      organizationId: getHomeOrganizationId(auth),
      actorUserId: auth.userId,
      action: 'catalog.curator_review_started',
      resourceType: 'catalog_repository',
      resourceId: id,
      status: 'success',
      ipAddress: getClientIp(c),
      details: {
        authSource: authz.source,
        commitSha: claim.commitSha,
        evaluationRunId: claim.evaluationRunId,
      },
    });
    return c.json({ claim });
  } catch (err) {
    if (err instanceof CatalogCuratorError) {
      return c.json({ error: redactSecrets(err.message), code: err.code }, err.status);
    }
    return c.json(
      { error: redactSecrets(err instanceof Error ? err.message : 'Failed to start curator review') },
      500
    );
  }
});

catalogRoutes.post('/api/catalog/curator/repositories/:id/verification', authMiddleware(), async (c) => {
  const auth = c.get('auth');
  const id = c.req.param('id') || '';
  const authz = await authorizeCuratorRequest(c, id || 'unknown');
  if (!authz.allowed) return authz.response;

  if (!isValidCatalogId(id)) {
    return c.json({ error: 'Invalid catalog repository ID' }, 400);
  }

  const body = await c.req.json().catch(() => null);
  const parsed = submitVerificationBodySchema.safeParse(body);
  if (!parsed.success) {
    return c.json(
      {
        error:
          parsed.error.issues[0]?.message ||
          'Invalid curator verification payload. Curator identity and automated evaluation fields cannot be spoofed or overridden.',
      },
      400
    );
  }

  const rl = await checkRateLimit(c.env, `catalog-curator-write:${auth.userId}`, 30, 300);
  if (!rl.allowed) {
    return c.json(
      { error: rl.unavailable ? 'Rate limiter unavailable.' : 'Curator verification rate limit exceeded.' },
      rl.unavailable ? 503 : 429
    );
  }

  try {
    const result = await submitCuratorVerification(c.env, auth, id, parsed.data);
    await recordAuditLog(c.env, {
      organizationId: getHomeOrganizationId(auth),
      actorUserId: auth.userId,
      action: 'catalog.curator_verification_recorded',
      resourceType: 'catalog_curator_verification',
      resourceId: result.verification.id,
      status: 'success',
      ipAddress: getClientIp(c),
      details: {
        authSource: authz.source,
        repositoryId: id,
        decision: result.verification.decision,
        commitSha: result.verification.repositoryCommitSha,
        evaluationRunId: result.verification.evaluationRunId,
        policyVersion: result.verification.policyVersion,
      },
    });
    return c.json(result, 201);
  } catch (err) {
    if (err instanceof CatalogCuratorError) {
      await recordAuditLog(c.env, {
        organizationId: getHomeOrganizationId(auth),
        actorUserId: auth.userId,
        action: 'catalog.curator_verification_rejected',
        resourceType: 'catalog_repository',
        resourceId: id,
        status: 'failure',
        ipAddress: getClientIp(c),
        details: {
          authSource: authz.source,
          decision: parsed.data.decision,
          code: err.code || 'CURATOR_VALIDATION_FAILED',
          reason: redactSecrets(err.message),
        },
      });
      return c.json(
        {
          error: redactSecrets(err.message),
          code: err.code,
          blockers: err.blockers,
        },
        err.status
      );
    }
    return c.json(
      { error: redactSecrets(err instanceof Error ? err.message : 'Failed to record curator verification') },
      500
    );
  }
});

catalogRoutes.post('/api/catalog/curator/verifications/:verificationId/revoke', authMiddleware(), async (c) => {
  const auth = c.get('auth');
  const verificationId = c.req.param('verificationId') || '';
  const authz = await authorizeCuratorRequest(c, verificationId || 'unknown');
  if (!authz.allowed) return authz.response;

  if (!isValidCatalogId(verificationId)) {
    return c.json({ error: 'Invalid verification ID' }, 400);
  }

  const body = await c.req.json().catch(() => null);
  const parsed = revokeVerificationBodySchema.safeParse(body);
  if (!parsed.success) {
    return c.json(
      { error: parsed.error.issues[0]?.message || 'A revocation reason of at least 8 characters is required.' },
      400
    );
  }

  const rl = await checkRateLimit(c.env, `catalog-curator-write:${auth.userId}`, 20, 300);
  if (!rl.allowed) {
    return c.json(
      { error: rl.unavailable ? 'Rate limiter unavailable.' : 'Curator revocation rate limit exceeded.' },
      rl.unavailable ? 503 : 429
    );
  }

  try {
    const result = await revokeCuratorVerification(
      c.env,
      auth,
      verificationId,
      parsed.data.reason,
      parsed.data.repositoryId
    );
    await recordAuditLog(c.env, {
      organizationId: getHomeOrganizationId(auth),
      actorUserId: auth.userId,
      action: 'catalog.curator_verification_revoked',
      resourceType: 'catalog_curator_verification',
      resourceId: result.revocation.id,
      status: 'success',
      ipAddress: getClientIp(c),
      details: {
        authSource: authz.source,
        supersedesVerificationId: verificationId,
        repositoryId: result.revocation.catalogRepositoryId,
        commitSha: result.revocation.repositoryCommitSha,
      },
    });
    return c.json(result, 201);
  } catch (err) {
    if (err instanceof CatalogCuratorError) {
      return c.json(
        { error: redactSecrets(err.message), code: err.code },
        err.status
      );
    }
    return c.json(
      { error: redactSecrets(err instanceof Error ? err.message : 'Failed to revoke curator verification') },
      500
    );
  }
});

// ---------------------------------------------------------------------------
// Phase D: Verified Repository to Application Template Promotion Endpoints
// ---------------------------------------------------------------------------

catalogRoutes.get(
  '/api/catalog/repositories/:id/promotion',
  authMiddleware(),
  requirePermission('projects.read'),
  requireDelegatedAccessLevel(['deployments', 'infrastructure', 'admin']),
  async (c) => {
    const auth = c.get('auth');
    const rl = await checkRateLimit(c.env, `catalog-read:${auth.organizationId}:${auth.userId}`, 120, 60);
    if (!rl.allowed) {
      return c.json(
        { error: rl.unavailable ? 'Rate limiter unavailable.' : 'Catalog read rate limit exceeded.' },
        rl.unavailable ? 503 : 429
      );
    }

    const id = c.req.param('id') || '';
    if (!isValidCatalogId(id)) {
      return c.json({ error: 'Invalid catalog repository ID' }, 400);
    }

    try {
      const payload = await getPublicPromotionSummaryForRepo(c.env, id);
      return c.json(payload);
    } catch (err) {
      if (err instanceof CatalogPromotionError) {
        return c.json({ error: redactSecrets(err.message), code: err.code }, err.status);
      }
      return c.json(
        { error: redactSecrets(err instanceof Error ? err.message : 'Failed to load repository promotion status') },
        500
      );
    }
  }
);

catalogRoutes.get('/api/catalog/curator/promotions', authMiddleware(), async (c) => {
  const auth = c.get('auth');
  const rl = await checkRateLimit(c.env, `catalog-curator-read:${auth.userId}`, 60, 60);
  if (!rl.allowed) {
    return c.json(
      { error: rl.unavailable ? 'Rate limiter unavailable.' : 'Curator promotions rate limit exceeded.' },
      rl.unavailable ? 503 : 429
    );
  }

  const authz = await authorizeCuratorRequest(c, 'promotions_queue');
  if (!authz.allowed) return authz.response;

  try {
    const payload = await listCuratorPromotionQueue(c.env);
    await recordAuditLog(c.env, {
      organizationId: getHomeOrganizationId(auth),
      actorUserId: auth.userId,
      action: 'catalog.curator_promotions_queue_viewed',
      resourceType: 'catalog_template_promotion',
      resourceId: 'queue',
      status: 'success',
      ipAddress: getClientIp(c),
      details: {
        authSource: authz.source,
        candidateCount: payload.candidates.length,
        eligibleCount: payload.eligibleRepositories.length,
      },
    });
    return c.json(payload);
  } catch (err) {
    return c.json(
      { error: redactSecrets(err instanceof Error ? err.message : 'Failed to load promotion queue') },
      500
    );
  }
});

catalogRoutes.get('/api/catalog/curator/repositories/:id/promotion', authMiddleware(), async (c) => {
  const auth = c.get('auth');
  const rl = await checkRateLimit(c.env, `catalog-curator-read:${auth.userId}`, 60, 60);
  if (!rl.allowed) {
    return c.json(
      { error: rl.unavailable ? 'Rate limiter unavailable.' : 'Curator promotion detail rate limit exceeded.' },
      rl.unavailable ? 503 : 429
    );
  }

  const id = c.req.param('id') || '';
  const authz = await authorizeCuratorRequest(c, id || 'unknown');
  if (!authz.allowed) return authz.response;

  if (!isValidCatalogId(id)) {
    return c.json({ error: 'Invalid catalog repository ID' }, 400);
  }

  try {
    const detail = await getCuratorPromotionDetail(c.env, id);
    await recordAuditLog(c.env, {
      organizationId: getHomeOrganizationId(auth),
      actorUserId: auth.userId,
      action: 'catalog.curator_promotion_detail_viewed',
      resourceType: 'catalog_repository',
      resourceId: id,
      status: 'success',
      ipAddress: getClientIp(c),
      details: {
        authSource: authz.source,
        eligible: detail.eligibility.eligible,
        activeCandidateId: detail.activeCandidate?.id || null,
        effectiveStatus: detail.promotionSummary.effectiveStatus,
      },
    });
    return c.json(detail);
  } catch (err) {
    if (err instanceof CatalogPromotionError) {
      return c.json({ error: redactSecrets(err.message), code: err.code }, err.status);
    }
    return c.json(
      { error: redactSecrets(err instanceof Error ? err.message : 'Failed to load curator promotion detail') },
      500
    );
  }
});

catalogRoutes.post('/api/catalog/curator/repositories/:id/promotion-candidates', authMiddleware(), async (c) => {
  const auth = c.get('auth');
  const id = c.req.param('id') || '';
  const authz = await authorizeCuratorRequest(c, id || 'unknown');
  if (!authz.allowed) return authz.response;

  if (!isValidCatalogId(id)) {
    return c.json({ error: 'Invalid catalog repository ID' }, 400);
  }

  let rawBody: unknown = {};
  try {
    const text = await c.req.text();
    if (text.trim()) {
      rawBody = JSON.parse(text);
    }
  } catch {
    return c.json({ error: 'Invalid JSON request body.' }, 400);
  }

  const parsed = createPromotionCandidateBodySchema.safeParse(rawBody);
  if (!parsed.success) {
    return c.json(
      {
        error:
          parsed.error.issues[0]?.message ||
          'Invalid promotion candidate payload. Source provenance and lifecycle fields are derived server-side.',
      },
      400
    );
  }

  const rl = await checkRateLimit(c.env, `catalog-curator-write:${auth.userId}`, 30, 300);
  if (!rl.allowed) {
    return c.json(
      { error: rl.unavailable ? 'Rate limiter unavailable.' : 'Curator promotion action rate limit exceeded.' },
      rl.unavailable ? 503 : 429
    );
  }

  try {
    const result = await createPromotionCandidate(c.env, auth, id, parsed.data);
    await recordAuditLog(c.env, {
      organizationId: getHomeOrganizationId(auth),
      actorUserId: auth.userId,
      action: 'catalog.template_promotion_candidate_created',
      resourceType: 'catalog_template_promotion_candidate',
      resourceId: result.candidate.id,
      status: 'success',
      ipAddress: getClientIp(c),
      details: {
        authSource: authz.source,
        repositoryId: id,
        commitSha: result.candidate.sourceCommitSha,
        evaluationRunId: result.candidate.evaluationRunId,
        verificationId: result.candidate.verificationId,
        promotionMode: result.candidate.promotionMode,
        lifecycleStatus: result.candidate.lifecycleStatus,
        buildClassification: result.candidate.buildClassification,
      },
    });
    return c.json(result, 201);
  } catch (err) {
    if (err instanceof CatalogPromotionError) {
      await recordAuditLog(c.env, {
        organizationId: getHomeOrganizationId(auth),
        actorUserId: auth.userId,
        action: 'catalog.template_promotion_candidate_rejected',
        resourceType: 'catalog_repository',
        resourceId: id,
        status: 'failure',
        ipAddress: getClientIp(c),
        details: {
          authSource: authz.source,
          code: err.code || 'PROMOTION_CANDIDATE_FAILED',
          reason: redactSecrets(err.message),
          blockers: err.blockers || [],
        },
      });
      return c.json(
        { error: redactSecrets(err.message), code: err.code, blockers: err.blockers },
        err.status
      );
    }
    return c.json(
      { error: redactSecrets(err instanceof Error ? err.message : 'Failed to create promotion candidate') },
      500
    );
  }
});

catalogRoutes.post('/api/catalog/curator/promotion-candidates/:candidateId/validate', authMiddleware(), async (c) => {
  const auth = c.get('auth');
  const candidateId = c.req.param('candidateId') || '';
  const authz = await authorizeCuratorRequest(c, candidateId || 'unknown');
  if (!authz.allowed) return authz.response;

  if (!isValidCatalogId(candidateId)) {
    return c.json({ error: 'Invalid promotion candidate ID' }, 400);
  }

  let rawBody: unknown = {};
  try {
    const text = await c.req.text();
    if (text.trim()) {
      rawBody = JSON.parse(text);
    }
  } catch {
    return c.json({ error: 'Invalid JSON request body.' }, 400);
  }

  const parsed = createPromotionCandidateBodySchema.safeParse(rawBody);
  if (!parsed.success) {
    return c.json(
      {
        error:
          parsed.error.issues[0]?.message ||
          'Invalid promotion candidate validation payload.',
      },
      400
    );
  }

  const rl = await checkRateLimit(c.env, `catalog-curator-write:${auth.userId}`, 30, 300);
  if (!rl.allowed) {
    return c.json(
      { error: rl.unavailable ? 'Rate limiter unavailable.' : 'Curator validation rate limit exceeded.' },
      rl.unavailable ? 503 : 429
    );
  }

  try {
    const result = await revalidatePromotionCandidate(c.env, auth, candidateId, parsed.data);
    await recordAuditLog(c.env, {
      organizationId: getHomeOrganizationId(auth),
      actorUserId: auth.userId,
      action: result.candidate.validationResult.valid
        ? 'catalog.template_promotion_validated'
        : 'catalog.template_promotion_validation_failed',
      resourceType: 'catalog_template_promotion_candidate',
      resourceId: result.candidate.id,
      status: result.candidate.validationResult.valid ? 'success' : 'failure',
      ipAddress: getClientIp(c),
      details: {
        authSource: authz.source,
        repositoryId: result.candidate.catalogRepositoryId,
        lifecycleStatus: result.candidate.lifecycleStatus,
        valid: result.candidate.validationResult.valid,
        errorsCount: result.candidate.validationResult.errors.length,
      },
    });
    return c.json(result);
  } catch (err) {
    if (err instanceof CatalogPromotionError) {
      await recordAuditLog(c.env, {
        organizationId: getHomeOrganizationId(auth),
        actorUserId: auth.userId,
        action: 'catalog.template_promotion_validation_failed',
        resourceType: 'catalog_template_promotion_candidate',
        resourceId: candidateId,
        status: 'failure',
        ipAddress: getClientIp(c),
        details: {
          authSource: authz.source,
          code: err.code || 'PROMOTION_REVALIDATION_FAILED',
          reason: redactSecrets(err.message),
          blockers: err.blockers || [],
        },
      });
      return c.json(
        { error: redactSecrets(err.message), code: err.code, blockers: err.blockers },
        err.status
      );
    }
    return c.json(
      { error: redactSecrets(err instanceof Error ? err.message : 'Failed to validate promotion candidate') },
      500
    );
  }
});

catalogRoutes.post('/api/catalog/curator/promotion-candidates/:candidateId/review', authMiddleware(), async (c) => {
  const auth = c.get('auth');
  const candidateId = c.req.param('candidateId') || '';
  const authz = await authorizeCuratorRequest(c, candidateId || 'unknown');
  if (!authz.allowed) return authz.response;

  if (!isValidCatalogId(candidateId)) {
    return c.json({ error: 'Invalid promotion candidate ID' }, 400);
  }

  const body = await c.req.json().catch(() => null);
  const parsed = submitPromotionReviewBodySchema.safeParse(body);
  if (!parsed.success) {
    return c.json(
      { error: parsed.error.issues[0]?.message || 'Invalid promotion review action payload.' },
      400
    );
  }

  const rl = await checkRateLimit(c.env, `catalog-curator-write:${auth.userId}`, 30, 300);
  if (!rl.allowed) {
    return c.json(
      { error: rl.unavailable ? 'Rate limiter unavailable.' : 'Curator review rate limit exceeded.' },
      rl.unavailable ? 503 : 429
    );
  }

  try {
    const result = await submitPromotionReviewAction(c.env, auth, candidateId, parsed.data);
    const actionMap: Record<typeof parsed.data.action, string> = {
      publish: 'catalog.template_promotion_published',
      request_changes: 'catalog.template_promotion_changes_requested',
      reject: 'catalog.template_promotion_rejected',
      withdraw: 'catalog.template_promotion_withdrawn',
    };
    await recordAuditLog(c.env, {
      organizationId: getHomeOrganizationId(auth),
      actorUserId: auth.userId,
      action: actionMap[parsed.data.action],
      resourceType: 'catalog_template_promotion_candidate',
      resourceId: result.candidate.id,
      status: 'success',
      ipAddress: getClientIp(c),
      details: {
        authSource: authz.source,
        repositoryId: result.candidate.catalogRepositoryId,
        action: parsed.data.action,
        lifecycleStatus: result.candidate.lifecycleStatus,
        publishedTemplateId: result.template?.id || null,
        publishedVersionId: result.version?.id || null,
        publishedVersionNumber: result.version?.versionNumber || null,
        idempotentReplay: Boolean(result.idempotentReplay),
      },
    });
    return c.json(result);
  } catch (err) {
    if (err instanceof CatalogPromotionError) {
      await recordAuditLog(c.env, {
        organizationId: getHomeOrganizationId(auth),
        actorUserId: auth.userId,
        action:
          parsed.data.action === 'publish'
            ? 'catalog.template_promotion_publish_blocked'
            : 'catalog.template_promotion_review_failed',
        resourceType: 'catalog_template_promotion_candidate',
        resourceId: candidateId,
        status: 'failure',
        ipAddress: getClientIp(c),
        details: {
          authSource: authz.source,
          action: parsed.data.action,
          code: err.code || 'PROMOTION_REVIEW_FAILED',
          reason: redactSecrets(err.message),
          blockers: err.blockers || [],
        },
      });
      return c.json(
        { error: redactSecrets(err.message), code: err.code, blockers: err.blockers },
        err.status
      );
    }
    return c.json(
      { error: redactSecrets(err instanceof Error ? err.message : 'Failed to process promotion review action') },
      500
    );
  }
});

catalogRoutes.post('/api/catalog/curator/templates/:templateId/archive', authMiddleware(), async (c) => {
  const auth = c.get('auth');
  const templateId = c.req.param('templateId') || '';
  const authz = await authorizeCuratorRequest(c, templateId || 'unknown');
  if (!authz.allowed) return authz.response;

  if (!isValidCatalogId(templateId)) {
    return c.json({ error: 'Invalid template ID' }, 400);
  }

  const body = await c.req.json().catch(() => null);
  const parsed = archivePlatformTemplateBodySchema.safeParse(body);
  if (!parsed.success) {
    return c.json({ error: 'Invalid archive payload; expected { archived: boolean }.' }, 400);
  }

  const rl = await checkRateLimit(c.env, `catalog-curator-write:${auth.userId}`, 20, 300);
  if (!rl.allowed) {
    return c.json(
      { error: rl.unavailable ? 'Rate limiter unavailable.' : 'Curator template lifecycle rate limit exceeded.' },
      rl.unavailable ? 503 : 429
    );
  }

  try {
    const template = await setPlatformCatalogTemplateArchiveState(
      c.env,
      auth,
      templateId,
      parsed.data.archived
    );
    await recordAuditLog(c.env, {
      organizationId: getHomeOrganizationId(auth),
      actorUserId: auth.userId,
      action: parsed.data.archived
        ? 'catalog.platform_template_archived'
        : 'catalog.platform_template_restored',
      resourceType: 'application_template',
      resourceId: template.id,
      status: 'success',
      ipAddress: getClientIp(c),
      details: {
        authSource: authz.source,
        slug: template.slug,
        status: template.status,
      },
    });
    return c.json({ template });
  } catch (err) {
    if (err instanceof CatalogPromotionError) {
      return c.json({ error: redactSecrets(err.message), code: err.code }, err.status);
    }
    return c.json(
      { error: redactSecrets(err instanceof Error ? err.message : 'Failed to update platform template lifecycle') },
      500
    );
  }
});

export { catalogRoutes };

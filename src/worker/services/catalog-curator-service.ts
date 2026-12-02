import { generateUuid, redactSecrets } from '../crypto';
import { recordAuditLog } from '../security';
import type { AuthContext, D1PreparedStatementLike, WorkerEnv } from '../types';
import type {
  CatalogApprovalEligibility,
  CatalogChecklistDefinitionItem,
  CatalogChecklistItemKey,
  CatalogChecklistItemRecord,
  CatalogChecklistItemStatus,
  CatalogChecklistItemSubmission,
  CatalogCuratorDecision,
  CatalogCuratorQueueItem,
  CatalogCuratorQueueResponse,
  CatalogCuratorReviewDetailResponse,
  CatalogCuratorVerificationRecord,
  CatalogEvaluationRunRecord,
  CatalogPublicVerificationHistoryItem,
  CatalogPublicVerificationSummary,
  CatalogPublicVerificationsResponse,
  CatalogRepositorySummary,
  CatalogVerificationLifecycleStatus,
} from '../../types/api';
import {
  buildCatalogHumanSummary,
  invalidateStalePromotionCandidatesForRepo,
  mapCatalogRepoRow,
  mapEvaluationRunRow,
  safeJsonParse,
  type CatalogEvaluationRunRow,
  type CatalogRepositoryRow,
} from './catalog-shared';

export const CURATOR_POLICY_VERSION = 'phaseC-curator-policy-v1';

export const CURATOR_TRUST_DISCLAIMER =
  'Curator verification confirms human review of static compatibility, license disclosure, and surfaced security findings for one exact commit SHA. It is not a live deployment guarantee or production security certification.';

export const CURATOR_CHECKLIST_DEFINITIONS: CatalogChecklistDefinitionItem[] = [
  {
    key: 'repository_identity',
    title: 'Repository identity and source authenticity',
    description: 'Confirm repository owner, upstream provenance, and non-archived maintenance status.',
    mandatoryForApproval: true,
  },
  {
    key: 'commit_and_subdir',
    title: 'Exact commit and monorepo subdirectory',
    description: 'Verify inspected commit SHA and monorepo subdirectory boundary match catalog metadata.',
    mandatoryForApproval: true,
  },
  {
    key: 'license_and_redistribution',
    title: 'License and redistribution considerations',
    description: 'Confirm license SPDX/terms and redistribution notices are accurately disclosed.',
    mandatoryForApproval: true,
  },
  {
    key: 'runtime_compatibility',
    title: 'Cloudflare runtime compatibility',
    description: 'Confirm runtime target, entry module, and Worker/Pages compatibility assessment.',
    mandatoryForApproval: true,
  },
  {
    key: 'required_bindings',
    title: 'Required Cloudflare bindings and services',
    description: 'Confirm required D1/KV/R2/Queues/Durable Objects/unsupported services are clearly surfaced.',
    mandatoryForApproval: true,
  },
  {
    key: 'build_and_dependencies',
    title: 'Build requirements and dependencies',
    description: 'Confirm build tooling, lockfile, lifecycle scripts, and native addon risks are accounted for.',
    mandatoryForApproval: true,
  },
  {
    key: 'external_services',
    title: 'External service dependencies and credentials',
    description: 'Confirm third-party APIs, databases, and required environment secrets are disclosed.',
    mandatoryForApproval: true,
  },
  {
    key: 'security_findings',
    title: 'Security findings and secret exposure',
    description: 'Confirm zero unresolved critical security issues or exposed live credentials remain.',
    mandatoryForApproval: true,
  },
  {
    key: 'deployment_limitations',
    title: 'Deployment configuration and limitations',
    description: 'Confirm compatibility flags, Wrangler constraints, and manual setup steps are clear.',
    mandatoryForApproval: true,
  },
  {
    key: 'documentation_maintenance',
    title: 'Documentation and maintenance status',
    description: 'Confirm setup documentation and repository maintenance signals are accurately represented.',
    mandatoryForApproval: true,
  },
];

const CHECKLIST_KEY_MAP = new Map<CatalogChecklistItemKey, CatalogChecklistDefinitionItem>(
  CURATOR_CHECKLIST_DEFINITIONS.map((item) => [item.key, item])
);

const CORE_MANDATORY_PASSED_KEYS = new Set<CatalogChecklistItemKey>([
  'repository_identity',
  'commit_and_subdir',
  'license_and_redistribution',
  'runtime_compatibility',
  'security_findings',
]);

export class CatalogCuratorError extends Error {
  status: 400 | 403 | 404 | 409;
  code?: string;
  blockers?: string[];

  constructor(
    message: string,
    status: 400 | 403 | 404 | 409 = 400,
    options?: { code?: string; blockers?: string[] }
  ) {
    super(message);
    this.status = status;
    this.code = options?.code;
    this.blockers = options?.blockers;
  }
}

export interface CatalogCuratorVerificationRow {
  id: string;
  catalog_repository_id: string;
  repository_commit_sha: string;
  evaluation_run_id: string;
  curator_user_id: string;
  curator_identity_snapshot: string;
  decision: CatalogCuratorDecision;
  policy_version: string;
  checklist_json: string;
  public_summary: string;
  private_notes: string;
  supersedes_verification_id: string | null;
  revocation_reason: string | null;
  verified_at: string;
  created_at: string;
}

export interface CatalogCuratorReviewClaimRow {
  catalog_repository_id: string;
  repository_commit_sha: string;
  evaluation_run_id: string;
  curator_user_id: string;
  started_at: string;
  updated_at: string;
}

export interface PlatformCuratorRow {
  user_id: string;
  status: 'active' | 'revoked';
  provisioned_by: string;
  provision_source: 'cli_bootstrap' | 'env_allowlist';
  notes: string;
  granted_at: string;
  revoked_at: string | null;
  revoked_by: string | null;
  revoke_reason: string | null;
}

export interface CuratorAccessDecision {
  allowed: boolean;
  source?: 'db_allowlist' | 'env_allowlist';
  reason?:
    | 'unauthenticated'
    | 'delegated_agency_context'
    | 'unverified_identity'
    | 'mfa_unverified'
    | 'curator_revoked'
    | 'not_platform_curator';
  message?: string;
}

export function parseEnvCuratorUserIds(env: Partial<WorkerEnv> | undefined): Set<string> {
  const raw =
    env?.PLATFORM_CURATOR_USER_IDS ??
    (typeof process !== 'undefined' ? process.env?.PLATFORM_CURATOR_USER_IDS : undefined);
  const out = new Set<string>();
  if (!raw || typeof raw !== 'string') return out;
  for (const part of raw.split(',')) {
    const trimmed = part.trim();
    // Only accept explicit stable user IDs (never emails or wildcard tokens)
    if (trimmed && !trimmed.includes('@') && /^[a-zA-Z0-9_-]{8,80}$/.test(trimmed)) {
      out.add(trimmed);
    }
  }
  return out;
}

/**
 * Resolves platform-level catalog curator authorization.
 * Tenant RBAC roles (org_admin, super_admin) and delegated agency contexts
 * NEVER grant curator access. Access is gated on:
 *   1. Authenticated non-delegated user session (auth.userId)
 *   2. Verified email identity and completed MFA verification (if enabled)
 *   3. Explicit platform curator grant in `platform_catalog_curators` (status='active')
 *      OR `PLATFORM_CURATOR_USER_IDS` allowlist (unless revoked in `platform_catalog_curators`).
 */
export async function resolveCatalogCuratorAccess(
  env: WorkerEnv,
  auth: AuthContext | undefined
): Promise<CuratorAccessDecision> {
  if (!auth || !auth.userId) {
    return {
      allowed: false,
      reason: 'unauthenticated',
      message: 'Authentication required.',
    };
  }

  if (auth.agencyContext?.isDelegatedContext) {
    return {
      allowed: false,
      reason: 'delegated_agency_context',
      message: 'Forbidden: delegated agency contexts cannot exercise platform catalog curator privileges.',
    };
  }

  if (auth.mfaEnabled && !auth.mfaVerified) {
    return {
      allowed: false,
      reason: 'mfa_unverified',
      message: 'Forbidden: multi-factor authentication verification is required for curator actions.',
    };
  }

  if (!auth.emailVerified) {
    return {
      allowed: false,
      reason: 'unverified_identity',
      message: 'Forbidden: a verified email identity is required for platform curator actions.',
    };
  }

  const dbRow = await env.DB.prepare(
    `SELECT user_id, status, provisioned_by, provision_source, notes, granted_at, revoked_at, revoked_by, revoke_reason
     FROM platform_catalog_curators
     WHERE user_id = ?`
  )
    .bind(auth.userId)
    .first<PlatformCuratorRow>()
    .catch(() => null);

  if (dbRow?.status === 'revoked') {
    return {
      allowed: false,
      reason: 'curator_revoked',
      message: 'Forbidden: platform catalog curator privileges for this account have been revoked.',
    };
  }

  if (dbRow?.status === 'active') {
    return {
      allowed: true,
      source: 'db_allowlist',
    };
  }

  const envAllowlist = parseEnvCuratorUserIds(env);
  if (envAllowlist.has(auth.userId)) {
    return {
      allowed: true,
      source: 'env_allowlist',
    };
  }

  return {
    allowed: false,
    reason: 'not_platform_curator',
    message: 'Forbidden: this account is not an authorized platform catalog curator.',
  };
}

export async function resolveIsCatalogCurator(
  env: WorkerEnv,
  auth: AuthContext | undefined
): Promise<boolean> {
  const decision = await resolveCatalogCuratorAccess(env, auth);
  return decision.allowed;
}

export async function provisionCatalogCurator(
  env: WorkerEnv,
  params: {
    userId: string;
    provisionedBy: string;
    provisionSource?: 'cli_bootstrap' | 'env_allowlist';
    notes?: string;
  }
): Promise<PlatformCuratorRow> {
  const userRow = await env.DB.prepare(`SELECT id, email_verified FROM users WHERE id = ?`)
    .bind(params.userId)
    .first<{ id: string; email_verified: number }>();
  if (!userRow) {
    throw new CatalogCuratorError(`User "${params.userId}" does not exist.`, 404);
  }
  if (userRow.email_verified !== 1) {
    throw new CatalogCuratorError(
      'Cannot grant platform curator privileges to an unverified email identity.',
      400
    );
  }

  const now = new Date().toISOString();
  const source = params.provisionSource || 'cli_bootstrap';
  const cleanNotes = redactSecrets(String(params.notes || '').trim()).slice(0, 500);

  await env.DB.prepare(
    `INSERT INTO platform_catalog_curators (
       user_id, status, provisioned_by, provision_source, notes,
       granted_at, revoked_at, revoked_by, revoke_reason, created_at, updated_at
     ) VALUES (?, 'active', ?, ?, ?, ?, NULL, NULL, NULL, ?, ?)
     ON CONFLICT(user_id) DO UPDATE SET
       status = 'active',
       provisioned_by = excluded.provisioned_by,
       provision_source = excluded.provision_source,
       notes = excluded.notes,
       granted_at = excluded.granted_at,
       revoked_at = NULL,
       revoked_by = NULL,
       revoke_reason = NULL,
       updated_at = excluded.updated_at`
  )
    .bind(params.userId, params.provisionedBy, source, cleanNotes, now, now, now)
    .run();

  const updated = await env.DB.prepare(
    `SELECT * FROM platform_catalog_curators WHERE user_id = ?`
  )
    .bind(params.userId)
    .first<PlatformCuratorRow>();
  if (!updated) {
    throw new CatalogCuratorError('Failed to persist platform curator grant.', 409);
  }

  const orgId = await resolveUserPrimaryOrganizationId(env, params.userId);
  if (orgId) {
    await recordAuditLog(env, {
      organizationId: orgId,
      action: 'catalog.curator_granted',
      resourceType: 'platform_catalog_curator',
      resourceId: params.userId,
      status: 'success',
      details: {
        targetUserId: params.userId,
        provisionSource: source,
        operatorLabel: redactSecrets(params.provisionedBy),
        operatorIdentityVerified: false,
        operatorAuthSource: 'cli_unauthenticated_label',
        notes: cleanNotes,
      },
    });
  }

  return updated;
}

async function resolveUserPrimaryOrganizationId(
  env: WorkerEnv,
  userId: string
): Promise<string | null> {
  const memberOrg = await env.DB.prepare(
    `SELECT organization_id FROM organization_members WHERE user_id = ? ORDER BY created_at ASC LIMIT 1`
  )
    .bind(userId)
    .first<{ organization_id: string }>()
    .catch(() => null);
  if (memberOrg?.organization_id) return memberOrg.organization_id;

  const ownedOrg = await env.DB.prepare(
    `SELECT id FROM organizations WHERE owner_user_id = ? ORDER BY created_at ASC LIMIT 1`
  )
    .bind(userId)
    .first<{ id: string }>()
    .catch(() => null);
  return ownedOrg?.id ?? null;
}

export async function revokeCatalogCuratorAccess(
  env: WorkerEnv,
  params: {
    userId: string;
    revokedBy: string;
    reason: string;
  }
): Promise<PlatformCuratorRow> {
  const reason = redactSecrets(String(params.reason || '').trim()).slice(0, 500);
  if (reason.length < 4) {
    throw new CatalogCuratorError('A revocation reason of at least 4 characters is required.', 400);
  }

  const now = new Date().toISOString();
  const existing = await env.DB.prepare(
    `SELECT * FROM platform_catalog_curators WHERE user_id = ?`
  )
    .bind(params.userId)
    .first<PlatformCuratorRow>();

  if (existing) {
    await env.DB.prepare(
      `UPDATE platform_catalog_curators
       SET status = 'revoked', revoked_at = ?, revoked_by = ?, revoke_reason = ?, updated_at = ?
       WHERE user_id = ?`
    )
      .bind(now, params.revokedBy, reason, now, params.userId)
      .run();
  } else {
    const userRow = await env.DB.prepare(`SELECT id FROM users WHERE id = ?`)
      .bind(params.userId)
      .first<{ id: string }>();
    if (!userRow) {
      throw new CatalogCuratorError(`User "${params.userId}" does not exist.`, 404);
    }
    await env.DB.prepare(
      `INSERT INTO platform_catalog_curators (
         user_id, status, provisioned_by, provision_source, notes,
         granted_at, revoked_at, revoked_by, revoke_reason, created_at, updated_at
       ) VALUES (?, 'revoked', ?, 'env_allowlist', '', ?, ?, ?, ?, ?, ?)`
    )
      .bind(params.userId, params.revokedBy, now, now, params.revokedBy, reason, now, now)
      .run();
  }

  const row = await env.DB.prepare(
    `SELECT * FROM platform_catalog_curators WHERE user_id = ?`
  )
    .bind(params.userId)
    .first<PlatformCuratorRow>();
  if (!row) {
    throw new CatalogCuratorError('Failed to persist curator revocation.', 409);
  }

  const orgId = await resolveUserPrimaryOrganizationId(env, params.userId);
  if (orgId) {
    await recordAuditLog(env, {
      organizationId: orgId,
      action: 'catalog.curator_revoked',
      resourceType: 'platform_catalog_curator',
      resourceId: params.userId,
      status: 'success',
      details: {
        targetUserId: params.userId,
        operatorLabel: redactSecrets(params.revokedBy),
        operatorIdentityVerified: false,
        operatorAuthSource: 'cli_unauthenticated_label',
        reason,
      },
    });
  }

  return row;
}

export function mapVerificationRow(row: CatalogCuratorVerificationRow): CatalogCuratorVerificationRecord {
  const identity = safeJsonParse<{ userId?: string; email?: string; fullName?: string }>(
    row.curator_identity_snapshot,
    {}
  );
  const rawChecklist = safeJsonParse<CatalogChecklistItemRecord[]>(row.checklist_json, []);
  const checklist: CatalogChecklistItemRecord[] = rawChecklist.map((item) => ({
    key: item.key,
    title: item.title || CHECKLIST_KEY_MAP.get(item.key)?.title || String(item.key),
    mandatoryForApproval: Boolean(
      item.mandatoryForApproval ?? CHECKLIST_KEY_MAP.get(item.key)?.mandatoryForApproval ?? true
    ),
    status: item.status,
    notes: redactSecrets(String(item.notes || '')),
  }));

  return {
    id: row.id,
    catalogRepositoryId: row.catalog_repository_id,
    repositoryCommitSha: row.repository_commit_sha,
    evaluationRunId: row.evaluation_run_id,
    curatorUserId: row.curator_user_id,
    curatorIdentitySnapshot: {
      userId: String(identity.userId || row.curator_user_id),
      email: String(identity.email || ''),
      fullName: String(identity.fullName || 'Platform Curator'),
    },
    decision: row.decision,
    policyVersion: row.policy_version,
    checklist,
    publicSummary: redactSecrets(row.public_summary || ''),
    privateNotes: redactSecrets(row.private_notes || ''),
    supersedesVerificationId: row.supersedes_verification_id || null,
    revocationReason: row.revocation_reason ? redactSecrets(row.revocation_reason) : null,
    verifiedAt: row.verified_at,
    createdAt: row.created_at,
  };
}

export function mapVerificationToPublicHistoryItem(
  record: CatalogCuratorVerificationRecord
): CatalogPublicVerificationHistoryItem {
  let passed = 0;
  let failed = 0;
  let notApplicable = 0;
  let needsAttention = 0;
  for (const item of record.checklist) {
    if (item.status === 'passed') passed++;
    else if (item.status === 'failed') failed++;
    else if (item.status === 'not_applicable') notApplicable++;
    else if (item.status === 'needs_attention') needsAttention++;
  }

  return {
    id: record.id,
    catalogRepositoryId: record.catalogRepositoryId,
    repositoryCommitSha: record.repositoryCommitSha,
    evaluationRunId: record.evaluationRunId,
    decision: record.decision,
    policyVersion: record.policyVersion,
    publicSummary: redactSecrets(record.publicSummary || ''),
    revocationReason: record.revocationReason ? redactSecrets(record.revocationReason) : null,
    supersedesVerificationId: record.supersedesVerificationId,
    verifiedAt: record.verifiedAt,
    createdAt: record.createdAt,
    checklistSummary: {
      passed,
      failed,
      notApplicable,
      needsAttention,
      total: record.checklist.length,
    },
  };
}

export function deriveCatalogVerificationState(params: {
  latestCommitSha: string | null;
  verificationsNewestFirst: CatalogCuratorVerificationRecord[];
  latestCompletedEvaluationId: string | null;
  activeClaim: CatalogCuratorReviewClaimRow | null;
}): CatalogPublicVerificationSummary {
  const { latestCommitSha, verificationsNewestFirst, latestCompletedEvaluationId, activeClaim } = params;
  const latest = verificationsNewestFirst[0] || null;

  if (!latest) {
    const hasCurrentClaim = Boolean(
      activeClaim && latestCommitSha && activeClaim.repository_commit_sha === latestCommitSha
    );
    return {
      effectiveStatus: hasCurrentClaim ? 'in_review' : 'not_reviewed',
      isCurrentCommitVerified: false,
      verifiedCommitSha: null,
      verifiedEvaluationId: null,
      policyVersion: null,
      verifiedAt: null,
      publicSummary: null,
      revocationReason: null,
      staleReason: null,
      previousDecision: null,
      trustDisclaimer: CURATOR_TRUST_DISCLAIMER,
    };
  }

  if (latest.decision === 'revoked') {
    const hasActiveReReview = Boolean(
      activeClaim &&
        latestCommitSha &&
        activeClaim.repository_commit_sha === latestCommitSha &&
        activeClaim.started_at > latest.verifiedAt
    );
    return {
      effectiveStatus: hasActiveReReview ? 'in_review' : 'revoked',
      isCurrentCommitVerified: false,
      verifiedCommitSha: latest.repositoryCommitSha,
      verifiedEvaluationId: latest.evaluationRunId,
      policyVersion: latest.policyVersion,
      verifiedAt: latest.verifiedAt,
      publicSummary: latest.publicSummary || null,
      revocationReason: latest.revocationReason,
      staleReason: null,
      previousDecision: 'approved',
      trustDisclaimer: CURATOR_TRUST_DISCLAIMER,
    };
  }

  const commitMatches = Boolean(latestCommitSha && latest.repositoryCommitSha === latestCommitSha);

  if (!commitMatches) {
    const hasCurrentClaim = Boolean(
      activeClaim && latestCommitSha && activeClaim.repository_commit_sha === latestCommitSha
    );
    return {
      effectiveStatus: hasCurrentClaim ? 'in_review' : 'stale',
      isCurrentCommitVerified: false,
      verifiedCommitSha: latest.repositoryCommitSha,
      verifiedEvaluationId: latest.evaluationRunId,
      policyVersion: latest.policyVersion,
      verifiedAt: latest.verifiedAt,
      publicSummary: latest.publicSummary || null,
      revocationReason: null,
      staleReason: `Repository commit changed since prior "${latest.decision}" verification (${latest.repositoryCommitSha.slice(0, 7)} → ${latestCommitSha ? latestCommitSha.slice(0, 7) : 'unknown'}).`,
      previousDecision: latest.decision,
      trustDisclaimer: CURATOR_TRUST_DISCLAIMER,
    };
  }

  if (latest.decision === 'approved') {
    if (latestCompletedEvaluationId && latest.evaluationRunId !== latestCompletedEvaluationId) {
      const hasCurrentClaim = Boolean(
        activeClaim &&
          latestCommitSha &&
          activeClaim.repository_commit_sha === latestCommitSha &&
          activeClaim.evaluation_run_id === latestCompletedEvaluationId
      );
      return {
        effectiveStatus: hasCurrentClaim ? 'in_review' : 'stale',
        isCurrentCommitVerified: false,
        verifiedCommitSha: latest.repositoryCommitSha,
        verifiedEvaluationId: latest.evaluationRunId,
        policyVersion: latest.policyVersion,
        verifiedAt: latest.verifiedAt,
        publicSummary: latest.publicSummary || null,
        revocationReason: null,
        staleReason:
          'A newer automated static evaluation completed after the last curator approval; re-verification is required.',
        previousDecision: 'approved',
        trustDisclaimer: CURATOR_TRUST_DISCLAIMER,
      };
    }

    return {
      effectiveStatus: 'approved',
      isCurrentCommitVerified: true,
      verifiedCommitSha: latest.repositoryCommitSha,
      verifiedEvaluationId: latest.evaluationRunId,
      policyVersion: latest.policyVersion,
      verifiedAt: latest.verifiedAt,
      publicSummary: latest.publicSummary || null,
      revocationReason: null,
      staleReason: null,
      previousDecision: 'approved',
      trustDisclaimer: CURATOR_TRUST_DISCLAIMER,
    };
  }

  // latest.decision is 'rejected' or 'changes_requested' on the current commit
  const hasCurrentClaim = Boolean(
    activeClaim &&
      latestCommitSha &&
      activeClaim.repository_commit_sha === latestCommitSha &&
      activeClaim.started_at > latest.verifiedAt
  );

  const effectiveStatus: CatalogVerificationLifecycleStatus = hasCurrentClaim ? 'in_review' : latest.decision;

  return {
    effectiveStatus,
    isCurrentCommitVerified: false,
    verifiedCommitSha: latest.repositoryCommitSha,
    verifiedEvaluationId: latest.evaluationRunId,
    policyVersion: latest.policyVersion,
    verifiedAt: latest.verifiedAt,
    publicSummary: latest.publicSummary || null,
    revocationReason: null,
    staleReason: null,
    previousDecision: latest.decision,
    trustDisclaimer: CURATOR_TRUST_DISCLAIMER,
  };
}

export async function attachVerificationSummariesToRepos(
  env: WorkerEnv,
  repos: CatalogRepositorySummary[]
): Promise<CatalogRepositorySummary[]> {
  if (repos.length === 0) return repos;
  const repoIds = repos.map((r) => r.id);
  const placeholders = repoIds.map(() => '?').join(', ');

  const [verifRowsRes, claimRowsRes, latestEvalRowsRes] = await Promise.all([
    env.DB.prepare(
      `SELECT *
       FROM catalog_curator_verifications
       WHERE catalog_repository_id IN (${placeholders})
       ORDER BY verified_at DESC, created_at DESC, rowid DESC`
    )
      .bind(...repoIds)
      .all<CatalogCuratorVerificationRow>(),
    env.DB.prepare(
      `SELECT *
       FROM catalog_curator_review_claims
       WHERE catalog_repository_id IN (${placeholders})`
    )
      .bind(...repoIds)
      .all<CatalogCuratorReviewClaimRow>(),
    env.DB.prepare(
      `SELECT id, catalog_repository_id, repository_commit_sha, evaluated_at, created_at
       FROM catalog_evaluation_runs
       WHERE catalog_repository_id IN (${placeholders})
         AND evaluation_status = 'completed'
       ORDER BY COALESCE(evaluated_at, created_at) DESC, created_at DESC, rowid DESC`
    )
      .bind(...repoIds)
      .all<{
        id: string;
        catalog_repository_id: string;
        repository_commit_sha: string;
        evaluated_at: string | null;
        created_at: string;
      }>(),
  ]);

  const verifsByRepo = new Map<string, CatalogCuratorVerificationRecord[]>();
  for (const row of verifRowsRes.results) {
    const mapped = mapVerificationRow(row);
    const list = verifsByRepo.get(row.catalog_repository_id) || [];
    list.push(mapped);
    verifsByRepo.set(row.catalog_repository_id, list);
  }

  const claimByRepo = new Map<string, CatalogCuratorReviewClaimRow>();
  for (const claim of claimRowsRes.results) {
    claimByRepo.set(claim.catalog_repository_id, claim);
  }

  const latestCompletedByRepo = new Map<string, string>();
  for (const evalRow of latestEvalRowsRes.results) {
    if (!latestCompletedByRepo.has(evalRow.catalog_repository_id)) {
      latestCompletedByRepo.set(evalRow.catalog_repository_id, evalRow.id);
    }
  }

  return repos.map((repo) => ({
    ...repo,
    verificationSummary: deriveCatalogVerificationState({
      latestCommitSha: repo.latestCommitSha,
      verificationsNewestFirst: verifsByRepo.get(repo.id) || [],
      latestCompletedEvaluationId: latestCompletedByRepo.get(repo.id) || null,
      activeClaim: claimByRepo.get(repo.id) || null,
    }),
  }));
}

export async function getPublicVerificationSummaryForRepo(
  env: WorkerEnv,
  repo: CatalogRepositorySummary,
  latestCompletedEvaluationId: string | null
): Promise<{
  summary: CatalogPublicVerificationSummary;
  verifications: CatalogCuratorVerificationRecord[];
  activeClaim: CatalogCuratorReviewClaimRow | null;
}> {
  const [verifRowsRes, claimRow] = await Promise.all([
    env.DB.prepare(
      `SELECT *
       FROM catalog_curator_verifications
       WHERE catalog_repository_id = ?
       ORDER BY verified_at DESC, created_at DESC, rowid DESC
       LIMIT 50`
    )
      .bind(repo.id)
      .all<CatalogCuratorVerificationRow>(),
    env.DB.prepare(
      `SELECT * FROM catalog_curator_review_claims WHERE catalog_repository_id = ?`
    )
      .bind(repo.id)
      .first<CatalogCuratorReviewClaimRow>(),
  ]);

  const verifications = verifRowsRes.results.map(mapVerificationRow);
  const summary = deriveCatalogVerificationState({
    latestCommitSha: repo.latestCommitSha,
    verificationsNewestFirst: verifications,
    latestCompletedEvaluationId,
    activeClaim: claimRow || null,
  });

  return {
    summary,
    verifications,
    activeClaim: claimRow || null,
  };
}

export function evaluateApprovalEligibility(params: {
  repository: CatalogRepositorySummary;
  targetEvaluation: CatalogEvaluationRunRecord | null;
  latestCompletedEvaluation: CatalogEvaluationRunRecord | null;
}): CatalogApprovalEligibility {
  const { repository, targetEvaluation, latestCompletedEvaluation } = params;
  const blockers: string[] = [];
  const warnings: string[] = [];

  if (!repository.latestCommitSha) {
    blockers.push('Repository has no current commit SHA recorded.');
  }

  if (!targetEvaluation) {
    blockers.push('No automated static compatibility evaluation exists for this repository yet.');
    return {
      eligible: false,
      blockers,
      warnings,
      targetCommitSha: repository.latestCommitSha,
      targetEvaluationRunId: null,
    };
  }

  if (targetEvaluation.evaluationStatus !== 'completed') {
    blockers.push(
      `Static evaluation status is "${targetEvaluation.evaluationStatus}". Only completed evaluations can be approved.`
    );
  }

  if (
    repository.latestCommitSha &&
    targetEvaluation.repositoryCommitSha !== repository.latestCommitSha
  ) {
    blockers.push(
      `Evaluation inspected commit ${targetEvaluation.repositoryCommitSha.slice(0, 7)}, which does not match current commit ${repository.latestCommitSha.slice(0, 7)}.`
    );
  }

  if (latestCompletedEvaluation && targetEvaluation.id !== latestCompletedEvaluation.id) {
    blockers.push('Target evaluation has been superseded by a newer completed evaluation run.');
  }

  if (targetEvaluation.checks?.treeTruncated) {
    blockers.push('GitHub repository file tree was truncated during inspection (incomplete evidence).');
  }

  if (targetEvaluation.checks?.incompleteReason) {
    blockers.push(`Static inspection reported incomplete evidence: ${targetEvaluation.checks.incompleteReason}`);
  }

  const criticalFindings = targetEvaluation.securityFindings.filter((f) => f.severity === 'critical');
  if (criticalFindings.length > 0) {
    blockers.push(
      `${criticalFindings.length} unresolved critical security finding(s) detected: ${criticalFindings
        .map((f) => f.title)
        .slice(0, 3)
        .join('; ')}.`
    );
  }

  if (
    targetEvaluation.checks?.wrangler?.valid === false ||
    (targetEvaluation.checks?.wrangler?.validationErrors?.length ?? 0) > 0
  ) {
    blockers.push('Wrangler configuration validation failed with syntax or schema errors.');
  }

  if (
    targetEvaluation.suggestedClassification === 'deprecated' ||
    targetEvaluation.suggestedClassification === 'not_deployable'
  ) {
    blockers.push(
      `Automated classification is "${targetEvaluation.suggestedClassification}", which is ineligible for approval.`
    );
  }

  if (
    !targetEvaluation.licenseFindings ||
    targetEvaluation.licenseFindings.category === 'none_detected' ||
    targetEvaluation.licenseFindings.category === 'proprietary' ||
    !targetEvaluation.licenseFindings.notice
  ) {
    blockers.push(
      'License and redistribution disclosure is missing or proprietary; clear open-source/redistribution terms are required before approval.'
    );
  } else if (targetEvaluation.licenseFindings.requiresLegalReview) {
    warnings.push(
      `License "${targetEvaluation.licenseFindings.spdxId || targetEvaluation.licenseFindings.licenseName || targetEvaluation.licenseFindings.category}" requires redistribution review.`
    );
  }

  if (repository.archived || repository.disabled) {
    blockers.push('Repository is marked archived or disabled on GitHub.');
  }

  const unsupportedServices = targetEvaluation.supportedServices.filter(
    (s) => s.detectedInRepo && !s.supportedByClareos
  );
  if (unsupportedServices.length > 0) {
    warnings.push(
      `Unsupported Cloudflare features identified (${unsupportedServices.map((s) => s.label).join(', ')}); confirm limitations are clearly disclosed.`
    );
  }

  if (targetEvaluation.externalServices.length > 0 || targetEvaluation.secretDeclarations.length > 0) {
    warnings.push(
      `${targetEvaluation.externalServices.length} external service dependency(ies) and ${targetEvaluation.secretDeclarations.length} secret declaration(s) detected; ensure disclosure is clear.`
    );
  }
  if (targetEvaluation.requiredBindings.length > 0) {
    warnings.push(
      `${targetEvaluation.requiredBindings.length} Cloudflare binding(s) required at deployment time.`
    );
  }

  return {
    eligible: blockers.length === 0,
    blockers,
    warnings,
    targetCommitSha: targetEvaluation.repositoryCommitSha,
    targetEvaluationRunId: targetEvaluation.id,
  };
}

export function validateAndNormalizeChecklist(
  items: CatalogChecklistItemSubmission[],
  decision: Exclude<CatalogCuratorDecision, 'revoked'>
): { ok: true; checklist: CatalogChecklistItemRecord[] } | { ok: false; blockers: string[] } {
  const blockers: string[] = [];
  const byKey = new Map<CatalogChecklistItemKey, CatalogChecklistItemSubmission>();

  for (const item of items) {
    if (!CHECKLIST_KEY_MAP.has(item.key)) {
      blockers.push(`Unknown checklist item key: "${String(item.key)}".`);
      continue;
    }
    if (byKey.has(item.key)) {
      blockers.push(`Duplicate checklist item key: "${item.key}".`);
      continue;
    }
    byKey.set(item.key, item);
  }

  for (const def of CURATOR_CHECKLIST_DEFINITIONS) {
    if (!byKey.has(def.key)) {
      blockers.push(`Missing required checklist item "${def.title}" (${def.key}).`);
    }
  }

  if (blockers.length > 0) {
    return { ok: false, blockers };
  }

  const normalized: CatalogChecklistItemRecord[] = [];

  for (const def of CURATOR_CHECKLIST_DEFINITIONS) {
    const submitted = byKey.get(def.key)!;
    const cleanNotes = redactSecrets(String(submitted.notes || '').trim());

    if (
      (submitted.status === 'failed' || submitted.status === 'needs_attention') &&
      cleanNotes.length < 8
    ) {
      blockers.push(
        `Checklist item "${def.title}" marked "${submitted.status}" requires explanatory notes (at least 8 characters).`
      );
    }

    if (decision === 'approved') {
      if (submitted.status === 'failed' || submitted.status === 'needs_attention') {
        blockers.push(
          `Cannot approve while checklist item "${def.title}" is marked "${submitted.status}".`
        );
      } else if (CORE_MANDATORY_PASSED_KEYS.has(def.key) && submitted.status !== 'passed') {
        blockers.push(
          `Core checklist item "${def.title}" must be marked "passed" before approval.`
        );
      }
    }

    normalized.push({
      key: def.key,
      title: def.title,
      mandatoryForApproval: def.mandatoryForApproval,
      status: submitted.status,
      notes: cleanNotes,
    });
  }

  if (blockers.length > 0) {
    return { ok: false, blockers };
  }

  return { ok: true, checklist: normalized };
}

export async function getPublicCatalogVerifications(
  env: WorkerEnv,
  repositoryId: string
): Promise<CatalogPublicVerificationsResponse> {
  const repoRow = await env.DB.prepare(`SELECT * FROM catalog_repositories WHERE id = ?`)
    .bind(repositoryId)
    .first<CatalogRepositoryRow>();
  if (!repoRow) {
    throw new CatalogCuratorError('Catalog repository not found', 404);
  }

  const latestCompletedRow = await env.DB.prepare(
    `SELECT * FROM catalog_evaluation_runs
     WHERE catalog_repository_id = ? AND evaluation_status = 'completed'
     ORDER BY COALESCE(evaluated_at, created_at) DESC, created_at DESC, rowid DESC
     LIMIT 1`
  )
    .bind(repositoryId)
    .first<CatalogEvaluationRunRow>();

  const latestEval = latestCompletedRow ? mapEvaluationRunRow(latestCompletedRow) : null;
  const repoSummary = mapCatalogRepoRow(repoRow, latestEval);
  const { summary, verifications } = await getPublicVerificationSummaryForRepo(
    env,
    repoSummary,
    latestEval?.id || null
  );

  return {
    repositoryId,
    verificationSummary: summary,
    verifications: verifications.map(mapVerificationToPublicHistoryItem),
  };
}

export async function getCuratorReviewQueue(env: WorkerEnv): Promise<CatalogCuratorQueueResponse> {
  const [repoRowsRes, evalRowsRes] = await Promise.all([
    env.DB.prepare(
      `SELECT * FROM catalog_repositories
       ORDER BY is_official_cloudflare DESC, stars_count DESC, repo_full_name ASC
       LIMIT 200`
    ).all<CatalogRepositoryRow>(),
    env.DB.prepare(
      `SELECT * FROM catalog_evaluation_runs
       ORDER BY COALESCE(evaluated_at, created_at) DESC, created_at DESC, rowid DESC`
    ).all<CatalogEvaluationRunRow>(),
  ]);

  const latestEvalByRepo = new Map<string, CatalogEvaluationRunRecord>();
  const latestCompletedByRepo = new Map<string, CatalogEvaluationRunRecord>();

  for (const row of evalRowsRes.results) {
    const mapped = mapEvaluationRunRow(row);
    if (!latestEvalByRepo.has(mapped.catalogRepositoryId)) {
      latestEvalByRepo.set(mapped.catalogRepositoryId, mapped);
    }
    if (mapped.evaluationStatus === 'completed' && !latestCompletedByRepo.has(mapped.catalogRepositoryId)) {
      latestCompletedByRepo.set(mapped.catalogRepositoryId, mapped);
    }
  }

  const baseRepos = repoRowsRes.results.map((row) => {
    const latestEval =
      (row.latest_evaluation_id &&
        latestEvalByRepo.get(row.id)?.id === row.latest_evaluation_id
        ? latestEvalByRepo.get(row.id)
        : null) ||
      latestCompletedByRepo.get(row.id) ||
      latestEvalByRepo.get(row.id) ||
      null;
    return mapCatalogRepoRow(row, latestEval);
  });

  const withSummaries = await attachVerificationSummariesToRepos(env, baseRepos);

  const summary = {
    pendingReviewCount: 0,
    staleCount: 0,
    changesRequestedCount: 0,
    inReviewCount: 0,
    approvedCount: 0,
  };

  const queue: CatalogCuratorQueueItem[] = withSummaries.map((repo) => {
    const verificationSummary = repo.verificationSummary!;
    const latestCompleted = latestCompletedByRepo.get(repo.id) || null;
    const targetEval = latestCompleted || repo.latestEvaluation;
    const eligibility = evaluateApprovalEligibility({
      repository: repo,
      targetEvaluation: targetEval,
      latestCompletedEvaluation: latestCompleted,
    });

    let queueCategory: CatalogCuratorQueueItem['queueCategory'];
    let priorityScore = 0;

    if (verificationSummary.effectiveStatus === 'approved') {
      queueCategory = 'verified';
      priorityScore = 10;
      summary.approvedCount++;
    } else if (verificationSummary.effectiveStatus === 'stale') {
      queueCategory = 'stale_verification';
      priorityScore = 100;
      summary.staleCount++;
      summary.pendingReviewCount++;
    } else if (verificationSummary.effectiveStatus === 'in_review') {
      queueCategory = 'in_review';
      priorityScore = 90;
      summary.inReviewCount++;
      summary.pendingReviewCount++;
    } else if (verificationSummary.effectiveStatus === 'changes_requested') {
      queueCategory = 'changes_requested';
      priorityScore = 80;
      summary.changesRequestedCount++;
      summary.pendingReviewCount++;
    } else if (eligibility.eligible) {
      queueCategory = 'ready_for_review';
      priorityScore = 70 + (repo.isOfficialCloudflare ? 10 : 0);
      summary.pendingReviewCount++;
    } else {
      queueCategory = 'blocked_or_incomplete';
      priorityScore = 30;
      if (verificationSummary.effectiveStatus === 'not_reviewed') {
        summary.pendingReviewCount++;
      }
    }

    return {
      repository: repo,
      verificationSummary,
      eligibility,
      queueCategory,
      priorityScore,
    };
  });

  queue.sort((a, b) => {
    if (b.priorityScore !== a.priorityScore) return b.priorityScore - a.priorityScore;
    return b.repository.starsCount - a.repository.starsCount;
  });

  return {
    policyVersion: CURATOR_POLICY_VERSION,
    summary,
    queue,
  };
}

export async function getCuratorRepositoryReview(
  env: WorkerEnv,
  repositoryId: string
): Promise<CatalogCuratorReviewDetailResponse> {
  const repoRow = await env.DB.prepare(`SELECT * FROM catalog_repositories WHERE id = ?`)
    .bind(repositoryId)
    .first<CatalogRepositoryRow>();
  if (!repoRow) {
    throw new CatalogCuratorError('Catalog repository not found', 404);
  }

  const historyRows = await env.DB.prepare(
    `SELECT * FROM catalog_evaluation_runs
     WHERE catalog_repository_id = ?
     ORDER BY COALESCE(evaluated_at, created_at) DESC, created_at DESC, rowid DESC
     LIMIT 25`
  )
    .bind(repositoryId)
    .all<CatalogEvaluationRunRow>();

  const evaluationHistory = historyRows.results.map(mapEvaluationRunRow);
  const latestCompleted = evaluationHistory.find((e) => e.evaluationStatus === 'completed') || null;
  const latestEvaluation =
    (repoRow.latest_evaluation_id
      ? evaluationHistory.find((e) => e.id === repoRow.latest_evaluation_id)
      : null) ||
    latestCompleted ||
    evaluationHistory[0] ||
    null;

  const repository = mapCatalogRepoRow(repoRow, latestEvaluation);
  const effectiveEvalCommit =
    repoRow.last_evaluated_commit_sha ||
    latestCompleted?.repositoryCommitSha ||
    latestEvaluation?.repositoryCommitSha ||
    null;
  const commitStale = Boolean(
    repoRow.latest_commit_sha &&
      effectiveEvalCommit &&
      effectiveEvalCommit !== repoRow.latest_commit_sha
  );

  const { summary, verifications, activeClaim } = await getPublicVerificationSummaryForRepo(
    env,
    repository,
    latestCompleted?.id || null
  );

  const targetEval = latestCompleted || latestEvaluation;
  const eligibility = evaluateApprovalEligibility({
    repository,
    targetEvaluation: targetEval,
    latestCompletedEvaluation: latestCompleted,
  });

  return {
    policyVersion: CURATOR_POLICY_VERSION,
    checklistDefinitions: CURATOR_CHECKLIST_DEFINITIONS,
    repository: {
      ...repository,
      verificationSummary: summary,
    },
    latestEvaluation,
    evaluationHistory,
    commitStale,
    verificationSummary: summary,
    eligibility,
    activeReviewClaim: activeClaim
      ? {
          curatorUserId: activeClaim.curator_user_id,
          repositoryCommitSha: activeClaim.repository_commit_sha,
          evaluationRunId: activeClaim.evaluation_run_id,
          startedAt: activeClaim.started_at,
          updatedAt: activeClaim.updated_at,
        }
      : null,
    verificationHistory: verifications,
  };
}

export async function startCuratorReview(
  env: WorkerEnv,
  auth: AuthContext,
  repositoryId: string
): Promise<{ startedAt: string; repositoryId: string; commitSha: string; evaluationRunId: string }> {
  const repoRow = await env.DB.prepare(`SELECT * FROM catalog_repositories WHERE id = ?`)
    .bind(repositoryId)
    .first<CatalogRepositoryRow>();
  if (!repoRow) {
    throw new CatalogCuratorError('Catalog repository not found', 404);
  }
  if (!repoRow.latest_commit_sha) {
    throw new CatalogCuratorError('Repository has no current commit SHA to review.', 409);
  }

  const evalRow = await env.DB.prepare(
    `SELECT * FROM catalog_evaluation_runs
     WHERE catalog_repository_id = ? AND repository_commit_sha = ?
     ORDER BY CASE WHEN evaluation_status = 'completed' THEN 0 ELSE 1 END,
              COALESCE(evaluated_at, created_at) DESC, created_at DESC, rowid DESC
     LIMIT 1`
  )
    .bind(repositoryId, repoRow.latest_commit_sha)
    .first<CatalogEvaluationRunRow>();

  if (!evalRow) {
    throw new CatalogCuratorError(
      'Run a static compatibility evaluation for the current commit before starting curator review.',
      409
    );
  }

  const now = new Date().toISOString();
  await env.DB.prepare(
    `INSERT INTO catalog_curator_review_claims (
       catalog_repository_id, repository_commit_sha, evaluation_run_id, curator_user_id, started_at, updated_at
     ) VALUES (?, ?, ?, ?, ?, ?)
     ON CONFLICT(catalog_repository_id) DO UPDATE SET
       repository_commit_sha = excluded.repository_commit_sha,
       evaluation_run_id = excluded.evaluation_run_id,
       curator_user_id = excluded.curator_user_id,
       started_at = excluded.started_at,
       updated_at = excluded.updated_at`
  )
    .bind(repositoryId, repoRow.latest_commit_sha, evalRow.id, auth.userId, now, now)
    .run();

  return {
    startedAt: now,
    repositoryId,
    commitSha: repoRow.latest_commit_sha,
    evaluationRunId: evalRow.id,
  };
}

export interface SubmitCuratorVerificationInput {
  decision: Exclude<CatalogCuratorDecision, 'revoked'>;
  evaluationRunId?: string;
  expectedCommitSha?: string;
  policyVersion?: string;
  checklist: CatalogChecklistItemSubmission[];
  publicSummary: string;
  privateNotes?: string;
}

export async function submitCuratorVerification(
  env: WorkerEnv,
  auth: AuthContext,
  repositoryId: string,
  input: SubmitCuratorVerificationInput
): Promise<{
  verification: CatalogCuratorVerificationRecord;
  verificationSummary: CatalogPublicVerificationSummary;
}> {
  if (input.policyVersion && input.policyVersion !== CURATOR_POLICY_VERSION) {
    throw new CatalogCuratorError(
      `Unsupported curator policy version "${input.policyVersion}". Expected "${CURATOR_POLICY_VERSION}".`,
      400
    );
  }

  const repoRow = await env.DB.prepare(`SELECT * FROM catalog_repositories WHERE id = ?`)
    .bind(repositoryId)
    .first<CatalogRepositoryRow>();
  if (!repoRow) {
    throw new CatalogCuratorError('Catalog repository not found', 404);
  }

  if (!repoRow.latest_commit_sha) {
    throw new CatalogCuratorError('Cannot verify a repository without a discovered commit SHA.', 409);
  }

  if (input.expectedCommitSha && input.expectedCommitSha !== repoRow.latest_commit_sha) {
    throw new CatalogCuratorError(
      `Repository commit changed concurrently (${input.expectedCommitSha.slice(0, 7)} → ${repoRow.latest_commit_sha.slice(0, 7)}). Refresh review evidence before submitting.`,
      409,
      { code: 'COMMIT_CHANGED' }
    );
  }

  const evalRowsRes = await env.DB.prepare(
    `SELECT * FROM catalog_evaluation_runs
     WHERE catalog_repository_id = ?
     ORDER BY COALESCE(evaluated_at, created_at) DESC, created_at DESC, rowid DESC
     LIMIT 25`
  )
    .bind(repositoryId)
    .all<CatalogEvaluationRunRow>();

  const evaluationHistory = evalRowsRes.results.map(mapEvaluationRunRow);
  const latestCompleted = evaluationHistory.find((e) => e.evaluationStatus === 'completed') || null;

  let targetEval: CatalogEvaluationRunRecord | null = null;
  if (input.evaluationRunId) {
    targetEval = evaluationHistory.find((e) => e.id === input.evaluationRunId) || null;
    if (!targetEval) {
      throw new CatalogCuratorError(
        'Referenced evaluation run does not belong to this catalog repository.',
        400
      );
    }
  } else {
    targetEval =
      evaluationHistory.find(
        (e) =>
          e.repositoryCommitSha === repoRow.latest_commit_sha &&
          e.evaluationStatus === 'completed'
      ) ||
      evaluationHistory.find((e) => e.repositoryCommitSha === repoRow.latest_commit_sha) ||
      null;
  }

  if (!targetEval) {
    throw new CatalogCuratorError(
      'An automated evaluation run for the current commit is required before recording curator verification.',
      409
    );
  }

  if (targetEval.repositoryCommitSha !== repoRow.latest_commit_sha) {
    throw new CatalogCuratorError(
      `Evaluation run ${targetEval.id} inspected commit ${targetEval.repositoryCommitSha.slice(0, 7)}, not current commit ${repoRow.latest_commit_sha.slice(0, 7)}.`,
      409,
      { code: 'STALE_EVALUATION' }
    );
  }

  const repoSummary = mapCatalogRepoRow(repoRow, targetEval);

  const checklistCheck = validateAndNormalizeChecklist(input.checklist, input.decision);
  if (!checklistCheck.ok) {
    throw new CatalogCuratorError(
      checklistCheck.blockers[0] || 'Curator checklist validation failed.',
      400,
      { code: 'CHECKLIST_INVALID', blockers: checklistCheck.blockers }
    );
  }

  const cleanPublicSummary = redactSecrets(String(input.publicSummary || '').trim());
  const cleanPrivateNotes = redactSecrets(String(input.privateNotes || '').trim());
  if (cleanPublicSummary.length < 10) {
    throw new CatalogCuratorError(
      'Public verification summary must be at least 10 characters.',
      400
    );
  }

  if (input.decision === 'approved') {
    const eligibility = evaluateApprovalEligibility({
      repository: repoSummary,
      targetEvaluation: targetEval,
      latestCompletedEvaluation: latestCompleted,
    });
    if (!eligibility.eligible) {
      throw new CatalogCuratorError(
        `Repository is not eligible for curator approval: ${eligibility.blockers.join(' ')}`,
        409,
        { code: 'APPROVAL_INELIGIBLE', blockers: eligibility.blockers }
      );
    }

    const unsupportedSvcs = targetEval.supportedServices.filter(
      (s) => s.detectedInRepo && !s.supportedByClareos
    );
    const bindingsItem = checklistCheck.checklist.find((c) => c.key === 'required_bindings');
    if (
      (targetEval.requiredBindings.length > 0 || unsupportedSvcs.length > 0) &&
      bindingsItem?.status !== 'passed'
    ) {
      throw new CatalogCuratorError(
        'Required Cloudflare bindings / unsupported features were detected; checklist item "Required Cloudflare bindings and services" must be marked "passed" before approval.',
        400,
        { code: 'CHECKLIST_INVALID' }
      );
    }

    const externalItem = checklistCheck.checklist.find((c) => c.key === 'external_services');
    if (
      (targetEval.externalServices.length > 0 || targetEval.secretDeclarations.length > 0) &&
      externalItem?.status !== 'passed'
    ) {
      throw new CatalogCuratorError(
        'External services or required credentials were detected; checklist item "External service dependencies and credentials" must be marked "passed" before approval.',
        400,
        { code: 'CHECKLIST_INVALID' }
      );
    }
  }

  // Prevent duplicate identical active approval on the exact same evaluation run
  const existingForRepo = await env.DB.prepare(
    `SELECT * FROM catalog_curator_verifications
     WHERE catalog_repository_id = ?
     ORDER BY verified_at DESC, created_at DESC, rowid DESC
     LIMIT 10`
  )
    .bind(repositoryId)
    .all<CatalogCuratorVerificationRow>();

  const existingRecords = existingForRepo.results.map(mapVerificationRow);
  const currentState = deriveCatalogVerificationState({
    latestCommitSha: repoRow.latest_commit_sha,
    verificationsNewestFirst: existingRecords,
    latestCompletedEvaluationId: latestCompleted?.id || null,
    activeClaim: null,
  });

  if (
    input.decision === 'approved' &&
    currentState.effectiveStatus === 'approved' &&
    currentState.verifiedEvaluationId === targetEval.id
  ) {
    throw new CatalogCuratorError(
      'This exact commit and evaluation run is already curator-approved.',
      409,
      { code: 'ALREADY_APPROVED' }
    );
  }

  const priorDecisionToSupersede = existingRecords[0] ? existingRecords[0].id : null;
  const verificationId = generateUuid();
  const now = new Date().toISOString();
  const identitySnapshot = JSON.stringify({
    userId: auth.userId,
    email: auth.email,
    fullName: auth.fullName,
  });
  const checklistJson = JSON.stringify(checklistCheck.checklist);

  const insertStmt =
    input.decision === 'approved'
      ? env.DB.prepare(
          `INSERT INTO catalog_curator_verifications (
             id, catalog_repository_id, repository_commit_sha, evaluation_run_id,
             curator_user_id, curator_identity_snapshot, decision, policy_version,
             checklist_json, public_summary, private_notes, supersedes_verification_id,
             revocation_reason, verified_at, created_at
           )
           SELECT ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, NULL, ?, ?
           WHERE NOT EXISTS (
             SELECT 1 FROM catalog_curator_verifications v
             WHERE v.catalog_repository_id = ?
               AND v.evaluation_run_id = ?
               AND v.decision = 'approved'
               AND NOT EXISTS (
                 SELECT 1 FROM catalog_curator_verifications v2
                 WHERE v2.catalog_repository_id = v.catalog_repository_id
                   AND (
                     v2.supersedes_verification_id = v.id
                     OR v2.verified_at > v.verified_at
                     OR (v2.verified_at = v.verified_at AND v2.rowid > v.rowid)
                   )
               )
           )`
        ).bind(
          verificationId,
          repositoryId,
          targetEval.repositoryCommitSha,
          targetEval.id,
          auth.userId,
          identitySnapshot,
          input.decision,
          CURATOR_POLICY_VERSION,
          checklistJson,
          cleanPublicSummary,
          cleanPrivateNotes,
          priorDecisionToSupersede,
          now,
          now,
          repositoryId,
          targetEval.id
        )
      : env.DB.prepare(
          `INSERT INTO catalog_curator_verifications (
             id, catalog_repository_id, repository_commit_sha, evaluation_run_id,
             curator_user_id, curator_identity_snapshot, decision, policy_version,
             checklist_json, public_summary, private_notes, supersedes_verification_id,
             revocation_reason, verified_at, created_at
           ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, NULL, ?, ?)`
        ).bind(
          verificationId,
          repositoryId,
          targetEval.repositoryCommitSha,
          targetEval.id,
          auth.userId,
          identitySnapshot,
          input.decision,
          CURATOR_POLICY_VERSION,
          checklistJson,
          cleanPublicSummary,
          cleanPrivateNotes,
          priorDecisionToSupersede,
          now,
          now
        );

  const statements: D1PreparedStatementLike[] = [
    insertStmt,
    env.DB.prepare(
      `DELETE FROM catalog_curator_review_claims
       WHERE catalog_repository_id = ? AND repository_commit_sha = ?`
    ).bind(repositoryId, targetEval.repositoryCommitSha),
  ];

  try {
    await env.DB.batch(statements);
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    throw new CatalogCuratorError(
      redactSecrets(msg || 'Failed to persist curator verification.'),
      409
    );
  }

  const insertedRow = await env.DB.prepare(
    `SELECT * FROM catalog_curator_verifications WHERE id = ?`
  )
    .bind(verificationId)
    .first<CatalogCuratorVerificationRow>();

  if (!insertedRow) {
    if (input.decision === 'approved') {
      throw new CatalogCuratorError(
        'This exact commit and evaluation run is already curator-approved.',
        409,
        { code: 'ALREADY_APPROVED' }
      );
    }
    throw new CatalogCuratorError('Verification record could not be loaded after insert.', 409);
  }

  await invalidateStalePromotionCandidatesForRepo(env, repositoryId).catch(() => 0);

  const verification = mapVerificationRow(insertedRow);
  const { summary } = await getPublicVerificationSummaryForRepo(
    env,
    repoSummary,
    latestCompleted?.id || null
  );

  return {
    verification,
    verificationSummary: summary,
  };
}

export async function revokeCuratorVerification(
  env: WorkerEnv,
  auth: AuthContext,
  verificationId: string,
  rawReason: string,
  expectedRepositoryId?: string
): Promise<{
  revocation: CatalogCuratorVerificationRecord;
  verificationSummary: CatalogPublicVerificationSummary;
}> {
  const reason = redactSecrets(String(rawReason || '').trim());
  if (reason.length < 8) {
    throw new CatalogCuratorError(
      'A revocation reason of at least 8 characters is required.',
      400
    );
  }

  const targetRow = await env.DB.prepare(
    `SELECT * FROM catalog_curator_verifications WHERE id = ?`
  )
    .bind(verificationId)
    .first<CatalogCuratorVerificationRow>();

  if (!targetRow) {
    throw new CatalogCuratorError('Curator verification record not found.', 404);
  }

  if (expectedRepositoryId && targetRow.catalog_repository_id !== expectedRepositoryId) {
    throw new CatalogCuratorError(
      'Verification record belongs to a different catalog repository.',
      400,
      { code: 'REPOSITORY_MISMATCH' }
    );
  }

  if (targetRow.decision !== 'approved') {
    throw new CatalogCuratorError(
      `Only an "approved" verification can be revoked (target decision is "${targetRow.decision}").`,
      400
    );
  }

  const existingRevocation = await env.DB.prepare(
    `SELECT id FROM catalog_curator_verifications
     WHERE supersedes_verification_id = ? AND decision = 'revoked'
     LIMIT 1`
  )
    .bind(verificationId)
    .first<{ id: string }>();

  if (existingRevocation) {
    throw new CatalogCuratorError(
      'This curator approval has already been revoked.',
      409,
      { code: 'ALREADY_REVOKED' }
    );
  }

  const latestForRepo = await env.DB.prepare(
    `SELECT id FROM catalog_curator_verifications
     WHERE catalog_repository_id = ?
     ORDER BY verified_at DESC, created_at DESC, rowid DESC
     LIMIT 1`
  )
    .bind(targetRow.catalog_repository_id)
    .first<{ id: string }>();

  if (latestForRepo && latestForRepo.id !== targetRow.id) {
    throw new CatalogCuratorError(
      'This curator approval has already been superseded by a newer verification decision.',
      409,
      { code: 'ALREADY_SUPERSEDED' }
    );
  }

  const revocationId = generateUuid();
  const now = new Date().toISOString();
  const identitySnapshot = JSON.stringify({
    userId: auth.userId,
    email: auth.email,
    fullName: auth.fullName,
  });

  try {
    await env.DB.prepare(
      `INSERT INTO catalog_curator_verifications (
         id, catalog_repository_id, repository_commit_sha, evaluation_run_id,
         curator_user_id, curator_identity_snapshot, decision, policy_version,
         checklist_json, public_summary, private_notes, supersedes_verification_id,
         revocation_reason, verified_at, created_at
       ) VALUES (?, ?, ?, ?, ?, ?, 'revoked', ?, ?, ?, '', ?, ?, ?, ?)`
    )
      .bind(
        revocationId,
        targetRow.catalog_repository_id,
        targetRow.repository_commit_sha,
        targetRow.evaluation_run_id,
        auth.userId,
        identitySnapshot,
        CURATOR_POLICY_VERSION,
        targetRow.checklist_json,
        `Approval revoked: ${reason}`,
        verificationId,
        reason,
        now,
        now
      )
      .run();
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    if (/already been revoked/i.test(msg)) {
      throw new CatalogCuratorError(
        'This curator approval has already been revoked.',
        409,
        { code: 'ALREADY_REVOKED' }
      );
    }
    throw new CatalogCuratorError(
      redactSecrets(msg || 'Failed to record revocation.'),
      409
    );
  }

  const [revocationRow, repoRow, latestCompletedRow] = await Promise.all([
    env.DB.prepare(`SELECT * FROM catalog_curator_verifications WHERE id = ?`)
      .bind(revocationId)
      .first<CatalogCuratorVerificationRow>(),
    env.DB.prepare(`SELECT * FROM catalog_repositories WHERE id = ?`)
      .bind(targetRow.catalog_repository_id)
      .first<CatalogRepositoryRow>(),
    env.DB.prepare(
      `SELECT * FROM catalog_evaluation_runs
       WHERE catalog_repository_id = ? AND evaluation_status = 'completed'
       ORDER BY COALESCE(evaluated_at, created_at) DESC, created_at DESC, rowid DESC
       LIMIT 1`
    )
      .bind(targetRow.catalog_repository_id)
      .first<CatalogEvaluationRunRow>(),
  ]);

  if (!revocationRow || !repoRow) {
    throw new CatalogCuratorError('Revocation state could not be verified.', 409);
  }

  await invalidateStalePromotionCandidatesForRepo(
    env,
    targetRow.catalog_repository_id,
    'Curator verification approval was revoked.'
  ).catch(() => 0);

  const latestCompleted = latestCompletedRow ? mapEvaluationRunRow(latestCompletedRow) : null;
  const repoSummary = mapCatalogRepoRow(repoRow, latestCompleted);
  const { summary } = await getPublicVerificationSummaryForRepo(
    env,
    repoSummary,
    latestCompleted?.id || null
  );

  return {
    revocation: mapVerificationRow(revocationRow),
    verificationSummary: summary,
  };
}

import { validateUpstreamUrl } from '../../proxy-worker/proxy-config';
import { safeOutboundFetch } from '../../proxy-worker/upstream-fetch';
import { generateUuid, redactSecrets, sha256Hex } from '../crypto';
import { recordAuditLog, sanitizeModulePath } from '../security';
import type { AuthContext, D1PreparedStatementLike, WorkerEnv } from '../types';
import type {
  ApplicationTemplateRecord,
  ApplicationTemplateVersionRecord,
  CatalogCuratorDecision,
  CatalogEvaluationRunRecord,
  CatalogExternalServiceItem,
  CatalogPromotionBuildClassification,
  CatalogPromotionCandidateRecord,
  CatalogPromotionCandidateStatus,
  CatalogPromotionCompatibilityReport,
  CatalogPromotionEligibility,
  CatalogPromotionEventRecord,
  CatalogPromotionLifecycleStatus,
  CatalogPromotionVersionDiff,
  CatalogPublicPromotionSummary,
  CatalogRepositorySummary,
  TemplateApplicationType,
  TemplateBlueprint,
  TemplateCategory,
  TemplateEnvVarDefinition,
  TemplateParameterDefinition,
  TemplateResourceDeclaration,
  TemplateSecretDeclaration,
  TemplateStarterFile,
  TemplateValidationIssue,
  TemplateValidationResult,
} from '../../types/api';
import {
  CURATOR_POLICY_VERSION,
  deriveCatalogVerificationState,
  evaluateApprovalEligibility,
  mapVerificationRow,
  type CatalogCuratorVerificationRow,
} from './catalog-curator-service';
import {
  invalidateStalePromotionCandidatesForRepo,
  mapCatalogRepoRow,
  mapEvaluationRunRow,
  safeJsonParse,
  type CatalogEvaluationRunRow,
  type CatalogRepositoryRow,
} from './catalog-shared';
import { isSafeRepoFullName, normalizeSafeSubdirPrefix, readResponseBytesWithLimit } from './git-source';
import {
  mapTemplateRow,
  mapTemplateVersionRow,
  toSlug,
  validateTemplateBlueprint,
} from './templates-service';

export const PROMOTION_POLICY_VERSION = 'phaseD-promotion-policy-v1';
export const PROMOTION_VALIDATOR_VERSION = 'phaseD-blueprint-validator-v1';

const MAX_PROMO_TREE_BYTES = 1_048_576;
const MAX_PROMO_FILE_BYTES = 64 * 1024;
const MAX_PROMO_TOTAL_BYTES = 256 * 1024;
const MAX_PROMO_FILES = 10;

const SENSITIVE_KEY_RE =
  /(?:SECRET|PASSWORD|PASSWD|PRIVATE_KEY|API_KEY|ACCESS_TOKEN|REFRESH_TOKEN|AUTH_TOKEN|SIGNING_KEY|WEBHOOK_SECRET|ENCRYPTION_KEY|DATABASE_URL)/i;
const EMAIL_LITERAL_RE = /\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b/g;
const RAW_SECRET_LITERAL_RE =
  /(?:\bsk_(?:live|test)_[A-Za-z0-9]{12,}\b|\b(?:ghp|gho|ghu|ghs)_[A-Za-z0-9]{20,}\b|\bgithub_pat_[A-Za-z0-9_]{20,}\b|\bxox[baprs]-[A-Za-z0-9-]{10,}\b|\bAKIA[0-9A-Z]{16}\b|-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----|\bBearer\s+[A-Za-z0-9._~+/-]{24,}\b)/;
const SAFE_PLACEHOLDER_RE = /^(?:\{\{[^}]+\}\}|<[^>]+>|replace[-_ ]?me|changeme|example|sample|)$/i;
const UUID_VALUE_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const HEX32_VALUE_RE = /^[0-9a-f]{32}$/i;
const VALID_IDENT_RE = /^[A-Za-z_][A-Za-z0-9_]*$/;

const INELIGIBLE_PROMOTION_CLASSIFICATIONS = new Set<string>([
  'deprecated',
  'not_deployable',
  'framework_or_library',
  'requires_manual_migration',
  'needs_review',
]);

export class CatalogPromotionError extends Error {
  status: 400 | 403 | 404 | 409;
  code?: string;
  blockers?: string[];

  constructor(
    message: string,
    status: 400 | 403 | 404 | 409 = 400,
    options?: { code?: string; blockers?: string[] }
  ) {
    super(message);
    this.name = 'CatalogPromotionError';
    this.status = status;
    this.code = options?.code;
    this.blockers = options?.blockers;
  }
}

interface PromotionCandidateRow {
  id: string;
  catalog_repository_id: string;
  repo_full_name: string;
  subdir_path: string;
  source_commit_sha: string;
  evaluation_run_id: string;
  verification_id: string;
  promotion_mode: 'create_new' | 'new_version';
  target_template_id: string | null;
  parent_version_id: string | null;
  lifecycle_status: CatalogPromotionCandidateStatus;
  template_name: string;
  template_slug: string;
  template_description: string;
  category: TemplateCategory;
  application_type: TemplateApplicationType;
  changelog: string;
  blueprint_json: string;
  validation_result_json: string;
  build_classification: CatalogPromotionBuildClassification;
  compatibility_report_json: string;
  source_evidence_json: string;
  version_diff_json: string | null;
  policy_version: string;
  validator_version: string;
  created_by: string;
  created_by_snapshot_json: string;
  reviewed_by: string | null;
  reviewed_by_snapshot_json: string | null;
  review_notes: string;
  public_review_summary: string;
  decision_reason: string | null;
  stale_reason: string | null;
  published_template_id: string | null;
  published_template_version_id: string | null;
  published_version_number: number | null;
  published_at: string | null;
  publish_idempotency_key: string | null;
  created_at: string;
  updated_at: string;
}

interface PromotionEventRow {
  id: string;
  candidate_id: string;
  catalog_repository_id: string;
  event_type: string;
  from_status: string | null;
  to_status: string;
  actor_user_id: string | null;
  actor_snapshot_json: string;
  summary: string;
  details_json: string;
  created_at: string;
}

export function classifyPromotionBuild(
  evaluation: CatalogEvaluationRunRecord | null
): CatalogPromotionBuildClassification {
  if (!evaluation) return 'unsupported_runtime';
  const unsupportedServices = evaluation.supportedServices.filter(
    (s) => s.detectedInRepo && !s.supportedByClareos
  );
  if (
    evaluation.deploymentTarget === 'cloudflare_pages' ||
    evaluation.deploymentTarget === 'unsupported_or_unclear' ||
    evaluation.suggestedClassification === 'not_deployable' ||
    evaluation.suggestedClassification === 'deprecated' ||
    unsupportedServices.length > 0
  ) {
    return 'unsupported_runtime';
  }
  if (
    evaluation.suggestedClassification === 'requires_manual_migration' ||
    evaluation.suggestedClassification === 'framework_or_library' ||
    evaluation.dependencyRisks.some((d) => d.severity === 'blocking')
  ) {
    return 'manual_migration_required';
  }
  if (
    evaluation.buildManifest.requiresExternalBuildRunner ||
    !evaluation.buildManifest.isPreBuiltModuleDeployable ||
    evaluation.deploymentTarget === 'workers_with_static_assets' ||
    evaluation.deploymentTarget === 'hybrid_framework' ||
    Boolean(evaluation.buildManifest.configuredBuildCommand) ||
    Boolean(evaluation.buildManifest.scripts?.build)
  ) {
    return 'external_build_required';
  }
  return 'clareos_module_ready';
}

function mapCandidateRow(row: PromotionCandidateRow): CatalogPromotionCandidateRecord {
  const blueprint = safeJsonParse<TemplateBlueprint>(row.blueprint_json, {
    category: row.category || 'api',
    applicationType: row.application_type || 'worker-api',
    compatibility: {
      runtime: 'cloudflare-workers',
      framework: 'Cloudflare Workers',
      minCompatibilityDate: '2026-01-01',
      previewCompatible: true,
    },
    runtime: {
      mainModule: 'src/index.ts',
      compatibilityDate: '2026-01-01',
      compatibilityFlags: [],
      observabilityEnabled: true,
    },
    wrangler: { format: 'toml' },
    resources: [],
    envVars: [],
    secretDeclarations: [],
    routing: { mode: 'workers_dev', supportsWorkersDev: true },
    deploymentSettings: {
      defaultEnvironment: 'production',
      deployMode: 'create-new',
      autoCreateInitialRevision: true,
    },
    gitReference: null,
    parameters: [],
    starterFiles: [],
    setupInstructions: '',
  });

  const parsedValidation = safeJsonParse<
    TemplateValidationResult & {
      promotionBlockers?: string[];
      promotionWarnings?: string[];
    }
  >(row.validation_result_json, {
    valid: false,
    errors: [],
    warnings: [],
    preservedUnknownKeys: [],
    checkedAt: row.updated_at,
    promotionBlockers: [],
    promotionWarnings: [],
  });

  const compatReport = safeJsonParse<CatalogPromotionCompatibilityReport>(
    row.compatibility_report_json,
    {
      deploymentTarget: 'cloudflare_workers',
      buildClassification: row.build_classification,
      clareosEngineCompatible: true,
      requiresExternalBuildRunner: false,
      isPreBuiltModuleDeployable: true,
      packageManager: 'unknown',
      configuredBuildCommand: null,
      frameworkDetected: null,
      supportedBindingsCount: 0,
      unsupportedServices: [],
      externalDependencies: [],
      secretNamesRequired: [],
      envVarsCount: 0,
      starterFilesIncludedCount: 0,
      licenseCategory: 'none_detected',
      licenseSpdx: null,
      securityFindingsSummary: { critical: 0, high: 0, medium: 0, low: 0, info: 0 },
      sanitizationSummary: {
        strippedAccountIds: false,
        strippedZoneIds: false,
        strippedResourceIdsCount: 0,
        strippedSecretsCount: 0,
        strippedRoutesCount: 0,
        preservedUnknownKeys: [],
      },
    }
  );

  const sourceEvidence = safeJsonParse<CatalogPromotionCandidateRecord['sourceEvidence']>(
    row.source_evidence_json,
    {
      filesInspected: [],
      starterFilesIncluded: [],
      sourceFetchMode: 'evaluation_evidence_fallback',
      warnings: [],
    }
  );

  const createdSnap = safeJsonParse<{ userId?: string; fullName?: string }>(
    row.created_by_snapshot_json,
    {}
  );
  const reviewedSnap = row.reviewed_by_snapshot_json
    ? safeJsonParse<{ userId?: string; fullName?: string }>(row.reviewed_by_snapshot_json, {})
    : null;

  return {
    id: row.id,
    catalogRepositoryId: row.catalog_repository_id,
    repoFullName: row.repo_full_name,
    subdirPath: row.subdir_path || '',
    sourceCommitSha: row.source_commit_sha,
    evaluationRunId: row.evaluation_run_id,
    verificationId: row.verification_id,
    promotionMode: row.promotion_mode,
    targetTemplateId: row.target_template_id,
    parentVersionId: row.parent_version_id,
    lifecycleStatus: row.lifecycle_status,
    templateName: row.template_name,
    templateSlug: row.template_slug,
    templateDescription: row.template_description,
    category: row.category,
    applicationType: row.application_type,
    changelog: row.changelog,
    blueprint,
    validationResult: {
      ...parsedValidation,
      promotionBlockers: parsedValidation.promotionBlockers || [],
      promotionWarnings: parsedValidation.promotionWarnings || [],
    },
    buildClassification: row.build_classification,
    compatibilityReport: compatReport,
    sourceEvidence,
    versionDiff: row.version_diff_json
      ? safeJsonParse<CatalogPromotionVersionDiff | null>(row.version_diff_json, null)
      : null,
    policyVersion: row.policy_version,
    validatorVersion: row.validator_version,
    createdBy: row.created_by,
    createdBySnapshot: {
      userId: String(createdSnap.userId || row.created_by),
      fullName: String(createdSnap.fullName || 'Platform Curator'),
    },
    reviewedBy: row.reviewed_by,
    reviewedBySnapshot: reviewedSnap
      ? {
          userId: String(reviewedSnap.userId || row.reviewed_by || ''),
          fullName: String(reviewedSnap.fullName || 'Platform Curator'),
        }
      : null,
    reviewNotes: redactSecrets(row.review_notes || ''),
    publicReviewSummary: redactSecrets(row.public_review_summary || ''),
    decisionReason: row.decision_reason ? redactSecrets(row.decision_reason) : null,
    staleReason: row.stale_reason ? redactSecrets(row.stale_reason) : null,
    publishedTemplateId: row.published_template_id,
    publishedTemplateVersionId: row.published_template_version_id,
    publishedVersionNumber: row.published_version_number,
    publishedAt: row.published_at,
    createdAt: row.created_at,
    updatedAt: row.updated_at,
  };
}

function mapEventRow(row: PromotionEventRow): CatalogPromotionEventRecord {
  const actorSnap = safeJsonParse<{ userId?: string; fullName?: string }>(row.actor_snapshot_json, {});
  return {
    id: row.id,
    candidateId: row.candidate_id,
    catalogRepositoryId: row.catalog_repository_id,
    eventType: row.event_type,
    fromStatus: row.from_status,
    toStatus: row.to_status,
    actorUserId: row.actor_user_id,
    actorSnapshot: {
      ...(actorSnap.userId ? { userId: actorSnap.userId } : {}),
      ...(actorSnap.fullName ? { fullName: actorSnap.fullName } : {}),
    },
    summary: redactSecrets(row.summary),
    details: safeJsonParse<Record<string, unknown>>(row.details_json, {}),
    createdAt: row.created_at,
  };
}

/**
 * Evaluates all 10 live promotion eligibility conditions from current DB state.
 * Never trusts stale cached flags.
 */
export async function evaluateTemplatePromotionEligibility(
  env: WorkerEnv,
  repositoryId: string
): Promise<{
  repository: CatalogRepositorySummary;
  latestEvaluation: CatalogEvaluationRunRecord | null;
  targetVerificationRow: CatalogCuratorVerificationRow | null;
  verificationSummary: ReturnType<typeof deriveCatalogVerificationState>;
  existingTemplate: ApplicationTemplateRecord | null;
  existingLatestVersion: ApplicationTemplateVersionRecord | null;
  eligibility: CatalogPromotionEligibility;
}> {
  const repoRow = await env.DB.prepare(`SELECT * FROM catalog_repositories WHERE id = ?`)
    .bind(repositoryId)
    .first<CatalogRepositoryRow>();
  if (!repoRow) {
    throw new CatalogPromotionError('Catalog repository not found.', 404);
  }

  const [evalRowsRes, verifRowsRes, existingTplRow] = await Promise.all([
    env.DB.prepare(
      `SELECT * FROM catalog_evaluation_runs
       WHERE catalog_repository_id = ?
       ORDER BY COALESCE(evaluated_at, created_at) DESC, created_at DESC, rowid DESC
       LIMIT 25`
    )
      .bind(repositoryId)
      .all<CatalogEvaluationRunRow>(),
    env.DB.prepare(
      `SELECT * FROM catalog_curator_verifications
       WHERE catalog_repository_id = ?
       ORDER BY verified_at DESC, created_at DESC, rowid DESC
       LIMIT 20`
    )
      .bind(repositoryId)
      .all<CatalogCuratorVerificationRow>(),
    env.DB.prepare(
      `SELECT * FROM application_templates
       WHERE catalog_repository_id = ? AND source_type = 'platform_catalog'
       LIMIT 1`
    )
      .bind(repositoryId)
      .first<Record<string, unknown>>(),
  ]);

  const evalHistory = evalRowsRes.results.map(mapEvaluationRunRow);
  const latestCompletedEval = evalHistory.find((e) => e.evaluationStatus === 'completed') || null;
  const latestEvaluation =
    (repoRow.latest_evaluation_id
      ? evalHistory.find((e) => e.id === repoRow.latest_evaluation_id)
      : null) ||
    latestCompletedEval ||
    evalHistory[0] ||
    null;

  const repository = mapCatalogRepoRow(repoRow, latestEvaluation);
  const verifications = verifRowsRes.results.map(mapVerificationRow);
  const verificationSummary = deriveCatalogVerificationState({
    latestCommitSha: repoRow.latest_commit_sha,
    verificationsNewestFirst: verifications,
    latestCompletedEvaluationId: latestCompletedEval?.id || null,
    activeClaim: null,
  });

  const latestVerifRow = verifRowsRes.results[0] || null;
  const referencedEval =
    (latestVerifRow
      ? evalHistory.find((e) => e.id === latestVerifRow.evaluation_run_id) || null
      : null) || latestCompletedEval || latestEvaluation;

  let existingLatestVersion: ApplicationTemplateVersionRecord | null = null;
  if (existingTplRow?.latest_version_id) {
    const verRow = await env.DB.prepare(
      `SELECT * FROM application_template_versions WHERE id = ?`
    )
      .bind(String(existingTplRow.latest_version_id))
      .first<Record<string, unknown>>();
    if (verRow) {
      existingLatestVersion = mapTemplateVersionRow(verRow);
    }
  }
  const existingTemplate = existingTplRow ? mapTemplateRow(existingTplRow, existingLatestVersion) : null;

  const blockers: string[] = [];
  const warnings: string[] = [];

  // 1. Current unrevoked Phase C curator approval
  let isRevoked = false;
  if (latestVerifRow && latestVerifRow.decision === 'approved') {
    const revRow = await env.DB.prepare(
      `SELECT id FROM catalog_curator_verifications
       WHERE supersedes_verification_id = ? AND decision = 'revoked'
       LIMIT 1`
    )
      .bind(latestVerifRow.id)
      .first<{ id: string }>();
    isRevoked = Boolean(revRow);
  }
  const hasCurrentApproval = Boolean(
    latestVerifRow &&
      latestVerifRow.decision === 'approved' &&
      !isRevoked &&
      verificationSummary.effectiveStatus === 'approved' &&
      verificationSummary.isCurrentCommitVerified
  );
  if (!hasCurrentApproval) {
    blockers.push(
      verificationSummary.effectiveStatus === 'revoked'
        ? 'Phase C curator approval was revoked and must be re-verified before promotion.'
        : verificationSummary.effectiveStatus === 'stale'
          ? `Phase C verification is stale (${verificationSummary.staleReason || 'commit or evaluation changed'}).`
          : `Repository does not have a current, unrevoked Phase C curator approval (current status: "${verificationSummary.effectiveStatus}").`
    );
  }

  // 2. Approval & evaluation match repository latest observed commit SHA
  const commitMatchesLatest = Boolean(
    repoRow.latest_commit_sha &&
      referencedEval &&
      referencedEval.repositoryCommitSha === repoRow.latest_commit_sha &&
      (!latestVerifRow || latestVerifRow.repository_commit_sha === repoRow.latest_commit_sha)
  );
  if (!commitMatchesLatest) {
    blockers.push(
      'Curator approval and evaluation commit SHA must match the repository’s current observed commit SHA.'
    );
  }

  // 3. Evaluation is completed and current
  const evaluationCompletedAndCurrent = Boolean(
    referencedEval &&
      referencedEval.evaluationStatus === 'completed' &&
      repoRow.latest_commit_sha &&
      referencedEval.repositoryCommitSha === repoRow.latest_commit_sha &&
      (!latestVerifRow || latestVerifRow.evaluation_run_id === referencedEval.id)
  );
  if (!evaluationCompletedAndCurrent) {
    blockers.push('Referenced automated static compatibility evaluation is not completed for the current commit.');
  }

  // 4. No newer completed evaluation supersedes it
  const noNewerEvaluationSupersedes = Boolean(
    latestCompletedEval &&
      referencedEval &&
      latestCompletedEval.id === referencedEval.id &&
      (!latestVerifRow || latestVerifRow.evaluation_run_id === latestCompletedEval.id)
  );
  if (!noNewerEvaluationSupersedes && referencedEval) {
    blockers.push('A newer completed automated evaluation superseded the verified evaluation run.');
  }

  // 5. Phase C approval eligibility remains valid
  const phaseCElig = evaluateApprovalEligibility({
    repository,
    targetEvaluation: referencedEval,
    latestCompletedEvaluation: latestCompletedEval,
  });
  const phaseCEligibilityValid = phaseCElig.eligible;
  if (!phaseCEligibilityValid) {
    for (const b of phaseCElig.blockers) {
      if (!blockers.includes(b)) blockers.push(b);
    }
  }
  warnings.push(...phaseCElig.warnings);

  // 6. Repository status & classification allowed for template promotion
  const unsupportedServices = (referencedEval?.supportedServices || []).filter(
    (s) => s.detectedInRepo && !s.supportedByClareos
  );
  const buildClassification = classifyPromotionBuild(referencedEval);
  const repoAndClassificationAllowed = Boolean(
    !repository.archived &&
      !repository.disabled &&
      referencedEval &&
      !referencedEval.checks.classificationTrace.isArchivedOrDeprecated &&
      !INELIGIBLE_PROMOTION_CLASSIFICATIONS.has(referencedEval.suggestedClassification) &&
      referencedEval.deploymentTarget !== 'cloudflare_pages' &&
      referencedEval.deploymentTarget !== 'unsupported_or_unclear' &&
      unsupportedServices.length === 0
  );

  if (repository.archived || repository.disabled) {
    blockers.push('Archived or disabled repositories cannot be promoted into templates.');
  } else if (referencedEval) {
    if (INELIGIBLE_PROMOTION_CLASSIFICATIONS.has(referencedEval.suggestedClassification)) {
      blockers.push(
        `Repository classification "${referencedEval.suggestedClassification}" is not eligible for Application Template promotion.`
      );
    }
    if (referencedEval.deploymentTarget === 'cloudflare_pages') {
      blockers.push(
        'Cloudflare Pages repositories cannot be promoted because ClareOS Application Templates target the Cloudflare Workers engine.'
      );
    } else if (referencedEval.deploymentTarget === 'unsupported_or_unclear') {
      blockers.push('Runtime target is unsupported or unclear and cannot become a reusable template.');
    }
    if (unsupportedServices.length > 0) {
      blockers.push(
        `Repository depends on unsupported Cloudflare binding(s) (${unsupportedServices
          .map((s) => s.label)
          .join(', ')}); cannot be promoted yet.`
      );
    }
  }

  // 7. No unresolved critical findings or blocking dependency risks
  const criticalFindings = (referencedEval?.securityFindings || []).filter(
    (f) => f.severity === 'critical'
  );
  const blockingRisks = (referencedEval?.dependencyRisks || []).filter(
    (d) => d.severity === 'blocking'
  );
  const noCriticalFindingsOrBlockingRisks =
    criticalFindings.length === 0 && blockingRisks.length === 0;
  if (criticalFindings.length > 0) {
    blockers.push(
      `Promotion blocked by ${criticalFindings.length} critical security finding(s): ${criticalFindings
        .map((f) => f.title)
        .slice(0, 3)
        .join('; ')}.`
    );
  }
  if (blockingRisks.length > 0) {
    blockers.push(
      `Promotion blocked by incompatible runtime/native dependencies: ${blockingRisks
        .map((r) => r.packageName)
        .join(', ')}.`
    );
  }

  // 8. License and redistribution requirements eligible
  const lic = referencedEval?.licenseFindings;
  const currentRepoSpdx = (repository.licenseSpdx || '').trim().toUpperCase();
  const INELIGIBLE_REPO_LICENSES = new Set([
    'NOASSERTION',
    'NONE',
    'UNLICENSED',
    'PROPRIETARY',
    'UNKNOWN',
    'ALL RIGHTS RESERVED',
  ]);
  const repoLicenseInvalidated =
    INELIGIBLE_REPO_LICENSES.has(currentRepoSpdx) ||
    Boolean(
      lic &&
        lic.detectedFrom.includes('github_metadata') &&
        lic.detectedFrom.length === 1 &&
        !currentRepoSpdx
    );
  const licenseEligible = Boolean(
    lic &&
      lic.category !== 'none_detected' &&
      lic.category !== 'proprietary' &&
      lic.notice &&
      !repoLicenseInvalidated
  );
  if (!licenseEligible) {
    blockers.push(
      'Repository lacks clear open-source/redistribution licensing terms required for template promotion.'
    );
  }

  // 9. Source inspection evidence complete and non-truncated
  const evidenceComplete = Boolean(
    referencedEval &&
      !referencedEval.checks.treeTruncated &&
      !referencedEval.checks.incompleteReason &&
      referencedEval.checks.missingOrFailedFiles.length === 0 &&
      referencedEval.checks.filesInspected.length > 0 &&
      referencedEval.checks.wrangler.valid !== false &&
      referencedEval.checks.wrangler.validationErrors.length === 0
  );
  if (referencedEval) {
    if (referencedEval.checks.treeTruncated) {
      blockers.push('Source tree inspection was truncated; complete repository evidence is required for promotion.');
    }
    if (referencedEval.checks.incompleteReason) {
      blockers.push(`Incomplete source evidence: ${referencedEval.checks.incompleteReason}`);
    }
    if (referencedEval.checks.missingOrFailedFiles.length > 0) {
      blockers.push(
        `Source evidence missed ${referencedEval.checks.missingOrFailedFiles.length} file(s) (${referencedEval.checks.missingOrFailedFiles
          .slice(0, 3)
          .map((m) => m.path)
          .join(', ')}).`
      );
    }
    if (referencedEval.checks.filesInspected.length === 0) {
      blockers.push('Zero repository files were inspected during static evaluation.');
    }
    if (referencedEval.checks.wrangler.valid === false) {
      blockers.push('Wrangler configuration validation failed.');
    }
  }

  // 10. Static blueprint convertibility check
  const blueprintConvertible = Boolean(
    referencedEval &&
      buildClassification !== 'unsupported_runtime' &&
      buildClassification !== 'manual_migration_required' &&
      !referencedEval.checks.wrangler.hasPagesConfig
  );
  if (!blueprintConvertible && referencedEval) {
    if (referencedEval.checks.wrangler.hasPagesConfig) {
      blockers.push('Wrangler pages_build_output_dir config cannot be converted into a ClareOS Worker template.');
    } else if (
      buildClassification === 'manual_migration_required' ||
      buildClassification === 'unsupported_runtime'
    ) {
      blockers.push(
        `Build classification "${buildClassification}" cannot be safely converted into an executable template blueprint.`
      );
    }
  }

  if (buildClassification === 'external_build_required') {
    warnings.push(
      'External build or bundler workflow required prior to Worker upload; ClareOS will record build requirements without running repo build scripts.'
    );
  }
  if (existingTemplate?.status === 'archived') {
    warnings.push(
      `Published platform catalog template "${existingTemplate.name}" is currently archived; restore it before publishing a new version.`
    );
  }

  const dedupedBlockers = Array.from(new Set(blockers));
  const dedupedWarnings = Array.from(new Set(warnings));

  return {
    repository,
    latestEvaluation: referencedEval,
    targetVerificationRow: latestVerifRow,
    verificationSummary,
    existingTemplate,
    existingLatestVersion,
    eligibility: {
      eligible: dedupedBlockers.length === 0,
      blockers: dedupedBlockers,
      warnings: dedupedWarnings,
      targetCommitSha: repoRow.latest_commit_sha,
      targetEvaluationRunId: referencedEval?.id || null,
      targetVerificationId: hasCurrentApproval && latestVerifRow ? latestVerifRow.id : null,
      buildClassification,
      existingTemplateId: existingTemplate?.id || null,
      existingTemplateVersionNumber: existingTemplate?.latestVersionNumber ?? null,
      promotionMode: existingTemplate ? 'new_version' : 'create_new',
      checks: {
        hasCurrentApproval,
        commitMatchesLatest,
        evaluationCompletedAndCurrent,
        noNewerEvaluationSupersedes,
        phaseCEligibilityValid,
        repoAndClassificationAllowed,
        noCriticalFindingsOrBlockingRisks,
        licenseEligible,
        evidenceComplete,
        blueprintConvertible,
      },
    },
  };
}

function inferTemplateCategoryAndType(
  repo: CatalogRepositorySummary,
  evaluation: CatalogEvaluationRunRecord
): { category: TemplateCategory; applicationType: TemplateApplicationType } {
  const text = `${repo.description} ${repo.topics.join(' ')} ${evaluation.buildManifest.frameworkDetected || ''}`.toLowerCase();
  const bindingTypes = new Set(evaluation.requiredBindings.map((b) => b.bindingType));

  let category: TemplateCategory = 'api';
  let applicationType: TemplateApplicationType = 'worker-api';

  if (bindingTypes.has('queue')) {
    category = 'async-workers';
    applicationType = 'queue-worker';
  } else if (bindingTypes.has('durable_object_namespace')) {
    category = 'async-workers';
    applicationType = 'worker-api';
  } else if (
    evaluation.deploymentTarget === 'workers_with_static_assets' ||
    evaluation.deploymentTarget === 'hybrid_framework' ||
    /\b(?:astro|svelte|remix|react|next|vue|frontend)\b/.test(text)
  ) {
    category = 'full-stack';
    applicationType = 'full-stack-app';
  } else if (/\bproxy\b|\bgateway\b/.test(text)) {
    category = 'gateway-proxy';
    applicationType = 'proxy-service';
  } else if (/\bcron\b|\bscheduled\b/.test(text)) {
    category = 'automation';
    applicationType = 'scheduled-worker';
  } else if (/\bwebhook\b/.test(text)) {
    category = 'automation';
    applicationType = 'worker-api';
  } else if (bindingTypes.has('d1') || bindingTypes.has('r2_bucket')) {
    category = 'api';
    applicationType = 'worker-api';
  }

  return { category, applicationType };
}

function sanitizeStarterFileContent(content: string): {
  sanitized: string;
  strippedEmails: number;
  hasRawSecretLiteral: boolean;
} {
  let strippedEmails = 0;
  const sanitized = content.replace(EMAIL_LITERAL_RE, (match) => {
    if (/@example\.(?:com|org|net|invalid)$/i.test(match)) return match;
    strippedEmails++;
    return 'redacted@example.invalid';
  });
  const hasRawSecretLiteral = RAW_SECRET_LITERAL_RE.test(sanitized);
  return { sanitized, strippedEmails, hasRawSecretLiteral };
}

function isAllowedStarterBlobPath(relPath: string): boolean {
  const clean = relPath.replace(/\\/g, '/').replace(/^\/+/, '');
  if (!clean || clean.includes('..')) return false;
  const lower = clean.toLowerCase();
  if (
    lower.startsWith('.git/') ||
    lower.startsWith('.github/') ||
    lower.startsWith('node_modules/') ||
    lower.startsWith('dist/') ||
    lower.startsWith('build/') ||
    lower.startsWith('.wrangler/')
  ) {
    return false;
  }
  const base = lower.split('/').pop() || '';
  if (
    base === '.env' ||
    base === '.dev.vars' ||
    base.startsWith('.env.') ||
    base.startsWith('.dev.vars.') ||
    base === 'wrangler.toml' ||
    base === 'wrangler.json' ||
    base === 'wrangler.jsonc' ||
    base === 'package-lock.json' ||
    base === 'pnpm-lock.yaml' ||
    base === 'yarn.lock' ||
    base === 'bun.lock' ||
    base === 'bun.lockb'
  ) {
    return false;
  }
  return /\.(?:ts|tsx|js|jsx|mjs|mts|cjs|json|md|txt|sql)$/i.test(lower);
}

async function fetchPinnedStarterFilesFromGithub(
  env: WorkerEnv,
  repo: CatalogRepositorySummary,
  commitSha: string,
  entryModule: string
): Promise<{
  mode: 'github_pinned_commit' | 'evaluation_evidence_fallback';
  starterFiles: TemplateStarterFile[];
  filesInspected: string[];
  strippedSecretsCount: number;
  rawSecretErrors: string[];
  warnings: string[];
}> {
  const warnings: string[] = [];
  const rawSecretErrors: string[] = [];
  let strippedSecretsCount = 0;

  if (!repo.repoFullName || !isSafeRepoFullName(repo.repoFullName) || !commitSha) {
    return {
      mode: 'evaluation_evidence_fallback',
      starterFiles: [],
      filesInspected: [],
      strippedSecretsCount: 0,
      rawSecretErrors: [],
      warnings: ['Repository metadata incomplete for pinned source fetch; using evaluation evidence.'],
    };
  }

  const token = env.GITHUB_CATALOG_TOKEN?.trim();
  const headers: Record<string, string> = {
    'User-Agent': 'ClareOS-Catalog-Promotion/1.0',
    Accept: 'application/vnd.github+json',
    ...(token ? { Authorization: `Bearer ${token}` } : {}),
  };

  const githubOptions = (url: string) => ({
    method: 'GET' as const,
    headers,
    timeoutMs: 8_000,
    allowRedirects: false,
    fetchImpl: env.fetchImpl,
    dnsLookup: env.dnsLookup,
    validateUrl: (rawUrl: string) => {
      const check = validateUpstreamUrl(rawUrl, { allowCustomHttpsOrigin: true });
      if (!check.valid || check.hostname?.toLowerCase() !== 'api.github.com') {
        return { valid: false, error: 'Blocked non-GitHub API URL in catalog promotion' };
      }
      return check;
    },
  });

  try {
    const treeUrl = `https://api.github.com/repos/${repo.repoFullName}/git/trees/${encodeURIComponent(commitSha)}?recursive=1`;
    const treeResp = await safeOutboundFetch(treeUrl, githubOptions(treeUrl));
    if (!treeResp.response.ok) {
      warnings.push(
        `Pinned source snapshot at ${commitSha.slice(0, 7)} unavailable (GitHub HTTP ${treeResp.response.status}); generated blueprint from Phase B evaluation evidence.`
      );
      return {
        mode: 'evaluation_evidence_fallback',
        starterFiles: [],
        filesInspected: [],
        strippedSecretsCount: 0,
        rawSecretErrors: [],
        warnings,
      };
    }

    const treeBytes = await readResponseBytesWithLimit(treeResp.response, MAX_PROMO_TREE_BYTES);
    const treeJson = JSON.parse(new TextDecoder().decode(treeBytes)) as {
      tree?: Array<{ path?: string; type?: string; size?: number }>;
    };

    const subdirPrefix = repo.subdirPath ? normalizeSafeSubdirPrefix(repo.subdirPath) : '';
    const allBlobs = (treeJson.tree || [])
      .filter((e) => e.type === 'blob' && typeof e.path === 'string')
      .map((e) => e.path!.replace(/\\/g, '/').replace(/^\/+/, ''));

    const candidateRelPaths: string[] = [];
    for (const fullPath of allBlobs) {
      if (subdirPrefix && !fullPath.startsWith(subdirPrefix)) continue;
      const rel = subdirPrefix ? fullPath.slice(subdirPrefix.length) : fullPath;
      if (!isAllowedStarterBlobPath(rel)) continue;
      candidateRelPaths.push(rel);
    }

    candidateRelPaths.sort((a, b) => {
      const priority = (p: string) => {
        if (p === entryModule) return 0;
        if (/^src\/index\.(?:ts|js|mjs)$/i.test(p)) return 1;
        if (/^src\//i.test(p)) return 2;
        if (p === 'README.md' || p === 'readme.md') return 3;
        if (p === 'package.json' || p === 'tsconfig.json') return 4;
        return 5;
      };
      return priority(a) - priority(b) || a.localeCompare(b);
    });

    const selected = candidateRelPaths.slice(0, MAX_PROMO_FILES);
    const starterFiles: TemplateStarterFile[] = [];
    const filesInspected: string[] = [];
    let totalBytes = 0;

    for (const rel of selected) {
      if (totalBytes >= MAX_PROMO_TOTAL_BYTES) break;
      const repoPath = `${subdirPrefix}${rel}`;
      const encodedPath = repoPath
        .split('/')
        .map((seg) => encodeURIComponent(seg))
        .join('/');
      const blobUrl = `https://api.github.com/repos/${repo.repoFullName}/contents/${encodedPath}?ref=${encodeURIComponent(commitSha)}`;
      const blobResp = await safeOutboundFetch(blobUrl, githubOptions(blobUrl));
      if (!blobResp.response.ok) continue;

      const rawBytes = await readResponseBytesWithLimit(blobResp.response, MAX_PROMO_FILE_BYTES * 2);
      const rawText = new TextDecoder().decode(rawBytes);
      let contentText: string | null = null;
      try {
        const parsed = JSON.parse(rawText) as {
          type?: string;
          encoding?: string;
          content?: string;
          size?: number;
        };
        if (parsed && typeof parsed === 'object' && 'content' in parsed) {
          if (parsed.type && parsed.type !== 'file') continue;
          if (typeof parsed.size === 'number' && parsed.size > MAX_PROMO_FILE_BYTES) continue;
          if (parsed.encoding === 'base64' && typeof parsed.content === 'string') {
            const cleaned = parsed.content.replace(/\s+/g, '');
            const bin = atob(cleaned);
            const arr = new Uint8Array(bin.length);
            for (let i = 0; i < bin.length; i++) arr[i] = bin.charCodeAt(i);
            contentText = new TextDecoder().decode(arr);
          } else if (typeof parsed.content === 'string') {
            contentText = parsed.content;
          }
        }
      } catch {
        contentText = rawText;
      }

      if (contentText === null) continue;
      const bytesLen = new TextEncoder().encode(contentText).byteLength;
      if (bytesLen > MAX_PROMO_FILE_BYTES || totalBytes + bytesLen > MAX_PROMO_TOTAL_BYTES) continue;

      let finalContent = contentText;
      if (rel.toLowerCase() === 'package.json') {
        try {
          const pkg = JSON.parse(contentText) as Record<string, unknown>;
          // Strip install/lifecycle scripts from template starter package.json for static safety
          if (pkg.scripts && typeof pkg.scripts === 'object') {
            const cleanScripts: Record<string, unknown> = {};
            for (const [k, v] of Object.entries(pkg.scripts as Record<string, unknown>)) {
              if (!['preinstall', 'install', 'postinstall', 'prepare', 'prepublish', 'prepublishonly'].includes(k.toLowerCase())) {
                cleanScripts[k] = v;
              }
            }
            pkg.scripts = cleanScripts;
          }
          finalContent = JSON.stringify(pkg, null, 2);
        } catch {
          // leave as-is if non-JSON
        }
      }

      const san = sanitizeStarterFileContent(finalContent);
      strippedSecretsCount += san.strippedEmails;
      if (san.hasRawSecretLiteral) {
        rawSecretErrors.push(
          `Source file "${rel}" contains a hardcoded credential or private key literal that cannot be promoted into a reusable template.`
        );
      }

      let cleanRel = rel;
      try {
        cleanRel = sanitizeModulePath(rel);
      } catch {
        continue;
      }

      starterFiles.push({
        filePath: cleanRel,
        contentText: san.sanitized,
      });
      filesInspected.push(repoPath);
      totalBytes += bytesLen;
    }

    return {
      mode: 'github_pinned_commit',
      starterFiles,
      filesInspected,
      strippedSecretsCount,
      rawSecretErrors,
      warnings,
    };
  } catch {
    warnings.push(
      `Pinned source snapshot at ${commitSha.slice(0, 7)} was unreachable in this environment; generated blueprint from Phase B static evaluation evidence.`
    );
    return {
      mode: 'evaluation_evidence_fallback',
      starterFiles: [],
      filesInspected: [],
      strippedSecretsCount: 0,
      rawSecretErrors: [],
      warnings,
    };
  }
}

const FORBIDDEN_UNKNOWN_KEYS = new Set([
  'account_id',
  'zone_id',
  'unsafe',
  'route',
  'routes',
  'workers_dev',
  'pages_build_output_dir',
]);

function sanitizeUnknownValueRecursive(
  value: unknown,
  pathPrefix: string,
  strippedKeys: string[],
  depth = 0
): { keep: boolean; value: unknown } {
  if (depth > 8) return { keep: false, value: undefined };
  if (value === null || typeof value === 'boolean' || typeof value === 'number') {
    return { keep: true, value };
  }
  if (typeof value === 'string') {
    const trimmed = value.trim();
    if (
      UUID_VALUE_RE.test(trimmed) ||
      HEX32_VALUE_RE.test(trimmed) ||
      RAW_SECRET_LITERAL_RE.test(value)
    ) {
      strippedKeys.push(pathPrefix || 'value');
      return { keep: false, value: undefined };
    }
    const emailMatches = value.match(EMAIL_LITERAL_RE) || [];
    const hasRealEmail = emailMatches.some((m) => !/@example\.(?:com|org|net|invalid)$/i.test(m));
    if (hasRealEmail) {
      strippedKeys.push(pathPrefix || 'email');
      return {
        keep: true,
        value: value.replace(EMAIL_LITERAL_RE, (m) =>
          /@example\.(?:com|org|net|invalid)$/i.test(m) ? m : 'redacted@example.invalid'
        ),
      };
    }
    return { keep: true, value };
  }
  if (Array.isArray(value)) {
    const nextArr: unknown[] = [];
    for (let i = 0; i < value.length; i++) {
      const res = sanitizeUnknownValueRecursive(value[i], `${pathPrefix}[${i}]`, strippedKeys, depth + 1);
      if (res.keep) nextArr.push(res.value);
    }
    return { keep: true, value: nextArr };
  }
  if (typeof value === 'object') {
    const obj: Record<string, unknown> = {};
    for (const [k, v] of Object.entries(value as Record<string, unknown>)) {
      const lk = k.toLowerCase();
      const fullPath = pathPrefix ? `${pathPrefix}.${k}` : k;
      if (FORBIDDEN_UNKNOWN_KEYS.has(lk) || SENSITIVE_KEY_RE.test(k)) {
        strippedKeys.push(fullPath);
        continue;
      }
      const res = sanitizeUnknownValueRecursive(v, fullPath, strippedKeys, depth + 1);
      if (res.keep) {
        obj[k] = res.value;
      }
    }
    return { keep: true, value: obj };
  }
  return { keep: false, value: undefined };
}

function sanitizePreservedUnknownForTemplate(
  rawSnapshot: Record<string, unknown>
): { cleaned: Record<string, unknown>; strippedKeys: string[] } {
  const strippedKeys: string[] = [];
  const res = sanitizeUnknownValueRecursive(rawSnapshot || {}, '', strippedKeys, 0);
  const cleaned =
    res.keep && res.value && typeof res.value === 'object' && !Array.isArray(res.value)
      ? (res.value as Record<string, unknown>)
      : {};
  return { cleaned, strippedKeys: Array.from(new Set(strippedKeys)) };
}

function findForbiddenKeysRecursive(
  obj: unknown,
  prefix = '',
  depth = 0
): Array<{ path: string; code: string; message: string }> {
  if (depth > 8 || !obj || typeof obj !== 'object') return [];
  const hits: Array<{ path: string; code: string; message: string }> = [];
  if (Array.isArray(obj)) {
    obj.forEach((item, idx) => {
      hits.push(...findForbiddenKeysRecursive(item, `${prefix}[${idx}]`, depth + 1));
    });
    return hits;
  }
  for (const [k, v] of Object.entries(obj as Record<string, unknown>)) {
    const lk = k.toLowerCase();
    const path = prefix ? `${prefix}.${k}` : k;
    if (lk === 'account_id') {
      hits.push({
        path,
        code: 'PROMO_ACCOUNT_ID_FORBIDDEN',
        message: 'Catalog templates must never contain account_id values.',
      });
    } else if (lk === 'zone_id') {
      hits.push({
        path,
        code: 'PROMO_ZONE_ID_FORBIDDEN',
        message: 'Catalog templates must never contain zone_id values.',
      });
    } else if (lk === 'unsafe') {
      hits.push({
        path,
        code: 'PROMO_UNSAFE_KEY_FORBIDDEN',
        message: 'Catalog templates must never embed Wrangler "unsafe" blocks.',
      });
    } else if (typeof v === 'string' && RAW_SECRET_LITERAL_RE.test(v)) {
      hits.push({
        path,
        code: 'PROMO_SECRET_IN_WRANGLER_UNKNOWN',
        message: 'Catalog templates must never embed credential literals inside Wrangler fields.',
      });
    }
    hits.push(...findForbiddenKeysRecursive(v, path, depth + 1));
  }
  return hits;
}

export function validateCatalogPromotionBlueprint(params: {
  blueprint: TemplateBlueprint;
  evaluation: CatalogEvaluationRunRecord;
  buildClassification: CatalogPromotionBuildClassification;
  extraSecretErrors?: string[];
}): TemplateValidationResult & {
  promotionBlockers: string[];
  promotionWarnings: string[];
} {
  const base = validateTemplateBlueprint(params.blueprint);
  const errors: TemplateValidationIssue[] = [...base.errors];
  const warnings: TemplateValidationIssue[] = [...base.warnings];
  const promotionBlockers: string[] = [];
  const promotionWarnings: string[] = [];

  for (const secErr of params.extraSecretErrors || []) {
    errors.push({
      severity: 'error',
      code: 'SOURCE_SECRET_LITERAL_DETECTED',
      path: 'starterFiles',
      message: secErr,
      suggestion: 'Remove hardcoded credentials from source files and declare secret names only.',
    });
    promotionBlockers.push(secErr);
  }

  // Extra Phase D checks beyond Phase 2I base validation
  const unknownObj = params.blueprint.wrangler?.preservedUnknown || {};
  const forbiddenUnknownHits = findForbiddenKeysRecursive(unknownObj, 'wrangler.preservedUnknown');
  for (const hit of forbiddenUnknownHits) {
    errors.push({
      severity: 'error',
      code: hit.code,
      path: hit.path,
      message: hit.message,
    });
    promotionBlockers.push(hit.message);
  }

  for (let i = 0; i < (params.blueprint.envVars || []).length; i++) {
    const ev = params.blueprint.envVars[i];
    if (SENSITIVE_KEY_RE.test(ev.name || '')) {
      const msg = `Sensitive variable "${ev.name}" must be declared in secretDeclarations rather than envVars.`;
      errors.push({
        severity: 'error',
        code: 'SENSITIVE_ENV_VAR_IN_PLAIN_VARS',
        path: `envVars[${i}].name`,
        message: msg,
      });
      promotionBlockers.push(msg);
    }
    const defVal = String(ev.defaultValue || '').trim();
    if (
      defVal &&
      (RAW_SECRET_LITERAL_RE.test(defVal) || UUID_VALUE_RE.test(defVal) || HEX32_VALUE_RE.test(defVal))
    ) {
      const msg = `Environment variable "${ev.name}" default value contains a credential or customer resource identifier.`;
      errors.push({
        severity: 'error',
        code: 'UNSAFE_ENV_DEFAULT_VALUE',
        path: `envVars[${i}].defaultValue`,
        message: msg,
      });
      promotionBlockers.push(msg);
    }
  }

  for (let i = 0; i < (params.blueprint.starterFiles || []).length; i++) {
    const sf = params.blueprint.starterFiles[i];
    const rawPath = String(sf.filePath || '');
    const cleanLower = rawPath.toLowerCase();
    const baseName = cleanLower.split('/').pop() || '';
    if (
      rawPath.includes('..') ||
      rawPath.startsWith('/') ||
      baseName === 'dockerfile' ||
      cleanLower.endsWith('.sh') ||
      cleanLower.endsWith('.bash') ||
      cleanLower.endsWith('.env') ||
      cleanLower.endsWith('.dev.vars') ||
      cleanLower.includes('.env.') ||
      cleanLower.includes('.dev.vars.')
    ) {
      errors.push({
        severity: 'error',
        code: 'ENV_FILE_IN_STARTER_FILES',
        path: `starterFiles[${i}].filePath`,
        message: `Unsafe or secret file "${sf.filePath}" must not be packaged inside template starterFiles.`,
      });
      promotionBlockers.push(`Forbidden file "${sf.filePath}" in starter files.`);
    }
    if (RAW_SECRET_LITERAL_RE.test(sf.contentText || '')) {
      const msg = `Starter file "${sf.filePath}" contains a hardcoded credential or private key literal.`;
      errors.push({
        severity: 'error',
        code: 'SOURCE_SECRET_LITERAL_DETECTED',
        path: `starterFiles[${i}].contentText`,
        message: msg,
      });
      promotionBlockers.push(msg);
    }
    const nonExampleEmails = ((sf.contentText || '').match(EMAIL_LITERAL_RE) || []).filter(
      (m) => !/@example\.(?:com|org|net|invalid)$/i.test(m)
    );
    if (nonExampleEmails.length > 0) {
      errors.push({
        severity: 'error',
        code: 'PII_EMAIL_IN_STARTER_FILE',
        path: `starterFiles[${i}].contentText`,
        message: `Starter file "${sf.filePath}" contains unredacted email address PII.`,
      });
      promotionBlockers.push(`Unredacted email address detected in "${sf.filePath}".`);
    }
  }

  const unsupportedDetected = (params.evaluation.supportedServices || []).filter(
    (s) => s.detectedInRepo && !s.supportedByClareos
  );
  if (unsupportedDetected.length > 0) {
    const msg = `Unsupported Cloudflare service(s) detected: ${unsupportedDetected.map((s) => s.label).join(', ')}.`;
    errors.push({
      severity: 'error',
      code: 'UNSUPPORTED_CLOUDFLARE_SERVICE',
      path: 'compatibility.requiredFeatures',
      message: msg,
    });
    promotionBlockers.push(msg);
  }

  if (
    params.buildClassification === 'manual_migration_required' ||
    params.buildClassification === 'unsupported_runtime'
  ) {
    const msg = `Build classification "${params.buildClassification}" is incompatible with published Application Templates.`;
    errors.push({
      severity: 'error',
      code: 'UNSUPPORTED_BUILD_CLASSIFICATION',
      path: 'compatibility.runtime',
      message: msg,
    });
    promotionBlockers.push(msg);
  } else if (params.buildClassification === 'external_build_required') {
    promotionWarnings.push(
      'External build or bundling step is required before deploying Workers created from this template.'
    );
  }

  for (const e of errors) {
    if (!promotionBlockers.includes(e.message)) {
      promotionBlockers.push(e.message);
    }
  }
  for (const w of warnings) {
    if (!promotionWarnings.includes(w.message)) {
      promotionWarnings.push(w.message);
    }
  }

  return {
    valid: errors.length === 0,
    errors,
    warnings,
    preservedUnknownKeys: base.preservedUnknownKeys,
    checkedAt: new Date().toISOString(),
    promotionBlockers,
    promotionWarnings,
  };
}

export async function buildCatalogTemplateBlueprintFromEvidence(params: {
  env: WorkerEnv;
  repository: CatalogRepositorySummary;
  evaluation: CatalogEvaluationRunRecord;
  buildClassification: CatalogPromotionBuildClassification;
  overrideCategory?: TemplateCategory;
  overrideApplicationType?: TemplateApplicationType;
}): Promise<{
  blueprint: TemplateBlueprint;
  category: TemplateCategory;
  applicationType: TemplateApplicationType;
  compatibilityReport: CatalogPromotionCompatibilityReport;
  sourceEvidence: CatalogPromotionCandidateRecord['sourceEvidence'];
  validationResult: ReturnType<typeof validateCatalogPromotionBlueprint>;
}> {
  const { env, repository, evaluation, buildClassification } = params;
  const inferred = inferTemplateCategoryAndType(repository, evaluation);
  const category = params.overrideCategory || inferred.category;
  const applicationType = params.overrideApplicationType || inferred.applicationType;

  // Normalize entry module path safely
  let mainModule = 'src/index.ts';
  if (evaluation.buildManifest.entryModule) {
    try {
      mainModule = sanitizeModulePath(evaluation.buildManifest.entryModule);
    } catch {
      mainModule = 'src/index.ts';
    }
  }

  const compatDate =
    evaluation.checks.wrangler.compatibilityDate &&
    /^\d{4}-\d{2}-\d{2}$/.test(evaluation.checks.wrangler.compatibilityDate)
      ? evaluation.checks.wrangler.compatibilityDate
      : '2026-01-01';

  // Fetch bounded starter files from pinned commit SHA (never mutable branch), or clean fallback
  const sourceSnap = await fetchPinnedStarterFilesFromGithub(
    env,
    repository,
    evaluation.repositoryCommitSha,
    mainModule
  );

  // Parameterize Cloudflare bindings (strip hardcoded UUID/32-hex IDs)
  let strippedResourceIdsCount = 0;
  let strippedSecretsCount = sourceSnap.strippedSecretsCount;
  const resources: TemplateResourceDeclaration[] = [];
  const durableObjects: NonNullable<TemplateBlueprint['wrangler']['durableObjects']> = [];
  const serviceBindings: NonNullable<TemplateBlueprint['wrangler']['services']> = [];

  for (const b of evaluation.requiredBindings) {
    if (!b.supportedByClareos) continue;
    if (!VALID_IDENT_RE.test(b.bindingName || '')) continue;
    if (b.hasHardcodedId) strippedResourceIdsCount++;

    const slugSuffix = toSlug(b.bindingName).replace(/[^a-z0-9-]/g, '-');
    if (b.bindingType === 'durable_object_namespace') {
      const className = b.resourceName && VALID_IDENT_RE.test(b.resourceName) ? b.resourceName : 'DurableObject';
      resources.push({
        bindingName: b.bindingName,
        bindingType: 'durable_object_namespace',
        description: `Durable Object namespace from ${b.sourceFile}`,
        required: true,
        defaultNameTemplate: `{{slug}}-${slugSuffix}`,
        className,
      });
      durableObjects.push({
        name: b.bindingName,
        class_name: className,
      });
    } else if (b.bindingType === 'service') {
      const targetSvc = b.resourceName && !UUID_VALUE_RE.test(b.resourceName) ? b.resourceName : `{{slug}}-${slugSuffix}`;
      resources.push({
        bindingName: b.bindingName,
        bindingType: 'service',
        description: `Worker service binding from ${b.sourceFile}`,
        required: true,
        defaultNameTemplate: `{{slug}}-${slugSuffix}`,
        scriptName: targetSvc.includes('{{') ? undefined : targetSvc,
      });
      if (!targetSvc.includes('{{')) {
        serviceBindings.push({
          binding: b.bindingName,
          service: targetSvc,
        });
      }
    } else if (
      b.bindingType === 'd1' ||
      b.bindingType === 'kv_namespace' ||
      b.bindingType === 'r2_bucket' ||
      b.bindingType === 'queue'
    ) {
      resources.push({
        bindingName: b.bindingName,
        bindingType: b.bindingType,
        description: `${b.bindingType.toUpperCase()} resource binding (${b.sourceFile})`,
        required: true,
        defaultNameTemplate: `{{slug}}-${slugSuffix}`,
      });
    }
  }

  // Separate secret declarations (names only, zero values) from non-secret env vars
  const secretDeclarations: TemplateSecretDeclaration[] = [];
  const secretNameSet = new Set<string>();
  for (const sec of evaluation.secretDeclarations) {
    if (!VALID_IDENT_RE.test(sec.name || '') || secretNameSet.has(sec.name)) continue;
    secretNameSet.add(sec.name);
    secretDeclarations.push({
      name: sec.name,
      description: `Secret declared in ${sec.sourceFile} (${sec.classification.replace(/_/g, ' ')}). Supply value during app setup.`,
      required: sec.required,
    });
  }

  const envVars: TemplateEnvVarDefinition[] = [];
  const parameters: TemplateParameterDefinition[] = [];
  const seenEnvNames = new Set<string>();
  const seenParamKeys = new Set<string>();

  for (const ev of evaluation.environmentVariables) {
    if (!VALID_IDENT_RE.test(ev.name || '')) continue;
    const looksSensitive = ev.sensitiveHint || SENSITIVE_KEY_RE.test(ev.name);
    if (looksSensitive) {
      if (!secretNameSet.has(ev.name)) {
        secretNameSet.add(ev.name);
        secretDeclarations.push({
          name: ev.name,
          description: `Sensitive variable detected in ${ev.sourceFile}; supply value securely at deployment time.`,
          required: ev.required,
        });
      }
      if (ev.hasDefaultOrExample) strippedSecretsCount++;
      continue;
    }
    if (seenEnvNames.has(ev.name) || secretNameSet.has(ev.name)) continue;
    seenEnvNames.add(ev.name);

    const paramKey = `env_${toSlug(ev.name).replace(/-/g, '_')}`.slice(0, 48);
    let safeDefault = ev.hasDefaultOrExample ? '' : '';
    if (!seenParamKeys.has(paramKey) && /^[a-zA-Z_][a-zA-Z0-9_]*$/.test(paramKey)) {
      seenParamKeys.add(paramKey);
      parameters.push({
        key: paramKey,
        label: ev.name,
        description: `Environment variable (${ev.sourceFile})`,
        type: 'string',
        required: false,
        defaultValue: safeDefault,
      });
    }

    envVars.push({
      name: ev.name,
      description: `Non-secret variable from ${ev.sourceFile}`,
      required: ev.required,
      defaultValue: safeDefault,
      ...(seenParamKeys.has(paramKey) ? { parameterKey: paramKey } : {}),
    });
  }

  // Clean preservedUnknown keys
  const { cleaned: cleanedUnknown, strippedKeys } = sanitizePreservedUnknownForTemplate(
    evaluation.checks.wrangler.preservedUnknownSnapshot || {}
  );
  const strippedRoutesCount = strippedKeys.filter((k) => k === 'route' || k === 'routes').length;

  // Check compatibility flags & build config
  const compatFlags = (evaluation.checks.wrangler.compatibilityFlags || []).slice(0, 16);
  const buildCfg = evaluation.buildManifest.configuredBuildCommand
    ? { command: evaluation.buildManifest.configuredBuildCommand }
    : undefined;
  const assetsCfg = evaluation.buildManifest.staticAssetsDirectory
    ? { directory: evaluation.buildManifest.staticAssetsDirectory }
    : undefined;

  // Build transparent, secret-free setup instructions
  const instructionLines: string[] = [
    `Promoted from GitHub repository ${repository.repoFullName}${repository.subdirPath ? ` (subdirectory: ${repository.subdirPath})` : ''} at verified commit ${evaluation.repositoryCommitSha.slice(0, 12)}.`,
    `Build classification: ${buildClassification}.`,
  ];
  if (buildClassification === 'external_build_required') {
    instructionLines.push(
      `Requires external build step${evaluation.buildManifest.configuredBuildCommand ? ` ("${evaluation.buildManifest.configuredBuildCommand}")` : ''} before uploading bundled Worker artifact.`
    );
  }
  if (resources.length > 0) {
    instructionLines.push(
      `Cloudflare bindings required: ${resources.map((r) => `${r.bindingName} (${r.bindingType})`).join(', ')}.`
    );
  }
  if (secretDeclarations.length > 0) {
    instructionLines.push(
      `Required secrets (collect separately at app setup, never stored in template): ${secretDeclarations.map((s) => s.name).join(', ')}.`
    );
  }
  if (evaluation.externalServices.length > 0) {
    instructionLines.push(
      `External dependencies: ${evaluation.externalServices.map((e) => e.label).join(', ')}.`
    );
  }

  const blueprint: TemplateBlueprint = {
    category,
    applicationType,
    compatibility: {
      runtime: 'cloudflare-workers',
      framework: evaluation.buildManifest.frameworkDetected || 'Cloudflare Workers',
      minCompatibilityDate: compatDate,
      previewCompatible:
        buildClassification === 'clareos_module_ready' &&
        !evaluation.buildManifest.requiresExternalBuildRunner &&
        evaluation.deploymentTarget === 'cloudflare_workers',
      requiredCapabilities: resources.map((r) => r.bindingType),
      previewNotes: `Curator-verified commit ${evaluation.repositoryCommitSha.slice(0, 12)} (${evaluation.licenseFindings.spdxId || evaluation.licenseFindings.category}).`,
    },
    runtime: {
      mainModule,
      compatibilityDate: compatDate,
      compatibilityFlags: compatFlags,
      observabilityEnabled: true,
    },
    wrangler: {
      format:
        evaluation.checks.wrangler.parsedFormat === 'jsonc' ||
        String(evaluation.checks.wrangler.parsedFormat) === 'json'
          ? 'jsonc'
          : 'toml',
      ...(durableObjects.length > 0 ? { durableObjects } : {}),
      ...(serviceBindings.length > 0 ? { services: serviceBindings } : {}),
      ...(buildCfg ? { build: buildCfg } : {}),
      ...(assetsCfg ? { assets: assetsCfg } : {}),
      ...(Object.keys(cleanedUnknown).length > 0 ? { preservedUnknown: cleanedUnknown } : {}),
    },
    resources,
    envVars,
    secretDeclarations,
    routing: {
      // Never inherit hardcoded routes or zone IDs from upstream repositories
      mode: 'workers_dev',
      supportsWorkersDev: true,
    },
    deploymentSettings: {
      defaultEnvironment: 'production',
      deployMode: 'create-new',
      autoCreateInitialRevision: true,
    },
    gitReference: isSafeRepoFullName(repository.repoFullName)
      ? {
          repoFullName: repository.repoFullName,
          branch: repository.defaultBranch || 'main',
          ...(repository.subdirPath ? { subdir: repository.subdirPath } : {}),
        }
      : null,
    parameters,
    starterFiles: sourceSnap.starterFiles,
    setupInstructions: redactSecrets(instructionLines.join('\n')),
  };

  const validationResult = validateCatalogPromotionBlueprint({
    blueprint,
    evaluation,
    buildClassification,
    extraSecretErrors: sourceSnap.rawSecretErrors,
  });

  const secCounts = { critical: 0, high: 0, medium: 0, low: 0, info: 0 };
  for (const f of evaluation.securityFindings) {
    if (f.severity === 'critical') secCounts.critical++;
    else if (f.severity === 'warning') secCounts.medium++;
    else if (f.severity === 'info') secCounts.info++;
  }

  const compatibilityReport: CatalogPromotionCompatibilityReport = {
    deploymentTarget: evaluation.deploymentTarget,
    buildClassification,
    clareosEngineCompatible: buildClassification === 'clareos_module_ready',
    requiresExternalBuildRunner: buildClassification === 'external_build_required',
    isPreBuiltModuleDeployable: evaluation.buildManifest.isPreBuiltModuleDeployable,
    packageManager: evaluation.buildManifest.packageManager,
    configuredBuildCommand: evaluation.buildManifest.configuredBuildCommand,
    frameworkDetected: evaluation.buildManifest.frameworkDetected,
    supportedBindingsCount: resources.length,
    unsupportedServices: evaluation.supportedServices
      .filter((s) => s.detectedInRepo && !s.supportedByClareos)
      .map((s) => ({ service: s.service, label: s.label, notes: s.notes || '' })),
    externalDependencies: evaluation.externalServices,
    secretNamesRequired: secretDeclarations.map((s) => s.name),
    envVarsCount: envVars.length,
    starterFilesIncludedCount: sourceSnap.starterFiles.length,
    licenseCategory: evaluation.licenseFindings.category,
    licenseSpdx: evaluation.licenseFindings.spdxId,
    securityFindingsSummary: secCounts,
    sanitizationSummary: {
      strippedAccountIds:
        evaluation.checks.wrangler.hardcodedAccountId || strippedKeys.includes('account_id'),
      strippedZoneIds:
        evaluation.checks.wrangler.hardcodedZoneIds || strippedKeys.includes('zone_id'),
      strippedResourceIdsCount:
        strippedResourceIdsCount + (evaluation.checks.wrangler.hardcodedResourceIds?.length || 0),
      strippedSecretsCount,
      strippedRoutesCount:
        strippedRoutesCount +
        (evaluation.warningReasons.some((w) => /route|domain/i.test(w)) ? 1 : 0),
      preservedUnknownKeys: Object.keys(cleanedUnknown),
    },
  };

  return {
    blueprint,
    category,
    applicationType,
    compatibilityReport,
    sourceEvidence: {
      filesInspected:
        sourceSnap.filesInspected.length > 0
          ? sourceSnap.filesInspected
          : evaluation.checks.filesInspected,
      starterFilesIncluded: sourceSnap.starterFiles.map((f) => f.filePath),
      sourceFetchMode: sourceSnap.mode,
      warnings: sourceSnap.warnings,
    },
    validationResult,
  };
}

export function computePromotionVersionDiff(
  previousVersion: ApplicationTemplateVersionRecord,
  nextBlueprint: TemplateBlueprint,
  nextCommitSha: string
): CatalogPromotionVersionDiff {
  const prevBp = previousVersion.blueprint;
  const prevResMap = new Map(prevBp.resources.map((r) => [r.bindingName, r]));
  const nextResMap = new Map(nextBlueprint.resources.map((r) => [r.bindingName, r]));

  const resourcesAdded: string[] = [];
  const resourcesRemoved: string[] = [];
  const resourcesModified: string[] = [];

  for (const [name, nr] of nextResMap.entries()) {
    const pr = prevResMap.get(name);
    if (!pr) resourcesAdded.push(`${name} (${nr.bindingType})`);
    else if (pr.bindingType !== nr.bindingType || pr.defaultNameTemplate !== nr.defaultNameTemplate) {
      resourcesModified.push(`${name} (${nr.bindingType})`);
    }
  }
  for (const [name, pr] of prevResMap.entries()) {
    if (!nextResMap.has(name)) resourcesRemoved.push(`${name} (${pr.bindingType})`);
  }

  const prevEnvNames = new Set(prevBp.envVars.map((e) => e.name));
  const nextEnvNames = new Set(nextBlueprint.envVars.map((e) => e.name));
  const envVarsAdded = Array.from(nextEnvNames).filter((n) => !prevEnvNames.has(n));
  const envVarsRemoved = Array.from(prevEnvNames).filter((n) => !nextEnvNames.has(n));

  const prevSecretNames = new Set(prevBp.secretDeclarations.map((s) => s.name));
  const nextSecretNames = new Set(nextBlueprint.secretDeclarations.map((s) => s.name));
  const secretsAdded = Array.from(nextSecretNames).filter((n) => !prevSecretNames.has(n));
  const secretsRemoved = Array.from(prevSecretNames).filter((n) => !nextSecretNames.has(n));

  const prevFiles = new Map(prevBp.starterFiles.map((f) => [f.filePath, f.contentText]));
  const nextFiles = new Map(nextBlueprint.starterFiles.map((f) => [f.filePath, f.contentText]));
  const starterFilesAdded: string[] = [];
  const starterFilesRemoved: string[] = [];
  const starterFilesModified: string[] = [];

  for (const [p, content] of nextFiles.entries()) {
    if (!prevFiles.has(p)) starterFilesAdded.push(p);
    else if (prevFiles.get(p) !== content) starterFilesModified.push(p);
  }
  for (const p of prevFiles.keys()) {
    if (!nextFiles.has(p)) starterFilesRemoved.push(p);
  }

  const runtimeChanged = prevBp.runtime.mainModule !== nextBlueprint.runtime.mainModule;
  const compatibilityDateChanged =
    prevBp.runtime.compatibilityDate !== nextBlueprint.runtime.compatibilityDate;

  const summary: string[] = [];
  if (previousVersion.sourceCommitSha !== nextCommitSha) {
    summary.push(
      `Commit updated (${(previousVersion.sourceCommitSha || 'unknown').slice(0, 7)} → ${nextCommitSha.slice(0, 7)})`
    );
  }
  if (runtimeChanged) {
    summary.push(`Entry module changed (${prevBp.runtime.mainModule} → ${nextBlueprint.runtime.mainModule})`);
  }
  if (compatibilityDateChanged) {
    summary.push(
      `Compatibility date changed (${prevBp.runtime.compatibilityDate} → ${nextBlueprint.runtime.compatibilityDate})`
    );
  }
  if (resourcesAdded.length > 0) summary.push(`Resources added: ${resourcesAdded.join(', ')}`);
  if (resourcesRemoved.length > 0) summary.push(`Resources removed: ${resourcesRemoved.join(', ')}`);
  if (resourcesModified.length > 0) summary.push(`Resources updated: ${resourcesModified.join(', ')}`);
  if (secretsAdded.length > 0) summary.push(`Secrets added: ${secretsAdded.join(', ')}`);
  if (secretsRemoved.length > 0) summary.push(`Secrets removed: ${secretsRemoved.join(', ')}`);
  if (envVarsAdded.length > 0 || envVarsRemoved.length > 0) {
    summary.push(`Env vars changed (+${envVarsAdded.length}/-${envVarsRemoved.length})`);
  }
  if (summary.length === 0) {
    summary.push('Blueprint metadata or documentation refreshed with matching resource schema.');
  }

  return {
    previousTemplateId: previousVersion.templateId,
    previousVersionId: previousVersion.id,
    previousVersionNumber: previousVersion.versionNumber,
    previousCommitSha: previousVersion.sourceCommitSha || null,
    nextCommitSha,
    runtimeChanged,
    compatibilityDateChanged,
    previousCompatibilityDate: prevBp.runtime.compatibilityDate || null,
    nextCompatibilityDate: nextBlueprint.runtime.compatibilityDate,
    resourcesAdded,
    resourcesRemoved,
    resourcesModified,
    envVarsAdded,
    envVarsRemoved,
    secretsAdded,
    secretsRemoved,
    starterFilesAdded,
    starterFilesRemoved,
    starterFilesModified,
    summary,
  };
}

function buildPublicPromotionSummary(params: {
  repository: CatalogRepositorySummary;
  eligibility: CatalogPromotionEligibility;
  existingTemplate: ApplicationTemplateRecord | null;
  candidatesNewestFirst: CatalogPromotionCandidateRecord[];
}): CatalogPublicPromotionSummary {
  const { repository, eligibility, existingTemplate, candidatesNewestFirst } = params;
  const active =
    candidatesNewestFirst.find((c) =>
      ['candidate_created', 'validation_pending', 'validation_failed', 'ready_for_review', 'changes_requested'].includes(
        c.lifecycleStatus
      )
    ) || null;
  const latest = candidatesNewestFirst[0] || null;

  let effectiveStatus: CatalogPromotionLifecycleStatus = 'not_started';
  if (active) {
    effectiveStatus = active.lifecycleStatus;
  } else if (existingTemplate) {
    effectiveStatus = 'published';
  } else if (latest) {
    effectiveStatus = latest.lifecycleStatus;
  }

  const updateAvailableForNewCommit = Boolean(
    existingTemplate &&
      repository.latestCommitSha &&
      existingTemplate.latestSourceCommitSha &&
      existingTemplate.latestSourceCommitSha !== repository.latestCommitSha
  );

  return {
    effectiveStatus,
    eligibleForPromotion: eligibility.eligible,
    eligibilityBlockers: eligibility.blockers,
    activeCandidateId: active?.id || null,
    activeCandidateStatus: active?.lifecycleStatus || null,
    activeCandidateCommitSha: active?.sourceCommitSha || null,
    publishedTemplateId: existingTemplate?.id || null,
    publishedTemplateSlug: existingTemplate?.slug || null,
    publishedTemplateName: existingTemplate?.name || null,
    publishedVersionNumber: existingTemplate?.latestVersionNumber ?? null,
    publishedCommitSha: existingTemplate?.latestSourceCommitSha || null,
    publishedAt: latest?.publishedAt || existingTemplate?.updatedAt || null,
    updateAvailableForNewCommit,
    buildClassification:
      existingTemplate?.buildClassification || active?.buildClassification || eligibility.buildClassification,
    publicReviewSummary:
      (active?.publicReviewSummary || latest?.publicReviewSummary || null)
        ? redactSecrets(active?.publicReviewSummary || latest?.publicReviewSummary || '')
        : null,
    staleReason: latest?.lifecycleStatus === 'stale' ? latest.staleReason : null,
  };
}

export async function getPublicPromotionSummaryForRepo(
  env: WorkerEnv,
  repositoryId: string
): Promise<{
  repositoryId: string;
  promotionSummary: CatalogPublicPromotionSummary;
  eligibility: CatalogPromotionEligibility;
}> {
  await invalidateStalePromotionCandidatesForRepo(env, repositoryId);
  const state = await evaluateTemplatePromotionEligibility(env, repositoryId);
  const candRows = await env.DB.prepare(
    `SELECT * FROM catalog_template_promotion_candidates
     WHERE catalog_repository_id = ?
     ORDER BY created_at DESC, rowid DESC
     LIMIT 10`
  )
    .bind(repositoryId)
    .all<PromotionCandidateRow>();

  const candidates = candRows.results.map(mapCandidateRow);
  const promotionSummary = buildPublicPromotionSummary({
    repository: state.repository,
    eligibility: state.eligibility,
    existingTemplate: state.existingTemplate,
    candidatesNewestFirst: candidates,
  });

  return {
    repositoryId,
    promotionSummary,
    eligibility: state.eligibility,
  };
}

export async function attachPromotionSummariesToRepos(
  env: WorkerEnv,
  repos: CatalogRepositorySummary[]
): Promise<CatalogRepositorySummary[]> {
  if (repos.length === 0) return repos;
  const repoIds = repos.map((r) => r.id);
  const placeholders = repoIds.map(() => '?').join(', ');

  const [candRes, tplRes] = await Promise.all([
    env.DB.prepare(
      `SELECT * FROM catalog_template_promotion_candidates
       WHERE catalog_repository_id IN (${placeholders})
       ORDER BY created_at DESC, rowid DESC`
    )
      .bind(...repoIds)
      .all<PromotionCandidateRow>(),
    env.DB.prepare(
      `SELECT * FROM application_templates
       WHERE source_type = 'platform_catalog'
         AND catalog_repository_id IN (${placeholders})`
    )
      .bind(...repoIds)
      .all<Record<string, unknown>>(),
  ]);

  const candsByRepo = new Map<string, CatalogPromotionCandidateRecord[]>();
  for (const row of candRes.results) {
    const list = candsByRepo.get(row.catalog_repository_id) || [];
    list.push(mapCandidateRow(row));
    candsByRepo.set(row.catalog_repository_id, list);
  }

  const tplByRepo = new Map<string, ApplicationTemplateRecord>();
  for (const row of tplRes.results) {
    if (row.catalog_repository_id) {
      tplByRepo.set(String(row.catalog_repository_id), mapTemplateRow(row, null));
    }
  }

  return repos.map((repo) => {
    const existingTemplate = tplByRepo.get(repo.id) || null;
    const candidates = candsByRepo.get(repo.id) || [];
    const buildClass = classifyPromotionBuild(repo.latestEvaluation);
    const verified = Boolean(repo.verificationSummary?.isCurrentCommitVerified);
    const eligible = Boolean(
      verified &&
        !repo.archived &&
        !repo.disabled &&
        repo.latestEvaluation?.evaluationStatus === 'completed' &&
        !repo.commitStale &&
        !INELIGIBLE_PROMOTION_CLASSIFICATIONS.has(repo.suggestedClassification || '') &&
        buildClass !== 'unsupported_runtime' &&
        buildClass !== 'manual_migration_required'
    );
    const lightweightEligibility: CatalogPromotionEligibility = {
      eligible,
      blockers: [],
      warnings: [],
      targetCommitSha: repo.latestCommitSha,
      targetEvaluationRunId: repo.latestEvaluation?.id || null,
      targetVerificationId: null,
      buildClassification: buildClass,
      existingTemplateId: existingTemplate?.id || null,
      existingTemplateVersionNumber: existingTemplate?.latestVersionNumber ?? null,
      promotionMode: existingTemplate ? 'new_version' : 'create_new',
      checks: {
        hasCurrentApproval: verified,
        commitMatchesLatest: !repo.commitStale,
        evaluationCompletedAndCurrent:
          repo.latestEvaluation?.evaluationStatus === 'completed' && !repo.commitStale,
        noNewerEvaluationSupersedes: !repo.commitStale,
        phaseCEligibilityValid: verified,
        repoAndClassificationAllowed:
          !repo.archived &&
          !repo.disabled &&
          !INELIGIBLE_PROMOTION_CLASSIFICATIONS.has(repo.suggestedClassification || ''),
        noCriticalFindingsOrBlockingRisks: !(repo.latestEvaluation?.securityFindings || []).some(
          (f) => f.severity === 'critical'
        ),
        licenseEligible: true,
        evidenceComplete: !(repo.latestEvaluation?.checks?.treeTruncated ?? false),
        blueprintConvertible:
          buildClass === 'clareos_module_ready' || buildClass === 'external_build_required',
      },
    };

    return {
      ...repo,
      promotionSummary: buildPublicPromotionSummary({
        repository: repo,
        eligibility: lightweightEligibility,
        existingTemplate,
        candidatesNewestFirst: candidates,
      }),
    };
  });
}

export interface CreatePromotionCandidateInput {
  templateName?: string;
  templateSlug?: string;
  templateDescription?: string;
  category?: TemplateCategory;
  applicationType?: TemplateApplicationType;
  changelog?: string;
  publicReviewSummary?: string;
}

export async function createPromotionCandidate(
  env: WorkerEnv,
  auth: AuthContext,
  repositoryId: string,
  input: CreatePromotionCandidateInput = {}
): Promise<{
  candidate: CatalogPromotionCandidateRecord;
  promotionSummary: CatalogPublicPromotionSummary;
}> {
  await invalidateStalePromotionCandidatesForRepo(env, repositoryId);
  const state = await evaluateTemplatePromotionEligibility(env, repositoryId);

  if (!state.eligibility.eligible || !state.latestEvaluation || !state.targetVerificationRow) {
    throw new CatalogPromotionError(
      `Repository is not eligible for template promotion: ${state.eligibility.blockers.join(' ')}`,
      409,
      { code: 'PROMOTION_INELIGIBLE', blockers: state.eligibility.blockers }
    );
  }

  const commitSha = state.repository.latestCommitSha!;
  if (
    state.existingTemplate &&
    state.existingTemplate.latestSourceCommitSha === commitSha &&
    state.existingTemplate.latestVerificationId === state.targetVerificationRow.id
  ) {
    throw new CatalogPromotionError(
      `Platform catalog template "${state.existingTemplate.name}" is already published for verified commit ${commitSha.slice(0, 7)}.`,
      409,
      { code: 'ALREADY_PUBLISHED' }
    );
  }

  const existingActive = await env.DB.prepare(
    `SELECT id, lifecycle_status FROM catalog_template_promotion_candidates
     WHERE catalog_repository_id = ? AND source_commit_sha = ?
       AND lifecycle_status IN ('candidate_created', 'validation_pending', 'validation_failed', 'ready_for_review', 'changes_requested')
     LIMIT 1`
  )
    .bind(repositoryId, commitSha)
    .first<{ id: string; lifecycle_status: string }>();

  if (existingActive) {
    throw new CatalogPromotionError(
      `An active promotion candidate (${existingActive.id}, status "${existingActive.lifecycle_status}") already exists for commit ${commitSha.slice(0, 7)}. Revalidate or withdraw it instead.`,
      409,
      { code: 'ACTIVE_CANDIDATE_EXISTS' }
    );
  }

  const built = await buildCatalogTemplateBlueprintFromEvidence({
    env,
    repository: state.repository,
    evaluation: state.latestEvaluation,
    buildClassification: state.eligibility.buildClassification,
    overrideCategory: input.category,
    overrideApplicationType: input.applicationType,
  });

  const defaultName = state.repository.subdirPath
    ? `${state.repository.repoName} (${state.repository.subdirPath.split('/').pop()})`
    : state.repository.repoName;
  const templateName = redactSecrets(
    (input.templateName || state.existingTemplate?.name || defaultName).trim()
  ).slice(0, 100);
  if (templateName.length < 2) {
    throw new CatalogPromotionError('Template name must be at least 2 characters.', 400);
  }

  const templateSlug = toSlug(
    input.templateSlug?.trim() ||
      state.existingTemplate?.slug ||
      (state.repository.subdirPath
        ? `${state.repository.repoName}-${state.repository.subdirPath}`
        : state.repository.repoName)
  );
  const templateDescription = redactSecrets(
    (
      input.templateDescription ??
      state.existingTemplate?.description ??
      state.repository.description ??
      `${state.repository.repoFullName} verified Cloudflare template`
    ).trim()
  ).slice(0, 1000);

  const changelog = redactSecrets(
    (
      input.changelog ||
      (state.eligibility.promotionMode === 'new_version'
        ? `Update to curator-verified commit ${commitSha.slice(0, 7)}`
        : `Initial platform catalog promotion from ${state.repository.repoFullName} @ ${commitSha.slice(0, 7)}`)
    ).trim()
  ).slice(0, 1000);

  const publicReviewSummary = redactSecrets(
    (input.publicReviewSummary || state.verificationSummary.publicSummary || '').trim()
  ).slice(0, 2000);

  const versionDiff =
    state.eligibility.promotionMode === 'new_version' && state.existingLatestVersion
      ? computePromotionVersionDiff(state.existingLatestVersion, built.blueprint, commitSha)
      : null;

  const candidateId = generateUuid();
  const now = new Date().toISOString();
  const finalStatus: CatalogPromotionCandidateStatus = built.validationResult.valid
    ? 'ready_for_review'
    : 'validation_failed';

  const actorSnapshot = JSON.stringify({
    userId: auth.userId,
    fullName: auth.fullName || 'Platform Curator',
  });

  try {
    await env.DB.batch([
      env.DB.prepare(
        `INSERT INTO catalog_template_promotion_candidates (
           id, catalog_repository_id, repo_full_name, subdir_path,
           source_commit_sha, evaluation_run_id, verification_id,
           promotion_mode, target_template_id, parent_version_id,
           lifecycle_status, template_name, template_slug, template_description,
           category, application_type, changelog, blueprint_json,
           validation_result_json, build_classification, compatibility_report_json,
           source_evidence_json, version_diff_json, policy_version, validator_version,
           created_by, created_by_snapshot_json, review_notes, public_review_summary,
           created_at, updated_at
         ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, '', ?, ?, ?)`
      ).bind(
        candidateId,
        repositoryId,
        state.repository.repoFullName,
        state.repository.subdirPath || '',
        commitSha,
        state.latestEvaluation.id,
        state.targetVerificationRow.id,
        state.eligibility.promotionMode,
        state.existingTemplate?.id || null,
        state.existingLatestVersion?.id || null,
        finalStatus,
        templateName,
        templateSlug,
        templateDescription,
        built.category,
        built.applicationType,
        changelog,
        JSON.stringify(built.blueprint),
        JSON.stringify(built.validationResult),
        state.eligibility.buildClassification,
        JSON.stringify(built.compatibilityReport),
        JSON.stringify(built.sourceEvidence),
        versionDiff ? JSON.stringify(versionDiff) : null,
        PROMOTION_POLICY_VERSION,
        PROMOTION_VALIDATOR_VERSION,
        auth.userId,
        actorSnapshot,
        publicReviewSummary,
        now,
        now
      ),
      env.DB.prepare(
        `INSERT INTO catalog_template_promotion_events (
           id, candidate_id, catalog_repository_id, event_type,
           from_status, to_status, actor_user_id, actor_snapshot_json,
           summary, details_json, created_at
         ) VALUES (?, ?, ?, 'candidate_created', 'not_started', 'candidate_created', ?, ?, ?, ?, ?)`
      ).bind(
        generateUuid(),
        candidateId,
        repositoryId,
        auth.userId,
        actorSnapshot,
        `Created ${state.eligibility.promotionMode} promotion candidate at commit ${commitSha.slice(0, 7)}.`,
        JSON.stringify({
          promotionMode: state.eligibility.promotionMode,
          buildClassification: state.eligibility.buildClassification,
          sourceFetchMode: built.sourceEvidence.sourceFetchMode,
        }),
        now
      ),
      env.DB.prepare(
        `INSERT INTO catalog_template_promotion_events (
           id, candidate_id, catalog_repository_id, event_type,
           from_status, to_status, actor_user_id, actor_snapshot_json,
           summary, details_json, created_at
         ) VALUES (?, ?, ?, 'validation_pending', 'candidate_created', 'validation_pending', ?, ?, ?, ?, ?)`
      ).bind(
        generateUuid(),
        candidateId,
        repositoryId,
        auth.userId,
        actorSnapshot,
        `Started static safety and blueprint schema validation (${PROMOTION_VALIDATOR_VERSION}).`,
        JSON.stringify({ validatorVersion: PROMOTION_VALIDATOR_VERSION }),
        now
      ),
      env.DB.prepare(
        `INSERT INTO catalog_template_promotion_events (
           id, candidate_id, catalog_repository_id, event_type,
           from_status, to_status, actor_user_id, actor_snapshot_json,
           summary, details_json, created_at
         ) VALUES (?, ?, ?, 'candidate_validated', 'validation_pending', ?, ?, ?, ?, ?, ?)`
      ).bind(
        generateUuid(),
        candidateId,
        repositoryId,
        finalStatus,
        auth.userId,
        actorSnapshot,
        `Static blueprint validation ${built.validationResult.valid ? 'passed (ready for human curator review)' : 'failed'}.`,
        JSON.stringify({
          validationValid: built.validationResult.valid,
          errorsCount: built.validationResult.errors.length,
        }),
        now
      ),
    ]);
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    const conflict = classifyPromotionDbError(msg);
    throw new CatalogPromotionError(redactSecrets(msg || 'Failed to create promotion candidate.'), 409, {
      code: conflict,
    });
  }

  const createdRow = await env.DB.prepare(
    `SELECT * FROM catalog_template_promotion_candidates WHERE id = ?`
  )
    .bind(candidateId)
    .first<PromotionCandidateRow>();
  if (!createdRow) {
    throw new CatalogPromotionError('Promotion candidate could not be loaded after creation.', 409);
  }

  const candidate = mapCandidateRow(createdRow);
  const publicRes = await getPublicPromotionSummaryForRepo(env, repositoryId);

  return {
    candidate,
    promotionSummary: publicRes.promotionSummary,
  };
}

function classifyPromotionDbError(message: string): string {
  const lower = message.toLowerCase();
  if (lower.includes('archived')) return 'TARGET_TEMPLATE_ARCHIVED';
  if (
    lower.includes('commit changed') ||
    lower.includes('revoked') ||
    lower.includes('superseded') ||
    lower.includes('stale')
  ) {
    return 'CANDIDATE_STALE';
  }
  if (lower.includes('idx_catalog_promo_active_unique')) return 'ACTIVE_CANDIDATE_EXISTS';
  if (lower.includes('idx_catalog_promo_published_unique') || lower.includes('already exists')) {
    return 'ALREADY_PUBLISHED';
  }
  if (lower.includes('ready_for_review') || lower.includes('terminal')) return 'STATE_CONFLICT';
  return 'PUBLISH_CONFLICT';
}

export async function revalidatePromotionCandidate(
  env: WorkerEnv,
  auth: AuthContext,
  candidateId: string,
  input: CreatePromotionCandidateInput = {}
): Promise<{
  candidate: CatalogPromotionCandidateRecord;
  promotionSummary: CatalogPublicPromotionSummary;
}> {
  const existingRow = await env.DB.prepare(
    `SELECT * FROM catalog_template_promotion_candidates WHERE id = ?`
  )
    .bind(candidateId)
    .first<PromotionCandidateRow>();

  if (!existingRow) {
    throw new CatalogPromotionError('Promotion candidate not found.', 404);
  }

  if (['published', 'rejected', 'withdrawn', 'stale'].includes(existingRow.lifecycle_status)) {
    throw new CatalogPromotionError(
      `Cannot revalidate a candidate in terminal state "${existingRow.lifecycle_status}". Create a new candidate instead.`,
      409,
      { code: 'TERMINAL_CANDIDATE' }
    );
  }

  const invalidated = await invalidateStalePromotionCandidatesForRepo(
    env,
    existingRow.catalog_repository_id
  );
  if (invalidated > 0) {
    const refreshed = await env.DB.prepare(
      `SELECT stale_reason, lifecycle_status FROM catalog_template_promotion_candidates WHERE id = ?`
    )
      .bind(candidateId)
      .first<{ stale_reason: string | null; lifecycle_status: string }>();
    if (refreshed?.lifecycle_status === 'stale') {
      throw new CatalogPromotionError(
        refreshed.stale_reason || 'Promotion candidate became stale due to repository or verification changes.',
        409,
        { code: 'CANDIDATE_STALE' }
      );
    }
  }

  const state = await evaluateTemplatePromotionEligibility(env, existingRow.catalog_repository_id);
  if (
    !state.eligibility.eligible ||
    !state.latestEvaluation ||
    !state.targetVerificationRow ||
    state.latestEvaluation.id !== existingRow.evaluation_run_id ||
    state.targetVerificationRow.id !== existingRow.verification_id
  ) {
    throw new CatalogPromotionError(
      `Candidate eligibility check failed: ${state.eligibility.blockers.join(' ')}`,
      409,
      { code: 'PROMOTION_INELIGIBLE', blockers: state.eligibility.blockers }
    );
  }

  const built = await buildCatalogTemplateBlueprintFromEvidence({
    env,
    repository: state.repository,
    evaluation: state.latestEvaluation,
    buildClassification: state.eligibility.buildClassification,
    overrideCategory: input.category || existingRow.category,
    overrideApplicationType: input.applicationType || existingRow.application_type,
  });

  const nextStatus: CatalogPromotionCandidateStatus = built.validationResult.valid
    ? 'ready_for_review'
    : 'validation_failed';
  const nextName = redactSecrets((input.templateName ?? existingRow.template_name).trim()).slice(0, 100);
  const nextSlug = toSlug(input.templateSlug?.trim() || existingRow.template_slug);
  const nextDesc = redactSecrets((input.templateDescription ?? existingRow.template_description).trim()).slice(0, 1000);
  const nextChangelog = redactSecrets((input.changelog ?? existingRow.changelog).trim()).slice(0, 1000);
  const nextSummary = redactSecrets(
    (input.publicReviewSummary ?? existingRow.public_review_summary).trim()
  ).slice(0, 2000);
  const nextDiff =
    existingRow.promotion_mode === 'new_version' && state.existingLatestVersion
      ? computePromotionVersionDiff(
          state.existingLatestVersion,
          built.blueprint,
          existingRow.source_commit_sha
        )
      : null;

  const now = new Date().toISOString();
  const actorSnapshot = JSON.stringify({
    userId: auth.userId,
    fullName: auth.fullName || 'Platform Curator',
  });

  try {
    const batchResults = await env.DB.batch([
      env.DB.prepare(
        `UPDATE catalog_template_promotion_candidates
         SET lifecycle_status = ?,
             template_name = ?,
             template_slug = ?,
             template_description = ?,
             category = ?,
             application_type = ?,
             changelog = ?,
             blueprint_json = ?,
             validation_result_json = ?,
             build_classification = ?,
             compatibility_report_json = ?,
             source_evidence_json = ?,
             version_diff_json = ?,
             validator_version = ?,
             public_review_summary = ?,
             updated_at = ?
         WHERE id = ?
           AND lifecycle_status IN ('candidate_created', 'validation_pending', 'validation_failed', 'ready_for_review', 'changes_requested')`
      ).bind(
        nextStatus,
        nextName,
        nextSlug,
        nextDesc,
        built.category,
        built.applicationType,
        nextChangelog,
        JSON.stringify(built.blueprint),
        JSON.stringify(built.validationResult),
        state.eligibility.buildClassification,
        JSON.stringify(built.compatibilityReport),
        JSON.stringify(built.sourceEvidence),
        nextDiff ? JSON.stringify(nextDiff) : null,
        PROMOTION_VALIDATOR_VERSION,
        nextSummary,
        now,
        candidateId
      ),
      env.DB.prepare(
        `INSERT INTO catalog_template_promotion_events (
           id, candidate_id, catalog_repository_id, event_type,
           from_status, to_status, actor_user_id, actor_snapshot_json,
           summary, details_json, created_at
         ) VALUES (?, ?, ?, 'candidate_revalidated', ?, ?, ?, ?, ?, ?, ?)`
      ).bind(
        generateUuid(),
        candidateId,
        existingRow.catalog_repository_id,
        existingRow.lifecycle_status,
        nextStatus,
        auth.userId,
        actorSnapshot,
        `Revalidated blueprint statically (${built.validationResult.valid ? 'passed' : 'failed'}).`,
        JSON.stringify({
          validationValid: built.validationResult.valid,
          errorsCount: built.validationResult.errors.length,
        }),
        now
      ),
    ]);
    if (Number((batchResults[0] as { meta?: { changes?: number } } | undefined)?.meta?.changes ?? 0) !== 1) {
      throw new CatalogPromotionError(
        'Promotion candidate transitioned concurrently during revalidation. Reload candidate details.',
        409,
        { code: 'STATE_CONFLICT' }
      );
    }
  } catch (err) {
    if (err instanceof CatalogPromotionError) throw err;
    const msg = err instanceof Error ? err.message : String(err);
    throw new CatalogPromotionError(redactSecrets(msg || 'Failed to revalidate candidate.'), 409, {
      code: classifyPromotionDbError(msg),
    });
  }

  const updated = await env.DB.prepare(
    `SELECT * FROM catalog_template_promotion_candidates WHERE id = ?`
  )
    .bind(candidateId)
    .first<PromotionCandidateRow>();
  const publicRes = await getPublicPromotionSummaryForRepo(env, existingRow.catalog_repository_id);
  return {
    candidate: mapCandidateRow(updated!),
    promotionSummary: publicRes.promotionSummary,
  };
}

export interface SubmitPromotionReviewInput {
  action: 'publish' | 'request_changes' | 'reject' | 'withdraw';
  publicReviewSummary?: string;
  reviewNotes?: string;
  reason?: string;
  idempotencyKey?: string;
}

async function buildPublishedReviewResponse(
  env: WorkerEnv,
  candidateRow: PromotionCandidateRow,
  idempotentReplay = false
): Promise<{
  candidate: CatalogPromotionCandidateRecord;
  template: ApplicationTemplateRecord | null;
  version: ApplicationTemplateVersionRecord | null;
  promotionSummary: CatalogPublicPromotionSummary;
  idempotentReplay?: boolean;
}> {
  const [tplRow, verRow, publicRes] = await Promise.all([
    candidateRow.published_template_id
      ? env.DB.prepare(`SELECT * FROM application_templates WHERE id = ?`)
          .bind(candidateRow.published_template_id)
          .first<Record<string, unknown>>()
      : Promise.resolve(null),
    candidateRow.published_template_version_id
      ? env.DB.prepare(`SELECT * FROM application_template_versions WHERE id = ?`)
          .bind(candidateRow.published_template_version_id)
          .first<Record<string, unknown>>()
      : Promise.resolve(null),
    getPublicPromotionSummaryForRepo(env, candidateRow.catalog_repository_id),
  ]);

  const version = verRow ? mapTemplateVersionRow(verRow) : null;
  const template = tplRow ? mapTemplateRow(tplRow, version) : null;

  return {
    candidate: mapCandidateRow(candidateRow),
    template,
    version,
    promotionSummary: publicRes.promotionSummary,
    ...(idempotentReplay ? { idempotentReplay: true } : {}),
  };
}

export async function submitPromotionReviewAction(
  env: WorkerEnv,
  auth: AuthContext,
  candidateId: string,
  input: SubmitPromotionReviewInput
): Promise<{
  candidate: CatalogPromotionCandidateRecord;
  template: ApplicationTemplateRecord | null;
  version: ApplicationTemplateVersionRecord | null;
  promotionSummary: CatalogPublicPromotionSummary;
  idempotentReplay?: boolean;
}> {
  const existingRow = await env.DB.prepare(
    `SELECT * FROM catalog_template_promotion_candidates WHERE id = ?`
  )
    .bind(candidateId)
    .first<PromotionCandidateRow>();

  if (!existingRow) {
    throw new CatalogPromotionError('Promotion candidate not found.', 404);
  }

  const cleanIdempotencyKey = input.idempotencyKey?.trim() || null;

  if (existingRow.lifecycle_status === 'published') {
    if (
      input.action === 'publish' &&
      cleanIdempotencyKey &&
      existingRow.publish_idempotency_key &&
      existingRow.publish_idempotency_key === cleanIdempotencyKey
    ) {
      return buildPublishedReviewResponse(env, existingRow, true);
    }
    throw new CatalogPromotionError(
      input.action === 'publish'
        ? `Promotion candidate "${existingRow.id}" has already been published (v${existingRow.published_version_number ?? 1}).`
        : `Promotion candidate is already in terminal state "${existingRow.lifecycle_status}".`,
      409,
      { code: input.action === 'publish' ? 'ALREADY_PUBLISHED' : 'TERMINAL_CANDIDATE' }
    );
  }

  if (['rejected', 'withdrawn', 'stale'].includes(existingRow.lifecycle_status)) {
    throw new CatalogPromotionError(
      `Promotion candidate is already in terminal state "${existingRow.lifecycle_status}".`,
      409,
      { code: existingRow.lifecycle_status === 'stale' ? 'CANDIDATE_STALE' : 'TERMINAL_CANDIDATE' }
    );
  }

  const now = new Date().toISOString();
  const actorSnapshot = JSON.stringify({
    userId: auth.userId,
    fullName: auth.fullName || 'Platform Curator',
  });
  const cleanNotes = redactSecrets((input.reviewNotes ?? existingRow.review_notes ?? '').trim()).slice(0, 4000);
  const cleanSummary = redactSecrets(
    (input.publicReviewSummary ?? existingRow.public_review_summary ?? '').trim()
  ).slice(0, 2000);
  const cleanReason = input.reason ? redactSecrets(input.reason.trim()).slice(0, 1000) : null;

  if (input.action === 'request_changes' || input.action === 'reject' || input.action === 'withdraw') {
    if ((input.action === 'request_changes' || input.action === 'reject') && (!cleanReason || cleanReason.length < 8)) {
      throw new CatalogPromotionError(
        `A decision reason of at least 8 characters is required to ${input.action === 'reject' ? 'reject' : 'request changes on'} a promotion candidate.`,
        400
      );
    }

    const nextStatus: CatalogPromotionCandidateStatus =
      input.action === 'request_changes'
        ? 'changes_requested'
        : input.action === 'reject'
          ? 'rejected'
          : 'withdrawn';

    try {
      const batchResults = await env.DB.batch([
        env.DB.prepare(
          `UPDATE catalog_template_promotion_candidates
           SET lifecycle_status = ?,
               reviewed_by = ?,
               reviewed_by_snapshot_json = ?,
               review_notes = ?,
               public_review_summary = ?,
               decision_reason = ?,
               updated_at = ?
           WHERE id = ?
             AND lifecycle_status IN ('candidate_created', 'validation_pending', 'validation_failed', 'ready_for_review', 'changes_requested')`
        ).bind(
          nextStatus,
          auth.userId,
          actorSnapshot,
          cleanNotes,
          cleanSummary,
          cleanReason || (input.action === 'withdraw' ? 'Withdrawn by curator' : null),
          now,
          candidateId
        ),
        env.DB.prepare(
          `INSERT INTO catalog_template_promotion_events (
             id, candidate_id, catalog_repository_id, event_type,
             from_status, to_status, actor_user_id, actor_snapshot_json,
             summary, details_json, created_at
           ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
        ).bind(
          generateUuid(),
          candidateId,
          existingRow.catalog_repository_id,
          `candidate_${nextStatus}`,
          existingRow.lifecycle_status,
          nextStatus,
          auth.userId,
          actorSnapshot,
          cleanReason || `Candidate transitioned to ${nextStatus}.`,
          JSON.stringify({ action: input.action }),
          now
        ),
      ]);

      if (Number((batchResults[0] as { meta?: { changes?: number } } | undefined)?.meta?.changes ?? 0) !== 1) {
        throw new CatalogPromotionError(
          'Promotion candidate transitioned concurrently and could not be updated.',
          409,
          { code: 'STATE_CONFLICT' }
        );
      }
    } catch (err) {
      if (err instanceof CatalogPromotionError) throw err;
      const msg = err instanceof Error ? err.message : String(err);
      throw new CatalogPromotionError(
        redactSecrets(msg || 'Promotion review state transition conflicted.'),
        409,
        { code: classifyPromotionDbError(msg) }
      );
    }

    const updated = await env.DB.prepare(
      `SELECT * FROM catalog_template_promotion_candidates WHERE id = ?`
    )
      .bind(candidateId)
      .first<PromotionCandidateRow>();
    const publicRes = await getPublicPromotionSummaryForRepo(env, existingRow.catalog_repository_id);
    return {
      candidate: mapCandidateRow(updated!),
      template: null,
      version: null,
      promotionSummary: publicRes.promotionSummary,
    };
  }

  // PUBLISH WORKFLOW — strict re-verification of all invariants right before publishing
  const invalidated = await invalidateStalePromotionCandidatesForRepo(
    env,
    existingRow.catalog_repository_id
  );
  if (invalidated > 0) {
    const refreshed = await env.DB.prepare(
      `SELECT stale_reason, lifecycle_status FROM catalog_template_promotion_candidates WHERE id = ?`
    )
      .bind(candidateId)
      .first<{ stale_reason: string | null; lifecycle_status: string }>();
    if (refreshed?.lifecycle_status === 'stale') {
      throw new CatalogPromotionError(
        refreshed.stale_reason || 'Promotion candidate became stale before publication.',
        409,
        { code: 'CANDIDATE_STALE' }
      );
    }
  }

  if (existingRow.lifecycle_status !== 'ready_for_review') {
    throw new CatalogPromotionError(
      `Promotion candidate cannot be published from "${existingRow.lifecycle_status}" state. Revalidate first so it reaches "ready_for_review".`,
      409,
      { code: 'INVALID_PROMOTION_STATE' }
    );
  }

  const state = await evaluateTemplatePromotionEligibility(env, existingRow.catalog_repository_id);
  if (
    !state.eligibility.eligible ||
    !state.latestEvaluation ||
    !state.targetVerificationRow ||
    state.latestEvaluation.id !== existingRow.evaluation_run_id ||
    state.targetVerificationRow.id !== existingRow.verification_id ||
    state.repository.latestCommitSha !== existingRow.source_commit_sha ||
    state.repository.repoFullName !== existingRow.repo_full_name ||
    (state.repository.subdirPath || '') !== (existingRow.subdir_path || '')
  ) {
    // Mark candidate stale immediately since upstream eligibility no longer holds
    await env.DB.prepare(
      `UPDATE catalog_template_promotion_candidates
       SET lifecycle_status = 'stale',
           stale_reason = ?,
           updated_at = ?
       WHERE id = ? AND lifecycle_status = 'ready_for_review'`
    )
      .bind(
        redactSecrets(
          state.eligibility.blockers.join(' ') || 'Eligibility changed before publication.'
        ).slice(0, 1000),
        now,
        candidateId
      )
      .run()
      .catch(() => undefined);

    throw new CatalogPromotionError(
      `Publication blocked: ${state.eligibility.blockers.join(' ') || 'Eligibility invariants no longer hold.'}`,
      409,
      { code: 'PROMOTION_INELIGIBLE', blockers: state.eligibility.blockers }
    );
  }

  const parsedCandidate = mapCandidateRow(existingRow);
  const revalidation = validateCatalogPromotionBlueprint({
    blueprint: parsedCandidate.blueprint,
    evaluation: state.latestEvaluation,
    buildClassification: existingRow.build_classification,
  });
  if (!revalidation.valid) {
    throw new CatalogPromotionError(
      `Blueprint validation failed at publish time: ${revalidation.promotionBlockers.join(' ')}`,
      400,
      { code: 'BLUEPRINT_INVALID', blockers: revalidation.promotionBlockers }
    );
  }

  const blueprintJson = JSON.stringify(parsedCandidate.blueprint);
  const checksum = sha256Hex(blueprintJson);
  const compatReqJson = JSON.stringify(parsedCandidate.blueprint.compatibility);
  const validationJson = JSON.stringify(revalidation);
  const extDepsJson = JSON.stringify(state.latestEvaluation.externalServices || []);

  // Partial-failure recovery detection: inspect live candidate status and whether an interrupted/non-atomic
  // earlier attempt already committed template and/or version rows linked specifically to this candidateId.
  const [liveCandidateRow, partialVersionRow, partialTemplateRow] = await Promise.all([
    env.DB.prepare(
      `SELECT * FROM catalog_template_promotion_candidates WHERE id = ?`
    )
      .bind(candidateId)
      .first<PromotionCandidateRow>(),
    env.DB.prepare(
      `SELECT id, template_id, version_number, checksum_sha256
       FROM application_template_versions
       WHERE promotion_candidate_id = ?
       ORDER BY version_number DESC
       LIMIT 1`
    )
      .bind(candidateId)
      .first<{
        id: string;
        template_id: string;
        version_number: number;
        checksum_sha256: string;
      }>(),
    env.DB.prepare(
      `SELECT id, status, latest_version_id, latest_version_number, promotion_candidate_id
       FROM application_templates
       WHERE promotion_candidate_id = ?
       LIMIT 1`
    )
      .bind(candidateId)
      .first<{
        id: string;
        status: string;
        latest_version_id: string | null;
        latest_version_number: number;
        promotion_candidate_id: string | null;
      }>(),
  ]);

  if (liveCandidateRow?.lifecycle_status === 'published') {
    if (
      cleanIdempotencyKey &&
      liveCandidateRow.publish_idempotency_key &&
      liveCandidateRow.publish_idempotency_key === cleanIdempotencyKey
    ) {
      return buildPublishedReviewResponse(env, liveCandidateRow, true);
    }
    throw new CatalogPromotionError(
      `Promotion candidate "${existingRow.id}" has already been published (v${liveCandidateRow.published_version_number ?? 1}).`,
      409,
      { code: 'ALREADY_PUBLISHED' }
    );
  }

  let publishedTemplateId = '';
  let publishedVersionId = '';
  let publishedVersionNumber = 1;
  const batchStatements: D1PreparedStatementLike[] = [];
  const updateIndices: number[] = [];

  if (existingRow.promotion_mode === 'create_new') {
    if (
      state.existingTemplate &&
      state.existingTemplate.promotionCandidateId !== candidateId
    ) {
      throw new CatalogPromotionError(
        `A platform catalog template ("${state.existingTemplate.name}") already exists for this repository. Create a "new_version" candidate instead.`,
        409,
        { code: 'TEMPLATE_ALREADY_EXISTS' }
      );
    }

    if (partialTemplateRow && partialVersionRow && partialTemplateRow.latest_version_id === partialVersionRow.id) {
      // Partial Case 1: template + version already committed; only candidate publish transition remains.
      publishedTemplateId = partialTemplateRow.id;
      publishedVersionId = partialVersionRow.id;
      publishedVersionNumber = Number(partialVersionRow.version_number || 1);
    } else if (partialTemplateRow && !partialVersionRow) {
      // Partial Case 3: unbacked template exists for this candidate; recover missing v1 row cleanly.
      publishedTemplateId = partialTemplateRow.id;
      publishedVersionId = partialTemplateRow.latest_version_id || generateUuid();
      publishedVersionNumber = 1;

      batchStatements.push(
        env.DB.prepare(
          `INSERT INTO application_template_versions (
             id, template_id, organization_id, version_number, changelog,
             compatibility_requirements_json, blueprint_json, validation_json,
             checksum_sha256, is_published, published_by, published_at, created_at,
             catalog_repository_id, source_commit_sha, evaluation_run_id,
             verification_id, promotion_candidate_id, policy_version,
             validator_version, build_classification, external_dependencies_json
           ) VALUES (?, ?, NULL, 1, ?, ?, ?, ?, ?, 1, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
        ).bind(
          publishedVersionId,
          publishedTemplateId,
          existingRow.changelog || 'Initial platform catalog promotion',
          compatReqJson,
          blueprintJson,
          validationJson,
          checksum,
          auth.userId,
          now,
          now,
          existingRow.catalog_repository_id,
          existingRow.source_commit_sha,
          existingRow.evaluation_run_id,
          existingRow.verification_id,
          candidateId,
          existingRow.policy_version,
          existingRow.validator_version,
          existingRow.build_classification,
          extDepsJson
        )
      );
    } else {
      publishedTemplateId = generateUuid();
      publishedVersionId = generateUuid();
      publishedVersionNumber = 1;

      const existingSlug = await env.DB.prepare(
        `SELECT id FROM application_templates WHERE source_type = 'platform_catalog' AND slug = ?`
      )
        .bind(existingRow.template_slug)
        .first<{ id: string }>();
      const finalSlug = existingSlug
        ? `${existingRow.template_slug.slice(0, 52)}-${publishedTemplateId.slice(0, 6)}`
        : existingRow.template_slug;

      batchStatements.push(
        env.DB.prepare(
          `INSERT INTO application_templates (
             id, organization_id, source_type, slug, name, description,
             category, application_type, status, source_project_id,
             catalog_repository_id, catalog_repo_full_name, catalog_subdir_path,
             latest_source_commit_sha, latest_evaluation_run_id, latest_verification_id,
             promotion_candidate_id, build_classification,
             latest_version_number, latest_version_id, preview_compatible,
             created_by, updated_by, created_at, updated_at
           ) VALUES (?, NULL, 'platform_catalog', ?, ?, ?, ?, ?, 'published', NULL, ?, ?, ?, ?, ?, ?, ?, ?, 1, ?, ?, ?, ?, ?, ?)`
        ).bind(
          publishedTemplateId,
          finalSlug,
          existingRow.template_name,
          existingRow.template_description,
          existingRow.category,
          existingRow.application_type,
          existingRow.catalog_repository_id,
          existingRow.repo_full_name,
          existingRow.subdir_path || '',
          existingRow.source_commit_sha,
          existingRow.evaluation_run_id,
          existingRow.verification_id,
          candidateId,
          existingRow.build_classification,
          publishedVersionId,
          parsedCandidate.blueprint.compatibility.previewCompatible ? 1 : 0,
          auth.userId,
          auth.userId,
          now,
          now
        ),
        env.DB.prepare(
          `INSERT INTO application_template_versions (
             id, template_id, organization_id, version_number, changelog,
             compatibility_requirements_json, blueprint_json, validation_json,
             checksum_sha256, is_published, published_by, published_at, created_at,
             catalog_repository_id, source_commit_sha, evaluation_run_id,
             verification_id, promotion_candidate_id, policy_version,
             validator_version, build_classification, external_dependencies_json
           ) VALUES (?, ?, NULL, 1, ?, ?, ?, ?, ?, 1, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
        ).bind(
          publishedVersionId,
          publishedTemplateId,
          existingRow.changelog || 'Initial platform catalog promotion',
          compatReqJson,
          blueprintJson,
          validationJson,
          checksum,
          auth.userId,
          now,
          now,
          existingRow.catalog_repository_id,
          existingRow.source_commit_sha,
          existingRow.evaluation_run_id,
          existingRow.verification_id,
          candidateId,
          existingRow.policy_version,
          existingRow.validator_version,
          existingRow.build_classification,
          extDepsJson
        )
      );
    }
  } else {
    const targetTpl = state.existingTemplate;
    if (!targetTpl || (existingRow.target_template_id && existingRow.target_template_id !== targetTpl.id)) {
      throw new CatalogPromotionError(
        'Target platform catalog template was not found for version upgrade.',
        409,
        { code: 'TARGET_TEMPLATE_MISSING' }
      );
    }
    if (targetTpl.status === 'archived') {
      throw new CatalogPromotionError(
        `Platform catalog template "${targetTpl.name}" is archived. Restore it before publishing a new version.`,
        409,
        { code: 'TARGET_TEMPLATE_ARCHIVED' }
      );
    }

    publishedTemplateId = targetTpl.id;
    const expectedCurrentVersionNumber = Number(targetTpl.latestVersionNumber || 0);
    const expectedCurrentVersionId = targetTpl.latestVersionId || null;

    if (partialVersionRow && partialVersionRow.template_id === publishedTemplateId) {
      publishedVersionId = partialVersionRow.id;
      publishedVersionNumber = Number(partialVersionRow.version_number);

      // Partial Case 2: version row already committed, check whether parent template needs updating.
      if (targetTpl.latestVersionId !== publishedVersionId) {
        updateIndices.push(batchStatements.length);
        batchStatements.push(
          env.DB.prepare(
            `UPDATE application_templates
             SET name = ?,
                 description = ?,
                 category = ?,
                 application_type = ?,
                 latest_source_commit_sha = ?,
                 latest_evaluation_run_id = ?,
                 latest_verification_id = ?,
                 promotion_candidate_id = ?,
                 build_classification = ?,
                 latest_version_number = ?,
                 latest_version_id = ?,
                 preview_compatible = ?,
                 updated_by = ?,
                 updated_at = ?
             WHERE id = ?
               AND source_type = 'platform_catalog'
               AND status = 'published'
               AND latest_version_number = ?
               AND (latest_version_id IS ?)`
          ).bind(
            existingRow.template_name,
            existingRow.template_description,
            existingRow.category,
            existingRow.application_type,
            existingRow.source_commit_sha,
            existingRow.evaluation_run_id,
            existingRow.verification_id,
            candidateId,
            existingRow.build_classification,
            publishedVersionNumber,
            publishedVersionId,
            parsedCandidate.blueprint.compatibility.previewCompatible ? 1 : 0,
            auth.userId,
            now,
            publishedTemplateId,
            expectedCurrentVersionNumber,
            expectedCurrentVersionId
          )
        );
      }
    } else {
      publishedVersionId = generateUuid();
      publishedVersionNumber = expectedCurrentVersionNumber + 1;

      batchStatements.push(
        env.DB.prepare(
          `INSERT INTO application_template_versions (
             id, template_id, organization_id, version_number, changelog,
             compatibility_requirements_json, blueprint_json, validation_json,
             checksum_sha256, is_published, published_by, published_at, created_at,
             catalog_repository_id, source_commit_sha, evaluation_run_id,
             verification_id, promotion_candidate_id, policy_version,
             validator_version, build_classification, external_dependencies_json
           ) VALUES (?, ?, NULL, ?, ?, ?, ?, ?, ?, 1, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
        ).bind(
          publishedVersionId,
          publishedTemplateId,
          publishedVersionNumber,
          existingRow.changelog || `Version ${publishedVersionNumber}`,
          compatReqJson,
          blueprintJson,
          validationJson,
          checksum,
          auth.userId,
          now,
          now,
          existingRow.catalog_repository_id,
          existingRow.source_commit_sha,
          existingRow.evaluation_run_id,
          existingRow.verification_id,
          candidateId,
          existingRow.policy_version,
          existingRow.validator_version,
          existingRow.build_classification,
          extDepsJson
        )
      );
      updateIndices.push(batchStatements.length);
      batchStatements.push(
        env.DB.prepare(
          `UPDATE application_templates
           SET name = ?,
               description = ?,
               category = ?,
               application_type = ?,
               latest_source_commit_sha = ?,
               latest_evaluation_run_id = ?,
               latest_verification_id = ?,
               promotion_candidate_id = ?,
               build_classification = ?,
               latest_version_number = ?,
               latest_version_id = ?,
               preview_compatible = ?,
               updated_by = ?,
               updated_at = ?
           WHERE id = ?
             AND source_type = 'platform_catalog'
             AND status = 'published'
             AND latest_version_number = ?
             AND (latest_version_id IS ?)`
        ).bind(
          existingRow.template_name,
          existingRow.template_description,
          existingRow.category,
          existingRow.application_type,
          existingRow.source_commit_sha,
          existingRow.evaluation_run_id,
          existingRow.verification_id,
          candidateId,
          existingRow.build_classification,
          publishedVersionNumber,
          publishedVersionId,
          parsedCandidate.blueprint.compatibility.previewCompatible ? 1 : 0,
          auth.userId,
          now,
          publishedTemplateId,
          expectedCurrentVersionNumber,
          expectedCurrentVersionId
        )
      );
    }
  }

  updateIndices.push(batchStatements.length);
  batchStatements.push(
    env.DB.prepare(
      `UPDATE catalog_template_promotion_candidates
       SET lifecycle_status = 'published',
           reviewed_by = ?,
           reviewed_by_snapshot_json = ?,
           review_notes = ?,
           public_review_summary = ?,
           decision_reason = ?,
           published_template_id = ?,
           published_template_version_id = ?,
           published_version_number = ?,
           published_at = ?,
           publish_idempotency_key = COALESCE(publish_idempotency_key, ?),
           updated_at = ?
       WHERE id = ? AND lifecycle_status = 'ready_for_review'`
    ).bind(
      auth.userId,
      actorSnapshot,
      cleanNotes,
      cleanSummary,
      cleanReason || 'Published to Platform Curated Application Templates.',
      publishedTemplateId,
      publishedVersionId,
      publishedVersionNumber,
      now,
      cleanIdempotencyKey,
      now,
      candidateId
    ),
    env.DB.prepare(
      `INSERT INTO catalog_template_promotion_events (
         id, candidate_id, catalog_repository_id, event_type,
         from_status, to_status, actor_user_id, actor_snapshot_json,
         summary, details_json, created_at
       )
       SELECT ?, ?, ?, 'candidate_published', 'ready_for_review', 'published', ?, ?, ?, ?, ?
       WHERE EXISTS (
         SELECT 1 FROM catalog_template_promotion_candidates
         WHERE id = ? AND lifecycle_status = 'published'
       )
       AND NOT EXISTS (
         SELECT 1 FROM catalog_template_promotion_events
         WHERE candidate_id = ? AND event_type = 'candidate_published'
       )`
    ).bind(
      generateUuid(),
      candidateId,
      existingRow.catalog_repository_id,
      auth.userId,
      actorSnapshot,
      `Published ${existingRow.template_name} v${publishedVersionNumber} from verified commit ${existingRow.source_commit_sha.slice(0, 7)}.`,
      JSON.stringify({
        templateId: publishedTemplateId,
        versionId: publishedVersionId,
        versionNumber: publishedVersionNumber,
        commitSha: existingRow.source_commit_sha,
        buildClassification: existingRow.build_classification,
      }),
      now,
      candidateId,
      candidateId
    )
  );

  try {
    const batchResults = await env.DB.batch(batchStatements);
    for (const idx of updateIndices) {
      if (Number((batchResults[idx] as { meta?: { changes?: number } } | undefined)?.meta?.changes ?? 0) !== 1) {
        throw new CatalogPromotionError(
          'Publication conflicted with a concurrent update or archive operation. Reload candidate details and retry.',
          409,
          { code: 'PUBLISH_CONFLICT' }
        );
      }
    }
  } catch (err) {
    // Re-inspect candidate state so concurrent publish losers receive either idempotent replay
    // (when idempotencyKey matches) or a deterministic ALREADY_PUBLISHED 409 response.
    const winnerRow = await env.DB.prepare(
      `SELECT * FROM catalog_template_promotion_candidates WHERE id = ?`
    )
      .bind(candidateId)
      .first<PromotionCandidateRow>()
      .catch(() => null);
    if (winnerRow?.lifecycle_status === 'published') {
      if (
        cleanIdempotencyKey &&
        winnerRow.publish_idempotency_key &&
        winnerRow.publish_idempotency_key === cleanIdempotencyKey
      ) {
        return buildPublishedReviewResponse(env, winnerRow, true);
      }
      throw new CatalogPromotionError(
        `Promotion candidate "${existingRow.id}" has already been published (v${winnerRow.published_version_number ?? 1}).`,
        409,
        { code: 'ALREADY_PUBLISHED' }
      );
    }
    if (err instanceof CatalogPromotionError) throw err;
    const msg = err instanceof Error ? err.message : String(err);
    throw new CatalogPromotionError(
      redactSecrets(msg || 'Failed to publish platform catalog template.'),
      409,
      { code: classifyPromotionDbError(msg) }
    );
  }

  const updatedCandRow = await env.DB.prepare(
    `SELECT * FROM catalog_template_promotion_candidates WHERE id = ?`
  )
    .bind(candidateId)
    .first<PromotionCandidateRow>();

  if (
    !updatedCandRow ||
    updatedCandRow.lifecycle_status !== 'published' ||
    updatedCandRow.published_template_version_id !== publishedVersionId
  ) {
    throw new CatalogPromotionError(
      'Publication conflicted with a concurrent update or state transition. Reload candidate details and retry.',
      409,
      { code: 'PUBLISH_CONFLICT' }
    );
  }

  return buildPublishedReviewResponse(env, updatedCandRow, false);
}

export async function setPlatformCatalogTemplateArchiveState(
  env: WorkerEnv,
  auth: AuthContext,
  templateId: string,
  archived: boolean
): Promise<ApplicationTemplateRecord> {
  const row = await env.DB.prepare(
    `SELECT * FROM application_templates WHERE id = ?`
  )
    .bind(templateId)
    .first<Record<string, unknown>>();

  if (!row) {
    throw new CatalogPromotionError('Template not found.', 404);
  }
  if (String(row.source_type) !== 'platform_catalog') {
    throw new CatalogPromotionError(
      'Curator template lifecycle endpoint can only archive or restore platform_catalog templates.',
      403
    );
  }

  const nextStatus = archived ? 'archived' : 'published';
  const expectedCurrentStatus = archived ? 'published' : 'archived';

  if (String(row.status) === nextStatus) {
    let existingVersion: ApplicationTemplateVersionRecord | null = null;
    if (row.latest_version_id) {
      const vRow = await env.DB.prepare(`SELECT * FROM application_template_versions WHERE id = ?`)
        .bind(String(row.latest_version_id))
        .first<Record<string, unknown>>();
      if (vRow) existingVersion = mapTemplateVersionRow(vRow);
    }
    return mapTemplateRow(row, existingVersion);
  }

  const now = new Date().toISOString();
  const res = await env.DB.prepare(
    `UPDATE application_templates
     SET status = ?, archived_at = ?, updated_by = ?, updated_at = ?
     WHERE id = ? AND source_type = 'platform_catalog' AND status = ?`
  )
    .bind(nextStatus, archived ? now : null, auth.userId, now, templateId, expectedCurrentStatus)
    .run();

  if (Number(res.meta?.changes ?? 0) !== 1) {
    const reloaded = await env.DB.prepare(`SELECT * FROM application_templates WHERE id = ?`)
      .bind(templateId)
      .first<Record<string, unknown>>();
    if (reloaded && String(reloaded.status) === nextStatus) {
      let existingVersion: ApplicationTemplateVersionRecord | null = null;
      if (reloaded.latest_version_id) {
        const vRow = await env.DB.prepare(`SELECT * FROM application_template_versions WHERE id = ?`)
          .bind(String(reloaded.latest_version_id))
          .first<Record<string, unknown>>();
        if (vRow) existingVersion = mapTemplateVersionRow(vRow);
      }
      return mapTemplateRow(reloaded, existingVersion);
    }
    throw new CatalogPromotionError(
      'Platform template lifecycle state changed concurrently. Refresh and retry.',
      409,
      { code: 'ARCHIVE_CONFLICT' }
    );
  }

  if (row.catalog_repository_id && row.promotion_candidate_id) {
    await env.DB.prepare(
      `INSERT INTO catalog_template_promotion_events (
         id, candidate_id, catalog_repository_id, event_type,
         from_status, to_status, actor_user_id, actor_snapshot_json,
         summary, details_json, created_at
       ) VALUES (?, ?, ?, ?, 'published', 'published', ?, ?, ?, ?, ?)`
    )
      .bind(
        generateUuid(),
        String(row.promotion_candidate_id),
        String(row.catalog_repository_id),
        archived ? 'template_archived' : 'template_restored',
        auth.userId,
        JSON.stringify({ userId: auth.userId, fullName: auth.fullName || 'Platform Curator' }),
        archived
          ? `Platform catalog template "${String(row.name)}" was archived by curator.`
          : `Platform catalog template "${String(row.name)}" was restored to published status by curator.`,
        JSON.stringify({ templateId, archived }),
        now
      )
      .run()
      .catch(() => undefined);
  }

  const updated = await env.DB.prepare(`SELECT * FROM application_templates WHERE id = ?`)
    .bind(templateId)
    .first<Record<string, unknown>>();
  let latestVersion: ApplicationTemplateVersionRecord | null = null;
  if (updated?.latest_version_id) {
    const vRow = await env.DB.prepare(`SELECT * FROM application_template_versions WHERE id = ?`)
      .bind(String(updated.latest_version_id))
      .first<Record<string, unknown>>();
    if (vRow) latestVersion = mapTemplateVersionRow(vRow);
  }

  return mapTemplateRow(updated!, latestVersion);
}

export async function getCuratorPromotionDetail(
  env: WorkerEnv,
  repositoryId: string
): Promise<{
  policyVersion: string;
  validatorVersion: string;
  repository: CatalogRepositorySummary;
  latestEvaluation: CatalogEvaluationRunRecord | null;
  verificationSummary: ReturnType<typeof deriveCatalogVerificationState>;
  eligibility: CatalogPromotionEligibility;
  promotionSummary: CatalogPublicPromotionSummary;
  existingTemplate: ApplicationTemplateRecord | null;
  activeCandidate: CatalogPromotionCandidateRecord | null;
  candidates: CatalogPromotionCandidateRecord[];
  events: CatalogPromotionEventRecord[];
}> {
  await invalidateStalePromotionCandidatesForRepo(env, repositoryId);
  const state = await evaluateTemplatePromotionEligibility(env, repositoryId);

  const [candRes, eventRes] = await Promise.all([
    env.DB.prepare(
      `SELECT * FROM catalog_template_promotion_candidates
       WHERE catalog_repository_id = ?
       ORDER BY created_at DESC, rowid DESC
       LIMIT 25`
    )
      .bind(repositoryId)
      .all<PromotionCandidateRow>(),
    env.DB.prepare(
      `SELECT * FROM catalog_template_promotion_events
       WHERE catalog_repository_id = ?
       ORDER BY created_at DESC, rowid DESC
       LIMIT 50`
    )
      .bind(repositoryId)
      .all<PromotionEventRow>(),
  ]);

  const candidates = candRes.results.map(mapCandidateRow);
  const activeCandidate =
    candidates.find((c) =>
      ['candidate_created', 'validation_pending', 'validation_failed', 'ready_for_review', 'changes_requested'].includes(
        c.lifecycleStatus
      )
    ) || null;
  const promotionSummary = buildPublicPromotionSummary({
    repository: state.repository,
    eligibility: state.eligibility,
    existingTemplate: state.existingTemplate,
    candidatesNewestFirst: candidates,
  });

  return {
    policyVersion: PROMOTION_POLICY_VERSION,
    validatorVersion: PROMOTION_VALIDATOR_VERSION,
    repository: {
      ...state.repository,
      verificationSummary: state.verificationSummary,
      promotionSummary,
    },
    latestEvaluation: state.latestEvaluation,
    verificationSummary: state.verificationSummary,
    eligibility: state.eligibility,
    promotionSummary,
    existingTemplate: state.existingTemplate,
    activeCandidate,
    candidates,
    events: eventRes.results.map(mapEventRow),
  };
}

export async function listCuratorPromotionQueue(env: WorkerEnv) {
  const [candRes, approvedRepoRows] = await Promise.all([
    env.DB.prepare(
      `SELECT * FROM catalog_template_promotion_candidates
       ORDER BY created_at DESC, rowid DESC
       LIMIT 100`
    ).all<PromotionCandidateRow>(),
    env.DB.prepare(
      `SELECT DISTINCT r.id
       FROM catalog_repositories r
       JOIN catalog_curator_verifications v ON v.catalog_repository_id = r.id
       WHERE v.decision = 'approved'
       LIMIT 100`
    ).all<{ id: string }>(),
  ]);

  for (const r of approvedRepoRows.results) {
    await invalidateStalePromotionCandidatesForRepo(env, r.id);
  }

  const freshCandRes = await env.DB.prepare(
    `SELECT * FROM catalog_template_promotion_candidates
     ORDER BY created_at DESC, rowid DESC
     LIMIT 100`
  ).all<PromotionCandidateRow>();
  const candidates = freshCandRes.results.map(mapCandidateRow);

  const eligibleRepositories: Array<{
    repository: CatalogRepositorySummary;
    eligibility: CatalogPromotionEligibility;
    promotionSummary: CatalogPublicPromotionSummary;
  }> = [];

  for (const r of approvedRepoRows.results) {
    try {
      const state = await evaluateTemplatePromotionEligibility(env, r.id);
      if (state.eligibility.eligible) {
        const repoCands = candidates.filter((c) => c.catalogRepositoryId === r.id);
        const promotionSummary = buildPublicPromotionSummary({
          repository: state.repository,
          eligibility: state.eligibility,
          existingTemplate: state.existingTemplate,
          candidatesNewestFirst: repoCands,
        });
        eligibleRepositories.push({
          repository: {
            ...state.repository,
            verificationSummary: state.verificationSummary,
            promotionSummary,
          },
          eligibility: state.eligibility,
          promotionSummary,
        });
      }
    } catch {
      // skip vanished repo
    }
  }

  return {
    policyVersion: PROMOTION_POLICY_VERSION,
    validatorVersion: PROMOTION_VALIDATOR_VERSION,
    summary: {
      readyToPromoteCount: eligibleRepositories.filter((e) => !e.promotionSummary.activeCandidateId).length,
      readyForReviewCount: candidates.filter((c) => c.lifecycleStatus === 'ready_for_review').length,
      validationFailedCount: candidates.filter((c) => c.lifecycleStatus === 'validation_failed').length,
      changesRequestedCount: candidates.filter((c) => c.lifecycleStatus === 'changes_requested').length,
      staleCount: candidates.filter((c) => c.lifecycleStatus === 'stale').length,
      publishedCount: candidates.filter((c) => c.lifecycleStatus === 'published').length,
    },
    candidates,
    eligibleRepositories,
  };
}

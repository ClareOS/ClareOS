import { generateUuid, redactSecrets } from '../crypto';
import type { WorkerEnv } from '../types';
import type {
  CatalogBuildManifestReport,
  CatalogClassification,
  CatalogCompletenessState,
  CatalogComplexity,
  CatalogDeploymentTarget,
  CatalogDependencyRiskItem,
  CatalogEnvVarItem,
  CatalogEvaluationChecks,
  CatalogEvaluationRunRecord,
  CatalogEvaluationStatus,
  CatalogExternalServiceItem,
  CatalogLicenseFindings,
  CatalogRepositoryDetailResponse,
  CatalogRepositorySummary,
  CatalogRequiredBindingItem,
  CatalogRunStatus,
  CatalogSecretDeclarationItem,
  CatalogSecurityFindingItem,
  CatalogServiceSupportItem,
} from '../../types/api';

export interface CatalogRepositoryRow {
  id: string;
  source_key: string;
  provider: string;
  repo_full_name: string;
  repo_owner: string;
  repo_name: string;
  subdir_path: string;
  is_monorepo_entry: number;
  is_official_cloudflare: number;
  html_url: string;
  default_branch: string;
  latest_commit_sha: string | null;
  description: string;
  topics_json: string;
  primary_language: string | null;
  stars_count: number;
  forks_count: number;
  archived: number;
  disabled: number;
  license_spdx: string | null;
  license_name: string | null;
  repo_pushed_at: string | null;
  repo_updated_at: string | null;
  discovered_at: string;
  last_synced_at: string;
  latest_evaluation_id: string | null;
  last_evaluated_commit_sha: string | null;
  last_evaluated_at: string | null;
  evaluation_status: CatalogEvaluationStatus;
  suggested_classification: CatalogClassification | null;
  evaluation_retry_count: number;
  next_evaluation_retry_at: string | null;
  last_evaluation_error: string | null;
  created_at: string;
  updated_at: string;
}

export interface CatalogEvaluationRunRow {
  id: string;
  catalog_repository_id: string;
  repository_commit_sha: string;
  evaluator_version: string;
  evaluation_status: CatalogRunStatus;
  suggested_classification: CatalogClassification;
  deployment_target: CatalogDeploymentTarget;
  complexity: CatalogComplexity;
  checks_json: string;
  supported_services_json: string;
  required_bindings_json: string;
  environment_variables_json: string;
  secret_declarations_json: string;
  external_services_json: string;
  build_manifest_json: string;
  dependency_risks_json: string;
  security_findings_json: string;
  license_findings_json: string;
  blocking_reasons_json: string;
  warning_reasons_json: string;
  evaluated_at: string | null;
  created_at: string;
}

export function safeJsonParse<T>(raw: string | null | undefined, fallback: T): T {
  if (!raw) return fallback;
  try {
    return JSON.parse(raw) as T;
  } catch {
    return fallback;
  }
}

export function computeCompletenessState(
  evaluationStatus: CatalogEvaluationStatus | CatalogRunStatus | null | undefined,
  classification: CatalogClassification | null | undefined
): CatalogCompletenessState {
  if (!evaluationStatus || evaluationStatus === 'not_evaluated' || evaluationStatus === 'pending' || evaluationStatus === 'running') {
    return 'not_evaluated';
  }
  if (evaluationStatus === 'incomplete' || evaluationStatus === 'failed') {
    return 'evaluation_incomplete';
  }
  if (classification === 'ready_to_deploy') {
    return 'automated_deployment_candidate';
  }
  if (classification === 'needs_review') {
    return 'needs_review';
  }
  return 'automated_evaluation_passed';
}

export function mapEvaluationRunRow(row: CatalogEvaluationRunRow): CatalogEvaluationRunRecord {
  const defaultChecks: CatalogEvaluationChecks = {
    repositoryPath: '',
    commitSha: row.repository_commit_sha,
    treeTruncated: false,
    filesInspected: [],
    missingOrFailedFiles: [],
    incompleteReason: null,
    rateLimitRemaining: null,
    wrangler: {
      foundFiles: [],
      parsedFormat: 'none',
      valid: null,
      compatibilityDate: null,
      compatibilityFlags: [],
      environments: [],
      hasMigrations: false,
      hasBuildConfig: false,
      hasAssetsConfig: false,
      hasPagesConfig: false,
      hardcodedAccountId: false,
      hardcodedZoneIds: false,
      hardcodedResourceIds: [],
      validationErrors: [],
      validationWarnings: [],
      preservedUnknownKeys: [],
      preservedUnknownSnapshot: {},
    },
    workflows: [],
    classificationTrace: {
      precedenceRuleMatched: '',
      rationale: '',
      isArchivedOrDeprecated: false,
      isStaleRepo: false,
      isExampleOrStarter: false,
      isFrameworkOrLibrary: false,
      readmeHeadline: null,
    },
    auditNotice:
      'Automated static analysis only. Does not represent administrator approval, production security sign-off, or live Cloudflare deployment verification.',
  };

  const defaultBuild: CatalogBuildManifestReport = {
    hasPackageJson: false,
    packageName: null,
    packageManager: 'unknown',
    lockfileDetected: null,
    scripts: {},
    runtimeDependencies: {},
    devDependencies: {},
    configuredBuildCommand: null,
    suggestedBuildCommand: null,
    outputDirectory: null,
    configuredCwd: null,
    hasStaticAssets: false,
    staticAssetsDirectory: null,
    hasTypeScriptConfig: false,
    isPreBuiltModuleDeployable: false,
    requiresExternalBuildRunner: false,
    clareosEngineCompatible: false,
    frameworkDetected: null,
    entryModule: null,
    entryModuleFound: false,
    lifecycleScripts: [],
    blockers: [],
    warnings: [],
  };

  const defaultLicense: CatalogLicenseFindings = {
    spdxId: null,
    licenseName: null,
    category: 'none_detected',
    detectedFrom: [],
    isClearForCommercialUse: false,
    requiresLegalReview: true,
    notice: 'No licence detected in repository metadata or files.',
  };

  return {
    id: row.id,
    catalogRepositoryId: row.catalog_repository_id,
    repositoryCommitSha: row.repository_commit_sha,
    evaluatorVersion: row.evaluator_version,
    evaluationStatus: row.evaluation_status,
    suggestedClassification: row.suggested_classification,
    deploymentTarget: row.deployment_target,
    complexity: row.complexity,
    completenessState: computeCompletenessState(row.evaluation_status, row.suggested_classification),
    checks: safeJsonParse<CatalogEvaluationChecks>(row.checks_json, defaultChecks),
    supportedServices: safeJsonParse<CatalogServiceSupportItem[]>(row.supported_services_json, []),
    requiredBindings: safeJsonParse<CatalogRequiredBindingItem[]>(row.required_bindings_json, []),
    environmentVariables: safeJsonParse<CatalogEnvVarItem[]>(row.environment_variables_json, []),
    secretDeclarations: safeJsonParse<CatalogSecretDeclarationItem[]>(row.secret_declarations_json, []),
    externalServices: safeJsonParse<CatalogExternalServiceItem[]>(row.external_services_json, []),
    buildManifest: safeJsonParse<CatalogBuildManifestReport>(row.build_manifest_json, defaultBuild),
    dependencyRisks: safeJsonParse<CatalogDependencyRiskItem[]>(row.dependency_risks_json, []),
    securityFindings: safeJsonParse<CatalogSecurityFindingItem[]>(row.security_findings_json, []),
    licenseFindings: safeJsonParse<CatalogLicenseFindings>(row.license_findings_json, defaultLicense),
    blockingReasons: safeJsonParse<string[]>(row.blocking_reasons_json, []),
    warningReasons: safeJsonParse<string[]>(row.warning_reasons_json, []),
    evaluatedAt: row.evaluated_at,
    createdAt: row.created_at,
  };
}

export function mapCatalogRepoRow(
  row: CatalogRepositoryRow,
  latestEval: CatalogEvaluationRunRecord | null = null
): CatalogRepositorySummary {
  const effectiveStatus = latestEval ? latestEval.evaluationStatus : row.evaluation_status;
  const effectiveClassification = latestEval ? latestEval.suggestedClassification : row.suggested_classification;
  const effectiveEvalCommit =
    row.last_evaluated_commit_sha ||
    (latestEval && latestEval.evaluationStatus === 'completed' ? latestEval.repositoryCommitSha : null) ||
    latestEval?.repositoryCommitSha ||
    null;
  const commitStale = Boolean(
    row.latest_commit_sha && effectiveEvalCommit && effectiveEvalCommit !== row.latest_commit_sha
  );
  return {
    id: row.id,
    sourceKey: row.source_key,
    provider: 'github',
    repoFullName: row.repo_full_name,
    repoOwner: row.repo_owner,
    repoName: row.repo_name,
    subdirPath: row.subdir_path || '',
    isMonorepoEntry: row.is_monorepo_entry === 1,
    isOfficialCloudflare: row.is_official_cloudflare === 1,
    htmlUrl: row.html_url,
    defaultBranch: row.default_branch,
    latestCommitSha: row.latest_commit_sha,
    description: row.description || '',
    topics: safeJsonParse<string[]>(row.topics_json, []),
    primaryLanguage: row.primary_language,
    starsCount: Number(row.stars_count ?? 0),
    forksCount: Number(row.forks_count ?? 0),
    archived: row.archived === 1,
    disabled: row.disabled === 1,
    licenseSpdx: row.license_spdx,
    licenseName: row.license_name,
    repoPushedAt: row.repo_pushed_at,
    repoUpdatedAt: row.repo_updated_at,
    discoveredAt: row.discovered_at,
    lastSyncedAt: row.last_synced_at,
    latestEvaluationId: row.latest_evaluation_id,
    lastEvaluatedCommitSha: row.last_evaluated_commit_sha,
    lastEvaluatedAt: row.last_evaluated_at,
    evaluationStatus: effectiveStatus,
    suggestedClassification: effectiveClassification,
    completenessState: computeCompletenessState(effectiveStatus, effectiveClassification),
    commitStale,
    lastEvaluationError: row.last_evaluation_error ? row.last_evaluation_error : null,
    latestEvaluation: latestEval,
  };
}

export function formatDeploymentTargetLabel(target: CatalogDeploymentTarget): string {
  switch (target) {
    case 'cloudflare_workers':
      return 'Cloudflare Workers (Direct ES Module)';
    case 'workers_with_static_assets':
      return 'Cloudflare Workers with Static Assets';
    case 'cloudflare_pages':
      return 'Cloudflare Pages (Not currently supported by ClareOS deployment engine)';
    case 'hybrid_framework':
      return 'Hybrid / Meta-Framework SSR Deployment';
    case 'unsupported_or_unclear':
      return 'Unsupported or Unclear Runtime Target';
  }
}

export function buildCatalogHumanSummary(
  repo: CatalogRepositorySummary,
  evaluation: CatalogEvaluationRunRecord | null
): CatalogRepositoryDetailResponse['humanSummary'] {
  if (!evaluation) {
    return {
      whatItDoes: repo.description || `${repo.repoFullName}${repo.subdirPath ? ` (${repo.subdirPath})` : ''} — not evaluated yet.`,
      whereItCanRun: 'Not evaluated yet. Run a static evaluation to inspect Cloudflare Workers/Pages compatibility.',
      cloudflareResourcesNeeded: ['Evaluation has not run yet.'],
      externalServicesNeeded: ['Evaluation has not run yet.'],
      buildAndDeploymentRequirements: ['Evaluation has not run yet.'],
      securityAndDependencyNotices: ['Evaluation has not run yet.'],
      evaluationEvidenceSummary: [
        `Discovery source: ${repo.sourceKey}`,
        `Default branch: ${repo.defaultBranch}`,
        repo.latestCommitSha ? `Latest discovered commit: ${repo.latestCommitSha}` : 'Commit SHA not synced yet.',
      ],
      notYetSupported: ['Static evaluation has not been executed for this catalog entry yet.'],
    };
  }

  const headline = evaluation.checks.classificationTrace.readmeHeadline;
  const whatItDoesParts = [
    repo.description || headline || `${repo.repoFullName}${repo.subdirPath ? `/${repo.subdirPath}` : ''}`,
    evaluation.buildManifest.frameworkDetected ? `Detected framework/runtime: ${evaluation.buildManifest.frameworkDetected}.` : '',
    evaluation.checks.classificationTrace.rationale,
  ].filter(Boolean);

  const cloudflareResourcesNeeded: string[] = [];
  if (evaluation.requiredBindings.length > 0) {
    for (const b of evaluation.requiredBindings) {
      cloudflareResourcesNeeded.push(
        `${b.bindingName} (${b.bindingType})${b.resourceName ? ` — resource "${b.resourceName}"` : ''}${b.hasHardcodedId ? ' [contains hardcoded ID]' : ''}${b.supportedByClareos ? '' : ' [not supported by ClareOS]'}`
      );
    }
  } else {
    cloudflareResourcesNeeded.push('No Cloudflare bindings (D1, KV, R2, Queues, Durable Objects, Services) detected.');
  }

  const externalServicesNeeded: string[] = [];
  for (const ext of evaluation.externalServices) {
    externalServicesNeeded.push(
      `${ext.label} (${ext.classification.replace(/_/g, ' ')}) — ${ext.notes || ext.evidence.join(', ')}`
    );
  }
  for (const sec of evaluation.secretDeclarations) {
    externalServicesNeeded.push(
      `Secret "${sec.name}" (${sec.classification.replace(/_/g, ' ')}, from ${sec.sourceFile})`
    );
  }
  if (externalServicesNeeded.length === 0) {
    externalServicesNeeded.push('No external third-party services or credentials detected.');
  }

  const buildAndDeploymentRequirements: string[] = [
    `Package manager: ${evaluation.buildManifest.packageManager}${evaluation.buildManifest.lockfileDetected ? ` (${evaluation.buildManifest.lockfileDetected})` : ''}`,
    evaluation.buildManifest.suggestedBuildCommand
      ? `Build command: ${evaluation.buildManifest.suggestedBuildCommand}`
      : 'No explicit build command detected.',
    evaluation.buildManifest.hasStaticAssets
      ? `Static assets directory: ${evaluation.buildManifest.staticAssetsDirectory || 'configured'}`
      : 'No static assets directory configured.',
    evaluation.buildManifest.requiresExternalBuildRunner
      ? 'Requires external Build Runner / CI workflow before Worker upload.'
      : evaluation.buildManifest.isPreBuiltModuleDeployable
        ? 'Entry module appears directly deployable without an external Build Runner.'
        : 'Entry module could not be confirmed for direct upload.',
    ...evaluation.blockingReasons.map((b) => `Blocker: ${b}`),
  ];

  const securityAndDependencyNotices: string[] = [
    `Licence: ${evaluation.licenseFindings.spdxId || evaluation.licenseFindings.licenseName || 'None detected'} (${evaluation.licenseFindings.category.replace(/_/g, ' ')}) — ${evaluation.licenseFindings.notice}`,
    ...evaluation.securityFindings.map((f) => `[${f.severity.toUpperCase()}] ${f.title} (${f.filePath}): ${f.message}`),
    ...evaluation.dependencyRisks.map((d) => `[${d.severity.toUpperCase()}] ${d.packageName}: ${d.message}`),
    ...evaluation.warningReasons.map((w) => `Warning: ${w}`),
  ];

  const evaluationEvidenceSummary: string[] = [
    `Evaluated commit SHA: ${evaluation.repositoryCommitSha}`,
    `Evaluator version: ${evaluation.evaluatorVersion}`,
    `Evaluation status: ${evaluation.evaluationStatus}`,
    `Files inspected (${evaluation.checks.filesInspected.length}): ${evaluation.checks.filesInspected.join(', ') || 'none'}`,
    ...(evaluation.checks.missingOrFailedFiles.length > 0
      ? [
          `Unfetched/missing files (${evaluation.checks.missingOrFailedFiles.length}): ${evaluation.checks.missingOrFailedFiles
            .map((m) => `${m.path} (${m.reason})`)
            .join('; ')}`,
        ]
      : []),
    ...(evaluation.checks.wrangler.preservedUnknownKeys.length > 0
      ? [`Preserved unrecognized Wrangler keys: ${evaluation.checks.wrangler.preservedUnknownKeys.join(', ')}`]
      : []),
    evaluation.checks.auditNotice,
  ];

  const notYetSupported: string[] = [];
  for (const svc of evaluation.supportedServices) {
    if (svc.detectedInRepo && !svc.supportedByClareos) {
      notYetSupported.push(
        `${svc.label}: detected in repository (${svc.evidence.join(', ')}), but provisioning and upload metadata for ${svc.label} are not currently supported by the ClareOS deployment engine.`
      );
    }
  }
  if (evaluation.deploymentTarget === 'cloudflare_pages') {
    notYetSupported.push('Cloudflare Pages deployment is not currently supported by the ClareOS Worker deployment engine.');
  } else if (evaluation.deploymentTarget === 'hybrid_framework') {
    notYetSupported.push('Hybrid meta-framework builds require an external Build Runner / Wrangler CLI and are not built inside ClareOS.');
  } else if (evaluation.deploymentTarget === 'workers_with_static_assets') {
    notYetSupported.push('Workers static assets ([assets]) require external Wrangler CLI or CI Build Runner upload.');
  }
  if (notYetSupported.length === 0) {
    notYetSupported.push(
      'All detected Cloudflare services are within ClareOS Worker deployment engine capabilities. (Automated evaluation only — not admin-verified or deployment-tested.)'
    );
  }

  return {
    whatItDoes: whatItDoesParts.join(' '),
    whereItCanRun: formatDeploymentTargetLabel(evaluation.deploymentTarget),
    cloudflareResourcesNeeded,
    externalServicesNeeded,
    buildAndDeploymentRequirements,
    securityAndDependencyNotices,
    evaluationEvidenceSummary,
    notYetSupported,
  };
}

/**
 * Transitions any active (non-terminal) promotion candidates for `repositoryId` to 'stale'
 * if repository commit, latest completed evaluation, archive status, or Phase C curator approval
 * no longer matches the candidate's pinned provenance.
 */
export async function invalidateStalePromotionCandidatesForRepo(
  env: WorkerEnv,
  repositoryId: string,
  reasonHint?: string
): Promise<number> {
  const activeRes = await env.DB.prepare(
    `SELECT id, source_commit_sha, evaluation_run_id, verification_id, lifecycle_status
     FROM catalog_template_promotion_candidates
     WHERE catalog_repository_id = ?
       AND lifecycle_status IN ('candidate_created', 'validation_pending', 'validation_failed', 'ready_for_review', 'changes_requested')`
  )
    .bind(repositoryId)
    .all<{
      id: string;
      source_commit_sha: string;
      evaluation_run_id: string;
      verification_id: string;
      lifecycle_status: string;
    }>()
    .catch(() => null);

  if (!activeRes || activeRes.results.length === 0) {
    return 0;
  }

  const [repoRow, latestEvalRow, latestVerifRow] = await Promise.all([
    env.DB.prepare(
      `SELECT id, latest_commit_sha, archived, disabled FROM catalog_repositories WHERE id = ?`
    )
      .bind(repositoryId)
      .first<{
        id: string;
        latest_commit_sha: string | null;
        archived: number;
        disabled: number;
      }>(),
    env.DB.prepare(
      `SELECT id, repository_commit_sha, suggested_classification
       FROM catalog_evaluation_runs
       WHERE catalog_repository_id = ? AND evaluation_status = 'completed'
       ORDER BY COALESCE(evaluated_at, created_at) DESC, created_at DESC, rowid DESC
       LIMIT 1`
    )
      .bind(repositoryId)
      .first<{
        id: string;
        repository_commit_sha: string;
        suggested_classification: string;
      }>(),
    env.DB.prepare(
      `SELECT id, decision, repository_commit_sha, evaluation_run_id
       FROM catalog_curator_verifications
       WHERE catalog_repository_id = ?
       ORDER BY verified_at DESC, created_at DESC, rowid DESC
       LIMIT 1`
    )
      .bind(repositoryId)
      .first<{
        id: string;
        decision: string;
        repository_commit_sha: string;
        evaluation_run_id: string;
      }>(),
  ]);

  const now = new Date().toISOString();
  let invalidatedCount = 0;

  for (const cand of activeRes.results) {
    let reason: string | null = null;

    if (!repoRow) {
      reason = reasonHint || 'Catalog repository no longer exists.';
    } else if (repoRow.archived === 1 || repoRow.disabled === 1) {
      reason = reasonHint || 'Repository was marked archived or disabled.';
    } else if (!repoRow.latest_commit_sha || cand.source_commit_sha !== repoRow.latest_commit_sha) {
      reason =
        reasonHint ||
        `Repository commit SHA changed since candidate creation (${cand.source_commit_sha.slice(0, 7)} → ${
          repoRow.latest_commit_sha ? repoRow.latest_commit_sha.slice(0, 7) : 'none'
        }).`;
    } else if (!latestEvalRow || cand.evaluation_run_id !== latestEvalRow.id) {
      reason =
        reasonHint ||
        'A newer completed automated evaluation superseded the evaluation referenced by this promotion candidate.';
    } else if (
      latestEvalRow.suggested_classification === 'deprecated' ||
      latestEvalRow.suggested_classification === 'not_deployable'
    ) {
      reason =
        reasonHint ||
        `Latest completed evaluation classified repository as "${latestEvalRow.suggested_classification}".`;
    } else if (
      !latestVerifRow ||
      latestVerifRow.id !== cand.verification_id ||
      latestVerifRow.decision !== 'approved'
    ) {
      reason =
        reasonHint ||
        'Curator verification approval was revoked or superseded by a newer curator decision.';
    } else {
      const revoked = await env.DB.prepare(
        `SELECT id FROM catalog_curator_verifications
         WHERE supersedes_verification_id = ? AND decision = 'revoked'
         LIMIT 1`
      )
        .bind(cand.verification_id)
        .first<{ id: string }>()
        .catch(() => null);
      if (revoked) {
        reason = reasonHint || 'Referenced curator verification approval was revoked.';
      }
    }

    if (!reason) continue;

    const cleanReason = redactSecrets(reason).slice(0, 1000);
    const res = await env.DB.prepare(
      `UPDATE catalog_template_promotion_candidates
       SET lifecycle_status = 'stale',
           stale_reason = ?,
           updated_at = ?
       WHERE id = ?
         AND lifecycle_status IN ('candidate_created', 'validation_pending', 'validation_failed', 'ready_for_review', 'changes_requested')`
    )
      .bind(cleanReason, now, cand.id)
      .run();

    if (Number(res.meta?.changes ?? 0) === 1) {
      invalidatedCount++;
      await env.DB.prepare(
        `INSERT INTO catalog_template_promotion_events (
           id, candidate_id, catalog_repository_id, event_type,
           from_status, to_status, actor_user_id, actor_snapshot_json,
           summary, details_json, created_at
         ) VALUES (?, ?, ?, 'candidate_invalidated', ?, 'stale', NULL, '{}', ?, ?, ?)`
      )
        .bind(
          generateUuid(),
          cand.id,
          repositoryId,
          cand.lifecycle_status,
          cleanReason,
          JSON.stringify({
            sourceCommitSha: cand.source_commit_sha,
            evaluationRunId: cand.evaluation_run_id,
            verificationId: cand.verification_id,
          }),
          now
        )
        .run()
        .catch(() => undefined);
    }
  }

  return invalidatedCount;
}


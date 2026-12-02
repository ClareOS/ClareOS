import { useCallback, useEffect, useState } from 'react';
import {
  AlertCircle,
  AlertTriangle,
  ArrowLeft,
  CheckCircle2,
  Clock,
  Cloud,
  ExternalLink,
  FileCode2,
  GitCommit,
  Hammer,
  HelpCircle,
  History,
  Info,
  KeyRound,
  Layers,
  Loader2,
  PackageCheck,
  Play,
  RefreshCw,
  Scale,
  ServerOff,
  ShieldAlert,
  ShieldCheck,
} from 'lucide-react';
import { apiFetch, formatRelativeTime } from '../../lib/api';
import type {
  CatalogClassification,
  CatalogCompletenessState,
  CatalogPromotionEligibility,
  CatalogPublicPromotionSummary,
  CatalogPublicVerificationHistoryItem,
  CatalogPublicVerificationSummary,
  CatalogPublicVerificationsResponse,
  CatalogRepositoryDetailResponse,
} from '../../types/api';
import { Button } from '../ui/Button';
import { Card, SectionCard } from '../ui/Card';
import { FeedbackBanner } from '../ui/FeedbackBanner';
import { useToast } from '../ui/ToastProvider';
import { formatBuildClassification, promotionStatusDisplay } from './CatalogPromotionPanel';
import { verificationStatusDisplay } from './CuratorReviewPanel';

interface CatalogRepositoryDetailPanelProps {
  repositoryId: string;
  canEvaluate: boolean;
  isCatalogCurator?: boolean;
  onBack: () => void;
  onEvaluated?: () => void;
  onOpenCuratorReview?: (repositoryId: string) => void;
  onOpenPromotion?: (repositoryId: string) => void;
}

export function sanitizeExternalGithubUrl(raw: string | null | undefined): string | null {
  if (!raw) return null;
  try {
    const parsed = new URL(raw);
    if (parsed.protocol === 'https:' || parsed.protocol === 'http:') {
      return parsed.toString();
    }
    return null;
  } catch {
    return null;
  }
}

export function formatClassificationLabel(classification: CatalogClassification | null | undefined): string {
  switch (classification) {
    case 'ready_to_deploy':
      return 'Automated deployment candidate';
    case 'deployable_with_config':
      return 'Deployable with configuration';
    case 'requires_external_services':
      return 'Requires external services';
    case 'requires_manual_migration':
      return 'Requires manual migration';
    case 'framework_or_library':
      return 'Framework or library';
    case 'example_or_starter':
      return 'Example or starter';
    case 'not_deployable':
      return 'Not deployable';
    case 'needs_review':
      return 'Needs review';
    case 'deprecated':
      return 'Deprecated / archived';
    default:
      return 'Not classified';
  }
}

export function completenessBadgeMeta(state: CatalogCompletenessState): {
  label: string;
  detail: string;
  toneClass: string;
  Icon: typeof CheckCircle2;
} {
  switch (state) {
    case 'not_evaluated':
      return {
        label: 'Not evaluated',
        detail: 'Static compatibility evaluation has not been executed yet.',
        toneClass: 'text-zinc-600 dark:text-zinc-400',
        Icon: Clock,
      };
    case 'evaluation_incomplete':
      return {
        label: 'Evaluation incomplete',
        detail: 'One or more repository files could not be fetched or exceeded static inspection bounds.',
        toneClass: 'text-amber-700 dark:text-amber-300',
        Icon: AlertTriangle,
      };
    case 'needs_review':
      return {
        label: 'Needs review',
        detail: 'Automated evaluation flagged critical security, configuration, or ambiguity issues.',
        toneClass: 'text-rose-700 dark:text-rose-300',
        Icon: AlertCircle,
      };
    case 'automated_deployment_candidate':
      return {
        label: 'Automated candidate (not admin-approved)',
        detail:
          'Automated static checks passed for direct Worker upload. Not admin-approved or live-deployment verified.',
        toneClass: 'text-emerald-700 dark:text-emerald-300',
        Icon: CheckCircle2,
      };
    case 'automated_evaluation_passed':
    default:
      return {
        label: 'Automated evaluation passed',
        detail: 'Static evaluation completed for this commit.',
        toneClass: 'text-sky-700 dark:text-sky-300',
        Icon: CheckCircle2,
      };
  }
}

export function CatalogRepositoryDetailPanel({
  repositoryId,
  canEvaluate,
  isCatalogCurator = false,
  onBack,
  onEvaluated,
  onOpenCuratorReview,
  onOpenPromotion,
}: CatalogRepositoryDetailPanelProps) {
  const toast = useToast();
  const [detail, setDetail] = useState<CatalogRepositoryDetailResponse | null>(null);
  const [publicVerifications, setPublicVerifications] = useState<
    CatalogPublicVerificationHistoryItem[]
  >([]);
  const [promotionInfo, setPromotionInfo] = useState<{
    promotionSummary: CatalogPublicPromotionSummary;
    eligibility: CatalogPromotionEligibility;
  } | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [evaluating, setEvaluating] = useState(false);

  const loadDetail = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const [res, verifsRes, promoRes] = await Promise.all([
        apiFetch<CatalogRepositoryDetailResponse>(
          `/api/catalog/repositories/${encodeURIComponent(repositoryId)}`
        ),
        apiFetch<CatalogPublicVerificationsResponse>(
          `/api/catalog/repositories/${encodeURIComponent(repositoryId)}/verifications`
        ).catch(() => null),
        apiFetch<{
          repositoryId: string;
          promotionSummary: CatalogPublicPromotionSummary;
          eligibility: CatalogPromotionEligibility;
        }>(`/api/catalog/repositories/${encodeURIComponent(repositoryId)}/promotion`).catch(() => null),
      ]);
      setDetail(res);
      setPublicVerifications(
        Array.isArray(verifsRes?.verifications) ? verifsRes.verifications : []
      );
      setPromotionInfo(
        promoRes
          ? {
              promotionSummary: promoRes.promotionSummary,
              eligibility: promoRes.eligibility,
            }
          : null
      );
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to load catalog repository evaluation report.');
    } finally {
      setLoading(false);
    }
  }, [repositoryId]);

  useEffect(() => {
    loadDetail();
  }, [loadDetail]);

  const handleRunEvaluation = async (refreshCommit = true) => {
    setEvaluating(true);
    try {
      await apiFetch(`/api/catalog/repositories/${encodeURIComponent(repositoryId)}/evaluate`, {
        method: 'POST',
        body: JSON.stringify({ refreshCommit }),
      });
      toast.success('Static compatibility evaluation completed.');
      await loadDetail();
      onEvaluated?.();
    } catch (err) {
      toast.error(err instanceof Error ? err.message : 'Static evaluation could not be completed.');
    } finally {
      setEvaluating(false);
    }
  };

  if (loading && !detail) {
    return (
      <Card>
        <div className="p-10 flex items-center justify-center gap-2 text-xs text-zinc-500">
          <Loader2 className="w-4 h-4 animate-spin text-orange-600 dark:text-orange-400" aria-hidden="true" />
          <span>Loading static compatibility report...</span>
        </div>
      </Card>
    );
  }

  if (error && !detail) {
    return (
      <div className="space-y-4">
        <Button variant="outline" size="sm" onClick={onBack}>
          <ArrowLeft className="w-3.5 h-3.5" aria-hidden="true" />
          Back to Deployable Catalog
        </Button>
        <FeedbackBanner
          variant="error"
          title="Unable to load repository report"
          message={error}
          action={
            <Button variant="outline" size="xs" onClick={loadDetail}>
              Retry
            </Button>
          }
        />
      </div>
    );
  }

  if (!detail) return null;

  const { repository: repo, latestEvaluation: evalRun, evaluationHistory, commitStale, humanSummary } = detail;
  const safeUrl = sanitizeExternalGithubUrl(repo.htmlUrl);
  const completenessMeta = completenessBadgeMeta(repo.completenessState);
  const CompletenessIcon = completenessMeta.Icon;

  const verificationSummary: CatalogPublicVerificationSummary = detail.verificationSummary ||
    repo.verificationSummary || {
      effectiveStatus: 'not_reviewed',
      isCurrentCommitVerified: false,
      verifiedCommitSha: null,
      verifiedEvaluationId: null,
      policyVersion: null,
      verifiedAt: null,
      publicSummary: null,
      revocationReason: null,
      staleReason: null,
      previousDecision: null,
      trustDisclaimer:
        'Curator verification confirms human review of static compatibility, license disclosure, and surfaced security findings for one exact commit SHA. It is not a live deployment guarantee or production security certification.',
    };
  const verifiedMatchesCurrentCommit = Boolean(
    verificationSummary.isCurrentCommitVerified &&
      verificationSummary.verifiedCommitSha &&
      repo.latestCommitSha &&
      verificationSummary.verifiedCommitSha === repo.latestCommitSha
  );
  const verifMeta = verificationStatusDisplay(
    verificationSummary.effectiveStatus,
    verifiedMatchesCurrentCommit ? verificationSummary.verifiedCommitSha : null
  );
  const VerifIcon = verifMeta.Icon;

  const promotionSummary: CatalogPublicPromotionSummary | null =
    promotionInfo?.promotionSummary || detail.promotionSummary || repo.promotionSummary || null;
  const promoMeta = promotionSummary
    ? promotionStatusDisplay(promotionSummary.effectiveStatus)
    : null;
  const PromoIcon = promoMeta?.Icon || PackageCheck;
  const promoBuildMeta = promotionSummary?.buildClassification
    ? formatBuildClassification(promotionSummary.buildClassification)
    : null;

  return (
    <div className="space-y-5">
      {/* Header Bar */}
      <div className="flex flex-col lg:flex-row lg:items-start lg:justify-between gap-3">
        <div className="space-y-2 min-w-0">
          <Button variant="ghost" size="xs" onClick={onBack}>
            <ArrowLeft className="w-3.5 h-3.5" aria-hidden="true" />
            Back to Deployable Catalog
          </Button>
          <div className="flex flex-wrap items-center gap-2.5">
            <h1 className="text-xl font-semibold text-zinc-950 dark:text-zinc-50 break-all">
              {repo.repoFullName}
              {repo.subdirPath ? ` / ${repo.subdirPath}` : ''}
            </h1>
            {repo.isOfficialCloudflare && (
              <span className="text-xs font-medium text-orange-700 dark:text-orange-300">
                Official Cloudflare Repo
              </span>
            )}
            <span className={`inline-flex items-center gap-1 text-xs font-medium ${completenessMeta.toneClass}`}>
              <CompletenessIcon className="w-3.5 h-3.5" aria-hidden="true" />
              <span>{completenessMeta.label}</span>
            </span>
          </div>
          <p className="text-xs text-zinc-600 dark:text-zinc-400">
            Suggested classification:{' '}
            <strong className="text-zinc-900 dark:text-zinc-100">
              {formatClassificationLabel(repo.suggestedClassification)}
            </strong>{' '}
            · Branch <span className="font-mono">{repo.defaultBranch}</span>
            {repo.lastEvaluatedCommitSha ? (
              <>
                {' '}
                · Evaluated commit <span className="font-mono">{repo.lastEvaluatedCommitSha.slice(0, 7)}</span>
              </>
            ) : null}
            {repo.lastEvaluatedAt ? ` · ${formatRelativeTime(repo.lastEvaluatedAt)}` : ''}
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2 shrink-0">
          {safeUrl && (
            <a
              href={safeUrl}
              target="_blank"
              rel="noopener noreferrer"
              className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg border border-zinc-200 dark:border-zinc-800 text-xs font-medium text-zinc-700 dark:text-zinc-200 hover:bg-zinc-50 dark:hover:bg-zinc-900 transition-colors"
            >
              <ExternalLink className="w-3.5 h-3.5" aria-hidden="true" />
              View on GitHub
            </a>
          )}
          <Button variant="outline" size="sm" onClick={loadDetail} disabled={loading}>
            <RefreshCw className={`w-3.5 h-3.5 ${loading ? 'animate-spin' : ''}`} aria-hidden="true" />
            Refresh
          </Button>
          {isCatalogCurator && onOpenCuratorReview && (
            <Button
              variant="secondary"
              size="sm"
              onClick={() => onOpenCuratorReview(repo.id)}
            >
              <ShieldCheck className="w-3.5 h-3.5" aria-hidden="true" />
              Open Curator Review
            </Button>
          )}
          {isCatalogCurator && onOpenPromotion && (
            <Button
              variant="outline"
              size="sm"
              onClick={() => onOpenPromotion(repo.id)}
            >
              <PackageCheck className="w-3.5 h-3.5" aria-hidden="true" />
              Template Promotion
            </Button>
          )}
          {canEvaluate && (
            <Button
              variant="primary"
              size="sm"
              loading={evaluating}
              onClick={() => handleRunEvaluation(true)}
            >
              <Play className="w-3.5 h-3.5" aria-hidden="true" />
              {evalRun ? 'Re-run Static Evaluation' : 'Run Static Evaluation'}
            </Button>
          )}
        </div>
      </div>

      {/* Explicit Automated Evaluation Disclaimer */}
      <FeedbackBanner
        variant={
          repo.completenessState === 'needs_review'
            ? 'warning'
            : repo.completenessState === 'evaluation_incomplete'
              ? 'warning'
              : 'info'
        }
        title={completenessMeta.label}
        message={
          evalRun
            ? `${completenessMeta.detail} ${evalRun.checks.auditNotice}`
            : completenessMeta.detail
        }
      />

      {commitStale && (
        <FeedbackBanner
          variant="warning"
          title="Repository commit changed since last evaluation"
          message={`Latest synced commit is ${repo.latestCommitSha?.slice(0, 7)}, while the latest completed evaluation inspected ${(repo.lastEvaluatedCommitSha || evalRun?.repositoryCommitSha)?.slice(0, 7)}. Re-run static evaluation to inspect the current commit.`}
        />
      )}

      {evaluationHistory[0] &&
        evalRun &&
        evaluationHistory[0].id !== evalRun.id &&
        (evaluationHistory[0].evaluationStatus === 'failed' ||
          evaluationHistory[0].evaluationStatus === 'incomplete') && (
          <FeedbackBanner
            variant="warning"
            title="Recent re-evaluation attempt did not complete"
            message={`Attempt for commit ${evaluationHistory[0].repositoryCommitSha.slice(0, 7)} ended with status "${evaluationHistory[0].evaluationStatus}". Historical completed evaluation remains preserved.`}
          />
        )}

      {/* Human Curator Verification & Trust Status */}
      <SectionCard
        title="Trust Governance: Automated Evaluation vs. Human Curator Verification"
        description="Automated static analysis never constitutes human curator approval. Curator verification binds strictly to one inspected commit SHA and evaluation run."
        icon={ShieldCheck}
      >
        <div className="grid grid-cols-1 md:grid-cols-3 gap-4 text-xs">
          <div className="p-3 rounded-lg border border-zinc-200 dark:border-zinc-800 space-y-1">
            <div className="text-[11px] font-semibold uppercase tracking-wider text-zinc-500 dark:text-zinc-400">
              Automated Evaluation Result
            </div>
            <div className={`font-medium flex items-center gap-1.5 ${completenessMeta.toneClass}`}>
              <CompletenessIcon className="w-3.5 h-3.5 shrink-0" aria-hidden="true" />
              <span>{formatClassificationLabel(repo.suggestedClassification)}</span>
            </div>
            <p className="text-zinc-500 dark:text-zinc-400 tabular-nums">
              {evalRun
                ? `Run ${evalRun.id.slice(0, 8)} · Commit ${evalRun.repositoryCommitSha.slice(0, 7)}`
                : 'No completed automated run'}
            </p>
          </div>

          <div className="p-3 rounded-lg border border-zinc-200 dark:border-zinc-800 space-y-1">
            <div className="text-[11px] font-semibold uppercase tracking-wider text-zinc-500 dark:text-zinc-400">
              Human Curator Verification
            </div>
            <div className={`font-medium flex items-center gap-1.5 ${verifMeta.toneClass}`}>
              <VerifIcon className="w-3.5 h-3.5 shrink-0" aria-hidden="true" />
              <span>{verifMeta.label}</span>
            </div>
            <p className="text-zinc-500 dark:text-zinc-400">
              {verificationSummary.publicSummary
                ? verificationSummary.publicSummary
                : verificationSummary.staleReason
                  ? verificationSummary.staleReason
                  : verificationSummary.revocationReason
                    ? `Revoked: ${verificationSummary.revocationReason}`
                    : 'Not human-verified by a platform curator yet.'}
            </p>
          </div>

          <div className="p-3 rounded-lg border border-zinc-200 dark:border-zinc-800 space-y-1">
            <div className="text-[11px] font-semibold uppercase tracking-wider text-zinc-500 dark:text-zinc-400">
              Current Commit Status
            </div>
            <div className="font-medium text-zinc-900 dark:text-zinc-100 font-mono tabular-nums">
              HEAD: {repo.latestCommitSha ? repo.latestCommitSha.slice(0, 7) : 'unknown'}
            </div>
            <p className="text-zinc-500 dark:text-zinc-400">
              {verifiedMatchesCurrentCommit
                ? `Verified for exact commit ${verificationSummary.verifiedCommitSha!.slice(0, 7)} (${verificationSummary.policyVersion || 'policy'}).`
                : verificationSummary.verifiedCommitSha
                  ? `Last decision targeted commit ${verificationSummary.verifiedCommitSha.slice(0, 7)} (current commit is ${verificationSummary.effectiveStatus === 'revoked' ? 'revoked' : 'not verified'}).`
                  : 'No verified commit recorded for current HEAD.'}
            </p>
          </div>
        </div>

        <p className="mt-3 text-[11px] text-zinc-500 dark:text-zinc-400">
          {verificationSummary.trustDisclaimer}
        </p>

        {publicVerifications.length > 0 && (
          <div className="mt-4 pt-3 border-t border-zinc-200/80 dark:border-zinc-800 space-y-2">
            <div className="text-[11px] font-semibold uppercase tracking-wider text-zinc-500 dark:text-zinc-400">
              Public Verification History ({publicVerifications.length})
            </div>
            <div className="divide-y divide-zinc-200/70 dark:divide-zinc-800">
              {publicVerifications.map((v) => (
                <div
                  key={v.id}
                  className="py-2 flex flex-col sm:flex-row sm:items-center sm:justify-between gap-1 text-xs"
                >
                  <div className="space-y-0.5 min-w-0">
                    <div className="flex flex-wrap items-center gap-2">
                      <span className="font-medium uppercase text-zinc-900 dark:text-zinc-100">
                        {v.decision.replace(/_/g, ' ')}
                      </span>
                      <span className="font-mono text-zinc-500 dark:text-zinc-400">
                        commit {v.repositoryCommitSha.slice(0, 7)}
                      </span>
                      <span className="text-zinc-500 dark:text-zinc-400 tabular-nums">
                        Checklist: {v.checklistSummary.passed}/{v.checklistSummary.total} passed
                      </span>
                    </div>
                    {v.publicSummary && (
                      <p className="text-zinc-600 dark:text-zinc-400">{v.publicSummary}</p>
                    )}
                    {v.revocationReason && (
                      <p className="text-rose-700 dark:text-rose-300">
                        Revocation reason: {v.revocationReason}
                      </p>
                    )}
                  </div>
                  <span className="text-zinc-500 dark:text-zinc-400 tabular-nums shrink-0">
                    {formatRelativeTime(v.verifiedAt)}
                  </span>
                </div>
              ))}
            </div>
          </div>
        )}
      </SectionCard>

      {/* Application Template Promotion Status (Read-Only for Tenants, Actions for Curators) */}
      {promotionSummary && promoMeta && (
        <SectionCard
          title="Application Template Promotion"
          description="Only curator-verified, statically convertible repositories can be promoted into reusable Platform-Curated Application Templates. Catalog entries are never deployed directly."
          icon={PackageCheck}
        >
          <div className="flex flex-col lg:flex-row lg:items-center lg:justify-between gap-4 text-xs">
            <div className="space-y-1.5 min-w-0">
              <div className="flex flex-wrap items-center gap-2.5">
                <span className={`inline-flex items-center gap-1.5 font-medium ${promoMeta.toneClass}`}>
                  <PromoIcon className="w-4 h-4 shrink-0" aria-hidden="true" />
                  <span>{promoMeta.label}</span>
                </span>
                {promoBuildMeta && (
                  <span className={`font-medium ${promoBuildMeta.toneClass}`}>
                    · {promoBuildMeta.label}
                  </span>
                )}
                {promotionSummary.publishedTemplateName && (
                  <span className="font-mono text-zinc-700 dark:text-zinc-300">
                    · {promotionSummary.publishedTemplateName} v{promotionSummary.publishedVersionNumber || 1}
                    {promotionSummary.publishedCommitSha
                      ? ` (@ ${promotionSummary.publishedCommitSha.slice(0, 7)})`
                      : ''}
                  </span>
                )}
                {promotionSummary.updateAvailableForNewCommit && (
                  <span className="text-amber-700 dark:text-amber-300 font-medium">
                    · New commit available for template upgrade
                  </span>
                )}
              </div>

              {promotionSummary.publicReviewSummary && (
                <p className="text-zinc-600 dark:text-zinc-400">
                  {promotionSummary.publicReviewSummary}
                </p>
              )}

              {!promotionSummary.eligibleForPromotion && promotionSummary.eligibilityBlockers.length > 0 && (
                <p className="text-amber-700 dark:text-amber-300">
                  Promotion blocker: {promotionSummary.eligibilityBlockers[0]}
                </p>
              )}

              {promotionSummary.staleReason && (
                <p className="text-amber-700 dark:text-amber-300">
                  {promotionSummary.staleReason}
                </p>
              )}
            </div>

            {isCatalogCurator && onOpenPromotion && (
              <Button
                variant="outline"
                size="sm"
                onClick={() => onOpenPromotion(repo.id)}
              >
                <PackageCheck className="w-3.5 h-3.5" aria-hidden="true" />
                {promotionSummary.activeCandidateId
                  ? 'Review Promotion Candidate'
                  : 'Promote to Template'}
              </Button>
            )}
          </div>
        </SectionCard>
      )}

      {/* 8 Human-Readable Evaluation Sections */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
        {/* 1. What this project does */}
        <SectionCard title="1. What this project does" icon={Info}>
          <p className="text-xs sm:text-sm text-zinc-700 dark:text-zinc-300 leading-relaxed">
            {humanSummary.whatItDoes}
          </p>
          {repo.topics.length > 0 && (
            <p className="mt-3 text-[11px] text-zinc-500 dark:text-zinc-400">
              Topics: {repo.topics.join(', ')}
            </p>
          )}
        </SectionCard>

        {/* 2. Where it can run */}
        <SectionCard title="2. Where it can run" icon={Cloud}>
          <p className="text-xs sm:text-sm font-medium text-zinc-900 dark:text-zinc-100">
            {humanSummary.whereItCanRun}
          </p>
          {evalRun && (
            <p className="mt-2 text-xs text-zinc-600 dark:text-zinc-400">
              Complexity: <span className="font-medium capitalize">{evalRun.complexity}</span> · ClareOS Engine Compatible:{' '}
              <span className="font-medium">
                {evalRun.buildManifest.clareosEngineCompatible ? 'Yes (within Worker capabilities)' : 'No'}
              </span>
            </p>
          )}
        </SectionCard>

        {/* 3. Cloudflare resources needed */}
        <SectionCard title="3. Cloudflare resources needed" icon={Layers}>
          <ul className="space-y-1.5 text-xs text-zinc-700 dark:text-zinc-300 list-disc pl-4">
            {humanSummary.cloudflareResourcesNeeded.map((item, idx) => (
              <li key={idx}>{item}</li>
            ))}
          </ul>
          {evalRun && (
            <div className="mt-4 pt-3 border-t border-zinc-200/80 dark:border-zinc-800 space-y-1.5">
              <div className="text-[11px] font-semibold uppercase tracking-wider text-zinc-500 dark:text-zinc-400">
                ClareOS Service Support Breakdown
              </div>
              <div className="grid grid-cols-1 sm:grid-cols-2 gap-1.5 text-xs">
                {evalRun.supportedServices
                  .filter((s) => s.detectedInRepo)
                  .map((svc) => (
                    <div
                      key={svc.service}
                      className="flex items-center justify-between gap-2 px-2.5 py-1.5 rounded-lg border border-zinc-200/80 dark:border-zinc-800"
                    >
                      <span className="font-medium text-zinc-800 dark:text-zinc-200">{svc.label}</span>
                      <span
                        className={
                          svc.supportedByClareos
                            ? 'text-emerald-700 dark:text-emerald-300 font-medium'
                            : 'text-rose-700 dark:text-rose-300 font-medium'
                        }
                      >
                        {svc.supportedByClareos ? 'Supported' : 'Not supported'}
                      </span>
                    </div>
                  ))}
              </div>
            </div>
          )}
        </SectionCard>

        {/* 4. External services needed */}
        <SectionCard title="4. External services needed" icon={KeyRound}>
          <ul className="space-y-1.5 text-xs text-zinc-700 dark:text-zinc-300 list-disc pl-4">
            {humanSummary.externalServicesNeeded.map((item, idx) => (
              <li key={idx}>{item}</li>
            ))}
          </ul>
          {evalRun && evalRun.environmentVariables.length > 0 && (
            <div className="mt-4 pt-3 border-t border-zinc-200/80 dark:border-zinc-800 space-y-1">
              <div className="text-[11px] font-semibold uppercase tracking-wider text-zinc-500 dark:text-zinc-400">
                Environment Variables Detected ({evalRun.environmentVariables.length})
              </div>
              <div className="space-y-1 text-xs">
                {evalRun.environmentVariables.slice(0, 12).map((v, idx) => (
                  <div key={`${v.name}-${idx}`} className="flex items-center justify-between gap-2 font-mono">
                    <span className="text-zinc-800 dark:text-zinc-200">{v.name}</span>
                    <span className="text-zinc-500 dark:text-zinc-400 text-[11px]">
                      {v.source} · {v.classification.replace(/_/g, ' ')}
                    </span>
                  </div>
                ))}
              </div>
            </div>
          )}
        </SectionCard>

        {/* 5. Build and deployment requirements */}
        <SectionCard title="5. Build and deployment requirements" icon={Hammer}>
          <ul className="space-y-1.5 text-xs text-zinc-700 dark:text-zinc-300 list-disc pl-4">
            {humanSummary.buildAndDeploymentRequirements.map((item, idx) => (
              <li key={idx}>{item}</li>
            ))}
          </ul>
          {evalRun && evalRun.buildManifest.lifecycleScripts.length > 0 && (
            <div className="mt-3 pt-3 border-t border-zinc-200/80 dark:border-zinc-800 text-xs text-amber-700 dark:text-amber-300">
              Lifecycle scripts present (not executed by ClareOS):{' '}
              {evalRun.buildManifest.lifecycleScripts.map((s) => s.name).join(', ')}
            </div>
          )}
        </SectionCard>

        {/* 6. Security and dependency notices */}
        <SectionCard title="6. Security and dependency notices" icon={ShieldAlert}>
          <ul className="space-y-1.5 text-xs text-zinc-700 dark:text-zinc-300 list-disc pl-4">
            {humanSummary.securityAndDependencyNotices.map((item, idx) => (
              <li key={idx}>{item}</li>
            ))}
          </ul>
          {evalRun && (
            <div className="mt-3 pt-3 border-t border-zinc-200/80 dark:border-zinc-800 flex items-center gap-2 text-xs text-zinc-600 dark:text-zinc-400">
              <Scale className="w-3.5 h-3.5 shrink-0" aria-hidden="true" />
              <span>
                Commercial clearance:{' '}
                <strong className="text-zinc-900 dark:text-zinc-100">
                  {evalRun.licenseFindings.isClearForCommercialUse
                    ? 'Permissive open-source licence'
                    : 'Requires legal review / not confirmed permissive'}
                </strong>
              </span>
            </div>
          )}
        </SectionCard>

        {/* 7. Evaluation evidence */}
        <SectionCard title="7. Evaluation evidence" icon={FileCode2}>
          <ul className="space-y-1.5 text-xs text-zinc-700 dark:text-zinc-300 list-disc pl-4">
            {humanSummary.evaluationEvidenceSummary.map((item, idx) => (
              <li key={idx}>{item}</li>
            ))}
          </ul>
        </SectionCard>

        {/* 8. What is not yet supported */}
        <SectionCard title="8. What is not yet supported" icon={ServerOff}>
          <ul className="space-y-1.5 text-xs text-zinc-700 dark:text-zinc-300 list-disc pl-4">
            {humanSummary.notYetSupported.map((item, idx) => (
              <li key={idx}>{item}</li>
            ))}
          </ul>
        </SectionCard>
      </div>

      {/* Immutable Evaluation History */}
      <SectionCard
        title="Immutable Evaluation Run History"
        description="Historical evaluation runs are preserved per inspected commit SHA and never overwritten."
        icon={History}
        noPadding
      >
        {evaluationHistory.length === 0 ? (
          <div className="p-5 text-xs text-zinc-500 dark:text-zinc-400 flex items-center gap-2">
            <HelpCircle className="w-4 h-4 shrink-0" aria-hidden="true" />
            <span>No static evaluation runs recorded for this catalog entry yet.</span>
          </div>
        ) : (
          <div className="divide-y divide-zinc-200/80 dark:divide-zinc-800">
            {evaluationHistory.map((run) => (
              <div
                key={run.id}
                className="px-4 py-3 flex flex-col sm:flex-row sm:items-center sm:justify-between gap-2 text-xs"
              >
                <div className="space-y-0.5 min-w-0">
                  <div className="flex flex-wrap items-center gap-2">
                    <span className="inline-flex items-center gap-1 font-mono text-zinc-900 dark:text-zinc-100">
                      <GitCommit className="w-3.5 h-3.5 text-zinc-400" aria-hidden="true" />
                      {run.repositoryCommitSha.slice(0, 12)}
                    </span>
                    <span className="font-medium text-zinc-800 dark:text-zinc-200">
                      {formatClassificationLabel(run.suggestedClassification)}
                    </span>
                    <span className="text-zinc-500 dark:text-zinc-400 capitalize">
                      Status: {run.evaluationStatus}
                    </span>
                  </div>
                  <p className="text-zinc-500 dark:text-zinc-400">
                    Target: {run.deploymentTarget} · Evaluator {run.evaluatorVersion} · Inspected{' '}
                    {run.checks.filesInspected.length} file(s)
                  </p>
                </div>
                <div className="text-zinc-500 dark:text-zinc-400 tabular-nums shrink-0">
                  {run.evaluatedAt ? formatRelativeTime(run.evaluatedAt) : formatRelativeTime(run.createdAt)}
                </div>
              </div>
            ))}
          </div>
        )}
      </SectionCard>
    </div>
  );
}

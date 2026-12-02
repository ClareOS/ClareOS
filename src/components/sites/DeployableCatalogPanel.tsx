import { useCallback, useEffect, useState } from 'react';
import {
  Cloud,
  ExternalLink,
  GitBranch,
  Hammer,
  KeyRound,
  Loader2,
  PackageCheck,
  Play,
  RefreshCw,
  Scale,
  Search,
  ShieldAlert,
  ShieldCheck,
} from 'lucide-react';
import { apiFetch, formatRelativeTime } from '../../lib/api';
import type {
  CatalogClassification,
  CatalogCuratorPromotionsQueueResponse,
  CatalogCuratorQueueResponse,
  CatalogDeploymentTarget,
  CatalogEvaluationStatus,
  CatalogRepositoriesListResponse,
  CatalogVerificationLifecycleStatus,
  PermissionKey,
  Role,
} from '../../types/api';
import { Button } from '../ui/Button';
import { Card, MetricCard } from '../ui/Card';
import { EmptyState } from '../ui/EmptyState';
import { FeedbackBanner } from '../ui/FeedbackBanner';
import { Input, Select } from '../ui/FormControls';
import { useToast } from '../ui/ToastProvider';
import {
  CatalogPromotionPanel,
  formatBuildClassification,
  promotionStatusDisplay,
} from './CatalogPromotionPanel';
import {
  CatalogRepositoryDetailPanel,
  completenessBadgeMeta,
  formatClassificationLabel,
  sanitizeExternalGithubUrl,
} from './CatalogRepositoryDetailPanel';
import { CuratorReviewPanel, verificationStatusDisplay } from './CuratorReviewPanel';

interface DeployableCatalogPanelProps {
  userRole: Role;
  userPermissions?: PermissionKey[];
  isCatalogCurator?: boolean;
}

function formatTargetShort(target: CatalogDeploymentTarget | undefined): string {
  switch (target) {
    case 'cloudflare_workers':
      return 'Cloudflare Workers';
    case 'workers_with_static_assets':
      return 'Workers + Static Assets';
    case 'cloudflare_pages':
      return 'Cloudflare Pages';
    case 'hybrid_framework':
      return 'Hybrid / Meta-Framework';
    case 'unsupported_or_unclear':
      return 'Unsupported / Unclear';
    default:
      return 'Pending evaluation';
  }
}

export function DeployableCatalogPanel({
  userRole,
  userPermissions,
  isCatalogCurator = false,
}: DeployableCatalogPanelProps) {
  const toast = useToast();
  const [data, setData] = useState<CatalogRepositoriesListResponse | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  const [search, setSearch] = useState('');
  const [classification, setClassification] = useState<CatalogClassification | 'all'>('all');
  const [evaluationStatus, setEvaluationStatus] = useState<CatalogEvaluationStatus | 'all'>('all');
  const [verificationStatus, setVerificationStatus] = useState<
    CatalogVerificationLifecycleStatus | 'all'
  >('all');
  const [deploymentTarget, setDeploymentTarget] = useState<CatalogDeploymentTarget | 'all'>('all');
  const [officialOnly, setOfficialOnly] = useState(false);

  const [selectedRepoId, setSelectedRepoId] = useState<string | null>(null);
  const [curatorReviewRepoId, setCuratorReviewRepoId] = useState<string | null>(null);
  const [promotionReviewRepoId, setPromotionReviewRepoId] = useState<string | null>(null);
  const [subView, setSubView] = useState<'browse' | 'curator_queue' | 'promotion_queue'>('browse');
  const [queueData, setQueueData] = useState<CatalogCuratorQueueResponse | null>(null);
  const [queueLoading, setQueueLoading] = useState(false);
  const [queueError, setQueueError] = useState<string | null>(null);
  const [promoQueueData, setPromoQueueData] =
    useState<CatalogCuratorPromotionsQueueResponse | null>(null);
  const [promoQueueLoading, setPromoQueueLoading] = useState(false);
  const [promoQueueError, setPromoQueueError] = useState<string | null>(null);

  const [evaluatingId, setEvaluatingId] = useState<string | null>(null);
  const [syncing, setSyncing] = useState(false);

  const canTriggerEvaluation = userPermissions
    ? userPermissions.includes('projects.write')
    : userRole !== 'viewer';

  const loadCatalog = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const qs = new URLSearchParams();
      if (search.trim()) qs.set('search', search.trim());
      if (classification !== 'all') qs.set('classification', classification);
      if (evaluationStatus !== 'all') qs.set('evaluationStatus', evaluationStatus);
      if (verificationStatus !== 'all') qs.set('verificationStatus', verificationStatus);
      if (deploymentTarget !== 'all') qs.set('deploymentTarget', deploymentTarget);
      if (officialOnly) qs.set('officialOnly', 'true');
      qs.set('limit', '50');
      const res = await apiFetch<CatalogRepositoriesListResponse>(
        `/api/catalog/repositories?${qs.toString()}`
      );
      setData(res);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to load Deployable Repository Catalog.');
    } finally {
      setLoading(false);
    }
  }, [search, classification, evaluationStatus, verificationStatus, deploymentTarget, officialOnly]);

  const loadCuratorQueue = useCallback(async () => {
    if (!isCatalogCurator) return;
    setQueueLoading(true);
    setQueueError(null);
    try {
      const res = await apiFetch<CatalogCuratorQueueResponse>('/api/catalog/curator/queue');
      setQueueData(res);
    } catch (err) {
      setQueueError(err instanceof Error ? err.message : 'Unable to load curator review queue.');
    } finally {
      setQueueLoading(false);
    }
  }, [isCatalogCurator]);

  const loadPromotionQueue = useCallback(async () => {
    if (!isCatalogCurator) return;
    setPromoQueueLoading(true);
    setPromoQueueError(null);
    try {
      const res = await apiFetch<CatalogCuratorPromotionsQueueResponse>(
        '/api/catalog/curator/promotions'
      );
      setPromoQueueData(res);
    } catch (err) {
      setPromoQueueError(
        err instanceof Error ? err.message : 'Unable to load template promotion queue.'
      );
    } finally {
      setPromoQueueLoading(false);
    }
  }, [isCatalogCurator]);

  useEffect(() => {
    loadCatalog();
  }, [loadCatalog]);

  useEffect(() => {
    if (isCatalogCurator && subView === 'curator_queue') {
      loadCuratorQueue();
    } else if (isCatalogCurator && subView === 'promotion_queue') {
      loadPromotionQueue();
    } else if (!isCatalogCurator && subView !== 'browse') {
      setSubView('browse');
      setCuratorReviewRepoId(null);
      setPromotionReviewRepoId(null);
    }
  }, [isCatalogCurator, subView, loadCuratorQueue, loadPromotionQueue]);

  const handleEvaluateRepo = async (repoId: string) => {
    setEvaluatingId(repoId);
    try {
      await apiFetch(`/api/catalog/repositories/${encodeURIComponent(repoId)}/evaluate`, {
        method: 'POST',
        body: JSON.stringify({ refreshCommit: true }),
      });
      toast.success('Static compatibility evaluation completed.');
      await loadCatalog();
    } catch (err) {
      toast.error(err instanceof Error ? err.message : 'Unable to evaluate catalog repository.');
    } finally {
      setEvaluatingId(null);
    }
  };

  const handleSyncCatalog = async () => {
    setSyncing(true);
    try {
      const res = await apiFetch<{
        sync: {
          status: string;
          discoveredCount: number;
          updatedCount: number;
          errorMessage: string | null;
        };
      }>('/api/catalog/discovery/sync', {
        method: 'POST',
        body: JSON.stringify({ sourceType: 'cloudflare_org', maxPages: 1, perPage: 15 }),
      });
      if (res.sync.status === 'rate_limited') {
        toast.info(res.sync.errorMessage || 'GitHub API rate limit reached during catalog sync.');
      } else {
        toast.success(
          `Catalog discovery synced (${res.sync.discoveredCount} new, ${res.sync.updatedCount} updated).`
        );
      }
      await loadCatalog();
    } catch (err) {
      toast.error(err instanceof Error ? err.message : 'Unable to sync GitHub repository catalog.');
    } finally {
      setSyncing(false);
    }
  };

  if (promotionReviewRepoId && isCatalogCurator) {
    return (
      <CatalogPromotionPanel
        repositoryId={promotionReviewRepoId}
        onBack={() => setPromotionReviewRepoId(null)}
        onUpdated={() => {
          loadCatalog();
          loadPromotionQueue();
        }}
      />
    );
  }

  if (curatorReviewRepoId && isCatalogCurator) {
    return (
      <CuratorReviewPanel
        repositoryId={curatorReviewRepoId}
        onBack={() => setCuratorReviewRepoId(null)}
        onUpdated={() => {
          loadCatalog();
          loadCuratorQueue();
        }}
        onOpenPromotion={(repoId) => {
          setCuratorReviewRepoId(null);
          setPromotionReviewRepoId(repoId);
        }}
      />
    );
  }

  if (selectedRepoId) {
    return (
      <CatalogRepositoryDetailPanel
        repositoryId={selectedRepoId}
        canEvaluate={canTriggerEvaluation}
        isCatalogCurator={isCatalogCurator}
        onBack={() => setSelectedRepoId(null)}
        onEvaluated={loadCatalog}
        onOpenCuratorReview={
          isCatalogCurator
            ? (repoId) => {
                setSelectedRepoId(null);
                setCuratorReviewRepoId(repoId);
              }
            : undefined
        }
        onOpenPromotion={
          isCatalogCurator
            ? (repoId) => {
                setSelectedRepoId(null);
                setPromotionReviewRepoId(repoId);
              }
            : undefined
        }
      />
    );
  }

  return (
    <div className="space-y-5">
      {/* Header & Disclaimer */}
      <FeedbackBanner
        variant="info"
        title="Automated Static Compatibility Evaluation"
        message="Catalog classifications and readiness signals reflect bounded static GitHub inspection only — never executed repository code, automatic admin curation, or live deployment verification. Human curator verification applies strictly to the exact reviewed commit SHA."
        action={
          <div className="flex flex-wrap items-center gap-2">
            {isCatalogCurator && (
              <div
                role="group"
                aria-label="Catalog workspace mode"
                className="inline-flex items-center rounded-lg border border-zinc-200 dark:border-zinc-800 bg-zinc-50 dark:bg-zinc-900 p-0.5"
              >
                <button
                  type="button"
                  onClick={() => setSubView('browse')}
                  className={`px-2.5 py-1 rounded-md text-xs font-medium transition-colors ${
                    subView === 'browse'
                      ? 'bg-white dark:bg-zinc-800 text-zinc-950 dark:text-zinc-50 shadow-xs'
                      : 'text-zinc-600 dark:text-zinc-400 hover:text-zinc-900 dark:hover:text-zinc-100'
                  }`}
                >
                  Catalog Browse
                </button>
                <button
                  type="button"
                  onClick={() => setSubView('curator_queue')}
                  className={`inline-flex items-center gap-1 px-2.5 py-1 rounded-md text-xs font-medium transition-colors ${
                    subView === 'curator_queue'
                      ? 'bg-white dark:bg-zinc-800 text-zinc-950 dark:text-zinc-50 shadow-xs'
                      : 'text-zinc-600 dark:text-zinc-400 hover:text-zinc-900 dark:hover:text-zinc-100'
                  }`}
                >
                  <ShieldCheck className="w-3.5 h-3.5" aria-hidden="true" />
                  Curator Review Queue
                </button>
                <button
                  type="button"
                  onClick={() => setSubView('promotion_queue')}
                  className={`inline-flex items-center gap-1 px-2.5 py-1 rounded-md text-xs font-medium transition-colors ${
                    subView === 'promotion_queue'
                      ? 'bg-white dark:bg-zinc-800 text-zinc-950 dark:text-zinc-50 shadow-xs'
                      : 'text-zinc-600 dark:text-zinc-400 hover:text-zinc-900 dark:hover:text-zinc-100'
                  }`}
                >
                  <PackageCheck className="w-3.5 h-3.5" aria-hidden="true" />
                  Template Promotions
                </button>
              </div>
            )}
            {canTriggerEvaluation && subView === 'browse' && (
              <Button variant="outline" size="xs" loading={syncing} onClick={handleSyncCatalog}>
                <RefreshCw className="w-3.5 h-3.5" aria-hidden="true" />
                Sync Official Catalog
              </Button>
            )}
          </div>
        }
      />

      {isCatalogCurator && subView === 'promotion_queue' ? (
        <div className="space-y-4">
          {promoQueueError && (
            <FeedbackBanner
              variant="error"
              title="Unable to load Template Promotion Queue"
              message={promoQueueError}
              action={
                <Button variant="outline" size="xs" onClick={loadPromotionQueue}>
                  Retry
                </Button>
              }
            />
          )}

          <div className="grid grid-cols-2 lg:grid-cols-6 gap-3">
            <MetricCard
              label="Ready to Promote"
              value={promoQueueData ? promoQueueData.summary.readyToPromoteCount : '—'}
              hint="Verified & convertible"
            />
            <MetricCard
              label="Ready for Review"
              value={promoQueueData ? promoQueueData.summary.readyForReviewCount : '—'}
              hint="Awaiting publish review"
            />
            <MetricCard
              label="Validation Failed"
              value={promoQueueData ? promoQueueData.summary.validationFailedCount : '—'}
              hint="Blocked by safety rules"
              variant={promoQueueData && promoQueueData.summary.validationFailedCount > 0 ? 'amber' : undefined}
            />
            <MetricCard
              label="Changes Requested"
              value={promoQueueData ? promoQueueData.summary.changesRequestedCount : '—'}
              hint="Needs remediation"
            />
            <MetricCard
              label="Stale Candidates"
              value={promoQueueData ? promoQueueData.summary.staleCount : '—'}
              hint="Commit or approval changed"
              variant={promoQueueData && promoQueueData.summary.staleCount > 0 ? 'amber' : undefined}
            />
            <MetricCard
              label="Published"
              value={promoQueueData ? promoQueueData.summary.publishedCount : '—'}
              hint="Active catalog templates"
              variant={promoQueueData && promoQueueData.summary.publishedCount > 0 ? 'emerald' : undefined}
            />
          </div>

          {promoQueueLoading && !promoQueueData ? (
            <Card>
              <div className="p-10 flex items-center justify-center gap-2 text-xs text-zinc-500">
                <Loader2 className="w-4 h-4 animate-spin text-orange-600 dark:text-orange-400" aria-hidden="true" />
                <span>Loading template promotion queue...</span>
              </div>
            </Card>
          ) : !promoQueueData ||
            (promoQueueData.eligibleRepositories.length === 0 && promoQueueData.candidates.length === 0) ? (
            <EmptyState
              icon={PackageCheck}
              title="No promotion candidates or eligible repositories yet"
              description="Approve a deployable repository commit in the Curator Review Queue to unlock template promotion."
            />
          ) : (
            <div className="space-y-4">
              {promoQueueData.eligibleRepositories.length > 0 && (
                <div className="space-y-2.5">
                  <h3 className="text-xs font-semibold uppercase tracking-wider text-zinc-500 dark:text-zinc-400">
                    Verified Repositories Eligible for Promotion ({promoQueueData.eligibleRepositories.length})
                  </h3>
                  {promoQueueData.eligibleRepositories.map((item) => {
                    const buildMeta = formatBuildClassification(item.eligibility.buildClassification);
                    return (
                      <Card key={item.repository.id}>
                        <div className="flex flex-col lg:flex-row lg:items-center lg:justify-between gap-3">
                          <div className="space-y-1 min-w-0">
                            <div className="flex flex-wrap items-center gap-2.5">
                              <span className="text-sm font-semibold text-zinc-950 dark:text-zinc-50">
                                {item.repository.repoFullName}
                                {item.repository.subdirPath ? ` / ${item.repository.subdirPath}` : ''}
                              </span>
                              <span className={`text-xs font-medium ${buildMeta.toneClass}`}>
                                {buildMeta.label}
                              </span>
                              {item.promotionSummary.publishedTemplateName && (
                                <span className="text-xs font-mono text-emerald-700 dark:text-emerald-300">
                                  Published v{item.promotionSummary.publishedVersionNumber}
                                </span>
                              )}
                            </div>
                            <p className="text-xs text-zinc-600 dark:text-zinc-400">
                              Commit{' '}
                              <span className="font-mono">
                                {item.repository.latestCommitSha?.slice(0, 7) || 'unknown'}
                              </span>{' '}
                              · Mode:{' '}
                              {item.eligibility.promotionMode === 'new_version'
                                ? 'Upgrade to new template version'
                                : 'Initial platform template'}
                            </p>
                          </div>
                          <div className="flex items-center gap-2 shrink-0">
                            <Button
                              variant="primary"
                              size="xs"
                              onClick={() => setPromotionReviewRepoId(item.repository.id)}
                            >
                              <PackageCheck className="w-3.5 h-3.5" aria-hidden="true" />
                              {item.promotionSummary.activeCandidateId
                                ? 'Review Candidate'
                                : 'Promote to Template'}
                            </Button>
                          </div>
                        </div>
                      </Card>
                    );
                  })}
                </div>
              )}

              {promoQueueData.candidates.length > 0 && (
                <div className="space-y-2.5">
                  <h3 className="text-xs font-semibold uppercase tracking-wider text-zinc-500 dark:text-zinc-400">
                    Promotion Candidates History ({promoQueueData.candidates.length})
                  </h3>
                  {promoQueueData.candidates.map((cand) => {
                    const pMeta = promotionStatusDisplay(cand.lifecycleStatus);
                    const PIcon = pMeta.Icon;
                    return (
                      <Card key={cand.id}>
                        <div className="flex flex-col lg:flex-row lg:items-center lg:justify-between gap-3">
                          <div className="space-y-1 min-w-0">
                            <div className="flex flex-wrap items-center gap-2.5">
                              <span className="text-sm font-semibold text-zinc-950 dark:text-zinc-50">
                                {cand.templateName}
                              </span>
                              <span className={`inline-flex items-center gap-1 text-xs font-medium ${pMeta.toneClass}`}>
                                <PIcon className="w-3.5 h-3.5" aria-hidden="true" />
                                <span>{pMeta.label}</span>
                              </span>
                            </div>
                            <p className="text-xs text-zinc-600 dark:text-zinc-400">
                              {cand.repoFullName}
                              {cand.subdirPath ? ` / ${cand.subdirPath}` : ''} · commit{' '}
                              <span className="font-mono">{cand.sourceCommitSha.slice(0, 7)}</span> ·{' '}
                              {formatRelativeTime(cand.updatedAt)}
                            </p>
                          </div>
                          <Button
                            variant="outline"
                            size="xs"
                            onClick={() => setPromotionReviewRepoId(cand.catalogRepositoryId)}
                          >
                            Open Promotion Workspace
                          </Button>
                        </div>
                      </Card>
                    );
                  })}
                </div>
              )}
            </div>
          )}
        </div>
      ) : isCatalogCurator && subView === 'curator_queue' ? (
        <div className="space-y-4">
          {queueError && (
            <FeedbackBanner
              variant="error"
              title="Unable to load Curator Review Queue"
              message={queueError}
              action={
                <Button variant="outline" size="xs" onClick={loadCuratorQueue}>
                  Retry
                </Button>
              }
            />
          )}

          <div className="grid grid-cols-2 lg:grid-cols-5 gap-3">
            <MetricCard
              label="Pending Review"
              value={queueData ? queueData.summary.pendingReviewCount : '—'}
              hint="Awaiting curator evaluation"
            />
            <MetricCard
              label="Stale Verification"
              value={queueData ? queueData.summary.staleCount : '—'}
              hint="New commit or evaluation"
              variant={queueData && queueData.summary.staleCount > 0 ? 'amber' : undefined}
            />
            <MetricCard
              label="In Curator Review"
              value={queueData ? queueData.summary.inReviewCount : '—'}
              hint="Active review claims"
            />
            <MetricCard
              label="Changes Requested"
              value={queueData ? queueData.summary.changesRequestedCount : '—'}
              hint="Blocked pending remediation"
            />
            <MetricCard
              label="Curator Verified"
              value={queueData ? queueData.summary.approvedCount : '—'}
              hint="Current commit approved"
              variant={queueData && queueData.summary.approvedCount > 0 ? 'emerald' : undefined}
            />
          </div>

          {queueLoading && !queueData ? (
            <Card>
              <div className="p-10 flex items-center justify-center gap-2 text-xs text-zinc-500">
                <Loader2 className="w-4 h-4 animate-spin text-orange-600 dark:text-orange-400" aria-hidden="true" />
                <span>Loading curator review queue...</span>
              </div>
            </Card>
          ) : !queueData || queueData.queue.length === 0 ? (
            <EmptyState
              icon={ShieldCheck}
              title="No entries in curator queue"
              description="Discover and evaluate repositories in Catalog Browse to populate the platform curator queue."
            />
          ) : (
            <div className="space-y-3">
              {queueData.queue.map((item) => {
                const repo = item.repository;
                const verifMeta = verificationStatusDisplay(
                  item.verificationSummary.effectiveStatus,
                  item.verificationSummary.verifiedCommitSha
                );
                const VerifIcon = verifMeta.Icon;
                const categoryLabelMap: Record<string, string> = {
                  stale_verification: 'Stale verification',
                  changes_requested: 'Changes requested',
                  in_review: 'In review',
                  ready_for_review: 'Ready for review',
                  blocked_or_incomplete: 'Blocked / incomplete',
                  verified: 'Current commit verified',
                };
                return (
                  <Card key={repo.id}>
                    <div className="flex flex-col lg:flex-row lg:items-center lg:justify-between gap-3">
                      <div className="min-w-0 space-y-1">
                        <div className="flex flex-wrap items-center gap-2.5">
                          <span className="text-sm font-semibold text-zinc-950 dark:text-zinc-50">
                            {repo.repoFullName}
                            {repo.subdirPath ? ` / ${repo.subdirPath}` : ''}
                          </span>
                          <span className="text-[11px] font-medium text-zinc-600 dark:text-zinc-300">
                            {categoryLabelMap[item.queueCategory] || item.queueCategory}
                          </span>
                          <span className={`inline-flex items-center gap-1 text-xs font-medium ${verifMeta.toneClass}`}>
                            <VerifIcon className="w-3.5 h-3.5" aria-hidden="true" />
                            <span>{verifMeta.label}</span>
                          </span>
                        </div>
                        <p className="text-xs text-zinc-600 dark:text-zinc-400">
                          Commit{' '}
                          <span className="font-mono">{repo.latestCommitSha?.slice(0, 7) || 'unknown'}</span> ·{' '}
                          {formatClassificationLabel(repo.suggestedClassification)} ·{' '}
                          {item.eligibility.eligible
                            ? 'Eligible for approval decision'
                            : `Approval blocked: ${item.eligibility.blockers[0] || 'policy checks pending'}`}
                        </p>
                      </div>
                      <div className="flex items-center gap-2 shrink-0">
                        <Button
                          variant="outline"
                          size="xs"
                          onClick={() => setSelectedRepoId(repo.id)}
                        >
                          Compatibility Report
                        </Button>
                        <Button
                          variant="primary"
                          size="xs"
                          onClick={() => setCuratorReviewRepoId(repo.id)}
                        >
                          <ShieldCheck className="w-3.5 h-3.5" aria-hidden="true" />
                          Review Entry
                        </Button>
                      </div>
                    </div>
                  </Card>
                );
              })}
            </div>
          )}
        </div>
      ) : (
        <>
          {error && (
            <FeedbackBanner
              variant="error"
              title="Unable to load Deployable Catalog"
              message={error}
              action={
                <Button variant="outline" size="xs" onClick={loadCatalog}>
                  Retry
                </Button>
              }
            />
          )}

          {/* Summary KPIs */}
          <div className="grid grid-cols-2 lg:grid-cols-4 gap-3 sm:gap-4">
            <MetricCard
              label="Catalog Repositories"
              value={data ? data.summary.totalCatalogEntries : '—'}
              hint="Discovered GitHub & monorepo entries"
            />
            <MetricCard
              label="Evaluated"
              value={data ? data.summary.evaluatedCount : '—'}
              hint={data ? `${data.summary.notEvaluatedCount} not evaluated yet` : 'Completed static runs'}
            />
            <MetricCard
              label="Automated Candidates"
              value={data ? data.summary.automatedReadyCandidatesCount : '—'}
              hint="Automated check only (not admin-approved)"
              variant={data && data.summary.automatedReadyCandidatesCount > 0 ? 'emerald' : undefined}
            />
            <MetricCard
              label="Needs Review / Incomplete"
              value={data ? data.summary.needsReviewCount + data.summary.incompleteCount : '—'}
              hint={
                data
                  ? `${data.summary.incompleteCount} incomplete · ${data.summary.needsReviewCount} flagged`
                  : 'Manual inspection advised'
              }
              variant={
                data && data.summary.needsReviewCount + data.summary.incompleteCount > 0 ? 'amber' : undefined
              }
            />
          </div>

          {/* Filters */}
          <Card padding="sm">
            <div className="grid grid-cols-1 md:grid-cols-2 xl:grid-cols-6 gap-2.5 items-center">
              <div className="relative xl:col-span-2">
                <Search
                  className="w-3.5 h-3.5 text-zinc-400 absolute left-3 top-1/2 -translate-y-1/2 pointer-events-none"
                  aria-hidden="true"
                />
                <Input
                  compact
                  value={search}
                  onChange={(e) => setSearch(e.target.value)}
                  placeholder="Search repository, subdir, or description..."
                  className="pl-8"
                  aria-label="Search deployable catalog"
                />
              </div>

              <Select
                compact
                aria-label="Filter by suggested classification"
                value={classification}
                onChange={(e) => setClassification(e.target.value as CatalogClassification | 'all')}
              >
                <option value="all">All Classifications</option>
                <option value="ready_to_deploy">Automated deployment candidate</option>
                <option value="deployable_with_config">Deployable with configuration</option>
                <option value="requires_external_services">Requires external services</option>
                <option value="requires_manual_migration">Requires manual migration</option>
                <option value="example_or_starter">Example or starter</option>
                <option value="framework_or_library">Framework or library</option>
                <option value="not_deployable">Not deployable</option>
                <option value="needs_review">Needs review</option>
                <option value="deprecated">Deprecated</option>
              </Select>

              <Select
                compact
                aria-label="Filter by evaluation status"
                value={evaluationStatus}
                onChange={(e) => setEvaluationStatus(e.target.value as CatalogEvaluationStatus | 'all')}
              >
                <option value="all">All Evaluation States</option>
                <option value="completed">Evaluation completed</option>
                <option value="incomplete">Evaluation incomplete</option>
                <option value="not_evaluated">Not evaluated</option>
                <option value="failed">Evaluation failed</option>
              </Select>

              <Select
                compact
                aria-label="Filter by curator verification status"
                value={verificationStatus}
                onChange={(e) =>
                  setVerificationStatus(e.target.value as CatalogVerificationLifecycleStatus | 'all')
                }
              >
                <option value="all">All Verification States</option>
                <option value="approved">Curator verified</option>
                <option value="not_reviewed">Automatically evaluated</option>
                <option value="in_review">In curator review</option>
                <option value="changes_requested">Changes requested</option>
                <option value="rejected">Rejected</option>
                <option value="revoked">Verification revoked</option>
                <option value="stale">Verification stale</option>
              </Select>

              <div className="flex items-center justify-between gap-2">
                <Select
                  compact
                  aria-label="Filter by deployment target"
                  value={deploymentTarget}
                  onChange={(e) => setDeploymentTarget(e.target.value as CatalogDeploymentTarget | 'all')}
                >
                  <option value="all">All Targets</option>
                  <option value="cloudflare_workers">Cloudflare Workers</option>
                  <option value="workers_with_static_assets">Workers + Assets</option>
                  <option value="cloudflare_pages">Cloudflare Pages</option>
                  <option value="hybrid_framework">Hybrid Framework</option>
                  <option value="unsupported_or_unclear">Unsupported / Unclear</option>
                </Select>
                <label className="inline-flex items-center gap-1.5 text-xs text-zinc-700 dark:text-zinc-300 whitespace-nowrap cursor-pointer">
                  <input
                    type="checkbox"
                    checked={officialOnly}
                    onChange={(e) => setOfficialOnly(e.target.checked)}
                    className="rounded border-zinc-300 dark:border-zinc-700"
                  />
                  Official
                </label>
              </div>
            </div>
          </Card>

      {/* Catalog Repository Cards */}
      {loading && !data ? (
        <Card>
          <div className="p-10 flex items-center justify-center gap-2 text-xs text-zinc-500">
            <Loader2 className="w-4 h-4 animate-spin text-orange-600 dark:text-orange-400" aria-hidden="true" />
            <span>Loading Deployable Repository Catalog...</span>
          </div>
        </Card>
      ) : !data || data.repositories.length === 0 ? (
        <EmptyState
          icon={Cloud}
          title="No catalog repositories found"
          description="Adjust your catalog filters or run official GitHub repository discovery to populate the catalog."
          action={
            canTriggerEvaluation ? (
              <Button variant="primary" size="sm" loading={syncing} onClick={handleSyncCatalog}>
                <RefreshCw className="w-3.5 h-3.5" aria-hidden="true" />
                Sync Official Cloudflare Catalog
              </Button>
            ) : undefined
          }
        />
      ) : (
        <div className="space-y-3">
          {data.repositories.map((repo) => {
            const evalRun = repo.latestEvaluation;
            const completeness = completenessBadgeMeta(repo.completenessState);
            const CompletenessIcon = completeness.Icon;
            const verifSummary = repo.verificationSummary;
            const verifStatus: CatalogVerificationLifecycleStatus = verifSummary
              ? verifSummary.effectiveStatus === 'approved' &&
                (!verifSummary.isCurrentCommitVerified ||
                  (repo.latestCommitSha &&
                    verifSummary.verifiedCommitSha !== repo.latestCommitSha))
                ? 'stale'
                : verifSummary.effectiveStatus
              : 'not_reviewed';
            const verifMeta = verificationStatusDisplay(
              verifStatus,
              verifStatus === 'approved' ? verifSummary?.verifiedCommitSha : null
            );
            const VerifIcon = verifMeta.Icon;
            const safeUrl = sanitizeExternalGithubUrl(repo.htmlUrl);

            const detectedServices = evalRun
              ? evalRun.supportedServices.filter((s) => s.detectedInRepo)
              : [];
            const unsupportedCount = detectedServices.filter((s) => !s.supportedByClareos).length;
            const criticalFindings = evalRun
              ? evalRun.securityFindings.filter((f) => f.severity === 'critical').length
              : 0;
            const totalFindings = evalRun ? evalRun.securityFindings.length : 0;

            return (
              <Card key={repo.id}>
                <div className="space-y-3.5">
                  <div className="flex flex-col lg:flex-row lg:items-start lg:justify-between gap-3">
                    <div className="min-w-0 space-y-1">
                      <div className="flex flex-wrap items-center gap-2.5">
                        <button
                          type="button"
                          onClick={() => setSelectedRepoId(repo.id)}
                          className="text-base font-semibold text-zinc-950 dark:text-zinc-50 hover:text-orange-600 dark:hover:text-orange-400 transition-colors text-left"
                        >
                          {repo.repoFullName}
                          {repo.subdirPath ? ` / ${repo.subdirPath}` : ''}
                        </button>
                        {repo.isOfficialCloudflare && (
                          <span className="text-[11px] font-medium text-orange-700 dark:text-orange-300">
                            Official Cloudflare
                          </span>
                        )}
                        <span
                          className={`inline-flex items-center gap-1 text-xs font-medium ${completeness.toneClass}`}
                        >
                          <CompletenessIcon className="w-3.5 h-3.5" aria-hidden="true" />
                          <span>{completeness.label}</span>
                        </span>
                        <span
                          className={`inline-flex items-center gap-1 text-xs font-medium ${verifMeta.toneClass}`}
                        >
                          <VerifIcon className="w-3.5 h-3.5" aria-hidden="true" />
                          <span>{verifMeta.label}</span>
                        </span>
                        {repo.promotionSummary?.publishedTemplateId && (
                          <span className="inline-flex items-center gap-1 text-xs font-medium text-emerald-700 dark:text-emerald-300">
                            <PackageCheck className="w-3.5 h-3.5" aria-hidden="true" />
                            <span>
                              Platform Template v{repo.promotionSummary.publishedVersionNumber || 1}
                            </span>
                          </span>
                        )}
                        {!repo.promotionSummary?.publishedTemplateId &&
                          repo.promotionSummary?.activeCandidateStatus && (
                            <span className="inline-flex items-center gap-1 text-xs font-medium text-sky-700 dark:text-sky-300">
                              <PackageCheck className="w-3.5 h-3.5" aria-hidden="true" />
                              <span>
                                {promotionStatusDisplay(repo.promotionSummary.activeCandidateStatus).label}
                              </span>
                            </span>
                          )}
                        {repo.commitStale && (
                          <span className="text-[11px] font-medium text-amber-700 dark:text-amber-300">
                            Commit changed (evaluation stale)
                          </span>
                        )}
                      </div>
                      {repo.description && (
                        <p className="text-xs text-zinc-600 dark:text-zinc-400 max-w-3xl">
                          {repo.description}
                        </p>
                      )}
                      {verifSummary?.publicSummary && (
                        <p className="text-[11px] text-zinc-500 dark:text-zinc-400 max-w-3xl">
                          Curator note: {verifSummary.publicSummary}
                        </p>
                      )}
                    </div>

                    <div className="flex flex-wrap items-center gap-2 shrink-0">
                      <Button variant="primary" size="xs" onClick={() => setSelectedRepoId(repo.id)}>
                        Inspect Compatibility Report
                      </Button>
                      {isCatalogCurator && (
                        <>
                          <Button
                            variant="outline"
                            size="xs"
                            onClick={() => setCuratorReviewRepoId(repo.id)}
                          >
                            <ShieldCheck className="w-3.5 h-3.5" aria-hidden="true" />
                            Curator Review
                          </Button>
                          <Button
                            variant="outline"
                            size="xs"
                            onClick={() => setPromotionReviewRepoId(repo.id)}
                          >
                            <PackageCheck className="w-3.5 h-3.5" aria-hidden="true" />
                            Template Promotion
                          </Button>
                        </>
                      )}
                      {canTriggerEvaluation && (
                        <Button
                          variant="outline"
                          size="xs"
                          loading={evaluatingId === repo.id}
                          onClick={() => handleEvaluateRepo(repo.id)}
                        >
                          <Play className="w-3.5 h-3.5" aria-hidden="true" />
                          {evalRun ? 'Re-evaluate' : 'Evaluate'}
                        </Button>
                      )}
                      {safeUrl && (
                        <a
                          href={safeUrl}
                          target="_blank"
                          rel="noopener noreferrer"
                          className="inline-flex items-center gap-1 px-2.5 py-1.5 rounded-lg border border-zinc-200 dark:border-zinc-800 text-xs font-medium text-zinc-700 dark:text-zinc-200 hover:bg-zinc-50 dark:hover:bg-zinc-900 transition-colors"
                        >
                          <ExternalLink className="w-3.5 h-3.5" aria-hidden="true" />
                          GitHub
                        </a>
                      )}
                    </div>
                  </div>

                  {/* Required Factual Metadata Grid */}
                  <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 gap-x-6 gap-y-2.5 pt-3 border-t border-zinc-200/80 dark:border-zinc-800 text-xs">
                    <div className="flex items-start gap-2 min-w-0">
                      <Cloud className="w-3.5 h-3.5 text-zinc-400 mt-0.5 shrink-0" aria-hidden="true" />
                      <div className="min-w-0">
                        <div className="text-zinc-500 dark:text-zinc-400">Classification & Target</div>
                        <div className="font-medium text-zinc-900 dark:text-zinc-100 truncate">
                          {formatClassificationLabel(repo.suggestedClassification)} ·{' '}
                          {formatTargetShort(evalRun?.deploymentTarget)}
                        </div>
                      </div>
                    </div>

                    <div className="flex items-start gap-2 min-w-0">
                      <GitBranch className="w-3.5 h-3.5 text-zinc-400 mt-0.5 shrink-0" aria-hidden="true" />
                      <div className="min-w-0">
                        <div className="text-zinc-500 dark:text-zinc-400">Cloudflare Services Detected</div>
                        <div className="font-medium text-zinc-900 dark:text-zinc-100 truncate">
                          {!evalRun
                            ? 'Not evaluated'
                            : detectedServices.length === 0
                              ? 'None detected'
                              : `${detectedServices.map((s) => s.label).join(', ')}${
                                  unsupportedCount > 0 ? ` (${unsupportedCount} unsupported)` : ''
                                }`}
                        </div>
                      </div>
                    </div>

                    <div className="flex items-start gap-2 min-w-0">
                      <Hammer className="w-3.5 h-3.5 text-zinc-400 mt-0.5 shrink-0" aria-hidden="true" />
                      <div className="min-w-0">
                        <div className="text-zinc-500 dark:text-zinc-400">Build Requirements</div>
                        <div className="font-medium text-zinc-900 dark:text-zinc-100 truncate">
                          {!evalRun
                            ? 'Not evaluated'
                            : evalRun.buildManifest.isPreBuiltModuleDeployable
                              ? `Pre-built module (${evalRun.buildManifest.packageManager})`
                              : evalRun.buildManifest.requiresExternalBuildRunner
                                ? `External build runner (${evalRun.buildManifest.packageManager})`
                                : evalRun.buildManifest.packageManager}
                        </div>
                      </div>
                    </div>

                    <div className="flex items-start gap-2 min-w-0">
                      <KeyRound className="w-3.5 h-3.5 text-zinc-400 mt-0.5 shrink-0" aria-hidden="true" />
                      <div className="min-w-0">
                        <div className="text-zinc-500 dark:text-zinc-400">External Services</div>
                        <div className="font-medium text-zinc-900 dark:text-zinc-100 truncate">
                          {!evalRun
                            ? 'Not evaluated'
                            : evalRun.externalServices.length === 0
                              ? 'None detected'
                              : evalRun.externalServices.map((e) => e.label).join(', ')}
                        </div>
                      </div>
                    </div>

                    <div className="flex items-start gap-2 min-w-0">
                      <Scale className="w-3.5 h-3.5 text-zinc-400 mt-0.5 shrink-0" aria-hidden="true" />
                      <div className="min-w-0">
                        <div className="text-zinc-500 dark:text-zinc-400">Licence</div>
                        <div className="font-medium text-zinc-900 dark:text-zinc-100 truncate">
                          {evalRun
                            ? `${evalRun.licenseFindings.spdxId || evalRun.licenseFindings.licenseName || 'None detected'} (${evalRun.licenseFindings.category.replace(/_/g, ' ')})`
                            : repo.licenseSpdx || repo.licenseName || 'Unknown'}
                        </div>
                      </div>
                    </div>

                    <div className="flex items-start gap-2 min-w-0">
                      <ShieldAlert className="w-3.5 h-3.5 text-zinc-400 mt-0.5 shrink-0" aria-hidden="true" />
                      <div className="min-w-0">
                        <div className="text-zinc-500 dark:text-zinc-400">Security & Commit</div>
                        <div className="font-medium text-zinc-900 dark:text-zinc-100 truncate tabular-nums">
                          {!evalRun
                            ? 'Never evaluated'
                            : `${criticalFindings} critical / ${totalFindings} findings · ${evalRun.repositoryCommitSha.slice(0, 7)} · ${
                                repo.lastEvaluatedAt ? formatRelativeTime(repo.lastEvaluatedAt) : 'just now'
                              }`}
                        </div>
                      </div>
                    </div>
                  </div>
                </div>
              </Card>
            );
          })}
        </div>
      )}
        </>
      )}
    </div>
  );
}

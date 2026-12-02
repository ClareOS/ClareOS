import { useCallback, useEffect, useRef, useState } from 'react';
import {
  AlertCircle,
  AlertTriangle,
  Archive,
  ArrowLeft,
  Ban,
  CheckCircle2,
  Clock,
  ExternalLink,
  FileCode2,
  GitCommit,
  GitCompare,
  Hammer,
  History,
  KeyRound,
  Layers,
  Loader2,
  PackageCheck,
  RefreshCw,
  RotateCcw,
  ShieldAlert,
  ShieldCheck,
  Sparkles,
} from 'lucide-react';
import { apiFetch, formatRelativeTime } from '../../lib/api';
import type {
  CatalogCuratorPromotionDetailResponse,
  CatalogPromotionBuildClassification,
  CatalogPromotionCandidateRecord,
  CatalogPromotionLifecycleStatus,
  TemplateApplicationType,
  TemplateCategory,
} from '../../types/api';
import { Button } from '../ui/Button';
import { Card, SectionCard } from '../ui/Card';
import { FeedbackBanner } from '../ui/FeedbackBanner';
import { FormField, Input, Select, Textarea } from '../ui/FormControls';
import { useToast } from '../ui/ToastProvider';
import { sanitizeExternalGithubUrl } from './CatalogRepositoryDetailPanel';

interface CatalogPromotionPanelProps {
  repositoryId: string;
  onBack: () => void;
  onUpdated?: () => void;
}

export function promotionStatusDisplay(status: CatalogPromotionLifecycleStatus): {
  label: string;
  toneClass: string;
  Icon: typeof CheckCircle2;
} {
  switch (status) {
    case 'published':
      return {
        label: 'Published as Platform Template',
        toneClass: 'text-emerald-700 dark:text-emerald-300',
        Icon: PackageCheck,
      };
    case 'ready_for_review':
      return {
        label: 'Ready for Curator Publish Review',
        toneClass: 'text-sky-700 dark:text-sky-300',
        Icon: ShieldCheck,
      };
    case 'candidate_created':
      return {
        label: 'Candidate Created',
        toneClass: 'text-sky-700 dark:text-sky-300',
        Icon: Clock,
      };
    case 'validation_pending':
      return {
        label: 'Validation Pending',
        toneClass: 'text-sky-700 dark:text-sky-300',
        Icon: Clock,
      };
    case 'validation_failed':
      return {
        label: 'Static Validation Failed',
        toneClass: 'text-rose-700 dark:text-rose-300',
        Icon: AlertCircle,
      };
    case 'changes_requested':
      return {
        label: 'Changes Requested',
        toneClass: 'text-amber-700 dark:text-amber-300',
        Icon: AlertTriangle,
      };
    case 'rejected':
      return {
        label: 'Promotion Rejected',
        toneClass: 'text-rose-700 dark:text-rose-300',
        Icon: Ban,
      };
    case 'withdrawn':
      return {
        label: 'Candidate Withdrawn',
        toneClass: 'text-zinc-600 dark:text-zinc-400',
        Icon: Ban,
      };
    case 'stale':
      return {
        label: 'Stale (Commit or Approval Changed)',
        toneClass: 'text-amber-700 dark:text-amber-300',
        Icon: AlertTriangle,
      };
    case 'not_started':
    default:
      return {
        label: 'Not Promoted Yet',
        toneClass: 'text-zinc-600 dark:text-zinc-400',
        Icon: Clock,
      };
  }
}

export function formatBuildClassification(
  classification: CatalogPromotionBuildClassification | null | undefined
): { label: string; toneClass: string } {
  switch (classification) {
    case 'clareos_module_ready':
      return {
        label: 'ClareOS Module Ready',
        toneClass: 'text-emerald-700 dark:text-emerald-300',
      };
    case 'external_build_required':
      return {
        label: 'External Build Required',
        toneClass: 'text-amber-700 dark:text-amber-300',
      };
    case 'manual_migration_required':
      return {
        label: 'Manual Migration Required',
        toneClass: 'text-rose-700 dark:text-rose-300',
      };
    case 'unsupported_runtime':
    default:
      return {
        label: 'Unsupported Runtime',
        toneClass: 'text-rose-700 dark:text-rose-300',
      };
  }
}

const ELIGIBILITY_CHECK_LABELS: Array<{
  key: keyof CatalogCuratorPromotionDetailResponse['eligibility']['checks'];
  label: string;
}> = [
  { key: 'hasCurrentApproval', label: 'Current unrevoked Phase C curator approval' },
  { key: 'commitMatchesLatest', label: 'Approval matches repository HEAD commit SHA' },
  { key: 'evaluationCompletedAndCurrent', label: 'Phase B evaluation completed for commit' },
  { key: 'noNewerEvaluationSupersedes', label: 'No newer completed evaluation supersedes run' },
  { key: 'phaseCEligibilityValid', label: 'Phase C approval eligibility checks remain valid' },
  { key: 'repoAndClassificationAllowed', label: 'Repository active & deployable classification' },
  { key: 'noCriticalFindingsOrBlockingRisks', label: 'Zero critical security or native dependency blockers' },
  { key: 'licenseEligible', label: 'Clear redistribution license terms' },
  { key: 'evidenceComplete', label: 'Complete, non-truncated source inspection evidence' },
  { key: 'blueprintConvertible', label: 'Static conversion to ClareOS template blueprint' },
];

export function CatalogPromotionPanel({
  repositoryId,
  onBack,
  onUpdated,
}: CatalogPromotionPanelProps) {
  const toast = useToast();
  const [detail, setDetail] = useState<CatalogCuratorPromotionDetailResponse | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  // Create/revalidate metadata inputs
  const [templateName, setTemplateName] = useState('');
  const [templateSlug, setTemplateSlug] = useState('');
  const [templateDescription, setTemplateDescription] = useState('');
  const [category, setCategory] = useState<TemplateCategory>('api');
  const [applicationType, setApplicationType] = useState<TemplateApplicationType>('worker-api');
  const [changelog, setChangelog] = useState('');

  // Review inputs
  const [publicReviewSummary, setPublicReviewSummary] = useState('');
  const [reviewNotes, setReviewNotes] = useState('');
  const [decisionReason, setDecisionReason] = useState('');

  const [creating, setCreating] = useState(false);
  const [revalidating, setRevalidating] = useState(false);
  const [reviewActionBusy, setReviewActionBusy] = useState<string | null>(null);
  const [archivingBusy, setArchivingBusy] = useState(false);
  const publishKeysRef = useRef<Map<string, string>>(new Map());

  const hydrateFormFromDetail = useCallback((res: CatalogCuratorPromotionDetailResponse) => {
    const active = res.activeCandidate;
    if (active) {
      setTemplateName(active.templateName);
      setTemplateSlug(active.templateSlug);
      setTemplateDescription(active.templateDescription);
      setCategory(active.category);
      setApplicationType(active.applicationType);
      setChangelog(active.changelog);
      setPublicReviewSummary(active.publicReviewSummary || res.verificationSummary.publicSummary || '');
      setReviewNotes(active.reviewNotes || '');
    } else {
      const defaultName = res.existingTemplate?.name || res.repository.repoName;
      setTemplateName(defaultName);
      setTemplateSlug(res.existingTemplate?.slug || '');
      setTemplateDescription(
        res.existingTemplate?.description || res.repository.description || ''
      );
      setCategory(res.existingTemplate?.category || 'api');
      setApplicationType(res.existingTemplate?.applicationType || 'worker-api');
      setChangelog(
        res.eligibility.promotionMode === 'new_version'
          ? `Update to curator-verified commit ${res.repository.latestCommitSha?.slice(0, 7) || ''}`
          : `Initial platform catalog promotion from ${res.repository.repoFullName}`
      );
      setPublicReviewSummary(res.verificationSummary.publicSummary || '');
      setReviewNotes('');
    }
    setDecisionReason('');
  }, []);

  const loadDetail = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const res = await apiFetch<CatalogCuratorPromotionDetailResponse>(
        `/api/catalog/curator/repositories/${encodeURIComponent(repositoryId)}/promotion`
      );
      setDetail(res);
      hydrateFormFromDetail(res);
    } catch (err) {
      setError(
        err instanceof Error ? err.message : 'Unable to load template promotion workspace.'
      );
    } finally {
      setLoading(false);
    }
  }, [repositoryId, hydrateFormFromDetail]);

  useEffect(() => {
    loadDetail();
  }, [loadDetail]);

  const handleCreateCandidate = async () => {
    setCreating(true);
    try {
      const res = await apiFetch<{ candidate: CatalogPromotionCandidateRecord }>(
        `/api/catalog/curator/repositories/${encodeURIComponent(repositoryId)}/promotion-candidates`,
        {
          method: 'POST',
          body: JSON.stringify({
            ...(templateName.trim().length >= 2 ? { templateName: templateName.trim() } : {}),
            ...(templateSlug.trim().length >= 2 ? { templateSlug: templateSlug.trim() } : {}),
            ...(templateDescription.trim() ? { templateDescription: templateDescription.trim() } : {}),
            category,
            applicationType,
            ...(changelog.trim() ? { changelog: changelog.trim() } : {}),
            ...(publicReviewSummary.trim() ? { publicReviewSummary: publicReviewSummary.trim() } : {}),
          }),
        }
      );
      toast.success(
        res.candidate.validationResult.valid
          ? 'Promotion candidate created and passed static blueprint validation.'
          : 'Promotion candidate created with validation issues to review.'
      );
      await loadDetail();
      onUpdated?.();
    } catch (err) {
      toast.error(err instanceof Error ? err.message : 'Unable to create promotion candidate.');
    } finally {
      setCreating(false);
    }
  };

  const handleRevalidate = async (candidateId: string) => {
    setRevalidating(true);
    try {
      const res = await apiFetch<{ candidate: CatalogPromotionCandidateRecord }>(
        `/api/catalog/curator/promotion-candidates/${encodeURIComponent(candidateId)}/validate`,
        {
          method: 'POST',
          body: JSON.stringify({
            ...(templateName.trim().length >= 2 ? { templateName: templateName.trim() } : {}),
            ...(templateSlug.trim().length >= 2 ? { templateSlug: templateSlug.trim() } : {}),
            templateDescription: templateDescription.trim(),
            category,
            applicationType,
            changelog: changelog.trim(),
            publicReviewSummary: publicReviewSummary.trim(),
          }),
        }
      );
      toast.success(
        res.candidate.validationResult.valid
          ? 'Revalidation passed — candidate is ready for publication review.'
          : 'Revalidation completed with validation errors.'
      );
      await loadDetail();
      onUpdated?.();
    } catch (err) {
      toast.error(err instanceof Error ? err.message : 'Unable to revalidate candidate.');
    } finally {
      setRevalidating(false);
    }
  };

  const handleReviewAction = async (
    candidateId: string,
    action: 'publish' | 'request_changes' | 'reject' | 'withdraw'
  ) => {
    setReviewActionBusy(action);
    try {
      let idempotencyKey: string | undefined;
      if (action === 'publish') {
        idempotencyKey = publishKeysRef.current.get(candidateId);
        if (!idempotencyKey) {
          idempotencyKey =
            typeof crypto !== 'undefined' && typeof crypto.randomUUID === 'function'
              ? crypto.randomUUID()
              : `pub-${Date.now()}-${Math.random().toString(36).slice(2, 10)}`;
          publishKeysRef.current.set(candidateId, idempotencyKey);
        }
      }
      await apiFetch(
        `/api/catalog/curator/promotion-candidates/${encodeURIComponent(candidateId)}/review`,
        {
          method: 'POST',
          body: JSON.stringify({
            action,
            publicReviewSummary: publicReviewSummary.trim() || undefined,
            reviewNotes: reviewNotes.trim() || undefined,
            reason: decisionReason.trim() || undefined,
            ...(idempotencyKey ? { idempotencyKey } : {}),
          }),
        }
      );
      if (action === 'publish') {
        publishKeysRef.current.delete(candidateId);
      }
      const messages: Record<typeof action, string> = {
        publish: 'Published verified repository as a Platform-Curated Application Template.',
        request_changes: 'Requested changes on promotion candidate.',
        reject: 'Rejected promotion candidate.',
        withdraw: 'Withdrew promotion candidate.',
      };
      toast.success(messages[action]);
      await loadDetail();
      onUpdated?.();
    } catch (err) {
      toast.error(err instanceof Error ? err.message : 'Promotion review action failed.');
    } finally {
      setReviewActionBusy(null);
    }
  };

  const handleArchiveToggle = async (templateId: string, archived: boolean) => {
    setArchivingBusy(true);
    try {
      await apiFetch(`/api/catalog/curator/templates/${encodeURIComponent(templateId)}/archive`, {
        method: 'POST',
        body: JSON.stringify({ archived }),
      });
      toast.success(
        archived
          ? 'Platform-curated template archived.'
          : 'Platform-curated template restored to published status.'
      );
      await loadDetail();
      onUpdated?.();
    } catch (err) {
      toast.error(err instanceof Error ? err.message : 'Unable to update template lifecycle.');
    } finally {
      setArchivingBusy(false);
    }
  };

  if (loading && !detail) {
    return (
      <Card>
        <div className="p-10 flex items-center justify-center gap-2 text-xs text-zinc-500">
          <Loader2 className="w-4 h-4 animate-spin text-orange-600 dark:text-orange-400" aria-hidden="true" />
          <span>Loading platform template promotion workspace...</span>
        </div>
      </Card>
    );
  }

  if (error && !detail) {
    return (
      <div className="space-y-4">
        <Button variant="outline" size="sm" onClick={onBack}>
          <ArrowLeft className="w-3.5 h-3.5" aria-hidden="true" />
          Back
        </Button>
        <FeedbackBanner
          variant="error"
          title="Unable to load template promotion workspace"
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

  const {
    repository: repo,
    eligibility,
    promotionSummary,
    existingTemplate,
    activeCandidate,
    candidates,
    events,
  } = detail;
  const safeUrl = sanitizeExternalGithubUrl(repo.htmlUrl);
  const statusMeta = promotionStatusDisplay(promotionSummary.effectiveStatus);
  const StatusIcon = statusMeta.Icon;
  const buildMeta = formatBuildClassification(eligibility.buildClassification);

  const alreadyPublishedForCurrentCommit = Boolean(
    existingTemplate &&
      repo.latestCommitSha &&
      existingTemplate.latestSourceCommitSha === repo.latestCommitSha &&
      eligibility.targetVerificationId &&
      existingTemplate.latestVerificationId === eligibility.targetVerificationId
  );

  return (
    <div className="space-y-5">
      {/* Header */}
      <div className="flex flex-col lg:flex-row lg:items-start lg:justify-between gap-3">
        <div className="space-y-2 min-w-0">
          <Button variant="ghost" size="xs" onClick={onBack}>
            <ArrowLeft className="w-3.5 h-3.5" aria-hidden="true" />
            Back to Catalog / Promotion Queue
          </Button>
          <div className="flex flex-wrap items-center gap-2.5">
            <h1 className="text-xl font-semibold text-zinc-950 dark:text-zinc-50 break-all">
              Template Promotion: {repo.repoFullName}
              {repo.subdirPath ? ` / ${repo.subdirPath}` : ''}
            </h1>
            <span className={`inline-flex items-center gap-1 text-xs font-medium ${statusMeta.toneClass}`}>
              <StatusIcon className="w-3.5 h-3.5" aria-hidden="true" />
              <span>{statusMeta.label}</span>
            </span>
          </div>
          <p className="text-xs text-zinc-600 dark:text-zinc-400 tabular-nums">
            Policy <span className="font-mono">{detail.policyVersion}</span> · Validator{' '}
            <span className="font-mono">{detail.validatorVersion}</span> · HEAD{' '}
            <span className="font-mono">{repo.latestCommitSha?.slice(0, 7) || 'unknown'}</span> · Build:{' '}
            <strong className={buildMeta.toneClass}>{buildMeta.label}</strong>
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
              GitHub Source
            </a>
          )}
          <Button variant="outline" size="sm" onClick={loadDetail} disabled={loading}>
            <RefreshCw className={`w-3.5 h-3.5 ${loading ? 'animate-spin' : ''}`} aria-hidden="true" />
            Refresh State
          </Button>
        </div>
      </div>

      {/* Static Non-Executing Notice */}
      <FeedbackBanner
        variant="info"
        title="Static Template Promotion Governance"
        message="Promotion generates a parameterized, zero-secret Application Template blueprint strictly from verified static repository evidence. ClareOS never executes repository build scripts, installs untrusted packages, auto-publishes templates, or deploys directly from the catalog."
      />

      {/* 10-Point Promotion Eligibility */}
      <SectionCard
        title="Promotion Eligibility Gates"
        description="All 10 upstream provenance, security, license, and convertibility invariants are re-verified live on every promotion action."
        icon={ShieldCheck}
      >
        {!eligibility.eligible && eligibility.blockers.length > 0 && (
          <div className="mb-4">
            <FeedbackBanner
              variant="warning"
              title="Promotion Blocked"
              message={eligibility.blockers.join(' ')}
            />
          </div>
        )}
        {eligibility.warnings.length > 0 && (
          <div className="mb-4">
            <FeedbackBanner
              variant="info"
              title="Compatibility Advisories"
              message={eligibility.warnings.join(' ')}
            />
          </div>
        )}
        <div className="grid grid-cols-1 md:grid-cols-2 gap-2 text-xs">
          {ELIGIBILITY_CHECK_LABELS.map((item) => {
            const passed = eligibility.checks[item.key];
            return (
              <div
                key={item.key}
                className="px-3 py-2 rounded-lg border border-zinc-200 dark:border-zinc-800 flex items-center justify-between gap-2"
              >
                <span className="text-zinc-700 dark:text-zinc-300">{item.label}</span>
                <span
                  className={`inline-flex items-center gap-1 font-medium shrink-0 ${
                    passed
                      ? 'text-emerald-700 dark:text-emerald-300'
                      : 'text-rose-700 dark:text-rose-300'
                  }`}
                >
                  {passed ? (
                    <>
                      <CheckCircle2 className="w-3.5 h-3.5" aria-hidden="true" />
                      Pass
                    </>
                  ) : (
                    <>
                      <AlertCircle className="w-3.5 h-3.5" aria-hidden="true" />
                      Blocked
                    </>
                  )}
                </span>
              </div>
            );
          })}
        </div>
      </SectionCard>

      {/* Existing Published Platform Template (if already promoted previously) */}
      {existingTemplate && (
        <SectionCard
          title="Published Platform Catalog Template"
          description="Published platform templates are immutable per version. Subsequent verified commits publish a new version (v2+) without mutating existing versions."
          icon={PackageCheck}
        >
          <div className="flex flex-col md:flex-row md:items-center justify-between gap-3 text-xs">
            <div className="space-y-1">
              <div className="flex flex-wrap items-center gap-2">
                <span className="text-sm font-semibold text-zinc-950 dark:text-zinc-50">
                  {existingTemplate.name}
                </span>
                <span className="font-mono text-zinc-500">
                  v{existingTemplate.latestVersionNumber} · {existingTemplate.slug}
                </span>
                <span
                  className={
                    existingTemplate.status === 'archived'
                      ? 'text-amber-700 dark:text-amber-300 font-medium'
                      : 'text-emerald-700 dark:text-emerald-300 font-medium'
                  }
                >
                  {existingTemplate.status === 'archived' ? 'Archived' : 'Published'}
                </span>
              </div>
              <p className="text-zinc-600 dark:text-zinc-400">
                Pinned commit{' '}
                <span className="font-mono">
                  {existingTemplate.latestSourceCommitSha?.slice(0, 7) || 'unknown'}
                </span>{' '}
                · Verification{' '}
                <span className="font-mono">
                  {existingTemplate.latestVerificationId?.slice(0, 8) || 'unknown'}
                </span>
                {promotionSummary.updateAvailableForNewCommit
                  ? ` · New verified commit ${repo.latestCommitSha?.slice(0, 7)} available for next version`
                  : ''}
              </p>
            </div>
            <Button
              variant="outline"
              size="xs"
              loading={archivingBusy}
              onClick={() =>
                handleArchiveToggle(existingTemplate.id, existingTemplate.status !== 'archived')
              }
            >
              {existingTemplate.status === 'archived' ? (
                <>
                  <RotateCcw className="w-3.5 h-3.5" aria-hidden="true" />
                  Restore Template
                </>
              ) : (
                <>
                  <Archive className="w-3.5 h-3.5" aria-hidden="true" />
                  Archive Template
                </>
              )}
            </Button>
          </div>
        </SectionCard>
      )}

      {/* Create Candidate Form (when no active candidate and eligible) */}
      {!activeCandidate && (
        <SectionCard
          title={
            eligibility.promotionMode === 'new_version'
              ? `Create New Template Version Candidate (v${(existingTemplate?.latestVersionNumber || 1) + 1})`
              : 'Create Template Promotion Candidate'
          }
          description="Generates a static, zero-secret template blueprint pinned to the current verified commit SHA and Phase B evaluation."
          icon={Sparkles}
        >
          {alreadyPublishedForCurrentCommit ? (
            <FeedbackBanner
              variant="success"
              title="Current verified commit is already published"
              message={`Platform template "${existingTemplate?.name}" v${existingTemplate?.latestVersionNumber} already matches commit ${repo.latestCommitSha?.slice(0, 7)} and its active curator verification.`}
            />
          ) : (
            <div className="space-y-4">
              <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                <FormField label="Template Name">
                  <Input
                    value={templateName}
                    onChange={(e) => setTemplateName(e.target.value)}
                    placeholder="e.g. Cloudflare Workers Starter API"
                  />
                </FormField>
                <FormField label="Template Slug (optional)">
                  <Input
                    mono
                    value={templateSlug}
                    onChange={(e) => setTemplateSlug(e.target.value)}
                    placeholder="auto-generated-from-name"
                  />
                </FormField>
                <FormField label="Category">
                  <Select
                    value={category}
                    onChange={(e) => setCategory(e.target.value as TemplateCategory)}
                    aria-label="Candidate template category"
                  >
                    <option value="api">API Service</option>
                    <option value="full-stack">Full-Stack</option>
                    <option value="async-workers">Async &amp; Queues</option>
                    <option value="automation">Automation</option>
                    <option value="gateway-proxy">Gateway / Proxy</option>
                    <option value="custom">Custom</option>
                  </Select>
                </FormField>
                <FormField label="Application Type">
                  <Select
                    value={applicationType}
                    onChange={(e) => setApplicationType(e.target.value as TemplateApplicationType)}
                    aria-label="Candidate application type"
                  >
                    <option value="worker-api">Worker API</option>
                    <option value="full-stack-app">Full-Stack App</option>
                    <option value="queue-worker">Queue Worker</option>
                    <option value="scheduled-worker">Scheduled Worker</option>
                    <option value="proxy-service">Proxy Service</option>
                    <option value="custom">Custom</option>
                  </Select>
                </FormField>
              </div>
              <FormField label="Template Description">
                <Input
                  value={templateDescription}
                  onChange={(e) => setTemplateDescription(e.target.value)}
                  placeholder="Describe the template capabilities and Cloudflare bindings."
                />
              </FormField>
              <FormField label="Version Changelog">
                <Input
                  value={changelog}
                  onChange={(e) => setChangelog(e.target.value)}
                  placeholder="Initial platform catalog promotion"
                />
              </FormField>
              <FormField label="Public Review Summary (optional)">
                <Textarea
                  rows={2}
                  value={publicReviewSummary}
                  onChange={(e) => setPublicReviewSummary(e.target.value)}
                  placeholder="Visible to tenant users inspecting this platform-curated template..."
                />
              </FormField>
              <div className="flex justify-end">
                <Button
                  variant="primary"
                  size="sm"
                  loading={creating}
                  disabled={!eligibility.eligible || existingTemplate?.status === 'archived'}
                  onClick={handleCreateCandidate}
                >
                  <Sparkles className="w-3.5 h-3.5" aria-hidden="true" />
                  Create Promotion Candidate
                </Button>
              </div>
            </div>
          )}
        </SectionCard>
      )}

      {/* Active Candidate Inspection, Validation, Diff & Review Controls */}
      {activeCandidate && (
        <>
          <SectionCard
            title={`Active Promotion Candidate — ${activeCandidate.templateName}`}
            description={`Pinned to commit ${activeCandidate.sourceCommitSha.slice(0, 7)} · Mode: ${activeCandidate.promotionMode === 'new_version' ? 'New Template Version' : 'Initial Publication'}`}
            icon={Layers}
          >
            <div className="space-y-4 text-xs">
              {/* Validation Banner */}
              <FeedbackBanner
                variant={activeCandidate.validationResult.valid ? 'success' : 'error'}
                title={
                  activeCandidate.validationResult.valid
                    ? 'Blueprint Validation Passed'
                    : 'Blueprint Validation Failed'
                }
                message={
                  activeCandidate.validationResult.valid
                    ? 'Blueprint passed Phase 2I schema checks, secret-redaction scans, and static safety verification.'
                    : activeCandidate.validationResult.promotionBlockers.join(' ') ||
                      activeCandidate.validationResult.errors.map((e) => e.message).join(' ')
                }
              />

              {/* Provenance & Compatibility Summary */}
              <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
                <div className="p-3 rounded-lg border border-zinc-200 dark:border-zinc-800 space-y-1.5">
                  <div className="font-semibold text-zinc-900 dark:text-zinc-100 flex items-center gap-1.5">
                    <GitCommit className="w-3.5 h-3.5 text-zinc-400" aria-hidden="true" />
                    <span>Immutable Source Provenance</span>
                  </div>
                  <div className="flex justify-between gap-2">
                    <span className="text-zinc-500">Repository</span>
                    <span className="font-mono text-right">
                      {activeCandidate.repoFullName}
                      {activeCandidate.subdirPath ? ` / ${activeCandidate.subdirPath}` : ''}
                    </span>
                  </div>
                  <div className="flex justify-between gap-2">
                    <span className="text-zinc-500">Pinned Commit SHA</span>
                    <span className="font-mono">{activeCandidate.sourceCommitSha.slice(0, 12)}</span>
                  </div>
                  <div className="flex justify-between gap-2">
                    <span className="text-zinc-500">Evaluation Run</span>
                    <span className="font-mono">{activeCandidate.evaluationRunId.slice(0, 12)}</span>
                  </div>
                  <div className="flex justify-between gap-2">
                    <span className="text-zinc-500">Curator Verification</span>
                    <span className="font-mono">{activeCandidate.verificationId.slice(0, 12)}</span>
                  </div>
                  <div className="flex justify-between gap-2">
                    <span className="text-zinc-500">Source Fetch Mode</span>
                    <span className="font-mono">{activeCandidate.sourceEvidence.sourceFetchMode}</span>
                  </div>
                </div>

                <div className="p-3 rounded-lg border border-zinc-200 dark:border-zinc-800 space-y-1.5">
                  <div className="font-semibold text-zinc-900 dark:text-zinc-100 flex items-center gap-1.5">
                    <Hammer className="w-3.5 h-3.5 text-zinc-400" aria-hidden="true" />
                    <span>Compatibility &amp; Sanitization Report</span>
                  </div>
                  <div className="flex justify-between gap-2">
                    <span className="text-zinc-500">Build Classification</span>
                    <span className={`font-medium ${buildMeta.toneClass}`}>{buildMeta.label}</span>
                  </div>
                  <div className="flex justify-between gap-2">
                    <span className="text-zinc-500">Entry Module</span>
                    <span className="font-mono">{activeCandidate.blueprint.runtime.mainModule}</span>
                  </div>
                  <div className="flex justify-between gap-2">
                    <span className="text-zinc-500">License</span>
                    <span>
                      {activeCandidate.compatibilityReport.licenseSpdx ||
                        activeCandidate.compatibilityReport.licenseCategory}
                    </span>
                  </div>
                  <div className="flex justify-between gap-2">
                    <span className="text-zinc-500">Sanitized Identifiers</span>
                    <span className="tabular-nums">
                      {activeCandidate.compatibilityReport.sanitizationSummary.strippedResourceIdsCount}{' '}
                      resource IDs ·{' '}
                      {activeCandidate.compatibilityReport.sanitizationSummary.strippedSecretsCount}{' '}
                      secrets ·{' '}
                      {activeCandidate.compatibilityReport.sanitizationSummary.strippedRoutesCount}{' '}
                      routes
                    </span>
                  </div>
                  <div className="flex justify-between gap-2">
                    <span className="text-zinc-500">Preserved Wrangler Keys</span>
                    <span className="font-mono">
                      {activeCandidate.compatibilityReport.sanitizationSummary.preservedUnknownKeys.join(
                        ', '
                      ) || 'None'}
                    </span>
                  </div>
                </div>
              </div>

              {/* Version Diff (when updating existing template) */}
              {activeCandidate.versionDiff && (
                <div className="p-3 rounded-lg border border-zinc-200 dark:border-zinc-800 space-y-2 bg-zinc-50/70 dark:bg-zinc-950/60">
                  <div className="font-semibold text-zinc-900 dark:text-zinc-100 flex items-center gap-1.5">
                    <GitCompare className="w-3.5 h-3.5 text-orange-500" aria-hidden="true" />
                    <span>
                      Changes Since v{activeCandidate.versionDiff.previousVersionNumber} (
                      {activeCandidate.versionDiff.previousCommitSha?.slice(0, 7) || 'unknown'} →{' '}
                      {activeCandidate.versionDiff.nextCommitSha.slice(0, 7)})
                    </span>
                  </div>
                  <ul className="list-disc pl-4 space-y-0.5 text-zinc-700 dark:text-zinc-300">
                    {activeCandidate.versionDiff.summary.map((line, i) => (
                      <li key={i}>{line}</li>
                    ))}
                  </ul>
                </div>
              )}

              {/* Blueprint Details Preview */}
              <div className="grid grid-cols-1 md:grid-cols-3 gap-3">
                <div className="p-3 rounded-lg border border-zinc-200 dark:border-zinc-800 space-y-1">
                  <div className="font-semibold text-zinc-900 dark:text-zinc-100">
                    Cloudflare Bindings ({activeCandidate.blueprint.resources.length})
                  </div>
                  {activeCandidate.blueprint.resources.length === 0 ? (
                    <p className="text-zinc-500">Stateless Worker — no storage bindings.</p>
                  ) : (
                    <ul className="space-y-1 text-zinc-700 dark:text-zinc-300">
                      {activeCandidate.blueprint.resources.map((r) => (
                        <li key={r.bindingName} className="font-mono">
                          {r.bindingName} ({r.bindingType})
                        </li>
                      ))}
                    </ul>
                  )}
                </div>

                <div className="p-3 rounded-lg border border-zinc-200 dark:border-zinc-800 space-y-1">
                  <div className="font-semibold text-zinc-900 dark:text-zinc-100 flex items-center gap-1">
                    <KeyRound className="w-3.5 h-3.5 text-emerald-600" aria-hidden="true" />
                    <span>Secret Names Only ({activeCandidate.blueprint.secretDeclarations.length})</span>
                  </div>
                  {activeCandidate.blueprint.secretDeclarations.length === 0 ? (
                    <p className="text-zinc-500">No secrets required.</p>
                  ) : (
                    <ul className="space-y-1 text-zinc-700 dark:text-zinc-300">
                      {activeCandidate.blueprint.secretDeclarations.map((s) => (
                        <li key={s.name} className="font-mono">
                          {s.name} {s.required ? '(required)' : '(optional)'}
                        </li>
                      ))}
                    </ul>
                  )}
                </div>

                <div className="p-3 rounded-lg border border-zinc-200 dark:border-zinc-800 space-y-1">
                  <div className="font-semibold text-zinc-900 dark:text-zinc-100 flex items-center gap-1">
                    <FileCode2 className="w-3.5 h-3.5 text-zinc-400" aria-hidden="true" />
                    <span>Starter Files ({activeCandidate.blueprint.starterFiles.length})</span>
                  </div>
                  {activeCandidate.blueprint.starterFiles.length === 0 ? (
                    <p className="text-zinc-500">Generated from evaluation manifest.</p>
                  ) : (
                    <ul className="space-y-1 text-zinc-700 dark:text-zinc-300">
                      {activeCandidate.blueprint.starterFiles.map((f) => (
                        <li key={f.filePath} className="font-mono truncate">
                          {f.filePath}
                        </li>
                      ))}
                    </ul>
                  )}
                </div>
              </div>

              {/* Metadata Adjustments + Revalidate */}
              <div className="pt-3 border-t border-zinc-200/80 dark:border-zinc-800 space-y-3">
                <div className="font-semibold text-zinc-900 dark:text-zinc-100">
                  Candidate Metadata &amp; Static Revalidation
                </div>
                <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                  <FormField label="Template Name">
                    <Input value={templateName} onChange={(e) => setTemplateName(e.target.value)} />
                  </FormField>
                  <FormField label="Changelog">
                    <Input value={changelog} onChange={(e) => setChangelog(e.target.value)} />
                  </FormField>
                </div>
                <FormField label="Description">
                  <Input
                    value={templateDescription}
                    onChange={(e) => setTemplateDescription(e.target.value)}
                  />
                </FormField>
                <div className="flex justify-end">
                  <Button
                    variant="outline"
                    size="xs"
                    loading={revalidating}
                    onClick={() => handleRevalidate(activeCandidate.id)}
                  >
                    <RefreshCw className="w-3.5 h-3.5" aria-hidden="true" />
                    Revalidate Blueprint
                  </Button>
                </div>
              </div>

              {/* Explicit Human Curator Review & Publish Controls */}
              <div className="pt-3 border-t border-zinc-200/80 dark:border-zinc-800 space-y-3">
                <div className="font-semibold text-zinc-900 dark:text-zinc-100">
                  Human Curator Review &amp; Publication Decision
                </div>
                <div className="grid grid-cols-1 lg:grid-cols-2 gap-3">
                  <FormField label="Public Review Summary (visible in Templates Library)">
                    <Textarea
                      rows={2}
                      value={publicReviewSummary}
                      onChange={(e) => setPublicReviewSummary(e.target.value)}
                      placeholder="Summarize runtime support, required secrets, and curator verification scope..."
                    />
                  </FormField>
                  <FormField label="Private Curator Notes (internal audit only)">
                    <Textarea
                      rows={2}
                      value={reviewNotes}
                      onChange={(e) => setReviewNotes(e.target.value)}
                      placeholder="Internal review remarks (never exposed to tenant users)..."
                    />
                  </FormField>
                </div>
                <FormField label="Decision Reason (required for Request Changes or Reject, min 8 chars)">
                  <Input
                    value={decisionReason}
                    onChange={(e) => setDecisionReason(e.target.value)}
                    placeholder="Document reason for requesting changes, rejecting, or publishing..."
                  />
                </FormField>

                <div className="flex flex-wrap items-center justify-between gap-2 pt-1">
                  <div className="flex flex-wrap items-center gap-2">
                    <Button
                      variant="ghost"
                      size="sm"
                      loading={reviewActionBusy === 'withdraw'}
                      disabled={Boolean(reviewActionBusy)}
                      onClick={() => handleReviewAction(activeCandidate.id, 'withdraw')}
                    >
                      Withdraw
                    </Button>
                    <Button
                      variant="outline"
                      size="sm"
                      loading={reviewActionBusy === 'request_changes'}
                      disabled={Boolean(reviewActionBusy) || decisionReason.trim().length < 8}
                      onClick={() => handleReviewAction(activeCandidate.id, 'request_changes')}
                    >
                      <AlertTriangle className="w-3.5 h-3.5" aria-hidden="true" />
                      Request Changes
                    </Button>
                    <Button
                      variant="danger"
                      size="sm"
                      loading={reviewActionBusy === 'reject'}
                      disabled={Boolean(reviewActionBusy) || decisionReason.trim().length < 8}
                      onClick={() => handleReviewAction(activeCandidate.id, 'reject')}
                    >
                      <Ban className="w-3.5 h-3.5" aria-hidden="true" />
                      Reject
                    </Button>
                  </div>

                  <Button
                    variant="primary"
                    size="sm"
                    loading={reviewActionBusy === 'publish'}
                    disabled={
                      Boolean(reviewActionBusy) ||
                      !eligibility.eligible ||
                      !activeCandidate.validationResult.valid ||
                      activeCandidate.lifecycleStatus !== 'ready_for_review'
                    }
                    onClick={() => handleReviewAction(activeCandidate.id, 'publish')}
                  >
                    <PackageCheck className="w-3.5 h-3.5" aria-hidden="true" />
                    Publish Platform Template
                  </Button>
                </div>
              </div>
            </div>
          </SectionCard>
        </>
      )}

      {/* Candidate & Promotion Event Audit Trail */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
        <SectionCard
          title={`Promotion Candidates (${candidates.length})`}
          description="Historical promotion attempts preserve exact commit, evaluation, and verification lineage."
          icon={ShieldAlert}
          noPadding
        >
          {candidates.length === 0 ? (
            <div className="p-4 text-xs text-zinc-500">No promotion candidates recorded yet.</div>
          ) : (
            <div className="divide-y divide-zinc-200/80 dark:divide-zinc-800">
              {candidates.map((c) => {
                const cMeta = promotionStatusDisplay(c.lifecycleStatus);
                const CIcon = cMeta.Icon;
                return (
                  <div key={c.id} className="px-4 py-3 text-xs space-y-1">
                    <div className="flex items-center justify-between gap-2">
                      <span className="font-semibold text-zinc-900 dark:text-zinc-100">
                        {c.templateName}
                        {c.publishedVersionNumber ? ` (v${c.publishedVersionNumber})` : ''}
                      </span>
                      <span className={`inline-flex items-center gap-1 font-medium ${cMeta.toneClass}`}>
                        <CIcon className="w-3.5 h-3.5" aria-hidden="true" />
                        <span>{cMeta.label}</span>
                      </span>
                    </div>
                    <div className="text-zinc-500 dark:text-zinc-400 font-mono">
                      commit {c.sourceCommitSha.slice(0, 7)} · {c.promotionMode} ·{' '}
                      {formatRelativeTime(c.createdAt)}
                    </div>
                    {c.staleReason && (
                      <p className="text-amber-700 dark:text-amber-300">{c.staleReason}</p>
                    )}
                    {c.decisionReason && (
                      <p className="text-zinc-600 dark:text-zinc-400">{c.decisionReason}</p>
                    )}
                  </div>
                );
              })}
            </div>
          )}
        </SectionCard>

        <SectionCard
          title={`Promotion Audit Events (${events.length})`}
          description="Append-only record of candidate creation, validation, staleness invalidation, and publication."
          icon={History}
          noPadding
        >
          {events.length === 0 ? (
            <div className="p-4 text-xs text-zinc-500">No promotion events recorded yet.</div>
          ) : (
            <div className="divide-y divide-zinc-200/80 dark:divide-zinc-800">
              {events.map((ev) => (
                <div key={ev.id} className="px-4 py-3 text-xs space-y-1">
                  <div className="flex items-center justify-between gap-2">
                    <span className="font-mono font-medium text-zinc-900 dark:text-zinc-100">
                      {ev.eventType}
                    </span>
                    <span className="text-zinc-500 tabular-nums">
                      {formatRelativeTime(ev.createdAt)}
                    </span>
                  </div>
                  <p className="text-zinc-700 dark:text-zinc-300">{ev.summary}</p>
                  <div className="text-zinc-500">
                    {ev.fromStatus ? `${ev.fromStatus} → ` : ''}
                    {ev.toStatus}
                    {ev.actorSnapshot.fullName ? ` · ${ev.actorSnapshot.fullName}` : ''}
                  </div>
                </div>
              ))}
            </div>
          )}
        </SectionCard>
      </div>
    </div>
  );
}

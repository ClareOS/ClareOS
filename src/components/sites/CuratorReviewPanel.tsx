import { useCallback, useEffect, useState } from 'react';
import {
  AlertCircle,
  AlertTriangle,
  ArrowLeft,
  Ban,
  CheckCircle2,
  ClipboardCheck,
  Clock,
  ExternalLink,
  GitCommit,
  History,
  KeyRound,
  Layers,
  Loader2,
  PackageCheck,
  PlayCircle,
  RefreshCw,
  Scale,
  ShieldAlert,
  ShieldCheck,
} from 'lucide-react';
import { apiFetch, formatRelativeTime } from '../../lib/api';
import type {
  CatalogChecklistItemKey,
  CatalogChecklistItemStatus,
  CatalogChecklistItemSubmission,
  CatalogCuratorDecision,
  CatalogCuratorReviewDetailResponse,
  CatalogVerificationLifecycleStatus,
} from '../../types/api';
import { Button } from '../ui/Button';
import { Card, SectionCard } from '../ui/Card';
import { FeedbackBanner } from '../ui/FeedbackBanner';
import { Input, Select, Textarea } from '../ui/FormControls';
import { useToast } from '../ui/ToastProvider';
import {
  formatClassificationLabel,
  sanitizeExternalGithubUrl,
} from './CatalogRepositoryDetailPanel';

interface CuratorReviewPanelProps {
  repositoryId: string;
  onBack: () => void;
  onUpdated?: () => void;
  onOpenPromotion?: (repositoryId: string) => void;
}

export function verificationStatusDisplay(
  effectiveStatus: CatalogVerificationLifecycleStatus,
  verifiedCommitSha?: string | null
): {
  label: string;
  toneClass: string;
  Icon: typeof ShieldCheck;
} {
  switch (effectiveStatus) {
    case 'approved':
      return {
        label: verifiedCommitSha
          ? `Curator verified (${verifiedCommitSha.slice(0, 7)})`
          : 'Curator verified',
        toneClass: 'text-emerald-700 dark:text-emerald-300',
        Icon: ShieldCheck,
      };
    case 'in_review':
      return {
        label: 'In curator review',
        toneClass: 'text-sky-700 dark:text-sky-300',
        Icon: Clock,
      };
    case 'changes_requested':
      return {
        label: 'Changes requested',
        toneClass: 'text-amber-700 dark:text-amber-300',
        Icon: AlertTriangle,
      };
    case 'rejected':
      return {
        label: 'Rejected',
        toneClass: 'text-rose-700 dark:text-rose-300',
        Icon: Ban,
      };
    case 'revoked':
      return {
        label: 'Verification revoked',
        toneClass: 'text-rose-700 dark:text-rose-300',
        Icon: AlertCircle,
      };
    case 'stale':
      return {
        label: 'Verification stale',
        toneClass: 'text-amber-700 dark:text-amber-300',
        Icon: AlertTriangle,
      };
    case 'not_reviewed':
    default:
      return {
        label: 'Automatically evaluated',
        toneClass: 'text-zinc-600 dark:text-zinc-400',
        Icon: Clock,
      };
  }
}

export function CuratorReviewPanel({
  repositoryId,
  onBack,
  onUpdated,
  onOpenPromotion,
}: CuratorReviewPanelProps) {
  const toast = useToast();
  const [detail, setDetail] = useState<CatalogCuratorReviewDetailResponse | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  const [checklistState, setChecklistState] = useState<
    Record<CatalogChecklistItemKey, { status: CatalogChecklistItemStatus; notes: string }>
  >({} as Record<CatalogChecklistItemKey, { status: CatalogChecklistItemStatus; notes: string }>);
  const [publicSummary, setPublicSummary] = useState('');
  const [privateNotes, setPrivateNotes] = useState('');
  const [startingReview, setStartingReview] = useState(false);
  const [submittingDecision, setSubmittingDecision] = useState<
    Exclude<CatalogCuratorDecision, 'revoked'> | null
  >(null);

  const [revokingId, setRevokingId] = useState<string | null>(null);
  const [revokeReason, setRevokeReason] = useState('');
  const [submittingRevoke, setSubmittingRevoke] = useState(false);

  const loadReview = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const res = await apiFetch<CatalogCuratorReviewDetailResponse>(
        `/api/catalog/curator/repositories/${encodeURIComponent(repositoryId)}/review`
      );
      setDetail(res);

      const latestMatching = res.verificationHistory.find(
        (v) =>
          v.repositoryCommitSha === res.repository.latestCommitSha &&
          v.decision !== 'revoked'
      );
      const initialMap = {} as Record<
        CatalogChecklistItemKey,
        { status: CatalogChecklistItemStatus; notes: string }
      >;
      for (const def of res.checklistDefinitions) {
        const existingItem = latestMatching?.checklist.find((i) => i.key === def.key);
        initialMap[def.key] = {
          status: existingItem?.status || 'needs_attention',
          notes: existingItem?.notes || '',
        };
      }
      setChecklistState(initialMap);
      if (latestMatching) {
        setPublicSummary(latestMatching.publicSummary || '');
        setPrivateNotes(latestMatching.privateNotes || '');
      }
    } catch (err) {
      setError(
        err instanceof Error ? err.message : 'Unable to load curator review workspace.'
      );
    } finally {
      setLoading(false);
    }
  }, [repositoryId]);

  useEffect(() => {
    loadReview();
  }, [loadReview]);

  const handleStartReview = async () => {
    setStartingReview(true);
    try {
      await apiFetch(
        `/api/catalog/curator/repositories/${encodeURIComponent(repositoryId)}/start-review`,
        {
          method: 'POST',
          body: JSON.stringify({}),
        }
      );
      toast.success('Review session started and marked In Curator Review.');
      await loadReview();
      onUpdated?.();
    } catch (err) {
      toast.error(err instanceof Error ? err.message : 'Unable to start curator review.');
    } finally {
      setStartingReview(false);
    }
  };

  const handleSubmitDecision = async (
    decision: Exclude<CatalogCuratorDecision, 'revoked'>
  ) => {
    if (!detail) return;
    setSubmittingDecision(decision);
    try {
      const checklist: CatalogChecklistItemSubmission[] = detail.checklistDefinitions.map(
        (def) => ({
          key: def.key,
          title: def.title,
          status: checklistState[def.key]?.status || 'needs_attention',
          notes: checklistState[def.key]?.notes || '',
        })
      );

      await apiFetch(
        `/api/catalog/curator/repositories/${encodeURIComponent(repositoryId)}/verification`,
        {
          method: 'POST',
          body: JSON.stringify({
            decision,
            evaluationRunId: detail.eligibility.targetEvaluationRunId || detail.latestEvaluation?.id,
            expectedCommitSha: detail.repository.latestCommitSha || undefined,
            policyVersion: detail.policyVersion,
            checklist,
            publicSummary,
            privateNotes,
          }),
        }
      );

      const labelMap: Record<Exclude<CatalogCuratorDecision, 'revoked'>, string> = {
        approved: 'Commit approved and recorded in immutable verification history.',
        changes_requested: 'Changes requested recorded for this commit.',
        rejected: 'Repository rejection recorded for this commit.',
      };
      toast.success(labelMap[decision]);
      await loadReview();
      onUpdated?.();
    } catch (err) {
      toast.error(err instanceof Error ? err.message : 'Failed to record verification decision.');
    } finally {
      setSubmittingDecision(null);
    }
  };

  const handleRevoke = async (verificationId: string) => {
    setSubmittingRevoke(true);
    try {
      await apiFetch(
        `/api/catalog/curator/verifications/${encodeURIComponent(verificationId)}/revoke`,
        {
          method: 'POST',
          body: JSON.stringify({
            reason: revokeReason,
            repositoryId,
          }),
        }
      );
      toast.success('Prior curator approval revoked and preserved in audit history.');
      setRevokingId(null);
      setRevokeReason('');
      await loadReview();
      onUpdated?.();
    } catch (err) {
      toast.error(err instanceof Error ? err.message : 'Unable to revoke approval.');
    } finally {
      setSubmittingRevoke(false);
    }
  };

  if (loading && !detail) {
    return (
      <Card>
        <div className="p-10 flex items-center justify-center gap-2 text-xs text-zinc-500">
          <Loader2 className="w-4 h-4 animate-spin text-orange-600 dark:text-orange-400" aria-hidden="true" />
          <span>Loading platform curator review workspace...</span>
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
          title="Unable to load curator review"
          message={error}
          action={
            <Button variant="outline" size="xs" onClick={loadReview}>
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
    latestEvaluation: evalRun,
    verificationSummary,
    eligibility,
    checklistDefinitions,
    verificationHistory,
  } = detail;

  const safeUrl = sanitizeExternalGithubUrl(repo.htmlUrl);
  const statusMeta = verificationStatusDisplay(
    verificationSummary.effectiveStatus,
    verificationSummary.verifiedCommitSha
  );
  const StatusIcon = statusMeta.Icon;

  const revokedIds = new Set(
    verificationHistory
      .filter((v) => v.decision === 'revoked' && v.supersedesVerificationId)
      .map((v) => v.supersedesVerificationId!)
  );
  const latestVerification = verificationHistory[0];
  const activeApprovedRecord =
    latestVerification &&
    latestVerification.decision === 'approved' &&
    !revokedIds.has(latestVerification.id)
      ? latestVerification
      : undefined;

  const unsupportedServices = evalRun
    ? evalRun.supportedServices.filter((s) => s.detectedInRepo && !s.supportedByClareos)
    : [];

  return (
    <div className="space-y-5">
      {/* Header */}
      <div className="flex flex-col lg:flex-row lg:items-start lg:justify-between gap-3">
        <div className="space-y-2 min-w-0">
          <Button variant="ghost" size="xs" onClick={onBack}>
            <ArrowLeft className="w-3.5 h-3.5" aria-hidden="true" />
            Back to Catalog / Queue
          </Button>
          <div className="flex flex-wrap items-center gap-2.5">
            <h1 className="text-xl font-semibold text-zinc-950 dark:text-zinc-50 break-all">
              Curator Review: {repo.repoFullName}
              {repo.subdirPath ? ` / ${repo.subdirPath}` : ''}
            </h1>
            <span className={`inline-flex items-center gap-1 text-xs font-medium ${statusMeta.toneClass}`}>
              <StatusIcon className="w-3.5 h-3.5" aria-hidden="true" />
              <span>{statusMeta.label}</span>
            </span>
          </div>
          <p className="text-xs text-zinc-600 dark:text-zinc-400 tabular-nums">
            Policy <span className="font-mono">{detail.policyVersion}</span> · Current commit{' '}
            <span className="font-mono">{repo.latestCommitSha?.slice(0, 7) || 'unknown'}</span> ·
            Automated classification:{' '}
            <strong className="text-zinc-900 dark:text-zinc-100">
              {formatClassificationLabel(repo.suggestedClassification)}
            </strong>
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
          <Button variant="outline" size="sm" onClick={loadReview} disabled={loading}>
            <RefreshCw className={`w-3.5 h-3.5 ${loading ? 'animate-spin' : ''}`} aria-hidden="true" />
            Refresh Evidence
          </Button>
          <Button
            variant="secondary"
            size="sm"
            loading={startingReview}
            onClick={handleStartReview}
          >
            <PlayCircle className="w-3.5 h-3.5" aria-hidden="true" />
            Mark In Review
          </Button>
          {onOpenPromotion && verificationSummary.isCurrentCommitVerified && (
            <Button
              variant="outline"
              size="sm"
              onClick={() => onOpenPromotion(repo.id)}
            >
              <PackageCheck className="w-3.5 h-3.5" aria-hidden="true" />
              Template Promotion
            </Button>
          )}
        </div>
      </div>

      {/* Trust & Eligibility Banners */}
      <FeedbackBanner
        variant={eligibility.eligible ? 'info' : 'warning'}
        title={
          eligibility.eligible
            ? 'Eligible for Commit-Bound Curator Approval'
            : 'Approval Blocked by Policy Eligibility Checks'
        }
        message={
          eligibility.eligible
            ? `Automated static evaluation ${eligibility.targetEvaluationRunId?.slice(0, 8)} completed for commit ${eligibility.targetCommitSha?.slice(0, 7)}. Complete all checklist items and provide a clear public summary before approving.`
            : eligibility.blockers.join(' ')
        }
      />

      {eligibility.warnings.length > 0 && (
        <FeedbackBanner
          variant="warning"
          title="Curator Review Warnings"
          message={eligibility.warnings.join(' ')}
        />
      )}

      {/* Phase B Evidence Snapshot */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
        <SectionCard title="Automated Compatibility & Unsupported Features" icon={Layers}>
          {!evalRun ? (
            <p className="text-xs text-zinc-500">No static evaluation run recorded yet.</p>
          ) : (
            <div className="space-y-2.5 text-xs text-zinc-700 dark:text-zinc-300">
              <div>
                Target: <strong className="text-zinc-900 dark:text-zinc-100">{evalRun.deploymentTarget}</strong> ·
                Status: <strong className="text-zinc-900 dark:text-zinc-100">{evalRun.evaluationStatus}</strong> ·
                Complexity: <strong className="text-zinc-900 dark:text-zinc-100">{evalRun.complexity}</strong>
              </div>
              <div>
                Required bindings ({evalRun.requiredBindings.length}):{' '}
                {evalRun.requiredBindings.length === 0
                  ? 'None'
                  : evalRun.requiredBindings.map((b) => `${b.bindingName} (${b.bindingType})`).join(', ')}
              </div>
              <div>
                Unsupported Cloudflare features ({unsupportedServices.length}):{' '}
                {unsupportedServices.length === 0
                  ? 'None'
                  : unsupportedServices.map((s) => s.label).join(', ')}
              </div>
              <div>
                Build requirements: {evalRun.buildManifest.packageManager}
                {evalRun.buildManifest.configuredBuildCommand
                  ? ` · build "${evalRun.buildManifest.configuredBuildCommand}"`
                  : ''}
                {evalRun.buildManifest.requiresExternalBuildRunner
                  ? ' · External Build Runner required'
                  : evalRun.buildManifest.isPreBuiltModuleDeployable
                    ? ' · Direct pre-built module'
                    : ''}
              </div>
            </div>
          )}
        </SectionCard>

        <SectionCard title="Security, Credentials & License Evidence" icon={ShieldAlert}>
          {!evalRun ? (
            <p className="text-xs text-zinc-500">No security or license evidence available yet.</p>
          ) : (
            <div className="space-y-2.5 text-xs text-zinc-700 dark:text-zinc-300">
              <div className="flex items-start gap-2">
                <Scale className="w-3.5 h-3.5 mt-0.5 text-zinc-400 shrink-0" aria-hidden="true" />
                <span>
                  License: <strong>{evalRun.licenseFindings.spdxId || evalRun.licenseFindings.licenseName || 'None detected'}</strong>{' '}
                  ({evalRun.licenseFindings.category.replace(/_/g, ' ')}) — {evalRun.licenseFindings.notice}
                </span>
              </div>
              <div className="flex items-start gap-2">
                <KeyRound className="w-3.5 h-3.5 mt-0.5 text-zinc-400 shrink-0" aria-hidden="true" />
                <span>
                  External services ({evalRun.externalServices.length}):{' '}
                  {evalRun.externalServices.length === 0
                    ? 'None'
                    : evalRun.externalServices.map((e) => e.label).join(', ')}{' '}
                  · Secret declarations ({evalRun.secretDeclarations.length})
                </span>
              </div>
              <div>
                Security findings ({evalRun.securityFindings.length}):{' '}
                {evalRun.securityFindings.length === 0
                  ? 'None reported'
                  : evalRun.securityFindings
                      .map((f) => `[${f.severity.toUpperCase()}] ${f.title} (${f.filePath})`)
                      .join('; ')}
              </div>
            </div>
          )}
        </SectionCard>
      </div>

      {/* Structured 10-Item Policy Checklist & Decision Form */}
      <SectionCard
        title="Platform Curator Policy Checklist"
        description="Every mandatory item must be evaluated cleanly. Items marked Failed or Needs Attention require explanatory notes (minimum 8 characters) and prevent approval."
        icon={ClipboardCheck}
      >
        <div className="space-y-4">
          <div className="space-y-3">
            {checklistDefinitions.map((def, index) => {
              const current = checklistState[def.key] || {
                status: 'needs_attention' as CatalogChecklistItemStatus,
                notes: '',
              };
              return (
                <div
                  key={def.key}
                  className="p-3 rounded-lg border border-zinc-200 dark:border-zinc-800 space-y-2"
                >
                  <div className="flex flex-col md:flex-row md:items-center md:justify-between gap-2">
                    <div className="min-w-0">
                      <div className="text-xs font-semibold text-zinc-900 dark:text-zinc-100">
                        {index + 1}. {def.title}
                      </div>
                      <p className="text-[11px] text-zinc-500 dark:text-zinc-400">
                        {def.description}
                      </p>
                    </div>
                    <div className="w-full md:w-48 shrink-0">
                      <Select
                        compact
                        aria-label={`Checklist status for ${def.title}`}
                        value={current.status}
                        onChange={(e) =>
                          setChecklistState((prev) => ({
                            ...prev,
                            [def.key]: {
                              ...current,
                              status: e.target.value as CatalogChecklistItemStatus,
                            },
                          }))
                        }
                      >
                        <option value="passed">Passed</option>
                        <option value="needs_attention">Needs attention</option>
                        <option value="failed">Failed</option>
                        <option value="not_applicable">Not applicable</option>
                      </Select>
                    </div>
                  </div>
                  <Input
                    compact
                    aria-label={`Notes for ${def.title}`}
                    value={current.notes}
                    onChange={(e) =>
                      setChecklistState((prev) => ({
                        ...prev,
                        [def.key]: { ...current, notes: e.target.value },
                      }))
                    }
                    placeholder={
                      current.status === 'failed' || current.status === 'needs_attention'
                        ? 'Required explanatory note (min 8 chars)...'
                        : 'Optional review evidence or note...'
                    }
                  />
                </div>
              );
            })}
          </div>

          <div className="grid grid-cols-1 lg:grid-cols-2 gap-4 pt-2 border-t border-zinc-200/80 dark:border-zinc-800">
            <div className="space-y-1.5">
              <label
                htmlFor="curator-public-summary"
                className="block text-xs font-medium text-zinc-800 dark:text-zinc-200"
              >
                Public Verification Summary (visible in catalog, min 10 chars)
              </label>
              <Textarea
                id="curator-public-summary"
                rows={3}
                value={publicSummary}
                onChange={(e) => setPublicSummary(e.target.value)}
                placeholder="Summarize static compatibility, required bindings/credentials, and verification scope for this commit..."
              />
            </div>

            <div className="space-y-1.5">
              <label
                htmlFor="curator-private-notes"
                className="block text-xs font-medium text-zinc-800 dark:text-zinc-200"
              >
                Private Curator Notes (internal audit only — never exposed publicly)
              </label>
              <Textarea
                id="curator-private-notes"
                rows={3}
                value={privateNotes}
                onChange={(e) => setPrivateNotes(e.target.value)}
                placeholder="Internal escalation context, follow-up reminders, or non-public review observations..."
              />
            </div>
          </div>

          <div className="flex flex-wrap items-center justify-between gap-3 pt-2">
            <p className="text-[11px] text-zinc-500 dark:text-zinc-400 max-w-2xl">
              {verificationSummary.trustDisclaimer}
            </p>
            <div className="flex flex-wrap items-center gap-2">
              <Button
                variant="danger"
                size="sm"
                loading={submittingDecision === 'rejected'}
                disabled={Boolean(submittingDecision)}
                onClick={() => handleSubmitDecision('rejected')}
              >
                <Ban className="w-3.5 h-3.5" aria-hidden="true" />
                Reject Entry
              </Button>
              <Button
                variant="outline"
                size="sm"
                loading={submittingDecision === 'changes_requested'}
                disabled={Boolean(submittingDecision)}
                onClick={() => handleSubmitDecision('changes_requested')}
              >
                <AlertTriangle className="w-3.5 h-3.5" aria-hidden="true" />
                Request Changes
              </Button>
              <Button
                variant="primary"
                size="sm"
                loading={submittingDecision === 'approved'}
                disabled={!eligibility.eligible || Boolean(submittingDecision)}
                onClick={() => handleSubmitDecision('approved')}
              >
                <CheckCircle2 className="w-3.5 h-3.5" aria-hidden="true" />
                Approve Commit
              </Button>
            </div>
          </div>
        </div>
      </SectionCard>

      {/* Revocation Action for Active Approval */}
      {activeApprovedRecord && (
        <SectionCard
          title="Revoke Active Curator Approval"
          description="Revoking an approval appends an immutable revocation record while preserving original approval evidence."
          icon={AlertCircle}
        >
          {revokingId === activeApprovedRecord.id ? (
            <div className="space-y-3">
              <Input
                aria-label="Revocation reason"
                value={revokeReason}
                onChange={(e) => setRevokeReason(e.target.value)}
                placeholder="Explain why curator approval is being revoked (min 8 characters)..."
              />
              <div className="flex items-center gap-2">
                <Button
                  variant="danger"
                  size="sm"
                  loading={submittingRevoke}
                  disabled={revokeReason.trim().length < 8}
                  onClick={() => handleRevoke(activeApprovedRecord.id)}
                >
                  Confirm Revocation
                </Button>
                <Button
                  variant="ghost"
                  size="sm"
                  onClick={() => {
                    setRevokingId(null);
                    setRevokeReason('');
                  }}
                >
                  Cancel
                </Button>
              </div>
            </div>
          ) : (
            <div className="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-3 text-xs">
              <div className="text-zinc-700 dark:text-zinc-300">
                Active approval on commit{' '}
                <span className="font-mono">{activeApprovedRecord.repositoryCommitSha.slice(0, 7)}</span>{' '}
                recorded {formatRelativeTime(activeApprovedRecord.verifiedAt)} by{' '}
                <strong>{activeApprovedRecord.curatorIdentitySnapshot.fullName}</strong>.
              </div>
              <Button
                variant="danger"
                size="xs"
                onClick={() => setRevokingId(activeApprovedRecord.id)}
              >
                Revoke Approval
              </Button>
            </div>
          )}
        </SectionCard>
      )}

      {/* Append-Only Curator Verification History (Full Internal View) */}
      <SectionCard
        title="Immutable Curator Verification Audit History"
        description="Append-only record of all human verification decisions, revocations, policy versions, and internal notes."
        icon={History}
        noPadding
      >
        {verificationHistory.length === 0 ? (
          <div className="p-5 text-xs text-zinc-500 dark:text-zinc-400">
            No curator verification decisions have been recorded for this repository yet.
          </div>
        ) : (
          <div className="divide-y divide-zinc-200/80 dark:divide-zinc-800">
            {verificationHistory.map((item) => (
              <div key={item.id} className="px-4 py-3 space-y-1.5 text-xs">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <div className="flex flex-wrap items-center gap-2">
                    <span className="font-semibold uppercase tracking-wide text-zinc-900 dark:text-zinc-100">
                      {item.decision.replace(/_/g, ' ')}
                    </span>
                    <span className="inline-flex items-center gap-1 font-mono text-zinc-600 dark:text-zinc-400">
                      <GitCommit className="w-3.5 h-3.5" aria-hidden="true" />
                      {item.repositoryCommitSha.slice(0, 12)}
                    </span>
                    <span className="text-zinc-500 dark:text-zinc-400 font-mono">
                      {item.policyVersion}
                    </span>
                  </div>
                  <span className="text-zinc-500 dark:text-zinc-400 tabular-nums">
                    {formatRelativeTime(item.verifiedAt)} · {item.curatorIdentitySnapshot.fullName}
                  </span>
                </div>
                {item.publicSummary && (
                  <p className="text-zinc-700 dark:text-zinc-300">{item.publicSummary}</p>
                )}
                {item.revocationReason && (
                  <p className="text-rose-700 dark:text-rose-300">
                    Revocation reason: {item.revocationReason}
                  </p>
                )}
                {item.privateNotes && (
                  <p className="text-zinc-500 dark:text-zinc-400 italic">
                    Private curator note: {item.privateNotes}
                  </p>
                )}
              </div>
            ))}
          </div>
        )}
      </SectionCard>
    </div>
  );
}

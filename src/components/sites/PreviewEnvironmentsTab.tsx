import { useCallback, useEffect, useMemo, useState } from 'react';
import {
  Activity,
  AlertCircle,
  AlertTriangle,
  CheckCircle2,
  Clock,
  Database,
  ExternalLink,
  GitCommit,
  KeyRound,
  Layers,
  Loader2,
  Plus,
  RefreshCw,
  Rocket,
  RotateCcw,
  ShieldAlert,
  ShieldCheck,
  Terminal,
  Trash2,
} from 'lucide-react';
import { ApiError, apiFetch, formatDateTime, formatRelativeTime } from '../../lib/api';
import type { ExperienceMode } from '../../lib/preferences';
import type {
  CloudflareAccount,
  DomainOverviewItem,
  PermissionKey,
  PreviewDetailResponse,
  PreviewEnvironmentRecord,
  PreviewEnvironmentStatus,
  PreviewLogsResponse,
  PreviewRoutingMode,
  ProjectRevision,
  Role,
  SharedResourceApprovalEntry,
} from '../../types/api';
import { Button } from '../ui/Button';
import { Card } from '../ui/Card';
import { ConfirmDialog } from '../ui/ConfirmDialog';
import { EmptyState } from '../ui/EmptyState';
import { FeedbackBanner } from '../ui/FeedbackBanner';
import { Input, Select } from '../ui/FormControls';
import { ModalDialog } from '../ui/ModalDialog';
import { Tabs } from '../ui/Tabs';
import { useToast } from '../ui/ToastProvider';

interface PreviewEnvironmentsTabProps {
  projectId: string;
  projectName: string;
  projectSlug: string;
  defaultAccountId: string | null;
  experienceMode: ExperienceMode;
  userRole: Role;
  userPermissions?: PermissionKey[];
  onPreviewCountChange?: (count: number) => void;
  onRefreshApplication: () => Promise<void>;
}

type InspectorSubTab = 'plan' | 'config' | 'diagnostics';

function previewStatusDisplay(status: PreviewEnvironmentStatus): {
  label: string;
  textClass: string;
  bannerVariant: 'success' | 'error' | 'warning' | 'info';
} {
  switch (status) {
    case 'ready':
      return { label: 'Ready', textClass: 'text-emerald-700 dark:text-emerald-300', bannerVariant: 'success' };
    case 'failed':
      return { label: 'Failed', textClass: 'text-rose-700 dark:text-rose-300', bannerVariant: 'error' };
    case 'unavailable':
      return { label: 'Unavailable', textClass: 'text-amber-700 dark:text-amber-300', bannerVariant: 'warning' };
    case 'expired':
      return { label: 'Expired', textClass: 'text-amber-700 dark:text-amber-300', bannerVariant: 'warning' };
    case 'deleting':
      return { label: 'Deleting / Cleanup', textClass: 'text-amber-700 dark:text-amber-300', bannerVariant: 'warning' };
    case 'deleted':
      return { label: 'Deleted', textClass: 'text-zinc-500 dark:text-zinc-400', bannerVariant: 'info' };
    case 'provisioning':
      return { label: 'Provisioning', textClass: 'text-orange-700 dark:text-orange-300', bannerVariant: 'info' };
    case 'building':
      return { label: 'Building', textClass: 'text-orange-700 dark:text-orange-300', bannerVariant: 'info' };
    case 'deploying':
      return { label: 'Deploying', textClass: 'text-orange-700 dark:text-orange-300', bannerVariant: 'info' };
    default:
      return { label: 'Pending confirmation', textClass: 'text-zinc-700 dark:text-zinc-300', bannerVariant: 'info' };
  }
}

function formatExpiryRemaining(expiresAt: string, status: PreviewEnvironmentStatus): string {
  if (status === 'deleted') return 'Deleted';
  if (status === 'expired') return `Expired ${formatRelativeTime(expiresAt)}`;
  const ms = new Date(expiresAt).getTime() - Date.now();
  if (Number.isNaN(ms)) return '—';
  if (ms <= 0) return 'Expired (cleanup pending)';
  const hours = Math.floor(ms / 3600_000);
  const mins = Math.floor((ms % 3600_000) / 60_000);
  if (hours >= 48) return `${Math.floor(hours / 24)}d ${hours % 24}h left`;
  if (hours >= 1) return `${hours}h ${mins}m left`;
  return `${Math.max(1, mins)}m left`;
}

export function PreviewEnvironmentsTab({
  projectId,
  projectName,
  projectSlug,
  defaultAccountId,
  experienceMode,
  userRole,
  userPermissions,
  onPreviewCountChange,
  onRefreshApplication,
}: PreviewEnvironmentsTabProps) {
  const toast = useToast();
  const isDev = experienceMode === 'developer';

  const canManagePreviews = userPermissions
    ? userPermissions.includes('projects.write')
    : userRole !== 'viewer' && userRole !== 'operator';
  const canDeployPreviews = userPermissions
    ? userPermissions.includes('projects.write') && userPermissions.includes('workers.deploy')
    : userRole !== 'viewer' && userRole !== 'operator';
  const canCheckHealth = userPermissions
    ? userPermissions.includes('monitoring.write')
    : userRole !== 'viewer';
  const canManageSecrets = userPermissions
    ? userPermissions.includes('projects.secrets') && userPermissions.includes('projects.write')
    : ['super_admin', 'org_admin', 'developer'].includes(userRole);
  const canDeletePreviews = userPermissions
    ? userPermissions.includes('projects.write') &&
      (userPermissions.includes('workers.delete') ||
        (userPermissions.includes('workers.deploy') && userPermissions.includes('resources.write')))
    : userRole !== 'viewer' && userRole !== 'operator';

  const [previews, setPreviews] = useState<PreviewEnvironmentRecord[]>([]);
  const [includeDeleted, setIncludeDeleted] = useState(false);
  const [loadingList, setLoadingList] = useState(true);
  const [listError, setListError] = useState<string | null>(null);

  const [selectedPreviewId, setSelectedPreviewId] = useState<string | null>(null);
  const [detail, setDetail] = useState<PreviewDetailResponse | null>(null);
  const [logsData, setLogsData] = useState<PreviewLogsResponse | null>(null);
  const [loadingDetail, setLoadingDetail] = useState(false);
  const [detailError, setDetailError] = useState<string | null>(null);
  const [inspectorTab, setInspectorTab] = useState<InspectorSubTab>('plan');

  // Supporting metadata for creation & revision switching
  const [accounts, setAccounts] = useState<CloudflareAccount[]>([]);
  const [revisions, setRevisions] = useState<ProjectRevision[]>([]);
  const [domains, setDomains] = useState<DomainOverviewItem[]>([]);

  // Create Preview modal state
  const [createOpen, setCreateOpen] = useState(false);
  const [createName, setCreateName] = useState('');
  const [createSlug, setCreateSlug] = useState('');
  const [createAccountId, setCreateAccountId] = useState('');
  const [createRevisionId, setCreateRevisionId] = useState('__snapshot__');
  const [createGitRef, setCreateGitRef] = useState('');
  const [createGitSha, setCreateGitSha] = useState('');
  const [createRoutingMode, setCreateRoutingMode] = useState<PreviewRoutingMode>('workers_dev');
  const [createZoneId, setCreateZoneId] = useState('');
  const [createHostname, setCreateHostname] = useState('');
  const [createRoutePattern, setCreateRoutePattern] = useState('');
  const [createTtlHours, setCreateTtlHours] = useState(72);
  const [creating, setCreating] = useState(false);

  // Deploy confirmation & action busy states
  const [explicitConfirmChecked, setExplicitConfirmChecked] = useState(false);
  const [deploying, setDeploying] = useState(false);
  const [syncingStatus, setSyncingStatus] = useState(false);
  const [checkingHealth, setCheckingHealth] = useState(false);
  const [customHealthUrl, setCustomHealthUrl] = useState('');
  const [nextRevisionId, setNextRevisionId] = useState('');
  const [switchingRevision, setSwitchingRevision] = useState(false);

  // Configuration override editor state
  const [compatDateInput, setCompatDateInput] = useState('');
  const [varKeyInput, setVarKeyInput] = useState('');
  const [varValueInput, setVarValueInput] = useState('');
  const [ttlEditHours, setTtlEditHours] = useState(72);
  const [savingConfig, setSavingConfig] = useState(false);

  // Secret isolation editor state
  const [secretNameInput, setSecretNameInput] = useState('');
  const [secretValueInput, setSecretValueInput] = useState('');
  const [savingSecret, setSavingSecret] = useState(false);

  // Expire / Delete confirmation dialogs
  const [confirmExpireOpen, setConfirmExpireOpen] = useState(false);
  const [expiring, setExpiring] = useState(false);
  const [confirmDeleteOpen, setConfirmDeleteOpen] = useState(false);
  const [deleting, setDeleting] = useState(false);
  const [retryingCleanup, setRetryingCleanup] = useState(false);

  const loadSupportingData = useCallback(async () => {
    const [accRes, verRes, domRes] = await Promise.allSettled([
      apiFetch<{ accounts: CloudflareAccount[] }>('/api/accounts'),
      apiFetch<{ revisions: ProjectRevision[] }>(`/api/projects/${encodeURIComponent(projectId)}/versions`),
      apiFetch<{ domains: DomainOverviewItem[] }>('/api/domains'),
    ]);

    if (accRes.status === 'fulfilled') {
      const list = accRes.value.accounts || [];
      setAccounts(list);
      setCreateAccountId((prev) => {
        if (prev && list.some((a) => a.id === prev)) return prev;
        if (defaultAccountId && list.some((a) => a.id === defaultAccountId)) return defaultAccountId;
        return list.find((a) => a.status === 'connected')?.id || list[0]?.id || '';
      });
    }
    if (verRes.status === 'fulfilled') {
      const revs = verRes.value.revisions || [];
      setRevisions(revs);
      setCreateRevisionId((prev) => {
        if (prev && prev !== '__snapshot__' && revs.some((r) => r.id === prev)) return prev;
        return revs[0]?.id || '__snapshot__';
      });
    }
    if (domRes.status === 'fulfilled') {
      const doms = domRes.value.domains || [];
      setDomains(doms);
      setCreateZoneId((prev) => prev || doms[0]?.zoneId || '');
    }
  }, [projectId, defaultAccountId]);

  const loadPreviews = useCallback(async () => {
    setLoadingList(true);
    setListError(null);
    try {
      const res = await apiFetch<{ previews: PreviewEnvironmentRecord[] }>(
        `/api/sites-apps/${encodeURIComponent(projectId)}/previews?includeDeleted=${includeDeleted ? 'true' : 'false'}`
      );
      const list = res.previews || [];
      setPreviews(list);
      onPreviewCountChange?.(list.filter((p) => p.status !== 'deleted').length);
      setSelectedPreviewId((prev) => {
        if (prev && list.some((p) => p.id === prev)) return prev;
        return list[0]?.id || null;
      });
    } catch (err) {
      setListError(err instanceof Error ? err.message : 'Unable to load preview environments.');
    } finally {
      setLoadingList(false);
    }
  }, [projectId, includeDeleted, onPreviewCountChange]);

  const loadPreviewDetail = useCallback(
    async (previewId: string) => {
      setLoadingDetail(true);
      setDetailError(null);
      try {
        const [detailRes, logsRes] = await Promise.allSettled([
          apiFetch<PreviewDetailResponse>(`/api/previews/${encodeURIComponent(previewId)}`),
          apiFetch<PreviewLogsResponse>(`/api/previews/${encodeURIComponent(previewId)}/logs`),
        ]);
        if (detailRes.status === 'rejected') {
          throw detailRes.reason;
        }
        const d = detailRes.value;
        setDetail(d);
        setCompatDateInput(d.preview.configOverrides.compatibilityDate || '');
        setTtlEditHours(d.preview.ttlHours || 72);
        setNextRevisionId(d.preview.sourceRevisionId || '');
        setExplicitConfirmChecked(!d.preview.requiresConfirmation);
        if (logsRes.status === 'fulfilled') {
          setLogsData(logsRes.value);
        }
      } catch (err) {
        setDetailError(err instanceof Error ? err.message : 'Unable to load preview details.');
      } finally {
        setLoadingDetail(false);
      }
    },
    []
  );

  useEffect(() => {
    loadPreviews().catch(() => undefined);
    loadSupportingData().catch(() => undefined);
  }, [loadPreviews, loadSupportingData]);

  useEffect(() => {
    if (selectedPreviewId) {
      loadPreviewDetail(selectedPreviewId).catch(() => undefined);
    } else {
      setDetail(null);
      setLogsData(null);
    }
  }, [selectedPreviewId, loadPreviewDetail]);

  const handleCreatePreview = async () => {
    if (!createAccountId) {
      toast.error('Select a connected Cloudflare account for the preview environment.');
      return;
    }
    setCreating(true);
    try {
      const payload: Record<string, unknown> = {
        cloudflareAccountId: createAccountId,
        name: createName.trim() || undefined,
        slug: createSlug.trim() || undefined,
        gitRef: createGitRef.trim() || undefined,
        gitCommitSha: createGitSha.trim() || undefined,
        routingMode: createRoutingMode,
        ttlHours: createTtlHours,
      };
      if (createRevisionId === '__snapshot__') {
        payload.snapshotCurrentFiles = true;
      } else {
        payload.sourceRevisionId = createRevisionId;
      }
      if (createRoutingMode !== 'workers_dev') {
        payload.cfZoneId = createZoneId || undefined;
        payload.previewHostname = createHostname.trim() || undefined;
        if (createRoutingMode === 'worker_route' && createRoutePattern.trim()) {
          payload.previewRoutePattern = createRoutePattern.trim();
        }
      }

      const res = await apiFetch<{ preview: PreviewEnvironmentRecord }>(
        `/api/sites-apps/${encodeURIComponent(projectId)}/previews`,
        {
          method: 'POST',
          body: JSON.stringify(payload),
        }
      );
      toast.success(`Preview "${res.preview.slug}" created. Review the deployment plan and confirm to deploy.`);
      setCreateOpen(false);
      setCreateName('');
      setCreateSlug('');
      setCreateHostname('');
      setCreateRoutePattern('');
      await Promise.all([loadPreviews(), loadSupportingData()]);
      setSelectedPreviewId(res.preview.id);
      setInspectorTab('plan');
    } catch (err) {
      toast.error(err instanceof Error ? err.message : 'Unable to create preview environment.');
    } finally {
      setCreating(false);
    }
  };

  const handleDeployPreview = async () => {
    if (!detail) return;
    if (!explicitConfirmChecked) {
      toast.error('Check the explicit confirmation box after reviewing the preview plan and resource isolation.');
      return;
    }
    setDeploying(true);
    try {
      const endpoint = detail.preview.deployedRevisionId
        ? `/api/previews/${encodeURIComponent(detail.preview.id)}/redeploy`
        : `/api/previews/${encodeURIComponent(detail.preview.id)}/deploy`;
      const res = await apiFetch<{ preview: PreviewEnvironmentRecord }>(endpoint, {
        method: 'POST',
        body: JSON.stringify({
          confirmed: true,
          confirmationDigest: detail.plan.confirmationDigest,
        }),
      });
      if (res.preview.status === 'ready') {
        toast.success(`Preview "${res.preview.slug}" deployed and routed cleanly.`);
      } else {
        toast.info(`Preview deployment state: ${res.preview.status}.`);
      }
      await Promise.all([loadPreviews(), loadPreviewDetail(detail.preview.id), onRefreshApplication()]);
    } catch (err) {
      toast.error(err instanceof Error ? err.message : 'Preview deployment could not be completed.');
      await Promise.all([loadPreviews(), loadPreviewDetail(detail.preview.id)]).catch(() => undefined);
    } finally {
      setDeploying(false);
    }
  };

  const handleSyncStatus = async () => {
    if (!detail) return;
    setSyncingStatus(true);
    try {
      await apiFetch(`/api/previews/${encodeURIComponent(detail.preview.id)}/sync`, {
        method: 'POST',
      });
      await Promise.all([loadPreviews(), loadPreviewDetail(detail.preview.id)]);
      toast.success('Preview deployment state refreshed.');
    } catch (err) {
      toast.error(err instanceof Error ? err.message : 'Unable to sync preview deployment.');
    } finally {
      setSyncingStatus(false);
    }
  };

  const handleSwitchRevision = async (snapshotCurrent: boolean) => {
    if (!detail) return;
    setSwitchingRevision(true);
    try {
      await apiFetch(`/api/previews/${encodeURIComponent(detail.preview.id)}/revision`, {
        method: 'POST',
        body: JSON.stringify(
          snapshotCurrent
            ? { snapshotCurrentFiles: true }
            : { sourceRevisionId: nextRevisionId }
        ),
      });
      toast.success('Preview source revision updated. Review the updated plan and confirm deployment.');
      setExplicitConfirmChecked(false);
      await Promise.all([loadPreviews(), loadPreviewDetail(detail.preview.id), loadSupportingData()]);
    } catch (err) {
      toast.error(err instanceof Error ? err.message : 'Unable to switch preview revision.');
    } finally {
      setSwitchingRevision(false);
    }
  };

  const handleToggleSharedApproval = async (
    bindingName: string,
    mode: 'preview_owned' | 'shared_approved',
    approved: boolean,
    resourceId: string | null,
    resourceName: string
  ) => {
    if (!detail) return;
    setSavingConfig(true);
    try {
      const approval: SharedResourceApprovalEntry = {
        mode,
        approved,
        resourceId,
        resourceName,
        reason: approved
          ? `Explicit operator approval for ${bindingName} in preview ${detail.preview.slug}`
          : null,
      };
      await apiFetch(`/api/previews/${encodeURIComponent(detail.preview.id)}/config`, {
        method: 'PATCH',
        body: JSON.stringify({
          sharedResourceApprovals: {
            [bindingName]: approval,
          },
        }),
      });
      toast.success(
        approved
          ? `Approved shared binding "${bindingName}" for this preview.`
          : `Switched "${bindingName}" back to isolated preview mode.`
      );
      await Promise.all([loadPreviews(), loadPreviewDetail(detail.preview.id)]);
    } catch (err) {
      toast.error(err instanceof Error ? err.message : 'Unable to update resource ownership policy.');
    } finally {
      setSavingConfig(false);
    }
  };

  const handleSaveConfigOverrides = async () => {
    if (!detail) return;
    setSavingConfig(true);
    try {
      const varsUpdate: Record<string, string> = {};
      if (varKeyInput.trim()) {
        varsUpdate[varKeyInput.trim()] = varValueInput;
      }
      await apiFetch(`/api/previews/${encodeURIComponent(detail.preview.id)}/config`, {
        method: 'PATCH',
        body: JSON.stringify({
          ttlHours: ttlEditHours,
          configOverrides: {
            compatibilityDate: compatDateInput.trim() || null,
            ...(Object.keys(varsUpdate).length > 0 ? { vars: varsUpdate } : {}),
          },
        }),
      });
      setVarKeyInput('');
      setVarValueInput('');
      toast.success('Preview configuration saved. Explicit confirmation refreshed.');
      await Promise.all([loadPreviews(), loadPreviewDetail(detail.preview.id)]);
    } catch (err) {
      toast.error(err instanceof Error ? err.message : 'Unable to save preview configuration.');
    } finally {
      setSavingConfig(false);
    }
  };

  const handleRemoveVarOverride = async (varName: string) => {
    if (!detail) return;
    setSavingConfig(true);
    try {
      await apiFetch(`/api/previews/${encodeURIComponent(detail.preview.id)}/config`, {
        method: 'PATCH',
        body: JSON.stringify({
          configOverrides: {
            removedVars: Array.from(new Set([...(detail.preview.configOverrides.removedVars || []), varName])),
          },
        }),
      });
      toast.success(`Excluded variable "${varName}" from this preview.`);
      await Promise.all([loadPreviews(), loadPreviewDetail(detail.preview.id)]);
    } catch (err) {
      toast.error(err instanceof Error ? err.message : 'Unable to update preview variables.');
    } finally {
      setSavingConfig(false);
    }
  };

  const handleSavePreviewSecret = async () => {
    if (!detail || !secretNameInput.trim() || !secretValueInput) return;
    setSavingSecret(true);
    try {
      await apiFetch(`/api/previews/${encodeURIComponent(detail.preview.id)}/secrets`, {
        method: 'PUT',
        body: JSON.stringify({
          secretName: secretNameInput.trim(),
          secretValue: secretValueInput,
        }),
      });
      toast.success(`Stored encrypted preview-only secret "${secretNameInput.trim()}".`);
      setSecretNameInput('');
      setSecretValueInput('');
      await Promise.all([loadPreviews(), loadPreviewDetail(detail.preview.id)]);
    } catch (err) {
      toast.error(err instanceof Error ? err.message : 'Unable to store preview secret.');
    } finally {
      setSavingSecret(false);
    }
  };

  const handleToggleSecretReuse = async (secretName: string, currentlyAuthorized: boolean) => {
    if (!detail) return;
    setSavingSecret(true);
    try {
      const current = new Set(detail.preview.authorizedSecretReuse || []);
      if (currentlyAuthorized) current.delete(secretName);
      else current.add(secretName);
      await apiFetch(`/api/previews/${encodeURIComponent(detail.preview.id)}/secrets/reuse`, {
        method: 'PUT',
        body: JSON.stringify({
          authorizedSecretReuse: Array.from(current),
        }),
      });
      toast.success(
        currentlyAuthorized
          ? `Revoked production secret reuse for "${secretName}".`
          : `Authorized reusing "${secretName}" in this preview.`
      );
      await Promise.all([loadPreviews(), loadPreviewDetail(detail.preview.id)]);
    } catch (err) {
      toast.error(err instanceof Error ? err.message : 'Unable to update secret reuse authorization.');
    } finally {
      setSavingSecret(false);
    }
  };

  const handleRunHealthCheck = async () => {
    if (!detail) return;
    setCheckingHealth(true);
    try {
      const targetUrl = customHealthUrl.trim() || undefined;
      await apiFetch(`/api/previews/${encodeURIComponent(detail.preview.id)}/health-check`, {
        method: 'POST',
        body: JSON.stringify(targetUrl ? { targetUrl } : {}),
      });
      toast.success('Preview health check completed.');
      await Promise.all([loadPreviews(), loadPreviewDetail(detail.preview.id)]);
    } catch (err) {
      toast.error(err instanceof Error ? err.message : 'Preview health check failed.');
    } finally {
      setCheckingHealth(false);
    }
  };

  const handleExpirePreview = async () => {
    if (!detail) return;
    setExpiring(true);
    try {
      await apiFetch(`/api/previews/${encodeURIComponent(detail.preview.id)}/expire`, {
        method: 'POST',
        body: JSON.stringify({ cleanupNow: false }),
      });
      toast.success(`Preview "${detail.preview.slug}" marked expired.`);
      setConfirmExpireOpen(false);
      await Promise.all([loadPreviews(), loadPreviewDetail(detail.preview.id)]);
    } catch (err) {
      toast.error(err instanceof Error ? err.message : 'Unable to expire preview.');
    } finally {
      setExpiring(false);
    }
  };

  const handleDeletePreview = async () => {
    if (!detail) return;
    setDeleting(true);
    try {
      const res = await apiFetch<{
        cleanedCount: number;
        preservedCount: number;
        failedCount: number;
      }>(`/api/previews/${encodeURIComponent(detail.preview.id)}`, {
        method: 'DELETE',
      });
      toast.success(
        `Preview deleted safely (${res.cleanedCount} preview resource(s) cleaned, ${res.preservedCount} shared resource(s) preserved).`
      );
      setConfirmDeleteOpen(false);
      await Promise.all([loadPreviews(), loadPreviewDetail(detail.preview.id), onRefreshApplication()]);
    } catch (err) {
      if (err instanceof ApiError && err.status === 502) {
        toast.info('Partial cleanup occurred; inspect failed resources below and retry safe cleanup.');
        setConfirmDeleteOpen(false);
        await Promise.all([loadPreviews(), loadPreviewDetail(detail.preview.id)]);
      } else {
        toast.error(err instanceof Error ? err.message : 'Unable to delete preview environment.');
      }
    } finally {
      setDeleting(false);
    }
  };

  const handleRetryCleanup = async () => {
    if (!detail) return;
    setRetryingCleanup(true);
    try {
      const res = await apiFetch<{
        cleanedCount: number;
        preservedCount: number;
        failedCount: number;
      }>(`/api/previews/${encodeURIComponent(detail.preview.id)}/cleanup`, {
        method: 'POST',
      });
      toast.success(`Cleanup completed (${res.cleanedCount} cleaned, ${res.preservedCount} shared preserved).`);
      await Promise.all([loadPreviews(), loadPreviewDetail(detail.preview.id), onRefreshApplication()]);
    } catch (err) {
      toast.error(err instanceof Error ? err.message : 'Safe cleanup retry encountered an error.');
      await Promise.all([loadPreviews(), loadPreviewDetail(detail.preview.id)]).catch(() => undefined);
    } finally {
      setRetryingCleanup(false);
    }
  };

  const connectedAccounts = useMemo(
    () => accounts.filter((a) => a.status === 'connected'),
    [accounts]
  );

  const selectedSummary = useMemo(
    () => previews.find((p) => p.id === selectedPreviewId) || null,
    [previews, selectedPreviewId]
  );

  const activePreviewStatusMeta = detail
    ? previewStatusDisplay(detail.preview.status)
    : selectedSummary
      ? previewStatusDisplay(selectedSummary.status)
      : null;

  return (
    <div className="space-y-5">
      {/* Header Toolbar */}
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3">
        <div className="space-y-0.5">
          <h2 className="text-sm font-semibold text-zinc-950 dark:text-zinc-50">
            Isolated Preview Environments
          </h2>
          <p className="text-xs text-zinc-600 dark:text-zinc-400">
            {isDev
              ? `Deploy immutable revisions of ${projectSlug} to isolated preview scripts (preview-*) with per-environment bindings, secrets, and safe resource cleanup.`
              : `Test changes for ${projectName} on a separate preview URL before releasing to your live production site.`}
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2 shrink-0">
          <label className="inline-flex items-center gap-1.5 text-xs text-zinc-600 dark:text-zinc-400 cursor-pointer mr-1">
            <input
              type="checkbox"
              checked={includeDeleted}
              onChange={(e) => setIncludeDeleted(e.target.checked)}
              className="accent-orange-600"
            />
            <span>Show deleted</span>
          </label>
          <Button variant="outline" size="sm" loading={loadingList} onClick={() => loadPreviews()}>
            <RefreshCw className="w-3.5 h-3.5" aria-hidden="true" />
            <span>Refresh</span>
          </Button>
          {canManagePreviews && (
            <Button variant="primary" size="sm" onClick={() => setCreateOpen(true)}>
              <Plus className="w-3.5 h-3.5" aria-hidden="true" />
              <span>Create Preview</span>
            </Button>
          )}
        </div>
      </div>

      {listError && (
        <FeedbackBanner
          variant="error"
          title="Unable to load preview environments"
          message={listError}
          action={
            <Button variant="outline" size="xs" onClick={() => loadPreviews()}>
              Retry
            </Button>
          }
        />
      )}

      {/* Preview Directory List */}
      {loadingList && previews.length === 0 ? (
        <Card>
          <div className="p-8 flex items-center justify-center gap-2 text-xs text-zinc-500">
            <Loader2 className="w-4 h-4 animate-spin text-orange-600 dark:text-orange-400" aria-hidden="true" />
            <span>Loading preview environments...</span>
          </div>
        </Card>
      ) : previews.length === 0 ? (
        <EmptyState
          icon={Layers}
          title="No preview environments created yet"
          description={
            isDev
              ? 'Create an isolated preview environment from any immutable revision to validate config diffs, preview resources, routing, and endpoint health safely.'
              : 'Create a preview environment to inspect updates on an isolated test URL before deploying to production.'
          }
          action={
            canManagePreviews ? (
              <Button variant="primary" size="sm" onClick={() => setCreateOpen(true)}>
                <Plus className="w-3.5 h-3.5" aria-hidden="true" />
                <span>Create First Preview</span>
              </Button>
            ) : undefined
          }
        />
      ) : (
        <div className="grid grid-cols-1 xl:grid-cols-12 gap-5 items-start">
          {/* Left Rail: Preview Selector List */}
          <div className="xl:col-span-4 rounded-xl border border-zinc-200 dark:border-zinc-800 bg-white dark:bg-zinc-900/90 divide-y divide-zinc-200/80 dark:divide-zinc-800 overflow-hidden">
            <div className="px-4 py-2.5 bg-zinc-50/70 dark:bg-zinc-950/60 flex items-center justify-between text-xs">
              <span className="font-semibold text-zinc-900 dark:text-zinc-100">
                Previews ({previews.length})
              </span>
              <span className="text-zinc-500 dark:text-zinc-400 tabular-nums">
                Production isolated
              </span>
            </div>

            {previews.map((p) => {
              const st = previewStatusDisplay(p.status);
              const selected = p.id === selectedPreviewId;
              return (
                <button
                  key={p.id}
                  type="button"
                  onClick={() => setSelectedPreviewId(p.id)}
                  className={`w-full text-left px-4 py-3 transition-colors space-y-1 ${
                    selected
                      ? 'bg-orange-50/60 dark:bg-orange-950/20'
                      : 'hover:bg-zinc-50 dark:hover:bg-zinc-800/40'
                  }`}
                >
                  <div className="flex items-center justify-between gap-2">
                    <span className="text-sm font-semibold text-zinc-950 dark:text-zinc-50 truncate">
                      {p.name}
                    </span>
                    <span className={`text-xs font-medium shrink-0 ${st.textClass}`}>
                      {st.label}
                    </span>
                  </div>
                  <div className="flex flex-wrap items-center gap-x-2 gap-y-0.5 text-[11px] text-zinc-500 dark:text-zinc-400 tabular-nums">
                    <span className="font-mono">{p.slug}</span>
                    <span aria-hidden="true">·</span>
                    <span>
                      {p.deployedRevisionNumber
                        ? `Live r${p.deployedRevisionNumber}`
                        : p.sourceRevisionNumber
                          ? `Target r${p.sourceRevisionNumber}`
                          : 'No revision'}
                    </span>
                    <span aria-hidden="true">·</span>
                    <span>{formatExpiryRemaining(p.expiresAt, p.status)}</span>
                  </div>
                  {p.previewUrl ? (
                    <div className="font-mono text-[11px] text-orange-600 dark:text-orange-400 truncate">
                      {p.previewUrl.replace(/^https?:\/\//, '')}
                    </div>
                  ) : (
                    <div className="text-[11px] text-zinc-500 dark:text-zinc-400 truncate">
                      {p.routingStatus === 'unavailable'
                        ? 'Preview URL unavailable (subdomain not configured)'
                        : isDev
                          ? p.targetScriptName
                          : 'Awaiting deployment & route'}
                    </div>
                  )}
                </button>
              );
            })}
          </div>

          {/* Right Workspace: Selected Preview Inspector */}
          <div className="xl:col-span-8 space-y-4 min-w-0">
            {loadingDetail && !detail ? (
              <Card>
                <div className="p-8 flex items-center justify-center gap-2 text-xs text-zinc-500">
                  <Loader2 className="w-4 h-4 animate-spin text-orange-600 dark:text-orange-400" aria-hidden="true" />
                  <span>Loading preview environment plan &amp; diagnostics...</span>
                </div>
              </Card>
            ) : detailError && !detail ? (
              <FeedbackBanner
                variant="error"
                title="Unable to inspect preview environment"
                message={detailError}
                action={
                  selectedPreviewId ? (
                    <Button variant="outline" size="xs" onClick={() => loadPreviewDetail(selectedPreviewId)}>
                      Retry
                    </Button>
                  ) : undefined
                }
              />
            ) : detail && activePreviewStatusMeta ? (
              <>
                {/* Top Preview Summary Card */}
                <div className="rounded-xl border border-zinc-200 dark:border-zinc-800 bg-white dark:bg-zinc-900/90 p-4 space-y-3">
                  <div className="flex flex-col md:flex-row md:items-start justify-between gap-3">
                    <div className="space-y-1 min-w-0">
                      <div className="flex flex-wrap items-baseline gap-2">
                        <h3 className="text-base font-semibold text-zinc-950 dark:text-zinc-50 truncate">
                          {detail.preview.name}
                        </h3>
                        <span className="font-mono text-xs text-zinc-500 dark:text-zinc-400">
                          {detail.preview.slug}
                        </span>
                        <span aria-hidden="true" className="text-zinc-300 dark:text-zinc-700">·</span>
                        <span className={`text-xs font-medium ${activePreviewStatusMeta.textClass}`}>
                          {activePreviewStatusMeta.label}
                        </span>
                      </div>

                      <div className="flex flex-wrap items-center gap-x-3 gap-y-1 text-xs text-zinc-500 dark:text-zinc-400 tabular-nums">
                        <span>Account: {detail.plan.account.accountName}</span>
                        <span aria-hidden="true">·</span>
                        <span>
                          Revision:{' '}
                          {detail.preview.sourceRevisionNumber ? `r${detail.preview.sourceRevisionNumber}` : 'Unselected'}
                          {detail.preview.deployedRevisionNumber &&
                          detail.preview.deployedRevisionNumber !== detail.preview.sourceRevisionNumber
                            ? ` (live r${detail.preview.deployedRevisionNumber})`
                            : ''}
                        </span>
                        <span aria-hidden="true">·</span>
                        <span>{formatExpiryRemaining(detail.preview.expiresAt, detail.preview.status)}</span>
                      </div>

                      {isDev && (
                        <div className="flex flex-wrap items-center gap-x-3 gap-y-1 font-mono text-[11px] text-zinc-500 dark:text-zinc-400">
                          <span>env: {detail.preview.environmentName}</span>
                          <span>script: {detail.preview.targetScriptName}</span>
                          {detail.preview.gitRef && <span>ref: {detail.preview.gitRef}</span>}
                        </div>
                      )}
                    </div>

                    <div className="flex flex-wrap items-center gap-2 shrink-0">
                      {detail.preview.previewUrl && (
                        <a
                          href={detail.preview.previewUrl}
                          target="_blank"
                          rel="noopener noreferrer"
                          className="min-h-[30px] inline-flex items-center gap-1.5 px-2.5 py-1 rounded-lg border border-zinc-200 dark:border-zinc-800 bg-white dark:bg-zinc-900 text-xs font-medium text-zinc-800 dark:text-zinc-200 hover:bg-zinc-50 dark:hover:bg-zinc-800 transition-colors whitespace-nowrap"
                        >
                          <span>Open Preview</span>
                          <ExternalLink className="w-3.5 h-3.5" aria-hidden="true" />
                        </a>
                      )}
                      {['building', 'deploying', 'provisioning'].includes(detail.preview.status) && (
                        <Button variant="outline" size="xs" loading={syncingStatus} onClick={handleSyncStatus}>
                          <RefreshCw className="w-3.5 h-3.5" aria-hidden="true" />
                          <span>Sync Status</span>
                        </Button>
                      )}
                      {detail.preview.cleanupStatus === 'cleanup_failed' && canDeletePreviews && (
                        <Button variant="warning" size="xs" loading={retryingCleanup} onClick={handleRetryCleanup}>
                          <RotateCcw className="w-3.5 h-3.5" aria-hidden="true" />
                          <span>Retry Safe Cleanup</span>
                        </Button>
                      )}
                      {canDeletePreviews &&
                        detail.preview.status !== 'deleted' &&
                        detail.preview.status !== 'expired' &&
                        detail.preview.status !== 'deleting' && (
                          <Button variant="outline" size="xs" onClick={() => setConfirmExpireOpen(true)}>
                            <Clock className="w-3.5 h-3.5" aria-hidden="true" />
                            <span>Expire</span>
                          </Button>
                        )}
                      {canDeletePreviews && detail.preview.status !== 'deleted' && (
                        <Button variant="danger" size="xs" onClick={() => setConfirmDeleteOpen(true)}>
                          <Trash2 className="w-3.5 h-3.5" aria-hidden="true" />
                          <span>Delete Preview</span>
                        </Button>
                      )}
                    </div>
                  </div>

                  {detail.preview.statusMessage && (
                    <FeedbackBanner
                      variant={activePreviewStatusMeta.bannerVariant}
                      title={
                        detail.preview.status === 'unavailable'
                          ? 'Preview capability unavailable'
                          : detail.preview.status === 'failed'
                            ? 'Preview lifecycle failure'
                            : detail.preview.cleanupStatus === 'cleanup_failed'
                              ? 'Partial resource cleanup requires retry'
                              : 'Lifecycle status'
                      }
                      message={detail.preview.statusMessage}
                    />
                  )}

                  {detail.preview.routingError && (
                    <FeedbackBanner
                      variant="warning"
                      title="Preview URL / routing notice"
                      message={detail.preview.routingError}
                    />
                  )}
                </div>

                {/* Sub-tabs */}
                <Tabs
                  variant="segmented"
                  activeTab={inspectorTab}
                  onChange={setInspectorTab}
                  ariaLabel="Preview environment workspace tabs"
                  tabs={[
                    { id: 'plan', label: 'Plan & Deploy', icon: Rocket },
                    {
                      id: 'config',
                      label: 'Config, Resources & Secrets',
                      icon: Database,
                      badge: detail.plan.blockers.length > 0 ? `${detail.plan.blockers.length} blocked` : undefined,
                    },
                    {
                      id: 'diagnostics',
                      label: 'Health, Logs & Cleanup',
                      icon: Activity,
                      badge: detail.healthChecks.length,
                    },
                  ]}
                />

                {/* Sub-tab 1: Plan, Revision & Confirmed Deploy */}
                {inspectorTab === 'plan' && (
                  <div className="space-y-4">
                    {/* Immutable Revision Selector */}
                    <div className="rounded-xl border border-zinc-200 dark:border-zinc-800 bg-white dark:bg-zinc-900/90 p-4 space-y-3">
                      <div className="flex flex-wrap items-center justify-between gap-2">
                        <div>
                          <h4 className="text-sm font-semibold text-zinc-950 dark:text-zinc-50">
                            Immutable Revision Selection
                          </h4>
                          <p className="text-xs text-zinc-500 dark:text-zinc-400">
                            {isDev
                              ? 'Previews always deploy a pinned revision snapshot — editing project_files never alters an already-selected preview until you explicitly select a new revision.'
                              : 'Choose which saved version of your app to test. Production stays untouched.'}
                          </p>
                        </div>
                        {detail.diff.revisionDrift && (
                          <span className="text-xs font-medium text-amber-700 dark:text-amber-300">
                            Selected revision differs from deployed preview
                          </span>
                        )}
                      </div>

                      <div className="flex flex-col sm:flex-row sm:items-end gap-2">
                        <div className="flex-1 min-w-0">
                          <label
                            htmlFor="preview-revision-select"
                            className="block text-[11px] font-medium text-zinc-600 dark:text-zinc-400 mb-1"
                          >
                            Source Revision
                          </label>
                          <Select
                            id="preview-revision-select"
                            compact
                            disabled={!canManagePreviews || detail.preview.status === 'deleted'}
                            value={nextRevisionId}
                            onChange={(e) => setNextRevisionId(e.target.value)}
                          >
                            {revisions.length === 0 ? (
                              <option value="">
                                {detail.preview.sourceRevisionNumber
                                  ? `Revision r${detail.preview.sourceRevisionNumber}`
                                  : 'No saved revisions'}
                              </option>
                            ) : (
                              revisions.map((r) => (
                                <option key={r.id} value={r.id}>
                                  r{r.revision_number} · {r.message || 'Snapshot'} ({formatRelativeTime(r.created_at)})
                                </option>
                              ))
                            )}
                          </Select>
                        </div>
                        {canManagePreviews && detail.preview.status !== 'deleted' && (
                          <div className="flex flex-wrap items-center gap-2 shrink-0">
                            <Button
                              variant="outline"
                              size="xs"
                              loading={switchingRevision}
                              disabled={!nextRevisionId || nextRevisionId === detail.preview.sourceRevisionId}
                              onClick={() => handleSwitchRevision(false)}
                            >
                              <GitCommit className="w-3.5 h-3.5" aria-hidden="true" />
                              <span>Select Revision</span>
                            </Button>
                            <Button
                              variant="outline"
                              size="xs"
                              loading={switchingRevision}
                              onClick={() => handleSwitchRevision(true)}
                            >
                              <span>Snapshot Latest Files</span>
                            </Button>
                          </div>
                        )}
                      </div>

                      {isDev && detail.plan.revision.checksumSha256 && (
                        <div className="text-[11px] font-mono text-zinc-500 dark:text-zinc-400 truncate">
                          Pinned checksum: {detail.plan.revision.checksumSha256}
                        </div>
                      )}
                    </div>

                    {/* Preflight Blockers & Warnings */}
                    {detail.plan.blockers.length > 0 && (
                      <FeedbackBanner
                        variant="error"
                        title="Deployment blocked until resolved"
                        message={detail.plan.blockers.join(' • ')}
                      />
                    )}
                    {detail.plan.warnings.length > 0 && (
                      <FeedbackBanner
                        variant="warning"
                        title="Isolation & operational notices"
                        message={detail.plan.warnings.join(' • ')}
                      />
                    )}

                    {/* Deployment & Routing Plan Summary */}
                    <div className="rounded-xl border border-zinc-200 dark:border-zinc-800 bg-white dark:bg-zinc-900/90 divide-y divide-zinc-200/80 dark:divide-zinc-800">
                      <div className="px-4 py-3 flex items-center justify-between">
                        <h4 className="text-sm font-semibold text-zinc-950 dark:text-zinc-50">
                          Deployment &amp; Routing Plan
                        </h4>
                        {isDev && (
                          <span className="font-mono text-[11px] text-zinc-500 dark:text-zinc-400">
                            digest {detail.plan.confirmationDigest.slice(0, 12)}
                          </span>
                        )}
                      </div>

                      <dl className="divide-y divide-zinc-100 dark:divide-zinc-800/80 text-xs">
                        <div className="px-4 py-2.5 flex items-center justify-between gap-4">
                          <dt className="text-zinc-500 dark:text-zinc-400">Target Account &amp; Script</dt>
                          <dd className="font-mono text-zinc-950 dark:text-zinc-50 text-right">
                            {detail.plan.account.accountName} · {detail.plan.targetScriptName}
                          </dd>
                        </div>
                        <div className="px-4 py-2.5 flex items-center justify-between gap-4">
                          <dt className="text-zinc-500 dark:text-zinc-400">Build Runner</dt>
                          <dd className="text-zinc-950 dark:text-zinc-50 text-right">
                            {detail.plan.build.requiresRunner
                              ? detail.plan.build.runnerAvailable
                                ? `External runner ready (${detail.plan.build.runner.runnerType})`
                                : 'Required but not configured (deployment blocked)'
                              : 'Pre-built / single-bundle project (no external build required)'}
                          </dd>
                        </div>
                        <div className="px-4 py-2.5 flex items-center justify-between gap-4">
                          <dt className="text-zinc-500 dark:text-zinc-400">Routing Mode</dt>
                          <dd className="font-mono text-zinc-950 dark:text-zinc-50 text-right">
                            {detail.plan.routing.mode}
                            {detail.plan.routing.estimatedUrl
                              ? ` → ${detail.plan.routing.estimatedUrl}`
                              : detail.plan.routing.previewHostname
                                ? ` → ${detail.plan.routing.previewHostname}`
                                : ''}
                          </dd>
                        </div>
                        <div className="px-4 py-2.5 flex items-center justify-between gap-4">
                          <dt className="text-zinc-500 dark:text-zinc-400">Isolated Resources Planned</dt>
                          <dd className="text-zinc-950 dark:text-zinc-50 text-right tabular-nums">
                            {detail.plan.resources.filter((r) => r.plannedMode === 'preview_owned').length} preview-owned ·{' '}
                            {detail.plan.resources.filter((r) => r.plannedMode === 'shared_approved').length} shared
                          </dd>
                        </div>
                        <div className="px-4 py-2.5 flex items-center justify-between gap-4">
                          <dt className="text-zinc-500 dark:text-zinc-400">Secrets Isolation</dt>
                          <dd className="text-zinc-950 dark:text-zinc-50 text-right tabular-nums">
                            {detail.plan.secrets.filter((s) => s.isolationStatus === 'isolated_excluded').length} excluded ·{' '}
                            {detail.plan.secrets.filter((s) => s.isolationStatus === 'preview_override').length} preview-only ·{' '}
                            {detail.plan.secrets.filter((s) => s.isolationStatus === 'authorized_reuse').length} reused
                          </dd>
                        </div>
                      </dl>

                      {/* Explicit Confirmation Gate */}
                      {canDeployPreviews &&
                        detail.preview.status !== 'deleted' &&
                        detail.preview.status !== 'deleting' && (
                          <div className="p-4 bg-zinc-50/70 dark:bg-zinc-950/50 space-y-3">
                            <label className="flex items-start gap-2.5 text-xs text-zinc-800 dark:text-zinc-200 cursor-pointer">
                              <input
                                type="checkbox"
                                checked={explicitConfirmChecked}
                                onChange={(e) => setExplicitConfirmChecked(e.target.checked)}
                                className="mt-0.5 accent-orange-600"
                              />
                              <span>
                                I confirm provisioning isolated preview resources and deploying immutable revision{' '}
                                <span className="font-mono font-semibold">
                                  r{detail.plan.revision.sourceRevisionNumber ?? '?'}
                                </span>{' '}
                                to <span className="font-mono font-semibold">{detail.plan.targetScriptName}</span> without modifying production.
                              </span>
                            </label>

                            <div className="flex flex-wrap items-center justify-between gap-2">
                              <span className="text-[11px] text-zinc-500 dark:text-zinc-400">
                                {detail.preview.requiresConfirmation
                                  ? 'Confirmation required before provisioning or deployment.'
                                  : `Confirmed ${formatRelativeTime(detail.preview.confirmedAt)}.`}
                              </span>
                              <Button
                                variant="primary"
                                size="sm"
                                loading={deploying}
                                disabled={!explicitConfirmChecked || detail.plan.blockers.length > 0 || detail.preview.status === 'expired'}
                                onClick={handleDeployPreview}
                              >
                                <Rocket className="w-3.5 h-3.5" aria-hidden="true" />
                                <span>
                                  {detail.preview.deployedRevisionId ? 'Confirm & Redeploy Preview' : 'Confirm & Deploy Preview'}
                                </span>
                              </Button>
                            </div>
                          </div>
                        )}
                    </div>
                  </div>
                )}

                {/* Sub-tab 2: Config Diff, Resources & Secrets Isolation */}
                {inspectorTab === 'config' && (
                  <div className="space-y-4">
                    {/* Resource Isolation & Shared Approvals */}
                    <div className="rounded-xl border border-zinc-200 dark:border-zinc-800 bg-white dark:bg-zinc-900/90 overflow-hidden">
                      <div className="px-4 py-3 border-b border-zinc-200 dark:border-zinc-800 flex items-center justify-between">
                        <div>
                          <h4 className="text-sm font-semibold text-zinc-950 dark:text-zinc-50">
                            Resource Bindings &amp; Ownership Policy
                          </h4>
                          <p className="text-xs text-zinc-500 dark:text-zinc-400">
                            D1, KV, R2, and Queues provision isolated preview-owned copies automatically. Shared resources require explicit approval and are never deleted when a preview is removed.
                          </p>
                        </div>
                      </div>

                      {detail.diff.bindings.length === 0 ? (
                        <div className="p-4 text-xs text-zinc-500 dark:text-zinc-400">
                          No infrastructure bindings (D1, KV, R2, Queue, Durable Object, Service) declared on this project.
                        </div>
                      ) : (
                        <div className="divide-y divide-zinc-100 dark:divide-zinc-800/80">
                          {detail.diff.bindings.map((b) => {
                            const supportsIsolation = ['d1', 'kv_namespace', 'r2_bucket', 'queue'].includes(b.bindingType);
                            return (
                              <div key={b.bindingName} className="p-4 flex flex-col sm:flex-row sm:items-center justify-between gap-3 text-xs">
                                <div className="space-y-1 min-w-0">
                                  <div className="flex flex-wrap items-center gap-2">
                                    <span className="font-mono font-semibold text-zinc-950 dark:text-zinc-50">
                                      {b.bindingName}
                                    </span>
                                    <span aria-hidden="true" className="text-zinc-300 dark:text-zinc-700">·</span>
                                    <span className="font-mono text-zinc-600 dark:text-zinc-400">{b.bindingType}</span>
                                    <span aria-hidden="true" className="text-zinc-300 dark:text-zinc-700">·</span>
                                    <span
                                      className={
                                        b.plannedMode === 'preview_owned'
                                          ? 'text-emerald-700 dark:text-emerald-300 font-medium'
                                          : b.approved
                                            ? 'text-amber-700 dark:text-amber-300 font-medium'
                                            : 'text-rose-700 dark:text-rose-300 font-medium'
                                      }
                                    >
                                      {b.plannedMode === 'preview_owned'
                                        ? 'Isolated (preview-owned)'
                                        : b.approved
                                          ? 'Shared (explicitly approved)'
                                          : 'Shared (approval required)'}
                                    </span>
                                  </div>
                                  <p className="text-zinc-600 dark:text-zinc-400">{b.isolationSummary}</p>
                                  {b.riskWarning && (
                                    <p className="text-amber-700 dark:text-amber-300 flex items-center gap-1">
                                      <AlertTriangle className="w-3.5 h-3.5 shrink-0" aria-hidden="true" />
                                      <span>{b.riskWarning}</span>
                                    </p>
                                  )}
                                  {isDev && (
                                    <div className="font-mono text-[11px] text-zinc-500 dark:text-zinc-400">
                                      Target: {b.plannedResourceName}
                                      {b.plannedResourceId ? ` (${b.plannedResourceId})` : ''}
                                    </div>
                                  )}
                                </div>

                                {canManagePreviews && detail.preview.status !== 'deleted' && (
                                  <div className="flex items-center gap-2 shrink-0">
                                    {b.plannedMode === 'shared_approved' ? (
                                      <>
                                        <Button
                                          variant={b.approved ? 'outline' : 'warning'}
                                          size="xs"
                                          loading={savingConfig}
                                          onClick={() =>
                                            handleToggleSharedApproval(
                                              b.bindingName,
                                              'shared_approved',
                                              !b.approved,
                                              b.productionResourceId,
                                              b.plannedResourceName
                                            )
                                          }
                                        >
                                          {b.approved ? 'Revoke Shared Approval' : 'Approve Shared Reuse'}
                                        </Button>
                                        {supportsIsolation && (
                                          <Button
                                            variant="ghost"
                                            size="xs"
                                            loading={savingConfig}
                                            onClick={() =>
                                              handleToggleSharedApproval(
                                                b.bindingName,
                                                'preview_owned',
                                                false,
                                                null,
                                                b.plannedResourceName
                                              )
                                            }
                                          >
                                            Isolate
                                          </Button>
                                        )}
                                      </>
                                    ) : (
                                      supportsIsolation &&
                                      b.productionResourceId && (
                                        <Button
                                          variant="ghost"
                                          size="xs"
                                          loading={savingConfig}
                                          onClick={() =>
                                            handleToggleSharedApproval(
                                              b.bindingName,
                                              'shared_approved',
                                              true,
                                              b.productionResourceId,
                                              b.plannedResourceName
                                            )
                                          }
                                        >
                                          Share Prod Instead
                                        </Button>
                                      )
                                    )}
                                  </div>
                                )}
                              </div>
                            );
                          })}
                        </div>
                      )}
                    </div>

                    {/* Secrets Isolation */}
                    <div className="rounded-xl border border-zinc-200 dark:border-zinc-800 bg-white dark:bg-zinc-900/90 overflow-hidden">
                      <div className="px-4 py-3 border-b border-zinc-200 dark:border-zinc-800">
                        <h4 className="text-sm font-semibold text-zinc-950 dark:text-zinc-50 flex items-center gap-1.5">
                          <KeyRound className="w-4 h-4 text-zinc-500" aria-hidden="true" />
                          <span>Secrets Isolation</span>
                        </h4>
                        <p className="text-xs text-zinc-500 dark:text-zinc-400">
                          Production secrets are never exposed in responses or copied automatically. Set preview-only secrets or, with Secrets permission, authorize specific secret reuse.
                        </p>
                      </div>

                      {detail.diff.secrets.length > 0 ? (
                        <div className="divide-y divide-zinc-100 dark:divide-zinc-800/80">
                          {detail.diff.secrets.map((sec) => (
                            <div key={sec.name} className="px-4 py-2.5 flex flex-col sm:flex-row sm:items-center justify-between gap-2 text-xs">
                              <div className="space-y-0.5 min-w-0">
                                <div className="flex flex-wrap items-center gap-2">
                                  <span className="font-mono font-semibold text-zinc-950 dark:text-zinc-50">
                                    {sec.name}
                                  </span>
                                  <span aria-hidden="true" className="text-zinc-300 dark:text-zinc-700">·</span>
                                  <span
                                    className={
                                      sec.isolationStatus === 'preview_override' || sec.isolationStatus === 'preview_only'
                                        ? 'text-emerald-700 dark:text-emerald-300 font-medium'
                                        : sec.isolationStatus === 'authorized_reuse'
                                          ? 'text-amber-700 dark:text-amber-300 font-medium'
                                          : 'text-zinc-600 dark:text-zinc-400'
                                    }
                                  >
                                    {sec.isolationStatus === 'isolated_excluded'
                                      ? 'Excluded from preview (isolated)'
                                      : sec.isolationStatus === 'preview_override'
                                        ? 'Preview-only secret configured'
                                        : sec.isolationStatus === 'authorized_reuse'
                                          ? 'Authorized production secret reuse'
                                          : 'Preview-only secret'}
                                  </span>
                                </div>
                                {sec.warning && (
                                  <p className="text-[11px] text-amber-700 dark:text-amber-300">{sec.warning}</p>
                                )}
                              </div>

                              {canManageSecrets && sec.productionConfigured && detail.preview.status !== 'deleted' && (
                                <Button
                                  variant="outline"
                                  size="xs"
                                  loading={savingSecret}
                                  onClick={() => handleToggleSecretReuse(sec.name, sec.authorizedReuse)}
                                >
                                  {sec.authorizedReuse ? 'Stop Reusing Prod' : 'Authorize Prod Reuse'}
                                </Button>
                              )}
                            </div>
                          ))}
                        </div>
                      ) : (
                        <div className="px-4 py-3 text-xs text-zinc-500 dark:text-zinc-400">
                          No secrets configured for this project or preview yet.
                        </div>
                      )}

                      {canManageSecrets && detail.preview.status !== 'deleted' && (
                        <div className="p-4 border-t border-zinc-200 dark:border-zinc-800 bg-zinc-50/70 dark:bg-zinc-950/50 grid grid-cols-1 sm:grid-cols-12 gap-2 items-end">
                          <div className="sm:col-span-4">
                            <label
                              htmlFor="preview-secret-name"
                              className="block text-[11px] font-medium text-zinc-600 dark:text-zinc-400 mb-1"
                            >
                              Preview Secret Name
                            </label>
                            <Input
                              id="preview-secret-name"
                              compact
                              value={secretNameInput}
                              onChange={(e) => setSecretNameInput(e.target.value)}
                              placeholder="API_TOKEN"
                            />
                          </div>
                          <div className="sm:col-span-5">
                            <label
                              htmlFor="preview-secret-value"
                              className="block text-[11px] font-medium text-zinc-600 dark:text-zinc-400 mb-1"
                            >
                              Preview-Only Secret Value
                            </label>
                            <Input
                              id="preview-secret-value"
                              compact
                              type="password"
                              value={secretValueInput}
                              onChange={(e) => setSecretValueInput(e.target.value)}
                              placeholder="Encrypted at rest; never displayed"
                            />
                          </div>
                          <div className="sm:col-span-3">
                            <Button
                              variant="outline"
                              size="xs"
                              className="w-full"
                              loading={savingSecret}
                              disabled={!secretNameInput.trim() || !secretValueInput}
                              onClick={handleSavePreviewSecret}
                            >
                              Save Preview Secret
                            </Button>
                          </div>
                        </div>
                      )}
                    </div>

                    {/* Runtime & Environment Variables Diff */}
                    <div className="rounded-xl border border-zinc-200 dark:border-zinc-800 bg-white dark:bg-zinc-900/90 overflow-hidden">
                      <div className="px-4 py-3 border-b border-zinc-200 dark:border-zinc-800 flex items-center justify-between">
                        <div>
                          <h4 className="text-sm font-semibold text-zinc-950 dark:text-zinc-50">
                            Preview Runtime &amp; Plain Variables Diff
                          </h4>
                          <p className="text-xs text-zinc-500 dark:text-zinc-400">
                            Compatibility date: {detail.diff.runtime.previewCompatibilityDate} (production:{' '}
                            {detail.diff.runtime.productionCompatibilityDate})
                          </p>
                        </div>
                      </div>

                      {detail.diff.variables.length > 0 && (
                        <div className="divide-y divide-zinc-100 dark:divide-zinc-800/80 text-xs">
                          {detail.diff.variables.map((v) => (
                            <div key={v.name} className="px-4 py-2.5 flex flex-wrap items-center justify-between gap-2">
                              <div className="min-w-0">
                                <span className="font-mono font-semibold text-zinc-950 dark:text-zinc-50">
                                  {v.name}
                                </span>{' '}
                                <span className="text-zinc-500 dark:text-zinc-400">({v.source.replace('_', ' ')})</span>
                                <div className="font-mono text-[11px] text-zinc-600 dark:text-zinc-300 truncate">
                                  Preview: {v.previewValue ?? 'removed'}
                                  {v.productionValue !== null ? ` · Prod: ${v.productionValue}` : ''}
                                </div>
                              </div>
                              {canManagePreviews && v.source !== 'removed' && detail.preview.status !== 'deleted' && (
                                <Button
                                  variant="ghost"
                                  size="xs"
                                  loading={savingConfig}
                                  onClick={() => handleRemoveVarOverride(v.name)}
                                >
                                  Exclude
                                </Button>
                              )}
                            </div>
                          ))}
                        </div>
                      )}

                      {canManagePreviews && detail.preview.status !== 'deleted' && (
                        <div className="p-4 border-t border-zinc-200 dark:border-zinc-800 bg-zinc-50/70 dark:bg-zinc-950/50 space-y-3">
                          <div className="grid grid-cols-1 sm:grid-cols-4 gap-2 items-end">
                            <div>
                              <label
                                htmlFor="preview-var-key"
                                className="block text-[11px] font-medium text-zinc-600 dark:text-zinc-400 mb-1"
                              >
                                Variable Name
                              </label>
                              <Input
                                id="preview-var-key"
                                compact
                                value={varKeyInput}
                                onChange={(e) => setVarKeyInput(e.target.value)}
                                placeholder="APP_MODE"
                              />
                            </div>
                            <div>
                              <label
                                htmlFor="preview-var-value"
                                className="block text-[11px] font-medium text-zinc-600 dark:text-zinc-400 mb-1"
                              >
                                Preview Value
                              </label>
                              <Input
                                id="preview-var-value"
                                compact
                                value={varValueInput}
                                onChange={(e) => setVarValueInput(e.target.value)}
                                placeholder="staging"
                              />
                            </div>
                            <div>
                              <label
                                htmlFor="preview-compat-date"
                                className="block text-[11px] font-medium text-zinc-600 dark:text-zinc-400 mb-1"
                              >
                                Compat Date Override
                              </label>
                              <Input
                                id="preview-compat-date"
                                compact
                                value={compatDateInput}
                                onChange={(e) => setCompatDateInput(e.target.value)}
                                placeholder="YYYY-MM-DD"
                              />
                            </div>
                            <div>
                              <label
                                htmlFor="preview-ttl-edit"
                                className="block text-[11px] font-medium text-zinc-600 dark:text-zinc-400 mb-1"
                              >
                                TTL (hours)
                              </label>
                              <Input
                                id="preview-ttl-edit"
                                compact
                                type="number"
                                min={1}
                                max={720}
                                value={ttlEditHours}
                                onChange={(e) => setTtlEditHours(Number(e.target.value))}
                              />
                            </div>
                          </div>
                          <div className="flex justify-end">
                            <Button variant="outline" size="xs" loading={savingConfig} onClick={handleSaveConfigOverrides}>
                              Save Preview Overrides &amp; TTL
                            </Button>
                          </div>
                        </div>
                      )}
                    </div>
                  </div>
                )}

                {/* Sub-tab 3: Health Checks, Diagnostics Logs & Safe Resource Tracking */}
                {inspectorTab === 'diagnostics' && (
                  <div className="space-y-4">
                    {/* Preview Health Probe */}
                    <div className="rounded-xl border border-zinc-200 dark:border-zinc-800 bg-white dark:bg-zinc-900/90 p-4 space-y-3">
                      <div className="flex flex-wrap items-center justify-between gap-2">
                        <div>
                          <h4 className="text-sm font-semibold text-zinc-950 dark:text-zinc-50">
                            Preview Health &amp; Verification
                          </h4>
                          <p className="text-xs text-zinc-500 dark:text-zinc-400">
                            Health checks target this preview URL only and remain isolated from production monitoring baselines.
                          </p>
                        </div>
                        {canCheckHealth && (
                          <Button
                            variant="primary"
                            size="xs"
                            loading={checkingHealth}
                            disabled={
                              (!detail.preview.previewUrl && !customHealthUrl.trim()) ||
                              detail.preview.status === 'deleted' ||
                              detail.preview.status === 'expired'
                            }
                            onClick={handleRunHealthCheck}
                          >
                            <Activity className="w-3.5 h-3.5" aria-hidden="true" />
                            <span>Run Preview Health Check</span>
                          </Button>
                        )}
                      </div>

                      <div className="grid grid-cols-1 sm:grid-cols-2 gap-3 text-xs">
                        <div>
                          <div className="text-[11px] text-zinc-500 dark:text-zinc-400 mb-1">Active Preview Endpoint</div>
                          <div className="font-mono text-zinc-900 dark:text-zinc-100 truncate">
                            {detail.preview.previewUrl || 'No active preview URL configured yet'}
                          </div>
                        </div>
                        <div>
                          <label
                            htmlFor="preview-health-override"
                            className="block text-[11px] font-medium text-zinc-600 dark:text-zinc-400 mb-1"
                          >
                            Optional Probe URL Override
                          </label>
                          <Input
                            id="preview-health-override"
                            compact
                            value={customHealthUrl}
                            onChange={(e) => setCustomHealthUrl(e.target.value)}
                            placeholder={detail.preview.previewUrl || 'https://...'}
                          />
                        </div>
                      </div>

                      {detail.healthChecks.length > 0 && (
                        <div className="overflow-x-auto border border-zinc-200 dark:border-zinc-800 rounded-lg">
                          <table className="w-full text-left border-collapse text-xs">
                            <thead>
                              <tr className="border-b border-zinc-200 dark:border-zinc-800 bg-zinc-50/70 dark:bg-zinc-950/60 text-zinc-500 dark:text-zinc-400">
                                <th className="py-2 px-3">Outcome</th>
                                <th className="py-2 px-3">HTTP</th>
                                <th className="py-2 px-3">Latency</th>
                                <th className="py-2 px-3">Target</th>
                                <th className="py-2 px-3 text-right">Checked</th>
                              </tr>
                            </thead>
                            <tbody className="divide-y divide-zinc-100 dark:divide-zinc-800/80">
                              {detail.healthChecks.map((hc) => (
                                <tr key={hc.id}>
                                  <td className="py-2 px-3 font-medium">
                                    <span
                                      className={
                                        hc.check_status === 'succeeded'
                                          ? 'text-emerald-700 dark:text-emerald-300'
                                          : hc.check_status === 'failed'
                                            ? 'text-rose-700 dark:text-rose-300'
                                            : 'text-amber-700 dark:text-amber-300'
                                      }
                                    >
                                      {hc.check_status}
                                    </span>
                                  </td>
                                  <td className="py-2 px-3 font-mono tabular-nums">{hc.http_status ?? '—'}</td>
                                  <td className="py-2 px-3 font-mono tabular-nums">
                                    {hc.response_time_ms != null ? `${hc.response_time_ms}ms` : '—'}
                                  </td>
                                  <td className="py-2 px-3 font-mono truncate max-w-[240px]">
                                    <div>{hc.target_url}</div>
                                    {hc.error_message && (
                                      <div className="text-[11px] text-rose-600 dark:text-rose-400 truncate">
                                        {hc.error_message}
                                      </div>
                                    )}
                                  </td>
                                  <td className="py-2 px-3 text-right font-mono tabular-nums text-zinc-500 dark:text-zinc-400">
                                    {formatDateTime(hc.checked_at)}
                                  </td>
                                </tr>
                              ))}
                            </tbody>
                          </table>
                        </div>
                      )}
                    </div>

                    {/* Tracked Preview Resources & Cleanup Inventory */}
                    <div className="rounded-xl border border-zinc-200 dark:border-zinc-800 bg-white dark:bg-zinc-900/90 overflow-hidden">
                      <div className="px-4 py-3 border-b border-zinc-200 dark:border-zinc-800 flex items-center justify-between">
                        <h4 className="text-sm font-semibold text-zinc-950 dark:text-zinc-50">
                          Tracked Preview Resources ({detail.resources.length})
                        </h4>
                        <span className="text-xs text-zinc-500 dark:text-zinc-400">
                          Cleanup state: {detail.preview.cleanupStatus}
                        </span>
                      </div>
                      {detail.resources.length === 0 ? (
                        <div className="p-4 text-xs text-zinc-500 dark:text-zinc-400">
                          No provisioned preview resources recorded yet.
                        </div>
                      ) : (
                        <div className="overflow-x-auto">
                          <table className="w-full text-left border-collapse text-xs">
                            <thead>
                              <tr className="border-b border-zinc-200 dark:border-zinc-800 bg-zinc-50/70 dark:bg-zinc-950/60 text-zinc-500 dark:text-zinc-400">
                                <th className="py-2 px-3">Binding / Type</th>
                                <th className="py-2 px-3">Resource</th>
                                <th className="py-2 px-3">Ownership</th>
                                <th className="py-2 px-3">Cleanup</th>
                              </tr>
                            </thead>
                            <tbody className="divide-y divide-zinc-100 dark:divide-zinc-800/80">
                              {detail.resources.map((r) => (
                                <tr key={r.id}>
                                  <td className="py-2 px-3 font-mono">
                                    {r.bindingName} ({r.bindingType})
                                  </td>
                                  <td className="py-2 px-3 font-mono truncate max-w-[220px]">
                                    <div>{r.resourceName}</div>
                                    {isDev && (
                                      <div className="text-[11px] text-zinc-500 dark:text-zinc-400 truncate">
                                        {r.resourceId}
                                      </div>
                                    )}
                                  </td>
                                  <td className="py-2 px-3">
                                    {r.ownershipMode === 'preview_owned' ? 'Preview-owned' : 'Shared (approved)'}
                                  </td>
                                  <td className="py-2 px-3">
                                    <span
                                      className={
                                        r.cleanupStatus === 'cleaned' || r.cleanupStatus === 'preserved_shared'
                                          ? 'text-emerald-700 dark:text-emerald-300 font-medium'
                                          : r.cleanupStatus === 'cleanup_failed'
                                            ? 'text-rose-700 dark:text-rose-300 font-medium'
                                            : 'text-zinc-600 dark:text-zinc-400'
                                      }
                                    >
                                      {r.cleanupStatus}
                                    </span>
                                    {r.cleanupError && (
                                      <div className="text-[11px] text-zinc-500 dark:text-zinc-400">
                                        {r.cleanupError}
                                      </div>
                                    )}
                                  </td>
                                </tr>
                              ))}
                            </tbody>
                          </table>
                        </div>
                      )}
                    </div>

                    {/* Lifecycle Events & Deployment Logs */}
                    <div className="rounded-xl border border-zinc-200 dark:border-zinc-800 bg-white dark:bg-zinc-900/90 overflow-hidden">
                      <div className="px-4 py-3 border-b border-zinc-200 dark:border-zinc-800 flex items-center justify-between">
                        <h4 className="text-sm font-semibold text-zinc-950 dark:text-zinc-50 flex items-center gap-1.5">
                          <Terminal className="w-4 h-4 text-zinc-500" aria-hidden="true" />
                          <span>Lifecycle Events &amp; Deployment Logs</span>
                        </h4>
                        <span className="text-xs text-zinc-500 dark:text-zinc-400 tabular-nums">
                          {detail.events.length} events
                        </span>
                      </div>

                      {logsData?.deployments?.[0]?.logs && logsData.deployments[0].logs.length > 0 && (
                        <div className="p-3 bg-zinc-950 text-zinc-200 font-mono text-[11px] space-y-1 max-h-48 overflow-y-auto border-b border-zinc-800">
                          {logsData.deployments[0].logs.map((entry, idx) => (
                            <div key={idx} className="flex gap-2">
                              <span className="text-zinc-500 shrink-0 tabular-nums">{entry.timestamp.slice(11, 19)}</span>
                              <span
                                className={
                                  entry.level === 'error'
                                    ? 'text-rose-400'
                                    : entry.level === 'warn'
                                      ? 'text-amber-300'
                                      : 'text-zinc-200'
                                }
                              >
                                {entry.message}
                              </span>
                            </div>
                          ))}
                        </div>
                      )}

                      <div className="divide-y divide-zinc-100 dark:divide-zinc-800/80 text-xs max-h-72 overflow-y-auto">
                        {detail.events.map((ev) => (
                          <div key={ev.id} className="px-4 py-2.5 flex items-start justify-between gap-3">
                            <div className="min-w-0 space-y-0.5">
                              <div className="flex flex-wrap items-center gap-1.5">
                                {ev.status === 'success' ? (
                                  <CheckCircle2 className="w-3.5 h-3.5 text-emerald-600 shrink-0" aria-hidden="true" />
                                ) : ev.status === 'error' ? (
                                  <AlertCircle className="w-3.5 h-3.5 text-rose-600 shrink-0" aria-hidden="true" />
                                ) : ev.status === 'warning' ? (
                                  <ShieldAlert className="w-3.5 h-3.5 text-amber-600 shrink-0" aria-hidden="true" />
                                ) : (
                                  <ShieldCheck className="w-3.5 h-3.5 text-zinc-500 shrink-0" aria-hidden="true" />
                                )}
                                <span className="font-mono text-[11px] font-medium text-zinc-900 dark:text-zinc-100">
                                  {ev.eventType}
                                </span>
                                {ev.actorName && (
                                  <span className="text-[11px] text-zinc-500 dark:text-zinc-400">· {ev.actorName}</span>
                                )}
                              </div>
                              <p className="text-zinc-600 dark:text-zinc-400 break-words">{ev.message}</p>
                            </div>
                            <span className="font-mono tabular-nums text-[11px] text-zinc-500 dark:text-zinc-400 shrink-0">
                              {formatDateTime(ev.createdAt)}
                            </span>
                          </div>
                        ))}
                      </div>
                    </div>
                  </div>
                )}
              </>
            ) : null}
          </div>
        </div>
      )}

      {/* Create Preview Modal */}
      <ModalDialog
        open={createOpen}
        onClose={() => !creating && setCreateOpen(false)}
        title={`Create Preview Environment — ${projectName}`}
        maxWidthClass="max-w-lg"
        preventClose={creating}
        footer={
          <>
            <Button variant="outline" size="sm" disabled={creating} onClick={() => setCreateOpen(false)}>
              Cancel
            </Button>
            <Button variant="primary" size="sm" loading={creating} onClick={handleCreatePreview}>
              <Plus className="w-3.5 h-3.5" aria-hidden="true" />
              <span>Create Preview Draft</span>
            </Button>
          </>
        }
      >
        <div className="space-y-3 text-xs">
          <p className="text-zinc-600 dark:text-zinc-400">
            Creates an isolated preview configuration pinned to a single revision. Nothing is provisioned or deployed until you review the plan and explicitly confirm.
          </p>

          <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
            <div>
              <label htmlFor="create-preview-name" className="block text-[11px] font-medium text-zinc-600 dark:text-zinc-400 mb-1">
                Display Name
              </label>
              <Input
                id="create-preview-name"
                compact
                value={createName}
                onChange={(e) => setCreateName(e.target.value)}
                placeholder="PR 142 Checkout Fix"
              />
            </div>
            <div>
              <label htmlFor="create-preview-slug" className="block text-[11px] font-medium text-zinc-600 dark:text-zinc-400 mb-1">
                Preview Slug (optional)
              </label>
              <Input
                id="create-preview-slug"
                compact
                value={createSlug}
                onChange={(e) => setCreateSlug(e.target.value)}
                placeholder="pr-142"
              />
            </div>
          </div>

          <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
            <div>
              <label htmlFor="create-preview-account" className="block text-[11px] font-medium text-zinc-600 dark:text-zinc-400 mb-1">
                Target Cloudflare Account
              </label>
              <Select
                id="create-preview-account"
                compact
                value={createAccountId}
                onChange={(e) => setCreateAccountId(e.target.value)}
              >
                {connectedAccounts.length === 0 ? (
                  <option value="">No connected Cloudflare account</option>
                ) : (
                  connectedAccounts.map((a) => (
                    <option key={a.id} value={a.id}>
                      {a.accountName} ({a.cfAccountId.slice(0, 8)}…)
                    </option>
                  ))
                )}
              </Select>
            </div>

            <div>
              <label htmlFor="create-preview-ttl" className="block text-[11px] font-medium text-zinc-600 dark:text-zinc-400 mb-1">
                Expiration TTL (hours)
              </label>
              <Input
                id="create-preview-ttl"
                compact
                type="number"
                min={1}
                max={720}
                value={createTtlHours}
                onChange={(e) => setCreateTtlHours(Number(e.target.value))}
              />
            </div>
          </div>

          <div>
            <label htmlFor="create-preview-revision" className="block text-[11px] font-medium text-zinc-600 dark:text-zinc-400 mb-1">
              Immutable Source Revision
            </label>
            <Select
              id="create-preview-revision"
              compact
              value={createRevisionId}
              onChange={(e) => setCreateRevisionId(e.target.value)}
            >
              {revisions.map((r) => (
                <option key={r.id} value={r.id}>
                  r{r.revision_number} · {r.message || 'Snapshot'} ({formatRelativeTime(r.created_at)})
                </option>
              ))}
              <option value="__snapshot__">Create fresh immutable snapshot from current workspace files</option>
            </Select>
          </div>

          <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
            <div>
              <label htmlFor="create-preview-gitref" className="block text-[11px] font-medium text-zinc-600 dark:text-zinc-400 mb-1">
                Git Branch / Ref (optional)
              </label>
              <Input
                id="create-preview-gitref"
                compact
                value={createGitRef}
                onChange={(e) => setCreateGitRef(e.target.value)}
                placeholder="feat/checkout-v2"
              />
            </div>
            <div>
              <label htmlFor="create-preview-gitsha" className="block text-[11px] font-medium text-zinc-600 dark:text-zinc-400 mb-1">
                Commit SHA (optional)
              </label>
              <Input
                id="create-preview-gitsha"
                compact
                value={createGitSha}
                onChange={(e) => setCreateGitSha(e.target.value)}
                placeholder="a1b2c3d"
              />
            </div>
          </div>

          <div className="pt-2 border-t border-zinc-200 dark:border-zinc-800 space-y-2">
            <label htmlFor="create-preview-routing" className="block text-[11px] font-medium text-zinc-600 dark:text-zinc-400">
              Isolated Preview Routing
            </label>
            <Select
              id="create-preview-routing"
              compact
              value={createRoutingMode}
              onChange={(e) => setCreateRoutingMode(e.target.value as PreviewRoutingMode)}
            >
              <option value="workers_dev">Isolated workers.dev preview subdomain (recommended default)</option>
              <option value="custom_domain">Dedicated preview custom domain hostname</option>
              <option value="worker_route">Cloudflare zone Worker route pattern</option>
            </Select>

            {createRoutingMode !== 'workers_dev' && (
              <div className="grid grid-cols-1 sm:grid-cols-2 gap-2 pt-1">
                <div>
                  <label htmlFor="create-preview-zone" className="block text-[11px] font-medium text-zinc-600 dark:text-zinc-400 mb-1">
                    Cloudflare Zone
                  </label>
                  <Select
                    id="create-preview-zone"
                    compact
                    value={createZoneId}
                    onChange={(e) => setCreateZoneId(e.target.value)}
                  >
                    {domains.length === 0 ? (
                      <option value="">No zones discovered</option>
                    ) : (
                      domains.map((d) => (
                        <option key={d.zoneId} value={d.zoneId}>
                          {d.domainName} ({d.accountName})
                        </option>
                      ))
                    )}
                  </Select>
                </div>
                <div>
                  <label htmlFor="create-preview-host" className="block text-[11px] font-medium text-zinc-600 dark:text-zinc-400 mb-1">
                    Preview Hostname
                  </label>
                  <Input
                    id="create-preview-host"
                    compact
                    value={createHostname}
                    onChange={(e) => setCreateHostname(e.target.value)}
                    placeholder="pr-142.preview.example.com"
                  />
                </div>
                {createRoutingMode === 'worker_route' && (
                  <div className="sm:col-span-2">
                    <label htmlFor="create-preview-pattern" className="block text-[11px] font-medium text-zinc-600 dark:text-zinc-400 mb-1">
                      Worker Route Pattern (optional)
                    </label>
                    <Input
                      id="create-preview-pattern"
                      compact
                      value={createRoutePattern}
                      onChange={(e) => setCreateRoutePattern(e.target.value)}
                      placeholder="pr-142.preview.example.com/*"
                    />
                  </div>
                )}
              </div>
            )}
          </div>
        </div>
      </ModalDialog>

      {/* Expire Confirmation */}
      <ConfirmDialog
        open={confirmExpireOpen}
        onClose={() => setConfirmExpireOpen(false)}
        onConfirm={handleExpirePreview}
        busy={expiring}
        variant="warning"
        title={`Expire preview "${detail?.preview.slug || ''}"?`}
        message="Marking this preview expired stops further deployments and queues it for safe cleanup. You can still inspect events or delete it safely."
        confirmLabel="Expire Preview"
      />

      {/* Safe Delete Confirmation */}
      <ConfirmDialog
        open={confirmDeleteOpen}
        onClose={() => setConfirmDeleteOpen(false)}
        onConfirm={handleDeletePreview}
        busy={deleting}
        variant="danger"
        title={`Safely delete preview "${detail?.preview.slug || ''}"?`}
        message="Only isolated resources created specifically for this preview (preview route/DNS, preview Worker script, preview-owned D1/KV/R2/Queues) will be deleted. Any shared or production-referenced resources are automatically preserved."
        detail={
          detail
            ? `Script: ${detail.preview.targetScriptName} · Shared resources preserved automatically`
            : undefined
        }
        confirmLabel="Delete Preview Safely"
      />
    </div>
  );
}

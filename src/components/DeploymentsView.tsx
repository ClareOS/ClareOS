import React, { useCallback, useEffect, useState } from 'react';
import {
  Activity,
  AlertTriangle,
  Ban,
  CheckCircle2,
  CheckSquare,
  Clock,
  Cloud,
  Download,
  ExternalLink,
  GitMerge,
  Layers,
  Play,
  RefreshCw,
  Rocket,
  RotateCcw,
  Search,
  ShieldCheck,
  Sparkles,
  Square,
  Terminal,
  XCircle,
  Zap,
} from 'lucide-react';
import { apiFetch, formatDateTime } from '../lib/api';
import type {
  CanaryRollout,
  CloudflareAccount,
  DeploymentBatch,
  DeploymentJob,
  DeploymentPreflightReport,
  PermissionKey,
  PlatformDeployReadiness,
  ProxyMapping,
  Role,
  WorkerProject,
} from '../types/api';
import { DocHelpButton } from './DocsView';
import { StatusIndicator } from './StatusIndicator';
import { Button } from './ui/Button';
import { Card, MetricCard, SectionCard } from './ui/Card';
import { ConfirmDialog } from './ui/ConfirmDialog';
import { EmptyState } from './ui/EmptyState';
import { FeedbackBanner } from './ui/FeedbackBanner';
import { FormField, Input, Select } from './ui/FormControls';
import { ModalDialog } from './ui/ModalDialog';
import { PageHeader } from './ui/PageHeader';
import { Tabs } from './ui/Tabs';
import { useToast } from './ui/ToastProvider';

interface DeploymentsViewProps {
  projects: WorkerProject[];
  accounts: CloudflareAccount[];
  deployments: DeploymentJob[];
  batches: DeploymentBatch[];
  userRole: Role;
  userPermissions?: PermissionKey[];
  preselectedProjectId?: string | null;
  onRefresh: () => Promise<void>;
  onOpenDoc?: (docPath: string, anchor?: string | null) => void;
}

export function DeploymentsView({
  projects,
  accounts,
  deployments,
  batches,
  userRole,
  userPermissions,
  preselectedProjectId,
  onRefresh,
  onOpenDoc,
}: DeploymentsViewProps) {
  const toast = useToast();
  const connectedAccounts = accounts.filter((a) => a.status === 'connected');
  const [projectId, setProjectId] = useState(preselectedProjectId || projects[0]?.id || '');
  const [environmentName, setEnvironmentName] = useState('production');
  const [mode, setMode] = useState<'create-new' | 'update-existing'>('update-existing');
  const [commitMessage, setCommitMessage] = useState('');
  const [selectedAccounts, setSelectedAccounts] = useState<Set<string>>(new Set());
  const [targetAccountSearch, setTargetAccountSearch] = useState('');
  const [scriptOverrides, setScriptOverrides] = useState<Record<string, string>>({});
  const [launching, setLaunching] = useState(false);
  const [oneClickBusy, setOneClickBusy] = useState(false);
  const [approvePendingBindings, setApprovePendingBindings] = useState(true);
  const [preflight, setPreflight] = useState<DeploymentPreflightReport | null>(null);
  const [loadingPreflight, setLoadingPreflight] = useState(false);
  const [platformModalOpen, setPlatformModalOpen] = useState(false);
  const [platformReadiness, setPlatformReadiness] = useState<PlatformDeployReadiness | null>(null);
  const [loadingPlatform, setLoadingPlatform] = useState(false);
  const [feedback, setFeedback] = useState<{ type: 'success' | 'error'; message: string } | null>(null);

  const [section, setSection] = useState<'bulk' | 'canary'>('bulk');
  const [activeBatchFilter, setActiveBatchFilter] = useState<string>('');
  const [inspectJob, setInspectJob] = useState<DeploymentJob | null>(null);
  const [diagnosingJobId, setDiagnosingJobId] = useState<string | null>(null);
  const [diagnosisResult, setDiagnosisResult] = useState<{
    jobId: string;
    scriptName: string;
    summary: string;
    rootCause: string;
    remediationSteps: string[];
  } | null>(null);

  // Confirmations for destructive/high-impact deployment actions
  const [confirmCancelJob, setConfirmCancelJob] = useState<DeploymentJob | null>(null);
  const [confirmCanaryAction, setConfirmCanaryAction] = useState<{
    rollout: CanaryRollout;
    action: 'promote' | 'rollback';
  } | null>(null);
  const [actionBusy, setActionBusy] = useState(false);

  // Canary rollouts state
  const [canaries, setCanaries] = useState<CanaryRollout[]>([]);
  const [proxyMappings, setProxyMappings] = useState<ProxyMapping[]>([]);
  const [canaryAccountId, setCanaryAccountId] = useState(connectedAccounts[0]?.id || '');
  const [canaryScriptName, setCanaryScriptName] = useState(projects[0]?.slug || '');
  const [canaryVersions, setCanaryVersions] = useState<
    Array<{ versionId: string; number?: number; createdOn?: string; source: string }>
  >([]);
  const [stableVersionId, setStableVersionId] = useState('');
  const [canaryVersionId, setCanaryVersionId] = useState('');
  const [canaryPercentage, setCanaryPercentage] = useState(10);
  const [autoRollbackEnabled, setAutoRollbackEnabled] = useState(true);
  const [errorThresholdPercent, setErrorThresholdPercent] = useState(5);
  const [linkedProxyId, setLinkedProxyId] = useState('');
  const [canaryBusy, setCanaryBusy] = useState(false);
  const [splitDrafts, setSplitDrafts] = useState<Record<string, number>>({});

  const canDeploy = userPermissions ? userPermissions.includes('workers.deploy') : userRole !== 'viewer';
  const canUseAi = userPermissions ? userPermissions.includes('ai.use') : userRole !== 'viewer';

  const loadCanaryData = useCallback(async () => {
    try {
      const [cRes, pRes] = await Promise.all([
        apiFetch<{ rollouts: CanaryRollout[] }>('/api/canary/rollouts'),
        apiFetch<{ mappings: ProxyMapping[] }>('/api/proxy/mappings').catch(() => ({ mappings: [] })),
      ]);
      setCanaries(cRes.rollouts);
      setProxyMappings(pRes.mappings || []);
    } catch {
      // Non-fatal if empty
    }
  }, []);

  useEffect(() => {
    if (section === 'canary') {
      loadCanaryData();
    }
  }, [section, loadCanaryData]);

  useEffect(() => {
    if (!canaryAccountId && connectedAccounts.length > 0) {
      setCanaryAccountId(connectedAccounts[0].id);
    }
  }, [connectedAccounts, canaryAccountId]);

  useEffect(() => {
    if (preselectedProjectId && projects.some((p) => p.id === preselectedProjectId)) {
      setProjectId(preselectedProjectId);
    }
  }, [preselectedProjectId, projects]);

  const handleLoadVersions = async () => {
    if (!canaryAccountId || !canaryScriptName.trim()) return;
    setCanaryBusy(true);
    setFeedback(null);
    try {
      const res = await apiFetch<{
        versions: Array<{ versionId: string; number?: number; createdOn?: string; source: string }>;
      }>(
        `/api/canary/versions?accountId=${encodeURIComponent(canaryAccountId)}&scriptName=${encodeURIComponent(
          canaryScriptName.trim()
        )}`
      );
      setCanaryVersions(res.versions);
      if (res.versions.length >= 2) {
        setCanaryVersionId(res.versions[0].versionId);
        setStableVersionId(res.versions[1].versionId);
      } else if (res.versions.length === 1) {
        setStableVersionId(res.versions[0].versionId);
      }
      toast.success(`Loaded ${res.versions.length} version(s) for ${canaryScriptName.trim()}.`);
    } catch (err) {
      setFeedback({ type: 'error', message: err instanceof Error ? err.message : 'Failed to fetch versions' });
    } finally {
      setCanaryBusy(false);
    }
  };

  const handleStartCanary = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!canaryAccountId || !canaryScriptName.trim() || !stableVersionId.trim() || !canaryVersionId.trim()) return;
    setCanaryBusy(true);
    setFeedback(null);
    try {
      await apiFetch('/api/canary/rollouts', {
        method: 'POST',
        body: JSON.stringify({
          cloudflareAccountId: canaryAccountId,
          scriptName: canaryScriptName.trim(),
          stableVersionId: stableVersionId.trim(),
          canaryVersionId: canaryVersionId.trim(),
          canaryPercentage,
          autoRollbackEnabled,
          errorThresholdPercent,
          linkedProxyMappingId: linkedProxyId || null,
        }),
      });
      const msg = `Canary rollout launched on ${canaryScriptName.trim()} (${100 - canaryPercentage}% stable / ${canaryPercentage}% canary).`;
      setFeedback({ type: 'success', message: msg });
      toast.success(msg);
      await loadCanaryData();
    } catch (err) {
      setFeedback({ type: 'error', message: err instanceof Error ? err.message : 'Failed to start canary rollout' });
    } finally {
      setCanaryBusy(false);
    }
  };

  const handleCanaryAction = async (
    rolloutId: string,
    action: 'split' | 'promote' | 'rollback',
    pct?: number
  ) => {
    setCanaryBusy(true);
    setFeedback(null);
    try {
      await apiFetch(`/api/canary/rollouts/${rolloutId}`, {
        method: 'PATCH',
        body: JSON.stringify({
          action,
          canaryPercentage: pct,
        }),
      });
      const msg =
        action === 'promote'
          ? 'Canary promoted to 100% traffic.'
          : action === 'rollback'
            ? 'Canary rolled back 100% to stable version.'
            : `Updated canary traffic split to ${pct}%.`;
      setFeedback({ type: 'success', message: msg });
      toast.success(msg);
      setConfirmCanaryAction(null);
      await loadCanaryData();
    } catch (err) {
      setFeedback({ type: 'error', message: err instanceof Error ? err.message : 'Canary action failed' });
    } finally {
      setCanaryBusy(false);
    }
  };

  const handleEvaluateCanary = async (rolloutId: string) => {
    setCanaryBusy(true);
    setFeedback(null);
    try {
      const res = await apiFetch<{
        errorRatePercent: number;
        totalRequests: number;
        autoRolledBack: boolean;
        reason?: string;
      }>(`/api/canary/rollouts/${rolloutId}/evaluate`, {
        method: 'POST',
        body: JSON.stringify({}),
      });
      setFeedback({
        type: res.autoRolledBack ? 'error' : 'success',
        message: res.autoRolledBack
          ? res.reason || 'Auto-rollback triggered.'
          : `Health check passed: ${res.errorRatePercent}% error rate across ${res.totalRequests} request(s).`,
      });
      await loadCanaryData();
    } catch (err) {
      setFeedback({ type: 'error', message: err instanceof Error ? err.message : 'Health evaluation failed' });
    } finally {
      setCanaryBusy(false);
    }
  };

  useEffect(() => {
    if (preselectedProjectId) setProjectId(preselectedProjectId);
    else if (!projectId && projects.length > 0) setProjectId(projects[0].id);
  }, [preselectedProjectId, projects, projectId]);

  const selectedProject = projects.find((p) => p.id === projectId);
  const defaultScriptName = selectedProject?.slug || 'worker-script';

  // Poll every 2.5s while any job is in an active state
  const hasActiveJobs = deployments.some((d) =>
    ['Draft', 'Queued', 'Validating', 'Running', 'Retrying'].includes(d.status)
  );
  useEffect(() => {
    if (!hasActiveJobs) return;
    const timer = setInterval(() => {
      onRefresh().catch(() => {});
    }, 2500);
    return () => clearInterval(timer);
  }, [hasActiveJobs, onRefresh]);

  const loadPreflight = useCallback(async () => {
    if (!projectId) {
      setPreflight(null);
      return;
    }
    setLoadingPreflight(true);
    try {
      const report = await apiFetch<DeploymentPreflightReport>('/api/deployments/preflight', {
        method: 'POST',
        body: JSON.stringify({
          projectId,
          environmentName: environmentName.trim() || 'production',
          accountIds: selectedAccounts.size > 0 ? Array.from(selectedAccounts) : undefined,
          scriptOverrides,
        }),
      });
      setPreflight(report);
    } catch {
      setPreflight(null);
    } finally {
      setLoadingPreflight(false);
    }
  }, [projectId, environmentName, selectedAccounts, scriptOverrides]);

  useEffect(() => {
    if (section !== 'bulk' || !projectId) return;
    const timer = setTimeout(() => {
      loadPreflight();
    }, 150);
    return () => clearTimeout(timer);
  }, [section, projectId, environmentName, accounts.length, loadPreflight]);

  const handleOpenPlatformReadiness = async () => {
    setPlatformModalOpen(true);
    setLoadingPlatform(true);
    try {
      const res = await apiFetch<PlatformDeployReadiness>('/api/deployments/platform-readiness');
      setPlatformReadiness(res);
    } catch (err) {
      setFeedback({
        type: 'error',
        message: err instanceof Error ? err.message : 'Unable to check Cloudflare self-deploy readiness',
      });
    } finally {
      setLoadingPlatform(false);
    }
  };

  const handleOneClickDeploy = async () => {
    if (!projectId) return;
    setOneClickBusy(true);
    setFeedback(null);
    try {
      const res = await apiFetch<{
        batchId: string;
        deploymentIds: string[];
        preflight: DeploymentPreflightReport;
      }>('/api/deployments/one-click', {
        method: 'POST',
        body: JSON.stringify({
          projectId,
          environmentName: environmentName.trim() || 'production',
          accountIds: selectedAccounts.size > 0 ? Array.from(selectedAccounts) : undefined,
          scriptOverrides,
          commitMessage: commitMessage.trim() || undefined,
          approvePendingBindings,
        }),
      });
      setPreflight(res.preflight);
      setActiveBatchFilter(res.batchId);
      setCommitMessage('');
      const msg = `One-click deploy launched across ${res.deploymentIds.length} verified account(s).`;
      setFeedback({ type: 'success', message: msg });
      toast.success(msg);
      await onRefresh();
    } catch (err) {
      setFeedback({
        type: 'error',
        message: err instanceof Error ? err.message : 'One-click deployment failed',
      });
      await loadPreflight();
    } finally {
      setOneClickBusy(false);
    }
  };

  const toggleAccount = (id: string) => {
    setSelectedAccounts((prev) => {
      const next = new Set(prev);
      if (next.has(id)) next.delete(id);
      else next.add(id);
      return next;
    });
  };

  const filteredTargetAccounts = connectedAccounts.filter((acct) => {
    if (!targetAccountSearch.trim()) return true;
    const q = targetAccountSearch.toLowerCase();
    return (
      acct.accountName.toLowerCase().includes(q) ||
      (acct.alias || '').toLowerCase().includes(q) ||
      (acct.accountGroup || '').toLowerCase().includes(q) ||
      acct.cfAccountId.toLowerCase().includes(q)
    );
  });

  const selectAllVisibleConnected = () => {
    const visibleIds = filteredTargetAccounts.map((a) => a.id);
    const allSelected = visibleIds.length > 0 && visibleIds.every((id) => selectedAccounts.has(id));
    setSelectedAccounts((prev) => {
      const next = new Set(prev);
      if (allSelected) {
        visibleIds.forEach((id) => next.delete(id));
      } else {
        visibleIds.forEach((id) => next.add(id));
      }
      return next;
    });
  };

  const handleLaunchBatch = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!projectId || selectedAccounts.size === 0) return;

    setLaunching(true);
    setFeedback(null);

    try {
      const val = await apiFetch<{ valid: boolean; errors: string[] }>(
        `/api/projects/${projectId}/validate`,
        { method: 'POST' }
      );
      if (!val.valid) {
        setFeedback({ type: 'error', message: `Source validation failed: ${val.errors.join(' ')}` });
        setLaunching(false);
        return;
      }

      const targets = Array.from(selectedAccounts).map((acctId) => ({
        cloudflareAccountId: acctId,
        targetScriptName: (scriptOverrides[acctId] || defaultScriptName).trim().toLowerCase(),
      }));

      const res = await apiFetch<{ batchId: string; deploymentIds: string[] }>('/api/deployments', {
        method: 'POST',
        body: JSON.stringify({
          projectId,
          environmentName: environmentName.trim() || 'production',
          mode,
          commitMessage: commitMessage.trim() || undefined,
          targets,
        }),
      });

      setActiveBatchFilter(res.batchId);
      setCommitMessage('');
      const msg = `Batch queued with ${res.deploymentIds.length} independent account deployment job(s).`;
      setFeedback({ type: 'success', message: msg });
      toast.success(msg);
      await onRefresh();
    } catch (err) {
      setFeedback({ type: 'error', message: err instanceof Error ? err.message : 'Failed to launch deployment' });
    } finally {
      setLaunching(false);
    }
  };

  const handleRetry = async (jobId: string) => {
    setFeedback(null);
    try {
      await apiFetch(`/api/deployments/${jobId}/retry`, { method: 'POST' });
      toast.success('Deployment job re-queued.');
      await onRefresh();
    } catch (err) {
      setFeedback({ type: 'error', message: err instanceof Error ? err.message : 'Retry failed' });
    }
  };

  const executeCancelJob = async () => {
    if (!confirmCancelJob) return;
    setActionBusy(true);
    setFeedback(null);
    try {
      await apiFetch(`/api/deployments/${confirmCancelJob.id}/cancel`, { method: 'POST' });
      toast.success(`Cancelled deployment on ${confirmCancelJob.target_script_name}.`);
      setConfirmCancelJob(null);
      await onRefresh();
    } catch (err) {
      setFeedback({ type: 'error', message: err instanceof Error ? err.message : 'Failed to cancel deployment' });
    } finally {
      setActionBusy(false);
    }
  };

  const handleInspectLogs = async (job: DeploymentJob) => {
    try {
      const res = await apiFetch<{ deployment: DeploymentJob }>(`/api/deployments/${job.id}`);
      setInspectJob(res.deployment);
    } catch (err) {
      setFeedback({ type: 'error', message: err instanceof Error ? err.message : 'Unable to fetch deployment logs' });
    }
  };

  const handleDiagnoseJob = async (job: DeploymentJob) => {
    setDiagnosingJobId(job.id);
    setFeedback(null);
    try {
      let fullJob = job;
      if (!job.logs || job.logs.length === 0) {
        const res = await apiFetch<{ deployment: DeploymentJob }>(`/api/deployments/${job.id}`);
        fullJob = res.deployment;
      }
      const logsText = (fullJob.logs || [])
        .map((entry) => `[${entry.timestamp}] [${entry.level}] ${entry.message}`)
        .join('\n');
      const res = await apiFetch<{
        summary: string;
        rootCause: string;
        remediationSteps: string[];
      }>('/api/ai/diagnose', {
        method: 'POST',
        body: JSON.stringify({
          contextType: 'deployment',
          errorMessage: fullJob.error_message || `Deployment ${fullJob.status} on ${fullJob.target_script_name}`,
          logs: logsText || undefined,
          metadata: {
            scriptName: fullJob.target_script_name,
            accountName: fullJob.account_name,
            mode: fullJob.mode,
            environment: fullJob.environment_name,
            errorCode: fullJob.error_code,
          },
        }),
      });
      setDiagnosisResult({
        jobId: fullJob.id,
        scriptName: fullJob.target_script_name,
        summary: res.summary,
        rootCause: res.rootCause,
        remediationSteps: res.remediationSteps,
      });
    } catch (err) {
      setFeedback({
        type: 'error',
        message: err instanceof Error ? err.message : 'AI error diagnosis failed',
      });
    } finally {
      setDiagnosingJobId(null);
    }
  };

  const visibleJobs = activeBatchFilter
    ? deployments.filter((d) => d.batch_id === activeBatchFilter)
    : deployments;

  const succeededCount = deployments.filter((d) => d.status === 'Success').length;
  const activeCount = deployments.filter((d) =>
    ['Draft', 'Queued', 'Validating', 'Running', 'Retrying'].includes(d.status)
  ).length;
  const failedCount = deployments.filter((d) => d.status === 'Failed').length;

  return (
    <div className="space-y-6">
      <PageHeader
        eyebrow="Delivery & Traffic"
        title={section === 'bulk' ? 'Bulk Deployment Engine' : 'Gradual Canary Rollouts'}
        description={
          section === 'bulk'
            ? 'Deploy one Worker project to 1 or 100+ Cloudflare accounts simultaneously with isolated per-account queues.'
            : 'Split live traffic percentages between stable and canary Worker versions with automated error-rate rollback.'
        }
        actions={
          <>
            <DocHelpButton
              label="Deploy Guide"
              onClick={onOpenDoc ? () => onOpenDoc('user-guide/deployments.md') : undefined}
            />
            <Button variant="outline" size="md" onClick={handleOpenPlatformReadiness}>
              <Cloud className="w-3.5 h-3.5" />
              <span>Cloudflare Self-Deploy</span>
            </Button>
            <Button
              variant="outline"
              size="md"
              onClick={() => (section === 'bulk' ? onRefresh() : loadCanaryData())}
            >
              <RefreshCw className={`w-3.5 h-3.5 ${hasActiveJobs ? 'animate-spin' : ''}`} />
              <span>Refresh</span>
            </Button>
          </>
        }
      />

      <Tabs
        ariaLabel="Deployment workflow mode"
        variant="segmented"
        activeTab={section}
        onChange={setSection}
        tabs={[
          { id: 'bulk', label: 'Bulk Deployments', icon: Rocket, badge: deployments.length },
          { id: 'canary', label: 'Canary Rollouts', icon: GitMerge, badge: canaries.length || undefined },
        ]}
      />

      {feedback && (
        <FeedbackBanner
          variant={feedback.type}
          message={feedback.message}
          onDismiss={() => setFeedback(null)}
        />
      )}

      {section === 'canary' ? (
        <div className="space-y-6">
          {canDeploy && (
            <SectionCard
              title="Launch Percentage Canary Rollout"
              description="Shift live Worker version traffic gradually across a Cloudflare script."
              icon={GitMerge}
              variant="neutral"
              actions={
                <Button
                  variant="outline"
                  size="sm"
                  onClick={handleLoadVersions}
                  disabled={canaryBusy || !canaryAccountId || !canaryScriptName.trim()}
                >
                  Load Cloudflare Versions
                </Button>
              }
            >
              <form onSubmit={handleStartCanary} className="space-y-4 text-xs">
                <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
                  <FormField id="canary-account" label="Cloudflare Account" required>
                    <Select
                      id="canary-account"
                      required
                      value={canaryAccountId}
                      onChange={(e) => setCanaryAccountId(e.target.value)}
                    >
                      {connectedAccounts.map((a) => (
                        <option key={a.id} value={a.id}>
                          {a.alias || a.accountName}
                        </option>
                      ))}
                    </Select>
                  </FormField>

                  <FormField id="canary-script" label="Worker Script Name" required>
                    <Input
                      id="canary-script"
                      type="text"
                      required
                      mono
                      value={canaryScriptName}
                      onChange={(e) => setCanaryScriptName(e.target.value)}
                      placeholder="api-worker"
                    />
                  </FormField>

                  <FormField
                    id="canary-pct"
                    label={`Initial Canary Traffic (${canaryPercentage}% canary · ${100 - canaryPercentage}% stable)`}
                  >
                    <div className="pt-2">
                      <input
                        id="canary-pct"
                        type="range"
                        min={1}
                        max={99}
                        value={canaryPercentage}
                        onChange={(e) => setCanaryPercentage(Number(e.target.value))}
                        className="w-full accent-orange-600"
                      />
                    </div>
                  </FormField>

                  <FormField id="canary-stable-ver" label={`Stable Version ID (${100 - canaryPercentage}%)`} required>
                    {canaryVersions.length > 0 ? (
                      <Select
                        id="canary-stable-ver"
                        value={stableVersionId}
                        onChange={(e) => setStableVersionId(e.target.value)}
                        className="font-mono"
                      >
                        {canaryVersions.map((v) => (
                          <option key={v.versionId} value={v.versionId}>
                            {v.versionId.slice(0, 12)} {v.number ? `(rev #${v.number})` : ''}
                          </option>
                        ))}
                      </Select>
                    ) : (
                      <Input
                        id="canary-stable-ver"
                        type="text"
                        required
                        mono
                        value={stableVersionId}
                        onChange={(e) => setStableVersionId(e.target.value)}
                        placeholder="UUID of stable Worker version"
                      />
                    )}
                  </FormField>

                  <FormField id="canary-ver" label={`Canary Version ID (${canaryPercentage}%)`} required>
                    {canaryVersions.length > 0 ? (
                      <Select
                        id="canary-ver"
                        value={canaryVersionId}
                        onChange={(e) => setCanaryVersionId(e.target.value)}
                        className="font-mono"
                      >
                        {canaryVersions.map((v) => (
                          <option key={v.versionId} value={v.versionId}>
                            {v.versionId.slice(0, 12)} {v.number ? `(rev #${v.number})` : ''}
                          </option>
                        ))}
                      </Select>
                    ) : (
                      <Input
                        id="canary-ver"
                        type="text"
                        required
                        mono
                        value={canaryVersionId}
                        onChange={(e) => setCanaryVersionId(e.target.value)}
                        placeholder="UUID of new canary version"
                      />
                    )}
                  </FormField>

                  <FormField id="canary-proxy" label="Linked Proxy Mapping (Optional)">
                    <Select
                      id="canary-proxy"
                      value={linkedProxyId}
                      onChange={(e) => setLinkedProxyId(e.target.value)}
                    >
                      <option value="">Use Cloudflare Edge Analytics</option>
                      {proxyMappings.map((pm) => (
                        <option key={pm.id} value={pm.id}>
                          {pm.public_hostname} ({pm.secondary_worker_script_name})
                        </option>
                      ))}
                    </Select>
                  </FormField>
                </div>

                <div className="flex flex-wrap items-center justify-between gap-4 pt-3 border-t border-zinc-200 dark:border-zinc-800">
                  <div className="flex flex-wrap items-center gap-3">
                    <label className="inline-flex items-center gap-2 cursor-pointer text-zinc-700 dark:text-zinc-300">
                      <input
                        type="checkbox"
                        checked={autoRollbackEnabled}
                        onChange={(e) => setAutoRollbackEnabled(e.target.checked)}
                        className="accent-orange-600"
                      />
                      <span>Enable automated rollback when 5xx error rate exceeds</span>
                    </label>
                    <input
                      type="number"
                      aria-label="Error threshold percentage"
                      min={0.5}
                      max={100}
                      step={0.5}
                      value={errorThresholdPercent}
                      onChange={(e) => setErrorThresholdPercent(Number(e.target.value))}
                      className="w-20 min-h-[34px] px-2.5 py-1 rounded-lg border border-zinc-200 dark:border-zinc-700 bg-white dark:bg-zinc-900 text-zinc-950 dark:text-zinc-50 font-mono"
                    />
                    <span>%</span>
                  </div>
                  <Button
                    type="submit"
                    variant="primary"
                    size="md"
                    loading={canaryBusy}
                    disabled={canaryBusy || !stableVersionId || !canaryVersionId}
                  >
                    {canaryBusy ? 'Applying Split...' : 'Start Canary Rollout'}
                  </Button>
                </div>
              </form>
            </SectionCard>
          )}

          <SectionCard
            title="Active & Historical Canary Rollouts"
            icon={Activity}
            variant="neutral"
            noPadding
            actions={
              <span className="text-xs font-mono tabular-nums text-zinc-500 dark:text-zinc-400">
                {canaries.length} rollout(s)
              </span>
            }
          >
            {canaries.length === 0 ? (
              <EmptyState
                icon={GitMerge}
                title="No canary rollouts launched yet"
                description="Load versions for a deployed script above to gradually shift live traffic between stable and canary versions."
              />
            ) : (
              <div className="overflow-x-auto">
                <table className="w-full text-left border-collapse text-xs">
                  <thead>
                    <tr className="border-b border-zinc-200 dark:border-zinc-800 text-zinc-500 dark:text-zinc-400 bg-zinc-50/80 dark:bg-zinc-950/60">
                      <th className="py-2.5 px-4 font-medium">Account / Script</th>
                      <th className="py-2.5 px-4 font-medium">Versions (Stable → Canary)</th>
                      <th className="py-2.5 px-4 font-medium">Traffic Split</th>
                      <th className="py-2.5 px-4 font-medium">Status</th>
                      <th className="py-2.5 px-4 font-medium text-right">Controls</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-zinc-100 dark:divide-zinc-800/80">
                    {canaries.map((c) => {
                      const draftPct = splitDrafts[c.id] ?? c.canary_percentage;
                      return (
                        <tr key={c.id} className="hover:bg-zinc-50/90 dark:hover:bg-zinc-800/40 transition-colors">
                          <td className="py-3 px-4 whitespace-nowrap">
                            <div className="font-mono font-medium text-zinc-950 dark:text-zinc-50">{c.script_name}</div>
                            <div className="text-[11px] text-zinc-500 dark:text-zinc-400">{c.account_name}</div>
                          </td>
                          <td className="py-3 px-4 font-mono text-[11px] text-zinc-600 dark:text-zinc-300 whitespace-nowrap">
                            <div>stable: {c.stable_version_id.slice(0, 12)}</div>
                            <div>canary: {c.canary_version_id.slice(0, 12)}</div>
                          </td>
                          <td className="py-3 px-4 font-mono tabular-nums whitespace-nowrap text-zinc-700 dark:text-zinc-300">
                            <div>
                              {100 - c.canary_percentage}% stable · {c.canary_percentage}% canary
                            </div>
                            <div className="w-36 h-1.5 rounded-full bg-zinc-200 dark:bg-zinc-800 overflow-hidden mt-1.5">
                              <div
                                className="h-full bg-orange-600 dark:bg-orange-500 transition-all duration-300"
                                style={{ width: `${c.canary_percentage}%` }}
                              />
                            </div>
                            {c.status === 'active' && canDeploy && (
                              <div className="flex items-center gap-2 mt-2">
                                <input
                                  type="range"
                                  aria-label={`Adjust canary split for ${c.script_name}`}
                                  min={1}
                                  max={99}
                                  value={draftPct}
                                  onChange={(e) =>
                                    setSplitDrafts((prev) => ({ ...prev, [c.id]: Number(e.target.value) }))
                                  }
                                  className="w-24 accent-orange-600"
                                />
                                <Button
                                  variant="outline"
                                  size="xs"
                                  onClick={() => handleCanaryAction(c.id, 'split', draftPct)}
                                  disabled={canaryBusy}
                                >
                                  Set {draftPct}%
                                </Button>
                              </div>
                            )}
                          </td>
                          <td className="py-3 px-4">
                            <StatusIndicator status={c.status} />
                            {c.rollback_reason && (
                              <div className="text-[11px] text-red-500 mt-0.5 max-w-xs">{c.rollback_reason}</div>
                            )}
                          </td>
                          <td className="py-3 px-4 text-right whitespace-nowrap">
                            {c.status === 'active' && canDeploy && (
                              <div className="inline-flex items-center gap-1.5">
                                <Button
                                  variant="outline"
                                  size="xs"
                                  onClick={() => handleEvaluateCanary(c.id)}
                                  disabled={canaryBusy}
                                  title="Evaluate error rate vs threshold"
                                >
                                  <Activity className="w-3 h-3" />
                                  <span>Check Health</span>
                                </Button>
                                <Button
                                  variant="primary"
                                  size="xs"
                                  onClick={() => setConfirmCanaryAction({ rollout: c, action: 'promote' })}
                                  disabled={canaryBusy}
                                  className="bg-emerald-600 hover:bg-emerald-700"
                                >
                                  <span>Promote 100%</span>
                                </Button>
                                <Button
                                  variant="outline"
                                  size="xs"
                                  onClick={() => setConfirmCanaryAction({ rollout: c, action: 'rollback' })}
                                  disabled={canaryBusy}
                                  className="text-red-600 dark:text-red-400 border-red-200 dark:border-red-900 hover:bg-red-50 dark:hover:bg-red-950/30"
                                >
                                  <RotateCcw className="w-3 h-3" />
                                  <span>Rollback</span>
                                </Button>
                              </div>
                            )}
                          </td>
                        </tr>
                      );
                    })}
                  </tbody>
                </table>
              </div>
            )}
          </SectionCard>
        </div>
      ) : (
        <>
          {/* Deployment KPI Summary */}
          <div className="grid grid-cols-2 lg:grid-cols-4 gap-3 sm:gap-4">
            <MetricCard
              label="Deployment Batches"
              value={batches.length}
              variant="orange"
              icon={Layers}
              hint="Orchestrated rollout groups"
            />
            <MetricCard
              label="Succeeded Jobs"
              value={succeededCount}
              variant="emerald"
              icon={CheckCircle2}
              hint="Uploaded cleanly to edge"
            />
            <MetricCard
              label="Active / Queued"
              value={activeCount}
              variant={activeCount > 0 ? 'amber' : 'neutral'}
              icon={Clock}
              hint={hasActiveJobs ? 'Auto-polling every 2.5s' : 'Queue idle'}
            />
            <MetricCard
              label="Failed Jobs"
              value={failedCount}
              variant={failedCount > 0 ? 'rose' : 'neutral'}
              icon={AlertTriangle}
              hint={failedCount > 0 ? 'Use Logs or Diagnose' : 'No job errors'}
            />
          </div>

          {/* Deployment Launcher */}
          {canDeploy && (
            <SectionCard
              title="Launch Multi-Account Deployment Batch"
              description="Validate project source modules, verify all requirements, and deploy in one click or configure per-account overrides."
              icon={Rocket}
              variant="neutral"
              actions={
                <div className="flex flex-wrap items-center gap-2">
                  <Button
                    type="button"
                    variant="outline"
                    size="sm"
                    onClick={loadPreflight}
                    loading={loadingPreflight}
                    disabled={!projectId}
                  >
                    <ShieldCheck className="w-3.5 h-3.5" />
                    <span>Re-check Requirements</span>
                  </Button>
                  <Button
                    type="button"
                    variant="primary"
                    size="sm"
                    onClick={handleOneClickDeploy}
                    loading={oneClickBusy}
                    disabled={
                      oneClickBusy ||
                      !projectId ||
                      connectedAccounts.length === 0 ||
                      Boolean(preflight && !preflight.ready)
                    }
                  >
                    {!oneClickBusy && <Zap className="w-3.5 h-3.5" />}
                    <span>
                      {oneClickBusy
                        ? 'Deploying...'
                        : preflight
                          ? `One-Click Deploy (${preflight.summary.readyTargets} Ready)`
                          : 'One-Click Deploy All'}
                    </span>
                  </Button>
                </div>
              }
            >
              {/* Preflight Requirements Checklist (flat hairline layout) */}
              {projectId && (
                <div className="pb-5 mb-5 border-b border-zinc-200 dark:border-zinc-800 space-y-3 text-xs">
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <div className="font-semibold text-zinc-950 dark:text-zinc-50">
                      Deployment Requirements Preflight
                    </div>
                    {preflight && (
                      <div className="text-[11px] font-mono tabular-nums text-zinc-500 dark:text-zinc-400">
                        {preflight.summary.passedChecks} passed · {preflight.summary.warningChecks} warning ·{' '}
                        {preflight.summary.failedChecks} blocked · {preflight.summary.readyTargets}/
                        {preflight.summary.totalTargets} accounts ready
                      </div>
                    )}
                  </div>

                  {loadingPreflight && !preflight ? (
                    <div className="text-zinc-500 dark:text-zinc-400 py-2">
                      Checking source modules, bindings, credentials, and target accounts...
                    </div>
                  ) : preflight ? (
                    <div className="grid grid-cols-1 md:grid-cols-2 gap-x-6 gap-y-2.5">
                      {preflight.checks.map((chk) => (
                        <div
                          key={chk.id}
                          className="flex items-start gap-2.5 py-1.5 border-b border-zinc-100 dark:border-zinc-800/80 last:border-b-0"
                        >
                          {chk.status === 'pass' ? (
                            <CheckCircle2 className="w-4 h-4 text-emerald-600 dark:text-emerald-400 shrink-0 mt-0.5" />
                          ) : chk.status === 'warn' ? (
                            <AlertTriangle className="w-4 h-4 text-amber-600 dark:text-amber-400 shrink-0 mt-0.5" />
                          ) : (
                            <XCircle className="w-4 h-4 text-red-600 dark:text-red-400 shrink-0 mt-0.5" />
                          )}
                          <div className="min-w-0 flex-1">
                            <div className="flex items-center gap-2">
                              <span className="font-medium text-zinc-950 dark:text-zinc-50">{chk.label}</span>
                              <span
                                className={
                                  chk.status === 'pass'
                                    ? 'text-[11px] font-medium text-emerald-700 dark:text-emerald-300'
                                    : chk.status === 'warn'
                                      ? 'text-[11px] font-medium text-amber-700 dark:text-amber-300'
                                      : 'text-[11px] font-medium text-red-700 dark:text-red-300'
                                }
                              >
                                {chk.status === 'pass' ? 'Pass' : chk.status === 'warn' ? 'Warning' : 'Blocked'}
                              </span>
                            </div>
                            <div className="text-[11px] text-zinc-600 dark:text-zinc-300 mt-0.5">{chk.detail}</div>
                            {chk.remediation && (
                              <div className="text-[11px] text-zinc-500 dark:text-zinc-400 mt-0.5">
                                Fix: {chk.remediation}
                              </div>
                            )}
                          </div>
                        </div>
                      ))}
                    </div>
                  ) : null}

                  {preflight?.canAutoApproveBindings && (
                    <label className="inline-flex items-center gap-2 pt-1 cursor-pointer text-zinc-700 dark:text-zinc-300">
                      <input
                        type="checkbox"
                        checked={approvePendingBindings}
                        onChange={(e) => setApprovePendingBindings(e.target.checked)}
                        className="accent-orange-600"
                      />
                      <span>Auto-approve pending remote bindings during One-Click Deploy</span>
                    </label>
                  )}
                </div>
              )}

              <form onSubmit={handleLaunchBatch} className="space-y-5 text-xs">
                <div className="grid grid-cols-1 md:grid-cols-4 gap-4">
                  <FormField id="deploy-proj" label="1. Worker Project" required>
                    <Select
                      id="deploy-proj"
                      required
                      value={projectId}
                      onChange={(e) => setProjectId(e.target.value)}
                    >
                      {projects.length === 0 && <option value="">No projects available</option>}
                      {projects.map((p) => (
                        <option key={p.id} value={p.id}>
                          {p.name}
                        </option>
                      ))}
                    </Select>
                  </FormField>

                  <FormField id="deploy-mode" label="2. Deployment Mode">
                    <Select
                      id="deploy-mode"
                      value={mode}
                      onChange={(e) => setMode(e.target.value as 'create-new' | 'update-existing')}
                    >
                      <option value="update-existing">Update Existing (or Create)</option>
                      <option value="create-new">Create New Only (Fail if exists)</option>
                    </Select>
                  </FormField>

                  <FormField id="deploy-env" label="3. Environment Config">
                    <Input
                      id="deploy-env"
                      type="text"
                      value={environmentName}
                      onChange={(e) => setEnvironmentName(e.target.value)}
                      placeholder="production"
                    />
                  </FormField>

                  <FormField id="deploy-note" label="4. Release Note">
                    <Input
                      id="deploy-note"
                      type="text"
                      value={commitMessage}
                      onChange={(e) => setCommitMessage(e.target.value)}
                      placeholder="Release v1.4 edge patch"
                    />
                  </FormField>
                </div>

                {/* Target Account Selection & Script Overrides */}
                <div className="space-y-2.5">
                  <div className="flex flex-wrap items-center justify-between gap-3">
                    <span className="font-medium text-zinc-700 dark:text-zinc-300">
                      5. Target Cloudflare Accounts ({selectedAccounts.size} of {connectedAccounts.length} selected)
                    </span>
                    <div className="flex items-center gap-3">
                      {connectedAccounts.length > 4 && (
                        <div className="relative">
                          <Search className="w-3.5 h-3.5 text-zinc-400 absolute left-2.5 top-1/2 -translate-y-1/2" />
                          <Input
                            type="text"
                            compact
                            aria-label="Filter target accounts"
                            value={targetAccountSearch}
                            onChange={(e) => setTargetAccountSearch(e.target.value)}
                            placeholder="Filter accounts..."
                            className="pl-8"
                          />
                        </div>
                      )}
                      {filteredTargetAccounts.length > 0 && (
                        <button
                          type="button"
                          onClick={selectAllVisibleConnected}
                          className="text-orange-600 dark:text-orange-400 font-medium hover:underline whitespace-nowrap"
                        >
                          {filteredTargetAccounts.every((a) => selectedAccounts.has(a.id))
                            ? 'Deselect Visible'
                            : targetAccountSearch
                              ? `Select ${filteredTargetAccounts.length} Matching`
                              : 'Select All Connected'}
                        </button>
                      )}
                    </div>
                  </div>

                  {connectedAccounts.length === 0 ? (
                    <div className="p-4 rounded-xl border border-zinc-200 dark:border-zinc-800 bg-zinc-50/70 dark:bg-zinc-950/60 text-xs text-zinc-500 dark:text-zinc-400">
                      No connected Cloudflare accounts available. Connect at least one account before deploying.
                    </div>
                  ) : (
                    <div className="bg-white dark:bg-zinc-950/60 border border-zinc-200 dark:border-zinc-800 rounded-xl divide-y divide-zinc-100 dark:divide-zinc-800/80 max-h-60 overflow-y-auto">
                      {filteredTargetAccounts.length === 0 ? (
                        <div className="p-4 text-center text-xs text-zinc-500 dark:text-zinc-400">
                          No connected accounts match &ldquo;{targetAccountSearch}&rdquo;.
                        </div>
                      ) : (
                        filteredTargetAccounts.map((acct) => {
                          const checked = selectedAccounts.has(acct.id);
                          const targetPreflight = preflight?.targets.find((t) => t.cloudflareAccountId === acct.id);
                          return (
                            <div
                              key={acct.id}
                              className={`px-3.5 py-2.5 flex flex-wrap items-center justify-between gap-3 text-xs transition-colors ${
                                checked
                                  ? 'bg-orange-50/60 dark:bg-orange-500/10'
                                  : 'hover:bg-zinc-50/90 dark:hover:bg-zinc-800/40'
                              }`}
                            >
                              <button
                                type="button"
                                onClick={() => toggleAccount(acct.id)}
                                className="flex items-center gap-2.5 text-left"
                              >
                                {checked ? (
                                  <CheckSquare className="w-4 h-4 text-orange-600 dark:text-orange-400 shrink-0" />
                                ) : (
                                  <Square className="w-4 h-4 text-zinc-400 shrink-0" />
                                )}
                                <div>
                                  <div className="font-medium text-zinc-950 dark:text-zinc-50">
                                    {acct.alias ? `${acct.alias} (${acct.accountName})` : acct.accountName}
                                  </div>
                                  <div className="font-mono text-[11px] text-zinc-500 dark:text-zinc-400">
                                    {acct.cfAccountId}
                                    {targetPreflight && (
                                      <>
                                        {' · '}
                                        {targetPreflight.resolvedMode}
                                      </>
                                    )}
                                  </div>
                                </div>
                              </button>

                              <div className="flex flex-wrap items-center gap-2 w-full sm:w-auto">
                                <span className="text-[11px] text-zinc-500 dark:text-zinc-400">Target Script:</span>
                                <Input
                                  type="text"
                                  compact
                                  mono
                                  aria-label={`Target script name for ${acct.accountName}`}
                                  value={scriptOverrides[acct.id] ?? defaultScriptName}
                                  onChange={(e) =>
                                    setScriptOverrides((prev) => ({ ...prev, [acct.id]: e.target.value }))
                                  }
                                  pattern="[a-z0-9-]+"
                                  className="w-full sm:w-48"
                                />
                              </div>
                            </div>
                          );
                        })
                      )}
                    </div>
                  )}
                </div>

                <div className="flex items-center justify-end gap-3 pt-1">
                  <Button
                    type="submit"
                    variant="primary"
                    size="md"
                    loading={launching}
                    disabled={launching || !projectId || selectedAccounts.size === 0}
                  >
                    {!launching && <Play className="w-3.5 h-3.5" />}
                    <span>
                      {launching
                        ? 'Validating & Queuing...'
                        : `Deploy to ${selectedAccounts.size} Account(s)`}
                    </span>
                  </Button>
                </div>
              </form>
            </SectionCard>
          )}

          {/* Batch Filter & Jobs Table */}
          <SectionCard
            title="Deployment Jobs"
            icon={Terminal}
            variant="neutral"
            noPadding
            actions={
              <div className="flex flex-wrap items-center gap-2">
                <Select
                  compact
                  aria-label="Filter jobs by batch"
                  value={activeBatchFilter}
                  onChange={(e) => setActiveBatchFilter(e.target.value)}
                  className="w-full sm:w-auto sm:max-w-[260px]"
                >
                  <option value="">All Recent Batches</option>
                  {batches.map((b) => (
                    <option key={b.id} value={b.id}>
                      {b.project_name} ({b.succeeded_jobs}/{b.total_jobs} ok) · {b.status}
                    </option>
                  ))}
                </Select>
                {activeBatchFilter && (
                  <>
                    <a
                      href={`/api/deployments/batches/${activeBatchFilter}/export?format=csv`}
                      className="min-h-[32px] inline-flex items-center gap-1.5 px-3 py-1 text-xs font-medium rounded-lg border border-zinc-200 dark:border-zinc-700 bg-white dark:bg-zinc-900 text-zinc-700 dark:text-zinc-200 hover:bg-zinc-50 dark:hover:bg-zinc-800 transition-colors"
                    >
                      <Download className="w-3.5 h-3.5" />
                      <span>CSV</span>
                    </a>
                    <a
                      href={`/api/deployments/batches/${activeBatchFilter}/export?format=json`}
                      className="min-h-[32px] inline-flex items-center gap-1.5 px-3 py-1 text-xs font-medium rounded-lg border border-zinc-200 dark:border-zinc-700 bg-white dark:bg-zinc-900 text-zinc-700 dark:text-zinc-200 hover:bg-zinc-50 dark:hover:bg-zinc-800 transition-colors"
                    >
                      <Download className="w-3.5 h-3.5" />
                      <span>JSON</span>
                    </a>
                  </>
                )}
              </div>
            }
          >
            {visibleJobs.length === 0 ? (
              <EmptyState
                icon={Rocket}
                title="No deployment jobs yet"
                description="Select a Worker project and target Cloudflare accounts above to queue your first multi-account deployment."
              />
            ) : (
              <div className="overflow-x-auto">
                <table className="w-full text-left border-collapse text-xs">
                  <thead>
                    <tr className="border-b border-zinc-200 dark:border-zinc-800 text-zinc-500 dark:text-zinc-400 bg-zinc-50/80 dark:bg-zinc-950/60">
                      <th className="py-2.5 px-4 font-medium">Target Account</th>
                      <th className="py-2.5 px-4 font-medium">Script / Project</th>
                      <th className="py-2.5 px-4 font-medium">Mode</th>
                      <th className="py-2.5 px-4 font-medium">State</th>
                      <th className="py-2.5 px-4 font-medium">Attempts</th>
                      <th className="py-2.5 px-4 font-medium text-right">Duration</th>
                      <th className="py-2.5 px-4 font-medium text-right">Actions</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-zinc-100 dark:divide-zinc-800/80">
                    {visibleJobs.map((job) => (
                      <tr key={job.id} className="hover:bg-zinc-50/90 dark:hover:bg-zinc-800/40 transition-colors">
                        <td className="py-3 px-4 whitespace-nowrap">
                          <div className="font-medium text-zinc-950 dark:text-zinc-50">{job.account_name}</div>
                          <div className="font-mono text-[11px] text-zinc-400">{job.cf_account_id}</div>
                        </td>
                        <td className="py-3 px-4 whitespace-nowrap">
                          <div className="font-mono font-medium text-zinc-950 dark:text-zinc-50">
                            {job.target_script_name}
                          </div>
                          <div className="text-zinc-500 dark:text-zinc-400">
                            {job.project_name} · {job.environment_name}
                          </div>
                        </td>
                        <td className="py-3 px-4 font-mono text-zinc-600 dark:text-zinc-400 whitespace-nowrap">
                          {job.mode}
                        </td>
                        <td className="py-3 px-4">
                          <StatusIndicator status={job.status} />
                          {job.error_message && (
                            <div className="text-[11px] text-red-600 dark:text-red-400 mt-0.5 max-w-xs truncate">
                              {job.error_message}
                            </div>
                          )}
                        </td>
                        <td className="py-3 px-4 font-mono tabular-nums text-zinc-600 dark:text-zinc-300">
                          {job.attempt_count}/{job.max_attempts}
                        </td>
                        <td className="py-3 px-4 text-right font-mono tabular-nums text-zinc-500 dark:text-zinc-400 whitespace-nowrap">
                          {job.duration_ms ? `${job.duration_ms} ms` : '—'}
                        </td>
                        <td className="py-3 px-4 whitespace-nowrap">
                          <div className="flex items-center justify-end gap-1.5">
                            <Button variant="outline" size="xs" onClick={() => handleInspectLogs(job)}>
                              <Terminal className="w-3 h-3" />
                              <span>Logs</span>
                            </Button>
                            {canUseAi && (job.status === 'Failed' || Boolean(job.error_message)) && (
                              <Button
                                variant="outline"
                                size="xs"
                                onClick={() => handleDiagnoseJob(job)}
                                loading={diagnosingJobId === job.id}
                              >
                                {diagnosingJobId !== job.id && (
                                  <Sparkles className="w-3 h-3 text-violet-600 dark:text-violet-400" />
                                )}
                                <span>{diagnosingJobId === job.id ? 'Diagnosing...' : 'Diagnose'}</span>
                              </Button>
                            )}
                            {canDeploy && (job.status === 'Failed' || job.status === 'Cancelled') && (
                              <Button
                                variant="outline"
                                size="xs"
                                onClick={() => handleRetry(job.id)}
                                className="border-orange-200 dark:border-orange-900/60 text-orange-700 dark:text-orange-400 hover:bg-orange-50 dark:hover:bg-orange-950/40"
                              >
                                <RotateCcw className="w-3 h-3" />
                                <span>Retry</span>
                              </Button>
                            )}
                            {canDeploy && ['Draft', 'Queued', 'Retrying'].includes(job.status) && (
                              <Button
                                variant="outline"
                                size="xs"
                                onClick={() => setConfirmCancelJob(job)}
                                className="text-zinc-600 dark:text-zinc-300 hover:text-red-600"
                              >
                                <Ban className="w-3 h-3" />
                                <span>Cancel</span>
                              </Button>
                            )}
                          </div>
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </SectionCard>
        </>
      )}

      {/* Cancel Job Confirmation */}
      <ConfirmDialog
        open={Boolean(confirmCancelJob)}
        onClose={() => setConfirmCancelJob(null)}
        onConfirm={executeCancelJob}
        variant="warning"
        title="Cancel Deployment Job"
        message="Cancel this queued deployment job before it uploads to Cloudflare?"
        detail={confirmCancelJob ? `${confirmCancelJob.target_script_name} · ${confirmCancelJob.account_name}` : undefined}
        confirmLabel="Cancel Job"
        busy={actionBusy}
      />

      {/* Promote / Rollback Canary Confirmation */}
      <ConfirmDialog
        open={Boolean(confirmCanaryAction)}
        onClose={() => setConfirmCanaryAction(null)}
        onConfirm={() => {
          if (confirmCanaryAction) {
            return handleCanaryAction(confirmCanaryAction.rollout.id, confirmCanaryAction.action);
          }
        }}
        variant={confirmCanaryAction?.action === 'rollback' ? 'danger' : 'primary'}
        title={confirmCanaryAction?.action === 'rollback' ? 'Rollback Canary Rollout' : 'Promote Canary to 100%'}
        message={
          confirmCanaryAction?.action === 'rollback'
            ? 'Immediately route 100% of live traffic back to the stable Worker version?'
            : 'Shift 100% of live traffic to the canary Worker version and complete this rollout?'
        }
        detail={
          confirmCanaryAction
            ? `${confirmCanaryAction.rollout.script_name} · ${confirmCanaryAction.rollout.account_name}`
            : undefined
        }
        confirmLabel={confirmCanaryAction?.action === 'rollback' ? 'Rollback 100%' : 'Promote 100%'}
        busy={canaryBusy}
      />

      {/* AI Error Diagnosis Modal */}
      <ModalDialog
        open={Boolean(diagnosisResult)}
        onClose={() => setDiagnosisResult(null)}
        title={diagnosisResult ? `AI Diagnosis: ${diagnosisResult.scriptName}` : 'AI Diagnosis'}
        maxWidthClass="max-w-xl"
      >
        {diagnosisResult && (
          <div className="space-y-4 text-xs">
            <Card variant="compact" padding="sm">
              <p className="text-zinc-800 dark:text-zinc-200 leading-relaxed">{diagnosisResult.summary}</p>
            </Card>
            <div className="pt-2">
              <div className="font-semibold text-zinc-950 dark:text-zinc-50 mb-1">Root Cause</div>
              <p className="text-zinc-600 dark:text-zinc-300 leading-relaxed">{diagnosisResult.rootCause}</p>
            </div>
            {diagnosisResult.remediationSteps.length > 0 && (
              <div className="pt-3 border-t border-zinc-200 dark:border-zinc-800">
                <div className="font-semibold text-zinc-950 dark:text-zinc-50 mb-1.5">Remediation Steps</div>
                <ol className="list-decimal list-inside space-y-1.5 text-zinc-600 dark:text-zinc-300">
                  {diagnosisResult.remediationSteps.map((step, i) => (
                    <li key={i} className="leading-relaxed">
                      {step}
                    </li>
                  ))}
                </ol>
              </div>
            )}
          </div>
        )}
      </ModalDialog>

      {/* Job Logs Modal */}
      <ModalDialog
        open={Boolean(inspectJob)}
        onClose={() => setInspectJob(null)}
        title={inspectJob?.target_script_name || 'Deployment Logs'}
        subtitle={inspectJob ? `${inspectJob.account_name} · Version ${inspectJob.cf_version_id || 'Pending'}` : undefined}
        maxWidthClass="max-w-2xl"
        footer={
          inspectJob && canUseAi && (inspectJob.status === 'Failed' || Boolean(inspectJob.error_message)) ? (
            <Button
              variant="primary"
              size="sm"
              onClick={() => handleDiagnoseJob(inspectJob)}
              loading={diagnosingJobId === inspectJob.id}
            >
              {diagnosingJobId !== inspectJob.id && <Sparkles className="w-3.5 h-3.5" />}
              <span>{diagnosingJobId === inspectJob.id ? 'Diagnosing...' : 'Run AI Diagnosis'}</span>
            </Button>
          ) : undefined
        }
      >
        {inspectJob && (
          <div className="p-4 rounded-xl bg-zinc-950 text-zinc-100 font-mono text-xs space-y-2 max-h-96 overflow-y-auto border border-zinc-800">
            {(!inspectJob.logs || inspectJob.logs.length === 0) && (
              <div className="text-zinc-400">No detailed log entries recorded for this deployment job.</div>
            )}
            {(inspectJob.logs || []).map((entry, idx) => (
              <div key={idx} className="flex gap-3">
                <span className="text-zinc-500 shrink-0">{formatDateTime(entry.timestamp)}</span>
                <span
                  className={
                    entry.level === 'error'
                      ? 'text-red-400'
                      : entry.level === 'warn'
                        ? 'text-amber-400'
                        : 'text-emerald-400'
                  }
                >
                  [{entry.level}]
                </span>
                <span className="break-all">{entry.message}</span>
              </div>
            ))}
          </div>
        )}
      </ModalDialog>

      {/* Cloudflare Self-Deploy Readiness Modal */}
      <ModalDialog
        open={platformModalOpen}
        onClose={() => setPlatformModalOpen(false)}
        title="One-Click Deploy ClareOS to Cloudflare"
        subtitle="Automated D1, R2, KV binding provisioning and Worker secrets verification"
        maxWidthClass="max-w-xl"
        footer={
          platformReadiness ? (
            <a
              href={platformReadiness.cloudflareDeployUrl}
              target="_blank"
              rel="noopener noreferrer"
              className="min-h-[36px] inline-flex items-center gap-2 px-4 py-2 text-xs font-medium rounded-lg bg-orange-600 hover:bg-orange-700 text-white transition-colors"
            >
              <Cloud className="w-3.5 h-3.5" />
              <span>Deploy to Cloudflare</span>
              <ExternalLink className="w-3.5 h-3.5" />
            </a>
          ) : undefined
        }
      >
        <div className="space-y-4 text-xs">
          {loadingPlatform ? (
            <div className="py-6 text-center text-zinc-500 dark:text-zinc-400">
              Checking Cloudflare platform deployment requirements...
            </div>
          ) : platformReadiness ? (
            <>
              <div className="divide-y divide-zinc-100 dark:divide-zinc-800/80">
                {platformReadiness.checks.map((chk) => (
                  <div key={chk.id} className="py-2.5 flex items-start gap-2.5">
                    {chk.status === 'pass' ? (
                      <CheckCircle2 className="w-4 h-4 text-emerald-600 dark:text-emerald-400 shrink-0 mt-0.5" />
                    ) : chk.status === 'warn' ? (
                      <AlertTriangle className="w-4 h-4 text-amber-600 dark:text-amber-400 shrink-0 mt-0.5" />
                    ) : (
                      <XCircle className="w-4 h-4 text-red-600 dark:text-red-400 shrink-0 mt-0.5" />
                    )}
                    <div className="min-w-0 flex-1">
                      <div className="flex items-center gap-2">
                        <span className="font-semibold text-zinc-950 dark:text-zinc-50">{chk.label}</span>
                        <span
                          className={
                            chk.status === 'pass'
                              ? 'text-[11px] font-medium text-emerald-700 dark:text-emerald-300'
                              : chk.status === 'warn'
                                ? 'text-[11px] font-medium text-amber-700 dark:text-amber-300'
                                : 'text-[11px] font-medium text-red-700 dark:text-red-300'
                          }
                        >
                          {chk.status === 'pass' ? 'Ready' : chk.status === 'warn' ? 'Auto-provisioned' : 'Blocked'}
                        </span>
                      </div>
                      <p className="text-zinc-600 dark:text-zinc-300 mt-0.5">{chk.detail}</p>
                      {chk.remediation && (
                        <p className="text-zinc-500 dark:text-zinc-400 mt-0.5">{chk.remediation}</p>
                      )}
                    </div>
                  </div>
                ))}
              </div>

              <div className="pt-3 border-t border-zinc-200 dark:border-zinc-800 space-y-2">
                <div className="font-semibold text-zinc-950 dark:text-zinc-50">One-Command Terminal Deploy</div>
                <p className="text-zinc-600 dark:text-zinc-300 leading-relaxed">
                  Verifies TypeScript, builds production assets, provisions D1/R2/KV bindings, and automatically
                  generates missing <code className="font-mono">ENCRYPTION_KEY</code>,{' '}
                  <code className="font-mono">SESSION_SECRET</code>, and <code className="font-mono">APP_URL</code>{' '}
                  secrets on Cloudflare:
                </p>
                <pre className="p-3 rounded-lg bg-zinc-950 text-zinc-100 font-mono text-[11px] overflow-x-auto border border-zinc-800">
                  {`${platformReadiness.preflightCommand}\n${platformReadiness.deployCommand}`}
                </pre>
              </div>
            </>
          ) : null}
        </div>
      </ModalDialog>
    </div>
  );
}

import { useCallback, useEffect, useState } from 'react';
import {
  Activity,
  AlertCircle,
  AlertTriangle,
  ArrowLeft,
  CheckCircle2,
  Clock,
  Code2,
  Compass,
  Database,
  ExternalLink,
  GitBranch,
  GitCompare,
  Globe,
  HelpCircle,
  History,
  Layers,
  Loader2,
  RefreshCw,
  Rocket,
  ShieldAlert,
  ShieldCheck,
  Stethoscope,
  Terminal,
} from 'lucide-react';
import { apiFetch, formatDateTime, formatRelativeTime } from '../../lib/api';
import type { ExperienceMode } from '../../lib/preferences';
import type { NavTab } from '../layout/navigation';
import type {
  ApplicationInstallationRecord,
  MonitoringState,
  PermissionKey,
  ReadinessStatus,
  Role,
  SiteAppActivityEvent,
  SiteAppOverviewResponse,
  WebsiteHealthStatus,
} from '../../types/api';
import type { MonitoringTab } from '../monitoring/MonitoringView';
import { ErrorDoctorDrawer } from '../monitoring/ErrorDoctorDrawer';
import { Button } from '../ui/Button';
import { Card, MetricCard } from '../ui/Card';
import { ConfirmDialog } from '../ui/ConfirmDialog';
import { EmptyState } from '../ui/EmptyState';
import { FeedbackBanner } from '../ui/FeedbackBanner';
import { Input, Select } from '../ui/FormControls';
import { Tabs } from '../ui/Tabs';
import { useToast } from '../ui/ToastProvider';
import { ApplicationTemplatePanel } from './ApplicationTemplatePanel';
import { PreviewEnvironmentsTab } from './PreviewEnvironmentsTab';

interface ApplicationDetailPanelProps {
  projectId: string;
  experienceMode: ExperienceMode;
  userRole: Role;
  userPermissions?: PermissionKey[];
  onBack: () => void;
  onStartOnboarding: (projectId: string) => void;
  onResumeInstallation?: (installationId: string) => void;
  onNavigateTab: (tab: NavTab) => void;
  onOpenMonitoring?: (tab: MonitoringTab, scriptName?: string | null) => void;
  onOpenProjectSection: (projectId: string, section: 'code' | 'wrangler' | 'bindings' | 'builds' | 'settings') => void;
  onOpenDeploymentsForProject: (projectId: string) => void;
  onRefreshList: () => Promise<void>;
}

type DetailTab = 'overview' | 'previews' | 'template' | 'readiness' | 'health' | 'activity';

function readinessText(status: ReadinessStatus): { label: string; className: string } {
  switch (status) {
    case 'ready':
      return { label: 'Ready', className: 'text-emerald-700 dark:text-emerald-300' };
    case 'needs_attention':
      return { label: 'Needs attention', className: 'text-amber-700 dark:text-amber-300' };
    case 'blocked':
      return { label: 'Blocked', className: 'text-rose-700 dark:text-rose-300' };
    case 'not_configured':
      return { label: 'Not configured', className: 'text-zinc-600 dark:text-zinc-400' };
    case 'verification_unavailable':
      return { label: 'Verification unavailable', className: 'text-zinc-600 dark:text-zinc-400' };
  }
}

function healthBannerMeta(
  status: WebsiteHealthStatus,
  monitoringState?: MonitoringState
): {
  variant: 'success' | 'error' | 'warning' | 'info';
  title: string;
} {
  if (monitoringState === 'degraded') {
    return { variant: 'warning', title: 'Degraded — high latency or TLS certificate attention required' };
  }
  if (monitoringState === 'not_configured') {
    return { variant: 'info', title: 'Monitoring not configured — no target URL available yet' };
  }
  if (monitoringState === 'not_yet_checked') {
    return { variant: 'info', title: 'Configured — not yet checked' };
  }
  switch (status) {
    case 'succeeded':
      return { variant: 'success', title: 'Healthy — endpoint reachable and validated' };
    case 'failed':
      return { variant: 'error', title: 'Failed — endpoint probe returned an error' };
    case 'unavailable':
      return { variant: 'warning', title: 'Probe unavailable — monitoring check could not reach destination' };
    default:
      return { variant: 'info', title: 'Check has not run yet' };
  }
}

export function ApplicationDetailPanel({
  projectId,
  experienceMode,
  userRole,
  userPermissions,
  onBack,
  onStartOnboarding,
  onResumeInstallation,
  onNavigateTab,
  onOpenMonitoring,
  onOpenProjectSection,
  onOpenDeploymentsForProject,
  onRefreshList,
}: ApplicationDetailPanelProps) {
  const toast = useToast();
  const [activeTab, setActiveTab] = useState<DetailTab>('overview');
  const [data, setData] = useState<SiteAppOverviewResponse | null>(null);
  const [installHistory, setInstallHistory] = useState<ApplicationInstallationRecord[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  const [selectedUrl, setSelectedUrl] = useState('');
  const [customUrl, setCustomUrl] = useState('');
  const [checkingHealth, setCheckingHealth] = useState(false);
  const [healthError, setHealthError] = useState<string | null>(null);

  // Phase 2F scheduled monitor & Error Doctor state
  const [monitorEnabled, setMonitorEnabled] = useState(false);
  const [monitorInterval, setMonitorInterval] = useState(300);
  const [monitorThreshold, setMonitorThreshold] = useState(2);
  const [monitorNotifyEmail, setMonitorNotifyEmail] = useState('');
  const [savingMonitor, setSavingMonitor] = useState(false);
  const [doctorOpen, setDoctorOpen] = useState(false);
  const [incidentBusy, setIncidentBusy] = useState(false);

  const [activityFilter, setActivityFilter] = useState<'all' | SiteAppActivityEvent['category']>('all');

  const [confirmDeployOpen, setConfirmDeployOpen] = useState(false);
  const [deploying, setDeploying] = useState(false);
  const [confirmDeleteOpen, setConfirmDeleteOpen] = useState(false);
  const [deletingApp, setDeletingApp] = useState(false);

  const canDeploy = userPermissions ? userPermissions.includes('workers.deploy') : userRole !== 'viewer';
  const canCheckHealth = userPermissions ? userPermissions.includes('monitoring.write') : userRole !== 'viewer';
  const canUseAi = userPermissions ? userPermissions.includes('ai.use') : userRole !== 'viewer';
  const canDeleteApp = userRole === 'org_admin' || userRole === 'super_admin';
  const [previewCount, setPreviewCount] = useState<number | null>(null);

  const loadDetail = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const [res, instRes] = await Promise.all([
        apiFetch<SiteAppOverviewResponse>(`/api/sites-apps/${encodeURIComponent(projectId)}`),
        apiFetch<{ installations: ApplicationInstallationRecord[] }>(
          `/api/installations?projectId=${encodeURIComponent(projectId)}`
        ).catch(() => ({ installations: [] as ApplicationInstallationRecord[] })),
      ]);
      setData(res);
      setInstallHistory(Array.isArray(instRes?.installations) ? instRes.installations : []);
      if (res.healthSummary.candidateUrls.length > 0) {
        setSelectedUrl((prev) => prev || res.healthSummary.candidateUrls[0].url);
      }
      if (res.healthSummary.monitoringConfig) {
        setMonitorEnabled(res.healthSummary.monitoringConfig.enabled);
        setMonitorInterval(res.healthSummary.monitoringConfig.intervalSeconds);
        setMonitorThreshold(res.healthSummary.monitoringConfig.failureThreshold);
        setMonitorNotifyEmail(res.healthSummary.monitoringConfig.notifyEmail || '');
      }
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to load application overview');
    } finally {
      setLoading(false);
    }
  }, [projectId]);

  useEffect(() => {
    loadDetail().catch(() => undefined);
  }, [loadDetail]);

  const handleRunHealthCheck = async () => {
    const targetUrl = customUrl.trim() || selectedUrl || undefined;
    setCheckingHealth(true);
    setHealthError(null);
    try {
      await apiFetch(`/api/sites-apps/${encodeURIComponent(projectId)}/health-check`, {
        method: 'POST',
        body: JSON.stringify(targetUrl ? { targetUrl } : {}),
      });
      toast.success('Website health check completed.');
      await loadDetail();
      await onRefreshList();
    } catch (err) {
      const msg = err instanceof Error ? err.message : 'Health check failed';
      setHealthError(msg);
      toast.error(msg);
    } finally {
      setCheckingHealth(false);
    }
  };

  const handleSaveScheduledMonitor = async () => {
    const targetUrl = customUrl.trim() || selectedUrl || undefined;
    setSavingMonitor(true);
    try {
      await apiFetch(`/api/sites-apps/${encodeURIComponent(projectId)}/monitoring`, {
        method: 'PUT',
        body: JSON.stringify({
          enabled: monitorEnabled,
          intervalSeconds: monitorInterval,
          failureThreshold: monitorThreshold,
          targetUrl: targetUrl || null,
          notifyEmail: monitorNotifyEmail.trim() || null,
        }),
      });
      toast.success(monitorEnabled ? 'Scheduled website monitoring enabled.' : 'Scheduled website monitoring updated.');
      await loadDetail();
      await onRefreshList();
    } catch (err) {
      toast.error(err instanceof Error ? err.message : 'Unable to save scheduled monitoring settings.');
    } finally {
      setSavingMonitor(false);
    }
  };

  const handleIncidentTransition = async (incidentId: string, status: 'acknowledged' | 'resolved') => {
    setIncidentBusy(true);
    try {
      await apiFetch(`/api/monitoring/incidents/${encodeURIComponent(incidentId)}`, {
        method: 'PATCH',
        body: JSON.stringify({ status }),
      });
      toast.success(`Incident ${status}.`);
      await loadDetail();
      await onRefreshList();
    } catch (err) {
      toast.error(err instanceof Error ? err.message : 'Unable to update incident.');
    } finally {
      setIncidentBusy(false);
    }
  };

  const handleConfirmRedeploy = async () => {
    if (!data) return;
    setDeploying(true);
    try {
      await apiFetch('/api/deployments/one-click', {
        method: 'POST',
        body: JSON.stringify({
          projectId,
          environmentName: 'production',
          mode: 'update-existing',
          targetAccountIds: data.app.cloudflare.primaryAccountId ? [data.app.cloudflare.primaryAccountId] : undefined,
          approvePendingBindings: true,
          commitMessage: `Redeploy ${data.app.name} from Sites & Apps`,
        }),
      });
      toast.success(`Deployment launched for ${data.app.name}.`);
      setConfirmDeployOpen(false);
      await loadDetail();
      await onRefreshList();
    } catch (err) {
      toast.error(err instanceof Error ? err.message : 'Deployment failed');
    } finally {
      setDeploying(false);
    }
  };

  const handleConfirmDeleteApp = async () => {
    if (!data) return;
    setDeletingApp(true);
    try {
      await apiFetch(`/api/projects/${encodeURIComponent(projectId)}`, {
        method: 'DELETE',
      });
      toast.success(`Removed application "${data.app.name}".`);
      setConfirmDeleteOpen(false);
      await onRefreshList();
      onBack();
    } catch (err) {
      toast.error(err instanceof Error ? err.message : 'Unable to remove application.');
    } finally {
      setDeletingApp(false);
    }
  };

  if (loading && !data) {
    return (
      <div className="min-h-[260px] flex items-center justify-center gap-2 text-xs text-zinc-500">
        <Loader2 className="w-4 h-4 animate-spin text-orange-600 dark:text-orange-400" aria-hidden="true" />
        <span>Loading application workspace...</span>
      </div>
    );
  }

  if (error && !data) {
    return (
      <FeedbackBanner
        variant="error"
        title="Unable to load application"
        message={error}
        action={
          <div className="flex items-center gap-2">
            <Button variant="outline" size="xs" onClick={onBack}>
              Back to Sites &amp; Apps
            </Button>
            <Button variant="primary" size="xs" onClick={() => loadDetail()}>
              Retry
            </Button>
          </div>
        }
      />
    );
  }

  if (!data) return null;

  const { app, readiness, healthSummary, onboarding, activity, auditIncluded } = data;
  const overallMeta = readinessText(readiness.overallStatus);
  const hBanner = healthBannerMeta(healthSummary.status, healthSummary.monitoringState);
  const liveTailReady = app.cloudflare.accounts.some((a) => a.accountStatus === 'connected');
  const filteredActivity =
    activityFilter === 'all' ? activity : activity.filter((e) => e.category === activityFilter);

  return (
    <div className="space-y-5">
      {/* Top Breadcrumb + Primary Actions */}
      <div className="flex flex-col lg:flex-row lg:items-center lg:justify-between gap-4 pb-4 border-b border-zinc-200 dark:border-zinc-800">
        <div className="space-y-1.5 min-w-0">
          <button
            type="button"
            onClick={onBack}
            className="inline-flex items-center gap-1.5 text-xs font-medium text-zinc-500 dark:text-zinc-400 hover:text-zinc-950 dark:hover:text-zinc-100 transition-colors"
          >
            <ArrowLeft className="w-3.5 h-3.5" aria-hidden="true" />
            <span>Back to Sites &amp; Apps</span>
          </button>
          <div className="flex flex-wrap items-baseline gap-2.5">
            <h1 className="text-xl sm:text-2xl font-semibold text-zinc-950 dark:text-zinc-50 tracking-tight truncate">
              {app.name}
            </h1>
            <span className="font-mono text-xs text-zinc-500 dark:text-zinc-400">
              {app.slug}
            </span>
            <span aria-hidden="true" className="text-zinc-300 dark:text-zinc-700">·</span>
            <span className={`text-xs font-medium ${overallMeta.className}`}>
              {overallMeta.label}
            </span>
          </div>
          {app.description && (
            <p className="text-xs text-zinc-600 dark:text-zinc-400 max-w-2xl">{app.description}</p>
          )}
        </div>

        <div className="flex flex-wrap items-center gap-2 shrink-0">
          {app.routing.primaryUrl && (
            <a
              href={app.routing.primaryUrl}
              target="_blank"
              rel="noopener noreferrer"
              className="min-h-[34px] inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg border border-zinc-200 dark:border-zinc-800 bg-white dark:bg-zinc-900 text-xs font-medium text-zinc-800 dark:text-zinc-200 hover:bg-zinc-50 dark:hover:bg-zinc-800 transition-colors whitespace-nowrap"
            >
              <span>Open App</span>
              <ExternalLink className="w-3.5 h-3.5" aria-hidden="true" />
            </a>
          )}
          <Button variant="outline" size="sm" onClick={() => onStartOnboarding(app.id)}>
            <Compass className="w-3.5 h-3.5" aria-hidden="true" />
            <span>
              {onboarding.effectiveStatus === 'completed'
                ? 'Review Setup Steps'
                : `Guided Setup (${onboarding.completedCount}/${onboarding.totalSteps})`}
            </span>
          </Button>
          {canCheckHealth && (
            <Button variant="outline" size="sm" loading={checkingHealth} onClick={handleRunHealthCheck}>
              <Activity className="w-3.5 h-3.5" aria-hidden="true" />
              <span>Run Health Check</span>
            </Button>
          )}
          <Button variant="outline" size="sm" onClick={() => setDoctorOpen(true)}>
            <Stethoscope className="w-3.5 h-3.5" aria-hidden="true" />
            <span>Error Doctor</span>
          </Button>
          {onOpenMonitoring && (
            <Button
              variant="outline"
              size="sm"
              disabled={!liveTailReady}
              title={
                liveTailReady
                  ? `Open real-time Live Tail stream for ${app.cloudflare.primaryScriptName}`
                  : 'Connect a Cloudflare account to stream Live Tail logs'
              }
              onClick={() => onOpenMonitoring('analytics', app.cloudflare.primaryScriptName)}
            >
              <Terminal className="w-3.5 h-3.5" aria-hidden="true" />
              <span>{liveTailReady ? 'Live Tail' : 'Live Tail Unavailable'}</span>
            </Button>
          )}
          {canDeploy && (
            <Button variant="primary" size="sm" onClick={() => setConfirmDeployOpen(true)}>
              <Rocket className="w-3.5 h-3.5" aria-hidden="true" />
              <span>{app.deployment.lastDeployedAt ? 'Redeploy' : 'Deploy'}</span>
            </Button>
          )}
        </div>
      </div>

      {/* Tabs */}
      <Tabs
        activeTab={activeTab}
        onChange={setActiveTab}
        ariaLabel="Application workspace sections"
        tabs={[
          { id: 'overview', label: 'Overview & Actions', icon: Globe },
          {
            id: 'previews',
            label: 'Preview Environments',
            icon: Layers,
            ...(previewCount !== null ? { badge: previewCount } : {}),
          },
          {
            id: 'template',
            label: 'Template & Updates',
            icon: GitCompare,
            ...(app.template?.updateAvailable ? { badge: 'Update' } : {}),
          },
          {
            id: 'readiness',
            label: 'Readiness Checks',
            icon: ShieldCheck,
            badge: `${readiness.counts.ready}/${readiness.counts.total}`,
          },
          { id: 'health', label: 'Website Health & Diagnostics', icon: Activity },
          { id: 'activity', label: 'Activity & History', icon: History, badge: activity.length },
        ]}
      />

      {/* Tab 1: Overview & Actions */}
      {activeTab === 'overview' && (
        <div className="space-y-5">
          {healthSummary.activeIncident && (
            <FeedbackBanner
              variant={healthSummary.activeIncident.severity === 'critical' ? 'error' : 'warning'}
              title={`Active Incident (${healthSummary.activeIncident.status}): ${healthSummary.activeIncident.title}`}
              message={healthSummary.activeIncident.summary}
              action={
                <div className="flex flex-wrap items-center gap-1.5">
                  <Button variant="outline" size="xs" onClick={() => setDoctorOpen(true)}>
                    Error Doctor
                  </Button>
                  {canCheckHealth && healthSummary.activeIncident.status === 'open' && (
                    <Button
                      variant="outline"
                      size="xs"
                      loading={incidentBusy}
                      onClick={() => handleIncidentTransition(healthSummary.activeIncident!.id, 'acknowledged')}
                    >
                      Acknowledge
                    </Button>
                  )}
                </div>
              }
            />
          )}

          {app.deployment.errorGuidance && (
            <FeedbackBanner
              variant="error"
              title="Latest deployment needs attention"
              message={app.deployment.errorGuidance.message}
              action={
                <Button variant="outline" size="xs" onClick={() => onOpenDeploymentsForProject(app.id)}>
                  Open Deployments
                </Button>
              }
            />
          )}

          <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-3">
            <MetricCard
              label="Deployment Status"
              value={app.deployment.status}
              variant={
                app.deployment.status === 'Success'
                  ? 'emerald'
                  : app.deployment.status === 'Failed'
                    ? 'rose'
                    : 'neutral'
              }
              icon={Rocket}
              hint={
                app.deployment.lastDeployedAt
                  ? `Updated ${formatRelativeTime(app.deployment.lastDeployedAt)}`
                  : 'No deployment recorded yet'
              }
            />
            <MetricCard
              label="Website Health"
              value={app.health.statusLabel}
              variant={
                app.health.monitoringState === 'degraded' || app.health.status === 'unavailable'
                  ? 'amber'
                  : app.health.status === 'succeeded'
                    ? 'emerald'
                    : app.health.status === 'failed'
                      ? 'rose'
                      : 'neutral'
              }
              icon={Activity}
              hint={
                app.health.responseTimeMs != null
                  ? `Latency ${app.health.responseTimeMs}ms${app.health.monitoringEnabled ? ' · Scheduled' : ''}`
                  : app.health.lastCheckedAt
                    ? formatRelativeTime(app.health.lastCheckedAt)
                    : 'No check run yet'
              }
            />
            <MetricCard
              label="Resource Bindings"
              value={app.bindings.totalCount}
              variant={
                app.bindings.readinessStatus === 'blocked'
                  ? 'rose'
                  : app.bindings.readinessStatus === 'needs_attention'
                    ? 'amber'
                    : 'neutral'
              }
              icon={Database}
              hint={app.bindings.summary}
            />
            <MetricCard
              label="Readiness Checks"
              value={`${readiness.counts.ready} / ${readiness.counts.total} Ready`}
              variant={
                readiness.counts.blocked > 0
                  ? 'rose'
                  : readiness.counts.needsAttention > 0
                    ? 'amber'
                    : 'emerald'
              }
              icon={ShieldCheck}
              hint={
                readiness.counts.blocked > 0
                  ? `${readiness.counts.blocked} blocked`
                  : readiness.counts.needsAttention > 0
                    ? `${readiness.counts.needsAttention} need attention`
                    : 'No active blockers'
              }
              onClick={() => setActiveTab('readiness')}
            />
          </div>

          <div className="grid grid-cols-1 lg:grid-cols-2 gap-5">
            {/* Configuration & Runtime Association */}
            <div className="rounded-xl border border-zinc-200 dark:border-zinc-800 bg-white dark:bg-zinc-900/90 divide-y divide-zinc-200/80 dark:divide-zinc-800">
              <div className="px-4 py-3 flex items-center justify-between">
                <h2 className="text-sm font-semibold text-zinc-950 dark:text-zinc-50">
                  Runtime &amp; Repository
                </h2>
                <Button
                  variant="ghost"
                  size="xs"
                  onClick={() => onOpenProjectSection(app.id, 'code')}
                >
                  <Code2 className="w-3.5 h-3.5" aria-hidden="true" />
                  <span>Configure App</span>
                </Button>
              </div>

              <dl className="divide-y divide-zinc-100 dark:divide-zinc-800/80 text-xs">
                <div className="px-4 py-2.5 flex items-center justify-between gap-4">
                  <dt className="text-zinc-500 dark:text-zinc-400">Git Repository</dt>
                  <dd className="font-medium text-zinc-950 dark:text-zinc-50 text-right">
                    {app.git.connected ? (
                      <span className="font-mono">
                        {app.git.repoFullName} · {app.git.branchPattern || 'main'}
                      </span>
                    ) : (
                      <span className="text-zinc-500 dark:text-zinc-400">Not connected (Projects IDE)</span>
                    )}
                  </dd>
                </div>

                <div className="px-4 py-2.5 flex items-center justify-between gap-4">
                  <dt className="text-zinc-500 dark:text-zinc-400">Cloudflare Account</dt>
                  <dd className="font-medium text-zinc-950 dark:text-zinc-50 text-right">
                    {app.cloudflare.primaryAccountName || 'Not assigned yet'}
                  </dd>
                </div>

                <div className="px-4 py-2.5 flex items-center justify-between gap-4">
                  <dt className="text-zinc-500 dark:text-zinc-400">Worker Script</dt>
                  <dd className="font-mono text-zinc-950 dark:text-zinc-50 text-right">
                    {app.cloudflare.primaryScriptName}
                  </dd>
                </div>

                <div className="px-4 py-2.5 flex items-center justify-between gap-4">
                  <dt className="text-zinc-500 dark:text-zinc-400">Build Status</dt>
                  <dd className="text-zinc-950 dark:text-zinc-50 text-right">{app.build.summary}</dd>
                </div>

                <div className="px-4 py-2.5 flex items-center justify-between gap-4">
                  <dt className="text-zinc-500 dark:text-zinc-400">Deployed Version</dt>
                  <dd className="font-mono text-zinc-950 dark:text-zinc-50 text-right">
                    {app.deployment.revisionNumber ? `r${app.deployment.revisionNumber}` : '—'}
                    {experienceMode === 'developer' && app.deployment.cfVersionId
                      ? ` · ${app.deployment.cfVersionId.slice(0, 12)}`
                      : ''}
                  </dd>
                </div>

                {app.template && (
                  <div className="px-4 py-2.5 flex items-center justify-between gap-4">
                    <dt className="text-zinc-500 dark:text-zinc-400">Source Template</dt>
                    <dd className="text-right">
                      <button
                        type="button"
                        onClick={() => setActiveTab('template')}
                        className="font-medium text-orange-600 dark:text-orange-400 hover:underline"
                      >
                        {app.template.templateName || app.template.templateId} v{app.template.templateVersionNumber ?? 1}
                        {app.template.updateAvailable ? ' (Update available)' : ''}
                      </button>
                    </dd>
                  </div>
                )}

                {experienceMode === 'developer' && (
                  <>
                    <div className="px-4 py-2.5 flex items-center justify-between gap-4">
                      <dt className="text-zinc-500 dark:text-zinc-400">Entry Module</dt>
                      <dd className="font-mono text-zinc-950 dark:text-zinc-50">{app.mainModule}</dd>
                    </div>
                    <div className="px-4 py-2.5 flex items-center justify-between gap-4">
                      <dt className="text-zinc-500 dark:text-zinc-400">Compatibility Date</dt>
                      <dd className="font-mono text-zinc-950 dark:text-zinc-50">{app.compatibilityDate}</dd>
                    </div>
                  </>
                )}
              </dl>
            </div>

            {/* Domain Routing & Quick Navigation */}
            <div className="rounded-xl border border-zinc-200 dark:border-zinc-800 bg-white dark:bg-zinc-900/90 divide-y divide-zinc-200/80 dark:divide-zinc-800">
              <div className="px-4 py-3 flex items-center justify-between">
                <h2 className="text-sm font-semibold text-zinc-950 dark:text-zinc-50">
                  Domains, Routing &amp; Deep Actions
                </h2>
                <Button variant="ghost" size="xs" onClick={() => onNavigateTab('domains')}>
                  <Globe className="w-3.5 h-3.5" aria-hidden="true" />
                  <span>Manage Domains</span>
                </Button>
              </div>

              <div className="p-4 space-y-3 text-xs">
                <div>
                  <div className="text-zinc-500 dark:text-zinc-400 mb-1">Live Endpoints</div>
                  {app.routing.candidateUrls.length === 0 ? (
                    <div className="text-zinc-500 dark:text-zinc-400">
                      No custom domain or workers.dev route detected yet.
                    </div>
                  ) : (
                    <ul className="space-y-1.5">
                      {app.routing.candidateUrls.map((c) => (
                        <li key={c.url} className="flex items-center justify-between gap-2">
                          <a
                            href={c.url}
                            target="_blank"
                            rel="noopener noreferrer"
                            className="font-mono text-orange-600 dark:text-orange-400 hover:underline truncate inline-flex items-center gap-1"
                          >
                            <span className="truncate">{c.label}</span>
                            <ExternalLink className="w-3 h-3 shrink-0" aria-hidden="true" />
                          </a>
                          <span className="text-[11px] text-zinc-500 dark:text-zinc-400 shrink-0">
                            {c.sourceType.replace(/_/g, ' ')}
                          </span>
                        </li>
                      ))}
                    </ul>
                  )}
                </div>

                <div className="pt-2 border-t border-zinc-200/80 dark:border-zinc-800 flex flex-wrap gap-2">
                  <Button variant="outline" size="xs" onClick={() => onOpenProjectSection(app.id, 'wrangler')}>
                    <span>Wrangler Config</span>
                  </Button>
                  <Button variant="outline" size="xs" onClick={() => onOpenProjectSection(app.id, 'bindings')}>
                    <Database className="w-3.5 h-3.5" aria-hidden="true" />
                    <span>Configure Vars &amp; Secrets</span>
                  </Button>
                  <Button variant="outline" size="xs" onClick={() => onOpenDeploymentsForProject(app.id)}>
                    <Rocket className="w-3.5 h-3.5" aria-hidden="true" />
                    <span>View Deployments</span>
                  </Button>
                  <Button variant="outline" size="xs" onClick={() => onNavigateTab('cicd')}>
                    <GitBranch className="w-3.5 h-3.5" aria-hidden="true" />
                    <span>Git Triggers</span>
                  </Button>
                  <Button variant="outline" size="xs" onClick={() => onNavigateTab('monitoring')}>
                    <Activity className="w-3.5 h-3.5" aria-hidden="true" />
                    <span>View Logs</span>
                  </Button>
                  <Button variant="outline" size="xs" onClick={() => onNavigateTab('security_center')}>
                    <ShieldAlert className="w-3.5 h-3.5" aria-hidden="true" />
                    <span>Edge Security</span>
                  </Button>
                  {canDeleteApp && (
                    <Button variant="danger" size="xs" onClick={() => setConfirmDeleteOpen(true)}>
                      <span>Remove Application</span>
                    </Button>
                  )}
                </div>
              </div>
            </div>
          </div>

          {/* Retained Installation Provenance & Guided Installation History */}
          {(app.provenance || app.installation || installHistory.length > 0) && (
            <div className="grid grid-cols-1 lg:grid-cols-2 gap-5">
              {app.provenance && (
                <div className="rounded-xl border border-zinc-200 dark:border-zinc-800 bg-white dark:bg-zinc-900/90 divide-y divide-zinc-200/80 dark:divide-zinc-800">
                  <div className="px-4 py-3 flex items-center justify-between">
                    <h2 className="text-sm font-semibold text-zinc-950 dark:text-zinc-50">
                      Installation Source Provenance
                    </h2>
                    <span className="text-[11px] font-mono text-zinc-500 dark:text-zinc-400">
                      {app.provenance.templateSourceType.replace(/_/g, ' ')}
                    </span>
                  </div>
                  <dl className="divide-y divide-zinc-100 dark:divide-zinc-800/80 text-xs">
                    <div className="px-4 py-2.5 flex items-center justify-between gap-4">
                      <dt className="text-zinc-500 dark:text-zinc-400">Template &amp; Version</dt>
                      <dd className="font-medium text-zinc-950 dark:text-zinc-50 text-right">
                        {app.provenance.templateName} v{app.provenance.templateVersionNumber}
                      </dd>
                    </div>
                    {app.provenance.catalogRepoFullName && (
                      <div className="px-4 py-2.5 flex items-center justify-between gap-4">
                        <dt className="text-zinc-500 dark:text-zinc-400">Source Repository</dt>
                        <dd className="font-mono text-zinc-950 dark:text-zinc-50 text-right truncate">
                          {app.provenance.catalogRepoFullName}
                          {app.provenance.catalogSubdirPath ? ` / ${app.provenance.catalogSubdirPath}` : ''}
                        </dd>
                      </div>
                    )}
                    {app.provenance.pinnedCommitSha && (
                      <div className="px-4 py-2.5 flex items-center justify-between gap-4">
                        <dt className="text-zinc-500 dark:text-zinc-400">Pinned Commit</dt>
                        <dd className="font-mono text-zinc-950 dark:text-zinc-50 text-right">
                          {app.provenance.pinnedCommitSha.slice(0, 12)}
                        </dd>
                      </div>
                    )}
                    <div className="px-4 py-2.5 flex items-center justify-between gap-4">
                      <dt className="text-zinc-500 dark:text-zinc-400">Curator Trust</dt>
                      <dd className="text-zinc-950 dark:text-zinc-50 text-right">
                        {app.provenance.curatorSummary || app.provenance.curatorStatus}
                      </dd>
                    </div>
                  </dl>
                </div>
              )}

              {(app.installation || installHistory.length > 0) && (
                <div className="rounded-xl border border-zinc-200 dark:border-zinc-800 bg-white dark:bg-zinc-900/90 divide-y divide-zinc-200/80 dark:divide-zinc-800">
                  <div className="px-4 py-3 flex items-center justify-between gap-2">
                    <h2 className="text-sm font-semibold text-zinc-950 dark:text-zinc-50">
                      Guided Installation History ({installHistory.length || (app.installation ? 1 : 0)})
                    </h2>
                    {app.installation &&
                      onResumeInstallation &&
                      !['installed', 'cancelled'].includes(app.installation.lifecycleStatus) && (
                        <Button
                          variant="outline"
                          size="xs"
                          onClick={() => onResumeInstallation(app.installation!.installationId)}
                        >
                          Resume / Recover
                        </Button>
                      )}
                  </div>
                  <div className="divide-y divide-zinc-100 dark:divide-zinc-800/80 text-xs">
                    {(installHistory.length > 0
                      ? installHistory
                      : app.installation
                        ? [
                            {
                              id: app.installation.installationId,
                              templateName: app.provenance?.templateName || app.name,
                              templateVersionNumber: app.provenance?.templateVersionNumber || 1,
                              lifecycleStatus: app.installation.lifecycleStatus,
                              updatedAt: app.installation.updatedAt,
                              lastErrorMessage: app.installation.lastErrorMessage,
                            },
                          ]
                        : []
                    ).map((item) => (
                      <div key={item.id} className="px-4 py-2.5 flex items-center justify-between gap-3">
                        <div className="min-w-0">
                          <div className="font-medium text-zinc-950 dark:text-zinc-50 truncate">
                            {item.templateName} v{item.templateVersionNumber} ·{' '}
                            <span
                              className={
                                item.lifecycleStatus === 'installed'
                                  ? 'text-emerald-700 dark:text-emerald-300'
                                  : item.lifecycleStatus === 'partially_installed'
                                    ? 'text-amber-700 dark:text-amber-300'
                                    : item.lifecycleStatus === 'failed'
                                      ? 'text-rose-700 dark:text-rose-300'
                                      : 'text-zinc-600 dark:text-zinc-400'
                              }
                            >
                              {item.lifecycleStatus.replace(/_/g, ' ')}
                            </span>
                          </div>
                          {item.lastErrorMessage && (
                            <div className="text-[11px] text-amber-700 dark:text-amber-300 truncate">
                              {item.lastErrorMessage}
                            </div>
                          )}
                        </div>
                        <div className="flex items-center gap-2 shrink-0">
                          <span className="font-mono text-[11px] text-zinc-500 tabular-nums">
                            {formatRelativeTime(item.updatedAt)}
                          </span>
                          {onResumeInstallation && (
                            <Button
                              variant="ghost"
                              size="xs"
                              onClick={() => onResumeInstallation(item.id)}
                            >
                              Inspect
                            </Button>
                          )}
                        </div>
                      </div>
                    ))}
                  </div>
                </div>
              )}
            </div>
          )}
        </div>
      )}

      {/* Tab 1b: Preview Environments & Safe Lifecycle Management */}
      {activeTab === 'previews' && (
        <PreviewEnvironmentsTab
          projectId={app.id}
          projectName={app.name}
          projectSlug={app.slug}
          defaultAccountId={app.cloudflare.primaryAccountId}
          experienceMode={experienceMode}
          userRole={userRole}
          userPermissions={userPermissions}
          onPreviewCountChange={setPreviewCount}
          onRefreshApplication={async () => {
            await loadDetail();
            await onRefreshList();
          }}
        />
      )}

      {/* Tab 1c: Application Template Lineage & Drift Updates */}
      {activeTab === 'template' && (
        <ApplicationTemplatePanel
          app={app}
          experienceMode={experienceMode}
          userRole={userRole}
          userPermissions={userPermissions}
          onRefreshApplication={async () => {
            await loadDetail();
            await onRefreshList();
          }}
        />
      )}

      {/* Tab 2: 8-Pillar Readiness Engine */}
      {activeTab === 'readiness' && (
        <div className="space-y-4">
          <div className="flex flex-wrap items-center justify-between gap-3">
            <div className="text-xs text-zinc-600 dark:text-zinc-400">
              Factual evaluation across configuration, bindings, Cloudflare account access, builds, deployments, routing, security, and health probes (no synthetic scores).
            </div>
            <Button variant="outline" size="xs" onClick={() => loadDetail()}>
              <RefreshCw className="w-3.5 h-3.5" aria-hidden="true" />
              <span>Re-evaluate</span>
            </Button>
          </div>

          <div className="rounded-xl border border-zinc-200 dark:border-zinc-800 bg-white dark:bg-zinc-900/90 divide-y divide-zinc-200/80 dark:divide-zinc-800">
            {readiness.items.map((item) => {
              const st = readinessText(item.status);
              return (
                <div key={item.pillar} className="p-4 flex flex-col sm:flex-row sm:items-center justify-between gap-3">
                  <div className="space-y-1 min-w-0">
                    <div className="flex flex-wrap items-center gap-2">
                      <span className="text-sm font-semibold text-zinc-950 dark:text-zinc-50">
                        {item.label}
                      </span>
                      <span aria-hidden="true" className="text-zinc-300 dark:text-zinc-700">·</span>
                      <span className={`text-xs font-medium inline-flex items-center gap-1 ${st.className}`}>
                        {item.status === 'ready' ? (
                          <CheckCircle2 className="w-3.5 h-3.5" aria-hidden="true" />
                        ) : item.status === 'blocked' ? (
                          <AlertCircle className="w-3.5 h-3.5" aria-hidden="true" />
                        ) : item.status === 'needs_attention' ? (
                          <AlertTriangle className="w-3.5 h-3.5" aria-hidden="true" />
                        ) : (
                          <HelpCircle className="w-3.5 h-3.5" aria-hidden="true" />
                        )}
                        <span>{st.label}</span>
                      </span>
                    </div>
                    <p className="text-xs text-zinc-700 dark:text-zinc-300">{item.summary}</p>
                    <p className="text-[11px] text-zinc-500 dark:text-zinc-400">{item.detail}</p>
                    {item.recoveryGuidance && (
                      <p className="text-xs text-amber-700 dark:text-amber-300 pt-0.5">
                        Next step: {item.recoveryGuidance}
                      </p>
                    )}
                  </div>

                  {item.actionTarget && (
                    <Button
                      variant="outline"
                      size="xs"
                      className="shrink-0"
                      onClick={() => {
                        if (item.actionTarget === 'projects') onOpenProjectSection(app.id, 'wrangler');
                        else if (item.actionTarget === 'deployments') onOpenDeploymentsForProject(app.id);
                        else if (item.actionTarget === 'sites_apps') setActiveTab('health');
                        else onNavigateTab(item.actionTarget as NavTab);
                      }}
                    >
                      <span>{item.actionLabel || 'Open'}</span>
                    </Button>
                  )}
                </div>
              );
            })}
          </div>
        </div>
      )}

      {/* Tab 3: Website Health & Diagnostics */}
      {activeTab === 'health' && (
        <div className="space-y-4">
          <FeedbackBanner
            variant={hBanner.variant}
            title={hBanner.title}
            message={healthSummary.statusExplanation}
          />

          {healthError && (
            <FeedbackBanner
              variant="error"
              title="Health check could not run"
              message={healthError}
              onDismiss={() => setHealthError(null)}
            />
          )}

          {healthSummary.activeIncident && (
            <FeedbackBanner
              variant={healthSummary.activeIncident.severity === 'critical' ? 'error' : 'warning'}
              title={`Active Incident (${healthSummary.activeIncident.status}): ${healthSummary.activeIncident.title}`}
              message={healthSummary.activeIncident.summary}
              action={
                <div className="flex flex-wrap items-center gap-1.5">
                  <Button variant="outline" size="xs" onClick={() => setDoctorOpen(true)}>
                    Diagnose
                  </Button>
                  {canCheckHealth && healthSummary.activeIncident.status === 'open' && (
                    <Button
                      variant="outline"
                      size="xs"
                      loading={incidentBusy}
                      onClick={() => handleIncidentTransition(healthSummary.activeIncident!.id, 'acknowledged')}
                    >
                      Acknowledge
                    </Button>
                  )}
                  {canCheckHealth && healthSummary.activeIncident.status !== 'resolved' && (
                    <Button
                      variant="primary"
                      size="xs"
                      loading={incidentBusy}
                      onClick={() => handleIncidentTransition(healthSummary.activeIncident!.id, 'resolved')}
                    >
                      Resolve
                    </Button>
                  )}
                </div>
              }
            />
          )}

          {/* On-demand Health Probe Controls */}
          <Card variant="neutral" padding="md">
            <div className="space-y-4">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div>
                  <h2 className="text-sm font-semibold text-zinc-950 dark:text-zinc-50">
                    Run Website Availability Check
                  </h2>
                  <p className="text-xs text-zinc-500 dark:text-zinc-400">
                    SSRF-validated probe with DNS, redirect hop revalidation, bounded response check, and TLS certificate inspection.
                  </p>
                </div>
                <div className="flex flex-wrap items-center gap-2">
                  <Button variant="outline" size="sm" onClick={() => setDoctorOpen(true)}>
                    <Stethoscope className="w-3.5 h-3.5" aria-hidden="true" />
                    <span>Open Error Doctor</span>
                  </Button>
                  <Button
                    variant="primary"
                    size="sm"
                    loading={checkingHealth}
                    disabled={!canCheckHealth}
                    onClick={handleRunHealthCheck}
                  >
                    <Activity className="w-3.5 h-3.5" aria-hidden="true" />
                    <span>Run Check Now</span>
                  </Button>
                </div>
              </div>

              <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
                <div>
                  <label
                    htmlFor="health-candidate-select"
                    className="block text-[11px] font-medium text-zinc-600 dark:text-zinc-400 mb-1"
                  >
                    Detected App URL
                  </label>
                  <Select
                    id="health-candidate-select"
                    value={selectedUrl}
                    onChange={(e) => setSelectedUrl(e.target.value)}
                  >
                    {healthSummary.candidateUrls.length === 0 ? (
                      <option value="">No deployed URL detected</option>
                    ) : (
                      healthSummary.candidateUrls.map((c) => (
                        <option key={c.url} value={c.url}>
                          {c.label}
                        </option>
                      ))
                    )}
                  </Select>
                </div>

                <div>
                  <label
                    htmlFor="health-custom-url"
                    className="block text-[11px] font-medium text-zinc-600 dark:text-zinc-400 mb-1"
                  >
                    Or Override Public HTTPS URL
                  </label>
                  <Input
                    id="health-custom-url"
                    value={customUrl}
                    onChange={(e) => setCustomUrl(e.target.value)}
                    placeholder="https://example.workers.dev/"
                  />
                </div>
              </div>

              {/* Scheduled Monitoring Inline Policy */}
              <div className="pt-3 border-t border-zinc-200 dark:border-zinc-800 space-y-3">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <div>
                    <div className="text-xs font-semibold text-zinc-950 dark:text-zinc-50">
                      Scheduled Monitoring &amp; Incident Policy
                    </div>
                    <div className="text-[11px] text-zinc-500 dark:text-zinc-400">
                      Automatically probe this app on a bounded schedule and open deduplicated incidents after consecutive failures.
                    </div>
                  </div>
                  {canCheckHealth && (
                    <Button
                      variant="outline"
                      size="xs"
                      loading={savingMonitor}
                      onClick={handleSaveScheduledMonitor}
                    >
                      Save Monitoring Policy
                    </Button>
                  )}
                </div>

                <div className="grid grid-cols-1 sm:grid-cols-4 gap-3 text-xs items-end">
                  <label className="inline-flex items-center gap-2 cursor-pointer pb-2">
                    <input
                      type="checkbox"
                      checked={monitorEnabled}
                      disabled={!canCheckHealth}
                      onChange={(e) => setMonitorEnabled(e.target.checked)}
                      className="accent-orange-600"
                    />
                    <span className="font-medium text-zinc-800 dark:text-zinc-200">Enable scheduled checks</span>
                  </label>

                  <div>
                    <label
                      htmlFor="monitor-interval-select"
                      className="block text-[11px] font-medium text-zinc-600 dark:text-zinc-400 mb-1"
                    >
                      Interval
                    </label>
                    <Select
                      id="monitor-interval-select"
                      compact
                      disabled={!canCheckHealth}
                      value={monitorInterval}
                      onChange={(e) => setMonitorInterval(Number(e.target.value))}
                    >
                      <option value={60}>Every 1 min (60s)</option>
                      <option value={300}>Every 5 min (300s)</option>
                      <option value={900}>Every 15 min (900s)</option>
                      <option value={1800}>Every 30 min (1800s)</option>
                      <option value={3600}>Every 1 hr (3600s)</option>
                    </Select>
                  </div>

                  <div>
                    <label
                      htmlFor="monitor-threshold-input"
                      className="block text-[11px] font-medium text-zinc-600 dark:text-zinc-400 mb-1"
                    >
                      Failure Threshold
                    </label>
                    <Input
                      id="monitor-threshold-input"
                      compact
                      type="number"
                      min={1}
                      max={10}
                      disabled={!canCheckHealth}
                      value={monitorThreshold}
                      onChange={(e) => setMonitorThreshold(Number(e.target.value))}
                    />
                  </div>

                  <div>
                    <label
                      htmlFor="monitor-notify-email"
                      className="block text-[11px] font-medium text-zinc-600 dark:text-zinc-400 mb-1"
                    >
                      Alert Email (Optional)
                    </label>
                    <Input
                      id="monitor-notify-email"
                      compact
                      type="email"
                      disabled={!canCheckHealth}
                      value={monitorNotifyEmail}
                      onChange={(e) => setMonitorNotifyEmail(e.target.value)}
                      placeholder="oncall@example.com"
                    />
                  </div>
                </div>

                {healthSummary.monitoringConfig && (
                  <div className="flex flex-wrap gap-x-4 gap-y-1 text-[11px] text-zinc-500 dark:text-zinc-400 pt-1">
                    <span>
                      Expected HTTP {healthSummary.monitoringConfig.expectedStatusMin}–
                      {healthSummary.monitoringConfig.expectedStatusMax}
                    </span>
                    {healthSummary.monitoringConfig.expectedBodySubstring && (
                      <span className="font-mono">
                        · Body includes &quot;{healthSummary.monitoringConfig.expectedBodySubstring}&quot;
                      </span>
                    )}
                    <span>· Consecutive failures: {healthSummary.monitoringConfig.consecutiveFailures}</span>
                    {healthSummary.monitoringConfig.lastFailureAt && (
                      <span>· Last failure {formatRelativeTime(healthSummary.monitoringConfig.lastFailureAt)}</span>
                    )}
                    {healthSummary.monitoringConfig.lastRecoveredAt && (
                      <span>· Last recovered {formatRelativeTime(healthSummary.monitoringConfig.lastRecoveredAt)}</span>
                    )}
                  </div>
                )}
              </div>
            </div>
          </Card>

          {/* Latest Probe Signals */}
          {healthSummary.latestCheck && (
            <div className="grid grid-cols-2 md:grid-cols-3 lg:grid-cols-6 gap-3">
              <MetricCard
                label="HTTP Status"
                value={healthSummary.latestCheck.httpStatus ?? '—'}
                variant={healthSummary.latestCheck.checkStatus === 'succeeded' ? 'emerald' : 'rose'}
              />
              <MetricCard
                label="Response Time"
                value={
                  healthSummary.latestCheck.responseTimeMs != null
                    ? `${healthSummary.latestCheck.responseTimeMs} ms`
                    : '—'
                }
                hint={healthSummary.latestCheck.degradedReason || undefined}
              />
              <MetricCard
                label="SSL / TLS"
                value={healthSummary.latestCheck.sslStatus || 'Unverified'}
                hint={
                  healthSummary.latestCheck.tlsExpiresAt
                    ? `Expires ${healthSummary.latestCheck.tlsExpiresAt.slice(0, 10)}`
                    : undefined
                }
              />
              <MetricCard label="DNS Readiness" value={healthSummary.latestCheck.dnsStatus || 'Unverified'} />
              <MetricCard label="Route Status" value={healthSummary.latestCheck.routeStatus || 'Unverified'} />
              <MetricCard
                label="Last Succeeded"
                value={
                  healthSummary.lastSuccessfulCheck
                    ? formatRelativeTime(healthSummary.lastSuccessfulCheck.checkedAt)
                    : 'Never'
                }
              />
            </div>
          )}

          {/* Check History Table */}
          <div className="rounded-xl border border-zinc-200 dark:border-zinc-800 bg-white dark:bg-zinc-900/90 overflow-hidden">
            <div className="px-4 py-3 border-b border-zinc-200 dark:border-zinc-800 flex items-center justify-between">
              <h3 className="text-sm font-semibold text-zinc-950 dark:text-zinc-50">
                Check History ({healthSummary.history.length})
              </h3>
              {healthSummary.recentFailures.length > 0 && (
                <span className="text-xs font-medium text-rose-700 dark:text-rose-300">
                  {healthSummary.recentFailures.length} recent failure(s)
                </span>
              )}
            </div>

            {healthSummary.history.length === 0 ? (
              <EmptyState
                icon={Activity}
                title="No health checks recorded"
                description="Run a health check above once your application has a deployed workers.dev or custom domain URL."
              />
            ) : (
              <div className="overflow-x-auto">
                <table className="w-full text-left border-collapse text-xs">
                  <thead>
                    <tr className="border-b border-zinc-200 dark:border-zinc-800 bg-zinc-50/70 dark:bg-zinc-950/60 text-zinc-500 dark:text-zinc-400">
                      <th className="py-2.5 px-4">Outcome</th>
                      <th className="py-2.5 px-4">Endpoint</th>
                      <th className="py-2.5 px-4">HTTP</th>
                      <th className="py-2.5 px-4">Latency</th>
                      <th className="py-2.5 px-4">DNS / SSL / Route</th>
                      <th className="py-2.5 px-4 text-right">Checked</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-zinc-100 dark:divide-zinc-800/80">
                    {healthSummary.history.map((hc) => (
                      <tr key={hc.id}>
                        <td className="py-2.5 px-4 font-medium whitespace-nowrap">
                          <span
                            className={
                              hc.checkStatus === 'succeeded'
                                ? 'text-emerald-700 dark:text-emerald-300'
                                : hc.checkStatus === 'failed'
                                  ? 'text-rose-700 dark:text-rose-300'
                                  : 'text-amber-700 dark:text-amber-300'
                            }
                          >
                            {hc.checkStatus === 'succeeded'
                              ? 'Succeeded'
                              : hc.checkStatus === 'failed'
                                ? 'Failed'
                                : 'Unavailable'}
                          </span>
                        </td>
                        <td className="py-2.5 px-4 font-mono max-w-[260px] truncate">
                          <div>{hc.targetUrl}</div>
                          {hc.errorMessage && (
                            <div className="text-[11px] text-rose-600 dark:text-rose-400 truncate">
                              {hc.errorMessage}
                            </div>
                          )}
                        </td>
                        <td className="py-2.5 px-4 font-mono tabular-nums">
                          {hc.httpStatus ?? '—'}
                        </td>
                        <td className="py-2.5 px-4 font-mono tabular-nums">
                          {hc.responseTimeMs != null ? `${hc.responseTimeMs}ms` : '—'}
                        </td>
                        <td className="py-2.5 px-4 text-zinc-600 dark:text-zinc-400 whitespace-nowrap">
                          {hc.dnsStatus || '—'} / {hc.sslStatus || '—'} / {hc.routeStatus || '—'}
                        </td>
                        <td className="py-2.5 px-4 text-right font-mono tabular-nums text-zinc-500 dark:text-zinc-400 whitespace-nowrap">
                          {formatDateTime(hc.checkedAt)}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </div>
        </div>
      )}

      {/* Tab 4: Unified Activity Timeline */}
      {activeTab === 'activity' && (
        <div className="space-y-4">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="flex flex-wrap items-center gap-1 p-1 rounded-lg bg-zinc-100 dark:bg-zinc-900 border border-zinc-200 dark:border-zinc-800">
              {(
                [
                  { id: 'all', label: 'All' },
                  { id: 'deployment', label: 'Deployments' },
                  { id: 'resources', label: 'Resources' },
                  { id: 'build', label: 'Builds' },
                  { id: 'git', label: 'Git' },
                  { id: 'domain', label: 'Domains' },
                  { id: 'health', label: 'Health' },
                  { id: 'configuration', label: 'Config' },
                ] as const
              ).map((cat) => (
                <button
                  key={cat.id}
                  type="button"
                  onClick={() => setActivityFilter(cat.id)}
                  className={`px-2.5 py-1 rounded-md text-xs font-medium transition-colors whitespace-nowrap ${
                    activityFilter === cat.id
                      ? 'bg-white dark:bg-zinc-800 text-zinc-950 dark:text-zinc-50 shadow-xs'
                      : 'text-zinc-600 dark:text-zinc-400 hover:text-zinc-950 dark:hover:text-zinc-100'
                  }`}
                >
                  {cat.label}
                </button>
              ))}
            </div>

            <span className="text-[11px] text-zinc-500 dark:text-zinc-400">
              {auditIncluded
                ? 'Includes workspace audit log entries'
                : 'Audit log entries withheld (requires audit.read permission)'}
            </span>
          </div>

          <div className="rounded-xl border border-zinc-200 dark:border-zinc-800 bg-white dark:bg-zinc-900/90 divide-y divide-zinc-200/80 dark:divide-zinc-800">
            {filteredActivity.length === 0 ? (
              <EmptyState
                icon={Clock}
                title="No activity recorded yet"
                description="Deployments, resource provisioning, domain mappings, health checks, and configuration updates for this app appear here."
              />
            ) : (
              filteredActivity.map((ev) => (
                <div key={ev.id} className="px-4 py-3 flex flex-col sm:flex-row sm:items-center justify-between gap-2 text-xs">
                  <div className="space-y-0.5 min-w-0">
                    <div className="flex flex-wrap items-center gap-2">
                      <span className="font-semibold text-zinc-950 dark:text-zinc-50">{ev.title}</span>
                      <span aria-hidden="true" className="text-zinc-300 dark:text-zinc-700">·</span>
                      <span
                        className={
                          ev.status === 'success'
                            ? 'text-emerald-700 dark:text-emerald-300 font-medium'
                            : ev.status === 'error'
                              ? 'text-rose-700 dark:text-rose-300 font-medium'
                              : ev.status === 'warning'
                                ? 'text-amber-700 dark:text-amber-300 font-medium'
                                : 'text-zinc-500 dark:text-zinc-400'
                        }
                      >
                        {ev.category}
                      </span>
                      {ev.actorName && (
                        <>
                          <span aria-hidden="true" className="text-zinc-300 dark:text-zinc-700">·</span>
                          <span className="text-zinc-500 dark:text-zinc-400">{ev.actorName}</span>
                        </>
                      )}
                    </div>
                    <p className="text-zinc-600 dark:text-zinc-400">{ev.summary}</p>
                  </div>
                  <div className="font-mono tabular-nums text-[11px] text-zinc-500 dark:text-zinc-400 shrink-0">
                    {formatDateTime(ev.timestamp)}
                  </div>
                </div>
              ))
            )}
          </div>
        </div>
      )}

      <ConfirmDialog
        open={confirmDeployOpen}
        onClose={() => setConfirmDeployOpen(false)}
        onConfirm={handleConfirmRedeploy}
        busy={deploying}
        variant="primary"
        title={`Deploy ${app.name}?`}
        message={`This triggers a production deployment of "${app.name}" using your configured Cloudflare account and approves any pending project bindings.`}
        detail={`Script: ${app.cloudflare.primaryScriptName} · Account: ${app.cloudflare.primaryAccountName || 'Connected default'}`}
        confirmLabel="Confirm & Deploy"
      />

      <ConfirmDialog
        open={confirmDeleteOpen}
        onClose={() => setConfirmDeleteOpen(false)}
        onConfirm={handleConfirmDeleteApp}
        busy={deletingApp}
        variant="danger"
        title={`Remove ${app.name}?`}
        message={`Delete ClareOS project "${app.name}" (${app.slug}) and its stored bindings?`}
        detail="Remote Cloudflare Workers and shared D1/KV/R2 resources are not automatically destroyed."
        confirmLabel="Remove Application"
      />

      <ErrorDoctorDrawer
        open={doctorOpen}
        onClose={() => setDoctorOpen(false)}
        projectId={app.id}
        incidentId={healthSummary.activeIncident?.id || null}
        canUseAi={canUseAi}
        onNavigateTab={onNavigateTab}
      />
    </div>
  );
}

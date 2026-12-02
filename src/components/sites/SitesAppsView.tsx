import { useCallback, useEffect, useMemo, useState } from 'react';
import {
  Activity,
  AlertCircle,
  AlertTriangle,
  CheckCircle2,
  Clock,
  Cloud,
  Compass,
  Database,
  ExternalLink,
  GitBranch,
  Globe,
  Hammer,
  HelpCircle,
  Layers,
  Loader2,
  PauseCircle,
  Plus,
  RefreshCw,
  Rocket,
  Search,
  Settings,
  Sparkles,
  Trash2,
  Wrench,
} from 'lucide-react';
import { apiFetch, formatRelativeTime } from '../../lib/api';
import type { ExperienceMode } from '../../lib/preferences';
import type {
  ApplicationInstallationRecord,
  ApplicationTemplateRecord,
  CloudflareAccount,
  MonitoringState,
  PermissionKey,
  ReadinessStatus,
  Role,
  SiteAppOnboardingRecord,
  SiteAppSummary,
  SitesAppsListResponse,
  UnlinkedWorkerSummary,
  WebsiteHealthStatus,
  WorkerProject,
} from '../../types/api';
import { DocHelpButton } from '../DocsView';
import type { NavTab } from '../layout/navigation';
import type { MonitoringTab } from '../monitoring/MonitoringView';
import { Button } from '../ui/Button';
import { Card, MetricCard } from '../ui/Card';
import { ConfirmDialog } from '../ui/ConfirmDialog';
import { EmptyState } from '../ui/EmptyState';
import { FeedbackBanner } from '../ui/FeedbackBanner';
import { Input } from '../ui/FormControls';
import { PageHeader } from '../ui/PageHeader';
import { Tabs } from '../ui/Tabs';
import { useToast } from '../ui/ToastProvider';
import { ApplicationDetailPanel } from './ApplicationDetailPanel';
import { ApplicationOnboardingWizard } from './ApplicationOnboardingWizard';
import { DeployableCatalogPanel } from './DeployableCatalogPanel';
import { GuidedInstallWizardModal } from './GuidedInstallWizardModal';
import { TemplateApplyWizardModal } from './TemplateApplyWizardModal';
import { TemplatesLibraryPanel } from './TemplatesLibraryPanel';

interface SitesAppsViewProps {
  accounts: CloudflareAccount[];
  projects: WorkerProject[];
  userRole: Role;
  userPermissions?: PermissionKey[];
  isCatalogCurator?: boolean;
  experienceMode: ExperienceMode;
  preselectedProjectId?: string | null;
  onChangeExperienceMode: (mode: ExperienceMode) => void;
  onRefreshWorkspace: () => Promise<void>;
  onNavigateTab: (tab: NavTab) => void;
  onOpenMonitoring?: (tab: MonitoringTab, scriptName?: string | null) => void;
  onOpenProjectSection: (projectId: string, section: 'code' | 'wrangler' | 'bindings' | 'builds' | 'settings') => void;
  onOpenDeploymentsForProject: (projectId: string) => void;
  onOpenDoc?: (docPath: string, anchor?: string | null) => void;
}

type StatusFilter = 'all' | 'ready' | 'attention' | 'not_checked' | 'paused';

function readinessDisplay(status: ReadinessStatus): {
  label: string;
  textClass: string;
  Icon: typeof CheckCircle2;
} {
  switch (status) {
    case 'ready':
      return {
        label: 'Ready',
        textClass: 'text-emerald-700 dark:text-emerald-300',
        Icon: CheckCircle2,
      };
    case 'needs_attention':
      return {
        label: 'Needs attention',
        textClass: 'text-amber-700 dark:text-amber-300',
        Icon: AlertTriangle,
      };
    case 'blocked':
      return {
        label: 'Blocked',
        textClass: 'text-rose-700 dark:text-rose-300',
        Icon: AlertCircle,
      };
    case 'not_configured':
      return {
        label: 'Not configured',
        textClass: 'text-zinc-600 dark:text-zinc-400',
        Icon: Clock,
      };
    case 'verification_unavailable':
      return {
        label: 'Verification unavailable',
        textClass: 'text-zinc-600 dark:text-zinc-400',
        Icon: HelpCircle,
      };
  }
}

function healthDisplay(
  status: WebsiteHealthStatus,
  monitoringState?: MonitoringState
): {
  label: string;
  textClass: string;
  Icon: typeof CheckCircle2;
} {
  if (monitoringState === 'degraded') {
    return {
      label: 'Degraded',
      textClass: 'text-amber-700 dark:text-amber-300',
      Icon: AlertTriangle,
    };
  }
  if (monitoringState === 'not_configured') {
    return {
      label: 'Not configured',
      textClass: 'text-zinc-500 dark:text-zinc-400',
      Icon: HelpCircle,
    };
  }
  if (monitoringState === 'not_yet_checked') {
    return {
      label: 'Not yet checked',
      textClass: 'text-zinc-600 dark:text-zinc-400',
      Icon: Clock,
    };
  }
  switch (status) {
    case 'succeeded':
      return {
        label: 'Healthy',
        textClass: 'text-emerald-700 dark:text-emerald-300',
        Icon: CheckCircle2,
      };
    case 'failed':
      return {
        label: 'Failed',
        textClass: 'text-rose-700 dark:text-rose-300',
        Icon: AlertCircle,
      };
    case 'unavailable':
      return {
        label: 'Probe unavailable',
        textClass: 'text-amber-700 dark:text-amber-300',
        Icon: AlertTriangle,
      };
    default:
      return {
        label: 'Not run yet',
        textClass: 'text-zinc-600 dark:text-zinc-400',
        Icon: HelpCircle,
      };
  }
}

function routingLabel(status: SiteAppSummary['routing']['status']): string {
  switch (status) {
    case 'active_custom_domain':
      return 'Custom domain active';
    case 'workers_dev_only':
      return 'workers.dev URL';
    case 'pending_dns':
      return 'DNS verification pending';
    case 'error':
      return 'Routing error';
    default:
      return 'Not configured';
  }
}

export function SitesAppsView({
  accounts,
  projects,
  userRole,
  userPermissions,
  isCatalogCurator = false,
  experienceMode,
  preselectedProjectId = null,
  onChangeExperienceMode,
  onRefreshWorkspace,
  onNavigateTab,
  onOpenMonitoring,
  onOpenProjectSection,
  onOpenDeploymentsForProject,
  onOpenDoc,
}: SitesAppsViewProps) {
  const toast = useToast();
  const [data, setData] = useState<SitesAppsListResponse | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  const [selectedProjectId, setSelectedProjectId] = useState<string | null>(preselectedProjectId);
  const [search, setSearch] = useState('');
  const [statusFilter, setStatusFilter] = useState<StatusFilter>('all');

  useEffect(() => {
    if (preselectedProjectId) {
      setSelectedProjectId(preselectedProjectId);
    }
  }, [preselectedProjectId]);

  const [wizardOpen, setWizardOpen] = useState(false);
  const [wizardInitialProjectId, setWizardInitialProjectId] = useState<string | null>(null);
  const [wizardInitialDraft, setWizardInitialDraft] = useState<SiteAppOnboardingRecord | null>(null);

  const [checkingHealthId, setCheckingHealthId] = useState<string | null>(null);
  const [connectingWorkerId, setConnectingWorkerId] = useState<string | null>(null);

  const [confirmRedeployApp, setConfirmRedeployApp] = useState<SiteAppSummary | null>(null);
  const [deployingAppId, setDeployingAppId] = useState<string | null>(null);

  const [confirmDiscardDraft, setConfirmDiscardDraft] = useState<SiteAppOnboardingRecord | null>(null);
  const [discardingDraft, setDiscardingDraft] = useState(false);

  const [activeSection, setActiveSection] = useState<'apps' | 'templates' | 'catalog'>('apps');
  const [applyTemplateTarget, setApplyTemplateTarget] = useState<{
    template: ApplicationTemplateRecord;
    versionId?: string | null;
  } | null>(null);
  const [guidedInstallTarget, setGuidedInstallTarget] = useState<{
    template?: ApplicationTemplateRecord | null;
    versionId?: string | null;
    installationId?: string | null;
  } | null>(null);
  const [installations, setInstallations] = useState<ApplicationInstallationRecord[]>([]);
  const [busyInstallId, setBusyInstallId] = useState<string | null>(null);

  const canCreateOrEdit = userPermissions
    ? userPermissions.includes('projects.write')
    : userRole !== 'viewer';
  const canDeploy = userPermissions ? userPermissions.includes('workers.deploy') : userRole !== 'viewer';
  const canCheckHealth = userPermissions ? userPermissions.includes('monitoring.write') : userRole !== 'viewer';

  const loadSitesApps = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const [res, instRes] = await Promise.all([
        apiFetch<SitesAppsListResponse>('/api/sites-apps'),
        apiFetch<{ installations: ApplicationInstallationRecord[] }>('/api/installations').catch(() => ({
          installations: [] as ApplicationInstallationRecord[],
        })),
      ]);
      setData(res);
      setInstallations(Array.isArray(instRes?.installations) ? instRes.installations : []);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to load Sites & Apps overview.');
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    loadSitesApps();
  }, [loadSitesApps]);

  const handleRefreshAll = useCallback(async () => {
    await Promise.all([loadSitesApps(), onRefreshWorkspace().catch(() => {})]);
  }, [loadSitesApps, onRefreshWorkspace]);

  const openNewWizard = () => {
    setWizardInitialProjectId(null);
    setWizardInitialDraft(null);
    setWizardOpen(true);
  };

  const openWizardForProject = (projectId: string) => {
    setWizardInitialDraft(null);
    setWizardInitialProjectId(projectId);
    setWizardOpen(true);
  };

  const openWizardForDraft = (draft: SiteAppOnboardingRecord) => {
    setWizardInitialProjectId(draft.projectId);
    setWizardInitialDraft(draft);
    setWizardOpen(true);
  };

  const handleRunHealthCheck = async (app: SiteAppSummary) => {
    const targetUrl = app.health.targetUrl || app.routing.primaryUrl || app.routing.candidateUrls[0]?.url;
    if (!targetUrl) {
      setSelectedProjectId(app.id);
      toast.info(`Select or enter a target URL inside ${app.name} to run a health check.`);
      return;
    }
    setCheckingHealthId(app.id);
    try {
      await apiFetch(`/api/sites-apps/${app.id}/health-check`, {
        method: 'POST',
        body: JSON.stringify({ targetUrl }),
      });
      await loadSitesApps();
      toast.success(`Health check completed for ${app.name}.`);
    } catch (err) {
      toast.error(err instanceof Error ? err.message : 'Health check could not be completed.');
    } finally {
      setCheckingHealthId(null);
    }
  };

  const handleConfirmedRedeploy = async () => {
    if (!confirmRedeployApp) return;
    const targetAccountId = confirmRedeployApp.cloudflare.primaryAccountId;
    if (!targetAccountId) {
      setConfirmRedeployApp(null);
      openWizardForProject(confirmRedeployApp.id);
      toast.info('Select a Cloudflare account before deploying this application.');
      return;
    }
    setDeployingAppId(confirmRedeployApp.id);
    try {
      await apiFetch('/api/deployments/one-click', {
        method: 'POST',
        body: JSON.stringify({
          projectId: confirmRedeployApp.id,
          environmentName: confirmRedeployApp.deployment.environmentName || 'production',
          mode: 'single',
          targetAccountIds: [targetAccountId],
          approvePendingBindings: false,
          commitMessage: 'Deploy triggered from Sites & Apps workspace',
        }),
      });
      toast.success(`Deployment started for ${confirmRedeployApp.name}.`);
      setConfirmRedeployApp(null);
      await handleRefreshAll();
    } catch (err) {
      toast.error(err instanceof Error ? err.message : 'Deployment could not be started.');
    } finally {
      setDeployingAppId(null);
    }
  };

  const handleConnectWorker = async (worker: UnlinkedWorkerSummary) => {
    setConnectingWorkerId(worker.inventoryId);
    try {
      const res = await apiFetch<{ project: { id: string; name: string } }>('/api/sites-apps/connect-worker', {
        method: 'POST',
        body: JSON.stringify({ inventoryId: worker.inventoryId }),
      });
      toast.success(`Connected ${worker.scriptName} to Sites & Apps.`);
      await handleRefreshAll();
      openWizardForProject(res.project.id);
    } catch (err) {
      toast.error(err instanceof Error ? err.message : 'Unable to connect synced Worker.');
    } finally {
      setConnectingWorkerId(null);
    }
  };

  const handleDiscardDraft = async () => {
    if (!confirmDiscardDraft) return;
    setDiscardingDraft(true);
    try {
      await apiFetch(`/api/sites-apps/onboarding/states/${confirmDiscardDraft.id}`, {
        method: 'DELETE',
      });
      toast.success('Onboarding draft removed.');
      setConfirmDiscardDraft(null);
      await loadSitesApps();
    } catch (err) {
      toast.error(err instanceof Error ? err.message : 'Unable to remove onboarding draft.');
    } finally {
      setDiscardingDraft(false);
    }
  };

  const handleCancelInstallation = async (installationId: string) => {
    setBusyInstallId(installationId);
    try {
      await apiFetch(`/api/installations/${encodeURIComponent(installationId)}/cancel`, {
        method: 'POST',
        body: JSON.stringify({ reason: 'Cancelled from Sites & Apps workspace' }),
      });
      toast.info('Guided installation cancelled.');
      await loadSitesApps();
    } catch (err) {
      toast.error(err instanceof Error ? err.message : 'Unable to cancel guided installation.');
    } finally {
      setBusyInstallId(null);
    }
  };

  const activeGuidedInstallations = useMemo(
    () =>
      installations.filter(
        (i) => i.lifecycleStatus !== 'installed' && i.lifecycleStatus !== 'cancelled'
      ),
    [installations]
  );

  const activeDrafts = useMemo(
    () => (data?.onboardingDrafts || []).filter((d) => d.status !== 'completed'),
    [data]
  );

  const filteredApps = useMemo(() => {
    const apps = data?.apps || [];
    const q = search.trim().toLowerCase();
    return apps.filter((app) => {
      if (statusFilter === 'ready' && app.readinessSummary.overallStatus !== 'ready') return false;
      if (
        statusFilter === 'attention' &&
        app.readinessSummary.overallStatus !== 'needs_attention' &&
        app.readinessSummary.overallStatus !== 'blocked' &&
        app.health.status !== 'failed'
      ) {
        return false;
      }
      if (statusFilter === 'not_checked' && app.health.status !== 'not_run') return false;
      if (statusFilter === 'paused' && app.onboarding.status !== 'paused' && app.onboarding.status !== 'in_progress') {
        return false;
      }
      if (!q) return true;
      return (
        app.name.toLowerCase().includes(q) ||
        app.slug.toLowerCase().includes(q) ||
        (app.git.repoFullName || '').toLowerCase().includes(q) ||
        (app.cloudflare.primaryAccountName || '').toLowerCase().includes(q) ||
        app.cloudflare.primaryScriptName.toLowerCase().includes(q) ||
        (app.routing.primaryUrl || '').toLowerCase().includes(q)
      );
    });
  }, [data, search, statusFilter]);

  return (
    <div className="space-y-5">
      {selectedProjectId ? (
        <ApplicationDetailPanel
          projectId={selectedProjectId}
          experienceMode={experienceMode}
          userRole={userRole}
          userPermissions={userPermissions}
          onBack={() => setSelectedProjectId(null)}
          onStartOnboarding={(projId) => openWizardForProject(projId)}
          onResumeInstallation={(instId) => setGuidedInstallTarget({ installationId: instId })}
          onNavigateTab={onNavigateTab}
          onOpenMonitoring={onOpenMonitoring}
          onOpenProjectSection={onOpenProjectSection}
          onOpenDeploymentsForProject={onOpenDeploymentsForProject}
          onRefreshList={handleRefreshAll}
        />
      ) : (
        <>
          <PageHeader
            eyebrow="Unified Application Lifecycle"
            title="Sites & Apps"
            description="Create, configure, validate readiness, inspect live endpoint health, and deploy Workers from one central workspace."
            actions={
              <div className="flex flex-wrap items-center gap-2">
                <div
                  role="group"
                  aria-label="Workspace mode"
                  className="inline-flex items-center rounded-lg border border-zinc-200 dark:border-zinc-800 bg-zinc-50 dark:bg-zinc-900 p-0.5"
                >
                  <button
                    type="button"
                    onClick={() => onChangeExperienceMode('guided')}
                    className={`px-2.5 py-1 rounded-md text-xs font-medium transition-colors ${
                      experienceMode === 'guided'
                        ? 'bg-white dark:bg-zinc-800 text-zinc-950 dark:text-zinc-50 shadow-xs'
                        : 'text-zinc-600 dark:text-zinc-400 hover:text-zinc-900 dark:hover:text-zinc-100'
                    }`}
                  >
                    Guided
                  </button>
                  <button
                    type="button"
                    onClick={() => onChangeExperienceMode('developer')}
                    className={`px-2.5 py-1 rounded-md text-xs font-medium transition-colors ${
                      experienceMode === 'developer'
                        ? 'bg-white dark:bg-zinc-800 text-zinc-950 dark:text-zinc-50 shadow-xs'
                        : 'text-zinc-600 dark:text-zinc-400 hover:text-zinc-900 dark:hover:text-zinc-100'
                    }`}
                  >
                    Developer
                  </button>
                </div>

                {onOpenDoc && (
                  <DocHelpButton
                    label="Docs"
                    onClick={() => onOpenDoc('user-guide/projects.md')}
                  />
                )}

                <Button
                  variant="outline"
                  size="sm"
                  onClick={handleRefreshAll}
                  disabled={loading}
                >
                  <RefreshCw className={`w-3.5 h-3.5 ${loading ? 'animate-spin' : ''}`} aria-hidden="true" />
                  Refresh
                </Button>

                {canCreateOrEdit && (
                  <>
                    <Button variant="outline" size="sm" onClick={() => setActiveSection('templates')}>
                      <Sparkles className="w-3.5 h-3.5" aria-hidden="true" />
                      Install from Template
                    </Button>
                    <Button variant="primary" size="sm" onClick={openNewWizard}>
                      <Plus className="w-3.5 h-3.5" aria-hidden="true" />
                      New App Wizard
                    </Button>
                  </>
                )}
              </div>
            }
          />

          <Tabs
            activeTab={activeSection}
            onChange={setActiveSection}
            ariaLabel="Sites & Apps workspace sections"
            tabs={[
              {
                id: 'apps',
                label: 'Applications',
                icon: Globe,
                ...(data ? { badge: data.apps.length } : {}),
              },
              {
                id: 'templates',
                label: 'Templates & Blueprints',
                icon: Layers,
              },
              {
                id: 'catalog',
                label: 'Deployable Catalog',
                icon: Database,
              },
            ]}
          />

          {activeSection === 'templates' ? (
            <TemplatesLibraryPanel
              accounts={accounts}
              apps={data?.apps || []}
              experienceMode={experienceMode}
              userRole={userRole}
              userPermissions={userPermissions}
              onStartApplyTemplate={(tpl, versionId) => setApplyTemplateTarget({ template: tpl, versionId })}
              onStartGuidedInstall={(tpl, versionId) =>
                setGuidedInstallTarget({ template: tpl, versionId })
              }
              onRefreshWorkspace={handleRefreshAll}
            />
          ) : activeSection === 'catalog' ? (
            <DeployableCatalogPanel
              userRole={userRole}
              userPermissions={userPermissions}
              isCatalogCurator={Boolean(isCatalogCurator)}
            />
          ) : (
            <>

          {error && (
            <FeedbackBanner
              variant="error"
              title="Unable to load Sites & Apps"
              message={error}
              action={
                <Button variant="outline" size="xs" onClick={loadSitesApps}>
                  Retry
                </Button>
              }
            />
          )}

          {/* Factual KPI Summary */}
          <div className="grid grid-cols-2 lg:grid-cols-4 gap-3 sm:gap-4">
            <MetricCard
              label="Total Applications"
              value={data ? data.summary.totalApps : '—'}
              hint="Managed Worker applications"
            />
            <MetricCard
              label="Deployed"
              value={data ? data.summary.deployedApps : '—'}
              hint="At least one succeeded deployment"
            />
            <MetricCard
              label="Need Attention"
              value={data ? data.summary.attentionApps : '—'}
              hint="Blocked or failing readiness checks"
              variant={data && data.summary.attentionApps > 0 ? 'amber' : undefined}
            />
            <MetricCard
              label="Live Health Checked"
              value={data ? data.summary.healthyApps : '—'}
              hint={
                data
                  ? `${data.summary.notCheckedApps} not checked yet`
                  : 'Verified endpoint checks'
              }
              variant={data && data.summary.healthyApps > 0 ? 'emerald' : undefined}
            />
          </div>

          {/* Resumable & Recoverable Guided Installations */}
          {activeGuidedInstallations.length > 0 && (
            <Card>
              <div className="px-4 py-3 border-b border-zinc-200/80 dark:border-zinc-800 flex items-center justify-between gap-2">
                <div className="flex items-center gap-2">
                  <Sparkles className="w-4 h-4 text-orange-600 dark:text-orange-400" aria-hidden="true" />
                  <h2 className="text-sm font-semibold text-zinc-950 dark:text-zinc-50">
                    Guided Installations In Progress &amp; Recovery
                  </h2>
                </div>
                <span className="text-xs text-zinc-500 dark:text-zinc-400 tabular-nums">
                  {activeGuidedInstallations.length} active
                </span>
              </div>
              <div className="divide-y divide-zinc-200/80 dark:divide-zinc-800">
                {activeGuidedInstallations.map((instItem) => (
                  <div
                    key={instItem.id}
                    className="px-4 py-3 flex flex-col sm:flex-row sm:items-center sm:justify-between gap-3"
                  >
                    <div className="min-w-0 space-y-0.5">
                      <div className="flex flex-wrap items-center gap-2">
                        <span className="text-sm font-medium text-zinc-950 dark:text-zinc-50">
                          {instItem.appName || instItem.templateName}
                        </span>
                        <span className="text-xs font-mono text-zinc-500 dark:text-zinc-400">
                          {instItem.templateName} v{instItem.templateVersionNumber}
                        </span>
                        <span
                          className={`text-xs font-medium ${
                            instItem.lifecycleStatus === 'partially_installed'
                              ? 'text-amber-700 dark:text-amber-300'
                              : instItem.lifecycleStatus === 'failed'
                                ? 'text-rose-700 dark:text-rose-300'
                                : 'text-orange-700 dark:text-orange-300'
                          }`}
                        >
                          {instItem.lifecycleStatus.replace(/_/g, ' ')} · Step {instItem.currentStep}/8
                        </span>
                      </div>
                      <p className="text-xs text-zinc-500 dark:text-zinc-400 truncate">
                        {instItem.lastErrorMessage ||
                          `Updated ${formatRelativeTime(instItem.updatedAt)} · ${instItem.cloudflareAccountName || 'Account pending'}`}
                      </p>
                    </div>
                    <div className="flex flex-wrap items-center gap-2 shrink-0">
                      <Button
                        variant="primary"
                        size="xs"
                        onClick={() => setGuidedInstallTarget({ installationId: instItem.id })}
                      >
                        <Compass className="w-3.5 h-3.5" aria-hidden="true" />
                        {instItem.lifecycleStatus === 'partially_installed' || instItem.lifecycleStatus === 'failed'
                          ? 'Review & Recover'
                          : `Resume Step ${instItem.currentStep}`}
                      </Button>
                      {canCreateOrEdit && (
                        <Button
                          variant="ghost"
                          size="xs"
                          loading={busyInstallId === instItem.id}
                          onClick={() => handleCancelInstallation(instItem.id)}
                        >
                          <Trash2 className="w-3.5 h-3.5" aria-hidden="true" />
                          Cancel
                        </Button>
                      )}
                    </div>
                  </div>
                ))}
              </div>
            </Card>
          )}

          {/* Resumable Guided Onboarding Drafts */}
          {activeDrafts.length > 0 && (
            <Card>
              <div className="px-4 py-3 border-b border-zinc-200/80 dark:border-zinc-800 flex items-center justify-between gap-2">
                <div className="flex items-center gap-2">
                  <PauseCircle className="w-4 h-4 text-orange-600 dark:text-orange-400" aria-hidden="true" />
                  <h2 className="text-sm font-semibold text-zinc-950 dark:text-zinc-50">
                    Saved Onboarding Progress
                  </h2>
                </div>
                <span className="text-xs text-zinc-500 dark:text-zinc-400 tabular-nums">
                  {activeDrafts.length} saved
                </span>
              </div>
              <div className="divide-y divide-zinc-200/80 dark:divide-zinc-800">
                {activeDrafts.map((draft) => (
                  <div
                    key={draft.id}
                    className="px-4 py-3 flex flex-col sm:flex-row sm:items-center sm:justify-between gap-3"
                  >
                    <div className="min-w-0 space-y-0.5">
                      <div className="flex flex-wrap items-center gap-2">
                        <span className="text-sm font-medium text-zinc-950 dark:text-zinc-50">
                          {draft.appName || 'Untitled Application Setup'}
                        </span>
                        <span className="text-xs font-medium text-orange-700 dark:text-orange-300 tabular-nums">
                          {draft.status === 'paused' ? 'Paused' : 'In progress'} · Step {draft.currentStep} of 10
                        </span>
                      </div>
                      <p className="text-xs text-zinc-500 dark:text-zinc-400">
                        Last saved {formatRelativeTime(draft.updatedAt)}
                        {draft.lastErrorTranslated ? ` · ${draft.lastErrorTranslated.message}` : ''}
                      </p>
                    </div>
                    <div className="flex items-center gap-2 shrink-0">
                      <Button variant="primary" size="xs" onClick={() => openWizardForDraft(draft)}>
                        <Compass className="w-3.5 h-3.5" aria-hidden="true" />
                        Resume Step {draft.currentStep}
                      </Button>
                      {canCreateOrEdit && (
                        <Button
                          variant="ghost"
                          size="xs"
                          onClick={() => setConfirmDiscardDraft(draft)}
                          aria-label={`Discard draft ${draft.appName || draft.id}`}
                        >
                          <Trash2 className="w-3.5 h-3.5" aria-hidden="true" />
                          Discard
                        </Button>
                      )}
                    </div>
                  </div>
                ))}
              </div>
            </Card>
          )}

          {/* Filter & Search Bar */}
          <div className="flex flex-col md:flex-row md:items-center justify-between gap-3">
            <div className="relative flex-1 max-w-md">
              <Search
                className="w-3.5 h-3.5 text-zinc-400 absolute left-3 top-1/2 -translate-y-1/2 pointer-events-none"
                aria-hidden="true"
              />
              <Input
                value={search}
                onChange={(e) => setSearch(e.target.value)}
                placeholder="Search by app name, repo, Cloudflare account, Worker, or domain..."
                className="pl-8"
                aria-label="Search applications"
              />
            </div>

            <div className="flex flex-wrap items-center gap-1.5" role="group" aria-label="Filter applications">
              {(
                [
                  { id: 'all', label: 'All' },
                  { id: 'ready', label: 'Ready' },
                  { id: 'attention', label: 'Need Attention' },
                  { id: 'not_checked', label: 'Not Checked' },
                  { id: 'paused', label: 'Onboarding Active' },
                ] as Array<{ id: StatusFilter; label: string }>
              ).map((item) => (
                <button
                  key={item.id}
                  type="button"
                  onClick={() => setStatusFilter(item.id)}
                  className={`px-2.5 py-1.5 rounded-lg text-xs font-medium border transition-colors ${
                    statusFilter === item.id
                      ? 'border-zinc-900 dark:border-zinc-100 bg-zinc-900 dark:bg-zinc-100 text-white dark:text-zinc-950'
                      : 'border-zinc-200 dark:border-zinc-800 bg-white dark:bg-zinc-950 text-zinc-600 dark:text-zinc-300 hover:bg-zinc-50 dark:hover:bg-zinc-900'
                  }`}
                >
                  {item.label}
                </button>
              ))}
            </div>
          </div>

          {/* Applications Directory */}
          {loading && !data ? (
            <Card>
              <div className="p-10 flex items-center justify-center gap-2 text-xs text-zinc-500">
                <Loader2 className="w-4 h-4 animate-spin text-orange-600 dark:text-orange-400" aria-hidden="true" />
                <span>Loading Sites & Apps inventory...</span>
              </div>
            </Card>
          ) : filteredApps.length === 0 ? (
            <EmptyState
              icon={Globe}
              title={data && data.apps.length > 0 ? 'No applications match your filter' : 'No applications created yet'}
              description={
                data && data.apps.length > 0
                  ? 'Clear or adjust the search query or readiness filter.'
                  : 'Launch the Guided Application Wizard to create a Worker app, link bindings, configure routing, and verify your deployment.'
              }
              action={
                canCreateOrEdit ? (
                  <Button variant="primary" size="sm" onClick={openNewWizard}>
                    <Plus className="w-3.5 h-3.5" aria-hidden="true" />
                    Start Guided App Setup
                  </Button>
                ) : undefined
              }
            />
          ) : (
            <div className="space-y-3">
              {filteredApps.map((app) => {
                const readinessMeta = readinessDisplay(app.readinessSummary.overallStatus);
                const ReadinessIcon = readinessMeta.Icon;
                const healthMeta = healthDisplay(app.health.status, app.health.monitoringState);
                const HealthIcon = healthMeta.Icon;
                const liveTailReady = app.cloudflare.accounts.some((a) => a.accountStatus === 'connected');

                return (
                  <Card key={app.id}>
                    <div className="p-4 sm:p-5 space-y-4">
                      {/* Header Row */}
                      <div className="flex flex-col lg:flex-row lg:items-start lg:justify-between gap-3">
                        <div className="min-w-0 space-y-1">
                          <div className="flex flex-wrap items-center gap-2.5">
                            <button
                              type="button"
                              onClick={() => setSelectedProjectId(app.id)}
                              className="text-base font-semibold text-zinc-950 dark:text-zinc-50 hover:text-orange-600 dark:hover:text-orange-400 transition-colors text-left"
                            >
                              {app.name}
                            </button>
                            <span className="font-mono text-xs text-zinc-500 dark:text-zinc-400">
                              {app.slug}
                            </span>
                            <span className={`inline-flex items-center gap-1 text-xs font-medium ${readinessMeta.textClass}`}>
                              <ReadinessIcon className="w-3.5 h-3.5" aria-hidden="true" />
                              <span>{readinessMeta.label}</span>
                            </span>
                            <span className="text-xs text-zinc-500 dark:text-zinc-400 tabular-nums">
                              ({app.readinessSummary.readyCount}/{app.readinessSummary.totalPillars} checks ready)
                            </span>
                            {app.template && (
                              <span className="text-[11px] font-medium text-orange-700 dark:text-orange-300">
                                Template: {app.template.templateName || app.template.templateId} v
                                {app.template.templateVersionNumber ?? 1}
                              </span>
                            )}
                            {app.installation && (
                              <span
                                className={`text-[11px] font-medium ${
                                  app.installation.lifecycleStatus === 'installed'
                                    ? 'text-emerald-700 dark:text-emerald-300'
                                    : app.installation.lifecycleStatus === 'partially_installed'
                                      ? 'text-amber-700 dark:text-amber-300'
                                      : 'text-zinc-600 dark:text-zinc-400'
                                }`}
                              >
                                Install: {app.installation.lifecycleStatus.replace(/_/g, ' ')}
                              </span>
                            )}
                            {app.provenance?.catalogRepoFullName && (
                              <span className="text-[11px] font-mono text-zinc-500 dark:text-zinc-400">
                                {app.provenance.catalogRepoFullName}
                                {app.provenance.pinnedCommitSha ? `@${app.provenance.pinnedCommitSha.slice(0, 7)}` : ''}
                              </span>
                            )}
                          </div>
                          {app.description && (
                            <p className="text-xs text-zinc-600 dark:text-zinc-400 max-w-3xl">
                              {app.description}
                            </p>
                          )}
                        </div>

                        <div className="flex flex-wrap items-center gap-2 shrink-0">
                          <Button variant="primary" size="xs" onClick={() => setSelectedProjectId(app.id)}>
                            Inspect Overview
                          </Button>
                          {app.routing.primaryUrl && (
                            <a
                              href={app.routing.primaryUrl}
                              target="_blank"
                              rel="noopener noreferrer"
                              className="inline-flex items-center gap-1.5 px-2.5 py-1.5 rounded-lg border border-zinc-200 dark:border-zinc-800 text-xs font-medium text-zinc-700 dark:text-zinc-200 hover:bg-zinc-50 dark:hover:bg-zinc-900 transition-colors"
                            >
                              <ExternalLink className="w-3.5 h-3.5" aria-hidden="true" />
                              Open App
                            </a>
                          )}
                          <Button variant="outline" size="xs" onClick={() => openWizardForProject(app.id)}>
                            <Compass className="w-3.5 h-3.5" aria-hidden="true" />
                            {app.onboarding.status === 'completed'
                              ? 'Review Setup'
                              : `Guided Setup (${app.onboarding.completedCount}/${app.onboarding.totalSteps})`}
                          </Button>
                          {canDeploy && (
                            <Button
                              variant="outline"
                              size="xs"
                              onClick={() => setConfirmRedeployApp(app)}
                            >
                              <Rocket className="w-3.5 h-3.5" aria-hidden="true" />
                              {app.deployment.lastDeployedAt ? 'Redeploy' : 'Deploy'}
                            </Button>
                          )}
                        </div>
                      </div>

                      {/* Factual Metadata Grid */}
                      <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 gap-x-6 gap-y-2.5 pt-3 border-t border-zinc-200/80 dark:border-zinc-800 text-xs">
                        <div className="flex items-start gap-2 min-w-0">
                          <Cloud className="w-3.5 h-3.5 text-zinc-400 mt-0.5 shrink-0" aria-hidden="true" />
                          <div className="min-w-0">
                            <div className="text-zinc-500 dark:text-zinc-400">Account & Worker</div>
                            <div className="font-medium text-zinc-900 dark:text-zinc-100 truncate">
                              {app.cloudflare.primaryAccountName
                                ? `${app.cloudflare.primaryAccountName} · ${app.cloudflare.primaryScriptName}`
                                : `No account linked (${app.cloudflare.primaryScriptName})`}
                            </div>
                          </div>
                        </div>

                        <div className="flex items-start gap-2 min-w-0">
                          <GitBranch className="w-3.5 h-3.5 text-zinc-400 mt-0.5 shrink-0" aria-hidden="true" />
                          <div className="min-w-0">
                            <div className="text-zinc-500 dark:text-zinc-400">Git Repository</div>
                            <div className="font-medium text-zinc-900 dark:text-zinc-100 truncate">
                              {app.git.connected
                                ? `${app.git.repoFullName} (${app.git.branchPattern || 'main'})`
                                : 'Not connected'}
                            </div>
                          </div>
                        </div>

                        <div className="flex items-start gap-2 min-w-0">
                          <Rocket className="w-3.5 h-3.5 text-zinc-400 mt-0.5 shrink-0" aria-hidden="true" />
                          <div className="min-w-0">
                            <div className="text-zinc-500 dark:text-zinc-400">Deployment & Version</div>
                            <div className="font-medium text-zinc-900 dark:text-zinc-100 truncate tabular-nums">
                              {app.deployment.lastDeployedAt
                                ? `${app.deployment.status} · ${app.deployment.revisionNumber ? `v${app.deployment.revisionNumber}` : app.deployment.cfVersionId ? app.deployment.cfVersionId.slice(0, 8) : 'deployed'} · ${formatRelativeTime(app.deployment.lastDeployedAt)}`
                                : 'Not deployed yet'}
                            </div>
                          </div>
                        </div>

                        <div className="flex items-start gap-2 min-w-0">
                          <Globe className="w-3.5 h-3.5 text-zinc-400 mt-0.5 shrink-0" aria-hidden="true" />
                          <div className="min-w-0">
                            <div className="text-zinc-500 dark:text-zinc-400">Domain & Routing</div>
                            <div className="font-medium text-zinc-900 dark:text-zinc-100 truncate">
                              {app.routing.primaryUrl
                                ? `${routingLabel(app.routing.status)} · ${app.routing.primaryUrl.replace(/^https?:\/\//, '')}`
                                : routingLabel(app.routing.status)}
                            </div>
                          </div>
                        </div>

                        <div className="flex items-start gap-2 min-w-0">
                          <Database className="w-3.5 h-3.5 text-zinc-400 mt-0.5 shrink-0" aria-hidden="true" />
                          <div className="min-w-0">
                            <div className="text-zinc-500 dark:text-zinc-400">Resources & Build</div>
                            <div className="font-medium text-zinc-900 dark:text-zinc-100 truncate">
                              {app.bindings.summary} · {app.build.summary}
                            </div>
                          </div>
                        </div>

                        <div className="flex items-start gap-2 min-w-0">
                          <HealthIcon className={`w-3.5 h-3.5 mt-0.5 shrink-0 ${healthMeta.textClass}`} aria-hidden="true" />
                          <div className="min-w-0">
                            <div className="text-zinc-500 dark:text-zinc-400">
                              Website Health
                              {app.health.monitoringEnabled && app.health.monitoringIntervalSeconds
                                ? ` · Every ${app.health.monitoringIntervalSeconds}s`
                                : ''}
                            </div>
                            <div className={`font-medium truncate tabular-nums ${healthMeta.textClass}`}>
                              {healthMeta.label}
                              {app.health.httpStatus != null
                                ? ` · HTTP ${app.health.httpStatus}${app.health.responseTimeMs !== null ? ` (${app.health.responseTimeMs}ms)` : ''}`
                                : ''}
                              {app.health.lastCheckedAt
                                ? ` · ${formatRelativeTime(app.health.lastCheckedAt)}`
                                : ''}
                              {(app.health.consecutiveFailures ?? 0) > 0
                                ? ` · ${app.health.consecutiveFailures} fail(s)`
                                : ''}
                              {app.activeIncident ? ` · Incident (${app.activeIncident.status})` : ''}
                            </div>
                          </div>
                        </div>
                      </div>

                      {/* Contextual Quick Actions */}
                      <div className="flex flex-wrap items-center gap-1.5 pt-2 border-t border-zinc-200/80 dark:border-zinc-800">
                        <Button
                          variant="ghost"
                          size="xs"
                          onClick={() => onOpenProjectSection(app.id, 'wrangler')}
                        >
                          <Settings className="w-3.5 h-3.5" aria-hidden="true" />
                          Configure App
                        </Button>
                        <Button variant="ghost" size="xs" onClick={() => onNavigateTab('domains')}>
                          <Globe className="w-3.5 h-3.5" aria-hidden="true" />
                          Manage Domains
                        </Button>
                        <Button
                          variant="ghost"
                          size="xs"
                          onClick={() => onOpenProjectSection(app.id, 'bindings')}
                        >
                          <Wrench className="w-3.5 h-3.5" aria-hidden="true" />
                          Manage Resources
                        </Button>
                        <Button
                          variant="ghost"
                          size="xs"
                          onClick={() => onOpenDeploymentsForProject(app.id)}
                        >
                          <Hammer className="w-3.5 h-3.5" aria-hidden="true" />
                          View Deployments
                        </Button>
                        <Button
                          variant="ghost"
                          size="xs"
                          onClick={() =>
                            onOpenMonitoring
                              ? onOpenMonitoring(liveTailReady ? 'analytics' : 'logs', app.cloudflare.primaryScriptName)
                              : onNavigateTab('monitoring')
                          }
                        >
                          <Activity className="w-3.5 h-3.5" aria-hidden="true" />
                          {liveTailReady ? 'Logs & Live Tail' : 'Unified Logs (No CF Live Tail)'}
                        </Button>
                        {canCheckHealth && (
                          <Button
                            variant="ghost"
                            size="xs"
                            loading={checkingHealthId === app.id}
                            onClick={() => handleRunHealthCheck(app)}
                          >
                            <Activity className="w-3.5 h-3.5" aria-hidden="true" />
                            Run Health Check
                          </Button>
                        )}
                      </div>
                    </div>
                  </Card>
                );
              })}
            </div>
          )}

          {/* Unlinked Synced Cloudflare Workers */}
          {data && data.unlinkedWorkers.length > 0 && (
            <Card>
              <div className="px-4 py-3 border-b border-zinc-200/80 dark:border-zinc-800 flex flex-col sm:flex-row sm:items-center sm:justify-between gap-2">
                <div>
                  <h2 className="text-sm font-semibold text-zinc-950 dark:text-zinc-50">
                    Synced Cloudflare Workers Ready to Adopt
                  </h2>
                  <p className="text-xs text-zinc-500 dark:text-zinc-400">
                    Existing Workers discovered on your connected Cloudflare accounts that are not yet tracked as Sites & Apps projects.
                  </p>
                </div>
                <span className="text-xs text-zinc-500 dark:text-zinc-400 tabular-nums shrink-0">
                  {data.unlinkedWorkers.length} available
                </span>
              </div>
              <div className="divide-y divide-zinc-200/80 dark:divide-zinc-800">
                {data.unlinkedWorkers.map((worker) => (
                  <div
                    key={worker.inventoryId}
                    className="px-4 py-3 flex flex-col sm:flex-row sm:items-center sm:justify-between gap-3"
                  >
                    <div className="min-w-0 space-y-0.5">
                      <div className="flex flex-wrap items-center gap-2">
                        <span className="text-sm font-medium font-mono text-zinc-950 dark:text-zinc-50">
                          {worker.scriptName}
                        </span>
                        <span className="text-xs text-zinc-500 dark:text-zinc-400">
                          {worker.accountName}
                        </span>
                      </div>
                      <p className="text-xs text-zinc-500 dark:text-zinc-400 truncate">
                        {worker.workersDevUrl || 'No workers.dev URL recorded'} · Last synced{' '}
                        {formatRelativeTime(worker.lastSyncedAt)}
                      </p>
                    </div>
                    {canCreateOrEdit && (
                      <Button
                        variant="outline"
                        size="xs"
                        loading={connectingWorkerId === worker.inventoryId}
                        onClick={() => handleConnectWorker(worker)}
                      >
                        <Plus className="w-3.5 h-3.5" aria-hidden="true" />
                        Connect & Onboard
                      </Button>
                    )}
                  </div>
                ))}
              </div>
            </Card>
          )}
            </>
          )}
        </>
      )}

      <ApplicationOnboardingWizard
        open={wizardOpen}
        onClose={() => {
          setWizardOpen(false);
          setWizardInitialProjectId(null);
          setWizardInitialDraft(null);
          loadSitesApps();
        }}
        accounts={accounts}
        projects={projects}
        unlinkedWorkers={data?.unlinkedWorkers || []}
        initialProjectId={wizardInitialProjectId}
        initialDraft={wizardInitialDraft}
        userRole={userRole}
        userPermissions={userPermissions}
        onRefreshWorkspace={handleRefreshAll}
        onNavigateTab={onNavigateTab}
        onOpenProjectSection={onOpenProjectSection}
        onCompleted={(completedProjectId) => {
          setWizardOpen(false);
          setSelectedProjectId(completedProjectId);
          handleRefreshAll();
        }}
      />

      <ConfirmDialog
        open={!!confirmRedeployApp}
        onClose={() => setConfirmRedeployApp(null)}
        onConfirm={handleConfirmedRedeploy}
        busy={!!deployingAppId}
        variant="primary"
        title={confirmRedeployApp?.deployment.lastDeployedAt ? 'Confirm Redeployment' : 'Confirm Deployment'}
        message={`Deploy ${confirmRedeployApp?.name || 'this application'} to Cloudflare account "${confirmRedeployApp?.cloudflare.primaryAccountName || 'selected account'}"?`}
        detail={
          confirmRedeployApp?.cloudflare.primaryScriptName
            ? `Target Worker script: ${confirmRedeployApp.cloudflare.primaryScriptName} (${confirmRedeployApp.deployment.environmentName || 'production'}).`
            : undefined
        }
        confirmLabel={confirmRedeployApp?.deployment.lastDeployedAt ? 'Redeploy Worker' : 'Deploy Worker'}
      />

      <ConfirmDialog
        open={!!confirmDiscardDraft}
        onClose={() => setConfirmDiscardDraft(null)}
        onConfirm={handleDiscardDraft}
        busy={discardingDraft}
        variant="danger"
        title="Discard Saved Onboarding Draft"
        message={`Remove saved onboarding progress for "${confirmDiscardDraft?.appName || 'Untitled Application Setup'}"?`}
        detail="Your existing Worker projects or Cloudflare resources are not deleted."
        confirmLabel="Discard Draft"
      />

      <TemplateApplyWizardModal
        open={!!applyTemplateTarget}
        template={applyTemplateTarget?.template || null}
        initialVersionId={applyTemplateTarget?.versionId}
        accounts={accounts}
        experienceMode={experienceMode}
        userRole={userRole}
        userPermissions={userPermissions}
        onClose={() => setApplyTemplateTarget(null)}
        onCreated={async (createdProjectId) => {
          setApplyTemplateTarget(null);
          setActiveSection('apps');
          setSelectedProjectId(createdProjectId);
          await handleRefreshAll();
        }}
      />

      <GuidedInstallWizardModal
        open={!!guidedInstallTarget}
        template={guidedInstallTarget?.template || null}
        initialVersionId={guidedInstallTarget?.versionId}
        initialInstallationId={guidedInstallTarget?.installationId}
        accounts={accounts}
        projects={projects}
        experienceMode={experienceMode}
        userRole={userRole}
        userPermissions={userPermissions}
        onClose={() => {
          setGuidedInstallTarget(null);
          loadSitesApps();
        }}
        onCompleted={async (createdProjectId) => {
          setGuidedInstallTarget(null);
          setActiveSection('apps');
          setSelectedProjectId(createdProjectId);
          await handleRefreshAll();
        }}
        onOpenProjectSection={onOpenProjectSection}
        onOpenDeploymentsForProject={onOpenDeploymentsForProject}
        onNavigateTab={onNavigateTab}
      />
    </div>
  );
}

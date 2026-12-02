import React, { useCallback, useEffect, useId, useState } from 'react';
import {
  Activity,
  AlertTriangle,
  Bell,
  Clock,
  FileText,
  Gauge,
  Play,
  Plus,
  RefreshCw,
  RotateCcw,
  Trash2,
} from 'lucide-react';
import { apiFetch, formatDateTime } from '../../lib/api';
import type {
  AlertDelivery,
  AlertWebhook,
  CloudflareAccount,
  OverviewMetrics,
  PermissionKey,
  Role,
  WorkerAnalyticsResponse,
  WorkerProject,
  WorkerTailSession,
} from '../../types/api';
import { DocHelpButton } from '../DocsView';
import type { NavTab } from '../layout/navigation';
import { StatusIndicator } from '../StatusIndicator';
import { Button } from '../ui/Button';
import { Card, MetricCard } from '../ui/Card';
import { AreaTrendChart, CHART_COLORS, ChartCard, HorizontalBarChart } from '../ui/Charts';
import { ConfirmDialog } from '../ui/ConfirmDialog';
import { EmptyState } from '../ui/EmptyState';
import { FeedbackBanner } from '../ui/FeedbackBanner';
import { FormField, Input, Select } from '../ui/FormControls';
import { PageHeader } from '../ui/PageHeader';
import { TableSkeleton } from '../ui/Skeleton';
import { Tabs, type TabOption } from '../ui/Tabs';
import { useToast } from '../ui/ToastProvider';
import { ErrorDoctorDrawer } from './ErrorDoctorDrawer';
import { HealthMonitorsTab } from './HealthMonitorsTab';
import { IncidentsTab } from './IncidentsTab';
import { LiveTailPanel } from './LiveTailPanel';
import { UnifiedLogsTab } from './UnifiedLogsTab';

export type MonitoringTab =
  | 'monitors'
  | 'incidents'
  | 'logs'
  | 'deployments'
  | 'audit'
  | 'sync'
  | 'analytics'
  | 'alerts';

interface MonitoringViewProps {
  metrics: OverviewMetrics | null;
  accounts?: CloudflareAccount[];
  projects?: WorkerProject[];
  userRole?: Role;
  userPermissions?: PermissionKey[];
  initialTab?: MonitoringTab;
  initialScriptName?: string | null;
  initialProjectId?: string | null;
  onNavigateTab?: (tab: NavTab) => void;
  onOpenApplication?: (projectId: string) => void;
  onOpenDeploymentsForProject?: (projectId: string) => void;
  onOpenDoc?: (docPath: string, anchor?: string | null) => void;
}

type MonitoringConfirm =
  | { type: 'close-tail'; id: string; scriptName: string }
  | { type: 'delete-webhook'; id: string; name: string };

export function MonitoringView({
  metrics,
  accounts = [],
  projects = [],
  userRole = 'developer',
  userPermissions,
  initialTab = 'monitors',
  initialScriptName = null,
  initialProjectId = null,
  onNavigateTab,
  onOpenApplication,
  onOpenDeploymentsForProject,
  onOpenDoc,
}: MonitoringViewProps) {
  const toast = useToast();
  const baseId = useId();
  const connectedAccounts = accounts.filter((a) => a.status === 'connected');
  const [logTab, setLogTab] = useState<MonitoringTab>(initialTab);
  const [liveTailScriptName, setLiveTailScriptName] = useState<string | null>(initialScriptName);
  const [logsProjectFilter, setLogsProjectFilter] = useState<string | null>(initialProjectId);
  const [doctorTarget, setDoctorTarget] = useState<{
    incidentId?: string | null;
    projectId?: string | null;
  } | null>(null);
  const [activityLoading, setActivityLoading] = useState(true);
  const [activityError, setActivityError] = useState<string | null>(null);
  const [activity, setActivity] = useState<{
    auditLogs: Array<Record<string, unknown>>;
    deploymentErrors: Array<Record<string, unknown>>;
    syncErrors: Array<Record<string, unknown>>;
    recentAttempts: Array<Record<string, unknown>>;
  } | null>(null);

  // Edge Analytics & Live Tail state
  const [analyticsAccountId, setAnalyticsAccountId] = useState(connectedAccounts[0]?.id || '');
  const [analyticsScriptName, setAnalyticsScriptName] = useState(initialScriptName || '');
  const [analyticsHours, setAnalyticsHours] = useState(24);
  const [analytics, setAnalytics] = useState<WorkerAnalyticsResponse | null>(null);
  const [tailSessions, setTailSessions] = useState<WorkerTailSession[]>([]);
  const [obsBusy, setObsBusy] = useState(false);
  const [obsFeedback, setObsFeedback] = useState<string | null>(null);

  // Alert Webhooks state
  const [webhooks, setWebhooks] = useState<AlertWebhook[]>([]);
  const [alertDeliveries, setAlertDeliveries] = useState<AlertDelivery[]>([]);
  const [availableEvents, setAvailableEvents] = useState<string[]>([]);
  const [alertsLoading, setAlertsLoading] = useState(false);
  const [newHookName, setNewHookName] = useState('');
  const [newHookProvider, setNewHookProvider] = useState<'slack' | 'discord' | 'webhook'>('slack');
  const [newHookUrl, setNewHookUrl] = useState('');
  const [newHookSecret, setNewHookSecret] = useState('');
  const [newHookEvents, setNewHookEvents] = useState<string[]>([
    'deployment.failed',
    'worker.drift_detected',
    'proxy.unhealthy',
    'canary.auto_rollback',
    'app.health_failed',
    'app.health_recovered',
    'incident.opened',
  ]);
  const [hookFeedback, setHookFeedback] = useState<{ type: 'success' | 'error'; message: string } | null>(null);

  const [confirmAction, setConfirmAction] = useState<MonitoringConfirm | null>(null);
  const [confirmBusy, setConfirmBusy] = useState(false);

  const isAdmin = userPermissions
    ? userPermissions.includes('security.manage')
    : userRole === 'org_admin' || userRole === 'super_admin';
  const canWrite = userPermissions ? userPermissions.includes('monitoring.write') : userRole !== 'viewer';
  const canUseAi = userPermissions ? userPermissions.includes('ai.use') : userRole !== 'viewer';

  useEffect(() => {
    setLogTab(initialTab);
  }, [initialTab]);

  useEffect(() => {
    if (initialScriptName !== undefined && initialScriptName !== null) {
      setLiveTailScriptName(initialScriptName);
      setAnalyticsScriptName(initialScriptName);
    }
  }, [initialScriptName]);

  useEffect(() => {
    if (initialProjectId !== undefined && initialProjectId !== null) {
      setLogsProjectFilter(initialProjectId);
    }
  }, [initialProjectId]);

  useEffect(() => {
    if (!analyticsAccountId && connectedAccounts.length > 0) {
      setAnalyticsAccountId(connectedAccounts[0].id);
    }
  }, [connectedAccounts, analyticsAccountId]);

  const loadActivity = useCallback(async () => {
    setActivityLoading(true);
    setActivityError(null);
    try {
      const res = await apiFetch<{
        auditLogs: Array<Record<string, unknown>>;
        deploymentErrors: Array<Record<string, unknown>>;
        syncErrors: Array<Record<string, unknown>>;
        recentAttempts: Array<Record<string, unknown>>;
      }>('/api/monitoring/activity');
      setActivity(res);
    } catch (err) {
      setActivityError(err instanceof Error ? err.message : 'Failed to load monitoring activity');
    } finally {
      setActivityLoading(false);
    }
  }, []);

  useEffect(() => {
    loadActivity();
  }, [loadActivity]);

  const loadAnalyticsAndTails = useCallback(async () => {
    setObsBusy(true);
    setObsFeedback(null);
    try {
      const params = new URLSearchParams({ hours: String(analyticsHours) });
      if (analyticsAccountId) params.set('accountId', analyticsAccountId);
      if (analyticsScriptName.trim()) params.set('scriptName', analyticsScriptName.trim());
      const [anRes, tailRes] = await Promise.all([
        apiFetch<WorkerAnalyticsResponse>(`/api/observability/analytics?${params.toString()}`),
        apiFetch<{ sessions: WorkerTailSession[] }>('/api/observability/tails'),
      ]);
      setAnalytics(anRes);
      setTailSessions(tailRes.sessions);
    } catch (err) {
      setObsFeedback(err instanceof Error ? err.message : 'Failed to query edge analytics');
    } finally {
      setObsBusy(false);
    }
  }, [analyticsAccountId, analyticsScriptName, analyticsHours]);

  const loadAlerts = useCallback(async () => {
    setAlertsLoading(true);
    try {
      const res = await apiFetch<{
        availableEvents: string[];
        webhooks: AlertWebhook[];
        deliveries: AlertDelivery[];
      }>('/api/observability/alerts');
      setAvailableEvents(res.availableEvents);
      setWebhooks(res.webhooks);
      setAlertDeliveries(res.deliveries);
    } catch (err) {
      setHookFeedback({ type: 'error', message: err instanceof Error ? err.message : 'Failed to load alert webhooks' });
    } finally {
      setAlertsLoading(false);
    }
  }, []);

  useEffect(() => {
    if (logTab === 'analytics') {
      loadAnalyticsAndTails();
    } else if (logTab === 'alerts') {
      loadAlerts();
    }
  }, [logTab, loadAnalyticsAndTails, loadAlerts]);

  const handleCreateWebhook = async (e: React.FormEvent) => {
    e.preventDefault();
    setHookFeedback(null);
    try {
      await apiFetch('/api/observability/alerts', {
        method: 'POST',
        body: JSON.stringify({
          name: newHookName.trim(),
          provider: newHookProvider,
          targetUrl: newHookUrl.trim(),
          signingSecret: newHookSecret.trim() || undefined,
          events: newHookEvents,
        }),
      });
      setNewHookName('');
      setNewHookUrl('');
      setNewHookSecret('');
      setHookFeedback({ type: 'success', message: 'Alert webhook registered.' });
      toast.success('Alert webhook registered.');
      await loadAlerts();
    } catch (err) {
      setHookFeedback({ type: 'error', message: err instanceof Error ? err.message : 'Failed to add webhook' });
    }
  };

  const handleTestWebhook = async (hookId: string) => {
    setHookFeedback(null);
    try {
      const res = await apiFetch<{ status: string; httpStatus: number | null; errorMessage: string | null }>(
        `/api/observability/alerts/${hookId}/test`,
        { method: 'POST' }
      );
      setHookFeedback({
        type: res.status === 'sent' ? 'success' : 'error',
        message:
          res.status === 'sent'
            ? `Test alert delivered (HTTP ${res.httpStatus}).`
            : res.errorMessage || 'Test delivery failed.',
      });
      await loadAlerts();
    } catch (err) {
      setHookFeedback({ type: 'error', message: err instanceof Error ? err.message : 'Test failed' });
    }
  };

  const handleToggleWebhook = async (hook: AlertWebhook) => {
    setHookFeedback(null);
    try {
      await apiFetch(`/api/observability/alerts/${hook.id}`, {
        method: 'PATCH',
        body: JSON.stringify({ enabled: !hook.enabled }),
      });
      toast.success(`${hook.name} ${hook.enabled ? 'paused' : 'enabled'}.`);
      await loadAlerts();
    } catch (err) {
      setHookFeedback({ type: 'error', message: err instanceof Error ? err.message : 'Failed to toggle webhook' });
    }
  };

  const executeConfirmAction = async () => {
    if (!confirmAction) return;
    setConfirmBusy(true);
    try {
      if (confirmAction.type === 'close-tail') {
        await apiFetch(`/api/observability/tails/${confirmAction.id}`, { method: 'DELETE' });
        toast.success(`Closed tail session for ${confirmAction.scriptName}.`);
        setConfirmAction(null);
        await loadAnalyticsAndTails();
      } else if (confirmAction.type === 'delete-webhook') {
        await apiFetch(`/api/observability/alerts/${confirmAction.id}`, { method: 'DELETE' });
        toast.success(`Deleted webhook "${confirmAction.name}".`);
        setConfirmAction(null);
        await loadAlerts();
      }
    } catch (err) {
      const msg = err instanceof Error ? err.message : 'Operation failed';
      if (confirmAction.type === 'close-tail') {
        setObsFeedback(msg);
      } else {
        setHookFeedback({ type: 'error', message: msg });
      }
      setConfirmAction(null);
    } finally {
      setConfirmBusy(false);
    }
  };

  const successRate =
    metrics && metrics.totalDeployments > 0
      ? Math.round((metrics.successfulDeployments / metrics.totalDeployments) * 100)
      : null;

  const tabs: Array<TabOption<MonitoringTab>> = [
    { id: 'monitors', label: 'Health Monitors' },
    { id: 'incidents', label: 'Incidents' },
    { id: 'logs', label: 'Unified Logs' },
    { id: 'analytics', label: 'Edge Analytics & Live Tail' },
    { id: 'deployments', label: 'Deployment & Queue Logs', badge: activity?.recentAttempts.length },
    { id: 'audit', label: 'Application Audit Logs', badge: activity?.auditLogs.length },
    { id: 'sync', label: 'Account Sync Failures', badge: activity?.syncErrors.length },
    { id: 'alerts', label: 'Alerting Webhooks', badge: webhooks.length || undefined },
  ];

  const isRefreshing = activityLoading || obsBusy || alertsLoading;

  return (
    <div className="space-y-6">
      <PageHeader
        eyebrow="Observability & Reliability"
        title="Monitoring, Live Tail & Incidents"
        description="Scheduled website health probes, automated incident diagnostics, authenticated Cloudflare Worker Live Tail streams, unified logs, and alert webhooks."
        actions={
          <>
            <DocHelpButton
              label="Monitoring Guide"
              onClick={onOpenDoc ? () => onOpenDoc('user-guide/monitoring.md') : undefined}
            />
            <Button
              variant="outline"
              size="md"
              onClick={() => {
                if (logTab === 'analytics') loadAnalyticsAndTails();
                else if (logTab === 'alerts') loadAlerts();
                else loadActivity();
              }}
            >
              <RefreshCw className={`w-3.5 h-3.5 ${isRefreshing ? 'animate-spin' : ''}`} />
              <span>Refresh</span>
            </Button>
          </>
        }
      />

      {activityError && (
        <FeedbackBanner
          variant="error"
          message={activityError}
          action={
            <button type="button" onClick={loadActivity} className="underline font-medium">
              Retry
            </button>
          }
        />
      )}

      <div className="grid grid-cols-1 min-[420px]:grid-cols-2 md:grid-cols-4 gap-4">
        <MetricCard
          variant={successRate !== null && successRate < 90 ? 'amber' : 'neutral'}
          icon={Gauge}
          label="Deployment Success Rate"
          value={successRate !== null ? `${successRate}%` : '—'}
          hint={
            metrics
              ? `${metrics.successfulDeployments} of ${metrics.totalDeployments} runs`
              : 'Across recorded runs'
          }
        />
        <MetricCard
          variant="neutral"
          icon={RotateCcw}
          label="Queue Retry Attempts"
          value={metrics?.retryAttempts ?? 0}
          hint="Transient Cloudflare retries"
        />
        <MetricCard
          variant={(metrics?.syncErrorAccounts ?? 0) > 0 ? 'rose' : 'neutral'}
          icon={AlertTriangle}
          label="Sync Errors"
          value={metrics?.syncErrorAccounts ?? 0}
          hint={(metrics?.syncErrorAccounts ?? 0) > 0 ? 'Attention required' : 'All accounts synced'}
        />
        <MetricCard
          variant="neutral"
          icon={Clock}
          label="Average Duration"
          value={metrics?.avgDurationMs ? `${metrics.avgDurationMs} ms` : '—'}
          hint="End-to-end deploy time"
        />
      </div>

      <Card padding="none" className="overflow-hidden">
        <div className="px-4 pt-1 border-b border-zinc-200 dark:border-zinc-800">
          <Tabs tabs={tabs} activeTab={logTab} onChange={setLogTab} ariaLabel="Monitoring views" />
        </div>

        <div className="p-5">
          {logTab === 'monitors' && (
            <HealthMonitorsTab
              projects={projects}
              canWrite={canWrite}
              onOpenDiagnoseProject={(pid) => setDoctorTarget({ projectId: pid })}
            />
          )}

          {logTab === 'incidents' && (
            <IncidentsTab
              canWrite={canWrite}
              onOpenDiagnoseIncident={(incId) => setDoctorTarget({ incidentId: incId })}
              onOpenApplication={onOpenApplication}
              onOpenDeployments={onOpenDeploymentsForProject}
              onOpenDomains={() => onNavigateTab?.('domains')}
              onOpenLogs={(pid) => {
                setLogsProjectFilter(pid || '');
                setLogTab('logs');
              }}
              onOpenLiveTail={(script) => {
                if (script) {
                  setLiveTailScriptName(script);
                  setAnalyticsScriptName(script);
                }
                setLogTab('analytics');
              }}
            />
          )}

          {logTab === 'logs' && (
            <UnifiedLogsTab
              projects={projects}
              initialProjectId={logsProjectFilter}
              onSwitchToLiveTail={(script) => {
                if (script) {
                  setLiveTailScriptName(script);
                  setAnalyticsScriptName(script);
                }
                setLogTab('analytics');
              }}
            />
          )}

          {logTab === 'deployments' && (
            <div className="space-y-4">
              {activityLoading && !activity ? (
                <TableSkeleton rows={5} columns={5} />
              ) : !activity || activity.recentAttempts.length === 0 ? (
                <EmptyState
                  icon={Activity}
                  title="No deployment queue attempts recorded"
                  description="Per-account Worker upload attempts, Cloudflare Ray IDs, and retry diagnostics will appear here."
                />
              ) : (
                <div className="overflow-x-auto">
                  <table className="w-full text-left border-collapse text-xs">
                    <thead>
                      <tr className="border-b border-zinc-200 dark:border-zinc-800 bg-zinc-50/80 dark:bg-zinc-950/60 text-zinc-500 dark:text-zinc-400">
                        <th className="hidden sm:table-cell py-2.5 px-3 font-medium">Started</th>
                        <th className="py-2.5 px-3 font-medium">Account / Script</th>
                        <th className="hidden md:table-cell py-2.5 px-3 font-medium">Attempt</th>
                        <th className="hidden lg:table-cell py-2.5 px-3 font-medium">HTTP / Ray ID</th>
                        <th className="py-2.5 px-3 font-medium">Result</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-zinc-100 dark:divide-zinc-800/80">
                      {activity.recentAttempts.map((a) => (
                        <tr key={String(a.id)} className="hover:bg-zinc-50/90 dark:hover:bg-zinc-800/40 transition-colors">
                          <td className="hidden sm:table-cell py-2.5 px-3 font-mono tabular-nums text-zinc-500 dark:text-zinc-400 whitespace-nowrap">
                            {formatDateTime(String(a.started_at))}
                          </td>
                          <td className="py-2.5 px-3 min-w-0">
                            <span className="text-zinc-800 dark:text-zinc-200">{String(a.account_name)}</span> ·{' '}
                            <span className="font-mono text-zinc-950 dark:text-zinc-50">{String(a.target_script_name)}</span>
                            <div className="sm:hidden text-[11px] font-mono text-zinc-500 dark:text-zinc-400 mt-0.5">
                              #{String(a.attempt_number)} · {formatDateTime(String(a.started_at))}
                            </div>
                          </td>
                          <td className="hidden md:table-cell py-2.5 px-3 font-mono tabular-nums">#{String(a.attempt_number)}</td>
                          <td className="hidden lg:table-cell py-2.5 px-3 font-mono text-zinc-500 dark:text-zinc-400">
                            {String(a.http_status || '—')} · {String(a.cf_ray_id || '—')}
                          </td>
                          <td className="py-2.5 px-3">
                            <StatusIndicator status={String(a.status)} />
                            {Boolean(a.error_message) && (
                              <div className="text-[11px] text-red-600 dark:text-red-400 mt-0.5">{String(a.error_message)}</div>
                            )}
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              )}
            </div>
          )}

          {logTab === 'audit' && (
            <div>
              {activityLoading && !activity ? (
                <TableSkeleton rows={5} columns={5} />
              ) : !activity || activity.auditLogs.length === 0 ? (
                <EmptyState
                  icon={FileText}
                  title="No audit log events recorded"
                  description="User actions, RBAC modifications, credential rotations, and proxy operations are logged here."
                />
              ) : (
                <div className="overflow-x-auto">
                  <table className="w-full text-left border-collapse text-xs">
                    <thead>
                      <tr className="border-b border-zinc-200 dark:border-zinc-800 bg-zinc-50/80 dark:bg-zinc-950/60 text-zinc-500 dark:text-zinc-400">
                        <th className="hidden sm:table-cell py-2.5 px-3 font-medium">Timestamp</th>
                        <th className="hidden md:table-cell py-2.5 px-3 font-medium">Actor</th>
                        <th className="py-2.5 px-3 font-medium">Action</th>
                        <th className="hidden lg:table-cell py-2.5 px-3 font-medium">Resource</th>
                        <th className="py-2.5 px-3 font-medium">Status</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-zinc-100 dark:divide-zinc-800/80">
                      {activity.auditLogs.map((l) => (
                        <tr key={String(l.id)} className="hover:bg-zinc-50/90 dark:hover:bg-zinc-800/40 transition-colors">
                          <td className="hidden sm:table-cell py-2.5 px-3 font-mono tabular-nums text-zinc-500 dark:text-zinc-400 whitespace-nowrap">
                            {formatDateTime(String(l.created_at))}
                          </td>
                          <td className="hidden md:table-cell py-2.5 px-3 text-zinc-800 dark:text-zinc-200">
                            {String(l.actor_email || 'System')}
                          </td>
                          <td className="py-2.5 px-3 min-w-0">
                            <div className="font-mono text-zinc-950 dark:text-zinc-50 truncate">{String(l.action)}</div>
                            <div className="md:hidden text-[11px] text-zinc-500 dark:text-zinc-400 mt-0.5 truncate">
                              {String(l.actor_email || 'System')} · {formatDateTime(String(l.created_at))}
                            </div>
                          </td>
                          <td className="hidden lg:table-cell py-2.5 px-3 font-mono text-zinc-500 dark:text-zinc-400">
                            {String(l.resource_type)} {l.resource_id ? `· ${String(l.resource_id).slice(0, 12)}` : ''}
                          </td>
                          <td className="py-2.5 px-3">
                            <StatusIndicator status={String(l.status)} />
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              )}
            </div>
          )}

          {logTab === 'sync' && (
            <div>
              {!activity || activity.syncErrors.length === 0 ? (
                <EmptyState
                  icon={RefreshCw}
                  title="No active account synchronization failures"
                  description="All connected Cloudflare accounts synced cleanly without API or token errors."
                />
              ) : (
                <div className="space-y-2.5 text-xs">
                  {activity.syncErrors.map((s) => (
                    <FeedbackBanner
                      key={String(s.id)}
                      variant="error"
                      title={`${String(s.account_name)} (${String(s.cf_account_id)})`}
                      message={String(s.sync_error || s.status_message)}
                    />
                  ))}
                </div>
              )}
            </div>
          )}

          {logTab === 'analytics' && (
            <div className="space-y-6 text-xs">
              <Card variant="compact" padding="sm">
                <div className="flex flex-wrap items-end justify-between gap-3">
                  <div className="flex flex-wrap items-end gap-3">
                    <FormField id={`${baseId}-an-acct`} label="Account">
                      <Select
                        id={`${baseId}-an-acct`}
                        compact
                        value={analyticsAccountId}
                        onChange={(e) => setAnalyticsAccountId(e.target.value)}
                      >
                        {connectedAccounts.length === 0 && <option value="">No connected accounts</option>}
                        {connectedAccounts.map((a) => (
                          <option key={a.id} value={a.id}>
                            {a.alias || a.accountName}
                          </option>
                        ))}
                      </Select>
                    </FormField>
                    <FormField id={`${baseId}-an-script`} label="Script Filter (Optional)">
                      <Input
                        id={`${baseId}-an-script`}
                        type="text"
                        compact
                        mono
                        value={analyticsScriptName}
                        onChange={(e) => setAnalyticsScriptName(e.target.value)}
                        placeholder="All scripts"
                      />
                    </FormField>
                    <FormField id={`${baseId}-an-window`} label="Window">
                      <Select
                        id={`${baseId}-an-window`}
                        compact
                        value={analyticsHours}
                        onChange={(e) => setAnalyticsHours(Number(e.target.value))}
                      >
                        <option value={6}>Last 6 hours</option>
                        <option value={24}>Last 24 hours</option>
                        <option value={72}>Last 72 hours</option>
                        <option value={168}>Last 7 days</option>
                      </Select>
                    </FormField>
                  </div>
                  <Button
                    variant="outline"
                    size="sm"
                    onClick={loadAnalyticsAndTails}
                    disabled={obsBusy}
                  >
                    <RefreshCw className={`w-3.5 h-3.5 ${obsBusy ? 'animate-spin' : ''}`} />
                    <span>Query GraphQL</span>
                  </Button>
                </div>
              </Card>

              {obsFeedback && (
                <FeedbackBanner variant="error" message={obsFeedback} onDismiss={() => setObsFeedback(null)} />
              )}

              {analytics?.graphqlError && (
                <FeedbackBanner variant="warning" message={`Cloudflare GraphQL notice: ${analytics.graphqlError}`} />
              )}

              <div className="grid grid-cols-1 min-[420px]:grid-cols-2 md:grid-cols-3 lg:grid-cols-5 gap-3">
                <MetricCard variant="neutral" label="Edge Requests" value={analytics?.summary.requests ?? 0} />
                <MetricCard
                  variant={(analytics?.summary.errorRatePercent ?? 0) > 1 ? 'rose' : 'neutral'}
                  label="Edge Error Rate"
                  value={`${analytics?.summary.errorRatePercent ?? 0}%`}
                />
                <MetricCard
                  variant="neutral"
                  label="CPU P99"
                  value={`${analytics?.summary.cpuTimeP99Us ?? 0} us`}
                />
                <MetricCard
                  variant="neutral"
                  label="Proxy Gateway Req"
                  value={analytics?.proxyTelemetry.totalRequests ?? 0}
                />
                <MetricCard
                  variant="neutral"
                  label="Proxy Avg Latency"
                  value={`${analytics?.proxyTelemetry.avgLatencyMs ?? 0} ms`}
                />
              </div>

              <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
                <ChartCard
                  title="Edge Request & Error Trend"
                  subtitle={`Hourly Cloudflare GraphQL telemetry (${analyticsHours}h window)`}
                  icon={Activity}
                  variant="neutral"
                  loading={obsBusy && !analytics}
                  empty={!analytics || analytics.buckets.length === 0}
                  emptyTitle="No hourly GraphQL buckets returned"
                  emptyDescription="Query a connected Cloudflare account with active Worker traffic to visualize hourly request and error trends."
                >
                  {analytics && analytics.buckets.length > 0 && (
                    <AreaTrendChart
                      points={[...analytics.buckets]
                        .slice(0, 24)
                        .reverse()
                        .map((b) => ({
                          label: b.datetimeHour.slice(11, 16) || b.datetimeHour,
                          primary: b.requests,
                          secondary: b.errors,
                        }))}
                      primaryLabel="Requests"
                      secondaryLabel="Errors"
                      primaryColor={CHART_COLORS.orange}
                      secondaryColor={CHART_COLORS.rose}
                      unit="req"
                    />
                  )}
                </ChartCard>

                <ChartCard
                  title="CPU P99 Latency by Bucket"
                  subtitle="Microseconds (P50 baseline vs P99 tail)"
                  icon={Gauge}
                  variant="neutral"
                  loading={obsBusy && !analytics}
                  empty={!analytics || analytics.buckets.length === 0}
                  emptyTitle="No CPU execution metrics yet"
                  emptyDescription="When Cloudflare GraphQL returns invocation buckets, P50/P99 CPU times render here."
                >
                  {analytics && analytics.buckets.length > 0 && (
                    <HorizontalBarChart
                      items={analytics.buckets.slice(0, 6).map((b) => ({
                        label: `${b.scriptName} · ${b.datetimeHour.slice(11, 16) || b.datetimeHour}`,
                        value: b.cpuTimeP50Us,
                        secondaryValue: Math.max(0, b.cpuTimeP99Us - b.cpuTimeP50Us),
                        color: CHART_COLORS.cyan,
                        secondaryColor: CHART_COLORS.violet,
                      }))}
                      primaryLabel="CPU P50"
                      secondaryLabel="Tail P99 Delta"
                      unit="us"
                    />
                  )}
                </ChartCard>
              </div>

              {analytics && analytics.buckets.length > 0 && (
                <div className="overflow-x-auto border border-zinc-200 dark:border-zinc-800 rounded-xl">
                  <table className="w-full text-left border-collapse">
                    <thead>
                      <tr className="border-b border-zinc-200 dark:border-zinc-800 bg-zinc-50/80 dark:bg-zinc-950/60 text-zinc-500 dark:text-zinc-400">
                        <th className="py-2.5 px-3 font-medium">Hour</th>
                        <th className="py-2.5 px-3 font-medium">Script</th>
                        <th className="py-2.5 px-3 font-medium text-right">Requests</th>
                        <th className="py-2.5 px-3 font-medium text-right">Errors</th>
                        <th className="py-2.5 px-3 font-medium text-right">CPU P50 / P99 (us)</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-zinc-100 dark:divide-zinc-800/80">
                      {analytics.buckets.slice(0, 24).map((b, i) => (
                        <tr key={i} className="hover:bg-zinc-50/90 dark:hover:bg-zinc-800/40 transition-colors">
                          <td className="py-2 px-3 font-mono tabular-nums text-zinc-500 dark:text-zinc-400 whitespace-nowrap">
                            {formatDateTime(b.datetimeHour)}
                          </td>
                          <td className="py-2 px-3 font-mono text-zinc-950 dark:text-zinc-50">{b.scriptName}</td>
                          <td className="py-2 px-3 text-right font-mono tabular-nums">{b.requests}</td>
                          <td className="py-2 px-3 text-right font-mono tabular-nums">{b.errors}</td>
                          <td className="py-2 px-3 text-right font-mono tabular-nums">
                            {b.cpuTimeP50Us} / {b.cpuTimeP99Us}
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              )}

              <LiveTailPanel
                accounts={accounts}
                projects={projects}
                selectedAccountId={analyticsAccountId}
                tailSessions={tailSessions}
                canWrite={canWrite}
                initialScriptName={liveTailScriptName}
                onRefreshSessions={loadAnalyticsAndTails}
                onRequestCloseTail={(ts) =>
                  setConfirmAction({ type: 'close-tail', id: ts.id, scriptName: ts.script_name })
                }
              />
            </div>
          )}

          {logTab === 'alerts' && (
            <div className="space-y-6 text-xs">
              {hookFeedback && (
                <FeedbackBanner
                  variant={hookFeedback.type}
                  message={hookFeedback.message}
                  onDismiss={() => setHookFeedback(null)}
                />
              )}

              {isAdmin && (
                <Card variant="compact" padding="md">
                  <form onSubmit={handleCreateWebhook} className="space-y-4">
                    <div className="font-semibold text-sm text-zinc-950 dark:text-zinc-50 flex items-center gap-2">
                      <Bell className="w-4 h-4 text-orange-600 dark:text-orange-400 shrink-0" />
                      <span>Add Alert Webhook (Slack, Discord, or HMAC-Signed JSON)</span>
                    </div>
                    <div className="grid grid-cols-1 md:grid-cols-4 gap-3">
                      <Input
                        type="text"
                        required
                        aria-label="Webhook channel name"
                        value={newHookName}
                        onChange={(e) => setNewHookName(e.target.value)}
                        placeholder="Ops Slack Channel"
                      />
                      <Select
                        aria-label="Webhook provider"
                        value={newHookProvider}
                        onChange={(e) => setNewHookProvider(e.target.value as 'slack' | 'discord' | 'webhook')}
                      >
                        <option value="slack">Slack Incoming Webhook</option>
                        <option value="discord">Discord Webhook</option>
                        <option value="webhook">Custom JSON Webhook</option>
                      </Select>
                      <Input
                        type="url"
                        required
                        mono
                        aria-label="Webhook target URL"
                        value={newHookUrl}
                        onChange={(e) => setNewHookUrl(e.target.value)}
                        placeholder="https://hooks.slack.com/services/..."
                      />
                      <Input
                        type="password"
                        mono
                        aria-label="HMAC signing secret"
                        value={newHookSecret}
                        onChange={(e) => setNewHookSecret(e.target.value)}
                        placeholder="Signing secret (optional)"
                      />
                    </div>
                    <div className="flex flex-wrap items-center justify-between gap-3">
                      <div className="flex flex-wrap gap-3">
                        {(availableEvents.length > 0
                          ? availableEvents
                          : [
                              'deployment.failed',
                              'worker.drift_detected',
                              'proxy.unhealthy',
                              'canary.auto_rollback',
                              'git.deploy_triggered',
                              'account.token_expiring',
                              'app.health_failed',
                              'app.health_degraded',
                              'app.health_recovered',
                              'incident.opened',
                              'incident.acknowledged',
                              'incident.resolved',
                            ]
                        ).map((ev) => {
                          const checked = newHookEvents.includes(ev);
                          return (
                            <label
                              key={ev}
                              className="inline-flex items-center gap-1.5 cursor-pointer font-mono text-zinc-700 dark:text-zinc-300"
                            >
                              <input
                                type="checkbox"
                                checked={checked}
                                onChange={(e) =>
                                  setNewHookEvents((prev) =>
                                    e.target.checked ? [...prev, ev] : prev.filter((x) => x !== ev)
                                  )
                                }
                                className="accent-orange-600"
                              />
                              <span>{ev}</span>
                            </label>
                          );
                        })}
                      </div>
                      <Button type="submit" variant="primary" size="sm">
                        <Plus className="w-3.5 h-3.5" />
                        <span>Add Webhook</span>
                      </Button>
                    </div>
                  </form>
                </Card>
              )}

              {alertsLoading && webhooks.length === 0 ? (
                <TableSkeleton rows={3} columns={5} />
              ) : webhooks.length === 0 ? (
                <EmptyState
                  icon={Bell}
                  title="No alert webhooks configured"
                  description="Register a Slack, Discord, or signed JSON webhook endpoint above to receive failure and rollback notifications."
                />
              ) : (
                <div className="overflow-x-auto border border-zinc-200 dark:border-zinc-800 rounded-xl">
                  <table className="w-full text-left border-collapse">
                    <thead>
                      <tr className="border-b border-zinc-200 dark:border-zinc-800 bg-zinc-50/80 dark:bg-zinc-950/60 text-zinc-500 dark:text-zinc-400">
                        <th className="py-2.5 px-3 font-medium">Channel</th>
                        <th className="py-2.5 px-3 font-medium">Events</th>
                        <th className="py-2.5 px-3 font-medium">Last Delivery</th>
                        <th className="py-2.5 px-3 font-medium">Status</th>
                        <th className="py-2.5 px-3 font-medium text-right">Actions</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-zinc-100 dark:divide-zinc-800/80">
                      {webhooks.map((w) => (
                        <tr key={w.id} className="hover:bg-zinc-50/90 dark:hover:bg-zinc-800/40 transition-colors">
                          <td className="py-2.5 px-3">
                            <div className="font-medium text-zinc-950 dark:text-zinc-50">
                              {w.name} · <span className="font-mono text-zinc-500 dark:text-zinc-400">{w.provider}</span>
                            </div>
                            <div className="font-mono text-[11px] text-zinc-500 dark:text-zinc-400 truncate max-w-xs">
                              {w.target_url}
                            </div>
                          </td>
                          <td className="py-2.5 px-3 font-mono text-[11px] text-zinc-500 dark:text-zinc-400">
                            {w.events.join(', ')}
                          </td>
                          <td className="py-2.5 px-3 font-mono tabular-nums text-[11px] text-zinc-500 dark:text-zinc-400">
                            {w.last_triggered_at
                              ? `${formatDateTime(w.last_triggered_at)} (HTTP ${w.last_status_code ?? '—'})`
                              : 'Never'}
                          </td>
                          <td className="py-2.5 px-3">
                            <StatusIndicator status={w.enabled ? 'active' : 'disabled'} />
                          </td>
                          <td className="py-2.5 px-3 text-right whitespace-nowrap">
                            {isAdmin && (
                              <div className="inline-flex items-center gap-1.5">
                                <Button variant="outline" size="xs" onClick={() => handleTestWebhook(w.id)}>
                                  <Play className="w-3 h-3" />
                                  <span>Test</span>
                                </Button>
                                <Button variant="outline" size="xs" onClick={() => handleToggleWebhook(w)}>
                                  {w.enabled ? 'Pause' : 'Enable'}
                                </Button>
                                <Button
                                  variant="ghost"
                                  size="xs"
                                  onClick={() => setConfirmAction({ type: 'delete-webhook', id: w.id, name: w.name })}
                                  aria-label={`Delete webhook ${w.name}`}
                                  className="text-red-600 dark:text-red-400 hover:bg-red-50 dark:hover:bg-red-950/30"
                                >
                                  <Trash2 className="w-3.5 h-3.5" />
                                </Button>
                              </div>
                            )}
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              )}

              {alertDeliveries.length > 0 && (
                <div className="pt-4 border-t border-zinc-200 dark:border-zinc-800 space-y-2.5">
                  <div className="font-semibold text-sm text-zinc-950 dark:text-zinc-50">Recent Alert Deliveries</div>
                  <div className="overflow-x-auto border border-zinc-200 dark:border-zinc-800 rounded-xl">
                    <table className="w-full text-left border-collapse">
                      <thead>
                        <tr className="border-b border-zinc-200 dark:border-zinc-800 bg-zinc-50/80 dark:bg-zinc-950/60 text-zinc-500 dark:text-zinc-400">
                          <th className="py-2 px-3 font-medium">Timestamp</th>
                          <th className="py-2 px-3 font-medium">Webhook</th>
                          <th className="py-2 px-3 font-medium">Event · Title</th>
                          <th className="py-2 px-3 font-medium">Result</th>
                        </tr>
                      </thead>
                      <tbody className="divide-y divide-zinc-100 dark:divide-zinc-800/80">
                        {alertDeliveries.map((ad) => (
                          <tr key={ad.id} className="hover:bg-zinc-50/90 dark:hover:bg-zinc-800/40 transition-colors">
                            <td className="py-2 px-3 font-mono tabular-nums text-zinc-500 dark:text-zinc-400 whitespace-nowrap">
                              {formatDateTime(ad.created_at)}
                            </td>
                            <td className="py-2 px-3">
                              {ad.webhook_name} · <span className="font-mono text-zinc-500 dark:text-zinc-400">{ad.provider}</span>
                            </td>
                            <td className="py-2 px-3">
                              <span className="font-mono">{ad.event_type}</span> · {ad.title}
                            </td>
                            <td className="py-2 px-3">
                              <StatusIndicator status={ad.status === 'sent' ? 'success' : 'failed'} />
                              {ad.error_message && (
                                <div className="text-[11px] text-red-600 dark:text-red-400">{ad.error_message}</div>
                              )}
                            </td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                </div>
              )}
            </div>
          )}
        </div>
      </Card>

      <ConfirmDialog
        open={confirmAction !== null}
        onClose={() => !confirmBusy && setConfirmAction(null)}
        onConfirm={executeConfirmAction}
        busy={confirmBusy}
        variant={confirmAction?.type === 'close-tail' ? 'warning' : 'danger'}
        title={confirmAction?.type === 'close-tail' ? 'Close Live Tail Session' : 'Delete Alert Webhook'}
        message={
          confirmAction?.type === 'close-tail'
            ? 'Closing this live tail session terminates its WebSocket and SSE streams immediately.'
            : 'Deleting this webhook stops all future incident and rollback alerts to this endpoint.'
        }
        detail={confirmAction?.type === 'close-tail' ? confirmAction.scriptName : confirmAction?.name}
        confirmLabel={confirmAction?.type === 'close-tail' ? 'Close Tail Session' : 'Delete Webhook'}
      />

      <ErrorDoctorDrawer
        open={doctorTarget !== null}
        onClose={() => setDoctorTarget(null)}
        incidentId={doctorTarget?.incidentId}
        projectId={doctorTarget?.projectId}
        canUseAi={canUseAi}
        onNavigateTab={onNavigateTab}
        onOpenApplication={onOpenApplication}
        onOpenDeployments={onOpenDeploymentsForProject}
        onOpenLogs={(pid) => {
          setLogsProjectFilter(pid);
          setLogTab('logs');
        }}
      />
    </div>
  );
}

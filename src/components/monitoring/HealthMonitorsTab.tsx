import React, { useCallback, useEffect, useId, useState } from 'react';
import {
  Activity,
  AlertCircle,
  AlertTriangle,
  CheckCircle2,
  Clock,
  HelpCircle,
  Play,
  RefreshCw,
  Settings,
  Stethoscope,
} from 'lucide-react';
import { apiFetch, formatRelativeTime } from '../../lib/api';
import type {
  ApplicationMonitoringConfigRecord,
  MonitoringState,
  WorkerProject,
} from '../../types/api';
import { Button } from '../ui/Button';
import { Card } from '../ui/Card';
import { EmptyState } from '../ui/EmptyState';
import { FeedbackBanner } from '../ui/FeedbackBanner';
import { FormField, Input, Select } from '../ui/FormControls';
import { TableSkeleton } from '../ui/Skeleton';
import { useToast } from '../ui/ToastProvider';

interface HealthMonitorsTabProps {
  projects?: WorkerProject[];
  canWrite: boolean;
  onOpenDiagnoseProject: (projectId: string) => void;
}

function monitorStateDisplay(state: MonitoringState): {
  label: string;
  className: string;
  Icon: typeof CheckCircle2;
} {
  switch (state) {
    case 'healthy':
      return { label: 'Healthy', className: 'text-emerald-700 dark:text-emerald-300', Icon: CheckCircle2 };
    case 'degraded':
      return { label: 'Degraded', className: 'text-amber-700 dark:text-amber-300', Icon: AlertTriangle };
    case 'failed':
      return { label: 'Failed', className: 'text-rose-700 dark:text-rose-300', Icon: AlertCircle };
    case 'unavailable':
      return { label: 'Probe unavailable', className: 'text-amber-700 dark:text-amber-300', Icon: AlertTriangle };
    case 'not_yet_checked':
      return { label: 'Not yet checked', className: 'text-zinc-600 dark:text-zinc-400', Icon: Clock };
    default:
      return { label: 'Not configured', className: 'text-zinc-500 dark:text-zinc-400', Icon: HelpCircle };
  }
}

export function HealthMonitorsTab({
  projects = [],
  canWrite,
  onOpenDiagnoseProject,
}: HealthMonitorsTabProps) {
  const toast = useToast();
  const baseId = useId();
  const [monitors, setMonitors] = useState<ApplicationMonitoringConfigRecord[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [runningSweep, setRunningSweep] = useState(false);

  const [editingProjectId, setEditingProjectId] = useState<string>('');
  const [formEnabled, setFormEnabled] = useState(true);
  const [formInterval, setFormInterval] = useState(300);
  const [formTargetUrl, setFormTargetUrl] = useState('');
  const [formExpectedMin, setFormExpectedMin] = useState(200);
  const [formExpectedMax, setFormExpectedMax] = useState(399);
  const [formSubstring, setFormSubstring] = useState('');
  const [formLatencyMs, setFormLatencyMs] = useState(3000);
  const [formFailThreshold, setFormFailThreshold] = useState(2);
  const [formRecoveryThreshold, setFormRecoveryThreshold] = useState(2);
  const [formNotifyFail, setFormNotifyFail] = useState(true);
  const [formNotifyRecover, setFormNotifyRecover] = useState(true);
  const [formNotifyEmail, setFormNotifyEmail] = useState('');
  const [savingConfig, setSavingConfig] = useState(false);

  const loadMonitors = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const res = await apiFetch<{ monitors: ApplicationMonitoringConfigRecord[] }>('/api/monitoring/monitors');
      setMonitors(res.monitors || []);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to load scheduled health monitors.');
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    loadMonitors().catch(() => undefined);
  }, [loadMonitors]);

  const populateFormFromMonitor = (m: ApplicationMonitoringConfigRecord) => {
    setEditingProjectId(m.projectId);
    setFormEnabled(m.enabled);
    setFormInterval(m.intervalSeconds);
    setFormTargetUrl(m.targetUrl || '');
    setFormExpectedMin(m.expectedStatusMin);
    setFormExpectedMax(m.expectedStatusMax);
    setFormSubstring(m.expectedBodySubstring || '');
    setFormLatencyMs(m.latencyDegradedMs);
    setFormFailThreshold(m.failureThreshold);
    setFormRecoveryThreshold(m.recoveryThreshold);
    setFormNotifyFail(m.notifyOnFailure);
    setFormNotifyRecover(m.notifyOnRecovery);
    setFormNotifyEmail(m.notifyEmail || '');
  };

  const handleSelectProjectForNewMonitor = (projectId: string) => {
    setEditingProjectId(projectId);
    const existing = monitors.find((m) => m.projectId === projectId);
    if (existing) {
      populateFormFromMonitor(existing);
      return;
    }
    setFormEnabled(true);
    setFormInterval(300);
    setFormTargetUrl('');
    setFormExpectedMin(200);
    setFormExpectedMax(399);
    setFormSubstring('');
    setFormLatencyMs(3000);
    setFormFailThreshold(2);
    setFormRecoveryThreshold(2);
    setFormNotifyFail(true);
    setFormNotifyRecover(true);
    setFormNotifyEmail('');
  };

  const handleSaveMonitor = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!editingProjectId) return;
    setSavingConfig(true);
    setError(null);
    try {
      await apiFetch(`/api/monitoring/monitors/${encodeURIComponent(editingProjectId)}`, {
        method: 'PUT',
        body: JSON.stringify({
          enabled: formEnabled,
          intervalSeconds: Number(formInterval),
          targetUrl: formTargetUrl.trim() || null,
          expectedStatusMin: Number(formExpectedMin),
          expectedStatusMax: Number(formExpectedMax),
          expectedBodySubstring: formSubstring.trim() || null,
          latencyDegradedMs: Number(formLatencyMs),
          failureThreshold: Number(formFailThreshold),
          recoveryThreshold: Number(formRecoveryThreshold),
          notifyOnFailure: formNotifyFail,
          notifyOnRecovery: formNotifyRecover,
          notifyEmail: formNotifyEmail.trim() || null,
        }),
      });
      toast.success('Scheduled monitor configuration saved.');
      setEditingProjectId('');
      await loadMonitors();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to save monitor configuration.');
    } finally {
      setSavingConfig(false);
    }
  };

  const handleRunSweep = async (forceDue: boolean) => {
    setRunningSweep(true);
    setError(null);
    try {
      const res = await apiFetch<{
        summary: {
          dueCount: number;
          executedCount: number;
          skippedLockedCount: number;
          healthyCount: number;
          degradedCount: number;
          failedCount: number;
          unavailableCount: number;
          incidentsOpened: number;
          incidentsResolved: number;
        };
      }>('/api/monitoring/monitors/run-scheduled', {
        method: 'POST',
        body: JSON.stringify({ forceDue }),
      });
      const s = res.summary;
      toast.success(
        `Monitor sweep finished: ${s.executedCount} checked (${s.healthyCount} healthy, ${s.degradedCount} degraded, ${s.failedCount} failed, ${s.unavailableCount} unavailable${s.skippedLockedCount > 0 ? `, ${s.skippedLockedCount} locked` : ''}).`
      );
      await loadMonitors();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to run scheduled health check sweep.');
    } finally {
      setRunningSweep(false);
    }
  };

  return (
    <div className="space-y-5 text-xs">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h3 className="text-sm font-semibold text-zinc-950 dark:text-zinc-50 flex items-center gap-2">
            <Activity className="w-4 h-4 text-orange-600 dark:text-orange-400" aria-hidden="true" />
            <span>Scheduled Website Health Monitors</span>
          </h3>
          <p className="text-zinc-500 dark:text-zinc-400 mt-0.5">
            SSRF-hardened periodic HTTPS probes with atomic anti-overlap locks, TLS certificate expiry checks, and failure thresholds.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <Button variant="outline" size="xs" onClick={loadMonitors} disabled={loading}>
            <RefreshCw className={`w-3.5 h-3.5 ${loading ? 'animate-spin' : ''}`} aria-hidden="true" />
            <span>Refresh</span>
          </Button>
          {canWrite && (
            <>
              {projects.length > 0 && !editingProjectId && (
                <Button
                  variant="outline"
                  size="xs"
                  onClick={() => handleSelectProjectForNewMonitor(projects[0].id)}
                >
                  <Settings className="w-3.5 h-3.5" aria-hidden="true" />
                  <span>Configure App Monitor</span>
                </Button>
              )}
              <Button
                variant="primary"
                size="xs"
                loading={runningSweep}
                onClick={() => handleRunSweep(true)}
              >
                <Play className="w-3.5 h-3.5" aria-hidden="true" />
                <span>Run Due &amp; Active Monitors</span>
              </Button>
            </>
          )}
        </div>
      </div>

      {error && <FeedbackBanner variant="error" message={error} onDismiss={() => setError(null)} />}

      {/* Editor Form */}
      {canWrite && editingProjectId && (
        <Card variant="compact" padding="md">
          <form onSubmit={handleSaveMonitor} className="space-y-4">
            <div className="flex items-center justify-between gap-2">
              <div className="font-semibold text-sm text-zinc-950 dark:text-zinc-50">
                Configure Scheduled Health Monitor
              </div>
              <Button variant="ghost" size="xs" onClick={() => setEditingProjectId('')}>
                Cancel
              </Button>
            </div>

            <div className="grid grid-cols-1 md:grid-cols-3 gap-3">
              <FormField id={`${baseId}-proj`} label="Application">
                <Select
                  id={`${baseId}-proj`}
                  value={editingProjectId}
                  onChange={(e) => handleSelectProjectForNewMonitor(e.target.value)}
                >
                  {projects.map((p) => (
                    <option key={p.id} value={p.id}>
                      {p.name} ({p.slug})
                    </option>
                  ))}
                  {!projects.some((p) => p.id === editingProjectId) && (
                    <option value={editingProjectId}>{editingProjectId}</option>
                  )}
                </Select>
              </FormField>

              <FormField id={`${baseId}-url`} label="Target URL (HTTPS, optional auto-detect)">
                <Input
                  id={`${baseId}-url`}
                  type="url"
                  mono
                  value={formTargetUrl}
                  onChange={(e) => setFormTargetUrl(e.target.value)}
                  placeholder="https://app.example.com/health"
                />
              </FormField>

              <FormField id={`${baseId}-interval`} label="Check Interval (60s – 86400s)">
                <Select
                  id={`${baseId}-interval`}
                  value={formInterval}
                  onChange={(e) => setFormInterval(Number(e.target.value))}
                >
                  <option value={60}>Every 1 minute (60s)</option>
                  <option value={300}>Every 5 minutes (300s)</option>
                  <option value={900}>Every 15 minutes (900s)</option>
                  <option value={1800}>Every 30 minutes (1800s)</option>
                  <option value={3600}>Every 1 hour (3600s)</option>
                  <option value={21600}>Every 6 hours (21600s)</option>
                </Select>
              </FormField>
            </div>

            <div className="grid grid-cols-2 md:grid-cols-5 gap-3">
              <FormField id={`${baseId}-smin`} label="HTTP Min">
                <Input
                  id={`${baseId}-smin`}
                  type="number"
                  min={100}
                  max={599}
                  value={formExpectedMin}
                  onChange={(e) => setFormExpectedMin(Number(e.target.value))}
                />
              </FormField>
              <FormField id={`${baseId}-smax`} label="HTTP Max">
                <Input
                  id={`${baseId}-smax`}
                  type="number"
                  min={100}
                  max={599}
                  value={formExpectedMax}
                  onChange={(e) => setFormExpectedMax(Number(e.target.value))}
                />
              </FormField>
              <FormField id={`${baseId}-lat`} label="Degraded Latency (ms)">
                <Input
                  id={`${baseId}-lat`}
                  type="number"
                  min={200}
                  max={30000}
                  value={formLatencyMs}
                  onChange={(e) => setFormLatencyMs(Number(e.target.value))}
                />
              </FormField>
              <FormField id={`${baseId}-failt`} label="Failure Threshold">
                <Input
                  id={`${baseId}-failt`}
                  type="number"
                  min={1}
                  max={10}
                  value={formFailThreshold}
                  onChange={(e) => setFormFailThreshold(Number(e.target.value))}
                />
              </FormField>
              <FormField id={`${baseId}-rect`} label="Recovery Threshold">
                <Input
                  id={`${baseId}-rect`}
                  type="number"
                  min={1}
                  max={5}
                  value={formRecoveryThreshold}
                  onChange={(e) => setFormRecoveryThreshold(Number(e.target.value))}
                />
              </FormField>
            </div>

            <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
              <FormField id={`${baseId}-sub`} label="Expected Response Text (Optional)">
                <Input
                  id={`${baseId}-sub`}
                  type="text"
                  value={formSubstring}
                  onChange={(e) => setFormSubstring(e.target.value)}
                  placeholder="e.g. ok"
                />
              </FormField>
              <FormField id={`${baseId}-email`} label="Alert Notification Email (Optional)">
                <Input
                  id={`${baseId}-email`}
                  type="email"
                  value={formNotifyEmail}
                  onChange={(e) => setFormNotifyEmail(e.target.value)}
                  placeholder="oncall@example.com"
                />
              </FormField>
            </div>

            <div className="flex flex-wrap items-center justify-between gap-3 pt-1">
              <div className="flex flex-wrap items-center gap-4">
                <label className="inline-flex items-center gap-1.5 cursor-pointer">
                  <input
                    type="checkbox"
                    checked={formEnabled}
                    onChange={(e) => setFormEnabled(e.target.checked)}
                    className="accent-orange-600"
                  />
                  <span>Enable scheduled checks</span>
                </label>
                <label className="inline-flex items-center gap-1.5 cursor-pointer">
                  <input
                    type="checkbox"
                    checked={formNotifyFail}
                    onChange={(e) => setFormNotifyFail(e.target.checked)}
                    className="accent-orange-600"
                  />
                  <span>Notify on failure</span>
                </label>
                <label className="inline-flex items-center gap-1.5 cursor-pointer">
                  <input
                    type="checkbox"
                    checked={formNotifyRecover}
                    onChange={(e) => setFormNotifyRecover(e.target.checked)}
                    className="accent-orange-600"
                  />
                  <span>Notify on recovery</span>
                </label>
              </div>
              <Button type="submit" variant="primary" size="sm" loading={savingConfig}>
                Save Monitor
              </Button>
            </div>
          </form>
        </Card>
      )}

      {/* Monitors Table */}
      {loading && monitors.length === 0 ? (
        <TableSkeleton rows={4} columns={6} />
      ) : monitors.length === 0 ? (
        <EmptyState
          icon={Activity}
          title="No scheduled health monitors configured"
          description="Enable scheduled HTTPS monitoring on any Site & App to detect outages, slow responses, or expiring TLS certificates automatically."
        />
      ) : (
        <div className="overflow-x-auto border border-zinc-200 dark:border-zinc-800 rounded-xl">
          <table className="w-full text-left border-collapse">
            <thead>
              <tr className="border-b border-zinc-200 dark:border-zinc-800 bg-zinc-50/80 dark:bg-zinc-950/60 text-zinc-500 dark:text-zinc-400">
                <th className="py-2.5 px-3 font-medium">Application · Target</th>
                <th className="py-2.5 px-3 font-medium">State</th>
                <th className="py-2.5 px-3 font-medium">Interval / Policy</th>
                <th className="py-2.5 px-3 font-medium">Last Probe &amp; TLS</th>
                <th className="py-2.5 px-3 font-medium">Failures</th>
                <th className="py-2.5 px-3 font-medium text-right">Actions</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-zinc-100 dark:divide-zinc-800/80">
              {monitors.map((m) => {
                const st = monitorStateDisplay(m.currentState);
                const StIcon = st.Icon;
                return (
                  <tr key={m.id} className="hover:bg-zinc-50/90 dark:hover:bg-zinc-800/40 transition-colors">
                    <td className="py-2.5 px-3">
                      <div className="font-semibold text-zinc-950 dark:text-zinc-50">
                        {m.projectName || m.projectId}
                        {!m.enabled && (
                          <span className="ml-2 text-[11px] font-normal text-zinc-500">(Paused)</span>
                        )}
                      </div>
                      <div className="font-mono text-[11px] text-zinc-500 dark:text-zinc-400 truncate max-w-xs">
                        {m.targetUrl || 'Auto-resolve from routing'}
                      </div>
                    </td>
                    <td className="py-2.5 px-3 whitespace-nowrap">
                      <span className={`inline-flex items-center gap-1 font-medium ${st.className}`}>
                        <StIcon className="w-3.5 h-3.5" aria-hidden="true" />
                        <span>{st.label}</span>
                      </span>
                      {m.lastError && (
                        <div className="text-[11px] text-rose-600 dark:text-rose-400 max-w-[200px] truncate">
                          {m.lastError}
                        </div>
                      )}
                    </td>
                    <td className="py-2.5 px-3 font-mono tabular-nums text-zinc-600 dark:text-zinc-400 whitespace-nowrap">
                      <div>Every {m.intervalSeconds}s</div>
                      <div className="text-[11px]">
                        Fail {m.failureThreshold}x · Recover {m.recoveryThreshold}x
                      </div>
                    </td>
                    <td className="py-2.5 px-3 tabular-nums text-zinc-600 dark:text-zinc-400">
                      <div>
                        {m.lastCheckAt ? formatRelativeTime(m.lastCheckAt) : 'Never'}
                        {m.lastHttpStatus ? ` · HTTP ${m.lastHttpStatus}` : ''}
                        {m.lastLatencyMs != null ? ` (${m.lastLatencyMs}ms)` : ''}
                      </div>
                      <div className="text-[11px]">
                        TLS: {m.lastTlsStatus || 'unverified'}
                        {m.lastTlsExpiresAt ? ` · exp ${m.lastTlsExpiresAt.slice(0, 10)}` : ''}
                      </div>
                    </td>
                    <td className="py-2.5 px-3 font-mono tabular-nums">
                      {m.consecutiveFailures > 0 ? (
                        <span className="text-rose-600 dark:text-rose-400 font-semibold">
                          {m.consecutiveFailures} consecutive
                        </span>
                      ) : (
                        <span className="text-zinc-500">0</span>
                      )}
                    </td>
                    <td className="py-2.5 px-3 text-right whitespace-nowrap">
                      <div className="inline-flex items-center gap-1.5">
                        <Button
                          variant="outline"
                          size="xs"
                          onClick={() => onOpenDiagnoseProject(m.projectId)}
                        >
                          <Stethoscope className="w-3 h-3" aria-hidden="true" />
                          <span>Diagnose</span>
                        </Button>
                        {canWrite && (
                          <Button
                            variant="ghost"
                            size="xs"
                            onClick={() => populateFormFromMonitor(m)}
                          >
                            Edit
                          </Button>
                        )}
                      </div>
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      )}
    </div>
  );
}

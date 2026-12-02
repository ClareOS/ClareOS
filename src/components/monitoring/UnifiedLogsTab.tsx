import React, { useCallback, useEffect, useState } from 'react';
import { ChevronDown, ChevronRight, FileText, RefreshCw, Terminal } from 'lucide-react';
import { apiFetch, formatDateTime } from '../../lib/api';
import type { UnifiedMonitoringLogEntry, WorkerProject } from '../../types/api';
import { Button } from '../ui/Button';
import { EmptyState } from '../ui/EmptyState';
import { FeedbackBanner } from '../ui/FeedbackBanner';
import { Input, Select } from '../ui/FormControls';
import { TableSkeleton } from '../ui/Skeleton';

interface UnifiedLogsTabProps {
  projects?: WorkerProject[];
  initialProjectId?: string | null;
  onSwitchToLiveTail?: (scriptName?: string | null) => void;
}

export function UnifiedLogsTab({
  projects = [],
  initialProjectId = null,
  onSwitchToLiveTail,
}: UnifiedLogsTabProps) {
  const [logs, setLogs] = useState<UnifiedMonitoringLogEntry[]>([]);
  const [auditIncluded, setAuditIncluded] = useState(true);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  const [source, setSource] = useState<
    'all' | 'deployment' | 'build' | 'proxy' | 'health_check' | 'incident' | 'audit'
  >('all');
  const [severity, setSeverity] = useState<'all' | 'error' | 'warning' | 'info' | 'success'>('all');
  const [projectId, setProjectId] = useState(initialProjectId || '');
  const [hours, setHours] = useState(168);
  const [search, setSearch] = useState('');
  const [expandedId, setExpandedId] = useState<string | null>(null);

  useEffect(() => {
    if (initialProjectId !== null && initialProjectId !== undefined) {
      setProjectId(initialProjectId);
    }
  }, [initialProjectId]);

  const loadLogs = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const params = new URLSearchParams({
        source,
        severity,
        hours: String(hours),
        limit: '100',
      });
      if (projectId) params.set('projectId', projectId);
      if (search.trim()) params.set('search', search.trim());
      const res = await apiFetch<{ logs: UnifiedMonitoringLogEntry[]; auditIncluded: boolean }>(
        `/api/monitoring/logs?${params.toString()}`
      );
      setLogs(res.logs || []);
      setAuditIncluded(Boolean(res.auditIncluded));
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to load unified logs.');
    } finally {
      setLoading(false);
    }
  }, [source, severity, projectId, hours, search]);

  useEffect(() => {
    loadLogs().catch(() => undefined);
  }, [loadLogs]);

  const selectedProjectSlug = projects.find((p) => p.id === projectId)?.slug || null;

  return (
    <div className="space-y-4 text-xs">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h3 className="text-sm font-semibold text-zinc-950 dark:text-zinc-50 flex items-center gap-2">
            <FileText className="w-4 h-4 text-orange-600 dark:text-orange-400" aria-hidden="true" />
            <span>Unified Operational &amp; Historical Logs</span>
          </h3>
          <p className="text-zinc-500 dark:text-zinc-400 mt-0.5">
            Correlated deployments, build runs, proxy gateway requests, website health probes, incident timelines, and audit logs.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <span className="text-[11px] text-zinc-500 dark:text-zinc-400">
            {auditIncluded
              ? 'Audit log entries included'
              : 'Audit entries omitted (requires audit.read permission)'}
          </span>
          {onSwitchToLiveTail && (
            <Button variant="outline" size="xs" onClick={() => onSwitchToLiveTail(selectedProjectSlug)}>
              <Terminal className="w-3.5 h-3.5" aria-hidden="true" />
              <span>Real-Time Worker Live Tail</span>
            </Button>
          )}
        </div>
      </div>

      {/* Filters */}
      <div className="flex flex-wrap items-center gap-2">
        <Input
          type="text"
          compact
          aria-label="Search unified logs"
          value={search}
          onChange={(e) => setSearch(e.target.value)}
          placeholder="Search message, script, host..."
          className="w-full sm:w-56"
        />

        <Select
          compact
          aria-label="Filter by log source"
          value={source}
          onChange={(e) => setSource(e.target.value as typeof source)}
        >
          <option value="all">All sources</option>
          <option value="health_check">Health checks</option>
          <option value="incident">Incidents</option>
          <option value="deployment">Deployments</option>
          <option value="build">Builds</option>
          <option value="proxy">Proxy requests</option>
          {auditIncluded && <option value="audit">Audit logs</option>}
        </Select>

        <Select
          compact
          aria-label="Filter by severity"
          value={severity}
          onChange={(e) => setSeverity(e.target.value as typeof severity)}
        >
          <option value="all">All severities</option>
          <option value="error">Errors</option>
          <option value="warning">Warnings</option>
          <option value="success">Success</option>
          <option value="info">Info</option>
        </Select>

        {projects.length > 0 && (
          <Select
            compact
            aria-label="Filter by project"
            value={projectId}
            onChange={(e) => setProjectId(e.target.value)}
          >
            <option value="">All applications</option>
            {projects.map((p) => (
              <option key={p.id} value={p.id}>
                {p.name}
              </option>
            ))}
          </Select>
        )}

        <Select
          compact
          aria-label="Filter by time window"
          value={hours}
          onChange={(e) => setHours(Number(e.target.value))}
        >
          <option value={6}>Last 6 hours</option>
          <option value={24}>Last 24 hours</option>
          <option value={72}>Last 72 hours</option>
          <option value={168}>Last 7 days</option>
          <option value={720}>Last 30 days</option>
        </Select>

        <Button variant="outline" size="xs" onClick={loadLogs} disabled={loading}>
          <RefreshCw className={`w-3.5 h-3.5 ${loading ? 'animate-spin' : ''}`} aria-hidden="true" />
          <span>Refresh</span>
        </Button>
      </div>

      {error && <FeedbackBanner variant="error" message={error} onDismiss={() => setError(null)} />}

      {loading && logs.length === 0 ? (
        <TableSkeleton rows={6} columns={5} />
      ) : logs.length === 0 ? (
        <EmptyState
          icon={FileText}
          title="No unified logs matched your filters"
          description="Try expanding the lookback window or clearing source/severity filters. For real-time Worker console.log streaming, switch to Edge Analytics & Live Tail."
        />
      ) : (
        <div className="overflow-x-auto border border-zinc-200 dark:border-zinc-800 rounded-xl">
          <table className="w-full text-left border-collapse">
            <thead>
              <tr className="border-b border-zinc-200 dark:border-zinc-800 bg-zinc-50/80 dark:bg-zinc-950/60 text-zinc-500 dark:text-zinc-400">
                <th className="py-2.5 px-3 font-medium">Timestamp</th>
                <th className="py-2.5 px-3 font-medium">Source</th>
                <th className="py-2.5 px-3 font-medium">App / Context</th>
                <th className="py-2.5 px-3 font-medium">Event &amp; Message</th>
                <th className="py-2.5 px-3 font-medium">Severity</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-zinc-100 dark:divide-zinc-800/80">
              {logs.map((entry) => {
                const isExpanded = expandedId === entry.id;
                const metaEntries = Object.entries(entry.metadata || {}).filter(
                  ([, v]) => v !== null && v !== undefined && v !== ''
                );
                const cfVersion = entry.metadata?.cfVersionId ? String(entry.metadata.cfVersionId).slice(0, 8) : null;
                const envName = entry.metadata?.environmentName ? String(entry.metadata.environmentName) : null;

                return (
                  <React.Fragment key={entry.id}>
                    <tr className="hover:bg-zinc-50/90 dark:hover:bg-zinc-800/40 transition-colors">
                      <td className="py-2.5 px-3 font-mono tabular-nums text-zinc-500 dark:text-zinc-400 whitespace-nowrap">
                        {formatDateTime(entry.timestamp)}
                      </td>
                      <td className="py-2.5 px-3 font-mono text-zinc-700 dark:text-zinc-300 whitespace-nowrap">
                        {entry.source}
                      </td>
                      <td className="py-2.5 px-3 text-zinc-800 dark:text-zinc-200">
                        <div>{entry.projectName || entry.scriptName || '—'}</div>
                        {(envName || cfVersion) && (
                          <div className="font-mono text-[11px] text-zinc-500 dark:text-zinc-400">
                            {envName || ''}
                            {envName && cfVersion ? ' · ' : ''}
                            {cfVersion ? `v:${cfVersion}` : ''}
                          </div>
                        )}
                      </td>
                      <td className="py-2.5 px-3 max-w-md">
                        <div className="font-medium text-zinc-950 dark:text-zinc-50 flex items-center gap-1.5">
                          {metaEntries.length > 0 && (
                            <button
                              type="button"
                              onClick={() => setExpandedId(isExpanded ? null : entry.id)}
                              aria-label={isExpanded ? 'Collapse log metadata' : 'Expand log metadata'}
                              className="text-zinc-400 hover:text-zinc-700 dark:hover:text-zinc-200 shrink-0"
                            >
                              {isExpanded ? <ChevronDown className="w-3.5 h-3.5" /> : <ChevronRight className="w-3.5 h-3.5" />}
                            </button>
                          )}
                          <span>{entry.title}</span>
                        </div>
                        <div className="text-zinc-600 dark:text-zinc-400 break-words">{entry.message}</div>
                      </td>
                      <td className="py-2.5 px-3 whitespace-nowrap">
                        <span
                          className={`font-mono text-[11px] uppercase ${
                            entry.severity === 'error'
                              ? 'text-rose-600 dark:text-rose-400 font-semibold'
                              : entry.severity === 'warning'
                                ? 'text-amber-600 dark:text-amber-400 font-semibold'
                                : entry.severity === 'success'
                                  ? 'text-emerald-600 dark:text-emerald-400'
                                  : 'text-zinc-500 dark:text-zinc-400'
                          }`}
                        >
                          {entry.severity}
                        </span>
                      </td>
                    </tr>
                    {isExpanded && metaEntries.length > 0 && (
                      <tr className="bg-zinc-50/70 dark:bg-zinc-900/50">
                        <td colSpan={5} className="px-4 py-2.5 text-[11px] font-mono text-zinc-600 dark:text-zinc-300">
                          <div className="flex flex-wrap gap-x-4 gap-y-1">
                            {metaEntries.map(([k, v]) => (
                              <span key={k}>
                                <span className="text-zinc-400">{k}:</span>{' '}
                                <span>{typeof v === 'object' ? JSON.stringify(v) : String(v)}</span>
                              </span>
                            ))}
                          </div>
                        </td>
                      </tr>
                    )}
                  </React.Fragment>
                );
              })}
            </tbody>
          </table>
        </div>
      )}
    </div>
  );
}

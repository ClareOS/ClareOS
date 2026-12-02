import { FileText, Globe, Search, Server } from 'lucide-react';
import { formatRelativeTime } from '../../lib/api';
import type { ProxyHostnameMetric, ProxyLogEntry, ProxyUpstreamMetric } from '../../types/api';
import { Button } from '../ui/Button';
import { Card, SectionCard } from '../ui/Card';
import { EmptyState } from '../ui/EmptyState';
import { Input, Select } from '../ui/FormControls';
import { TableSkeleton } from '../ui/Skeleton';

interface ProxyLogsPanelProps {
  loading: boolean;
  logsCount: number;
  visibleLogs: ProxyLogEntry[];
  metricsByHostname: ProxyHostnameMetric[];
  metricsByUpstream: ProxyUpstreamMetric[];
  logHostFilter: string;
  onLogHostFilterChange: (val: string) => void;
  logStatusFilter: string;
  onLogStatusFilterChange: (val: string) => void;
}

export function ProxyLogsPanel({
  loading,
  logsCount,
  visibleLogs,
  metricsByHostname,
  metricsByUpstream,
  logHostFilter,
  onLogHostFilterChange,
  logStatusFilter,
  onLogStatusFilterChange,
}: ProxyLogsPanelProps) {
  return (
    <div className="space-y-6">
      {(metricsByHostname.length > 0 || metricsByUpstream.length > 0) && (
        <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
          <SectionCard title="Request Metrics per Public Hostname" icon={Globe} noPadding>
            <div className="overflow-x-auto">
              <table className="w-full text-left text-xs">
                <thead>
                  <tr className="border-b border-zinc-200 dark:border-zinc-800 text-zinc-500 dark:text-zinc-400 bg-zinc-50/80 dark:bg-zinc-950/60">
                    <th className="py-2.5 px-4 font-medium">Hostname</th>
                    <th className="py-2.5 px-4 font-medium text-right">Requests</th>
                    <th className="py-2.5 px-4 font-medium text-right">Errors</th>
                    <th className="py-2.5 px-4 font-medium text-right">Avg Latency</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-zinc-100 dark:divide-zinc-800/80">
                  {metricsByHostname.map((m) => (
                    <tr key={m.public_hostname} className="hover:bg-zinc-50/90 dark:hover:bg-zinc-800/40 transition-colors">
                      <td className="py-2.5 px-4 font-mono">{m.public_hostname}</td>
                      <td className="py-2.5 px-4 text-right font-mono tabular-nums">{m.totalRequests}</td>
                      <td className="py-2.5 px-4 text-right font-mono tabular-nums text-red-600 dark:text-red-400">
                        {m.failedRequests}
                      </td>
                      <td className="py-2.5 px-4 text-right font-mono tabular-nums text-zinc-500 dark:text-zinc-400">
                        {m.avgLatencyMs ?? 0}ms
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </SectionCard>

          <SectionCard title="Request Metrics per Secondary Upstream Worker" icon={Server} noPadding>
            <div className="overflow-x-auto">
              <table className="w-full text-left text-xs">
                <thead>
                  <tr className="border-b border-zinc-200 dark:border-zinc-800 text-zinc-500 dark:text-zinc-400 bg-zinc-50/80 dark:bg-zinc-950/60">
                    <th className="py-2.5 px-4 font-medium">Upstream Worker Hostname</th>
                    <th className="py-2.5 px-4 font-medium text-right">Requests</th>
                    <th className="py-2.5 px-4 font-medium text-right">Errors</th>
                    <th className="py-2.5 px-4 font-medium text-right">Avg Latency</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-zinc-100 dark:divide-zinc-800/80">
                  {metricsByUpstream.map((m) => (
                    <tr key={m.upstream_hostname} className="hover:bg-zinc-50/90 dark:hover:bg-zinc-800/40 transition-colors">
                      <td className="py-2.5 px-4 font-mono truncate max-w-[260px]">{m.upstream_hostname}</td>
                      <td className="py-2.5 px-4 text-right font-mono tabular-nums">{m.totalRequests}</td>
                      <td className="py-2.5 px-4 text-right font-mono tabular-nums text-red-600 dark:text-red-400">
                        {m.failedRequests}
                      </td>
                      <td className="py-2.5 px-4 text-right font-mono tabular-nums text-zinc-500 dark:text-zinc-400">
                        {m.avgLatencyMs ?? 0}ms
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </SectionCard>
        </div>
      )}

      <div className="flex flex-wrap items-center gap-3">
        <div className="relative w-full sm:w-64">
          <Search
            className="w-3.5 h-3.5 text-zinc-400 absolute left-3 top-1/2 -translate-y-1/2 pointer-events-none"
            aria-hidden="true"
          />
          <Input
            type="text"
            aria-label="Filter logs by public hostname"
            value={logHostFilter}
            onChange={(e) => onLogHostFilterChange(e.target.value)}
            placeholder="Filter by public hostname..."
            className="pl-9"
          />
        </div>
        <Select
          aria-label="Filter logs by status"
          value={logStatusFilter}
          onChange={(e) => onLogStatusFilterChange(e.target.value)}
          className="w-full sm:w-auto sm:min-w-[180px]"
        >
          <option value="">All Statuses</option>
          <option value="ok">2xx / 3xx OK</option>
          <option value="errors">4xx / 5xx &amp; Errors</option>
        </Select>
        {(logHostFilter || logStatusFilter) && (
          <Button
            variant="outline"
            size="sm"
            onClick={() => {
              onLogHostFilterChange('');
              onLogStatusFilterChange('');
            }}
          >
            Clear filters
          </Button>
        )}
      </div>

      <Card padding="none" className="overflow-hidden">
        {loading && logsCount === 0 ? (
          <TableSkeleton rows={5} columns={7} />
        ) : visibleLogs.length === 0 ? (
          <EmptyState
            icon={FileText}
            title={
              logHostFilter || logStatusFilter
                ? 'No matching proxy request logs'
                : 'No proxy request logs recorded yet'
            }
            description={
              logHostFilter || logStatusFilter
                ? 'Adjust or clear your filters to view recorded gateway traffic.'
                : 'Metadata logs appear automatically when requests are proxied or tested.'
            }
            action={
              logHostFilter || logStatusFilter ? (
                <Button
                  variant="outline"
                  size="sm"
                  onClick={() => {
                    onLogHostFilterChange('');
                    onLogStatusFilterChange('');
                  }}
                >
                  Clear filters
                </Button>
              ) : undefined
            }
          />
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left border-collapse text-xs">
              <thead>
                <tr className="border-b border-zinc-200 dark:border-zinc-800 text-zinc-500 dark:text-zinc-400 bg-zinc-50/80 dark:bg-zinc-950/60">
                  <th className="py-2.5 px-4 font-medium">Timestamp</th>
                  <th className="py-2.5 px-4 font-medium">Request ID</th>
                  <th className="py-2.5 px-4 font-medium">Public Hostname</th>
                  <th className="py-2.5 px-4 font-medium">Method &amp; Path</th>
                  <th className="py-2.5 px-4 font-medium">Upstream Hostname</th>
                  <th className="py-2.5 px-4 font-medium">Status</th>
                  <th className="py-2.5 px-4 font-medium text-right">Latency</th>
                  <th className="py-2.5 px-4 font-medium">Error Category</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-zinc-100 dark:divide-zinc-800/80">
                {visibleLogs.map((l) => (
                  <tr key={l.id} className="hover:bg-zinc-50/90 dark:hover:bg-zinc-800/40 transition-colors">
                    <td className="py-2.5 px-4 font-mono tabular-nums text-zinc-500 dark:text-zinc-400 whitespace-nowrap">
                      {formatRelativeTime(l.created_at)}
                    </td>
                    <td className="py-2.5 px-4 font-mono text-[11px] text-zinc-500 dark:text-zinc-400">
                      {l.correlation_id.slice(0, 12)}
                    </td>
                    <td className="py-2.5 px-4 font-mono">{l.public_hostname}</td>
                    <td className="py-2.5 px-4 font-mono">
                      <span className="font-semibold mr-1.5">{l.http_method}</span>
                      <span className="text-zinc-600 dark:text-zinc-300">{l.request_path}</span>
                    </td>
                    <td className="py-2.5 px-4 font-mono text-zinc-500 dark:text-zinc-400">
                      {l.upstream_hostname || '—'}
                    </td>
                    <td
                      className={`py-2.5 px-4 font-mono tabular-nums ${
                        l.response_status >= 400
                          ? 'text-red-600 dark:text-red-400'
                          : 'text-emerald-600 dark:text-emerald-400'
                      }`}
                    >
                      {l.response_status}
                    </td>
                    <td className="py-2.5 px-4 text-right font-mono tabular-nums text-zinc-500 dark:text-zinc-400">
                      {l.latency_ms}ms
                    </td>
                    <td className="py-2.5 px-4 font-mono text-zinc-600 dark:text-zinc-300">
                      {l.error_category || '—'}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </Card>
    </div>
  );
}

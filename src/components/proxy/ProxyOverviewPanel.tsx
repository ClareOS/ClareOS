import { Activity, AlertTriangle, Gauge, Globe, Layers, Shield } from 'lucide-react';
import { formatRelativeTime } from '../../lib/api';
import type {
  ProxyHostnameMetric,
  ProxyLogEntry,
  ProxyOperationRecord,
  ProxyOverviewStats,
} from '../../types/api';
import { StatusIndicator } from '../StatusIndicator';
import { Button } from '../ui/Button';
import { MetricCard, SectionCard } from '../ui/Card';
import { CHART_COLORS, ChartCard, DonutChart, HorizontalBarChart } from '../ui/Charts';
import { EmptyState } from '../ui/EmptyState';
import { KpiGridSkeleton } from '../ui/Skeleton';
import type { ProxySubTab } from './types';

interface ProxyOverviewPanelProps {
  loading: boolean;
  overview: ProxyOverviewStats | null;
  metricsByHostname: ProxyHostnameMetric[];
  recentOperations: ProxyOperationRecord[];
  recentErrors: ProxyLogEntry[];
  onNavigateTab: (tab: ProxySubTab) => void;
}

export function ProxyOverviewPanel({
  loading,
  overview,
  metricsByHostname,
  recentOperations,
  recentErrors,
  onNavigateTab,
}: ProxyOverviewPanelProps) {
  return (
    <div className="space-y-6">
      {loading && !overview ? (
        <KpiGridSkeleton count={6} />
      ) : (
        <div className="grid grid-cols-2 lg:grid-cols-6 gap-4">
          <MetricCard
            label="Active Mappings"
            value={overview?.activeMappings ?? 0}
            variant="orange"
            icon={Layers}
            hint={`${overview?.totalMappings ?? 0} total · ${overview?.primaryAccountsCount ?? 0}P / ${overview?.secondaryAccountsCount ?? 0}S accts`}
            onClick={() => onNavigateTab('mappings')}
          />
          <MetricCard
            label="Upstream Health"
            value={overview?.healthyMappings ?? 0}
            variant={(overview?.unhealthyMappings ?? 0) > 0 ? 'rose' : 'emerald'}
            icon={Shield}
            hint={`${overview?.unhealthyMappings ?? 0} down`}
          />
          <MetricCard
            label="Wildcard Routes"
            value={overview?.activeWildcardRoutes ?? 0}
            variant="indigo"
            icon={Globe}
            hint="Managed CF routes"
            onClick={() => onNavigateTab('mappings')}
          />
          <MetricCard
            label="Requests Logged"
            value={overview?.totalRequests ?? 0}
            variant="teal"
            icon={Activity}
            hint={`${overview?.successfulRequests ?? 0} ok · ${overview?.failedRequests ?? 0} err`}
            onClick={() => onNavigateTab('logs')}
          />
          <MetricCard
            label="Upstream Error Rate"
            value={`${overview?.upstreamErrorRate ?? 0}%`}
            variant={(overview?.upstreamErrorRate ?? 0) > 5 ? 'rose' : 'amber'}
            icon={AlertTriangle}
            hint="4xx/5xx & rejections"
          />
          <MetricCard
            label="Avg Latency"
            value={`${overview?.avgLatencyMs ?? 0}ms`}
            variant="neutral"
            icon={Gauge}
            hint="Edge to upstream"
          />
        </div>
      )}

      {(overview || metricsByHostname.length > 0) && (
        <div className="grid grid-cols-1 lg:grid-cols-2 gap-5">
          <ChartCard
            title="Proxy Mapping & Request Health"
            subtitle="Live gateway verification and status distribution"
            icon={Shield}
            variant="neutral"
            empty={
              !overview ||
              (overview.healthyMappings + overview.unhealthyMappings === 0 && (overview.totalRequests ?? 0) === 0)
            }
            emptyTitle="No proxy telemetry recorded"
            emptyDescription="Create and verify a proxy mapping to inspect live health and request success ratios."
          >
            {overview && (
              <DonutChart
                centerLabel={(overview.totalRequests ?? 0) > 0 ? 'Requests' : 'Mappings'}
                centerValue={
                  (overview.totalRequests ?? 0) > 0 ? (overview.totalRequests ?? 0) : overview.totalMappings
                }
                segments={
                  (overview.totalRequests ?? 0) > 0
                    ? [
                        {
                          label: 'Successful Requests',
                          value: overview.successfulRequests ?? 0,
                          color: CHART_COLORS.emerald,
                        },
                        {
                          label: 'Failed Requests',
                          value: overview.failedRequests ?? 0,
                          color: CHART_COLORS.rose,
                        },
                      ]
                    : [
                        { label: 'Healthy Mappings', value: overview.healthyMappings, color: CHART_COLORS.emerald },
                        { label: 'Unhealthy Mappings', value: overview.unhealthyMappings, color: CHART_COLORS.rose },
                        {
                          label: 'Pending / Other',
                          value: Math.max(
                            0,
                            overview.totalMappings - overview.healthyMappings - overview.unhealthyMappings
                          ),
                          color: CHART_COLORS.amber,
                        },
                      ]
                }
              />
            )}
          </ChartCard>

          <ChartCard
            title="Requests & Errors by Hostname"
            subtitle="Top mapped public hostnames"
            icon={Activity}
            variant="neutral"
            empty={metricsByHostname.length === 0}
            emptyTitle="No hostname traffic logged"
            emptyDescription="Gateway requests and upstream latency per hostname appear here once traffic is proxied."
          >
            <HorizontalBarChart
              items={metricsByHostname.slice(0, 6).map((m) => ({
                label: m.public_hostname,
                value: Math.max(0, m.totalRequests - m.failedRequests),
                secondaryValue: m.failedRequests,
                color: CHART_COLORS.orange,
                secondaryColor: CHART_COLORS.rose,
                meta: `${m.avgLatencyMs}ms avg`,
              }))}
              primaryLabel="Succeeded"
              secondaryLabel="Failed"
              unit="req"
            />
          </ChartCard>
        </div>
      )}

      <SectionCard
        title="Cloudflare Wildcard Routing & DNS Model"
        description="How ClareOS provisions shared wildcard routes in Account A and forwards traffic to secondary Worker origins."
        icon={Globe}
        variant="neutral"
      >
        <div className="grid grid-cols-1 md:grid-cols-2 gap-6 text-xs text-zinc-600 dark:text-zinc-300 leading-relaxed">
          <div className="space-y-1.5">
            <div className="font-semibold text-zinc-950 dark:text-zinc-50">
              1. Wildcard Worker Routes (Supported)
            </div>
            <p>
              ClareOS deploys the Primary Proxy Worker into Account A and binds wildcard Worker Routes such as{' '}
              <code className="font-mono text-orange-600 dark:text-orange-400">*.sub.example.com/*</code> in the
              Primary Zone. Multiple secondary Workers share one wildcard route cleanly.
            </p>
          </div>
          <div className="space-y-1.5">
            <div className="font-semibold text-zinc-950 dark:text-zinc-50">2. DNS Records &amp; Custom Domains</div>
            <p>
              Wildcard Worker Routes do not create DNS records automatically. Ensure proxied (orange-cloud) A, AAAA,
              or CNAME DNS records exist for your hostnames in Account A. Cloudflare Custom Domains do not support
              wildcards and require explicit per-hostname setup.
            </p>
          </div>
        </div>
      </SectionCard>

      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        <SectionCard
          title="Recent Proxy Operations"
          icon={Activity}
          noPadding
          actions={
            <Button variant="ghost" size="xs" onClick={() => onNavigateTab('mappings')}>
              View mappings
            </Button>
          }
        >
          {recentOperations.length === 0 ? (
            <EmptyState
              icon={Globe}
              title="No proxy operations yet"
              description="Provisioning steps and route changes appear here when mappings are created or edited."
            />
          ) : (
            <div className="overflow-x-auto">
              <table className="w-full text-left text-xs">
                <thead>
                  <tr className="border-b border-zinc-200 dark:border-zinc-800 text-zinc-500 dark:text-zinc-400 bg-zinc-50/80 dark:bg-zinc-950/60">
                    <th className="py-2.5 px-4 font-medium">Hostname</th>
                    <th className="py-2.5 px-4 font-medium">Action</th>
                    <th className="py-2.5 px-4 font-medium">State</th>
                    <th className="py-2.5 px-4 font-medium text-right">When</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-zinc-100 dark:divide-zinc-800/80">
                  {recentOperations.map((op) => (
                    <tr key={op.id} className="hover:bg-zinc-50/90 dark:hover:bg-zinc-800/40 transition-colors">
                      <td className="py-2.5 px-4 font-mono text-zinc-950 dark:text-zinc-50">
                        {op.public_hostname || '—'}
                      </td>
                      <td className="py-2.5 px-4 capitalize text-zinc-600 dark:text-zinc-300">{op.action}</td>
                      <td className="py-2.5 px-4">
                        <StatusIndicator status={op.operation_status} />
                      </td>
                      <td className="py-2.5 px-4 text-right font-mono tabular-nums text-zinc-500 dark:text-zinc-400 whitespace-nowrap">
                        {formatRelativeTime(op.started_at)}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </SectionCard>

        <SectionCard
          title="Recent Proxy Errors"
          icon={Shield}
          noPadding
          actions={
            <Button variant="ghost" size="xs" onClick={() => onNavigateTab('logs')}>
              View all logs
            </Button>
          }
        >
          {recentErrors.length === 0 ? (
            <EmptyState
              icon={Shield}
              title="No recent proxy routing errors"
              description="Upstream 4xx/5xx responses and gateway rejections will appear here if detected."
            />
          ) : (
            <div className="overflow-x-auto">
              <table className="w-full text-left text-xs">
                <thead>
                  <tr className="border-b border-zinc-200 dark:border-zinc-800 text-zinc-500 dark:text-zinc-400 bg-zinc-50/80 dark:bg-zinc-950/60">
                    <th className="py-2.5 px-4 font-medium">Timestamp</th>
                    <th className="py-2.5 px-4 font-medium">Hostname</th>
                    <th className="py-2.5 px-4 font-medium">Path</th>
                    <th className="py-2.5 px-4 font-medium">Status</th>
                    <th className="py-2.5 px-4 font-medium">Category</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-zinc-100 dark:divide-zinc-800/80">
                  {recentErrors.map((err) => (
                    <tr key={err.id} className="hover:bg-zinc-50/90 dark:hover:bg-zinc-800/40 transition-colors">
                      <td className="py-2.5 px-4 font-mono tabular-nums text-zinc-500 dark:text-zinc-400 whitespace-nowrap">
                        {formatRelativeTime(err.created_at)}
                      </td>
                      <td className="py-2.5 px-4 font-mono text-zinc-950 dark:text-zinc-50">{err.public_hostname}</td>
                      <td className="py-2.5 px-4 font-mono truncate max-w-[160px] text-zinc-700 dark:text-zinc-300">{err.request_path}</td>
                      <td className="py-2.5 px-4 font-mono tabular-nums text-red-600 dark:text-red-400">
                        {err.response_status}
                      </td>
                      <td className="py-2.5 px-4 font-mono text-zinc-600 dark:text-zinc-300">
                        {err.error_category || 'HTTP_ERROR'}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </SectionCard>
      </div>
    </div>
  );
}

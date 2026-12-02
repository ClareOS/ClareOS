import { useCallback, useEffect, useState } from 'react';
import { Activity, AlertTriangle, Clock, DatabaseZap, RefreshCw } from 'lucide-react';
import { apiFetch, formatDateTime } from '../../lib/api';
import type { AiGatewayAnalyticsSummary, ManagedAiGatewayItem } from '../../types/api';
import { Button } from '../ui/Button';
import { Card, MetricCard } from '../ui/Card';
import { EmptyState } from '../ui/EmptyState';
import { FeedbackBanner } from '../ui/FeedbackBanner';
import { Input, Select } from '../ui/FormControls';

interface AiAnalyticsSectionProps {
  accountId: string;
  gateways: ManagedAiGatewayItem[];
  selectedGatewayId: string;
  onSelectGatewayId: (gatewayId: string) => void;
}

export function AiAnalyticsSection({
  accountId,
  gateways,
  selectedGatewayId,
  onSelectGatewayId,
}: AiAnalyticsSectionProps) {
  const [hours, setHours] = useState(24);
  const [providerFilter, setProviderFilter] = useState('');
  const [modelFilter, setModelFilter] = useState('');
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [analytics, setAnalytics] = useState<AiGatewayAnalyticsSummary | null>(null);

  const loadAnalytics = useCallback(async () => {
    if (!accountId || !selectedGatewayId) {
      setAnalytics(null);
      return;
    }
    setLoading(true);
    setError(null);
    try {
      const qs = new URLSearchParams({ hours: String(hours) });
      if (providerFilter.trim()) qs.set('provider', providerFilter.trim());
      if (modelFilter.trim()) qs.set('model', modelFilter.trim());
      const res = await apiFetch<{ analytics: AiGatewayAnalyticsSummary }>(
        `/api/ai/cloudflare/${accountId}/gateways/${encodeURIComponent(selectedGatewayId)}/analytics?${qs.toString()}`
      );
      setAnalytics(res.analytics);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to load AI Gateway analytics');
    } finally {
      setLoading(false);
    }
  }, [accountId, selectedGatewayId, hours, providerFilter, modelFilter]);

  useEffect(() => {
    void loadAnalytics();
  }, [loadAnalytics]);

  if (gateways.length === 0) {
    return (
      <Card padding="none">
        <EmptyState
          icon={Activity}
          title="No AI Gateways available for analytics"
          description="Create or connect an AI Gateway first to inspect request volume, latency, cache hit rates, and provider usage."
        />
      </Card>
    );
  }

  return (
    <div className="space-y-5 text-xs">
      <Card padding="md" className="flex flex-wrap items-end gap-3">
        <div className="min-w-[200px] flex-1">
          <label className="block text-[11px] font-medium text-zinc-600 dark:text-zinc-400 mb-1">
            AI Gateway
          </label>
          <Select
            aria-label="Analytics target gateway"
            value={selectedGatewayId}
            onChange={(e) => onSelectGatewayId(e.target.value)}
          >
            {gateways.map((gw) => (
              <option key={gw.id} value={gw.id}>
                {gw.id}
              </option>
            ))}
          </Select>
        </div>

        <div className="w-36">
          <label className="block text-[11px] font-medium text-zinc-600 dark:text-zinc-400 mb-1">
            Time Range
          </label>
          <Select value={String(hours)} onChange={(e) => setHours(Number(e.target.value))}>
            <option value="1">Last 1 hour</option>
            <option value="6">Last 6 hours</option>
            <option value="24">Last 24 hours</option>
            <option value="168">Last 7 days</option>
            <option value="720">Last 30 days</option>
          </Select>
        </div>

        <div className="w-40">
          <label className="block text-[11px] font-medium text-zinc-600 dark:text-zinc-400 mb-1">
            Provider Filter
          </label>
          <Input
            compact
            value={providerFilter}
            onChange={(e) => setProviderFilter(e.target.value)}
            placeholder="e.g. workers-ai"
          />
        </div>

        <div className="w-48">
          <label className="block text-[11px] font-medium text-zinc-600 dark:text-zinc-400 mb-1">
            Model Filter
          </label>
          <Input
            compact
            value={modelFilter}
            onChange={(e) => setModelFilter(e.target.value)}
            placeholder="e.g. llama-3.1"
          />
        </div>

        <Button variant="outline" size="sm" onClick={() => void loadAnalytics()} loading={loading}>
          <RefreshCw className="w-3.5 h-3.5" />
          <span>Refresh</span>
        </Button>
      </Card>

      {error && <FeedbackBanner variant="error" message={error} onDismiss={() => setError(null)} />}
      {analytics && !analytics.logsAvailable && (
        <FeedbackBanner
          variant="warning"
          message={`Cloudflare AI Gateway analytics telemetry is unavailable: ${analytics.unavailableReason || 'Permission or log collection is disabled.'}`}
        />
      )}

      {analytics && (
        <>
          <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4">
            <MetricCard
              variant="neutral"
              icon={Activity}
              label="Total Logged Requests"
              value={analytics.logsAvailable ? analytics.metrics.requestCount : 'Unavailable'}
            />
            <MetricCard
              variant={
                analytics.metrics.successRatePercent !== null && analytics.metrics.successRatePercent >= 95
                  ? 'emerald'
                  : 'neutral'
              }
              icon={AlertTriangle}
              label="Success / Failure"
              value={
                analytics.logsAvailable
                  ? analytics.metrics.successRatePercent !== null
                    ? `${analytics.metrics.successRatePercent}% (${analytics.metrics.successCount}/${analytics.metrics.requestCount})`
                    : '0 requests'
                  : 'Unavailable'
              }
            />
            <MetricCard
              variant="neutral"
              icon={DatabaseZap}
              label="Cache Hit Rate"
              value={
                analytics.logsAvailable
                  ? analytics.metrics.cacheHitRatePercent !== null
                    ? `${analytics.metrics.cacheHitRatePercent}% (${analytics.metrics.cacheHits} hits)`
                    : '0 requests'
                  : 'Unavailable'
              }
            />
            <MetricCard
              variant="neutral"
              icon={Clock}
              label="Avg / P95 Latency"
              value={
                analytics.logsAvailable
                  ? analytics.metrics.avgDurationMs !== null
                    ? `${analytics.metrics.avgDurationMs}ms / ${analytics.metrics.p95DurationMs ?? '—'}ms`
                    : 'Unavailable'
                  : 'Unavailable'
              }
            />
          </div>

          <Card padding="md" className="grid grid-cols-1 sm:grid-cols-2 gap-4">
            <div className="p-3 rounded-xl border border-zinc-200 dark:border-zinc-800 bg-zinc-50/70 dark:bg-zinc-950/60">
              <div className="text-[11px] font-medium text-zinc-500 dark:text-zinc-400">
                Token Usage (Reported by Cloudflare Logs)
              </div>
              <div className="mt-1 font-mono tabular-nums text-sm font-semibold text-zinc-950 dark:text-zinc-50">
                {analytics.metrics.tokenMetricsAvailable
                  ? `${(analytics.metrics.totalTokens ?? (analytics.metrics.totalTokensIn ?? 0) + (analytics.metrics.totalTokensOut ?? 0)).toLocaleString()} total (In: ${(analytics.metrics.totalTokensIn ?? 0).toLocaleString()} · Out: ${(analytics.metrics.totalTokensOut ?? 0).toLocaleString()})`
                  : 'Unavailable (not reported in gateway logs)'}
              </div>
            </div>
            <div className="p-3 rounded-xl border border-zinc-200 dark:border-zinc-800 bg-zinc-50/70 dark:bg-zinc-950/60">
              <div className="text-[11px] font-medium text-zinc-500 dark:text-zinc-400">
                Cost Telemetry (Reported by Cloudflare Logs)
              </div>
              <div className="mt-1 font-mono tabular-nums text-sm font-semibold text-zinc-950 dark:text-zinc-50">
                {analytics.metrics.costMetricsAvailable
                  ? `$${analytics.metrics.estimatedCostUsd ?? analytics.metrics.totalCost}`
                  : 'Unavailable (not reported by provider logs; ClareOS does not estimate costs)'}
              </div>
            </div>
          </Card>

          <div className="grid grid-cols-1 lg:grid-cols-2 gap-5">
            <Card padding="md" className="space-y-3">
              <h3 className="text-sm font-semibold text-zinc-950 dark:text-zinc-50">Usage by Provider</h3>
              {analytics.byProvider.length === 0 ? (
                <div className="text-zinc-500 dark:text-zinc-400">No provider activity in this window.</div>
              ) : (
                <div className="overflow-x-auto">
                  <table className="w-full text-left border-collapse">
                    <thead>
                      <tr className="border-b border-zinc-200 dark:border-zinc-800 text-zinc-500">
                        <th className="py-1.5 px-2 font-medium">Provider</th>
                        <th className="py-1.5 px-2 font-medium">Requests</th>
                        <th className="py-1.5 px-2 font-medium">Cache Hits</th>
                        <th className="py-1.5 px-2 font-medium">Avg Latency</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-zinc-100 dark:divide-zinc-800/80">
                      {analytics.byProvider.map((p) => (
                        <tr key={p.provider}>
                          <td className="py-1.5 px-2 font-mono font-medium">{p.provider}</td>
                          <td className="py-1.5 px-2 font-mono tabular-nums">{p.requests}</td>
                          <td className="py-1.5 px-2 font-mono tabular-nums">{p.cacheHits}</td>
                          <td className="py-1.5 px-2 font-mono tabular-nums">
                            {p.avgDurationMs !== null ? `${p.avgDurationMs}ms` : 'Unavailable'}
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              )}
            </Card>

            <Card padding="md" className="space-y-3">
              <h3 className="text-sm font-semibold text-zinc-950 dark:text-zinc-50">Usage by Model &amp; Errors</h3>
              {analytics.byModel.length === 0 ? (
                <div className="text-zinc-500 dark:text-zinc-400">No model calls recorded in this window.</div>
              ) : (
                <div className="overflow-x-auto">
                  <table className="w-full text-left border-collapse">
                    <thead>
                      <tr className="border-b border-zinc-200 dark:border-zinc-800 text-zinc-500">
                        <th className="py-1.5 px-2 font-medium">Model</th>
                        <th className="py-1.5 px-2 font-medium">Requests</th>
                        <th className="py-1.5 px-2 font-medium">Failed</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-zinc-100 dark:divide-zinc-800/80">
                      {analytics.byModel.map((m) => (
                        <tr key={`${m.provider}-${m.model}`}>
                          <td className="py-1.5 px-2 font-mono truncate max-w-[220px]">{m.model}</td>
                          <td className="py-1.5 px-2 font-mono tabular-nums">{m.requests}</td>
                          <td className="py-1.5 px-2 font-mono tabular-nums">{m.failureCount}</td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              )}
              {analytics.errorCategories.length > 0 && (
                <div className="pt-2 border-t border-zinc-200 dark:border-zinc-800 flex flex-wrap gap-2">
                  {analytics.errorCategories.map((ec) => (
                    <span
                      key={ec.category}
                      className="px-2 py-0.5 rounded-md border border-red-200 bg-red-50 text-red-700 dark:border-red-900 dark:bg-red-950/40 dark:text-red-300 font-mono text-[11px]"
                    >
                      {ec.category}: {ec.count}
                    </span>
                  ))}
                </div>
              )}
            </Card>
          </div>

          <Card padding="md" className="space-y-3">
            <h3 className="text-sm font-semibold text-zinc-950 dark:text-zinc-50">
              Recent Gateway Request Logs
            </h3>
            {analytics.recentLogs.length === 0 ? (
              <div className="text-zinc-500 dark:text-zinc-400">No gateway logs matched the current filters.</div>
            ) : (
              <div className="overflow-x-auto">
                <table className="w-full text-left border-collapse">
                  <thead>
                    <tr className="border-b border-zinc-200 dark:border-zinc-800 text-zinc-500">
                      <th className="py-2 px-2 font-medium">Timestamp</th>
                      <th className="py-2 px-2 font-medium">Provider / Model</th>
                      <th className="py-2 px-2 font-medium">Status</th>
                      <th className="py-2 px-2 font-medium">Cache</th>
                      <th className="py-2 px-2 font-medium">Latency</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-zinc-100 dark:divide-zinc-800/80">
                    {analytics.recentLogs.slice(0, 20).map((log) => (
                      <tr key={log.id}>
                        <td className="py-1.5 px-2 font-mono tabular-nums text-[11px] text-zinc-500">
                          {log.created_at ? formatDateTime(log.created_at) : '—'}
                        </td>
                        <td className="py-1.5 px-2 font-mono text-[11px]">
                          {log.provider} / {log.model}
                        </td>
                        <td className="py-1.5 px-2 font-mono tabular-nums text-[11px]">
                          <span className={log.success ? 'text-emerald-600 dark:text-emerald-400' : 'text-red-600 dark:text-red-400'}>
                            {log.success ? 'OK' : 'ERR'} {log.status_code ?? ''}
                          </span>
                        </td>
                        <td className="py-1.5 px-2 font-mono text-[11px]">
                          {log.cached ? 'HIT' : 'MISS'}
                        </td>
                        <td className="py-1.5 px-2 font-mono tabular-nums text-[11px]">
                          {log.duration !== null ? `${log.duration}ms` : '—'}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </Card>
        </>
      )}
    </div>
  );
}

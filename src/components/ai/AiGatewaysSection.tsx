import { useEffect, useState } from 'react';
import { Bot, CheckCircle2, CloudUpload, Edit3, Eye, Plus, RefreshCw, Search, Trash2 } from 'lucide-react';
import { apiFetch, formatDateTime } from '../../lib/api';
import type { AiGatewayLogEntry, ManagedAiGatewayItem } from '../../types/api';
import { Button } from '../ui/Button';
import { Card } from '../ui/Card';
import { ConfirmDialog } from '../ui/ConfirmDialog';
import { FeedbackBanner } from '../ui/FeedbackBanner';
import { FormField, Input, Select, Switch, Textarea } from '../ui/FormControls';
import { ModalDialog } from '../ui/ModalDialog';
import { useToast } from '../ui/ToastProvider';

interface AiGatewaysSectionProps {
  accountId: string;
  gateways: ManagedAiGatewayItem[];
  cloudflareAvailable: boolean;
  cloudflareError: string | null;
  canWrite: boolean;
  canDelete: boolean;
  loading: boolean;
  onRefresh: () => Promise<void>;
  onSelectForAnalytics: (gatewayId: string) => void;
}

const SYNC_TEXT_CLASS: Record<ManagedAiGatewayItem['syncStatus'], string> = {
  applied: 'text-emerald-700 dark:text-emerald-400',
  saved_only: 'text-amber-700 dark:text-amber-400',
  drift: 'text-orange-700 dark:text-orange-400',
  error: 'text-red-700 dark:text-red-400',
  cloudflare_only: 'text-zinc-600 dark:text-zinc-400',
};

const SYNC_LABEL: Record<ManagedAiGatewayItem['syncStatus'], string> = {
  applied: 'Applied & Verified on Cloudflare',
  saved_only: 'Saved in ClareOS (Not Applied)',
  drift: 'Config Drift Detected',
  error: 'Cloudflare Apply Failed',
  cloudflare_only: 'Discovered on Cloudflare',
};

export function AiGatewaysSection({
  accountId,
  gateways,
  cloudflareAvailable,
  cloudflareError,
  canWrite,
  canDelete,
  loading,
  onRefresh,
  onSelectForAnalytics,
}: AiGatewaysSectionProps) {
  const toast = useToast();
  const [busy, setBusy] = useState(false);

  // Create form state
  const [newId, setNewId] = useState('');
  const [newCacheTtl, setNewCacheTtl] = useState('300');
  const [newCollectLogs, setNewCollectLogs] = useState(true);
  const [newCacheInvalidate, setNewCacheInvalidate] = useState(true);
  const [newAuthentication, setNewAuthentication] = useState(false);
  const [newRateLimit, setNewRateLimit] = useState('0');
  const [newRateInterval, setNewRateInterval] = useState('60');
  const [newRateTechnique, setNewRateTechnique] = useState<'fixed' | 'sliding'>('fixed');
  const [newMaxRetries, setNewMaxRetries] = useState('1');
  const [newBackoffMs, setNewBackoffMs] = useState('250');
  const [newRoutingNotes, setNewRoutingNotes] = useState('');
  const [applyImmediately, setApplyImmediately] = useState(true);

  // Detail & Edit modal state
  const [detailGw, setDetailGw] = useState<ManagedAiGatewayItem | null>(null);
  const [editingGw, setEditingGw] = useState<ManagedAiGatewayItem | null>(null);
  const [editCollectLogs, setEditCollectLogs] = useState(true);
  const [editCacheInvalidate, setEditCacheInvalidate] = useState(true);
  const [editAuthentication, setEditAuthentication] = useState(false);
  const [editCacheTtl, setEditCacheTtl] = useState('0');
  const [editRateLimit, setEditRateLimit] = useState('0');
  const [editRateInterval, setEditRateInterval] = useState('60');
  const [editRateTechnique, setEditRateTechnique] = useState<'fixed' | 'sliding'>('fixed');
  const [editMaxRetries, setEditMaxRetries] = useState('1');
  const [editBackoffMs, setEditBackoffMs] = useState('250');
  const [editRoutingNotes, setEditRoutingNotes] = useState('');
  const [editApplyToCf, setEditApplyToCf] = useState(true);

  // Logs inspection & delete state
  const [selectedLogsGw, setSelectedLogsGw] = useState('');
  const [logsLoading, setLogsLoading] = useState(false);
  const [logsSearch, setLogsSearch] = useState('');
  const [logsProvider, setLogsProvider] = useState('');
  const [logsModel, setLogsModel] = useState('');
  const [logsCached, setLogsCached] = useState<'' | 'true' | 'false'>('');
  const [logsSuccess, setLogsSuccess] = useState<'' | 'true' | 'false'>('');
  const [gatewayLogs, setGatewayLogs] = useState<AiGatewayLogEntry[]>([]);
  const [confirmDeleteGw, setConfirmDeleteGw] = useState<string | null>(null);

  useEffect(() => {
    setDetailGw(null);
    setEditingGw(null);
    setSelectedLogsGw('');
    setGatewayLogs([]);
    setConfirmDeleteGw(null);
  }, [accountId]);

  const handleCreate = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!accountId || !newId.trim()) return;
    setBusy(true);
    try {
      await apiFetch(`/api/ai/cloudflare/${accountId}/gateways`, {
        method: 'POST',
        body: JSON.stringify({
          id: newId.trim(),
          collectLogs: newCollectLogs,
          cacheInvalidateOnUpdate: newCacheInvalidate,
          authentication: newAuthentication,
          cacheTtl: Number(newCacheTtl) || 0,
          rateLimitingLimit: Number(newRateLimit) || 0,
          rateLimitingInterval: Number(newRateInterval) || 0,
          rateLimitingTechnique: newRateTechnique,
          retryPolicy: {
            maxRetries: Math.max(0, Math.min(5, Number(newMaxRetries) || 0)),
            backoffMs: Math.max(50, Math.min(10000, Number(newBackoffMs) || 250)),
          },
          routingNotes: newRoutingNotes.trim() || undefined,
          applyToCloudflare: applyImmediately,
        }),
      });
      toast.success(
        applyImmediately
          ? `AI Gateway "${newId.trim()}" created and verified on Cloudflare.`
          : `AI Gateway profile "${newId.trim()}" saved in ClareOS.`
      );
      setNewId('');
      setNewRoutingNotes('');
      await onRefresh();
    } catch (err) {
      toast.error(err instanceof Error ? err.message : 'Failed to create AI Gateway');
    } finally {
      setBusy(false);
    }
  };

  const openEditModal = (gw: ManagedAiGatewayItem) => {
    const cfg = gw.savedConfig || gw.appliedConfig;
    setEditingGw(gw);
    setEditCollectLogs(cfg?.collectLogs ?? gw.cloudflare?.collect_logs ?? true);
    setEditCacheInvalidate(
      cfg?.cacheInvalidateOnUpdate ?? gw.cloudflare?.cache_invalidate_on_update ?? true
    );
    setEditAuthentication(cfg?.authentication ?? gw.cloudflare?.authentication ?? false);
    setEditCacheTtl(String(cfg?.cacheTtl ?? gw.cloudflare?.cache_ttl ?? 0));
    setEditRateLimit(String(cfg?.rateLimitingLimit ?? gw.cloudflare?.rate_limiting_limit ?? 0));
    setEditRateInterval(String(cfg?.rateLimitingInterval ?? gw.cloudflare?.rate_limiting_interval ?? 60));
    setEditRateTechnique(
      cfg?.rateLimitingTechnique ?? gw.cloudflare?.rate_limiting_technique ?? 'fixed'
    );
    setEditMaxRetries(String(cfg?.retryPolicy?.maxRetries ?? 1));
    setEditBackoffMs(String(cfg?.retryPolicy?.backoffMs ?? 250));
    setEditRoutingNotes(cfg?.routingNotes ?? '');
    setEditApplyToCf(true);
  };

  const handleSaveEdit = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!accountId || !editingGw) return;
    setBusy(true);
    try {
      await apiFetch(
        `/api/ai/cloudflare/${accountId}/gateways/${encodeURIComponent(editingGw.id)}`,
        {
          method: 'PUT',
          body: JSON.stringify({
            collectLogs: editCollectLogs,
            cacheInvalidateOnUpdate: editCacheInvalidate,
            authentication: editAuthentication,
            cacheTtl: Number(editCacheTtl) || 0,
            rateLimitingLimit: Number(editRateLimit) || 0,
            rateLimitingInterval: Number(editRateInterval) || 0,
            rateLimitingTechnique: editRateTechnique,
            retryPolicy: {
              maxRetries: Math.max(0, Math.min(5, Number(editMaxRetries) || 0)),
              backoffMs: Math.max(50, Math.min(10000, Number(editBackoffMs) || 250)),
            },
            routingNotes: editRoutingNotes.trim(),
            applyToCloudflare: editApplyToCf,
          }),
        }
      );
      toast.success(
        editApplyToCf
          ? `Updated AI Gateway "${editingGw.id}" on Cloudflare.`
          : `Saved draft configuration for "${editingGw.id}" in ClareOS.`
      );
      setEditingGw(null);
      await onRefresh();
    } catch (err) {
      toast.error(err instanceof Error ? err.message : 'Failed to update AI Gateway');
    } finally {
      setBusy(false);
    }
  };

  const handleSyncToCloudflare = async (gatewayId: string) => {
    if (!accountId) return;
    setBusy(true);
    try {
      await apiFetch(
        `/api/ai/cloudflare/${accountId}/gateways/${encodeURIComponent(gatewayId)}/sync`,
        { method: 'POST' }
      );
      toast.success(`Applied & verified "${gatewayId}" on Cloudflare.`);
      await onRefresh();
    } catch (err) {
      toast.error(err instanceof Error ? err.message : 'Failed to sync AI Gateway');
    } finally {
      setBusy(false);
    }
  };

  const loadGatewayLogs = async (gatewayId: string) => {
    if (!accountId || !gatewayId) return;
    setSelectedLogsGw(gatewayId);
    setLogsLoading(true);
    try {
      const qs = new URLSearchParams();
      if (logsSearch.trim()) qs.set('search', logsSearch.trim());
      if (logsProvider.trim()) qs.set('provider', logsProvider.trim());
      if (logsModel.trim()) qs.set('model', logsModel.trim());
      if (logsCached) qs.set('cached', logsCached);
      if (logsSuccess) qs.set('success', logsSuccess);
      const suffix = qs.toString() ? `?${qs.toString()}` : '';
      const res = await apiFetch<{ logs: AiGatewayLogEntry[] }>(
        `/api/ai/cloudflare/${accountId}/gateways/${encodeURIComponent(gatewayId)}/logs${suffix}`
      );
      setGatewayLogs(res.logs || []);
    } catch (err) {
      toast.error(err instanceof Error ? err.message : 'Failed to load AI Gateway logs');
      setGatewayLogs([]);
    } finally {
      setLogsLoading(false);
    }
  };

  const handleDelete = async () => {
    if (!accountId || !confirmDeleteGw) return;
    setBusy(true);
    try {
      await apiFetch(
        `/api/ai/cloudflare/${accountId}/gateways/${encodeURIComponent(confirmDeleteGw)}`,
        { method: 'DELETE', body: JSON.stringify({ confirm: true }) }
      );
      toast.success(`Deleted AI Gateway "${confirmDeleteGw}".`);
      if (selectedLogsGw === confirmDeleteGw) {
        setSelectedLogsGw('');
        setGatewayLogs([]);
      }
      if (detailGw?.id === confirmDeleteGw) {
        setDetailGw(null);
      }
      setConfirmDeleteGw(null);
      await onRefresh();
    } catch (err) {
      toast.error(err instanceof Error ? err.message : 'Failed to delete AI Gateway');
      setConfirmDeleteGw(null);
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="space-y-5 text-xs">
      {!cloudflareAvailable && cloudflareError && (
        <FeedbackBanner variant="warning" message={`Cloudflare AI Gateway API error: ${cloudflareError}`} />
      )}

      {canWrite && (
        <Card padding="md" className="space-y-4">
          <div className="flex items-center justify-between gap-2">
            <div>
              <h2 className="text-sm font-semibold text-zinc-950 dark:text-zinc-50">
                Create or Stage AI Gateway
              </h2>
              <p className="text-zinc-500 dark:text-zinc-400">
                Configure Cloudflare gateway settings (caching, logs, rate limits, auth) and ClareOS routing/retry metadata.
              </p>
            </div>
          </div>

          <form onSubmit={handleCreate} className="grid grid-cols-1 sm:grid-cols-12 gap-3 items-end">
            <FormField label="Gateway ID" className="sm:col-span-3">
              <Input
                type="text"
                compact
                mono
                required
                aria-label="AI Gateway ID"
                value={newId}
                onChange={(e) => setNewId(e.target.value)}
                placeholder="clareos-prod-gateway"
              />
            </FormField>

            <FormField label="Cache TTL (sec)" className="sm:col-span-2">
              <Input
                type="number"
                compact
                mono
                min={0}
                max={2592000}
                value={newCacheTtl}
                onChange={(e) => setNewCacheTtl(e.target.value)}
              />
            </FormField>

            <FormField label="Rate Limit (reqs)" className="sm:col-span-2">
              <Input
                type="number"
                compact
                mono
                min={0}
                max={100000}
                value={newRateLimit}
                onChange={(e) => setNewRateLimit(e.target.value)}
              />
            </FormField>

            <FormField label="Window (sec)" className="sm:col-span-2">
              <Input
                type="number"
                compact
                mono
                min={0}
                max={86400}
                value={newRateInterval}
                onChange={(e) => setNewRateInterval(e.target.value)}
              />
            </FormField>

            <FormField label="Technique" className="sm:col-span-3">
              <Select
                value={newRateTechnique}
                onChange={(e) => setNewRateTechnique(e.target.value as 'fixed' | 'sliding')}
              >
                <option value="fixed">Fixed window</option>
                <option value="sliding">Sliding window</option>
              </Select>
            </FormField>

            <FormField label="ClareOS Retry Max (0-5)" className="sm:col-span-2">
              <Input
                type="number"
                compact
                mono
                min={0}
                max={5}
                value={newMaxRetries}
                onChange={(e) => setNewMaxRetries(e.target.value)}
              />
            </FormField>

            <FormField label="Backoff (ms)" className="sm:col-span-2">
              <Input
                type="number"
                compact
                mono
                min={50}
                max={10000}
                value={newBackoffMs}
                onChange={(e) => setNewBackoffMs(e.target.value)}
              />
            </FormField>

            <FormField label="Routing / Provider Notes (ClareOS Profile)" className="sm:col-span-8">
              <Input
                type="text"
                compact
                maxLength={500}
                value={newRoutingNotes}
                onChange={(e) => setNewRoutingNotes(e.target.value)}
                placeholder="Optional: e.g. Primary Workers AI llama-3.1, fallback OpenAI gpt-4o-mini"
              />
            </FormField>

            <div className="sm:col-span-8 flex flex-wrap items-center gap-5 pt-1">
              <Switch
                checked={newCollectLogs}
                onChange={setNewCollectLogs}
                label="Collect logs"
              />
              <Switch
                checked={newCacheInvalidate}
                onChange={setNewCacheInvalidate}
                label="Cache invalidate on update"
              />
              <Switch
                checked={newAuthentication}
                onChange={setNewAuthentication}
                label="Require Gateway Auth"
              />
              <Switch
                checked={applyImmediately}
                onChange={setApplyImmediately}
                label="Apply to Cloudflare immediately"
              />
            </div>

            <div className="sm:col-span-4 flex justify-end">
              <Button type="submit" variant="primary" size="sm" loading={busy || loading}>
                <Plus className="w-3.5 h-3.5" />
                <span>{applyImmediately ? 'Create & Apply Gateway' : 'Save in ClareOS'}</span>
              </Button>
            </div>
          </form>
        </Card>
      )}

      <Card padding="none" className="overflow-hidden">
        <div className="px-4 py-3 border-b border-zinc-200 dark:border-zinc-800 flex items-center justify-between">
          <div className="flex items-center gap-2">
            <Bot className="w-4 h-4 text-orange-600" />
            <h3 className="text-sm font-semibold text-zinc-950 dark:text-zinc-50">AI Gateways</h3>
          </div>
          <Button variant="ghost" size="xs" onClick={() => void onRefresh()} loading={loading}>
            <RefreshCw className="w-3.5 h-3.5" />
          </Button>
        </div>
        <div className="overflow-x-auto">
          <table className="w-full text-left border-collapse">
            <thead>
              <tr className="border-b border-zinc-200 dark:border-zinc-800 bg-zinc-50/80 dark:bg-zinc-950/60 text-zinc-500 dark:text-zinc-400">
                <th className="py-2.5 px-3 font-medium">Gateway ID</th>
                <th className="py-2.5 px-3 font-medium">Cloudflare Sync Status</th>
                <th className="py-2.5 px-3 font-medium">Cache &amp; Auth</th>
                <th className="py-2.5 px-3 font-medium">Rate Limit</th>
                <th className="py-2.5 px-3 font-medium">Last Verified</th>
                <th className="py-2.5 px-3 font-medium text-right">Actions</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-zinc-100 dark:divide-zinc-800/80">
              {gateways.length === 0 ? (
                <tr>
                  <td colSpan={6} className="py-8 text-center text-zinc-500 dark:text-zinc-400">
                    No AI Gateways configured or discovered on this account.
                  </td>
                </tr>
              ) : (
                gateways.map((gw) => {
                  const activeCfg = gw.savedConfig || gw.appliedConfig;
                  return (
                    <tr key={gw.id} className="hover:bg-zinc-50/90 dark:hover:bg-zinc-800/40 transition-colors">
                      <td className="py-2.5 px-3 font-mono font-medium text-zinc-950 dark:text-zinc-50">
                        <div>{gw.id}</div>
                        {activeCfg?.routingNotes && (
                          <div className="text-[11px] font-sans font-normal text-zinc-500 dark:text-zinc-400 mt-0.5 max-w-xs truncate">
                            {activeCfg.routingNotes}
                          </div>
                        )}
                        {gw.lastError && (
                          <div className="text-[11px] font-sans text-red-600 dark:text-red-400 mt-0.5 max-w-xs truncate">
                            {gw.lastError}
                          </div>
                        )}
                      </td>
                      <td className="py-2.5 px-3">
                        <span className={`inline-flex items-center gap-1.5 text-[11px] font-medium ${SYNC_TEXT_CLASS[gw.syncStatus]}`}>
                          {gw.syncStatus === 'applied' && <CheckCircle2 className="w-3.5 h-3.5 shrink-0" />}
                          <span>{SYNC_LABEL[gw.syncStatus]}</span>
                        </span>
                      </td>
                      <td className="py-2.5 px-3 font-mono tabular-nums text-zinc-700 dark:text-zinc-300">
                        TTL: {activeCfg?.cacheTtl ?? 0}s | Logs: {activeCfg?.collectLogs ? 'On' : 'Off'} | Auth:{' '}
                        {(activeCfg?.authentication ?? gw.cloudflare?.authentication) ? 'On' : 'Off'}
                      </td>
                      <td className="py-2.5 px-3 font-mono tabular-nums text-zinc-700 dark:text-zinc-300">
                        {activeCfg?.rateLimitingLimit
                          ? `${activeCfg.rateLimitingLimit} / ${activeCfg.rateLimitingInterval ?? 60}s (${activeCfg.rateLimitingTechnique})`
                          : 'Unlimited'}
                      </td>
                      <td className="py-2.5 px-3 font-mono tabular-nums text-zinc-500 dark:text-zinc-400">
                        {gw.lastVerifiedAt ? formatDateTime(gw.lastVerifiedAt) : '—'}
                      </td>
                      <td className="py-2.5 px-3 text-right whitespace-nowrap">
                        <div className="inline-flex items-center gap-1.5">
                          {canWrite && (gw.syncStatus === 'saved_only' || gw.syncStatus === 'drift' || gw.syncStatus === 'error') && (
                            <Button
                              variant="primary"
                              size="xs"
                              onClick={() => void handleSyncToCloudflare(gw.id)}
                              disabled={busy}
                            >
                              <CloudUpload className="w-3 h-3" />
                              <span>Apply</span>
                            </Button>
                          )}
                          <Button variant="outline" size="xs" onClick={() => setDetailGw(gw)}>
                            <Eye className="w-3 h-3" />
                            <span>Details</span>
                          </Button>
                          {canWrite && (
                            <Button variant="outline" size="xs" onClick={() => openEditModal(gw)}>
                              <Edit3 className="w-3 h-3" />
                              <span>Edit</span>
                            </Button>
                          )}
                          <Button variant="outline" size="xs" onClick={() => void loadGatewayLogs(gw.id)}>
                            Logs
                          </Button>
                          <Button variant="outline" size="xs" onClick={() => onSelectForAnalytics(gw.id)}>
                            Metrics
                          </Button>
                          {canDelete && (
                            <Button
                              variant="ghost"
                              size="xs"
                              onClick={() => setConfirmDeleteGw(gw.id)}
                              className="text-red-600 dark:text-red-400"
                              aria-label={`Delete gateway ${gw.id}`}
                            >
                              <Trash2 className="w-3.5 h-3.5" />
                            </Button>
                          )}
                        </div>
                      </td>
                    </tr>
                  );
                })
              )}
            </tbody>
          </table>
        </div>
      </Card>

      {selectedLogsGw && (
        <Card padding="md" className="space-y-3">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <h3 className="text-sm font-semibold text-zinc-950 dark:text-zinc-50">
              Gateway Request Logs — <span className="font-mono">{selectedLogsGw}</span>
            </h3>
            <Button variant="ghost" size="xs" onClick={() => setSelectedLogsGw('')}>
              Close
            </Button>
          </div>

          <form
            onSubmit={(e) => {
              e.preventDefault();
              void loadGatewayLogs(selectedLogsGw);
            }}
            className="grid grid-cols-1 sm:grid-cols-12 gap-2 items-end"
          >
            <div className="sm:col-span-3">
              <Input
                compact
                value={logsSearch}
                onChange={(e) => setLogsSearch(e.target.value)}
                placeholder="Search logs..."
                aria-label="Search gateway logs"
              />
            </div>
            <div className="sm:col-span-2">
              <Input
                compact
                value={logsProvider}
                onChange={(e) => setLogsProvider(e.target.value)}
                placeholder="Provider"
                aria-label="Filter logs by provider"
              />
            </div>
            <div className="sm:col-span-3">
              <Input
                compact
                value={logsModel}
                onChange={(e) => setLogsModel(e.target.value)}
                placeholder="Model"
                aria-label="Filter logs by model"
              />
            </div>
            <div className="sm:col-span-2">
              <Select
                aria-label="Filter logs by cache status"
                value={logsCached}
                onChange={(e) => setLogsCached(e.target.value as '' | 'true' | 'false')}
              >
                <option value="">All Cache</option>
                <option value="true">Cached Hit</option>
                <option value="false">Cache Miss</option>
              </Select>
            </div>
            <div className="sm:col-span-2 flex gap-1.5">
              <Select
                aria-label="Filter logs by outcome"
                value={logsSuccess}
                onChange={(e) => setLogsSuccess(e.target.value as '' | 'true' | 'false')}
              >
                <option value="">All Status</option>
                <option value="true">Success</option>
                <option value="false">Failed</option>
              </Select>
              <Button type="submit" variant="outline" size="xs" loading={logsLoading}>
                <Search className="w-3.5 h-3.5" />
              </Button>
            </div>
          </form>

          {gatewayLogs.length === 0 ? (
            <div className="py-6 text-center text-zinc-500 dark:text-zinc-400">
              {logsLoading ? 'Loading gateway logs from Cloudflare...' : 'No logs matched your current filters.'}
            </div>
          ) : (
            <div className="overflow-x-auto max-h-72 overflow-y-auto border border-zinc-200 dark:border-zinc-800 rounded-xl">
              <table className="w-full text-left border-collapse">
                <thead>
                  <tr className="border-b border-zinc-200 dark:border-zinc-800 bg-zinc-50 dark:bg-zinc-950 text-zinc-500">
                    <th className="py-2 px-2.5 font-medium">Timestamp</th>
                    <th className="py-2 px-2.5 font-medium">Provider / Model</th>
                    <th className="py-2 px-2.5 font-medium">Status</th>
                    <th className="py-2 px-2.5 font-medium">Cache</th>
                    <th className="py-2 px-2.5 font-medium">Tokens</th>
                    <th className="py-2 px-2.5 font-medium">Latency</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-zinc-100 dark:divide-zinc-800/80">
                  {gatewayLogs.map((log) => (
                    <tr key={log.id} className="hover:bg-zinc-50 dark:hover:bg-zinc-900/50">
                      <td className="py-1.5 px-2.5 font-mono tabular-nums text-[11px] text-zinc-500 whitespace-nowrap">
                        {log.created_at ? formatDateTime(log.created_at) : '—'}
                      </td>
                      <td className="py-1.5 px-2.5 font-mono text-[11px]">
                        <div>{log.provider} / {log.model}</div>
                        {log.error_message && (
                          <div className="text-red-600 dark:text-red-400 font-sans truncate max-w-md">
                            {log.error_message}
                          </div>
                        )}
                      </td>
                      <td className="py-1.5 px-2.5 font-mono tabular-nums text-[11px]">
                        <span className={log.success ? 'text-emerald-600 dark:text-emerald-400' : 'text-red-600 dark:text-red-400'}>
                          {log.success ? 'OK' : 'ERR'} {log.status_code ?? ''}
                        </span>
                      </td>
                      <td className="py-1.5 px-2.5 font-mono text-[11px]">
                        {log.cached ? 'HIT' : 'MISS'}
                      </td>
                      <td className="py-1.5 px-2.5 font-mono tabular-nums text-[11px] text-zinc-600 dark:text-zinc-400">
                        {log.tokens_in !== null || log.tokens_out !== null
                          ? `${log.tokens_in ?? 0} / ${log.tokens_out ?? 0}`
                          : '—'}
                      </td>
                      <td className="py-1.5 px-2.5 font-mono tabular-nums text-[11px]">
                        {log.duration !== null ? `${log.duration}ms` : '—'}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </Card>
      )}

      <ModalDialog
        open={detailGw !== null}
        onClose={() => setDetailGw(null)}
        title={`AI Gateway State — ${detailGw?.id || ''}`}
        subtitle="Compare configuration saved in ClareOS vs live settings verified in Cloudflare."
      >
        {detailGw && (
          <div className="space-y-4 text-xs">
            <div className="grid grid-cols-2 gap-3 p-3 rounded-xl border border-zinc-200 dark:border-zinc-800 bg-zinc-50 dark:bg-zinc-950">
              <div>
                <div className="text-[11px] text-zinc-500">Sync Status</div>
                <div className={`font-medium ${SYNC_TEXT_CLASS[detailGw.syncStatus]}`}>
                  {SYNC_LABEL[detailGw.syncStatus]}
                </div>
              </div>
              <div>
                <div className="text-[11px] text-zinc-500">Last Applied / Verified</div>
                <div className="font-mono tabular-nums text-zinc-800 dark:text-zinc-200">
                  {detailGw.lastAppliedAt ? formatDateTime(detailGw.lastAppliedAt) : 'Not applied'}
                </div>
              </div>
            </div>

            <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
              <div className="space-y-1.5">
                <div className="font-semibold text-zinc-900 dark:text-zinc-100">Saved in ClareOS</div>
                <pre className="p-2.5 rounded-xl bg-zinc-50 dark:bg-zinc-950 border border-zinc-200 dark:border-zinc-800 font-mono text-[11px] whitespace-pre-wrap break-all max-h-60 overflow-y-auto">
                  {detailGw.savedConfig
                    ? JSON.stringify(detailGw.savedConfig, null, 2)
                    : 'Not staged in ClareOS (managed directly on Cloudflare).'}
                </pre>
              </div>
              <div className="space-y-1.5">
                <div className="font-semibold text-zinc-900 dark:text-zinc-100">Applied &amp; Verified in Cloudflare</div>
                <pre className="p-2.5 rounded-xl bg-zinc-50 dark:bg-zinc-950 border border-zinc-200 dark:border-zinc-800 font-mono text-[11px] whitespace-pre-wrap break-all max-h-60 overflow-y-auto">
                  {detailGw.cloudflare
                    ? JSON.stringify(detailGw.cloudflare, null, 2)
                    : 'Not yet created on Cloudflare.'}
                </pre>
              </div>
            </div>

            <div className="flex justify-end">
              <Button variant="outline" size="sm" onClick={() => setDetailGw(null)}>
                Close
              </Button>
            </div>
          </div>
        )}
      </ModalDialog>

      <ModalDialog
        open={editingGw !== null}
        onClose={() => !busy && setEditingGw(null)}
        title={`Edit AI Gateway — ${editingGw?.id || ''}`}
        subtitle="Updates preserve existing Cloudflare gateway properties unless changed below."
      >
        <form onSubmit={handleSaveEdit} className="space-y-4 text-xs">
          <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
            <FormField label="Cache TTL (seconds)">
              <Input
                type="number"
                min={0}
                max={2592000}
                value={editCacheTtl}
                onChange={(e) => setEditCacheTtl(e.target.value)}
              />
            </FormField>
            <FormField label="Rate Limit Technique">
              <Select
                value={editRateTechnique}
                onChange={(e) => setEditRateTechnique(e.target.value as 'fixed' | 'sliding')}
              >
                <option value="fixed">Fixed window</option>
                <option value="sliding">Sliding window</option>
              </Select>
            </FormField>
            <FormField label="Rate Limit (max requests)">
              <Input
                type="number"
                min={0}
                max={100000}
                value={editRateLimit}
                onChange={(e) => setEditRateLimit(e.target.value)}
              />
            </FormField>
            <FormField label="Rate Limit Interval (sec)">
              <Input
                type="number"
                min={0}
                max={86400}
                value={editRateInterval}
                onChange={(e) => setEditRateInterval(e.target.value)}
              />
            </FormField>
            <FormField label="ClareOS Retry Max (0-5)">
              <Input
                type="number"
                min={0}
                max={5}
                value={editMaxRetries}
                onChange={(e) => setEditMaxRetries(e.target.value)}
              />
            </FormField>
            <FormField label="ClareOS Retry Backoff (ms)">
              <Input
                type="number"
                min={50}
                max={10000}
                value={editBackoffMs}
                onChange={(e) => setEditBackoffMs(e.target.value)}
              />
            </FormField>
          </div>

          <FormField label="Routing / Provider Notes (Saved in ClareOS)">
            <Textarea
              rows={2}
              maxLength={500}
              value={editRoutingNotes}
              onChange={(e) => setEditRoutingNotes(e.target.value)}
              placeholder="Document provider routing priorities or fallback models..."
            />
          </FormField>

          <div className="space-y-2">
            <Switch checked={editCollectLogs} onChange={setEditCollectLogs} label="Collect request logs" />
            <Switch
              checked={editCacheInvalidate}
              onChange={setEditCacheInvalidate}
              label="Invalidate cache on settings update"
            />
            <Switch
              checked={editAuthentication}
              onChange={setEditAuthentication}
              label="Require AI Gateway authentication token"
            />
            <Switch
              checked={editApplyToCf}
              onChange={setEditApplyToCf}
              label="Apply changes immediately to Cloudflare (uncheck to save locally only)"
            />
          </div>

          <div className="flex justify-end gap-2 pt-2">
            <Button type="button" variant="outline" size="sm" onClick={() => setEditingGw(null)} disabled={busy}>
              Cancel
            </Button>
            <Button type="submit" variant="primary" size="sm" loading={busy}>
              {editApplyToCf ? 'Save & Apply to Cloudflare' : 'Save Locally in ClareOS'}
            </Button>
          </div>
        </form>
      </ModalDialog>

      <ConfirmDialog
        open={confirmDeleteGw !== null}
        onClose={() => !busy && setConfirmDeleteGw(null)}
        onConfirm={() => void handleDelete()}
        busy={busy}
        variant="danger"
        title="Delete AI Gateway"
        message="This permanently deletes the AI Gateway from Cloudflare and removes its ClareOS profile."
        detail={confirmDeleteGw || undefined}
        confirmLabel="Delete Gateway"
      />
    </div>
  );
}

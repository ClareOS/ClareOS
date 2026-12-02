import { useCallback, useEffect, useMemo, useState } from 'react';
import {
  AlertTriangle,
  CheckCircle2,
  Cloud,
  Copy,
  Cpu,
  RefreshCw,
  Search,
  X,
} from 'lucide-react';
import { apiFetch, formatRelativeTime } from '../lib/api';
import type { CloudflareAccount, Role, WorkerInventoryItem } from '../types/api';
import { DocHelpButton } from './DocsView';
import { StatusIndicator } from './StatusIndicator';
import { Button } from './ui/Button';
import { Card, MetricCard } from './ui/Card';
import { EmptyState } from './ui/EmptyState';
import { FeedbackBanner } from './ui/FeedbackBanner';
import { Input, Select } from './ui/FormControls';
import { ModalDialog } from './ui/ModalDialog';
import { PageHeader } from './ui/PageHeader';
import { TableSkeleton } from './ui/Skeleton';
import { SortHeader, TablePagination } from './ui/TablePagination';
import { useToast } from './ui/ToastProvider';

interface WorkersViewProps {
  accounts: CloudflareAccount[];
  userRole: Role;
  onOpenDoc?: (docPath: string, anchor?: string | null) => void;
}

type WorkerSortField = 'script_name' | 'account_name' | 'last_synced_at';
const PAGE_SIZE = 15;

export function WorkersView({ accounts, userRole, onOpenDoc }: WorkersViewProps) {
  const toast = useToast();
  const [workers, setWorkers] = useState<WorkerInventoryItem[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [syncing, setSyncing] = useState(false);
  const [search, setSearch] = useState('');
  const [accountFilter, setAccountFilter] = useState('');
  const [includeDeleted, setIncludeDeleted] = useState(false);
  const [selectedWorker, setSelectedWorker] = useState<WorkerInventoryItem | null>(null);

  const [sortField, setSortField] = useState<WorkerSortField>('script_name');
  const [sortDir, setSortDir] = useState<'asc' | 'desc'>('asc');
  const [page, setPage] = useState(1);
  const [selectedAccountIds, setSelectedAccountIds] = useState<Set<string>>(new Set());

  const loadWorkers = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const qs = new URLSearchParams();
      if (accountFilter) qs.set('accountId', accountFilter);
      if (includeDeleted) qs.set('includeDeleted', 'true');
      const res = await apiFetch<{ workers: WorkerInventoryItem[] }>(`/api/workers?${qs.toString()}`);
      setWorkers(res.workers);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to load Worker inventory');
    } finally {
      setLoading(false);
    }
  }, [accountFilter, includeDeleted]);

  useEffect(() => {
    loadWorkers();
  }, [loadWorkers]);

  const handleSort = (field: WorkerSortField) => {
    if (sortField === field) {
      setSortDir((d) => (d === 'asc' ? 'desc' : 'asc'));
    } else {
      setSortField(field);
      setSortDir(field === 'last_synced_at' ? 'desc' : 'asc');
    }
    setPage(1);
  };

  const handleSync = async (overrideAccountIds?: string[]) => {
    setSyncing(true);
    setError(null);
    try {
      const targetIds =
        overrideAccountIds && overrideAccountIds.length > 0
          ? overrideAccountIds
          : accountFilter
            ? [accountFilter]
            : undefined;
      await apiFetch('/api/workers/sync', {
        method: 'POST',
        body: JSON.stringify(targetIds ? { accountIds: targetIds } : {}),
      });
      await loadWorkers();
      setSelectedAccountIds(new Set());
      toast.success('Worker inventory synchronized.');
    } catch (err) {
      const msg = err instanceof Error ? err.message : 'Inventory synchronization failed';
      setError(msg);
      toast.error(msg);
    } finally {
      setSyncing(false);
    }
  };

  const visible = useMemo(() => {
    const filtered = workers.filter((w) => {
      if (!search) return true;
      const q = search.toLowerCase();
      return (
        w.script_name.toLowerCase().includes(q) ||
        w.account_name.toLowerCase().includes(q) ||
        (w.managed_project_name || '').toLowerCase().includes(q)
      );
    });

    return [...filtered].sort((a, b) => {
      let cmp = 0;
      if (sortField === 'script_name') cmp = a.script_name.localeCompare(b.script_name);
      else if (sortField === 'account_name') cmp = a.account_name.localeCompare(b.account_name);
      else cmp = (a.last_synced_at || '').localeCompare(b.last_synced_at || '');
      return sortDir === 'asc' ? cmp : -cmp;
    });
  }, [workers, search, sortField, sortDir]);

  useEffect(() => {
    setPage(1);
  }, [search, accountFilter, includeDeleted]);

  const paginated = useMemo(() => {
    const start = (page - 1) * PAGE_SIZE;
    return visible.slice(start, start + PAGE_SIZE);
  }, [visible, page]);

  const stats = useMemo(() => {
    const active = workers.filter((w) => w.is_deleted_remote !== 1).length;
    const drifted = workers.filter((w) => w.external_change_detected === 1 && w.is_deleted_remote !== 1).length;
    const managed = workers.filter((w) => Boolean(w.managed_project_name)).length;
    return { total: workers.length, active, drifted, managed };
  }, [workers]);

  const toggleRowAccountSelection = (accountId: string) => {
    setSelectedAccountIds((prev) => {
      const next = new Set(prev);
      if (next.has(accountId)) next.delete(accountId);
      else next.add(accountId);
      return next;
    });
  };

  const copyUrl = async (url: string) => {
    try {
      await navigator.clipboard.writeText(url);
      toast.success('Worker URL copied to clipboard.');
    } catch {
      toast.error('Clipboard access denied.');
    }
  };

  return (
    <div className="space-y-6">
      <PageHeader
        eyebrow="Compute & Edge Code"
        title="Worker Inventory"
        description="Synchronized Worker scripts across connected Cloudflare accounts, including remote change detection."
        actions={
          <>
            <DocHelpButton
              label="Workers Guide"
              onClick={onOpenDoc ? () => onOpenDoc('user-guide/workers.md') : undefined}
            />
            {userRole !== 'viewer' && (
              <Button
                variant="primary"
                size="md"
                onClick={() => handleSync()}
                disabled={syncing || accounts.length === 0}
                loading={syncing}
              >
                {!syncing && <RefreshCw className="w-3.5 h-3.5" aria-hidden="true" />}
                <span>{syncing ? 'Syncing Inventory...' : 'Synchronize Now'}</span>
              </Button>
            )}
          </>
        }
      />

      {/* Inventory KPI Strip */}
      <div className="grid grid-cols-2 lg:grid-cols-4 gap-3 sm:gap-4">
        <MetricCard
          label="Synchronized Workers"
          value={stats.active}
          variant="indigo"
          icon={Cpu}
          hint="Live on Cloudflare edge"
        />
        <MetricCard
          label="Managed by Projects"
          value={stats.managed}
          variant="orange"
          icon={Cloud}
          hint="Linked to ClareOS projects"
        />
        <MetricCard
          label="External Drift Detected"
          value={stats.drifted}
          variant={stats.drifted > 0 ? 'amber' : 'emerald'}
          icon={stats.drifted > 0 ? AlertTriangle : CheckCircle2}
          hint={stats.drifted > 0 ? 'Modified outside ClareOS' : 'Matches latest sync'}
        />
        <MetricCard
          label="Connected Accounts"
          value={accounts.filter((a) => a.status === 'connected').length}
          variant="teal"
          icon={Cloud}
          hint="Eligible sync sources"
        />
      </div>

      {error && (
        <FeedbackBanner
          variant="error"
          message={error}
          onDismiss={() => setError(null)}
          action={
            <button
              type="button"
              onClick={loadWorkers}
              className="px-2.5 py-1 rounded-md border border-red-300 dark:border-red-800 font-medium hover:bg-red-100 dark:hover:bg-red-900/40"
            >
              Retry
            </button>
          }
        />
      )}

      <Card variant="neutral" padding="sm" className="flex flex-wrap items-center gap-3">
        <div className="relative w-full sm:flex-1 sm:min-w-[220px]">
          <Search className="w-4 h-4 text-zinc-400 absolute left-3 top-1/2 -translate-y-1/2 pointer-events-none" aria-hidden="true" />
          <Input
            type="text"
            aria-label="Filter workers"
            value={search}
            onChange={(e) => setSearch(e.target.value)}
            placeholder="Filter by script name, account, or managed project..."
            className="pl-9 pr-8"
          />
          {search && (
            <button
              type="button"
              onClick={() => setSearch('')}
              aria-label="Clear search"
              className="absolute right-2 top-1/2 -translate-y-1/2 p-1 text-zinc-400 hover:text-zinc-700 dark:hover:text-zinc-200"
            >
              <X className="w-3.5 h-3.5" />
            </button>
          )}
        </div>

        <Select
          aria-label="Filter by Cloudflare account"
          value={accountFilter}
          onChange={(e) => setAccountFilter(e.target.value)}
          className="w-full sm:w-auto sm:min-w-[160px]"
        >
          <option value="">All Accounts</option>
          {accounts.map((a) => (
            <option key={a.id} value={a.id}>
              {a.alias || a.accountName}
            </option>
          ))}
        </Select>

        <label className="inline-flex items-center gap-2 text-xs text-zinc-600 dark:text-zinc-300 cursor-pointer px-1">
          <input
            type="checkbox"
            checked={includeDeleted}
            onChange={(e) => setIncludeDeleted(e.target.checked)}
            className="rounded border-zinc-300 dark:border-zinc-700 accent-orange-600"
          />
          <span>Show deleted remotely</span>
        </label>

        {selectedAccountIds.size > 0 && userRole !== 'viewer' && (
          <Button
            variant="secondary"
            size="sm"
            loading={syncing}
            onClick={() => handleSync(Array.from(selectedAccountIds))}
          >
            <RefreshCw className="w-3.5 h-3.5" aria-hidden="true" />
            <span>Sync Selected ({selectedAccountIds.size} accts)</span>
          </Button>
        )}

        {!loading && (
          <span className="text-xs font-mono tabular-nums text-zinc-500 dark:text-zinc-400 ml-auto">
            {visible.length} worker(s)
          </span>
        )}
      </Card>

      <Card variant="neutral" padding="none" className="overflow-hidden">
        {loading ? (
          <TableSkeleton rows={6} columns={6} />
        ) : visible.length === 0 ? (
          <EmptyState
            icon={Cpu}
            title={workers.length === 0 ? 'No synchronized Workers found' : 'No Workers match your filter'}
            description={
              workers.length === 0
                ? 'Connect a Cloudflare account and trigger inventory sync or deploy a project to populate this table.'
                : 'Clear your search query or account filter to view all synchronized Workers.'
            }
            action={
              search || accountFilter || includeDeleted ? (
                <Button
                  variant="outline"
                  size="md"
                  onClick={() => {
                    setSearch('');
                    setAccountFilter('');
                    setIncludeDeleted(false);
                  }}
                >
                  Clear Filters
                </Button>
              ) : undefined
            }
          />
        ) : (
          <>
            <div className="overflow-x-auto">
              <table className="w-full text-left border-collapse">
                <thead>
                  <tr className="border-b border-zinc-200 dark:border-zinc-800 bg-zinc-50/80 dark:bg-zinc-950/60 text-xs font-medium text-zinc-500 dark:text-zinc-400">
                    <th className="py-3 px-3 w-10 text-center">
                      <span className="sr-only">Select account to sync</span>
                    </th>
                    <th className="py-3 px-3 sm:px-4">
                      <SortHeader
                        label="Script Name"
                        field="script_name"
                        activeField={sortField}
                        direction={sortDir}
                        onSort={handleSort}
                      />
                    </th>
                    <th className="hidden sm:table-cell py-3 px-4">
                      <SortHeader
                        label="Cloudflare Account"
                        field="account_name"
                        activeField={sortField}
                        direction={sortDir}
                        onSort={handleSort}
                      />
                    </th>
                    <th className="hidden lg:table-cell py-3 px-4">workers.dev URL</th>
                    <th className="hidden md:table-cell py-3 px-4">Compatibility</th>
                    <th className="py-3 px-3 sm:px-4">State</th>
                    <th className="hidden sm:table-cell py-3 px-4 text-right">
                      <SortHeader
                        label="Last Synced"
                        field="last_synced_at"
                        activeField={sortField}
                        direction={sortDir}
                        onSort={handleSort}
                        align="right"
                      />
                    </th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-zinc-100 dark:divide-zinc-800/80 text-xs">
                  {paginated.map((w) => {
                    const checked = selectedAccountIds.has(w.cloudflare_account_id);
                    return (
                      <tr
                        key={w.id}
                        onClick={() => setSelectedWorker(w)}
                        className="hover:bg-zinc-50/90 dark:hover:bg-zinc-800/40 cursor-pointer transition-colors"
                      >
                        <td
                          className="py-3 px-3 text-center"
                          onClick={(e) => e.stopPropagation()}
                        >
                          <input
                            type="checkbox"
                            aria-label={`Select account ${w.account_name} for sync`}
                            checked={checked}
                            onChange={() => toggleRowAccountSelection(w.cloudflare_account_id)}
                            className="rounded border-zinc-300 dark:border-zinc-700 accent-orange-600"
                          />
                        </td>
                        <td className="py-3 px-3 sm:px-4 min-w-0">
                          <div className="font-mono font-semibold text-zinc-950 dark:text-zinc-50 truncate">
                            {w.script_name}
                          </div>
                          <div className="sm:hidden text-[11px] text-zinc-500 dark:text-zinc-400 mt-0.5 truncate">
                            {w.account_name} · {formatRelativeTime(w.last_synced_at)}
                          </div>
                        </td>
                        <td className="hidden sm:table-cell py-3 px-4 text-zinc-700 dark:text-zinc-300 whitespace-nowrap">
                          <div className="font-medium">{w.account_name}</div>
                          <div className="text-[11px] font-mono text-zinc-400 dark:text-zinc-500">{w.cf_account_id}</div>
                        </td>
                        <td className="hidden lg:table-cell py-3 px-4 text-zinc-600 dark:text-zinc-300">
                          {w.workers_dev_url ? (
                            <div className="font-mono text-[11px] text-emerald-700 dark:text-emerald-400 truncate max-w-[260px]">
                              {w.workers_dev_url}
                            </div>
                          ) : (
                            <span className="text-zinc-400 dark:text-zinc-500">workers.dev disabled</span>
                          )}
                          {w.managed_project_name && (
                            <div className="text-[11px] text-zinc-500 dark:text-zinc-400">Project: {w.managed_project_name}</div>
                          )}
                        </td>
                        <td className="hidden md:table-cell py-3 px-4 font-mono tabular-nums text-zinc-600 dark:text-zinc-400 whitespace-nowrap">
                          {w.compatibility_date || '—'} · {w.bindings_summary.length} binding(s)
                        </td>
                        <td className="py-3 px-3 sm:px-4">
                          {w.is_deleted_remote === 1 ? (
                            <StatusIndicator status="Deleted Remotely" />
                          ) : w.external_change_detected === 1 ? (
                            <StatusIndicator status="External Change" />
                          ) : (
                            <StatusIndicator status="Connected" />
                          )}
                        </td>
                        <td className="hidden sm:table-cell py-3 px-4 text-right font-mono tabular-nums text-zinc-500 dark:text-zinc-400 whitespace-nowrap">
                          {formatRelativeTime(w.last_synced_at)}
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
            <TablePagination
              page={page}
              pageSize={PAGE_SIZE}
              totalItems={visible.length}
              onPageChange={setPage}
              itemLabel="workers"
            />
          </>
        )}
      </Card>

      {/* Worker Details Inspector Modal */}
      <ModalDialog
        open={Boolean(selectedWorker)}
        onClose={() => setSelectedWorker(null)}
        title={selectedWorker?.script_name || 'Worker Details'}
        subtitle={
          selectedWorker
            ? `${selectedWorker.account_name} · Version ${selectedWorker.latest_version_id || 'N/A'}`
            : undefined
        }
        maxWidthClass="max-w-xl"
      >
        {selectedWorker && (
          <div className="space-y-4 text-xs">
            <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
              <Card variant="compact" padding="sm" className="space-y-1">
                <div className="text-zinc-500 dark:text-zinc-400">Cloudflare Account ID</div>
                <div className="font-mono text-zinc-950 dark:text-zinc-50 break-all">{selectedWorker.cf_account_id}</div>
              </Card>
              <Card variant="compact" padding="sm" className="space-y-1">
                <div className="text-zinc-500 dark:text-zinc-400">Compatibility Date</div>
                <div className="font-mono text-zinc-950 dark:text-zinc-50">
                  {selectedWorker.compatibility_date || 'Not set'}
                </div>
              </Card>
            </div>

            {selectedWorker.workers_dev_url && (
              <Card variant="emerald" padding="sm" className="flex items-center justify-between gap-2">
                <div className="min-w-0">
                  <div className="text-zinc-600 dark:text-zinc-300">workers.dev Endpoint</div>
                  <div className="font-mono text-emerald-700 dark:text-emerald-300 truncate mt-0.5">
                    {selectedWorker.workers_dev_url}
                  </div>
                </div>
                <Button
                  variant="outline"
                  size="xs"
                  onClick={() => copyUrl(selectedWorker.workers_dev_url!)}
                  aria-label="Copy workers.dev URL"
                >
                  <Copy className="w-3 h-3" aria-hidden="true" />
                  <span>Copy</span>
                </Button>
              </Card>
            )}

            <div className="space-y-2 border-t border-zinc-200 dark:border-zinc-800 pt-3">
              <div>
                <span className="text-zinc-500 dark:text-zinc-400">Handlers: </span>
                <span className="font-mono text-zinc-950 dark:text-zinc-50">
                  {selectedWorker.handlers.join(', ') || 'fetch'}
                </span>
              </div>
              <div>
                <span className="text-zinc-500 dark:text-zinc-400">Compatibility Flags: </span>
                <span className="font-mono text-zinc-950 dark:text-zinc-50">
                  {selectedWorker.compatibility_flags.join(', ') || 'None'}
                </span>
              </div>
              <div>
                <span className="text-zinc-500 dark:text-zinc-400">Bindings Detected: </span>
                <span className="font-mono text-zinc-950 dark:text-zinc-50">
                  {selectedWorker.bindings_summary.map((b) => `${b.name} (${b.type})`).join(', ') || 'None'}
                </span>
              </div>
              {selectedWorker.external_change_detected === 1 && (
                <FeedbackBanner
                  variant="warning"
                  message="Remote drift detected: this Worker script was modified outside ClareOS since the previous inventory sync."
                />
              )}
            </div>
          </div>
        )}
      </ModalDialog>
    </div>
  );
}

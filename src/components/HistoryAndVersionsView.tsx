import { useEffect, useMemo, useState } from 'react';
import { Download, History, RotateCcw, Search, X } from 'lucide-react';
import { apiFetch, formatDateTime } from '../lib/api';
import type {
  DeploymentBatch,
  DeploymentJob,
  DeploymentVersion,
  ProjectRevision,
  Role,
  WorkerProject,
} from '../types/api';
import { DocHelpButton } from './DocsView';
import { StatusIndicator } from './StatusIndicator';
import { Button } from './ui/Button';
import { Card, SectionCard } from './ui/Card';
import { ConfirmDialog } from './ui/ConfirmDialog';
import { EmptyState } from './ui/EmptyState';
import { FeedbackBanner } from './ui/FeedbackBanner';
import { FormField, Input, Select } from './ui/FormControls';
import { PageHeader } from './ui/PageHeader';
import { TableSkeleton } from './ui/Skeleton';
import { SortHeader, TablePagination } from './ui/TablePagination';
import { useToast } from './ui/ToastProvider';

interface HistoryViewProps {
  batches: DeploymentBatch[];
  deployments: DeploymentJob[];
  onOpenDoc?: (docPath: string, anchor?: string | null) => void;
}

type JobSortField = 'created_at' | 'account_name' | 'target_script_name' | 'duration_ms';
const HISTORY_PAGE_SIZE = 15;

export function HistoryView({ batches, deployments, onOpenDoc }: HistoryViewProps) {
  const [statusFilter, setStatusFilter] = useState('');
  const [search, setSearch] = useState('');
  const [sortField, setSortField] = useState<JobSortField>('created_at');
  const [sortDir, setSortDir] = useState<'asc' | 'desc'>('desc');
  const [page, setPage] = useState(1);

  const handleSort = (field: JobSortField) => {
    if (sortField === field) {
      setSortDir((d) => (d === 'asc' ? 'desc' : 'asc'));
    } else {
      setSortField(field);
      setSortDir(field === 'created_at' || field === 'duration_ms' ? 'desc' : 'asc');
    }
    setPage(1);
  };

  const filtered = useMemo(() => {
    const list = deployments.filter((d) => {
      if (statusFilter && d.status !== statusFilter) return false;
      if (search) {
        const q = search.toLowerCase();
        return (
          d.target_script_name.toLowerCase().includes(q) ||
          (d.account_name || '').toLowerCase().includes(q) ||
          (d.project_name || '').toLowerCase().includes(q)
        );
      }
      return true;
    });

    return [...list].sort((a, b) => {
      let cmp = 0;
      if (sortField === 'created_at') cmp = (a.created_at || '').localeCompare(b.created_at || '');
      else if (sortField === 'account_name') cmp = (a.account_name || '').localeCompare(b.account_name || '');
      else if (sortField === 'target_script_name') cmp = a.target_script_name.localeCompare(b.target_script_name);
      else cmp = (a.duration_ms || 0) - (b.duration_ms || 0);
      return sortDir === 'asc' ? cmp : -cmp;
    });
  }, [deployments, statusFilter, search, sortField, sortDir]);

  useEffect(() => {
    setPage(1);
  }, [statusFilter, search]);

  const paginatedJobs = useMemo(() => {
    const start = (page - 1) * HISTORY_PAGE_SIZE;
    return filtered.slice(start, start + HISTORY_PAGE_SIZE);
  }, [filtered, page]);

  const hasFilters = Boolean(search || statusFilter);

  return (
    <div className="space-y-6">
      <PageHeader
        eyebrow="Delivery & Traffic"
        title="Deployment History"
        description="Complete chronological record of bulk deployment batches, individual account executions, and errors."
        actions={
          <DocHelpButton
            label="Deployment Guide"
            onClick={onOpenDoc ? () => onOpenDoc('user-guide/deployments.md') : undefined}
          />
        }
      />

      {/* Recent Batches */}
      <SectionCard
        title="Deployment Batches"
        description={`${batches.length} recorded rollout batch(es) with downloadable CSV exports`}
        icon={History}
        noPadding
      >
        {batches.length === 0 ? (
          <EmptyState
            icon={History}
            title="No deployment batches recorded yet"
            description="Batch deployment summaries and downloadable audit reports will appear here after your first rollout."
          />
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left border-collapse text-xs">
              <thead>
                <tr className="border-b border-zinc-200 dark:border-zinc-800 bg-zinc-50/80 dark:bg-zinc-950/60 text-zinc-500 dark:text-zinc-400 font-medium">
                  <th className="py-3 px-4">Project</th>
                  <th className="py-3 px-4">Revision</th>
                  <th className="py-3 px-4">Mode</th>
                  <th className="py-3 px-4">Status</th>
                  <th className="py-3 px-4">Results (OK / Fail / Cancel)</th>
                  <th className="py-3 px-4">Initiated By</th>
                  <th className="py-3 px-4 text-right">Report</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-zinc-100 dark:divide-zinc-800/80">
                {batches.map((b) => (
                  <tr key={b.id} className="hover:bg-zinc-50/90 dark:hover:bg-zinc-800/40 transition-colors">
                    <td className="py-3 px-4 font-semibold text-zinc-950 dark:text-zinc-50 whitespace-nowrap">
                      {b.project_name}
                      {b.is_rollback === 1 && (
                        <span className="ml-1.5 text-[11px] font-mono text-amber-600 dark:text-amber-400">
                          · Rollback
                        </span>
                      )}
                    </td>
                    <td className="py-3 px-4 font-mono">r{b.revision_number ?? '?'}</td>
                    <td className="py-3 px-4 font-mono text-zinc-600 dark:text-zinc-400 whitespace-nowrap">
                      {b.mode} · {b.environment_name}
                    </td>
                    <td className="py-3 px-4">
                      <StatusIndicator status={b.status} />
                    </td>
                    <td className="py-3 px-4 font-mono tabular-nums whitespace-nowrap text-zinc-700 dark:text-zinc-300">
                      {b.succeeded_jobs} / {b.failed_jobs} / {b.cancelled_jobs} (of {b.total_jobs})
                    </td>
                    <td className="py-3 px-4 text-zinc-600 dark:text-zinc-300 whitespace-nowrap">
                      {b.initiated_by_name || '—'}
                    </td>
                    <td className="py-3 px-4 text-right whitespace-nowrap">
                      <a
                        href={`/api/deployments/batches/${b.id}/export?format=csv`}
                        className="inline-flex items-center gap-1 text-orange-600 dark:text-orange-400 hover:underline font-medium"
                      >
                        <Download className="w-3.5 h-3.5" aria-hidden="true" />
                        <span>CSV</span>
                      </a>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </SectionCard>

      {/* Job Timeline */}
      <SectionCard
        title="Per-Account Execution Timeline"
        description={`${filtered.length} matching execution record(s)`}
        noPadding
        actions={
          <div className="flex flex-wrap items-center gap-2 text-xs">
            <div className="relative w-full sm:w-auto">
              <Search className="w-3.5 h-3.5 text-zinc-400 absolute left-2.5 top-1/2 -translate-y-1/2 pointer-events-none" aria-hidden="true" />
              <Input
                compact
                type="text"
                aria-label="Filter execution timeline"
                value={search}
                onChange={(e) => setSearch(e.target.value)}
                placeholder="Filter script or account..."
                className="pl-8 pr-7 w-full sm:w-48"
              />
              {search && (
                <button
                  type="button"
                  onClick={() => setSearch('')}
                  aria-label="Clear search"
                  className="absolute right-2 top-1/2 -translate-y-1/2 text-zinc-400 hover:text-zinc-600 dark:hover:text-zinc-200"
                >
                  <X className="w-3 h-3" />
                </button>
              )}
            </div>
            <Select
              compact
              aria-label="Filter timeline by job status"
              value={statusFilter}
              onChange={(e) => setStatusFilter(e.target.value)}
              className="w-full sm:w-auto sm:min-w-[120px]"
            >
              <option value="">All States</option>
              <option value="Success">Success</option>
              <option value="Failed">Failed</option>
              <option value="Queued">Queued</option>
              <option value="Retrying">Retrying</option>
              <option value="Cancelled">Cancelled</option>
            </Select>
            {hasFilters && (
              <Button
                variant="outline"
                size="xs"
                onClick={() => {
                  setSearch('');
                  setStatusFilter('');
                }}
              >
                Clear
              </Button>
            )}
          </div>
        }
      >
        {filtered.length === 0 ? (
          <EmptyState
            icon={History}
            title="No matching deployment records"
            description={
              hasFilters
                ? 'Clear your search query or status filter to view all execution records.'
                : 'Individual per-account deployment job executions will appear here.'
            }
          />
        ) : (
          <>
            <div className="overflow-x-auto">
              <table className="w-full text-left border-collapse text-xs">
                <thead>
                  <tr className="border-b border-zinc-200 dark:border-zinc-800 bg-zinc-50/80 dark:bg-zinc-950/60 text-zinc-500 dark:text-zinc-400 font-medium">
                    <th className="py-3 px-4">
                      <SortHeader
                        label="Timestamp"
                        field="created_at"
                        activeField={sortField}
                        direction={sortDir}
                        onSort={handleSort}
                      />
                    </th>
                    <th className="py-3 px-4">
                      <SortHeader
                        label="Account"
                        field="account_name"
                        activeField={sortField}
                        direction={sortDir}
                        onSort={handleSort}
                      />
                    </th>
                    <th className="py-3 px-4">
                      <SortHeader
                        label="Script"
                        field="target_script_name"
                        activeField={sortField}
                        direction={sortDir}
                        onSort={handleSort}
                      />
                    </th>
                    <th className="py-3 px-4">CF Version ID</th>
                    <th className="py-3 px-4">Status</th>
                    <th className="py-3 px-4 text-right">
                      <SortHeader
                        label="Duration"
                        field="duration_ms"
                        activeField={sortField}
                        direction={sortDir}
                        onSort={handleSort}
                        align="right"
                      />
                    </th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-zinc-100 dark:divide-zinc-800/80">
                  {paginatedJobs.map((j) => (
                    <tr key={j.id} className="hover:bg-zinc-50/90 dark:hover:bg-zinc-800/40 transition-colors">
                      <td className="py-3 px-4 font-mono tabular-nums text-zinc-500 dark:text-zinc-400 whitespace-nowrap">
                        {formatDateTime(j.created_at)}
                      </td>
                      <td className="py-3 px-4 whitespace-nowrap font-medium text-zinc-800 dark:text-zinc-200">
                        {j.account_name}
                      </td>
                      <td className="py-3 px-4 font-mono font-semibold text-zinc-950 dark:text-zinc-50 whitespace-nowrap">
                        {j.target_script_name}
                      </td>
                      <td className="py-3 px-4 font-mono text-zinc-500 dark:text-zinc-400 whitespace-nowrap">{j.cf_version_id || '—'}</td>
                      <td className="py-3 px-4">
                        <StatusIndicator status={j.status} />
                      </td>
                      <td className="py-3 px-4 text-right font-mono tabular-nums whitespace-nowrap text-zinc-600 dark:text-zinc-300">
                        {j.duration_ms ? `${j.duration_ms} ms` : '—'}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
            <TablePagination
              page={page}
              pageSize={HISTORY_PAGE_SIZE}
              totalItems={filtered.length}
              onPageChange={setPage}
              itemLabel="jobs"
            />
          </>
        )}
      </SectionCard>
    </div>
  );
}

interface VersionsViewProps {
  projects: WorkerProject[];
  userRole: Role;
  onRollbackStarted: () => Promise<void>;
  onOpenDoc?: (docPath: string, anchor?: string | null) => void;
}

export function VersionsView({ projects, userRole, onRollbackStarted, onOpenDoc }: VersionsViewProps) {
  const toast = useToast();
  const [projectId, setProjectId] = useState(projects[0]?.id || '');
  const [revisions, setRevisions] = useState<ProjectRevision[]>([]);
  const [versions, setVersions] = useState<DeploymentVersion[]>([]);
  const [loading, setLoading] = useState(false);
  const [selectedRevisionId, setSelectedRevisionId] = useState('');
  const [selectedTargets, setSelectedTargets] = useState<Set<string>>(new Set());
  const [rollingBack, setRollingBack] = useState(false);
  const [confirmRollbackOpen, setConfirmRollbackOpen] = useState(false);
  const [feedback, setFeedback] = useState<{ type: 'success' | 'error'; message: string } | null>(null);

  useEffect(() => {
    if (!projectId && projects.length > 0) setProjectId(projects[0].id);
  }, [projects, projectId]);

  const loadVersions = async (id: string) => {
    if (!id) return;
    setLoading(true);
    try {
      const res = await apiFetch<{ revisions: ProjectRevision[]; versions: DeploymentVersion[] }>(
        `/api/projects/${id}/versions`
      );
      setRevisions(res.revisions);
      setVersions(res.versions);
      if (res.revisions.length > 0 && !selectedRevisionId) {
        setSelectedRevisionId(res.revisions[0].id);
      }
    } catch (err) {
      setFeedback({ type: 'error', message: err instanceof Error ? err.message : 'Failed to load revisions' });
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    if (projectId) {
      loadVersions(projectId);
    }
  }, [projectId]);

  const uniqueTargets = Array.from(
    new Map(versions.map((v) => [`${v.cloudflare_account_id}:${v.script_name}`, v])).values()
  );

  const toggleTarget = (key: string) => {
    setSelectedTargets((prev) => {
      const next = new Set(prev);
      if (next.has(key)) next.delete(key);
      else next.add(key);
      return next;
    });
  };

  const executeBulkRollback = async () => {
    if (!projectId || !selectedRevisionId || selectedTargets.size === 0) return;
    setRollingBack(true);
    setFeedback(null);
    try {
      const targets = Array.from(selectedTargets).map((key) => {
        const [cloudflareAccountId, targetScriptName] = key.split(':');
        return { cloudflareAccountId, targetScriptName };
      });
      const res = await apiFetch<{ batchId: string; note: string }>(
        `/api/projects/${projectId}/rollback`,
        {
          method: 'POST',
          body: JSON.stringify({
            revisionId: selectedRevisionId,
            environmentName: 'production',
            targets,
          }),
        }
      );
      const msg = `Rollback batch ${res.batchId} queued. ${res.note}`;
      setFeedback({ type: 'success', message: msg });
      toast.success('Rollback deployment batch queued.');
      setConfirmRollbackOpen(false);
      await onRollbackStarted();
      await loadVersions(projectId);
    } catch (err) {
      setFeedback({ type: 'error', message: err instanceof Error ? err.message : 'Rollback failed' });
    } finally {
      setRollingBack(false);
    }
  };

  const chosenRevision = revisions.find((r) => r.id === selectedRevisionId);

  return (
    <div className="space-y-6">
      <PageHeader
        eyebrow="Delivery & Traffic"
        title="Versions & Rollbacks"
        description="Immutable source and configuration snapshots preserved in R2. Rollbacks deploy preserved snapshots as new versions."
        actions={
          <>
            <DocHelpButton
              label="Rollback Guide"
              onClick={onOpenDoc ? () => onOpenDoc('user-guide/deployments.md') : undefined}
            />
            <Select
              aria-label="Select Worker project"
              value={projectId}
              onChange={(e) => {
                setProjectId(e.target.value);
                setSelectedRevisionId('');
                setSelectedTargets(new Set());
              }}
              className="w-full sm:w-auto sm:min-w-[200px]"
            >
              {projects.length === 0 && <option value="">No projects</option>}
              {projects.map((p) => (
                <option key={p.id} value={p.id}>
                  {p.name}
                </option>
              ))}
            </Select>
          </>
        }
      />

      {feedback && (
        <FeedbackBanner
          variant={feedback.type}
          message={feedback.message}
          onDismiss={() => setFeedback(null)}
        />
      )}

      {userRole !== 'viewer' && revisions.length > 0 && uniqueTargets.length > 0 && (
        <Card variant="amber" padding="md" className="space-y-4 text-xs">
          <div className="font-semibold text-sm text-zinc-950 dark:text-zinc-50 flex items-center gap-2">
            <RotateCcw className="w-4 h-4 text-amber-700 dark:text-amber-400" aria-hidden="true" />
            <span>Bulk Snapshot Rollback</span>
          </div>
          <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
            <FormField id="rollback-revision" label="1. Select R2 Snapshot Revision">
              <Select
                id="rollback-revision"
                value={selectedRevisionId}
                onChange={(e) => setSelectedRevisionId(e.target.value)}
              >
                {revisions.map((r) => (
                  <option key={r.id} value={r.id}>
                    Revision #{r.revision_number} — {r.message} ({formatDateTime(r.created_at)})
                  </option>
                ))}
              </Select>
            </FormField>
            <div className="space-y-1.5">
              <div className="font-medium text-zinc-700 dark:text-zinc-300">2. Select Target Accounts to Roll Back</div>
              <div className="border border-zinc-200 dark:border-zinc-700 bg-white dark:bg-zinc-900 rounded-lg p-3 space-y-2 max-h-36 overflow-y-auto">
                {uniqueTargets.map((t) => {
                  const key = `${t.cloudflare_account_id}:${t.script_name}`;
                  return (
                    <label key={key} className="flex items-center gap-2 cursor-pointer">
                      <input
                        type="checkbox"
                        checked={selectedTargets.has(key)}
                        onChange={() => toggleTarget(key)}
                        className="accent-orange-600"
                      />
                      <span className="font-medium text-zinc-950 dark:text-zinc-50">{t.account_name}</span>
                      <span className="font-mono text-zinc-500 dark:text-zinc-400">({t.script_name})</span>
                    </label>
                  );
                })}
              </div>
            </div>
          </div>
          <Button
            variant="warning"
            size="md"
            disabled={rollingBack || selectedTargets.size === 0 || !selectedRevisionId}
            loading={rollingBack}
            onClick={() => setConfirmRollbackOpen(true)}
          >
            {rollingBack ? 'Queuing Rollback...' : `Roll Back ${selectedTargets.size} Target(s)`}
          </Button>
        </Card>
      )}

      {/* R2 Revision Snapshots Table */}
      <SectionCard
        title="Preserved R2 Source Snapshots"
        description={`${revisions.length} immutable source revision(s)`}
        icon={History}
        noPadding
      >
        {loading ? (
          <TableSkeleton rows={4} columns={5} />
        ) : revisions.length === 0 ? (
          <EmptyState
            icon={History}
            title="No R2 snapshots created for this project yet"
            description="Snapshots are created automatically during deployment or manually from the Edge IDE."
          />
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left border-collapse text-xs">
              <thead>
                <tr className="border-b border-zinc-200 dark:border-zinc-800 bg-zinc-50/80 dark:bg-zinc-950/60 text-zinc-500 dark:text-zinc-400 font-medium">
                  <th className="py-3 px-4">Revision</th>
                  <th className="py-3 px-4">Message</th>
                  <th className="py-3 px-4">Modules</th>
                  <th className="py-3 px-4">SHA-256 Checksum</th>
                  <th className="py-3 px-4 text-right">Created</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-zinc-100 dark:divide-zinc-800/80">
                {revisions.map((r) => (
                  <tr key={r.id} className="hover:bg-zinc-50/90 dark:hover:bg-zinc-800/40 transition-colors">
                    <td className="py-3 px-4 font-mono font-semibold text-zinc-950 dark:text-zinc-50 whitespace-nowrap">
                      r{r.revision_number}
                    </td>
                    <td className="py-3 px-4 text-zinc-800 dark:text-zinc-200">{r.message}</td>
                    <td className="py-3 px-4 font-mono tabular-nums whitespace-nowrap">{r.manifest.length} file(s)</td>
                    <td className="py-3 px-4 font-mono text-zinc-500 dark:text-zinc-400 whitespace-nowrap">
                      {r.checksum_sha256.slice(0, 16)}…
                    </td>
                    <td className="py-3 px-4 text-right font-mono tabular-nums text-zinc-500 dark:text-zinc-400 whitespace-nowrap">
                      {formatDateTime(r.created_at)}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </SectionCard>

      {/* Deployed Versions per Account */}
      <SectionCard
        title="Account Version History"
        description={`${versions.length} live & historical deployment version record(s)`}
        icon={RotateCcw}
        noPadding
      >
        {versions.length === 0 ? (
          <EmptyState
            icon={RotateCcw}
            title="No live deployments recorded yet"
            description="Once this project is deployed to Cloudflare accounts, active and historical versions will be listed here."
          />
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left border-collapse text-xs">
              <thead>
                <tr className="border-b border-zinc-200 dark:border-zinc-800 bg-zinc-50/80 dark:bg-zinc-950/60 text-zinc-500 dark:text-zinc-400 font-medium">
                  <th className="py-3 px-4">Account</th>
                  <th className="py-3 px-4">Script</th>
                  <th className="py-3 px-4">Snapshot</th>
                  <th className="py-3 px-4">CF Version ID</th>
                  <th className="py-3 px-4">Active</th>
                  <th className="py-3 px-4 text-right">Deployed</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-zinc-100 dark:divide-zinc-800/80">
                {versions.map((v) => (
                  <tr key={v.id} className="hover:bg-zinc-50/90 dark:hover:bg-zinc-800/40 transition-colors">
                    <td className="py-3 px-4 font-semibold text-zinc-950 dark:text-zinc-50 whitespace-nowrap">
                      {v.account_name}
                    </td>
                    <td className="py-3 px-4 font-mono whitespace-nowrap">{v.script_name}</td>
                    <td className="py-3 px-4 font-mono whitespace-nowrap">r{v.revision_number}</td>
                    <td className="py-3 px-4 font-mono text-zinc-500 dark:text-zinc-400 whitespace-nowrap">{v.cf_version_id || '—'}</td>
                    <td className="py-3 px-4">
                      {v.is_active === 1 ? <StatusIndicator status="Connected" /> : 'Historical'}
                    </td>
                    <td className="py-3 px-4 text-right font-mono tabular-nums text-zinc-500 dark:text-zinc-400 whitespace-nowrap">
                      {formatDateTime(v.created_at)}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </SectionCard>

      {/* Confirm Rollback Dialog */}
      <ConfirmDialog
        open={confirmRollbackOpen}
        onClose={() => setConfirmRollbackOpen(false)}
        onConfirm={executeBulkRollback}
        variant="warning"
        title="Confirm Bulk Snapshot Rollback"
        message={`Deploy snapshot revision #${chosenRevision?.revision_number ?? ''} as the new live version across ${selectedTargets.size} selected Worker target(s)?`}
        detail={chosenRevision?.message}
        confirmLabel={`Roll Back ${selectedTargets.size} Target(s)`}
        busy={rollingBack}
      />
    </div>
  );
}

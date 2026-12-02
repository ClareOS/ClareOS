import { Copy, Globe, Layers, Plus, Search, Trash2 } from 'lucide-react';
import { formatRelativeTime } from '../../lib/api';
import type { ProxyMapping, ProxyRouteRecord, Role } from '../../types/api';
import { StatusIndicator } from '../StatusIndicator';
import { Button } from '../ui/Button';
import { EmptyState } from '../ui/EmptyState';
import { SectionCard } from '../ui/Card';
import { Input } from '../ui/FormControls';
import { TableSkeleton } from '../ui/Skeleton';
import { useToast } from '../ui/ToastProvider';
import type { ProxyDeleteConfirm } from './types';

interface ProxyMappingsPanelProps {
  loading: boolean;
  userRole: Role;
  mappingsCount: number;
  visibleMappings: ProxyMapping[];
  routes: ProxyRouteRecord[];
  mappingSearch: string;
  onMappingSearchChange: (val: string) => void;
  testingId: string | null;
  retryingId: string | null;
  deletingRouteId: string | null;
  onOpenCreate: () => void;
  onOpenDetails: (mapping: ProxyMapping) => void;
  onTestMapping: (mapping: ProxyMapping, e2e?: boolean) => void;
  onRetryMapping: (mapping: ProxyMapping) => void;
  onToggleMapping: (mapping: ProxyMapping) => void;
  onRequestDelete: (confirm: ProxyDeleteConfirm) => void;
}

export function ProxyMappingsPanel({
  loading,
  userRole,
  mappingsCount,
  visibleMappings,
  routes,
  mappingSearch,
  onMappingSearchChange,
  testingId,
  retryingId,
  deletingRouteId,
  onOpenCreate,
  onOpenDetails,
  onTestMapping,
  onRetryMapping,
  onToggleMapping,
  onRequestDelete,
}: ProxyMappingsPanelProps) {
  const toast = useToast();

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div className="relative w-full sm:flex-1 sm:min-w-[220px] sm:max-w-md">
          <Search
            className="w-3.5 h-3.5 text-zinc-400 absolute left-3 top-1/2 -translate-y-1/2 pointer-events-none"
            aria-hidden="true"
          />
          <Input
            type="text"
            aria-label="Search proxy mappings"
            value={mappingSearch}
            onChange={(e) => onMappingSearchChange(e.target.value)}
            placeholder="Search hostname, script name, zone, or secondary account..."
            className="pl-9"
          />
        </div>
        {mappingSearch && (
          <Button variant="outline" size="sm" onClick={() => onMappingSearchChange('')}>
            Clear search
          </Button>
        )}
      </div>

      <SectionCard title={`Configured Proxy Mappings (${visibleMappings.length})`} icon={Layers} noPadding>
        {loading && mappingsCount === 0 ? (
          <TableSkeleton rows={4} columns={6} />
        ) : visibleMappings.length === 0 ? (
          <EmptyState
            icon={Globe}
            title={mappingSearch ? 'No mappings match your search' : 'No Worker Proxy mappings configured'}
            description={
              mappingSearch
                ? 'Clear your search query to view all configured cross-account proxy mappings.'
                : 'Route traffic from a primary zone hostname to any Worker running in a secondary Cloudflare account.'
            }
            action={
              mappingSearch ? (
                <Button variant="outline" size="sm" onClick={() => onMappingSearchChange('')}>
                  Clear search
                </Button>
              ) : userRole !== 'viewer' ? (
                <Button variant="primary" size="sm" onClick={onOpenCreate}>
                  <Plus className="w-3.5 h-3.5" />
                  <span>Create Proxy Mapping</span>
                </Button>
              ) : undefined
            }
          />
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left border-collapse text-xs">
              <thead>
                <tr className="border-b border-zinc-200 dark:border-zinc-800 text-zinc-500 dark:text-zinc-400 bg-zinc-50/80 dark:bg-zinc-950/60">
                  <th className="py-2.5 px-4 font-medium">Public Hostname</th>
                  <th className="py-2.5 px-4 font-medium">Primary Zone &amp; Route</th>
                  <th className="py-2.5 px-4 font-medium">Secondary Worker &amp; Upstream</th>
                  <th className="py-2.5 px-4 font-medium">Mapping / Op State</th>
                  <th className="py-2.5 px-4 font-medium">Health</th>
                  <th className="py-2.5 px-4 font-medium text-right">Actions</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-zinc-100 dark:divide-zinc-800/80">
                {visibleMappings.map((m) => (
                  <tr key={m.id} className="hover:bg-zinc-50/90 dark:hover:bg-zinc-800/40 transition-colors">
                    <td className="py-3 px-4">
                      <div className="flex items-center gap-1.5">
                        <button
                          type="button"
                          onClick={() => onOpenDetails(m)}
                          className="font-mono font-medium text-orange-600 dark:text-orange-400 hover:underline text-left"
                        >
                          {m.public_hostname}
                        </button>
                        <button
                          type="button"
                          onClick={() => {
                            navigator.clipboard?.writeText(`https://${m.public_hostname}`);
                            toast.info('Copied proxy URL.');
                          }}
                          aria-label={`Copy URL for ${m.public_hostname}`}
                          className="p-1 text-zinc-400 hover:text-zinc-700 dark:hover:text-zinc-200 rounded"
                        >
                          <Copy className="w-3 h-3" />
                        </button>
                      </div>
                      <div className="text-[11px] text-zinc-500 dark:text-zinc-400">
                        Proxy: <span className="font-mono">{m.proxy_worker_script_name}</span>
                      </div>
                    </td>
                    <td className="py-3 px-4">
                      <div className="text-zinc-800 dark:text-zinc-200">
                        {m.primary_account_name} · {m.primary_zone_name}
                      </div>
                      <div className="font-mono text-[11px] text-zinc-500 dark:text-zinc-400">{m.route_pattern}</div>
                    </td>
                    <td className="py-3 px-4">
                      <div className="font-medium text-zinc-950 dark:text-zinc-50">
                        {m.secondary_account_name} ·{' '}
                        <span className="font-mono">{m.secondary_worker_script_name}</span>
                      </div>
                      <div className="font-mono text-[11px] text-zinc-500 dark:text-zinc-400 truncate max-w-[260px]">
                        {m.upstream_worker_url}
                      </div>
                    </td>
                    <td className="py-3 px-4 space-y-1">
                      <StatusIndicator status={m.status} />
                      {m.operation_status && (
                        <div className="text-[11px] text-zinc-500 dark:text-zinc-400">
                          Op: {m.operation_status}
                        </div>
                      )}
                    </td>
                    <td className="py-3 px-4">
                      <StatusIndicator status={m.health_status} />
                      <div className="text-[11px] font-mono tabular-nums text-zinc-400">
                        {m.last_health_latency_ms !== null ? `${m.last_health_latency_ms}ms` : '—'}
                        {m.last_health_check_at ? ` · ${formatRelativeTime(m.last_health_check_at)}` : ''}
                      </div>
                    </td>
                    <td className="py-3 px-4 text-right whitespace-nowrap">
                      <div className="inline-flex items-center gap-1.5">
                        <Button variant="outline" size="xs" onClick={() => onOpenDetails(m)}>
                          View / Edit
                        </Button>
                        <Button
                          variant="outline"
                          size="xs"
                          onClick={() => onTestMapping(m, true)}
                          loading={testingId === m.id}
                        >
                          {testingId === m.id ? 'Testing...' : 'Test'}
                        </Button>
                        {userRole !== 'viewer' && (
                          <>
                            {m.status === 'error' && (
                              <Button
                                variant="warning"
                                size="xs"
                                onClick={() => onRetryMapping(m)}
                                loading={retryingId === m.id}
                              >
                                {retryingId === m.id ? 'Retrying...' : 'Retry'}
                              </Button>
                            )}
                            <Button variant="outline" size="xs" onClick={() => onToggleMapping(m)}>
                              {m.status === 'active' ? 'Disable' : 'Enable'}
                            </Button>
                            <Button
                              variant="ghost"
                              size="xs"
                              onClick={() => onRequestDelete({ type: 'mapping', mapping: m })}
                              aria-label={`Delete mapping ${m.public_hostname}`}
                              className="text-red-600 dark:text-red-400 hover:bg-red-50 dark:hover:bg-red-950/30"
                            >
                              <Trash2 className="w-3.5 h-3.5" />
                            </Button>
                          </>
                        )}
                      </div>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </SectionCard>

      <SectionCard
        title={`Managed Wildcard Worker Routes (${routes.length})`}
        description="Shared routes cannot be deleted while active mappings depend on them."
        icon={Globe}
        noPadding
      >
        {routes.length === 0 ? (
          <EmptyState
            icon={Layers}
            title="No Cloudflare Worker Routes registered"
            description="Wildcard routes created during proxy provisioning will be tracked and guarded here."
          />
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left border-collapse text-xs">
              <thead>
                <tr className="border-b border-zinc-200 dark:border-zinc-800 text-zinc-500 dark:text-zinc-400 bg-zinc-50/80 dark:bg-zinc-950/60">
                  <th className="py-2.5 px-4 font-medium">Zone</th>
                  <th className="py-2.5 px-4 font-medium">Route Pattern</th>
                  <th className="py-2.5 px-4 font-medium">Target Proxy Worker</th>
                  <th className="py-2.5 px-4 font-medium">CF Route ID</th>
                  <th className="py-2.5 px-4 font-medium text-right">Dependent Mappings</th>
                  <th className="py-2.5 px-4 font-medium text-right">Actions</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-zinc-100 dark:divide-zinc-800/80">
                {routes.map((r) => (
                  <tr key={r.id} className="hover:bg-zinc-50/90 dark:hover:bg-zinc-800/40 transition-colors">
                    <td className="py-2.5 px-4 text-zinc-700 dark:text-zinc-300">
                      {r.primary_account_name} · <span className="font-mono">{r.zone_name}</span>
                    </td>
                    <td className="py-2.5 px-4 font-mono text-zinc-950 dark:text-zinc-50">{r.pattern}</td>
                    <td className="py-2.5 px-4 font-mono">{r.script_name}</td>
                    <td className="py-2.5 px-4 font-mono text-zinc-500 dark:text-zinc-400">{r.cf_route_id}</td>
                    <td className="py-2.5 px-4 text-right font-mono tabular-nums">{r.dependent_mappings_count}</td>
                    <td className="py-2.5 px-4 text-right">
                      {(userRole === 'super_admin' || userRole === 'org_admin') && (
                        <Button
                          variant="outline"
                          size="xs"
                          disabled={r.dependent_mappings_count > 0 || deletingRouteId === r.id}
                          loading={deletingRouteId === r.id}
                          onClick={() => onRequestDelete({ type: 'route', route: r })}
                          title={
                            r.dependent_mappings_count > 0
                              ? 'Delete dependent mappings before removing this shared route'
                              : 'Delete unused Cloudflare route'
                          }
                          className="border-red-200 dark:border-red-900 text-red-600 dark:text-red-400 hover:bg-red-50 dark:hover:bg-red-950/30"
                        >
                          {deletingRouteId === r.id ? 'Removing...' : 'Delete Route'}
                        </Button>
                      )}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </SectionCard>
    </div>
  );
}

import { useEffect, useState } from 'react';
import {
  Activity,
  AlertTriangle,
  CheckCircle2,
  ChevronDown,
  ChevronRight,
  Cloud,
  CloudOff,
  ExternalLink,
  Layers,
  Plus,
  RefreshCw,
  ShieldAlert,
  Trash2,
} from 'lucide-react';
import { ApiError, apiFetch, formatDateTime } from '../../lib/api';
import type {
  DomainConnectionPlan,
  DomainDetailsResponse,
  DomainDiagnosticsReport,
  DomainMappingItem,
  WorkerProject,
} from '../../types/api';
import { StatusIndicator } from '../StatusIndicator';
import { Button } from '../ui/Button';
import { Card, SectionCard } from '../ui/Card';
import { EmptyState } from '../ui/EmptyState';
import { FeedbackBanner } from '../ui/FeedbackBanner';
import { FormField, Input, Select, Switch } from '../ui/FormControls';
import { ModalDialog } from '../ui/ModalDialog';
import { useToast } from '../ui/ToastProvider';

interface DomainMappingsAndHealthProps {
  accountId: string;
  zoneId: string;
  zoneName: string;
  details: DomainDetailsResponse;
  projects: WorkerProject[];
  canWrite: boolean;
  canDelete: boolean;
  onRefresh: () => Promise<void>;
}

function mapReadinessBadge(val: string): string {
  if (val === 'ready') return 'Active';
  if (val === 'pending') return 'Pending';
  if (val === 'missing' || val === 'unreachable') return 'Failed';
  if (val === 'not_applicable') return 'Disabled';
  return 'Unavailable';
}

function formatReadinessLabel(val: string): string {
  if (val === 'ready') return 'Ready';
  if (val === 'pending') return 'Pending';
  if (val === 'missing') return 'Missing';
  if (val === 'unreachable') return 'Unreachable';
  if (val === 'not_applicable') return 'Not Applicable';
  return 'Unavailable';
}

function mapCheckBadge(val: string): string {
  if (val === 'healthy') return 'Healthy';
  if (val === 'warning') return 'Warning';
  if (val === 'error') return 'Error';
  return 'Unavailable';
}

export function DomainMappingsAndHealth({
  accountId,
  zoneId,
  zoneName,
  details,
  projects,
  canWrite,
  canDelete,
  onRefresh,
}: DomainMappingsAndHealthProps) {
  const toast = useToast();
  const [diagHostname, setDiagHostname] = useState(zoneName);
  const [runningDiag, setRunningDiag] = useState(false);
  const [diagReport, setDiagReport] = useState<DomainDiagnosticsReport | null>(details.lastDiagnostics);
  const [diagError, setDiagError] = useState<string | null>(null);
  const [expandedChecks, setExpandedChecks] = useState<Record<string, boolean>>({});

  const [mapModalOpen, setMapModalOpen] = useState(false);
  const [mapHostname, setMapHostname] = useState('');
  const [mapRoutePattern, setMapRoutePattern] = useState('');
  const [mapConnectionMode, setMapConnectionMode] = useState<'auto' | 'custom_domain' | 'worker_route' | 'cname_workers_dev'>('auto');
  const [mapProjectId, setMapProjectId] = useState(projects[0]?.id || '');
  const [mapScriptName, setMapScriptName] = useState('');
  const [mapProxied, setMapProxied] = useState(true);
  const [mapSaving, setMapSaving] = useState(false);
  const [mapError, setMapError] = useState<string | null>(null);
  const [mapConflicts, setMapConflicts] = useState<DomainConnectionPlan['conflicts']>([]);
  const [mapAllowOverwrite, setMapAllowOverwrite] = useState(false);

  const [deleteTarget, setDeleteTarget] = useState<DomainMappingItem | null>(null);
  const [removeDnsToo, setRemoveDnsToo] = useState(false);
  const [deleting, setDeleting] = useState(false);

  useEffect(() => {
    setDiagHostname(zoneName);
    setDiagReport(details.lastDiagnostics);
    setDiagError(null);
    setExpandedChecks({});
  }, [zoneId, zoneName, details.lastDiagnostics]);

  useEffect(() => {
    if (!mapProjectId && projects[0]?.id) {
      setMapProjectId(projects[0].id);
    }
  }, [projects, mapProjectId]);

  const handleRunDiagnostics = async (overrideHost?: string, mappingId?: string) => {
    setRunningDiag(true);
    setDiagError(null);
    const target = (overrideHost || diagHostname || zoneName).trim();
    try {
      const res = await apiFetch<{ diagnostics: DomainDiagnosticsReport }>(
        `/api/domains/${accountId}/zones/${zoneId}/diagnostics`,
        {
          method: 'POST',
          body: JSON.stringify({ hostname: target, ...(mappingId ? { mappingId } : {}) }),
        }
      );
      setDiagReport(res.diagnostics);
      toast.success(`Domain health diagnostics completed for ${res.diagnostics.hostname}.`);
      await onRefresh();
    } catch (err) {
      setDiagError(err instanceof Error ? err.message : 'Diagnostics check failed');
    } finally {
      setRunningDiag(false);
    }
  };

  const handleCreateMapping = async (e: React.FormEvent) => {
    e.preventDefault();
    setMapSaving(true);
    setMapError(null);
    const host = mapHostname.trim() || '@';
    const fqdn =
      host === '@'
        ? zoneName
        : host.includes('.')
          ? host.toLowerCase()
          : `${host.toLowerCase()}.${zoneName}`;

    const replaceExistingRecordIds =
      mapAllowOverwrite && mapConflicts.length > 0
        ? mapConflicts.map((c) => c.existingRecordId).filter((id): id is string => Boolean(id))
        : undefined;

    try {
      await apiFetch('/api/domains/mappings', {
        method: 'POST',
        body: JSON.stringify({
          accountId,
          zoneId,
          hostname: fqdn,
          routePattern: mapRoutePattern.trim() || undefined,
          connectionMode: mapConnectionMode === 'auto' ? undefined : mapConnectionMode,
          projectId: mapProjectId || undefined,
          targetScriptName: !mapProjectId ? mapScriptName.trim() || undefined : undefined,
          proxied: mapProxied,
          confirm: true,
          allowOverwrite: mapAllowOverwrite,
          replaceExistingRecordIds,
        }),
      });
      toast.success(`Mapped ${fqdn}${mapRoutePattern.trim() ? ` (${mapRoutePattern.trim()})` : ''} to application.`);
      setMapModalOpen(false);
      setMapHostname('');
      setMapRoutePattern('');
      setMapConnectionMode('auto');
      setMapConflicts([]);
      setMapAllowOverwrite(false);
      await onRefresh();
    } catch (err) {
      if (err instanceof ApiError && err.status === 409 && err.data && typeof err.data === 'object') {
        const data = err.data as { conflicts?: DomainConnectionPlan['conflicts'] };
        if (Array.isArray(data.conflicts) && data.conflicts.length > 0) {
          setMapConflicts(data.conflicts);
        }
      }
      setMapError(err instanceof Error ? err.message : 'Failed to map domain to application');
    } finally {
      setMapSaving(false);
    }
  };

  const handleConfirmDeleteMapping = async () => {
    if (!deleteTarget) return;
    setDeleting(true);
    try {
      await apiFetch(`/api/domains/mappings/${deleteTarget.id}`, {
        method: 'DELETE',
        body: JSON.stringify({ confirm: true, removeDnsRecord: removeDnsToo }),
      });
      toast.success(`Removed domain mapping for ${deleteTarget.hostname}.`);
      setDeleteTarget(null);
      setRemoveDnsToo(false);
      await onRefresh();
    } catch (err) {
      toast.error(err instanceof Error ? err.message : 'Failed to remove domain mapping');
    } finally {
      setDeleting(false);
    }
  };

  const canOverwriteConflicts =
    mapConflicts.length > 0 && mapConflicts.every((c) => c.resolutions.includes('replace_explicit'));

  return (
    <div className="space-y-6 text-xs">
      {/* Application Domain Mappings */}
      <SectionCard
        title="Connected Applications & Website Destinations"
        description="Assign subdomains, root hostnames, or path routes to ClareOS Workers, or track external website destinations."
        icon={Layers}
        actions={
          canWrite ? (
            <Button
              variant="primary"
              size="sm"
              onClick={() => {
                setMapError(null);
                setMapHostname('');
                setMapRoutePattern('');
                setMapConnectionMode('auto');
                setMapConflicts([]);
                setMapAllowOverwrite(false);
                setMapModalOpen(true);
              }}
            >
              <Plus className="w-3.5 h-3.5" />
              <span>Connect Application Domain</span>
            </Button>
          ) : undefined
        }
      >
        {details.mappings.length === 0 && details.customDomains.length === 0 && details.proxyMappings.length === 0 ? (
          <EmptyState
            icon={Layers}
            title="No applications mapped to this domain yet"
            description="Attach a ClareOS application or Worker custom domain to inspect readiness across DNS, Cloudflare routing, origin, and HTTPS."
          />
        ) : (
          <div className="space-y-4">
            {details.mappings.length > 0 && (
              <div className="overflow-x-auto border border-zinc-200 dark:border-zinc-800 rounded-xl">
                <table className="w-full text-left border-collapse">
                  <thead>
                    <tr className="border-b border-zinc-200 dark:border-zinc-800 bg-zinc-50/80 dark:bg-zinc-950/60 text-zinc-500 dark:text-zinc-400">
                      <th className="py-2.5 px-3 font-medium">Hostname & Path</th>
                      <th className="py-2.5 px-3 font-medium">Website Destination</th>
                      <th className="py-2.5 px-3 font-medium">Cloudflare Proxy</th>
                      <th className="py-2.5 px-3 font-medium">Status</th>
                      <th className="py-2.5 px-3 font-medium">Readiness Breakdown</th>
                      <th className="py-2.5 px-3 font-medium text-right">Actions</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-zinc-100 dark:divide-zinc-800/80">
                    {details.mappings.map((m) => {
                      const r = m.lastDiagnostics?.readiness;
                      return (
                        <tr key={m.id} className="hover:bg-zinc-50/90 dark:hover:bg-zinc-800/40">
                          <td className="py-2.5 px-3 font-mono font-medium text-zinc-950 dark:text-zinc-50">
                            <a
                              href={`https://${m.hostname}`}
                              target="_blank"
                              rel="noreferrer"
                              className="inline-flex items-center gap-1 hover:text-orange-600 dark:hover:text-orange-400"
                            >
                              <span>{m.hostname}</span>
                              <ExternalLink className="w-3 h-3 opacity-60" />
                            </a>
                            {m.route_pattern && (
                              <p className="text-[11px] text-zinc-500 dark:text-zinc-400 font-normal mt-0.5">
                                Route: {m.route_pattern}
                              </p>
                            )}
                          </td>
                          <td className="py-2.5 px-3 text-zinc-700 dark:text-zinc-300">
                            {m.destination_type === 'clareos_app'
                              ? `ClareOS App: ${m.target_script_name || 'Worker'}`
                              : `External (${m.dns_record_type || 'DNS'}: ${m.dns_record_content || '—'})`}
                          </td>
                          <td className="py-2.5 px-3">
                            {m.proxied ? (
                              <span className="inline-flex items-center gap-1 text-orange-600 dark:text-orange-400 font-medium">
                                <Cloud className="w-3.5 h-3.5" />
                                <span>Proxied</span>
                              </span>
                            ) : (
                              <span className="inline-flex items-center gap-1 text-zinc-500 dark:text-zinc-400">
                                <CloudOff className="w-3.5 h-3.5" />
                                <span>DNS only</span>
                              </span>
                            )}
                          </td>
                          <td className="py-2.5 px-3">
                            <StatusIndicator status={m.status} compact />
                          </td>
                          <td className="py-2.5 px-3">
                            {r ? (
                              <div className="flex flex-wrap gap-2 text-[11px]">
                                <span>DNS: <strong>{formatReadinessLabel(r.dnsConfigured)}</strong></span>
                                <span>Route: <strong>{formatReadinessLabel(r.cloudflareRouteActive)}</strong></span>
                                <span>Origin: <strong>{formatReadinessLabel(r.originReachable)}</strong></span>
                                <span>HTTPS: <strong>{formatReadinessLabel(r.publicHttpsAvailable)}</strong></span>
                              </div>
                            ) : (
                              <span className="text-zinc-400">Run diagnostics to verify readiness</span>
                            )}
                          </td>
                          <td className="py-2.5 px-3 text-right whitespace-nowrap">
                            <div className="inline-flex items-center gap-1.5">
                              <Button
                                variant="outline"
                                size="xs"
                                onClick={() => {
                                  setDiagHostname(m.hostname);
                                  handleRunDiagnostics(m.hostname, m.id);
                                }}
                                loading={runningDiag}
                              >
                                <Activity className="w-3 h-3" />
                                <span>Verify</span>
                              </Button>
                              {canDelete && (
                                <Button
                                  variant="ghost"
                                  size="xs"
                                  className="text-rose-600 dark:text-rose-400"
                                  onClick={() => setDeleteTarget(m)}
                                  aria-label={`Remove domain mapping ${m.hostname}`}
                                >
                                  <Trash2 className="w-3 h-3" />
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

            {(details.customDomains.length > 0 || details.proxyMappings.length > 0) && (
              <div className="grid grid-cols-1 md:grid-cols-2 gap-3 pt-1">
                {details.customDomains.map((cd) => (
                  <Card key={cd.id} variant="compact" padding="sm">
                    <div className="flex items-center justify-between gap-2">
                      <div>
                        <p className="font-mono font-semibold text-zinc-900 dark:text-zinc-100">{cd.hostname}</p>
                        <p className="text-[11px] text-zinc-500 dark:text-zinc-400">
                          Cloudflare Workers Custom Domain · Service: <span className="font-mono">{cd.service}</span>
                        </p>
                      </div>
                      <StatusIndicator status="Active" compact />
                    </div>
                  </Card>
                ))}
                {details.proxyMappings.map((pm) => (
                  <Card key={pm.id} variant="compact" padding="sm">
                    <div className="flex items-center justify-between gap-2">
                      <div>
                        <p className="font-mono font-semibold text-zinc-900 dark:text-zinc-100">{pm.public_hostname}</p>
                        <p className="text-[11px] text-zinc-500 dark:text-zinc-400">
                          ClareOS Proxy · Worker: <span className="font-mono">{pm.secondary_worker_script_name}</span>
                        </p>
                      </div>
                      <StatusIndicator status={pm.health_status || pm.status} compact />
                    </div>
                  </Card>
                ))}
              </div>
            )}
          </div>
        )}
      </SectionCard>

      {/* Domain Health Diagnostics */}
      <SectionCard
        title="Domain Health & Live Readiness Diagnostics"
        description="Inspect DNS resolution, nameserver delegation, SSL certificate status, Cloudflare Proxy routing, and SSRF-safe HTTPS reachability."
        icon={Activity}
        actions={
          <div className="flex flex-wrap items-center gap-2">
            <Input
              compact
              mono
              value={diagHostname}
              onChange={(e) => setDiagHostname(e.target.value)}
              placeholder={zoneName}
              aria-label="Hostname to diagnose"
              className="w-48"
            />
            <Button
              variant="secondary"
              size="sm"
              loading={runningDiag}
              onClick={() => handleRunDiagnostics()}
            >
              <RefreshCw className={`w-3.5 h-3.5 ${runningDiag ? 'animate-spin' : ''}`} />
              <span>Run Diagnostics</span>
            </Button>
          </div>
        }
      >
        {diagError && (
          <div className="mb-4">
            <FeedbackBanner variant="error" message={diagError} />
          </div>
        )}

        {!diagReport ? (
          <EmptyState
            icon={ShieldAlert}
            title="No diagnostic check run yet"
            description="Click Run Diagnostics to verify nameservers, Cloudflare DNS records, SSL certificate state, and HTTPS reachability."
          />
        ) : (
          <div className="space-y-4">
            <div className="flex flex-wrap items-center justify-between gap-2 pb-3 border-b border-zinc-200/80 dark:border-zinc-800">
              <div>
                <p className="text-sm font-semibold font-mono text-zinc-950 dark:text-zinc-50">
                  {diagReport.hostname}
                </p>
                <p className="text-[11px] text-zinc-500 dark:text-zinc-400">
                  Last checked {formatDateTime(diagReport.checkedAt)}
                </p>
              </div>
              <StatusIndicator status={mapCheckBadge(diagReport.overallStatus)} />
            </div>

            {/* 4-Stage Readiness Strip */}
            <div className="grid grid-cols-2 sm:grid-cols-4 gap-2.5">
              {[
                { label: 'DNS Configured', state: diagReport.readiness.dnsConfigured },
                { label: 'Cloudflare Route', state: diagReport.readiness.cloudflareRouteActive },
                { label: 'Origin Reachable', state: diagReport.readiness.originReachable },
                { label: 'Public HTTPS', state: diagReport.readiness.publicHttpsAvailable },
              ].map((stage) => (
                <div
                  key={stage.label}
                  className="p-2.5 rounded-lg border border-zinc-200/80 dark:border-zinc-800 bg-zinc-50/60 dark:bg-zinc-950/50 space-y-1"
                >
                  <p className="text-[11px] text-zinc-500 dark:text-zinc-400">{stage.label}</p>
                  <div className="flex items-center justify-between gap-1.5">
                    <span className="font-medium text-zinc-900 dark:text-zinc-100">
                      {formatReadinessLabel(stage.state)}
                    </span>
                    <StatusIndicator status={mapReadinessBadge(stage.state)} compact />
                  </div>
                </div>
              ))}
            </div>

            {/* Per-check rows */}
            <div className="rounded-xl border border-zinc-200 dark:border-zinc-800 divide-y divide-zinc-100 dark:divide-zinc-800">
              {diagReport.checks.map((chk) => {
                const hasDetails = Boolean(chk.details && Object.keys(chk.details).length > 0);
                const isExpanded = Boolean(expandedChecks[chk.key]);
                return (
                  <div key={chk.key} className="px-3.5 py-3 space-y-2">
                    <div className="flex flex-wrap items-start justify-between gap-3">
                      <div className="min-w-0 flex-1 space-y-0.5">
                        <p className="font-semibold text-zinc-900 dark:text-zinc-100 flex items-center gap-1.5">
                          {chk.status === 'healthy' && (
                            <CheckCircle2 className="w-3.5 h-3.5 text-emerald-600 dark:text-emerald-400 shrink-0" />
                          )}
                          <span>{chk.label}</span>
                        </p>
                        <p className="text-zinc-600 dark:text-zinc-300 leading-relaxed">{chk.summary}</p>
                      </div>
                      <div className="flex items-center gap-2">
                        {hasDetails && (
                          <button
                            type="button"
                            onClick={() =>
                              setExpandedChecks((prev) => ({ ...prev, [chk.key]: !prev[chk.key] }))
                            }
                            className="inline-flex items-center gap-1 text-[11px] text-zinc-500 hover:text-zinc-900 dark:text-zinc-400 dark:hover:text-zinc-100"
                          >
                            {isExpanded ? <ChevronDown className="w-3 h-3" /> : <ChevronRight className="w-3 h-3" />}
                            <span>Details</span>
                          </button>
                        )}
                        <StatusIndicator status={mapCheckBadge(chk.status)} compact />
                      </div>
                    </div>
                    {hasDetails && isExpanded && chk.details && (
                      <div className="rounded-lg bg-zinc-50 dark:bg-zinc-950/70 border border-zinc-200/70 dark:border-zinc-800 p-2.5 font-mono text-[11px] text-zinc-600 dark:text-zinc-300 space-y-1">
                        {Object.entries(chk.details).map(([k, v]) => (
                          <div key={k} className="flex flex-wrap gap-1.5">
                            <span className="text-zinc-400">{k}:</span>
                            <span className="break-all">
                              {typeof v === 'string' || typeof v === 'number' || typeof v === 'boolean'
                                ? String(v)
                                : JSON.stringify(v)}
                            </span>
                          </div>
                        ))}
                      </div>
                    )}
                  </div>
                );
              })}
            </div>
          </div>
        )}
      </SectionCard>

      {/* Connect Application Domain Modal */}
      <ModalDialog
        open={mapModalOpen}
        onClose={() => !mapSaving && setMapModalOpen(false)}
        title="Connect ClareOS Application to Domain"
        subtitle={`Zone: ${zoneName}`}
      >
        <form id="app-domain-map-form" onSubmit={handleCreateMapping} className="space-y-4">
          {mapError && <FeedbackBanner variant="error" message={mapError} />}

          {mapConflicts.length > 0 && (
            <div className="p-3 rounded-xl border border-amber-300 dark:border-amber-800 bg-amber-50/70 dark:bg-amber-950/35 space-y-2">
              <div className="flex items-center gap-2 font-semibold text-amber-900 dark:text-amber-200">
                <AlertTriangle className="w-4 h-4 shrink-0" />
                <span>Conflicting Records or Mappings ({mapConflicts.length})</span>
              </div>
              <ul className="list-disc pl-5 space-y-1 text-amber-800 dark:text-amber-300">
                {mapConflicts.map((c, idx) => (
                  <li key={idx}>{c.message}</li>
                ))}
              </ul>
              {canOverwriteConflicts ? (
                <label className="flex items-start gap-2 pt-2 border-t border-amber-200/80 dark:border-amber-900 cursor-pointer">
                  <input
                    type="checkbox"
                    checked={mapAllowOverwrite}
                    onChange={(e) => setMapAllowOverwrite(e.target.checked)}
                    className="mt-0.5 rounded border-amber-400"
                  />
                  <span className="text-[11px] text-amber-900 dark:text-amber-200 font-medium">
                    Explicitly replace these conflicting DNS records or mappings when connecting.
                  </span>
                </label>
              ) : (
                <p className="text-[11px] text-amber-900 dark:text-amber-200">
                  Choose a different hostname or remove the existing Worker Proxy rule first.
                </p>
              )}
            </div>
          )}

          <FormField
            label="Subdomain or Hostname"
            required
            hint={`Enter @ for ${zoneName}, or a subdomain like "api" or "app".`}
          >
            <Input
              mono
              required
              value={mapHostname}
              onChange={(e) => {
                setMapHostname(e.target.value);
                setMapConflicts([]);
                setMapAllowOverwrite(false);
              }}
              placeholder={`app.${zoneName}`}
            />
          </FormField>

          <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
            <FormField label="Routing Mode">
              <Select
                value={mapConnectionMode}
                onChange={(e) =>
                  setMapConnectionMode(
                    e.target.value as 'auto' | 'custom_domain' | 'worker_route' | 'cname_workers_dev'
                  )
                }
              >
                <option value="auto">Recommended (Auto)</option>
                <option value="custom_domain">Workers Custom Domain</option>
                <option value="worker_route">Worker Route (Path Pattern)</option>
                <option value="cname_workers_dev">CNAME to workers.dev</option>
              </Select>
            </FormField>
            <FormField
              label="Optional Path Route"
              hint='e.g. "/api/*" to attach a path-specific Worker Route'
            >
              <Input
                mono
                value={mapRoutePattern}
                onChange={(e) => {
                  const val = e.target.value;
                  setMapRoutePattern(val);
                  if (val.trim() && val.trim() !== '/*' && mapConnectionMode === 'custom_domain') {
                    setMapConnectionMode('worker_route');
                  }
                }}
                placeholder="/api/* (optional)"
              />
            </FormField>
          </div>

          {projects.length > 0 && (
            <FormField label="ClareOS Project">
              <Select value={mapProjectId} onChange={(e) => setMapProjectId(e.target.value)}>
                <option value="">Specify Worker script manually…</option>
                {projects.map((p) => (
                  <option key={p.id} value={p.id}>
                    {p.name} ({p.slug})
                  </option>
                ))}
              </Select>
            </FormField>
          )}

          {(!mapProjectId || projects.length === 0) && (
            <FormField label="Deployed Cloudflare Worker Script Name" required>
              <Input
                mono
                required
                value={mapScriptName}
                onChange={(e) => setMapScriptName(e.target.value)}
                placeholder="my-worker-app"
              />
            </FormField>
          )}

          <Switch
            checked={mapProxied}
            onChange={setMapProxied}
            label="Enable Cloudflare Proxy & SSL Certificate"
            description="Cloudflare handles TLS termination and routes incoming HTTPS requests directly to your Worker."
          />
        </form>
        <div className="mt-5 flex justify-end gap-2">
          <Button variant="ghost" size="sm" onClick={() => setMapModalOpen(false)} disabled={mapSaving}>
            Cancel
          </Button>
          <Button
            type="submit"
            form="app-domain-map-form"
            variant="primary"
            size="sm"
            loading={mapSaving}
            disabled={mapConflicts.length > 0 && (!canOverwriteConflicts || !mapAllowOverwrite)}
          >
            {mapConflicts.length > 0 && mapAllowOverwrite ? 'Replace & Connect Domain' : 'Connect Domain'}
          </Button>
        </div>
      </ModalDialog>

      <ModalDialog
        open={deleteTarget !== null}
        onClose={() => {
          if (!deleting) {
            setDeleteTarget(null);
            setRemoveDnsToo(false);
          }
        }}
        title="Remove Domain Mapping"
        subtitle={deleteTarget?.hostname || ''}
        preventClose={deleting}
        footer={
          <>
            <Button
              variant="ghost"
              size="sm"
              disabled={deleting}
              onClick={() => {
                setDeleteTarget(null);
                setRemoveDnsToo(false);
              }}
            >
              Cancel
            </Button>
            <Button
              variant="danger"
              size="sm"
              loading={deleting}
              onClick={handleConfirmDeleteMapping}
            >
              Remove Mapping
            </Button>
          </>
        }
      >
        <div className="space-y-3 text-sm text-zinc-700 dark:text-zinc-300">
          <p>
            Removing this mapping disconnects{' '}
            <span className="font-mono font-semibold">{deleteTarget?.hostname}</span> from ClareOS
            tracking and cleans up its attached Cloudflare Custom Domain or Worker route.
          </p>
          {deleteTarget?.dns_record_id && (
            <label className="flex items-start gap-2 text-xs text-zinc-700 dark:text-zinc-300 cursor-pointer pt-1">
              <input
                type="checkbox"
                checked={removeDnsToo}
                onChange={(e) => setRemoveDnsToo(e.target.checked)}
                className="mt-0.5 rounded border-zinc-400"
              />
              <span>
                Also delete the underlying Cloudflare DNS record ({deleteTarget.dns_record_type})
              </span>
            </label>
          )}
        </div>
      </ModalDialog>
    </div>
  );
}

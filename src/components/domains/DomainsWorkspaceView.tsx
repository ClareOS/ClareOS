import { useCallback, useEffect, useMemo, useState } from 'react';
import {
  Activity,
  CheckCircle2,
  ChevronDown,
  ChevronRight,
  Cloud,
  Copy,
  Globe,
  Info,
  Layers,
  Lock,
  Plus,
  RefreshCw,
  Search,
  ShieldCheck,
  Wand2,
} from 'lucide-react';
import { apiFetch } from '../../lib/api';
import type {
  CloudflareAccount,
  DomainDetailsResponse,
  DomainOverviewItem,
  PermissionKey,
  Role,
  WorkerProject,
} from '../../types/api';
import { StatusIndicator } from '../StatusIndicator';
import { Button } from '../ui/Button';
import { Card, MetricCard, SectionCard } from '../ui/Card';
import { DocHelpButton } from '../ui/DocHelpButton';
import { EmptyState } from '../ui/EmptyState';
import { FeedbackBanner } from '../ui/FeedbackBanner';
import { FormField, Input, Select, Switch } from '../ui/FormControls';
import { ModalDialog } from '../ui/ModalDialog';
import { PageHeader } from '../ui/PageHeader';
import { TableSkeleton } from '../ui/Skeleton';
import { Tabs, type TabOption } from '../ui/Tabs';
import { useToast } from '../ui/ToastProvider';
import { AiWorkflowAdvisor } from '../ai/AiWorkflowAdvisor';
import { DnsRecordsManager } from './DnsRecordsManager';
import { DomainConnectionWizardModal } from './DomainConnectionWizardModal';
import { DomainMappingsAndHealth } from './DomainMappingsAndHealth';

interface DomainsWorkspaceViewProps {
  accounts: CloudflareAccount[];
  projects: WorkerProject[];
  userRole: Role;
  userPermissions?: PermissionKey[];
  onRefresh: () => Promise<void>;
  onOpenDoc?: (docPath: string, anchor?: string | null) => void;
}

type DomainDetailTab = 'overview' | 'dns' | 'apps_health';

export function DomainsWorkspaceView({
  accounts,
  projects,
  userRole,
  userPermissions,
  onRefresh,
  onOpenDoc,
}: DomainsWorkspaceViewProps) {
  const toast = useToast();
  const connectedAccounts = useMemo(
    () => accounts.filter((a) => a.status === 'connected'),
    [accounts]
  );

  const canWrite =
    userPermissions?.includes('resources.write') ??
    (userRole === 'super_admin' || userRole === 'org_admin' || userRole === 'developer');
  const canDelete =
    userPermissions?.includes('resources.destructive') ??
    (userRole === 'super_admin' || userRole === 'org_admin' || userRole === 'developer');

  const [accountFilter, setAccountFilter] = useState<string>('ALL');
  const [searchQuery, setSearchQuery] = useState('');
  const [domains, setDomains] = useState<DomainOverviewItem[]>([]);
  const [accountErrors, setAccountErrors] = useState<Array<{ accountId: string; accountName: string; error: string }>>([]);
  const [loadingList, setLoadingList] = useState(true);
  const [listError, setListError] = useState<string | null>(null);

  const [selectedKey, setSelectedKey] = useState<{ accountId: string; zoneId: string } | null>(null);
  const [details, setDetails] = useState<DomainDetailsResponse | null>(null);
  const [loadingDetails, setLoadingDetails] = useState(false);
  const [detailsError, setDetailsError] = useState<string | null>(null);
  const [detailTab, setDetailTab] = useState<DomainDetailTab>('overview');
  const [verifyingActivation, setVerifyingActivation] = useState(false);
  const [showTechnicalMeta, setShowTechnicalMeta] = useState(false);

  // Add Domain Zone modal
  const [addZoneOpen, setAddZoneOpen] = useState(false);
  const [addZoneAccountId, setAddZoneAccountId] = useState(connectedAccounts[0]?.id || '');
  const [addZoneDomain, setAddZoneDomain] = useState('');
  const [addZoneJumpStart, setAddZoneJumpStart] = useState(false);
  const [addingZone, setAddingZone] = useState(false);
  const [addZoneError, setAddZoneError] = useState<string | null>(null);

  // Guided Domain Connection Wizard
  const [wizardOpen, setWizardOpen] = useState(false);

  const loadDomains = useCallback(async () => {
    setLoadingList(true);
    setListError(null);
    try {
      const qs = accountFilter !== 'ALL' ? `?accountId=${encodeURIComponent(accountFilter)}` : '';
      const res = await apiFetch<{
        domains: DomainOverviewItem[];
        accountErrors: Array<{ accountId: string; accountName: string; error: string }>;
      }>(`/api/domains${qs}`);
      setDomains(res.domains);
      setAccountErrors(res.accountErrors || []);
      setSelectedKey((prev) => {
        if (prev && res.domains.some((d) => d.zoneId === prev.zoneId && d.accountId === prev.accountId)) {
          return prev;
        }
        return res.domains[0]
          ? { accountId: res.domains[0].accountId, zoneId: res.domains[0].zoneId }
          : null;
      });
    } catch (err) {
      setListError(err instanceof Error ? err.message : 'Failed to discover Cloudflare domains');
    } finally {
      setLoadingList(false);
    }
  }, [accountFilter]);

  const loadDomainDetails = useCallback(async (acctId: string, zId: string) => {
    setLoadingDetails(true);
    setDetailsError(null);
    try {
      const res = await apiFetch<DomainDetailsResponse>(`/api/domains/${acctId}/zones/${zId}`);
      setDetails(res);
    } catch (err) {
      setDetails(null);
      setDetailsError(err instanceof Error ? err.message : 'Failed to load domain details');
    } finally {
      setLoadingDetails(false);
    }
  }, []);

  useEffect(() => {
    loadDomains();
  }, [loadDomains]);

  useEffect(() => {
    if (selectedKey) {
      loadDomainDetails(selectedKey.accountId, selectedKey.zoneId);
    } else {
      setDetails(null);
    }
  }, [selectedKey, loadDomainDetails]);

  useEffect(() => {
    if (!addZoneAccountId && connectedAccounts[0]?.id) {
      setAddZoneAccountId(connectedAccounts[0].id);
    }
  }, [connectedAccounts, addZoneAccountId]);

  const filteredDomains = useMemo(() => {
    const q = searchQuery.trim().toLowerCase();
    if (!q) return domains;
    return domains.filter(
      (d) => d.domainName.toLowerCase().includes(q) || d.accountName.toLowerCase().includes(q)
    );
  }, [domains, searchQuery]);

  const handleAddZone = async (e: React.FormEvent) => {
    e.preventDefault();
    setAddingZone(true);
    setAddZoneError(null);
    try {
      const res = await apiFetch<{ zone: { id?: string; name?: string }; accountId: string }>('/api/domains', {
        method: 'POST',
        body: JSON.stringify({
          accountId: addZoneAccountId,
          domainName: addZoneDomain.trim().toLowerCase(),
          jumpStart: addZoneJumpStart,
        }),
      });
      toast.success(`Added Cloudflare zone for ${res.zone.name || addZoneDomain.trim()}.`);
      setAddZoneOpen(false);
      setAddZoneDomain('');
      await loadDomains();
      if (res.zone?.id) {
        setSelectedKey({ accountId: res.accountId, zoneId: res.zone.id });
      }
      await onRefresh();
    } catch (err) {
      setAddZoneError(err instanceof Error ? err.message : 'Failed to create Cloudflare domain zone');
    } finally {
      setAddingZone(false);
    }
  };

  const handleVerifyActivation = async () => {
    if (!selectedKey) return;
    setVerifyingActivation(true);
    try {
      const res = await apiFetch<{ zone: { status?: string; name?: string }; checkError?: string | null }>(
        `/api/domains/${selectedKey.accountId}/zones/${selectedKey.zoneId}/verify`,
        { method: 'POST', body: JSON.stringify({}) }
      );
      if (res.checkError) {
        toast.info(`Zone status refreshed (${res.zone.status}): ${res.checkError}`);
      } else {
        toast.success(`Activation check requested for ${res.zone.name || 'domain'}.`);
      }
      await loadDomainDetails(selectedKey.accountId, selectedKey.zoneId);
      await loadDomains();
    } catch (err) {
      toast.error(err instanceof Error ? err.message : 'Failed to verify zone activation');
    } finally {
      setVerifyingActivation(false);
    }
  };

  const handleCopyNs = async (ns: string) => {
    try {
      await navigator.clipboard.writeText(ns);
      toast.success(`Copied nameserver ${ns}`);
    } catch {
      toast.error('Clipboard access unavailable');
    }
  };

  const activeZonesCount = domains.filter((d) => d.zoneStatus === 'active').length;
  const connectedAppDomainsCount = domains.filter((d) => d.clareosConnected).length;
  const proxiedDomainsCount = domains.filter((d) => d.cloudflareProxied).length;

  const detailTabs: Array<TabOption<DomainDetailTab>> = [
    { id: 'overview', label: 'Overview & Setup Guide', icon: Info },
    { id: 'dns', label: 'DNS Records', icon: Globe, badge: details?.records.length ?? 0 },
    {
      id: 'apps_health',
      label: 'Website Destination & Domain Health',
      icon: Activity,
      badge: (details?.mappings.length ?? 0) + (details?.customDomains.length ?? 0),
    },
  ];

  return (
    <div className="space-y-6">
      <PageHeader
        eyebrow="Data & Domains"
        title="Domains & DNS Management"
        description="Connect existing registrar domains to Cloudflare, manage DNS records safely, map ClareOS applications, and inspect live SSL & DNS health across all connected accounts."
        actions={
          <>
            <DocHelpButton
              label="Domain & DNS Guide"
              onClick={onOpenDoc ? () => onOpenDoc('user-guide/resources.md') : undefined}
            />
            <Button variant="outline" size="sm" onClick={loadDomains}>
              <RefreshCw className={`w-3.5 h-3.5 ${loadingList ? 'animate-spin' : ''}`} />
              <span>Refresh Domains</span>
            </Button>
            {canWrite && connectedAccounts.length > 0 && (
              <>
                <Button variant="outline" size="sm" onClick={() => setAddZoneOpen(true)}>
                  <Plus className="w-3.5 h-3.5" />
                  <span>Add Domain Zone</span>
                </Button>
                <Button variant="primary" size="sm" onClick={() => setWizardOpen(true)}>
                  <Wand2 className="w-3.5 h-3.5" />
                  <span>Connect Domain</span>
                </Button>
              </>
            )}
          </>
        }
      />

      {/* Explicit Registrar vs Cloudflare Boundary Callout */}
      <div className="rounded-xl border border-zinc-200/90 dark:border-zinc-800 bg-zinc-50/75 dark:bg-zinc-900/60 px-4 py-3 text-xs text-zinc-600 dark:text-zinc-300 flex items-start gap-2.5">
        <Info className="w-4 h-4 text-zinc-500 dark:text-zinc-400 shrink-0 mt-0.5" />
        <p className="leading-relaxed">
          <strong className="text-zinc-900 dark:text-zinc-100">How ownership works:</strong> Domains remain registered and billed at your external registrar. ClareOS connects to Cloudflare to manage authoritative DNS records, edge proxy routing, SSL status visibility, and ClareOS app hostnames.
        </p>
      </div>

      {connectedAccounts.length === 0 ? (
        <Card>
          <EmptyState
            icon={Cloud}
            title="No connected Cloudflare accounts"
            description="Connect a Cloudflare account with Zone and DNS permissions before discovering domains or managing DNS records."
          />
        </Card>
      ) : (
        <>
          <div className="grid grid-cols-2 lg:grid-cols-4 gap-3 sm:gap-4">
            <MetricCard icon={Globe} label="Cloudflare Zones" value={domains.length} />
            <MetricCard icon={CheckCircle2} variant="emerald" label="Active DNS Zones" value={activeZonesCount} />
            <MetricCard icon={Layers} variant="primary" label="ClareOS App Domains" value={connectedAppDomainsCount} />
            <MetricCard icon={Cloud} label="Cloudflare Proxied" value={proxiedDomainsCount} />
          </div>

          {listError && <FeedbackBanner variant="error" message={listError} onDismiss={() => setListError(null)} />}
          {accountErrors.map((ae) => (
            <FeedbackBanner
              key={ae.accountId}
              variant="warning"
              message={`${ae.accountName}: ${ae.error}`}
            />
          ))}

          {/* Multi-Account Domain Inventory */}
          <SectionCard
            title="Connected Domains"
            description="Discover zones across all connected Cloudflare accounts and inspect four-layer connection status."
            icon={Globe}
            noPadding
            actions={
              <div className="flex flex-wrap items-center gap-2">
                <div className="relative">
                  <Search className="w-3.5 h-3.5 text-zinc-400 absolute left-2.5 top-1/2 -translate-y-1/2 pointer-events-none" />
                  <Input
                    compact
                    value={searchQuery}
                    onChange={(e) => setSearchQuery(e.target.value)}
                    placeholder="Filter domains..."
                    aria-label="Filter domains"
                    className="pl-8 w-44"
                  />
                </div>
                <Select
                  compact
                  aria-label="Filter by Cloudflare account"
                  value={accountFilter}
                  onChange={(e) => setAccountFilter(e.target.value)}
                  className="w-auto"
                >
                  <option value="ALL">All Connected Accounts ({connectedAccounts.length})</option>
                  {connectedAccounts.map((a) => (
                    <option key={a.id} value={a.id}>
                      {a.alias || a.accountName}
                    </option>
                  ))}
                </Select>
              </div>
            }
          >
            {loadingList && domains.length === 0 ? (
              <TableSkeleton rows={4} columns={5} />
            ) : filteredDomains.length === 0 ? (
              <EmptyState
                icon={Globe}
                title="No domains found"
                description="Add an existing domain to Cloudflare or run the Connect Domain Wizard to get started."
                action={
                  canWrite ? (
                    <Button variant="primary" size="sm" onClick={() => setWizardOpen(true)}>
                      <Wand2 className="w-3.5 h-3.5" />
                      <span>Launch Connect Domain Wizard</span>
                    </Button>
                  ) : undefined
                }
              />
            ) : (
              <div className="overflow-x-auto">
                <table className="w-full text-left border-collapse text-xs">
                  <thead>
                    <tr className="border-b border-zinc-200 dark:border-zinc-800 bg-zinc-50/80 dark:bg-zinc-950/60 text-zinc-500 dark:text-zinc-400">
                      <th className="py-2.5 px-4 font-medium">Domain</th>
                      <th className="py-2.5 px-4 font-medium">Cloudflare Account</th>
                      <th className="py-2.5 px-4 font-medium">DNS Activation</th>
                      <th className="py-2.5 px-4 font-medium">Connection Layers</th>
                      <th className="py-2.5 px-4 font-medium">Nameservers</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-zinc-100 dark:divide-zinc-800/80">
                    {filteredDomains.map((d) => {
                      const isSelected = selectedKey?.zoneId === d.zoneId && selectedKey?.accountId === d.accountId;
                      return (
                        <tr
                          key={`${d.accountId}:${d.zoneId}`}
                          onClick={() => setSelectedKey({ accountId: d.accountId, zoneId: d.zoneId })}
                          className={`cursor-pointer transition-colors ${
                            isSelected
                              ? 'bg-orange-50/60 dark:bg-orange-950/25'
                              : 'hover:bg-zinc-50/90 dark:hover:bg-zinc-800/40'
                          }`}
                        >
                          <td className="py-3 px-4">
                            <div className="font-mono font-semibold text-zinc-950 dark:text-zinc-50">{d.domainName}</div>
                            <div className="text-[11px] text-zinc-500 dark:text-zinc-400">Registrar-owned · Cloudflare DNS</div>
                          </td>
                          <td className="py-3 px-4 text-zinc-700 dark:text-zinc-300">{d.accountName}</td>
                          <td className="py-3 px-4">
                            <StatusIndicator status={d.zoneStatus} compact />
                          </td>
                          <td className="py-3 px-4">
                            <div className="flex flex-wrap gap-2 text-[11px] text-zinc-700 dark:text-zinc-300">
                              <span>{d.clareosConnected ? `ClareOS App (${d.connectedAppsCount})` : 'No App Mapped'}</span>
                              <span>·</span>
                              <span>{d.cloudflareProxied ? 'Proxied' : 'DNS Only'}</span>
                            </div>
                          </td>
                          <td className="py-3 px-4 font-mono text-[11px] text-zinc-500 dark:text-zinc-400">
                            {d.nameservers.length > 0 ? d.nameservers.join(', ') : 'Inspect zone to load'}
                          </td>
                        </tr>
                      );
                    })}
                  </tbody>
                </table>
              </div>
            )}
          </SectionCard>

          {/* Selected Domain Detail Workspace */}
          {selectedKey && (
            <div className="space-y-4">
              {detailsError && <FeedbackBanner variant="error" message={detailsError} />}

              {loadingDetails && !details ? (
                <Card>
                  <TableSkeleton rows={4} columns={3} />
                </Card>
              ) : details ? (
                <>
                  <div className="flex flex-wrap items-center justify-between gap-3 pt-2">
                    <div>
                      <div className="flex items-center gap-2.5">
                        <h2 className="text-lg font-semibold font-mono text-zinc-950 dark:text-zinc-50">
                          {details.zone.name}
                        </h2>
                        <StatusIndicator status={details.zone.status} compact />
                      </div>
                      <p className="text-xs text-zinc-500 dark:text-zinc-400 mt-0.5">
                        Managed in <span className="font-medium text-zinc-700 dark:text-zinc-300">{details.account.accountName}</span>
                      </p>
                    </div>
                    <div className="flex flex-wrap items-center gap-2">
                      {canWrite && (
                        <Button
                          variant="outline"
                          size="sm"
                          loading={verifyingActivation}
                          onClick={handleVerifyActivation}
                        >
                          <ShieldCheck className="w-3.5 h-3.5" />
                          <span>Verify Activation</span>
                        </Button>
                      )}
                      {canWrite && (
                        <Button variant="secondary" size="sm" onClick={() => setWizardOpen(true)}>
                          <Wand2 className="w-3.5 h-3.5" />
                          <span>Website Destination</span>
                        </Button>
                      )}
                    </div>
                  </div>

                  <Tabs
                    variant="segmented"
                    tabs={detailTabs}
                    activeTab={detailTab}
                    onChange={setDetailTab}
                    ariaLabel="Selected domain sections"
                  />

                  {detailTab === 'overview' && (
                    <div className="grid grid-cols-1 lg:grid-cols-2 gap-4 text-xs">
                      {/* Four Ownership Layers */}
                      <SectionCard
                        title="Domain Ownership & Routing Layers"
                        description="Clear separation between registrar ownership, Cloudflare DNS, ClareOS apps, and edge proxy."
                        icon={ShieldCheck}
                      >
                        <div className="space-y-3">
                          {[
                            details.ownershipLayers.registrarManaged,
                            details.ownershipLayers.cloudflareManaged,
                            {
                              active: details.ownershipLayers.clareosConnected.active,
                              label: details.ownershipLayers.clareosConnected.label,
                              detail: details.ownershipLayers.clareosConnected.active
                                ? `${details.ownershipLayers.clareosConnected.count} connected application or custom domain mapping(s).`
                                : 'No ClareOS application connected to this domain yet.',
                            },
                            {
                              active: details.ownershipLayers.cloudflareProxied.active,
                              label: details.ownershipLayers.cloudflareProxied.label,
                              detail: details.ownershipLayers.cloudflareProxied.active
                                ? `${details.ownershipLayers.cloudflareProxied.proxiedRecordCount} proxied DNS record(s) or edge custom domain active.`
                                : 'No traffic proxied via Cloudflare on this zone yet.',
                            },
                          ].map((layer, idx) => (
                            <div
                              key={idx}
                              className="p-3 rounded-lg border border-zinc-200/80 dark:border-zinc-800 bg-zinc-50/50 dark:bg-zinc-950/40 flex items-start justify-between gap-3"
                            >
                              <div className="space-y-0.5">
                                <p className="font-semibold text-zinc-900 dark:text-zinc-100">{layer.label}</p>
                                <p className="text-[11px] text-zinc-500 dark:text-zinc-400 leading-relaxed">{layer.detail}</p>
                              </div>
                              <StatusIndicator status={layer.active ? 'Active' : 'Disabled'} compact />
                            </div>
                          ))}
                        </div>
                      </SectionCard>

                      {/* Nameservers, SSL/TLS & Connection Steps */}
                      <div className="space-y-4">
                        <SectionCard
                          title="Nameservers & Registrar Setup"
                          description="Point your domain registrar to these Cloudflare nameservers."
                          icon={Globe}
                        >
                          <div className="space-y-3">
                            {details.zone.nameservers.length === 0 ? (
                              <p className="text-zinc-500 dark:text-zinc-400">
                                Nameservers are not listed yet by Cloudflare for this zone.
                              </p>
                            ) : (
                              <div className="space-y-2">
                                {details.zone.nameservers.map((ns) => (
                                  <div
                                    key={ns}
                                    className="px-3 py-2 rounded-lg border border-zinc-200 dark:border-zinc-800 bg-zinc-50/70 dark:bg-zinc-950/50 flex items-center justify-between gap-2 font-mono text-zinc-900 dark:text-zinc-100"
                                  >
                                    <span>{ns}</span>
                                    <button
                                      type="button"
                                      onClick={() => handleCopyNs(ns)}
                                      aria-label={`Copy nameserver ${ns}`}
                                      className="p-1 text-zinc-400 hover:text-zinc-700 dark:hover:text-zinc-200 rounded"
                                    >
                                      <Copy className="w-3.5 h-3.5" />
                                    </button>
                                  </div>
                                ))}
                              </div>
                            )}

                            <ol className="list-decimal pl-4 space-y-1.5 text-zinc-600 dark:text-zinc-300 pt-1">
                              {details.instructions.steps.map((s, idx) => (
                                <li key={idx} className="leading-relaxed">{s}</li>
                              ))}
                            </ol>
                          </div>
                        </SectionCard>

                        <SectionCard
                          title="SSL Certificate"
                          description="Edge encryption status reported by Cloudflare."
                          icon={Lock}
                        >
                          {!details.ssl.available ? (
                            <div className="flex items-start justify-between gap-3">
                              <p className="text-zinc-500 dark:text-zinc-400 leading-relaxed">
                                {details.ssl.reason || 'SSL/TLS status unavailable with current Cloudflare API token scopes.'}
                              </p>
                              <StatusIndicator status="Unknown" compact />
                            </div>
                          ) : (
                            <div className="grid grid-cols-3 gap-2">
                              <div>
                                <p className="text-[11px] text-zinc-500 dark:text-zinc-400">SSL Mode</p>
                                <p className="font-mono font-semibold text-zinc-900 dark:text-zinc-100 mt-0.5">
                                  {details.ssl.mode || '—'}
                                </p>
                              </div>
                              <div>
                                <p className="text-[11px] text-zinc-500 dark:text-zinc-400">Universal SSL</p>
                                <p className="font-medium text-zinc-900 dark:text-zinc-100 mt-0.5">
                                  {details.ssl.universalSslEnabled === null
                                    ? 'Unavailable'
                                    : details.ssl.universalSslEnabled
                                      ? 'Enabled'
                                      : 'Disabled'}
                                </p>
                              </div>
                              <div>
                                <p className="text-[11px] text-zinc-500 dark:text-zinc-400">Certificate</p>
                                <div className="mt-0.5">
                                  <StatusIndicator status={details.ssl.certificateStatus || 'Unknown'} compact />
                                </div>
                              </div>
                            </div>
                          )}
                        </SectionCard>

                        {/* Progressive Disclosure for Raw Cloudflare Metadata */}
                        <div className="rounded-xl border border-zinc-200/80 dark:border-zinc-800 bg-zinc-50/50 dark:bg-zinc-950/40">
                          <button
                            type="button"
                            onClick={() => setShowTechnicalMeta((v) => !v)}
                            className="w-full px-4 py-2.5 flex items-center justify-between text-xs font-medium text-zinc-700 dark:text-zinc-300"
                          >
                            <span>Technical Cloudflare Zone Metadata</span>
                            {showTechnicalMeta ? <ChevronDown className="w-4 h-4" /> : <ChevronRight className="w-4 h-4" />}
                          </button>
                          {showTechnicalMeta && (
                            <div className="px-4 pb-3 pt-2 border-t border-zinc-200/70 dark:border-zinc-800 space-y-1.5 font-mono text-[11px] text-zinc-600 dark:text-zinc-400">
                              <p>Zone ID: {details.zone.id}</p>
                              <p>CF Account ID: {details.account.cfAccountId}</p>
                              <p>Zone Type: {details.zone.type}</p>
                              <p>Plan: {details.zone.planName || 'Standard'}</p>
                            </div>
                          )}
                        </div>
                      </div>
                    </div>
                  )}

                  {detailTab === 'dns' && (
                    <DnsRecordsManager
                      accountId={selectedKey.accountId}
                      zoneId={selectedKey.zoneId}
                      zoneName={details.zone.name}
                      records={details.records}
                      recordsAvailable={details.recordsAvailable}
                      recordsError={details.recordsError}
                      canWrite={canWrite}
                      canDelete={canDelete}
                      onRefresh={async () => {
                        await loadDomainDetails(selectedKey.accountId, selectedKey.zoneId);
                        await loadDomains();
                      }}
                    />
                  )}

                  {detailTab === 'apps_health' && (
                    <DomainMappingsAndHealth
                      accountId={selectedKey.accountId}
                      zoneId={selectedKey.zoneId}
                      zoneName={details.zone.name}
                      details={details}
                      projects={projects}
                      canWrite={canWrite}
                      canDelete={canDelete}
                      onRefresh={async () => {
                        await loadDomainDetails(selectedKey.accountId, selectedKey.zoneId);
                        await loadDomains();
                      }}
                    />
                  )}
                </>
              ) : null}
            </div>
          )}

          {selectedKey && (
            <AiWorkflowAdvisor
              domain="dns"
              title="Domain & DNS AI Advisor"
              description="Troubleshoot DNS resolution, nameservers, or stage validated DNS record proposals with explicit confirmation."
              placeholder="e.g., Suggest a proxied CNAME record for api.example.com or explain pending nameserver activation"
              accountId={selectedKey.accountId}
              zoneId={selectedKey.zoneId}
              context={{
                zoneName: details?.zone.name,
                zoneStatus: details?.zone.status,
                recordCount: details?.records.length ?? 0,
              }}
              onExecuted={async () => {
                await loadDomainDetails(selectedKey.accountId, selectedKey.zoneId);
                await loadDomains();
              }}
            />
          )}
        </>
      )}

      {/* Add Domain Zone Modal */}
      <ModalDialog
        open={addZoneOpen}
        onClose={() => !addingZone && setAddZoneOpen(false)}
        title="Add Domain Zone to Cloudflare"
        subtitle="Creates a Cloudflare DNS zone for a domain you own at a registrar."
      >
        <form id="add-domain-zone-form" onSubmit={handleAddZone} className="space-y-4">
          {addZoneError && <FeedbackBanner variant="error" message={addZoneError} />}

          <FormField label="Cloudflare Account" required>
            <Select value={addZoneAccountId} onChange={(e) => setAddZoneAccountId(e.target.value)}>
              {connectedAccounts.map((a) => (
                <option key={a.id} value={a.id}>
                  {a.alias || a.accountName}
                </option>
              ))}
            </Select>
          </FormField>

          <FormField
            label="Domain Name"
            required
            hint="Enter the apex domain (for example: example.com). ClareOS does not register new domains."
          >
            <Input
              mono
              required
              value={addZoneDomain}
              onChange={(e) => setAddZoneDomain(e.target.value)}
              placeholder="example.com"
            />
          </FormField>

          <Switch
            checked={addZoneJumpStart}
            onChange={setAddZoneJumpStart}
            label="Scan common DNS records automatically (Jump Start)"
            description="Optional Cloudflare lookup of existing public DNS records when adding the zone."
          />
        </form>
        <div className="mt-5 flex justify-end gap-2">
          <Button variant="ghost" size="sm" onClick={() => setAddZoneOpen(false)} disabled={addingZone}>
            Cancel
          </Button>
          <Button type="submit" form="add-domain-zone-form" variant="primary" size="sm" loading={addingZone}>
            Add Domain Zone
          </Button>
        </div>
      </ModalDialog>

      {/* Safe Domain Connection Wizard */}
      <DomainConnectionWizardModal
        open={wizardOpen}
        onClose={() => setWizardOpen(false)}
        accounts={accounts}
        domains={domains}
        projects={projects}
        initialAccountId={selectedKey?.accountId}
        initialZoneId={selectedKey?.zoneId}
        onCompleted={async (zId, acctId) => {
          await loadDomains();
          if (zId && acctId) {
            setSelectedKey({ accountId: acctId, zoneId: zId });
            await loadDomainDetails(acctId, zId);
          }
          await onRefresh();
        }}
      />
    </div>
  );
}

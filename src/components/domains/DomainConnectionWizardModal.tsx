import { useEffect, useState } from 'react';
import {
  AlertTriangle,
  ArrowLeft,
  ArrowRight,
  CheckCircle2,
  ChevronDown,
  ChevronRight,
  Globe,
  Layers,
  Plus,
  Server,
  ShieldCheck,
  Trash2,
} from 'lucide-react';
import { apiFetch } from '../../lib/api';
import type {
  CloudflareAccount,
  DomainConnectionPlan,
  DomainDiagnosticsReport,
  DomainDnsRecordType,
  DomainOverviewItem,
  WorkerProject,
} from '../../types/api';
import { StatusIndicator } from '../StatusIndicator';
import { Button } from '../ui/Button';
import { FeedbackBanner } from '../ui/FeedbackBanner';
import { FormField, Input, Select, Switch } from '../ui/FormControls';
import { ModalDialog } from '../ui/ModalDialog';
import { useToast } from '../ui/ToastProvider';

const WIZARD_DNS_TYPES: DomainDnsRecordType[] = ['A', 'AAAA', 'CNAME', 'MX', 'TXT', 'NS', 'SRV', 'CAA'];
const WIZARD_PROXYABLE_TYPES = new Set<DomainDnsRecordType>(['A', 'AAAA', 'CNAME']);
const WIZARD_TTL_OPTIONS = [
  { value: 1, label: 'Automatic' },
  { value: 60, label: '1 minute (60s)' },
  { value: 300, label: '5 minutes (300s)' },
  { value: 1800, label: '30 minutes (1800s)' },
  { value: 3600, label: '1 hour (3600s)' },
  { value: 86400, label: '1 day (86400s)' },
];

interface WizardDnsDraft {
  id: string;
  type: DomainDnsRecordType;
  name: string;
  content: string;
  ttl: number;
  proxied: boolean;
  priority: string;
}

interface DomainConnectionWizardModalProps {
  open: boolean;
  onClose: () => void;
  accounts: CloudflareAccount[];
  domains: DomainOverviewItem[];
  projects: WorkerProject[];
  initialAccountId?: string;
  initialZoneId?: string;
  onCompleted: (zoneId?: string, accountId?: string) => Promise<void>;
}

export function DomainConnectionWizardModal({
  open,
  onClose,
  accounts,
  domains,
  projects,
  initialAccountId,
  initialZoneId,
  onCompleted,
}: DomainConnectionWizardModalProps) {
  const toast = useToast();
  const connectedAccounts = accounts.filter((a) => a.status === 'connected');

  const [step, setStep] = useState<1 | 2 | 3 | 4 | 5 | 6>(1);
  const [accountId, setAccountId] = useState(initialAccountId || connectedAccounts[0]?.id || '');
  const [zoneMode, setZoneMode] = useState<'existing' | 'new'>(domains.length > 0 ? 'existing' : 'new');
  const [zoneId, setZoneId] = useState(initialZoneId || '');
  const [newDomainName, setNewDomainName] = useState('');
  const [hostname, setHostname] = useState('@');

  const [destinationType, setDestinationType] = useState<'clareos_app' | 'external_origin' | 'dns_only'>('clareos_app');
  const [selectedProjectId, setSelectedProjectId] = useState(projects[0]?.id || '');
  const [manualScriptName, setManualScriptName] = useState('');
  const [connectionMode, setConnectionMode] = useState<'auto' | 'custom_domain' | 'worker_route' | 'cname_workers_dev'>('auto');
  const [routePattern, setRoutePattern] = useState('');
  const [showAdvancedApp, setShowAdvancedApp] = useState(false);

  const [originType, setOriginType] = useState<'A' | 'AAAA' | 'CNAME'>('A');
  const [originTarget, setOriginTarget] = useState('');
  const [proxied, setProxied] = useState(true);
  const [ttl, setTtl] = useState<number>(1);
  const [dnsOnlyRecords, setDnsOnlyRecords] = useState<WizardDnsDraft[]>([]);

  const [planning, setPlanning] = useState(false);
  const [plan, setPlan] = useState<DomainConnectionPlan | null>(null);
  const [confirmed, setConfirmed] = useState(false);
  const [allowOverwrite, setAllowOverwrite] = useState(false);
  const [applying, setApplying] = useState(false);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);
  const [applyResult, setApplyResult] = useState<{
    zoneId: string;
    zoneName: string;
    hostname: string;
    verification: DomainDiagnosticsReport | null;
  } | null>(null);

  useEffect(() => {
    if (!open) return;
    setStep(1);
    const defaultAcct = initialAccountId || connectedAccounts[0]?.id || '';
    setAccountId(defaultAcct);
    const acctDomains = domains.filter((d) => d.accountId === defaultAcct);
    if (initialZoneId) {
      setZoneMode('existing');
      setZoneId(initialZoneId);
    } else if (acctDomains.length > 0) {
      setZoneMode('existing');
      setZoneId(acctDomains[0].zoneId);
    } else {
      setZoneMode('new');
      setZoneId('');
    }
    setNewDomainName('');
    setHostname('@');
    setSelectedProjectId(projects[0]?.id || '');
    setManualScriptName('');
    setConnectionMode('auto');
    setRoutePattern('');
    setShowAdvancedApp(false);
    setOriginType('A');
    setOriginTarget('');
    setProxied(true);
    setTtl(1);
    setDnsOnlyRecords([]);
    setPlan(null);
    setConfirmed(false);
    setAllowOverwrite(false);
    setApplyResult(null);
    setErrorMsg(null);
  }, [open, initialAccountId, initialZoneId]);

  const accountZones = domains.filter((d) => d.accountId === accountId);

  const addDnsOnlyRecord = () => {
    setDnsOnlyRecords((prev) => [
      ...prev,
      {
        id: `${Date.now()}-${prev.length}`,
        type: 'TXT',
        name: hostname.trim() || '@',
        content: '',
        ttl: 1,
        proxied: false,
        priority: '10',
      },
    ]);
  };

  const buildWizardPayload = () => ({
    accountId,
    ...(zoneMode === 'existing' ? { zoneId } : { newDomainName: newDomainName.trim() }),
    hostname: hostname.trim() || '@',
    destinationType,
    ...(destinationType === 'clareos_app'
      ? {
          projectId: selectedProjectId || undefined,
          targetScriptName: !selectedProjectId ? manualScriptName.trim() || undefined : undefined,
          connectionMode: connectionMode === 'auto' ? undefined : connectionMode,
          routePattern: routePattern.trim() || undefined,
          proxied,
          ttl,
        }
      : destinationType === 'external_origin'
        ? {
            originType,
            originTarget: originTarget.trim(),
            proxied,
            ttl,
          }
        : {
            dnsRecords: dnsOnlyRecords
              .filter((r) => r.content.trim().length > 0)
              .map((r) => ({
                type: r.type,
                name: r.name.trim() || hostname.trim() || '@',
                content: r.content.trim(),
                ttl: Number(r.ttl) || 1,
                proxied: WIZARD_PROXYABLE_TYPES.has(r.type) ? r.proxied : false,
                ...(r.type === 'MX' || r.type === 'SRV' ? { priority: Number(r.priority) || 10 } : {}),
              })),
          }),
  });

  const handleReviewPlan = async () => {
    setPlanning(true);
    setErrorMsg(null);
    setPlan(null);
    setConfirmed(false);
    setAllowOverwrite(false);
    try {
      const res = await apiFetch<{ plan: DomainConnectionPlan }>('/api/domains/wizard/plan', {
        method: 'POST',
        body: JSON.stringify(buildWizardPayload()),
      });
      setPlan(res.plan);
      setStep(4);
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : 'Could not prepare domain connection plan');
    } finally {
      setPlanning(false);
    }
  };

  const handleApplyConnection = async () => {
    if (!confirmed || !plan) return;
    setApplying(true);
    setErrorMsg(null);
    try {
      const replaceExistingRecordIds = allowOverwrite
        ? plan.conflicts.map((c) => c.existingRecordId).filter((id): id is string => Boolean(id))
        : undefined;

      const res = await apiFetch<{
        applied: boolean;
        zoneId: string;
        zoneName: string;
        hostname: string;
        verification: DomainDiagnosticsReport | null;
      }>('/api/domains/wizard/apply', {
        method: 'POST',
        body: JSON.stringify({
          ...buildWizardPayload(),
          confirm: true,
          allowOverwrite,
          replaceExistingRecordIds,
        }),
      });
      setApplyResult({
        zoneId: res.zoneId,
        zoneName: res.zoneName,
        hostname: res.hostname,
        verification: res.verification,
      });
      setStep(6);
      toast.success(`Domain setup applied for ${res.hostname}.`);
      await onCompleted(res.zoneId, accountId);
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : 'Failed to apply domain changes');
    } finally {
      setApplying(false);
    }
  };

  const canOverwritePlanConflicts = Boolean(
    plan &&
      plan.conflicts.length > 0 &&
      plan.conflicts.every((c) => c.resolutions.includes('replace_explicit'))
  );

  return (
    <ModalDialog
      open={open}
      onClose={() => !applying && onClose()}
      title="Connect Domain"
      subtitle={`Step ${step} of 6 — Guided Cloudflare domain & website setup`}
      maxWidthClass="max-w-2xl"
    >
      <div className="space-y-5 text-xs">
        <div className="flex items-center gap-1.5" aria-label="Wizard progress">
          {[1, 2, 3, 4, 5, 6].map((idx) => (
            <div
              key={idx}
              className={`h-1.5 flex-1 rounded-full transition-colors ${
                idx <= step ? 'bg-orange-600 dark:bg-orange-500' : 'bg-zinc-200 dark:bg-zinc-800'
              }`}
            />
          ))}
        </div>

        {errorMsg && <FeedbackBanner variant="error" message={errorMsg} onDismiss={() => setErrorMsg(null)} />}

        {step === 1 && (
          <div className="space-y-4">
            <h3 className="text-sm font-semibold text-zinc-950 dark:text-zinc-50">
              1. Select Cloudflare Account
            </h3>
            <p className="text-zinc-500 dark:text-zinc-400 leading-relaxed">
              Choose which connected Cloudflare account manages (or will manage) this domain’s DNS zone.
            </p>
            <FormField label="Connected Cloudflare Account" required>
              <Select
                value={accountId}
                onChange={(e) => {
                  const next = e.target.value;
                  setAccountId(next);
                  const nextZones = domains.filter((d) => d.accountId === next);
                  if (nextZones.length > 0) {
                    setZoneMode('existing');
                    setZoneId(nextZones[0].zoneId);
                  } else {
                    setZoneMode('new');
                    setZoneId('');
                  }
                }}
              >
                {connectedAccounts.map((a) => (
                  <option key={a.id} value={a.id}>
                    {a.alias || a.accountName} ({a.cfAccountId.slice(0, 8)}…)
                  </option>
                ))}
              </Select>
            </FormField>
            <div className="flex justify-end pt-2">
              <Button variant="primary" size="sm" disabled={!accountId} onClick={() => setStep(2)}>
                <span>Continue</span>
                <ArrowRight className="w-3.5 h-3.5" />
              </Button>
            </div>
          </div>
        )}

        {step === 2 && (
          <div className="space-y-4">
            <h3 className="text-sm font-semibold text-zinc-950 dark:text-zinc-50">
              2. Select Domain or Add New Zone
            </h3>
            <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
              <button
                type="button"
                onClick={() => setZoneMode('existing')}
                className={`p-3.5 rounded-xl border text-left transition-colors ${
                  zoneMode === 'existing'
                    ? 'border-orange-500 bg-orange-50/40 dark:bg-orange-500/10'
                    : 'border-zinc-200 dark:border-zinc-800 hover:border-zinc-300'
                }`}
              >
                <p className="font-semibold text-zinc-950 dark:text-zinc-50">Existing Cloudflare Domain</p>
                <p className="text-[11px] text-zinc-500 dark:text-zinc-400 mt-0.5">
                  Use a zone already added to this Cloudflare account ({accountZones.length} found).
                </p>
              </button>
              <button
                type="button"
                onClick={() => setZoneMode('new')}
                className={`p-3.5 rounded-xl border text-left transition-colors ${
                  zoneMode === 'new'
                    ? 'border-orange-500 bg-orange-50/40 dark:bg-orange-500/10'
                    : 'border-zinc-200 dark:border-zinc-800 hover:border-zinc-300'
                }`}
              >
                <p className="font-semibold text-zinc-950 dark:text-zinc-50">Add New Domain Zone</p>
                <p className="text-[11px] text-zinc-500 dark:text-zinc-400 mt-0.5">
                  Create a new Cloudflare DNS zone for a domain you own at a registrar.
                </p>
              </button>
            </div>

            {zoneMode === 'existing' ? (
              <FormField label="Cloudflare Domain Zone" required>
                <Select value={zoneId} onChange={(e) => setZoneId(e.target.value)}>
                  <option value="">Select a domain…</option>
                  {accountZones.map((d) => (
                    <option key={d.zoneId} value={d.zoneId}>
                      {d.domainName} ({d.zoneStatus})
                    </option>
                  ))}
                </Select>
              </FormField>
            ) : (
              <FormField
                label="Root Domain Name"
                required
                hint="ClareOS creates a Cloudflare DNS zone; you keep domain registration and billing at your domain registrar."
              >
                <Input
                  mono
                  value={newDomainName}
                  onChange={(e) => setNewDomainName(e.target.value)}
                  placeholder="example.com"
                />
              </FormField>
            )}

            <div className="flex justify-between pt-2">
              <Button variant="ghost" size="sm" onClick={() => setStep(1)}>
                <ArrowLeft className="w-3.5 h-3.5" />
                <span>Back</span>
              </Button>
              <Button
                variant="primary"
                size="sm"
                disabled={zoneMode === 'existing' ? !zoneId : !newDomainName.trim()}
                onClick={() => setStep(3)}
              >
                <span>Continue</span>
                <ArrowRight className="w-3.5 h-3.5" />
              </Button>
            </div>
          </div>
        )}

        {step === 3 && (
          <div className="space-y-4">
            <h3 className="text-sm font-semibold text-zinc-950 dark:text-zinc-50">
              3. Hostname & Website Destination
            </h3>

            <FormField
              label="Hostname or Subdomain"
              required
              hint="Use @ for the root domain (example.com) or enter a subdomain such as app or www."
            >
              <Input
                mono
                value={hostname}
                onChange={(e) => setHostname(e.target.value)}
                placeholder="@ or app"
              />
            </FormField>

            <div className="grid grid-cols-1 sm:grid-cols-3 gap-2.5">
              <button
                type="button"
                onClick={() => setDestinationType('clareos_app')}
                className={`p-3 rounded-xl border text-left transition-colors ${
                  destinationType === 'clareos_app'
                    ? 'border-orange-500 bg-orange-50/40 dark:bg-orange-500/10'
                    : 'border-zinc-200 dark:border-zinc-800'
                }`}
              >
                <Layers className="w-4 h-4 text-orange-600 dark:text-orange-400 mb-1.5" />
                <p className="font-semibold text-zinc-950 dark:text-zinc-50">ClareOS Application</p>
                <p className="text-[11px] text-zinc-500 dark:text-zinc-400 mt-0.5">
                  Attach a Cloudflare Worker or project cleanly.
                </p>
              </button>
              <button
                type="button"
                onClick={() => setDestinationType('external_origin')}
                className={`p-3 rounded-xl border text-left transition-colors ${
                  destinationType === 'external_origin'
                    ? 'border-orange-500 bg-orange-50/40 dark:bg-orange-500/10'
                    : 'border-zinc-200 dark:border-zinc-800'
                }`}
              >
                <Server className="w-4 h-4 text-zinc-600 dark:text-zinc-300 mb-1.5" />
                <p className="font-semibold text-zinc-950 dark:text-zinc-50">External Website / Origin</p>
                <p className="text-[11px] text-zinc-500 dark:text-zinc-400 mt-0.5">
                  Point to a public server IP or CNAME host.
                </p>
              </button>
              <button
                type="button"
                onClick={() => setDestinationType('dns_only')}
                className={`p-3 rounded-xl border text-left transition-colors ${
                  destinationType === 'dns_only'
                    ? 'border-orange-500 bg-orange-50/40 dark:bg-orange-500/10'
                    : 'border-zinc-200 dark:border-zinc-800'
                }`}
              >
                <Globe className="w-4 h-4 text-zinc-600 dark:text-zinc-300 mb-1.5" />
                <p className="font-semibold text-zinc-950 dark:text-zinc-50">DNS Management Only</p>
                <p className="text-[11px] text-zinc-500 dark:text-zinc-400 mt-0.5">
                  Manage DNS records without routing an app yet.
                </p>
              </button>
            </div>

            {destinationType === 'clareos_app' && (
              <div className="space-y-3 p-3.5 rounded-xl border border-zinc-200 dark:border-zinc-800 bg-zinc-50/60 dark:bg-zinc-950/50">
                {projects.length > 0 ? (
                  <FormField label="Select ClareOS Project">
                    <Select
                      value={selectedProjectId}
                      onChange={(e) => setSelectedProjectId(e.target.value)}
                    >
                      <option value="">Or specify deployed Worker script manually…</option>
                      {projects.map((p) => (
                        <option key={p.id} value={p.id}>
                          {p.name} ({p.slug})
                        </option>
                      ))}
                    </Select>
                  </FormField>
                ) : null}
                {(!selectedProjectId || projects.length === 0) && (
                  <FormField label="Deployed Cloudflare Worker Script Name" required>
                    <Input
                      mono
                      value={manualScriptName}
                      onChange={(e) => setManualScriptName(e.target.value)}
                      placeholder="my-worker-app"
                    />
                  </FormField>
                )}
                <Switch
                  checked={proxied}
                  onChange={setProxied}
                  label="Cloudflare Proxy & SSL Certificate"
                  description="Recommended so Cloudflare manages edge TLS, caching, and custom domain routing."
                />

                <div className="pt-1 border-t border-zinc-200/70 dark:border-zinc-800">
                  <button
                    type="button"
                    onClick={() => setShowAdvancedApp((v) => !v)}
                    className="inline-flex items-center gap-1.5 text-[11px] font-medium text-zinc-600 dark:text-zinc-300 hover:text-zinc-950 dark:hover:text-zinc-50"
                  >
                    {showAdvancedApp ? <ChevronDown className="w-3.5 h-3.5" /> : <ChevronRight className="w-3.5 h-3.5" />}
                    <span>Advanced routing options (optional path route & mode)</span>
                  </button>
                  {showAdvancedApp && (
                    <div className="grid grid-cols-1 sm:grid-cols-3 gap-3 mt-3">
                      <FormField label="Routing Mode">
                        <Select
                          value={connectionMode}
                          onChange={(e) =>
                            setConnectionMode(
                              e.target.value as 'auto' | 'custom_domain' | 'worker_route' | 'cname_workers_dev'
                            )
                          }
                        >
                          <option value="auto">Auto (Recommended)</option>
                          <option value="custom_domain">Custom Domain</option>
                          <option value="worker_route">Worker Route</option>
                          <option value="cname_workers_dev">CNAME workers.dev</option>
                        </Select>
                      </FormField>
                      <FormField label="Optional Path Pattern" hint='e.g. "/api/*"'>
                        <Input
                          mono
                          value={routePattern}
                          onChange={(e) => {
                            const val = e.target.value;
                            setRoutePattern(val);
                            if (val.trim() && val.trim() !== '/*' && connectionMode === 'custom_domain') {
                              setConnectionMode('worker_route');
                            }
                          }}
                          placeholder="/api/*"
                        />
                      </FormField>
                      <FormField label="DNS TTL">
                        <Select value={String(ttl)} onChange={(e) => setTtl(Number(e.target.value))}>
                          {WIZARD_TTL_OPTIONS.map((opt) => (
                            <option key={opt.value} value={opt.value}>
                              {opt.label}
                            </option>
                          ))}
                        </Select>
                      </FormField>
                    </div>
                  )}
                </div>
              </div>
            )}

            {destinationType === 'external_origin' && (
              <div className="space-y-3 p-3.5 rounded-xl border border-zinc-200 dark:border-zinc-800 bg-zinc-50/60 dark:bg-zinc-950/50">
                <div className="grid grid-cols-1 sm:grid-cols-4 gap-3">
                  <FormField label="Record Type" required>
                    <Select
                      value={originType}
                      onChange={(e) => setOriginType(e.target.value as 'A' | 'AAAA' | 'CNAME')}
                    >
                      <option value="A">A (Public IPv4)</option>
                      <option value="AAAA">AAAA (Public IPv6)</option>
                      <option value="CNAME">CNAME (Hostname)</option>
                    </Select>
                  </FormField>
                  <FormField
                    className="sm:col-span-2"
                    label="Public Origin Destination"
                    required
                    hint="Private IPs, localhost, and placeholder IPs like 192.0.2.1 are blocked."
                  >
                    <Input
                      mono
                      value={originTarget}
                      onChange={(e) => setOriginTarget(e.target.value)}
                      placeholder={
                        originType === 'A'
                          ? '93.184.216.34'
                          : originType === 'AAAA'
                            ? '2606:2800:220:1:248:1893:25c8:1946'
                            : 'origin.example.net'
                      }
                    />
                  </FormField>
                  <FormField label="TTL">
                    <Select value={String(ttl)} onChange={(e) => setTtl(Number(e.target.value))}>
                      {WIZARD_TTL_OPTIONS.map((opt) => (
                        <option key={opt.value} value={opt.value}>
                          {opt.label}
                        </option>
                      ))}
                    </Select>
                  </FormField>
                </div>
                {((originType === 'A' && originTarget.trim() === '192.0.2.1') ||
                  (originType === 'AAAA' && originTarget.trim().toLowerCase() === '100::')) && (
                  <FeedbackBanner
                    variant="warning"
                    message="Placeholder IPs (192.0.2.1 / 100::) are rejected. Enter your real public server IP or select ClareOS Application."
                  />
                )}
                <Switch
                  checked={proxied}
                  onChange={setProxied}
                  label="Cloudflare Proxy & SSL Certificate"
                  description="Routes visitors via Cloudflare CDN & SSL before reaching your origin."
                />
              </div>
            )}

            {destinationType === 'dns_only' && (
              <div className="space-y-3 p-3.5 rounded-xl border border-zinc-200 dark:border-zinc-800 bg-zinc-50/60 dark:bg-zinc-950/50">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <div>
                    <p className="font-semibold text-zinc-900 dark:text-zinc-100">Initial DNS Records (Optional)</p>
                    <p className="text-[11px] text-zinc-500 dark:text-zinc-400">
                      Add starter records now, or leave empty to manage DNS Records later.
                    </p>
                  </div>
                  <Button type="button" variant="outline" size="xs" onClick={addDnsOnlyRecord}>
                    <Plus className="w-3 h-3" />
                    <span>Add Record</span>
                  </Button>
                </div>

                {dnsOnlyRecords.map((rec, idx) => {
                  const proxyAllowed = WIZARD_PROXYABLE_TYPES.has(rec.type);
                  return (
                    <div
                      key={rec.id}
                      className="p-2.5 rounded-lg border border-zinc-200 dark:border-zinc-800 bg-white dark:bg-zinc-900 space-y-2"
                    >
                      <div className="grid grid-cols-2 sm:grid-cols-5 gap-2 items-end">
                        <FormField label="Type">
                          <Select
                            compact
                            value={rec.type}
                            onChange={(e) => {
                              const nextType = e.target.value as DomainDnsRecordType;
                              setDnsOnlyRecords((prev) =>
                                prev.map((item, i) =>
                                  i === idx
                                    ? {
                                        ...item,
                                        type: nextType,
                                        proxied: WIZARD_PROXYABLE_TYPES.has(nextType) ? item.proxied : false,
                                      }
                                    : item
                                )
                              );
                            }}
                          >
                            {WIZARD_DNS_TYPES.map((t) => (
                              <option key={t} value={t}>
                                {t}
                              </option>
                            ))}
                          </Select>
                        </FormField>
                        <FormField label="Name">
                          <Input
                            compact
                            mono
                            value={rec.name}
                            onChange={(e) =>
                              setDnsOnlyRecords((prev) =>
                                prev.map((item, i) => (i === idx ? { ...item, name: e.target.value } : item))
                              )
                            }
                            placeholder="@ or www"
                          />
                        </FormField>
                        <FormField label="Content / Target" className="col-span-2">
                          <Input
                            compact
                            mono
                            value={rec.content}
                            onChange={(e) =>
                              setDnsOnlyRecords((prev) =>
                                prev.map((item, i) => (i === idx ? { ...item, content: e.target.value } : item))
                              )
                            }
                            placeholder={
                              rec.type === 'A'
                                ? '93.184.216.34'
                                : rec.type === 'TXT'
                                  ? 'v=spf1 -all'
                                  : 'target.example.com'
                            }
                          />
                        </FormField>
                        <div className="flex items-center justify-end gap-1.5">
                          <Select
                            compact
                            aria-label="Record TTL"
                            value={String(rec.ttl)}
                            onChange={(e) =>
                              setDnsOnlyRecords((prev) =>
                                prev.map((item, i) => (i === idx ? { ...item, ttl: Number(e.target.value) } : item))
                              )
                            }
                          >
                            {WIZARD_TTL_OPTIONS.map((opt) => (
                              <option key={opt.value} value={opt.value}>
                                {opt.label}
                              </option>
                            ))}
                          </Select>
                          <Button
                            type="button"
                            variant="ghost"
                            size="xs"
                            className="text-rose-600 dark:text-rose-400"
                            aria-label="Remove initial DNS record"
                            onClick={() =>
                              setDnsOnlyRecords((prev) => prev.filter((_, i) => i !== idx))
                            }
                          >
                            <Trash2 className="w-3 h-3" />
                          </Button>
                        </div>
                      </div>
                      <div className="flex flex-wrap items-center justify-between gap-2 pt-1">
                        {rec.type === 'MX' || rec.type === 'SRV' ? (
                          <label className="inline-flex items-center gap-1.5 text-[11px] text-zinc-600 dark:text-zinc-300">
                            <span>Priority:</span>
                            <Input
                              compact
                              type="number"
                              min={0}
                              max={65535}
                              value={rec.priority}
                              onChange={(e) =>
                                setDnsOnlyRecords((prev) =>
                                  prev.map((item, i) => (i === idx ? { ...item, priority: e.target.value } : item))
                                )
                              }
                              className="w-20"
                            />
                          </label>
                        ) : (
                          <span />
                        )}
                        <label className="inline-flex items-center gap-1.5 text-[11px] text-zinc-600 dark:text-zinc-300">
                          <input
                            type="checkbox"
                            disabled={!proxyAllowed}
                            checked={proxyAllowed ? rec.proxied : false}
                            onChange={(e) =>
                              setDnsOnlyRecords((prev) =>
                                prev.map((item, i) => (i === idx ? { ...item, proxied: e.target.checked } : item))
                              )
                            }
                          />
                          <span>{proxyAllowed ? 'Cloudflare Proxy' : `${rec.type} is DNS-only`}</span>
                        </label>
                      </div>
                    </div>
                  );
                })}
              </div>
            )}

            <div className="flex justify-between pt-2">
              <Button variant="ghost" size="sm" onClick={() => setStep(2)}>
                <ArrowLeft className="w-3.5 h-3.5" />
                <span>Back</span>
              </Button>
              <Button variant="primary" size="sm" loading={planning} onClick={handleReviewPlan}>
                <span>Review Proposed Changes</span>
                <ArrowRight className="w-3.5 h-3.5" />
              </Button>
            </div>
          </div>
        )}

        {step === 4 && plan && (
          <div className="space-y-4">
            <h3 className="text-sm font-semibold text-zinc-950 dark:text-zinc-50">
              4. Review Proposed DNS & Routing Changes
            </h3>

            <div className="p-3.5 rounded-xl border border-zinc-200 dark:border-zinc-800 bg-zinc-50/70 dark:bg-zinc-950/60 space-y-2">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <span className="font-mono font-semibold text-zinc-950 dark:text-zinc-50">{plan.hostname}</span>
                <span className="text-zinc-500 dark:text-zinc-400">{plan.destinationSummary}</span>
              </div>
              <ul className="space-y-2 pt-2 border-t border-zinc-200/80 dark:border-zinc-800">
                {plan.proposedChanges.map((chg) => (
                  <li key={chg.step} className="space-y-1 text-zinc-700 dark:text-zinc-300">
                    <div className="flex items-start gap-2">
                      <span className="font-mono text-[11px] font-semibold text-orange-600 dark:text-orange-400 shrink-0">
                        {chg.step}.
                      </span>
                      <span>{chg.summary}</span>
                    </div>
                    {chg.record && (
                      <div className="ml-5 inline-flex flex-wrap items-center gap-2 rounded-md border border-zinc-200 dark:border-zinc-800 bg-white dark:bg-zinc-900 px-2.5 py-1 font-mono text-[11px]">
                        <span className="font-semibold text-zinc-900 dark:text-zinc-100">{chg.record.type}</span>
                        <span>{chg.record.name}</span>
                        <span className="text-zinc-400">-&gt;</span>
                        <span>{chg.record.content}</span>
                        <span className="text-zinc-400">·</span>
                        <span>{chg.record.proxied ? 'Cloudflare Proxy' : 'DNS Only'}</span>
                        <span className="text-zinc-400">·</span>
                        <span>TTL {chg.record.ttl === 1 ? 'Auto' : `${chg.record.ttl}s`}</span>
                      </div>
                    )}
                  </li>
                ))}
              </ul>
            </div>

            {plan.warnings.length > 0 && (
              <div className="space-y-2">
                {plan.warnings.map((w, idx) => (
                  <FeedbackBanner key={idx} variant="warning" message={w} />
                ))}
              </div>
            )}

            {plan.conflicts.length > 0 && (
              <div className="p-3.5 rounded-xl border border-amber-300 dark:border-amber-800 bg-amber-50/70 dark:bg-amber-950/35 space-y-2">
                <div className="flex items-center gap-2 font-semibold text-amber-900 dark:text-amber-200">
                  <AlertTriangle className="w-4 h-4 shrink-0" />
                  <span>Existing Records / Mappings Found ({plan.conflicts.length})</span>
                </div>
                <ul className="list-disc pl-5 space-y-1 text-amber-800 dark:text-amber-300">
                  {plan.conflicts.map((c, idx) => (
                    <li key={idx}>{c.message}</li>
                  ))}
                </ul>
                {canOverwritePlanConflicts ? (
                  <label className="flex items-start gap-2 pt-2 border-t border-amber-200/80 dark:border-amber-900 cursor-pointer">
                    <input
                      type="checkbox"
                      checked={allowOverwrite}
                      onChange={(e) => setAllowOverwrite(e.target.checked)}
                      className="mt-0.5 rounded border-amber-400"
                    />
                    <span className="text-[11px] text-amber-900 dark:text-amber-200 font-medium">
                      Explicitly replace these conflicting DNS records/mappings (ClareOS will never silently overwrite without your confirmation).
                    </span>
                  </label>
                ) : (
                  <p className="pt-2 border-t border-amber-200/80 dark:border-amber-900 text-[11px] text-amber-900 dark:text-amber-200 font-medium">
                    At least one active conflict (such as a Worker Proxy rule) cannot be overwritten automatically. Go back and select a different hostname or remove the existing proxy mapping first.
                  </p>
                )}
              </div>
            )}

            <div className="flex justify-between pt-2">
              <Button variant="ghost" size="sm" onClick={() => setStep(3)}>
                <ArrowLeft className="w-3.5 h-3.5" />
                <span>Back</span>
              </Button>
              <Button
                variant="primary"
                size="sm"
                disabled={!plan.canApply || (plan.conflicts.length > 0 && (!canOverwritePlanConflicts || !allowOverwrite))}
                onClick={() => setStep(5)}
              >
                <span>Proceed to Confirmation</span>
                <ArrowRight className="w-3.5 h-3.5" />
              </Button>
            </div>
          </div>
        )}

        {step === 5 && plan && (
          <div className="space-y-4">
            <h3 className="text-sm font-semibold text-zinc-950 dark:text-zinc-50">
              5. Confirm Changes
            </h3>
            <p className="text-zinc-600 dark:text-zinc-300 leading-relaxed">
              Review once more before ClareOS applies {plan.proposedChanges.length} change(s) to{' '}
              <span className="font-mono font-semibold">{plan.zone.name}</span> on account{' '}
              <span className="font-semibold">{plan.account.accountName}</span>.
            </p>
            <label className="flex items-start gap-2.5 p-3.5 rounded-xl border border-zinc-200 dark:border-zinc-800 bg-zinc-50/70 dark:bg-zinc-950/50 cursor-pointer">
              <input
                type="checkbox"
                checked={confirmed}
                onChange={(e) => setConfirmed(e.target.checked)}
                className="mt-0.5 rounded border-zinc-400"
              />
              <span className="text-xs text-zinc-800 dark:text-zinc-200">
                I confirm applying these DNS and domain routing changes in Cloudflare.
              </span>
            </label>

            <div className="flex justify-between pt-2">
              <Button variant="ghost" size="sm" onClick={() => setStep(4)} disabled={applying}>
                <ArrowLeft className="w-3.5 h-3.5" />
                <span>Back</span>
              </Button>
              <Button
                variant="primary"
                size="sm"
                disabled={!confirmed}
                loading={applying}
                onClick={handleApplyConnection}
              >
                <ShieldCheck className="w-3.5 h-3.5" />
                <span>Apply & Verify</span>
              </Button>
            </div>
          </div>
        )}

        {step === 6 && applyResult && (
          <div className="space-y-4">
            <div className="flex items-center gap-2.5 text-emerald-700 dark:text-emerald-300">
              <CheckCircle2 className="w-5 h-5 shrink-0" />
              <h3 className="text-sm font-semibold">Domain Configuration Applied</h3>
            </div>
            <p className="text-zinc-600 dark:text-zinc-300">
              Changes for <span className="font-mono font-semibold">{applyResult.hostname}</span> were saved to Cloudflare.
            </p>

            {applyResult.verification && (
              <div className="rounded-xl border border-zinc-200 dark:border-zinc-800 divide-y divide-zinc-100 dark:divide-zinc-800">
                {applyResult.verification.checks.map((chk) => (
                  <div key={chk.key} className="px-3.5 py-2.5 flex items-center justify-between gap-3">
                    <div className="min-w-0">
                      <p className="font-medium text-zinc-900 dark:text-zinc-100">{chk.label}</p>
                      <p className="text-[11px] text-zinc-500 dark:text-zinc-400">{chk.summary}</p>
                    </div>
                    <StatusIndicator status={chk.status === 'unavailable' ? 'Unavailable' : chk.status} compact />
                  </div>
                ))}
              </div>
            )}

            <div className="flex justify-end pt-2">
              <Button variant="primary" size="sm" onClick={onClose}>
                Done
              </Button>
            </div>
          </div>
        )}
      </div>
    </ModalDialog>
  );
}

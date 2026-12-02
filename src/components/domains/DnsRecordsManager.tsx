import { useMemo, useState } from 'react';
import {
  AlertTriangle,
  ChevronDown,
  ChevronRight,
  Cloud,
  CloudOff,
  Download,
  Pencil,
  Plus,
  Search,
  Shield,
  Trash2,
  Upload,
} from 'lucide-react';
import { ApiError, apiFetch } from '../../lib/api';
import type { DnsRecordItem, DomainDnsRecordType } from '../../types/api';
import { Button } from '../ui/Button';
import { Card } from '../ui/Card';
import { ConfirmDialog } from '../ui/ConfirmDialog';
import { EmptyState } from '../ui/EmptyState';
import { FeedbackBanner } from '../ui/FeedbackBanner';
import { FormField, Input, Select, Switch, Textarea } from '../ui/FormControls';
import { ModalDialog } from '../ui/ModalDialog';
import { useToast } from '../ui/ToastProvider';

const DNS_RECORD_TYPES: DomainDnsRecordType[] = ['A', 'AAAA', 'CNAME', 'MX', 'TXT', 'NS', 'SRV', 'CAA'];
const PROXYABLE_TYPES = new Set<DomainDnsRecordType>(['A', 'AAAA', 'CNAME']);
const TTL_OPTIONS = [
  { value: 1, label: 'Automatic' },
  { value: 60, label: '1 minute (60s)' },
  { value: 300, label: '5 minutes (300s)' },
  { value: 1800, label: '30 minutes (1800s)' },
  { value: 3600, label: '1 hour (3600s)' },
  { value: 86400, label: '1 day (86400s)' },
];

interface DnsRecordsManagerProps {
  accountId: string;
  zoneId: string;
  zoneName: string;
  records: DnsRecordItem[];
  recordsAvailable: boolean;
  recordsError: string | null;
  canWrite: boolean;
  canDelete: boolean;
  onRefresh: () => Promise<void>;
}

interface RecordFormState {
  type: DomainDnsRecordType;
  name: string;
  content: string;
  ttl: number;
  proxied: boolean;
  priority: string;
  weight: string;
  port: string;
  target: string;
  flags: string;
  tag: string;
  value: string;
  comment: string;
}

const INITIAL_FORM: RecordFormState = {
  type: 'A',
  name: '',
  content: '',
  ttl: 1,
  proxied: true,
  priority: '10',
  weight: '5',
  port: '443',
  target: '',
  flags: '0',
  tag: 'issue',
  value: 'letsencrypt.org',
  comment: '',
};

export function DnsRecordsManager({
  accountId,
  zoneId,
  zoneName,
  records,
  recordsAvailable,
  recordsError,
  canWrite,
  canDelete,
  onRefresh,
}: DnsRecordsManagerProps) {
  const toast = useToast();
  const [searchQuery, setSearchQuery] = useState('');
  const [typeFilter, setTypeFilter] = useState<string>('ALL');
  const [proxyFilter, setProxyFilter] = useState<'all' | 'proxied' | 'dns_only'>('all');

  const [modalOpen, setModalOpen] = useState(false);
  const [editingRecord, setEditingRecord] = useState<DnsRecordItem | null>(null);
  const [form, setForm] = useState<RecordFormState>(INITIAL_FORM);
  const [saving, setSaving] = useState(false);
  const [formError, setFormError] = useState<string | null>(null);
  const [conflictList, setConflictList] = useState<Array<{ message: string; conflictingRecordId?: string }>>([]);

  const [deleteTarget, setDeleteTarget] = useState<DnsRecordItem | null>(null);
  const [deleting, setDeleting] = useState(false);
  const [togglingProxyId, setTogglingProxyId] = useState<string | null>(null);

  const [showBindTools, setShowBindTools] = useState(false);
  const [bindExportText, setBindExportText] = useState<string | null>(null);
  const [bindImportText, setBindImportText] = useState('');
  const [bindProxied, setBindProxied] = useState(false);
  const [bindBusy, setBindBusy] = useState(false);

  const filteredRecords = useMemo(() => {
    const q = searchQuery.trim().toLowerCase();
    return records.filter((rec) => {
      if (typeFilter !== 'ALL' && rec.type.toUpperCase() !== typeFilter) return false;
      if (proxyFilter === 'proxied' && !rec.proxied) return false;
      if (proxyFilter === 'dns_only' && rec.proxied) return false;
      if (!q) return true;
      return (
        rec.name.toLowerCase().includes(q) ||
        rec.content.toLowerCase().includes(q) ||
        rec.type.toLowerCase().includes(q) ||
        (rec.comment || '').toLowerCase().includes(q)
      );
    });
  }, [records, searchQuery, typeFilter, proxyFilter]);

  const openCreateModal = () => {
    setEditingRecord(null);
    setForm({ ...INITIAL_FORM, name: zoneName });
    setFormError(null);
    setConflictList([]);
    setModalOpen(true);
  };

  const openEditModal = (rec: DnsRecordItem) => {
    const type = (rec.type?.toUpperCase() || 'A') as DomainDnsRecordType;
    setEditingRecord(rec);
    setForm({
      type,
      name: rec.name,
      content: rec.content || '',
      ttl: rec.ttl ?? 1,
      proxied: PROXYABLE_TYPES.has(type) ? Boolean(rec.proxied) : false,
      priority: String(rec.data?.priority ?? rec.priority ?? 10),
      weight: String(rec.data?.weight ?? 5),
      port: String(rec.data?.port ?? 443),
      target: rec.data?.target || '',
      flags: String(rec.data?.flags ?? 0),
      tag: rec.data?.tag || 'issue',
      value: rec.data?.value || '',
      comment: rec.comment || '',
    });
    setFormError(null);
    setConflictList([]);
    setModalOpen(true);
  };

  const handleTypeChange = (nextType: DomainDnsRecordType) => {
    const proxyAllowed = PROXYABLE_TYPES.has(nextType);
    setForm((prev) => ({
      ...prev,
      type: nextType,
      proxied: proxyAllowed ? prev.proxied : false,
    }));
  };

  const buildPayload = () => {
    const payload: Record<string, unknown> = {
      type: form.type,
      name: form.name.trim(),
      ttl: Number(form.ttl) || 1,
      proxied: PROXYABLE_TYPES.has(form.type) ? form.proxied : false,
      comment: form.comment.trim() || undefined,
    };

    if (form.type === 'MX') {
      payload.content = form.content.trim();
      payload.priority = Number(form.priority);
    } else if (form.type === 'SRV') {
      payload.priority = Number(form.priority);
      payload.weight = Number(form.weight);
      payload.port = Number(form.port);
      payload.target = form.target.trim();
      payload.content = `${form.priority} ${form.weight} ${form.port} ${form.target.trim()}`;
    } else if (form.type === 'CAA') {
      payload.flags = Number(form.flags);
      payload.tag = form.tag.trim();
      payload.value = form.value.trim();
      payload.content = `${form.flags} ${form.tag} "${form.value.trim()}"`;
    } else {
      payload.content = form.content.trim();
    }
    return payload;
  };

  const handleSaveRecord = async (e: React.FormEvent) => {
    e.preventDefault();
    setSaving(true);
    setFormError(null);
    setConflictList([]);

    try {
      const payload = buildPayload();
      const endpoint = editingRecord
        ? `/api/dns/${accountId}/zones/${zoneId}/records/${editingRecord.id}`
        : `/api/dns/${accountId}/zones/${zoneId}/records`;

      await apiFetch(endpoint, {
        method: editingRecord ? 'PUT' : 'POST',
        body: JSON.stringify(payload),
      });

      toast.success(
        editingRecord
          ? `Updated ${form.type} record for ${form.name.trim()}`
          : `Created ${form.type} record for ${form.name.trim()}`
      );
      setModalOpen(false);
      await onRefresh();
    } catch (err) {
      const msg = err instanceof Error ? err.message : 'Failed to save DNS record';
      setFormError(msg);
      if (err instanceof ApiError && err.status === 409 && err.data && typeof err.data === 'object') {
        const data = err.data as { conflicts?: Array<{ message: string; conflictingRecordId?: string }> };
        if (Array.isArray(data.conflicts) && data.conflicts.length > 0) {
          setConflictList(data.conflicts);
        } else {
          setConflictList([{ message: msg }]);
        }
      } else if (msg.toLowerCase().includes('already exists') || msg.toLowerCase().includes('cname')) {
        setConflictList([{ message: msg }]);
      }
    } finally {
      setSaving(false);
    }
  };

  const handleToggleProxy = async (rec: DnsRecordItem) => {
    const type = (rec.type?.toUpperCase() || 'A') as DomainDnsRecordType;
    if (!PROXYABLE_TYPES.has(type) || !canWrite) return;
    setTogglingProxyId(rec.id);
    try {
      await apiFetch(`/api/dns/${accountId}/zones/${zoneId}/records/${rec.id}`, {
        method: 'PUT',
        body: JSON.stringify({
          type,
          name: rec.name,
          content: rec.content,
          ttl: rec.ttl ?? 1,
          proxied: !rec.proxied,
          comment: rec.comment || undefined,
        }),
      });
      toast.success(`${!rec.proxied ? 'Enabled' : 'Disabled'} Cloudflare Proxy for ${rec.name}.`);
      await onRefresh();
    } catch (err) {
      toast.error(err instanceof Error ? err.message : 'Failed to toggle Cloudflare Proxy');
    } finally {
      setTogglingProxyId(null);
    }
  };

  const handleConfirmDelete = async () => {
    if (!deleteTarget) return;
    setDeleting(true);
    try {
      await apiFetch(`/api/dns/${accountId}/zones/${zoneId}/records/${deleteTarget.id}`, {
        method: 'DELETE',
        body: JSON.stringify({ confirm: true }),
      });
      toast.success(`Deleted ${deleteTarget.type} record (${deleteTarget.name}).`);
      setDeleteTarget(null);
      await onRefresh();
    } catch (err) {
      toast.error(err instanceof Error ? err.message : 'Failed to delete DNS record');
    } finally {
      setDeleting(false);
    }
  };

  const handleExportBind = async () => {
    setBindBusy(true);
    try {
      const res = await apiFetch<{ bindContent: string }>(`/api/dns/${accountId}/zones/${zoneId}/export`);
      setBindExportText(res.bindContent);
      toast.success('Exported BIND zone file.');
    } catch (err) {
      toast.error(err instanceof Error ? err.message : 'BIND export failed');
    } finally {
      setBindBusy(false);
    }
  };

  const handleImportBind = async () => {
    if (!bindImportText.trim()) return;
    setBindBusy(true);
    try {
      await apiFetch(`/api/dns/${accountId}/zones/${zoneId}/import`, {
        method: 'POST',
        body: JSON.stringify({ bindContent: bindImportText, proxied: bindProxied }),
      });
      toast.success('Imported BIND DNS records into Cloudflare.');
      setBindImportText('');
      await onRefresh();
    } catch (err) {
      toast.error(err instanceof Error ? err.message : 'BIND import failed');
    } finally {
      setBindBusy(false);
    }
  };

  const proxyAllowedForForm = PROXYABLE_TYPES.has(form.type);

  return (
    <div className="space-y-4">
      {!recordsAvailable && recordsError && (
        <FeedbackBanner variant="warning" message={recordsError} />
      )}

      <div className="flex flex-wrap items-center justify-between gap-3">
        <div className="flex flex-wrap items-center gap-2 flex-1 min-w-[240px]">
          <div className="relative flex-1 min-w-[180px] max-w-xs">
            <Search className="w-3.5 h-3.5 text-zinc-400 absolute left-3 top-1/2 -translate-y-1/2 pointer-events-none" />
            <Input
              compact
              value={searchQuery}
              onChange={(e) => setSearchQuery(e.target.value)}
              placeholder="Search name, value, or comment..."
              aria-label="Search DNS records"
              className="pl-8"
            />
          </div>
          <Select
            compact
            aria-label="Filter by DNS record type"
            value={typeFilter}
            onChange={(e) => setTypeFilter(e.target.value)}
            className="w-auto"
          >
            <option value="ALL">All Types ({records.length})</option>
            {DNS_RECORD_TYPES.map((t) => (
              <option key={t} value={t}>
                {t}
              </option>
            ))}
          </Select>
          <Select
            compact
            aria-label="Filter by proxy status"
            value={proxyFilter}
            onChange={(e) => setProxyFilter(e.target.value as 'all' | 'proxied' | 'dns_only')}
            className="w-auto"
          >
            <option value="all">All Routing</option>
            <option value="proxied">Cloudflare Proxied</option>
            <option value="dns_only">DNS Only</option>
          </Select>
        </div>

        {canWrite && (
          <Button variant="primary" size="sm" onClick={openCreateModal}>
            <Plus className="w-3.5 h-3.5" />
            <span>Add DNS Record</span>
          </Button>
        )}
      </div>

      <Card padding="none" className="overflow-hidden">
        {filteredRecords.length === 0 ? (
          <EmptyState
            icon={Shield}
            title={records.length === 0 ? 'No DNS records found' : 'No matching DNS records'}
            description={
              records.length === 0
                ? 'Add A, AAAA, CNAME, MX, TXT, NS, SRV, or CAA records for this domain.'
                : 'Clear your search query or filters to view all DNS records.'
            }
            action={
              canWrite && records.length === 0 ? (
                <Button variant="primary" size="sm" onClick={openCreateModal}>
                  <Plus className="w-3.5 h-3.5" />
                  <span>Add First DNS Record</span>
                </Button>
              ) : undefined
            }
          />
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left border-collapse text-xs">
              <thead>
                <tr className="border-b border-zinc-200 dark:border-zinc-800 bg-zinc-50/80 dark:bg-zinc-950/60 text-zinc-500 dark:text-zinc-400">
                  <th className="py-2.5 px-3 font-medium">Type</th>
                  <th className="py-2.5 px-3 font-medium">Name</th>
                  <th className="py-2.5 px-3 font-medium">Target / Content</th>
                  <th className="py-2.5 px-3 font-medium">TTL</th>
                  <th className="py-2.5 px-3 font-medium">Cloudflare Proxy</th>
                  {(canWrite || canDelete) && <th className="py-2.5 px-3 font-medium text-right">Actions</th>}
                </tr>
              </thead>
              <tbody className="divide-y divide-zinc-100 dark:divide-zinc-800/80">
                {filteredRecords.map((rec) => {
                  const proxyEligible = PROXYABLE_TYPES.has(rec.type?.toUpperCase() as DomainDnsRecordType);
                  const displayContent =
                    rec.type === 'SRV' && rec.data
                      ? `prio ${rec.data.priority ?? rec.priority ?? 0} · weight ${rec.data.weight ?? 0} · port ${rec.data.port ?? 0} -> ${rec.data.target || rec.content}`
                      : rec.type === 'CAA' && rec.data
                        ? `${rec.data.flags ?? 0} ${rec.data.tag || ''} "${rec.data.value || ''}"`
                        : rec.type === 'MX' && rec.priority !== undefined
                          ? `[${rec.priority}] ${rec.content}`
                          : rec.content;

                  return (
                    <tr key={rec.id} className="hover:bg-zinc-50/90 dark:hover:bg-zinc-800/40 transition-colors">
                      <td className="py-2.5 px-3 font-mono font-semibold text-zinc-900 dark:text-zinc-100">
                        {rec.type}
                      </td>
                      <td className="py-2.5 px-3 font-mono text-zinc-800 dark:text-zinc-200 max-w-[220px] truncate" title={rec.name}>
                        {rec.name}
                      </td>
                      <td className="py-2.5 px-3 font-mono text-zinc-600 dark:text-zinc-300 max-w-[300px] truncate" title={displayContent}>
                        {displayContent}
                      </td>
                      <td className="py-2.5 px-3 font-mono tabular-nums text-zinc-500 dark:text-zinc-400">
                        {!rec.ttl || rec.ttl === 1 ? 'Auto' : `${rec.ttl}s`}
                      </td>
                      <td className="py-2.5 px-3">
                        {proxyEligible ? (
                          canWrite ? (
                            <button
                              type="button"
                              disabled={togglingProxyId === rec.id}
                              onClick={() => handleToggleProxy(rec)}
                              title={rec.proxied ? 'Click to switch to DNS only' : 'Click to enable Cloudflare Proxy'}
                              className={`inline-flex items-center gap-1.5 rounded-md px-2 py-0.5 transition-colors disabled:opacity-50 ${
                                rec.proxied
                                  ? 'text-orange-700 dark:text-orange-300 bg-orange-50 dark:bg-orange-950/35 hover:bg-orange-100 dark:hover:bg-orange-950/60 font-medium'
                                  : 'text-zinc-600 dark:text-zinc-400 bg-zinc-100/80 dark:bg-zinc-900 hover:bg-zinc-200/70 dark:hover:bg-zinc-800'
                              }`}
                            >
                              {rec.proxied ? <Cloud className="w-3.5 h-3.5" /> : <CloudOff className="w-3.5 h-3.5" />}
                              <span>{togglingProxyId === rec.id ? 'Updating…' : rec.proxied ? 'Proxied' : 'DNS only'}</span>
                            </button>
                          ) : rec.proxied ? (
                            <span className="inline-flex items-center gap-1.5 text-orange-600 dark:text-orange-400 font-medium">
                              <Cloud className="w-3.5 h-3.5" />
                              <span>Proxied</span>
                            </span>
                          ) : (
                            <span className="inline-flex items-center gap-1.5 text-zinc-500 dark:text-zinc-400">
                              <CloudOff className="w-3.5 h-3.5" />
                              <span>DNS only</span>
                            </span>
                          )
                        ) : (
                          <span className="text-zinc-400 dark:text-zinc-500">Not supported</span>
                        )}
                      </td>
                      {(canWrite || canDelete) && (
                        <td className="py-2.5 px-3 text-right whitespace-nowrap">
                          <div className="inline-flex items-center gap-1">
                            {canWrite && (
                              <Button
                                variant="ghost"
                                size="xs"
                                onClick={() => openEditModal(rec)}
                                aria-label={`Edit ${rec.type} record ${rec.name}`}
                              >
                                <Pencil className="w-3 h-3" />
                              </Button>
                            )}
                            {canDelete && (
                              <Button
                                variant="ghost"
                                size="xs"
                                onClick={() => setDeleteTarget(rec)}
                                aria-label={`Delete ${rec.type} record ${rec.name}`}
                                className="text-rose-600 dark:text-rose-400 hover:bg-rose-50 dark:hover:bg-rose-950/30"
                              >
                                <Trash2 className="w-3 h-3" />
                              </Button>
                            )}
                          </div>
                        </td>
                      )}
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        )}
      </Card>

      {/* Progressive Disclosure for Advanced BIND Tools */}
      <div className="rounded-xl border border-zinc-200/80 dark:border-zinc-800 bg-zinc-50/50 dark:bg-zinc-950/40">
        <button
          type="button"
          onClick={() => setShowBindTools((v) => !v)}
          className="w-full px-4 py-2.5 flex items-center justify-between text-xs font-medium text-zinc-700 dark:text-zinc-300 hover:text-zinc-950 dark:hover:text-zinc-50"
        >
          <span>Advanced: BIND Zone File Export & Import</span>
          {showBindTools ? <ChevronDown className="w-4 h-4" /> : <ChevronRight className="w-4 h-4" />}
        </button>
        {showBindTools && (
          <div className="px-4 pb-4 pt-2 border-t border-zinc-200/70 dark:border-zinc-800 space-y-4 text-xs">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <p className="text-zinc-500 dark:text-zinc-400">
                Export standard BIND zone syntax for backups, or import records from another DNS provider.
              </p>
              <Button variant="outline" size="xs" onClick={handleExportBind} loading={bindBusy}>
                <Download className="w-3 h-3" />
                <span>Export BIND File</span>
              </Button>
            </div>
            {bindExportText !== null && (
              <Textarea mono readOnly rows={5} value={bindExportText} aria-label="Exported BIND zone content" />
            )}
            {canWrite && (
              <div className="space-y-2.5 pt-2 border-t border-zinc-200/60 dark:border-zinc-800/80">
                <FormField label="Import BIND Zone Content" hint="Existing records with matching definitions may be skipped or rejected by Cloudflare.">
                  <Textarea
                    mono
                    rows={4}
                    value={bindImportText}
                    onChange={(e) => setBindImportText(e.target.value)}
                    placeholder="@ 300 IN A 93.184.216.34"
                  />
                </FormField>
                <div className="flex flex-wrap items-center justify-between gap-3">
                  <Switch
                    checked={bindProxied}
                    onChange={setBindProxied}
                    label="Proxy imported eligible records through Cloudflare"
                  />
                  <Button
                    variant="secondary"
                    size="xs"
                    disabled={!bindImportText.trim() || bindBusy}
                    loading={bindBusy}
                    onClick={handleImportBind}
                  >
                    <Upload className="w-3 h-3" />
                    <span>Import BIND Records</span>
                  </Button>
                </div>
              </div>
            )}
          </div>
        )}
      </div>

      {/* Add / Edit Record Modal */}
      <ModalDialog
        open={modalOpen}
        onClose={() => !saving && setModalOpen(false)}
        title={editingRecord ? `Edit ${form.type} Record` : 'Add DNS Record'}
        subtitle={`Zone: ${zoneName}`}
        maxWidthClass="max-w-lg"
      >
        <form id="dns-record-form" onSubmit={handleSaveRecord} className="space-y-4">
          {formError && <FeedbackBanner variant="error" message={formError} />}
          {conflictList.length > 0 && (
            <div className="p-3 rounded-lg border border-amber-200 dark:border-amber-900/70 bg-amber-50/70 dark:bg-amber-950/30 text-xs text-amber-800 dark:text-amber-200 flex items-start gap-2">
              <AlertTriangle className="w-4 h-4 shrink-0 mt-0.5" />
              <div className="space-y-1">
                <p className="font-medium">Conflict detected — existing records were not overwritten.</p>
                <ul className="list-disc pl-4 space-y-0.5 opacity-90">
                  {conflictList.map((c, idx) => (
                    <li key={idx}>{c.message}</li>
                  ))}
                </ul>
                <p className="opacity-85">Edit or remove the conflicting record before retrying.</p>
              </div>
            </div>
          )}

          <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
            <FormField label="Record Type" required>
              <Select
                value={form.type}
                onChange={(e) => handleTypeChange(e.target.value as DomainDnsRecordType)}
                disabled={Boolean(editingRecord)}
              >
                {DNS_RECORD_TYPES.map((t) => (
                  <option key={t} value={t}>
                    {t}
                  </option>
                ))}
              </Select>
            </FormField>

            <FormField label="TTL" hint="Automatic lets Cloudflare manage cache duration.">
              <Select
                value={String(form.ttl)}
                onChange={(e) => setForm((p) => ({ ...p, ttl: Number(e.target.value) }))}
              >
                {TTL_OPTIONS.map((opt) => (
                  <option key={opt.value} value={opt.value}>
                    {opt.label}
                  </option>
                ))}
              </Select>
            </FormField>
          </div>

          <FormField
            label="Record Name"
            required
            hint={`Use @ for root (${zoneName}) or enter a subdomain like "www" or "api".`}
          >
            <Input
              mono
              required
              value={form.name}
              onChange={(e) => setForm((p) => ({ ...p, name: e.target.value }))}
              placeholder={`app.${zoneName}`}
            />
          </FormField>

          {form.type === 'SRV' ? (
            <div className="grid grid-cols-2 gap-3">
              <FormField label="Priority" required>
                <Input
                  type="number"
                  min={0}
                  max={65535}
                  required
                  value={form.priority}
                  onChange={(e) => setForm((p) => ({ ...p, priority: e.target.value }))}
                />
              </FormField>
              <FormField label="Weight" required>
                <Input
                  type="number"
                  min={0}
                  max={65535}
                  required
                  value={form.weight}
                  onChange={(e) => setForm((p) => ({ ...p, weight: e.target.value }))}
                />
              </FormField>
              <FormField label="Port" required>
                <Input
                  type="number"
                  min={1}
                  max={65535}
                  required
                  value={form.port}
                  onChange={(e) => setForm((p) => ({ ...p, port: e.target.value }))}
                />
              </FormField>
              <FormField label="Target Hostname" required>
                <Input
                  mono
                  required
                  value={form.target}
                  onChange={(e) => setForm((p) => ({ ...p, target: e.target.value }))}
                  placeholder="sip.example.com"
                />
              </FormField>
            </div>
          ) : form.type === 'CAA' ? (
            <div className="grid grid-cols-1 sm:grid-cols-3 gap-3">
              <FormField label="Flags" required>
                <Input
                  type="number"
                  min={0}
                  max={255}
                  required
                  value={form.flags}
                  onChange={(e) => setForm((p) => ({ ...p, flags: e.target.value }))}
                />
              </FormField>
              <FormField label="Tag" required>
                <Select value={form.tag} onChange={(e) => setForm((p) => ({ ...p, tag: e.target.value }))}>
                  <option value="issue">issue</option>
                  <option value="issuewild">issuewild</option>
                  <option value="iodef">iodef</option>
                  <option value="contactemail">contactemail</option>
                  <option value="contactphone">contactphone</option>
                </Select>
              </FormField>
              <FormField label="CA Domain / Value" required>
                <Input
                  mono
                  required
                  value={form.value}
                  onChange={(e) => setForm((p) => ({ ...p, value: e.target.value }))}
                  placeholder="letsencrypt.org"
                />
              </FormField>
            </div>
          ) : (
            <div className="grid grid-cols-1 sm:grid-cols-3 gap-3">
              <FormField
                className={form.type === 'MX' ? 'sm:col-span-2' : 'sm:col-span-3'}
                label={
                  form.type === 'A'
                    ? 'Public IPv4 Address'
                    : form.type === 'AAAA'
                      ? 'Public IPv6 Address'
                      : form.type === 'MX'
                        ? 'Mail Server Hostname'
                        : 'Value / Target'
                }
                required
              >
                <Input
                  mono
                  required
                  value={form.content}
                  onChange={(e) => setForm((p) => ({ ...p, content: e.target.value }))}
                  placeholder={
                    form.type === 'A'
                      ? '93.184.216.34'
                      : form.type === 'AAAA'
                        ? '2606:2800:220:1:248:1893:25c8:1946'
                        : form.type === 'TXT'
                          ? 'v=spf1 include:_spf.mx.cloudflare.net ~all'
                          : 'target.example.com'
                  }
                />
              </FormField>

              {(form.type === 'A' && form.content.trim() === '192.0.2.1') ||
              (form.type === 'AAAA' && form.content.trim().toLowerCase() === '100::') ? (
                <div className="sm:col-span-3">
                  <FeedbackBanner
                    variant="warning"
                    message="Placeholder IPs (192.0.2.1 / 100::) cannot be saved as real DNS destinations. Use a real public IP or connect an app directly via Custom Domain."
                  />
                </div>
              ) : null}

              {form.type === 'MX' && (
                <FormField label="Priority" required>
                  <Input
                    type="number"
                    min={0}
                    max={65535}
                    required
                    value={form.priority}
                    onChange={(e) => setForm((p) => ({ ...p, priority: e.target.value }))}
                  />
                </FormField>
              )}
            </div>
          )}

          <div className="p-3 rounded-lg border border-zinc-200 dark:border-zinc-800 bg-zinc-50/70 dark:bg-zinc-950/60">
            <Switch
              checked={proxyAllowedForForm ? form.proxied : false}
              onChange={(checked) => setForm((p) => ({ ...p, proxied: checked }))}
              disabled={!proxyAllowedForForm}
              label="Proxy traffic through Cloudflare"
              description={
                proxyAllowedForForm
                  ? 'Hides your origin server behind Cloudflare CDN, DDoS protection, and Universal SSL.'
                  : `${form.type} records are DNS-only — Cloudflare does not proxy this record type.`
              }
            />
          </div>

          <FormField label="Comment (Optional)">
            <Input
              value={form.comment}
              onChange={(e) => setForm((p) => ({ ...p, comment: e.target.value }))}
              placeholder="Managed via ClareOS"
            />
          </FormField>
        </form>
        <div className="mt-5 flex justify-end gap-2">
          <Button variant="ghost" size="sm" onClick={() => setModalOpen(false)} disabled={saving}>
            Cancel
          </Button>
          <Button type="submit" form="dns-record-form" variant="primary" size="sm" loading={saving}>
            {editingRecord ? 'Save Changes' : 'Create Record'}
          </Button>
        </div>
      </ModalDialog>

      <ConfirmDialog
        open={deleteTarget !== null}
        onClose={() => !deleting && setDeleteTarget(null)}
        onConfirm={handleConfirmDelete}
        busy={deleting}
        variant="danger"
        title="Delete DNS Record"
        message="Deleting this DNS record removes it immediately from Cloudflare DNS. Traffic relying on this hostname may stop resolving."
        detail={deleteTarget ? `${deleteTarget.type} ${deleteTarget.name} -> ${deleteTarget.content}` : undefined}
        confirmLabel="Delete DNS Record"
      />
    </div>
  );
}

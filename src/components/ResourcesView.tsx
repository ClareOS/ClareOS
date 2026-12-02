import React, { useCallback, useEffect, useId, useState } from 'react';
import {
  Box,
  Copy,
  Database,
  Globe,
  HardDrive,
  Layers,
  Link2,
  Plus,
  RefreshCw,
  Server,
  Table2,
  Trash2,
} from 'lucide-react';
import { apiFetch, formatDateTime } from '../lib/api';
import type {
  AccountResourceSummary,
  CloudflareAccount,
  PermissionKey,
  Role,
  WorkerProject,
} from '../types/api';
import { DocHelpButton } from './DocsView';
import { D1ConsolePanel } from './resources/D1ConsolePanel';
import { DomainsAndZonesPanel } from './resources/DomainsAndZonesPanel';
import { KvBrowserPanel } from './resources/KvBrowserPanel';
import { R2BrowserPanel } from './resources/R2BrowserPanel';
import { Button } from './ui/Button';
import { Card, MetricCard } from './ui/Card';
import { CHART_COLORS, ChartCard, DonutChart } from './ui/Charts';
import { ConfirmDialog } from './ui/ConfirmDialog';
import { EmptyState } from './ui/EmptyState';
import { FeedbackBanner } from './ui/FeedbackBanner';
import { FormField, Input, Select } from './ui/FormControls';
import { ModalDialog } from './ui/ModalDialog';
import { PageHeader } from './ui/PageHeader';
import { TableSkeleton } from './ui/Skeleton';
import { Tabs, type TabOption } from './ui/Tabs';
import { useToast } from './ui/ToastProvider';

interface ResourcesViewProps {
  accounts: CloudflareAccount[];
  projects: WorkerProject[];
  userRole: Role;
  userPermissions?: PermissionKey[];
  onRefresh: () => Promise<void>;
  onOpenDoc?: (docPath: string, anchor?: string | null) => void;
  onOpenDomainsWorkspace?: () => void;
}

type ResourceTab = 'd1' | 'r2' | 'kv' | 'queues' | 'durable_objects' | 'domains';

interface BindTargetState {
  bindingType: 'd1' | 'r2_bucket' | 'kv_namespace' | 'queue';
  resourceId: string;
  resourceName: string;
  defaultBindingName: string;
}

type ResourceDeleteConfirm =
  | { kind: 'resource'; type: 'd1' | 'r2' | 'kv' | 'queues'; identifier: string; displayLabel: string }
  | { kind: 'kv-key'; keyName: string }
  | { kind: 'r2-object'; key: string };

export function ResourcesView({
  accounts,
  projects,
  userRole,
  userPermissions,
  onRefresh,
  onOpenDoc,
  onOpenDomainsWorkspace,
}: ResourcesViewProps) {
  const toast = useToast();
  const baseId = useId();
  const connectedAccounts = accounts.filter((a) => a.status === 'connected');
  const [selectedAccountId, setSelectedAccountId] = useState(
    connectedAccounts.find((a) => a.isDefault)?.id || connectedAccounts[0]?.id || ''
  );
  const [activeTab, setActiveTab] = useState<ResourceTab>('d1');
  const [resources, setResources] = useState<AccountResourceSummary | null>(null);
  const [loading, setLoading] = useState(false);
  const [feedback, setFeedback] = useState<{ type: 'success' | 'error'; message: string } | null>(null);

  // Create modal state
  const [createOpen, setCreateOpen] = useState(false);
  const [newName, setNewName] = useState('');
  const [newHint, setNewHint] = useState('');
  const [creating, setCreating] = useState(false);

  // Bind-to-project modal state
  const [bindTarget, setBindTarget] = useState<BindTargetState | null>(null);
  const [bindProjectId, setBindProjectId] = useState(projects[0]?.id || '');
  const [bindEnv, setBindEnv] = useState('production');
  const [bindVarName, setBindVarName] = useState('');
  const [bindingBusy, setBindingBusy] = useState(false);

  // Delete confirmation state
  const [deleteConfirm, setDeleteConfirm] = useState<ResourceDeleteConfirm | null>(null);
  const [deleteBusy, setDeleteBusy] = useState(false);

  // D1 SQL Console State
  const [activeD1, setActiveD1] = useState<{ uuid: string; name: string } | null>(null);
  const [d1Tables, setD1Tables] = useState<Array<{ name: string; type: string; sql?: string }>>([]);
  const [d1Sql, setD1Sql] = useState("SELECT name, type FROM sqlite_master WHERE type='table' ORDER BY name;");
  const [d1QueryLoading, setD1QueryLoading] = useState(false);
  const [d1Results, setD1Results] = useState<
    Array<{ results: Array<Record<string, unknown>>; meta?: Record<string, unknown> }> | null
  >(null);
  const [aiSqlPrompt, setAiSqlPrompt] = useState('');
  const [aiSqlLoading, setAiSqlLoading] = useState(false);

  // KV Data Browser State
  const [activeKv, setActiveKv] = useState<{ id: string; title: string } | null>(null);
  const [kvPrefix, setKvPrefix] = useState('');
  const [kvKeys, setKvKeys] = useState<Array<{ name: string; expiration?: number }>>([]);
  const [kvSelectedKey, setKvSelectedKey] = useState('');
  const [kvValueText, setKvValueText] = useState('');
  const [kvTtl, setKvTtl] = useState('');
  const [kvBusy, setKvBusy] = useState(false);

  // R2 Object Browser State
  const [activeR2, setActiveR2] = useState<{ name: string } | null>(null);
  const [r2Prefix, setR2Prefix] = useState('');
  const [r2Objects, setR2Objects] = useState<Array<{ key: string; size: number; uploaded?: string }>>([]);
  const [r2Busy, setR2Busy] = useState(false);
  const [r2InlineKey, setR2InlineKey] = useState('');
  const [r2InlineContent, setR2InlineContent] = useState('');

  // Zone Worker Routes inspection
  const [selectedZoneId, setSelectedZoneId] = useState('');
  const [zoneRoutes, setZoneRoutes] = useState<Array<{ id: string; pattern: string; script?: string }>>([]);
  const [routesLoading, setRoutesLoading] = useState(false);

  const canWrite = userPermissions
    ? userPermissions.includes('resources.write')
    : userRole !== 'viewer' && userRole !== 'operator';
  const isAdmin = userPermissions
    ? userPermissions.includes('resources.destructive') || userRole === 'org_admin' || userRole === 'super_admin'
    : userRole === 'org_admin' || userRole === 'super_admin';
  const canUseAi = userPermissions ? userPermissions.includes('ai.use') : userRole !== 'viewer';

  useEffect(() => {
    if (!selectedAccountId && connectedAccounts.length > 0) {
      setSelectedAccountId(connectedAccounts.find((a) => a.isDefault)?.id || connectedAccounts[0].id);
    }
  }, [connectedAccounts, selectedAccountId]);

  useEffect(() => {
    if (!bindProjectId && projects.length > 0) {
      setBindProjectId(projects[0].id);
    }
  }, [projects, bindProjectId]);

  const loadResources = useCallback(async () => {
    if (!selectedAccountId) {
      setResources(null);
      return;
    }
    setLoading(true);
    try {
      const res = await apiFetch<AccountResourceSummary>(
        `/api/resources?accountId=${encodeURIComponent(selectedAccountId)}`
      );
      setResources(res);
      setActiveD1(null);
      setActiveKv(null);
      setActiveR2(null);
      setZoneRoutes([]);
      if (res.zones && res.zones.length > 0) {
        setSelectedZoneId(res.zones[0].id);
      } else {
        setSelectedZoneId('');
      }
    } catch (err) {
      setFeedback({ type: 'error', message: err instanceof Error ? err.message : 'Failed to load account resources' });
    } finally {
      setLoading(false);
    }
  }, [selectedAccountId]);

  useEffect(() => {
    loadResources();
  }, [loadResources]);

  const handleCreateResource = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!selectedAccountId || !newName.trim()) return;
    setCreating(true);
    setFeedback(null);
    try {
      if (activeTab === 'd1') {
        await apiFetch(`/api/resources/${selectedAccountId}/d1`, {
          method: 'POST',
          body: JSON.stringify({ name: newName.trim(), primaryLocationHint: newHint.trim() || undefined }),
        });
      } else if (activeTab === 'r2') {
        await apiFetch(`/api/resources/${selectedAccountId}/r2`, {
          method: 'POST',
          body: JSON.stringify({ name: newName.trim().toLowerCase(), locationHint: newHint.trim() || undefined }),
        });
      } else if (activeTab === 'kv') {
        await apiFetch(`/api/resources/${selectedAccountId}/kv`, {
          method: 'POST',
          body: JSON.stringify({ title: newName.trim() }),
        });
      } else {
        await apiFetch(`/api/resources/${selectedAccountId}/queues`, {
          method: 'POST',
          body: JSON.stringify({ queueName: newName.trim().toLowerCase() }),
        });
      }
      setNewName('');
      setNewHint('');
      setCreateOpen(false);
      setFeedback({ type: 'success', message: `Provisioned ${activeTab.toUpperCase()} resource on Cloudflare.` });
      toast.success(`Provisioned ${activeTab.toUpperCase()} resource.`);
      await loadResources();
    } catch (err) {
      setFeedback({ type: 'error', message: err instanceof Error ? err.message : 'Provisioning failed' });
    } finally {
      setCreating(false);
    }
  };

  const openD1Console = async (db: { uuid: string; name: string }) => {
    setActiveD1(db);
    setD1Results(null);
    try {
      const res = await apiFetch<{ tables: Array<{ name: string; type: string; sql?: string }> }>(
        `/api/resources/${selectedAccountId}/d1/${db.uuid}/tables`
      );
      setD1Tables(res.tables || []);
    } catch {
      setD1Tables([]);
    }
  };

  const runD1Query = async (sqlOverride?: string) => {
    if (!selectedAccountId || !activeD1) return;
    const stmt = (sqlOverride ?? d1Sql).trim();
    if (!stmt) return;
    setD1QueryLoading(true);
    setFeedback(null);
    try {
      const res = await apiFetch<{
        results: Array<{ results: Array<Record<string, unknown>>; meta?: Record<string, unknown> }>;
      }>(`/api/resources/${selectedAccountId}/d1/${activeD1.uuid}/query`, {
        method: 'POST',
        body: JSON.stringify({ sql: stmt }),
      });
      setD1Results(res.results);
    } catch (err) {
      setFeedback({ type: 'error', message: err instanceof Error ? err.message : 'SQL execution failed' });
    } finally {
      setD1QueryLoading(false);
    }
  };

  const handleAiSqlBuild = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!aiSqlPrompt.trim() || !activeD1) return;
    setAiSqlLoading(true);
    setFeedback(null);
    try {
      const res = await apiFetch<{ sql: string; explanation: string }>('/api/ai/sql-assist', {
        method: 'POST',
        body: JSON.stringify({
          prompt: aiSqlPrompt.trim(),
          databaseName: activeD1.name,
          tables: d1Tables.map((t) => ({ name: t.name, sql: t.sql })),
        }),
      });
      if (res.sql) {
        setD1Sql(res.sql);
      }
      setFeedback({ type: 'success', message: res.explanation || 'SQL generated into editor.' });
    } catch (err) {
      setFeedback({ type: 'error', message: err instanceof Error ? err.message : 'AI SQL failed' });
    } finally {
      setAiSqlLoading(false);
    }
  };

  const loadKvKeys = async (ns: { id: string; title: string }, prefix = kvPrefix) => {
    setActiveKv(ns);
    setKvBusy(true);
    try {
      const qs = prefix ? `?prefix=${encodeURIComponent(prefix)}` : '';
      const res = await apiFetch<{ keys: Array<{ name: string; expiration?: number }> }>(
        `/api/resources/${selectedAccountId}/kv/${ns.id}/keys${qs}`
      );
      setKvKeys(res.keys || []);
    } catch (err) {
      setFeedback({ type: 'error', message: err instanceof Error ? err.message : 'Failed to list KV keys' });
    } finally {
      setKvBusy(false);
    }
  };

  const readKvKey = async (keyName: string) => {
    if (!activeKv) return;
    setKvBusy(true);
    try {
      const res = await apiFetch<{ value: string }>(
        `/api/resources/${selectedAccountId}/kv/${activeKv.id}/value?key=${encodeURIComponent(keyName)}`
      );
      setKvSelectedKey(keyName);
      setKvValueText(res.value);
    } catch (err) {
      setFeedback({ type: 'error', message: err instanceof Error ? err.message : 'Failed to read KV key' });
    } finally {
      setKvBusy(false);
    }
  };

  const saveKvEntry = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!activeKv || !kvSelectedKey.trim()) return;
    setKvBusy(true);
    try {
      await apiFetch(`/api/resources/${selectedAccountId}/kv/${activeKv.id}/value`, {
        method: 'PUT',
        body: JSON.stringify({
          key: kvSelectedKey.trim(),
          value: kvValueText,
          expirationTtl: kvTtl ? Number(kvTtl) : undefined,
        }),
      });
      setFeedback({ type: 'success', message: `Saved KV key "${kvSelectedKey.trim()}".` });
      toast.success(`Saved KV key "${kvSelectedKey.trim()}".`);
      await loadKvKeys(activeKv);
    } catch (err) {
      setFeedback({ type: 'error', message: err instanceof Error ? err.message : 'Failed to save KV entry' });
    } finally {
      setKvBusy(false);
    }
  };

  const loadR2Objects = async (bucket: { name: string }, prefix = r2Prefix) => {
    setActiveR2(bucket);
    setR2Busy(true);
    try {
      const qs = prefix ? `?prefix=${encodeURIComponent(prefix)}` : '';
      const res = await apiFetch<{ objects: Array<{ key: string; size: number; uploaded?: string }> }>(
        `/api/resources/${selectedAccountId}/r2/${encodeURIComponent(bucket.name)}/objects${qs}`
      );
      setR2Objects(res.objects || []);
    } catch (err) {
      setFeedback({ type: 'error', message: err instanceof Error ? err.message : 'Failed to list R2 objects' });
    } finally {
      setR2Busy(false);
    }
  };

  const handleR2FileUpload = async (e: React.ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    if (!file || !activeR2) return;
    setR2Busy(true);
    try {
      const form = new FormData();
      form.append('file', file);
      form.append('key', r2Prefix ? `${r2Prefix.replace(/\/+$/, '')}/${file.name}` : file.name);
      await apiFetch(`/api/resources/${selectedAccountId}/r2/${encodeURIComponent(activeR2.name)}/object`, {
        method: 'PUT',
        body: form,
      });
      setFeedback({ type: 'success', message: `Uploaded "${file.name}" to R2 bucket ${activeR2.name}.` });
      toast.success(`Uploaded "${file.name}".`);
      await loadR2Objects(activeR2);
    } catch (err) {
      setFeedback({ type: 'error', message: err instanceof Error ? err.message : 'R2 upload failed' });
    } finally {
      e.target.value = '';
      setR2Busy(false);
    }
  };

  const handleR2InlinePut = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!activeR2 || !r2InlineKey.trim()) return;
    setR2Busy(true);
    try {
      await apiFetch(`/api/resources/${selectedAccountId}/r2/${encodeURIComponent(activeR2.name)}/object`, {
        method: 'PUT',
        body: JSON.stringify({ key: r2InlineKey.trim(), contentText: r2InlineContent }),
      });
      setR2InlineKey('');
      setR2InlineContent('');
      setFeedback({ type: 'success', message: 'R2 object created.' });
      toast.success('R2 object created.');
      await loadR2Objects(activeR2);
    } catch (err) {
      setFeedback({ type: 'error', message: err instanceof Error ? err.message : 'R2 create failed' });
    } finally {
      setR2Busy(false);
    }
  };

  const executeConfirmedDelete = async () => {
    if (!deleteConfirm || !selectedAccountId) return;
    setDeleteBusy(true);
    setFeedback(null);
    try {
      if (deleteConfirm.kind === 'resource') {
        if (!isAdmin) return;
        await apiFetch(
          `/api/resources/${selectedAccountId}/${deleteConfirm.type}/${encodeURIComponent(deleteConfirm.identifier)}`,
          { method: 'DELETE' }
        );
        setFeedback({ type: 'success', message: `Deleted ${deleteConfirm.type.toUpperCase()} "${deleteConfirm.displayLabel}".` });
        toast.success(`Deleted ${deleteConfirm.displayLabel}.`);
        setDeleteConfirm(null);
        await loadResources();
      } else if (deleteConfirm.kind === 'kv-key' && activeKv) {
        await apiFetch(
          `/api/resources/${selectedAccountId}/kv/${activeKv.id}/value?key=${encodeURIComponent(deleteConfirm.keyName)}`,
          { method: 'DELETE' }
        );
        if (kvSelectedKey === deleteConfirm.keyName) {
          setKvSelectedKey('');
          setKvValueText('');
        }
        toast.success(`Deleted KV key "${deleteConfirm.keyName}".`);
        setDeleteConfirm(null);
        await loadKvKeys(activeKv);
      } else if (deleteConfirm.kind === 'r2-object' && activeR2) {
        await apiFetch(
          `/api/resources/${selectedAccountId}/r2/${encodeURIComponent(activeR2.name)}/object?key=${encodeURIComponent(deleteConfirm.key)}`,
          { method: 'DELETE' }
        );
        toast.success(`Deleted object "${deleteConfirm.key}".`);
        setDeleteConfirm(null);
        await loadR2Objects(activeR2);
      }
    } catch (err) {
      setFeedback({ type: 'error', message: err instanceof Error ? err.message : 'Delete failed' });
      setDeleteConfirm(null);
    } finally {
      setDeleteBusy(false);
    }
  };

  const loadZoneRoutes = async (zoneId: string) => {
    if (!selectedAccountId || !zoneId) return;
    setSelectedZoneId(zoneId);
    setRoutesLoading(true);
    try {
      const res = await apiFetch<{ routes: Array<{ id: string; pattern: string; script?: string }> }>(
        `/api/resources/${selectedAccountId}/zones/${zoneId}/routes`
      );
      setZoneRoutes(res.routes || []);
    } catch (err) {
      setFeedback({ type: 'error', message: err instanceof Error ? err.message : 'Failed to load zone routes' });
    } finally {
      setRoutesLoading(false);
    }
  };

  const openBindModal = (target: BindTargetState) => {
    setBindTarget(target);
    setBindVarName(target.defaultBindingName);
    setBindProjectId(projects[0]?.id || '');
  };

  const handleBindToProject = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!selectedAccountId || !bindTarget || !bindProjectId || !bindVarName.trim()) return;
    setBindingBusy(true);
    setFeedback(null);
    try {
      const res = await apiFetch<{ projectName: string }>(`/api/resources/${selectedAccountId}/bind`, {
        method: 'POST',
        body: JSON.stringify({
          projectId: bindProjectId,
          environmentName: bindEnv.trim() || 'production',
          bindingType: bindTarget.bindingType,
          bindingName: bindVarName.trim(),
          resourceId: bindTarget.resourceId,
          resourceName: bindTarget.resourceName,
        }),
      });
      const boundMsg = `Bound ${bindTarget.resourceName} as env.${bindVarName.trim()} on "${res.projectName}".`;
      setBindTarget(null);
      setFeedback({ type: 'success', message: boundMsg });
      toast.success(boundMsg);
      await onRefresh();
    } catch (err) {
      setFeedback({ type: 'error', message: err instanceof Error ? err.message : 'Failed to bind resource' });
    } finally {
      setBindingBusy(false);
    }
  };

  const suggestIdentifier = (raw: string, fallback: string) => {
    const cleaned = raw
      .toUpperCase()
      .replace(/[^A-Z0-9]+/g, '_')
      .replace(/^_+|_+$/g, '');
    if (!cleaned || /^[0-9]/.test(cleaned)) return fallback;
    return cleaned.slice(0, 32);
  };

  const copyIdentifier = (value: string, label: string) => {
    navigator.clipboard?.writeText(value);
    toast.info(`Copied ${label}.`);
  };

  const resourceTabs: Array<TabOption<ResourceTab>> = [
    { id: 'd1', label: 'D1 Databases', icon: Database, badge: resources?.d1.length ?? 0 },
    { id: 'r2', label: 'R2 Buckets', icon: HardDrive, badge: resources?.r2.length ?? 0 },
    { id: 'kv', label: 'KV Namespaces', icon: Layers, badge: resources?.kv.length ?? 0 },
    { id: 'queues', label: 'Queues', icon: Server, badge: resources?.queues.length ?? 0 },
    { id: 'durable_objects', label: 'Durable Objects', icon: Box, badge: resources?.durableObjects?.length ?? 0 },
    {
      id: 'domains',
      label: 'Domains & Zones',
      icon: Globe,
      badge: (resources?.customDomains?.length ?? 0) + (resources?.zones?.length ?? 0),
    },
  ];

  const canProvisionTab = canWrite && selectedAccountId && ['d1', 'r2', 'kv', 'queues'].includes(activeTab);

  return (
    <div className="space-y-6">
      <PageHeader
        eyebrow="Data & Domains"
        title="Cloudflare Resource & Data Control Plane"
        description="Query D1 databases, browse KV and R2 data, inspect Queues, Durable Objects, Custom Domains, and Worker Routes."
        actions={
          <>
            <DocHelpButton
              label="Resources Guide"
              onClick={onOpenDoc ? () => onOpenDoc('user-guide/resources.md') : undefined}
            />
            <Select
              aria-label="Target Cloudflare account"
              value={selectedAccountId}
              onChange={(e) => setSelectedAccountId(e.target.value)}
              className="w-full sm:w-auto sm:min-w-[200px]"
            >
              {connectedAccounts.length === 0 && <option value="">No connected accounts</option>}
              {connectedAccounts.map((a) => (
                <option key={a.id} value={a.id}>
                  {a.alias || a.accountName} ({a.cfAccountId.slice(0, 8)})
                </option>
              ))}
            </Select>

            <Button
              variant="outline"
              size="md"
              onClick={loadResources}
              disabled={loading || !selectedAccountId}
            >
              <RefreshCw className={`w-3.5 h-3.5 ${loading ? 'animate-spin' : ''}`} />
              <span>Refresh</span>
            </Button>

            {canProvisionTab && (
              <Button variant="primary" size="md" onClick={() => setCreateOpen(true)}>
                <Plus className="w-3.5 h-3.5" />
                <span>Provision {activeTab.toUpperCase()}</span>
              </Button>
            )}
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

      {connectedAccounts.length === 0 ? (
        <Card padding="none">
          <EmptyState
            icon={Database}
            title="No connected Cloudflare accounts"
            description="Connect at least one Cloudflare account in the Accounts section to inspect and manage D1, R2, KV, Queues, and Zones."
          />
        </Card>
      ) : (
        <>
          <div className="grid grid-cols-2 md:grid-cols-3 lg:grid-cols-5 gap-3 sm:gap-3.5">
            <MetricCard
              variant="neutral"
              icon={Database}
              label="D1 Databases"
              value={resources?.d1.length ?? 0}
              onClick={() => {
                setActiveTab('d1');
                setCreateOpen(false);
              }}
            />
            <MetricCard
              variant="neutral"
              icon={HardDrive}
              label="R2 Buckets"
              value={resources?.r2.length ?? 0}
              onClick={() => {
                setActiveTab('r2');
                setCreateOpen(false);
              }}
            />
            <MetricCard
              variant="neutral"
              icon={Layers}
              label="KV Namespaces"
              value={resources?.kv.length ?? 0}
              onClick={() => {
                setActiveTab('kv');
                setCreateOpen(false);
              }}
            />
            <MetricCard
              variant="neutral"
              icon={Server}
              label="Queues"
              value={resources?.queues.length ?? 0}
              onClick={() => {
                setActiveTab('queues');
                setCreateOpen(false);
              }}
            />
            <MetricCard
              variant="neutral"
              icon={Globe}
              label="Domains & Zones"
              value={(resources?.customDomains?.length ?? 0) + (resources?.zones?.length ?? 0)}
              onClick={() => {
                setActiveTab('domains');
                setCreateOpen(false);
              }}
            />
          </div>

          {resources &&
            resources.d1.length +
              resources.r2.length +
              resources.kv.length +
              resources.queues.length +
              (resources.customDomains?.length ?? 0) +
              (resources.zones?.length ?? 0) >
              0 && (
              <ChartCard
                title="Account Resource Composition"
                subtitle="Live inventory distribution across D1, R2, KV, Queues, and Domains"
                icon={Database}
                variant="neutral"
              >
                <DonutChart
                  centerLabel="Resources"
                  segments={[
                    { label: 'D1 Databases', value: resources.d1.length, color: CHART_COLORS.orange },
                    { label: 'R2 Buckets', value: resources.r2.length, color: CHART_COLORS.indigo },
                    { label: 'KV Namespaces', value: resources.kv.length, color: CHART_COLORS.teal },
                    { label: 'Queues', value: resources.queues.length, color: CHART_COLORS.violet },
                    {
                      label: 'Domains & Zones',
                      value: (resources.customDomains?.length ?? 0) + (resources.zones?.length ?? 0),
                      color: CHART_COLORS.emerald,
                    },
                  ]}
                />
              </ChartCard>
            )}

          <Tabs
            variant="segmented"
            tabs={resourceTabs}
            activeTab={activeTab}
            ariaLabel="Cloudflare resource types"
            onChange={(nextTab) => {
              setActiveTab(nextTab);
              setCreateOpen(false);
            }}
          />

          {resources?.errors?.[activeTab] && (
            <FeedbackBanner variant="warning" message={resources.errors[activeTab]} />
          )}

          <Card padding="none" className="overflow-hidden">
            {loading && !resources ? (
              <TableSkeleton rows={5} columns={4} />
            ) : activeTab === 'd1' ? (
              resources && resources.d1.length === 0 ? (
                <EmptyState
                  icon={Database}
                  title="No D1 databases in this account"
                  description="Provision a serverless SQLite database to run queries and bind to Worker projects."
                  action={
                    canWrite ? (
                      <Button variant="primary" size="sm" onClick={() => setCreateOpen(true)}>
                        <Plus className="w-3.5 h-3.5" />
                        <span>Provision D1</span>
                      </Button>
                    ) : undefined
                  }
                />
              ) : (
                <div className="overflow-x-auto">
                  <table className="w-full text-left border-collapse text-xs">
                    <thead>
                      <tr className="border-b border-zinc-200 dark:border-zinc-800 text-zinc-500 dark:text-zinc-400 bg-zinc-50/80 dark:bg-zinc-950/60">
                        <th className="py-2.5 px-4 font-medium">Database Name</th>
                        <th className="py-2.5 px-4 font-medium">UUID</th>
                        <th className="py-2.5 px-4 font-medium">Tables / Size</th>
                        <th className="py-2.5 px-4 font-medium">Created</th>
                        <th className="py-2.5 px-4 font-medium text-right">Actions</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-zinc-100 dark:divide-zinc-800/80">
                      {resources?.d1.map((db) => (
                        <tr key={db.uuid} className="hover:bg-zinc-50/90 dark:hover:bg-zinc-800/40 transition-colors">
                          <td className="py-3 px-4 font-medium text-zinc-950 dark:text-zinc-50">{db.name}</td>
                          <td className="py-3 px-4 font-mono text-zinc-500 dark:text-zinc-400">
                            <div className="inline-flex items-center gap-1.5">
                              <span>{db.uuid}</span>
                              <button
                                type="button"
                                onClick={() => copyIdentifier(db.uuid, 'D1 UUID')}
                                aria-label={`Copy UUID for ${db.name}`}
                                className="p-1 text-zinc-400 hover:text-zinc-700 dark:hover:text-zinc-200 rounded"
                              >
                                <Copy className="w-3 h-3" />
                              </button>
                            </div>
                          </td>
                          <td className="py-3 px-4 font-mono tabular-nums text-zinc-500 dark:text-zinc-400">
                            {db.num_tables ?? '—'} tables · {db.file_size ? `${Math.round(db.file_size / 1024)} KB` : '—'}
                          </td>
                          <td className="py-3 px-4 font-mono tabular-nums text-zinc-500 dark:text-zinc-400 whitespace-nowrap">
                            {db.created_at ? formatDateTime(db.created_at) : '—'}
                          </td>
                          <td className="py-3 px-4 text-right whitespace-nowrap">
                            <div className="inline-flex items-center gap-1.5">
                              <Button
                                variant="outline"
                                size="xs"
                                onClick={() => openD1Console({ uuid: db.uuid, name: db.name })}
                              >
                                <Table2 className="w-3 h-3 text-orange-600 dark:text-orange-400" />
                                <span>SQL Console</span>
                              </Button>
                              {canWrite && projects.length > 0 && (
                                <Button
                                  variant="outline"
                                  size="xs"
                                  onClick={() =>
                                    openBindModal({
                                      bindingType: 'd1',
                                      resourceId: db.uuid,
                                      resourceName: db.name,
                                      defaultBindingName: suggestIdentifier(db.name, 'DB'),
                                    })
                                  }
                                >
                                  <Link2 className="w-3 h-3" />
                                  <span>Bind</span>
                                </Button>
                              )}
                              {isAdmin && (
                                <Button
                                  variant="ghost"
                                  size="xs"
                                  onClick={() =>
                                    setDeleteConfirm({
                                      kind: 'resource',
                                      type: 'd1',
                                      identifier: db.uuid,
                                      displayLabel: db.name,
                                    })
                                  }
                                  aria-label={`Delete D1 database ${db.name}`}
                                  className="text-red-600 dark:text-red-400 hover:bg-red-50 dark:hover:bg-red-950/30"
                                >
                                  <Trash2 className="w-3.5 h-3.5" />
                                </Button>
                              )}
                            </div>
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              )
            ) : activeTab === 'r2' ? (
              resources && resources.r2.length === 0 ? (
                <EmptyState
                  icon={HardDrive}
                  title="No R2 buckets in this account"
                  description="Provision an S3-compatible R2 bucket for zero-egress object storage."
                  action={
                    canWrite ? (
                      <Button variant="primary" size="sm" onClick={() => setCreateOpen(true)}>
                        <Plus className="w-3.5 h-3.5" />
                        <span>Provision R2</span>
                      </Button>
                    ) : undefined
                  }
                />
              ) : (
                <div className="overflow-x-auto">
                  <table className="w-full text-left border-collapse text-xs">
                    <thead>
                      <tr className="border-b border-zinc-200 dark:border-zinc-800 text-zinc-500 dark:text-zinc-400 bg-zinc-50/80 dark:bg-zinc-950/60">
                        <th className="py-2.5 px-4 font-medium">Bucket Name</th>
                        <th className="py-2.5 px-4 font-medium">Location</th>
                        <th className="py-2.5 px-4 font-medium">Created</th>
                        <th className="py-2.5 px-4 font-medium text-right">Actions</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-zinc-100 dark:divide-zinc-800/80">
                      {resources?.r2.map((b) => (
                        <tr key={b.name} className="hover:bg-zinc-50/90 dark:hover:bg-zinc-800/40 transition-colors">
                          <td className="py-3 px-4 font-mono font-medium text-zinc-950 dark:text-zinc-50">{b.name}</td>
                          <td className="py-3 px-4 font-mono text-zinc-500 dark:text-zinc-400">{b.location || 'auto'}</td>
                          <td className="py-3 px-4 font-mono tabular-nums text-zinc-500 dark:text-zinc-400 whitespace-nowrap">
                            {b.creation_date ? formatDateTime(b.creation_date) : '—'}
                          </td>
                          <td className="py-3 px-4 text-right whitespace-nowrap">
                            <div className="inline-flex items-center gap-1.5">
                              <Button variant="outline" size="xs" onClick={() => loadR2Objects({ name: b.name }, '')}>
                                <HardDrive className="w-3 h-3 text-indigo-600 dark:text-indigo-400" />
                                <span>Browse Objects</span>
                              </Button>
                              {canWrite && projects.length > 0 && (
                                <Button
                                  variant="outline"
                                  size="xs"
                                  onClick={() =>
                                    openBindModal({
                                      bindingType: 'r2_bucket',
                                      resourceId: b.name,
                                      resourceName: b.name,
                                      defaultBindingName: suggestIdentifier(b.name, 'BUCKET'),
                                    })
                                  }
                                >
                                  <Link2 className="w-3 h-3" />
                                  <span>Bind</span>
                                </Button>
                              )}
                              {isAdmin && (
                                <Button
                                  variant="ghost"
                                  size="xs"
                                  onClick={() =>
                                    setDeleteConfirm({
                                      kind: 'resource',
                                      type: 'r2',
                                      identifier: b.name,
                                      displayLabel: b.name,
                                    })
                                  }
                                  aria-label={`Delete R2 bucket ${b.name}`}
                                  className="text-red-600 dark:text-red-400 hover:bg-red-50 dark:hover:bg-red-950/30"
                                >
                                  <Trash2 className="w-3.5 h-3.5" />
                                </Button>
                              )}
                            </div>
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              )
            ) : activeTab === 'kv' ? (
              resources && resources.kv.length === 0 ? (
                <EmptyState
                  icon={Layers}
                  title="No KV namespaces in this account"
                  description="Provision a low-latency global key-value namespace for config or caching."
                  action={
                    canWrite ? (
                      <Button variant="primary" size="sm" onClick={() => setCreateOpen(true)}>
                        <Plus className="w-3.5 h-3.5" />
                        <span>Provision KV</span>
                      </Button>
                    ) : undefined
                  }
                />
              ) : (
                <div className="overflow-x-auto">
                  <table className="w-full text-left border-collapse text-xs">
                    <thead>
                      <tr className="border-b border-zinc-200 dark:border-zinc-800 text-zinc-500 dark:text-zinc-400 bg-zinc-50/80 dark:bg-zinc-950/60">
                        <th className="py-2.5 px-4 font-medium">Namespace Title</th>
                        <th className="py-2.5 px-4 font-medium">Namespace ID</th>
                        <th className="py-2.5 px-4 font-medium text-right">Actions</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-zinc-100 dark:divide-zinc-800/80">
                      {resources?.kv.map((ns) => (
                        <tr key={ns.id} className="hover:bg-zinc-50/90 dark:hover:bg-zinc-800/40 transition-colors">
                          <td className="py-3 px-4 font-medium text-zinc-950 dark:text-zinc-50">{ns.title}</td>
                          <td className="py-3 px-4 font-mono text-zinc-500 dark:text-zinc-400">
                            <div className="inline-flex items-center gap-1.5">
                              <span>{ns.id}</span>
                              <button
                                type="button"
                                onClick={() => copyIdentifier(ns.id, 'KV Namespace ID')}
                                aria-label={`Copy Namespace ID for ${ns.title}`}
                                className="p-1 text-zinc-400 hover:text-zinc-700 dark:hover:text-zinc-200 rounded"
                              >
                                <Copy className="w-3 h-3" />
                              </button>
                            </div>
                          </td>
                          <td className="py-3 px-4 text-right whitespace-nowrap">
                            <div className="inline-flex items-center gap-1.5">
                              <Button
                                variant="outline"
                                size="xs"
                                onClick={() => loadKvKeys({ id: ns.id, title: ns.title }, '')}
                              >
                                <Layers className="w-3 h-3 text-teal-600 dark:text-teal-400" />
                                <span>Browse Keys</span>
                              </Button>
                              {canWrite && projects.length > 0 && (
                                <Button
                                  variant="outline"
                                  size="xs"
                                  onClick={() =>
                                    openBindModal({
                                      bindingType: 'kv_namespace',
                                      resourceId: ns.id,
                                      resourceName: ns.title,
                                      defaultBindingName: suggestIdentifier(ns.title, 'KV'),
                                    })
                                  }
                                >
                                  <Link2 className="w-3 h-3" />
                                  <span>Bind</span>
                                </Button>
                              )}
                              {isAdmin && (
                                <Button
                                  variant="ghost"
                                  size="xs"
                                  onClick={() =>
                                    setDeleteConfirm({
                                      kind: 'resource',
                                      type: 'kv',
                                      identifier: ns.id,
                                      displayLabel: ns.title,
                                    })
                                  }
                                  aria-label={`Delete KV namespace ${ns.title}`}
                                  className="text-red-600 dark:text-red-400 hover:bg-red-50 dark:hover:bg-red-950/30"
                                >
                                  <Trash2 className="w-3.5 h-3.5" />
                                </Button>
                              )}
                            </div>
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              )
            ) : activeTab === 'queues' ? (
              resources && resources.queues.length === 0 ? (
                <EmptyState
                  icon={Server}
                  title="No Cloudflare Queues found"
                  description="Provision a durable message queue for background Worker processing."
                  action={
                    canWrite ? (
                      <Button variant="primary" size="sm" onClick={() => setCreateOpen(true)}>
                        <Plus className="w-3.5 h-3.5" />
                        <span>Provision Queue</span>
                      </Button>
                    ) : undefined
                  }
                />
              ) : (
                <div className="overflow-x-auto">
                  <table className="w-full text-left border-collapse text-xs">
                    <thead>
                      <tr className="border-b border-zinc-200 dark:border-zinc-800 text-zinc-500 dark:text-zinc-400 bg-zinc-50/80 dark:bg-zinc-950/60">
                        <th className="py-2.5 px-4 font-medium">Queue Name</th>
                        <th className="py-2.5 px-4 font-medium">Queue ID</th>
                        <th className="py-2.5 px-4 font-medium">Producers / Consumers</th>
                        <th className="py-2.5 px-4 font-medium text-right">Actions</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-zinc-100 dark:divide-zinc-800/80">
                      {resources?.queues.map((q) => (
                        <tr key={q.queue_id} className="hover:bg-zinc-50/90 dark:hover:bg-zinc-800/40 transition-colors">
                          <td className="py-3 px-4 font-mono font-medium text-zinc-950 dark:text-zinc-50">{q.queue_name}</td>
                          <td className="py-3 px-4 font-mono text-zinc-500 dark:text-zinc-400">{q.queue_id}</td>
                          <td className="py-3 px-4 font-mono tabular-nums text-zinc-500 dark:text-zinc-400">
                            {q.producers_total_count ?? 0} producers · {q.consumers_total_count ?? 0} consumers
                          </td>
                          <td className="py-3 px-4 text-right whitespace-nowrap">
                            <div className="inline-flex items-center gap-1.5">
                              {canWrite && projects.length > 0 && (
                                <Button
                                  variant="outline"
                                  size="xs"
                                  onClick={() =>
                                    openBindModal({
                                      bindingType: 'queue',
                                      resourceId: q.queue_name,
                                      resourceName: q.queue_name,
                                      defaultBindingName: suggestIdentifier(q.queue_name, 'QUEUE'),
                                    })
                                  }
                                >
                                  <Link2 className="w-3 h-3" />
                                  <span>Bind</span>
                                </Button>
                              )}
                              {isAdmin && (
                                <Button
                                  variant="ghost"
                                  size="xs"
                                  onClick={() =>
                                    setDeleteConfirm({
                                      kind: 'resource',
                                      type: 'queues',
                                      identifier: q.queue_id,
                                      displayLabel: q.queue_name,
                                    })
                                  }
                                  aria-label={`Delete queue ${q.queue_name}`}
                                  className="text-red-600 dark:text-red-400 hover:bg-red-50 dark:hover:bg-red-950/30"
                                >
                                  <Trash2 className="w-3.5 h-3.5" />
                                </Button>
                              )}
                            </div>
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              )
            ) : activeTab === 'durable_objects' ? (
              !resources?.durableObjects || resources.durableObjects.length === 0 ? (
                <EmptyState
                  icon={Box}
                  title="No Durable Object namespaces found"
                  description="Durable Object namespaces appear automatically after deploying Workers that export Durable Object classes."
                />
              ) : (
                <div className="overflow-x-auto">
                  <table className="w-full text-left border-collapse text-xs">
                    <thead>
                      <tr className="border-b border-zinc-200 dark:border-zinc-800 text-zinc-500 dark:text-zinc-400 bg-zinc-50/80 dark:bg-zinc-950/60">
                        <th className="py-2.5 px-4 font-medium">Namespace Name</th>
                        <th className="py-2.5 px-4 font-medium">Namespace ID</th>
                        <th className="py-2.5 px-4 font-medium">Script</th>
                        <th className="py-2.5 px-4 font-medium">Class</th>
                        <th className="py-2.5 px-4 font-medium">SQLite Storage</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-zinc-100 dark:divide-zinc-800/80">
                      {resources.durableObjects.map((doNs) => (
                        <tr key={doNs.id} className="hover:bg-zinc-50/90 dark:hover:bg-zinc-800/40 transition-colors">
                          <td className="py-3 px-4 font-medium text-zinc-950 dark:text-zinc-50">{doNs.name}</td>
                          <td className="py-3 px-4 font-mono text-zinc-500 dark:text-zinc-400">{doNs.id}</td>
                          <td className="py-3 px-4 font-mono text-zinc-600 dark:text-zinc-300">{doNs.script || '—'}</td>
                          <td className="py-3 px-4 font-mono text-zinc-600 dark:text-zinc-300">{doNs.class || '—'}</td>
                          <td className="py-3 px-4 font-mono text-zinc-700 dark:text-zinc-200">
                            {doNs.use_sqlite ? 'SQLite' : 'KV-backed'}
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              )
            ) : (
              <DomainsAndZonesPanel
                resources={resources}
                selectedZoneId={selectedZoneId}
                onSelectZoneId={setSelectedZoneId}
                zoneRoutes={zoneRoutes}
                routesLoading={routesLoading}
                onInspectRoutes={loadZoneRoutes}
                onOpenDomainsWorkspace={onOpenDomainsWorkspace}
              />
            )}
          </Card>

          {activeTab === 'd1' && activeD1 && (
            <D1ConsolePanel
              database={activeD1}
              tables={d1Tables}
              sql={d1Sql}
              onSqlChange={setD1Sql}
              queryLoading={d1QueryLoading}
              onRunQuery={runD1Query}
              results={d1Results}
              canUseAi={canUseAi}
              aiSqlPrompt={aiSqlPrompt}
              onAiSqlPromptChange={setAiSqlPrompt}
              aiSqlLoading={aiSqlLoading}
              onAiSqlBuild={handleAiSqlBuild}
              onClose={() => setActiveD1(null)}
            />
          )}

          {activeTab === 'kv' && activeKv && (
            <KvBrowserPanel
              namespace={activeKv}
              prefix={kvPrefix}
              onPrefixChange={setKvPrefix}
              keys={kvKeys}
              selectedKey={kvSelectedKey}
              onSelectedKeyChange={setKvSelectedKey}
              valueText={kvValueText}
              onValueTextChange={setKvValueText}
              ttl={kvTtl}
              onTtlChange={setKvTtl}
              busy={kvBusy}
              canWrite={canWrite}
              onFilterKeys={() => loadKvKeys(activeKv, kvPrefix)}
              onReadKey={readKvKey}
              onSaveEntry={saveKvEntry}
              onDeleteKey={(keyName) => setDeleteConfirm({ kind: 'kv-key', keyName })}
              onClose={() => setActiveKv(null)}
            />
          )}

          {activeTab === 'r2' && activeR2 && (
            <R2BrowserPanel
              selectedAccountId={selectedAccountId}
              bucket={activeR2}
              prefix={r2Prefix}
              onPrefixChange={setR2Prefix}
              objects={r2Objects}
              inlineKey={r2InlineKey}
              onInlineKeyChange={setR2InlineKey}
              inlineContent={r2InlineContent}
              onInlineContentChange={setR2InlineContent}
              busy={r2Busy}
              canWrite={canWrite}
              onSearch={() => loadR2Objects(activeR2, r2Prefix)}
              onFileUpload={handleR2FileUpload}
              onInlinePut={handleR2InlinePut}
              onDeleteObject={(key) => setDeleteConfirm({ kind: 'r2-object', key })}
              onClose={() => setActiveR2(null)}
            />
          )}
        </>
      )}

      {/* Provision Resource Modal */}
      <ModalDialog
        open={createOpen && canWrite && Boolean(selectedAccountId)}
        onClose={() => !creating && setCreateOpen(false)}
        title={`Create New ${activeTab.toUpperCase()} Resource`}
        subtitle="Provisions a new edge resource directly in the selected Cloudflare account."
        maxWidthClass="max-w-md"
        preventClose={creating}
        footer={
          <>
            <Button variant="outline" size="md" onClick={() => setCreateOpen(false)} disabled={creating}>
              Cancel
            </Button>
            <Button type="submit" form={`${baseId}-create-resource-form`} variant="primary" size="md" loading={creating}>
              {creating ? 'Provisioning...' : 'Provision Resource'}
            </Button>
          </>
        }
      >
        <form id={`${baseId}-create-resource-form`} onSubmit={handleCreateResource} className="space-y-4 text-xs">
          <FormField
            id={`${baseId}-res-name`}
            label={activeTab === 'kv' ? 'Namespace Title' : 'Resource Name'}
            required
          >
            <Input
              id={`${baseId}-res-name`}
              type="text"
              required
              mono
              value={newName}
              onChange={(e) => setNewName(e.target.value)}
              placeholder={
                activeTab === 'd1'
                  ? 'clareos-app-db'
                  : activeTab === 'r2'
                    ? 'clareos-assets-bucket'
                    : activeTab === 'kv'
                      ? 'SESSION_CACHE_KV'
                      : 'worker-jobs-queue'
              }
            />
          </FormField>

          {(activeTab === 'd1' || activeTab === 'r2') && (
            <FormField id={`${baseId}-res-hint`} label="Location Hint (Optional)">
              <Select
                id={`${baseId}-res-hint`}
                value={newHint}
                onChange={(e) => setNewHint(e.target.value)}
              >
                <option value="">Automatic</option>
                <option value="wnam">wnam (Western North America)</option>
                <option value="enam">enam (Eastern North America)</option>
                <option value="weur">weur (Western Europe)</option>
                <option value="eeur">eeur (Eastern Europe)</option>
                <option value="apac">apac (Asia-Pacific)</option>
              </Select>
            </FormField>
          )}
        </form>
      </ModalDialog>

      {/* Bind Resource to Project Modal */}
      <ModalDialog
        open={bindTarget !== null}
        onClose={() => !bindingBusy && setBindTarget(null)}
        title="Bind Resource to Worker Project"
        subtitle="Attach this Cloudflare resource as an environment binding on a Worker project."
        maxWidthClass="max-w-md"
        preventClose={bindingBusy}
        footer={
          <>
            <Button variant="outline" size="md" onClick={() => setBindTarget(null)} disabled={bindingBusy}>
              Cancel
            </Button>
            <Button type="submit" form={`${baseId}-bind-resource-form`} variant="primary" size="md" loading={bindingBusy}>
              {bindingBusy ? 'Binding...' : 'Save Binding'}
            </Button>
          </>
        }
      >
        {bindTarget && (
          <form id={`${baseId}-bind-resource-form`} onSubmit={handleBindToProject} className="space-y-4 text-xs">
            <Card variant="compact" padding="sm" className="font-mono">
              <div className="text-zinc-500 dark:text-zinc-400">Resource ({bindTarget.bindingType})</div>
              <div className="text-zinc-950 dark:text-zinc-50 mt-0.5 font-medium">{bindTarget.resourceName}</div>
              <div className="text-[11px] text-zinc-400 dark:text-zinc-500 mt-0.5 break-all">{bindTarget.resourceId}</div>
            </Card>
            <FormField id={`${baseId}-bind-project`} label="Target Worker Project" required>
              <Select
                id={`${baseId}-bind-project`}
                required
                value={bindProjectId}
                onChange={(e) => setBindProjectId(e.target.value)}
              >
                {projects.map((p) => (
                  <option key={p.id} value={p.id}>
                    {p.name}
                  </option>
                ))}
              </Select>
            </FormField>
            <div className="grid grid-cols-2 gap-3">
              <FormField id={`${baseId}-bind-var`} label="Binding Identifier" required>
                <Input
                  id={`${baseId}-bind-var`}
                  type="text"
                  required
                  mono
                  value={bindVarName}
                  onChange={(e) => setBindVarName(e.target.value)}
                  placeholder="MY_DB"
                />
              </FormField>
              <FormField id={`${baseId}-bind-env`} label="Environment" required>
                <Input
                  id={`${baseId}-bind-env`}
                  type="text"
                  required
                  value={bindEnv}
                  onChange={(e) => setBindEnv(e.target.value)}
                  placeholder="production"
                />
              </FormField>
            </div>
          </form>
        )}
      </ModalDialog>

      <ConfirmDialog
        open={deleteConfirm !== null}
        onClose={() => !deleteBusy && setDeleteConfirm(null)}
        onConfirm={executeConfirmedDelete}
        busy={deleteBusy}
        variant="danger"
        title={
          deleteConfirm?.kind === 'resource'
            ? `Delete ${deleteConfirm.type.toUpperCase()} Resource`
            : deleteConfirm?.kind === 'kv-key'
              ? 'Delete KV Key'
              : 'Delete R2 Object'
        }
        message={
          deleteConfirm?.kind === 'resource'
            ? 'This permanently deletes the resource on Cloudflare. Any Workers relying on this binding may fail.'
            : deleteConfirm?.kind === 'kv-key'
              ? 'This permanently removes the key and its stored value from the KV namespace.'
              : 'This permanently deletes the object from the R2 bucket.'
        }
        detail={
          deleteConfirm?.kind === 'resource'
            ? deleteConfirm.displayLabel
            : deleteConfirm?.kind === 'kv-key'
              ? deleteConfirm.keyName
              : deleteConfirm?.key
        }
        confirmLabel="Delete Permanently"
      />
    </div>
  );
}

import React, { useEffect, useState } from 'react';
import {
  AlertTriangle,
  CheckCircle2,
  Database,
  Edit3,
  Link2,
  Play,
  RefreshCw,
  ShieldAlert,
  Trash2,
} from 'lucide-react';
import { apiFetch } from '../../lib/api';
import type {
  AccountProvisioningPlan,
  BindingDiagnosticItem,
  CloudflareAccount,
  DiscoveredAccountResources,
  ProjectBinding,
  ProvisioningSelectionOverride,
  ProvisioningVerificationEntry,
} from '../../types/api';
import { Button } from '../ui/Button';
import { Card } from '../ui/Card';
import { ConfirmDialog } from '../ui/ConfirmDialog';
import { FeedbackBanner } from '../ui/FeedbackBanner';
import { FormField, Input, Select } from '../ui/FormControls';
import { ModalDialog } from '../ui/ModalDialog';
import { useToast } from '../ui/ToastProvider';

interface ProvisioningAndBindingsPanelProps {
  projectId: string;
  projectSlug: string;
  accounts: CloudflareAccount[];
  bindings: ProjectBinding[];
  canModify: boolean;
  canWriteSecrets: boolean;
  canProvision: boolean;
  onRefreshProject: () => Promise<void>;
}

const DIAG_STATUS_LABEL: Record<BindingDiagnosticItem['status'], string> = {
  valid: 'Verified',
  unlinked: 'Needs Resource Link',
  missing_resource: 'Missing on Account',
  duplicate: 'Duplicate Declaration',
  warning: 'Check Required',
};

const DIAG_STATUS_STYLE: Record<BindingDiagnosticItem['status'], string> = {
  valid: 'border-emerald-200 dark:border-emerald-900/60 bg-emerald-50/70 dark:bg-emerald-950/30 text-emerald-700 dark:text-emerald-300',
  unlinked: 'border-amber-200 dark:border-amber-900/60 bg-amber-50/70 dark:bg-amber-950/30 text-amber-800 dark:text-amber-300',
  missing_resource: 'border-red-200 dark:border-red-900/60 bg-red-50/70 dark:bg-red-950/30 text-red-700 dark:text-red-300',
  duplicate: 'border-red-200 dark:border-red-900/60 bg-red-50/70 dark:bg-red-950/30 text-red-700 dark:text-red-300',
  warning: 'border-amber-200 dark:border-amber-900/60 bg-amber-50/70 dark:bg-amber-950/30 text-amber-800 dark:text-amber-300',
};

export function ProvisioningAndBindingsPanel({
  projectId,
  projectSlug,
  accounts,
  bindings,
  canModify,
  canWriteSecrets,
  canProvision,
  onRefreshProject,
}: ProvisioningAndBindingsPanelProps) {
  const toast = useToast();
  const connectedAccounts = accounts.filter((a) => a.status === 'connected');
  const [accountId, setAccountId] = useState(connectedAccounts[0]?.id || '');
  const [environmentName, setEnvironmentName] = useState('production');

  const [discovering, setDiscovering] = useState(false);
  const [discovered, setDiscovered] = useState<DiscoveredAccountResources | null>(null);
  const [diagnostics, setDiagnostics] = useState<BindingDiagnosticItem[]>([]);

  const [planning, setPlanning] = useState(false);
  const [plan, setPlan] = useState<AccountProvisioningPlan | null>(null);
  const [overrides, setOverrides] = useState<Record<string, ProvisioningSelectionOverride>>({});
  const [confirmExecuteOpen, setConfirmExecuteOpen] = useState(false);
  const [executing, setExecuting] = useState(false);
  const [lastProvisionResult, setLastProvisionResult] = useState<{
    runId: string;
    created: Array<{ bindingName: string; bindingType: string; resourceId: string; resourceName: string }>;
    existingLinked: Array<{ bindingName: string; bindingType: string; resourceId: string }>;
    verifications: ProvisioningVerificationEntry[];
  } | null>(null);

  // Safe detach & edit modal
  const [detachTarget, setDetachTarget] = useState<ProjectBinding | null>(null);
  const [detaching, setDetaching] = useState(false);
  const [editTarget, setEditTarget] = useState<ProjectBinding | null>(null);
  const [editBindingName, setEditBindingName] = useState('');
  const [editResourceId, setEditResourceId] = useState('');
  const [editPlainValue, setEditPlainValue] = useState('');
  const [editSecretValue, setEditSecretValue] = useState('');
  const [savingEdit, setSavingEdit] = useState(false);

  // Queue consumer sync
  const [consumerQueue, setConsumerQueue] = useState('');
  const [consumerScript, setConsumerScript] = useState(projectSlug);
  const [consumerBatch, setConsumerBatch] = useState('10');
  const [consumerRetries, setConsumerRetries] = useState('3');
  const [confirmConsumerOpen, setConfirmConsumerOpen] = useState(false);
  const [syncingConsumer, setSyncingConsumer] = useState(false);

  const [feedback, setFeedback] = useState<{ type: 'success' | 'error'; message: string } | null>(null);

  useEffect(() => {
    if (!accountId && connectedAccounts.length > 0) {
      setAccountId(connectedAccounts[0].id);
    }
  }, [accountId, connectedAccounts]);

  useEffect(() => {
    setConsumerScript(projectSlug);
  }, [projectSlug]);

  const handleDiscover = async () => {
    if (!accountId) return;
    setDiscovering(true);
    setFeedback(null);
    try {
      const qs = new URLSearchParams({ accountId, environment: environmentName });
      const res = await apiFetch<{
        noConnectedAccount: boolean;
        discovered: DiscoveredAccountResources | null;
        diagnostics: BindingDiagnosticItem[];
      }>(`/api/wrangler/projects/${projectId}/resources/discover?${qs.toString()}`);
      setDiscovered(res.discovered);
      setDiagnostics(res.diagnostics);
    } catch (err) {
      setFeedback({
        type: 'error',
        message: err instanceof Error ? err.message : 'Failed to discover Cloudflare resources',
      });
    } finally {
      setDiscovering(false);
    }
  };

  useEffect(() => {
    if (accountId) {
      handleDiscover();
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [projectId, accountId, environmentName, bindings.length]);

  const handleBuildPlan = async (customOverrides?: Record<string, ProvisioningSelectionOverride>) => {
    if (!accountId) {
      setFeedback({ type: 'error', message: 'Connect a Cloudflare account before planning provisioning.' });
      return;
    }
    setPlanning(true);
    setFeedback(null);
    try {
      const res = await apiFetch<{ plan: AccountProvisioningPlan; runId?: string }>(
        `/api/wrangler/projects/${projectId}/provisioning/plan`,
        {
          method: 'POST',
          body: JSON.stringify({
            cloudflareAccountId: accountId,
            environmentName,
            selectionOverrides: customOverrides || overrides,
            recordRun: false,
          }),
        }
      );
      setPlan(res.plan);
    } catch (err) {
      setFeedback({
        type: 'error',
        message: err instanceof Error ? err.message : 'Failed to build provisioning plan',
      });
    } finally {
      setPlanning(false);
    }
  };

  const handleExecuteProvisioning = async () => {
    if (!accountId) return;
    setExecuting(true);
    setFeedback(null);
    try {
      const idem = `prov-${projectId.slice(0, 8)}-${Date.now()}`;
      const res = await apiFetch<{
        runId: string;
        status: 'completed' | 'failed';
        created: Array<{ bindingName: string; bindingType: string; resourceId: string; resourceName: string }>;
        existingLinked: Array<{ bindingName: string; bindingType: string; resourceId: string }>;
        verifications: ProvisioningVerificationEntry[];
        plan: AccountProvisioningPlan;
      }>(`/api/wrangler/projects/${projectId}/provisioning/execute`, {
        method: 'POST',
        body: JSON.stringify({
          cloudflareAccountId: accountId,
          environmentName,
          selectionOverrides: overrides,
          idempotencyKey: idem,
          confirm: true,
        }),
      });
      setConfirmExecuteOpen(false);
      setPlan(res.plan);
      setLastProvisionResult({
        runId: res.runId,
        created: res.created,
        existingLinked: res.existingLinked,
        verifications: res.verifications,
      });
      await onRefreshProject();
      await handleDiscover();
      const msg = `Provisioning completed: ${res.created.length} created, ${res.existingLinked.length} linked.`;
      setFeedback({ type: 'success', message: msg });
      toast.success(msg);
    } catch (err) {
      setConfirmExecuteOpen(false);
      setFeedback({
        type: 'error',
        message: err instanceof Error ? err.message : 'Provisioning failed',
      });
    } finally {
      setExecuting(false);
    }
  };

  const handleSafeDetach = async () => {
    if (!detachTarget) return;
    setDetaching(true);
    setFeedback(null);
    try {
      const res = await apiFetch<{ message: string }>(
        `/api/wrangler/projects/${projectId}/bindings/${detachTarget.id}`,
        { method: 'DELETE' }
      );
      setDetachTarget(null);
      await onRefreshProject();
      setFeedback({ type: 'success', message: res.message });
      toast.success('Binding detached (Cloudflare resource preserved).');
    } catch (err) {
      setFeedback({
        type: 'error',
        message: err instanceof Error ? err.message : 'Failed to detach binding',
      });
    } finally {
      setDetaching(false);
    }
  };

  const openEditModal = (b: ProjectBinding) => {
    setEditTarget(b);
    setEditBindingName(b.binding_name);
    setEditResourceId(b.resource_id || '');
    setEditPlainValue(b.plain_value || '');
    setEditSecretValue('');
  };

  const handleSaveEdit = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!editTarget) return;
    setSavingEdit(true);
    setFeedback(null);
    try {
      await apiFetch(`/api/wrangler/projects/${projectId}/bindings/${editTarget.id}`, {
        method: 'PATCH',
        body: JSON.stringify({
          bindingName: editBindingName.trim(),
          resourceId: editTarget.binding_type === 'plain_text' || editTarget.binding_type === 'secret_text' ? null : editResourceId.trim() || null,
          plainValue: editTarget.binding_type === 'plain_text' ? editPlainValue : undefined,
          secretValue: editTarget.binding_type === 'secret_text' && editSecretValue.trim() ? editSecretValue : undefined,
        }),
      });
      setEditTarget(null);
      await onRefreshProject();
      toast.success(`Updated binding ${editBindingName}.`);
    } catch (err) {
      setFeedback({
        type: 'error',
        message: err instanceof Error ? err.message : 'Failed to update binding',
      });
    } finally {
      setSavingEdit(false);
    }
  };

  const handleSyncConsumer = async () => {
    if (!accountId || !consumerQueue.trim()) return;
    setSyncingConsumer(true);
    setFeedback(null);
    try {
      await apiFetch(`/api/wrangler/projects/${projectId}/queues/consumer`, {
        method: 'POST',
        body: JSON.stringify({
          cloudflareAccountId: accountId,
          queueNameOrId: consumerQueue.trim(),
          scriptName: consumerScript.trim() || projectSlug,
          batchSize: Number(consumerBatch) || 10,
          maxRetries: Number(consumerRetries) || 3,
          confirm: true,
        }),
      });
      setConfirmConsumerOpen(false);
      const msg = `Attached Worker "${consumerScript || projectSlug}" as consumer on Queue "${consumerQueue}".`;
      setFeedback({ type: 'success', message: msg });
      toast.success(msg);
    } catch (err) {
      setConfirmConsumerOpen(false);
      setFeedback({
        type: 'error',
        message: err instanceof Error ? err.message : 'Failed to attach Queue consumer',
      });
    } finally {
      setSyncingConsumer(false);
    }
  };

  const discoveredOptionsForType = (bindingType: string): Array<{ id: string; label: string }> => {
    if (!discovered) return [];
    if (bindingType === 'd1') return discovered.d1.map((d) => ({ id: d.uuid, label: `${d.name} (${d.uuid.slice(0, 8)}...)` }));
    if (bindingType === 'kv_namespace') return discovered.kv.map((k) => ({ id: k.id, label: `${k.title} (${k.id.slice(0, 8)}...)` }));
    if (bindingType === 'r2_bucket') return discovered.r2.map((r) => ({ id: r.name, label: r.name }));
    if (bindingType === 'queue') return discovered.queues.map((q) => ({ id: q.queue_name, label: q.queue_name }));
    if (bindingType === 'service') return discovered.workers.map((w) => ({ id: w.id, label: w.id }));
    return [];
  };

  return (
    <div className="space-y-5 text-xs">
      {/* Account Discovery & Provisioning Controls */}
      <Card variant="neutral" padding="md" className="space-y-4">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div>
            <h3 className="text-sm font-semibold text-zinc-950 dark:text-zinc-50 flex items-center gap-2">
              <Database className="w-4 h-4 text-orange-600 dark:text-orange-400" />
              <span>Account Resource Discovery & Guided Provisioning</span>
            </h3>
            <p className="text-zinc-500 dark:text-zinc-400 mt-0.5">
              Inspect live D1, KV, R2, Queues, Durable Objects, and Worker services on the selected account before creating or linking bindings.
            </p>
          </div>
          <div className="flex flex-wrap items-center gap-2">
            <Select
              compact
              aria-label="Provisioning account"
              value={accountId}
              onChange={(e) => {
                setAccountId(e.target.value);
                setPlan(null);
              }}
              className="w-48"
            >
              {connectedAccounts.length === 0 ? (
                <option value="">No connected account</option>
              ) : (
                connectedAccounts.map((a) => (
                  <option key={a.id} value={a.id}>
                    {a.alias || a.accountName}
                  </option>
                ))
              )}
            </Select>
            <Select
              compact
              aria-label="Provisioning environment"
              value={environmentName}
              onChange={(e) => {
                setEnvironmentName(e.target.value);
                setPlan(null);
              }}
              className="w-32"
            >
              <option value="production">production</option>
              <option value="staging">staging</option>
              <option value="preview">preview</option>
              <option value="development">development</option>
            </Select>
            <Button variant="outline" size="xs" onClick={handleDiscover} loading={discovering} disabled={!accountId}>
              <RefreshCw className="w-3.5 h-3.5" />
              <span>Discover</span>
            </Button>
            <Button variant="primary" size="xs" onClick={() => handleBuildPlan()} loading={planning} disabled={!accountId}>
              <Play className="w-3.5 h-3.5" />
              <span>Plan Provisioning</span>
            </Button>
          </div>
        </div>

        {feedback && (
          <FeedbackBanner variant={feedback.type} message={feedback.message} onDismiss={() => setFeedback(null)} />
        )}

        {discovered && (
          <div className="grid grid-cols-2 sm:grid-cols-3 lg:grid-cols-6 gap-2.5 font-mono">
            <div className="p-2.5 rounded-lg border border-zinc-200 dark:border-zinc-800">
              <div className="text-[11px] text-zinc-500">D1 Found</div>
              <div className="text-base font-semibold tabular-nums">{discovered.d1.length}</div>
            </div>
            <div className="p-2.5 rounded-lg border border-zinc-200 dark:border-zinc-800">
              <div className="text-[11px] text-zinc-500">KV Found</div>
              <div className="text-base font-semibold tabular-nums">{discovered.kv.length}</div>
            </div>
            <div className="p-2.5 rounded-lg border border-zinc-200 dark:border-zinc-800">
              <div className="text-[11px] text-zinc-500">R2 Found</div>
              <div className="text-base font-semibold tabular-nums">{discovered.r2.length}</div>
            </div>
            <div className="p-2.5 rounded-lg border border-zinc-200 dark:border-zinc-800">
              <div className="text-[11px] text-zinc-500">Queues Found</div>
              <div className="text-base font-semibold tabular-nums">{discovered.queues.length}</div>
            </div>
            <div className="p-2.5 rounded-lg border border-zinc-200 dark:border-zinc-800">
              <div className="text-[11px] text-zinc-500">DO Namespaces</div>
              <div className="text-base font-semibold tabular-nums">{discovered.durableObjects.length}</div>
            </div>
            <div className="p-2.5 rounded-lg border border-zinc-200 dark:border-zinc-800">
              <div className="text-[11px] text-zinc-500">Workers</div>
              <div className="text-base font-semibold tabular-nums">{discovered.workers.length}</div>
            </div>
          </div>
        )}
      </Card>

      {/* Provisioning Plan & Selection Overrides */}
      {plan && (
        <Card variant="primary" padding="md" className="space-y-4">
          <div className="flex flex-wrap items-center justify-between gap-3">
            <div>
              <h4 className="text-sm font-semibold text-zinc-950 dark:text-zinc-50">
                Provisioning Plan — {plan.accountName} ({plan.environmentName})
              </h4>
              <p className="text-zinc-500 dark:text-zinc-400">
                Choose to link an existing Cloudflare resource, create a new one, or skip per binding before confirming execution.
              </p>
            </div>
            {canProvision && (
              <div className="flex items-center gap-2">
                <Button variant="outline" size="xs" onClick={() => handleBuildPlan(overrides)} loading={planning}>
                  Recalculate Plan
                </Button>
                <Button variant="primary" size="sm" onClick={() => setConfirmExecuteOpen(true)}>
                  Execute Provisioning ({plan.missingCount} to create)
                </Button>
              </div>
            )}
          </div>

          {plan.missingPermissions.length > 0 && (
            <div className="p-3 rounded-lg border border-amber-200 dark:border-amber-900/60 bg-amber-50/70 dark:bg-amber-950/30 text-amber-800 dark:text-amber-300 flex items-start gap-2">
              <ShieldAlert className="w-4 h-4 shrink-0 mt-0.5" />
              <div>
                <div className="font-semibold">Account token permission notice</div>
                <div>
                  Missing or denied capability checks:{' '}
                  {plan.missingPermissions.map((m) => `${m.label} (${m.state})`).join(', ')}.
                </div>
              </div>
            </div>
          )}

          {plan.items.length === 0 ? (
            <p className="text-zinc-500">No resource bindings declared for {plan.environmentName}.</p>
          ) : (
            <div className="overflow-x-auto border border-zinc-200 dark:border-zinc-800 rounded-lg">
              <table className="w-full text-left border-collapse">
                <thead>
                  <tr className="border-b border-zinc-200 dark:border-zinc-800 bg-zinc-50 dark:bg-zinc-950/60 text-zinc-500 dark:text-zinc-400">
                    <th className="py-2 px-3 font-medium">Binding</th>
                    <th className="py-2 px-3 font-medium">Type</th>
                    <th className="py-2 px-3 font-medium">Status</th>
                    <th className="py-2 px-3 font-medium">Action / Selection</th>
                    <th className="py-2 px-3 font-medium">Target Name / ID</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-zinc-100 dark:divide-zinc-800/80">
                  {plan.items.map((item) => {
                    const currentOverride = overrides[item.bindingName] || {
                      action:
                        item.status === 'existing'
                          ? 'use_existing'
                          : item.status === 'skipped'
                            ? 'skip'
                            : 'create_new',
                      selectedResourceId: item.resolvedResourceId || '',
                      desiredName: item.desiredName,
                    };
                    const canAutoProvision = ['d1', 'kv_namespace', 'r2_bucket', 'queue'].includes(item.bindingType);

                    return (
                      <tr key={item.bindingName}>
                        <td className="py-2 px-3 font-mono font-semibold text-zinc-900 dark:text-zinc-100">
                          {item.bindingName}
                        </td>
                        <td className="py-2 px-3 font-mono text-zinc-500">{item.bindingType}</td>
                        <td className="py-2 px-3">
                          <span className="font-medium text-zinc-800 dark:text-zinc-200">{item.status}</span>
                          <div className="text-[11px] text-zinc-500">{item.reason}</div>
                        </td>
                        <td className="py-2 px-3">
                          {canAutoProvision ? (
                            <div className="flex flex-wrap items-center gap-1.5">
                              <Select
                                compact
                                aria-label={`Provisioning action for ${item.bindingName}`}
                                value={currentOverride.action}
                                onChange={(e) =>
                                  setOverrides((prev) => ({
                                    ...prev,
                                    [item.bindingName]: {
                                      ...currentOverride,
                                      action: e.target.value as ProvisioningSelectionOverride['action'],
                                    },
                                  }))
                                }
                                className="w-32"
                              >
                                {(item.availableOptions?.length || 0) > 0 && (
                                  <option value="use_existing">Use Existing</option>
                                )}
                                <option value="create_new">Create New</option>
                                <option value="skip">Skip</option>
                              </Select>

                              {currentOverride.action === 'use_existing' && item.availableOptions && item.availableOptions.length > 0 && (
                                <Select
                                  compact
                                  aria-label={`Select existing resource for ${item.bindingName}`}
                                  value={currentOverride.selectedResourceId || item.availableOptions[0]?.id || ''}
                                  onChange={(e) =>
                                    setOverrides((prev) => ({
                                      ...prev,
                                      [item.bindingName]: {
                                        ...currentOverride,
                                        action: 'use_existing',
                                        selectedResourceId: e.target.value,
                                      },
                                    }))
                                  }
                                  className="w-40"
                                >
                                  {item.availableOptions.map((opt) => (
                                    <option key={opt.id} value={opt.id}>
                                      {opt.name}
                                    </option>
                                  ))}
                                </Select>
                              )}
                            </div>
                          ) : (
                            <span className="text-zinc-500">—</span>
                          )}
                        </td>
                        <td className="py-2 px-3">
                          {currentOverride.action === 'create_new' && canAutoProvision ? (
                            <Input
                              compact
                              mono
                              aria-label={`Resource name for ${item.bindingName}`}
                              value={currentOverride.desiredName ?? item.desiredName}
                              onChange={(e) =>
                                setOverrides((prev) => ({
                                  ...prev,
                                  [item.bindingName]: {
                                    ...currentOverride,
                                    action: 'create_new',
                                    desiredName: e.target.value,
                                  },
                                }))
                              }
                            />
                          ) : (
                            <span className="font-mono text-zinc-600 dark:text-zinc-300">
                              {item.resolvedResourceName || item.desiredName}
                            </span>
                          )}
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
          )}
        </Card>
      )}

      {/* Read-after-write verification report */}
      {lastProvisionResult && (
        <Card variant="emerald" padding="sm" className="space-y-2">
          <div className="flex items-center gap-2 font-semibold text-emerald-900 dark:text-emerald-200">
            <CheckCircle2 className="w-4 h-4" />
            <span>Read-After-Write Verification Results (Run {lastProvisionResult.runId.slice(0, 8)})</span>
          </div>
          <div className="space-y-1">
            {lastProvisionResult.verifications.map((v, idx) => (
              <div key={idx} className="flex flex-wrap items-center justify-between gap-2 py-1 border-b last:border-b-0 border-emerald-200/60 dark:border-emerald-900/40">
                <span className="font-mono font-medium">
                  {v.bindingName} ({v.bindingType}) → {v.resourceName}
                </span>
                <span className="text-[11px] font-mono">
                  {v.verified ? 'VERIFIED' : 'UNCONFIRMED'} via {v.verificationMethod} — {v.detail}
                </span>
              </div>
            ))}
          </div>
        </Card>
      )}

      {/* Binding Diagnostics & Safe Edit/Detach Table */}
      <Card variant="neutral" padding="none" className="overflow-hidden">
        <div className="px-4 py-3 border-b border-zinc-200 dark:border-zinc-800 flex flex-wrap items-center justify-between gap-2">
          <div className="font-semibold text-zinc-950 dark:text-zinc-50 flex items-center gap-2">
            <Link2 className="w-4 h-4 text-orange-600 dark:text-orange-400" />
            <span>Binding Health Diagnostics ({environmentName})</span>
          </div>
          <span className="text-[11px] text-zinc-500 dark:text-zinc-400">
            Detaching a binding only updates this project — underlying Cloudflare resources are never deleted here.
          </span>
        </div>

        {diagnostics.length === 0 ? (
          <div className="p-4 text-zinc-500 dark:text-zinc-400">
            No bindings resolved for {environmentName}. Add bindings using the form above or import a Wrangler config.
          </div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left border-collapse">
              <thead>
                <tr className="border-b border-zinc-200 dark:border-zinc-800 bg-zinc-50 dark:bg-zinc-950/60 text-zinc-500 dark:text-zinc-400">
                  <th className="py-2 px-3 font-medium">Binding</th>
                  <th className="py-2 px-3 font-medium">Status</th>
                  <th className="py-2 px-3 font-medium">Diagnostic Detail</th>
                  <th className="py-2 px-3 font-medium text-right">Actions</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-zinc-100 dark:divide-zinc-800/80">
                {diagnostics.map((d) => {
                  const row = bindings.find((b) => b.id === d.bindingId);
                  return (
                    <tr key={`${d.bindingName}-${d.bindingId || 'none'}`}>
                      <td className="py-2.5 px-3 whitespace-nowrap">
                        <div className="font-mono font-semibold text-zinc-900 dark:text-zinc-100">{d.bindingName}</div>
                        <div className="font-mono text-[11px] text-zinc-500">{d.bindingType}</div>
                      </td>
                      <td className="py-2.5 px-3 whitespace-nowrap">
                        <span className={`inline-block px-2 py-0.5 rounded border font-medium ${DIAG_STATUS_STYLE[d.status]}`}>
                          {DIAG_STATUS_LABEL[d.status]}
                        </span>
                      </td>
                      <td className="py-2.5 px-3">
                        <div className="text-zinc-700 dark:text-zinc-300">{d.message}</div>
                        {d.suggestion && (
                          <div className="text-[11px] text-zinc-500 dark:text-zinc-400 mt-0.5">{d.suggestion}</div>
                        )}
                      </td>
                      <td className="py-2.5 px-3 text-right whitespace-nowrap">
                        {canModify && row && (
                          <div className="inline-flex items-center gap-1.5">
                            {(row.binding_type !== 'secret_text' || canWriteSecrets) && (
                              <Button variant="ghost" size="xs" onClick={() => openEditModal(row)}>
                                <Edit3 className="w-3.5 h-3.5" />
                                <span>Edit</span>
                              </Button>
                            )}
                            {(row.binding_type !== 'secret_text' || canWriteSecrets) && (
                              <Button
                                variant="ghost"
                                size="xs"
                                onClick={() => setDetachTarget(row)}
                                className="text-red-600 dark:text-red-400 hover:bg-red-50 dark:hover:bg-red-950/30"
                              >
                                <Trash2 className="w-3.5 h-3.5" />
                                <span>Detach</span>
                              </Button>
                            )}
                          </div>
                        )}
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        )}
      </Card>

      {/* Queue Consumer Attachment */}
      {canProvision && accountId && (
        <Card variant="compact" padding="md" className="space-y-3">
          <div className="flex items-center gap-2 font-semibold text-zinc-900 dark:text-zinc-100">
            <AlertTriangle className="w-4 h-4 text-orange-600 dark:text-orange-400" />
            <span>Attach Queue Consumer to Worker Script (Explicit Sync)</span>
          </div>
          <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-5 gap-2.5 items-end">
            <FormField label="Queue Name or ID">
              {discovered && discovered.queues.length > 0 ? (
                <Select
                  compact
                  value={consumerQueue}
                  onChange={(e) => setConsumerQueue(e.target.value)}
                >
                  <option value="">Select discovered queue...</option>
                  {discovered.queues.map((q) => (
                    <option key={q.queue_id} value={q.queue_name}>
                      {q.queue_name}
                    </option>
                  ))}
                </Select>
              ) : (
                <Input
                  compact
                  mono
                  value={consumerQueue}
                  onChange={(e) => setConsumerQueue(e.target.value)}
                  placeholder="my-queue"
                />
              )}
            </FormField>
            <FormField label="Consumer Worker Script">
              <Input
                compact
                mono
                value={consumerScript}
                onChange={(e) => setConsumerScript(e.target.value)}
              />
            </FormField>
            <FormField label="Max Batch Size">
              <Input
                compact
                mono
                type="number"
                min={1}
                max={100}
                value={consumerBatch}
                onChange={(e) => setConsumerBatch(e.target.value)}
              />
            </FormField>
            <FormField label="Max Retries">
              <Input
                compact
                mono
                type="number"
                min={0}
                max={100}
                value={consumerRetries}
                onChange={(e) => setConsumerRetries(e.target.value)}
              />
            </FormField>
            <Button
              variant="outline"
              size="sm"
              disabled={!consumerQueue.trim()}
              onClick={() => setConfirmConsumerOpen(true)}
            >
              Sync Consumer
            </Button>
          </div>
        </Card>
      )}

      {/* Confirm Provisioning */}
      <ConfirmDialog
        open={confirmExecuteOpen}
        onClose={() => setConfirmExecuteOpen(false)}
        onConfirm={handleExecuteProvisioning}
        variant="warning"
        title="Confirm Cloudflare Resource Provisioning"
        message={`This will create ${plan?.missingCount ?? 0} missing Cloudflare resource(s) on account "${plan?.accountName || ''}", verify each created resource with Cloudflare, and link their IDs to environment "${environmentName}".`}
        confirmLabel="Create & Link Resources"
        busy={executing}
      />

      {/* Confirm Queue Consumer Sync */}
      <ConfirmDialog
        open={confirmConsumerOpen}
        onClose={() => setConfirmConsumerOpen(false)}
        onConfirm={handleSyncConsumer}
        variant="warning"
        title="Confirm Queue Consumer Attachment"
        message={`Attach Worker "${consumerScript || projectSlug}" as a consumer on Cloudflare Queue "${consumerQueue}"?`}
        confirmLabel="Attach Consumer"
        busy={syncingConsumer}
      />

      {/* Confirm Safe Detach */}
      <ConfirmDialog
        open={Boolean(detachTarget)}
        onClose={() => setDetachTarget(null)}
        onConfirm={handleSafeDetach}
        variant="danger"
        title="Detach Project Binding"
        message="This removes the binding declaration from this ClareOS project only. Your underlying D1 database, KV namespace, R2 bucket, or Queue in Cloudflare will NOT be deleted."
        detail={detachTarget ? `${detachTarget.binding_name} (${detachTarget.binding_type})` : undefined}
        confirmLabel="Detach Binding"
        busy={detaching}
      />

      {/* Edit / Re-bind Modal */}
      <ModalDialog
        open={Boolean(editTarget)}
        onClose={() => setEditTarget(null)}
        title={`Edit Binding — ${editTarget?.binding_name || ''}`}
      >
        {editTarget && (
          <form onSubmit={handleSaveEdit} className="space-y-3.5 text-xs">
            <FormField label="Binding Name">
              <Input mono required value={editBindingName} onChange={(e) => setEditBindingName(e.target.value)} />
            </FormField>

            {editTarget.binding_type === 'plain_text' ? (
              <FormField label="Plain Variable Value">
                <Input mono value={editPlainValue} onChange={(e) => setEditPlainValue(e.target.value)} />
              </FormField>
            ) : editTarget.binding_type === 'secret_text' ? (
              <FormField label="Rotate Secret Value (optional — leave blank to keep existing)">
                <Input
                  type="password"
                  mono
                  value={editSecretValue}
                  onChange={(e) => setEditSecretValue(e.target.value)}
                  placeholder="Enter new secret value"
                />
              </FormField>
            ) : (
              <>
                {discoveredOptionsForType(editTarget.binding_type).length > 0 && (
                  <FormField label="Pick from Discovered Account Resources">
                    <Select
                      value={editResourceId}
                      onChange={(e) => setEditResourceId(e.target.value)}
                    >
                      <option value="">Manual ID / Select...</option>
                      {discoveredOptionsForType(editTarget.binding_type).map((opt) => (
                        <option key={opt.id} value={opt.id}>
                          {opt.label}
                        </option>
                      ))}
                    </Select>
                  </FormField>
                )}
                <FormField label="Resource ID / Bucket / Queue / Service Name">
                  <Input
                    mono
                    value={editResourceId}
                    onChange={(e) => setEditResourceId(e.target.value)}
                  />
                </FormField>
              </>
            )}

            <div className="flex justify-end gap-2 pt-2">
              <Button variant="outline" size="sm" onClick={() => setEditTarget(null)}>
                Cancel
              </Button>
              <Button type="submit" variant="primary" size="sm" loading={savingEdit}>
                Save Changes
              </Button>
            </div>
          </form>
        )}
      </ModalDialog>
    </div>
  );
}

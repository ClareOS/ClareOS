import React, { useCallback, useEffect, useState } from 'react';
import {
  Activity,
  CheckSquare,
  Cloud,
  Copy,
  GitBranch,
  KeyRound,
  Pause,
  Play,
  Plus,
  RefreshCw,
  Square,
  Trash2,
  Webhook,
  X,
} from 'lucide-react';
import { apiFetch, formatDateTime } from '../lib/api';
import type {
  CloudflareAccount,
  GitTrigger,
  GitWebhookDelivery,
  Role,
  WorkerProject,
} from '../types/api';
import { DocHelpButton } from './DocsView';
import { StatusIndicator } from './StatusIndicator';
import { Button } from './ui/Button';
import { Card, MetricCard, SectionCard } from './ui/Card';
import { ConfirmDialog } from './ui/ConfirmDialog';
import { EmptyState } from './ui/EmptyState';
import { FeedbackBanner } from './ui/FeedbackBanner';
import { FormField, Input, Select } from './ui/FormControls';
import { PageHeader } from './ui/PageHeader';
import { TableSkeleton } from './ui/Skeleton';
import { useToast } from './ui/ToastProvider';

interface GitTriggersViewProps {
  projects: WorkerProject[];
  accounts: CloudflareAccount[];
  userRole: Role;
  onRefresh: () => Promise<void>;
  onOpenDoc?: (docPath: string, anchor?: string | null) => void;
}

export function GitTriggersView({ projects, accounts, userRole, onRefresh, onOpenDoc }: GitTriggersViewProps) {
  const toast = useToast();
  const connectedAccounts = accounts.filter((a) => a.status === 'connected');
  const [triggers, setTriggers] = useState<GitTrigger[]>([]);
  const [deliveries, setDeliveries] = useState<GitWebhookDelivery[]>([]);
  const [loading, setLoading] = useState(true);
  const [feedback, setFeedback] = useState<{ type: 'success' | 'error'; message: string } | null>(null);
  const [revealedSecret, setRevealedSecret] = useState<{
    repoFullName: string;
    webhookUrl: string;
    secret: string;
  } | null>(null);

  // Confirmations
  const [confirmDeleteTrigger, setConfirmDeleteTrigger] = useState<GitTrigger | null>(null);
  const [confirmRotateTrigger, setConfirmRotateTrigger] = useState<GitTrigger | null>(null);
  const [actionBusy, setActionBusy] = useState(false);

  // Create form state
  const [showForm, setShowForm] = useState(false);
  const [projectId, setProjectId] = useState(projects[0]?.id || '');
  const [repoFullName, setRepoFullName] = useState('');
  const [branchPattern, setBranchPattern] = useState('main');
  const [environmentName, setEnvironmentName] = useState('production');
  const [deployMode, setDeployMode] = useState<'create-new' | 'update-existing'>('update-existing');
  const [scriptNameOverride, setScriptNameOverride] = useState('');
  const [selectedAccounts, setSelectedAccounts] = useState<Set<string>>(new Set());
  const [creating, setCreating] = useState(false);

  const canWrite = userRole !== 'viewer';
  const isAdmin = userRole === 'org_admin' || userRole === 'super_admin';

  useEffect(() => {
    if (!projectId && projects.length > 0) {
      setProjectId(projects[0].id);
    }
  }, [projects, projectId]);

  const loadTriggers = useCallback(async () => {
    setLoading(true);
    try {
      const res = await apiFetch<{ triggers: GitTrigger[]; deliveries: GitWebhookDelivery[] }>('/api/git/triggers');
      setTriggers(res.triggers);
      setDeliveries(res.deliveries);
    } catch (err) {
      setFeedback({ type: 'error', message: err instanceof Error ? err.message : 'Failed to load Git triggers' });
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    loadTriggers();
  }, [loadTriggers]);

  const toggleAccount = (id: string) => {
    setSelectedAccounts((prev) => {
      const next = new Set(prev);
      if (next.has(id)) next.delete(id);
      else next.add(id);
      return next;
    });
  };

  const fullWebhookUrl = (path: string) => {
    if (typeof window === 'undefined') return path;
    return `${window.location.origin}${path}`;
  };

  const copyValue = async (value: string, label: string) => {
    try {
      await navigator.clipboard.writeText(value);
      toast.success(`${label} copied to clipboard.`);
    } catch {
      toast.error('Clipboard access denied.');
    }
  };

  const handleCreate = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!projectId || selectedAccounts.size === 0) return;
    setCreating(true);
    setFeedback(null);
    try {
      const res = await apiFetch<{ trigger: GitTrigger | null; webhookSecret: string }>('/api/git/triggers', {
        method: 'POST',
        body: JSON.stringify({
          projectId,
          repoFullName: repoFullName.trim(),
          branchPattern: branchPattern.trim() || 'main',
          environmentName: environmentName.trim() || 'production',
          deployMode,
          targetAccountIds: Array.from(selectedAccounts),
          scriptNameOverride: scriptNameOverride.trim() || null,
        }),
      });
      if (res.trigger) {
        setRevealedSecret({
          repoFullName: res.trigger.repoFullName,
          webhookUrl: fullWebhookUrl(res.trigger.webhookPath),
          secret: res.webhookSecret,
        });
      }
      setRepoFullName('');
      setScriptNameOverride('');
      setShowForm(false);
      toast.success('Git webhook trigger created.');
      await loadTriggers();
    } catch (err) {
      setFeedback({ type: 'error', message: err instanceof Error ? err.message : 'Failed to create trigger' });
    } finally {
      setCreating(false);
    }
  };

  const handleToggleEnabled = async (trigger: GitTrigger) => {
    setFeedback(null);
    try {
      await apiFetch(`/api/git/triggers/${trigger.id}`, {
        method: 'PATCH',
        body: JSON.stringify({ enabled: !trigger.enabled }),
      });
      toast.success(trigger.enabled ? `Paused trigger for ${trigger.repoFullName}.` : `Resumed trigger for ${trigger.repoFullName}.`);
      await loadTriggers();
    } catch (err) {
      setFeedback({ type: 'error', message: err instanceof Error ? err.message : 'Failed to update trigger status' });
    }
  };

  const executeRotateSecret = async () => {
    if (!confirmRotateTrigger) return;
    setActionBusy(true);
    setFeedback(null);
    try {
      const trigger = confirmRotateTrigger;
      const res = await apiFetch<{ trigger: GitTrigger | null; webhookSecret?: string }>(
        `/api/git/triggers/${trigger.id}`,
        {
          method: 'PATCH',
          body: JSON.stringify({ rotateSecret: true }),
        }
      );
      if (res.webhookSecret) {
        setRevealedSecret({
          repoFullName: trigger.repoFullName,
          webhookUrl: fullWebhookUrl(trigger.webhookPath),
          secret: res.webhookSecret,
        });
      }
      setConfirmRotateTrigger(null);
      toast.success('Rotated HMAC webhook secret.');
      await loadTriggers();
    } catch (err) {
      setFeedback({ type: 'error', message: err instanceof Error ? err.message : 'Failed to rotate secret' });
    } finally {
      setActionBusy(false);
    }
  };

  const handleTestDispatch = async (trigger: GitTrigger) => {
    setFeedback(null);
    try {
      const res = await apiFetch<{ batchId?: string }>(`/api/git/triggers/${trigger.id}/test`, {
        method: 'POST',
      });
      const msg = `Test push dispatched deployment batch ${res.batchId ? res.batchId.slice(0, 8) : ''}.`;
      setFeedback({ type: 'success', message: msg });
      toast.success(msg);
      await Promise.all([loadTriggers(), onRefresh()]);
    } catch (err) {
      setFeedback({ type: 'error', message: err instanceof Error ? err.message : 'Test dispatch failed' });
    }
  };

  const executeDeleteTrigger = async () => {
    if (!confirmDeleteTrigger) return;
    setActionBusy(true);
    setFeedback(null);
    try {
      await apiFetch(`/api/git/triggers/${confirmDeleteTrigger.id}`, { method: 'DELETE' });
      toast.success(`Deleted Git trigger for ${confirmDeleteTrigger.repoFullName}.`);
      setConfirmDeleteTrigger(null);
      await loadTriggers();
    } catch (err) {
      setFeedback({ type: 'error', message: err instanceof Error ? err.message : 'Failed to delete trigger' });
    } finally {
      setActionBusy(false);
    }
  };

  const activeTriggersCount = triggers.filter((t) => t.enabled).length;

  return (
    <div className="space-y-6">
      <PageHeader
        eyebrow="Delivery & Traffic"
        title="Git-to-Edge Auto-Deploy"
        description="Connect GitHub repositories with HMAC-SHA256 verified webhooks to automatically deploy multi-account batches on push."
        actions={
          <>
            <DocHelpButton
              label="Git CI/CD Guide"
              onClick={onOpenDoc ? () => onOpenDoc('user-guide/git-integration.md') : undefined}
            />
            <Button variant="outline" size="md" onClick={loadTriggers} disabled={loading}>
              <RefreshCw className={`w-3.5 h-3.5 ${loading ? 'animate-spin' : ''}`} />
              <span>Refresh</span>
            </Button>
            {canWrite && (
              <Button variant="primary" size="md" onClick={() => setShowForm((v) => !v)}>
                <Plus className="w-3.5 h-3.5" />
                <span>{showForm ? 'Hide Form' : 'New Git Trigger'}</span>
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

      {/* Pipeline Summary KPIs */}
      <div className="grid grid-cols-1 sm:grid-cols-3 gap-4">
        <MetricCard
          label="Active Git Triggers"
          value={activeTriggersCount}
          variant="orange"
          icon={GitBranch}
          hint={`${triggers.length} total configured`}
        />
        <MetricCard
          label="Recent Webhook Deliveries"
          value={deliveries.length}
          variant="emerald"
          icon={Activity}
          hint="HMAC-SHA256 signature verified"
        />
        <MetricCard
          label="Connected Target Accounts"
          value={connectedAccounts.length}
          variant="amber"
          icon={Cloud}
          hint={`${projects.length} Worker project(s) available`}
        />
      </div>

      {revealedSecret && (
        <Card variant="amber" padding="md" className="space-y-3 text-xs">
          <div role="status" className="space-y-3">
            <div className="flex items-center justify-between gap-2">
              <span className="font-semibold text-amber-900 dark:text-amber-200">
                GitHub Webhook Credentials for {revealedSecret.repoFullName} (shown once)
              </span>
              <button
                type="button"
                onClick={() => setRevealedSecret(null)}
                aria-label="Close credentials panel"
                className="p-1 text-amber-700 dark:text-amber-300 rounded-lg hover:bg-black/5 dark:hover:bg-white/10"
              >
                <X className="w-4 h-4" />
              </button>
            </div>
            <div className="grid grid-cols-1 md:grid-cols-2 gap-3 font-mono">
              <div className="p-2.5 rounded-lg bg-white dark:bg-zinc-900 border border-amber-200 dark:border-amber-900/60 flex items-center justify-between gap-2">
                <span className="truncate">Payload URL: {revealedSecret.webhookUrl}</span>
                <button
                  type="button"
                  onClick={() => copyValue(revealedSecret.webhookUrl, 'Webhook payload URL')}
                  className="shrink-0 p-1 hover:text-orange-600 dark:hover:text-orange-400 rounded"
                  title="Copy Payload URL"
                  aria-label="Copy Payload URL"
                >
                  <Copy className="w-3.5 h-3.5" />
                </button>
              </div>
              <div className="p-2.5 rounded-lg bg-white dark:bg-zinc-900 border border-amber-200 dark:border-amber-900/60 flex items-center justify-between gap-2">
                <span className="truncate">Secret: {revealedSecret.secret}</span>
                <button
                  type="button"
                  onClick={() => copyValue(revealedSecret.secret, 'Webhook HMAC secret')}
                  className="shrink-0 p-1 hover:text-orange-600 dark:hover:text-orange-400 rounded"
                  title="Copy Secret"
                  aria-label="Copy Secret"
                >
                  <Copy className="w-3.5 h-3.5" />
                </button>
              </div>
            </div>
            <p className="text-[11px] text-amber-800 dark:text-amber-300">
              In GitHub → Repository Settings → Webhooks → Add webhook: set Content type to{' '}
              <code className="font-mono">application/json</code> and trigger on push events.
            </p>
          </div>
        </Card>
      )}

      {showForm && canWrite && (
        <Card variant="elevated" padding="md">
          <form onSubmit={handleCreate} className="space-y-4 text-xs">
            <div className="flex items-center justify-between">
              <div>
                <h2 className="text-sm font-semibold text-zinc-950 dark:text-zinc-50">Create GitHub Webhook Trigger</h2>
                <p className="text-[11px] text-zinc-500 dark:text-zinc-400 mt-0.5">
                  Automatically validate, snapshot, and deploy matching branch pushes across selected Cloudflare accounts.
                </p>
              </div>
              <button
                type="button"
                onClick={() => setShowForm(false)}
                aria-label="Close trigger creation form"
                className="p-1.5 rounded-lg text-zinc-400 hover:text-zinc-700 dark:hover:text-zinc-100 hover:bg-zinc-100 dark:hover:bg-zinc-800"
              >
                <X className="w-4 h-4" />
              </button>
            </div>
            <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
              <FormField id="git-project" label="Worker Project" required>
                <Select
                  id="git-project"
                  required
                  value={projectId}
                  onChange={(e) => setProjectId(e.target.value)}
                >
                  {projects.length === 0 && <option value="">No projects available</option>}
                  {projects.map((p) => (
                    <option key={p.id} value={p.id}>
                      {p.name}
                    </option>
                  ))}
                </Select>
              </FormField>

              <FormField id="git-repo" label="GitHub Repository (owner/repo)" required>
                <Input
                  id="git-repo"
                  type="text"
                  required
                  mono
                  value={repoFullName}
                  onChange={(e) => setRepoFullName(e.target.value)}
                  placeholder="acme-org/edge-api"
                />
              </FormField>

              <FormField id="git-branch" label="Branch Pattern(s)" required>
                <Input
                  id="git-branch"
                  type="text"
                  required
                  mono
                  value={branchPattern}
                  onChange={(e) => setBranchPattern(e.target.value)}
                  placeholder="main, release/*"
                />
              </FormField>

              <FormField id="git-env" label="Environment">
                <Input
                  id="git-env"
                  type="text"
                  value={environmentName}
                  onChange={(e) => setEnvironmentName(e.target.value)}
                  placeholder="production"
                />
              </FormField>

              <FormField id="git-mode" label="Deploy Mode">
                <Select
                  id="git-mode"
                  value={deployMode}
                  onChange={(e) => setDeployMode(e.target.value as 'create-new' | 'update-existing')}
                >
                  <option value="update-existing">Update Existing (or Create)</option>
                  <option value="create-new">Create New Only</option>
                </Select>
              </FormField>

              <FormField id="git-override" label="Script Name Override (Optional)">
                <Input
                  id="git-override"
                  type="text"
                  mono
                  value={scriptNameOverride}
                  onChange={(e) => setScriptNameOverride(e.target.value)}
                  placeholder="defaults to project slug"
                />
              </FormField>
            </div>

            <div>
              <div className="block font-medium text-zinc-700 dark:text-zinc-300 mb-2">
                Target Cloudflare Accounts ({selectedAccounts.size} selected)
              </div>
              {connectedAccounts.length === 0 ? (
                <div className="p-3 rounded-lg border border-zinc-200 dark:border-zinc-800 bg-zinc-50 dark:bg-zinc-950/60 text-zinc-500 dark:text-zinc-400">
                  No connected Cloudflare accounts available. Connect an account first.
                </div>
              ) : (
                <div className="grid grid-cols-1 md:grid-cols-3 gap-2">
                  {connectedAccounts.map((a) => {
                    const checked = selectedAccounts.has(a.id);
                    return (
                      <button
                        key={a.id}
                        type="button"
                        onClick={() => toggleAccount(a.id)}
                        className={`min-h-[38px] flex items-center gap-2 p-2.5 rounded-lg border text-left transition-colors ${
                          checked
                            ? 'border-orange-500 bg-orange-50/70 dark:bg-orange-500/10 text-zinc-950 dark:text-zinc-50'
                            : 'border-zinc-200 dark:border-zinc-800 text-zinc-600 dark:text-zinc-400 hover:bg-zinc-50 dark:hover:bg-zinc-800/50'
                        }`}
                      >
                        {checked ? (
                          <CheckSquare className="w-3.5 h-3.5 text-orange-600 dark:text-orange-400 shrink-0" />
                        ) : (
                          <Square className="w-3.5 h-3.5 shrink-0" />
                        )}
                        <span className="truncate font-medium">{a.alias || a.accountName}</span>
                      </button>
                    );
                  })}
                </div>
              )}
            </div>

            <div className="flex justify-end gap-2 pt-3 border-t border-zinc-200 dark:border-zinc-800">
              <Button variant="outline" size="sm" onClick={() => setShowForm(false)}>
                Cancel
              </Button>
              <Button
                type="submit"
                variant="primary"
                size="sm"
                loading={creating}
                disabled={creating || selectedAccounts.size === 0 || !projectId}
              >
                {creating ? 'Creating...' : 'Create Webhook Trigger'}
              </Button>
            </div>
          </form>
        </Card>
      )}

      {/* Configured Triggers */}
      <SectionCard
        title="Configured Repository Triggers"
        icon={GitBranch}
        variant="neutral"
        noPadding
        actions={
          <span className="text-xs font-mono tabular-nums text-zinc-500 dark:text-zinc-400">
            {triggers.length} trigger(s)
          </span>
        }
      >
        {loading ? (
          <TableSkeleton rows={4} columns={5} />
        ) : triggers.length === 0 ? (
          <EmptyState
            icon={GitBranch}
            title="No Git triggers configured yet"
            description="Create a GitHub webhook trigger to automatically bundle and deploy Worker batches when pushing matching branches."
            action={
              canWrite ? (
                <Button variant="primary" size="sm" onClick={() => setShowForm(true)}>
                  <Plus className="w-3.5 h-3.5" />
                  <span>New Git Trigger</span>
                </Button>
              ) : undefined
            }
          />
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left border-collapse text-xs">
              <thead>
                <tr className="border-b border-zinc-200 dark:border-zinc-800 text-zinc-500 dark:text-zinc-400 bg-zinc-50/80 dark:bg-zinc-950/60">
                  <th className="py-2.5 px-4 font-medium">Repository &amp; Branch</th>
                  <th className="py-2.5 px-4 font-medium">Project &amp; Targets</th>
                  <th className="py-2.5 px-4 font-medium">Webhook Endpoint</th>
                  <th className="py-2.5 px-4 font-medium">Status</th>
                  <th className="py-2.5 px-4 font-medium text-right">Actions</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-zinc-100 dark:divide-zinc-800/80">
                {triggers.map((t) => (
                  <tr key={t.id} className="hover:bg-zinc-50/90 dark:hover:bg-zinc-800/40 transition-colors">
                    <td className="py-3 px-4 whitespace-nowrap">
                      <div className="font-mono font-medium text-zinc-950 dark:text-zinc-50 flex items-center gap-1.5">
                        <GitBranch className="w-3.5 h-3.5 text-orange-600 dark:text-orange-400 shrink-0" />
                        <span>{t.repoFullName}</span>
                      </div>
                      <div className="text-[11px] font-mono text-zinc-500 dark:text-zinc-400 mt-0.5">
                        branches: {t.branchPattern} · env: {t.environmentName}
                      </div>
                    </td>
                    <td className="py-3 px-4 whitespace-nowrap">
                      <div className="font-medium text-zinc-950 dark:text-zinc-50">{t.projectName}</div>
                      <div className="text-[11px] font-mono tabular-nums text-zinc-500 dark:text-zinc-400">
                        {t.targetAccountIds.length} account(s) · {t.deliveryCount} deliveries
                      </div>
                    </td>
                    <td className="py-3 px-4 font-mono text-[11px] text-zinc-500 dark:text-zinc-400 whitespace-nowrap">
                      <div className="flex items-center gap-1.5">
                        <span className="truncate max-w-[220px]">{fullWebhookUrl(t.webhookPath)}</span>
                        <button
                          type="button"
                          onClick={() => copyValue(fullWebhookUrl(t.webhookPath), 'Webhook URL')}
                          className="p-1 hover:text-orange-600 dark:hover:text-orange-400 rounded"
                          title="Copy Webhook URL"
                          aria-label={`Copy webhook URL for ${t.repoFullName}`}
                        >
                          <Copy className="w-3.5 h-3.5" />
                        </button>
                      </div>
                      {t.lastTriggeredAt && (
                        <div className="mt-0.5">
                          Last: {formatDateTime(t.lastTriggeredAt)} {t.lastCommitSha ? `· ${t.lastCommitSha.slice(0, 7)}` : ''}
                        </div>
                      )}
                    </td>
                    <td className="py-3 px-4">
                      <StatusIndicator status={t.enabled ? 'active' : 'disabled'} />
                    </td>
                    <td className="py-3 px-4 text-right whitespace-nowrap">
                      <div className="inline-flex items-center gap-1.5">
                        {canWrite && (
                          <>
                            <Button
                              variant="outline"
                              size="xs"
                              onClick={() => handleTestDispatch(t)}
                              title="Simulate push & deploy"
                            >
                              <Play className="w-3 h-3" />
                              <span>Run</span>
                            </Button>
                            <Button
                              variant="outline"
                              size="xs"
                              onClick={() => handleToggleEnabled(t)}
                              title={t.enabled ? 'Pause trigger' : 'Resume trigger'}
                              aria-label={t.enabled ? `Pause trigger for ${t.repoFullName}` : `Resume trigger for ${t.repoFullName}`}
                            >
                              {t.enabled ? <Pause className="w-3.5 h-3.5" /> : <Play className="w-3.5 h-3.5" />}
                            </Button>
                            <Button
                              variant="outline"
                              size="xs"
                              onClick={() => setConfirmRotateTrigger(t)}
                              title="Rotate HMAC Secret"
                              aria-label={`Rotate HMAC secret for ${t.repoFullName}`}
                            >
                              <KeyRound className="w-3.5 h-3.5" />
                            </Button>
                          </>
                        )}
                        {isAdmin && (
                          <Button
                            variant="outline"
                            size="xs"
                            onClick={() => setConfirmDeleteTrigger(t)}
                            aria-label={`Delete trigger for ${t.repoFullName}`}
                            title="Delete trigger"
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
        )}
      </SectionCard>

      {/* Delivery History */}
      <SectionCard
        title="Recent Webhook Deliveries"
        icon={Webhook}
        variant="neutral"
        noPadding
        actions={
          <span className="text-xs font-mono tabular-nums text-zinc-500 dark:text-zinc-400">
            {deliveries.length} event(s)
          </span>
        }
      >
        {deliveries.length === 0 ? (
          <EmptyState
            icon={Webhook}
            title="No GitHub webhook deliveries recorded yet"
            description="Incoming GitHub push deliveries and test dispatches will appear here with verification status."
          />
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left border-collapse text-xs">
              <thead>
                <tr className="border-b border-zinc-200 dark:border-zinc-800 text-zinc-500 dark:text-zinc-400 bg-zinc-50/80 dark:bg-zinc-950/60">
                  <th className="py-2.5 px-4 font-medium">Timestamp</th>
                  <th className="py-2.5 px-4 font-medium">Repository · Branch</th>
                  <th className="py-2.5 px-4 font-medium">Commit / Pusher</th>
                  <th className="py-2.5 px-4 font-medium">Status</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-zinc-100 dark:divide-zinc-800/80">
                {deliveries.map((d) => (
                  <tr key={d.id} className="hover:bg-zinc-50/90 dark:hover:bg-zinc-800/40 transition-colors">
                    <td className="py-3 px-4 font-mono tabular-nums text-zinc-500 dark:text-zinc-400 whitespace-nowrap">
                      {formatDateTime(d.created_at)}
                    </td>
                    <td className="py-3 px-4 font-mono whitespace-nowrap text-zinc-950 dark:text-zinc-50">
                      {d.repo_full_name} {d.branch ? `· ${d.branch}` : ''}
                    </td>
                    <td className="py-3 px-4">
                      <div className="truncate max-w-md text-zinc-800 dark:text-zinc-200">
                        {d.commit_message || d.event_type}
                      </div>
                      <div className="text-[11px] font-mono text-zinc-500 dark:text-zinc-400">
                        {d.commit_sha ? d.commit_sha.slice(0, 7) : '—'} {d.pusher ? `· ${d.pusher}` : ''}
                        {d.batch_id ? ` · batch ${d.batch_id.slice(0, 8)}` : ''}
                      </div>
                    </td>
                    <td className="py-3 px-4">
                      <StatusIndicator status={d.status} />
                      {d.error_message && <div className="text-[11px] text-red-500 mt-0.5">{d.error_message}</div>}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </SectionCard>

      {/* Confirmations */}
      <ConfirmDialog
        open={Boolean(confirmRotateTrigger)}
        onClose={() => setConfirmRotateTrigger(null)}
        onConfirm={executeRotateSecret}
        variant="warning"
        title="Rotate Webhook HMAC Secret"
        message="Rotating the HMAC secret immediately invalidates the existing GitHub webhook signature key. Update GitHub Repository Settings with the newly generated secret right away."
        detail={confirmRotateTrigger?.repoFullName}
        confirmLabel="Rotate Secret"
        busy={actionBusy}
      />

      <ConfirmDialog
        open={Boolean(confirmDeleteTrigger)}
        onClose={() => setConfirmDeleteTrigger(null)}
        onConfirm={executeDeleteTrigger}
        variant="danger"
        title="Delete GitHub Trigger"
        message="Delete this auto-deploy webhook trigger? Incoming push deliveries for this endpoint will no longer trigger deployments."
        detail={
          confirmDeleteTrigger
            ? `${confirmDeleteTrigger.repoFullName} (${confirmDeleteTrigger.projectName})`
            : undefined
        }
        confirmLabel="Delete Trigger"
        busy={actionBusy}
      />
    </div>
  );
}

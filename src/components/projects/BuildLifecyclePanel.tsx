import React, { useEffect, useState } from 'react';
import {
  AlertTriangle,
  CheckCircle2,
  ExternalLink,
  Hammer,
  Lock,
  Package,
  Play,
  RefreshCw,
  Save,
  Trash2,
  XCircle,
} from 'lucide-react';
import { apiFetch } from '../../lib/api';
import type {
  BuildManifestInspection,
  BuildRunRecord,
  BuildRunnerPublicConfig,
} from '../../types/api';
import { Button } from '../ui/Button';
import { Card } from '../ui/Card';
import { ConfirmDialog } from '../ui/ConfirmDialog';
import { FeedbackBanner } from '../ui/FeedbackBanner';
import { FormField, Input, Select } from '../ui/FormControls';
import { useToast } from '../ui/ToastProvider';

interface BuildLifecyclePanelProps {
  projectId: string;
  canModify: boolean;
  canWriteSecrets: boolean;
  canDeploy: boolean;
  onCreateSnapshot: () => Promise<void>;
  onNavigateToDeploy: () => void;
}

const RUN_STATUS_STYLE: Record<BuildRunRecord['status'], string> = {
  planned: 'border-zinc-200 dark:border-zinc-700 text-zinc-700 dark:text-zinc-300',
  approved: 'border-zinc-200 dark:border-zinc-700 text-zinc-700 dark:text-zinc-300',
  queued: 'border-amber-200 dark:border-amber-900/60 bg-amber-50/70 dark:bg-amber-950/30 text-amber-800 dark:text-amber-300',
  running: 'border-amber-200 dark:border-amber-900/60 bg-amber-50/70 dark:bg-amber-950/30 text-amber-800 dark:text-amber-300',
  succeeded: 'border-emerald-200 dark:border-emerald-900/60 bg-emerald-50/70 dark:bg-emerald-950/30 text-emerald-700 dark:text-emerald-300',
  failed: 'border-red-200 dark:border-red-900/60 bg-red-50/70 dark:bg-red-950/30 text-red-700 dark:text-red-300',
  cancelled: 'border-zinc-200 dark:border-zinc-700 text-zinc-500 dark:text-zinc-400',
  runner_unavailable: 'border-amber-200 dark:border-amber-900/60 bg-amber-50/70 dark:bg-amber-950/30 text-amber-800 dark:text-amber-300',
};

export function BuildLifecyclePanel({
  projectId,
  canModify,
  canWriteSecrets,
  canDeploy,
  onCreateSnapshot,
  onNavigateToDeploy,
}: BuildLifecyclePanelProps) {
  const toast = useToast();
  const [environmentName, setEnvironmentName] = useState('production');
  const [manifest, setManifest] = useState<BuildManifestInspection | null>(null);
  const [runnerConfig, setRunnerConfig] = useState<BuildRunnerPublicConfig | null>(null);
  const [runs, setRuns] = useState<BuildRunRecord[]>([]);
  const [loading, setLoading] = useState(false);
  const [feedback, setFeedback] = useState<{ type: 'success' | 'error'; message: string } | null>(null);

  // Runner form
  const [runnerType, setRunnerType] = useState<'external_webhook' | 'github_actions'>('external_webhook');
  const [webhookUrl, setWebhookUrl] = useState('');
  const [githubRepo, setGithubRepo] = useState('');
  const [githubWorkflowId, setGithubWorkflowId] = useState('deploy.yml');
  const [githubRef, setGithubRef] = useState('main');
  const [authToken, setAuthToken] = useState('');
  const [savingRunner, setSavingRunner] = useState(false);

  // Build plan & execution
  const [buildCmdOverride, setBuildCmdOverride] = useState('');
  const [outputDirOverride, setOutputDirOverride] = useState('');
  const [confirmExecuteOpen, setConfirmExecuteOpen] = useState(false);
  const [executing, setExecuting] = useState(false);
  const [expandedRunId, setExpandedRunId] = useState<string | null>(null);

  const loadBuilds = async () => {
    setLoading(true);
    try {
      const res = await apiFetch<{
        manifest: BuildManifestInspection;
        runnerConfig: BuildRunnerPublicConfig;
        runs: BuildRunRecord[];
      }>(`/api/wrangler/projects/${projectId}/builds?environment=${encodeURIComponent(environmentName)}`);
      setManifest(res.manifest);
      setRunnerConfig(res.runnerConfig);
      setRuns(res.runs);
      if (res.runnerConfig.runnerType) {
        setRunnerType(res.runnerConfig.runnerType);
      }
      setWebhookUrl(res.runnerConfig.webhookUrl || '');
      setGithubRepo(res.runnerConfig.githubRepo || '');
      setGithubWorkflowId(res.runnerConfig.githubWorkflowId || 'deploy.yml');
      setGithubRef(res.runnerConfig.githubRef || 'main');
      setBuildCmdOverride(res.manifest.suggestedBuildCommand || '');
      setOutputDirOverride(res.manifest.configuredAssetsDirectory || '');
    } catch (err) {
      setFeedback({
        type: 'error',
        message: err instanceof Error ? err.message : 'Failed to load build lifecycle',
      });
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    loadBuilds();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [projectId, environmentName]);

  const handleSaveRunner = async (e: React.FormEvent) => {
    e.preventDefault();
    setSavingRunner(true);
    setFeedback(null);
    try {
      const res = await apiFetch<{ runnerConfig: BuildRunnerPublicConfig }>(
        `/api/wrangler/projects/${projectId}/builds/runner`,
        {
          method: 'PUT',
          body: JSON.stringify({
            runnerType,
            webhookUrl: runnerType === 'external_webhook' ? webhookUrl.trim() : null,
            githubRepo: runnerType === 'github_actions' ? githubRepo.trim() : null,
            githubWorkflowId: runnerType === 'github_actions' ? githubWorkflowId.trim() : null,
            githubRef: runnerType === 'github_actions' ? githubRef.trim() || 'main' : null,
            authToken: authToken.trim() || undefined,
          }),
        }
      );
      setRunnerConfig(res.runnerConfig);
      setAuthToken('');
      await loadBuilds();
      toast.success('External build runner configuration saved.');
    } catch (err) {
      setFeedback({
        type: 'error',
        message: err instanceof Error ? err.message : 'Failed to save build runner',
      });
    } finally {
      setSavingRunner(false);
    }
  };

  const handleRemoveRunner = async () => {
    setFeedback(null);
    try {
      await apiFetch(`/api/wrangler/projects/${projectId}/builds/runner`, { method: 'DELETE' });
      await loadBuilds();
      toast.success('Build runner disconnected.');
    } catch (err) {
      setFeedback({
        type: 'error',
        message: err instanceof Error ? err.message : 'Failed to remove build runner',
      });
    }
  };

  const handleExecuteBuild = async () => {
    setExecuting(true);
    setFeedback(null);
    try {
      const res = await apiFetch<{ run: BuildRunRecord }>(`/api/wrangler/projects/${projectId}/builds/execute`, {
        method: 'POST',
        body: JSON.stringify({
          environmentName,
          buildCommandOverride: buildCmdOverride.trim() || undefined,
          outputDirectoryOverride: outputDirOverride.trim() || undefined,
          idempotencyKey: `bld-${projectId.slice(0, 8)}-${Date.now()}`,
          confirm: true,
        }),
      });
      setConfirmExecuteOpen(false);
      await loadBuilds();
      setExpandedRunId(res.run.id);
      if (res.run.status === 'runner_unavailable') {
        setFeedback({
          type: 'error',
          message:
            res.run.errorMessage ||
            'No external build runner is configured. Build recorded as runner_unavailable.',
        });
      } else {
        const msg = `Build run recorded with status "${res.run.status}".`;
        setFeedback({ type: 'success', message: msg });
        toast.success(msg);
      }
    } catch (err) {
      setConfirmExecuteOpen(false);
      setFeedback({
        type: 'error',
        message: err instanceof Error ? err.message : 'Build trigger failed',
      });
    } finally {
      setExecuting(false);
    }
  };

  const handleCancelRun = async (buildId: string) => {
    try {
      await apiFetch(`/api/wrangler/projects/${projectId}/builds/${buildId}/cancel`, { method: 'POST' });
      await loadBuilds();
      toast.success('Build run cancelled.');
    } catch (err) {
      setFeedback({
        type: 'error',
        message: err instanceof Error ? err.message : 'Failed to cancel build run',
      });
    }
  };

  return (
    <div className="p-5 space-y-5 text-xs">
      <div className="flex flex-wrap items-center justify-between gap-3 pb-4 border-b border-zinc-200/80 dark:border-zinc-800">
        <div>
          <h3 className="text-sm font-semibold text-zinc-950 dark:text-zinc-50 flex items-center gap-2">
            <Hammer className="w-4 h-4 text-orange-600 dark:text-orange-400" />
            <span>Build Inspection, External Runner & Release Handoff</span>
          </h3>
          <p className="text-zinc-500 dark:text-zinc-400 mt-0.5">
            Inspects package.json, lockfiles, and [build]/[assets] safely as data. Dispatches real builds only via an explicit external HTTPS runner or GitHub Actions workflow.
          </p>
        </div>
        <div className="flex flex-wrap items-center gap-2">
          <Select
            compact
            aria-label="Build environment"
            value={environmentName}
            onChange={(e) => setEnvironmentName(e.target.value)}
            className="w-36"
          >
            <option value="production">production</option>
            <option value="staging">staging</option>
            <option value="preview">preview</option>
          </Select>
          <Button variant="outline" size="xs" onClick={loadBuilds} loading={loading}>
            <RefreshCw className="w-3.5 h-3.5" />
            <span>Refresh</span>
          </Button>
        </div>
      </div>

      {feedback && (
        <FeedbackBanner variant={feedback.type} message={feedback.message} onDismiss={() => setFeedback(null)} />
      )}

      {/* Manifest Inspection */}
      {manifest && (
        <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
          <Card variant="neutral" padding="md" className="space-y-3">
            <div className="flex items-center justify-between gap-2">
              <div className="font-semibold text-sm text-zinc-950 dark:text-zinc-50 flex items-center gap-2">
                <Package className="w-4 h-4 text-orange-600 dark:text-orange-400" />
                <span>Detected Project Manifest</span>
              </div>
              <span className="px-2 py-0.5 rounded border border-zinc-200 dark:border-zinc-700 font-mono text-[11px]">
                {manifest.readiness === 'ready_pre_built'
                  ? 'Pre-built modules ready'
                  : manifest.readiness === 'runner_ready'
                    ? 'External runner ready'
                    : 'Needs build runner or pre-built output'}
              </span>
            </div>

            <div className="grid grid-cols-2 gap-2.5 font-mono">
              <div className="p-2.5 rounded-lg border border-zinc-200 dark:border-zinc-800">
                <div className="text-[11px] text-zinc-500">Package Manager</div>
                <div className="font-semibold">{manifest.packageManager}</div>
              </div>
              <div className="p-2.5 rounded-lg border border-zinc-200 dark:border-zinc-800">
                <div className="text-[11px] text-zinc-500">Lockfile</div>
                <div className="font-semibold truncate">{manifest.lockfileDetected || 'none'}</div>
              </div>
              <div className="p-2.5 rounded-lg border border-zinc-200 dark:border-zinc-800">
                <div className="text-[11px] text-zinc-500">Suggested Command</div>
                <div className="font-semibold truncate">{manifest.suggestedBuildCommand || 'none'}</div>
              </div>
              <div className="p-2.5 rounded-lg border border-zinc-200 dark:border-zinc-800">
                <div className="text-[11px] text-zinc-500">Assets Directory</div>
                <div className="font-semibold truncate">{manifest.configuredAssetsDirectory || 'none'}</div>
              </div>
            </div>

            {manifest.warnings.map((w, i) => (
              <div key={i} className="flex items-start gap-2 text-amber-700 dark:text-amber-300">
                <AlertTriangle className="w-3.5 h-3.5 shrink-0 mt-0.5" />
                <span>{w}</span>
              </div>
            ))}
            {manifest.blockers.map((b, i) => (
              <div key={i} className="flex items-start gap-2 text-red-700 dark:text-red-300">
                <XCircle className="w-3.5 h-3.5 shrink-0 mt-0.5" />
                <span>{b}</span>
              </div>
            ))}

            {Object.keys(manifest.scripts).length > 0 && (
              <div>
                <div className="text-[11px] font-medium text-zinc-500 mb-1">package.json scripts (read-only inspection)</div>
                <div className="p-2 rounded-lg border border-zinc-200 dark:border-zinc-800 bg-zinc-50 dark:bg-zinc-950 font-mono text-[11px] space-y-0.5">
                  {Object.entries(manifest.scripts).map(([name, cmd]) => (
                    <div key={name} className="truncate">
                      <span className="text-zinc-900 dark:text-zinc-100 font-semibold">{name}:</span>{' '}
                      <span className="text-zinc-600 dark:text-zinc-400">{cmd}</span>
                    </div>
                  ))}
                </div>
              </div>
            )}
          </Card>

          {/* External Runner Configuration */}
          <Card variant="neutral" padding="md" className="space-y-3.5">
            <div className="flex items-center justify-between gap-2">
              <div className="font-semibold text-sm text-zinc-950 dark:text-zinc-50">
                External Build Runner Configuration
              </div>
              {runnerConfig?.configured && canModify && (
                <Button variant="ghost" size="xs" onClick={handleRemoveRunner} className="text-red-600 dark:text-red-400">
                  <Trash2 className="w-3.5 h-3.5" />
                  <span>Disconnect</span>
                </Button>
              )}
            </div>

            <form onSubmit={handleSaveRunner} className="space-y-3">
              <FormField label="Runner Type">
                <Select
                  disabled={!canModify}
                  value={runnerType}
                  onChange={(e) => setRunnerType(e.target.value as 'external_webhook' | 'github_actions')}
                >
                  <option value="external_webhook">External HTTPS Build Runner Webhook</option>
                  <option value="github_actions">GitHub Actions workflow_dispatch</option>
                </Select>
              </FormField>

              {runnerType === 'external_webhook' ? (
                <FormField label="Runner Webhook URL (HTTPS)" hint="Private/loopback hosts are blocked by SSRF protections.">
                  <Input
                    type="url"
                    mono
                    required
                    disabled={!canModify}
                    value={webhookUrl}
                    onChange={(e) => setWebhookUrl(e.target.value)}
                    placeholder="https://runner.example.com/clareos/build"
                  />
                </FormField>
              ) : (
                <div className="grid grid-cols-1 sm:grid-cols-3 gap-2.5">
                  <FormField label="Repository (owner/repo)">
                    <Input
                      mono
                      required
                      disabled={!canModify}
                      value={githubRepo}
                      onChange={(e) => setGithubRepo(e.target.value)}
                      placeholder="acme/worker-app"
                    />
                  </FormField>
                  <FormField label="Workflow File / ID">
                    <Input
                      mono
                      required
                      disabled={!canModify}
                      value={githubWorkflowId}
                      onChange={(e) => setGithubWorkflowId(e.target.value)}
                      placeholder="deploy.yml"
                    />
                  </FormField>
                  <FormField label="Git Ref">
                    <Input
                      mono
                      disabled={!canModify}
                      value={githubRef}
                      onChange={(e) => setGithubRef(e.target.value)}
                      placeholder="main"
                    />
                  </FormField>
                </div>
              )}

              {canWriteSecrets && (
                <FormField
                  label="Runner Bearer Token (AES-256-GCM write-only)"
                  hint={
                    runnerConfig?.tokenConfigured
                      ? 'Token currently configured. Enter a new token only to rotate.'
                      : 'Optional for webhook; required for GitHub Actions.'
                  }
                >
                  <Input
                    type="password"
                    mono
                    disabled={!canModify}
                    value={authToken}
                    onChange={(e) => setAuthToken(e.target.value)}
                    placeholder={runnerConfig?.tokenConfigured ? '•••••••••••• (configured)' : 'Bearer token or GitHub PAT'}
                  />
                </FormField>
              )}

              {!canWriteSecrets && runnerConfig?.tokenConfigured && (
                <div className="flex items-center gap-1.5 text-zinc-500">
                  <Lock className="w-3.5 h-3.5" />
                  <span>Runner credential is configured (projects.secrets required to rotate)</span>
                </div>
              )}

              {canModify && (
                <Button type="submit" variant="outline" size="sm" loading={savingRunner}>
                  <Save className="w-3.5 h-3.5" />
                  <span>Save Runner Settings</span>
                </Button>
              )}
            </form>
          </Card>
        </div>
      )}

      {/* Trigger Build & Release Handoff */}
      <Card variant="compact" padding="md" className="space-y-3">
        <div className="font-semibold text-zinc-950 dark:text-zinc-50">
          Build Run Plan & Release Handoff
        </div>
        <div className="grid grid-cols-1 sm:grid-cols-3 gap-3 items-end">
          <FormField label="Build Command">
            <Input
              compact
              mono
              value={buildCmdOverride}
              onChange={(e) => setBuildCmdOverride(e.target.value)}
              placeholder="npm run build"
            />
          </FormField>
          <FormField label="Output / Assets Directory">
            <Input
              compact
              mono
              value={outputDirOverride}
              onChange={(e) => setOutputDirOverride(e.target.value)}
              placeholder="dist"
            />
          </FormField>
          <div className="flex flex-wrap items-center gap-2">
            {canDeploy && (
              <Button variant="primary" size="sm" onClick={() => setConfirmExecuteOpen(true)}>
                <Play className="w-3.5 h-3.5" />
                <span>Run Build</span>
              </Button>
            )}
            {canModify && (
              <Button variant="outline" size="sm" onClick={onCreateSnapshot}>
                Save R2 Snapshot
              </Button>
            )}
            <Button variant="outline" size="sm" onClick={onNavigateToDeploy}>
              Deploy Worker
            </Button>
          </div>
        </div>
      </Card>

      {/* Persisted Build Runs History */}
      <Card variant="neutral" padding="none" className="overflow-hidden">
        <div className="px-4 py-3 border-b border-zinc-200 dark:border-zinc-800 font-semibold text-zinc-950 dark:text-zinc-50">
          Build Run History ({runs.length})
        </div>
        {runs.length === 0 ? (
          <div className="p-4 text-zinc-500 dark:text-zinc-400">
            No build runs recorded for this project yet.
          </div>
        ) : (
          <div className="divide-y divide-zinc-100 dark:divide-zinc-800/80">
            {runs.map((run) => {
              const isOpen = expandedRunId === run.id;
              return (
                <div key={run.id} className="p-3.5 space-y-2">
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <div className="flex flex-wrap items-center gap-2.5">
                      <span className={`px-2 py-0.5 rounded border font-mono font-medium ${RUN_STATUS_STYLE[run.status]}`}>
                        {run.status}
                      </span>
                      <span className="font-mono text-zinc-900 dark:text-zinc-100 font-medium">
                        {run.buildCommand || '(no command)'}
                      </span>
                      <span className="text-zinc-500 font-mono">
                        via {run.runnerType} · {run.environmentName}
                      </span>
                    </div>
                    <div className="flex items-center gap-2">
                      <span className="font-mono tabular-nums text-[11px] text-zinc-500">
                        {new Date(run.createdAt).toLocaleString()}
                      </span>
                      {run.externalRunUrl && (
                        <a
                          href={run.externalRunUrl}
                          target="_blank"
                          rel="noopener noreferrer"
                          className="inline-flex items-center gap-1 text-orange-600 dark:text-orange-400 hover:underline"
                        >
                          <span>External Run</span>
                          <ExternalLink className="w-3 h-3" />
                        </a>
                      )}
                      {canDeploy && ['queued', 'running', 'approved', 'planned'].includes(run.status) && (
                        <Button variant="ghost" size="xs" onClick={() => handleCancelRun(run.id)} className="text-red-600">
                          Cancel
                        </Button>
                      )}
                      <Button variant="outline" size="xs" onClick={() => setExpandedRunId(isOpen ? null : run.id)}>
                        {isOpen ? 'Hide Logs' : 'View Logs'}
                      </Button>
                    </div>
                  </div>
                  {run.errorMessage && (
                    <div className="text-red-700 dark:text-red-300 flex items-center gap-1.5">
                      <AlertTriangle className="w-3.5 h-3.5 shrink-0" />
                      <span>{run.errorMessage}</span>
                    </div>
                  )}
                  {isOpen && (
                    <div className="rounded-lg border border-zinc-200 dark:border-zinc-800 bg-zinc-50 dark:bg-zinc-950 p-2.5 font-mono text-[11px] space-y-1">
                      {run.logs.map((l, i) => (
                        <div key={i} className={l.level === 'error' ? 'text-red-600 dark:text-red-400' : l.level === 'warn' ? 'text-amber-600 dark:text-amber-400' : 'text-zinc-700 dark:text-zinc-300'}>
                          [{l.timestamp}] [{l.level}] {l.message}
                        </div>
                      ))}
                    </div>
                  )}
                </div>
              );
            })}
          </div>
        )}
      </Card>

      <ConfirmDialog
        open={confirmExecuteOpen}
        onClose={() => setConfirmExecuteOpen(false)}
        onConfirm={handleExecuteBuild}
        variant="warning"
        title="Confirm Build Execution"
        message={
          runnerConfig?.configured
            ? `Dispatch build command "${buildCmdOverride || '(default)'}" for environment "${environmentName}" to your configured ${runnerConfig.runnerType} runner?`
            : `No external build runner is configured for this project. Continuing will record an explicit "runner_unavailable" status with actionable guidance without fabricating execution.`
        }
        confirmLabel={runnerConfig?.configured ? 'Trigger Build Run' : 'Record Status Check'}
        busy={executing}
      />
    </div>
  );
}

import React, { useEffect, useState } from 'react';
import {
  AlertTriangle,
  CheckCircle2,
  Code2,
  Download,
  FileText,
  Lock,
  RefreshCw,
  Save,
  Sliders,
  Sparkles,
  Upload,
} from 'lucide-react';
import { apiFetch } from '../../lib/api';
import type {
  CloudflareAccount,
  NormalizedWranglerConfig,
  WranglerDiffSummary,
  WranglerFormat,
  WranglerValidationResult,
  WranglerWorkspaceResponse,
} from '../../types/api';
import { Button } from '../ui/Button';
import { Card } from '../ui/Card';
import { ConfirmDialog } from '../ui/ConfirmDialog';
import { FeedbackBanner } from '../ui/FeedbackBanner';
import { FormField, Input, Select, Switch, Textarea } from '../ui/FormControls';
import { useToast } from '../ui/ToastProvider';

interface WranglerWorkspacePanelProps {
  projectId: string;
  accounts: CloudflareAccount[];
  canModify: boolean;
  canWriteSecrets: boolean;
  onRefreshProject: () => Promise<void>;
  onNavigateToBindings?: () => void;
  onNavigateToDeploy?: () => void;
}

const SYNC_STATUS_LABEL: Record<'saved_only' | 'deployed' | 'drift', string> = {
  saved_only: 'Saved in ClareOS (not yet deployed)',
  deployed: 'Synced with latest deployment',
  drift: 'Saved edits ahead of deployed snapshot',
};

const SYNC_STATUS_STYLE: Record<'saved_only' | 'deployed' | 'drift', string> = {
  saved_only:
    'border-zinc-200 dark:border-zinc-700 bg-zinc-50 dark:bg-zinc-900 text-zinc-700 dark:text-zinc-300',
  deployed:
    'border-emerald-200 dark:border-emerald-900/60 bg-emerald-50/80 dark:bg-emerald-950/30 text-emerald-700 dark:text-emerald-300',
  drift:
    'border-amber-200 dark:border-amber-900/60 bg-amber-50/80 dark:bg-amber-950/30 text-amber-800 dark:text-amber-300',
};

const BEHAVIOR_LABELS: Record<string, string> = {
  applied_on_upload: 'Applied on Deploy',
  explicit_sync: 'Explicit Sync',
  build_runner_or_cli: 'Build Runner / CLI',
  saved_only: 'Saved & Preserved',
};

export function WranglerWorkspacePanel({
  projectId,
  accounts,
  canModify,
  canWriteSecrets,
  onRefreshProject,
  onNavigateToBindings,
  onNavigateToDeploy,
}: WranglerWorkspacePanelProps) {
  const toast = useToast();
  const [environmentName, setEnvironmentName] = useState('production');
  const [accountId, setAccountId] = useState('');
  const [format, setFormat] = useState<WranglerFormat>('toml');
  const [viewMode, setViewMode] = useState<'guided' | 'advanced'>('guided');

  const [workspace, setWorkspace] = useState<WranglerWorkspaceResponse | null>(null);
  const [loading, setLoading] = useState(false);
  const [saving, setSaving] = useState(false);
  const [feedback, setFeedback] = useState<{ type: 'success' | 'error'; message: string } | null>(null);

  // Editable draft fields (for both Guided and Advanced structured edits)
  const [draftMain, setDraftMain] = useState('src/index.ts');
  const [draftCompatDate, setDraftCompatDate] = useState('2026-01-01');
  const [draftCompatFlags, setDraftCompatFlags] = useState('');
  const [draftObs, setDraftObs] = useState(true);
  const [draftRoutesText, setDraftRoutesText] = useState('');
  const [draftVarsText, setDraftVarsText] = useState('');
  const [draftDoText, setDraftDoText] = useState('');
  const [draftMigrationsText, setDraftMigrationsText] = useState('');
  const [draftConsumersText, setDraftConsumersText] = useState('');
  const [draftBuildCmd, setDraftBuildCmd] = useState('');
  const [draftBuildCwd, setDraftBuildCwd] = useState('');
  const [draftAssetsDir, setDraftAssetsDir] = useState('');
  const [draftAssetsBinding, setDraftAssetsBinding] = useState('');
  const [saveAsRepoFile, setSaveAsRepoFile] = useState(false);

  // Raw TOML/JSONC editor + parse preview
  const [rawInput, setRawInput] = useState('');
  const [replaceOnImport, setReplaceOnImport] = useState(false);
  const [previewData, setPreviewData] = useState<{
    renderedText: string;
    validation: WranglerValidationResult;
    diff: WranglerDiffSummary;
    parsed?: NormalizedWranglerConfig;
  } | null>(null);
  const [confirmReplaceOpen, setConfirmReplaceOpen] = useState<{
    mode: 'import' | 'structured';
    bindingsToRemove: Array<{ bindingName: string; bindingType: string }>;
  } | null>(null);

  const hydrateFromWorkspace = (data: WranglerWorkspaceResponse) => {
    setWorkspace(data);
    setDraftMain(data.normalized.main || 'src/index.ts');
    setDraftCompatDate(data.normalized.compatibility_date || '2026-01-01');
    setDraftCompatFlags((data.normalized.compatibility_flags || []).join(', '));
    setDraftObs(data.normalized.observability_enabled !== false);
    setDraftRoutesText(
      (data.normalized.routes || [])
        .map((r) => (r.custom_domain ? `${r.pattern} (custom_domain)` : r.zone_name ? `${r.pattern} | ${r.zone_name}` : r.pattern))
        .join('\n')
    );
    setDraftVarsText(
      Object.entries(data.normalized.vars || {})
        .map(([k, v]) => `${k}=${v}`)
        .join('\n')
    );
    setDraftDoText(
      (data.normalized.durable_objects || [])
        .map((d) => [d.name, d.class_name, d.script_name].filter(Boolean).join(' : '))
        .join('\n')
    );
    setDraftMigrationsText(
      data.normalized.migrations && data.normalized.migrations.length > 0
        ? JSON.stringify(data.normalized.migrations, null, 2)
        : ''
    );
    setDraftConsumersText(
      data.normalized.queues_consumers && data.normalized.queues_consumers.length > 0
        ? JSON.stringify(data.normalized.queues_consumers, null, 2)
        : ''
    );
    setDraftBuildCmd(data.normalized.build?.command || '');
    setDraftBuildCwd(data.normalized.build?.cwd || '');
    setDraftAssetsDir(data.normalized.assets?.directory || '');
    setDraftAssetsBinding(data.normalized.assets?.binding || '');
    setRawInput(data.renderedText);
    setPreviewData(null);
  };

  const loadWorkspace = async (opts?: { env?: string; acct?: string; fmt?: WranglerFormat }) => {
    setLoading(true);
    setFeedback(null);
    const targetEnv = opts?.env ?? environmentName;
    const targetAcct = opts?.acct ?? accountId;
    const targetFmt = opts?.fmt ?? format;
    try {
      const qs = new URLSearchParams({
        environment: targetEnv,
        format: targetFmt,
      });
      if (targetAcct) qs.set('accountId', targetAcct);
      const data = await apiFetch<WranglerWorkspaceResponse>(
        `/api/wrangler/projects/${projectId}/workspace?${qs.toString()}`
      );
      hydrateFromWorkspace(data);
    } catch (err) {
      setFeedback({
        type: 'error',
        message: err instanceof Error ? err.message : 'Failed to load Wrangler workspace',
      });
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    loadWorkspace();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [projectId, environmentName, accountId, format]);

  const buildStructuredPayload = (previewOnly: boolean, confirmReplace = false) => {
    const routes = draftRoutesText
      .split('\n')
      .map((line) => line.trim())
      .filter(Boolean)
      .map((line) => {
        const isCustom = /\(custom_domain\)$/i.test(line);
        const cleaned = line.replace(/\(custom_domain\)$/i, '').trim();
        const [pattern, zone_name] = cleaned.split('|').map((s) => s.trim());
        return {
          pattern,
          ...(zone_name ? { zone_name } : {}),
          ...(isCustom ? { custom_domain: true } : {}),
        };
      });

    const vars: Record<string, string> = {};
    for (const line of draftVarsText.split('\n')) {
      const trimmed = line.trim();
      if (!trimmed || trimmed.startsWith('#')) continue;
      const eqIdx = trimmed.indexOf('=');
      if (eqIdx > 0) {
        vars[trimmed.slice(0, eqIdx).trim()] = trimmed.slice(eqIdx + 1).trim();
      }
    }

    const durableObjects = draftDoText
      .split('\n')
      .map((l) => l.trim())
      .filter(Boolean)
      .map((line) => {
        const parts = line.split(':').map((s) => s.trim());
        return {
          name: parts[0],
          class_name: parts[1] || parts[0],
          ...(parts[2] ? { script_name: parts[2] } : {}),
        };
      });

    let migrations = workspace?.normalized.migrations || [];
    if (draftMigrationsText.trim()) {
      migrations = JSON.parse(draftMigrationsText);
    } else if (draftMigrationsText.trim() === '') {
      migrations = [];
    }

    let queuesConsumers = workspace?.normalized.queues_consumers || [];
    if (draftConsumersText.trim()) {
      queuesConsumers = JSON.parse(draftConsumersText);
    } else if (draftConsumersText.trim() === '') {
      queuesConsumers = [];
    }

    const flags = draftCompatFlags
      .split(',')
      .map((f) => f.trim())
      .filter(Boolean);

    const build =
      draftBuildCmd.trim() || draftBuildCwd.trim()
        ? {
            ...(draftBuildCmd.trim() ? { command: draftBuildCmd.trim() } : {}),
            ...(draftBuildCwd.trim() ? { cwd: draftBuildCwd.trim() } : {}),
          }
        : null;

    const assets =
      draftAssetsDir.trim() || draftAssetsBinding.trim()
        ? {
            ...(draftAssetsDir.trim() ? { directory: draftAssetsDir.trim() } : {}),
            ...(draftAssetsBinding.trim() ? { binding: draftAssetsBinding.trim() } : {}),
          }
        : null;

    return {
      environmentName,
      cloudflareAccountId: accountId || null,
      format,
      previewOnly,
      saveAsFile: saveAsRepoFile,
      confirm: confirmReplace,
      main: draftMain.trim(),
      compatibilityDate: draftCompatDate.trim(),
      compatibilityFlags: flags,
      observabilityEnabled: draftObs,
      routes,
      customDomains: routes.filter((r) => r.custom_domain).map((r) => r.pattern),
      durableObjects,
      migrations,
      queuesConsumers,
      vars,
      build,
      assets,
    };
  };

  const handlePreviewStructured = async () => {
    setFeedback(null);
    try {
      const payload = buildStructuredPayload(true);
      const res = await apiFetch<{
        renderedText: string;
        validation: WranglerValidationResult;
        diff: WranglerDiffSummary;
        normalized: NormalizedWranglerConfig;
      }>(`/api/wrangler/projects/${projectId}/config`, {
        method: 'PUT',
        body: JSON.stringify(payload),
      });
      setPreviewData({
        renderedText: res.renderedText,
        validation: res.validation,
        diff: res.diff,
        parsed: res.normalized,
      });
      setRawInput(res.renderedText);
    } catch (err) {
      setFeedback({
        type: 'error',
        message: err instanceof Error ? err.message : 'Unable to preview structured changes (check JSON syntax in Migrations or Queue Consumers)',
      });
    }
  };

  const handleSaveStructured = async (confirmReplace = false) => {
    setSaving(true);
    setFeedback(null);
    try {
      const payload = buildStructuredPayload(false, confirmReplace);
      const res = await apiFetch<{
        workspace: WranglerWorkspaceResponse;
        savedFilePath?: string | null;
      }>(`/api/wrangler/projects/${projectId}/config`, {
        method: 'PUT',
        body: JSON.stringify(payload),
      });
      hydrateFromWorkspace(res.workspace);
      setConfirmReplaceOpen(null);
      await onRefreshProject();
      const msg = res.savedFilePath
        ? `Wrangler configuration saved and synced to ${res.savedFilePath}.`
        : 'Wrangler configuration saved to ClareOS.';
      setFeedback({ type: 'success', message: msg });
      toast.success(msg);
    } catch (err) {
      setFeedback({
        type: 'error',
        message: err instanceof Error ? err.message : 'Failed to save configuration',
      });
    } finally {
      setSaving(false);
    }
  };

  const handleParseRaw = async () => {
    setFeedback(null);
    try {
      const res = await apiFetch<{
        format: WranglerFormat;
        parsed: NormalizedWranglerConfig;
        validation: WranglerValidationResult;
        renderedPreview: string;
        diff: WranglerDiffSummary;
      }>(`/api/wrangler/projects/${projectId}/parse`, {
        method: 'POST',
        body: JSON.stringify({
          rawText: rawInput,
          format,
          environmentName,
          cloudflareAccountId: accountId || null,
        }),
      });
      setPreviewData({
        renderedText: res.renderedPreview,
        validation: res.validation,
        diff: res.diff,
        parsed: res.parsed,
      });
    } catch (err) {
      setFeedback({
        type: 'error',
        message: err instanceof Error ? err.message : 'Parse failed',
      });
    }
  };

  const handleImportRaw = async (opts?: { fromProjectFile?: boolean; filePath?: string; confirm?: boolean }) => {
    setSaving(true);
    setFeedback(null);
    try {
      const res = await apiFetch<{
        workspace: WranglerWorkspaceResponse;
        savedFilePath?: string | null;
        requiresConfirmation?: boolean;
        bindingsToRemove?: Array<{ bindingName: string; bindingType: string }>;
      }>(`/api/wrangler/projects/${projectId}/import`, {
        method: 'POST',
        body: JSON.stringify({
          rawText: opts?.fromProjectFile ? undefined : rawInput,
          fromProjectFile: Boolean(opts?.fromProjectFile),
          filePath: opts?.filePath,
          format: opts?.fromProjectFile ? undefined : format,
          environmentName,
          cloudflareAccountId: accountId || null,
          replaceBindings: replaceOnImport,
          confirm: Boolean(opts?.confirm),
          saveAsFile: saveAsRepoFile,
        }),
      });
      hydrateFromWorkspace(res.workspace);
      setConfirmReplaceOpen(null);
      await onRefreshProject();
      const msg = opts?.fromProjectFile
        ? `Imported Wrangler configuration from ${opts.filePath || 'project file'}.`
        : 'Wrangler configuration imported and validated.';
      setFeedback({ type: 'success', message: msg });
      toast.success(msg);
    } catch (err: unknown) {
      const msg = err instanceof Error ? err.message : 'Import failed';
      if (msg.includes('Explicit confirmation')) {
        setConfirmReplaceOpen({
          mode: 'import',
          bindingsToRemove: [],
        });
      } else {
        setFeedback({ type: 'error', message: msg });
      }
    } finally {
      setSaving(false);
    }
  };

  const handleGenerateFromApp = async () => {
    setFeedback(null);
    try {
      const res = await apiFetch<{
        renderedText: string;
        validation: WranglerValidationResult;
      }>(`/api/wrangler/projects/${projectId}/generate`, {
        method: 'POST',
        body: JSON.stringify({
          environmentName,
          cloudflareAccountId: accountId || null,
          format,
        }),
      });
      setRawInput(res.renderedText);
      if (workspace) {
        setPreviewData({
          renderedText: res.renderedText,
          validation: res.validation,
          diff: { changed: res.renderedText !== workspace.renderedText, addedLines: 0, removedLines: 0, hunks: [] },
        });
      }
      toast.success(`Generated ${format.toUpperCase()} configuration from current ClareOS project state.`);
    } catch (err) {
      setFeedback({
        type: 'error',
        message: err instanceof Error ? err.message : 'Failed to generate config',
      });
    }
  };

  const handleDownloadConfig = () => {
    const content = rawInput || workspace?.renderedText || '';
    const blob = new Blob([content], { type: 'text/plain;charset=utf-8' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = format === 'jsonc' ? 'wrangler.jsonc' : 'wrangler.toml';
    a.click();
    URL.revokeObjectURL(url);
  };

  const unknownKeys = workspace ? Object.keys(workspace.normalized.preservedUnknown || {}) : [];

  return (
    <div className="p-5 space-y-5 text-xs">
      {/* Top Workspace Control Bar */}
      <div className="flex flex-wrap items-center justify-between gap-3 pb-4 border-b border-zinc-200/80 dark:border-zinc-800">
        <div className="flex flex-wrap items-center gap-2.5">
          <div className="inline-flex items-center p-0.5 rounded-lg bg-zinc-100 dark:bg-zinc-900 border border-zinc-200 dark:border-zinc-800">
            <button
              type="button"
              onClick={() => setViewMode('guided')}
              className={`px-3 py-1.5 rounded-md font-medium whitespace-nowrap transition-colors ${
                viewMode === 'guided'
                  ? 'bg-white dark:bg-zinc-800 text-zinc-950 dark:text-zinc-50 shadow-xs'
                  : 'text-zinc-600 dark:text-zinc-400 hover:text-zinc-900 dark:hover:text-zinc-200'
              }`}
            >
              Guided Mode
            </button>
            <button
              type="button"
              onClick={() => setViewMode('advanced')}
              className={`px-3 py-1.5 rounded-md font-medium whitespace-nowrap transition-colors ${
                viewMode === 'advanced'
                  ? 'bg-white dark:bg-zinc-800 text-zinc-950 dark:text-zinc-50 shadow-xs'
                  : 'text-zinc-600 dark:text-zinc-400 hover:text-zinc-900 dark:hover:text-zinc-200'
              }`}
            >
              Advanced TOML / JSONC
            </button>
          </div>

          <Select
            compact
            aria-label="Target environment"
            value={environmentName}
            onChange={(e) => setEnvironmentName(e.target.value)}
            className="w-36"
          >
            <option value="production">production</option>
            <option value="staging">staging</option>
            <option value="preview">preview</option>
            <option value="development">development</option>
          </Select>

          <Select
            compact
            aria-label="Account scope"
            value={accountId}
            onChange={(e) => setAccountId(e.target.value)}
            className="w-48"
          >
            <option value="">All Accounts (Base)</option>
            {accounts.map((a) => (
              <option key={a.id} value={a.id}>
                {a.alias || a.accountName}
              </option>
            ))}
          </Select>

          <div className="inline-flex items-center p-0.5 rounded-lg bg-zinc-100 dark:bg-zinc-900 border border-zinc-200 dark:border-zinc-800">
            <button
              type="button"
              onClick={() => setFormat('toml')}
              className={`px-2.5 py-1 rounded-md font-mono font-medium whitespace-nowrap ${
                format === 'toml'
                  ? 'bg-white dark:bg-zinc-800 text-zinc-950 dark:text-zinc-50 shadow-xs'
                  : 'text-zinc-500 dark:text-zinc-400'
              }`}
            >
              TOML
            </button>
            <button
              type="button"
              onClick={() => setFormat('jsonc')}
              className={`px-2.5 py-1 rounded-md font-mono font-medium whitespace-nowrap ${
                format === 'jsonc'
                  ? 'bg-white dark:bg-zinc-800 text-zinc-950 dark:text-zinc-50 shadow-xs'
                  : 'text-zinc-500 dark:text-zinc-400'
              }`}
            >
              JSONC
            </button>
          </div>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          {workspace && (
            <div
              className={`px-2.5 py-1.5 rounded-md border font-medium whitespace-nowrap ${SYNC_STATUS_STYLE[workspace.syncState.status]}`}
            >
              {SYNC_STATUS_LABEL[workspace.syncState.status]}
            </div>
          )}
          <Button variant="outline" size="xs" onClick={() => loadWorkspace()} loading={loading}>
            <RefreshCw className="w-3.5 h-3.5" />
            <span>Refresh</span>
          </Button>
          <Button variant="outline" size="xs" onClick={handleDownloadConfig}>
            <Download className="w-3.5 h-3.5" />
            <span>Export {format.toUpperCase()}</span>
          </Button>
        </div>
      </div>

      {feedback && (
        <FeedbackBanner variant={feedback.type} message={feedback.message} onDismiss={() => setFeedback(null)} />
      )}

      {/* Sync Timestamps + Validation Banner */}
      {workspace && (
        <div className="grid grid-cols-1 md:grid-cols-3 gap-3">
          <Card variant="compact" padding="sm" className="space-y-1">
            <div className="text-[11px] font-medium text-zinc-500 dark:text-zinc-400">Saved vs Deployed State</div>
            <div className="font-mono tabular-nums text-zinc-900 dark:text-zinc-100">
              Saved:{' '}
              {workspace.syncState.lastSavedAt
                ? new Date(workspace.syncState.lastSavedAt).toLocaleString()
                : 'Base project defaults'}
            </div>
            <div className="font-mono tabular-nums text-zinc-500 dark:text-zinc-400">
              Deployed:{' '}
              {workspace.syncState.lastDeployedAt
                ? new Date(workspace.syncState.lastDeployedAt).toLocaleString()
                : 'Never deployed'}
            </div>
            {workspace.syncState.status === 'drift' && onNavigateToDeploy && (
              <div className="pt-1">
                <Button variant="outline" size="xs" onClick={onNavigateToDeploy}>
                  Deploy Saved Changes
                </Button>
              </div>
            )}
          </Card>

          <Card variant="compact" padding="sm" className="space-y-1">
            <div className="text-[11px] font-medium text-zinc-500 dark:text-zinc-400">Detected Code References</div>
            <div className="text-zinc-800 dark:text-zinc-200 font-mono">
              {workspace.dependencyDetection.referencedEnvBindings.length > 0
                ? workspace.dependencyDetection.referencedEnvBindings.join(', ')
                : 'No env.* bindings referenced in source yet'}
            </div>
            {workspace.dependencyDetection.missingDeclaredBindings.length > 0 && (
              <div className="text-amber-700 dark:text-amber-300 font-medium">
                Missing declarations: {workspace.dependencyDetection.missingDeclaredBindings.join(', ')}
              </div>
            )}
          </Card>

          <Card variant="compact" padding="sm" className="space-y-1">
            <div className="text-[11px] font-medium text-zinc-500 dark:text-zinc-400">Secrets & Repo Files</div>
            <div className="flex items-center gap-1.5 text-zinc-800 dark:text-zinc-200">
              <Lock className="w-3.5 h-3.5 text-zinc-400" />
              <span>
                {workspace.normalized.secret_names.length} encrypted secret(s)
                {!canWriteSecrets ? ' (read-only)' : ''}
              </span>
            </div>
            <div className="text-zinc-500 dark:text-zinc-400 font-mono truncate">
              Repo config:{' '}
              {workspace.repoConfigFiles.length > 0
                ? workspace.repoConfigFiles.map((f) => f.filePath).join(', ')
                : 'none stored in files'}
            </div>
          </Card>
        </div>
      )}

      {/* Understandable Validation Issues */}
      {workspace && workspace.validation.issues.length > 0 && (
        <Card
          variant={workspace.validation.valid ? 'amber' : 'rose'}
          padding="sm"
          className="space-y-2"
        >
          <div className="flex items-center gap-2 font-semibold text-zinc-900 dark:text-zinc-100">
            <AlertTriangle className="w-4 h-4 text-amber-600 dark:text-amber-400 shrink-0" />
            <span>
              Configuration Checks ({workspace.validation.errors.length} error(s), {workspace.validation.warnings.length} warning(s))
            </span>
          </div>
          <div className="space-y-1.5">
            {workspace.validation.issues.map((issue, idx) => (
              <div
                key={idx}
                className="p-2.5 rounded-lg bg-white/90 dark:bg-zinc-900/90 border border-zinc-200/80 dark:border-zinc-800 space-y-0.5"
              >
                <div className="flex items-center justify-between gap-2">
                  <span className="font-semibold text-zinc-900 dark:text-zinc-100">{issue.title}</span>
                  <span className="font-mono text-[11px] text-zinc-500 dark:text-zinc-400">{issue.path}</span>
                </div>
                <p className="text-zinc-700 dark:text-zinc-300">{issue.message}</p>
                {issue.suggestion && (
                  <p className="text-[11px] text-zinc-500 dark:text-zinc-400">Fix: {issue.suggestion}</p>
                )}
              </div>
            ))}
          </div>
        </Card>
      )}

      {/* GUIDED MODE */}
      {viewMode === 'guided' && workspace && (
        <div className="space-y-5">
          <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
            <Card variant="neutral" padding="md" className="space-y-3.5">
              <div className="flex items-center gap-2 font-semibold text-sm text-zinc-950 dark:text-zinc-50">
                <Sliders className="w-4 h-4 text-orange-600 dark:text-orange-400" />
                <span>Runtime & Entrypoint</span>
              </div>
              <FormField label="Main Worker Entrypoint" hint="Module path uploaded as your Worker entrypoint.">
                <Input
                  type="text"
                  mono
                  disabled={!canModify}
                  value={draftMain}
                  onChange={(e) => setDraftMain(e.target.value)}
                />
              </FormField>
              <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                <FormField label="Compatibility Date">
                  <Input
                    type="text"
                    mono
                    disabled={!canModify}
                    value={draftCompatDate}
                    onChange={(e) => setDraftCompatDate(e.target.value)}
                    placeholder="2026-01-01"
                  />
                </FormField>
                <FormField label="Compatibility Flags" hint="Comma-separated (e.g. nodejs_compat)">
                  <Input
                    type="text"
                    mono
                    disabled={!canModify}
                    value={draftCompatFlags}
                    onChange={(e) => setDraftCompatFlags(e.target.value)}
                  />
                </FormField>
              </div>
              <Switch
                id="guided-obs"
                checked={draftObs}
                onChange={canModify ? setDraftObs : () => undefined}
                label="Workers Observability"
                description="Enable request logs and runtime telemetry when deploying to Cloudflare."
              />
            </Card>

            <Card variant="neutral" padding="md" className="space-y-3.5">
              <div className="flex items-center justify-between gap-2">
                <div className="flex items-center gap-2 font-semibold text-sm text-zinc-950 dark:text-zinc-50">
                  <Code2 className="w-4 h-4 text-orange-600 dark:text-orange-400" />
                  <span>Connected Cloudflare Resources</span>
                </div>
                {onNavigateToBindings && (
                  <Button variant="outline" size="xs" onClick={onNavigateToBindings}>
                    Manage & Provision
                  </Button>
                )}
              </div>
              <p className="text-zinc-500 dark:text-zinc-400">
                Storage bindings (D1, KV, R2, Queues, Service bindings) and write-only secrets are attached to{' '}
                <span className="font-mono text-zinc-800 dark:text-zinc-200">{environmentName}</span>.
              </p>
              <div className="grid grid-cols-2 sm:grid-cols-3 gap-2 font-mono">
                <div className="p-2.5 rounded-lg border border-zinc-200 dark:border-zinc-800">
                  <div className="text-[11px] text-zinc-500">D1 Databases</div>
                  <div className="text-base font-semibold tabular-nums">{workspace.normalized.d1_databases.length}</div>
                </div>
                <div className="p-2.5 rounded-lg border border-zinc-200 dark:border-zinc-800">
                  <div className="text-[11px] text-zinc-500">KV Namespaces</div>
                  <div className="text-base font-semibold tabular-nums">{workspace.normalized.kv_namespaces.length}</div>
                </div>
                <div className="p-2.5 rounded-lg border border-zinc-200 dark:border-zinc-800">
                  <div className="text-[11px] text-zinc-500">R2 Buckets</div>
                  <div className="text-base font-semibold tabular-nums">{workspace.normalized.r2_buckets.length}</div>
                </div>
                <div className="p-2.5 rounded-lg border border-zinc-200 dark:border-zinc-800">
                  <div className="text-[11px] text-zinc-500">Queues</div>
                  <div className="text-base font-semibold tabular-nums">{workspace.normalized.queues_producers.length}</div>
                </div>
                <div className="p-2.5 rounded-lg border border-zinc-200 dark:border-zinc-800">
                  <div className="text-[11px] text-zinc-500">Durable Objects</div>
                  <div className="text-base font-semibold tabular-nums">{workspace.normalized.durable_objects.length}</div>
                </div>
                <div className="p-2.5 rounded-lg border border-zinc-200 dark:border-zinc-800">
                  <div className="text-[11px] text-zinc-500">Encrypted Secrets</div>
                  <div className="text-base font-semibold tabular-nums">{workspace.normalized.secret_names.length}</div>
                </div>
              </div>
            </Card>
          </div>

          <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
            <Card variant="neutral" padding="md" className="space-y-3">
              <div className="font-semibold text-sm text-zinc-950 dark:text-zinc-50">
                Plain Environment Variables & Routes
              </div>
              <FormField
                label="Plain Variables (KEY=value, one per line)"
                hint="Do not put passwords or API keys here; use Secrets in Bindings & Provisioning."
              >
                <Textarea
                  rows={4}
                  mono
                  disabled={!canModify}
                  value={draftVarsText}
                  onChange={(e) => setDraftVarsText(e.target.value)}
                  placeholder="API_BASE=https://api.example.com"
                />
              </FormField>
              <FormField
                label="Routes / Custom Domains (one per line)"
                hint="Example: api.example.com/* | example.com  or  app.example.com (custom_domain)"
              >
                <Textarea
                  rows={3}
                  mono
                  disabled={!canModify}
                  value={draftRoutesText}
                  onChange={(e) => setDraftRoutesText(e.target.value)}
                  placeholder="api.example.com/* | example.com"
                />
              </FormField>
            </Card>

            <Card variant="neutral" padding="md" className="space-y-3">
              <div className="font-semibold text-sm text-zinc-950 dark:text-zinc-50">
                Build Command & Static Assets
              </div>
              <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                <FormField label="Build Command ([build].command)">
                  <Input
                    type="text"
                    mono
                    disabled={!canModify}
                    value={draftBuildCmd}
                    onChange={(e) => setDraftBuildCmd(e.target.value)}
                    placeholder="npm run build"
                  />
                </FormField>
                <FormField label="Working Directory ([build].cwd)">
                  <Input
                    type="text"
                    mono
                    disabled={!canModify}
                    value={draftBuildCwd}
                    onChange={(e) => setDraftBuildCwd(e.target.value)}
                    placeholder="."
                  />
                </FormField>
                <FormField label="Assets Directory ([assets].directory)">
                  <Input
                    type="text"
                    mono
                    disabled={!canModify}
                    value={draftAssetsDir}
                    onChange={(e) => setDraftAssetsDir(e.target.value)}
                    placeholder="dist"
                  />
                </FormField>
                <FormField label="Assets Binding ([assets].binding)">
                  <Input
                    type="text"
                    mono
                    disabled={!canModify}
                    value={draftAssetsBinding}
                    onChange={(e) => setDraftAssetsBinding(e.target.value)}
                    placeholder="ASSETS"
                  />
                </FormField>
              </div>
              <label className="inline-flex items-center gap-2 text-zinc-700 dark:text-zinc-300 cursor-pointer pt-1">
                <input
                  type="checkbox"
                  checked={saveAsRepoFile}
                  onChange={(e) => setSaveAsRepoFile(e.target.checked)}
                  className="accent-orange-600"
                />
                <span>Also sync rendered {format === 'jsonc' ? 'wrangler.jsonc' : 'wrangler.toml'} to project files</span>
              </label>
            </Card>
          </div>

          {canModify && (
            <div className="flex flex-wrap items-center gap-2.5">
              <Button variant="outline" size="sm" onClick={handlePreviewStructured}>
                <FileText className="w-3.5 h-3.5" />
                <span>Preview Changes & Diff</span>
              </Button>
              <Button variant="primary" size="sm" onClick={() => handleSaveStructured(false)} loading={saving}>
                <Save className="w-3.5 h-3.5" />
                <span>Save Configuration</span>
              </Button>
            </div>
          )}
        </div>
      )}

      {/* ADVANCED MODE */}
      {viewMode === 'advanced' && workspace && (
        <div className="space-y-5">
          {/* Import / Raw Config Editor */}
          <Card variant="neutral" padding="md" className="space-y-3.5">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div>
                <h3 className="text-sm font-semibold text-zinc-950 dark:text-zinc-50">
                  Wrangler {format.toUpperCase()} Editor & Import
                </h3>
                <p className="text-zinc-500 dark:text-zinc-400 mt-0.5">
                  Preserves unrecognized TOML keys and JSONC comments/properties across round-trip edits. Secrets are never included.
                </p>
              </div>
              <div className="flex flex-wrap items-center gap-2">
                {workspace.repoConfigFiles.map((f) => (
                  <Button
                    key={f.filePath}
                    variant="outline"
                    size="xs"
                    disabled={!canModify}
                    onClick={() => handleImportRaw({ fromProjectFile: true, filePath: f.filePath })}
                  >
                    <Upload className="w-3.5 h-3.5" />
                    <span>Import {f.filePath}</span>
                  </Button>
                ))}
                <Button variant="outline" size="xs" onClick={handleGenerateFromApp}>
                  <Sparkles className="w-3.5 h-3.5" />
                  <span>Generate from App</span>
                </Button>
              </div>
            </div>

            <Textarea
              rows={13}
              mono
              aria-label="Wrangler configuration source"
              value={rawInput}
              onChange={(e) => setRawInput(e.target.value)}
              disabled={!canModify}
              className="leading-relaxed"
            />

            <div className="flex flex-wrap items-center justify-between gap-3">
              <div className="flex flex-wrap items-center gap-4">
                <label className="inline-flex items-center gap-2 text-zinc-700 dark:text-zinc-300 cursor-pointer">
                  <input
                    type="checkbox"
                    checked={replaceOnImport}
                    onChange={(e) => setReplaceOnImport(e.target.checked)}
                    className="accent-orange-600"
                  />
                  <span>Replace non-secret bindings not listed in imported config</span>
                </label>
                <label className="inline-flex items-center gap-2 text-zinc-700 dark:text-zinc-300 cursor-pointer">
                  <input
                    type="checkbox"
                    checked={saveAsRepoFile}
                    onChange={(e) => setSaveAsRepoFile(e.target.checked)}
                    className="accent-orange-600"
                  />
                  <span>Sync {format === 'jsonc' ? 'wrangler.jsonc' : 'wrangler.toml'} to project files</span>
                </label>
              </div>

              <div className="flex flex-wrap items-center gap-2">
                <Button variant="outline" size="sm" onClick={handleParseRaw}>
                  Parse & Preview Diff
                </Button>
                {canModify && (
                  <Button variant="primary" size="sm" onClick={() => handleImportRaw()} loading={saving}>
                    <Save className="w-3.5 h-3.5" />
                    <span>Apply & Save {format.toUpperCase()}</span>
                  </Button>
                )}
              </div>
            </div>
          </Card>

          {/* Advanced Durable Objects, Migrations & Queue Consumers */}
          <Card variant="neutral" padding="md" className="space-y-3.5">
            <div className="flex items-center justify-between gap-2">
              <h3 className="text-sm font-semibold text-zinc-950 dark:text-zinc-50">
                Durable Objects, Migrations & Queue Consumers
              </h3>
              {canModify && (
                <div className="flex items-center gap-2">
                  <Button variant="outline" size="xs" onClick={handlePreviewStructured}>
                    Preview Structured Diff
                  </Button>
                  <Button variant="primary" size="xs" onClick={() => handleSaveStructured(false)} loading={saving}>
                    Save Sections
                  </Button>
                </div>
              )}
            </div>
            <div className="grid grid-cols-1 lg:grid-cols-3 gap-3">
              <FormField
                label="Durable Object Bindings"
                hint="Format: BINDING : ClassName : optional_script"
              >
                <Textarea
                  rows={5}
                  mono
                  disabled={!canModify}
                  value={draftDoText}
                  onChange={(e) => setDraftDoText(e.target.value)}
                  placeholder="ROOM : ChatRoom"
                />
              </FormField>
              <FormField
                label="DO Migrations JSON"
                hint='[{"tag":"v1","new_sqlite_classes":["ChatRoom"]}]'
              >
                <Textarea
                  rows={5}
                  mono
                  disabled={!canModify}
                  value={draftMigrationsText}
                  onChange={(e) => setDraftMigrationsText(e.target.value)}
                />
              </FormField>
              <FormField
                label="Queue Consumers JSON"
                hint='[{"queue":"jobs-q","max_batch_size":10,"max_retries":3}]'
              >
                <Textarea
                  rows={5}
                  mono
                  disabled={!canModify}
                  value={draftConsumersText}
                  onChange={(e) => setDraftConsumersText(e.target.value)}
                />
              </FormField>
            </div>
          </Card>

          {/* Preserved Unknown Keys */}
          {unknownKeys.length > 0 && (
            <Card variant="compact" padding="sm" className="space-y-2">
              <div className="font-semibold text-zinc-900 dark:text-zinc-100">
                Preserved Unrecognized / Custom Fields ({unknownKeys.length})
              </div>
              <p className="text-zinc-500 dark:text-zinc-400">
                These keys were parsed from your Wrangler file and will be preserved automatically when editing supported settings:
              </p>
              <pre className="p-2.5 rounded-lg bg-white dark:bg-zinc-900 border border-zinc-200 dark:border-zinc-800 font-mono text-[11px] overflow-x-auto">
                {JSON.stringify(workspace.normalized.preservedUnknown, null, 2)}
              </pre>
            </Card>
          )}

          {/* Field Support Matrix */}
          <Card variant="neutral" padding="none" className="overflow-hidden">
            <div className="px-4 py-3 border-b border-zinc-200 dark:border-zinc-800 font-semibold text-zinc-950 dark:text-zinc-50">
              Wrangler Field Support & Deployment Scope
            </div>
            <div className="overflow-x-auto">
              <table className="w-full text-left border-collapse">
                <thead>
                  <tr className="border-b border-zinc-200 dark:border-zinc-800 bg-zinc-50 dark:bg-zinc-950/60 text-zinc-500 dark:text-zinc-400">
                    <th className="py-2 px-3 font-medium">Section</th>
                    <th className="py-2 px-3 font-medium">Wrangler Keys</th>
                    <th className="py-2 px-3 font-medium">Behavior</th>
                    <th className="py-2 px-3 font-medium">Details</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-zinc-100 dark:divide-zinc-800/80">
                  {workspace.fieldSupportMatrix.map((entry) => (
                    <tr key={entry.field}>
                      <td className="py-2 px-3 font-medium text-zinc-900 dark:text-zinc-100 whitespace-nowrap">
                        {entry.label}
                      </td>
                      <td className="py-2 px-3 font-mono text-[11px] text-zinc-600 dark:text-zinc-400">
                        {entry.field}
                      </td>
                      <td className="py-2 px-3 whitespace-nowrap">
                        <span className="px-2 py-0.5 rounded border border-zinc-200 dark:border-zinc-700 font-mono text-[11px]">
                          {BEHAVIOR_LABELS[entry.deploymentBehavior] || entry.deploymentBehavior}
                        </span>
                      </td>
                      <td className="py-2 px-3 text-zinc-600 dark:text-zinc-400">{entry.note}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </Card>
        </div>
      )}

      {/* Diff Preview Card */}
      {previewData && (
        <Card variant="primary" padding="md" className="space-y-3">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="flex items-center gap-2 font-semibold text-zinc-950 dark:text-zinc-50">
              <CheckCircle2
                className={`w-4 h-4 ${previewData.validation.valid ? 'text-emerald-600' : 'text-red-600'}`}
              />
              <span>
                Preview Diff ({previewData.diff.addedLines} added, {previewData.diff.removedLines} removed)
              </span>
            </div>
            <Button variant="ghost" size="xs" onClick={() => setPreviewData(null)}>
              Close Preview
            </Button>
          </div>
          {!previewData.validation.valid && (
            <div className="text-red-700 dark:text-red-300 space-y-1">
              {previewData.validation.errors.map((e, i) => (
                <div key={i}>Error: {e}</div>
              ))}
            </div>
          )}
          <div className="max-h-64 overflow-y-auto rounded-lg border border-zinc-200 dark:border-zinc-800 bg-zinc-50 dark:bg-zinc-950 font-mono text-[11px] p-2.5 space-y-0.5">
            {previewData.diff.changed ? (
              previewData.diff.hunks.map((h, idx) => (
                <div
                  key={idx}
                  className={
                    h.type === 'add'
                      ? 'text-emerald-700 dark:text-emerald-300 bg-emerald-50/70 dark:bg-emerald-950/30 px-1.5'
                      : h.type === 'remove'
                        ? 'text-red-700 dark:text-red-300 bg-red-50/70 dark:bg-red-950/30 px-1.5'
                        : 'text-zinc-500 px-1.5'
                  }
                >
                  {h.type === 'add' ? '+ ' : h.type === 'remove' ? '- ' : '  '}
                  {h.text}
                </div>
              ))
            ) : (
              <div className="text-zinc-500">No configuration line changes compared to currently saved state.</div>
            )}
          </div>
        </Card>
      )}

      <ConfirmDialog
        open={Boolean(confirmReplaceOpen)}
        onClose={() => setConfirmReplaceOpen(null)}
        onConfirm={() => {
          if (confirmReplaceOpen?.mode === 'import') {
            handleImportRaw({ confirm: true });
          } else {
            handleSaveStructured(true);
          }
        }}
        variant="warning"
        title="Confirm Binding Replacement"
        message="This import omits one or more existing non-secret bindings in this environment. Confirm to remove those detached bindings from the project (encrypted secrets and remote Cloudflare resources are preserved)."
        confirmLabel="Confirm & Apply"
        busy={saving}
      />
    </div>
  );
}

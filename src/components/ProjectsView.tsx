import React, { Suspense, lazy, useEffect, useState } from 'react';
import {
  AlertTriangle,
  CheckCircle2,
  Code2,
  FileCode2,
  FileText,
  FolderPlus,
  GitBranch,
  Hammer,
  Lock,
  Plus,
  Save,
  Settings,
  Sparkles,
  Trash2,
  Upload,
  XCircle,
  Zap,
} from 'lucide-react';
import { apiFetch } from '../lib/api';
import type {
  CloudflareAccount,
  DeploymentPreflightReport,
  PermissionKey,
  ProjectBinding,
  ProjectFile,
  Role,
  WorkerProject,
} from '../types/api';
import { DocHelpButton } from './DocsView';
import { BuildLifecyclePanel } from './projects/BuildLifecyclePanel';
import { ProvisioningAndBindingsPanel } from './projects/ProvisioningAndBindingsPanel';
import { WranglerWorkspacePanel } from './projects/WranglerWorkspacePanel';

const CodeEditor = lazy(() => import('./CodeEditor').then((m) => ({ default: m.CodeEditor })));
import { Button } from './ui/Button';
import { Card } from './ui/Card';
import { ConfirmDialog } from './ui/ConfirmDialog';
import { EmptyState } from './ui/EmptyState';
import { FeedbackBanner } from './ui/FeedbackBanner';
import { FormField, Input, Select, Switch } from './ui/FormControls';
import { ModalDialog } from './ui/ModalDialog';
import { PageHeader } from './ui/PageHeader';
import { Tabs } from './ui/Tabs';
import { useToast } from './ui/ToastProvider';

interface ProjectsViewProps {
  projects: WorkerProject[];
  accounts: CloudflareAccount[];
  userRole: Role;
  userPermissions?: PermissionKey[];
  preselectedProjectId?: string | null;
  initialSubTab?: 'code' | 'wrangler' | 'bindings' | 'builds' | 'settings' | null;
  onRefresh: () => Promise<void>;
  onNavigateToDeploy: (projectId: string) => void;
  onOpenDoc?: (docPath: string, anchor?: string | null) => void;
}

export function ProjectsView({
  projects,
  accounts,
  userRole,
  userPermissions,
  preselectedProjectId,
  initialSubTab,
  onRefresh,
  onNavigateToDeploy,
  onOpenDoc,
}: ProjectsViewProps) {
  const toast = useToast();
  const [selectedId, setSelectedId] = useState<string | null>(
    preselectedProjectId && projects.some((p) => p.id === preselectedProjectId)
      ? preselectedProjectId
      : projects[0]?.id || null
  );
  const [detail, setDetail] = useState<{
    project: WorkerProject;
    files: ProjectFile[];
    bindings: ProjectBinding[];
  } | null>(null);
  const [activeFileId, setActiveFileId] = useState<string | null>(null);
  const [editorText, setEditorText] = useState('');
  const [subTab, setSubTab] = useState<'code' | 'wrangler' | 'bindings' | 'builds' | 'settings'>(
    initialSubTab || 'code'
  );
  const [loadingDetail, setLoadingDetail] = useState(false);

  // Pending switch/delete confirmation states
  const [pendingAction, setPendingAction] = useState<
    | { type: 'switch_project'; projectId: string }
    | { type: 'switch_file'; file: ProjectFile }
    | null
  >(null);
  const [confirmDeleteFile, setConfirmDeleteFile] = useState<ProjectFile | null>(null);
  const [confirmDeleteBinding, setConfirmDeleteBinding] = useState<ProjectBinding | null>(null);
  const [confirmDeleteProject, setConfirmDeleteProject] = useState(false);
  const [deletingBusy, setDeletingBusy] = useState(false);

  // Modals & forms
  const [createOpen, setCreateOpen] = useState(false);
  const [newProjName, setNewProjName] = useState('');
  const [newProjDesc, setNewProjDesc] = useState('');
  const [newProjMain, setNewProjMain] = useState('src/index.ts');
  const [newProjCompatDate, setNewProjCompatDate] = useState('2026-01-01');

  const [newFilePath, setNewFilePath] = useState('');
  const [addingFile, setAddingFile] = useState(false);
  const [savingFile, setSavingFile] = useState(false);

  // GitHub Import modal state
  const [ghImportOpen, setGhImportOpen] = useState(false);
  const [ghRepo, setGhRepo] = useState('');
  const [ghRef, setGhRef] = useState('main');
  const [ghSubdir, setGhSubdir] = useState('');
  const [ghToken, setGhToken] = useState('');
  const [ghImporting, setGhImporting] = useState(false);

  // AI Code Assist drawer state
  const [aiOpen, setAiOpen] = useState(false);
  const [aiMode, setAiMode] = useState<'generate' | 'refactor' | 'explain'>('refactor');
  const [aiPrompt, setAiPrompt] = useState('');
  const [aiLoading, setAiLoading] = useState(false);
  const [aiResult, setAiResult] = useState<{ explanation: string; code: string } | null>(null);

  // Binding form
  const [bEnv, setBEnv] = useState('production');
  const [bAccountId, setBAccountId] = useState('');
  const [bType, setBType] = useState<ProjectBinding['binding_type']>('plain_text');
  const [bName, setBName] = useState('');
  const [bValue, setBValue] = useState('');
  const [bResourceId, setBResourceId] = useState('');
  const [bApproved, setBApproved] = useState(false);

  // Project settings form
  const [sMainModule, setSMainModule] = useState('');
  const [sCompatDate, setSCompatDate] = useState('');
  const [sCompatFlags, setSCompatFlags] = useState('');
  const [sObs, setSObs] = useState(true);

  const [feedback, setFeedback] = useState<{ type: 'success' | 'error'; message: string } | null>(null);
  const [validationResult, setValidationResult] = useState<{
    valid: boolean;
    errors: string[];
    warnings: string[];
  } | null>(null);
  const [oneClickOpen, setOneClickOpen] = useState(false);
  const [oneClickPreflight, setOneClickPreflight] = useState<DeploymentPreflightReport | null>(null);
  const [oneClickLoading, setOneClickLoading] = useState(false);
  const [oneClickDeploying, setOneClickDeploying] = useState(false);
  const [approveBindingsOnDeploy, setApproveBindingsOnDeploy] = useState(true);

  const canModify = userPermissions ? userPermissions.includes('projects.write') : userRole !== 'viewer' && userRole !== 'operator';
  const canWriteSecrets = userPermissions ? userPermissions.includes('projects.secrets') : userRole === 'org_admin' || userRole === 'super_admin' || userRole === 'developer';
  const canProvision = userPermissions
    ? userPermissions.includes('resources.write') && userPermissions.includes('projects.write')
    : userRole === 'org_admin' || userRole === 'super_admin' || userRole === 'developer';
  const canDeploy = userPermissions ? userPermissions.includes('workers.deploy') : userRole !== 'viewer';
  const canDelete = userRole === 'org_admin' || userRole === 'super_admin';
  const canUseAi = userPermissions ? userPermissions.includes('ai.use') : userRole !== 'viewer';

  const activeFile = detail?.files.find((f) => f.id === activeFileId) || null;
  const isDirty = Boolean(activeFile && editorText !== (activeFile.content_text || ''));

  const loadProjectDetail = async (id: string, preserveFileId?: string | null) => {
    setLoadingDetail(true);
    try {
      const res = await apiFetch<{
        project: WorkerProject;
        files: ProjectFile[];
        bindings: ProjectBinding[];
      }>(`/api/projects/${id}`);
      setDetail(res);
      setSMainModule(res.project.main_module);
      setSCompatDate(res.project.compatibility_date);
      setSCompatFlags((res.project.compatibilityFlags || []).join(', '));
      setSObs(res.project.observabilityEnabled);
      if (res.files.length > 0) {
        const target =
          (preserveFileId ? res.files.find((f) => f.id === preserveFileId) : undefined) ||
          res.files.find((f) => f.file_path === res.project.main_module) ||
          res.files[0];
        setActiveFileId(target.id);
        setEditorText(target.content_text || '');
      } else {
        setActiveFileId(null);
        setEditorText('');
      }
    } finally {
      setLoadingDetail(false);
    }
  };

  useEffect(() => {
    if (preselectedProjectId && projects.some((p) => p.id === preselectedProjectId)) {
      setSelectedId(preselectedProjectId);
    }
  }, [preselectedProjectId, projects]);

  useEffect(() => {
    if (initialSubTab) {
      setSubTab(initialSubTab);
    }
  }, [initialSubTab]);

  useEffect(() => {
    if (!selectedId && projects.length > 0) {
      setSelectedId(projects[0].id);
    }
  }, [projects, selectedId]);

  useEffect(() => {
    if (selectedId) {
      loadProjectDetail(selectedId).catch((err) =>
        setFeedback({ type: 'error', message: err instanceof Error ? err.message : 'Failed to load project' })
      );
    } else {
      setDetail(null);
    }
  }, [selectedId]);

  const requestSelectProject = (projId: string) => {
    if (projId === selectedId) return;
    if (isDirty) {
      setPendingAction({ type: 'switch_project', projectId: projId });
      return;
    }
    setSelectedId(projId);
    setValidationResult(null);
    setAiResult(null);
  };

  const requestSelectFile = (file: ProjectFile) => {
    if (file.id === activeFileId) return;
    if (isDirty) {
      setPendingAction({ type: 'switch_file', file });
      return;
    }
    setActiveFileId(file.id);
    setEditorText(file.content_text || '');
  };

  const confirmDiscardAndSwitch = () => {
    if (!pendingAction) return;
    if (pendingAction.type === 'switch_project') {
      setSelectedId(pendingAction.projectId);
      setValidationResult(null);
      setAiResult(null);
    } else {
      setActiveFileId(pendingAction.file.id);
      setEditorText(pendingAction.file.content_text || '');
    }
    setPendingAction(null);
  };

  const handleCreateProject = async (e: React.FormEvent) => {
    e.preventDefault();
    setFeedback(null);
    try {
      const res = await apiFetch<{ id: string }>('/api/projects', {
        method: 'POST',
        body: JSON.stringify({
          name: newProjName,
          description: newProjDesc,
          mainModule: newProjMain,
          compatibilityDate: newProjCompatDate,
        }),
      });
      setCreateOpen(false);
      setNewProjName('');
      setNewProjDesc('');
      await onRefresh();
      setSelectedId(res.id);
      const msg = 'Worker project created with starter module.';
      setFeedback({ type: 'success', message: msg });
      toast.success(msg);
    } catch (err) {
      setFeedback({ type: 'error', message: err instanceof Error ? err.message : 'Create project failed' });
    }
  };

  const handleSaveFile = async () => {
    if (!detail || !activeFileId) return;
    const file = detail.files.find((f) => f.id === activeFileId);
    if (!file) return;
    setSavingFile(true);
    try {
      await apiFetch(`/api/projects/${detail.project.id}/files`, {
        method: 'POST',
        body: JSON.stringify({ filePath: file.file_path, contentText: editorText }),
      });
      const msg = `Saved ${file.file_path}`;
      setFeedback({ type: 'success', message: msg });
      toast.success(msg);
      await loadProjectDetail(detail.project.id, file.id);
    } catch (err) {
      setFeedback({ type: 'error', message: err instanceof Error ? err.message : 'Failed to save file' });
    } finally {
      setSavingFile(false);
    }
  };

  const handleAddFile = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!detail || !newFilePath.trim()) return;
    try {
      await apiFetch(`/api/projects/${detail.project.id}/files`, {
        method: 'POST',
        body: JSON.stringify({
          filePath: newFilePath.trim(),
          contentText: `// Module ${newFilePath.trim()}\nexport function helper() {\n  return true;\n}\n`,
        }),
      });
      setNewFilePath('');
      setAddingFile(false);
      toast.success(`Created ${newFilePath.trim()}`);
      await loadProjectDetail(detail.project.id);
    } catch (err) {
      setFeedback({ type: 'error', message: err instanceof Error ? err.message : 'Failed to create file' });
    }
  };

  const executeDeleteFile = async () => {
    if (!detail || !confirmDeleteFile) return;
    setDeletingBusy(true);
    try {
      await apiFetch(`/api/projects/${detail.project.id}/files/${confirmDeleteFile.id}`, { method: 'DELETE' });
      toast.success(`Deleted ${confirmDeleteFile.file_path}`);
      setConfirmDeleteFile(null);
      await loadProjectDetail(detail.project.id);
    } catch (err) {
      setFeedback({ type: 'error', message: err instanceof Error ? err.message : 'Failed to delete file' });
    } finally {
      setDeletingBusy(false);
    }
  };

  const handleZipUpload = async (e: React.ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    if (!file || !detail) return;
    const form = new FormData();
    form.append('archive', file);
    try {
      const res = await apiFetch<{ importedCount: number }>(`/api/projects/${detail.project.id}/files`, {
        method: 'POST',
        body: form,
      });
      const msg = `Imported ${res.importedCount} module(s) from ZIP package.`;
      setFeedback({ type: 'success', message: msg });
      toast.success(msg);
      await loadProjectDetail(detail.project.id);
    } catch (err) {
      setFeedback({ type: 'error', message: err instanceof Error ? err.message : 'ZIP upload rejected' });
    } finally {
      e.target.value = '';
    }
  };

  const handleGitHubImport = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!detail) return;
    setGhImporting(true);
    setFeedback(null);
    try {
      const res = await apiFetch<{ importedCount: number }>('/api/git/import-repo', {
        method: 'POST',
        body: JSON.stringify({
          projectId: detail.project.id,
          repoFullName: ghRepo.trim(),
          ref: ghRef.trim() || 'main',
          subdir: ghSubdir.trim() || undefined,
          githubToken: ghToken.trim() || undefined,
        }),
      });
      setGhImportOpen(false);
      setGhToken('');
      const msg = `Synced ${res.importedCount} file(s) from ${ghRepo.trim()} (${ghRef.trim() || 'main'}).`;
      setFeedback({ type: 'success', message: msg });
      toast.success(msg);
      await loadProjectDetail(detail.project.id);
    } catch (err) {
      setFeedback({ type: 'error', message: err instanceof Error ? err.message : 'GitHub import failed' });
    } finally {
      setGhImporting(false);
    }
  };

  const handleAiAssist = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!detail || !aiPrompt.trim()) return;
    setAiLoading(true);
    setFeedback(null);
    try {
      const res = await apiFetch<{ explanation: string; code: string }>('/api/ai/code-assist', {
        method: 'POST',
        body: JSON.stringify({
          mode: aiMode,
          instruction: aiPrompt.trim(),
          projectName: detail.project.name,
          filePath: activeFile?.file_path,
          currentCode: editorText,
        }),
      });
      setAiResult(res);
    } catch (err) {
      setFeedback({ type: 'error', message: err instanceof Error ? err.message : 'AI assist failed' });
    } finally {
      setAiLoading(false);
    }
  };

  const handleValidate = async () => {
    if (!detail) return;
    try {
      const res = await apiFetch<{ valid: boolean; errors: string[]; warnings: string[] }>(
        `/api/projects/${detail.project.id}/validate`,
        { method: 'POST' }
      );
      setValidationResult(res);
    } catch (err) {
      setFeedback({ type: 'error', message: err instanceof Error ? err.message : 'Validation failed' });
    }
  };

  const handleCreateSnapshot = async () => {
    if (!detail) return;
    try {
      const res = await apiFetch<{ revisionNumber: number }>(`/api/projects/${detail.project.id}/revisions`, {
        method: 'POST',
        body: JSON.stringify({ message: `Manual snapshot (${detail.files.length} files)` }),
      });
      const msg = `Created immutable R2 snapshot Revision #${res.revisionNumber}.`;
      setFeedback({ type: 'success', message: msg });
      toast.success(msg);
      await onRefresh();
    } catch (err) {
      setFeedback({ type: 'error', message: err instanceof Error ? err.message : 'Snapshot creation failed' });
    }
  };

  const handleSaveBinding = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!detail) return;
    try {
      await apiFetch(`/api/projects/${detail.project.id}/bindings`, {
        method: 'POST',
        body: JSON.stringify({
          environmentName: bEnv,
          cloudflareAccountId: bAccountId || null,
          bindingType: bType,
          bindingName: bName.trim(),
          value: bValue || undefined,
          resourceId: bResourceId || undefined,
          approved: bApproved,
        }),
      });
      setBName('');
      setBValue('');
      setBResourceId('');
      setBApproved(false);
      const msg =
        bType === 'secret_text' ? 'Secret encrypted and stored (masked from view).' : 'Binding saved.';
      setFeedback({ type: 'success', message: msg });
      toast.success(msg);
      await loadProjectDetail(detail.project.id, activeFileId);
    } catch (err) {
      setFeedback({ type: 'error', message: err instanceof Error ? err.message : 'Failed to save binding' });
    }
  };

  const executeDeleteBinding = async () => {
    if (!detail || !confirmDeleteBinding) return;
    setDeletingBusy(true);
    try {
      await apiFetch(`/api/projects/${detail.project.id}/bindings/${confirmDeleteBinding.id}`, {
        method: 'DELETE',
      });
      toast.success(`Removed binding ${confirmDeleteBinding.binding_name}.`);
      setConfirmDeleteBinding(null);
      await loadProjectDetail(detail.project.id, activeFileId);
    } catch (err) {
      setFeedback({ type: 'error', message: err instanceof Error ? err.message : 'Failed to remove binding' });
    } finally {
      setDeletingBusy(false);
    }
  };

  const handleSaveSettings = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!detail) return;
    try {
      await apiFetch(`/api/projects/${detail.project.id}`, {
        method: 'PATCH',
        body: JSON.stringify({
          mainModule: sMainModule.trim(),
          compatibilityDate: sCompatDate,
          compatibilityFlags: sCompatFlags
            .split(',')
            .map((s) => s.trim())
            .filter(Boolean),
          observabilityEnabled: sObs,
        }),
      });
      const msg = 'Project runtime configuration updated.';
      setFeedback({ type: 'success', message: msg });
      toast.success(msg);
      await onRefresh();
      await loadProjectDetail(detail.project.id, activeFileId);
    } catch (err) {
      setFeedback({ type: 'error', message: err instanceof Error ? err.message : 'Failed to update settings' });
    }
  };

  const executeDeleteProject = async () => {
    if (!detail) return;
    setDeletingBusy(true);
    try {
      await apiFetch(`/api/projects/${detail.project.id}`, { method: 'DELETE' });
      toast.success(`Deleted project ${detail.project.name}.`);
      setConfirmDeleteProject(false);
      setSelectedId(null);
      setDetail(null);
      await onRefresh();
    } catch (err) {
      setFeedback({ type: 'error', message: err instanceof Error ? err.message : 'Failed to delete project' });
    } finally {
      setDeletingBusy(false);
    }
  };

  const handleOpenOneClickDeploy = async () => {
    if (!detail) return;
    setOneClickOpen(true);
    setOneClickLoading(true);
    setOneClickPreflight(null);
    try {
      const report = await apiFetch<DeploymentPreflightReport>('/api/deployments/preflight', {
        method: 'POST',
        body: JSON.stringify({ projectId: detail.project.id, environmentName: 'production' }),
      });
      setOneClickPreflight(report);
    } catch (err) {
      setFeedback({
        type: 'error',
        message: err instanceof Error ? err.message : 'Unable to run deployment requirements check',
      });
      setOneClickOpen(false);
    } finally {
      setOneClickLoading(false);
    }
  };

  const handleConfirmOneClickDeploy = async () => {
    if (!detail) return;
    setOneClickDeploying(true);
    try {
      const res = await apiFetch<{ batchId: string; deploymentIds: string[] }>('/api/deployments/one-click', {
        method: 'POST',
        body: JSON.stringify({
          projectId: detail.project.id,
          environmentName: 'production',
          approvePendingBindings: approveBindingsOnDeploy,
        }),
      });
      setOneClickOpen(false);
      toast.success(`One-click deploy queued across ${res.deploymentIds.length} account(s).`);
      await onRefresh();
      onNavigateToDeploy(detail.project.id);
    } catch (err) {
      setFeedback({
        type: 'error',
        message: err instanceof Error ? err.message : 'One-click deployment failed',
      });
    } finally {
      setOneClickDeploying(false);
    }
  };

  return (
    <div className="space-y-6">
      <PageHeader
        eyebrow="Compute & Edge Code"
        title="Worker Projects & Edge IDE"
        description="Syntax-highlighted multi-module JS/TS editor, GitHub repository sync, encrypted secrets, and R2 snapshots."
        actions={
          <>
            <DocHelpButton
              label="Projects Guide"
              onClick={onOpenDoc ? () => onOpenDoc('user-guide/projects.md') : undefined}
            />
            {canModify && (
              <Button variant="primary" size="md" onClick={() => setCreateOpen(true)}>
                <FolderPlus className="w-3.5 h-3.5" />
                <span>New Worker Project</span>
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

      {/* Mobile Compact Project Selector */}
      {projects.length > 0 && (
        <Card padding="sm" className="lg:hidden">
          <FormField id="mobile-project-select" label={`Active Worker Project (${projects.length})`}>
            <Select
              id="mobile-project-select"
              value={selectedId || ''}
              onChange={(e) => requestSelectProject(e.target.value)}
            >
              {projects.map((p) => (
                <option key={p.id} value={p.id}>
                  {p.name} ({p.file_count ?? 0} files)
                </option>
              ))}
            </Select>
          </FormField>
        </Card>
      )}

      <div className="grid grid-cols-1 lg:grid-cols-12 gap-6 items-start">
        {/* Desktop Project Selector List */}
        <Card padding="none" className="hidden lg:block lg:col-span-3 overflow-hidden">
          <div className="px-4 py-3 border-b border-zinc-200 dark:border-zinc-800 text-xs font-semibold text-zinc-700 dark:text-zinc-300 flex items-center justify-between bg-zinc-50/60 dark:bg-zinc-950/40">
            <span>Projects</span>
            <span className="font-mono tabular-nums text-zinc-500 dark:text-zinc-400">{projects.length}</span>
          </div>
          {projects.length === 0 ? (
            <div className="p-6 text-center text-xs text-zinc-500 dark:text-zinc-400">
              No projects yet. Create a project to start editing Worker modules.
            </div>
          ) : (
            <div className="divide-y divide-zinc-100 dark:divide-zinc-800/80 max-h-[620px] overflow-y-auto">
              {projects.map((p) => {
                const active = selectedId === p.id;
                return (
                  <button
                    key={p.id}
                    type="button"
                    onClick={() => requestSelectProject(p.id)}
                    className={`w-full text-left px-4 py-3 transition-colors border-l-2 ${
                      active
                        ? 'border-l-orange-600 bg-orange-50/60 dark:bg-orange-500/10 text-zinc-950 dark:text-zinc-50'
                        : 'border-l-transparent hover:bg-zinc-50 dark:hover:bg-zinc-800/40 text-zinc-700 dark:text-zinc-300'
                    }`}
                  >
                    <div className="text-xs font-semibold truncate">{p.name}</div>
                    <div className="text-[11px] font-mono text-zinc-500 dark:text-zinc-400 mt-0.5 truncate">
                      {p.main_module} · <span className="tabular-nums">{p.file_count ?? 0}</span> file(s)
                    </div>
                  </button>
                );
              })}
            </div>
          )}
        </Card>

        {/* Project Workspace */}
        <div className="lg:col-span-9 min-w-0">
          {loadingDetail && !detail ? (
            <Card padding="lg" className="p-12 text-center text-xs text-zinc-500 dark:text-zinc-400">
              Loading project workspace...
            </Card>
          ) : !detail ? (
            <Card padding="none">
              <EmptyState
                icon={Code2}
                title="No Worker project selected"
                description="Create your first Worker project to edit TypeScript or JavaScript modules, bind D1/R2/KV resources, and deploy."
                action={
                  canModify ? (
                    <Button variant="primary" size="md" onClick={() => setCreateOpen(true)}>
                      <FolderPlus className="w-3.5 h-3.5" />
                      <span>New Worker Project</span>
                    </Button>
                  ) : undefined
                }
              />
            </Card>
          ) : (
            <Card padding="none" className="overflow-hidden">
              <div className="px-5 py-4 border-b border-zinc-200 dark:border-zinc-800 flex flex-wrap items-center justify-between gap-3">
                <div className="min-w-0">
                  <h2 className="text-base font-semibold tracking-tight text-zinc-950 dark:text-zinc-50 truncate">
                    {detail.project.name}
                  </h2>
                  <p className="text-xs text-zinc-500 dark:text-zinc-400 font-mono truncate mt-0.5">
                    {detail.project.main_module} · compat {detail.project.compatibility_date}
                  </p>
                </div>
                <div className="flex flex-wrap items-center gap-2">
                  {canModify && (
                    <Button variant="outline" size="sm" onClick={() => setGhImportOpen(true)}>
                      <GitBranch className="w-3.5 h-3.5" />
                      <span>Import GitHub</span>
                    </Button>
                  )}
                  <Button variant="outline" size="sm" onClick={handleValidate}>
                    Validate Source
                  </Button>
                  {canModify && (
                    <Button variant="outline" size="sm" onClick={handleCreateSnapshot}>
                      Save R2 Snapshot
                    </Button>
                  )}
                  <Button variant="outline" size="sm" onClick={() => onNavigateToDeploy(detail.project.id)}>
                    Configure Deploy
                  </Button>
                  {canDeploy && (
                    <Button variant="primary" size="sm" onClick={handleOpenOneClickDeploy}>
                      <Zap className="w-3.5 h-3.5" />
                      <span>One-Click Deploy</span>
                    </Button>
                  )}
                </div>
              </div>

              {validationResult && (
                <div
                  role="status"
                  className={`mx-5 mt-4 p-3.5 rounded-lg border text-xs ${
                    validationResult.valid
                      ? 'border-emerald-200 dark:border-emerald-900/60 bg-emerald-50/70 dark:bg-emerald-950/30 text-emerald-800 dark:text-emerald-300'
                      : 'border-red-200 dark:border-red-900/60 bg-red-50/70 dark:bg-red-950/30 text-red-800 dark:text-red-300'
                  }`}
                >
                  <div className="font-semibold flex items-center gap-1.5">
                    <CheckCircle2 className="w-3.5 h-3.5" />
                    <span>
                      {validationResult.valid ? 'Source validation passed' : 'Source validation failed'}
                    </span>
                  </div>
                  {validationResult.errors.map((e, i) => (
                    <div key={i} className="mt-1">
                      Error: {e}
                    </div>
                  ))}
                  {validationResult.warnings.map((w, i) => (
                    <div key={i} className="mt-1 text-amber-700 dark:text-amber-300">
                      Warning: {w}
                    </div>
                  ))}
                </div>
              )}

              {/* Sub-navigation Tabs */}
              <div className="px-5 py-2.5 border-b border-zinc-200/80 dark:border-zinc-800">
                <Tabs
                  variant="segmented"
                  ariaLabel="Project sections"
                  activeTab={subTab}
                  onChange={setSubTab}
                  tabs={[
                    { id: 'code', label: 'Modules & Files', icon: FileCode2, badge: detail.files.length },
                    { id: 'wrangler', label: 'Wrangler Config', icon: FileText },
                    { id: 'bindings', label: 'Bindings & Provisioning', icon: Lock, badge: detail.bindings.length },
                    { id: 'builds', label: 'Build Lifecycle', icon: Hammer },
                    { id: 'settings', label: 'Runtime Configuration', icon: Settings },
                  ]}
                />
              </div>

              {subTab === 'code' && (
                <div className="grid grid-cols-1 md:grid-cols-12 min-h-[440px]">
                  <div className="md:col-span-3 border-b md:border-b-0 md:border-r border-zinc-200 dark:border-zinc-800 bg-zinc-50/70 dark:bg-zinc-950/60 p-3 space-y-3">
                    {canModify && (
                      <div className="flex items-center gap-2">
                        <Button
                          variant="outline"
                          size="xs"
                          onClick={() => setAddingFile((v) => !v)}
                          className="flex-1"
                        >
                          <Plus className="w-3.5 h-3.5" />
                          <span>File</span>
                        </Button>
                        <label className="flex-1 min-h-[28px] inline-flex items-center justify-center gap-1 px-2.5 py-1 text-[11px] font-medium rounded-md border border-zinc-200 dark:border-zinc-700 bg-white dark:bg-zinc-900 text-zinc-700 dark:text-zinc-200 hover:bg-zinc-50 dark:hover:bg-zinc-800 cursor-pointer transition-colors">
                          <Upload className="w-3.5 h-3.5" />
                          <span>ZIP</span>
                          <input type="file" accept=".zip" onChange={handleZipUpload} className="hidden" />
                        </label>
                      </div>
                    )}

                    {addingFile && (
                      <form onSubmit={handleAddFile} className="flex gap-1.5">
                        <Input
                          type="text"
                          required
                          compact
                          mono
                          aria-label="New file path"
                          value={newFilePath}
                          onChange={(e) => setNewFilePath(e.target.value)}
                          placeholder="src/utils.ts"
                          className="flex-1 min-w-0"
                        />
                        <Button type="submit" variant="primary" size="xs">
                          Add
                        </Button>
                      </form>
                    )}

                    <div className="space-y-1 max-h-[200px] md:max-h-[420px] overflow-y-auto">
                      {detail.files.map((f) => {
                        const isSelected = activeFileId === f.id;
                        return (
                          <div
                            key={f.id}
                            className={`flex items-center justify-between gap-2 px-2.5 py-1.5 rounded-md text-xs cursor-pointer transition-colors ${
                              isSelected
                                ? 'bg-white dark:bg-zinc-800/90 font-medium text-zinc-950 dark:text-zinc-50 shadow-xs border border-zinc-200 dark:border-zinc-700'
                                : 'text-zinc-600 dark:text-zinc-400 hover:bg-white/80 dark:hover:bg-zinc-900/60 border border-transparent'
                            }`}
                            onClick={() => requestSelectFile(f)}
                          >
                            <div className="flex items-center gap-2 min-w-0">
                              <FileCode2
                                className={`w-3.5 h-3.5 shrink-0 ${isSelected ? 'text-orange-600 dark:text-orange-400' : 'text-zinc-400'}`}
                              />
                              <span className="font-mono truncate">{f.file_path}</span>
                            </div>
                            {canModify && detail.files.length > 1 && (
                              <button
                                type="button"
                                aria-label={`Delete file ${f.file_path}`}
                                onClick={(e) => {
                                  e.stopPropagation();
                                  setConfirmDeleteFile(f);
                                }}
                                className="p-1 text-zinc-400 hover:text-red-500 rounded"
                              >
                                <Trash2 className="w-3.5 h-3.5" />
                              </button>
                            )}
                          </div>
                        );
                      })}
                    </div>
                  </div>

                  <div className="md:col-span-9 flex flex-col min-w-0">
                    {activeFile ? (
                      <>
                        <div className="px-4 py-2.5 border-b border-zinc-200/80 dark:border-zinc-800 flex flex-wrap items-center justify-between gap-2 text-xs">
                          <div className="flex flex-wrap items-center gap-2 min-w-0">
                            <span className="font-mono text-zinc-950 dark:text-zinc-100 font-medium truncate">
                              {activeFile.file_path}
                            </span>
                            <span className="text-[11px] font-mono tabular-nums text-zinc-400">
                              {editorText.length} chars · Cmd/Ctrl+S
                            </span>
                            {isDirty && (
                              <span className="text-[11px] font-medium text-amber-600 dark:text-amber-400">
                                · Unsaved changes
                              </span>
                            )}
                          </div>
                          <div className="flex items-center gap-2">
                            {canUseAi && (
                              <Button
                                variant={aiOpen ? 'primary' : 'outline'}
                                size="xs"
                                onClick={() => setAiOpen((v) => !v)}
                              >
                                <Sparkles className="w-3.5 h-3.5" />
                                <span>AI Worker Assist</span>
                              </Button>
                            )}
                            {canModify && (
                              <Button
                                variant={isDirty ? 'primary' : 'secondary'}
                                size="xs"
                                onClick={handleSaveFile}
                                loading={savingFile}
                              >
                                <Save className="w-3 h-3" />
                                <span>{savingFile ? 'Saving...' : 'Save File'}</span>
                              </Button>
                            )}
                          </div>
                        </div>

                        {aiOpen && canUseAi && (
                          <div className="mx-4 my-3">
                            <Card variant="compact" padding="sm" className="space-y-3 text-xs">
                              <form onSubmit={handleAiAssist} className="flex flex-wrap items-center gap-2">
                                <Select
                                  compact
                                  aria-label="AI assistance mode"
                                  value={aiMode}
                                  onChange={(e) => setAiMode(e.target.value as 'generate' | 'refactor' | 'explain')}
                                  className="w-full sm:w-auto"
                                >
                                  <option value="refactor">Refactor Module</option>
                                  <option value="generate">Generate Handler</option>
                                  <option value="explain">Explain Code</option>
                                </Select>
                                <Input
                                  type="text"
                                  required
                                  compact
                                  aria-label="AI instruction"
                                  value={aiPrompt}
                                  onChange={(e) => setAiPrompt(e.target.value)}
                                  placeholder="e.g. Add JWT bearer verification, rate limiting via KV, and clean JSON error handling"
                                  className="w-full sm:flex-1 sm:min-w-[200px]"
                                />
                                <Button type="submit" variant="primary" size="xs" loading={aiLoading}>
                                  <Sparkles className="w-3 h-3" />
                                  <span>{aiLoading ? 'Thinking...' : 'Run'}</span>
                                </Button>
                              </form>

                              {aiResult && (
                                <div className="p-3 rounded-lg bg-white dark:bg-zinc-900 border border-zinc-200 dark:border-zinc-800 space-y-2">
                                  <div className="text-zinc-700 dark:text-zinc-300 whitespace-pre-wrap leading-relaxed">
                                    {aiResult.explanation}
                                  </div>
                                  {aiResult.code && canModify && (
                                    <div className="flex items-center justify-end gap-2 pt-1">
                                      <Button
                                        variant="primary"
                                        size="xs"
                                        onClick={() => {
                                          setEditorText(aiResult.code);
                                          setFeedback({
                                            type: 'success',
                                            message: 'Applied AI suggestion to editor buffer. Click "Save File" to persist.',
                                          });
                                        }}
                                      >
                                        Apply Code to Editor
                                      </Button>
                                    </div>
                                  )}
                                </div>
                              )}
                            </Card>
                          </div>
                        )}

                        <Suspense fallback={<div className="p-4 text-xs text-zinc-500">Loading editor...</div>}>
                          <CodeEditor
                            value={editorText}
                            onChange={(val) => setEditorText(val)}
                            fileName={activeFile.file_path}
                            readOnly={!canModify}
                            minHeight="400px"
                            onSaveShortcut={canModify ? handleSaveFile : undefined}
                          />
                        </Suspense>
                      </>
                    ) : (
                      <div className="p-8 text-xs text-zinc-500 dark:text-zinc-400">Select a module file to view or edit.</div>
                    )}
                  </div>
                </div>
              )}

              {subTab === 'wrangler' && (
                <WranglerWorkspacePanel
                  projectId={detail.project.id}
                  accounts={accounts}
                  canModify={canModify}
                  canWriteSecrets={canWriteSecrets}
                  onRefreshProject={() => loadProjectDetail(detail.project.id, activeFileId)}
                  onNavigateToBindings={() => setSubTab('bindings')}
                  onNavigateToDeploy={() => onNavigateToDeploy(detail.project.id)}
                />
              )}

              {subTab === 'bindings' && (
                <div className="p-5 space-y-6">
                  <ProvisioningAndBindingsPanel
                    projectId={detail.project.id}
                    projectSlug={detail.project.slug}
                    accounts={accounts}
                    bindings={detail.bindings}
                    canModify={canModify}
                    canWriteSecrets={canWriteSecrets}
                    canProvision={canProvision}
                    onRefreshProject={() => loadProjectDetail(detail.project.id, activeFileId)}
                  />
                  {canModify && (
                    <Card variant="compact" padding="md">
                      <form onSubmit={handleSaveBinding} className="space-y-3.5 text-xs">
                        <div className="font-semibold text-sm text-zinc-950 dark:text-zinc-50">
                          Add Environment Variable, Encrypted Secret, or Cloudflare Binding
                        </div>
                        <div className="grid grid-cols-1 sm:grid-cols-2 md:grid-cols-4 gap-3">
                          <FormField label="Type">
                            <Select
                              aria-label="Binding type"
                              value={bType}
                              onChange={(e) => setBType(e.target.value as ProjectBinding['binding_type'])}
                            >
                              <option value="plain_text">Environment Variable</option>
                              <option value="secret_text">Encrypted Secret</option>
                              <option value="kv_namespace">KV Namespace</option>
                              <option value="r2_bucket">R2 Bucket</option>
                              <option value="d1">D1 Database</option>
                              <option value="durable_object_namespace">Durable Object</option>
                              <option value="service">Service Binding</option>
                              <option value="queue">Queue Producer</option>
                            </Select>
                          </FormField>

                          <FormField label="Binding Name" required>
                            <Input
                              type="text"
                              required
                              mono
                              aria-label="Binding name"
                              value={bName}
                              onChange={(e) => setBName(e.target.value)}
                              placeholder="BINDING_NAME"
                            />
                          </FormField>

                          <FormField label="Environment">
                            <Input
                              type="text"
                              aria-label="Environment name"
                              value={bEnv}
                              onChange={(e) => setBEnv(e.target.value)}
                              placeholder="production"
                            />
                          </FormField>

                          <FormField label="Account Scope">
                            <Select
                              aria-label="Target Cloudflare account scope"
                              value={bAccountId}
                              onChange={(e) => setBAccountId(e.target.value)}
                            >
                              <option value="">All Accounts (Global)</option>
                              {accounts.map((a) => (
                                <option key={a.id} value={a.id}>
                                  {a.accountName}
                                </option>
                              ))}
                            </Select>
                          </FormField>
                        </div>

                        <div className="grid grid-cols-1 sm:grid-cols-2 gap-3 items-center">
                          {(bType === 'plain_text' || bType === 'secret_text') ? (
                            <FormField label={bType === 'secret_text' ? 'Secret Value' : 'Variable Value'} required>
                              <Input
                                type={bType === 'secret_text' ? 'password' : 'text'}
                                required
                                mono
                                aria-label="Binding value"
                                value={bValue}
                                onChange={(e) => setBValue(e.target.value)}
                                placeholder={
                                  bType === 'secret_text'
                                    ? 'Secret value (encrypted via AES-256-GCM; hidden after save)'
                                    : 'Variable value'
                                }
                              />
                            </FormField>
                          ) : (
                            <FormField label="Resource ID or Service Name" required>
                              <Input
                                type="text"
                                required
                                mono
                                aria-label="Resource ID or service name"
                                value={bResourceId}
                                onChange={(e) => setBResourceId(e.target.value)}
                                placeholder="Resource ID / Bucket Name / Service Name"
                              />
                            </FormField>
                          )}

                          {['kv_namespace', 'r2_bucket', 'd1'].includes(bType) && (
                            <label className="inline-flex items-center gap-2 text-xs text-zinc-700 dark:text-zinc-300 cursor-pointer pt-5">
                              <input
                                type="checkbox"
                                checked={bApproved}
                                onChange={(e) => setBApproved(e.target.checked)}
                                className="accent-orange-600"
                              />
                              <span>Approve binding this remote Cloudflare resource on deploy</span>
                            </label>
                          )}
                        </div>

                        <Button type="submit" variant="primary" size="sm">
                          Save Binding
                        </Button>
                      </form>
                    </Card>
                  )}

                  {detail.bindings.length === 0 ? (
                    <EmptyState
                      icon={Lock}
                      title="No bindings or secrets configured"
                      description="Add plain environment variables, encrypted secrets, or D1/R2/KV resource bindings above."
                    />
                  ) : (
                    <div className="overflow-x-auto border border-zinc-200 dark:border-zinc-800 rounded-xl">
                      <table className="w-full text-left border-collapse text-xs">
                        <thead>
                          <tr className="border-b border-zinc-200 dark:border-zinc-800 bg-zinc-50/80 dark:bg-zinc-950/60 text-zinc-500 dark:text-zinc-400">
                            <th className="py-2.5 px-3 font-medium">Name</th>
                            <th className="py-2.5 px-3 font-medium">Type</th>
                            <th className="py-2.5 px-3 font-medium">Environment</th>
                            <th className="py-2.5 px-3 font-medium">Value / Resource</th>
                            <th className="py-2.5 px-3 font-medium text-right">Action</th>
                          </tr>
                        </thead>
                        <tbody className="divide-y divide-zinc-100 dark:divide-zinc-800/80">
                          {detail.bindings.map((b) => (
                            <tr key={b.id} className="hover:bg-zinc-50/90 dark:hover:bg-zinc-800/40 transition-colors">
                              <td className="py-2.5 px-3 font-mono font-medium whitespace-nowrap text-zinc-950 dark:text-zinc-50">
                                {b.binding_name}
                              </td>
                              <td className="py-2.5 px-3 font-mono text-zinc-500 dark:text-zinc-400 whitespace-nowrap">
                                {b.binding_type}
                              </td>
                              <td className="py-2.5 px-3 whitespace-nowrap text-zinc-700 dark:text-zinc-300">
                                {b.environment_name}
                              </td>
                              <td className="py-2.5 px-3 font-mono text-zinc-600 dark:text-zinc-300">
                                {b.isSecretConfigured ? (
                                  <span className="inline-flex items-center gap-1 text-zinc-500 dark:text-zinc-400 whitespace-nowrap">
                                    <Lock className="w-3 h-3" />
                                    <span>Encrypted secret (redacted)</span>
                                  </span>
                                ) : (
                                  b.plain_value || b.resource_id || '—'
                                )}
                              </td>
                              <td className="py-2.5 px-3 text-right whitespace-nowrap">
                                {canModify && (
                                  <Button
                                    variant="ghost"
                                    size="xs"
                                    onClick={() => setConfirmDeleteBinding(b)}
                                    className="text-red-600 dark:text-red-400 hover:bg-red-50 dark:hover:bg-red-950/30"
                                  >
                                    Remove
                                  </Button>
                                )}
                              </td>
                            </tr>
                          ))}
                        </tbody>
                      </table>
                    </div>
                  )}
                </div>
              )}

              {subTab === 'builds' && (
                <BuildLifecyclePanel
                  projectId={detail.project.id}
                  canModify={canModify}
                  canWriteSecrets={canWriteSecrets}
                  canDeploy={canDeploy}
                  onCreateSnapshot={handleCreateSnapshot}
                  onNavigateToDeploy={() => onNavigateToDeploy(detail.project.id)}
                />
              )}

              {subTab === 'settings' && (
                <form onSubmit={handleSaveSettings} className="p-5 space-y-4 text-xs max-w-xl">
                  <FormField id="proj-main-mod" label="Main Entry Module">
                    <Input
                      id="proj-main-mod"
                      type="text"
                      mono
                      value={sMainModule}
                      onChange={(e) => setSMainModule(e.target.value)}
                    />
                  </FormField>
                  <FormField id="proj-compat-date" label="Compatibility Date">
                    <Input
                      id="proj-compat-date"
                      type="text"
                      mono
                      value={sCompatDate}
                      onChange={(e) => setSCompatDate(e.target.value)}
                    />
                  </FormField>
                  <FormField id="proj-compat-flags" label="Compatibility Flags (comma-separated)">
                    <Input
                      id="proj-compat-flags"
                      type="text"
                      mono
                      value={sCompatFlags}
                      onChange={(e) => setSCompatFlags(e.target.value)}
                      placeholder="nodejs_compat"
                    />
                  </FormField>
                  <div className="pt-1">
                    <Switch
                      id="proj-obs-switch"
                      checked={sObs}
                      onChange={setSObs}
                      label="Enable Cloudflare Workers Observability"
                      description="Record invocation logs and runtime telemetry in Cloudflare Workers Observability."
                    />
                  </div>
                  <div className="flex flex-wrap items-center justify-between gap-3 pt-4 border-t border-zinc-200 dark:border-zinc-800">
                    {canModify && (
                      <Button type="submit" variant="primary" size="md">
                        Save Configuration
                      </Button>
                    )}
                    {canDelete && (
                      <Button
                        variant="outline"
                        size="md"
                        onClick={() => setConfirmDeleteProject(true)}
                        className="text-red-600 dark:text-red-400 border-red-200 dark:border-red-900/60 hover:bg-red-50 dark:hover:bg-red-950/30"
                      >
                        Delete Project
                      </Button>
                    )}
                  </div>
                </form>
              )}
            </Card>
          )}
        </div>
      </div>

      {/* Confirmations */}
      <ConfirmDialog
        open={Boolean(pendingAction)}
        onClose={() => setPendingAction(null)}
        onConfirm={confirmDiscardAndSwitch}
        variant="warning"
        title="Unsaved Editor Changes"
        message="You have unsaved changes in the current module. Switching now will discard those edits."
        detail={activeFile?.file_path}
        confirmLabel="Discard Changes"
      />

      <ConfirmDialog
        open={Boolean(confirmDeleteFile)}
        onClose={() => setConfirmDeleteFile(null)}
        onConfirm={executeDeleteFile}
        variant="danger"
        title="Delete Module File"
        message="Are you sure you want to delete this source module from the project?"
        detail={confirmDeleteFile?.file_path}
        confirmLabel="Delete File"
        busy={deletingBusy}
      />

      <ConfirmDialog
        open={Boolean(confirmDeleteBinding)}
        onClose={() => setConfirmDeleteBinding(null)}
        onConfirm={executeDeleteBinding}
        variant="danger"
        title="Detach Project Binding"
        message="Detach this environment variable, secret, or resource binding from this ClareOS project? Underlying remote Cloudflare D1/KV/R2/Queue resources are NOT deleted."
        detail={confirmDeleteBinding ? `${confirmDeleteBinding.binding_name} (${confirmDeleteBinding.environment_name})` : undefined}
        confirmLabel="Detach Binding"
        busy={deletingBusy}
      />

      <ConfirmDialog
        open={confirmDeleteProject}
        onClose={() => setConfirmDeleteProject(false)}
        onConfirm={executeDeleteProject}
        variant="danger"
        title="Delete Worker Project"
        message="Permanently delete this Worker project, all source modules, and its saved bindings? Live Workers already deployed to Cloudflare accounts are unaffected."
        detail={detail?.project.name}
        confirmLabel="Delete Project"
        busy={deletingBusy}
      />

      {/* GitHub Repository Import Modal */}
      <ModalDialog
        open={ghImportOpen && Boolean(detail)}
        onClose={() => setGhImportOpen(false)}
        title="Import from GitHub Repository"
        subtitle="Fetch source modules directly from a public or private GitHub repository archive."
        maxWidthClass="max-w-md"
        preventClose={ghImporting}
      >
        <form onSubmit={handleGitHubImport} className="space-y-4 text-xs">
          <FormField id="gh-repo" label="Repository (owner/repo)" required>
            <Input
              id="gh-repo"
              type="text"
              required
              mono
              value={ghRepo}
              onChange={(e) => setGhRepo(e.target.value)}
              placeholder="cloudflare/workers-sdk"
            />
          </FormField>
          <div className="grid grid-cols-2 gap-3">
            <FormField id="gh-ref" label="Branch / Tag / SHA" required>
              <Input
                id="gh-ref"
                type="text"
                required
                mono
                value={ghRef}
                onChange={(e) => setGhRef(e.target.value)}
                placeholder="main"
              />
            </FormField>
            <FormField id="gh-subdir" label="Subdirectory (Optional)">
              <Input
                id="gh-subdir"
                type="text"
                mono
                value={ghSubdir}
                onChange={(e) => setGhSubdir(e.target.value)}
                placeholder="packages/worker"
              />
            </FormField>
          </div>
          <FormField
            id="gh-token"
            label="GitHub Personal Access Token (optional)"
            hint="Used once for archive fetch on private repos and never stored."
          >
            <Input
              id="gh-token"
              type="password"
              mono
              value={ghToken}
              onChange={(e) => setGhToken(e.target.value)}
              placeholder="ghp_..."
            />
          </FormField>
          <div className="flex justify-end gap-2 pt-3 border-t border-zinc-200 dark:border-zinc-800">
            <Button variant="outline" size="md" onClick={() => setGhImportOpen(false)}>
              Cancel
            </Button>
            <Button type="submit" variant="primary" size="md" loading={ghImporting}>
              {ghImporting ? 'Importing...' : 'Sync Repository Files'}
            </Button>
          </div>
        </form>
      </ModalDialog>

      {/* Create Project Modal */}
      <ModalDialog
        open={createOpen}
        onClose={() => setCreateOpen(false)}
        title="Create Worker Project"
        subtitle="Initialize a new Worker project with a starter TypeScript entry module."
        maxWidthClass="max-w-md"
      >
        <form onSubmit={handleCreateProject} className="space-y-4 text-xs">
          <FormField id="new-proj-name" label="Project Name" required>
            <Input
              id="new-proj-name"
              type="text"
              required
              value={newProjName}
              onChange={(e) => setNewProjName(e.target.value)}
              placeholder="edge-auth-proxy"
            />
          </FormField>
          <FormField id="new-proj-desc" label="Description">
            <Input
              id="new-proj-desc"
              type="text"
              value={newProjDesc}
              onChange={(e) => setNewProjDesc(e.target.value)}
              placeholder="Multi-region edge router"
            />
          </FormField>
          <div className="grid grid-cols-2 gap-3">
            <FormField id="new-proj-main" label="Main Module" required>
              <Input
                id="new-proj-main"
                type="text"
                required
                mono
                value={newProjMain}
                onChange={(e) => setNewProjMain(e.target.value)}
              />
            </FormField>
            <FormField id="new-proj-compat" label="Compatibility Date" required>
              <Input
                id="new-proj-compat"
                type="text"
                required
                mono
                value={newProjCompatDate}
                onChange={(e) => setNewProjCompatDate(e.target.value)}
              />
            </FormField>
          </div>
          <div className="flex justify-end gap-2 pt-3 border-t border-zinc-200 dark:border-zinc-800">
            <Button variant="outline" size="md" onClick={() => setCreateOpen(false)}>
              Cancel
            </Button>
            <Button type="submit" variant="primary" size="md">
              Create Project
            </Button>
          </div>
        </form>
      </ModalDialog>

      {/* One-Click Deploy Preflight Modal */}
      <ModalDialog
        open={oneClickOpen}
        onClose={() => setOneClickOpen(false)}
        title={detail ? `One-Click Deploy: ${detail.project.name}` : 'One-Click Deploy'}
        subtitle="Verifies source modules, bindings, credentials, and auto-detects target modes before launching"
        maxWidthClass="max-w-lg"
        footer={
          oneClickPreflight ? (
            <div className="flex items-center justify-end gap-2">
              <Button variant="outline" size="sm" onClick={() => setOneClickOpen(false)}>
                Cancel
              </Button>
              <Button
                variant="primary"
                size="sm"
                onClick={handleConfirmOneClickDeploy}
                loading={oneClickDeploying}
                disabled={oneClickDeploying || !oneClickPreflight.ready}
              >
                {!oneClickDeploying && <Zap className="w-3.5 h-3.5" />}
                <span>
                  {oneClickDeploying
                    ? 'Deploying...'
                    : `Deploy to ${oneClickPreflight.summary.readyTargets} Account(s)`}
                </span>
              </Button>
            </div>
          ) : undefined
        }
      >
        <div className="space-y-4 text-xs">
          {oneClickLoading ? (
            <div className="py-6 text-center text-zinc-500 dark:text-zinc-400">
              Checking deployment requirements...
            </div>
          ) : oneClickPreflight ? (
            <>
              <div className="divide-y divide-zinc-100 dark:divide-zinc-800/80">
                {oneClickPreflight.checks.map((chk) => (
                  <div key={chk.id} className="py-2.5 flex items-start gap-2.5">
                    {chk.status === 'pass' ? (
                      <CheckCircle2 className="w-4 h-4 text-emerald-600 dark:text-emerald-400 shrink-0 mt-0.5" />
                    ) : chk.status === 'warn' ? (
                      <AlertTriangle className="w-4 h-4 text-amber-600 dark:text-amber-400 shrink-0 mt-0.5" />
                    ) : (
                      <XCircle className="w-4 h-4 text-red-600 dark:text-red-400 shrink-0 mt-0.5" />
                    )}
                    <div className="min-w-0 flex-1">
                      <div className="flex items-center gap-2">
                        <span className="font-semibold text-zinc-950 dark:text-zinc-50">{chk.label}</span>
                        <span
                          className={
                            chk.status === 'pass'
                              ? 'text-[11px] font-medium text-emerald-700 dark:text-emerald-300'
                              : chk.status === 'warn'
                                ? 'text-[11px] font-medium text-amber-700 dark:text-amber-300'
                                : 'text-[11px] font-medium text-red-700 dark:text-red-300'
                          }
                        >
                          {chk.status === 'pass' ? 'Pass' : chk.status === 'warn' ? 'Warning' : 'Blocked'}
                        </span>
                      </div>
                      <p className="text-zinc-600 dark:text-zinc-300 mt-0.5">{chk.detail}</p>
                      {chk.remediation && (
                        <p className="text-zinc-500 dark:text-zinc-400 mt-0.5">{chk.remediation}</p>
                      )}
                    </div>
                  </div>
                ))}
              </div>

              {oneClickPreflight.canAutoApproveBindings && (
                <label className="inline-flex items-center gap-2 pt-2 border-t border-zinc-200 dark:border-zinc-800 cursor-pointer text-zinc-700 dark:text-zinc-300 w-full">
                  <input
                    type="checkbox"
                    checked={approveBindingsOnDeploy}
                    onChange={(e) => setApproveBindingsOnDeploy(e.target.checked)}
                    className="accent-orange-600"
                  />
                  <span>Auto-approve pending remote bindings before deploying</span>
                </label>
              )}
            </>
          ) : null}
        </div>
      </ModalDialog>
    </div>
  );
}

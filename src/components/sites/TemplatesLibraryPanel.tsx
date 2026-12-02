import { useCallback, useEffect, useMemo, useState } from 'react';
import {
  Archive,
  CheckCircle2,
  Copy,
  FileCode2,
  FolderPlus,
  GitCommit,
  Layers,
  Loader2,
  PackageCheck,
  Pencil,
  Plus,
  RefreshCw,
  RotateCcw,
  Search,
  ShieldAlert,
  ShieldCheck,
  Sparkles,
  Trash2,
} from 'lucide-react';
import { apiFetch, formatRelativeTime } from '../../lib/api';
import type { ExperienceMode } from '../../lib/preferences';
import type {
  ApplicationTemplateRecord,
  ApplicationTemplateVersionRecord,
  CloudflareAccount,
  PermissionKey,
  Role,
  SiteAppSummary,
  TemplateApplicationType,
  TemplateBlueprint,
  TemplateCategory,
  TemplateListResponse,
  TemplateValidationResult,
} from '../../types/api';
import { Button } from '../ui/Button';
import { Card } from '../ui/Card';
import { ConfirmDialog } from '../ui/ConfirmDialog';
import { EmptyState } from '../ui/EmptyState';
import { FeedbackBanner } from '../ui/FeedbackBanner';
import { FormField, Input, Select, Switch, Textarea } from '../ui/FormControls';
import { ModalDialog } from '../ui/ModalDialog';
import { useToast } from '../ui/ToastProvider';

interface TemplatesLibraryPanelProps {
  accounts: CloudflareAccount[];
  apps: SiteAppSummary[];
  experienceMode: ExperienceMode;
  userRole: Role;
  userPermissions?: PermissionKey[];
  onStartApplyTemplate: (template: ApplicationTemplateRecord, versionId?: string | null) => void;
  onStartGuidedInstall?: (template: ApplicationTemplateRecord, versionId?: string | null) => void;
  onRefreshWorkspace: () => Promise<void>;
}

type SourceFilter = 'all' | 'platform_catalog' | 'builtin' | 'organization';
type CategoryFilter = 'all' | TemplateCategory;

const CATEGORY_LABELS: Record<TemplateCategory, string> = {
  api: 'API Service',
  'full-stack': 'Full-Stack',
  'async-workers': 'Async & Queues',
  automation: 'Automation',
  'gateway-proxy': 'Gateway / Proxy',
  custom: 'Custom',
};

const APP_TYPE_LABELS: Record<TemplateApplicationType, string> = {
  'worker-api': 'Worker API',
  'full-stack-app': 'Full-Stack App',
  'queue-worker': 'Queue Worker',
  'scheduled-worker': 'Scheduled Worker',
  'proxy-service': 'Proxy Service',
  custom: 'Custom Worker',
};

function makeBlankBlueprint(): TemplateBlueprint {
  return {
    category: 'api',
    applicationType: 'worker-api',
    compatibility: {
      runtime: 'cloudflare-workers',
      framework: 'Hono / TypeScript',
      minCompatibilityDate: '2025-01-01',
      previewCompatible: true,
      previewNotes: 'Supports isolated Preview Environments.',
    },
    runtime: {
      mainModule: 'src/index.ts',
      compatibilityDate: '2026-01-01',
      compatibilityFlags: ['nodejs_compat'],
      observabilityEnabled: true,
    },
    wrangler: {
      format: 'toml',
      preservedUnknown: {},
    },
    resources: [],
    envVars: [
      {
        name: 'ENVIRONMENT_LABEL',
        defaultValue: 'production',
        description: 'Deployment environment label',
        required: false,
      },
    ],
    secretDeclarations: [],
    routing: {
      mode: 'workers_dev',
      supportsWorkersDev: true,
      notes: 'Publishes to workers.dev or an optional custom domain.',
    },
    deploymentSettings: {
      defaultEnvironment: 'production',
      deployMode: 'create-new',
      autoCreateInitialRevision: true,
      healthCheckPath: '/health',
    },
    gitReference: null,
    parameters: [
      {
        key: 'app_name',
        label: 'Application Name',
        type: 'string',
        required: true,
        defaultValue: 'New Worker App',
        minLength: 2,
        maxLength: 80,
        target: 'app_name',
      },
    ],
    starterFiles: [
      {
        filePath: 'src/index.ts',
        contentText: `export default {\n  async fetch(request: Request): Promise<Response> {\n    return Response.json({ ok: true, service: "{{app_name}}", url: request.url });\n  },\n};\n`,
      },
    ],
    setupInstructions: 'Configure optional bindings and supply any required secrets separately before deployment.',
  };
}

export function TemplatesLibraryPanel({
  apps,
  experienceMode,
  userRole,
  userPermissions,
  onStartApplyTemplate,
  onStartGuidedInstall,
  onRefreshWorkspace,
}: TemplatesLibraryPanelProps) {
  const toast = useToast();
  const [templatesData, setTemplatesData] = useState<TemplateListResponse | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  const [sourceFilter, setSourceFilter] = useState<SourceFilter>('all');
  const [categoryFilter, setCategoryFilter] = useState<CategoryFilter>('all');
  const [includeArchived, setIncludeArchived] = useState(false);
  const [search, setSearch] = useState('');

  // Detail modal state
  const [detailTemplateId, setDetailTemplateId] = useState<string | null>(null);
  const [detailLoading, setDetailLoading] = useState(false);
  const [detailData, setDetailData] = useState<{
    template: ApplicationTemplateRecord;
    versions: ApplicationTemplateVersionRecord[];
    linkedApplicationsCount: number;
  } | null>(null);
  const [selectedDetailVersionId, setSelectedDetailVersionId] = useState<string | null>(null);

  // Create template modal state
  const [createOpen, setCreateOpen] = useState(false);
  const [createMode, setCreateMode] = useState<'from_app' | 'from_scratch'>('from_app');
  const [sourceProjectId, setSourceProjectId] = useState<string>(apps[0]?.id || '');
  const [newName, setNewName] = useState('');
  const [newDescription, setNewDescription] = useState('');
  const [newChangelog, setNewChangelog] = useState('Initial template release');
  const [newCategory, setNewCategory] = useState<TemplateCategory>('api');
  const [includeStarterFiles, setIncludeStarterFiles] = useState(true);
  const [blueprintJsonText, setBlueprintJsonText] = useState(() => JSON.stringify(makeBlankBlueprint(), null, 2));
  const [creating, setCreating] = useState(false);
  const [createValidation, setCreateValidation] = useState<TemplateValidationResult | null>(null);

  // Publish new version modal state
  const [editVersionTarget, setEditVersionTarget] = useState<ApplicationTemplateRecord | null>(null);
  const [editName, setEditName] = useState('');
  const [editDescription, setEditDescription] = useState('');
  const [editChangelog, setEditChangelog] = useState('');
  const [editCompatDate, setEditCompatDate] = useState('2026-01-01');
  const [editBlueprintJson, setEditBlueprintJson] = useState('');
  const [editValidation, setEditValidation] = useState<TemplateValidationResult | null>(null);
  const [publishingVersion, setPublishingVersion] = useState(false);

  // Confirm delete
  const [confirmDeleteTarget, setConfirmDeleteTarget] = useState<ApplicationTemplateRecord | null>(null);
  const [busyActionId, setBusyActionId] = useState<string | null>(null);

  const canWrite = userPermissions ? userPermissions.includes('projects.write') : userRole !== 'viewer';

  const loadTemplates = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const res = await apiFetch<TemplateListResponse>(
        `/api/templates?includeArchived=${includeArchived ? 'true' : 'false'}`
      );
      setTemplatesData(res);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to load application templates.');
    } finally {
      setLoading(false);
    }
  }, [includeArchived]);

  useEffect(() => {
    loadTemplates().catch(() => undefined);
  }, [loadTemplates]);

  useEffect(() => {
    if (!sourceProjectId && apps.length > 0) {
      setSourceProjectId(apps[0].id);
    }
  }, [apps, sourceProjectId]);

  const openTemplateDetail = async (templateId: string) => {
    setDetailTemplateId(templateId);
    setDetailLoading(true);
    setDetailData(null);
    try {
      const res = await apiFetch<{
        template: ApplicationTemplateRecord;
        versions: ApplicationTemplateVersionRecord[];
        linkedApplicationsCount: number;
      }>(`/api/templates/${encodeURIComponent(templateId)}`);
      setDetailData(res);
      setSelectedDetailVersionId(res.template.latestVersionId || res.versions[0]?.id || null);
    } catch (err) {
      toast.error(err instanceof Error ? err.message : 'Failed to load template details.');
      setDetailTemplateId(null);
    } finally {
      setDetailLoading(false);
    }
  };

  const handleDuplicate = async (tpl: ApplicationTemplateRecord) => {
    setBusyActionId(tpl.id);
    try {
      const res = await apiFetch<{ template: ApplicationTemplateRecord }>(
        `/api/templates/${encodeURIComponent(tpl.id)}/duplicate`,
        {
          method: 'POST',
          body: JSON.stringify({ name: `${tpl.name} Copy` }),
        }
      );
      toast.success(`Duplicated "${tpl.name}" as "${res.template.name}".`);
      await loadTemplates();
    } catch (err) {
      toast.error(err instanceof Error ? err.message : 'Unable to duplicate template.');
    } finally {
      setBusyActionId(null);
    }
  };

  const handleArchiveToggle = async (tpl: ApplicationTemplateRecord) => {
    setBusyActionId(tpl.id);
    const nextArchived = tpl.status !== 'archived';
    try {
      await apiFetch(`/api/templates/${encodeURIComponent(tpl.id)}/archive`, {
        method: 'POST',
        body: JSON.stringify({ archived: nextArchived }),
      });
      toast.success(nextArchived ? `Archived "${tpl.name}".` : `Restored "${tpl.name}".`);
      await loadTemplates();
      if (detailTemplateId === tpl.id) {
        await openTemplateDetail(tpl.id);
      }
    } catch (err) {
      toast.error(err instanceof Error ? err.message : 'Unable to update template status.');
    } finally {
      setBusyActionId(null);
    }
  };

  const handleConfirmDelete = async () => {
    if (!confirmDeleteTarget) return;
    setBusyActionId(confirmDeleteTarget.id);
    try {
      await apiFetch(`/api/templates/${encodeURIComponent(confirmDeleteTarget.id)}`, {
        method: 'DELETE',
      });
      toast.success(`Deleted template "${confirmDeleteTarget.name}".`);
      if (detailTemplateId === confirmDeleteTarget.id) {
        setDetailTemplateId(null);
      }
      setConfirmDeleteTarget(null);
      await loadTemplates();
    } catch (err) {
      toast.error(err instanceof Error ? err.message : 'Unable to delete template.');
    } finally {
      setBusyActionId(null);
    }
  };

  const openEditVersionModal = (tpl: ApplicationTemplateRecord, latestVer?: ApplicationTemplateVersionRecord | null) => {
    const bp = latestVer?.blueprint || tpl.latestVersion?.blueprint || makeBlankBlueprint();
    setEditVersionTarget(tpl);
    setEditName(tpl.name);
    setEditDescription(tpl.description);
    setEditChangelog(`Version ${tpl.latestVersionNumber + 1} update`);
    setEditCompatDate(bp.runtime.compatibilityDate);
    setEditBlueprintJson(JSON.stringify(bp, null, 2));
    setEditValidation(null);
  };

  const handleValidateBlueprintText = async (rawJson: string, target: 'create' | 'edit') => {
    try {
      const parsed = JSON.parse(rawJson) as TemplateBlueprint;
      const res = await apiFetch<{ validation: TemplateValidationResult }>('/api/templates/validate', {
        method: 'POST',
        body: JSON.stringify({ blueprint: parsed }),
      });
      if (target === 'create') setCreateValidation(res.validation);
      else setEditValidation(res.validation);
      if (res.validation.valid) {
        toast.success('Blueprint passed all security and schema checks.');
      } else {
        toast.error(`Validation found ${res.validation.errors.length} error(s).`);
      }
    } catch (err) {
      toast.error(err instanceof Error ? err.message : 'Invalid JSON blueprint.');
    }
  };

  const handlePublishNewVersion = async () => {
    if (!editVersionTarget) return;
    setPublishingVersion(true);
    try {
      const parsed = JSON.parse(editBlueprintJson) as TemplateBlueprint;
      if (editCompatDate && /^\d{4}-\d{2}-\d{2}$/.test(editCompatDate.trim())) {
        parsed.runtime.compatibilityDate = editCompatDate.trim();
      }
      const res = await apiFetch<{
        template: ApplicationTemplateRecord;
        version: ApplicationTemplateVersionRecord;
      }>(`/api/templates/${encodeURIComponent(editVersionTarget.id)}/versions`, {
        method: 'POST',
        body: JSON.stringify({
          name: editName.trim() || editVersionTarget.name,
          description: editDescription.trim(),
          changelog: editChangelog.trim() || undefined,
          blueprint: parsed,
        }),
      });
      toast.success(`Published v${res.version.versionNumber} for "${res.template.name}".`);
      setEditVersionTarget(null);
      await loadTemplates();
      if (detailTemplateId === editVersionTarget.id) {
        await openTemplateDetail(editVersionTarget.id);
      }
      await onRefreshWorkspace().catch(() => undefined);
    } catch (err) {
      toast.error(err instanceof Error ? err.message : 'Failed to publish new template version.');
    } finally {
      setPublishingVersion(false);
    }
  };

  const handleCreateTemplate = async () => {
    setCreating(true);
    setCreateValidation(null);
    try {
      if (createMode === 'from_app') {
        if (!sourceProjectId) {
          toast.error('Select a source application first.');
          setCreating(false);
          return;
        }
        const res = await apiFetch<{
          template: ApplicationTemplateRecord;
          sanitizedSummary: {
            strippedSecretsCount: number;
            strippedResourceIdsCount: number;
            strippedRoutesCount: number;
            includedFilesCount: number;
          };
        }>(`/api/sites-apps/${encodeURIComponent(sourceProjectId)}/create-template`, {
          method: 'POST',
          body: JSON.stringify({
            name: newName.trim() || undefined,
            description: newDescription.trim() || undefined,
            changelog: newChangelog.trim() || undefined,
            category: newCategory,
            includeStarterFiles,
            saveAsTemplate: true,
          }),
        });
        toast.success(
          `Created "${res.template.name}" (stripped ${res.sanitizedSummary.strippedSecretsCount} secret(s) and ${res.sanitizedSummary.strippedResourceIdsCount} resource ID(s)).`
        );
      } else {
        if (newName.trim().length < 2) {
          toast.error('Template name must be at least 2 characters.');
          setCreating(false);
          return;
        }
        const parsed = JSON.parse(blueprintJsonText) as TemplateBlueprint;
        parsed.category = newCategory;
        await apiFetch('/api/templates', {
          method: 'POST',
          body: JSON.stringify({
            name: newName.trim(),
            description: newDescription.trim(),
            changelog: newChangelog.trim() || 'Initial version',
            blueprint: parsed,
          }),
        });
        toast.success(`Created organization template "${newName.trim()}".`);
      }

      setCreateOpen(false);
      setNewName('');
      setNewDescription('');
      await loadTemplates();
    } catch (err) {
      toast.error(err instanceof Error ? err.message : 'Failed to create template.');
    } finally {
      setCreating(false);
    }
  };

  const filteredTemplates = useMemo(() => {
    const all = templatesData?.all || [];
    const q = search.trim().toLowerCase();
    return all.filter((tpl) => {
      if (sourceFilter !== 'all' && tpl.sourceType !== sourceFilter) return false;
      if (categoryFilter !== 'all' && tpl.category !== categoryFilter) return false;
      if (!q) return true;
      return (
        tpl.name.toLowerCase().includes(q) ||
        tpl.slug.toLowerCase().includes(q) ||
        tpl.description.toLowerCase().includes(q) ||
        tpl.category.toLowerCase().includes(q)
      );
    });
  }, [templatesData, sourceFilter, categoryFilter, search]);

  const platformCatalogList = useMemo(
    () => filteredTemplates.filter((t) => t.sourceType === 'platform_catalog'),
    [filteredTemplates]
  );
  const builtinList = useMemo(
    () => filteredTemplates.filter((t) => t.sourceType === 'builtin'),
    [filteredTemplates]
  );
  const organizationList = useMemo(
    () => filteredTemplates.filter((t) => t.sourceType === 'organization'),
    [filteredTemplates]
  );

  const selectedDetailVersion = useMemo(() => {
    if (!detailData) return null;
    return (
      detailData.versions.find((v) => v.id === selectedDetailVersionId) ||
      detailData.template.latestVersion ||
      detailData.versions[0] ||
      null
    );
  }, [detailData, selectedDetailVersionId]);

  const renderTemplateCard = (tpl: ApplicationTemplateRecord) => {
    const bp = tpl.latestVersion?.blueprint;
    const isArchived = tpl.status === 'archived';
    const isBusy = busyActionId === tpl.id;
    const instMeta = tpl.installability;
    const installBlocked = instMeta ? !instMeta.installable : isArchived;

    return (
      <Card key={tpl.id}>
        <div className="p-4 flex flex-col justify-between h-full gap-4">
          <div className="space-y-2">
            <div className="flex items-start justify-between gap-2">
              <div className="min-w-0 space-y-1">
                <div className="flex flex-wrap items-center gap-2">
                  <button
                    type="button"
                    onClick={() => openTemplateDetail(tpl.id)}
                    className="text-sm font-semibold text-zinc-950 dark:text-zinc-50 hover:text-orange-600 dark:hover:text-orange-400 text-left transition-colors"
                  >
                    {tpl.name}
                  </button>
                  <span className="text-[11px] font-mono text-zinc-500 dark:text-zinc-400 tabular-nums">
                    v{tpl.latestVersionNumber}
                  </span>
                </div>
                <div className="flex flex-wrap items-center gap-2 text-[11px] text-zinc-500 dark:text-zinc-400">
                  <span>
                    {tpl.sourceType === 'platform_catalog'
                      ? 'Platform Curated'
                      : tpl.sourceType === 'builtin'
                        ? 'Built-in ClareOS'
                        : 'Organization'}
                  </span>
                  <span aria-hidden="true">/</span>
                  <span>{CATEGORY_LABELS[tpl.category] || tpl.category}</span>
                  <span aria-hidden="true">/</span>
                  <span>{APP_TYPE_LABELS[tpl.applicationType] || tpl.applicationType}</span>
                  {isArchived && (
                    <>
                      <span aria-hidden="true">/</span>
                      <span className="text-amber-600 dark:text-amber-400 font-medium">Archived</span>
                    </>
                  )}
                </div>
              </div>
            </div>

            {tpl.sourceType === 'platform_catalog' && (
              <div className="p-2.5 rounded-lg border border-emerald-200/80 dark:border-emerald-900/60 bg-emerald-50/50 dark:bg-emerald-950/20 space-y-1 text-[11px]">
                <div className="flex flex-wrap items-center gap-2 text-zinc-800 dark:text-zinc-200 font-medium">
                  <span
                    className={`inline-flex items-center gap-1 ${
                      instMeta?.curatorStatus === 'verified' || !instMeta
                        ? 'text-emerald-700 dark:text-emerald-300'
                        : 'text-rose-700 dark:text-rose-300'
                    }`}
                  >
                    {instMeta?.curatorStatus === 'revoked' || instMeta?.curatorStatus === 'stale' ? (
                      <ShieldAlert className="w-3.5 h-3.5" aria-hidden="true" />
                    ) : (
                      <ShieldCheck className="w-3.5 h-3.5" aria-hidden="true" />
                    )}
                    {instMeta?.curatorSummary || 'Curator-Verified Source'}
                  </span>
                  <span aria-hidden="true">·</span>
                  <span className="inline-flex items-center gap-1 text-sky-700 dark:text-sky-300">
                    <CheckCircle2 className="w-3.5 h-3.5" aria-hidden="true" />
                    {instMeta?.deploymentReadiness === 'ready_direct'
                      ? 'Deploy Ready (Direct)'
                      : instMeta?.deploymentReadiness === 'external_build_required'
                        ? 'External Build Required'
                        : instMeta?.deploymentReadiness === 'manual_or_unsupported'
                          ? 'Manual Migration Required'
                          : 'Blueprint Validated'}
                  </span>
                </div>
                <div className="text-zinc-600 dark:text-zinc-400 font-mono truncate">
                  {tpl.catalogRepoFullName || 'GitHub Repository'}
                  {tpl.catalogSubdirPath ? ` / ${tpl.catalogSubdirPath}` : ''}
                  {tpl.latestSourceCommitSha ? ` @ ${tpl.latestSourceCommitSha.slice(0, 7)}` : ''}
                </div>
                {!instMeta && tpl.buildClassification && (
                  <div className="text-zinc-600 dark:text-zinc-400">
                    Build:{' '}
                    <span className="font-medium text-zinc-900 dark:text-zinc-100">
                      {tpl.buildClassification === 'external_build_required'
                        ? 'External build required'
                        : tpl.buildClassification === 'clareos_module_ready'
                          ? 'ClareOS module ready'
                          : tpl.buildClassification.replace(/_/g, ' ')}
                    </span>
                  </div>
                )}
              </div>
            )}

            <p className="text-xs text-zinc-600 dark:text-zinc-400 leading-relaxed line-clamp-2">
              {tpl.description || 'Reusable Cloudflare Worker deployment blueprint.'}
            </p>

            {instMeta && (
              <div className="space-y-1 text-[11px] text-zinc-600 dark:text-zinc-400">
                <div>
                  Target: <span className="font-medium text-zinc-900 dark:text-zinc-100">{instMeta.deploymentTargetLabel}</span>
                  {' · '}
                  Build: <span className="font-medium text-zinc-900 dark:text-zinc-100">{instMeta.buildRequirements.notes}</span>
                </div>
                {instMeta.externalDependencies.length > 0 && (
                  <div className="truncate">
                    External deps: {instMeta.externalDependencies.map((d) => d.label).join(', ')}
                  </div>
                )}
                {!instMeta.installable && instMeta.blockers[0] && (
                  <div className="text-rose-700 dark:text-rose-300 font-medium">
                    Blocked: {instMeta.blockers[0]}
                  </div>
                )}
              </div>
            )}

            {bp && (
              <div className="pt-2 border-t border-zinc-200/70 dark:border-zinc-800 grid grid-cols-3 gap-2 text-[11px]">
                <div>
                  <div className="text-zinc-500 dark:text-zinc-400">Resources</div>
                  <div className="font-medium text-zinc-900 dark:text-zinc-100 tabular-nums">
                    {bp.resources.length} declared
                  </div>
                </div>
                <div>
                  <div className="text-zinc-500 dark:text-zinc-400">Secrets</div>
                  <div className="font-medium text-zinc-900 dark:text-zinc-100 tabular-nums">
                    {bp.secretDeclarations.length} required
                  </div>
                </div>
                <div>
                  <div className="text-zinc-500 dark:text-zinc-400">Previews</div>
                  <div className="font-medium text-zinc-900 dark:text-zinc-100">
                    {tpl.previewCompatible ? 'Compatible' : 'Manual'}
                  </div>
                </div>
              </div>
            )}
          </div>

          <div className="flex flex-wrap items-center justify-between gap-2 pt-2 border-t border-zinc-200/70 dark:border-zinc-800">
            <div className="flex items-center gap-1">
              <Button variant="ghost" size="xs" onClick={() => openTemplateDetail(tpl.id)}>
                <FileCode2 className="w-3.5 h-3.5" aria-hidden="true" />
                Inspect
              </Button>
              {canWrite && (
                <Button
                  variant="ghost"
                  size="xs"
                  loading={isBusy}
                  onClick={() => handleDuplicate(tpl)}
                  title="Duplicate into an editable organization template"
                >
                  <Copy className="w-3.5 h-3.5" aria-hidden="true" />
                  Duplicate
                </Button>
              )}
              {canWrite && tpl.sourceType === 'organization' && (
                <Button
                  variant="ghost"
                  size="xs"
                  onClick={() => openEditVersionModal(tpl)}
                  title="Publish a new immutable template version"
                >
                  <Pencil className="w-3.5 h-3.5" aria-hidden="true" />
                  New Version
                </Button>
              )}
            </div>

            <div className="flex items-center gap-1.5">
              {canWrite && onStartGuidedInstall && !isArchived && (
                <Button
                  variant="primary"
                  size="xs"
                  disabled={installBlocked}
                  title={
                    installBlocked
                      ? instMeta?.blockers.join(' ') || 'Template is not eligible for guided installation'
                      : 'Launch guided step-by-step installation wizard'
                  }
                  onClick={() => onStartGuidedInstall(tpl, tpl.latestVersionId)}
                >
                  Install App
                </Button>
              )}
              {canWrite && !isArchived && (
                <Button
                  variant={onStartGuidedInstall ? 'outline' : 'primary'}
                  size="xs"
                  onClick={() => onStartApplyTemplate(tpl, tpl.latestVersionId)}
                >
                  <Sparkles className="w-3.5 h-3.5" aria-hidden="true" />
                  Use Template
                </Button>
              )}
            </div>
          </div>
        </div>
      </Card>
    );
  };

  return (
    <div className="space-y-5">
      <div className="flex flex-col md:flex-row md:items-center justify-between gap-3">
        <div>
          <h2 className="text-base font-semibold text-zinc-950 dark:text-zinc-50">
            Application Templates &amp; Deployment Blueprints
          </h2>
          <p className="text-xs text-zinc-500 dark:text-zinc-400">
            {experienceMode === 'guided'
              ? 'Start from a curated template or save any existing application as a reusable blueprint. Secrets and live resource IDs are never copied.'
              : 'Immutable versioned Wrangler blueprints with parameterized bindings, zero-secret declarations, and safe 3-way drift updates.'}
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <Button variant="outline" size="sm" onClick={() => loadTemplates()} disabled={loading}>
            <RefreshCw className={`w-3.5 h-3.5 ${loading ? 'animate-spin' : ''}`} aria-hidden="true" />
            Refresh
          </Button>
          {canWrite && (
            <Button
              variant="primary"
              size="sm"
              onClick={() => {
                setCreateMode(apps.length > 0 ? 'from_app' : 'from_scratch');
                setCreateValidation(null);
                setCreateOpen(true);
              }}
            >
              <Plus className="w-3.5 h-3.5" aria-hidden="true" />
              Create Template
            </Button>
          )}
        </div>
      </div>

      {error && (
        <FeedbackBanner
          variant="error"
          title="Unable to load templates"
          message={error}
          action={
            <Button variant="outline" size="xs" onClick={loadTemplates}>
              Retry
            </Button>
          }
        />
      )}

      {/* Search & Filters */}
      <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-3">
        <div className="flex flex-wrap items-center gap-2 flex-1">
          <div className="relative flex-1 min-w-[220px] max-w-md">
            <Search
              className="w-3.5 h-3.5 text-zinc-400 absolute left-3 top-1/2 -translate-y-1/2 pointer-events-none"
              aria-hidden="true"
            />
            <Input
              value={search}
              onChange={(e) => setSearch(e.target.value)}
              placeholder="Search templates by name, framework, or category..."
              className="pl-8"
              aria-label="Search templates"
            />
          </div>

          <Select
            value={sourceFilter}
            onChange={(e) => setSourceFilter(e.target.value as SourceFilter)}
            className="w-auto min-w-[170px]"
            aria-label="Filter by template source"
          >
            <option value="all">All Sources</option>
            <option value="platform_catalog">Platform Curated</option>
            <option value="builtin">Built-in ClareOS</option>
            <option value="organization">Organization</option>
          </Select>

          <Select
            value={categoryFilter}
            onChange={(e) => setCategoryFilter(e.target.value as CategoryFilter)}
            className="w-auto min-w-[160px]"
            aria-label="Filter by category"
          >
            <option value="all">All Categories</option>
            {(Object.keys(CATEGORY_LABELS) as TemplateCategory[]).map((cat) => (
              <option key={cat} value={cat}>
                {CATEGORY_LABELS[cat]}
              </option>
            ))}
          </Select>
        </div>

        <label className="inline-flex items-center gap-2 text-xs text-zinc-600 dark:text-zinc-400 cursor-pointer">
          <input
            type="checkbox"
            checked={includeArchived}
            onChange={(e) => setIncludeArchived(e.target.checked)}
            className="rounded border-zinc-300 dark:border-zinc-700"
          />
          <span>Show archived organization templates</span>
        </label>
      </div>

      {loading && !templatesData ? (
        <Card>
          <div className="p-10 flex items-center justify-center gap-2 text-xs text-zinc-500">
            <Loader2 className="w-4 h-4 animate-spin text-orange-600 dark:text-orange-400" aria-hidden="true" />
            <span>Loading template catalog...</span>
          </div>
        </Card>
      ) : filteredTemplates.length === 0 ? (
        <EmptyState
          icon={Layers}
          title="No templates match your filters"
          description="Clear your search query or create an organization template from an existing application."
          action={
            canWrite ? (
              <Button variant="primary" size="sm" onClick={() => setCreateOpen(true)}>
                <Plus className="w-3.5 h-3.5" aria-hidden="true" />
                Create Template
              </Button>
            ) : undefined
          }
        />
      ) : (
        <div className="space-y-6">
          {platformCatalogList.length > 0 && (
            <section className="space-y-3">
              <div className="flex items-center justify-between">
                <h3 className="text-xs font-semibold uppercase tracking-wider text-emerald-700 dark:text-emerald-300 flex items-center gap-1.5">
                  <PackageCheck className="w-3.5 h-3.5" aria-hidden="true" />
                  <span>Platform-Curated Catalog Templates ({platformCatalogList.length})</span>
                </h3>
                <span className="text-[11px] text-zinc-500 dark:text-zinc-400">
                  Promoted from curator-verified commits — duplicate to customize
                </span>
              </div>
              <div className="grid grid-cols-1 md:grid-cols-2 xl:grid-cols-3 gap-4">
                {platformCatalogList.map(renderTemplateCard)}
              </div>
            </section>
          )}

          {builtinList.length > 0 && (
            <section className="space-y-3">
              <div className="flex items-center justify-between">
                <h3 className="text-xs font-semibold uppercase tracking-wider text-zinc-500 dark:text-zinc-400">
                  Built-in ClareOS Templates ({builtinList.length})
                </h3>
                <span className="text-[11px] text-zinc-500 dark:text-zinc-400">
                  Maintained blueprints — duplicate to customize
                </span>
              </div>
              <div className="grid grid-cols-1 md:grid-cols-2 xl:grid-cols-3 gap-4">
                {builtinList.map(renderTemplateCard)}
              </div>
            </section>
          )}

          {organizationList.length > 0 && (
            <section className="space-y-3">
              <div className="flex items-center justify-between">
                <h3 className="text-xs font-semibold uppercase tracking-wider text-zinc-500 dark:text-zinc-400">
                  Organization Templates ({organizationList.length})
                </h3>
                <span className="text-[11px] text-zinc-500 dark:text-zinc-400">
                  Editing publishes a new immutable version
                </span>
              </div>
              <div className="grid grid-cols-1 md:grid-cols-2 xl:grid-cols-3 gap-4">
                {organizationList.map(renderTemplateCard)}
              </div>
            </section>
          )}
        </div>
      )}

      {/* Template Detail Modal */}
      <ModalDialog
        open={!!detailTemplateId}
        onClose={() => setDetailTemplateId(null)}
        title={detailData ? detailData.template.name : 'Template Details'}
        subtitle={
          detailData
            ? `${
                detailData.template.sourceType === 'platform_catalog'
                  ? 'Platform Curated Catalog Template'
                  : detailData.template.sourceType === 'builtin'
                    ? 'Built-in ClareOS'
                    : 'Organization Template'
              } · ${CATEGORY_LABELS[detailData.template.category]} · Used by ${detailData.linkedApplicationsCount} application(s)`
            : undefined
        }
        maxWidthClass="max-w-3xl"
        footer={
          detailData ? (
            <>
              {canWrite && detailData.template.sourceType === 'organization' && (
                <>
                  <Button
                    variant="outline"
                    size="sm"
                    onClick={() => openEditVersionModal(detailData.template, selectedDetailVersion)}
                  >
                    <Pencil className="w-3.5 h-3.5" aria-hidden="true" />
                    Publish New Version
                  </Button>
                  <Button
                    variant="outline"
                    size="sm"
                    loading={busyActionId === detailData.template.id}
                    onClick={() => handleArchiveToggle(detailData.template)}
                  >
                    {detailData.template.status === 'archived' ? (
                      <>
                        <RotateCcw className="w-3.5 h-3.5" aria-hidden="true" />
                        Restore
                      </>
                    ) : (
                      <>
                        <Archive className="w-3.5 h-3.5" aria-hidden="true" />
                        Archive
                      </>
                    )}
                  </Button>
                  <Button
                    variant="danger"
                    size="sm"
                    onClick={() => setConfirmDeleteTarget(detailData.template)}
                  >
                    <Trash2 className="w-3.5 h-3.5" aria-hidden="true" />
                    Delete
                  </Button>
                </>
              )}
              {canWrite && (
                <Button
                  variant="outline"
                  size="sm"
                  loading={busyActionId === detailData.template.id}
                  onClick={() => handleDuplicate(detailData.template)}
                >
                  <Copy className="w-3.5 h-3.5" aria-hidden="true" />
                  Duplicate
                </Button>
              )}
              {canWrite && detailData.template.status !== 'archived' && onStartGuidedInstall && (
                <Button
                  variant="primary"
                  size="sm"
                  disabled={detailData.template.installability ? !detailData.template.installability.installable : false}
                  onClick={() => {
                    const tpl = detailData.template;
                    const verId = selectedDetailVersion?.id;
                    setDetailTemplateId(null);
                    onStartGuidedInstall(tpl, verId);
                  }}
                >
                  Install App (v{selectedDetailVersion?.versionNumber || detailData.template.latestVersionNumber})
                </Button>
              )}
              {canWrite && detailData.template.status !== 'archived' && (
                <Button
                  variant={onStartGuidedInstall ? 'outline' : 'primary'}
                  size="sm"
                  onClick={() => {
                    const tpl = detailData.template;
                    const verId = selectedDetailVersion?.id;
                    setDetailTemplateId(null);
                    onStartApplyTemplate(tpl, verId);
                  }}
                >
                  <Sparkles className="w-3.5 h-3.5" aria-hidden="true" />
                  Create App from Version v{selectedDetailVersion?.versionNumber || detailData.template.latestVersionNumber}
                </Button>
              )}
            </>
          ) : undefined
        }
      >
        {detailLoading || !detailData ? (
          <div className="py-10 flex items-center justify-center gap-2 text-xs text-zinc-500">
            <Loader2 className="w-4 h-4 animate-spin text-orange-600" aria-hidden="true" />
            <span>Loading template blueprint and version history...</span>
          </div>
        ) : (
          <div className="space-y-4 text-xs">
            <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3 p-3 rounded-lg border border-zinc-200 dark:border-zinc-800 bg-zinc-50/70 dark:bg-zinc-950/60">
              <div>
                <div className="font-medium text-zinc-900 dark:text-zinc-100">
                  Inspecting Immutable Version
                </div>
                <div className="text-zinc-500 dark:text-zinc-400">
                  {selectedDetailVersion?.changelog || 'Published blueprint'} · Published{' '}
                  {selectedDetailVersion ? formatRelativeTime(selectedDetailVersion.publishedAt) : '—'}
                </div>
              </div>
              <Select
                value={selectedDetailVersion?.id || ''}
                onChange={(e) => setSelectedDetailVersionId(e.target.value)}
                className="w-auto min-w-[180px]"
                aria-label="Select template version"
              >
                {detailData.versions.map((ver) => (
                  <option key={ver.id} value={ver.id}>
                    Version v{ver.versionNumber}
                    {ver.id === detailData.template.latestVersionId ? ' (Latest)' : ''}
                  </option>
                ))}
              </Select>
            </div>

            {selectedDetailVersion && (
              <>
                {detailData.template.sourceType === 'platform_catalog' && (
                  <div className="p-3 rounded-lg border border-emerald-200/80 dark:border-emerald-900/60 bg-emerald-50/40 dark:bg-emerald-950/20 space-y-1.5">
                    <div className="font-semibold text-zinc-900 dark:text-zinc-100 flex items-center gap-1.5">
                      <GitCommit className="w-3.5 h-3.5 text-emerald-600" aria-hidden="true" />
                      <span>Verified Platform Catalog Provenance</span>
                    </div>
                    <div className="grid grid-cols-1 sm:grid-cols-2 gap-1.5 text-zinc-700 dark:text-zinc-300">
                      <div>
                        Source Repo:{' '}
                        <span className="font-mono">
                          {detailData.template.catalogRepoFullName || 'GitHub'}
                          {detailData.template.catalogSubdirPath
                            ? ` / ${detailData.template.catalogSubdirPath}`
                            : ''}
                        </span>
                      </div>
                      <div>
                        Pinned Commit:{' '}
                        <span className="font-mono">
                          {(selectedDetailVersion.sourceCommitSha ||
                            detailData.template.latestSourceCommitSha ||
                            'unknown').slice(0, 12)}
                        </span>
                      </div>
                      <div>
                        Curator Verification:{' '}
                        <span className="font-mono">
                          {(selectedDetailVersion.verificationId ||
                            detailData.template.latestVerificationId ||
                            'verified').slice(0, 12)}
                        </span>
                      </div>
                      <div>
                        Evaluation Run:{' '}
                        <span className="font-mono">
                          {(selectedDetailVersion.evaluationRunId ||
                            detailData.template.latestEvaluationRunId ||
                            'evaluated').slice(0, 12)}
                        </span>
                      </div>
                    </div>
                    {selectedDetailVersion.externalDependencies &&
                      selectedDetailVersion.externalDependencies.length > 0 && (
                        <div className="text-zinc-600 dark:text-zinc-400">
                          External dependencies:{' '}
                          {selectedDetailVersion.externalDependencies.map((d) => d.label).join(', ')}
                        </div>
                      )}
                  </div>
                )}

                <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                  <div className="p-3 rounded-lg border border-zinc-200 dark:border-zinc-800 space-y-1.5">
                    <div className="font-semibold text-zinc-900 dark:text-zinc-100">Compatibility &amp; Runtime</div>
                    <div className="flex justify-between">
                      <span className="text-zinc-500">Framework</span>
                      <span className="font-medium">{selectedDetailVersion.blueprint.compatibility.framework}</span>
                    </div>
                    <div className="flex justify-between">
                      <span className="text-zinc-500">Entry Module</span>
                      <span className="font-mono">{selectedDetailVersion.blueprint.runtime.mainModule}</span>
                    </div>
                    <div className="flex justify-between">
                      <span className="text-zinc-500">Compatibility Date</span>
                      <span className="font-mono">{selectedDetailVersion.blueprint.runtime.compatibilityDate}</span>
                    </div>
                    <div className="flex justify-between">
                      <span className="text-zinc-500">Preview Environments</span>
                      <span className="font-medium">
                        {selectedDetailVersion.blueprint.compatibility.previewCompatible ? 'Compatible' : 'Manual'}
                      </span>
                    </div>
                  </div>

                  <div className="p-3 rounded-lg border border-zinc-200 dark:border-zinc-800 space-y-1.5">
                    <div className="font-semibold text-zinc-900 dark:text-zinc-100">Validation &amp; Secret Safety</div>
                    <div className="flex items-center gap-1.5">
                      {selectedDetailVersion.validation.valid ? (
                        <CheckCircle2 className="w-4 h-4 text-emerald-600" aria-hidden="true" />
                      ) : (
                        <ShieldAlert className="w-4 h-4 text-rose-600" aria-hidden="true" />
                      )}
                      <span className="font-medium">
                        {selectedDetailVersion.validation.valid
                          ? 'Blueprint schema & secret checks passed'
                          : `${selectedDetailVersion.validation.errors.length} validation error(s)`}
                      </span>
                    </div>
                    <div className="text-zinc-500">
                      Checksum: <span className="font-mono">{selectedDetailVersion.checksumSha256.slice(0, 16)}...</span>
                    </div>
                    {selectedDetailVersion.validation.preservedUnknownKeys.length > 0 && (
                      <div className="text-zinc-500">
                        Preserved Wrangler keys:{' '}
                        <span className="font-mono">
                          {selectedDetailVersion.validation.preservedUnknownKeys.join(', ')}
                        </span>
                      </div>
                    )}
                  </div>
                </div>

                {/* Required Resources */}
                <div className="space-y-1.5">
                  <div className="font-semibold text-zinc-900 dark:text-zinc-100">
                    Declared Resource Bindings ({selectedDetailVersion.blueprint.resources.length})
                  </div>
                  {selectedDetailVersion.blueprint.resources.length === 0 ? (
                    <p className="text-zinc-500">Stateless Worker — no Cloudflare storage or queue bindings required.</p>
                  ) : (
                    <div className="rounded-lg border border-zinc-200 dark:border-zinc-800 divide-y divide-zinc-200/70 dark:divide-zinc-800">
                      {selectedDetailVersion.blueprint.resources.map((r) => (
                        <div key={r.bindingName} className="px-3 py-2 flex items-center justify-between gap-2">
                          <div>
                            <span className="font-mono font-medium text-zinc-900 dark:text-zinc-100">
                              {r.bindingName}
                            </span>{' '}
                            <span className="text-zinc-500">({r.bindingType})</span>
                            {r.description && <div className="text-zinc-500">{r.description}</div>}
                          </div>
                          <span className="font-mono text-zinc-500">{r.defaultNameTemplate}</span>
                        </div>
                      ))}
                    </div>
                  )}
                </div>

                {/* Secret Declarations (Never Values) */}
                <div className="space-y-1.5">
                  <div className="font-semibold text-zinc-900 dark:text-zinc-100 flex items-center gap-1.5">
                    <ShieldCheck className="w-3.5 h-3.5 text-emerald-600" aria-hidden="true" />
                    <span>Secret Declarations ({selectedDetailVersion.blueprint.secretDeclarations.length})</span>
                  </div>
                  {selectedDetailVersion.blueprint.secretDeclarations.length === 0 ? (
                    <p className="text-zinc-500">No secrets declared by this template.</p>
                  ) : (
                    <div className="rounded-lg border border-zinc-200 dark:border-zinc-800 divide-y divide-zinc-200/70 dark:divide-zinc-800">
                      {selectedDetailVersion.blueprint.secretDeclarations.map((s) => (
                        <div key={s.name} className="px-3 py-2 flex items-center justify-between gap-2">
                          <div>
                            <span className="font-mono font-medium text-zinc-900 dark:text-zinc-100">{s.name}</span>
                            <div className="text-zinc-500">{s.description}</div>
                          </div>
                          <span className="text-[11px] font-medium text-zinc-500">
                            {s.required ? 'Required (entered at creation)' : 'Optional'}
                          </span>
                        </div>
                      ))}
                    </div>
                  )}
                </div>

                {/* Setup Instructions */}
                {selectedDetailVersion.blueprint.setupInstructions && (
                  <div className="p-3 rounded-lg border border-zinc-200 dark:border-zinc-800 bg-zinc-50/70 dark:bg-zinc-950/60 space-y-1">
                    <div className="font-semibold text-zinc-900 dark:text-zinc-100">Setup Instructions</div>
                    <p className="text-zinc-600 dark:text-zinc-300 whitespace-pre-wrap leading-relaxed">
                      {selectedDetailVersion.blueprint.setupInstructions}
                    </p>
                  </div>
                )}
              </>
            )}
          </div>
        )}
      </ModalDialog>

      {/* Create Template Modal */}
      <ModalDialog
        open={createOpen}
        onClose={() => setCreateOpen(false)}
        title="Create Reusable Application Template"
        subtitle="Derive a sanitized blueprint from an existing application or author a custom blueprint."
        maxWidthClass="max-w-2xl"
        footer={
          <>
            <Button variant="outline" size="sm" onClick={() => setCreateOpen(false)}>
              Cancel
            </Button>
            {createMode === 'from_scratch' && (
              <Button
                variant="outline"
                size="sm"
                onClick={() => handleValidateBlueprintText(blueprintJsonText, 'create')}
              >
                Validate Blueprint
              </Button>
            )}
            <Button variant="primary" size="sm" loading={creating} onClick={handleCreateTemplate}>
              <FolderPlus className="w-3.5 h-3.5" aria-hidden="true" />
              Create Template
            </Button>
          </>
        }
      >
        <div className="space-y-4">
          <div className="flex gap-2">
            <Button
              variant={createMode === 'from_app' ? 'primary' : 'outline'}
              size="xs"
              onClick={() => setCreateMode('from_app')}
            >
              Derive from Existing Application
            </Button>
            <Button
              variant={createMode === 'from_scratch' ? 'primary' : 'outline'}
              size="xs"
              onClick={() => setCreateMode('from_scratch')}
            >
              Custom Blueprint JSON
            </Button>
          </div>

          <FeedbackBanner
            variant="info"
            title="Zero-secret template guarantee"
            message="Secret values, production D1/KV/R2 IDs, Cloudflare account IDs, and custom domains are never copied into templates. Secrets become empty declarations."
          />

          {createMode === 'from_app' && (
            <FormField
              label="Source Application"
              required
              hint="ClareOS strips all encrypted secrets and production resource UUIDs automatically."
            >
              <Select
                value={sourceProjectId}
                onChange={(e) => setSourceProjectId(e.target.value)}
                aria-label="Source Application"
              >
                {apps.length === 0 ? (
                  <option value="">No applications available yet</option>
                ) : (
                  apps.map((app) => (
                    <option key={app.id} value={app.id}>
                      {app.name} ({app.slug})
                    </option>
                  ))
                )}
              </Select>
            </FormField>
          )}

          <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
            <FormField label="Template Name" required={createMode === 'from_scratch'}>
              <Input
                value={newName}
                onChange={(e) => setNewName(e.target.value)}
                placeholder={createMode === 'from_app' ? 'Optional override name' : 'e.g. Internal Billing API'}
              />
            </FormField>
            <FormField label="Category">
              <Select
                value={newCategory}
                onChange={(e) => setNewCategory(e.target.value as TemplateCategory)}
                aria-label="Template Category"
              >
                {(Object.keys(CATEGORY_LABELS) as TemplateCategory[]).map((cat) => (
                  <option key={cat} value={cat}>
                    {CATEGORY_LABELS[cat]}
                  </option>
                ))}
              </Select>
            </FormField>
          </div>

          <FormField label="Description">
            <Input
              value={newDescription}
              onChange={(e) => setNewDescription(e.target.value)}
              placeholder="Explain what this template builds and when teams should use it."
            />
          </FormField>

          <FormField label="Initial Version Changelog">
            <Input
              value={newChangelog}
              onChange={(e) => setNewChangelog(e.target.value)}
              placeholder="Initial template release"
            />
          </FormField>

          {createMode === 'from_app' ? (
            <Switch
              checked={includeStarterFiles}
              onChange={setIncludeStarterFiles}
              label="Include sanitized starter source files"
              description="Skips .env, .dev.vars, and wrangler files (Wrangler config is generated from normalized bindings)."
            />
          ) : (
            <FormField label="Blueprint JSON" required>
              <Textarea
                rows={12}
                mono
                value={blueprintJsonText}
                onChange={(e) => setBlueprintJsonText(e.target.value)}
              />
            </FormField>
          )}

          {createValidation && (
            <FeedbackBanner
              variant={createValidation.valid ? 'success' : 'error'}
              title={createValidation.valid ? 'Blueprint Valid' : 'Validation Issues Detected'}
              message={
                createValidation.valid
                  ? 'No embedded secrets, hardcoded IDs, or naming conflicts found.'
                  : createValidation.errors.map((e) => e.message).join(' ')
              }
            />
          )}
        </div>
      </ModalDialog>

      {/* Publish New Immutable Version Modal */}
      <ModalDialog
        open={!!editVersionTarget}
        onClose={() => setEditVersionTarget(null)}
        title={`Publish New Version — ${editVersionTarget?.name || ''}`}
        subtitle={`Current latest version is v${editVersionTarget?.latestVersionNumber || 1}. Publishing creates v${(editVersionTarget?.latestVersionNumber || 1) + 1} without changing existing versions.`}
        maxWidthClass="max-w-2xl"
        footer={
          <>
            <Button variant="outline" size="sm" onClick={() => setEditVersionTarget(null)}>
              Cancel
            </Button>
            <Button
              variant="outline"
              size="sm"
              onClick={() => handleValidateBlueprintText(editBlueprintJson, 'edit')}
            >
              Validate Changes
            </Button>
            <Button variant="primary" size="sm" loading={publishingVersion} onClick={handlePublishNewVersion}>
              Publish Version v{(editVersionTarget?.latestVersionNumber || 1) + 1}
            </Button>
          </>
        }
      >
        <div className="space-y-4">
          <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
            <FormField label="Template Name" required>
              <Input value={editName} onChange={(e) => setEditName(e.target.value)} />
            </FormField>
            <FormField label="Compatibility Date (YYYY-MM-DD)">
              <Input
                mono
                value={editCompatDate}
                onChange={(e) => setEditCompatDate(e.target.value)}
              />
            </FormField>
          </div>
          <FormField label="Description">
            <Input value={editDescription} onChange={(e) => setEditDescription(e.target.value)} />
          </FormField>
          <FormField label="Version Changelog" required>
            <Input value={editChangelog} onChange={(e) => setEditChangelog(e.target.value)} />
          </FormField>
          <FormField label="Blueprint JSON">
            <Textarea
              rows={11}
              mono
              value={editBlueprintJson}
              onChange={(e) => setEditBlueprintJson(e.target.value)}
            />
          </FormField>

          {editValidation && (
            <FeedbackBanner
              variant={editValidation.valid ? 'success' : 'error'}
              title={editValidation.valid ? 'Validation Passed' : 'Validation Errors'}
              message={
                editValidation.valid
                  ? 'Ready to publish immutable template version.'
                  : editValidation.errors.map((e) => e.message).join(' ')
              }
            />
          )}
        </div>
      </ModalDialog>

      <ConfirmDialog
        open={!!confirmDeleteTarget}
        onClose={() => setConfirmDeleteTarget(null)}
        onConfirm={handleConfirmDelete}
        busy={!!busyActionId}
        variant="danger"
        title="Delete Organization Template"
        message={`Delete "${confirmDeleteTarget?.name || ''}" and all of its published versions?`}
        detail="Existing applications created from this template will continue running and keep their configuration."
        confirmLabel="Delete Template"
      />
    </div>
  );
}

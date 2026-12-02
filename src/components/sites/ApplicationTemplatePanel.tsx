import { useCallback, useEffect, useState } from 'react';
import {
  AlertTriangle,
  CheckCircle2,
  FolderPlus,
  GitCompare,
  Loader2,
  RefreshCw,
  ShieldCheck,
} from 'lucide-react';
import { apiFetch, formatRelativeTime } from '../../lib/api';
import type { ExperienceMode } from '../../lib/preferences';
import type {
  PermissionKey,
  Role,
  SiteAppSummary,
  TemplateCategory,
  TemplateDriftComparison,
  TemplateUpdateProposalRecord,
} from '../../types/api';
import { Button } from '../ui/Button';
import { Card } from '../ui/Card';
import { FeedbackBanner } from '../ui/FeedbackBanner';
import { FormField, Input, Select, Switch } from '../ui/FormControls';
import { ModalDialog } from '../ui/ModalDialog';
import { useToast } from '../ui/ToastProvider';

interface ApplicationTemplatePanelProps {
  app: SiteAppSummary;
  experienceMode: ExperienceMode;
  userRole: Role;
  userPermissions?: PermissionKey[];
  onRefreshApplication: () => Promise<void>;
}

export function ApplicationTemplatePanel({
  app,
  experienceMode,
  userRole,
  userPermissions,
  onRefreshApplication,
}: ApplicationTemplatePanelProps) {
  const toast = useToast();
  const [drift, setDrift] = useState<TemplateDriftComparison | null>(null);
  const [loadingDrift, setLoadingDrift] = useState(false);
  const [driftError, setDriftError] = useState<string | null>(null);

  const [proposal, setProposal] = useState<TemplateUpdateProposalRecord | null>(null);
  const [proposing, setProposing] = useState(false);
  const [applying, setApplying] = useState(false);
  const [resolutions, setResolutions] = useState<Record<string, 'keep_app' | 'accept_template'>>({});

  // Save as template modal
  const [saveOpen, setSaveOpen] = useState(false);
  const [tplName, setTplName] = useState(`${app.name} Template`);
  const [tplDesc, setTplDesc] = useState(app.description || '');
  const [tplCategory, setTplCategory] = useState<TemplateCategory>('api');
  const [includeFiles, setIncludeFiles] = useState(true);
  const [savingTpl, setSavingTpl] = useState(false);

  const canWrite = userPermissions ? userPermissions.includes('projects.write') : userRole !== 'viewer';

  const loadDrift = useCallback(async () => {
    if (!app.template) return;
    setLoadingDrift(true);
    setDriftError(null);
    try {
      const res = await apiFetch<{ drift: TemplateDriftComparison }>(
        `/api/sites-apps/${encodeURIComponent(app.id)}/template-drift`
      );
      setDrift(res.drift);
      setProposal(null);
      setResolutions({});
    } catch (err) {
      setDriftError(err instanceof Error ? err.message : 'Unable to compare application against template.');
    } finally {
      setLoadingDrift(false);
    }
  }, [app.id, app.template]);

  useEffect(() => {
    if (app.template) {
      loadDrift().catch(() => undefined);
    }
  }, [app.template, loadDrift]);

  const handleProposeUpdate = async () => {
    if (!app.template) return;
    setProposing(true);
    try {
      const res = await apiFetch<{ proposal: TemplateUpdateProposalRecord }>(
        `/api/sites-apps/${encodeURIComponent(app.id)}/template-updates/propose`,
        {
          method: 'POST',
          body: JSON.stringify({}),
        }
      );
      setProposal(res.proposal);
      toast.success('Update proposal prepared for review.');
    } catch (err) {
      toast.error(err instanceof Error ? err.message : 'Unable to prepare template update proposal.');
    } finally {
      setProposing(false);
    }
  };

  const handleApplyProposal = async () => {
    if (!proposal) return;
    setApplying(true);
    try {
      const res = await apiFetch<{
        appliedChanges: string[];
        preservedCustomizations: string[];
      }>(
        `/api/sites-apps/${encodeURIComponent(app.id)}/template-updates/${encodeURIComponent(proposal.id)}/apply`,
        {
          method: 'POST',
          body: JSON.stringify({
            confirm: true,
            confirmationDigest: proposal.confirmationDigest,
            resolutions,
          }),
        }
      );
      toast.success(
        `Applied ${res.appliedChanges.length} change(s); preserved ${res.preservedCustomizations.length} customization(s).`
      );
      setProposal(null);
      await onRefreshApplication();
      await loadDrift();
    } catch (err) {
      toast.error(err instanceof Error ? err.message : 'Unable to apply template update.');
    } finally {
      setApplying(false);
    }
  };

  const handleSaveAsTemplate = async () => {
    setSavingTpl(true);
    try {
      const res = await apiFetch<{
        template: { name: string };
        sanitizedSummary: { strippedSecretsCount: number; strippedResourceIdsCount: number };
      }>(`/api/sites-apps/${encodeURIComponent(app.id)}/create-template`, {
        method: 'POST',
        body: JSON.stringify({
          name: tplName.trim() || `${app.name} Template`,
          description: tplDesc.trim(),
          category: tplCategory,
          includeStarterFiles: includeFiles,
          saveAsTemplate: true,
        }),
      });
      toast.success(
        `Saved "${res.template.name}" (stripped ${res.sanitizedSummary.strippedSecretsCount} secret(s) and ${res.sanitizedSummary.strippedResourceIdsCount} resource ID(s)).`
      );
      setSaveOpen(false);
    } catch (err) {
      toast.error(err instanceof Error ? err.message : 'Failed to create template from application.');
    } finally {
      setSavingTpl(false);
    }
  };

  const unresolvedConflictCount = proposal
    ? proposal.conflicts.filter(
        (c) => resolutions[c.id] !== 'keep_app' && resolutions[c.id] !== 'accept_template'
      ).length
    : 0;

  return (
    <div className="space-y-4">
      <Card>
        <div className="p-4 sm:p-5 flex flex-col sm:flex-row sm:items-center justify-between gap-3">
          <div className="space-y-1">
            <h3 className="text-sm font-semibold text-zinc-950 dark:text-zinc-50">
              {app.template
                ? `Template Lineage: ${app.template.templateName || app.template.templateId}`
                : 'Standalone Application (No Linked Template)'}
            </h3>
            <p className="text-xs text-zinc-500 dark:text-zinc-400">
              {app.template
                ? `Created on v${app.template.templateVersionNumber ?? 1}${app.template.latestVersionNumber ? ` · Latest available v${app.template.latestVersionNumber}` : ''}${app.template.templateAppliedAt ? ` · Applied ${formatRelativeTime(app.template.templateAppliedAt)}` : ''}`
                : 'You can derive a sanitized, reusable template from this application at any time without copying secrets or resource IDs.'}
            </p>
          </div>
          <div className="flex flex-wrap items-center gap-2">
            {app.template && (
              <Button variant="outline" size="xs" loading={loadingDrift} onClick={() => loadDrift()}>
                <RefreshCw className="w-3.5 h-3.5" aria-hidden="true" />
                Compare Drift
              </Button>
            )}
            {canWrite && (
              <Button variant="outline" size="xs" onClick={() => setSaveOpen(true)}>
                <FolderPlus className="w-3.5 h-3.5" aria-hidden="true" />
                Save as Template
              </Button>
            )}
          </div>
        </div>
      </Card>

      {app.template && (
        <>
          {driftError && <FeedbackBanner variant="error" title="Drift comparison error" message={driftError} />}

          {loadingDrift && !drift ? (
            <Card>
              <div className="p-8 flex items-center justify-center gap-2 text-xs text-zinc-500">
                <Loader2 className="w-4 h-4 animate-spin text-orange-600" aria-hidden="true" />
                <span>Comparing application configuration with template...</span>
              </div>
            </Card>
          ) : drift ? (
            <div className="space-y-4">
              {app.template.updateAvailable && (
                <FeedbackBanner
                  variant="info"
                  title={`Template update available (v${drift.fromVersionNumber ?? 1} -> v${drift.targetVersionNumber})`}
                  message="Template updates are never applied automatically. Review the 3-way diff below and create an update proposal to apply safe changes."
                  action={
                    canWrite && !proposal ? (
                      <Button variant="primary" size="xs" loading={proposing} onClick={handleProposeUpdate}>
                        <GitCompare className="w-3.5 h-3.5" aria-hidden="true" />
                        Prepare Update Proposal
                      </Button>
                    ) : undefined
                  }
                />
              )}

              <FeedbackBanner
                variant="success"
                title="Secrets and live infrastructure IDs remain isolated"
                message={drift.preservedNotices.join(' ')}
              />

              <div className="grid grid-cols-2 sm:grid-cols-5 gap-2.5 text-xs">
                <div className="p-3 rounded-lg border border-zinc-200 dark:border-zinc-800">
                  <div className="text-zinc-500">Safe Adds</div>
                  <div className="text-base font-semibold tabular-nums">{drift.summary.safeAdditions}</div>
                </div>
                <div className="p-3 rounded-lg border border-zinc-200 dark:border-zinc-800">
                  <div className="text-zinc-500">Safe Updates</div>
                  <div className="text-base font-semibold tabular-nums">{drift.summary.safeUpdates}</div>
                </div>
                <div className="p-3 rounded-lg border border-zinc-200 dark:border-zinc-800">
                  <div className="text-zinc-500">App Customizations</div>
                  <div className="text-base font-semibold tabular-nums">{drift.summary.appCustomizations}</div>
                </div>
                <div className="p-3 rounded-lg border border-zinc-200 dark:border-zinc-800">
                  <div className="text-zinc-500">Conflicts</div>
                  <div className="text-base font-semibold tabular-nums text-amber-600">
                    {drift.summary.conflicts}
                  </div>
                </div>
                <div className="p-3 rounded-lg border border-zinc-200 dark:border-zinc-800">
                  <div className="text-zinc-500">Unchanged</div>
                  <div className="text-base font-semibold tabular-nums">{drift.summary.unchanged}</div>
                </div>
              </div>

              <Card>
                <div className="px-4 py-3 border-b border-zinc-200/80 dark:border-zinc-800 flex items-center justify-between">
                  <span className="text-xs font-semibold text-zinc-950 dark:text-zinc-50">
                    3-Way Configuration Comparison
                  </span>
                  {canWrite && !proposal && !drift.isUpToDate && (
                    <Button variant="primary" size="xs" loading={proposing} onClick={handleProposeUpdate}>
                      <GitCompare className="w-3.5 h-3.5" aria-hidden="true" />
                      Prepare Update Proposal
                    </Button>
                  )}
                </div>

                <div className="divide-y divide-zinc-200/80 dark:divide-zinc-800 text-xs">
                  {drift.items.map((item) => (
                    <div key={item.id} className="p-3.5 space-y-1.5">
                      <div className="flex flex-wrap items-center justify-between gap-2">
                        <div className="flex items-center gap-2 font-medium text-zinc-950 dark:text-zinc-50">
                          {item.classification === 'conflict' ? (
                            <AlertTriangle className="w-3.5 h-3.5 text-amber-600" aria-hidden="true" />
                          ) : item.classification === 'unchanged' ? (
                            <CheckCircle2 className="w-3.5 h-3.5 text-emerald-600" aria-hidden="true" />
                          ) : (
                            <ShieldCheck className="w-3.5 h-3.5 text-orange-600" aria-hidden="true" />
                          )}
                          <span>{item.label}</span>
                        </div>
                        <span className="text-[11px] font-medium uppercase tracking-wide text-zinc-500">
                          {item.classification.replace(/_/g, ' ')}
                        </span>
                      </div>

                      <p className="text-zinc-600 dark:text-zinc-400">{item.detail}</p>

                      {experienceMode === 'developer' && item.classification !== 'unchanged' && (
                        <div className="grid grid-cols-1 sm:grid-cols-2 gap-2 pt-1 font-mono text-[11px]">
                          <div className="p-2 rounded bg-zinc-50 dark:bg-zinc-950 border border-zinc-200/70 dark:border-zinc-800">
                            <div className="text-zinc-500">Current App:</div>
                            <div className="truncate">{JSON.stringify(item.currentAppValue)}</div>
                          </div>
                          <div className="p-2 rounded bg-zinc-50 dark:bg-zinc-950 border border-zinc-200/70 dark:border-zinc-800">
                            <div className="text-zinc-500">Target Template v{drift.targetVersionNumber}:</div>
                            <div className="truncate">{JSON.stringify(item.targetTemplateValue)}</div>
                          </div>
                        </div>
                      )}

                      {proposal && item.classification === 'conflict' && (
                        <div className="pt-2 flex flex-wrap items-center gap-4">
                          <label className="inline-flex items-center gap-1.5 cursor-pointer">
                            <input
                              type="radio"
                              name={`res-${item.id}`}
                              checked={resolutions[item.id] === 'keep_app'}
                              onChange={() =>
                                setResolutions((prev) => ({ ...prev, [item.id]: 'keep_app' }))
                              }
                            />
                            <span>Keep Application Value</span>
                          </label>
                          <label className="inline-flex items-center gap-1.5 cursor-pointer">
                            <input
                              type="radio"
                              name={`res-${item.id}`}
                              checked={resolutions[item.id] === 'accept_template'}
                              onChange={() =>
                                setResolutions((prev) => ({ ...prev, [item.id]: 'accept_template' }))
                              }
                            />
                            <span>Accept Template v{drift.targetVersionNumber} Value</span>
                          </label>
                        </div>
                      )}
                    </div>
                  ))}
                </div>

                {proposal && (
                  <div className="px-4 py-3 bg-zinc-50 dark:bg-zinc-950/60 border-t border-zinc-200/80 dark:border-zinc-800 flex flex-col sm:flex-row sm:items-center justify-between gap-3 text-xs">
                    <div>
                      <div className="font-semibold text-zinc-950 dark:text-zinc-50">
                        Update Proposal Ready (Digest {proposal.confirmationDigest.slice(0, 12)})
                      </div>
                      <div className="text-zinc-500">
                        {unresolvedConflictCount > 0
                          ? `Select Keep App or Accept Template for ${unresolvedConflictCount} remaining conflict(s).`
                          : 'Confirm below to apply non-conflicting updates and selected conflict resolutions.'}
                      </div>
                    </div>
                    <div className="flex items-center gap-2">
                      <Button variant="outline" size="xs" onClick={() => setProposal(null)}>
                        Cancel Proposal
                      </Button>
                      <Button
                        variant="primary"
                        size="xs"
                        loading={applying}
                        disabled={unresolvedConflictCount > 0}
                        onClick={handleApplyProposal}
                      >
                        Confirm &amp; Apply Update
                      </Button>
                    </div>
                  </div>
                )}
              </Card>
            </div>
          ) : null}
        </>
      )}

      {/* Save as Template Modal */}
      <ModalDialog
        open={saveOpen}
        onClose={() => setSaveOpen(false)}
        title={`Save "${app.name}" as Reusable Template`}
        subtitle="Automatically strips encrypted secrets, live resource UUIDs, account IDs, and custom domain mappings."
        footer={
          <>
            <Button variant="outline" size="sm" onClick={() => setSaveOpen(false)}>
              Cancel
            </Button>
            <Button variant="primary" size="sm" loading={savingTpl} onClick={handleSaveAsTemplate}>
              <FolderPlus className="w-3.5 h-3.5" aria-hidden="true" />
              Save Organization Template
            </Button>
          </>
        }
      >
        <div className="space-y-4">
          <FormField label="Template Name" required>
            <Input value={tplName} onChange={(e) => setTplName(e.target.value)} />
          </FormField>
          <FormField label="Description">
            <Input value={tplDesc} onChange={(e) => setTplDesc(e.target.value)} />
          </FormField>
          <FormField label="Category">
            <Select value={tplCategory} onChange={(e) => setTplCategory(e.target.value as TemplateCategory)}>
              <option value="api">API Service</option>
              <option value="full-stack">Full-Stack</option>
              <option value="async-workers">Async &amp; Queues</option>
              <option value="automation">Automation</option>
              <option value="gateway-proxy">Gateway / Proxy</option>
              <option value="custom">Custom</option>
            </Select>
          </FormField>
          <Switch
            checked={includeFiles}
            onChange={setIncludeFiles}
            label="Include starter Worker source files"
            description="Excludes .env, .dev.vars, and raw wrangler config files."
          />
        </div>
      </ModalDialog>
    </div>
  );
}

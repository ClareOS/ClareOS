import { useCallback, useEffect, useState } from 'react';
import {
  AlertTriangle,
  ArrowLeft,
  ArrowRight,
  CheckCircle2,
  Cloud,
  Database,
  GitBranch,
  KeyRound,
  Loader2,
  Rocket,
  ShieldCheck,
  Sparkles,
} from 'lucide-react';
import { apiFetch } from '../../lib/api';
import type { ExperienceMode } from '../../lib/preferences';
import type {
  ApplicationTemplateRecord,
  ApplicationTemplateVersionRecord,
  CloudflareAccount,
  PermissionKey,
  Role,
  TemplateApplicationPlan,
  TemplateResourceOverrideInput,
} from '../../types/api';
import { Button } from '../ui/Button';
import { FeedbackBanner } from '../ui/FeedbackBanner';
import { FormField, Input, Select, Switch } from '../ui/FormControls';
import { ModalDialog } from '../ui/ModalDialog';
import { useToast } from '../ui/ToastProvider';

interface TemplateApplyWizardModalProps {
  open: boolean;
  template: ApplicationTemplateRecord | null;
  initialVersionId?: string | null;
  accounts: CloudflareAccount[];
  experienceMode: ExperienceMode;
  userRole: Role;
  userPermissions?: PermissionKey[];
  onClose: () => void;
  onCreated: (projectId: string) => Promise<void> | void;
}

const WIZARD_STEPS = [
  '1. Template & Version',
  '2. App Parameters',
  '3. Secrets (Separate)',
  '4. Resources & Collisions',
  '5. Git Source',
  '6. Account & Wrangler',
  '7. Preflight Checks',
  '8. Provision & Deploy',
  '9. Final Review',
  '10. Result',
];

export function TemplateApplyWizardModal({
  open,
  template,
  initialVersionId,
  accounts,
  experienceMode,
  userRole,
  userPermissions,
  onClose,
  onCreated,
}: TemplateApplyWizardModalProps) {
  const toast = useToast();
  const [step, setStep] = useState(1);
  const [versions, setVersions] = useState<ApplicationTemplateVersionRecord[]>([]);
  const [selectedVersionId, setSelectedVersionId] = useState<string>('');
  const [loadingTemplate, setLoadingTemplate] = useState(false);

  const [appName, setAppName] = useState('');
  const [description, setDescription] = useState('');
  const [environmentName, setEnvironmentName] = useState('production');
  const [cloudflareAccountId, setCloudflareAccountId] = useState<string>('');
  const [parameters, setParameters] = useState<Record<string, string | boolean>>({});
  const [secrets, setSecrets] = useState<Record<string, string>>({});
  const [deferMissingSecrets, setDeferMissingSecrets] = useState(false);
  const [resourceOverrides, setResourceOverrides] = useState<Record<string, TemplateResourceOverrideInput>>({});

  const [gitRepoFullName, setGitRepoFullName] = useState('');
  const [gitBranch, setGitBranch] = useState('main');
  const [gitSubdir, setGitSubdir] = useState('');
  const [gitSyncNow, setGitSyncNow] = useState(false);

  const [provisionResources, setProvisionResources] = useState(false);
  const [deployNow, setDeployNow] = useState(false);

  const [plan, setPlan] = useState<TemplateApplicationPlan | null>(null);
  const [planning, setPlanning] = useState(false);
  const [applying, setApplying] = useState(false);
  const [creationResult, setCreationResult] = useState<{
    project: { id: string; name: string; slug: string; templateVersionNumber: number };
    provisioning: { attempted: boolean; status: string; createdCount?: number; existingLinkedCount?: number; error?: string };
    deployment: { attempted: boolean; status: string; batchId?: string; error?: string };
    warnings: string[];
  } | null>(null);

  const canSecrets = userPermissions ? userPermissions.includes('projects.secrets') : userRole === 'org_admin' || userRole === 'developer';
  const canProvision = userPermissions ? userPermissions.includes('resources.write') : userRole !== 'viewer';
  const canDeploy = userPermissions ? userPermissions.includes('workers.deploy') : userRole !== 'viewer';

  const activeVersion = versions.find((v) => v.id === selectedVersionId) || versions[0] || template?.latestVersion || null;
  const blueprint = activeVersion?.blueprint || null;

  useEffect(() => {
    if (!open || !template) return;
    setStep(1);
    setCreationResult(null);
    setSecrets({});
    setDeferMissingSecrets(false);
    setResourceOverrides({});
    setPlan(null);
    setCloudflareAccountId(accounts.find((a) => a.status === 'connected')?.id || accounts[0]?.id || '');

    setLoadingTemplate(true);
    apiFetch<{ template: ApplicationTemplateRecord; versions: ApplicationTemplateVersionRecord[] }>(
      `/api/templates/${encodeURIComponent(template.id)}`
    )
      .then((res) => {
        setVersions(res.versions);
        const ver =
          (initialVersionId ? res.versions.find((v) => v.id === initialVersionId) : null) ||
          res.versions[0];
        if (ver) {
          setSelectedVersionId(ver.id);
          setDescription(res.template.description);
          setEnvironmentName(ver.blueprint.deploymentSettings.defaultEnvironment || 'production');
          const defaultAppName =
            typeof ver.blueprint.parameters.find((p) => p.key === 'app_name')?.defaultValue === 'string'
              ? String(ver.blueprint.parameters.find((p) => p.key === 'app_name')?.defaultValue)
              : `${res.template.name} App`;
          setAppName(defaultAppName);
          const initParams: Record<string, string | boolean> = {};
          for (const p of ver.blueprint.parameters) {
            if (p.key !== 'app_name' && p.defaultValue !== undefined) {
              initParams[p.key] = p.defaultValue;
            }
          }
          setParameters(initParams);
          setGitRepoFullName(ver.blueprint.gitReference?.repoFullName || '');
          setGitBranch(ver.blueprint.gitReference?.branch || 'main');
          setGitSubdir(ver.blueprint.gitReference?.subdir || '');
        }
      })
      .catch((err) => {
        toast.error(err instanceof Error ? err.message : 'Unable to load template details.');
      })
      .finally(() => setLoadingTemplate(false));
  }, [open, template, initialVersionId, accounts, toast]);

  const refreshPlan = useCallback(async () => {
    if (!template || !appName.trim()) return;
    setPlanning(true);
    try {
      const res = await apiFetch<{ plan: TemplateApplicationPlan }>(
        `/api/templates/${encodeURIComponent(template.id)}/plan`,
        {
          method: 'POST',
          body: JSON.stringify({
            versionId: selectedVersionId || undefined,
            appName: appName.trim(),
            environmentName: environmentName.trim() || 'production',
            cloudflareAccountId: cloudflareAccountId || null,
            parameters,
            secrets,
            resourceOverrides,
            gitRepository: gitRepoFullName.trim()
              ? {
                  repoFullName: gitRepoFullName.trim(),
                  branch: gitBranch.trim() || 'main',
                  subdir: gitSubdir.trim() || undefined,
                  syncNow: gitSyncNow,
                }
              : null,
            deferMissingSecrets,
            deployNow,
          }),
        }
      );
      setPlan(res.plan);
    } catch (err) {
      toast.error(err instanceof Error ? err.message : 'Unable to evaluate template plan.');
    } finally {
      setPlanning(false);
    }
  }, [
    template,
    selectedVersionId,
    appName,
    environmentName,
    cloudflareAccountId,
    parameters,
    secrets,
    resourceOverrides,
    gitRepoFullName,
    gitBranch,
    gitSubdir,
    gitSyncNow,
    deferMissingSecrets,
    deployNow,
    toast,
  ]);

  useEffect(() => {
    if (open && step >= 4 && step <= 9) {
      refreshPlan().catch(() => undefined);
    }
  }, [open, step, refreshPlan]);

  const handleApplyCreate = async () => {
    if (!template) return;
    setApplying(true);
    try {
      const res = await apiFetch<{
        project: { id: string; name: string; slug: string; templateVersionNumber: number };
        provisioning: { attempted: boolean; status: string; createdCount?: number; existingLinkedCount?: number; error?: string };
        deployment: { attempted: boolean; status: string; batchId?: string; error?: string };
        warnings: string[];
      }>(`/api/templates/${encodeURIComponent(template.id)}/apply`, {
        method: 'POST',
        body: JSON.stringify({
          versionId: selectedVersionId || undefined,
          appName: appName.trim(),
          description: description.trim() || undefined,
          environmentName: environmentName.trim() || 'production',
          cloudflareAccountId: cloudflareAccountId || null,
          parameters,
          secrets: canSecrets ? secrets : undefined,
          resourceOverrides,
          gitRepository: gitRepoFullName.trim()
            ? {
                repoFullName: gitRepoFullName.trim(),
                branch: gitBranch.trim() || 'main',
                subdir: gitSubdir.trim() || undefined,
                syncNow: gitSyncNow,
              }
            : null,
          provisionResources: canProvision && Boolean(cloudflareAccountId) && provisionResources,
          deployNow: canDeploy && Boolean(cloudflareAccountId) && deployNow,
          deferMissingSecrets,
          idempotencyKey: `ui-${template.id}-${Date.now()}`,
        }),
      });
      setCreationResult(res);
      setStep(10);
      toast.success(`Application "${res.project.name}" created from template.`);
    } catch (err) {
      toast.error(err instanceof Error ? err.message : 'Failed to create application from template.');
    } finally {
      setApplying(false);
    }
  };

  if (!template) return null;

  return (
    <ModalDialog
      open={open}
      onClose={onClose}
      title={`Create Application from Template: ${template.name}`}
      subtitle={`${WIZARD_STEPS[step - 1]} — Guided blueprint creation`}
      maxWidthClass="max-w-4xl"
      preventClose={applying}
      footer={
        step === 10 && creationResult ? (
          <>
            <Button variant="outline" size="sm" onClick={onClose}>
              Close
            </Button>
            <Button
              variant="primary"
              size="sm"
              onClick={async () => {
                await onCreated(creationResult.project.id);
              }}
            >
              Open Application Workspace
            </Button>
          </>
        ) : (
          <div className="w-full flex items-center justify-between gap-2">
            <Button
              variant="outline"
              size="sm"
              disabled={step === 1 || applying}
              onClick={() => setStep((s) => Math.max(1, s - 1))}
            >
              <ArrowLeft className="w-3.5 h-3.5" aria-hidden="true" />
              Previous
            </Button>
            <div className="flex items-center gap-2">
              {step < 9 ? (
                <Button
                  variant="primary"
                  size="sm"
                  disabled={loadingTemplate || (step >= 2 && appName.trim().length < 2)}
                  onClick={() => setStep((s) => Math.min(9, s + 1))}
                >
                  Next Step
                  <ArrowRight className="w-3.5 h-3.5" aria-hidden="true" />
                </Button>
              ) : (
                <Button
                  variant="primary"
                  size="sm"
                  loading={applying}
                  disabled={!plan?.canApply}
                  onClick={handleApplyCreate}
                >
                  <Sparkles className="w-3.5 h-3.5" aria-hidden="true" />
                  Confirm &amp; Create Application
                </Button>
              )}
            </div>
          </div>
        )
      }
    >
      {loadingTemplate || !blueprint ? (
        <div className="py-12 flex items-center justify-center gap-2 text-xs text-zinc-500">
          <Loader2 className="w-4 h-4 animate-spin text-orange-600" aria-hidden="true" />
          <span>Loading template blueprint...</span>
        </div>
      ) : (
        <div className="space-y-4">
          {/* Compact step indicator */}
          <div className="flex items-center gap-1 overflow-x-auto pb-2 border-b border-zinc-200/80 dark:border-zinc-800">
            {WIZARD_STEPS.map((label, idx) => {
              const sNum = idx + 1;
              const active = step === sNum;
              const done = step > sNum;
              return (
                <button
                  key={label}
                  type="button"
                  disabled={step === 10 || sNum === 10}
                  onClick={() => sNum < 10 && setStep(sNum)}
                  className={`px-2 py-1 rounded text-[11px] font-medium whitespace-nowrap transition-colors ${
                    active
                      ? 'bg-orange-600 text-white'
                      : done
                        ? 'bg-emerald-500/10 text-emerald-700 dark:text-emerald-300'
                        : 'text-zinc-500 hover:bg-zinc-100 dark:hover:bg-zinc-800'
                  }`}
                >
                  {label}
                </button>
              );
            })}
          </div>

          {/* Step 1: Template & Version */}
          {step === 1 && (
            <div className="space-y-4 text-xs">
              <FeedbackBanner
                variant="info"
                title={template.name}
                message={template.description || 'Review blueprint compatibility and choose which published version to instantiate.'}
              />
              <FormField label="Template Version" required>
                <Select
                  value={selectedVersionId}
                  onChange={(e) => setSelectedVersionId(e.target.value)}
                  aria-label="Template Version"
                >
                  {versions.map((v) => (
                    <option key={v.id} value={v.id}>
                      v{v.versionNumber} — {v.changelog || 'Published version'}
                    </option>
                  ))}
                </Select>
              </FormField>

              <div className="grid grid-cols-1 sm:grid-cols-2 gap-3 p-3 rounded-lg border border-zinc-200 dark:border-zinc-800">
                <div>
                  <span className="text-zinc-500">Runtime Framework:</span>{' '}
                  <span className="font-medium">{blueprint.compatibility.framework}</span>
                </div>
                <div>
                  <span className="text-zinc-500">Compatibility Date:</span>{' '}
                  <span className="font-mono">{blueprint.runtime.compatibilityDate}</span>
                </div>
                <div>
                  <span className="text-zinc-500">Declared Resources:</span>{' '}
                  <span className="font-medium tabular-nums">{blueprint.resources.length}</span>
                </div>
                <div>
                  <span className="text-zinc-500">Preview Environments:</span>{' '}
                  <span className="font-medium">
                    {blueprint.compatibility.previewCompatible ? 'Compatible' : 'Manual setup'}
                  </span>
                </div>
              </div>

              {blueprint.setupInstructions && (
                <div className="p-3 rounded-lg border border-zinc-200 dark:border-zinc-800 bg-zinc-50/60 dark:bg-zinc-950/60">
                  <div className="font-semibold mb-1">Setup Instructions</div>
                  <p className="text-zinc-600 dark:text-zinc-300 whitespace-pre-wrap">{blueprint.setupInstructions}</p>
                </div>
              )}
            </div>
          )}

          {/* Step 2: Application Parameters */}
          {step === 2 && (
            <div className="space-y-4">
              <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                <FormField label="Application Name" required>
                  <Input
                    value={appName}
                    onChange={(e) => setAppName(e.target.value)}
                    placeholder="e.g. Customer Portal API"
                  />
                </FormField>
                <FormField label="Target Environment">
                  <Input
                    mono
                    value={environmentName}
                    onChange={(e) => setEnvironmentName(e.target.value)}
                    placeholder="production"
                  />
                </FormField>
              </div>
              <FormField label="Application Description">
                <Input value={description} onChange={(e) => setDescription(e.target.value)} />
              </FormField>

              {blueprint.parameters
                .filter((p) => p.key !== 'app_name')
                .map((param) => (
                  <FormField
                    key={param.key}
                    label={param.label}
                    required={param.required}
                    hint={param.description}
                  >
                    {param.type === 'select' && param.allowedValues ? (
                      <Select
                        value={String(parameters[param.key] ?? param.defaultValue ?? '')}
                        onChange={(e) =>
                          setParameters((prev) => ({ ...prev, [param.key]: e.target.value }))
                        }
                      >
                        {param.allowedValues.map((opt) => (
                          <option key={opt} value={opt}>
                            {opt}
                          </option>
                        ))}
                      </Select>
                    ) : param.type === 'boolean' ? (
                      <Switch
                        checked={Boolean(parameters[param.key] ?? param.defaultValue ?? false)}
                        onChange={(checked) =>
                          setParameters((prev) => ({ ...prev, [param.key]: checked }))
                        }
                        label={param.label}
                      />
                    ) : (
                      <Input
                        mono={param.type === 'resource_name' || param.type === 'command'}
                        value={String(parameters[param.key] ?? param.defaultValue ?? '')}
                        onChange={(e) =>
                          setParameters((prev) => ({ ...prev, [param.key]: e.target.value }))
                        }
                      />
                    )}
                  </FormField>
                ))}
            </div>
          )}

          {/* Step 3: Secrets Supplied Separately */}
          {step === 3 && (
            <div className="space-y-4">
              <FeedbackBanner
                variant="info"
                title="Secrets are never copied from templates"
                message="Enter secret values separately for this new application. Values are encrypted at rest with AES-256-GCM and never written to template records or logs."
              />

              {blueprint.secretDeclarations.length === 0 ? (
                <div className="p-4 rounded-lg border border-zinc-200 dark:border-zinc-800 text-xs text-zinc-600 dark:text-zinc-400">
                  This template does not declare any required secrets.
                </div>
              ) : (
                <>
                  {!canSecrets && (
                    <FeedbackBanner
                      variant="warning"
                      title="Secret creation permission limited"
                      message="Your current role or delegated level cannot write application secrets during creation. Enable 'Defer secret entry' below so an administrator can supply them later."
                    />
                  )}
                  {blueprint.secretDeclarations.map((sd) => (
                    <FormField
                      key={sd.name}
                      label={`${sd.name}${sd.required ? '' : ' (Optional)'}`}
                      required={sd.required && !deferMissingSecrets}
                      hint={sd.description}
                    >
                      <Input
                        type="password"
                        autoComplete="new-password"
                        disabled={!canSecrets}
                        value={secrets[sd.name] || ''}
                        onChange={(e) =>
                          setSecrets((prev) => ({ ...prev, [sd.name]: e.target.value }))
                        }
                        placeholder={sd.placeholderHint || `Enter value for ${sd.name}`}
                      />
                    </FormField>
                  ))}

                  <Switch
                    checked={deferMissingSecrets}
                    onChange={setDeferMissingSecrets}
                    label="Defer missing secrets until later"
                    description="Creates the application with unconfigured secret bindings; immediate deployment will remain blocked until secrets are set."
                  />
                </>
              )}
            </div>
          )}

          {/* Step 4: Resources & Collisions */}
          {step === 4 && (
            <div className="space-y-4 text-xs">
              <div className="flex items-center justify-between">
                <div className="font-semibold text-zinc-900 dark:text-zinc-100 flex items-center gap-1.5">
                  <Database className="w-4 h-4 text-orange-600" aria-hidden="true" />
                  <span>Resource Bindings &amp; Collision Detection</span>
                </div>
                <Button variant="outline" size="xs" loading={planning} onClick={() => refreshPlan()}>
                  Re-check Collisions
                </Button>
              </div>

              {!plan ? (
                <div className="py-6 text-center text-zinc-500">Evaluating resource bindings...</div>
              ) : plan.resources.length === 0 ? (
                <p className="text-zinc-500">No storage or queue resources required by this template.</p>
              ) : (
                <div className="space-y-3">
                  {plan.resources.map((res) => {
                    const ov = resourceOverrides[res.bindingName] || {
                      action: res.action === 'manual_action_required' ? 'create_new' : res.action,
                      desiredName: res.desiredName,
                      selectedResourceId: res.existingMatch?.id,
                      approvedUseExisting: res.approvedUseExisting,
                    };

                    return (
                      <div
                        key={res.bindingName}
                        className="p-3 rounded-lg border border-zinc-200 dark:border-zinc-800 space-y-2.5"
                      >
                        <div className="flex flex-wrap items-center justify-between gap-2">
                          <div>
                            <span className="font-mono font-semibold text-zinc-950 dark:text-zinc-50">
                              {res.bindingName}
                            </span>{' '}
                            <span className="text-zinc-500">({res.bindingType})</span>
                          </div>
                          {res.collisionDetected && (
                            <span className="inline-flex items-center gap-1 text-amber-700 dark:text-amber-300 font-medium">
                              <AlertTriangle className="w-3.5 h-3.5" aria-hidden="true" />
                              Collision detected
                            </span>
                          )}
                        </div>

                        <p className="text-zinc-600 dark:text-zinc-400">{res.detail}</p>

                        <div className="grid grid-cols-1 sm:grid-cols-2 gap-2">
                          <Select
                            compact
                            value={ov.action}
                            onChange={(e) => {
                              const nextAction = e.target.value as TemplateResourceOverrideInput['action'];
                              setResourceOverrides((prev) => ({
                                ...prev,
                                [res.bindingName]: {
                                  ...ov,
                                  action: nextAction,
                                  approvedUseExisting: nextAction === 'use_existing' ? Boolean(ov.approvedUseExisting) : false,
                                },
                              }));
                            }}
                          >
                            <option value="create_new">Create Isolated Resource</option>
                            {res.availableOptions.length > 0 && (
                              <option value="use_existing">Reuse Existing Resource (Requires Approval)</option>
                            )}
                            <option value="skip">Skip Binding</option>
                          </Select>

                          {ov.action === 'use_existing' ? (
                            <Select
                              compact
                              value={ov.selectedResourceId || res.availableOptions[0]?.id || ''}
                              onChange={(e) =>
                                setResourceOverrides((prev) => ({
                                  ...prev,
                                  [res.bindingName]: {
                                    ...ov,
                                    action: 'use_existing',
                                    selectedResourceId: e.target.value,
                                  },
                                }))
                              }
                            >
                              {res.availableOptions.map((opt) => (
                                <option key={opt.id} value={opt.id}>
                                  {opt.name} ({opt.id.slice(0, 10)})
                                </option>
                              ))}
                            </Select>
                          ) : (
                            <Input
                              compact
                              mono
                              value={ov.desiredName ?? res.desiredName}
                              onChange={(e) =>
                                setResourceOverrides((prev) => ({
                                  ...prev,
                                  [res.bindingName]: {
                                    ...ov,
                                    action: 'create_new',
                                    desiredName: e.target.value,
                                  },
                                }))
                              }
                            />
                          )}
                        </div>

                        {ov.action === 'use_existing' && (
                          <label className="flex items-start gap-2 pt-1 text-[11px] text-amber-800 dark:text-amber-300 cursor-pointer">
                            <input
                              type="checkbox"
                              checked={Boolean(ov.approvedUseExisting)}
                              onChange={(e) =>
                                setResourceOverrides((prev) => ({
                                  ...prev,
                                  [res.bindingName]: {
                                    ...ov,
                                    action: 'use_existing',
                                    selectedResourceId: ov.selectedResourceId || res.existingMatch?.id || res.availableOptions[0]?.id,
                                    approvedUseExisting: e.target.checked,
                                  },
                                }))
                              }
                              className="mt-0.5 rounded"
                            />
                            <span>
                              I explicitly approve reusing existing resource{' '}
                              <span className="font-mono">{res.existingMatch?.name || res.desiredName}</span> (existing resources are never deleted on failure).
                            </span>
                          </label>
                        )}
                      </div>
                    );
                  })}
                </div>
              )}
            </div>
          )}

          {/* Step 5: Git Source */}
          {step === 5 && (
            <div className="space-y-4">
              <div className="flex items-center gap-2 text-xs font-semibold text-zinc-900 dark:text-zinc-100">
                <GitBranch className="w-4 h-4 text-orange-600" aria-hidden="true" />
                <span>Git Repository Connection (Optional)</span>
              </div>
              <FormField
                label="GitHub Repository (owner/repo)"
                hint="Optional. Leave empty to start directly from the template starter Worker files."
              >
                <Input
                  mono
                  value={gitRepoFullName}
                  onChange={(e) => setGitRepoFullName(e.target.value)}
                  placeholder="acme-org/worker-service"
                />
              </FormField>
              <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                <FormField label="Branch">
                  <Input mono value={gitBranch} onChange={(e) => setGitBranch(e.target.value)} />
                </FormField>
                <FormField label="Subdirectory (optional)">
                  <Input mono value={gitSubdir} onChange={(e) => setGitSubdir(e.target.value)} placeholder="apps/worker" />
                </FormField>
              </div>
              {gitRepoFullName.trim() && (
                <Switch
                  checked={gitSyncNow}
                  onChange={setGitSyncNow}
                  label="Sync files from GitHub immediately after project creation"
                  description="Fetches repository files into the new project revision without copying webhook secrets."
                />
              )}
            </div>
          )}

          {/* Step 6: Account & Wrangler Preview */}
          {step === 6 && (
            <div className="space-y-4 text-xs">
              <FormField
                label="Target Cloudflare Account"
                hint="Select a connected Cloudflare account to inspect collisions, provision resources, or deploy."
              >
                <Select
                  value={cloudflareAccountId}
                  onChange={(e) => setCloudflareAccountId(e.target.value)}
                  aria-label="Target Cloudflare Account"
                >
                  <option value="">Configure locally first (no account linked yet)</option>
                  {accounts.map((acc) => (
                    <option key={acc.id} value={acc.id}>
                      {acc.accountName} ({acc.status})
                    </option>
                  ))}
                </Select>
              </FormField>

              {plan && (
                <div className="space-y-2">
                  <div className="font-semibold text-zinc-900 dark:text-zinc-100 flex items-center justify-between">
                    <span>
                      {experienceMode === 'developer'
                        ? `Rendered Wrangler Configuration (${plan.renderedWranglerFormat})`
                        : 'Generated Application Configuration Preview'}
                    </span>
                    <span className="font-mono text-zinc-500">script: {plan.targetSlug}</span>
                  </div>
                  <pre className="p-3 rounded-lg border border-zinc-200 dark:border-zinc-800 bg-zinc-950 text-zinc-100 font-mono text-[11px] overflow-x-auto max-h-64">
                    {plan.renderedWranglerText}
                  </pre>
                </div>
              )}
            </div>
          )}

          {/* Step 7: Preflight & Validation */}
          {step === 7 && (
            <div className="space-y-3 text-xs">
              <div className="flex items-center justify-between">
                <div className="font-semibold flex items-center gap-1.5">
                  <ShieldCheck className="w-4 h-4 text-emerald-600" aria-hidden="true" />
                  <span>Preflight &amp; Parameter Validation</span>
                </div>
                <Button variant="outline" size="xs" loading={planning} onClick={() => refreshPlan()}>
                  Re-validate
                </Button>
              </div>

              {plan ? (
                <>
                  {plan.blockers.length > 0 ? (
                    <FeedbackBanner
                      variant="error"
                      title="Creation blocked until resolved"
                      message={plan.blockers.join(' ')}
                    />
                  ) : (
                    <FeedbackBanner
                      variant="success"
                      title="Preflight passed"
                      message="All parameters, secret declarations, and resource bindings are ready."
                    />
                  )}
                  {plan.warnings.length > 0 && (
                    <FeedbackBanner
                      variant="warning"
                      title="Review warnings"
                      message={plan.warnings.join(' ')}
                    />
                  )}

                  <div className="rounded-lg border border-zinc-200 dark:border-zinc-800 divide-y divide-zinc-200/70 dark:divide-zinc-800">
                    {plan.secretsStatus.map((s) => (
                      <div key={s.name} className="px-3 py-2 flex items-center justify-between">
                        <span className="font-mono flex items-center gap-1.5">
                          <KeyRound className="w-3.5 h-3.5 text-zinc-400" aria-hidden="true" />
                          {s.name}
                        </span>
                        <span
                          className={
                            s.status === 'provided'
                              ? 'text-emerald-600 font-medium'
                              : s.status === 'missing_required'
                                ? 'text-rose-600 font-medium'
                                : 'text-zinc-500'
                          }
                        >
                          {s.status === 'provided'
                            ? 'Provided (will encrypt)'
                            : s.status === 'missing_required'
                              ? 'Missing required secret'
                              : 'Optional (unprovided)'}
                        </span>
                      </div>
                    ))}
                  </div>
                </>
              ) : (
                <p className="text-zinc-500">Running validation...</p>
              )}
            </div>
          )}

          {/* Step 8: Provisioning & Deployment Actions */}
          {step === 8 && (
            <div className="space-y-4">
              <div className="text-xs font-semibold flex items-center gap-1.5">
                <Cloud className="w-4 h-4 text-orange-600" aria-hidden="true" />
                <span>Provisioning &amp; Initial Deployment Options</span>
              </div>

              {!cloudflareAccountId ? (
                <FeedbackBanner
                  variant="info"
                  title="Local blueprint project only"
                  message="No Cloudflare account is selected, so ClareOS will create the project, files, and initial revision locally without remote provisioning or deployment."
                />
              ) : (
                <div className="space-y-4">
                  <Switch
                    checked={provisionResources}
                    disabled={!canProvision}
                    onChange={setProvisionResources}
                    label="Provision missing Cloudflare resources now (D1, KV, R2, Queues)"
                    description="Records every created resource in ClareOS inventory. If any step fails, already created resources remain tracked for safe idempotent retry."
                  />
                  <Switch
                    checked={deployNow}
                    disabled={!canDeploy}
                    onChange={setDeployNow}
                    label="Dispatch initial Worker deployment after creation"
                    description="Runs deployment preflight and queues an isolated Worker deployment without touching existing production apps."
                  />
                </div>
              )}
            </div>
          )}

          {/* Step 9: Final Review */}
          {step === 9 && plan && (
            <div className="space-y-3 text-xs">
              <div className="font-semibold text-zinc-900 dark:text-zinc-100 flex items-center gap-1.5">
                <Rocket className="w-4 h-4 text-orange-600" aria-hidden="true" />
                <span>Final Creation Review</span>
              </div>

              {plan.blockers.length > 0 && (
                <FeedbackBanner variant="error" title="Resolve blockers before creating" message={plan.blockers.join(' ')} />
              )}

              <div className="rounded-lg border border-zinc-200 dark:border-zinc-800 divide-y divide-zinc-200/70 dark:divide-zinc-800">
                <div className="px-3 py-2 flex justify-between">
                  <span className="text-zinc-500">Application Name &amp; Slug</span>
                  <span className="font-medium">
                    {plan.appName} (<span className="font-mono">{plan.targetSlug}</span>)
                  </span>
                </div>
                <div className="px-3 py-2 flex justify-between">
                  <span className="text-zinc-500">Source Template</span>
                  <span className="font-medium">
                    {plan.template.name} v{plan.template.versionNumber}
                  </span>
                </div>
                <div className="px-3 py-2 flex justify-between">
                  <span className="text-zinc-500">Target Account &amp; Environment</span>
                  <span className="font-medium">
                    {accounts.find((a) => a.id === cloudflareAccountId)?.accountName || 'Local only'} ·{' '}
                    {plan.environmentName}
                  </span>
                </div>
                <div className="px-3 py-2 flex justify-between">
                  <span className="text-zinc-500">Resources</span>
                  <span className="font-medium tabular-nums">
                    {plan.resources.filter((r) => r.action === 'create_new').length} new,{' '}
                    {plan.resources.filter((r) => r.action === 'use_existing').length} reused
                  </span>
                </div>
                <div className="px-3 py-2 flex justify-between">
                  <span className="text-zinc-500">Secrets Provided</span>
                  <span className="font-medium tabular-nums">
                    {plan.secretsStatus.filter((s) => s.provided).length} / {plan.secretsStatus.length} (never echoed)
                  </span>
                </div>
                <div className="px-3 py-2 flex justify-between">
                  <span className="text-zinc-500">Starter Files</span>
                  <span className="font-medium tabular-nums">{plan.starterFilesSummary.length} file(s)</span>
                </div>
              </div>
            </div>
          )}

          {/* Step 10: Result */}
          {step === 10 && creationResult && (
            <div className="space-y-4 text-xs">
              <div className="flex items-center gap-2 text-emerald-700 dark:text-emerald-300 font-semibold text-sm">
                <CheckCircle2 className="w-5 h-5" aria-hidden="true" />
                <span>Application "{creationResult.project.name}" Created</span>
              </div>

              <div className="rounded-lg border border-zinc-200 dark:border-zinc-800 divide-y divide-zinc-200/70 dark:divide-zinc-800">
                <div className="px-3 py-2 flex justify-between">
                  <span className="text-zinc-500">Project Slug</span>
                  <span className="font-mono">{creationResult.project.slug}</span>
                </div>
                <div className="px-3 py-2 flex justify-between">
                  <span className="text-zinc-500">Template Version</span>
                  <span className="font-mono">v{creationResult.project.templateVersionNumber}</span>
                </div>
                <div className="px-3 py-2 flex justify-between">
                  <span className="text-zinc-500">Resource Provisioning</span>
                  <span className="font-medium">{creationResult.provisioning.status}</span>
                </div>
                <div className="px-3 py-2 flex justify-between">
                  <span className="text-zinc-500">Deployment Dispatch</span>
                  <span className="font-medium">{creationResult.deployment.status}</span>
                </div>
              </div>

              {creationResult.warnings.length > 0 && (
                <FeedbackBanner
                  variant="warning"
                  title="Action notes"
                  message={creationResult.warnings.join(' ')}
                />
              )}
            </div>
          )}
        </div>
      )}
    </ModalDialog>
  );
}

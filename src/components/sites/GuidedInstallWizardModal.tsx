import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import {
  Activity,
  AlertTriangle,
  ArrowLeft,
  ArrowRight,
  CheckCircle2,
  Cloud,
  Database,
  ExternalLink,
  Eye,
  EyeOff,
  GitCommit,
  Hammer,
  KeyRound,
  Layers,
  Loader2,
  RefreshCw,
  Rocket,
  ShieldAlert,
  ShieldCheck,
  XCircle,
} from 'lucide-react';
import { apiFetch, formatDateTime } from '../../lib/api';
import type { ExperienceMode } from '../../lib/preferences';
import type { NavTab } from '../layout/navigation';
import type {
  ApplicationInstallationRecord,
  ApplicationTemplateRecord,
  ApplicationTemplateVersionRecord,
  CloudflareAccount,
  InstallationDetailResponse,
  InstallationLifecycleStatus,
  PermissionKey,
  Role,
  TemplateInstallabilitySummary,
  TemplateResourceOverrideInput,
  WorkerProject,
} from '../../types/api';
import { Button } from '../ui/Button';
import { FeedbackBanner } from '../ui/FeedbackBanner';
import { FormField, Input, Select, Switch } from '../ui/FormControls';
import { ModalDialog } from '../ui/ModalDialog';
import { useToast } from '../ui/ToastProvider';

interface GuidedInstallWizardModalProps {
  open: boolean;
  template?: ApplicationTemplateRecord | null;
  initialVersionId?: string | null;
  initialInstallationId?: string | null;
  accounts: CloudflareAccount[];
  projects: WorkerProject[];
  experienceMode: ExperienceMode;
  userRole: Role;
  userPermissions?: PermissionKey[];
  onClose: () => void;
  onCompleted: (projectId: string) => Promise<void> | void;
  onOpenProjectSection?: (projectId: string, section: 'code' | 'wrangler' | 'bindings' | 'builds' | 'settings') => void;
  onOpenDeploymentsForProject?: (projectId: string) => void;
  onNavigateTab?: (tab: NavTab) => void;
}

const STEP_LABELS = [
  '1. Overview',
  '2. Account & Project',
  '3. Resources',
  '4. Vars & Secrets',
  '5. Build & Deploy',
  '6. Review',
  '7. Execute',
  '8. Verify & Finish',
];

const ACTIVE_EXECUTION_STATES: InstallationLifecycleStatus[] = [
  'provisioning',
  'building',
  'deploying',
  'verifying',
];

function statusLabel(status: InstallationLifecycleStatus): string {
  switch (status) {
    case 'draft':
      return 'Draft';
    case 'configuring':
      return 'Configuring';
    case 'validation_pending':
      return 'Validation Pending';
    case 'ready_for_review':
      return 'Ready for Review';
    case 'awaiting_confirmation':
      return 'Awaiting Confirmation';
    case 'provisioning':
      return 'Provisioning Resources';
    case 'building':
      return 'Preparing Build';
    case 'deploying':
      return 'Deploying Worker';
    case 'verifying':
      return 'Verifying Health';
    case 'installed':
      return 'Installed & Verified';
    case 'partially_installed':
      return 'Partially Installed';
    case 'failed':
      return 'Failed';
    case 'cancelled':
      return 'Cancelled';
  }
}

export function GuidedInstallWizardModal({
  open,
  template = null,
  initialVersionId = null,
  initialInstallationId = null,
  accounts,
  projects,
  experienceMode,
  userRole,
  userPermissions,
  onClose,
  onCompleted,
  onOpenProjectSection,
  onOpenDeploymentsForProject,
  onNavigateTab,
}: GuidedInstallWizardModalProps) {
  const toast = useToast();
  const [step, setStep] = useState(1);
  const [loading, setLoading] = useState(false);
  const [saving, setSaving] = useState(false);
  const [executing, setExecuting] = useState(false);
  const [verifying, setVerifying] = useState(false);
  const [cancelling, setCancelling] = useState(false);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);

  const [detail, setDetail] = useState<InstallationDetailResponse | null>(null);
  const [templateDetail, setTemplateDetail] = useState<{
    template: ApplicationTemplateRecord;
    versions: ApplicationTemplateVersionRecord[];
  } | null>(null);

  // Editable form state synced from server installation record
  const [selectedVersionId, setSelectedVersionId] = useState<string>('');
  const [appName, setAppName] = useState('');
  const [appDescription, setAppDescription] = useState('');
  const [projectMode, setProjectMode] = useState<'create_new' | 'existing'>('create_new');
  const [selectedProjectId, setSelectedProjectId] = useState<string>('');
  const [cloudflareAccountId, setCloudflareAccountId] = useState<string>('');
  const [environmentName, setEnvironmentName] = useState('production');
  const [targetScriptName, setTargetScriptName] = useState('');

  const [resourceOverrides, setResourceOverrides] = useState<Record<string, TemplateResourceOverrideInput>>({});
  const [provisionResources, setProvisionResources] = useState(true);

  const [parameters, setParameters] = useState<Record<string, string | boolean>>({});
  const [envVars, setEnvVars] = useState<Record<string, string>>({});
  const [gitRepoFullName, setGitRepoFullName] = useState('');
  const [gitBranch, setGitBranch] = useState('main');
  const [gitSubdir, setGitSubdir] = useState('');
  const [gitSyncNow, setGitSyncNow] = useState(false);

  // Masked secret inputs kept strictly in ephemeral React state and cleared after server staging
  const [secretInputs, setSecretInputs] = useState<Record<string, string>>({});
  const [revealSecrets, setRevealSecrets] = useState<Record<string, boolean>>({});
  const [clearSecretNames, setClearSecretNames] = useState<string[]>([]);
  const [deferMissingSecrets, setDeferMissingSecrets] = useState(false);

  const [deployNow, setDeployNow] = useState(true);
  const [skipHealthCheck, setSkipHealthCheck] = useState(false);

  const [confirmChecked, setConfirmChecked] = useState(false);
  const [executeIdempotencyKey, setExecuteIdempotencyKey] = useState('');
  const [retryIdempotencyKey, setRetryIdempotencyKey] = useState('');
  const [verifyUrlOverride, setVerifyUrlOverride] = useState('');

  const pollTimerRef = useRef<number | null>(null);

  const canSecrets = userPermissions
    ? userPermissions.includes('projects.secrets')
    : userRole === 'org_admin' || userRole === 'developer' || userRole === 'super_admin';
  const canProvision = userPermissions
    ? userPermissions.includes('resources.write')
    : userRole !== 'viewer' && userRole !== 'operator';
  const canDeploy = userPermissions ? userPermissions.includes('workers.deploy') : userRole !== 'viewer';
  const canVerify = userPermissions ? userPermissions.includes('monitoring.write') : userRole !== 'viewer';

  const hydrateFromDetail = useCallback(
    (res: InstallationDetailResponse, forceStep?: number) => {
      const inst = res.installation;
      setDetail(res);
      setAppName(inst.appName);
      setAppDescription(inst.appDescription);
      setProjectMode(inst.projectMode);
      setSelectedProjectId(inst.projectId || projects[0]?.id || '');
      setCloudflareAccountId(
        inst.cloudflareAccountId || accounts.find((a) => a.status === 'connected')?.id || accounts[0]?.id || ''
      );
      setEnvironmentName(inst.environmentName || 'production');
      setTargetScriptName(inst.targetScriptName || '');
      setResourceOverrides(inst.config.resourceOverrides || {});
      setProvisionResources(inst.config.provisionResources !== false);
      setParameters(inst.config.parameters || {});
      setEnvVars(inst.config.envVars || {});
      setGitRepoFullName(inst.config.gitRepository?.repoFullName || '');
      setGitBranch(inst.config.gitRepository?.branch || 'main');
      setGitSubdir(inst.config.gitRepository?.subdir || '');
      setGitSyncNow(Boolean(inst.config.gitRepository?.syncNow));
      setDeferMissingSecrets(Boolean(inst.config.deferMissingSecrets));
      setDeployNow(inst.config.deployNow !== false);
      setSkipHealthCheck(Boolean(inst.config.skipHealthCheck));

      const targetStep =
        forceStep ??
        (inst.lifecycleStatus === 'installed' ||
        inst.lifecycleStatus === 'partially_installed' ||
        inst.lifecycleStatus === 'failed' ||
        inst.lifecycleStatus === 'cancelled'
          ? 8
          : ACTIVE_EXECUTION_STATES.includes(inst.lifecycleStatus)
            ? 7
            : Math.max(1, Math.min(8, inst.currentStep || 1)));
      setStep(targetStep);
    },
    [accounts, projects]
  );

  // Initial load for new installation or resuming existing installation
  useEffect(() => {
    if (!open) {
      if (pollTimerRef.current) {
        window.clearTimeout(pollTimerRef.current);
        pollTimerRef.current = null;
      }
      return;
    }

    setErrorMsg(null);
    setSecretInputs({});
    setRevealSecrets({});
    setClearSecretNames([]);
    setConfirmChecked(false);
    setVerifyUrlOverride('');
    setExecuteIdempotencyKey(`inst-${Date.now()}-${Math.random().toString(36).slice(2, 8)}`);
    setRetryIdempotencyKey(`retry-${Date.now()}-${Math.random().toString(36).slice(2, 7)}`);

    const boot = async () => {
      setLoading(true);
      try {
        if (initialInstallationId) {
          const res = await apiFetch<InstallationDetailResponse>(
            `/api/installations/${encodeURIComponent(initialInstallationId)}`
          );
          hydrateFromDetail(res);
          if (res.installation.templateId) {
            const tplRes = await apiFetch<{
              template: ApplicationTemplateRecord;
              versions: ApplicationTemplateVersionRecord[];
            }>(`/api/templates/${encodeURIComponent(res.installation.templateId)}`).catch(() => null);
            if (tplRes) {
              setTemplateDetail(tplRes);
              setSelectedVersionId(res.installation.templateVersionId || tplRes.template.latestVersionId || '');
            }
          }
        } else if (template) {
          setDetail(null);
          setStep(1);
          const tplRes = await apiFetch<{
            template: ApplicationTemplateRecord;
            versions: ApplicationTemplateVersionRecord[];
          }>(`/api/templates/${encodeURIComponent(template.id)}`);
          setTemplateDetail(tplRes);
          const chosenVerId =
            initialVersionId || tplRes.template.latestVersionId || tplRes.versions[0]?.id || '';
          setSelectedVersionId(chosenVerId);
          setAppName(`${tplRes.template.name} App`);
          setAppDescription(tplRes.template.description || '');
          setCloudflareAccountId(accounts.find((a) => a.status === 'connected')?.id || accounts[0]?.id || '');
          setProjectMode('create_new');
          setSelectedProjectId(projects[0]?.id || '');
          const chosenVer = tplRes.versions.find((v) => v.id === chosenVerId) || tplRes.versions[0];
          const initEnv: Record<string, string> = {};
          const initParams: Record<string, string | boolean> = {};
          if (chosenVer) {
            setEnvironmentName(chosenVer.blueprint.deploymentSettings.defaultEnvironment || 'production');
            for (const p of chosenVer.blueprint.parameters || []) {
              if (p.defaultValue !== undefined) initParams[p.key] = p.defaultValue;
            }
            for (const v of chosenVer.blueprint.envVars || []) {
              initEnv[v.name] = v.defaultValue || '';
            }
            if (chosenVer.blueprint.gitReference) {
              setGitRepoFullName(chosenVer.blueprint.gitReference.repoFullName || '');
              setGitBranch(chosenVer.blueprint.gitReference.branch || 'main');
              setGitSubdir(chosenVer.blueprint.gitReference.subdir || '');
            }
          }
          setEnvVars(initEnv);
          setParameters(initParams);
          setProvisionResources(canProvision);
          setDeployNow(canDeploy);
          setSkipHealthCheck(false);
          setDeferMissingSecrets(false);
        }
      } catch (err) {
        setErrorMsg(err instanceof Error ? err.message : 'Unable to load installation session.');
      } finally {
        setLoading(false);
      }
    };

    boot().catch(() => undefined);
  }, [open, initialInstallationId, template, initialVersionId, accounts, projects, canProvision, canDeploy, hydrateFromDetail]);

  // Poll live status while provisioning / building / deploying / verifying
  useEffect(() => {
    if (!open || !detail) return;
    const status = detail.installation.lifecycleStatus;
    if (!ACTIVE_EXECUTION_STATES.includes(status)) return;

    pollTimerRef.current = window.setTimeout(async () => {
      try {
        const refreshed = await apiFetch<InstallationDetailResponse>(
          `/api/installations/${encodeURIComponent(detail.installation.id)}`
        );
        hydrateFromDetail(refreshed);
      } catch {
        // Keep current view cleanly; user can manually refresh
      }
    }, 1500);

    return () => {
      if (pollTimerRef.current) {
        window.clearTimeout(pollTimerRef.current);
        pollTimerRef.current = null;
      }
    };
  }, [open, detail, hydrateFromDetail]);

  const activeTemplate = templateDetail?.template || template || null;
  const activeVersion = useMemo(() => {
    if (!templateDetail) return activeTemplate?.latestVersion || null;
    const versions = Array.isArray(templateDetail.versions) ? templateDetail.versions : [];
    return (
      versions.find((v) => v.id === selectedVersionId) ||
      versions[0] ||
      templateDetail.template?.latestVersion ||
      null
    );
  }, [templateDetail, activeTemplate, selectedVersionId]);

  const installability: TemplateInstallabilitySummary | undefined = activeTemplate?.installability;
  const inst: ApplicationInstallationRecord | null = detail?.installation || null;
  const blueprint = activeVersion?.blueprint || null;

  const isLockedPostInstall = Boolean(inst && inst.lifecycleStatus === 'installed');
  const isCancelled = Boolean(inst && inst.lifecycleStatus === 'cancelled');

  const handleBeginOrSaveStep = async (nextStep: number) => {
    setErrorMsg(null);
    setSaving(true);
    try {
      if (!inst) {
        if (!activeTemplate) {
          throw new Error('No template selected for installation.');
        }
        const created = await apiFetch<InstallationDetailResponse>('/api/installations', {
          method: 'POST',
          body: JSON.stringify({
            templateId: activeTemplate.id,
            versionId: selectedVersionId || activeVersion?.id || null,
            projectMode,
            projectId: projectMode === 'existing' ? selectedProjectId || null : null,
            cloudflareAccountId: cloudflareAccountId || null,
            environmentName,
            appName,
            appDescription,
          }),
        });
        setDetail(created);
        const updated = await apiFetch<InstallationDetailResponse>(
          `/api/installations/${encodeURIComponent(created.installation.id)}/config`,
          {
            method: 'PATCH',
            body: JSON.stringify({
              currentStep: nextStep,
              cloudflareAccountId: cloudflareAccountId || null,
              appName,
              appDescription,
              environmentName,
            }),
          }
        );
        hydrateFromDetail(updated, nextStep);
        return;
      }

      if (isLockedPostInstall || isCancelled || ACTIVE_EXECUTION_STATES.includes(inst.lifecycleStatus)) {
        setStep(nextStep);
        return;
      }

      const trimmedSecrets: Record<string, string> = {};
      for (const [k, v] of Object.entries(secretInputs)) {
        if (v.trim()) trimmedSecrets[k] = v.trim();
      }

      const payload: Record<string, unknown> = {
        currentStep: nextStep,
        appName,
        appDescription,
        projectMode,
        projectId: projectMode === 'existing' ? selectedProjectId || null : inst.projectId,
        cloudflareAccountId: cloudflareAccountId || null,
        environmentName,
        targetScriptName: targetScriptName.trim() || null,
        parameters,
        envVars,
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
        provisionResources,
        deployNow,
        skipHealthCheck,
      };
      if (canSecrets && Object.keys(trimmedSecrets).length > 0) {
        payload.secrets = trimmedSecrets;
      }
      if (canSecrets && clearSecretNames.length > 0) {
        payload.clearSecrets = clearSecretNames;
      }

      const updated = await apiFetch<InstallationDetailResponse>(
        `/api/installations/${encodeURIComponent(inst.id)}/config`,
        {
          method: 'PATCH',
          body: JSON.stringify(payload),
        }
      );

      // Clear plaintext secrets from browser component memory right after server-side encryption succeeds
      if (Object.keys(trimmedSecrets).length > 0 || clearSecretNames.length > 0) {
        setSecretInputs({});
        setRevealSecrets({});
        setClearSecretNames([]);
      }

      if (nextStep === 6) {
        const reviewed = await apiFetch<InstallationDetailResponse>(
          `/api/installations/${encodeURIComponent(inst.id)}/review`,
          { method: 'POST', body: JSON.stringify({}) }
        );
        setConfirmChecked(false);
        setExecuteIdempotencyKey(`inst-${Date.now()}-${Math.random().toString(36).slice(2, 8)}`);
        hydrateFromDetail(reviewed, 6);
      } else {
        hydrateFromDetail(updated, nextStep);
      }
    } catch (err) {
      const msg = err instanceof Error ? err.message : 'Unable to save configuration step.';
      setErrorMsg(msg);
      toast.error(msg);
    } finally {
      setSaving(false);
    }
  };

  const handleExecuteInstallation = async () => {
    if (!inst) return;
    const digest = inst.reviewSummary?.confirmationDigest || inst.confirmationDigest;
    if (!digest) {
      toast.error('Confirmation digest missing. Refresh the review step first.');
      return;
    }
    setErrorMsg(null);
    setExecuting(true);
    setStep(7);
    try {
      const res = await apiFetch<{ idempotentReplay: boolean; detail: InstallationDetailResponse }>(
        `/api/installations/${encodeURIComponent(inst.id)}/execute`,
        {
          method: 'POST',
          body: JSON.stringify({
            confirm: true,
            confirmationDigest: digest,
            idempotencyKey: executeIdempotencyKey,
          }),
        }
      );
      hydrateFromDetail(res.detail);
      if (res.detail.installation.lifecycleStatus === 'installed') {
        toast.success(`${res.detail.installation.appName} installed and verified.`);
      } else if (res.detail.installation.lifecycleStatus === 'partially_installed') {
        toast.info('Installation completed partially — review the outcome below.');
      }
    } catch (err) {
      // Reconcile server state in case the HTTP response was lost while execution succeeded or queued
      try {
        const reconciled = await apiFetch<InstallationDetailResponse>(
          `/api/installations/${encodeURIComponent(inst.id)}`
        );
        hydrateFromDetail(reconciled);
        if (
          ACTIVE_EXECUTION_STATES.includes(reconciled.installation.lifecycleStatus) ||
          ['installed', 'partially_installed', 'failed', 'cancelled'].includes(
            reconciled.installation.lifecycleStatus
          )
        ) {
          toast.info('Synchronized latest installation status from server.');
          return;
        }
      } catch {
        // Ignore secondary fetch error and surface original error below
      }
      const msg = err instanceof Error ? err.message : 'Installation execution failed.';
      setErrorMsg(msg);
      toast.error(msg);
      setStep(6);
    } finally {
      setExecuting(false);
    }
  };

  const handleRunVerify = async () => {
    if (!inst) return;
    setVerifying(true);
    setErrorMsg(null);
    try {
      const res = await apiFetch<InstallationDetailResponse>(
        `/api/installations/${encodeURIComponent(inst.id)}/verify`,
        {
          method: 'POST',
          body: JSON.stringify(verifyUrlOverride.trim() ? { targetUrl: verifyUrlOverride.trim() } : {}),
        }
      );
      hydrateFromDetail(res, 8);
      if (res.installation.lifecycleStatus === 'installed') {
        toast.success('Live endpoint verified cleanly.');
      } else {
        toast.info('Verification did not pass yet.');
      }
    } catch (err) {
      const msg = err instanceof Error ? err.message : 'Verification request failed.';
      setErrorMsg(msg);
      toast.error(msg);
    } finally {
      setVerifying(false);
    }
  };

  const handleRetryInstallation = async () => {
    if (!inst) return;
    const prevStep = step;
    setExecuting(true);
    setErrorMsg(null);
    setStep(7);
    const stableRetryKey =
      retryIdempotencyKey || `retry-${Date.now()}-${Math.random().toString(36).slice(2, 7)}`;
    if (!retryIdempotencyKey) {
      setRetryIdempotencyKey(stableRetryKey);
    }
    try {
      const res = await apiFetch<{ idempotentReplay: boolean; detail: InstallationDetailResponse }>(
        `/api/installations/${encodeURIComponent(inst.id)}/retry`,
        {
          method: 'POST',
          body: JSON.stringify({
            confirmationDigest: inst.reviewSummary?.confirmationDigest || inst.confirmationDigest || undefined,
            idempotencyKey: stableRetryKey,
          }),
        }
      );
      hydrateFromDetail(res.detail, 8);
      if (res.detail.installation.lifecycleStatus === 'partially_installed' || res.detail.installation.lifecycleStatus === 'failed') {
        setRetryIdempotencyKey(`retry-${Date.now()}-${Math.random().toString(36).slice(2, 7)}`);
      }
    } catch (err) {
      let recoveredToActiveOrDone = false;
      try {
        const reconciled = await apiFetch<InstallationDetailResponse>(
          `/api/installations/${encodeURIComponent(inst.id)}`
        );
        hydrateFromDetail(reconciled);
        if (
          ACTIVE_EXECUTION_STATES.includes(reconciled.installation.lifecycleStatus) ||
          reconciled.installation.lifecycleStatus === 'installed'
        ) {
          recoveredToActiveOrDone = true;
          return;
        }
      } catch {
        setStep(prevStep);
      }
      if (!recoveredToActiveOrDone && prevStep !== 7) {
        setStep(prevStep);
      }
      const msg = err instanceof Error ? err.message : 'Retry failed.';
      setErrorMsg(msg);
      toast.error(msg);
    } finally {
      setExecuting(false);
    }
  };

  const handleCancelInstallation = async () => {
    if (!inst) return;
    setCancelling(true);
    setErrorMsg(null);
    try {
      const res = await apiFetch<InstallationDetailResponse>(
        `/api/installations/${encodeURIComponent(inst.id)}/cancel`,
        {
          method: 'POST',
          body: JSON.stringify({ reason: 'Cancelled by operator from installation wizard' }),
        }
      );
      hydrateFromDetail(res, 8);
      toast.info('Installation cancelled and any staged secrets scrubbed.');
    } catch (err) {
      const msg = err instanceof Error ? err.message : 'Unable to cancel installation.';
      setErrorMsg(msg);
      toast.error(msg);
    } finally {
      setCancelling(false);
    }
  };

  const trustBlocked =
    detail ? !detail.trustStatus.installable : installability ? !installability.installable : false;
  const trustBlockers = detail?.trustStatus.blockers || installability?.blockers || [];
  const trustWarnings = detail?.trustStatus.warnings || installability?.warnings || [];

  const canGoNextStep1 = !trustBlocked;
  const reviewSummary = inst?.reviewSummary || null;

  return (
    <ModalDialog
      open={open}
      onClose={onClose}
      title={
        inst
          ? `Guided Installation — ${inst.appName || inst.templateName}`
          : activeTemplate
            ? `Install ${activeTemplate.name}`
            : 'Guided Application Installation'
      }
      subtitle={
        inst
          ? `Step ${step} of 8 (${STEP_LABELS[step - 1]?.replace(/^\d+\.\s*/, '')}) · Status: ${statusLabel(inst.lifecycleStatus)}`
          : 'Configure, review, authorize, and verify deployment step-by-step.'
      }
      maxWidthClass="max-w-4xl"
      footer={
        <div className="w-full flex flex-wrap items-center justify-between gap-2">
          <div className="flex items-center gap-2">
            {inst && !['installed', 'cancelled'].includes(inst.lifecycleStatus) && (
              <Button
                variant="danger"
                size="sm"
                loading={cancelling}
                disabled={saving || executing || verifying}
                onClick={handleCancelInstallation}
              >
                Cancel Installation
              </Button>
            )}
            <Button variant="outline" size="sm" onClick={onClose}>
              Close
            </Button>
          </div>

          <div className="flex flex-wrap items-center gap-2">
            {step > 1 && step <= 6 && !ACTIVE_EXECUTION_STATES.includes(inst?.lifecycleStatus || 'draft') && (
              <Button
                variant="outline"
                size="sm"
                disabled={saving || executing}
                onClick={() => setStep((s) => Math.max(1, s - 1))}
              >
                <ArrowLeft className="w-3.5 h-3.5" aria-hidden="true" />
                Back
              </Button>
            )}

            {step === 1 && (
              <Button
                variant="primary"
                size="sm"
                loading={saving}
                disabled={loading || !canGoNextStep1}
                onClick={() => handleBeginOrSaveStep(2)}
              >
                Next: Account &amp; Project
                <ArrowRight className="w-3.5 h-3.5" aria-hidden="true" />
              </Button>
            )}

            {step >= 2 && step <= 5 && (
              <Button
                variant="primary"
                size="sm"
                loading={saving}
                disabled={loading || isLockedPostInstall || isCancelled}
                onClick={() => handleBeginOrSaveStep(step + 1)}
              >
                {step === 5 ? 'Save & Prepare Review' : 'Save & Continue'}
                <ArrowRight className="w-3.5 h-3.5" aria-hidden="true" />
              </Button>
            )}

            {step === 6 && inst && (
              <Button
                variant="primary"
                size="sm"
                loading={executing}
                disabled={!confirmChecked || !reviewSummary?.canExecute || trustBlocked}
                onClick={handleExecuteInstallation}
              >
                <Rocket className="w-3.5 h-3.5" aria-hidden="true" />
                Confirm &amp; Start Installation
              </Button>
            )}

            {step === 8 && inst?.projectId && (
              <Button
                variant="primary"
                size="sm"
                onClick={() => onCompleted(inst.projectId!)}
              >
                Open Application Workspace
                <ArrowRight className="w-3.5 h-3.5" aria-hidden="true" />
              </Button>
            )}
          </div>
        </div>
      }
    >
      <div className="space-y-4">
        {/* Step Indicator */}
        <nav aria-label="Installation progress steps" className="grid grid-cols-4 sm:grid-cols-8 gap-1.5">
          {STEP_LABELS.map((label, idx) => {
            const num = idx + 1;
            const active = step === num;
            const passed = step > num || inst?.lifecycleStatus === 'installed';
            return (
              <button
                key={label}
                type="button"
                disabled={!inst || num > 6}
                onClick={() => {
                  if (inst && num <= 6 && !ACTIVE_EXECUTION_STATES.includes(inst.lifecycleStatus)) {
                    setStep(num);
                  }
                }}
                className={`px-2 py-1.5 rounded-md border text-[11px] font-medium truncate text-left transition-colors ${
                  active
                    ? 'border-orange-500 bg-orange-50 dark:bg-orange-950/30 text-orange-800 dark:text-orange-200'
                    : passed
                      ? 'border-emerald-300 dark:border-emerald-800/70 bg-emerald-50/40 dark:bg-emerald-950/20 text-emerald-800 dark:text-emerald-200'
                      : 'border-zinc-200 dark:border-zinc-800 text-zinc-500 dark:text-zinc-400'
                }`}
              >
                {label}
              </button>
            );
          })}
        </nav>

        {errorMsg && (
          <FeedbackBanner
            variant="error"
            title="Installation Notice"
            message={errorMsg}
            onDismiss={() => setErrorMsg(null)}
          />
        )}

        {trustBlocked && (
          <FeedbackBanner
            variant="error"
            title="Template Cannot Be Installed"
            message={trustBlockers.join(' ') || 'This template version did not pass verification or integrity checks.'}
          />
        )}

        {trustWarnings.length > 0 && !trustBlocked && (
          <FeedbackBanner
            variant="warning"
            title="Important Compatibility Notes"
            message={trustWarnings.join(' ')}
          />
        )}

        {loading ? (
          <div className="py-12 flex items-center justify-center gap-2 text-xs text-zinc-500">
            <Loader2 className="w-4 h-4 animate-spin text-orange-600" aria-hidden="true" />
            <span>Loading template &amp; installation state...</span>
          </div>
        ) : (
          <>
            {/* STEP 1: APPLICATION OVERVIEW */}
            {step === 1 && (
              <div className="space-y-4 text-xs">
                <div className="p-4 rounded-xl border border-zinc-200 dark:border-zinc-800 bg-zinc-50/60 dark:bg-zinc-950/50 space-y-2">
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <div>
                      <h3 className="text-sm font-semibold text-zinc-950 dark:text-zinc-50">
                        {inst?.templateName || activeTemplate?.name}
                      </h3>
                      <p className="text-zinc-600 dark:text-zinc-400">
                        {activeTemplate?.description || inst?.appDescription || 'Verified Cloudflare application blueprint.'}
                      </p>
                    </div>
                    <span className="font-mono text-[11px] px-2 py-0.5 rounded border border-zinc-200 dark:border-zinc-800 text-zinc-600 dark:text-zinc-300">
                      v{inst?.templateVersionNumber || activeVersion?.versionNumber || activeTemplate?.latestVersionNumber || 1}
                    </span>
                  </div>

                  {templateDetail && Array.isArray(templateDetail.versions) && templateDetail.versions.length > 1 && !inst && (
                    <FormField label="Template Version">
                      <Select
                        aria-label="Template Version"
                        value={selectedVersionId}
                        onChange={(e) => {
                          const nextVerId = e.target.value;
                          setSelectedVersionId(nextVerId);
                          const chosenVer = templateDetail.versions.find((v) => v.id === nextVerId);
                          if (chosenVer) {
                            const nextEnv: Record<string, string> = {};
                            const nextParams: Record<string, string | boolean> = {};
                            setEnvironmentName(chosenVer.blueprint.deploymentSettings.defaultEnvironment || 'production');
                            for (const p of chosenVer.blueprint.parameters || []) {
                              if (p.defaultValue !== undefined) nextParams[p.key] = p.defaultValue;
                            }
                            for (const v of chosenVer.blueprint.envVars || []) {
                              nextEnv[v.name] = v.defaultValue || '';
                            }
                            setEnvVars(nextEnv);
                            setParameters(nextParams);
                            if (chosenVer.blueprint.gitReference) {
                              setGitRepoFullName(chosenVer.blueprint.gitReference.repoFullName || '');
                              setGitBranch(chosenVer.blueprint.gitReference.branch || 'main');
                              setGitSubdir(chosenVer.blueprint.gitReference.subdir || '');
                            } else {
                              setGitRepoFullName('');
                              setGitBranch('main');
                              setGitSubdir('');
                            }
                          }
                        }}
                      >
                        {templateDetail.versions.map((ver) => (
                          <option key={ver.id} value={ver.id}>
                            v{ver.versionNumber} — {ver.changelog || 'Published release'}
                          </option>
                        ))}
                      </Select>
                    </FormField>
                  )}
                </div>

                {/* Provenance vs Deployment Readiness (Kept strictly separate) */}
                <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
                  <div className="p-3.5 rounded-xl border border-zinc-200 dark:border-zinc-800 space-y-1.5">
                    <div className="font-semibold text-zinc-900 dark:text-zinc-100 flex items-center gap-1.5">
                      <ShieldCheck className="w-4 h-4 text-emerald-600" aria-hidden="true" />
                      <span>Curator Approval &amp; Provenance</span>
                    </div>
                    <div className="text-zinc-600 dark:text-zinc-400">
                      Status:{' '}
                      <span className="font-medium text-zinc-900 dark:text-zinc-100">
                        {installability?.curatorSummary ||
                          inst?.provenance.curatorSummary ||
                          (activeTemplate?.sourceType === 'platform_catalog'
                            ? 'Platform curator verified'
                            : activeTemplate?.sourceType === 'builtin'
                              ? 'Maintained built-in ClareOS template'
                              : 'Organization workspace template')}
                      </span>
                    </div>
                    {(inst?.provenance.catalogRepoFullName || activeTemplate?.catalogRepoFullName) && (
                      <div className="font-mono text-[11px] text-zinc-600 dark:text-zinc-400 flex items-center gap-1">
                        <GitCommit className="w-3.5 h-3.5 shrink-0" aria-hidden="true" />
                        <span>
                          {inst?.provenance.catalogRepoFullName || activeTemplate?.catalogRepoFullName}
                          {(inst?.provenance.pinnedCommitSha || activeTemplate?.latestSourceCommitSha)
                            ? ` @ ${(inst?.provenance.pinnedCommitSha || activeTemplate?.latestSourceCommitSha || '').slice(0, 10)}`
                            : ''}
                        </span>
                      </div>
                    )}
                  </div>

                  <div className="p-3.5 rounded-xl border border-zinc-200 dark:border-zinc-800 space-y-1.5">
                    <div className="font-semibold text-zinc-900 dark:text-zinc-100 flex items-center gap-1.5">
                      <Hammer className="w-4 h-4 text-sky-600" aria-hidden="true" />
                      <span>Deployment Target &amp; Build Readiness</span>
                    </div>
                    <div className="text-zinc-600 dark:text-zinc-400">
                      Target:{' '}
                      <span className="font-medium text-zinc-900 dark:text-zinc-100">
                        {installability?.deploymentTargetLabel ||
                          inst?.provenance.deploymentTargetLabel ||
                          'Cloudflare Worker'}
                      </span>
                    </div>
                    <div className="text-zinc-600 dark:text-zinc-400">
                      Build:{' '}
                      <span className="font-medium text-zinc-900 dark:text-zinc-100">
                        {installability?.buildRequirements.notes ||
                          inst?.buildPlan?.explanation ||
                          'Ready for ClareOS module deployment.'}
                      </span>
                    </div>
                  </div>
                </div>

                {/* Required Services & External Dependencies */}
                <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
                  <div className="p-3.5 rounded-xl border border-zinc-200 dark:border-zinc-800 space-y-1.5">
                    <div className="font-semibold text-zinc-900 dark:text-zinc-100">Required Cloudflare Services</div>
                    {(installability?.requiredCloudflareServices?.length || blueprint?.resources?.length || 0) === 0 ? (
                      <p className="text-zinc-500">Stateless Worker — no Cloudflare storage or queue services required.</p>
                    ) : (
                      <ul className="space-y-1">
                        {(installability?.requiredCloudflareServices ||
                          (blueprint?.resources || []).map((r) => ({
                            id: r.bindingType,
                            label: `${r.bindingName} (${r.bindingType})`,
                            provisioningSupported: r.bindingType !== 'service',
                          }))).map((svc, idx) => (
                          <li key={`${svc.id}-${idx}`} className="flex items-center justify-between gap-2">
                            <span className="font-medium text-zinc-800 dark:text-zinc-200">{svc.label}</span>
                            <span className="text-[11px] text-zinc-500">
                              {svc.provisioningSupported ? 'Auto-provision supported' : 'Manual / existing'}
                            </span>
                          </li>
                        ))}
                      </ul>
                    )}
                    {installability && installability.unsupportedCloudflareServices.length > 0 && (
                      <div className="pt-1.5 border-t border-zinc-200 dark:border-zinc-800 text-amber-700 dark:text-amber-300">
                        Unsupported / manual services:{' '}
                        {installability.unsupportedCloudflareServices.map((u) => u.label).join(', ')}
                      </div>
                    )}
                  </div>

                  <div className="p-3.5 rounded-xl border border-zinc-200 dark:border-zinc-800 space-y-1.5">
                    <div className="font-semibold text-zinc-900 dark:text-zinc-100">External Dependencies &amp; Secrets</div>
                    {(installability?.externalDependencies?.length || inst?.provenance.externalDependencies?.length || 0) === 0 ? (
                      <p className="text-zinc-500">No external third-party APIs declared.</p>
                    ) : (
                      <ul className="space-y-1">
                        {(installability?.externalDependencies || inst?.provenance.externalDependencies || []).map((dep) => (
                          <li key={dep.provider} className="text-zinc-700 dark:text-zinc-300">
                            <span className="font-medium">{dep.label}</span> ({dep.classification})
                            {dep.notes ? ` — ${dep.notes}` : ''}
                          </li>
                        ))}
                      </ul>
                    )}
                    {blueprint && blueprint.secretDeclarations.length > 0 && (
                      <p className="text-zinc-500 pt-1">
                        {blueprint.secretDeclarations.length} secret declaration(s) requested in Step 4.
                      </p>
                    )}
                  </div>
                </div>
              </div>
            )}

            {/* STEP 2: CLOUDFLARE ACCOUNT & PROJECT */}
            {step === 2 && (
              <div className="space-y-4 text-xs">
                <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
                  <FormField
                    label="Authorized Cloudflare Account"
                    required
                    hint="Only accounts authorized for your active workspace are shown."
                  >
                    <Select
                      value={cloudflareAccountId}
                      onChange={(e) => setCloudflareAccountId(e.target.value)}
                      aria-label="Cloudflare Account"
                    >
                      <option value="">Select Cloudflare account...</option>
                      {accounts.map((a) => (
                        <option key={a.id} value={a.id}>
                          {a.alias ? `${a.alias} (${a.accountName})` : a.accountName} — {a.status}
                        </option>
                      ))}
                    </Select>
                  </FormField>

                  <FormField
                    label="Target Environment"
                    required
                    hint="Standard environment name (e.g. production or staging)."
                  >
                    <Input
                      value={environmentName}
                      onChange={(e) => setEnvironmentName(e.target.value)}
                      placeholder="production"
                    />
                  </FormField>
                </div>

                <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
                  <FormField label="Project Target Mode">
                    <Select
                      value={projectMode}
                      onChange={(e) => setProjectMode(e.target.value as 'create_new' | 'existing')}
                      aria-label="Project Target Mode"
                    >
                      <option value="create_new">Create a new ClareOS application project</option>
                      <option value="existing">Install into an existing project</option>
                    </Select>
                  </FormField>

                  {projectMode === 'existing' ? (
                    <FormField label="Existing Application Project" required>
                      <Select
                        value={selectedProjectId}
                        onChange={(e) => setSelectedProjectId(e.target.value)}
                        aria-label="Existing Application Project"
                      >
                        <option value="">Select project...</option>
                        {projects.map((p) => (
                          <option key={p.id} value={p.id}>
                            {p.name} ({p.slug})
                          </option>
                        ))}
                      </Select>
                    </FormField>
                  ) : (
                    <FormField
                      label="Worker Script Name (Slug)"
                      hint="Lowercase letters, numbers, and hyphens used on workers.dev."
                    >
                      <Input
                        mono
                        value={targetScriptName}
                        onChange={(e) => setTargetScriptName(e.target.value)}
                        placeholder="auto-generated-from-name"
                      />
                    </FormField>
                  )}
                </div>

                <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
                  <FormField label="Application Display Name" required>
                    <Input value={appName} onChange={(e) => setAppName(e.target.value)} />
                  </FormField>
                  <FormField label="Description">
                    <Input value={appDescription} onChange={(e) => setAppDescription(e.target.value)} />
                  </FormField>
                </div>
              </div>
            )}

            {/* STEP 3: RESOURCE CONFIGURATION */}
            {step === 3 && inst && (
              <div className="space-y-4 text-xs">
                <FeedbackBanner
                  variant="info"
                  title="Dry-Run Planning Only"
                  message="No Cloudflare D1, KV, R2, or Queue resources are created while configuring this wizard. Provisioning runs only after your final confirmation in Step 6."
                />

                {canProvision ? (
                  <Switch
                    checked={provisionResources}
                    onChange={setProvisionResources}
                    label="Provision missing supported Cloudflare resources during installation"
                    description="Creates declared D1, KV, R2, and Queue bindings automatically via Cloudflare APIs."
                  />
                ) : (
                  <FeedbackBanner
                    variant="warning"
                    title="Provisioning Permission Missing"
                    message="Your current role lacks resources.write permission. You can reuse existing resources or skip automatic provisioning."
                  />
                )}

                {inst.resourcePlan.length === 0 ? (
                  <div className="p-4 rounded-xl border border-zinc-200 dark:border-zinc-800 text-zinc-500">
                    This application does not require any D1, KV, R2, Queue, Durable Object, or Service bindings.
                  </div>
                ) : (
                  <div className="space-y-3">
                    {inst.resourcePlan.map((item) => {
                      const override = resourceOverrides[item.bindingName] || {
                        action: item.action === 'manual_action_required' ? 'skip' : item.action,
                        desiredName: item.desiredName,
                        selectedResourceId: item.existingMatch?.id,
                        approvedUseExisting: item.approvedUseExisting,
                      };

                      const setOverride = (patch: Partial<TemplateResourceOverrideInput>) => {
                        setResourceOverrides((prev) => ({
                          ...prev,
                          [item.bindingName]: {
                            ...override,
                            ...patch,
                          },
                        }));
                      };

                      return (
                        <div
                          key={item.bindingName}
                          className="p-3.5 rounded-xl border border-zinc-200 dark:border-zinc-800 space-y-2.5"
                        >
                          <div className="flex flex-wrap items-start justify-between gap-2">
                            <div>
                              <div className="flex items-center gap-2">
                                <span className="font-mono font-semibold text-zinc-950 dark:text-zinc-50">
                                  {item.bindingName}
                                </span>
                                <span className="text-zinc-500">({item.bindingType})</span>
                                {item.collisionDetected && (
                                  <span className="text-amber-700 dark:text-amber-300 font-medium">
                                    · Already exists
                                  </span>
                                )}
                              </div>
                              <p className="text-zinc-600 dark:text-zinc-400">{item.purpose}</p>
                              {item.constraints && (
                                <p className="text-[11px] text-amber-700 dark:text-amber-300 mt-0.5">
                                  Constraint: {item.constraints}
                                </p>
                              )}
                            </div>

                            <Select
                              compact
                              value={override.action}
                              onChange={(e) =>
                                setOverride({
                                  action: e.target.value as TemplateResourceOverrideInput['action'],
                                })
                              }
                              aria-label={`Action for ${item.bindingName}`}
                            >
                              {item.provisioningSupported && (
                                <option value="create_new">Create new</option>
                              )}
                              <option value="use_existing">Reuse existing resource</option>
                              <option value="skip">Skip for now</option>
                            </Select>
                          </div>

                          <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                            {override.action === 'create_new' && (
                              <FormField label="Resource Name">
                                <Input
                                  compact
                                  mono
                                  value={override.desiredName ?? item.desiredName}
                                  onChange={(e) => setOverride({ desiredName: e.target.value })}
                                />
                              </FormField>
                            )}

                            {override.action === 'use_existing' && (
                              <>
                                <FormField label="Select Existing Resource">
                                  <Select
                                    compact
                                    value={override.selectedResourceId || item.existingMatch?.id || ''}
                                    onChange={(e) =>
                                      setOverride({ selectedResourceId: e.target.value })
                                    }
                                    aria-label={`Existing resource for ${item.bindingName}`}
                                  >
                                    <option value="">Choose existing resource...</option>
                                    {item.availableOptions.map((opt) => (
                                      <option key={opt.id} value={opt.id}>
                                        {opt.name} ({opt.id.slice(0, 8)})
                                      </option>
                                    ))}
                                  </Select>
                                </FormField>
                                <label className="inline-flex items-center gap-2 pt-5 cursor-pointer">
                                  <input
                                    type="checkbox"
                                    checked={Boolean(override.approvedUseExisting)}
                                    onChange={(e) =>
                                      setOverride({ approvedUseExisting: e.target.checked })
                                    }
                                    className="rounded border-zinc-300 dark:border-zinc-700"
                                  />
                                  <span className="text-zinc-800 dark:text-zinc-200">
                                    Approve reusing this shared resource
                                  </span>
                                </label>
                              </>
                            )}
                          </div>
                        </div>
                      );
                    })}
                  </div>
                )}
              </div>
            )}

            {/* STEP 4: ENVIRONMENT VARIABLES & SECRETS */}
            {step === 4 && inst && (
              <div className="space-y-4 text-xs">
                {blueprint && blueprint.parameters.length > 0 && (
                  <div className="space-y-2.5">
                    <h4 className="font-semibold text-zinc-950 dark:text-zinc-50">
                      Application Parameters
                    </h4>
                    <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                      {blueprint.parameters.map((param) => (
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
                              {param.allowedValues.map((val) => (
                                <option key={val} value={val}>
                                  {val}
                                </option>
                              ))}
                            </Select>
                          ) : param.type === 'boolean' ? (
                            <Switch
                              checked={Boolean(parameters[param.key] ?? param.defaultValue)}
                              onChange={(checked) =>
                                setParameters((prev) => ({ ...prev, [param.key]: checked }))
                              }
                              label={param.label}
                            />
                          ) : (
                            <Input
                              value={String(parameters[param.key] ?? param.defaultValue ?? '')}
                              onChange={(e) =>
                                setParameters((prev) => ({ ...prev, [param.key]: e.target.value }))
                              }
                            />
                          )}
                        </FormField>
                      ))}
                    </div>
                  </div>
                )}

                {blueprint && blueprint.envVars.length > 0 && (
                  <div className="space-y-2.5 pt-2 border-t border-zinc-200 dark:border-zinc-800">
                    <h4 className="font-semibold text-zinc-950 dark:text-zinc-50">
                      Environment Variables (Plaintext Config)
                    </h4>
                    <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                      {blueprint.envVars.map((ev) => (
                        <FormField
                          key={ev.name}
                          label={ev.name}
                          required={ev.required}
                          hint={ev.description}
                        >
                          <Input
                            mono
                            value={envVars[ev.name] ?? ev.defaultValue ?? ''}
                            onChange={(e) =>
                              setEnvVars((prev) => ({ ...prev, [ev.name]: e.target.value }))
                            }
                          />
                        </FormField>
                      ))}
                    </div>
                  </div>
                )}

                {/* Encrypted Secrets Section */}
                <div className="space-y-3 pt-2 border-t border-zinc-200 dark:border-zinc-800">
                  <div className="flex items-center justify-between gap-2">
                    <h4 className="font-semibold text-zinc-950 dark:text-zinc-50 flex items-center gap-1.5">
                      <KeyRound className="w-4 h-4 text-orange-600" aria-hidden="true" />
                      <span>Application Secrets (Server-Side Encrypted)</span>
                    </h4>
                  </div>

                  <FeedbackBanner
                    variant="info"
                    title="Encrypted Staging — Never Exposed"
                    message="Entered secrets are encrypted server-side using AES-256-GCM. They are never saved in browser storage, URLs, logs, or returned on refresh."
                  />

                  {!canSecrets && inst.secretsStatus.length > 0 && (
                    <FeedbackBanner
                      variant="warning"
                      title="Secret Write Permission Restricted"
                      message="Staging secrets requires projects.secrets permission (and admin access level in delegated agency workspaces). You may defer secrets below to create the project first."
                    />
                  )}

                  {inst.secretsStatus.length === 0 ? (
                    <p className="text-zinc-500">This template declares no Worker secrets.</p>
                  ) : (
                    <div className="space-y-3">
                      {inst.secretsStatus.map((sec) => {
                        const isCleared = clearSecretNames.includes(sec.name);
                        const serverConfigured = sec.provided && !isCleared;
                        const shown = Boolean(revealSecrets[sec.name]);
                        return (
                          <div
                            key={sec.name}
                            className="p-3 rounded-xl border border-zinc-200 dark:border-zinc-800 space-y-2"
                          >
                            <div className="flex flex-wrap items-center justify-between gap-2">
                              <div>
                                <span className="font-mono font-semibold text-zinc-950 dark:text-zinc-50">
                                  {sec.name}
                                </span>
                                <span className="ml-2 text-[11px] text-zinc-500">
                                  {sec.required ? 'Required' : 'Optional'}
                                </span>
                                {sec.description && (
                                  <p className="text-zinc-500 mt-0.5">{sec.description}</p>
                                )}
                              </div>
                              <div className="flex items-center gap-2">
                                <span
                                  className={`text-[11px] font-medium ${
                                    serverConfigured
                                      ? 'text-emerald-700 dark:text-emerald-300'
                                      : sec.deferred
                                        ? 'text-amber-700 dark:text-amber-300'
                                        : 'text-zinc-500'
                                  }`}
                                >
                                  {serverConfigured
                                    ? 'Configured (Encrypted)'
                                    : sec.deferred
                                      ? 'Deferred'
                                      : sec.required
                                        ? 'Missing'
                                        : 'Optional'}
                                </span>
                                {serverConfigured && canSecrets && (
                                  <Button
                                    variant="ghost"
                                    size="xs"
                                    onClick={() =>
                                      setClearSecretNames((prev) => [...prev, sec.name])
                                    }
                                  >
                                    Clear Stored Secret
                                  </Button>
                                )}
                              </div>
                            </div>

                            {canSecrets && (
                              <div className="flex items-center gap-2">
                                <Input
                                  compact
                                  type={shown ? 'text' : 'password'}
                                  autoComplete="new-password"
                                  value={secretInputs[sec.name] || ''}
                                  onChange={(e) =>
                                    setSecretInputs((prev) => ({
                                      ...prev,
                                      [sec.name]: e.target.value,
                                    }))
                                  }
                                  placeholder={
                                    serverConfigured
                                      ? 'Already encrypted on server — enter new value only to rotate'
                                      : `Enter secret for ${sec.name}`
                                  }
                                  aria-label={`Secret value for ${sec.name}`}
                                />
                                <button
                                  type="button"
                                  onClick={() =>
                                    setRevealSecrets((prev) => ({
                                      ...prev,
                                      [sec.name]: !prev[sec.name],
                                    }))
                                  }
                                  className="p-2 rounded-lg border border-zinc-200 dark:border-zinc-800 text-zinc-500 hover:text-zinc-900 dark:hover:text-zinc-100"
                                  aria-label={shown ? `Hide ${sec.name}` : `Reveal ${sec.name}`}
                                >
                                  {shown ? (
                                    <EyeOff className="w-3.5 h-3.5" aria-hidden="true" />
                                  ) : (
                                    <Eye className="w-3.5 h-3.5" aria-hidden="true" />
                                  )}
                                </button>
                              </div>
                            )}
                          </div>
                        );
                      })}

                      <label className="inline-flex items-start gap-2 cursor-pointer pt-1">
                        <input
                          type="checkbox"
                          checked={deferMissingSecrets}
                          onChange={(e) => {
                            const checked = e.target.checked;
                            setDeferMissingSecrets(checked);
                            if (checked) setDeployNow(false);
                          }}
                          className="mt-0.5 rounded border-zinc-300 dark:border-zinc-700"
                        />
                        <span className="text-zinc-700 dark:text-zinc-300">
                          Defer missing required secrets — create the application project cleanly now and enter secrets later (immediate deployment is disabled when required secrets are deferred).
                        </span>
                      </label>
                    </div>
                  )}
                </div>

                {/* Optional Git Integration */}
                <div className="space-y-2.5 pt-2 border-t border-zinc-200 dark:border-zinc-800">
                  <h4 className="font-semibold text-zinc-950 dark:text-zinc-50">
                    Optional Source Git Trigger
                  </h4>
                  <div className="grid grid-cols-1 sm:grid-cols-3 gap-3">
                    <FormField label="GitHub Repo (owner/repo)">
                      <Input
                        mono
                        value={gitRepoFullName}
                        onChange={(e) => setGitRepoFullName(e.target.value)}
                        placeholder="owner/repository"
                      />
                    </FormField>
                    <FormField label="Branch">
                      <Input
                        mono
                        value={gitBranch}
                        onChange={(e) => setGitBranch(e.target.value)}
                      />
                    </FormField>
                    <FormField label="Subdirectory">
                      <Input
                        mono
                        value={gitSubdir}
                        onChange={(e) => setGitSubdir(e.target.value)}
                        placeholder="optional"
                      />
                    </FormField>
                  </div>
                </div>
              </div>
            )}

            {/* STEP 5: BUILD & DEPLOYMENT CONFIGURATION */}
            {step === 5 && inst && (
              <div className="space-y-4 text-xs">
                <div className="p-4 rounded-xl border border-zinc-200 dark:border-zinc-800 space-y-2">
                  <div className="flex items-center justify-between gap-2">
                    <div className="font-semibold text-zinc-950 dark:text-zinc-50 flex items-center gap-1.5">
                      <Hammer className="w-4 h-4 text-orange-600" aria-hidden="true" />
                      <span>Build Manifest &amp; Runtime Compatibility</span>
                    </div>
                    <span className="font-mono text-[11px] text-zinc-500">
                      {inst.buildPlan?.classification || 'clareos_module_ready'}
                    </span>
                  </div>
                  <p className="text-zinc-600 dark:text-zinc-400">
                    {inst.buildPlan?.explanation || 'Ready for direct Cloudflare Worker deployment.'}
                  </p>
                  {inst.buildPlan?.configuredBuildCommand && (
                    <div className="font-mono text-[11px] text-zinc-600 dark:text-zinc-400">
                      Build command: {inst.buildPlan.configuredBuildCommand}
                    </div>
                  )}
                  {inst.buildPlan?.blockers && inst.buildPlan.blockers.length > 0 && (
                    <FeedbackBanner
                      variant="error"
                      title="Build Blocker Detected"
                      message={inst.buildPlan.blockers.join(' ')}
                    />
                  )}
                </div>

                <div className="space-y-3 p-4 rounded-xl border border-zinc-200 dark:border-zinc-800">
                  <Switch
                    checked={deployNow && !deferMissingSecrets}
                    disabled={!canDeploy || deferMissingSecrets}
                    onChange={setDeployNow}
                    label="Deploy immediately after provisioning resources"
                    description={
                      deferMissingSecrets
                        ? 'Disabled because required secrets are deferred.'
                        : !canDeploy
                          ? 'Your role lacks workers.deploy permission.'
                          : 'Uploads Worker modules via the ClareOS deployment engine.'
                    }
                  />

                  <Switch
                    checked={skipHealthCheck}
                    onChange={setSkipHealthCheck}
                    label="Skip immediate post-deployment HTTP verification"
                    description="If skipped, the installation will finish as Partially Installed until live HTTP verification passes."
                  />
                </div>
              </div>
            )}

            {/* STEP 6: PRE-INSTALLATION REVIEW (NO COST ESTIMATES) */}
            {step === 6 && inst && (
              <div className="space-y-4 text-xs">
                {reviewSummary && !reviewSummary.canExecute && (
                  <FeedbackBanner
                    variant="error"
                    title="Action Required Before Installation"
                    message={reviewSummary.blockers.join(' ')}
                  />
                )}

                {reviewSummary && reviewSummary.warnings.length > 0 && (
                  <FeedbackBanner
                    variant="warning"
                    title="Review Warnings"
                    message={reviewSummary.warnings.join(' ')}
                  />
                )}

                <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
                  <div className="p-3.5 rounded-xl border border-zinc-200 dark:border-zinc-800 space-y-1.5">
                    <div className="font-semibold text-zinc-950 dark:text-zinc-50">Target Summary</div>
                    <div>
                      Application: <span className="font-medium">{inst.appName}</span>{' '}
                      <span className="font-mono text-zinc-500">({inst.targetScriptName})</span>
                    </div>
                    <div>
                      Template:{' '}
                      <span className="font-medium">
                        {inst.provenance.templateName} v{inst.provenance.templateVersionNumber}
                      </span>
                    </div>
                    <div>
                      Cloudflare Account:{' '}
                      <span className="font-medium">{inst.cloudflareAccountName || 'Not selected'}</span>
                    </div>
                    <div>
                      Environment: <span className="font-mono">{inst.environmentName}</span>
                    </div>
                  </div>

                  <div className="p-3.5 rounded-xl border border-zinc-200 dark:border-zinc-800 space-y-1.5 tabular-nums">
                    <div className="font-semibold text-zinc-950 dark:text-zinc-50">Planned Changes</div>
                    <div>Resources to create: {reviewSummary?.resourcesToCreateCount ?? 0}</div>
                    <div>Resources to reuse: {reviewSummary?.resourcesToReuseCount ?? 0}</div>
                    <div>Manual / skipped bindings: {reviewSummary?.resourcesManualOrSkippedCount ?? 0}</div>
                    <div>Secrets configured (encrypted): {reviewSummary?.secretsProvidedCount ?? 0}</div>
                    <div>Immediate deploy: {inst.config.deployNow ? 'Yes' : 'No (staged only)'}</div>
                  </div>
                </div>

                {reviewSummary && reviewSummary.requiredPermissions.length > 0 && (
                  <div className="p-3.5 rounded-xl border border-zinc-200 dark:border-zinc-800 space-y-1.5">
                    <div className="font-semibold text-zinc-950 dark:text-zinc-50">Permissions Required</div>
                    <ul className="list-disc pl-5 space-y-0.5 text-zinc-600 dark:text-zinc-400">
                      {reviewSummary.requiredPermissions.map((perm) => (
                        <li key={perm}>{perm}</li>
                      ))}
                    </ul>
                  </div>
                )}

                <label className="p-3.5 rounded-xl border border-zinc-300 dark:border-zinc-700 bg-zinc-50 dark:bg-zinc-900 flex items-start gap-2.5 cursor-pointer">
                  <input
                    type="checkbox"
                    checked={confirmChecked}
                    onChange={(e) => setConfirmChecked(e.target.checked)}
                    className="mt-0.5 rounded border-zinc-300 dark:border-zinc-700"
                  />
                  <span className="text-zinc-900 dark:text-zinc-100 font-medium">
                    I have reviewed the application configuration, Cloudflare resources, required permissions, and deployment target, and authorize ClareOS to execute this installation.
                  </span>
                </label>
              </div>
            )}

            {/* STEP 7: LIVE INSTALLATION EXECUTION */}
            {step === 7 && inst && (
              <div className="space-y-4 text-xs">
                <div className="flex items-center gap-2.5 p-3.5 rounded-xl border border-zinc-200 dark:border-zinc-800 bg-zinc-50/70 dark:bg-zinc-950/60">
                  <Loader2 className="w-4 h-4 animate-spin text-orange-600 shrink-0" aria-hidden="true" />
                  <div>
                    <div className="font-semibold text-zinc-950 dark:text-zinc-50">
                      {statusLabel(inst.lifecycleStatus)}
                    </div>
                    <div className="text-zinc-500">
                      ClareOS is applying project files, staged secrets, resource provisioning, and Worker deployment.
                    </div>
                  </div>
                </div>

                <div className="rounded-xl border border-zinc-200 dark:border-zinc-800 divide-y divide-zinc-200/70 dark:divide-zinc-800">
                  {(['projectStep', 'secretsStep', 'provisioningStep', 'buildStep', 'deployStep', 'verifyStep'] as const).map(
                    (key) => {
                      const item = inst.stepResults[key];
                      const labels: Record<string, string> = {
                        projectStep: 'Application Project & Starter Files',
                        secretsStep: 'Encrypted Secret Binding Transfer',
                        provisioningStep: 'Cloudflare Resource Provisioning',
                        buildStep: 'Build Manifest & Build Runner',
                        deployStep: 'Cloudflare Worker Deployment',
                        verifyStep: 'Live Endpoint Health Verification',
                      };
                      return (
                        <div key={key} className="px-4 py-2.5 flex items-center justify-between gap-3">
                          <div>
                            <div className="font-medium text-zinc-900 dark:text-zinc-100">
                              {labels[key]}
                            </div>
                            <div className="text-zinc-500">{item?.summary || 'Pending...'}</div>
                          </div>
                          <span className="font-mono text-[11px] text-zinc-600 dark:text-zinc-300">
                            {item?.status || 'pending'}
                          </span>
                        </div>
                      );
                    }
                  )}
                </div>
              </div>
            )}

            {/* STEP 8: VERIFICATION & OUTCOME */}
            {step === 8 && inst && (
              <div className="space-y-4 text-xs">
                {inst.lifecycleStatus === 'installed' ? (
                  <FeedbackBanner
                    variant="success"
                    title="Application Installed & Verified"
                    message={
                      inst.deploymentUrl
                        ? `Live Worker deployed and HTTP verification succeeded at ${inst.deploymentUrl}.`
                        : 'Application deployed and verified cleanly.'
                    }
                  />
                ) : inst.lifecycleStatus === 'partially_installed' ? (
                  <FeedbackBanner
                    variant="warning"
                    title="Partially Installed — Action Needed"
                    message={
                      inst.lastErrorMessage ||
                      'Some steps succeeded (such as project creation or deployment), but deployment or live health verification is not complete yet.'
                    }
                  />
                ) : inst.lifecycleStatus === 'cancelled' ? (
                  <FeedbackBanner
                    variant="warning"
                    title="Installation Cancelled"
                    message={inst.lastErrorMessage || 'Installation was cancelled and staged secrets were removed.'}
                  />
                ) : (
                  <FeedbackBanner
                    variant="error"
                    title={`Installation ${statusLabel(inst.lifecycleStatus)}`}
                    message={inst.lastErrorMessage || 'Review errors below and retry safely.'}
                  />
                )}

                {inst.lastErrorGuidance.length > 0 && (
                  <div className="p-3.5 rounded-xl border border-amber-200 dark:border-amber-900/60 bg-amber-50/50 dark:bg-amber-950/20 space-y-1">
                    <div className="font-semibold text-amber-900 dark:text-amber-200 flex items-center gap-1.5">
                      <AlertTriangle className="w-3.5 h-3.5" aria-hidden="true" />
                      <span>Recommended Recovery Steps</span>
                    </div>
                    <ul className="list-disc pl-5 space-y-0.5 text-amber-800 dark:text-amber-200">
                      {inst.lastErrorGuidance.map((g, idx) => (
                        <li key={idx}>{g}</li>
                      ))}
                    </ul>
                  </div>
                )}

                {/* Outcome & Live Endpoint Card */}
                <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
                  <div className="p-3.5 rounded-xl border border-zinc-200 dark:border-zinc-800 space-y-1.5">
                    <div className="font-semibold text-zinc-950 dark:text-zinc-50">Deployment &amp; Health</div>
                    <div>
                      Lifecycle Status: <span className="font-medium">{statusLabel(inst.lifecycleStatus)}</span>
                    </div>
                    {inst.deploymentUrl && (
                      <div className="flex items-center gap-1.5">
                        <span>URL:</span>
                        <a
                          href={inst.deploymentUrl}
                          target="_blank"
                          rel="noopener noreferrer"
                          className="font-mono text-orange-600 dark:text-orange-400 hover:underline inline-flex items-center gap-1 truncate"
                        >
                          {inst.deploymentUrl}
                          <ExternalLink className="w-3 h-3 shrink-0" aria-hidden="true" />
                        </a>
                      </div>
                    )}
                    {detail?.liveHealthCheck && (
                      <div>
                        Last Verification: HTTP {detail.liveHealthCheck.httpStatus ?? '—'} ·{' '}
                        {detail.liveHealthCheck.checkStatus} ({detail.liveHealthCheck.responseTimeMs ?? 0}ms)
                      </div>
                    )}
                  </div>

                  <div className="p-3.5 rounded-xl border border-zinc-200 dark:border-zinc-800 space-y-1.5">
                    <div className="font-semibold text-zinc-950 dark:text-zinc-50">Retained Provenance</div>
                    <div>
                      Template:{' '}
                      <span className="font-medium">
                        {inst.provenance.templateName} v{inst.provenance.templateVersionNumber}
                      </span>
                    </div>
                    {inst.provenance.catalogRepoFullName && (
                      <div className="font-mono text-[11px] text-zinc-600 dark:text-zinc-400">
                        {inst.provenance.catalogRepoFullName}
                        {inst.provenance.pinnedCommitSha ? ` @ ${inst.provenance.pinnedCommitSha.slice(0, 10)}` : ''}
                      </div>
                    )}
                    <div>Curator Trust: {inst.provenance.curatorSummary || inst.provenance.curatorStatus}</div>
                  </div>
                </div>

                {/* Recovery & Deep Links */}
                {inst.projectId && !['installed', 'cancelled'].includes(inst.lifecycleStatus) && (
                  <div className="p-3.5 rounded-xl border border-zinc-200 dark:border-zinc-800 space-y-2.5">
                    <div className="font-semibold text-zinc-950 dark:text-zinc-50">
                      Verification &amp; Recovery Controls
                    </div>
                    <div className="flex flex-wrap items-center gap-2">
                      {canVerify && (
                        <>
                          <Input
                            compact
                            className="max-w-xs"
                            value={verifyUrlOverride}
                            onChange={(e) => setVerifyUrlOverride(e.target.value)}
                            placeholder={inst.deploymentUrl || 'Optional endpoint URL override'}
                          />
                          <Button
                            variant="outline"
                            size="xs"
                            loading={verifying}
                            onClick={handleRunVerify}
                          >
                            <Activity className="w-3.5 h-3.5" aria-hidden="true" />
                            Run Verification Check
                          </Button>
                        </>
                      )}
                      <Button
                        variant="primary"
                        size="xs"
                        loading={executing}
                        onClick={handleRetryInstallation}
                      >
                        <RefreshCw className="w-3.5 h-3.5" aria-hidden="true" />
                        Safe Retry Installation
                      </Button>
                    </div>
                  </div>
                )}

                {inst.projectId && (
                  <div className="flex flex-wrap items-center gap-2">
                    {inst.deploymentUrl && (
                      <a
                        href={inst.deploymentUrl}
                        target="_blank"
                        rel="noopener noreferrer"
                        className="inline-flex items-center gap-1.5 px-2.5 py-1.5 rounded-lg border border-zinc-200 dark:border-zinc-800 text-xs font-medium text-zinc-700 dark:text-zinc-200 hover:bg-zinc-50 dark:hover:bg-zinc-900"
                      >
                        <ExternalLink className="w-3.5 h-3.5" aria-hidden="true" />
                        Open App
                      </a>
                    )}
                    {onOpenProjectSection && (
                      <Button
                        variant="outline"
                        size="xs"
                        onClick={() => {
                          onClose();
                          onOpenProjectSection(inst.projectId!, 'bindings');
                        }}
                      >
                        Configure Vars &amp; Secrets
                      </Button>
                    )}
                    {onOpenDeploymentsForProject && (
                      <Button
                        variant="outline"
                        size="xs"
                        onClick={() => {
                          onClose();
                          onOpenDeploymentsForProject(inst.projectId!);
                        }}
                      >
                        View Deployments
                      </Button>
                    )}
                    {onNavigateTab && (
                      <Button
                        variant="outline"
                        size="xs"
                        onClick={() => {
                          onClose();
                          onNavigateTab('monitoring');
                        }}
                      >
                        View Logs
                      </Button>
                    )}
                  </div>
                )}

                {/* Event Timeline */}
                {detail && detail.events.length > 0 && (
                  <div className="rounded-xl border border-zinc-200 dark:border-zinc-800 overflow-hidden">
                    <div className="px-3.5 py-2 border-b border-zinc-200 dark:border-zinc-800 bg-zinc-50/70 dark:bg-zinc-950/60 font-semibold text-zinc-900 dark:text-zinc-100">
                      Installation Timeline ({detail.events.length})
                    </div>
                    <div className="divide-y divide-zinc-200/70 dark:divide-zinc-800 max-h-48 overflow-y-auto">
                      {detail.events.map((ev) => (
                        <div key={ev.id} className="px-3.5 py-2 flex items-center justify-between gap-3">
                          <span className="text-zinc-700 dark:text-zinc-300">{ev.summary}</span>
                          <span className="font-mono text-[11px] text-zinc-500 shrink-0 tabular-nums">
                            {formatDateTime(ev.createdAt)}
                          </span>
                        </div>
                      ))}
                    </div>
                  </div>
                )}
              </div>
            )}
          </>
        )}
      </div>
    </ModalDialog>
  );
}

import { useCallback, useEffect, useState } from 'react';
import {
  AlertCircle,
  AlertTriangle,
  ArrowLeft,
  ArrowRight,
  CheckCircle2,
  Circle,
  Cloud,
  ExternalLink,
  GitBranch,
  Globe,
  HelpCircle,
  Loader2,
  PauseCircle,
  RefreshCw,
  Rocket,
  ShieldCheck,
  SkipForward,
} from 'lucide-react';
import { apiFetch } from '../../lib/api';
import type { NavTab } from '../layout/navigation';
import type {
  CloudflareAccount,
  DeploymentPreflightReport,
  OnboardingStepKey,
  OnboardingStepState,
  PermissionKey,
  Role,
  SiteAppOnboardingRecord,
  SiteAppOnboardingSnapshot,
  SiteAppReadinessReport,
  UnlinkedWorkerSummary,
  WorkerProject,
  WranglerWorkspaceResponse,
} from '../../types/api';
import { Button } from '../ui/Button';
import { FeedbackBanner } from '../ui/FeedbackBanner';
import { FormField, Input, Select } from '../ui/FormControls';
import { ModalDialog } from '../ui/ModalDialog';

interface ApplicationOnboardingWizardProps {
  open: boolean;
  onClose: () => void;
  accounts: CloudflareAccount[];
  projects: WorkerProject[];
  unlinkedWorkers: UnlinkedWorkerSummary[];
  initialProjectId?: string | null;
  initialDraft?: SiteAppOnboardingRecord | null;
  userRole: Role;
  userPermissions?: PermissionKey[];
  onRefreshWorkspace: () => Promise<void>;
  onNavigateTab: (tab: NavTab) => void;
  onOpenProjectSection: (projectId: string, section: 'code' | 'wrangler' | 'bindings' | 'builds' | 'settings') => void;
  onCompleted?: (projectId: string) => void;
}

const DEFAULT_STEPS: Array<{
  stepNumber: number;
  key: OnboardingStepKey;
  title: string;
  description: string;
  required: boolean;
}> = [
  {
    stepNumber: 1,
    key: 'create_connect_app',
    title: 'Create or connect application',
    description: 'Create a new Worker app or connect an existing project / synced Cloudflare Worker.',
    required: true,
  },
  {
    stepNumber: 2,
    key: 'git_repository',
    title: 'Select or connect Git repository',
    description: 'Optionally connect a GitHub repository for automated pull/push deployments.',
    required: false,
  },
  {
    stepNumber: 3,
    key: 'cloudflare_account',
    title: 'Select Cloudflare account',
    description: 'Choose the connected Cloudflare account where this application runs.',
    required: true,
  },
  {
    stepNumber: 4,
    key: 'inspect_config',
    title: 'Inspect application configuration',
    description: 'Review your entry module, compatibility date, and Wrangler configuration.',
    required: true,
  },
  {
    stepNumber: 5,
    key: 'resources_bindings',
    title: 'Configure resources & bindings',
    description: 'Check whether your app needs D1, KV, R2, Queues, or environment variables.',
    required: false,
  },
  {
    stepNumber: 6,
    key: 'domain_routing',
    title: 'Connect domain or Worker URL',
    description: 'Use a Cloudflare workers.dev URL now or connect a custom domain.',
    required: false,
  },
  {
    stepNumber: 7,
    key: 'validate_readiness',
    title: 'Validate readiness',
    description: 'Run the 8-pillar readiness engine to catch configuration or access blockers.',
    required: true,
  },
  {
    stepNumber: 8,
    key: 'review_plan',
    title: 'Review deployment plan',
    description: 'Inspect the build manifest and deployment preflight targets before launching.',
    required: true,
  },
  {
    stepNumber: 9,
    key: 'confirm_deployment',
    title: 'Confirm deployment',
    description: 'Approve binding changes and deploy your application to Cloudflare Workers.',
    required: true,
  },
  {
    stepNumber: 10,
    key: 'verify_deployment',
    title: 'Verify deployed application',
    description: 'Run a live HTTPS health probe and confirm public availability.',
    required: false,
  },
];

function stepStateLabel(state: OnboardingStepState): string {
  switch (state) {
    case 'completed':
      return 'Completed';
    case 'in_progress':
      return 'In progress';
    case 'blocked':
      return 'Blocked';
    case 'unverified':
      return 'Unverified';
    case 'skipped':
      return 'Skipped';
    case 'optional':
      return 'Optional';
    default:
      return 'Required';
  }
}

function stepStateClasses(state: OnboardingStepState): string {
  switch (state) {
    case 'completed':
      return 'text-emerald-700 dark:text-emerald-300';
    case 'blocked':
      return 'text-rose-700 dark:text-rose-300';
    case 'in_progress':
      return 'text-orange-700 dark:text-orange-300';
    case 'unverified':
    case 'skipped':
      return 'text-amber-700 dark:text-amber-300';
    default:
      return 'text-zinc-600 dark:text-zinc-400';
  }
}

export function ApplicationOnboardingWizard({
  open,
  onClose,
  accounts,
  projects,
  unlinkedWorkers,
  initialProjectId,
  initialDraft,
  userRole,
  userPermissions,
  onRefreshWorkspace,
  onNavigateTab,
  onOpenProjectSection,
  onCompleted,
}: ApplicationOnboardingWizardProps) {
  const connectedAccounts = accounts.filter((a) => a.status === 'connected');
  const canModify = userPermissions ? userPermissions.includes('projects.write') : userRole !== 'viewer' && userRole !== 'operator';
  const canDeploy = userPermissions ? userPermissions.includes('workers.deploy') : userRole !== 'viewer';
  const canCheckHealth = userPermissions ? userPermissions.includes('monitoring.write') : userRole !== 'viewer';
  const canProvision = userPermissions
    ? userPermissions.includes('resources.write') && userPermissions.includes('projects.write')
    : userRole === 'org_admin' || userRole === 'super_admin' || userRole === 'developer';

  const [onboardingId, setOnboardingId] = useState<string | null>(initialDraft?.id || null);
  const [projectId, setProjectId] = useState<string | null>(initialProjectId || initialDraft?.projectId || null);
  const [currentStep, setCurrentStep] = useState<number>(initialDraft?.currentStep || 1);
  const [skippedSteps, setSkippedSteps] = useState<OnboardingStepKey[]>(initialDraft?.skippedSteps || []);
  const [stepData, setStepData] = useState<Record<string, unknown>>(initialDraft?.stepData || {});
  const [snapshot, setSnapshot] = useState<SiteAppOnboardingSnapshot | null>(null);

  // Step 1 inputs
  const [createMode, setCreateMode] = useState<'new' | 'existing' | 'worker'>('new');
  const [newAppName, setNewAppName] = useState(initialDraft?.appName || '');
  const [newAppDesc, setNewAppDesc] = useState('');
  const [selectedExistingId, setSelectedExistingId] = useState(projects[0]?.id || '');
  const [selectedInventoryId, setSelectedInventoryId] = useState(unlinkedWorkers[0]?.inventoryId || '');

  // Step 2 (Git) inputs
  const [gitRepoFullName, setGitRepoFullName] = useState('');
  const [gitBranch, setGitBranch] = useState('main');

  // Step 3 (Account) inputs
  const [targetAccountId, setTargetAccountId] = useState(connectedAccounts[0]?.id || '');

  // Step 4-10 live inspection state
  const [wranglerWs, setWranglerWs] = useState<WranglerWorkspaceResponse | null>(null);
  const [readiness, setReadiness] = useState<SiteAppReadinessReport | null>(null);
  const [preflight, setPreflight] = useState<DeploymentPreflightReport | null>(null);
  const [provPreview, setProvPreview] = useState<{
    items: Array<{ bindingName: string; bindingType: string; action: string; detail?: string }>;
  } | null>(null);
  const [healthResult, setHealthResult] = useState<{
    checkStatus: string;
    targetUrl: string;
    httpStatus: number | null;
    responseTimeMs: number | null;
    errorMessage: string | null;
  } | null>(null);

  const [approveBindingsOnDeploy, setApproveBindingsOnDeploy] = useState(true);
  const [confirmDeployChecked, setConfirmDeployChecked] = useState(false);

  const [busy, setBusy] = useState(false);
  const [loadingStepData, setLoadingStepData] = useState(false);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);
  const [recoverySteps, setRecoverySteps] = useState<string[]>([]);
  const [statusNotice, setStatusNotice] = useState<string | null>(null);

  const loadProjectSnapshot = useCallback(
    async (pid: string, jumpToSuggested: boolean) => {
      setLoadingStepData(true);
      try {
        const res = await apiFetch<{ onboarding: SiteAppOnboardingSnapshot }>(
          `/api/sites-apps/${encodeURIComponent(pid)}/onboarding`
        );
        setSnapshot(res.onboarding);
        if (res.onboarding.record) {
          setOnboardingId(res.onboarding.record.id);
          setSkippedSteps(res.onboarding.record.skippedSteps || []);
          setStepData(res.onboarding.record.stepData || {});
          if (typeof res.onboarding.record.stepData?.targetAccountId === 'string') {
            setTargetAccountId(res.onboarding.record.stepData.targetAccountId);
          }
        }
        if (jumpToSuggested && res.onboarding.suggestedNextStep) {
          setCurrentStep(res.onboarding.suggestedNextStep);
        }
      } catch {
        // Non-fatal while initializing
      } finally {
        setLoadingStepData(false);
      }
    },
    []
  );

  useEffect(() => {
    if (!open) return;
    setErrorMsg(null);
    setRecoverySteps([]);
    setStatusNotice(null);
    setConfirmDeployChecked(false);

    const pid = initialProjectId || initialDraft?.projectId || null;
    setOnboardingId(initialDraft?.id || null);
    setProjectId(pid);
    setSkippedSteps(initialDraft?.skippedSteps || []);
    setStepData(initialDraft?.stepData || {});

    if (pid) {
      loadProjectSnapshot(pid, !initialDraft?.currentStep).catch(() => undefined);
      if (initialDraft?.currentStep) {
        setCurrentStep(initialDraft.currentStep);
      }
    } else {
      setSnapshot(null);
      setCurrentStep(initialDraft?.currentStep || 1);
      setNewAppName(initialDraft?.appName || '');
    }
  }, [open, initialProjectId, initialDraft, loadProjectSnapshot]);

  const loadContextualStepData = useCallback(
    async (pid: string, step: number) => {
      if (!pid) return;
      setLoadingStepData(true);
      try {
        if (step === 4 || step === 5 || step === 8) {
          const accountQuery = targetAccountId ? `&accountId=${encodeURIComponent(targetAccountId)}` : '';
          const ws = await apiFetch<WranglerWorkspaceResponse>(
            `/api/wrangler/projects/${encodeURIComponent(pid)}/workspace?environment=production${accountQuery}`
          );
          setWranglerWs(ws);
        }
        if (step === 7 || step === 8) {
          const rRes = await apiFetch<{ readiness: SiteAppReadinessReport }>(
            `/api/sites-apps/${encodeURIComponent(pid)}/readiness?environment=production`
          );
          setReadiness(rRes.readiness);
        }
        if (step === 8 || step === 9) {
          if (targetAccountId) {
            const pfRes = await apiFetch<{ preflight: DeploymentPreflightReport }>('/api/deployments/preflight', {
              method: 'POST',
              body: JSON.stringify({
                projectId: pid,
                environmentName: 'production',
                mode: 'update-existing',
                targets: [{ cloudflareAccountId: targetAccountId }],
              }),
            }).catch(() => ({ preflight: null }));
            if (pfRes.preflight) {
              setPreflight(pfRes.preflight);
            }
          }
        }
      } catch {
        // Contextual failures surface per-action
      } finally {
        setLoadingStepData(false);
      }
    },
    [targetAccountId]
  );

  useEffect(() => {
    if (open && projectId && currentStep >= 4) {
      loadContextualStepData(projectId, currentStep).catch(() => undefined);
    }
  }, [open, projectId, currentStep, loadContextualStepData]);

  const persistProgress = async (opts: {
    status: 'in_progress' | 'paused' | 'completed';
    nextStep?: number;
    nextSkipped?: OnboardingStepKey[];
    nextData?: Record<string, unknown>;
    lastError?: string | null;
    pidOverride?: string | null;
  }) => {
    const pid = opts.pidOverride !== undefined ? opts.pidOverride : projectId;
    const nextStepVal = opts.nextStep ?? currentStep;
    const mergedData = { ...stepData, ...(opts.nextData || {}) };
    setStepData(mergedData);

    if (!canModify) return;

    const payload = {
      id: onboardingId,
      projectId: pid,
      appName: newAppName.trim() || null,
      status: opts.status,
      currentStep: nextStepVal,
      skippedSteps: opts.nextSkipped ?? skippedSteps,
      stepData: mergedData,
      lastError: opts.lastError ?? null,
    };

    if (pid) {
      const res = await apiFetch<{ state: SiteAppOnboardingRecord; onboarding: SiteAppOnboardingSnapshot }>(
        `/api/sites-apps/${encodeURIComponent(pid)}/onboarding`,
        {
          method: 'PUT',
          body: JSON.stringify(payload),
        }
      );
      setOnboardingId(res.state.id);
      setSnapshot(res.onboarding);
    } else {
      const res = await apiFetch<{ state: SiteAppOnboardingRecord }>('/api/sites-apps/onboarding/states', {
        method: 'POST',
        body: JSON.stringify(payload),
      });
      setOnboardingId(res.state.id);
    }
  };

  const handleSaveAndPause = async () => {
    setBusy(true);
    setErrorMsg(null);
    try {
      await persistProgress({ status: 'paused' });
      await onRefreshWorkspace();
      setStatusNotice('Onboarding progress saved. You can resume anytime from Sites & Apps.');
      onClose();
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : 'Could not save onboarding draft');
    } finally {
      setBusy(false);
    }
  };

  const handleStepError = (err: unknown) => {
    const msg = err instanceof Error ? err.message : 'Step operation failed';
    setErrorMsg(msg);
    if (/401|token|unauthorized/i.test(msg)) {
      setRecoverySteps(['Open Cloudflare Accounts and verify or reconnect your API token or OAuth connection.']);
    } else if (/verified email/i.test(msg)) {
      setRecoverySteps(['Verify your user email address in Security & Identity before running sensitive operations.']);
    } else if (/binding|resource/i.test(msg)) {
      setRecoverySteps(['Link or provision missing Cloudflare resources in Step 5 or Projects > Bindings.']);
    } else {
      setRecoverySteps(['Review the message details below, fix any missing configuration, and retry this step.']);
    }
  };

  const handleCompleteStep1 = async () => {
    setBusy(true);
    setErrorMsg(null);
    setRecoverySteps([]);
    try {
      let chosenId = projectId;
      if (!chosenId) {
        if (createMode === 'new') {
          if (!newAppName.trim()) {
            throw new Error('Enter an application name to create your project.');
          }
          const created = await apiFetch<{ project: WorkerProject }>('/api/projects', {
            method: 'POST',
            body: JSON.stringify({
              name: newAppName.trim(),
              description: newAppDesc.trim() || `Guided onboarding app (${newAppName.trim()})`,
              mainModule: 'src/index.ts',
              compatibilityDate: '2026-01-01',
            }),
          });
          chosenId = created.project.id;
        } else if (createMode === 'existing') {
          if (!selectedExistingId) {
            throw new Error('Select an existing project first.');
          }
          chosenId = selectedExistingId;
        } else {
          if (!selectedInventoryId) {
            throw new Error('Select a synced Cloudflare Worker to connect.');
          }
          const connected = await apiFetch<{ projectId: string }>('/api/sites-apps/connect-worker', {
            method: 'POST',
            body: JSON.stringify({ inventoryId: selectedInventoryId }),
          });
          chosenId = connected.projectId;
        }
      }

      setProjectId(chosenId);
      await onRefreshWorkspace();
      await loadProjectSnapshot(chosenId, true);
      await persistProgress({
        status: 'in_progress',
        nextStep: 2,
        pidOverride: chosenId,
      });
      setCurrentStep(2);
    } catch (err) {
      handleStepError(err);
    } finally {
      setBusy(false);
    }
  };

  const handleConnectGit = async () => {
    if (!projectId) return;
    if (!gitRepoFullName.trim()) {
      setErrorMsg('Enter an owner/repo repository name (for example acme/edge-api) or skip this optional step.');
      return;
    }
    setBusy(true);
    setErrorMsg(null);
    try {
      await apiFetch('/api/git/triggers', {
        method: 'POST',
        body: JSON.stringify({
          projectId,
          repoFullName: gitRepoFullName.trim(),
          branchPattern: gitBranch.trim() || 'main',
          environmentName: 'production',
          deployMode: 'update-existing',
          targetAccountIds: targetAccountId ? [targetAccountId] : connectedAccounts[0] ? [connectedAccounts[0].id] : [],
          enabled: true,
        }),
      });
      await persistProgress({
        status: 'in_progress',
        nextStep: 3,
        nextData: { gitRepoFullName: gitRepoFullName.trim(), gitBranch: gitBranch.trim() || 'main' },
      });
      setCurrentStep(3);
    } catch (err) {
      handleStepError(err);
    } finally {
      setBusy(false);
    }
  };

  const handleSelectAccountNext = async () => {
    if (!targetAccountId) {
      setErrorMsg('Select a connected Cloudflare account before continuing.');
      setRecoverySteps(['If no account is listed, connect an API Token or OAuth account in Cloudflare Accounts.']);
      return;
    }
    setBusy(true);
    setErrorMsg(null);
    try {
      await persistProgress({
        status: 'in_progress',
        nextStep: 4,
        nextData: { targetAccountId },
      });
      setCurrentStep(4);
    } catch (err) {
      handleStepError(err);
    } finally {
      setBusy(false);
    }
  };

  const handleConfirmConfigNext = async () => {
    setBusy(true);
    setErrorMsg(null);
    try {
      await persistProgress({
        status: 'in_progress',
        nextStep: 5,
        nextData: { configInspected: true },
      });
      setCurrentStep(5);
    } catch (err) {
      handleStepError(err);
    } finally {
      setBusy(false);
    }
  };

  const handlePreviewProvisioning = async () => {
    if (!projectId || !targetAccountId) return;
    setBusy(true);
    setErrorMsg(null);
    try {
      const res = await apiFetch<{
        items?: Array<{ bindingName: string; bindingType: string; action: string; detail?: string }>;
        plan?: Array<{ bindingName: string; bindingType: string; action: string; detail?: string }>;
      }>(`/api/wrangler/projects/${encodeURIComponent(projectId)}/provisioning/plan`, {
        method: 'POST',
        body: JSON.stringify({
          cloudflareAccountId: targetAccountId,
          environmentName: 'production',
          recordRun: false,
        }),
      });
      setProvPreview({ items: res.items || res.plan || [] });
    } catch (err) {
      handleStepError(err);
    } finally {
      setBusy(false);
    }
  };

  const handleExecuteProvisioning = async () => {
    if (!projectId || !targetAccountId) return;
    setBusy(true);
    setErrorMsg(null);
    try {
      await apiFetch(`/api/wrangler/projects/${encodeURIComponent(projectId)}/provisioning/execute`, {
        method: 'POST',
        body: JSON.stringify({
          cloudflareAccountId: targetAccountId,
          environmentName: 'production',
          confirm: true,
        }),
      });
      setStatusNotice('Missing Cloudflare bindings provisioned and verified.');
      await loadContextualStepData(projectId, 5);
    } catch (err) {
      handleStepError(err);
    } finally {
      setBusy(false);
    }
  };

  const handleSkipOptionalStep = async (stepKey: OnboardingStepKey, nextStep: number) => {
    const def = DEFAULT_STEPS.find((s) => s.key === stepKey);
    if (def?.required) {
      setErrorMsg(`Step ${def.stepNumber} (${def.title}) is required and cannot be skipped.`);
      return;
    }
    setBusy(true);
    setErrorMsg(null);
    try {
      const nextSkipped = Array.from(new Set([...skippedSteps, stepKey]));
      setSkippedSteps(nextSkipped);
      await persistProgress({
        status: 'in_progress',
        nextStep,
        nextSkipped,
      });
      setCurrentStep(nextStep);
    } catch (err) {
      handleStepError(err);
    } finally {
      setBusy(false);
    }
  };

  const handleDeployNow = async () => {
    if (!projectId) return;
    if (!confirmDeployChecked) {
      setErrorMsg('Please confirm the deployment action checkbox before deploying.');
      return;
    }
    setBusy(true);
    setErrorMsg(null);
    setRecoverySteps([]);
    try {
      await apiFetch('/api/deployments/one-click', {
        method: 'POST',
        body: JSON.stringify({
          projectId,
          environmentName: 'production',
          mode: 'update-existing',
          targetAccountIds: targetAccountId ? [targetAccountId] : undefined,
          approvePendingBindings: approveBindingsOnDeploy,
          commitMessage: 'Deployed via Guided Application Onboarding',
        }),
      });
      await onRefreshWorkspace();
      await persistProgress({
        status: 'in_progress',
        nextStep: 10,
        nextData: { planReviewed: true },
      });
      setStatusNotice('Deployment triggered cleanly. Run a live website verification check below.');
      setCurrentStep(10);
    } catch (err) {
      handleStepError(err);
    } finally {
      setBusy(false);
    }
  };

  const handleRunVerificationCheck = async () => {
    if (!projectId) return;
    setBusy(true);
    setErrorMsg(null);
    try {
      const res = await apiFetch<{
        check: {
          checkStatus: string;
          targetUrl: string;
          httpStatus: number | null;
          responseTimeMs: number | null;
          errorMessage: string | null;
        };
      }>(`/api/sites-apps/${encodeURIComponent(projectId)}/health-check`, {
        method: 'POST',
        body: JSON.stringify({}),
      });
      setHealthResult(res.check);
      await persistProgress({
        status: res.check.checkStatus === 'succeeded' ? 'completed' : 'in_progress',
        nextStep: 10,
      });
      await onRefreshWorkspace();
    } catch (err) {
      handleStepError(err);
    } finally {
      setBusy(false);
    }
  };

  const handleFinishWizard = async () => {
    if (!projectId) {
      onClose();
      return;
    }
    setBusy(true);
    try {
      await persistProgress({ status: 'completed', nextStep: 10 });
      await onRefreshWorkspace();
      onCompleted?.(projectId);
      onClose();
    } catch (err) {
      handleStepError(err);
    } finally {
      setBusy(false);
    }
  };

  const stepList = snapshot?.steps || DEFAULT_STEPS.map((s) => ({
    ...s,
    status: (s.required ? 'required' : 'optional') as OnboardingStepState,
    detail: s.description,
    plainLanguageError: null,
    recoveryGuidance: [] as string[],
  }));

  const activeDef = stepList.find((s) => s.stepNumber === currentStep) || stepList[0];

  return (
    <ModalDialog
      open={open}
      onClose={onClose}
      title="Guided Application Onboarding"
      subtitle="Move smoothly from code to live verified URL using ClareOS deployment, domain, and readiness checks."
      maxWidthClass="max-w-4xl"
      preventClose={busy}
      footer={
        <div className="w-full flex flex-wrap items-center justify-between gap-2">
          <div className="flex items-center gap-2">
            {currentStep > 1 && (
              <Button
                variant="outline"
                size="sm"
                disabled={busy}
                onClick={() => {
                  setErrorMsg(null);
                  setCurrentStep((s) => Math.max(1, s - 1));
                }}
              >
                <ArrowLeft className="w-3.5 h-3.5" aria-hidden="true" />
                <span>Previous</span>
              </Button>
            )}
            {canModify && (
              <Button variant="ghost" size="sm" disabled={busy} onClick={handleSaveAndPause}>
                <PauseCircle className="w-3.5 h-3.5" aria-hidden="true" />
                <span>Save &amp; Continue Later</span>
              </Button>
            )}
          </div>

          <div className="flex items-center gap-2">
            {currentStep < 10 && !activeDef.required && projectId && (
              <Button
                variant="outline"
                size="sm"
                disabled={busy}
                onClick={() => handleSkipOptionalStep(activeDef.key, currentStep + 1)}
              >
                <SkipForward className="w-3.5 h-3.5" aria-hidden="true" />
                <span>Skip optional step</span>
              </Button>
            )}

            {currentStep === 1 && (
              <Button variant="primary" size="sm" loading={busy} onClick={handleCompleteStep1}>
                <span>{projectId ? 'Continue with Project' : 'Create / Connect & Continue'}</span>
                <ArrowRight className="w-3.5 h-3.5" aria-hidden="true" />
              </Button>
            )}
            {currentStep === 2 && projectId && (
              <Button variant="primary" size="sm" loading={busy} onClick={handleConnectGit}>
                <GitBranch className="w-3.5 h-3.5" aria-hidden="true" />
                <span>Connect Git &amp; Continue</span>
              </Button>
            )}
            {currentStep === 3 && (
              <Button variant="primary" size="sm" loading={busy} onClick={handleSelectAccountNext}>
                <span>Save Account &amp; Continue</span>
                <ArrowRight className="w-3.5 h-3.5" aria-hidden="true" />
              </Button>
            )}
            {currentStep === 4 && (
              <Button variant="primary" size="sm" loading={busy} onClick={handleConfirmConfigNext}>
                <span>Confirm Configuration</span>
                <ArrowRight className="w-3.5 h-3.5" aria-hidden="true" />
              </Button>
            )}
            {currentStep === 5 && (
              <Button
                variant="primary"
                size="sm"
                loading={busy}
                onClick={async () => {
                  await persistProgress({
                    status: 'in_progress',
                    nextStep: 6,
                    nextData: { bindingsReviewed: true },
                  });
                  setCurrentStep(6);
                }}
              >
                <span>Continue to Routing</span>
                <ArrowRight className="w-3.5 h-3.5" aria-hidden="true" />
              </Button>
            )}
            {currentStep === 6 && (
              <Button
                variant="primary"
                size="sm"
                loading={busy}
                onClick={async () => {
                  await persistProgress({
                    status: 'in_progress',
                    nextStep: 7,
                    nextData: { domainChoice: stepData.domainChoice || 'workers_dev' },
                  });
                  setCurrentStep(7);
                }}
              >
                <span>Continue to Readiness</span>
                <ArrowRight className="w-3.5 h-3.5" aria-hidden="true" />
              </Button>
            )}
            {currentStep === 7 && (
              <Button
                variant="primary"
                size="sm"
                loading={busy}
                disabled={Boolean(readiness && readiness.counts.blocked > 0)}
                onClick={async () => {
                  await persistProgress({
                    status: 'in_progress',
                    nextStep: 8,
                    nextData: { readinessValidated: true },
                  });
                  setCurrentStep(8);
                }}
              >
                <span>Proceed to Plan Review</span>
                <ArrowRight className="w-3.5 h-3.5" aria-hidden="true" />
              </Button>
            )}
            {currentStep === 8 && (
              <Button
                variant="primary"
                size="sm"
                loading={busy}
                onClick={async () => {
                  await persistProgress({
                    status: 'in_progress',
                    nextStep: 9,
                    nextData: { planReviewed: true },
                  });
                  setCurrentStep(9);
                }}
              >
                <span>Continue to Deployment</span>
                <ArrowRight className="w-3.5 h-3.5" aria-hidden="true" />
              </Button>
            )}
            {currentStep === 9 && (
              <Button
                variant="primary"
                size="sm"
                loading={busy}
                disabled={!canDeploy || !confirmDeployChecked}
                onClick={handleDeployNow}
              >
                <Rocket className="w-3.5 h-3.5" aria-hidden="true" />
                <span>Confirm &amp; Deploy</span>
              </Button>
            )}
            {currentStep === 10 && (
              <Button variant="primary" size="sm" loading={busy} onClick={handleFinishWizard}>
                <CheckCircle2 className="w-3.5 h-3.5" aria-hidden="true" />
                <span>Done</span>
              </Button>
            )}
          </div>
        </div>
      }
    >
      <div className="grid grid-cols-1 lg:grid-cols-12 gap-5">
        {/* Stepper Sidebar */}
        <aside className="lg:col-span-4 border-b lg:border-b-0 lg:border-r border-zinc-200 dark:border-zinc-800 pb-4 lg:pb-0 lg:pr-4 space-y-1.5">
          <div className="text-xs font-medium text-zinc-500 dark:text-zinc-400 pb-1">
            Progress · {snapshot ? `${snapshot.completedCount}/${snapshot.totalSteps}` : `${currentStep}/10`} steps
          </div>
          {stepList.map((s) => {
            const active = s.stepNumber === currentStep;
            const clickable = Boolean(projectId || s.stepNumber === 1);
            return (
              <button
                key={s.key}
                type="button"
                disabled={!clickable}
                onClick={() => {
                  setErrorMsg(null);
                  setCurrentStep(s.stepNumber);
                }}
                className={`w-full text-left px-2.5 py-2 rounded-lg border transition-colors flex items-start gap-2.5 ${
                  active
                    ? 'border-orange-300 dark:border-orange-500/40 bg-orange-50/70 dark:bg-orange-500/10'
                    : 'border-transparent hover:bg-zinc-50 dark:hover:bg-zinc-800/60'
                } disabled:opacity-50`}
              >
                <span className="mt-0.5 shrink-0">
                  {s.status === 'completed' ? (
                    <CheckCircle2 className="w-4 h-4 text-emerald-600 dark:text-emerald-400" aria-hidden="true" />
                  ) : s.status === 'blocked' ? (
                    <AlertCircle className="w-4 h-4 text-rose-600 dark:text-rose-400" aria-hidden="true" />
                  ) : (
                    <Circle
                      className={`w-4 h-4 ${active ? 'text-orange-600 dark:text-orange-400' : 'text-zinc-400 dark:text-zinc-500'}`}
                      aria-hidden="true"
                    />
                  )}
                </span>
                <span className="min-w-0 flex-1">
                  <span className="block text-xs font-semibold text-zinc-950 dark:text-zinc-50 truncate">
                    {s.stepNumber}. {s.title}
                  </span>
                  <span className={`block text-[11px] ${stepStateClasses(s.status)}`}>
                    {stepStateLabel(s.status)} {s.required ? '· Required' : '· Optional'}
                  </span>
                </span>
              </button>
            );
          })}
        </aside>

        {/* Active Step Content */}
        <div className="lg:col-span-8 space-y-4">
          <div className="flex items-start justify-between gap-3">
            <div>
              <div className="text-xs font-medium text-zinc-500 dark:text-zinc-400">
                Step {activeDef.stepNumber} of 10 · {activeDef.required ? 'Required' : 'Optional'}
              </div>
              <h3 className="text-base font-semibold text-zinc-950 dark:text-zinc-50 mt-0.5">
                {activeDef.title}
              </h3>
              <p className="text-xs text-zinc-600 dark:text-zinc-400 mt-1">{activeDef.detail}</p>
            </div>
            {loadingStepData && (
              <Loader2 className="w-4 h-4 animate-spin text-orange-600 dark:text-orange-400 shrink-0" />
            )}
          </div>

          {statusNotice && (
            <FeedbackBanner
              variant="success"
              message={statusNotice}
              onDismiss={() => setStatusNotice(null)}
            />
          )}

          {errorMsg && (
            <FeedbackBanner
              variant="error"
              title="Action needed"
              message={errorMsg}
              onDismiss={() => setErrorMsg(null)}
              action={
                recoverySteps.length > 0 ? (
                  <span className="text-xs text-rose-800 dark:text-rose-200">{recoverySteps[0]}</span>
                ) : undefined
              }
            />
          )}

          {/* Step 1: Create or Connect */}
          {currentStep === 1 && (
            <div className="space-y-4">
              {projectId ? (
                <div className="p-3.5 rounded-lg border border-emerald-200 dark:border-emerald-900/60 bg-emerald-50/50 dark:bg-emerald-950/20 text-xs text-emerald-900 dark:text-emerald-200 space-y-1">
                  <div className="font-semibold">
                    Application selected: {projects.find((p) => p.id === projectId)?.name || newAppName || projectId}
                  </div>
                  <p>Completed prerequisites are detected automatically — advance directly to any remaining step.</p>
                </div>
              ) : (
                <>
                  <div className="grid grid-cols-3 gap-2">
                    {[
                      { id: 'new' as const, label: 'Create New App' },
                      { id: 'existing' as const, label: 'Existing Project' },
                      { id: 'worker' as const, label: 'Connect CF Worker' },
                    ].map((opt) => (
                      <button
                        key={opt.id}
                        type="button"
                        onClick={() => setCreateMode(opt.id)}
                        className={`px-3 py-2 rounded-lg border text-xs font-medium transition-colors ${
                          createMode === opt.id
                            ? 'border-orange-400 dark:border-orange-500/50 bg-orange-50/80 dark:bg-orange-500/15 text-zinc-950 dark:text-zinc-50'
                            : 'border-zinc-200 dark:border-zinc-800 text-zinc-600 dark:text-zinc-400 hover:bg-zinc-50 dark:hover:bg-zinc-900'
                        }`}
                      >
                        {opt.label}
                      </button>
                    ))}
                  </div>

                  {createMode === 'new' && (
                    <div className="space-y-3">
                      <FormField label="Application Name" required id="onboard-app-name">
                        <Input
                          id="onboard-app-name"
                          value={newAppName}
                          onChange={(e) => setNewAppName(e.target.value)}
                          placeholder="marketing-site"
                        />
                      </FormField>
                      <FormField label="Description" id="onboard-app-desc">
                        <Input
                          id="onboard-app-desc"
                          value={newAppDesc}
                          onChange={(e) => setNewAppDesc(e.target.value)}
                          placeholder="Public edge site or API worker"
                        />
                      </FormField>
                    </div>
                  )}

                  {createMode === 'existing' && (
                    <FormField label="Select Existing ClareOS Project" id="onboard-existing-proj">
                      <Select
                        id="onboard-existing-proj"
                        value={selectedExistingId}
                        onChange={(e) => setSelectedExistingId(e.target.value)}
                      >
                        {projects.length === 0 ? (
                          <option value="">No existing projects found</option>
                        ) : (
                          projects.map((p) => (
                            <option key={p.id} value={p.id}>
                              {p.name} ({p.slug})
                            </option>
                          ))
                        )}
                      </Select>
                    </FormField>
                  )}

                  {createMode === 'worker' && (
                    <FormField label="Select Synced Cloudflare Worker" id="onboard-worker-inv">
                      <Select
                        id="onboard-worker-inv"
                        value={selectedInventoryId}
                        onChange={(e) => setSelectedInventoryId(e.target.value)}
                      >
                        {unlinkedWorkers.length === 0 ? (
                          <option value="">All synced Workers are already connected</option>
                        ) : (
                          unlinkedWorkers.map((w) => (
                            <option key={w.inventoryId} value={w.inventoryId}>
                              {w.scriptName} · {w.accountName}
                            </option>
                          ))
                        )}
                      </Select>
                    </FormField>
                  )}
                </>
              )}
            </div>
          )}

          {/* Step 2: Git Repository */}
          {currentStep === 2 && (
            <div className="space-y-3">
              <p className="text-xs text-zinc-600 dark:text-zinc-400">
                Link a GitHub repository so pushes trigger automated releases, or skip to author code directly inside Projects IDE.
              </p>
              <FormField label="GitHub Repository (owner/repo)" id="onboard-git-repo">
                <Input
                  id="onboard-git-repo"
                  value={gitRepoFullName}
                  onChange={(e) => setGitRepoFullName(e.target.value)}
                  placeholder="acme/edge-app"
                />
              </FormField>
              <FormField label="Branch Pattern" id="onboard-git-branch">
                <Input
                  id="onboard-git-branch"
                  value={gitBranch}
                  onChange={(e) => setGitBranch(e.target.value)}
                  placeholder="main"
                />
              </FormField>
              <div className="flex flex-wrap gap-2 pt-1">
                <Button
                  variant="outline"
                  size="sm"
                  onClick={() => {
                    onClose();
                    onNavigateTab('cicd');
                  }}
                >
                  <GitBranch className="w-3.5 h-3.5" aria-hidden="true" />
                  <span>Open Full Git Auto-Deploy Settings</span>
                </Button>
              </div>
            </div>
          )}

          {/* Step 3: Cloudflare Account */}
          {currentStep === 3 && (
            <div className="space-y-3">
              {connectedAccounts.length === 0 ? (
                <FeedbackBanner
                  variant="warning"
                  title="No connected Cloudflare account"
                  message="Connect a Cloudflare API Token or OAuth 2.0 account before deploying this application."
                  action={
                    <Button
                      variant="primary"
                      size="xs"
                      onClick={() => {
                        onClose();
                        onNavigateTab('accounts');
                      }}
                    >
                      <Cloud className="w-3.5 h-3.5" aria-hidden="true" />
                      <span>Connect Account</span>
                    </Button>
                  }
                />
              ) : (
                <FormField label="Target Cloudflare Account" required id="onboard-cf-acct">
                  <Select
                    id="onboard-cf-acct"
                    value={targetAccountId}
                    onChange={(e) => setTargetAccountId(e.target.value)}
                  >
                    {connectedAccounts.map((a) => (
                      <option key={a.id} value={a.id}>
                        {a.alias ? `${a.alias} (${a.accountName})` : a.accountName} · {a.authType}
                      </option>
                    ))}
                  </Select>
                </FormField>
              )}
            </div>
          )}

          {/* Step 4: Inspect Configuration */}
          {currentStep === 4 && (
            <div className="space-y-3">
              {wranglerWs ? (
                <div className="rounded-lg border border-zinc-200 dark:border-zinc-800 divide-y divide-zinc-200 dark:divide-zinc-800 text-xs">
                  <div className="p-3 flex items-center justify-between">
                    <span className="text-zinc-500 dark:text-zinc-400">Entry Module</span>
                    <span className="font-mono font-medium text-zinc-950 dark:text-zinc-50">
                      {wranglerWs.project.mainModule}
                    </span>
                  </div>
                  <div className="p-3 flex items-center justify-between">
                    <span className="text-zinc-500 dark:text-zinc-400">Compatibility Date</span>
                    <span className="font-mono font-medium text-zinc-950 dark:text-zinc-50">
                      {wranglerWs.project.compatibilityDate}
                    </span>
                  </div>
                  <div className="p-3 flex items-center justify-between">
                    <span className="text-zinc-500 dark:text-zinc-400">Validation Status</span>
                    <span
                      className={`font-medium ${
                        wranglerWs.validation.valid
                          ? 'text-emerald-700 dark:text-emerald-300'
                          : 'text-rose-700 dark:text-rose-300'
                      }`}
                    >
                      {wranglerWs.validation.valid
                        ? 'Valid configuration'
                        : `${wranglerWs.validation.errors.length} error(s)`}
                    </span>
                  </div>
                </div>
              ) : (
                <p className="text-xs text-zinc-500 dark:text-zinc-400">Loading project Wrangler configuration...</p>
              )}

              {projectId && (
                <Button
                  variant="outline"
                  size="sm"
                  onClick={() => {
                    onClose();
                    onOpenProjectSection(projectId, 'wrangler');
                  }}
                >
                  <span>Edit in Projects Wrangler Workspace</span>
                  <ExternalLink className="w-3.5 h-3.5" aria-hidden="true" />
                </Button>
              )}
            </div>
          )}

          {/* Step 5: Resources & Bindings */}
          {currentStep === 5 && (
            <div className="space-y-3">
              {wranglerWs && wranglerWs.dependencyDetection.missingDeclaredBindings.length > 0 && (
                <FeedbackBanner
                  variant="warning"
                  title="Undeclared code bindings detected"
                  message={`Code references env bindings not declared yet: ${wranglerWs.dependencyDetection.missingDeclaredBindings.join(', ')}`}
                />
              )}

              {wranglerWs && wranglerWs.bindingDiagnostics.length > 0 ? (
                <div className="rounded-lg border border-zinc-200 dark:border-zinc-800 divide-y divide-zinc-200 dark:divide-zinc-800 text-xs">
                  {wranglerWs.bindingDiagnostics.map((b, idx) => (
                    <div key={`${b.bindingName}-${idx}`} className="p-3 flex items-center justify-between gap-2">
                      <div>
                        <div className="font-mono font-medium text-zinc-950 dark:text-zinc-50">
                          {b.bindingName} ({b.bindingType})
                        </div>
                        <div className="text-zinc-500 dark:text-zinc-400">{b.message}</div>
                      </div>
                      <span
                        className={`font-medium whitespace-nowrap ${
                          b.status === 'valid'
                            ? 'text-emerald-700 dark:text-emerald-300'
                            : b.status === 'warning'
                              ? 'text-amber-700 dark:text-amber-300'
                              : 'text-rose-700 dark:text-rose-300'
                        }`}
                      >
                        {b.status}
                      </span>
                    </div>
                  ))}
                </div>
              ) : (
                <p className="text-xs text-zinc-600 dark:text-zinc-400">
                  No external D1, KV, R2, or Queue bindings are configured yet. If your Worker is stateless, continue directly.
                </p>
              )}

              <div className="flex flex-wrap gap-2">
                {projectId && targetAccountId && (
                  <Button variant="outline" size="sm" loading={busy} onClick={handlePreviewProvisioning}>
                    <span>Check Missing Resources Plan</span>
                  </Button>
                )}
                {canProvision && provPreview && provPreview.items.length > 0 && (
                  <Button variant="warning" size="sm" loading={busy} onClick={handleExecuteProvisioning}>
                    <span>Provision Missing Resources</span>
                  </Button>
                )}
                {projectId && (
                  <Button
                    variant="ghost"
                    size="sm"
                    onClick={() => {
                      onClose();
                      onOpenProjectSection(projectId, 'bindings');
                    }}
                  >
                    <span>Manage Bindings in Projects</span>
                  </Button>
                )}
              </div>
            </div>
          )}

          {/* Step 6: Domain & Routing */}
          {currentStep === 6 && (
            <div className="space-y-3">
              <p className="text-xs text-zinc-600 dark:text-zinc-400">
                Choose how visitors reach this application. You can launch on Cloudflare&apos;s <span className="font-mono">workers.dev</span> subdomain immediately or attach a custom domain via Domains &amp; Routing.
              </p>
              <div className="grid grid-cols-1 sm:grid-cols-2 gap-2.5">
                <button
                  type="button"
                  onClick={() => setStepData((prev) => ({ ...prev, domainChoice: 'workers_dev' }))}
                  className={`p-3 rounded-lg border text-left transition-colors ${
                    (stepData.domainChoice || 'workers_dev') === 'workers_dev'
                      ? 'border-orange-400 dark:border-orange-500/50 bg-orange-50/70 dark:bg-orange-500/10'
                      : 'border-zinc-200 dark:border-zinc-800'
                  }`}
                >
                  <div className="text-xs font-semibold text-zinc-950 dark:text-zinc-50">
                    Use Worker URL (workers.dev)
                  </div>
                  <div className="text-[11px] text-zinc-500 dark:text-zinc-400 mt-0.5">
                    Zero DNS setup required. Add a custom domain later anytime.
                  </div>
                </button>
                <button
                  type="button"
                  onClick={() => {
                    onClose();
                    onNavigateTab('domains');
                  }}
                  className="p-3 rounded-lg border border-zinc-200 dark:border-zinc-800 hover:bg-zinc-50 dark:hover:bg-zinc-900 text-left transition-colors"
                >
                  <div className="text-xs font-semibold text-zinc-950 dark:text-zinc-50 flex items-center gap-1.5">
                    <Globe className="w-3.5 h-3.5" aria-hidden="true" />
                    <span>Connect Custom Domain</span>
                  </div>
                  <div className="text-[11px] text-zinc-500 dark:text-zinc-400 mt-0.5">
                    Open the Domains &amp; DNS guided connection wizard.
                  </div>
                </button>
              </div>
            </div>
          )}

          {/* Step 7: Validate Readiness */}
          {currentStep === 7 && (
            <div className="space-y-3">
              {readiness ? (
                <div className="rounded-lg border border-zinc-200 dark:border-zinc-800 divide-y divide-zinc-200 dark:divide-zinc-800 text-xs">
                  {readiness.items.map((item) => (
                    <div key={item.pillar} className="p-3 flex items-start justify-between gap-3">
                      <div className="space-y-0.5">
                        <div className="font-semibold text-zinc-950 dark:text-zinc-50">{item.label}</div>
                        <div className="text-zinc-600 dark:text-zinc-400">{item.summary}</div>
                        {item.recoveryGuidance && (
                          <div className="text-[11px] text-amber-700 dark:text-amber-300">
                            Guidance: {item.recoveryGuidance}
                          </div>
                        )}
                      </div>
                      <span
                        className={`font-medium whitespace-nowrap ${
                          item.status === 'ready'
                            ? 'text-emerald-700 dark:text-emerald-300'
                            : item.status === 'blocked'
                              ? 'text-rose-700 dark:text-rose-300'
                              : item.status === 'needs_attention'
                                ? 'text-amber-700 dark:text-amber-300'
                                : 'text-zinc-500 dark:text-zinc-400'
                        }`}
                      >
                        {item.status.replace(/_/g, ' ')}
                      </span>
                    </div>
                  ))}
                </div>
              ) : (
                <p className="text-xs text-zinc-500 dark:text-zinc-400">Evaluating readiness pillars...</p>
              )}
              {projectId && (
                <Button
                  variant="outline"
                  size="sm"
                  onClick={() => loadContextualStepData(projectId, 7)}
                >
                  <RefreshCw className="w-3.5 h-3.5" aria-hidden="true" />
                  <span>Re-run Readiness Checks</span>
                </Button>
              )}
            </div>
          )}

          {/* Step 8: Review Plan */}
          {currentStep === 8 && (
            <div className="space-y-3">
              {wranglerWs && (
                <div className="p-3.5 rounded-lg border border-zinc-200 dark:border-zinc-800 text-xs space-y-1.5">
                  <div className="font-semibold text-zinc-950 dark:text-zinc-50">Build &amp; Source Plan</div>
                  <div className="text-zinc-600 dark:text-zinc-400">
                    Entry: <span className="font-mono">{wranglerWs.project.mainModule}</span> · Build readiness:{' '}
                    <span className="font-mono">{wranglerWs.manifest.readiness}</span>
                  </div>
                </div>
              )}

              {preflight ? (
                <div className="rounded-lg border border-zinc-200 dark:border-zinc-800 divide-y divide-zinc-200 dark:divide-zinc-800 text-xs">
                  {preflight.checks.map((chk) => (
                    <div key={chk.id} className="p-2.5 flex items-center justify-between gap-2">
                      <div>
                        <span className="font-medium text-zinc-950 dark:text-zinc-50">{chk.label}</span>
                        <span className="text-zinc-500 dark:text-zinc-400"> · {chk.detail}</span>
                      </div>
                      <span
                        className={`font-mono font-medium ${
                          chk.status === 'pass'
                            ? 'text-emerald-700 dark:text-emerald-300'
                            : chk.status === 'fail'
                              ? 'text-rose-700 dark:text-rose-300'
                              : 'text-amber-700 dark:text-amber-300'
                        }`}
                      >
                        {chk.status}
                      </span>
                    </div>
                  ))}
                </div>
              ) : (
                <p className="text-xs text-zinc-500 dark:text-zinc-400">
                  Preflight targets are verified on deployment confirmation using your selected Cloudflare account.
                </p>
              )}
            </div>
          )}

          {/* Step 9: Confirm Deployment */}
          {currentStep === 9 && (
            <div className="space-y-3">
              {!canDeploy ? (
                <FeedbackBanner
                  variant="warning"
                  title="Deployment permission required"
                  message="Your current workspace role does not include workers.deploy permission."
                />
              ) : (
                <>
                  <div className="p-3.5 rounded-lg border border-zinc-200 dark:border-zinc-800 space-y-2.5 text-xs">
                    <label className="flex items-start gap-2.5 cursor-pointer">
                      <input
                        type="checkbox"
                        checked={approveBindingsOnDeploy}
                        onChange={(e) => setApproveBindingsOnDeploy(e.target.checked)}
                        className="mt-0.5 rounded border-zinc-300 dark:border-zinc-700"
                      />
                      <span className="text-zinc-700 dark:text-zinc-300">
                        Automatically approve pending project resource bindings for this deployment.
                      </span>
                    </label>
                    <label className="flex items-start gap-2.5 cursor-pointer">
                      <input
                        type="checkbox"
                        checked={confirmDeployChecked}
                        onChange={(e) => setConfirmDeployChecked(e.target.checked)}
                        className="mt-0.5 rounded border-zinc-300 dark:border-zinc-700"
                      />
                      <span className="font-medium text-zinc-950 dark:text-zinc-50">
                        I confirm deploying this Worker revision to Cloudflare account{' '}
                        <span className="font-mono">
                          {connectedAccounts.find((a) => a.id === targetAccountId)?.accountName || 'default target'}
                        </span>
                        .
                      </span>
                    </label>
                  </div>
                </>
              )}
            </div>
          )}

          {/* Step 10: Verify Deployed Application */}
          {currentStep === 10 && (
            <div className="space-y-3">
              <p className="text-xs text-zinc-600 dark:text-zinc-400">
                Run a real HTTP/HTTPS availability check against your application&apos;s live URL. If your environment is isolated or no public URL is reachable yet, ClareOS clearly marks the check as unavailable rather than assuming health.
              </p>

              <div className="flex flex-wrap items-center gap-2">
                <Button
                  variant="primary"
                  size="sm"
                  loading={busy}
                  disabled={!canCheckHealth || !projectId}
                  onClick={handleRunVerificationCheck}
                >
                  <ShieldCheck className="w-3.5 h-3.5" aria-hidden="true" />
                  <span>Run Live Health Verification</span>
                </Button>
              </div>

              {healthResult && (
                <div className="p-3.5 rounded-lg border border-zinc-200 dark:border-zinc-800 text-xs space-y-1">
                  <div className="flex items-center justify-between">
                    <span className="font-semibold text-zinc-950 dark:text-zinc-50">
                      Result: {healthResult.checkStatus}
                    </span>
                    <span className="font-mono tabular-nums text-zinc-500 dark:text-zinc-400">
                      {healthResult.httpStatus ? `HTTP ${healthResult.httpStatus}` : 'No HTTP response'}
                      {healthResult.responseTimeMs != null ? ` · ${healthResult.responseTimeMs}ms` : ''}
                    </span>
                  </div>
                  <div className="font-mono text-[11px] text-zinc-500 dark:text-zinc-400 truncate">
                    {healthResult.targetUrl}
                  </div>
                  {healthResult.errorMessage && (
                    <div className="text-rose-700 dark:text-rose-300 pt-1 flex items-start gap-1.5">
                      <AlertTriangle className="w-3.5 h-3.5 shrink-0 mt-0.5" aria-hidden="true" />
                      <span>{healthResult.errorMessage}</span>
                    </div>
                  )}
                </div>
              )}

              {!healthResult && (
                <div className="flex items-center gap-2 text-xs text-zinc-500 dark:text-zinc-400">
                  <HelpCircle className="w-3.5 h-3.5 shrink-0" aria-hidden="true" />
                  <span>No verification probe has run in this session yet.</span>
                </div>
              )}
            </div>
          )}
        </div>
      </div>
    </ModalDialog>
  );
}

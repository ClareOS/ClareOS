// @vitest-environment jsdom
import React from 'react';
import { cleanup, fireEvent, render, screen, waitFor } from '@testing-library/react';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { ApplicationDetailPanel } from '../src/components/sites/ApplicationDetailPanel';
import { GuidedInstallWizardModal } from '../src/components/sites/GuidedInstallWizardModal';
import { SitesAppsView } from '../src/components/sites/SitesAppsView';
import { TemplatesLibraryPanel } from '../src/components/sites/TemplatesLibraryPanel';
import { ToastProvider } from '../src/components/ui/ToastProvider';
import type {
  ApplicationInstallationRecord,
  ApplicationTemplateRecord,
  ApplicationTemplateVersionRecord,
  CloudflareAccount,
  InstallationDetailResponse,
  InstallationLifecycleStatus,
  SiteAppOverviewResponse,
  SiteAppSummary,
  SitesAppsListResponse,
  WorkerProject,
} from '../src/types/api';

const apiFetchMock = vi.fn();

vi.mock('../src/lib/api', async () => {
  const actual = await vi.importActual<typeof import('../src/lib/api')>('../src/lib/api');
  return {
    ...actual,
    apiFetch: (...args: unknown[]) => apiFetchMock(...args),
  };
});

function buildVersion(templateId: string): ApplicationTemplateVersionRecord {
  const now = new Date().toISOString();
  return {
    id: `${templateId}-v1`,
    templateId,
    versionNumber: 1,
    changelog: 'Curated platform release',
    compatibilityRequirements: {
      runtime: 'cloudflare-workers',
      framework: 'Hono + D1',
      minCompatibilityDate: '2025-01-01',
      previewCompatible: true,
    },
    blueprint: {
      category: 'api',
      applicationType: 'worker-api',
      compatibility: {
        runtime: 'cloudflare-workers',
        framework: 'Hono + D1',
        minCompatibilityDate: '2025-01-01',
        previewCompatible: true,
      },
      runtime: {
        mainModule: 'src/index.ts',
        compatibilityDate: '2026-01-01',
        compatibilityFlags: ['nodejs_compat'],
        observabilityEnabled: true,
      },
      wrangler: { format: 'toml', preservedUnknown: {} },
      resources: [
        {
          bindingName: 'DB',
          bindingType: 'd1',
          defaultNameTemplate: '{{slug}}-db',
          parameterKey: 'db_name',
          description: 'Primary D1 database',
          required: true,
        },
      ],
      envVars: [
        {
          name: 'LOG_LEVEL',
          defaultValue: 'info',
          parameterKey: 'log_level',
          description: 'Runtime log verbosity',
          required: false,
        },
      ],
      secretDeclarations: [
        {
          name: 'API_BEARER_SECRET',
          description: 'API signing secret',
          required: true,
          placeholderHint: 'Enter bearer secret',
        },
      ],
      routing: { mode: 'workers_dev', supportsWorkersDev: true },
      deploymentSettings: {
        defaultEnvironment: 'production',
        deployMode: 'create-new',
        autoCreateInitialRevision: true,
      },
      gitReference: null,
      parameters: [
        {
          key: 'app_name',
          label: 'Application Name',
          type: 'string',
          required: true,
          defaultValue: 'Platform Edge API',
          target: 'app_name',
        },
      ],
      starterFiles: [{ filePath: 'src/index.ts', contentText: 'export default { fetch() { return new Response("ok"); } };' }],
      setupInstructions: 'Supply API_BEARER_SECRET before deploying.',
    },
    validation: { valid: true, errors: [], warnings: [], preservedUnknownKeys: [], checkedAt: now },
    checksumSha256: 'sha-platform-1',
    isPublished: true,
    publishedBy: 'curator-1',
    publishedAt: now,
    createdAt: now,
    externalDependencies: [
      {
        provider: 'OpenAI',
        label: 'OpenAI API Key',
        classification: 'api_key',
        required: false,
        reason: 'Optional LLM integration',
      },
    ],
  };
}

function buildPlatformTemplate(opts?: { blocked?: boolean }): ApplicationTemplateRecord {
  const now = new Date().toISOString();
  const id = opts?.blocked ? 'tpl-cat-revoked' : 'tpl-cat-ready';
  const ver = buildVersion(id);
  return {
    id,
    organizationId: null,
    sourceType: 'platform_catalog',
    slug: opts?.blocked ? 'revoked-catalog-app' : 'platform-edge-api',
    name: opts?.blocked ? 'Revoked Catalog App' : 'Platform Edge API',
    description: 'Curated platform Worker blueprint with D1 storage.',
    category: 'api',
    applicationType: 'worker-api',
    status: 'published',
    sourceProjectId: null,
    latestVersionNumber: 1,
    latestVersionId: ver.id,
    previewCompatible: true,
    createdBy: 'curator-1',
    updatedBy: null,
    archivedAt: null,
    createdAt: now,
    updatedAt: now,
    latestVersion: ver,
    catalogRepoFullName: 'clareos-examples/platform-edge-api',
    catalogSubdirPath: 'apps/worker',
    latestSourceCommitSha: 'abcdef1234567890abcdef1234567890abcdef12',
    buildClassification: 'clareos_module_ready',
    installability: opts?.blocked
      ? {
          installable: false,
          sourceType: 'platform_catalog',
          templateStatus: 'published',
          curatorStatus: 'revoked',
          curatorSummary: 'Curator Verification Revoked',
          deploymentReadiness: 'blocked_trust',
          versionIntegrityValid: true,
          validationValid: true,
          deploymentTargetLabel: 'Cloudflare Worker + D1 Database',
          supportedServices: [{ bindingType: 'd1', label: 'D1 Database', supported: true, count: 1 }],
          unsupportedCloudflareServices: [],
          externalDependencies: [],
          buildRequirements: {
            classification: 'clareos_module_ready',
            requiresExternalBuild: false,
            buildCommand: null,
            assetsDirectory: null,
            notes: 'Ready for direct ClareOS deployment.',
          },
          blockers: ['Curator verification has been revoked for this template revision.'],
          warnings: [],
        }
      : {
          installable: true,
          sourceType: 'platform_catalog',
          templateStatus: 'published',
          curatorStatus: 'verified',
          curatorSummary: 'Curator-Verified Source',
          deploymentReadiness: 'ready_direct',
          versionIntegrityValid: true,
          validationValid: true,
          deploymentTargetLabel: 'Cloudflare Worker + D1 Database',
          supportedServices: [{ bindingType: 'd1', label: 'D1 Database', supported: true, count: 1 }],
          unsupportedCloudflareServices: [],
          externalDependencies: ver.externalDependencies || [],
          buildRequirements: {
            classification: 'clareos_module_ready',
            requiresExternalBuild: false,
            buildCommand: null,
            assetsDirectory: null,
            notes: 'Pre-built Cloudflare Worker module ready for direct deployment.',
          },
          blockers: [],
          warnings: [],
        },
  };
}

function buildInstallationRecord(
  status: InstallationLifecycleStatus = 'configuring',
  step = 1,
  overrides: Partial<ApplicationInstallationRecord> = {}
): ApplicationInstallationRecord {
  const now = new Date().toISOString();
  return {
    id: 'inst-1',
    organizationId: 'org-1',
    templateId: 'tpl-cat-ready',
    templateVersionId: 'tpl-cat-ready-v1',
    templateVersionNumber: 1,
    templateChecksumSha256: 'sha-platform-1',
    templateName: 'Platform Edge API',
    templateSlug: 'platform-edge-api',
    templateSourceType: 'platform_catalog',
    projectMode: 'create_new',
    projectId: status === 'partially_installed' || status === 'installed' ? 'proj-new-1' : null,
    cloudflareAccountId: 'acc-1',
    cloudflareAccountName: 'Prod CF Account',
    environmentName: 'production',
    targetScriptName: 'platform-edge-api',
    lifecycleStatus: status,
    currentStep: step,
    appName: 'Platform Edge API',
    appDescription: 'Curated API app',
    provenance: {
      templateId: 'tpl-cat-ready',
      templateName: 'Platform Edge API',
      templateSlug: 'platform-edge-api',
      templateSourceType: 'platform_catalog',
      templateVersionId: 'tpl-cat-ready-v1',
      templateVersionNumber: 1,
      templateChecksumSha256: 'sha-platform-1',
      catalogRepoFullName: 'clareos-examples/platform-edge-api',
      catalogSubdirPath: 'apps/worker',
      pinnedCommitSha: 'abcdef1234567890abcdef1234567890abcdef12',
      verificationId: 'verif-123456',
      evaluationRunId: 'eval-123456',
      curatorStatus: 'verified',
      curatorSummary: 'Curator-Verified Source',
      buildClassification: 'clareos_module_ready',
      capturedAt: now,
    },
    config: {
      parameters: { app_name: 'Platform Edge API' },
      envVars: { LOG_LEVEL: 'info' },
      resourceOverrides: {},
      gitRepository: null,
      deferMissingSecrets: false,
      provisionResources: true,
      deployNow: true,
      skipHealthCheck: false,
    },
    resourcePlan: [
      {
        bindingName: 'DB',
        bindingType: 'd1',
        desiredName: 'platform-edge-api-db',
        required: true,
        action: 'create_new',
        collisionDetected: false,
        requiresExplicitApproval: false,
        approvedUseExisting: false,
        existingMatch: null,
        availableExisting: [],
        notes: 'Will create D1 database "platform-edge-api-db".',
        purpose: 'SQLite relational database (D1)',
        provisioningSupported: true,
        constraints: null,
      },
    ],
    secretsStatus: [
      {
        name: 'API_BEARER_SECRET',
        description: 'API signing secret',
        required: true,
        provided: status !== 'configuring' && step >= 5,
        deferred: false,
        status: status !== 'configuring' && step >= 5 ? 'provided' : 'missing_required',
      },
    ],
    buildPlan: {
      classification: 'clareos_module_ready',
      readiness: 'ready_pre_built',
      requiresExternalBuild: false,
      configuredBuildCommand: null,
      assetsDirectory: null,
      runnerConfigured: false,
      blockers: [],
      warnings: [],
      explanation: 'Pre-built Cloudflare Worker module ready for direct ClareOS deployment.',
    },
    reviewSummary: {
      canExecute: step >= 5 || status === 'awaiting_confirmation' || status === 'partially_installed',
      blockers: step < 5 && status === 'configuring' ? ['Required secret missing: API_BEARER_SECRET'] : [],
      warnings: [],
      unsupportedFeatures: [],
      requiredPermissions: [
        'projects.write (Write application files & configuration)',
        'resources.write + Cloudflare infrastructure scope (Create D1/KV/R2/Queue resources)',
        'projects.secrets + Admin delegation level (Encrypt and store Worker secrets)',
        'workers.deploy (Upload and publish Worker to Cloudflare)',
      ],
      resourcesToCreateCount: 1,
      resourcesToReuseCount: 0,
      resourcesManualOrSkippedCount: 0,
      secretsProvidedCount: step >= 5 ? 1 : 0,
      secretsDeferredCount: 0,
      secretsMissingRequiredCount: step >= 5 ? 0 : 1,
      confirmationDigest: 'digest-abc-1234567890',
    },
    stepResults: {},
    deploymentBatchId: status === 'partially_installed' || status === 'installed' ? 'batch-1' : null,
    deploymentId: status === 'partially_installed' || status === 'installed' ? 'dep-1' : null,
    deploymentUrl:
      status === 'partially_installed' || status === 'installed'
        ? 'https://platform-edge-api.clareos.workers.dev'
        : null,
    healthCheckId: status === 'installed' ? 'hc-1' : null,
    confirmationDigest: 'digest-abc-1234567890',
    lastErrorCode: status === 'partially_installed' ? 'HEALTH_CHECK_FAILED' : null,
    lastErrorMessage:
      status === 'partially_installed' ? 'Worker deployed, but live verification returned HTTP 503.' : null,
    lastErrorGuidance:
      status === 'partially_installed'
        ? ['Inspect live logs, then click "Run Verification Check".']
        : [],
    createdBy: 'user-1',
    updatedBy: 'user-1',
    confirmedBy: null,
    confirmedAt: null,
    completedAt: status === 'installed' ? now : null,
    cancelledAt: null,
    createdAt: now,
    updatedAt: now,
    ...overrides,
  };
}

function buildInstallationDetail(
  status: InstallationLifecycleStatus = 'configuring',
  step = 1,
  overrides: Partial<ApplicationInstallationRecord> = {}
): InstallationDetailResponse {
  const inst = buildInstallationRecord(status, step, overrides);
  return {
    installation: inst,
    events: [
      {
        id: 'ev-1',
        organizationId: 'org-1',
        installationId: inst.id,
        eventType: 'installation.started',
        fromStatus: null,
        toStatus: status,
        stepNumber: step,
        status: 'info',
        summary: `Started guided installation for ${inst.templateName} v1`,
        details: {},
        actorUserId: 'user-1',
        createdAt: inst.createdAt,
      },
    ],
    trustStatus: {
      installable: true,
      curatorStatus: 'verified',
      curatorSummary: 'Curator-Verified Source',
      deploymentReadiness: 'ready_direct',
      blockers: [],
      warnings: [],
    },
    liveDeployment:
      status === 'partially_installed' || status === 'installed'
        ? {
            id: 'dep-1',
            status: 'Success',
            workersDevUrl: 'https://platform-edge-api.clareos.workers.dev',
            errorMessage: null,
            completedAt: inst.updatedAt,
          }
        : null,
    liveHealthCheck:
      status === 'installed'
        ? {
            id: 'hc-1',
            checkStatus: 'succeeded',
            targetUrl: 'https://platform-edge-api.clareos.workers.dev',
            httpStatus: 200,
            responseTimeMs: 42,
            errorMessage: null,
            checkedAt: inst.updatedAt,
          }
        : status === 'partially_installed'
          ? {
              id: 'hc-1',
              checkStatus: 'failed',
              targetUrl: 'https://platform-edge-api.clareos.workers.dev',
              httpStatus: 503,
              responseTimeMs: 91,
              errorMessage: 'HTTP 503',
              checkedAt: inst.updatedAt,
            }
          : null,
  };
}

function sampleAccount(): CloudflareAccount {
  const now = new Date().toISOString();
  return {
    id: 'acc-1',
    organizationId: 'org-1',
    cfAccountId: 'cf-acct-111',
    accountName: 'Prod CF Account',
    authType: 'api_token',
    status: 'connected',
    tokenPermissionsSummary: 'workers:edit,d1:edit',
    lastVerifiedAt: now,
    createdAt: now,
    updatedAt: now,
  };
}

function sampleProjectSummary(): SiteAppSummary {
  const now = new Date().toISOString();
  return {
    id: 'proj-new-1',
    name: 'Platform Edge API',
    slug: 'platform-edge-api',
    description: 'Installed via Phase E guided wizard',
    mainModule: 'src/index.ts',
    compatibilityDate: '2026-01-01',
    observabilityEnabled: true,
    createdAt: now,
    updatedAt: now,
    git: {
      connected: false,
      repoFullName: null,
      branchPattern: null,
      environmentName: null,
      enabled: false,
      lastTriggeredAt: null,
      lastSyncStatus: null,
      lastSyncError: null,
    },
    cloudflare: {
      accounts: [],
      primaryAccountId: 'acc-1',
      primaryAccountName: 'Prod CF Account',
      primaryScriptName: 'platform-edge-api',
    },
    deployment: {
      status: 'Success',
      environmentName: 'production',
      cfVersionId: 'cfv-1',
      cfDeploymentId: 'cfd-1',
      revisionNumber: 1,
      commitMessage: 'Guided install',
      lastDeployedAt: now,
      durationMs: 310,
      errorMessage: null,
      errorGuidance: null,
      workersDevUrl: 'https://platform-edge-api.clareos.workers.dev',
    },
    routing: {
      status: 'workers_dev_only',
      primaryUrl: 'https://platform-edge-api.clareos.workers.dev',
      candidateUrls: [
        {
          url: 'https://platform-edge-api.clareos.workers.dev',
          sourceType: 'workers_dev',
          label: 'platform-edge-api.clareos.workers.dev',
        },
      ],
      domainMappingsCount: 0,
      proxyMappingsCount: 0,
      customDomains: [],
    },
    bindings: {
      totalCount: 1,
      unlinkedCount: 0,
      unapprovedCount: 0,
      missingDeclaredCount: 0,
      readinessStatus: 'ready',
      summary: '1 binding configured',
      latestProvisioningStatus: 'completed',
      latestProvisioningAt: now,
    },
    build: {
      readiness: 'ready_pre_built',
      hasPackageJson: false,
      requiresExternalBuild: false,
      configuredBuildCommand: null,
      runnerConfigured: false,
      latestBuildStatus: null,
      latestBuildAt: null,
      summary: 'Ready',
    },
    health: {
      status: 'succeeded',
      monitoringState: 'healthy',
      statusLabel: 'Healthy',
      targetUrl: 'https://platform-edge-api.clareos.workers.dev',
      httpStatus: 200,
      responseTimeMs: 42,
      sslStatus: 'active',
      dnsStatus: 'resolved',
      routeStatus: 'active',
      lastCheckedAt: now,
      lastSuccessfulAt: now,
      recentFailureCount: 0,
      errorMessage: null,
    },
    readinessSummary: {
      overallStatus: 'ready',
      readyCount: 8,
      attentionCount: 0,
      blockedCount: 0,
      notConfiguredCount: 0,
      unavailableCount: 0,
      totalPillars: 8,
    },
    onboarding: {
      hasRecord: false,
      status: null,
      currentStep: 0,
      completedCount: 0,
      totalSteps: 0,
    },
    template: null,
    provenance: {
      templateId: 'tpl-cat-ready',
      templateName: 'Platform Edge API',
      templateSlug: 'platform-edge-api',
      templateSourceType: 'platform_catalog',
      templateVersionId: 'tpl-cat-ready-v1',
      templateVersionNumber: 1,
      templateChecksumSha256: 'sha-platform-1',
      catalogRepoFullName: 'clareos-examples/platform-edge-api',
      catalogSubdirPath: 'apps/worker',
      pinnedCommitSha: 'abcdef1234567890abcdef1234567890abcdef12',
      verificationId: 'verif-123456',
      evaluationRunId: 'eval-123456',
      curatorStatus: 'verified',
      curatorSummary: 'Curator-Verified Source',
      buildClassification: 'clareos_module_ready',
      capturedAt: now,
    },
    installation: {
      installationId: 'inst-1',
      lifecycleStatus: 'installed',
      currentStep: 8,
      deploymentUrl: 'https://platform-edge-api.clareos.workers.dev',
      lastErrorMessage: null,
      updatedAt: now,
    },
  };
}

describe('Phase E Guided Installation UI Components', () => {
  beforeEach(() => {
    apiFetchMock.mockReset();
    localStorage.clear();
    sessionStorage.clear();
  });

  afterEach(() => {
    cleanup();
  });

  it('displays template installability metadata, enforces separate curator trust vs readiness, and blocks revoked platform templates', async () => {
    const readyTpl = buildPlatformTemplate({ blocked: false });
    const blockedTpl = buildPlatformTemplate({ blocked: true });
    const onStartGuidedInstall = vi.fn();
    const onStartApplyTemplate = vi.fn();

    apiFetchMock.mockImplementation(async (url: string) => {
      if (url.startsWith('/api/templates?')) {
        return {
          builtin: [],
          platformCatalog: [readyTpl, blockedTpl],
          organization: [],
          all: [readyTpl, blockedTpl],
        };
      }
      return {};
    });

    render(
      <ToastProvider>
        <TemplatesLibraryPanel
          accounts={[sampleAccount()]}
          apps={[]}
          experienceMode="guided"
          userRole="org_admin"
          userPermissions={['projects.read', 'projects.write']}
          onStartApplyTemplate={onStartApplyTemplate}
          onStartGuidedInstall={onStartGuidedInstall}
          onRefreshWorkspace={vi.fn().mockResolvedValue(undefined)}
        />
      </ToastProvider>
    );

    await waitFor(() => {
      expect(screen.getByText('Platform Edge API')).toBeTruthy();
      expect(screen.getByText('Revoked Catalog App')).toBeTruthy();
    });

    expect(screen.getByText('Curator-Verified Source')).toBeTruthy();
    expect(screen.getByText('Deploy Ready (Direct)')).toBeTruthy();
    expect(screen.getByText(/External deps: OpenAI API Key/)).toBeTruthy();
    expect(screen.getByText(/Curator verification has been revoked/i)).toBeTruthy();

    const installButtons = screen.getAllByRole('button', { name: /^Install App$/i });
    expect(installButtons).toHaveLength(2);
    expect((installButtons[0] as HTMLButtonElement).disabled).toBe(false);
    expect((installButtons[1] as HTMLButtonElement).disabled).toBe(true);

    fireEvent.click(installButtons[0]);
    expect(onStartGuidedInstall).toHaveBeenCalledWith(readyTpl, readyTpl.latestVersionId);

    const useButtons = screen.getAllByRole('button', { name: /Use Template/i });
    fireEvent.click(useButtons[0]);
    expect(onStartApplyTemplate).toHaveBeenCalledWith(readyTpl, readyTpl.latestVersionId);
  });

  it('walks through masked secret staging, explicit zero-cost-guess review gating, and execution confirmation cleanly without leaking secrets to browser storage', async () => {
    const tpl = buildPlatformTemplate();
    const initialDetail = buildInstallationDetail('configuring', 1);
    const step4Detail = buildInstallationDetail('configuring', 4);
    const reviewReadyDetail = buildInstallationDetail('awaiting_confirmation', 6);
    const executedDetail = buildInstallationDetail('installed', 8);

    apiFetchMock.mockImplementation(async (url: string, init?: RequestInit) => {
      if (url === `/api/templates/${encodeURIComponent(tpl.id)}`) {
        return {
          template: tpl,
          versions: tpl.latestVersion ? [tpl.latestVersion] : [],
          linkedApplicationsCount: 0,
        };
      }
      if (url === '/api/installations' && init?.method === 'POST') {
        return initialDetail;
      }
      if (url === '/api/installations/inst-1/config' && init?.method === 'PATCH') {
        const parsed = JSON.parse(String(init.body || '{}'));
        if (parsed.secrets?.API_BEARER_SECRET) {
          return reviewReadyDetail;
        }
        return parsed.currentStep === 4 ? step4Detail : initialDetail;
      }
      if (url === '/api/installations/inst-1/review' && init?.method === 'POST') {
        return reviewReadyDetail;
      }
      if (url === '/api/installations/inst-1/execute' && init?.method === 'POST') {
        return { idempotentReplay: false, detail: executedDetail };
      }
      return executedDetail;
    });

    const onCompleted = vi.fn();

    render(
      <ToastProvider>
        <GuidedInstallWizardModal
          open
          template={tpl}
          accounts={[sampleAccount()]}
          projects={[] as WorkerProject[]}
          experienceMode="guided"
          userRole="org_admin"
          userPermissions={[
            'projects.read',
            'projects.write',
            'projects.secrets',
            'resources.write',
            'workers.deploy',
            'monitoring.write',
          ]}
          onClose={vi.fn()}
          onCompleted={onCompleted}
        />
      </ToastProvider>
    );

    await waitFor(() => {
      expect(screen.getByText(/Curator Approval & Provenance/i)).toBeTruthy();
      expect(screen.getByText(/Deployment Target & Build Readiness/i)).toBeTruthy();
    });

    // Step 1 -> Step 2 -> Step 3 -> Step 4 (Jump directly to Step 4 nav button once started)
    fireEvent.click(screen.getByRole('button', { name: /Next: Account & Project/i }));
    await waitFor(() => {
      expect(screen.getByRole('button', { name: /4\. Vars & Secrets/i })).toBeTruthy();
    });
    fireEvent.click(screen.getByRole('button', { name: /4\. Vars & Secrets/i }));

    const secretInput = (await screen.findByLabelText('Secret value for API_BEARER_SECRET')) as HTMLInputElement;
    expect(secretInput.type).toBe('password');
    expect(secretInput.getAttribute('autocomplete')).toBe('new-password');

    fireEvent.change(secretInput, { target: { value: 'super-masked-ui-secret-999' } });
    fireEvent.click(screen.getByRole('button', { name: /Save & Continue/i }));

    // Ensure secret NEVER ended up in browser storage
    expect(localStorage.length).toBe(0);
    expect(sessionStorage.length).toBe(0);

    // Wait for Step 5 -> Save & Prepare Review -> Step 6
    await waitFor(() => {
      expect(screen.getByRole('button', { name: /Save & Prepare Review/i })).toBeTruthy();
    });
    fireEvent.click(screen.getByRole('button', { name: /Save & Prepare Review/i }));

    await waitFor(() => {
      expect(screen.getByText(/Target Summary/i)).toBeTruthy();
    });

    // Ensure Step 6 review contains NO invented pricing/cost estimates
    expect(document.body.textContent || '').not.toMatch(/\$\d+/);
    expect(document.body.textContent || '').not.toMatch(/estimated cost/i);

    const confirmBtn = screen.getByRole('button', { name: /Confirm & Start Installation/i }) as HTMLButtonElement;
    expect(confirmBtn.disabled).toBe(true);

    const checkbox = screen.getByRole('checkbox', {
      name: /I have reviewed the application configuration/i,
    });
    fireEvent.click(checkbox);
    expect(confirmBtn.disabled).toBe(false);

    fireEvent.click(confirmBtn);

    await waitFor(() => {
      expect(screen.getByText(/Application Installed & Verified/i)).toBeTruthy();
    });

    expect(apiFetchMock).toHaveBeenCalledWith(
      '/api/installations/inst-1/execute',
      expect.objectContaining({
        method: 'POST',
        body: expect.stringContaining('"confirmationDigest":"digest-abc-1234567890"'),
      })
    );
  });

  it('supports verification & safe retry controls in partially_installed recovery state', async () => {
    const partialDetail = buildInstallationDetail('partially_installed', 8);
    const verifiedDetail = buildInstallationDetail('installed', 8);

    const tpl = buildPlatformTemplate();
    apiFetchMock.mockImplementation(async (url: string, init?: RequestInit) => {
      if (url === '/api/installations/inst-1' && !init?.method) {
        return partialDetail;
      }
      if (url === `/api/templates/${encodeURIComponent(tpl.id)}`) {
        return {
          template: tpl,
          versions: tpl.latestVersion ? [tpl.latestVersion] : [],
          linkedApplicationsCount: 1,
        };
      }
      if (url === '/api/installations/inst-1/verify' && init?.method === 'POST') {
        return verifiedDetail;
      }
      return partialDetail;
    });

    render(
      <ToastProvider>
        <GuidedInstallWizardModal
          open
          initialInstallationId="inst-1"
          accounts={[sampleAccount()]}
          projects={[]}
          experienceMode="guided"
          userRole="org_admin"
          userPermissions={['projects.read', 'projects.write', 'monitoring.write', 'workers.deploy']}
          onClose={vi.fn()}
          onCompleted={vi.fn()}
        />
      </ToastProvider>
    );

    await waitFor(() => {
      expect(screen.getByText(/Partially Installed — Action Needed/i)).toBeTruthy();
    });

    expect(screen.getByRole('button', { name: /Safe Retry Installation/i })).toBeTruthy();
    const verifyBtn = screen.getByRole('button', { name: /Run Verification Check/i });
    fireEvent.click(verifyBtn);

    await waitFor(() => {
      expect(screen.getByText(/Application Installed & Verified/i)).toBeTruthy();
    });
  });

  it('renders resumable installations in Sites & Apps and retained provenance + history + working actions in ApplicationDetailPanel', async () => {
    const partialInst = buildInstallationRecord('partially_installed', 8);
    const sitesResp: SitesAppsListResponse = {
      apps: [sampleProjectSummary()],
      unlinkedWorkers: [],
      onboardingDrafts: [],
      summary: {
        totalApps: 1,
        deployedApps: 1,
        attentionApps: 0,
        healthyApps: 1,
        notCheckedApps: 0,
        activeDraftsCount: 0,
        unlinkedWorkersCount: 0,
      },
    };

    const now = new Date().toISOString();
    const overviewResp: SiteAppOverviewResponse = {
      app: sampleProjectSummary(),
      readiness: {
        projectId: 'proj-new-1',
        projectName: 'Platform Edge API',
        environmentName: 'production',
        overallStatus: 'ready',
        checkedAt: now,
        counts: {
          ready: 8,
          needsAttention: 0,
          blocked: 0,
          notConfigured: 0,
          verificationUnavailable: 0,
          total: 8,
        },
        items: [],
      },
      healthSummary: {
        projectId: 'proj-new-1',
        status: 'succeeded',
        monitoringState: 'healthy',
        statusLabel: 'Healthy',
        statusExplanation: 'Live endpoint verified HTTP 200.',
        latestCheck: null,
        lastSuccessfulCheck: null,
        recentFailures: [],
        history: [],
        candidateUrls: [],
      },
      onboarding: {
        draft: null,
        steps: [],
        nextRecommendedAction: 'All onboarding steps completed.',
      },
      activity: [],
      auditIncluded: true,
      manifest: {
        hasPackageJson: false,
        packageManager: null,
        frameworkHint: 'Hono',
        buildCommand: null,
        suggestedBuildCommand: null,
        configuredBuildCommand: null,
        hasAssetsDir: false,
        configuredAssetsDirectory: null,
        mainModule: 'src/index.ts',
        mainModuleExists: true,
        requiresExternalBuild: false,
        runnerConfigured: false,
        readiness: 'ready_pre_built',
        blockers: [],
        warnings: [],
        notes: [],
      } as unknown as SiteAppOverviewResponse['manifest'],
      runnerConfig: {
        configured: false,
        enabled: false,
        providerLabel: null,
        runnerUrl: null,
        timeoutSeconds: 300,
        authMode: 'none',
        hasSharedSecret: false,
        hasBearerToken: false,
        updatedAt: now,
      } as unknown as SiteAppOverviewResponse['runnerConfig'],
      recentBuildRuns: [],
    };

    const onOpenProjectSection = vi.fn();
    const onOpenDeploymentsForProject = vi.fn();
    const onNavigateTab = vi.fn();

    apiFetchMock.mockImplementation(async (url: string) => {
      if (url === '/api/sites-apps') return sitesResp;
      if (url === '/api/installations') return { installations: [partialInst] };
      if (url === '/api/sites-apps/proj-new-1') return overviewResp;
      if (url === '/api/installations?projectId=proj-new-1') {
        return { installations: [partialInst] };
      }
      return {};
    });

    const { unmount } = render(
      <ToastProvider>
        <SitesAppsView
          accounts={[sampleAccount()]}
          projects={[]}
          userRole="org_admin"
          userPermissions={['projects.read', 'projects.write', 'projects.delete']}
          experienceMode="guided"
          onChangeExperienceMode={vi.fn()}
          onRefreshWorkspace={vi.fn().mockResolvedValue(undefined)}
          onNavigateTab={onNavigateTab}
          onOpenProjectSection={onOpenProjectSection}
          onOpenDeploymentsForProject={onOpenDeploymentsForProject}
        />
      </ToastProvider>
    );

    await waitFor(() => {
      expect(screen.getByText(/Guided Installations In Progress & Recovery/i)).toBeTruthy();
      expect(screen.getByRole('button', { name: /Review & Recover/i })).toBeTruthy();
    });

    unmount();

    render(
      <ToastProvider>
        <ApplicationDetailPanel
          projectId="proj-new-1"
          experienceMode="guided"
          userRole="org_admin"
          userPermissions={['projects.read', 'projects.write', 'projects.delete']}
          onBack={vi.fn()}
          onStartOnboarding={vi.fn()}
          onResumeInstallation={vi.fn()}
          onNavigateTab={onNavigateTab}
          onOpenProjectSection={onOpenProjectSection}
          onOpenDeploymentsForProject={onOpenDeploymentsForProject}
          onRefreshList={vi.fn().mockResolvedValue(undefined)}
        />
      </ToastProvider>
    );

    await waitFor(() => {
      expect(screen.getByText(/Installation Source Provenance/i)).toBeTruthy();
      expect(screen.getByText(/Guided Installation History/i)).toBeTruthy();
    });

    expect(screen.getByText(/clareos-examples\/platform-edge-api/)).toBeTruthy();
    expect(screen.getByText('Remove Application')).toBeTruthy();

    fireEvent.click(screen.getByRole('button', { name: /Configure Vars & Secrets/i }));
    expect(onOpenProjectSection).toHaveBeenCalledWith('proj-new-1', 'bindings');

    fireEvent.click(screen.getByRole('button', { name: /View Deployments/i }));
    expect(onOpenDeploymentsForProject).toHaveBeenCalledWith('proj-new-1');

    fireEvent.click(screen.getByRole('button', { name: /View Logs/i }));
    expect(onNavigateTab).toHaveBeenCalledWith('monitoring');
  });

  it('reconciles server status via GET after lost /execute response, preserves stable retry idempotencyKey, and disables Cancel while executing', async () => {
    const tpl = buildPlatformTemplate();
    const reviewReadyDetail = buildInstallationDetail('awaiting_confirmation', 6);
    const deployingDetail = buildInstallationDetail('deploying', 7, { projectId: 'proj-new-1' });
    const partialDetail = buildInstallationDetail('partially_installed', 8);
    const installedDetail = buildInstallationDetail('installed', 8);

    const seenRetryKeys: string[] = [];
    let getCount = 0;
    let rejectExecute: ((reason?: unknown) => void) | null = null;

    apiFetchMock.mockImplementation(async (url: string, init?: RequestInit) => {
      if (url === `/api/templates/${encodeURIComponent(tpl.id)}`) {
        return {
          template: tpl,
          versions: tpl.latestVersion ? [tpl.latestVersion] : [],
          linkedApplicationsCount: 0,
        };
      }
      if (url === '/api/installations/inst-1' && (!init || !init.method || init.method === 'GET')) {
        getCount += 1;
        // First GET (initial load) -> awaiting_confirmation; second GET (reconcile on lost /execute response) -> deploying; third GET (poll) -> partially_installed
        if (getCount === 1) return reviewReadyDetail;
        if (getCount === 2) return deployingDetail;
        return partialDetail;
      }
      if (url === '/api/installations/inst-1/execute' && init?.method === 'POST') {
        return new Promise((_resolve, reject) => {
          rejectExecute = reject;
        });
      }
      if (url === '/api/installations/inst-1/retry' && init?.method === 'POST') {
        const parsed = JSON.parse(String(init.body || '{}')) as { idempotencyKey?: string };
        if (parsed.idempotencyKey) seenRetryKeys.push(parsed.idempotencyKey);
        if (seenRetryKeys.length === 1) {
          throw new Error('Retry timeout');
        }
        return { idempotentReplay: false, detail: installedDetail };
      }
      return partialDetail;
    });

    render(
      <ToastProvider>
        <GuidedInstallWizardModal
          open
          initialInstallationId="inst-1"
          accounts={[sampleAccount()]}
          projects={[]}
          experienceMode="guided"
          userRole="org_admin"
          userPermissions={['projects.read', 'projects.write', 'monitoring.write', 'workers.deploy', 'resources.write', 'projects.secrets']}
          onClose={vi.fn()}
          onCompleted={vi.fn()}
        />
      </ToastProvider>
    );

    await waitFor(() => {
      expect(screen.getByText(/Target Summary/i)).toBeTruthy();
    });

    const checkbox = screen.getByRole('checkbox', {
      name: /I have reviewed the application configuration/i,
    });
    fireEvent.click(checkbox);

    fireEvent.click(screen.getByRole('button', { name: /Confirm & Start Installation/i }));

    await waitFor(() => {
      const cancelBtn = screen.getByRole('button', { name: /Cancel Installation/i }) as HTMLButtonElement;
      expect(cancelBtn.disabled).toBe(true);
    });

    rejectExecute?.(new Error('Network connection lost'));

    // Reconciled via GET into Step 7 ('deploying') instead of kicking back to Step 6!
    await waitFor(() => {
      expect(screen.getByText(/ClareOS is applying project files/i)).toBeTruthy();
      expect(screen.getAllByText(/Deploying Worker/i).length).toBeGreaterThanOrEqual(1);
    });

    // Wait for poll timer to advance into Step 8 partially_installed
    await waitFor(
      () => {
        expect(screen.getByRole('button', { name: /Safe Retry Installation/i })).toBeTruthy();
      },
      { timeout: 3500 }
    );

    // First retry throws timeout; second retry must reuse the EXACT same idempotencyKey
    const retryBtn = screen.getByRole('button', { name: /Safe Retry Installation/i });
    fireEvent.click(retryBtn);
    await waitFor(() => {
      expect(seenRetryKeys).toHaveLength(1);
    });

    fireEvent.click(screen.getByRole('button', { name: /Safe Retry Installation/i }));
    await waitFor(() => {
      expect(screen.getByText(/Application Installed & Verified/i)).toBeTruthy();
    });

    expect(seenRetryKeys).toHaveLength(2);
    expect(seenRetryKeys[0]).toBe(seenRetryKeys[1]);
  });

  it('restores Step 8 recovery view when both retry and fallback reconcile fail, and updates defaults on version switch', async () => {
    const baseTpl = buildPlatformTemplate();
    const v1 = baseTpl.latestVersion!;
    const v2: ApplicationTemplateVersionRecord = {
      ...v1,
      id: `${baseTpl.id}-v2`,
      versionNumber: 2,
      changelog: 'Staging release',
      blueprint: {
        ...v1.blueprint,
        deploymentSettings: { ...v1.blueprint.deploymentSettings, defaultEnvironment: 'staging' },
        envVars: [{ name: 'LOG_LEVEL', defaultValue: 'debug', parameterKey: 'log_level', description: 'Debug', required: false }],
      },
    };
    const multiVerTpl: ApplicationTemplateRecord = { ...baseTpl, latestVersionId: v1.id };

    const partialDetail = buildInstallationDetail('partially_installed', 8);

    apiFetchMock.mockImplementation(async (url: string, init?: RequestInit) => {
      if (url === `/api/templates/${encodeURIComponent(multiVerTpl.id)}`) {
        return { template: multiVerTpl, versions: [v1, v2], linkedApplicationsCount: 0 };
      }
      if (url === '/api/installations/inst-1' && (!init?.method || init.method === 'GET')) {
        if (init === undefined) return partialDetail;
        return partialDetail;
      }
      if (url === '/api/installations/inst-1/retry') {
        throw new Error('Retry endpoint unreachable');
      }
      return partialDetail;
    });

    const { unmount } = render(
      <ToastProvider>
        <GuidedInstallWizardModal
          open
          template={multiVerTpl}
          accounts={[sampleAccount()]}
          projects={[]}
          experienceMode="guided"
          userRole="org_admin"
          onClose={vi.fn()}
          onCompleted={vi.fn()}
        />
      </ToastProvider>
    );

    const versionSelect = (await screen.findByLabelText(/Template Version/i)) as HTMLSelectElement;
    fireEvent.change(versionSelect, { target: { value: v2.id } });
    expect(screen.getAllByText(/^v2$/).length).toBeGreaterThanOrEqual(1);

    unmount();

    let failGetOnSecondCall = false;
    apiFetchMock.mockImplementation(async (url: string, init?: RequestInit) => {
      if (url === `/api/templates/${encodeURIComponent(multiVerTpl.id)}`) {
        return { template: multiVerTpl, versions: [v1, v2], linkedApplicationsCount: 1 };
      }
      if (url === '/api/installations/inst-1' && (!init?.method || init.method === 'GET')) {
        if (failGetOnSecondCall) {
          throw new Error('Network offline');
        }
        failGetOnSecondCall = true;
        return partialDetail;
      }
      if (url === '/api/installations/inst-1/retry') {
        throw new Error('Retry connection dropped');
      }
      return partialDetail;
    });

    render(
      <ToastProvider>
        <GuidedInstallWizardModal
          open
          initialInstallationId="inst-1"
          accounts={[sampleAccount()]}
          projects={[]}
          experienceMode="guided"
          userRole="org_admin"
          userPermissions={['projects.read', 'projects.write', 'monitoring.write', 'workers.deploy']}
          onClose={vi.fn()}
          onCompleted={vi.fn()}
        />
      </ToastProvider>
    );

    const retryBtn = await screen.findByRole('button', { name: /Safe Retry Installation/i });
    fireEvent.click(retryBtn);

    // Must recover back to Step 8 recovery buttons rather than remaining stuck on Step 7 spinner
    await waitFor(() => {
      expect(screen.getByRole('button', { name: /Safe Retry Installation/i })).toBeTruthy();
      expect(screen.getAllByText(/Retry connection dropped/i).length).toBeGreaterThanOrEqual(1);
    });
  });
});

// @vitest-environment jsdom
import React from 'react';
import { cleanup, fireEvent, render, screen, waitFor } from '@testing-library/react';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { ApplicationTemplatePanel } from '../src/components/sites/ApplicationTemplatePanel';
import { TemplateApplyWizardModal } from '../src/components/sites/TemplateApplyWizardModal';
import { TemplatesLibraryPanel } from '../src/components/sites/TemplatesLibraryPanel';
import { ToastProvider } from '../src/components/ui/ToastProvider';
import type {
  ApplicationTemplateRecord,
  ApplicationTemplateVersionRecord,
  CloudflareAccount,
  SiteAppSummary,
  TemplateApplicationPlan,
  TemplateDriftComparison,
} from '../src/types/api';

const apiFetchMock = vi.fn();

vi.mock('../src/lib/api', async () => {
  const actual = await vi.importActual<typeof import('../src/lib/api')>('../src/lib/api');
  return {
    ...actual,
    apiFetch: (...args: unknown[]) => apiFetchMock(...args),
  };
});

function sampleVersion(): ApplicationTemplateVersionRecord {
  const now = new Date().toISOString();
  return {
    id: 'tpl-builtin-rest-api-d1-v1',
    templateId: 'tpl-builtin-rest-api-d1',
    versionNumber: 1,
    changelog: 'Initial release',
    compatibilityRequirements: {
      runtime: 'cloudflare-workers',
      framework: 'Cloudflare Workers + D1',
      minCompatibilityDate: '2025-01-01',
      previewCompatible: true,
    },
    blueprint: {
      category: 'api',
      applicationType: 'worker-api',
      compatibility: {
        runtime: 'cloudflare-workers',
        framework: 'Cloudflare Workers + D1',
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
          description: 'Log verbosity',
          required: false,
        },
      ],
      secretDeclarations: [
        {
          name: 'API_AUTH_SECRET',
          description: 'Bearer token secret for protected routes',
          required: true,
          placeholderHint: 'Generate an independent secret',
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
          defaultValue: 'Edge REST API',
          target: 'app_name',
        },
        {
          key: 'db_name',
          label: 'D1 Database Name',
          type: 'resource_name',
          required: true,
          defaultValue: '{{slug}}-db',
          target: 'resource_name',
        },
      ],
      starterFiles: [{ filePath: 'src/index.ts', contentText: 'export default { fetch() { return new Response("ok"); } };' }],
      setupInstructions: 'Provision DB and set API_AUTH_SECRET before deploying.',
    },
    validation: { valid: true, errors: [], warnings: [], preservedUnknownKeys: [], checkedAt: now },
    checksumSha256: 'abc123',
    isPublished: true,
    publishedBy: null,
    publishedAt: now,
    createdAt: now,
  };
}

function sampleTemplate(sourceType: 'builtin' | 'organization' = 'builtin'): ApplicationTemplateRecord {
  const now = new Date().toISOString();
  const ver = sampleVersion();
  return {
    id: sourceType === 'builtin' ? 'tpl-builtin-rest-api-d1' : 'tpl-org-custom',
    organizationId: sourceType === 'builtin' ? null : 'org-1',
    sourceType,
    slug: sourceType === 'builtin' ? 'rest-api-d1' : 'org-custom-api',
    name: sourceType === 'builtin' ? 'REST API + D1 Database' : 'Org Custom API',
    description: 'Parameterized REST Worker backed by D1.',
    category: 'api',
    applicationType: 'worker-api',
    status: 'published',
    sourceProjectId: null,
    latestVersionNumber: 1,
    latestVersionId: ver.id,
    previewCompatible: true,
    createdBy: null,
    updatedBy: null,
    archivedAt: null,
    createdAt: now,
    updatedAt: now,
    latestVersion: ver,
  };
}

function sampleApp(): SiteAppSummary {
  const now = new Date().toISOString();
  return {
    id: 'proj-1',
    name: 'Orders API',
    slug: 'orders-api',
    description: 'Orders Worker service',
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
      primaryAccountName: 'Prod CF',
      primaryScriptName: 'orders-api',
    },
    deployment: {
      status: 'Success',
      environmentName: 'production',
      cfVersionId: 'ver-1',
      cfDeploymentId: null,
      revisionNumber: 1,
      commitMessage: 'Initial deploy',
      lastDeployedAt: now,
      durationMs: 420,
      errorMessage: null,
      errorGuidance: null,
      workersDevUrl: 'https://orders-api.clareos.workers.dev',
    },
    routing: {
      status: 'workers_dev_only',
      primaryUrl: 'https://orders-api.clareos.workers.dev/',
      candidateUrls: [],
      domainMappingsCount: 0,
      proxyMappingsCount: 0,
      customDomains: [],
    },
    bindings: {
      totalCount: 2,
      unlinkedCount: 0,
      unapprovedCount: 0,
      missingDeclaredCount: 0,
      readinessStatus: 'ready',
      summary: '2 binding(s) configured',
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
      summary: 'Direct Edge Worker upload ready',
    },
    health: {
      status: 'succeeded',
      monitoringState: 'healthy',
      statusLabel: 'Healthy',
      targetUrl: 'https://orders-api.clareos.workers.dev/',
      httpStatus: 200,
      responseTimeMs: 45,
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
      hasRecord: true,
      status: 'completed',
      currentStep: 10,
      completedCount: 10,
      totalSteps: 10,
    },
    template: {
      templateId: 'tpl-org-custom',
      templateName: 'Org Custom API',
      templateVersionId: 'ver-1',
      templateVersionNumber: 1,
      latestVersionNumber: 2,
      templateAppliedAt: now,
      updateAvailable: true,
    },
  };
}

describe('Phase 2I — Templates UI Components', () => {
  beforeEach(() => {
    apiFetchMock.mockReset();
  });

  afterEach(() => {
    cleanup();
  });

  it('renders built-in and organization templates in TemplatesLibraryPanel and triggers apply flow', async () => {
    const builtin = sampleTemplate('builtin');
    const org = sampleTemplate('organization');
    apiFetchMock.mockResolvedValueOnce({
      builtin: [builtin],
      organization: [org],
      all: [builtin, org],
    });

    const onStartApply = vi.fn();
    render(
      <ToastProvider>
        <TemplatesLibraryPanel
          accounts={[]}
          apps={[sampleApp()]}
          experienceMode="guided"
          userRole="org_admin"
          onStartApplyTemplate={onStartApply}
          onRefreshWorkspace={vi.fn(async () => {})}
        />
      </ToastProvider>
    );

    await waitFor(() => {
      expect(screen.getByText('REST API + D1 Database')).toBeTruthy();
      expect(screen.getByText('Org Custom API')).toBeTruthy();
    });

    const useButtons = screen.getAllByRole('button', { name: /Use Template/i });
    fireEvent.click(useButtons[0]);
    expect(onStartApply).toHaveBeenCalledWith(builtin, builtin.latestVersionId);
  });

  it('walks through TemplateApplyWizardModal steps including separate secret entry and resource plan', async () => {
    const tpl = sampleTemplate('builtin');
    const ver = sampleVersion();
    const account: CloudflareAccount = {
      id: 'acc-1',
      organizationId: 'org-1',
      accountName: 'Acme CF',
      alias: null,
      isDefault: true,
      cfAccountId: 'cf-1',
      cfAccountType: 'standard',
      authType: 'api_token',
      status: 'connected',
      statusMessage: null,
      keyVersion: 'v1',
      tokenExpiresAt: null,
      oauthScopes: null,
      oauthSubjectEmail: null,
      permissions: [],
      lastVerifiedAt: null,
      lastSyncedAt: null,
      syncStatus: 'idle',
      syncError: null,
      workerCount: 0,
      workersDevSubdomain: 'acme',
      createdAt: new Date().toISOString(),
      updatedAt: new Date().toISOString(),
    };
    const plan: TemplateApplicationPlan = {
      template: {
        id: tpl.id,
        name: tpl.name,
        slug: tpl.slug,
        sourceType: 'builtin',
        versionId: ver.id,
        versionNumber: 1,
      },
      canApply: true,
      blockers: [],
      warnings: [],
      appName: 'Edge REST API',
      targetSlug: 'edge-rest-api',
      environmentName: 'production',
      cloudflareAccountId: 'acc-1',
      parameterErrors: [],
      resolvedParameters: { app_name: 'Edge REST API', slug: 'edge-rest-api', db_name: 'edge-rest-api-db' },
      secretsStatus: [
        {
          name: 'API_AUTH_SECRET',
          description: 'Bearer token secret',
          required: true,
          provided: true,
          status: 'provided',
        },
      ],
      resources: [
        {
          bindingName: 'DB',
          bindingType: 'd1',
          desiredName: 'edge-rest-api-db',
          action: 'create_new',
          collisionDetected: false,
          existingMatch: null,
          requiresExplicitApproval: false,
          approvedUseExisting: false,
          availableOptions: [],
          detail: 'Will create isolated D1 database "edge-rest-api-db".',
        },
      ],
      renderedWranglerText: 'name = "edge-rest-api"\n',
      renderedWranglerFormat: 'toml',
      resolvedEnvVars: { LOG_LEVEL: 'info' },
      routingPreview: { mode: 'workers_dev', hostname: null, routePattern: null, notes: null },
      gitSourcePreview: { repoFullName: null, branch: null, subdir: null },
      starterFilesSummary: [{ filePath: 'src/index.ts', sizeBytes: 54 }],
      previewCompatible: true,
    };

    apiFetchMock.mockImplementation(async (url: string) => {
      if (url.startsWith('/api/templates/') && !url.endsWith('/plan') && !url.endsWith('/apply')) {
        return { template: tpl, versions: [ver], linkedApplicationsCount: 0 };
      }
      if (url.endsWith('/plan')) {
        return { plan };
      }
      if (url.endsWith('/apply')) {
        return {
          project: { id: 'new-proj-1', name: 'Edge REST API', slug: 'edge-rest-api', templateVersionNumber: 1 },
          provisioning: { attempted: false, status: 'skipped' },
          deployment: { attempted: false, status: 'skipped' },
          warnings: [],
        };
      }
      return {};
    });

    const onCreated = vi.fn();
    render(
      <ToastProvider>
        <TemplateApplyWizardModal
          open
          template={tpl}
          accounts={[account]}
          experienceMode="guided"
          userRole="org_admin"
          onClose={vi.fn()}
          onCreated={onCreated}
        />
      </ToastProvider>
    );

    await waitFor(() => {
      expect(screen.getByText(/Provision DB and set API_AUTH_SECRET/i)).toBeTruthy();
    });

    // Advance Step 1 -> 2 -> 3 (Secrets)
    fireEvent.click(screen.getByRole('button', { name: /Next Step/i }));
    fireEvent.click(screen.getByRole('button', { name: /Next Step/i }));
    expect(screen.getByText(/Secrets are never copied from templates/i)).toBeTruthy();

    // Jump to Step 9 Final Review and confirm apply
    fireEvent.click(screen.getByRole('button', { name: /9\. Final Review/i }));
    await waitFor(() => {
      expect(screen.getByText('Final Creation Review')).toBeTruthy();
    });
    fireEvent.click(screen.getByRole('button', { name: /Confirm & Create Application/i }));

    await waitFor(() => {
      expect(screen.getByText('Application "Edge REST API" Created')).toBeTruthy();
      expect(screen.getByRole('button', { name: /Open Application Workspace/i })).toBeTruthy();
    });
  });

  it('renders 3-way drift comparison and explicit conflict resolution in ApplicationTemplatePanel', async () => {
    const drift: TemplateDriftComparison = {
      projectId: 'proj-1',
      projectName: 'Orders API',
      templateId: 'tpl-org-custom',
      templateName: 'Org Custom API',
      fromVersionId: 'ver-1',
      fromVersionNumber: 1,
      targetVersionId: 'ver-2',
      targetVersionNumber: 2,
      isUpToDate: false,
      confirmationDigest: 'digest-abc-1234567890',
      summary: {
        unchanged: 1,
        safeAdditions: 1,
        safeUpdates: 0,
        appCustomizations: 0,
        conflicts: 1,
      },
      items: [
        {
          id: 'env_var:LOG_LEVEL',
          category: 'env_var',
          key: 'LOG_LEVEL',
          label: 'Variable LOG_LEVEL',
          classification: 'conflict',
          baseTemplateValue: 'info',
          targetTemplateValue: 'warn',
          currentAppValue: 'debug',
          detail: 'Conflict: both the application and template v2 modified Variable LOG_LEVEL.',
          autoApplicable: false,
        },
        {
          id: 'env_var:RATE_LIMIT',
          category: 'env_var',
          key: 'RATE_LIMIT',
          label: 'Variable RATE_LIMIT',
          classification: 'safe_add',
          baseTemplateValue: null,
          targetTemplateValue: '120',
          currentAppValue: null,
          detail: 'New variable RATE_LIMIT added in template v2.',
          autoApplicable: true,
        },
      ],
      preservedNotices: ['Existing application secrets are never overwritten.'],
    };

    apiFetchMock.mockImplementation(async (url: string) => {
      if (url.includes('/template-drift')) return { drift };
      if (url.includes('/template-updates/propose')) {
        return {
          proposal: {
            id: 'prop-1',
            organizationId: 'org-1',
            projectId: 'proj-1',
            templateId: 'tpl-org-custom',
            fromVersionId: 'ver-1',
            toVersionId: 'ver-2',
            status: 'conflict',
            diff: drift,
            conflicts: [drift.items[0]],
            resolutionChoices: {},
            confirmationDigest: drift.confirmationDigest,
            appliedBy: null,
            appliedAt: null,
            createdBy: 'u-1',
            createdAt: new Date().toISOString(),
            updatedAt: new Date().toISOString(),
          },
        };
      }
      if (url.includes('/apply')) {
        return { appliedChanges: ['Variable RATE_LIMIT'], preservedCustomizations: ['Variable LOG_LEVEL'] };
      }
      return {};
    });

    render(
      <ToastProvider>
        <ApplicationTemplatePanel
          app={sampleApp()}
          experienceMode="developer"
          userRole="org_admin"
          onRefreshApplication={vi.fn(async () => {})}
        />
      </ToastProvider>
    );

    await waitFor(() => {
      expect(screen.getByText(/Template update available/i)).toBeTruthy();
      expect(screen.getByText('Variable LOG_LEVEL')).toBeTruthy();
    });

    fireEvent.click(screen.getAllByRole('button', { name: /Prepare Update Proposal/i })[0]);

    await waitFor(() => {
      expect(screen.getByText(/Keep Application Value/i)).toBeTruthy();
    });

    fireEvent.click(screen.getByLabelText(/Keep Application Value/i));
    fireEvent.click(screen.getByRole('button', { name: /Confirm & Apply Update/i }));

    await waitFor(() => {
      expect(apiFetchMock).toHaveBeenCalledWith(
        '/api/sites-apps/proj-1/template-updates/prop-1/apply',
        expect.objectContaining({ method: 'POST' })
      );
    });
  });
});

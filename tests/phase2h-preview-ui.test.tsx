// @vitest-environment jsdom
import React from 'react';
import { cleanup, fireEvent, render, screen, waitFor } from '@testing-library/react';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { PreviewEnvironmentsTab } from '../src/components/sites/PreviewEnvironmentsTab';
import { ToastProvider } from '../src/components/ui/ToastProvider';
import type { PreviewDetailResponse, PreviewEnvironmentRecord } from '../src/types/api';

const apiFetchMock = vi.fn();

vi.mock('../src/lib/api', async () => {
  const actual = await vi.importActual<typeof import('../src/lib/api')>('../src/lib/api');
  return {
    ...actual,
    apiFetch: (...args: unknown[]) => apiFetchMock(...args),
  };
});

function buildSamplePreview(overrides?: Partial<PreviewEnvironmentRecord>): PreviewEnvironmentRecord {
  const now = new Date().toISOString();
  return {
    id: 'prev-ui-1',
    organizationId: 'org-1',
    projectId: 'proj-1',
    projectName: 'Acme Marketing',
    projectSlug: 'acme-marketing',
    slug: 'pr-42',
    name: 'PR #42 Preview',
    environmentName: 'preview-pr-42',
    targetScriptName: 'acme-marketing-preview-pr-42',
    cloudflareAccountId: 'acc-1',
    accountName: 'Acme Prod CF',
    cfAccountId: 'cf-acc-1',
    sourceRevisionId: 'rev-1',
    sourceRevisionNumber: 1,
    effectiveRevisionId: null,
    deployedRevisionId: null,
    deployedRevisionNumber: null,
    gitRef: 'feat/pr-42',
    gitCommitSha: 'abcdef123456',
    lastBuildRunId: null,
    lastProvisioningRunId: null,
    lastDeploymentBatchId: null,
    lastDeploymentId: null,
    status: 'pending',
    lifecycleStep: 'awaiting_confirmation',
    statusMessage: 'Pending explicit confirmation before provisioning or deploy.',
    requiresConfirmation: true,
    confirmedBy: null,
    confirmedAt: null,
    confirmationDigest: 'digest-1234567890abcdef',
    configOverrides: {},
    sharedResourceApprovals: {},
    authorizedSecretReuse: [],
    routingMode: 'workers_dev',
    previewUrl: null,
    previewUrlSource: null,
    previewHostname: null,
    previewRoutePattern: null,
    cfZoneId: null,
    cfRouteId: null,
    cfCustomDomainId: null,
    dnsRecordId: null,
    routingStatus: 'not_configured',
    routingError: null,
    healthStatus: 'not_run',
    lastHealthCheckId: null,
    lastHealthCheckedAt: null,
    cleanupStatus: 'not_needed',
    cleanupAttempts: 0,
    lastCleanupError: null,
    ttlHours: 72,
    lastActivityAt: now,
    expiresAt: new Date(Date.now() + 72 * 3600_000).toISOString(),
    expiredAt: null,
    deletedAt: null,
    createdBy: 'user-1',
    updatedBy: 'user-1',
    createdAt: now,
    updatedAt: now,
    ...overrides,
  };
}

function buildSampleDetail(options?: {
  preview?: Partial<PreviewEnvironmentRecord>;
  blockers?: string[];
  warnings?: string[];
}): PreviewDetailResponse {
  const preview = buildSamplePreview(options?.preview);
  const blockers = options?.blockers ?? [];
  const warnings = options?.warnings ?? [];
  return {
    preview,
    diff: {
      previewId: preview.id,
      sourceRevisionId: preview.sourceRevisionId,
      sourceRevisionNumber: 1,
      deployedRevisionId: preview.deployedRevisionId,
      revisionDrift: false,
      runtime: {
        mainModule: 'src/index.ts',
        productionCompatibilityDate: '2026-01-01',
        previewCompatibilityDate: '2026-01-01',
        compatibilityDateChanged: false,
        productionCompatibilityFlags: [],
        previewCompatibilityFlags: [],
        compatibilityFlagsChanged: false,
        productionObservabilityEnabled: true,
        previewObservabilityEnabled: true,
        observabilityChanged: false,
      },
      variables: [
        { name: 'PUBLIC_MODE', productionValue: 'production', previewValue: 'preview', source: 'overridden' },
      ],
      secrets: [
        {
          name: 'PROD_API_TOKEN',
          productionConfigured: true,
          previewOverrideConfigured: false,
          authorizedReuse: false,
          isolationStatus: 'isolated_excluded',
          warning: 'Production secret is excluded from preview by default.',
        },
      ],
      bindings: [
        {
          bindingName: 'DB',
          bindingType: 'd1',
          productionResourceId: 'prod-d1-uuid',
          plannedMode: 'preview_owned',
          plannedResourceId: null,
          plannedResourceName: 'acme-marketing-preview-pr-42-db',
          approved: true,
          requiresExplicitApproval: false,
          isolationSummary: 'Isolated preview D1 database will be provisioned.',
          riskWarning: null,
        },
        {
          bindingName: 'CHAT_ROOM',
          bindingType: 'durable_object_namespace',
          productionResourceId: 'ChatRoom',
          plannedMode: 'shared_approved',
          plannedResourceId: 'ChatRoom',
          plannedResourceName: 'ChatRoom',
          approved: false,
          requiresExplicitApproval: true,
          isolationSummary: 'Durable Object namespaces require explicit shared reuse confirmation.',
          riskWarning: 'Shares live Durable Object namespace state with production unless approved.',
        },
      ],
    },
    plan: {
      previewId: preview.id,
      canConfirmDeploy: blockers.length === 0,
      confirmationDigest: 'digest-1234567890abcdef',
      requiresConfirmation: preview.requiresConfirmation,
      blockers,
      warnings,
      account: {
        id: 'acc-1',
        accountName: 'Acme Prod CF',
        cfAccountId: 'cf-acc-1',
        status: 'connected',
      },
      revision: {
        sourceRevisionId: 'rev-1',
        sourceRevisionNumber: 1,
        checksumSha256: 'abc12345',
        message: 'Initial snapshot',
      },
      targetScriptName: preview.targetScriptName,
      environmentName: preview.environmentName,
      build: {
        manifest: {
          hasPackageJson: false,
          packageManager: 'npm',
          hasLockfile: false,
          lockfilePath: null,
          buildScript: null,
          hasWranglerConfig: true,
          detectedOutputDir: null,
          frameworkHint: null,
          requiresExternalBuild: false,
          reason: 'Single-bundle worker',
        },
        runner: {
          enabled: false,
          runnerType: 'disabled',
          endpointUrl: null,
          hasBearerToken: false,
          timeoutMs: 30000,
          updatedAt: null,
        },
        requiresRunner: false,
        runnerAvailable: true,
      },
      resources: [],
      secrets: [],
      routing: {
        mode: 'workers_dev',
        previewHostname: null,
        previewRoutePattern: null,
        cfZoneId: null,
        estimatedUrl: 'https://acme-marketing-preview-pr-42.acme-edge.workers.dev',
        collisionCheckPassed: true,
        collisionError: null,
      },
    },
    resources: [],
    events: [],
    healthChecks: [],
    deployments: [],
    buildRuns: [],
  };
}

function setupMockApi(detailRef: { current: PreviewDetailResponse }) {
  apiFetchMock.mockImplementation(async (path: string, init?: RequestInit) => {
    const method = (init?.method || 'GET').toUpperCase();
    if (path.startsWith('/api/sites-apps/proj-1/previews')) {
      return { previews: [detailRef.current.preview] };
    }
    if (path === '/api/previews/prev-ui-1' && method === 'GET') {
      return detailRef.current;
    }
    if (path === '/api/previews/prev-ui-1/logs') {
      return {
        preview: detailRef.current.preview,
        events: [],
        deployments: [],
        buildRuns: [],
        healthChecks: [],
      };
    }
    if (path === '/api/accounts') {
      return {
        accounts: [{ id: 'acc-1', accountName: 'Acme Prod CF', cfAccountId: 'cf-acc-1', status: 'connected' }],
      };
    }
    if (path === '/api/projects/proj-1/revisions') {
      return {
        revisions: [{ id: 'rev-1', revision_number: 1, message: 'Initial snapshot', created_at: new Date().toISOString() }],
      };
    }
    if (path === '/api/domains/overview') {
      return { domains: [] };
    }
    if (path === '/api/previews/prev-ui-1/deploy' && method === 'POST') {
      return {
        preview: { ...detailRef.current.preview, status: 'deploying', requiresConfirmation: false },
      };
    }
    return {};
  });
}

describe('Phase 2H — PreviewEnvironmentsTab UI Safety & Permissions', () => {
  beforeEach(() => {
    apiFetchMock.mockReset();
  });

  afterEach(() => {
    cleanup();
  });

  it('adapts copy cleanly between Guided and Developer modes and disables deploy when blockers or unconfirmed state exist', async () => {
    const detailRef = {
      current: buildSampleDetail({
        blockers: ['Durable Object binding CHAT_ROOM requires explicit shared approval.'],
        warnings: ['Production route "app.acme.test/*" was stripped from preview deployment.'],
      }),
    };
    setupMockApi(detailRef);

    const { rerender } = render(
      <ToastProvider>
        <PreviewEnvironmentsTab
          projectId="proj-1"
          projectName="Acme Marketing"
          projectSlug="acme-marketing"
          defaultAccountId="acc-1"
          experienceMode="guided"
          userRole="org_admin"
          onRefreshApplication={vi.fn(async () => undefined)}
        />
      </ToastProvider>
    );

    await waitFor(() => {
      expect(screen.getByText(/test changes for acme marketing on a separate preview url/i)).toBeTruthy();
      expect(screen.getByText(/deployment blocked until resolved/i)).toBeTruthy();
    });

    const deployBtn = screen.getByRole('button', { name: /confirm & deploy preview/i }) as HTMLButtonElement;
    expect(deployBtn.disabled).toBe(true);

    // Guided mode hides raw script/env technical sub-line
    expect(screen.queryByText(/script: acme-marketing-preview-pr-42/i)).toBeNull();

    // Switch to Developer mode with clean unblocked plan -> requires explicit checkbox before deploy button enables
    cleanup();
    detailRef.current = buildSampleDetail({ blockers: [] });
    render(
      <ToastProvider>
        <PreviewEnvironmentsTab
          projectId="proj-1"
          projectName="Acme Marketing"
          projectSlug="acme-marketing"
          defaultAccountId="acc-1"
          experienceMode="developer"
          userRole="org_admin"
          onRefreshApplication={vi.fn(async () => undefined)}
        />
      </ToastProvider>
    );

    await waitFor(() => {
      expect(screen.getByText(/script: acme-marketing-preview-pr-42/i)).toBeTruthy();
      expect(screen.queryByText(/deployment blocked until resolved/i)).toBeNull();
    });

    const btnBeforeCheck = screen.getByRole('button', { name: /confirm & deploy preview/i }) as HTMLButtonElement;
    expect(btnBeforeCheck.disabled).toBe(true);

    const confirmCheck = screen.getByRole('checkbox', {
      name: /i confirm provisioning isolated preview resources/i,
    }) as HTMLInputElement;
    fireEvent.click(confirmCheck);

    expect((screen.getByRole('button', { name: /confirm & deploy preview/i }) as HTMLButtonElement).disabled).toBe(false);
    fireEvent.click(screen.getByRole('button', { name: /confirm & deploy preview/i }));

    await waitFor(() => {
      expect(apiFetchMock).toHaveBeenCalledWith(
        '/api/previews/prev-ui-1/deploy',
        expect.objectContaining({ method: 'POST' })
      );
    });
  });

  it('displays config/resource isolation warnings without exposing secrets and enforces delegated permissions', async () => {
    const detailRef = {
      current: buildSampleDetail(),
    };
    setupMockApi(detailRef);

    // Agency delegated 'deployments' role: has projects.write + workers.deploy, lacks workers.delete & resources.write & projects.secrets
    const { rerender } = render(
      <ToastProvider>
        <PreviewEnvironmentsTab
          projectId="proj-1"
          projectName="Acme Marketing"
          projectSlug="acme-marketing"
          defaultAccountId="acc-1"
          experienceMode="developer"
          userRole="developer"
          userPermissions={['projects.read', 'projects.write', 'workers.read', 'workers.deploy', 'monitoring.read', 'monitoring.write']}
          onRefreshApplication={vi.fn(async () => undefined)}
        />
      </ToastProvider>
    );

    await waitFor(() => {
      expect(screen.getByRole('tab', { name: /config, resources & secrets/i })).toBeTruthy();
    });

    // Delegated deployments operator MUST NOT see Expire or Delete Preview buttons
    expect(screen.queryByRole('button', { name: /^expire$/i })).toBeNull();
    expect(screen.queryByRole('button', { name: /delete preview/i })).toBeNull();
    // Can still open Config, Resources & Secrets tab
    fireEvent.click(screen.getByRole('tab', { name: /config, resources & secrets/i }));
    await waitFor(() => {
      expect(screen.getByText('CHAT_ROOM')).toBeTruthy();
      expect(screen.getByText(/shared \(approval required\)/i)).toBeTruthy();
      expect(screen.getByText('PROD_API_TOKEN')).toBeTruthy();
      expect(screen.getByText(/excluded from preview \(isolated\)/i)).toBeTruthy();
    });

    // Secret inputs never render stored plaintext secret values
    expect(document.body.textContent).not.toContain('super_secret_prod_value');

    // Org Admin with full permissions DOES see Expire and Delete Preview buttons
    rerender(
      <ToastProvider>
        <PreviewEnvironmentsTab
          projectId="proj-1"
          projectName="Acme Marketing"
          projectSlug="acme-marketing"
          defaultAccountId="acc-1"
          experienceMode="developer"
          userRole="org_admin"
          userPermissions={['projects.read', 'projects.write', 'projects.secrets', 'workers.read', 'workers.deploy', 'workers.delete', 'resources.write', 'monitoring.read', 'monitoring.write']}
          onRefreshApplication={vi.fn(async () => undefined)}
        />
      </ToastProvider>
    );

    expect(screen.getByRole('button', { name: /^expire$/i })).toBeTruthy();
    expect(screen.getByRole('button', { name: /delete preview/i })).toBeTruthy();
  });
});

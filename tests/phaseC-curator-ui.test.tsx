// @vitest-environment jsdom
import React from 'react';
import { cleanup, fireEvent, render, screen, waitFor } from '@testing-library/react';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { DeployableCatalogPanel } from '../src/components/sites/DeployableCatalogPanel';
import { SitesAppsView } from '../src/components/sites/SitesAppsView';
import { ToastProvider } from '../src/components/ui/ToastProvider';
import { CURATOR_CHECKLIST_DEFINITIONS } from '../src/worker/services/catalog-curator-service';
import type {
  CatalogCuratorQueueResponse,
  CatalogCuratorReviewDetailResponse,
  CatalogEvaluationRunRecord,
  CatalogPublicVerificationSummary,
  CatalogPublicVerificationsResponse,
  CatalogRepositoriesListResponse,
  CatalogRepositoryDetailResponse,
  CatalogRepositorySummary,
} from '../src/types/api';

const apiFetchMock = vi.fn();

vi.mock('../src/lib/api', async () => {
  const actual = await vi.importActual<typeof import('../src/lib/api')>('../src/lib/api');
  return {
    ...actual,
    apiFetch: (...args: unknown[]) => apiFetchMock(...args),
  };
});

function makeEvalRun(overrides: Partial<CatalogEvaluationRunRecord> = {}): CatalogEvaluationRunRecord {
  const now = new Date().toISOString();
  return {
    id: overrides.id || 'eval-c-1',
    catalogRepositoryId: overrides.catalogRepositoryId || 'repo-verified',
    repositoryCommitSha: overrides.repositoryCommitSha || '1234567890abcdef',
    evaluatorVersion: 'phaseB-static-v1',
    evaluationStatus: 'completed',
    suggestedClassification: 'ready_to_deploy',
    deploymentTarget: 'cloudflare_workers',
    complexity: 'low',
    completenessState: 'automated_deployment_candidate',
    checks: {
      repositoryPath: '/',
      commitSha: overrides.repositoryCommitSha || '1234567890abcdef',
      treeTruncated: false,
      filesInspected: ['wrangler.toml', 'src/index.ts'],
      missingOrFailedFiles: [],
      incompleteReason: null,
      rateLimitRemaining: 50,
      wrangler: {
        foundFiles: ['wrangler.toml'],
        parsedFormat: 'toml',
        valid: true,
        compatibilityDate: '2026-01-01',
        compatibilityFlags: [],
        environments: [],
        hasMigrations: false,
        hasBuildConfig: false,
        hasAssetsConfig: false,
        hasPagesConfig: false,
        hardcodedAccountId: false,
        hardcodedZoneIds: false,
        hardcodedResourceIds: [],
        validationErrors: [],
        validationWarnings: [],
        preservedUnknownKeys: [],
        preservedUnknownSnapshot: {},
      },
      workflows: [],
      classificationTrace: {
        precedenceRuleMatched: '9_ready_to_deploy_automated_candidate',
        rationale: 'Clean Worker module.',
        isArchivedOrDeprecated: false,
        isStaleRepo: false,
        isExampleOrStarter: false,
        isFrameworkOrLibrary: false,
        readmeHeadline: 'Clean Worker',
      },
      auditNotice: 'Automated static analysis only.',
    },
    supportedServices: [
      {
        service: 'workers',
        label: 'Cloudflare Workers',
        detectedInRepo: true,
        requiredByApp: true,
        supportedByClareos: true,
        supportStatus: 'supported',
        evidence: ['wrangler core'],
      },
    ],
    requiredBindings: [],
    environmentVariables: [],
    secretDeclarations: [],
    externalServices: [],
    buildManifest: {
      hasPackageJson: true,
      packageName: 'clean-worker',
      packageManager: 'npm',
      lockfileDetected: 'package-lock.json',
      scripts: {},
      runtimeDependencies: {},
      devDependencies: {},
      configuredBuildCommand: null,
      suggestedBuildCommand: null,
      outputDirectory: null,
      configuredCwd: null,
      hasStaticAssets: false,
      staticAssetsDirectory: null,
      hasTypeScriptConfig: true,
      isPreBuiltModuleDeployable: true,
      requiresExternalBuildRunner: false,
      clareosEngineCompatible: true,
      frameworkDetected: null,
      entryModule: 'src/index.ts',
      entryModuleFound: true,
      lifecycleScripts: [],
      blockers: [],
      warnings: [],
    },
    dependencyRisks: [],
    securityFindings: [],
    licenseFindings: {
      spdxId: 'MIT',
      licenseName: 'MIT License',
      category: 'permissive_open_source',
      detectedFrom: ['github_metadata'],
      isClearForCommercialUse: true,
      requiresLegalReview: false,
      notice: 'Permissive open-source licence (MIT).',
    },
    blockingReasons: [],
    warningReasons: [],
    evaluatedAt: now,
    createdAt: now,
    ...overrides,
  };
}

function makeSummary(
  overrides: Partial<CatalogPublicVerificationSummary> = {}
): CatalogPublicVerificationSummary {
  return {
    effectiveStatus: 'not_reviewed',
    isCurrentCommitVerified: false,
    verifiedCommitSha: null,
    verifiedEvaluationId: null,
    policyVersion: null,
    verifiedAt: null,
    publicSummary: null,
    revocationReason: null,
    staleReason: null,
    previousDecision: null,
    trustDisclaimer:
      'Curator verification confirms human review of static compatibility, license disclosure, and surfaced security findings for one exact commit SHA. It is not a live deployment guarantee or production security certification.',
    ...overrides,
  };
}

function makeRepo(overrides: Partial<CatalogRepositorySummary> = {}): CatalogRepositorySummary {
  const now = new Date().toISOString();
  return {
    id: overrides.id || 'repo-verified',
    sourceKey: 'github:org:cloudflare',
    provider: 'github',
    repoFullName: overrides.repoFullName || 'cloudflare/verified-worker',
    repoOwner: 'cloudflare',
    repoName: 'verified-worker',
    subdirPath: '',
    isMonorepoEntry: false,
    isOfficialCloudflare: true,
    htmlUrl: 'https://github.com/cloudflare/verified-worker',
    defaultBranch: 'main',
    latestCommitSha: overrides.latestCommitSha || '1234567890abcdef',
    description: 'Clean Cloudflare Worker',
    topics: ['cloudflare-workers'],
    primaryLanguage: 'TypeScript',
    starsCount: 120,
    forksCount: 15,
    archived: false,
    disabled: false,
    licenseSpdx: 'MIT',
    licenseName: 'MIT License',
    repoPushedAt: now,
    repoUpdatedAt: now,
    discoveredAt: now,
    lastSyncedAt: now,
    latestEvaluationId: overrides.latestEvaluation?.id || 'eval-c-1',
    lastEvaluatedCommitSha: overrides.latestCommitSha || '1234567890abcdef',
    lastEvaluatedAt: now,
    evaluationStatus: 'completed',
    suggestedClassification: 'ready_to_deploy',
    completenessState: 'automated_deployment_candidate',
    latestEvaluation: overrides.latestEvaluation ?? makeEvalRun(),
    verificationSummary: overrides.verificationSummary ?? makeSummary(),
    ...overrides,
  };
}

describe('Phase C — Curator Governance & Public Trust Indicators UI', () => {
  beforeEach(() => {
    apiFetchMock.mockReset();
  });

  afterEach(() => {
    cleanup();
  });

  it('hides all Curator Queue and Review controls from non-curator super_admin and renders distinct commit-bound trust statuses', async () => {
    const verifiedRepo = makeRepo({
      id: 'repo-verified',
      repoFullName: 'cloudflare/verified-worker',
      latestCommitSha: '1234567890abcdef',
      verificationSummary: makeSummary({
        effectiveStatus: 'approved',
        isCurrentCommitVerified: true,
        verifiedCommitSha: '1234567890abcdef',
        verifiedEvaluationId: 'eval-c-1',
        publicSummary: 'Verified clean for commit 1234567.',
      }),
    });

    const staleRepo = makeRepo({
      id: 'repo-stale',
      repoFullName: 'cloudflare/stale-verified-worker',
      latestCommitSha: 'fedcba0987654321',
      verificationSummary: makeSummary({
        effectiveStatus: 'stale',
        isCurrentCommitVerified: false,
        verifiedCommitSha: '1234567890abcdef',
        staleReason: 'Repository moved to commit fedcba0 since prior curator approval.',
      }),
    });

    const revokedRepo = makeRepo({
      id: 'repo-revoked',
      repoFullName: 'acme/revoked-worker',
      verificationSummary: makeSummary({
        effectiveStatus: 'revoked',
        revocationReason: 'Missing credential disclosure',
      }),
    });

    const listResponse: CatalogRepositoriesListResponse = {
      repositories: [verifiedRepo, staleRepo, revokedRepo],
      total: 3,
      limit: 50,
      offset: 0,
      summary: {
        totalCatalogEntries: 3,
        evaluatedCount: 3,
        incompleteCount: 0,
        notEvaluatedCount: 0,
        automatedReadyCandidatesCount: 3,
        needsReviewCount: 0,
      },
      cursors: [],
    };

    const detailResponse: CatalogRepositoryDetailResponse = {
      repository: verifiedRepo,
      latestEvaluation: verifiedRepo.latestEvaluation,
      evaluationHistory: verifiedRepo.latestEvaluation ? [verifiedRepo.latestEvaluation] : [],
      commitStale: false,
      verificationSummary: verifiedRepo.verificationSummary!,
      humanSummary: {
        whatItDoes: 'Clean API Worker.',
        whereItCanRun: 'Cloudflare Workers',
        cloudflareResourcesNeeded: ['None'],
        externalServicesNeeded: ['None'],
        buildAndDeploymentRequirements: ['Pre-built'],
        securityAndDependencyNotices: ['MIT'],
        evaluationEvidenceSummary: ['Commit 1234567'],
        notYetSupported: ['None'],
      },
    };

    const publicVerifs: CatalogPublicVerificationsResponse = {
      repositoryId: verifiedRepo.id,
      verificationSummary: verifiedRepo.verificationSummary!,
      verifications: [
        {
          id: 'verif-1',
          catalogRepositoryId: verifiedRepo.id,
          repositoryCommitSha: '1234567890abcdef',
          evaluationRunId: 'eval-c-1',
          decision: 'approved',
          policyVersion: 'phaseC-curator-policy-v1',
          publicSummary: 'Verified clean for commit 1234567.',
          revocationReason: null,
          supersedesVerificationId: null,
          verifiedAt: new Date().toISOString(),
          createdAt: new Date().toISOString(),
          checklistSummary: { passed: 10, failed: 0, notApplicable: 0, needsAttention: 0, total: 10 },
        },
      ],
    };

    apiFetchMock.mockImplementation(async (url: string) => {
      if (url === '/api/sites-apps') {
        return {
          apps: [],
          unlinkedWorkers: [],
          onboardingDrafts: [],
          summary: { totalApps: 0, deployedApps: 0, attentionApps: 0, healthyApps: 0, notCheckedApps: 0 },
        };
      }
      if (url.startsWith('/api/catalog/repositories?')) return listResponse;
      if (url === `/api/catalog/repositories/${verifiedRepo.id}`) return detailResponse;
      if (url === `/api/catalog/repositories/${verifiedRepo.id}/verifications`) return publicVerifs;
      return {};
    });

    render(
      <ToastProvider>
        <SitesAppsView
          accounts={[]}
          projects={[]}
          userRole="super_admin"
          isCatalogCurator={false}
          experienceMode="guided"
          onChangeExperienceMode={() => {}}
          onRefreshWorkspace={async () => {}}
          onNavigateTab={() => {}}
          onOpenProjectSection={() => {}}
          onOpenDeploymentsForProject={() => {}}
        />
      </ToastProvider>
    );

    fireEvent.click(await screen.findByRole('tab', { name: /Deployable Catalog/i }));

    await waitFor(() => {
      expect(screen.getByText('Curator verified (1234567)')).toBeTruthy();
    });
    expect(screen.getAllByText('Verification stale').length).toBeGreaterThanOrEqual(2);
    expect(screen.getAllByText('Verification revoked').length).toBeGreaterThanOrEqual(2);

    // Even as tenant super_admin, zero Curator Queue or Approve/Verify controls appear
    expect(screen.queryByRole('button', { name: /Curator Review Queue/i })).toBeNull();
    expect(screen.queryByRole('button', { name: /Curator Review/i })).toBeNull();
    expect(screen.queryByRole('button', { name: /approve|verify/i })).toBeNull();
    expect(screen.queryByRole('button', { name: /^deploy$/i })).toBeNull();

    // Open detail view and verify Trust Governance card & disclaimer appear with no Curator button
    fireEvent.click(screen.getAllByRole('button', { name: /Inspect Compatibility Report/i })[0]);

    await waitFor(() => {
      expect(screen.getByText('Trust Governance: Automated Evaluation vs. Human Curator Verification')).toBeTruthy();
    });
    expect(screen.getByText(/not a live deployment guarantee/i)).toBeTruthy();
    expect(screen.queryByRole('button', { name: /Open Curator Review/i })).toBeNull();
    expect(screen.queryByRole('button', { name: /approve|verify/i })).toBeNull();
  });

  it('enables Curator Review Queue and checklist verification submission when isCatalogCurator === true with zero Deploy buttons', async () => {
    const repo = makeRepo({
      id: 'repo-queue-1',
      repoFullName: 'cloudflare/queue-worker',
      latestCommitSha: 'abcdef1234567890',
    });

    const listResponse: CatalogRepositoriesListResponse = {
      repositories: [repo],
      total: 1,
      limit: 50,
      offset: 0,
      summary: {
        totalCatalogEntries: 1,
        evaluatedCount: 1,
        incompleteCount: 0,
        notEvaluatedCount: 0,
        automatedReadyCandidatesCount: 1,
        needsReviewCount: 0,
      },
      cursors: [],
    };

    const queueResponse: CatalogCuratorQueueResponse = {
      policyVersion: 'phaseC-curator-policy-v1',
      summary: {
        pendingReviewCount: 1,
        staleCount: 0,
        changesRequestedCount: 0,
        inReviewCount: 0,
        approvedCount: 0,
      },
      queue: [
        {
          repository: repo,
          verificationSummary: makeSummary(),
          eligibility: {
            eligible: true,
            blockers: [],
            warnings: [],
            targetCommitSha: repo.latestCommitSha,
            targetEvaluationRunId: repo.latestEvaluationId,
          },
          queueCategory: 'ready_for_review',
          priorityScore: 75,
        },
      ],
    };

    const reviewDetail: CatalogCuratorReviewDetailResponse = {
      policyVersion: 'phaseC-curator-policy-v1',
      checklistDefinitions: CURATOR_CHECKLIST_DEFINITIONS,
      repository: repo,
      latestEvaluation: repo.latestEvaluation,
      evaluationHistory: repo.latestEvaluation ? [repo.latestEvaluation] : [],
      commitStale: false,
      verificationSummary: makeSummary(),
      eligibility: {
        eligible: true,
        blockers: [],
        warnings: [],
        targetCommitSha: repo.latestCommitSha,
        targetEvaluationRunId: repo.latestEvaluationId,
      },
      activeReviewClaim: null,
      verificationHistory: [],
    };

    apiFetchMock.mockImplementation(async (url: string, init?: RequestInit) => {
      if (url.startsWith('/api/catalog/repositories?')) return listResponse;
      if (url === '/api/catalog/curator/queue') return queueResponse;
      if (url === `/api/catalog/curator/repositories/${repo.id}/review`) return reviewDetail;
      if (
        url === `/api/catalog/curator/repositories/${repo.id}/verification` &&
        init?.method === 'POST'
      ) {
        return {
          verification: { id: 'verif-new' },
          verificationSummary: makeSummary({
            effectiveStatus: 'approved',
            isCurrentCommitVerified: true,
            verifiedCommitSha: repo.latestCommitSha,
          }),
        };
      }
      return {};
    });

    render(
      <ToastProvider>
        <DeployableCatalogPanel
          userRole="developer"
          userPermissions={['projects.read']}
          isCatalogCurator={true}
        />
      </ToastProvider>
    );

    const queueBtn = await screen.findByRole('button', { name: /Curator Review Queue/i });
    fireEvent.click(queueBtn);

    await waitFor(() => {
      expect(screen.getByText('Pending Review')).toBeTruthy();
      expect(screen.getByRole('button', { name: /Review Entry/i })).toBeTruthy();
    });

    // Zero Deploy buttons in curator queue
    expect(screen.queryByRole('button', { name: /^deploy$/i })).toBeNull();

    fireEvent.click(screen.getByRole('button', { name: /Review Entry/i }));

    await waitFor(() => {
      expect(screen.getByText(/Curator Review: cloudflare\/queue-worker/i)).toBeTruthy();
    });

    // Set all 10 checklist items to passed and enter public summary
    for (const def of CURATOR_CHECKLIST_DEFINITIONS) {
      const selectEl = screen.getByLabelText(`Checklist status for ${def.title}`) as HTMLSelectElement;
      fireEvent.change(selectEl, { target: { value: 'passed' } });
    }
    fireEvent.change(screen.getByLabelText(/Public Verification Summary/i), {
      target: { value: 'Static review complete for commit abcdef1.' },
    });

    // Zero Deploy buttons in CuratorReviewPanel too
    expect(screen.queryByRole('button', { name: /^deploy$/i })).toBeNull();

    fireEvent.click(screen.getByRole('button', { name: /Approve Commit/i }));

    await waitFor(() => {
      expect(apiFetchMock).toHaveBeenCalledWith(
        `/api/catalog/curator/repositories/${repo.id}/verification`,
        expect.objectContaining({ method: 'POST' })
      );
    });
  });
});

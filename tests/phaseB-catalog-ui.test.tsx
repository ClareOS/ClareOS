// @vitest-environment jsdom
import React from 'react';
import { cleanup, fireEvent, render, screen, waitFor } from '@testing-library/react';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { DeployableCatalogPanel } from '../src/components/sites/DeployableCatalogPanel';
import { SitesAppsView } from '../src/components/sites/SitesAppsView';
import { ToastProvider } from '../src/components/ui/ToastProvider';
import type {
  CatalogEvaluationRunRecord,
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
    id: overrides.id || 'eval-1',
    catalogRepositoryId: overrides.catalogRepositoryId || 'repo-1',
    repositoryCommitSha: overrides.repositoryCommitSha || 'abc1234567890',
    evaluatorVersion: 'phaseB-static-v1',
    evaluationStatus: overrides.evaluationStatus || 'completed',
    suggestedClassification: overrides.suggestedClassification || 'ready_to_deploy',
    deploymentTarget: overrides.deploymentTarget || 'cloudflare_workers',
    complexity: overrides.complexity || 'low',
    completenessState: overrides.completenessState || 'automated_deployment_candidate',
    checks: {
      repositoryPath: '/',
      commitSha: overrides.repositoryCommitSha || 'abc1234567890',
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
        preservedUnknownKeys: ['placement'],
        preservedUnknownSnapshot: { placement: { mode: 'smart' } },
      },
      workflows: [],
      classificationTrace: {
        precedenceRuleMatched: '9_ready_to_deploy_automated_candidate',
        rationale: 'Pre-built Cloudflare Worker module.',
        isArchivedOrDeprecated: false,
        isStaleRepo: false,
        isExampleOrStarter: false,
        isFrameworkOrLibrary: false,
        readmeHeadline: 'Minimal Edge API',
      },
      auditNotice:
        'Automated static analysis only. Does not represent administrator approval, production security sign-off, or live Cloudflare deployment verification.',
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
      packageName: 'edge-api',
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

function makeRepo(overrides: Partial<CatalogRepositorySummary> = {}): CatalogRepositorySummary {
  const now = new Date().toISOString();
  return {
    id: overrides.id || 'repo-1',
    sourceKey: 'github:org:cloudflare',
    provider: 'github',
    repoFullName: overrides.repoFullName || 'cloudflare/clean-worker',
    repoOwner: 'cloudflare',
    repoName: 'clean-worker',
    subdirPath: overrides.subdirPath || '',
    isMonorepoEntry: Boolean(overrides.subdirPath),
    isOfficialCloudflare: overrides.isOfficialCloudflare ?? true,
    htmlUrl: 'https://github.com/cloudflare/clean-worker',
    defaultBranch: 'main',
    latestCommitSha: 'abc1234567890',
    description: overrides.description || 'Sample Cloudflare Worker repository.',
    topics: ['cloudflare-workers'],
    primaryLanguage: 'TypeScript',
    starsCount: 100,
    forksCount: 10,
    archived: false,
    disabled: false,
    licenseSpdx: 'MIT',
    licenseName: 'MIT License',
    repoPushedAt: now,
    repoUpdatedAt: now,
    discoveredAt: now,
    lastSyncedAt: now,
    latestEvaluationId: overrides.latestEvaluation?.id || null,
    lastEvaluatedCommitSha: overrides.latestEvaluation?.repositoryCommitSha || null,
    lastEvaluatedAt: overrides.latestEvaluation ? now : null,
    evaluationStatus: overrides.evaluationStatus || 'completed',
    suggestedClassification: overrides.suggestedClassification ?? 'ready_to_deploy',
    completenessState: overrides.completenessState || 'automated_deployment_candidate',
    latestEvaluation: overrides.latestEvaluation === undefined ? makeEvalRun() : overrides.latestEvaluation,
  };
}

function sampleListResponse(): CatalogRepositoriesListResponse {
  return {
    repositories: [
      makeRepo({
        id: 'repo-candidate',
        repoFullName: 'cloudflare/ready-worker',
        completenessState: 'automated_deployment_candidate',
        suggestedClassification: 'ready_to_deploy',
        latestEvaluation: makeEvalRun({ id: 'eval-cand', catalogRepositoryId: 'repo-candidate' }),
      }),
      makeRepo({
        id: 'repo-passed',
        repoFullName: 'cloudflare/config-worker',
        completenessState: 'automated_evaluation_passed',
        suggestedClassification: 'deployable_with_config',
        latestEvaluation: makeEvalRun({
          id: 'eval-passed',
          catalogRepositoryId: 'repo-passed',
          suggestedClassification: 'deployable_with_config',
          completenessState: 'automated_evaluation_passed',
        }),
      }),
      makeRepo({
        id: 'repo-incomplete',
        repoFullName: 'cloudflare/truncated-repo',
        evaluationStatus: 'incomplete',
        suggestedClassification: 'needs_review',
        completenessState: 'evaluation_incomplete',
        latestEvaluation: makeEvalRun({
          id: 'eval-inc',
          catalogRepositoryId: 'repo-incomplete',
          evaluationStatus: 'incomplete',
          suggestedClassification: 'needs_review',
          completenessState: 'evaluation_incomplete',
        }),
      }),
      makeRepo({
        id: 'repo-review',
        repoFullName: 'acme/secret-leak-repo',
        isOfficialCloudflare: false,
        evaluationStatus: 'completed',
        suggestedClassification: 'needs_review',
        completenessState: 'needs_review',
        latestEvaluation: makeEvalRun({
          id: 'eval-rev',
          catalogRepositoryId: 'repo-review',
          suggestedClassification: 'needs_review',
          completenessState: 'needs_review',
        }),
      }),
      makeRepo({
        id: 'repo-uneval',
        repoFullName: 'acme/pending-repo',
        isOfficialCloudflare: false,
        evaluationStatus: 'not_evaluated',
        suggestedClassification: null,
        completenessState: 'not_evaluated',
        latestEvaluation: null,
      }),
    ],
    total: 5,
    limit: 50,
    offset: 0,
    summary: {
      totalCatalogEntries: 5,
      evaluatedCount: 3,
      incompleteCount: 1,
      notEvaluatedCount: 1,
      automatedReadyCandidatesCount: 1,
      needsReviewCount: 2,
    },
    cursors: [],
  };
}

function sampleDetailResponse(): CatalogRepositoryDetailResponse {
  const evalRun = makeEvalRun({
    id: 'eval-cand',
    catalogRepositoryId: 'repo-candidate',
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
      {
        service: 'workers_ai',
        label: 'Workers AI ([ai])',
        detectedInRepo: true,
        requiredByApp: true,
        supportedByClareos: false,
        supportStatus: 'not_supported',
        evidence: ['wrangler.ai'],
      },
    ],
  });
  const repo = makeRepo({
    id: 'repo-candidate',
    repoFullName: 'cloudflare/ready-worker',
    latestEvaluation: evalRun,
  });
  return {
    repository: repo,
    latestEvaluation: evalRun,
    evaluationHistory: [evalRun],
    commitStale: false,
    humanSummary: {
      whatItDoes: 'Minimal Edge API Worker built for Cloudflare Workers.',
      whereItCanRun: 'Cloudflare Workers (Direct ES Module)',
      cloudflareResourcesNeeded: ['No Cloudflare bindings detected.'],
      externalServicesNeeded: ['No external third-party services detected.'],
      buildAndDeploymentRequirements: ['Package manager: npm', 'Entry module appears directly deployable.'],
      securityAndDependencyNotices: ['Licence: MIT (permissive open source)'],
      evaluationEvidenceSummary: ['Evaluated commit SHA: abc1234567890', 'Automated static analysis only.'],
      notYetSupported: ['Workers AI ([ai]): detected in repository, not supported by ClareOS yet.'],
    },
  };
}

describe('Phase B — Deployable Catalog UI & 8-Section Compatibility Report', () => {
  beforeEach(() => {
    apiFetchMock.mockReset();
  });

  afterEach(() => {
    cleanup();
  });

  it('distinguishes all catalog evaluation completeness states and renders zero Deploy or Admin Approve actions', async () => {
    const listData = sampleListResponse();
    const detailData = sampleDetailResponse();

    apiFetchMock.mockImplementation(async (url: string) => {
      if (url.startsWith('/api/catalog/repositories?')) return listData;
      if (url === '/api/catalog/repositories/repo-candidate') return detailData;
      return {};
    });

    render(
      <ToastProvider>
        <DeployableCatalogPanel userRole="org_admin" userPermissions={['projects.read', 'projects.write']} />
      </ToastProvider>
    );

    await waitFor(() => {
      expect(screen.getByText('cloudflare/ready-worker')).toBeTruthy();
    });

    expect(screen.getAllByText('Automated candidate (not admin-approved)').length).toBeGreaterThan(0);
    expect(screen.getAllByText('Automated evaluation passed').length).toBeGreaterThan(0);
    expect(screen.getAllByText('Evaluation incomplete').length).toBeGreaterThan(0);
    expect(screen.getAllByText('Needs review').length).toBeGreaterThan(0);
    expect(screen.getAllByText('Not evaluated').length).toBeGreaterThan(0);

    // Explicitly assert NO Deploy or Admin Verification buttons exist in catalog view
    expect(screen.queryByRole('button', { name: /^deploy$/i })).toBeNull();
    expect(screen.queryByRole('button', { name: /approve|verify/i })).toBeNull();

    // Open detail view and verify all 8 required sections render
    fireEvent.click(screen.getAllByRole('button', { name: /Inspect Compatibility Report/i })[0]);

    await waitFor(() => {
      expect(screen.getByText('1. What this project does')).toBeTruthy();
    });

    expect(screen.getByText('2. Where it can run')).toBeTruthy();
    expect(screen.getByText('3. Cloudflare resources needed')).toBeTruthy();
    expect(screen.getByText('4. External services needed')).toBeTruthy();
    expect(screen.getByText('5. Build and deployment requirements')).toBeTruthy();
    expect(screen.getByText('6. Security and dependency notices')).toBeTruthy();
    expect(screen.getByText('7. Evaluation evidence')).toBeTruthy();
    expect(screen.getByText('8. What is not yet supported')).toBeTruthy();
    expect(screen.getByText('Immutable Evaluation Run History')).toBeTruthy();

    // Verify no Deploy or Admin Approval button in detail view either
    expect(screen.queryByRole('button', { name: /^deploy$/i })).toBeNull();
    expect(screen.queryByRole('button', { name: /approve|verify/i })).toBeNull();
  });

  it('adds Deployable Catalog tab cleanly to SitesAppsView without disrupting Applications or Templates tabs', async () => {
    const listData = sampleListResponse();
    apiFetchMock.mockImplementation(async (url: string) => {
      if (url === '/api/sites-apps') {
        return {
          apps: [],
          unlinkedWorkers: [],
          onboardingDrafts: [],
          summary: { totalApps: 0, deployedApps: 0, attentionApps: 0, healthyApps: 0, notCheckedApps: 0 },
        };
      }
      if (url.startsWith('/api/catalog/repositories?')) return listData;
      return {};
    });

    render(
      <ToastProvider>
        <SitesAppsView
          accounts={[]}
          projects={[]}
          userRole="org_admin"
          experienceMode="guided"
          onChangeExperienceMode={() => {}}
          onRefreshWorkspace={async () => {}}
          onNavigateTab={() => {}}
          onOpenProjectSection={() => {}}
          onOpenDeploymentsForProject={() => {}}
        />
      </ToastProvider>
    );

    const catalogTab = await screen.findByRole('tab', { name: /Deployable Catalog/i });
    expect(screen.getByRole('tab', { name: /Applications/i })).toBeTruthy();
    expect(screen.getByRole('tab', { name: /Templates & Blueprints/i })).toBeTruthy();

    fireEvent.click(catalogTab);

    await waitFor(() => {
      expect(screen.getByText('cloudflare/ready-worker')).toBeTruthy();
    });
  });

  it('displays visible stale commit badge and preserves completed report warning when newer retry failed', async () => {
    const commitA = 'aaaa1111aaaa1111';
    const commitB = 'bbbb2222bbbb2222';
    const evalA = makeEvalRun({
      id: 'eval-a',
      catalogRepositoryId: 'repo-stale',
      repositoryCommitSha: commitA,
      evaluationStatus: 'completed',
      suggestedClassification: 'ready_to_deploy',
    });
    const failedEvalB = makeEvalRun({
      id: 'eval-b-failed',
      catalogRepositoryId: 'repo-stale',
      repositoryCommitSha: commitB,
      evaluationStatus: 'incomplete',
      suggestedClassification: 'needs_review',
      completenessState: 'evaluation_incomplete',
    });

    const staleRepo = makeRepo({
      id: 'repo-stale',
      repoFullName: 'cloudflare/stale-worker',
      latestCommitSha: commitB,
      latestEvaluation: evalA,
    });
    staleRepo.latestCommitSha = commitB;
    staleRepo.lastEvaluatedCommitSha = commitA;
    staleRepo.commitStale = true;

    const listData: CatalogRepositoriesListResponse = {
      repositories: [staleRepo],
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

    const detailData: CatalogRepositoryDetailResponse = {
      repository: staleRepo,
      latestEvaluation: evalA,
      evaluationHistory: [failedEvalB, evalA],
      commitStale: true,
      humanSummary: {
        whatItDoes: 'Stale test worker.',
        whereItCanRun: 'Cloudflare Workers',
        cloudflareResourcesNeeded: ['None'],
        externalServicesNeeded: ['None'],
        buildAndDeploymentRequirements: ['Pre-built'],
        securityAndDependencyNotices: ['MIT'],
        evaluationEvidenceSummary: [`Evaluated commit SHA: ${commitA}`],
        notYetSupported: ['None'],
      },
    };

    apiFetchMock.mockImplementation(async (url: string) => {
      if (url.startsWith('/api/catalog/repositories?')) return listData;
      if (url === '/api/catalog/repositories/repo-stale') return detailData;
      return {};
    });

    render(
      <ToastProvider>
        <DeployableCatalogPanel userRole="org_admin" userPermissions={['projects.read', 'projects.write']} />
      </ToastProvider>
    );

    await waitFor(() => {
      expect(screen.getByText('Commit changed (evaluation stale)')).toBeTruthy();
    });

    fireEvent.click(screen.getByRole('button', { name: /Inspect Compatibility Report/i }));

    await waitFor(() => {
      expect(screen.getByText('Repository commit changed since last evaluation')).toBeTruthy();
    });
    expect(screen.getByText('Recent re-evaluation attempt did not complete')).toBeTruthy();
  });
});

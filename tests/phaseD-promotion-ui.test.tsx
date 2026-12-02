// @vitest-environment jsdom
import React from 'react';
import { cleanup, fireEvent, render, screen, waitFor } from '@testing-library/react';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { DeployableCatalogPanel } from '../src/components/sites/DeployableCatalogPanel';
import { TemplatesLibraryPanel } from '../src/components/sites/TemplatesLibraryPanel';
import { ToastProvider } from '../src/components/ui/ToastProvider';
import type {
  ApplicationTemplateRecord,
  CatalogCuratorPromotionDetailResponse,
  CatalogCuratorPromotionsQueueResponse,
  CatalogEvaluationRunRecord,
  CatalogPromotionCandidateRecord,
  CatalogPromotionEligibility,
  CatalogPublicPromotionSummary,
  CatalogPublicVerificationSummary,
  CatalogPublicVerificationsResponse,
  CatalogRepositoriesListResponse,
  CatalogRepositoryDetailResponse,
  CatalogRepositorySummary,
  TemplateListResponse,
} from '../src/types/api';

const apiFetchMock = vi.fn();

vi.mock('../src/lib/api', async () => {
  const actual = await vi.importActual<typeof import('../src/lib/api')>('../src/lib/api');
  return {
    ...actual,
    apiFetch: (...args: unknown[]) => apiFetchMock(...args),
  };
});

function makeEvalRun(): CatalogEvaluationRunRecord {
  const now = new Date().toISOString();
  return {
    id: 'eval-d-1',
    catalogRepositoryId: 'repo-promo-1',
    repositoryCommitSha: '1234567890abcdef',
    evaluatorVersion: 'phaseB-static-v1',
    evaluationStatus: 'completed',
    suggestedClassification: 'ready_to_deploy',
    deploymentTarget: 'cloudflare_workers',
    complexity: 'low',
    completenessState: 'automated_deployment_candidate',
    checks: {
      repositoryPath: '/',
      commitSha: '1234567890abcdef',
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
        rationale: 'Clean Worker.',
        isArchivedOrDeprecated: false,
        isStaleRepo: false,
        isExampleOrStarter: false,
        isFrameworkOrLibrary: false,
        readmeHeadline: 'Clean Worker',
      },
      auditNotice: 'Automated static analysis only.',
    },
    supportedServices: [],
    requiredBindings: [],
    environmentVariables: [],
    secretDeclarations: [],
    externalServices: [],
    buildManifest: {
      hasPackageJson: true,
      packageName: 'verified-api',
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
      frameworkDetected: 'Cloudflare Workers',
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
      notice: 'MIT License',
    },
    blockingReasons: [],
    warningReasons: [],
    evaluatedAt: now,
    createdAt: now,
  };
}

function makeVerificationSummary(): CatalogPublicVerificationSummary {
  return {
    effectiveStatus: 'approved',
    isCurrentCommitVerified: true,
    verifiedCommitSha: '1234567890abcdef',
    verifiedEvaluationId: 'eval-d-1',
    policyVersion: 'phaseC-curator-policy-v1',
    verifiedAt: new Date().toISOString(),
    publicSummary: 'Verified clean Worker.',
    revocationReason: null,
    staleReason: null,
    previousDecision: null,
    trustDisclaimer: 'Curator verification confirms static review only.',
  };
}

function makeEligibility(overrides: Partial<CatalogPromotionEligibility> = {}): CatalogPromotionEligibility {
  return {
    eligible: true,
    blockers: [],
    warnings: [],
    targetCommitSha: '1234567890abcdef',
    targetEvaluationRunId: 'eval-d-1',
    targetVerificationId: 'verif-d-1',
    buildClassification: 'clareos_module_ready',
    existingTemplateId: null,
    existingTemplateVersionNumber: null,
    promotionMode: 'create_new',
    checks: {
      hasCurrentApproval: true,
      commitMatchesLatest: true,
      evaluationCompletedAndCurrent: true,
      noNewerEvaluationSupersedes: true,
      phaseCEligibilityValid: true,
      repoAndClassificationAllowed: true,
      noCriticalFindingsOrBlockingRisks: true,
      licenseEligible: true,
      evidenceComplete: true,
      blueprintConvertible: true,
    },
    ...overrides,
  };
}

function makePromotionSummary(
  overrides: Partial<CatalogPublicPromotionSummary> = {}
): CatalogPublicPromotionSummary {
  return {
    effectiveStatus: 'not_started',
    eligibleForPromotion: true,
    eligibilityBlockers: [],
    activeCandidateId: null,
    activeCandidateStatus: null,
    activeCandidateCommitSha: null,
    publishedTemplateId: null,
    publishedTemplateSlug: null,
    publishedTemplateName: null,
    publishedVersionNumber: null,
    publishedCommitSha: null,
    publishedAt: null,
    updateAvailableForNewCommit: false,
    buildClassification: 'clareos_module_ready',
    publicReviewSummary: null,
    staleReason: null,
    ...overrides,
  };
}

function makeRepo(overrides: Partial<CatalogRepositorySummary> = {}): CatalogRepositorySummary {
  const now = new Date().toISOString();
  return {
    id: 'repo-promo-1',
    sourceKey: 'github:org:cloudflare',
    provider: 'github',
    repoFullName: 'cloudflare/verified-api',
    repoOwner: 'cloudflare',
    repoName: 'verified-api',
    subdirPath: '',
    isMonorepoEntry: false,
    isOfficialCloudflare: true,
    htmlUrl: 'https://github.com/cloudflare/verified-api',
    defaultBranch: 'main',
    latestCommitSha: '1234567890abcdef',
    description: 'Verified Worker API',
    topics: ['cloudflare-workers'],
    primaryLanguage: 'TypeScript',
    starsCount: 99,
    forksCount: 10,
    archived: false,
    disabled: false,
    licenseSpdx: 'MIT',
    licenseName: 'MIT License',
    repoPushedAt: now,
    repoUpdatedAt: now,
    discoveredAt: now,
    lastSyncedAt: now,
    latestEvaluationId: 'eval-d-1',
    lastEvaluatedCommitSha: '1234567890abcdef',
    lastEvaluatedAt: now,
    evaluationStatus: 'completed',
    suggestedClassification: 'ready_to_deploy',
    completenessState: 'automated_deployment_candidate',
    latestEvaluation: makeEvalRun(),
    verificationSummary: makeVerificationSummary(),
    promotionSummary: makePromotionSummary(),
    ...overrides,
  };
}

function makeCandidate(
  overrides: Partial<CatalogPromotionCandidateRecord> = {}
): CatalogPromotionCandidateRecord {
  const now = new Date().toISOString();
  return {
    id: 'cand-1',
    catalogRepositoryId: 'repo-promo-1',
    repoFullName: 'cloudflare/verified-api',
    subdirPath: '',
    sourceCommitSha: '1234567890abcdef',
    evaluationRunId: 'eval-d-1',
    verificationId: 'verif-d-1',
    promotionMode: 'create_new',
    targetTemplateId: null,
    parentVersionId: null,
    lifecycleStatus: 'ready_for_review',
    templateName: 'Verified API Template',
    templateSlug: 'verified-api',
    templateDescription: 'Clean verified API template.',
    category: 'api',
    applicationType: 'worker-api',
    changelog: 'Initial release',
    blueprint: {
      category: 'api',
      applicationType: 'worker-api',
      compatibility: {
        runtime: 'cloudflare-workers',
        framework: 'Cloudflare Workers',
        minCompatibilityDate: '2026-01-01',
        previewCompatible: true,
      },
      runtime: {
        mainModule: 'src/index.ts',
        compatibilityDate: '2026-01-01',
        compatibilityFlags: [],
        observabilityEnabled: true,
      },
      wrangler: { format: 'toml' },
      resources: [],
      envVars: [],
      secretDeclarations: [{ name: 'API_KEY', description: 'API secret', required: true }],
      routing: { mode: 'workers_dev', supportsWorkersDev: true },
      deploymentSettings: {
        defaultEnvironment: 'production',
        deployMode: 'create-new',
        autoCreateInitialRevision: true,
      },
      gitReference: null,
      parameters: [],
      starterFiles: [{ filePath: 'src/index.ts', contentText: 'export default {};' }],
      setupInstructions: 'Supply API_KEY at setup.',
    },
    validationResult: {
      valid: true,
      errors: [],
      warnings: [],
      preservedUnknownKeys: [],
      checkedAt: now,
      promotionBlockers: [],
      promotionWarnings: [],
    },
    buildClassification: 'clareos_module_ready',
    compatibilityReport: {
      deploymentTarget: 'cloudflare_workers',
      buildClassification: 'clareos_module_ready',
      clareosEngineCompatible: true,
      requiresExternalBuildRunner: false,
      isPreBuiltModuleDeployable: true,
      packageManager: 'npm',
      configuredBuildCommand: null,
      frameworkDetected: 'Cloudflare Workers',
      supportedBindingsCount: 0,
      unsupportedServices: [],
      externalDependencies: [],
      secretNamesRequired: ['API_KEY'],
      envVarsCount: 0,
      starterFilesIncludedCount: 1,
      licenseCategory: 'permissive_open_source',
      licenseSpdx: 'MIT',
      securityFindingsSummary: { critical: 0, high: 0, medium: 0, low: 0, info: 0 },
      sanitizationSummary: {
        strippedAccountIds: false,
        strippedZoneIds: false,
        strippedResourceIdsCount: 0,
        strippedSecretsCount: 0,
        strippedRoutesCount: 0,
        preservedUnknownKeys: [],
      },
    },
    sourceEvidence: {
      filesInspected: ['src/index.ts'],
      starterFilesIncluded: ['src/index.ts'],
      sourceFetchMode: 'github_pinned_commit',
      warnings: [],
    },
    versionDiff: null,
    policyVersion: 'phaseD-promotion-policy-v1',
    validatorVersion: 'phaseD-blueprint-validator-v1',
    createdBy: 'curator-1',
    createdBySnapshot: { userId: 'curator-1', fullName: 'Platform Curator' },
    reviewedBy: null,
    reviewedBySnapshot: null,
    reviewNotes: '',
    publicReviewSummary: 'Verified clean Worker.',
    decisionReason: null,
    staleReason: null,
    publishedTemplateId: null,
    publishedTemplateVersionId: null,
    publishedVersionNumber: null,
    publishedAt: null,
    createdAt: now,
    updatedAt: now,
    ...overrides,
  };
}

describe('Phase D — Template Promotion & Platform Catalog Library UI', () => {
  beforeEach(() => {
    apiFetchMock.mockReset();
  });

  afterEach(() => {
    cleanup();
  });

  it('hides promotion queue and promote actions from non-curator super_admin while showing read-only promotion status and zero Deploy buttons', async () => {
    const repo = makeRepo({
      promotionSummary: makePromotionSummary({
        effectiveStatus: 'published',
        publishedTemplateId: 'tpl-plat-1',
        publishedTemplateName: 'Verified API Template',
        publishedVersionNumber: 1,
        publishedCommitSha: '1234567890abcdef',
      }),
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

    const detailResponse: CatalogRepositoryDetailResponse = {
      repository: repo,
      latestEvaluation: repo.latestEvaluation,
      evaluationHistory: repo.latestEvaluation ? [repo.latestEvaluation] : [],
      commitStale: false,
      verificationSummary: repo.verificationSummary!,
      promotionSummary: repo.promotionSummary,
      humanSummary: {
        whatItDoes: 'Verified Worker API',
        whereItCanRun: 'Cloudflare Workers',
        cloudflareResourcesNeeded: ['None'],
        externalServicesNeeded: ['None'],
        buildAndDeploymentRequirements: ['Pre-built'],
        securityAndDependencyNotices: ['MIT'],
        evaluationEvidenceSummary: ['1234567'],
        notYetSupported: ['None'],
      },
    };

    const publicVerifs: CatalogPublicVerificationsResponse = {
      repositoryId: repo.id,
      verificationSummary: repo.verificationSummary!,
      verifications: [],
    };

    apiFetchMock.mockImplementation(async (url: string) => {
      if (url.startsWith('/api/catalog/repositories?')) return listResponse;
      if (url === `/api/catalog/repositories/${repo.id}`) return detailResponse;
      if (url === `/api/catalog/repositories/${repo.id}/verifications`) return publicVerifs;
      if (url === `/api/catalog/repositories/${repo.id}/promotion`) {
        return {
          repositoryId: repo.id,
          promotionSummary: repo.promotionSummary,
          eligibility: makeEligibility(),
        };
      }
      return {};
    });

    render(
      <ToastProvider>
        <DeployableCatalogPanel
          userRole="super_admin"
          userPermissions={['projects.read', 'projects.write']}
          isCatalogCurator={false}
        />
      </ToastProvider>
    );

    await waitFor(() => {
      expect(screen.getByText('Platform Template v1')).toBeTruthy();
    });

    // Curator-only promotion buttons and queues must not exist
    expect(screen.queryByRole('button', { name: /Template Promotions/i })).toBeNull();
    expect(screen.queryByRole('button', { name: /Template Promotion/i })).toBeNull();
    expect(screen.queryByRole('button', { name: /^deploy$/i })).toBeNull();

    // Open detail report -> read-only promotion section appears with no promote button
    fireEvent.click(screen.getByRole('button', { name: /Inspect Compatibility Report/i }));

    await waitFor(() => {
      expect(screen.getByText('Application Template Promotion')).toBeTruthy();
      expect(screen.getByText(/Published as Platform Template/i)).toBeTruthy();
    });

    expect(screen.queryByRole('button', { name: /Promote to Template/i })).toBeNull();
    expect(screen.queryByRole('button', { name: /Publish Platform Template/i })).toBeNull();
    expect(screen.queryByRole('button', { name: /^deploy$/i })).toBeNull();
  });

  it('enables curator promotion queue, candidate creation, validation display, and publish workflow with zero Deploy buttons', async () => {
    const repo = makeRepo();
    const candidate = makeCandidate();
    let candidateCreated = false;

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

    const promoQueueResponse: CatalogCuratorPromotionsQueueResponse = {
      policyVersion: 'phaseD-promotion-policy-v1',
      validatorVersion: 'phaseD-blueprint-validator-v1',
      summary: {
        readyToPromoteCount: 1,
        readyForReviewCount: 0,
        validationFailedCount: 0,
        changesRequestedCount: 0,
        staleCount: 0,
        publishedCount: 0,
      },
      candidates: [],
      eligibleRepositories: [
        {
          repository: repo,
          eligibility: makeEligibility(),
          promotionSummary: makePromotionSummary(),
        },
      ],
    };

    apiFetchMock.mockImplementation(async (url: string, init?: RequestInit) => {
      if (url.startsWith('/api/catalog/repositories?')) return listResponse;
      if (url === '/api/catalog/curator/promotions') return promoQueueResponse;
      if (url === `/api/catalog/curator/repositories/${repo.id}/promotion`) {
        const detail: CatalogCuratorPromotionDetailResponse = {
          policyVersion: 'phaseD-promotion-policy-v1',
          validatorVersion: 'phaseD-blueprint-validator-v1',
          repository: repo,
          latestEvaluation: repo.latestEvaluation,
          verificationSummary: repo.verificationSummary!,
          eligibility: makeEligibility(),
          promotionSummary: makePromotionSummary(
            candidateCreated
              ? {
                  effectiveStatus: 'ready_for_review',
                  activeCandidateId: candidate.id,
                  activeCandidateStatus: 'ready_for_review',
                }
              : {}
          ),
          existingTemplate: null,
          activeCandidate: candidateCreated ? candidate : null,
          candidates: candidateCreated ? [candidate] : [],
          events: [],
        };
        return detail;
      }
      if (
        url === `/api/catalog/curator/repositories/${repo.id}/promotion-candidates` &&
        init?.method === 'POST'
      ) {
        candidateCreated = true;
        return {
          candidate,
          promotionSummary: makePromotionSummary({
            effectiveStatus: 'ready_for_review',
            activeCandidateId: candidate.id,
            activeCandidateStatus: 'ready_for_review',
          }),
        };
      }
      if (
        url === `/api/catalog/curator/promotion-candidates/${candidate.id}/review` &&
        init?.method === 'POST'
      ) {
        return {
          candidate: { ...candidate, lifecycleStatus: 'published', publishedVersionNumber: 1 },
          template: { id: 'tpl-plat-1' },
          version: { id: 'ver-1', versionNumber: 1 },
          promotionSummary: makePromotionSummary({ effectiveStatus: 'published' }),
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

    const promoQueueBtn = await screen.findByRole('button', { name: /Template Promotions/i });
    fireEvent.click(promoQueueBtn);

    await waitFor(() => {
      expect(screen.getByText('Ready to Promote')).toBeTruthy();
      expect(screen.getByRole('button', { name: /Promote to Template/i })).toBeTruthy();
    });
    expect(screen.queryByRole('button', { name: /^deploy$/i })).toBeNull();

    fireEvent.click(screen.getByRole('button', { name: /Promote to Template/i }));

    await waitFor(() => {
      expect(screen.getByText(/Template Promotion: cloudflare\/verified-api/i)).toBeTruthy();
      expect(screen.getByRole('button', { name: /Create Promotion Candidate/i })).toBeTruthy();
    });

    fireEvent.click(screen.getByRole('button', { name: /Create Promotion Candidate/i }));

    await waitFor(() => {
      expect(screen.getByText(/Blueprint Validation Passed/i)).toBeTruthy();
      expect(screen.getByRole('button', { name: /Publish Platform Template/i })).toBeTruthy();
    });

    // Secret names shown, zero Deploy buttons
    expect(screen.getByText(/API_KEY \(required\)/i)).toBeTruthy();
    expect(screen.queryByRole('button', { name: /^deploy$/i })).toBeNull();

    fireEvent.click(screen.getByRole('button', { name: /Publish Platform Template/i }));

    await waitFor(() => {
      expect(apiFetchMock).toHaveBeenCalledWith(
        `/api/catalog/curator/promotion-candidates/${candidate.id}/review`,
        expect.objectContaining({
          method: 'POST',
          body: expect.stringContaining('"action":"publish"'),
        })
      );
    });
  });

  it('displays Platform-Curated Catalog Templates cleanly in TemplatesLibraryPanel without org edit/delete actions', async () => {
    const now = new Date().toISOString();
    const platTpl: ApplicationTemplateRecord = {
      id: 'tpl-plat-1',
      organizationId: null,
      sourceType: 'platform_catalog',
      slug: 'verified-api',
      name: 'Verified API Template',
      description: 'Promoted verified repository blueprint.',
      category: 'api',
      applicationType: 'worker-api',
      status: 'published',
      sourceProjectId: null,
      catalogRepositoryId: 'repo-promo-1',
      catalogRepoFullName: 'cloudflare/verified-api',
      catalogSubdirPath: '',
      latestSourceCommitSha: '1234567890abcdef',
      latestEvaluationRunId: 'eval-d-1',
      latestVerificationId: 'verif-d-1',
      promotionCandidateId: 'cand-1',
      buildClassification: 'external_build_required',
      latestVersionNumber: 1,
      latestVersionId: 'ver-plat-1',
      previewCompatible: false,
      createdBy: 'curator-1',
      updatedBy: 'curator-1',
      archivedAt: null,
      createdAt: now,
      updatedAt: now,
      latestVersion: {
        id: 'ver-plat-1',
        templateId: 'tpl-plat-1',
        versionNumber: 1,
        changelog: 'Initial release',
        compatibilityRequirements: {
          runtime: 'cloudflare-workers',
          framework: 'Cloudflare Workers',
          minCompatibilityDate: '2026-01-01',
          previewCompatible: false,
        },
        blueprint: makeCandidate().blueprint,
        validation: { valid: true, errors: [], warnings: [], preservedUnknownKeys: [], checkedAt: now },
        checksumSha256: 'deadbeefcafebabe1234',
        isPublished: true,
        publishedBy: 'curator-1',
        publishedAt: now,
        createdAt: now,
        catalogRepositoryId: 'repo-promo-1',
        sourceCommitSha: '1234567890abcdef',
        evaluationRunId: 'eval-d-1',
        verificationId: 'verif-d-1',
      },
    };

    const listPayload: TemplateListResponse = {
      builtin: [],
      platformCatalog: [platTpl],
      organization: [],
      all: [platTpl],
    };

    apiFetchMock.mockImplementation(async (url: string) => {
      if (url.startsWith('/api/templates?')) return listPayload;
      if (url === `/api/templates/${platTpl.id}`) {
        return {
          template: platTpl,
          versions: [platTpl.latestVersion!],
          linkedApplicationsCount: 0,
        };
      }
      return {};
    });

    render(
      <ToastProvider>
        <TemplatesLibraryPanel
          accounts={[]}
          apps={[]}
          experienceMode="guided"
          userRole="super_admin"
          userPermissions={['projects.read', 'projects.write']}
          onStartApplyTemplate={() => {}}
          onRefreshWorkspace={async () => {}}
        />
      </ToastProvider>
    );

    await waitFor(() => {
      expect(screen.getByText(/Platform-Curated Catalog Templates \(1\)/i)).toBeTruthy();
      expect(screen.getByText('Verified API Template')).toBeTruthy();
    });

    // Provenance + two distinct verification/validation indicators + build classification
    expect(screen.getByText('Curator-Verified Source')).toBeTruthy();
    expect(screen.getByText('Blueprint Validated')).toBeTruthy();
    expect(screen.getByText(/cloudflare\/verified-api @ 1234567/i)).toBeTruthy();
    expect(screen.getByText(/External build required/i)).toBeTruthy();

    // Filter includes Platform Curated option
    const sourceSelect = screen.getByLabelText('Filter by template source') as HTMLSelectElement;
    expect(Array.from(sourceSelect.options).map((o) => o.value)).toContain('platform_catalog');

    // Organization edit/new-version controls are NOT rendered for platform_catalog
    expect(screen.queryByRole('button', { name: /New Version/i })).toBeNull();
    expect(screen.getByRole('button', { name: /Duplicate/i })).toBeTruthy();
    expect(screen.getByRole('button', { name: /Use Template/i })).toBeTruthy();

    // Inspect modal shows provenance and zero Delete/Archive buttons for tenant
    fireEvent.click(screen.getByRole('button', { name: /Inspect/i }));
    await waitFor(() => {
      expect(screen.getByText('Verified Platform Catalog Provenance')).toBeTruthy();
    });
    expect(screen.queryByRole('button', { name: /^Delete$/i })).toBeNull();
    expect(screen.queryByRole('button', { name: /^Archive$/i })).toBeNull();
    expect(screen.queryByRole('button', { name: /Publish New Version/i })).toBeNull();
  });
});

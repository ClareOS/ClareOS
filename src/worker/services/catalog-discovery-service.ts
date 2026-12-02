import { validateUpstreamUrl } from '../../proxy-worker/proxy-config';
import { safeOutboundFetch } from '../../proxy-worker/upstream-fetch';
import { generateUuid, redactSecrets } from '../crypto';
import type { WorkerEnv } from '../types';
import type {
  CatalogClassification,
  CatalogDiscoveryCursorRecord,
  CatalogEvaluationStatus,
  CatalogRepositoriesListResponse,
  CatalogRepositoryDetailResponse,
  CatalogRepositorySummary,
  CatalogVerificationLifecycleStatus,
} from '../../types/api';
import {
  attachVerificationSummariesToRepos,
  getPublicVerificationSummaryForRepo,
} from './catalog-curator-service';
import {
  attachPromotionSummariesToRepos,
  getPublicPromotionSummaryForRepo,
} from './catalog-promotion-service';
import {
  buildCatalogHumanSummary,
  invalidateStalePromotionCandidatesForRepo,
  mapCatalogRepoRow,
  mapEvaluationRunRow,
  type CatalogEvaluationRunRow,
  type CatalogRepositoryRow,
} from './catalog-shared';
import { isSafeRepoFullName, normalizeSafeSubdirPrefix, readResponseBytesWithLimit } from './git-source';

const MAX_GITHUB_API_JSON_BYTES = 1_048_576; // 1 MB bound for metadata responses
const MAX_MONOREPO_SUBDIRS_PER_REPO = 25;

export class CatalogDiscoveryError extends Error {
  public readonly status: number;
  constructor(message: string, status = 400) {
    super(message);
    this.name = 'CatalogDiscoveryError';
    this.status = status;
  }
}

export function githubApiFetchOptions(
  env: WorkerEnv,
  headers: Record<string, string> = {}
) {
  return {
    method: 'GET' as const,
    headers: {
      'User-Agent': 'ClareOS-Catalog-Discovery/1.0',
      Accept: 'application/vnd.github+json',
      ...headers,
    },
    timeoutMs: 10_000,
    allowRedirects: false,
    fetchImpl: env.fetchImpl,
    dnsLookup: env.dnsLookup,
    validateUrl: (rawUrl: string) => {
      const check = validateUpstreamUrl(rawUrl, { allowCustomHttpsOrigin: true });
      if (!check.valid || check.hostname?.toLowerCase() !== 'api.github.com') {
        return { valid: false, error: 'Blocked non-GitHub API URL in catalog discovery' };
      }
      return check;
    },
  };
}

export function extractGithubRateLimit(headers: Headers): {
  remaining: number | null;
  resetAt: string | null;
} {
  const rawRem = headers.get('x-ratelimit-remaining');
  const rawReset = headers.get('x-ratelimit-reset');
  const remaining = rawRem !== null && /^\d+$/.test(rawRem.trim()) ? Number(rawRem.trim()) : null;
  const resetAt =
    rawReset !== null && /^\d+$/.test(rawReset.trim())
      ? new Date(Number(rawReset.trim()) * 1000).toISOString()
      : null;
  return { remaining, resetAt };
}

interface GithubApiRepoItem {
  full_name: string;
  name: string;
  owner?: { login?: string };
  html_url?: string;
  description?: string | null;
  topics?: string[];
  language?: string | null;
  stargazers_count?: number;
  forks_count?: number;
  archived?: boolean;
  disabled?: boolean;
  default_branch?: string;
  pushed_at?: string | null;
  updated_at?: string | null;
  license?: { spdx_id?: string | null; name?: string | null } | null;
}

interface GithubGitTreeResponse {
  sha?: string;
  truncated?: boolean;
  tree?: Array<{ path?: string; type?: string; size?: number }>;
}

export async function fetchGithubJson<T>(
  env: WorkerEnv,
  url: string,
  headers: Record<string, string> = {}
): Promise<{ ok: boolean; status: number; data: T | null; etag: string | null; rateLimit: { remaining: number | null; resetAt: string | null }; errorText?: string }> {
  const { response } = await safeOutboundFetch(url, githubApiFetchOptions(env, headers));
  const rateLimit = extractGithubRateLimit(response.headers);
  const etag = response.headers.get('etag');

  if (response.status === 304) {
    return { ok: true, status: 304, data: null, etag, rateLimit };
  }

  const bytes = await readResponseBytesWithLimit(response, MAX_GITHUB_API_JSON_BYTES);
  const text = new TextDecoder().decode(bytes);
  if (!response.ok) {
    return {
      ok: false,
      status: response.status,
      data: null,
      etag,
      rateLimit,
      errorText: redactSecrets(text.slice(0, 300)),
    };
  }
  const parsed = JSON.parse(text) as T;
  return { ok: true, status: response.status, data: parsed, etag, rateLimit };
}

export function detectMonorepoSubdirsFromTree(
  treeEntries: Array<{ path?: string; type?: string }>
): string[] {
  const wranglerDirs = new Set<string>();
  const pkgSubdirs = new Set<string>();

  for (const entry of treeEntries) {
    if (entry.type !== 'blob' || !entry.path) continue;
    const p = entry.path.replace(/\\/g, '/').replace(/^\/+/, '');
    if (p.includes('..') || p.startsWith('.git/') || p.includes('/node_modules/')) continue;

    const parts = p.split('/');
    const fileName = parts[parts.length - 1]?.toLowerCase() || '';
    if (parts.length >= 2) {
      const dir = parts.slice(0, -1).join('/');
      if (fileName === 'wrangler.toml' || fileName === 'wrangler.json' || fileName === 'wrangler.jsonc') {
        wranglerDirs.add(dir);
      } else if (
        fileName === 'package.json' &&
        parts.length >= 3 &&
        ['examples', 'templates', 'starters', 'apps', 'packages', 'demos'].includes(parts[0].toLowerCase())
      ) {
        pkgSubdirs.add(dir);
      }
    }
  }

  const combined = new Set<string>([...wranglerDirs]);
  for (const d of pkgSubdirs) {
    // Include example/template/app package subdirs when no parent dir already holds them
    combined.add(d);
  }
  return Array.from(combined).sort().slice(0, MAX_MONOREPO_SUBDIRS_PER_REPO);
}

export async function upsertDiscoveredCatalogEntry(
  env: WorkerEnv,
  input: {
    sourceKey: string;
    repoFullName: string;
    subdirPath?: string;
    isMonorepoEntry?: boolean;
    isOfficialCloudflare?: boolean;
    htmlUrl?: string;
    defaultBranch?: string;
    latestCommitSha?: string | null;
    description?: string;
    topics?: string[];
    primaryLanguage?: string | null;
    starsCount?: number;
    forksCount?: number;
    archived?: boolean;
    disabled?: boolean;
    licenseSpdx?: string | null;
    licenseName?: string | null;
    repoPushedAt?: string | null;
    repoUpdatedAt?: string | null;
  }
): Promise<{ id: string; inserted: boolean }> {
  const fullName = input.repoFullName.trim();
  if (!isSafeRepoFullName(fullName)) {
    throw new CatalogDiscoveryError(`Invalid GitHub repository name: ${fullName}`, 400);
  }
  const [owner, repoName] = fullName.split('/');
  const cleanSubdir = input.subdirPath ? normalizeSafeSubdirPrefix(input.subdirPath).replace(/\/$/, '') : '';
  const now = new Date().toISOString();

  const existing = await env.DB.prepare(
    `SELECT id FROM catalog_repositories WHERE provider = 'github' AND repo_full_name = ? AND subdir_path = ?`
  )
    .bind(fullName, cleanSubdir)
    .first<{ id: string }>();

  const isOfficial =
    input.isOfficialCloudflare !== undefined
      ? input.isOfficialCloudflare
        ? 1
        : 0
      : owner.toLowerCase() === 'cloudflare'
        ? 1
        : 0;
  const htmlUrl = input.htmlUrl || `https://github.com/${fullName}${cleanSubdir ? `/tree/${input.defaultBranch || 'main'}/${cleanSubdir}` : ''}`;

  if (existing) {
    const incomingCommit = input.latestCommitSha ?? null;
    await env.DB.prepare(
      `UPDATE catalog_repositories
       SET source_key = ?, is_monorepo_entry = ?, is_official_cloudflare = ?,
           html_url = ?, default_branch = ?, latest_commit_sha = COALESCE(?, latest_commit_sha),
           evaluation_retry_count = CASE WHEN ? IS NOT NULL AND latest_commit_sha IS NOT ? THEN 0 ELSE evaluation_retry_count END,
           next_evaluation_retry_at = CASE WHEN ? IS NOT NULL AND latest_commit_sha IS NOT ? THEN NULL ELSE next_evaluation_retry_at END,
           description = ?, topics_json = ?, primary_language = ?,
           stars_count = ?, forks_count = ?, archived = ?, disabled = ?,
           license_spdx = ?, license_name = ?, repo_pushed_at = ?, repo_updated_at = ?,
           last_synced_at = ?, updated_at = ?
       WHERE id = ?`
    )
      .bind(
        input.sourceKey,
        input.isMonorepoEntry ? 1 : cleanSubdir ? 1 : 0,
        isOfficial,
        htmlUrl,
        input.defaultBranch || 'main',
        incomingCommit,
        incomingCommit,
        incomingCommit,
        incomingCommit,
        incomingCommit,
        (input.description || '').slice(0, 2000),
        JSON.stringify(input.topics || []),
        input.primaryLanguage ?? null,
        Number(input.starsCount ?? 0),
        Number(input.forksCount ?? 0),
        input.archived ? 1 : 0,
        input.disabled ? 1 : 0,
        input.licenseSpdx ?? null,
        input.licenseName ?? null,
        input.repoPushedAt ?? null,
        input.repoUpdatedAt ?? null,
        now,
        now,
        existing.id
      )
      .run();
    await invalidateStalePromotionCandidatesForRepo(env, existing.id).catch(() => 0);
    return { id: existing.id, inserted: false };
  }

  const id = generateUuid();
  await env.DB.prepare(
    `INSERT INTO catalog_repositories (
      id, source_key, provider, repo_full_name, repo_owner, repo_name, subdir_path,
      is_monorepo_entry, is_official_cloudflare, html_url, default_branch, latest_commit_sha,
      description, topics_json, primary_language, stars_count, forks_count, archived, disabled,
      license_spdx, license_name, repo_pushed_at, repo_updated_at,
      discovered_at, last_synced_at, evaluation_status, created_at, updated_at
    ) VALUES (?, ?, 'github', ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'not_evaluated', ?, ?)`
  )
    .bind(
      id,
      input.sourceKey,
      fullName,
      owner,
      repoName,
      cleanSubdir,
      input.isMonorepoEntry ? 1 : cleanSubdir ? 1 : 0,
      isOfficial,
      htmlUrl,
      input.defaultBranch || 'main',
      input.latestCommitSha ?? null,
      (input.description || '').slice(0, 2000),
      JSON.stringify(input.topics || []),
      input.primaryLanguage ?? null,
      Number(input.starsCount ?? 0),
      Number(input.forksCount ?? 0),
      input.archived ? 1 : 0,
      input.disabled ? 1 : 0,
      input.licenseSpdx ?? null,
      input.licenseName ?? null,
      input.repoPushedAt ?? null,
      input.repoUpdatedAt ?? null,
      now,
      now,
      now,
      now
    )
    .run();

  return { id, inserted: true };
}

export async function syncCatalogDiscoverySource(
  env: WorkerEnv,
  options?: {
    sourceType?: 'cloudflare_org' | 'github_search';
    query?: string;
    maxPages?: number;
    perPage?: number;
    discoverMonorepoSubdirs?: boolean;
    githubToken?: string | null;
  }
): Promise<{
  sourceKey: string;
  status: 'completed' | 'partial' | 'rate_limited' | 'failed';
  discoveredCount: number;
  updatedCount: number;
  monorepoSubdirsCount: number;
  rateLimitRemaining: number | null;
  errorMessage: string | null;
}> {
  const sourceType = options?.sourceType || 'cloudflare_org';
  const query = (options?.query || 'topic:cloudflare-workers').trim();
  const sourceKey =
    sourceType === 'cloudflare_org'
      ? 'github:org:cloudflare'
      : `github:search:${query.toLowerCase().slice(0, 80)}`;
  const maxPages = Math.max(1, Math.min(5, options?.maxPages ?? 1));
  const perPage = Math.max(1, Math.min(50, options?.perPage ?? 20));
  const discoverMonorepo = options?.discoverMonorepoSubdirs ?? true;
  const authHeaders: Record<string, string> = options?.githubToken?.trim()
    ? { Authorization: `Bearer ${options.githubToken.trim()}` }
    : {};

  const now = new Date().toISOString();
  const existingCursor = await env.DB.prepare(
    `SELECT * FROM catalog_discovery_cursors WHERE source_key = ?`
  )
    .bind(sourceKey)
    .first<Record<string, unknown>>();

  const cursorId = existingCursor ? String(existingCursor.id) : generateUuid();
  let lastPage = existingCursor ? Number(existingCursor.last_page ?? 0) : 0;

  await env.DB.prepare(
    `INSERT INTO catalog_discovery_cursors (
      id, source_key, source_type, owner, query, last_page, status, items_discovered, created_at, updated_at
    ) VALUES (?, ?, ?, ?, ?, ?, 'syncing', 0, ?, ?)
    ON CONFLICT(source_key) DO UPDATE SET status = 'syncing', updated_at = excluded.updated_at`
  )
    .bind(
      cursorId,
      sourceKey,
      sourceType,
      sourceType === 'cloudflare_org' ? 'cloudflare' : null,
      sourceType === 'github_search' ? query : null,
      lastPage,
      now,
      now
    )
    .run();

  const runId = generateUuid();
  await env.DB.prepare(
    `INSERT INTO catalog_discovery_runs (id, source_key, status, started_at, created_at)
     VALUES (?, ?, 'running', ?, ?)`
  )
    .bind(runId, sourceKey, now, now)
    .run();

  let discoveredCount = 0;
  let updatedCount = 0;
  let monorepoSubdirsCount = 0;
  let rateLimitRemaining: number | null = null;
  let rateLimitResetAt: string | null = null;
  let status: 'completed' | 'partial' | 'rate_limited' | 'failed' = 'completed';
  let errorMessage: string | null = null;

  try {
    for (let i = 0; i < maxPages; i++) {
      const nextPage = lastPage + 1;
      const endpoint =
        sourceType === 'cloudflare_org'
          ? `https://api.github.com/orgs/cloudflare/repos?type=public&sort=updated&per_page=${perPage}&page=${nextPage}`
          : `https://api.github.com/search/repositories?q=${encodeURIComponent(query)}&sort=stars&order=desc&per_page=${perPage}&page=${nextPage}`;

      const res = await fetchGithubJson<GithubApiRepoItem[] | { items?: GithubApiRepoItem[] }>(
        env,
        endpoint,
        authHeaders
      );
      rateLimitRemaining = res.rateLimit.remaining;
      rateLimitResetAt = res.rateLimit.resetAt;

      if (!res.ok) {
        if (res.status === 403 || res.status === 429) {
          status = 'rate_limited';
          errorMessage = `GitHub API rate limit reached (HTTP ${res.status}).`;
        } else {
          status = discoveredCount > 0 || updatedCount > 0 ? 'partial' : 'failed';
          errorMessage = `GitHub API returned HTTP ${res.status}: ${res.errorText || 'Unknown error'}`;
        }
        break;
      }

      const items: GithubApiRepoItem[] = Array.isArray(res.data)
        ? res.data
        : Array.isArray(res.data?.items)
          ? res.data.items
          : [];

      if (items.length === 0) {
        // Wrap back to page 1 on next incremental cycle after reaching end
        lastPage = 0;
        break;
      }

      for (const item of items) {
        if (!item?.full_name || !isSafeRepoFullName(item.full_name)) continue;
        const defaultBranch = item.default_branch || 'main';
        let latestCommitSha: string | null = null;
        let subdirs: string[] = [];

        if (discoverMonorepo && (rateLimitRemaining === null || rateLimitRemaining > 5)) {
          const treeUrl = `https://api.github.com/repos/${item.full_name}/git/trees/${encodeURIComponent(defaultBranch)}?recursive=1`;
          const treeRes = await fetchGithubJson<GithubGitTreeResponse>(env, treeUrl, authHeaders).catch(() => null);
          if (treeRes) {
            rateLimitRemaining = treeRes.rateLimit.remaining ?? rateLimitRemaining;
            rateLimitResetAt = treeRes.rateLimit.resetAt ?? rateLimitResetAt;
            if (treeRes.ok && treeRes.data) {
              latestCommitSha = treeRes.data.sha || null;
              if (Array.isArray(treeRes.data.tree)) {
                subdirs = detectMonorepoSubdirsFromTree(treeRes.data.tree);
              }
            }
          }
        }

        const rootResult = await upsertDiscoveredCatalogEntry(env, {
          sourceKey,
          repoFullName: item.full_name,
          subdirPath: '',
          isMonorepoEntry: subdirs.length > 0,
          isOfficialCloudflare: (item.owner?.login || '').toLowerCase() === 'cloudflare',
          htmlUrl: item.html_url,
          defaultBranch,
          latestCommitSha,
          description: item.description || '',
          topics: Array.isArray(item.topics) ? item.topics : [],
          primaryLanguage: item.language ?? null,
          starsCount: item.stargazers_count ?? 0,
          forksCount: item.forks_count ?? 0,
          archived: Boolean(item.archived),
          disabled: Boolean(item.disabled),
          licenseSpdx: item.license?.spdx_id ?? null,
          licenseName: item.license?.name ?? null,
          repoPushedAt: item.pushed_at ?? null,
          repoUpdatedAt: item.updated_at ?? null,
        });
        if (rootResult.inserted) discoveredCount++;
        else updatedCount++;

        for (const sub of subdirs) {
          const subRes = await upsertDiscoveredCatalogEntry(env, {
            sourceKey,
            repoFullName: item.full_name,
            subdirPath: sub,
            isMonorepoEntry: true,
            isOfficialCloudflare: (item.owner?.login || '').toLowerCase() === 'cloudflare',
            defaultBranch,
            latestCommitSha,
            description: item.description ? `${item.description} [${sub}]` : `Monorepo package at ${sub}`,
            topics: Array.isArray(item.topics) ? item.topics : [],
            primaryLanguage: item.language ?? null,
            starsCount: item.stargazers_count ?? 0,
            forksCount: item.forks_count ?? 0,
            archived: Boolean(item.archived),
            disabled: Boolean(item.disabled),
            licenseSpdx: item.license?.spdx_id ?? null,
            licenseName: item.license?.name ?? null,
            repoPushedAt: item.pushed_at ?? null,
            repoUpdatedAt: item.updated_at ?? null,
          });
          if (subRes.inserted) {
            discoveredCount++;
            monorepoSubdirsCount++;
          } else {
            updatedCount++;
          }
        }
      }

      lastPage = items.length < perPage ? 0 : nextPage;
      if (rateLimitRemaining !== null && rateLimitRemaining <= 2) {
        status = 'rate_limited';
        break;
      }
    }
  } catch (err) {
    status = discoveredCount > 0 ? 'partial' : 'failed';
    errorMessage = redactSecrets(err instanceof Error ? err.message : 'Discovery sync error');
  }

  const completedAt = new Date().toISOString();
  const cursorStatus = status === 'rate_limited' ? 'rate_limited' : status === 'failed' ? 'error' : 'idle';

  await env.DB.prepare(
    `UPDATE catalog_discovery_cursors
     SET last_page = ?, status = ?, last_error = ?, rate_limit_remaining = ?, rate_limit_reset_at = ?,
         items_discovered = items_discovered + ?, last_synced_at = ?, updated_at = ?
     WHERE id = ?`
  )
    .bind(
      lastPage,
      cursorStatus,
      errorMessage,
      rateLimitRemaining,
      rateLimitResetAt,
      discoveredCount,
      completedAt,
      completedAt,
      cursorId
    )
    .run();

  await env.DB.prepare(
    `UPDATE catalog_discovery_runs
     SET status = ?, discovered_count = ?, updated_count = ?, monorepo_subdirs_count = ?,
         rate_limit_remaining = ?, rate_limit_reset_at = ?, error_message = ?, completed_at = ?
     WHERE id = ?`
  )
    .bind(
      status,
      discoveredCount,
      updatedCount,
      monorepoSubdirsCount,
      rateLimitRemaining,
      rateLimitResetAt,
      errorMessage,
      completedAt,
      runId
    )
    .run();

  return {
    sourceKey,
    status,
    discoveredCount,
    updatedCount,
    monorepoSubdirsCount,
    rateLimitRemaining,
    errorMessage,
  };
}

export async function listCatalogRepositories(
  env: WorkerEnv,
  filters?: {
    search?: string;
    classification?: CatalogClassification | 'all';
    evaluationStatus?: CatalogEvaluationStatus | 'all';
    verificationStatus?: CatalogVerificationLifecycleStatus | 'all';
    deploymentTarget?: string | 'all';
    officialOnly?: boolean;
    limit?: number;
    offset?: number;
  }
): Promise<CatalogRepositoriesListResponse> {
  const limit = Math.max(1, Math.min(100, Math.floor(filters?.limit ?? 30)));
  const offset = Math.max(0, Math.min(10_000, Math.floor(filters?.offset ?? 0)));
  const whereClauses: string[] = [];
  const params: unknown[] = [];

  if (filters?.search && filters.search.trim()) {
    const escaped = filters.search
      .trim()
      .toLowerCase()
      .replace(/[\\%_]/g, (m) => `\\${m}`);
    const q = `%${escaped}%`;
    whereClauses.push(
      `(LOWER(r.repo_full_name) LIKE ? ESCAPE '\\' OR LOWER(r.subdir_path) LIKE ? ESCAPE '\\' OR LOWER(r.description) LIKE ? ESCAPE '\\')`
    );
    params.push(q, q, q);
  }
  if (filters?.classification && filters.classification !== 'all') {
    whereClauses.push(`r.suggested_classification = ?`);
    params.push(filters.classification);
  }
  if (filters?.evaluationStatus && filters.evaluationStatus !== 'all') {
    whereClauses.push(`r.evaluation_status = ?`);
    params.push(filters.evaluationStatus);
  }
  if (filters?.deploymentTarget && filters.deploymentTarget !== 'all') {
    whereClauses.push(`e.deployment_target = ?`);
    params.push(filters.deploymentTarget);
  }
  if (filters?.officialOnly) {
    whereClauses.push(`r.is_official_cloudflare = 1`);
  }

  const whereSql = whereClauses.length > 0 ? `WHERE ${whereClauses.join(' AND ')}` : '';
  const hasVerificationFilter =
    Boolean(filters?.verificationStatus && filters.verificationStatus !== 'all');
  const queryLimit = hasVerificationFilter ? 500 : limit;
  const queryOffset = hasVerificationFilter ? 0 : offset;

  const [countRow, rowsRes, summaryRow, cursorRows] = await Promise.all([
    env.DB.prepare(
      `SELECT COUNT(*) AS cnt
       FROM catalog_repositories r
       LEFT JOIN catalog_evaluation_runs e
         ON e.id = r.latest_evaluation_id AND e.catalog_repository_id = r.id
       ${whereSql}`
    )
      .bind(...params)
      .first<{ cnt: number }>(),
    env.DB.prepare(
      `SELECT r.*,
              e.id AS eval_id, e.catalog_repository_id AS eval_repo_id,
              e.repository_commit_sha AS eval_commit_sha, e.evaluator_version AS eval_version,
              e.evaluation_status AS eval_status, e.suggested_classification AS eval_classification,
              e.deployment_target AS eval_deployment_target, e.complexity AS eval_complexity,
              e.checks_json AS eval_checks_json, e.supported_services_json AS eval_supported_services_json,
              e.required_bindings_json AS eval_required_bindings_json, e.environment_variables_json AS eval_env_vars_json,
              e.secret_declarations_json AS eval_secret_decls_json, e.external_services_json AS eval_external_services_json,
              e.build_manifest_json AS eval_build_manifest_json, e.dependency_risks_json AS eval_dependency_risks_json,
              e.security_findings_json AS eval_security_findings_json, e.license_findings_json AS eval_license_findings_json,
              e.blocking_reasons_json AS eval_blocking_reasons_json, e.warning_reasons_json AS eval_warning_reasons_json,
              e.evaluated_at AS eval_evaluated_at, e.created_at AS eval_created_at
       FROM catalog_repositories r
       LEFT JOIN catalog_evaluation_runs e
         ON e.id = r.latest_evaluation_id AND e.catalog_repository_id = r.id
       ${whereSql}
       ORDER BY r.is_official_cloudflare DESC, r.stars_count DESC, r.repo_full_name ASC, r.subdir_path ASC
       LIMIT ? OFFSET ?`
    )
      .bind(...params, queryLimit, queryOffset)
      .all<Record<string, unknown>>(),
    env.DB.prepare(
      `SELECT
        COUNT(*) AS total_count,
        SUM(CASE WHEN evaluation_status = 'completed' THEN 1 ELSE 0 END) AS evaluated_count,
        SUM(CASE WHEN evaluation_status IN ('incomplete', 'failed') THEN 1 ELSE 0 END) AS incomplete_count,
        SUM(CASE WHEN evaluation_status IN ('not_evaluated', 'pending', 'running') THEN 1 ELSE 0 END) AS not_evaluated_count,
        SUM(CASE WHEN suggested_classification = 'ready_to_deploy' AND evaluation_status = 'completed' THEN 1 ELSE 0 END) AS ready_candidates_count,
        SUM(CASE WHEN suggested_classification = 'needs_review' THEN 1 ELSE 0 END) AS needs_review_count
       FROM catalog_repositories`
    ).first<{
      total_count: number;
      evaluated_count: number | null;
      incomplete_count: number | null;
      not_evaluated_count: number | null;
      ready_candidates_count: number | null;
      needs_review_count: number | null;
    }>(),
    env.DB.prepare(`SELECT * FROM catalog_discovery_cursors ORDER BY updated_at DESC`)
      .all<Record<string, unknown>>(),
  ]);

  const repositories: CatalogRepositorySummary[] = rowsRes.results.map((raw) => {
    const repoRow = raw as unknown as CatalogRepositoryRow;
    let latestEval = null;
    if (raw.eval_id) {
      const evalRow: CatalogEvaluationRunRow = {
        id: String(raw.eval_id),
        catalog_repository_id: String(raw.eval_repo_id),
        repository_commit_sha: String(raw.eval_commit_sha),
        evaluator_version: String(raw.eval_version),
        evaluation_status: raw.eval_status as CatalogEvaluationRunRow['evaluation_status'],
        suggested_classification: raw.eval_classification as CatalogEvaluationRunRow['suggested_classification'],
        deployment_target: raw.eval_deployment_target as CatalogEvaluationRunRow['deployment_target'],
        complexity: raw.eval_complexity as CatalogEvaluationRunRow['complexity'],
        checks_json: String(raw.eval_checks_json || '{}'),
        supported_services_json: String(raw.eval_supported_services_json || '[]'),
        required_bindings_json: String(raw.eval_required_bindings_json || '[]'),
        environment_variables_json: String(raw.eval_env_vars_json || '[]'),
        secret_declarations_json: String(raw.eval_secret_decls_json || '[]'),
        external_services_json: String(raw.eval_external_services_json || '[]'),
        build_manifest_json: String(raw.eval_build_manifest_json || '{}'),
        dependency_risks_json: String(raw.eval_dependency_risks_json || '[]'),
        security_findings_json: String(raw.eval_security_findings_json || '[]'),
        license_findings_json: String(raw.eval_license_findings_json || '{}'),
        blocking_reasons_json: String(raw.eval_blocking_reasons_json || '[]'),
        warning_reasons_json: String(raw.eval_warning_reasons_json || '[]'),
        evaluated_at: raw.eval_evaluated_at ? String(raw.eval_evaluated_at) : null,
        created_at: String(raw.eval_created_at || ''),
      };
      latestEval = mapEvaluationRunRow(evalRow);
    }
    return mapCatalogRepoRow(repoRow, latestEval);
  });

  const repositoriesWithVerification = await attachVerificationSummariesToRepos(env, repositories);
  const repositoriesWithPromotion = await attachPromotionSummariesToRepos(env, repositoriesWithVerification);
  const filteredRepositories = hasVerificationFilter
    ? repositoriesWithPromotion.filter(
        (r) => r.verificationSummary?.effectiveStatus === filters?.verificationStatus
      )
    : repositoriesWithPromotion;
  const pagedRepositories = hasVerificationFilter
    ? filteredRepositories.slice(offset, offset + limit)
    : filteredRepositories;

  const cursors: CatalogDiscoveryCursorRecord[] = cursorRows.results.map((c) => ({
    id: String(c.id),
    sourceKey: String(c.source_key),
    sourceType: c.source_type as CatalogDiscoveryCursorRecord['sourceType'],
    owner: c.owner ? String(c.owner) : null,
    query: c.query ? String(c.query) : null,
    lastPage: Number(c.last_page ?? 0),
    status: c.status as CatalogDiscoveryCursorRecord['status'],
    lastError: c.last_error ? String(c.last_error) : null,
    rateLimitRemaining: c.rate_limit_remaining !== null && c.rate_limit_remaining !== undefined ? Number(c.rate_limit_remaining) : null,
    rateLimitResetAt: c.rate_limit_reset_at ? String(c.rate_limit_reset_at) : null,
    itemsDiscovered: Number(c.items_discovered ?? 0),
    lastSyncedAt: c.last_synced_at ? String(c.last_synced_at) : null,
  }));

  return {
    repositories: pagedRepositories,
    total: hasVerificationFilter ? filteredRepositories.length : Number(countRow?.cnt ?? 0),
    limit,
    offset,
    summary: {
      totalCatalogEntries: Number(summaryRow?.total_count ?? 0),
      evaluatedCount: Number(summaryRow?.evaluated_count ?? 0),
      incompleteCount: Number(summaryRow?.incomplete_count ?? 0),
      notEvaluatedCount: Number(summaryRow?.not_evaluated_count ?? 0),
      automatedReadyCandidatesCount: Number(summaryRow?.ready_candidates_count ?? 0),
      needsReviewCount: Number(summaryRow?.needs_review_count ?? 0),
    },
    cursors,
  };
}

export async function getCatalogRepositoryDetail(
  env: WorkerEnv,
  repositoryId: string
): Promise<CatalogRepositoryDetailResponse> {
  const repoRow = await env.DB.prepare(`SELECT * FROM catalog_repositories WHERE id = ?`)
    .bind(repositoryId)
    .first<CatalogRepositoryRow>();
  if (!repoRow) {
    throw new CatalogDiscoveryError('Catalog repository not found', 404);
  }

  const historyRows = await env.DB.prepare(
    `SELECT * FROM catalog_evaluation_runs
     WHERE catalog_repository_id = ?
     ORDER BY COALESCE(evaluated_at, created_at) DESC, created_at DESC, rowid DESC
     LIMIT 25`
  )
    .bind(repositoryId)
    .all<CatalogEvaluationRunRow>();

  const evaluationHistory = historyRows.results.map(mapEvaluationRunRow);
  const latestCompleted = evaluationHistory.find((e) => e.evaluationStatus === 'completed') || null;
  const latestEvaluation =
    (repoRow.latest_evaluation_id
      ? evaluationHistory.find((e) => e.id === repoRow.latest_evaluation_id)
      : null) ||
    latestCompleted ||
    evaluationHistory[0] ||
    null;

  const repository = mapCatalogRepoRow(repoRow, latestEvaluation);
  const effectiveEvalCommit =
    repoRow.last_evaluated_commit_sha ||
    latestCompleted?.repositoryCommitSha ||
    latestEvaluation?.repositoryCommitSha ||
    null;
  const commitStale = Boolean(
    repoRow.latest_commit_sha &&
      effectiveEvalCommit &&
      effectiveEvalCommit !== repoRow.latest_commit_sha
  );

  const [{ summary: verificationSummary }, publicPromo] = await Promise.all([
    getPublicVerificationSummaryForRepo(env, repository, latestCompleted?.id || null),
    getPublicPromotionSummaryForRepo(env, repository.id).catch(() => null),
  ]);

  const enrichedRepository: CatalogRepositorySummary = {
    ...repository,
    verificationSummary,
    ...(publicPromo ? { promotionSummary: publicPromo.promotionSummary } : {}),
  };

  return {
    repository: enrichedRepository,
    latestEvaluation,
    evaluationHistory,
    commitStale,
    verificationSummary,
    ...(publicPromo ? { promotionSummary: publicPromo.promotionSummary } : {}),
    humanSummary: buildCatalogHumanSummary(enrichedRepository, latestEvaluation),
  };
}

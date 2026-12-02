import { validateUpstreamUrl } from '../../proxy-worker/proxy-config';
import { safeOutboundFetch } from '../../proxy-worker/upstream-fetch';
import { encryptSecret, generateUuid, redactSecrets } from '../crypto';
import { decryptSecretWithEnv, getEncryptionKey, recordAuditLog } from '../security';
import type { WorkerEnv } from '../types';
import type { WranglerAssetsConfig, WranglerBuildConfig } from './wrangler-parser';

export interface BuildManifestInspection {
  hasPackageJson: boolean;
  packageName: string | null;
  packageManager: 'npm' | 'pnpm' | 'yarn' | 'bun' | 'unknown';
  lockfileDetected: string | null;
  scripts: Record<string, string>;
  dependencies: Record<string, string>;
  devDependencies: Record<string, string>;
  configuredBuildCommand: string | null;
  suggestedBuildCommand: string | null;
  configuredCwd: string | null;
  configuredAssetsDirectory: string | null;
  hasTypeScriptConfig: boolean;
  requiresExternalBuild: boolean;
  readiness: 'ready_pre_built' | 'needs_runner' | 'runner_ready';
  blockers: string[];
  warnings: string[];
}

export interface BuildRunnerPublicConfig {
  configured: boolean;
  runnerType: 'external_webhook' | 'github_actions' | null;
  webhookUrl: string | null;
  githubRepo: string | null;
  githubWorkflowId: string | null;
  githubRef: string | null;
  tokenConfigured: boolean;
  updatedAt: string | null;
}

export interface BuildRunRecord {
  id: string;
  projectId: string;
  environmentName: string;
  runnerType: 'external_webhook' | 'github_actions' | 'none';
  status: 'planned' | 'approved' | 'queued' | 'running' | 'succeeded' | 'failed' | 'cancelled' | 'runner_unavailable';
  packageManager: string | null;
  buildCommand: string | null;
  outputDirectory: string | null;
  detectedScripts: Record<string, string>;
  plan: Record<string, unknown>;
  logs: Array<{ timestamp: string; level: 'info' | 'warn' | 'error'; message: string }>;
  externalRunId: string | null;
  externalRunUrl: string | null;
  errorMessage: string | null;
  approvedAt: string | null;
  startedAt: string | null;
  completedAt: string | null;
  timeoutAt: string | null;
  createdAt: string;
}

export function inspectProjectBuildManifest(
  files: Array<{ filePath: string; contentText: string }>,
  options?: {
    mainModule?: string;
    buildConfig?: WranglerBuildConfig | null;
    assetsConfig?: WranglerAssetsConfig | null;
    runnerConfigured?: boolean;
  }
): BuildManifestInspection {
  const byPath = new Map(files.map((f) => [f.filePath.replace(/^\.\//, ''), f.contentText]));
  const pkgRaw = byPath.get('package.json');
  const lockfiles = ['pnpm-lock.yaml', 'yarn.lock', 'bun.lock', 'bun.lockb', 'package-lock.json'];
  const lockfileDetected = lockfiles.find((l) => byPath.has(l)) || null;

  let packageManager: BuildManifestInspection['packageManager'] = 'unknown';
  if (lockfileDetected === 'pnpm-lock.yaml') packageManager = 'pnpm';
  else if (lockfileDetected === 'yarn.lock') packageManager = 'yarn';
  else if (lockfileDetected === 'bun.lock' || lockfileDetected === 'bun.lockb') packageManager = 'bun';
  else if (lockfileDetected === 'package-lock.json') packageManager = 'npm';

  let packageName: string | null = null;
  let scripts: Record<string, string> = {};
  let dependencies: Record<string, string> = {};
  let devDependencies: Record<string, string> = {};
  const warnings: string[] = [];
  const blockers: string[] = [];

  if (pkgRaw) {
    try {
      const parsed = JSON.parse(pkgRaw) as Record<string, unknown>;
      if (typeof parsed.name === 'string') packageName = parsed.name;
      if (typeof parsed.packageManager === 'string') {
        if (parsed.packageManager.startsWith('pnpm')) packageManager = 'pnpm';
        else if (parsed.packageManager.startsWith('yarn')) packageManager = 'yarn';
        else if (parsed.packageManager.startsWith('bun')) packageManager = 'bun';
        else if (parsed.packageManager.startsWith('npm')) packageManager = 'npm';
      }
      if (parsed.scripts && typeof parsed.scripts === 'object' && !Array.isArray(parsed.scripts)) {
        for (const [k, v] of Object.entries(parsed.scripts)) {
          if (typeof v === 'string') scripts[k] = v;
        }
      }
      if (parsed.dependencies && typeof parsed.dependencies === 'object' && !Array.isArray(parsed.dependencies)) {
        for (const [k, v] of Object.entries(parsed.dependencies)) {
          if (typeof v === 'string') dependencies[k] = v;
        }
      }
      if (parsed.devDependencies && typeof parsed.devDependencies === 'object' && !Array.isArray(parsed.devDependencies)) {
        for (const [k, v] of Object.entries(parsed.devDependencies)) {
          if (typeof v === 'string') devDependencies[k] = v;
        }
      }
    } catch {
      warnings.push('package.json exists in the project but could not be parsed as valid JSON.');
    }
  }

  const configuredBuildCommand = options?.buildConfig?.command?.trim() || null;
  const suggestedBuildCommand =
    configuredBuildCommand ||
    (scripts.build
      ? packageManager === 'unknown'
        ? 'npm run build'
        : `${packageManager} run build`
      : null);

  const configuredAssetsDirectory = options?.assetsConfig?.directory?.trim() || null;
  const configuredCwd = options?.buildConfig?.cwd?.trim() || null;
  const hasTypeScriptConfig = byPath.has('tsconfig.json');

  const depCount = Object.keys(dependencies).length;
  const mainMod = options?.mainModule || '';
  const hasPreBuiltEntry = Boolean(mainMod && byPath.has(mainMod.replace(/^\.\//, '')));
  const requiresExternalBuild = Boolean(configuredBuildCommand || configuredAssetsDirectory || depCount > 0);

  if (configuredBuildCommand && !options?.runnerConfigured) {
    blockers.push(
      `Wrangler specifies custom [build] command "${configuredBuildCommand}", which requires an external Build Runner (ClareOS edge workers do not execute arbitrary repository shell commands).`
    );
  }
  if (configuredAssetsDirectory && !options?.runnerConfigured) {
    warnings.push(
      `Static assets directory "${configuredAssetsDirectory}" requires bundling/uploading via Wrangler CLI or an external CI build runner.`
    );
  }
  if (depCount > 0 && !options?.runnerConfigured) {
    warnings.push(
      `package.json declares ${depCount} runtime npm dependency(ies) (${Object.keys(dependencies).slice(0, 5).join(', ')}). Direct multi-module Worker upload expects bundled modules or node-compatible imports.`
    );
  }
  if (!hasPreBuiltEntry && mainMod) {
    blockers.push(`Entry module "${mainMod}" is missing from uploaded project files.`);
  }

  const readiness: BuildManifestInspection['readiness'] =
    options?.runnerConfigured
      ? 'runner_ready'
      : requiresExternalBuild
        ? 'needs_runner'
        : 'ready_pre_built';

  return {
    hasPackageJson: Boolean(pkgRaw),
    packageName,
    packageManager: packageManager === 'unknown' && pkgRaw ? 'npm' : packageManager,
    lockfileDetected,
    scripts,
    dependencies,
    devDependencies,
    configuredBuildCommand,
    suggestedBuildCommand,
    configuredCwd,
    configuredAssetsDirectory,
    hasTypeScriptConfig,
    requiresExternalBuild,
    readiness,
    blockers,
    warnings,
  };
}

export async function getBuildRunnerConfig(
  env: WorkerEnv,
  organizationId: string,
  projectId: string
): Promise<BuildRunnerPublicConfig> {
  const row = await env.DB.prepare(
    `SELECT runner_type, webhook_url, github_repo, github_workflow_id, github_ref, encrypted_auth_token, updated_at
     FROM project_build_runners
     WHERE organization_id = ? AND project_id = ?`
  )
    .bind(organizationId, projectId)
    .first<{
      runner_type: 'external_webhook' | 'github_actions';
      webhook_url: string | null;
      github_repo: string | null;
      github_workflow_id: string | null;
      github_ref: string | null;
      encrypted_auth_token: string | null;
      updated_at: string;
    }>();

  if (!row) {
    return {
      configured: false,
      runnerType: null,
      webhookUrl: null,
      githubRepo: null,
      githubWorkflowId: null,
      githubRef: null,
      tokenConfigured: false,
      updatedAt: null,
    };
  }

  return {
    configured: true,
    runnerType: row.runner_type,
    webhookUrl: row.webhook_url,
    githubRepo: row.github_repo,
    githubWorkflowId: row.github_workflow_id,
    githubRef: row.github_ref,
    tokenConfigured: Boolean(row.encrypted_auth_token),
    updatedAt: row.updated_at,
  };
}

export async function saveBuildRunnerConfig(
  env: WorkerEnv,
  params: {
    organizationId: string;
    projectId: string;
    userId: string;
    runnerType: 'external_webhook' | 'github_actions';
    webhookUrl?: string | null;
    githubRepo?: string | null;
    githubWorkflowId?: string | null;
    githubRef?: string | null;
    authToken?: string | null;
    clearToken?: boolean;
    ipAddress?: string;
  }
): Promise<BuildRunnerPublicConfig> {
  const now = new Date().toISOString();
  let normalizedWebhook: string | null = null;

  if (params.runnerType === 'external_webhook') {
    const rawUrl = (params.webhookUrl || '').trim();
    const check = validateUpstreamUrl(rawUrl, { allowCustomHttpsOrigin: true });
    if (!check.valid || !check.normalizedUrl || !check.normalizedUrl.startsWith('https://')) {
      throw new Error(
        check.error || 'External build runner URL must be a valid public HTTPS URL (private/loopback targets are blocked).'
      );
    }
    normalizedWebhook = check.normalizedUrl;
  } else {
    const repo = (params.githubRepo || '').trim();
    const workflow = (params.githubWorkflowId || '').trim();
    if (!/^[A-Za-z0-9_.-]+\/[A-Za-z0-9_.-]+$/.test(repo)) {
      throw new Error('GitHub repository must be in owner/repo format.');
    }
    if (!workflow || !/^[A-Za-z0-9_.-]+$/.test(workflow)) {
      throw new Error('GitHub workflow filename or numeric ID is required (e.g. "deploy.yml").');
    }
  }

  const existing = await env.DB.prepare(
    `SELECT id, encrypted_auth_token, auth_token_iv, key_version FROM project_build_runners
     WHERE organization_id = ? AND project_id = ?`
  )
    .bind(params.organizationId, params.projectId)
    .first<{
      id: string;
      encrypted_auth_token: string | null;
      auth_token_iv: string | null;
      key_version: string;
    }>();

  let encryptedToken = existing?.encrypted_auth_token ?? null;
  let tokenIv = existing?.auth_token_iv ?? null;
  let keyVersion = existing?.key_version ?? 'v1';

  if (params.clearToken) {
    encryptedToken = null;
    tokenIv = null;
  } else if (params.authToken && params.authToken.trim()) {
    const encKey = getEncryptionKey(env);
    const enc = await encryptSecret(params.authToken.trim(), encKey);
    encryptedToken = enc.ciphertext;
    tokenIv = enc.iv;
    keyVersion = env.ENCRYPTION_KEY_VERSION || 'v1';
  }

  if (existing) {
    await env.DB.prepare(
      `UPDATE project_build_runners SET
        runner_type = ?, webhook_url = ?, github_repo = ?, github_workflow_id = ?, github_ref = ?,
        encrypted_auth_token = ?, auth_token_iv = ?, key_version = ?, updated_at = ?
       WHERE id = ? AND organization_id = ?`
    )
      .bind(
        params.runnerType,
        normalizedWebhook,
        params.runnerType === 'github_actions' ? (params.githubRepo || '').trim() : null,
        params.runnerType === 'github_actions' ? (params.githubWorkflowId || '').trim() : null,
        params.runnerType === 'github_actions' ? (params.githubRef || 'main').trim() : null,
        encryptedToken,
        tokenIv,
        keyVersion,
        now,
        existing.id,
        params.organizationId
      )
      .run();
  } else {
    await env.DB.prepare(
      `INSERT INTO project_build_runners (
        id, organization_id, project_id, runner_type, webhook_url, github_repo, github_workflow_id,
        github_ref, encrypted_auth_token, auth_token_iv, key_version, created_by, updated_at, created_at
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
    )
      .bind(
        generateUuid(),
        params.organizationId,
        params.projectId,
        params.runnerType,
        normalizedWebhook,
        params.runnerType === 'github_actions' ? (params.githubRepo || '').trim() : null,
        params.runnerType === 'github_actions' ? (params.githubWorkflowId || '').trim() : null,
        params.runnerType === 'github_actions' ? (params.githubRef || 'main').trim() : null,
        encryptedToken,
        tokenIv,
        keyVersion,
        params.userId,
        now,
        now
      )
      .run();
  }

  await recordAuditLog(env, {
    organizationId: params.organizationId,
    actorUserId: params.userId,
    action: 'project.build_runner_updated',
    resourceType: 'worker_project',
    resourceId: params.projectId,
    status: 'success',
    ipAddress: params.ipAddress,
    details: { runnerType: params.runnerType, tokenConfigured: Boolean(encryptedToken) },
  });

  return getBuildRunnerConfig(env, params.organizationId, params.projectId);
}

export async function listBuildRuns(
  env: WorkerEnv,
  organizationId: string,
  projectId: string,
  limit = 15
): Promise<BuildRunRecord[]> {
  const rows = await env.DB.prepare(
    `SELECT * FROM project_build_runs
     WHERE organization_id = ? AND project_id = ?
     ORDER BY created_at DESC LIMIT ?`
  )
    .bind(organizationId, projectId, Math.max(1, Math.min(50, limit)))
    .all<Record<string, unknown>>();

  return rows.results.map((r) => ({
    id: String(r.id),
    projectId: String(r.project_id),
    environmentName: String(r.environment_name),
    runnerType: (r.runner_type as BuildRunRecord['runnerType']) || 'none',
    status: (r.status as BuildRunRecord['status']) || 'planned',
    packageManager: r.package_manager ? String(r.package_manager) : null,
    buildCommand: r.build_command ? String(r.build_command) : null,
    outputDirectory: r.output_directory ? String(r.output_directory) : null,
    detectedScripts: safeParseObj(r.detected_scripts_json),
    plan: safeParseObj(r.plan_json),
    logs: safeParseLogs(r.logs_json),
    externalRunId: r.external_run_id ? String(r.external_run_id) : null,
    externalRunUrl: r.external_run_url ? String(r.external_run_url) : null,
    errorMessage: r.error_message ? String(r.error_message) : null,
    approvedAt: r.approved_at ? String(r.approved_at) : null,
    startedAt: r.started_at ? String(r.started_at) : null,
    completedAt: r.completed_at ? String(r.completed_at) : null,
    timeoutAt: r.timeout_at ? String(r.timeout_at) : null,
    createdAt: String(r.created_at),
  }));
}

function safeParseObj<T = Record<string, unknown>>(raw: unknown): T {
  if (typeof raw !== 'string' || !raw) return {} as T;
  try {
    const parsed = JSON.parse(raw);
    return parsed && typeof parsed === 'object' && !Array.isArray(parsed) ? (parsed as T) : ({} as T);
  } catch {
    return {} as T;
  }
}

function safeParseLogs(raw: unknown): BuildRunRecord['logs'] {
  if (typeof raw !== 'string' || !raw) return [];
  try {
    const parsed = JSON.parse(raw);
    return Array.isArray(parsed) ? (parsed as BuildRunRecord['logs']) : [];
  } catch {
    return [];
  }
}

export async function executeBuildRun(
  env: WorkerEnv,
  params: {
    organizationId: string;
    projectId: string;
    userId: string;
    environmentName: string;
    manifest: BuildManifestInspection;
    buildCommandOverride?: string;
    outputDirectoryOverride?: string;
    timeoutSeconds?: number;
    idempotencyKey?: string;
    ipAddress?: string;
  }
): Promise<{ run: BuildRunRecord; idempotentReplay?: boolean }> {
  if (params.idempotencyKey) {
    const existing = await env.DB.prepare(
      `SELECT * FROM project_build_runs WHERE organization_id = ? AND idempotency_key = ?`
    )
      .bind(params.organizationId, params.idempotencyKey)
      .first<Record<string, unknown>>();
    if (existing) {
      const runs = await listBuildRuns(env, params.organizationId, params.projectId, 20);
      const found = runs.find((r) => r.id === String(existing.id));
      if (found) return { run: found, idempotentReplay: true };
    }
  }

  const runnerRow = await env.DB.prepare(
    `SELECT * FROM project_build_runners WHERE organization_id = ? AND project_id = ?`
  )
    .bind(params.organizationId, params.projectId)
    .first<{
      runner_type: 'external_webhook' | 'github_actions';
      webhook_url: string | null;
      github_repo: string | null;
      github_workflow_id: string | null;
      github_ref: string | null;
      encrypted_auth_token: string | null;
      auth_token_iv: string | null;
    }>();

  const buildCmd = (params.buildCommandOverride || params.manifest.suggestedBuildCommand || '').trim() || null;
  const outputDir = (params.outputDirectoryOverride || params.manifest.configuredAssetsDirectory || '').trim() || null;
  const timeoutSec = Math.max(30, Math.min(1800, params.timeoutSeconds || 300));
  const now = new Date();
  const nowIso = now.toISOString();
  const timeoutIso = new Date(now.getTime() + timeoutSec * 1000).toISOString();
  const runId = generateUuid();

  const plan = {
    environmentName: params.environmentName,
    packageManager: params.manifest.packageManager,
    buildCommand: buildCmd,
    outputDirectory: outputDir,
    requiresExternalBuild: params.manifest.requiresExternalBuild,
    dependenciesCount: Object.keys(params.manifest.dependencies).length,
    timeoutSeconds: timeoutSec,
  };

  if (!runnerRow) {
    const unavailableMsg =
      'No external Build Runner or GitHub Actions workflow is configured for this project. ClareOS Worker runtime does not spawn untrusted repository build shells directly.';
    const logs = [
      { timestamp: nowIso, level: 'warn' as const, message: unavailableMsg },
    ];
    await env.DB.prepare(
      `INSERT INTO project_build_runs (
        id, organization_id, project_id, environment_name, runner_type, status,
        package_manager, build_command, output_directory, detected_scripts_json,
        plan_json, logs_json, error_message, idempotency_key, approved_by, approved_at,
        completed_at, created_at, updated_at
      ) VALUES (?, ?, ?, ?, 'none', 'runner_unavailable', ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
    )
      .bind(
        runId,
        params.organizationId,
        params.projectId,
        params.environmentName,
        params.manifest.packageManager,
        buildCmd,
        outputDir,
        JSON.stringify(params.manifest.scripts),
        JSON.stringify(plan),
        JSON.stringify(logs),
        unavailableMsg,
        params.idempotencyKey ?? null,
        params.userId,
        nowIso,
        nowIso,
        nowIso,
        nowIso
      )
      .run();

    await recordAuditLog(env, {
      organizationId: params.organizationId,
      actorUserId: params.userId,
      action: 'project.build_runner_unavailable',
      resourceType: 'project_build_run',
      resourceId: runId,
      status: 'failure',
      ipAddress: params.ipAddress,
      details: { projectId: params.projectId, reason: 'no_runner_configured' },
    });

    const [created] = await listBuildRuns(env, params.organizationId, params.projectId, 1);
    return { run: created };
  }

  let authToken: string | null = null;
  if (runnerRow.encrypted_auth_token && runnerRow.auth_token_iv) {
    authToken = await decryptSecretWithEnv(runnerRow.encrypted_auth_token, runnerRow.auth_token_iv, env);
  }

  const logs: BuildRunRecord['logs'] = [
    {
      timestamp: nowIso,
      level: 'info',
      message: `Approved build plan for "${params.environmentName}" (${runnerRow.runner_type}). Dispatching job ${runId}...`,
    },
  ];

  let status: BuildRunRecord['status'] = 'queued';
  let externalRunId: string | null = null;
  let externalRunUrl: string | null = null;
  let errorMessage: string | null = null;
  let completedAt: string | null = null;

  try {
    if (runnerRow.runner_type === 'external_webhook') {
      if (!runnerRow.webhook_url) {
        throw new Error('External build runner webhook URL is missing.');
      }
      const headers: Record<string, string> = {
        'Content-Type': 'application/json',
        'User-Agent': 'ClareOS-Build-Dispatcher/1.0',
        'X-ClareOS-Build-Run-Id': runId,
      };
      if (authToken) {
        headers.Authorization = `Bearer ${authToken}`;
      }
      const { response } = await safeOutboundFetch(runnerRow.webhook_url, {
        method: 'POST',
        headers,
        body: JSON.stringify({
          buildRunId: runId,
          projectId: params.projectId,
          environmentName: params.environmentName,
          packageManager: params.manifest.packageManager,
          buildCommand: buildCmd,
          outputDirectory: outputDir,
          timeoutSeconds: timeoutSec,
        }),
        timeoutMs: 12000,
        allowRedirects: false,
        fetchImpl: env.fetchImpl,
        dnsLookup: env.dnsLookup,
        validateUrl: (u) => validateUpstreamUrl(u, { allowCustomHttpsOrigin: true }),
      });

      const rawText = await response.text().catch(() => '');
      let parsedBody: Record<string, unknown> = {};
      try {
        parsedBody = rawText ? (JSON.parse(rawText) as Record<string, unknown>) : {};
      } catch {
        parsedBody = {};
      }

      if (!response.ok) {
        throw new Error(
          redactSecrets(
            (typeof parsedBody.error === 'string' && parsedBody.error) ||
              `External build runner returned HTTP ${response.status}`
          )
        );
      }

      externalRunId = typeof parsedBody.runId === 'string' ? parsedBody.runId : null;
      externalRunUrl = typeof parsedBody.runUrl === 'string' ? parsedBody.runUrl : null;
      if (parsedBody.status === 'succeeded') {
        status = 'succeeded';
        completedAt = new Date().toISOString();
      } else if (parsedBody.status === 'running') {
        status = 'running';
      } else {
        status = 'queued';
      }
      logs.push({
        timestamp: new Date().toISOString(),
        level: 'info',
        message: `External build runner accepted dispatch (HTTP ${response.status})${externalRunId ? ` as run ${externalRunId}` : ''}.`,
      });
    } else if (runnerRow.runner_type === 'github_actions') {
      if (!runnerRow.github_repo || !runnerRow.github_workflow_id) {
        throw new Error('GitHub repository or workflow ID is missing.');
      }
      if (!authToken) {
        throw new Error('GitHub token with workflow scope is required to trigger GitHub Actions workflow_dispatch.');
      }
      const dispatchUrl = `https://api.github.com/repos/${runnerRow.github_repo}/actions/workflows/${encodeURIComponent(
        runnerRow.github_workflow_id
      )}/dispatches`;
      const { response } = await safeOutboundFetch(dispatchUrl, {
        method: 'POST',
        headers: {
          Authorization: `Bearer ${authToken}`,
          Accept: 'application/vnd.github+json',
          'Content-Type': 'application/json',
          'User-Agent': 'ClareOS-Build-Dispatcher/1.0',
        },
        body: JSON.stringify({
          ref: runnerRow.github_ref || 'main',
          inputs: {
            clareos_build_run_id: runId,
            clareos_project_id: params.projectId,
            environment: params.environmentName,
            build_command: buildCmd || '',
            output_directory: outputDir || '',
          },
        }),
        timeoutMs: 12000,
        allowRedirects: false,
        fetchImpl: env.fetchImpl,
        dnsLookup: env.dnsLookup,
        validateUrl: (u) => {
          const check = validateUpstreamUrl(u, { allowCustomHttpsOrigin: true });
          if (!check.valid || check.hostname?.toLowerCase() !== 'api.github.com') {
            return { valid: false, error: 'Blocked non-GitHub API URL' };
          }
          return check;
        },
      });

      if (!response.ok) {
        const bodyErr = await response.text().catch(() => '');
        throw new Error(
          redactSecrets(`GitHub workflow_dispatch failed (HTTP ${response.status}): ${bodyErr.slice(0, 240)}`)
        );
      }

      status = 'queued';
      externalRunUrl = `https://github.com/${runnerRow.github_repo}/actions/workflows/${runnerRow.github_workflow_id}`;
      logs.push({
        timestamp: new Date().toISOString(),
        level: 'info',
        message: `Triggered GitHub Actions workflow "${runnerRow.github_workflow_id}" on ${runnerRow.github_repo}@${runnerRow.github_ref || 'main'}.`,
      });
    }
  } catch (err) {
    status = 'failed';
    errorMessage = redactSecrets(err instanceof Error ? err.message : 'Build dispatch failed');
    completedAt = new Date().toISOString();
    logs.push({
      timestamp: completedAt,
      level: 'error',
      message: errorMessage,
    });
  }

  await env.DB.prepare(
    `INSERT INTO project_build_runs (
      id, organization_id, project_id, environment_name, runner_type, status,
      package_manager, build_command, output_directory, detected_scripts_json,
      plan_json, logs_json, external_run_id, external_run_url, error_message,
      idempotency_key, approved_by, approved_at, started_at, completed_at,
      timeout_at, created_at, updated_at
    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
  )
    .bind(
      runId,
      params.organizationId,
      params.projectId,
      params.environmentName,
      runnerRow.runner_type,
      status,
      params.manifest.packageManager,
      buildCmd,
      outputDir,
      JSON.stringify(params.manifest.scripts),
      JSON.stringify(plan),
      JSON.stringify(logs),
      externalRunId,
      externalRunUrl,
      errorMessage,
      params.idempotencyKey ?? null,
      params.userId,
      nowIso,
      nowIso,
      completedAt,
      timeoutIso,
      nowIso,
      nowIso
    )
    .run();

  await recordAuditLog(env, {
    organizationId: params.organizationId,
    actorUserId: params.userId,
    action: status === 'failed' ? 'project.build_dispatch_failed' : 'project.build_dispatched',
    resourceType: 'project_build_run',
    resourceId: runId,
    status: status === 'failed' ? 'failure' : 'success',
    ipAddress: params.ipAddress,
    details: {
      projectId: params.projectId,
      runnerType: runnerRow.runner_type,
      status,
      externalRunId,
    },
  });

  const runs = await listBuildRuns(env, params.organizationId, params.projectId, 10);
  const created = runs.find((r) => r.id === runId) || runs[0];
  return { run: created };
}

export async function cancelBuildRun(
  env: WorkerEnv,
  params: {
    organizationId: string;
    projectId: string;
    buildId: string;
    userId: string;
    ipAddress?: string;
  }
): Promise<BuildRunRecord> {
  const row = await env.DB.prepare(
    `SELECT * FROM project_build_runs WHERE id = ? AND project_id = ? AND organization_id = ?`
  )
    .bind(params.buildId, params.projectId, params.organizationId)
    .first<Record<string, unknown>>();

  if (!row) {
    throw new Error('Build run not found');
  }

  const currentStatus = String(row.status);
  if (['succeeded', 'failed', 'cancelled', 'runner_unavailable'].includes(currentStatus)) {
    throw new Error(`Build run is already in terminal state "${currentStatus}".`);
  }

  const nowIso = new Date().toISOString();
  const logs = safeParseLogs(row.logs_json);
  logs.push({
    timestamp: nowIso,
    level: 'warn',
    message: 'Build run cancelled by operator.',
  });

  await env.DB.prepare(
    `UPDATE project_build_runs SET status = 'cancelled', logs_json = ?, completed_at = ?, updated_at = ?
     WHERE id = ? AND organization_id = ?`
  )
    .bind(JSON.stringify(logs), nowIso, nowIso, params.buildId, params.organizationId)
    .run();

  await recordAuditLog(env, {
    organizationId: params.organizationId,
    actorUserId: params.userId,
    action: 'project.build_cancelled',
    resourceType: 'project_build_run',
    resourceId: params.buildId,
    status: 'success',
    ipAddress: params.ipAddress,
    details: { projectId: params.projectId },
  });

  const runs = await listBuildRuns(env, params.organizationId, params.projectId, 20);
  const found = runs.find((r) => r.id === params.buildId);
  if (!found) throw new Error('Build run not found after cancellation');
  return found;
}

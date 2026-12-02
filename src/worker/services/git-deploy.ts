import { encryptSecret, generateSecureToken, generateUuid, redactSecrets, verifyHmacSha256Hex } from '../crypto';
import { ZipValidationError, decryptSecretWithEnv, getEncryptionKey } from '../security';
import type { WorkerEnv } from '../types';
import { dispatchAlertEvent } from './alerts';
import {
  createDeploymentBatch,
  resolveDeploymentDispatchMode,
  runDeploymentPreflight,
} from './deployment-engine';
import { ArchiveLimitExceededError, GitSyncError, syncProjectFilesFromGithub } from './git-source';

export class GitTriggerConflictError extends Error {
  public readonly status = 409;
  constructor(message: string) {
    super(message);
    this.name = 'GitTriggerConflictError';
  }
}

async function assertGitTriggerIsolation(
  env: WorkerEnv,
  params: {
    organizationId: string;
    environmentName: string;
    targetAccountIds: string[];
    scriptName: string;
  }
): Promise<void> {
  if (/^preview-/i.test(params.environmentName.trim())) {
    throw new GitTriggerConflictError(
      'Git auto-deploy triggers cannot target preview-* environments. Manage preview deployments through /api/previews.'
    );
  }
  const cleanScript = params.scriptName.trim();
  if (!cleanScript || params.targetAccountIds.length === 0) return;
  const placeholders = params.targetAccountIds.map(() => '?').join(',');
  const [previewEnv, previewRes] = await Promise.all([
    env.DB.prepare(
      `SELECT slug FROM preview_environments
       WHERE organization_id = ? AND cloudflare_account_id IN (${placeholders})
         AND LOWER(target_script_name) = LOWER(?)
         AND deleted_at IS NULL AND status != 'deleted'
       LIMIT 1`
    )
      .bind(params.organizationId, ...params.targetAccountIds, cleanScript)
      .first<{ slug: string }>(),
    env.DB.prepare(
      `SELECT pe.slug
       FROM preview_environment_resources per
       JOIN preview_environments pe ON pe.id = per.preview_environment_id
       WHERE per.organization_id = ? AND per.cloudflare_account_id IN (${placeholders})
         AND per.binding_type = 'worker_script' AND per.cleanup_status = 'active'
         AND LOWER(COALESCE(per.resource_name, per.resource_id)) = LOWER(?)
         AND pe.deleted_at IS NULL AND pe.status != 'deleted'
       LIMIT 1`
    )
      .bind(params.organizationId, ...params.targetAccountIds, cleanScript)
      .first<{ slug: string }>(),
  ]);
  const ownerSlug = previewEnv?.slug || previewRes?.slug;
  if (ownerSlug) {
    throw new GitTriggerConflictError(
      `Script "${cleanScript}" is reserved for active preview environment "${ownerSlug}" and cannot be targeted by Git triggers.`
    );
  }
}

export interface GitTriggerRow {
  id: string;
  organization_id: string;
  project_id: string;
  provider: string;
  repo_full_name: string;
  branch_pattern: string;
  environment_name: string;
  deploy_mode: 'create-new' | 'update-existing';
  target_account_ids_json: string;
  script_name_override: string | null;
  webhook_token: string;
  encrypted_webhook_secret: string;
  webhook_secret_iv: string;
  encrypted_github_token?: string | null;
  github_token_iv?: string | null;
  key_version: string;
  enabled: number;
  last_triggered_at: string | null;
  last_commit_sha: string | null;
  last_batch_id: string | null;
  last_sync_status?: string | null;
  last_sync_error?: string | null;
  last_synced_at?: string | null;
  created_by: string | null;
  created_at: string;
  updated_at: string;
}

export function sanitizeGitTrigger(row: GitTriggerRow & { project_name?: string; project_slug?: string; delivery_count?: number }) {
  let targetAccountIds: string[] = [];
  try {
    targetAccountIds = JSON.parse(row.target_account_ids_json || '[]');
  } catch {
    targetAccountIds = [];
  }
  return {
    id: row.id,
    organizationId: row.organization_id,
    projectId: row.project_id,
    projectName: row.project_name || null,
    projectSlug: row.project_slug || null,
    provider: row.provider,
    repoFullName: row.repo_full_name,
    branchPattern: row.branch_pattern,
    environmentName: row.environment_name,
    deployMode: row.deploy_mode,
    targetAccountIds,
    scriptNameOverride: row.script_name_override,
    webhookToken: row.webhook_token,
    webhookPath: `/api/webhooks/git/${row.webhook_token}`,
    secretConfigured: Boolean(row.encrypted_webhook_secret),
    githubTokenConfigured: Boolean(row.encrypted_github_token && row.github_token_iv),
    enabled: row.enabled === 1,
    lastTriggeredAt: row.last_triggered_at,
    lastCommitSha: row.last_commit_sha,
    lastBatchId: row.last_batch_id,
    lastSyncStatus: row.last_sync_status ?? null,
    lastSyncError: row.last_sync_error ?? null,
    lastSyncedAt: row.last_synced_at ?? null,
    deliveryCount: Number(row.delivery_count ?? 0),
    createdAt: row.created_at,
    updatedAt: row.updated_at,
  };
}

export function matchesBranchPattern(branch: string, patternList: string): boolean {
  const cleanBranch = branch.trim();
  const patterns = patternList
    .split(',')
    .map((p) => p.trim())
    .filter(Boolean)
    .slice(0, 20);

  if (patterns.length === 0) return true;

  for (const pat of patterns) {
    if (pat.length > 160 || cleanBranch.length > 512) continue;
    if (pat === '*' || pat === '**' || pat === cleanBranch) {
      return true;
    }
    // Iterative O(N*M) DP glob matcher: '**' matches any char including '/', '*' matches any char except '/'
    const m = pat.length;
    const n = cleanBranch.length;
    let prev = new Uint8Array(n + 1);
    let curr = new Uint8Array(n + 1);
    prev[0] = 1;

    let i = 0;
    while (i < m) {
      curr.fill(0);
      if (pat[i] === '*' && pat[i + 1] === '*') {
        while (i < m && pat[i] === '*') i++;
        curr[0] = prev[0];
        for (let j = 1; j <= n; j++) {
          curr[j] = prev[j] || curr[j - 1] ? 1 : 0;
        }
      } else if (pat[i] === '*') {
        i++;
        curr[0] = prev[0];
        for (let j = 1; j <= n; j++) {
          curr[j] = prev[j] || (curr[j - 1] && cleanBranch[j - 1] !== '/') ? 1 : 0;
        }
      } else {
        const ch = pat[i++];
        for (let j = 1; j <= n; j++) {
          if (prev[j - 1] && cleanBranch[j - 1] === ch) {
            curr[j] = 1;
          }
        }
      }
      const tmp = prev;
      prev = curr;
      curr = tmp;
    }

    if (prev[n] === 1) {
      return true;
    }
  }
  return false;
}

export async function listGitTriggers(env: WorkerEnv, organizationId: string) {
  const rows = await env.DB.prepare(
    `SELECT t.*, p.name AS project_name, p.slug AS project_slug,
      (SELECT COUNT(*) FROM git_webhook_deliveries d WHERE d.trigger_id = t.id) AS delivery_count
     FROM project_git_triggers t
     JOIN worker_projects p ON p.id = t.project_id
     WHERE t.organization_id = ?
     ORDER BY t.created_at DESC`
  )
    .bind(organizationId)
    .all<GitTriggerRow & { project_name: string; project_slug: string; delivery_count: number }>();

  return rows.results.map(sanitizeGitTrigger);
}

export async function listGitDeliveries(env: WorkerEnv, organizationId: string, triggerId?: string) {
  const where = triggerId
    ? `d.organization_id = ? AND d.trigger_id = ?`
    : `d.organization_id = ?`;
  const stmt = triggerId
    ? env.DB.prepare(
        `SELECT d.*, t.repo_full_name, p.name AS project_name
         FROM git_webhook_deliveries d
         JOIN project_git_triggers t ON t.id = d.trigger_id
         JOIN worker_projects p ON p.id = t.project_id
         WHERE ${where}
         ORDER BY d.created_at DESC
         LIMIT 50`
      ).bind(organizationId, triggerId)
    : env.DB.prepare(
        `SELECT d.*, t.repo_full_name, p.name AS project_name
         FROM git_webhook_deliveries d
         JOIN project_git_triggers t ON t.id = d.trigger_id
         JOIN worker_projects p ON p.id = t.project_id
         WHERE ${where}
         ORDER BY d.created_at DESC
         LIMIT 50`
      ).bind(organizationId);

  const rows = await stmt.all<Record<string, unknown>>();
  return rows.results;
}

export async function createGitTrigger(
  env: WorkerEnv,
  params: {
    organizationId: string;
    userId: string;
    projectId: string;
    repoFullName: string;
    branchPattern?: string;
    branchFilter?: string;
    environmentName?: string;
    deployMode?: 'create-new' | 'update-existing';
    targetAccountIds: string[];
    scriptNameOverride?: string | null;
    webhookSecret?: string;
    githubToken?: string | null;
  }
) {
  const project = await env.DB.prepare(
    `SELECT id, name, slug FROM worker_projects WHERE id = ? AND organization_id = ?`
  )
    .bind(params.projectId, params.organizationId)
    .first<{ id: string; name: string; slug: string }>();

  if (!project) {
    throw new Error('Worker project not found in your organization');
  }

  if (params.targetAccountIds.length === 0) {
    throw new Error('Select at least one target Cloudflare account');
  }

  const placeholders = params.targetAccountIds.map(() => '?').join(',');
  const accountRows = await env.DB.prepare(
    `SELECT id FROM cloudflare_accounts WHERE organization_id = ? AND id IN (${placeholders})`
  )
    .bind(params.organizationId, ...params.targetAccountIds)
    .all<{ id: string }>();

  if (accountRows.results.length !== new Set(params.targetAccountIds).size) {
    throw new Error('One or more selected target accounts were not found');
  }

  const resolvedBranchPattern =
    (params.branchPattern ?? params.branchFilter ?? 'main').trim() || 'main';
  const resolvedEnvironmentName = (params.environmentName ?? 'production').trim() || 'production';
  const resolvedDeployMode = params.deployMode ?? 'update-existing';
  const resolvedScriptName = (params.scriptNameOverride?.trim() || project.slug).trim();

  await assertGitTriggerIsolation(env, {
    organizationId: params.organizationId,
    environmentName: resolvedEnvironmentName,
    targetAccountIds: Array.from(new Set(params.targetAccountIds)),
    scriptName: resolvedScriptName,
  });

  const rawSecret = (params.webhookSecret && params.webhookSecret.trim()) || generateSecureToken(24);
  const webhookToken = generateSecureToken(20);
  const keyVersion = env.ENCRYPTION_KEY_VERSION || 'v1';
  const encKey = getEncryptionKey(env);
  const encrypted = await encryptSecret(rawSecret, encKey, keyVersion);

  const trimmedGhToken = params.githubToken?.trim() || '';
  const encryptedGh = trimmedGhToken ? await encryptSecret(trimmedGhToken, encKey, keyVersion) : null;

  const id = generateUuid();
  const now = new Date().toISOString();

  await env.DB.prepare(
    `INSERT INTO project_git_triggers (
      id, organization_id, project_id, provider, repo_full_name, branch_pattern,
      environment_name, deploy_mode, target_account_ids_json, script_name_override,
      webhook_token, encrypted_webhook_secret, webhook_secret_iv,
      encrypted_github_token, github_token_iv, key_version,
      enabled, created_by, created_at, updated_at
    ) VALUES (?, ?, ?, 'github', ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 1, ?, ?, ?)`
  )
    .bind(
      id,
      params.organizationId,
      params.projectId,
      params.repoFullName.trim(),
      resolvedBranchPattern,
      resolvedEnvironmentName,
      resolvedDeployMode,
      JSON.stringify(Array.from(new Set(params.targetAccountIds))),
      params.scriptNameOverride?.trim() || null,
      webhookToken,
      encrypted.ciphertext,
      encrypted.iv,
      encryptedGh?.ciphertext ?? null,
      encryptedGh?.iv ?? null,
      keyVersion,
      params.userId,
      now,
      now
    )
    .run();

  const created = await env.DB.prepare(
    `SELECT t.*, p.name AS project_name, p.slug AS project_slug, 0 AS delivery_count
     FROM project_git_triggers t
     JOIN worker_projects p ON p.id = t.project_id
     WHERE t.id = ?`
  )
    .bind(id)
    .first<GitTriggerRow & { project_name: string; project_slug: string; delivery_count: number }>();

  return {
    trigger: created ? sanitizeGitTrigger(created) : null,
    webhookSecret: rawSecret,
  };
}

export async function updateGitTrigger(
  env: WorkerEnv,
  params: {
    organizationId: string;
    triggerId: string;
    enabled?: boolean;
    branchPattern?: string;
    environmentName?: string;
    deployMode?: 'create-new' | 'update-existing';
    targetAccountIds?: string[];
    scriptNameOverride?: string | null;
    rotateSecret?: boolean;
    githubToken?: string | null;
  }
) {
  const existing = await env.DB.prepare(
    `SELECT * FROM project_git_triggers WHERE id = ? AND organization_id = ?`
  )
    .bind(params.triggerId, params.organizationId)
    .first<GitTriggerRow>();

  if (!existing) {
    throw new Error('Git trigger not found');
  }

  const projectRow = await env.DB.prepare(
    `SELECT slug FROM worker_projects WHERE id = ? AND organization_id = ?`
  )
    .bind(existing.project_id, params.organizationId)
    .first<{ slug: string }>();

  let existingAccounts: string[] = [];
  try {
    existingAccounts = JSON.parse(existing.target_account_ids_json || '[]');
  } catch {
    existingAccounts = [];
  }
  const nextEnvironmentName = (params.environmentName ?? existing.environment_name).trim() || 'production';
  const nextAccountIds = Array.from(new Set(params.targetAccountIds ?? existingAccounts));
  const nextScriptOverride =
    params.scriptNameOverride === undefined ? existing.script_name_override : params.scriptNameOverride;
  const resolvedNextScript = (nextScriptOverride?.trim() || projectRow?.slug || '').trim();

  await assertGitTriggerIsolation(env, {
    organizationId: params.organizationId,
    environmentName: nextEnvironmentName,
    targetAccountIds: nextAccountIds,
    scriptName: resolvedNextScript,
  });

  let newSecretPlain: string | undefined;
  let encCipher = existing.encrypted_webhook_secret;
  let encIv = existing.webhook_secret_iv;
  const keyVersion = env.ENCRYPTION_KEY_VERSION || 'v1';

  if (params.rotateSecret) {
    newSecretPlain = generateSecureToken(24);
    const enc = await encryptSecret(newSecretPlain, getEncryptionKey(env), keyVersion);
    encCipher = enc.ciphertext;
    encIv = enc.iv;
  }

  let ghTokenCipher = existing.encrypted_github_token ?? null;
  let ghTokenIv = existing.github_token_iv ?? null;
  if (params.githubToken !== undefined) {
    const trimmed = params.githubToken?.trim() || '';
    if (!trimmed) {
      ghTokenCipher = null;
      ghTokenIv = null;
    } else {
      const encGh = await encryptSecret(trimmed, getEncryptionKey(env), keyVersion);
      ghTokenCipher = encGh.ciphertext;
      ghTokenIv = encGh.iv;
    }
  }

  const now = new Date().toISOString();
  await env.DB.prepare(
    `UPDATE project_git_triggers SET
      enabled = COALESCE(?, enabled),
      branch_pattern = COALESCE(?, branch_pattern),
      environment_name = COALESCE(?, environment_name),
      deploy_mode = COALESCE(?, deploy_mode),
      target_account_ids_json = COALESCE(?, target_account_ids_json),
      script_name_override = ?,
      encrypted_webhook_secret = ?,
      webhook_secret_iv = ?,
      encrypted_github_token = ?,
      github_token_iv = ?,
      updated_at = ?
     WHERE id = ? AND organization_id = ?`
  )
    .bind(
      params.enabled === undefined ? null : params.enabled ? 1 : 0,
      params.branchPattern?.trim() ?? null,
      params.environmentName?.trim() ?? null,
      params.deployMode ?? null,
      params.targetAccountIds ? JSON.stringify(Array.from(new Set(params.targetAccountIds))) : null,
      params.scriptNameOverride === undefined ? existing.script_name_override : params.scriptNameOverride,
      encCipher,
      encIv,
      ghTokenCipher,
      ghTokenIv,
      now,
      params.triggerId,
      params.organizationId
    )
    .run();

  const updated = await env.DB.prepare(
    `SELECT t.*, p.name AS project_name, p.slug AS project_slug,
      (SELECT COUNT(*) FROM git_webhook_deliveries d WHERE d.trigger_id = t.id) AS delivery_count
     FROM project_git_triggers t
     JOIN worker_projects p ON p.id = t.project_id
     WHERE t.id = ?`
  )
    .bind(params.triggerId)
    .first<GitTriggerRow & { project_name: string; project_slug: string; delivery_count: number }>();

  return {
    trigger: updated ? sanitizeGitTrigger(updated) : null,
    webhookSecret: newSecretPlain,
  };
}

async function resolveTriggerActorUserId(env: WorkerEnv, trigger: GitTriggerRow): Promise<string> {
  if (trigger.created_by) {
    const userExists = await env.DB.prepare(`SELECT id FROM users WHERE id = ?`)
      .bind(trigger.created_by)
      .first<{ id: string }>();
    if (userExists) return userExists.id;
  }
  const member = await env.DB.prepare(
    `SELECT user_id FROM organization_members WHERE organization_id = ? ORDER BY created_at ASC LIMIT 1`
  )
    .bind(trigger.organization_id)
    .first<{ user_id: string }>();
  if (!member) {
    throw new Error('No active organization member found to attribute automated deployment');
  }
  return member.user_id;
}

async function recordGitDelivery(
  env: WorkerEnv,
  params: {
    claimedRowId?: string;
    organizationId: string;
    triggerId: string;
    deliveryId?: string | null;
    eventType: string;
    branch?: string | null;
    commitSha?: string | null;
    commitMessage?: string | null;
    pusher?: string | null;
    status: 'triggered' | 'ignored' | 'rejected' | 'failed';
    batchId?: string | null;
    syncedFilesCount?: number | null;
    revisionId?: string | null;
    errorMessage?: string | null;
    httpStatus?: number;
    outcomeBody?: Record<string, unknown>;
  }
) {
  const outcomeJson = params.outcomeBody ? JSON.stringify(params.outcomeBody) : null;
  if (params.claimedRowId) {
    await env.DB.prepare(
      `UPDATE git_webhook_deliveries SET
        event_type = ?,
        branch = ?,
        commit_sha = ?,
        commit_message = ?,
        pusher = ?,
        status = ?,
        batch_id = ?,
        synced_files_count = ?,
        revision_id = ?,
        error_message = ?,
        http_status = ?,
        outcome_json = ?
       WHERE id = ?`
    )
      .bind(
        params.eventType,
        params.branch ?? null,
        params.commitSha ?? null,
        params.commitMessage ?? null,
        params.pusher ?? null,
        params.status,
        params.batchId ?? null,
        params.syncedFilesCount ?? null,
        params.revisionId ?? null,
        params.errorMessage ?? null,
        params.httpStatus ?? null,
        outcomeJson,
        params.claimedRowId
      )
      .run();
    return;
  }

  await env.DB.prepare(
    `INSERT INTO git_webhook_deliveries (
      id, organization_id, trigger_id, delivery_id, event_type,
      branch, commit_sha, commit_message, pusher, status, batch_id,
      synced_files_count, revision_id, error_message, http_status, outcome_json, created_at
    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
  )
    .bind(
      generateUuid(),
      params.organizationId,
      params.triggerId,
      params.deliveryId ?? null,
      params.eventType,
      params.branch ?? null,
      params.commitSha ?? null,
      params.commitMessage ?? null,
      params.pusher ?? null,
      params.status,
      params.batchId ?? null,
      params.syncedFilesCount ?? null,
      params.revisionId ?? null,
      params.errorMessage ?? null,
      params.httpStatus ?? null,
      outcomeJson,
      new Date().toISOString()
    )
    .run();
}

async function claimWebhookDelivery(
  env: WorkerEnv,
  trigger: GitTriggerRow,
  deliveryId: string,
  eventType: string
): Promise<
  | { claimed: true; rowId: string }
  | { claimed: false; httpStatus: number; body: Record<string, unknown> }
> {
  const rowId = generateUuid();
  const now = new Date().toISOString();
  const inserted = await env.DB.prepare(
    `INSERT INTO git_webhook_deliveries (
      id, organization_id, trigger_id, delivery_id, event_type,
      status, error_message, created_at
    ) VALUES (?, ?, ?, ?, ?, 'ignored', 'processing', ?)
    ON CONFLICT(trigger_id, delivery_id) WHERE delivery_id IS NOT NULL DO NOTHING
    RETURNING id`
  )
    .bind(rowId, trigger.organization_id, trigger.id, deliveryId, eventType, now)
    .first<{ id: string }>();

  if (inserted?.id) {
    return { claimed: true, rowId: inserted.id };
  }

  const existing = await env.DB.prepare(
    `SELECT status, batch_id, error_message, http_status, outcome_json
     FROM git_webhook_deliveries
     WHERE trigger_id = ? AND delivery_id = ?`
  )
    .bind(trigger.id, deliveryId)
    .first<{
      status: string;
      batch_id: string | null;
      error_message: string | null;
      http_status: number | null;
      outcome_json: string | null;
    }>();

  let parsedBody: Record<string, unknown> = {
    ok: existing?.status === 'triggered' || existing?.status === 'ignored',
    status: existing?.status ?? 'ignored',
    batchId: existing?.batch_id ?? undefined,
    duplicateDelivery: true,
  };
  if (existing?.outcome_json) {
    try {
      parsedBody = {
        ...(JSON.parse(existing.outcome_json) as Record<string, unknown>),
        duplicateDelivery: true,
      };
    } catch {
      // keep fallback body
    }
  }

  return {
    claimed: false,
    httpStatus: existing?.http_status ? 200 : 200,
    body: parsedBody,
  };
}

export async function processGithubWebhook(
  env: WorkerEnv,
  params: {
    webhookToken: string;
    rawBody: string;
    signatureHeader?: string;
    eventType?: string;
    deliveryId?: string;
  }
): Promise<{
  httpStatus: number;
  body: Record<string, unknown>;
}> {
  const eventType = (params.eventType || '').trim();
  if (!eventType) {
    return { httpStatus: 400, body: { error: 'Missing X-GitHub-Event header' } };
  }

  const trigger = await env.DB.prepare(
    `SELECT * FROM project_git_triggers WHERE webhook_token = ?`
  )
    .bind(params.webhookToken)
    .first<GitTriggerRow>();

  if (!trigger) {
    return { httpStatus: 404, body: { error: 'Git webhook trigger not found' } };
  }

  const normalizedDeliveryId = params.deliveryId?.trim() || null;

  // Verify HMAC-SHA256 signature BEFORE parsing payload or claiming delivery_id
  const secret = await decryptSecretWithEnv(
    trigger.encrypted_webhook_secret,
    trigger.webhook_secret_iv,
    env
  );

  const signatureValid = Boolean(
    params.signatureHeader && (await verifyHmacSha256Hex(secret, params.rawBody, params.signatureHeader))
  );

  if (!signatureValid) {
    await recordGitDelivery(env, {
      organizationId: trigger.organization_id,
      triggerId: trigger.id,
      deliveryId: null,
      eventType,
      status: 'rejected',
      errorMessage: 'Invalid or missing X-Hub-Signature-256 header',
      httpStatus: 401,
      outcomeBody: { error: 'Invalid webhook signature' },
    });
    return { httpStatus: 401, body: { error: 'Invalid webhook signature' } };
  }

  let claimedRowId: string | undefined;
  if (normalizedDeliveryId) {
    const claim = await claimWebhookDelivery(env, trigger, normalizedDeliveryId, eventType);
    if (!claim.claimed) {
      return { httpStatus: claim.httpStatus, body: claim.body };
    }
    claimedRowId = claim.rowId;
  }

  let payload: Record<string, unknown> = {};
  try {
    payload = JSON.parse(params.rawBody || '{}');
  } catch {
    const body = { error: 'Malformed JSON payload' };
    await recordGitDelivery(env, {
      claimedRowId,
      organizationId: trigger.organization_id,
      triggerId: trigger.id,
      deliveryId: normalizedDeliveryId,
      eventType,
      status: 'failed',
      errorMessage: 'Malformed JSON webhook payload',
      httpStatus: 400,
      outcomeBody: body,
    });
    return { httpStatus: 400, body };
  }

  if (eventType === 'ping') {
    const body = { ok: true, status: 'ignored', event: 'ping' };
    await recordGitDelivery(env, {
      claimedRowId,
      organizationId: trigger.organization_id,
      triggerId: trigger.id,
      deliveryId: normalizedDeliveryId,
      eventType: 'ping',
      status: 'ignored',
      commitMessage: typeof payload.zen === 'string' ? payload.zen : 'GitHub ping acknowledged',
      httpStatus: 200,
      outcomeBody: body,
    });
    return { httpStatus: 200, body };
  }

  if (eventType !== 'push') {
    const body = { ok: true, status: 'ignored', reason: `Unsupported event type "${eventType}"` };
    await recordGitDelivery(env, {
      claimedRowId,
      organizationId: trigger.organization_id,
      triggerId: trigger.id,
      deliveryId: normalizedDeliveryId,
      eventType,
      status: 'ignored',
      errorMessage: `Ignored non-push event "${eventType}"`,
      httpStatus: 200,
      outcomeBody: body,
    });
    return { httpStatus: 200, body };
  }

  const repoObj =
    payload.repository && typeof payload.repository === 'object'
      ? (payload.repository as Record<string, unknown>)
      : null;
  const payloadRepoFullName = typeof repoObj?.full_name === 'string' ? repoObj.full_name.trim() : '';

  if (
    !payloadRepoFullName ||
    payloadRepoFullName.toLowerCase() !== trigger.repo_full_name.trim().toLowerCase()
  ) {
    const body = { error: 'Webhook repository mismatch or missing repository.full_name' };
    await recordGitDelivery(env, {
      claimedRowId,
      organizationId: trigger.organization_id,
      triggerId: trigger.id,
      deliveryId: normalizedDeliveryId,
      eventType,
      status: 'rejected',
      errorMessage: `Repository mismatch: expected "${trigger.repo_full_name}", got "${payloadRepoFullName || 'none'}"`,
      httpStatus: 403,
      outcomeBody: body,
    });
    return { httpStatus: 403, body };
  }

  if (trigger.enabled !== 1) {
    const body = { ok: true, status: 'ignored', reason: 'Trigger disabled' };
    await recordGitDelivery(env, {
      claimedRowId,
      organizationId: trigger.organization_id,
      triggerId: trigger.id,
      deliveryId: normalizedDeliveryId,
      eventType,
      status: 'ignored',
      errorMessage: 'Git trigger is paused',
      httpStatus: 200,
      outcomeBody: body,
    });
    return { httpStatus: 200, body };
  }

  const ref = typeof payload.ref === 'string' ? payload.ref.trim() : '';
  if (!ref.startsWith('refs/heads/') || ref.length <= 'refs/heads/'.length) {
    const body = { ok: true, status: 'ignored', reason: 'Webhook ref is not a branch head (refs/heads/*)' };
    await recordGitDelivery(env, {
      claimedRowId,
      organizationId: trigger.organization_id,
      triggerId: trigger.id,
      deliveryId: normalizedDeliveryId,
      eventType,
      status: 'ignored',
      errorMessage: `Ignored non-branch ref "${ref || 'missing'}"`,
      httpStatus: 200,
      outcomeBody: body,
    });
    return { httpStatus: 200, body };
  }

  const branch = ref.slice('refs/heads/'.length);
  const commitSha = typeof payload.after === 'string' ? payload.after : null;
  if (payload.deleted === true || (commitSha && /^0{40}$/.test(commitSha))) {
    const body = { ok: true, status: 'ignored', reason: 'Branch deletion event ignored', branch };
    await recordGitDelivery(env, {
      claimedRowId,
      organizationId: trigger.organization_id,
      triggerId: trigger.id,
      deliveryId: normalizedDeliveryId,
      eventType,
      branch,
      commitSha,
      status: 'ignored',
      errorMessage: 'Ignored branch deletion push event',
      httpStatus: 200,
      outcomeBody: body,
    });
    return { httpStatus: 200, body };
  }

  const headCommit = (payload.head_commit && typeof payload.head_commit === 'object'
    ? payload.head_commit
    : {}) as Record<string, unknown>;
  const commitMessage = typeof headCommit.message === 'string' ? headCommit.message.slice(0, 200) : null;
  const pusherObj = (payload.pusher && typeof payload.pusher === 'object'
    ? payload.pusher
    : {}) as Record<string, unknown>;
  const pusher = typeof pusherObj.name === 'string' ? pusherObj.name : null;

  if (!matchesBranchPattern(branch, trigger.branch_pattern)) {
    const body = { ok: true, status: 'ignored', branch, pattern: trigger.branch_pattern };
    await recordGitDelivery(env, {
      claimedRowId,
      organizationId: trigger.organization_id,
      triggerId: trigger.id,
      deliveryId: normalizedDeliveryId,
      eventType,
      branch,
      commitSha,
      commitMessage,
      pusher,
      status: 'ignored',
      errorMessage: `Branch "${branch}" did not match "${trigger.branch_pattern}"`,
      httpStatus: 200,
      outcomeBody: body,
    });
    return { httpStatus: 200, body };
  }

  return executeGitTriggerDeployment(env, trigger, {
    claimedRowId,
    deliveryId: normalizedDeliveryId,
    eventType,
    branch,
    commitSha,
    commitMessage,
    pusher,
  });
}

export async function executeGitTriggerDeployment(
  env: WorkerEnv,
  trigger: GitTriggerRow,
  meta: {
    claimedRowId?: string;
    deliveryId?: string | null;
    eventType: string;
    branch: string;
    commitSha?: string | null;
    commitMessage?: string | null;
    pusher?: string | null;
    overrideUserId?: string;
    syncSource?: boolean;
  }
): Promise<{ httpStatus: number; body: Record<string, unknown> }> {
  let targetAccountIds: string[] = [];
  try {
    targetAccountIds = JSON.parse(trigger.target_account_ids_json || '[]');
  } catch {
    targetAccountIds = [];
  }

  if (targetAccountIds.length === 0) {
    const body = { error: 'No target Cloudflare accounts configured on trigger' };
    await recordGitDelivery(env, {
      claimedRowId: meta.claimedRowId,
      organizationId: trigger.organization_id,
      triggerId: trigger.id,
      deliveryId: meta.deliveryId,
      eventType: meta.eventType,
      branch: meta.branch,
      commitSha: meta.commitSha,
      commitMessage: meta.commitMessage,
      pusher: meta.pusher,
      status: 'failed',
      errorMessage: 'No target Cloudflare accounts configured on trigger',
      httpStatus: 400,
      outcomeBody: body,
    });
    return { httpStatus: 400, body };
  }

  const project = await env.DB.prepare(
    `SELECT id, name, slug, main_module FROM worker_projects WHERE id = ? AND organization_id = ?`
  )
    .bind(trigger.project_id, trigger.organization_id)
    .first<{ id: string; name: string; slug: string; main_module: string }>();

  if (!project) {
    const body = { error: 'Linked worker project no longer exists' };
    await recordGitDelivery(env, {
      claimedRowId: meta.claimedRowId,
      organizationId: trigger.organization_id,
      triggerId: trigger.id,
      deliveryId: meta.deliveryId,
      eventType: meta.eventType,
      branch: meta.branch,
      commitSha: meta.commitSha,
      commitMessage: meta.commitMessage,
      pusher: meta.pusher,
      status: 'failed',
      errorMessage: body.error,
      httpStatus: 404,
      outcomeBody: body,
    });
    return { httpStatus: 404, body };
  }

  const targetScriptName = trigger.script_name_override || project.slug;
  try {
    await assertGitTriggerIsolation(env, {
      organizationId: trigger.organization_id,
      environmentName: trigger.environment_name,
      targetAccountIds,
      scriptName: targetScriptName,
    });
  } catch (err) {
    const msg = redactSecrets(err instanceof Error ? err.message : 'Git trigger violates preview isolation');
    const body = { error: msg };
    await recordGitDelivery(env, {
      claimedRowId: meta.claimedRowId,
      organizationId: trigger.organization_id,
      triggerId: trigger.id,
      deliveryId: meta.deliveryId,
      eventType: meta.eventType,
      branch: meta.branch,
      commitSha: meta.commitSha,
      commitMessage: meta.commitMessage,
      pusher: meta.pusher,
      status: 'failed',
      errorMessage: msg,
      httpStatus: 409,
      outcomeBody: body,
    });
    return { httpStatus: 409, body };
  }
  const actorUserId = meta.overrideUserId || (await resolveTriggerActorUserId(env, trigger));
  const shortSha = meta.commitSha ? meta.commitSha.slice(0, 7) : 'manual';
  const shouldSyncSource =
    meta.syncSource === true ||
    meta.eventType === 'push' ||
    Boolean(meta.commitSha && meta.commitSha !== 'manual-dispatch');

  let syncedFilesCount: number | null = null;

  if (shouldSyncSource) {
    if (resolveDeploymentDispatchMode(env) === 'misconfigured') {
      const msg =
        'Git preflight check failed: DEPLOY_QUEUE is unbound and ALLOW_NON_DURABLE_QUEUE is not enabled in production.';
      await recordGitDelivery(env, {
        claimedRowId: meta.claimedRowId,
        organizationId: trigger.organization_id,
        triggerId: trigger.id,
        deliveryId: meta.deliveryId,
        eventType: meta.eventType,
        branch: meta.branch,
        commitSha: meta.commitSha,
        commitMessage: meta.commitMessage,
        pusher: meta.pusher,
        status: 'failed',
        errorMessage: msg,
        httpStatus: 400,
        outcomeBody: { error: msg },
      });
      return { httpStatus: 400, body: { error: msg } };
    }

    const acctPlaceholders = targetAccountIds.map(() => '?').join(',');
    const targetAccountRows = await env.DB.prepare(
      `SELECT id, status FROM cloudflare_accounts WHERE organization_id = ? AND id IN (${acctPlaceholders})`
    )
      .bind(trigger.organization_id, ...targetAccountIds)
      .all<{ id: string; status: string }>();

    const connectedTargets = targetAccountRows.results.filter((a) => a.status === 'connected');
    if (connectedTargets.length === 0) {
      const msg = 'Git preflight check failed: No connected target Cloudflare accounts are available for deployment.';
      await recordGitDelivery(env, {
        claimedRowId: meta.claimedRowId,
        organizationId: trigger.organization_id,
        triggerId: trigger.id,
        deliveryId: meta.deliveryId,
        eventType: meta.eventType,
        branch: meta.branch,
        commitSha: meta.commitSha,
        commitMessage: meta.commitMessage,
        pusher: meta.pusher,
        status: 'failed',
        errorMessage: msg,
        httpStatus: 400,
        outcomeBody: { error: msg },
      });
      return { httpStatus: 400, body: { error: msg } };
    }

    const syncRef = meta.commitSha && meta.commitSha !== 'manual-dispatch' ? meta.commitSha : meta.branch;
    try {
      let githubToken: string | null = null;
      if (trigger.encrypted_github_token && trigger.github_token_iv) {
        githubToken = await decryptSecretWithEnv(trigger.encrypted_github_token, trigger.github_token_iv, env);
      }

      const syncRes = await syncProjectFilesFromGithub(env, {
        organizationId: trigger.organization_id,
        projectId: trigger.project_id,
        mainModule: project.main_module,
        repoFullName: trigger.repo_full_name,
        ref: syncRef,
        githubToken,
        pruneDeletedGitFiles: true,
        validateAgainstMainModule: true,
        managedSource: 'git',
      });
      syncedFilesCount = syncRes.syncedCount;
    } catch (err) {
      const msg = redactSecrets(err instanceof Error ? err.message : 'Git commit synchronization failed');
      const status =
        err instanceof ArchiveLimitExceededError || err instanceof ZipValidationError
          ? err.status
          : err instanceof GitSyncError
            ? err.httpStatus
            : 400;
      const now = new Date().toISOString();

      await env.DB.prepare(
        `UPDATE project_git_triggers SET
          last_sync_status = 'failed',
          last_sync_error = ?,
          updated_at = ?
         WHERE id = ?`
      )
        .bind(msg, now, trigger.id)
        .run();

      const body = { error: msg, syncFailed: true };
      await recordGitDelivery(env, {
        claimedRowId: meta.claimedRowId,
        organizationId: trigger.organization_id,
        triggerId: trigger.id,
        deliveryId: meta.deliveryId,
        eventType: meta.eventType,
        branch: meta.branch,
        commitSha: meta.commitSha,
        commitMessage: meta.commitMessage,
        pusher: meta.pusher,
        status: 'failed',
        errorMessage: msg,
        httpStatus: status,
        outcomeBody: body,
      });

      await dispatchAlertEvent(env, {
        organizationId: trigger.organization_id,
        eventType: 'git.sync_failed',
        severity: 'critical',
        title: `Git Source Sync Failed: ${project.name}`,
        summary: `Failed to sync ${trigger.repo_full_name} (${meta.branch}@${shortSha}); deployment aborted cleanly without altering live project files.`,
        details: {
          project: project.name,
          repo: trigger.repo_full_name,
          branch: meta.branch,
          commitSha: meta.commitSha ?? null,
          error: msg,
        },
      });

      return { httpStatus: status, body };
    }
  }

  const batchIdempotencyKey =
    meta.deliveryId && meta.eventType === 'push'
      ? `gh-${trigger.id.slice(0, 8)}-${meta.deliveryId.replace(/[^a-zA-Z0-9._:-]/g, '_').slice(0, 80)}`
      : undefined;

  try {
    if (shouldSyncSource) {
      const scriptOverrides = Object.fromEntries(targetAccountIds.map((id) => [id, targetScriptName]));
      const preflight = await runDeploymentPreflight(env, {
        organizationId: trigger.organization_id,
        projectId: trigger.project_id,
        environmentName: trigger.environment_name,
        accountIds: targetAccountIds,
        scriptOverrides,
      });
      if (!preflight.ready) {
        const failedChecks = preflight.checks.filter((c) => c.status === 'fail').map((c) => c.detail);
        const blockedTargets = preflight.targets.filter((t) => !t.ready && t.issue).map((t) => t.issue);
        const detail = [...failedChecks, ...blockedTargets].join(' ') || 'Deployment preflight failed';
        throw new GitSyncError(`Git preflight check failed: ${detail}`, 400);
      }
    }

    const batch = await createDeploymentBatch(env, {
      organizationId: trigger.organization_id,
      userId: actorUserId,
      projectId: trigger.project_id,
      environmentName: trigger.environment_name,
      mode: trigger.deploy_mode,
      batchIdempotencyKey,
      commitMessage: `[Git ${meta.branch}@${shortSha}] ${meta.commitMessage || trigger.repo_full_name}`,
      targets: targetAccountIds.map((accountId) => ({
        cloudflareAccountId: accountId,
        targetScriptName,
      })),
    });

    const now = new Date().toISOString();
    await env.DB.prepare(
      `UPDATE project_git_triggers SET
        last_triggered_at = ?,
        last_commit_sha = ?,
        last_batch_id = ?,
        last_sync_status = CASE WHEN ? = 1 THEN 'synced' ELSE last_sync_status END,
        last_sync_error = CASE WHEN ? = 1 THEN NULL ELSE last_sync_error END,
        last_synced_at = CASE WHEN ? = 1 THEN ? ELSE last_synced_at END,
        updated_at = ?
       WHERE id = ?`
    )
      .bind(
        now,
        meta.commitSha ?? null,
        batch.batchId,
        shouldSyncSource ? 1 : 0,
        shouldSyncSource ? 1 : 0,
        shouldSyncSource ? 1 : 0,
        now,
        now,
        trigger.id
      )
      .run();

    const body = {
      ok: true,
      status: 'triggered',
      batchId: batch.batchId,
      deploymentIds: batch.deploymentIds,
      revisionId: batch.revisionId,
      syncedFilesCount,
    };

    await recordGitDelivery(env, {
      claimedRowId: meta.claimedRowId,
      organizationId: trigger.organization_id,
      triggerId: trigger.id,
      deliveryId: meta.deliveryId,
      eventType: meta.eventType,
      branch: meta.branch,
      commitSha: meta.commitSha,
      commitMessage: meta.commitMessage,
      pusher: meta.pusher,
      status: 'triggered',
      batchId: batch.batchId,
      syncedFilesCount,
      revisionId: batch.revisionId,
      httpStatus: 202,
      outcomeBody: body,
    });

    await dispatchAlertEvent(env, {
      organizationId: trigger.organization_id,
      eventType: 'git.deploy_triggered',
      severity: 'info',
      title: `Git Auto-Deploy: ${project.name}`,
      summary: `Push to ${trigger.repo_full_name} (${meta.branch}@${shortSha}) launched ${batch.deploymentIds.length} deployment job(s).`,
      details: {
        project: project.name,
        repo: trigger.repo_full_name,
        branch: meta.branch,
        batchId: batch.batchId,
        syncedFilesCount,
        revisionId: batch.revisionId,
      },
    });

    return { httpStatus: 202, body };
  } catch (err) {
    const msg = redactSecrets(err instanceof Error ? err.message : 'Git auto-deploy failed');
    const body = { error: msg };
    const now = new Date().toISOString();
    if (shouldSyncSource) {
      await env.DB.prepare(
        `UPDATE project_git_triggers SET last_sync_status = 'failed', last_sync_error = ?, updated_at = ? WHERE id = ?`
      )
        .bind(msg, now, trigger.id)
        .run();
    }
    await recordGitDelivery(env, {
      claimedRowId: meta.claimedRowId,
      organizationId: trigger.organization_id,
      triggerId: trigger.id,
      deliveryId: meta.deliveryId,
      eventType: meta.eventType,
      branch: meta.branch,
      commitSha: meta.commitSha,
      commitMessage: meta.commitMessage,
      pusher: meta.pusher,
      status: 'failed',
      syncedFilesCount,
      errorMessage: msg,
      httpStatus: 400,
      outcomeBody: body,
    });
    return { httpStatus: 400, body };
  }
}

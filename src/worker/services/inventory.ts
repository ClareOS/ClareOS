import { CloudflareApiClient } from '../cloudflare-api';
import { generateUuid, redactSecrets } from '../crypto';
import type { WorkerEnv } from '../types';
import { dispatchAlertEvent } from './alerts';
import { resolveAccountToken, type CloudflareAccountRow } from './credentials';

export interface SyncAccountResult {
  accountId: string;
  cfAccountId: string;
  accountName: string;
  success: boolean;
  scriptsCount: number;
  added: number;
  updated: number;
  deletedRemote: number;
  externalChanges: number;
  partialError?: string;
  error?: string;
}

/**
 * Synchronizes Worker inventory from Cloudflare for a single account.
 * Never overwrites locally managed worker_projects.
 * Detects remote deletions and external modifications via etag/modified_on comparison.
 * Preserves existing worker detail metadata on partial detail fetch errors (F-23).
 */
export async function syncAccountInventory(
  env: WorkerEnv,
  account: CloudflareAccountRow
): Promise<SyncAccountResult> {
  const now = new Date().toISOString();
  const cf = new CloudflareApiClient({ fetchFn: env.fetchImpl });

  await env.DB.prepare(
    `UPDATE cloudflare_accounts
     SET sync_status = 'syncing', sync_error = NULL, sync_partial_error = NULL, last_attempted_sync_at = ?, updated_at = ?
     WHERE id = ?`
  )
    .bind(now, now, account.id)
    .run();

  try {
    const token = await resolveAccountToken(env, account);
    let subdomainAvailable = true;
    const [scripts, accountSubdomain] = await Promise.all([
      cf.listWorkerScripts(token, account.cf_account_id),
      cf.getAccountWorkersSubdomain(token, account.cf_account_id).catch(() => {
        subdomainAvailable = false;
        return null;
      }),
    ]);

    const existingRows = await env.DB.prepare(
      `SELECT id, script_name, etag, modified_on_cf, managed_project_id, is_deleted_remote
       FROM account_worker_inventory
       WHERE cloudflare_account_id = ? AND organization_id = ?`
    )
      .bind(account.id, account.organization_id)
      .all<{
        id: string;
        script_name: string;
        etag: string | null;
        modified_on_cf: string | null;
        managed_project_id: string | null;
        is_deleted_remote: number;
      }>();

    const existingMap = new Map(existingRows.results.map((r) => [r.script_name, r]));
    const remoteScriptNames = new Set(scripts.map((s) => s.id));

    let added = 0;
    let updated = 0;
    let deletedRemote = 0;
    let externalChanges = 0;
    const partialErrors: string[] = [];

    // Fetch metadata/settings/versions per script with bounded concurrency (max 4)
    const batchSize = 4;
    for (let i = 0; i < scripts.length; i += batchSize) {
      const slice = scripts.slice(i, i + batchSize);
      await Promise.all(
        slice.map(async (script) => {
          let settingsOk = true;
          let versionsOk = true;
          let deploymentsOk = true;
          let subdomainOk = true;

          const [settings, versions, deployments, scriptSubdomain] = await Promise.all([
            cf.getWorkerSettings(token, account.cf_account_id, script.id).catch((err) => {
              settingsOk = false;
              partialErrors.push(`${script.id} settings: ${redactSecrets(err instanceof Error ? err.message : 'failed')}`);
              return null;
            }),
            cf.getWorkerVersions(token, account.cf_account_id, script.id).catch((err) => {
              versionsOk = false;
              partialErrors.push(`${script.id} versions: ${redactSecrets(err instanceof Error ? err.message : 'failed')}`);
              return [];
            }),
            cf.getWorkerDeployments(token, account.cf_account_id, script.id).catch((err) => {
              deploymentsOk = false;
              partialErrors.push(`${script.id} deployments: ${redactSecrets(err instanceof Error ? err.message : 'failed')}`);
              return [];
            }),
            cf.getScriptSubdomain(token, account.cf_account_id, script.id).catch((err) => {
              subdomainOk = false;
              partialErrors.push(`${script.id} subdomain: ${redactSecrets(err instanceof Error ? err.message : 'failed')}`);
              return { enabled: false };
            }),
          ]);

          const canUpdateSubdomain = subdomainAvailable && subdomainOk;
          const workersDevEnabled = canUpdateSubdomain ? Boolean(accountSubdomain && scriptSubdomain.enabled) : false;
          const workersDevUrl =
            canUpdateSubdomain && workersDevEnabled
              ? `https://${script.id}.${accountSubdomain}.workers.dev`
              : null;

          const latestVersionId = versionsOk ? (versions[0]?.id ?? null) : null;
          const latestDeploymentId = deploymentsOk ? (deployments[0]?.id ?? null) : null;
          const compatDate =
            (settings?.compatibility_date as string | undefined) || script.compatibility_date || null;
          const hasCompatFlags = Boolean(settings?.compatibility_flags || script.compatibility_flags);
          const compatFlags =
            (settings?.compatibility_flags as string[] | undefined) || script.compatibility_flags || [];
          const hasBindings = settings !== null && Array.isArray(settings?.bindings);
          const bindingsSummary = hasBindings
            ? (settings!.bindings as Array<Record<string, unknown>>).map((b) => ({
                name: b.name,
                type: b.type,
              }))
            : [];

          const prev = existingMap.get(script.id);
          if (!prev) {
            added++;
            await env.DB.prepare(
              `INSERT INTO account_worker_inventory (
                id, organization_id, cloudflare_account_id, script_name, etag,
                compatibility_date, compatibility_flags_json, usage_model,
                latest_version_id, latest_deployment_id, bindings_summary_json, handlers_json,
                modified_on_cf, workers_dev_url, workers_dev_enabled,
                is_deleted_remote, external_change_detected, last_synced_at,
                created_at, updated_at
              ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0, 0, ?, ?, ?)`
            )
              .bind(
                generateUuid(),
                account.organization_id,
                account.id,
                script.id,
                script.etag ?? null,
                compatDate,
                JSON.stringify(compatFlags),
                script.usage_model ?? null,
                latestVersionId,
                latestDeploymentId,
                JSON.stringify(bindingsSummary),
                JSON.stringify(script.handlers ?? ['fetch']),
                script.modified_on ?? null,
                workersDevUrl,
                workersDevEnabled ? 1 : 0,
                now,
                now,
                now
              )
              .run();
          } else {
            updated++;
            const etagChanged = Boolean(prev.etag && script.etag && prev.etag !== script.etag);
            // Flag external change if managed by Worker Manager and etag changed outside a matching deployment
            let isExternalChange = false;
            if (etagChanged && prev.managed_project_id) {
              const recentDeploy = await env.DB.prepare(
                `SELECT id FROM deployments
                 WHERE cloudflare_account_id = ? AND target_script_name = ? AND status = 'Success'
                 ORDER BY completed_at DESC LIMIT 1`
              )
                .bind(account.id, script.id)
                .first<{ id: string }>();
              if (!recentDeploy) {
                isExternalChange = true;
              } else if (prev.modified_on_cf && script.modified_on && script.modified_on !== prev.modified_on_cf) {
                isExternalChange = true;
              }
            } else if (etagChanged) {
              isExternalChange = true;
            }

            if (isExternalChange) externalChanges++;

            await env.DB.prepare(
              `UPDATE account_worker_inventory SET
                etag = ?,
                compatibility_date = COALESCE(?, compatibility_date),
                compatibility_flags_json = CASE WHEN ? = 1 THEN ? ELSE compatibility_flags_json END,
                usage_model = COALESCE(?, usage_model),
                latest_version_id = COALESCE(?, latest_version_id),
                latest_deployment_id = COALESCE(?, latest_deployment_id),
                bindings_summary_json = CASE WHEN ? = 1 THEN ? ELSE bindings_summary_json END,
                handlers_json = ?,
                modified_on_cf = COALESCE(?, modified_on_cf),
                workers_dev_url = CASE WHEN ? = 1 THEN ? ELSE workers_dev_url END,
                workers_dev_enabled = CASE WHEN ? = 1 THEN ? ELSE workers_dev_enabled END,
                is_deleted_remote = 0,
                external_change_detected = CASE WHEN ? = 1 THEN 1 ELSE external_change_detected END,
                last_synced_at = ?,
                updated_at = ?
              WHERE id = ?`
            )
              .bind(
                script.etag ?? null,
                compatDate,
                hasCompatFlags ? 1 : 0,
                JSON.stringify(compatFlags),
                script.usage_model ?? null,
                latestVersionId,
                latestDeploymentId,
                settingsOk && settings !== null ? 1 : 0,
                JSON.stringify(bindingsSummary),
                JSON.stringify(script.handlers ?? ['fetch']),
                script.modified_on ?? null,
                canUpdateSubdomain ? 1 : 0,
                workersDevUrl,
                canUpdateSubdomain ? 1 : 0,
                workersDevEnabled ? 1 : 0,
                isExternalChange ? 1 : 0,
                now,
                now,
                prev.id
              )
              .run();
          }
        })
      );
    }

    // Mark scripts that no longer exist on Cloudflare as deleted remotely (do NOT delete local projects!)
    for (const prev of existingRows.results) {
      if (!remoteScriptNames.has(prev.script_name) && prev.is_deleted_remote === 0) {
        deletedRemote++;
        await env.DB.prepare(
          `UPDATE account_worker_inventory
           SET is_deleted_remote = 1, last_synced_at = ?, updated_at = ?
           WHERE id = ?`
        )
          .bind(now, now, prev.id)
          .run();
      }
    }

    const partialErrorSummary = partialErrors.length > 0 ? partialErrors.slice(0, 5).join('; ') : null;
    await env.DB.prepare(
      `UPDATE cloudflare_accounts SET
        status = 'connected',
        status_message = ?,
        sync_status = ?,
        sync_error = NULL,
        sync_partial_error = ?,
        last_synced_at = ?,
        last_successful_sync_at = ?,
        worker_count = ?,
        workers_dev_subdomain = COALESCE(?, workers_dev_subdomain),
        updated_at = ?
      WHERE id = ?`
    )
      .bind(
        partialErrorSummary ? 'Synchronized with partial metadata errors' : 'Synchronized',
        partialErrorSummary ? 'partial' : 'idle',
        partialErrorSummary,
        now,
        now,
        scripts.length,
        accountSubdomain,
        now,
        account.id
      )
      .run();

    if (externalChanges > 0 || deletedRemote > 0) {
      await dispatchAlertEvent(env, {
        organizationId: account.organization_id,
        eventType: 'worker.drift_detected',
        severity: 'warning',
        title: `Worker drift detected on ${account.account_name}`,
        summary: `${externalChanges} external change(s) and ${deletedRemote} remote deletion(s) detected during sync.`,
        details: {
          accountId: account.id,
          accountName: account.account_name,
          externalChanges,
          deletedRemote,
        },
      });
    }

    if (account.token_expires_at) {
      const expiresMs = Date.parse(account.token_expires_at);
      if (Number.isFinite(expiresMs) && expiresMs - Date.now() < 7 * 24 * 3600 * 1000 && expiresMs > Date.now()) {
        await dispatchAlertEvent(env, {
          organizationId: account.organization_id,
          eventType: 'account.token_expiring',
          severity: 'warning',
          title: `Account credentials expiring soon: ${account.account_name}`,
          summary: `Token expires at ${account.token_expires_at}. Refresh or reconnect to avoid sync interruption.`,
          details: {
            accountId: account.id,
            accountName: account.account_name,
            expiresAt: account.token_expires_at,
          },
        });
      }
    }

    return {
      accountId: account.id,
      cfAccountId: account.cf_account_id,
      accountName: account.account_name,
      success: true,
      scriptsCount: scripts.length,
      added,
      updated,
      deletedRemote,
      externalChanges,
      ...(partialErrorSummary ? { partialError: partialErrorSummary } : {}),
    };
  } catch (err) {
    const errorMsg = redactSecrets(err instanceof Error ? err.message : 'Synchronization failed');
    await env.DB.prepare(
      `UPDATE cloudflare_accounts SET
        sync_status = 'error',
        sync_error = ?,
        sync_partial_error = ?,
        status = CASE WHEN ? LIKE '%expired%' OR ? LIKE '%Unauthorized%' THEN 'error' ELSE status END,
        updated_at = ?
      WHERE id = ?`
    )
      .bind(errorMsg, errorMsg, errorMsg, errorMsg, now, account.id)
      .run();

    return {
      accountId: account.id,
      cfAccountId: account.cf_account_id,
      accountName: account.account_name,
      success: false,
      scriptsCount: account.worker_count,
      added: 0,
      updated: 0,
      deletedRemote: 0,
      externalChanges: 0,
      error: errorMsg,
    };
  }
}

export async function syncAllConnectedAccounts(env: WorkerEnv, organizationId?: string): Promise<SyncAccountResult[]> {
  const query = organizationId
    ? env.DB.prepare(`SELECT * FROM cloudflare_accounts WHERE organization_id = ? AND status = 'connected'`).bind(organizationId)
    : env.DB.prepare(`SELECT * FROM cloudflare_accounts WHERE status = 'connected'`);

  const rows = await query.all<CloudflareAccountRow>();
  const results: SyncAccountResult[] = [];

  for (const account of rows.results) {
    results.push(await syncAccountInventory(env, account));
  }

  return results;
}

import {
  encryptSecret,
  normalizeKeyVersion,
  parseCiphertextEnvelope,
  redactSecrets,
  sha256Hex,
  validateEncryptionKeyMaterial,
} from '../crypto';
import { decryptSecretWithEnv, getEncryptionKey, isProductionRuntime } from '../security';
import type { D1DatabaseLike, KVNamespaceLike, WorkerEnv } from '../types';

export interface LegacyAutoKeyInspection {
  d1TableExists: boolean;
  d1Present: boolean;
  d1CreatedAt: string | null;
  d1KeyFingerprint: string | null;
  kvPresent: boolean;
  kvKeyFingerprint: string | null;
  kvMatchesD1: boolean | null;
}

export interface SecretVerificationFailure {
  table: string;
  id: string;
  column: string;
  reason: string;
}

export interface SecretVerificationReport {
  ok: boolean;
  checkedCount: number;
  legacyV1Count: number;
  v2Count: number;
  failedRecords: SecretVerificationFailure[];
}

export interface KeyRotationReport {
  targetVersion: string;
  scanned: number;
  rotated: number;
  skipped: number;
  failed: SecretVerificationFailure[];
}

export async function inspectLegacyAutoEncryptionKey(
  db?: D1DatabaseLike,
  kv?: KVNamespaceLike
): Promise<LegacyAutoKeyInspection> {
  let d1TableExists = false;
  let d1Key: string | null = null;
  let d1CreatedAt: string | null = null;

  if (db) {
    const tbl = await db
      .prepare(`SELECT name FROM sqlite_master WHERE type = 'table' AND name = '_wm_system_secrets'`)
      .first<{ name: string }>()
      .catch(() => null);
    d1TableExists = Boolean(tbl?.name);
    if (d1TableExists) {
      const row = await db
        .prepare(`SELECT key_value, created_at FROM _wm_system_secrets WHERE key_name = ?`)
        .bind('auto_encryption_key')
        .first<{ key_value: string; created_at: string }>()
        .catch(() => null);
      if (row?.key_value) {
        d1Key = row.key_value;
        d1CreatedAt = row.created_at || null;
      }
    }
  }

  let kvKeyVal: string | null = null;
  if (kv) {
    kvKeyVal = await kv.get('system:auto_encryption_key').catch(() => null);
  }

  return {
    d1TableExists,
    d1Present: Boolean(d1Key),
    d1CreatedAt,
    d1KeyFingerprint: d1Key ? sha256Hex(d1Key).slice(0, 12) : null,
    kvPresent: Boolean(kvKeyVal),
    kvKeyFingerprint: kvKeyVal ? sha256Hex(kvKeyVal).slice(0, 12) : null,
    kvMatchesD1: d1Key && kvKeyVal ? d1Key === kvKeyVal : null,
  };
}

export async function exportLegacyD1AutoEncryptionKey(db: D1DatabaseLike): Promise<{
  found: boolean;
  keyValue: string | null;
  createdAt: string | null;
  fingerprint: string | null;
}> {
  const tbl = await db
    .prepare(`SELECT name FROM sqlite_master WHERE type = 'table' AND name = '_wm_system_secrets'`)
    .first<{ name: string }>();
  if (!tbl?.name) {
    return { found: false, keyValue: null, createdAt: null, fingerprint: null };
  }

  const row = await db
    .prepare(`SELECT key_value, created_at FROM _wm_system_secrets WHERE key_name = ?`)
    .bind('auto_encryption_key')
    .first<{ key_value: string; created_at: string }>();

  if (!row?.key_value) {
    return { found: false, keyValue: null, createdAt: null, fingerprint: null };
  }

  return {
    found: true,
    keyValue: row.key_value,
    createdAt: row.created_at || null,
    fingerprint: sha256Hex(row.key_value).slice(0, 12),
  };
}

async function listRowsSafe<T extends Record<string, unknown>>(
  db: D1DatabaseLike,
  sql: string
): Promise<T[]> {
  try {
    const res = await db.prepare(sql).all<T>();
    return res.results || [];
  } catch {
    return [];
  }
}

export async function verifyAllEncryptedSecrets(env: WorkerEnv): Promise<SecretVerificationReport> {
  // Validate primary key configuration first
  getEncryptionKey(env);

  let checkedCount = 0;
  let legacyV1Count = 0;
  let v2Count = 0;
  const failedRecords: SecretVerificationFailure[] = [];

  const checkCell = async (table: string, id: string, column: string, ciphertext: string | null, iv: string | null) => {
    if (!ciphertext || !iv) return;
    checkedCount += 1;
    try {
      const envInfo = parseCiphertextEnvelope(ciphertext);
      if (envInfo.envelopeVersion === 'v2') {
        v2Count += 1;
      } else {
        legacyV1Count += 1;
      }
      await decryptSecretWithEnv(ciphertext, iv, env);
    } catch (err) {
      failedRecords.push({
        table,
        id,
        column,
        reason: redactSecrets(err instanceof Error ? err.message : 'Decryption failed'),
      });
    }
  };

  const accounts = await listRowsSafe<{
    id: string;
    encrypted_api_token: string | null;
    api_token_iv: string | null;
    encrypted_access_token: string | null;
    access_token_iv: string | null;
    encrypted_refresh_token: string | null;
    refresh_token_iv: string | null;
  }>(
    env.DB,
    `SELECT id, encrypted_api_token, api_token_iv, encrypted_access_token, access_token_iv, encrypted_refresh_token, refresh_token_iv FROM cloudflare_accounts`
  );
  for (const row of accounts) {
    await checkCell('cloudflare_accounts', row.id, 'encrypted_api_token', row.encrypted_api_token, row.api_token_iv);
    await checkCell('cloudflare_accounts', row.id, 'encrypted_access_token', row.encrypted_access_token, row.access_token_iv);
    await checkCell('cloudflare_accounts', row.id, 'encrypted_refresh_token', row.encrypted_refresh_token, row.refresh_token_iv);
  }

  const bindings = await listRowsSafe<{
    id: string;
    encrypted_value: string | null;
    value_iv: string | null;
  }>(env.DB, `SELECT id, encrypted_value, value_iv FROM worker_bindings WHERE encrypted_value IS NOT NULL`);
  for (const row of bindings) {
    await checkCell('worker_bindings', row.id, 'encrypted_value', row.encrypted_value, row.value_iv);
  }

  const triggers = await listRowsSafe<{
    id: string;
    encrypted_webhook_secret: string | null;
    webhook_secret_iv: string | null;
  }>(env.DB, `SELECT id, encrypted_webhook_secret, webhook_secret_iv FROM project_git_triggers`);
  for (const row of triggers) {
    await checkCell('project_git_triggers', row.id, 'encrypted_webhook_secret', row.encrypted_webhook_secret, row.webhook_secret_iv);
  }

  const webhooks = await listRowsSafe<{
    id: string;
    encrypted_signing_secret: string | null;
    signing_secret_iv: string | null;
  }>(env.DB, `SELECT id, encrypted_signing_secret, signing_secret_iv FROM alert_webhooks WHERE encrypted_signing_secret IS NOT NULL`);
  for (const row of webhooks) {
    await checkCell('alert_webhooks', row.id, 'encrypted_signing_secret', row.encrypted_signing_secret, row.signing_secret_iv);
  }

  const users = await listRowsSafe<{
    id: string;
    mfa_secret_encrypted: string | null;
    mfa_secret_iv: string | null;
  }>(env.DB, `SELECT id, mfa_secret_encrypted, mfa_secret_iv FROM users WHERE mfa_secret_encrypted IS NOT NULL`);
  for (const row of users) {
    await checkCell('users', row.id, 'mfa_secret_encrypted', row.mfa_secret_encrypted, row.mfa_secret_iv);
  }

  const oauthStates = await listRowsSafe<{
    id: string;
    code_verifier_encrypted: string | null;
    code_verifier_iv: string | null;
    consumed_at: string | null;
  }>(env.DB, `SELECT id, code_verifier_encrypted, code_verifier_iv, consumed_at FROM oauth_states`);
  for (const row of oauthStates) {
    if (row.code_verifier_encrypted === '[CONSUMED]' && row.consumed_at) {
      continue;
    }
    if (!row.code_verifier_encrypted || !row.code_verifier_iv) {
      checkedCount += 1;
      failedRecords.push({
        table: 'oauth_states',
        id: row.id,
        column: !row.code_verifier_encrypted ? 'code_verifier_encrypted' : 'code_verifier_iv',
        reason: !row.code_verifier_encrypted
          ? 'Unconsumed oauth_states record is missing code_verifier_encrypted'
          : 'Unconsumed oauth_states record is missing code_verifier_iv',
      });
      continue;
    }
    await checkCell('oauth_states', row.id, 'code_verifier_encrypted', row.code_verifier_encrypted, row.code_verifier_iv);
  }

  const userOauthStates = await listRowsSafe<{
    id: string;
    code_verifier_encrypted: string | null;
    code_verifier_iv: string | null;
  }>(env.DB, `SELECT id, code_verifier_encrypted, code_verifier_iv FROM user_oauth_states`);
  for (const row of userOauthStates) {
    await checkCell('user_oauth_states', row.id, 'code_verifier_encrypted', row.code_verifier_encrypted, row.code_verifier_iv);
  }

  const proxyMappings = await listRowsSafe<{
    id: string;
    jwt_secret_encrypted: string | null;
    jwt_secret_iv: string | null;
    jwt_prev_secret_encrypted: string | null;
    jwt_prev_secret_iv: string | null;
  }>(
    env.DB,
    `SELECT id, jwt_secret_encrypted, jwt_secret_iv, jwt_prev_secret_encrypted, jwt_prev_secret_iv FROM worker_proxy_mappings WHERE jwt_secret_encrypted IS NOT NULL OR jwt_prev_secret_encrypted IS NOT NULL`
  );
  for (const row of proxyMappings) {
    await checkCell('worker_proxy_mappings', row.id, 'jwt_secret_encrypted', row.jwt_secret_encrypted, row.jwt_secret_iv);
    await checkCell('worker_proxy_mappings', row.id, 'jwt_prev_secret_encrypted', row.jwt_prev_secret_encrypted, row.jwt_prev_secret_iv);
  }

  return {
    ok: failedRecords.length === 0,
    checkedCount,
    legacyV1Count,
    v2Count,
    failedRecords,
  };
}

function needsRotation(ciphertext: string, targetVersion: string, rowKeyVersion: string | null | undefined, force: boolean): boolean {
  if (force) return true;
  try {
    const env = parseCiphertextEnvelope(ciphertext);
    if (env.envelopeVersion !== 'v2') return true;
    if (env.keyVersion !== targetVersion) return true;
    if (rowKeyVersion && rowKeyVersion !== targetVersion) return true;
    return false;
  } catch {
    return true;
  }
}

export async function rotateAllEncryptedSecrets(
  env: WorkerEnv,
  options?: { targetVersion?: string; force?: boolean }
): Promise<KeyRotationReport> {
  const primaryKey = getEncryptionKey(env);
  const targetVersion = normalizeKeyVersion(options?.targetVersion || env.ENCRYPTION_KEY_VERSION || 'v1');
  const force = Boolean(options?.force);

  let scanned = 0;
  let rotated = 0;
  let skipped = 0;
  const failed: SecretVerificationFailure[] = [];

  const reencryptCell = async (
    table: string,
    id: string,
    column: string,
    ciphertext: string | null,
    iv: string | null,
    rowKeyVersion: string | null | undefined
  ): Promise<{ ciphertext: string; iv: string } | null> => {
    if (!ciphertext || !iv) return null;
    scanned += 1;
    if (!needsRotation(ciphertext, targetVersion, rowKeyVersion, force)) {
      skipped += 1;
      return null;
    }
    try {
      const plaintext = await decryptSecretWithEnv(ciphertext, iv, env);
      const fresh = await encryptSecret(plaintext, primaryKey, targetVersion);
      return { ciphertext: fresh.ciphertext, iv: fresh.iv };
    } catch (err) {
      failed.push({
        table,
        id,
        column,
        reason: redactSecrets(err instanceof Error ? err.message : 'Rotation failed'),
      });
      return null;
    }
  };

  const now = new Date().toISOString();

  const accounts = await listRowsSafe<{
    id: string;
    encrypted_api_token: string | null;
    api_token_iv: string | null;
    encrypted_access_token: string | null;
    access_token_iv: string | null;
    encrypted_refresh_token: string | null;
    refresh_token_iv: string | null;
    key_version: string | null;
  }>(
    env.DB,
    `SELECT id, encrypted_api_token, api_token_iv, encrypted_access_token, access_token_iv, encrypted_refresh_token, refresh_token_iv, key_version FROM cloudflare_accounts`
  );
  for (const row of accounts) {
    const nextApi = await reencryptCell('cloudflare_accounts', row.id, 'encrypted_api_token', row.encrypted_api_token, row.api_token_iv, row.key_version);
    const nextAccess = await reencryptCell('cloudflare_accounts', row.id, 'encrypted_access_token', row.encrypted_access_token, row.access_token_iv, row.key_version);
    const nextRefresh = await reencryptCell('cloudflare_accounts', row.id, 'encrypted_refresh_token', row.encrypted_refresh_token, row.refresh_token_iv, row.key_version);
    if (nextApi || nextAccess || nextRefresh) {
      await env.DB.prepare(
        `UPDATE cloudflare_accounts SET
           encrypted_api_token = COALESCE(?, encrypted_api_token),
           api_token_iv = COALESCE(?, api_token_iv),
           encrypted_access_token = COALESCE(?, encrypted_access_token),
           access_token_iv = COALESCE(?, access_token_iv),
           encrypted_refresh_token = COALESCE(?, encrypted_refresh_token),
           refresh_token_iv = COALESCE(?, refresh_token_iv),
           key_version = ?,
           updated_at = ?
         WHERE id = ?`
      )
        .bind(
          nextApi?.ciphertext ?? null,
          nextApi?.iv ?? null,
          nextAccess?.ciphertext ?? null,
          nextAccess?.iv ?? null,
          nextRefresh?.ciphertext ?? null,
          nextRefresh?.iv ?? null,
          targetVersion,
          now,
          row.id
        )
        .run();
      rotated += [nextApi, nextAccess, nextRefresh].filter(Boolean).length;
    }
  }

  const bindings = await listRowsSafe<{
    id: string;
    encrypted_value: string | null;
    value_iv: string | null;
    key_version: string | null;
  }>(env.DB, `SELECT id, encrypted_value, value_iv, key_version FROM worker_bindings WHERE encrypted_value IS NOT NULL`);
  for (const row of bindings) {
    const next = await reencryptCell('worker_bindings', row.id, 'encrypted_value', row.encrypted_value, row.value_iv, row.key_version);
    if (next) {
      await env.DB.prepare(
        `UPDATE worker_bindings SET encrypted_value = ?, value_iv = ?, key_version = ?, updated_at = ? WHERE id = ?`
      )
        .bind(next.ciphertext, next.iv, targetVersion, now, row.id)
        .run();
      rotated += 1;
    }
  }

  const triggers = await listRowsSafe<{
    id: string;
    encrypted_webhook_secret: string | null;
    webhook_secret_iv: string | null;
    key_version: string | null;
  }>(env.DB, `SELECT id, encrypted_webhook_secret, webhook_secret_iv, key_version FROM project_git_triggers`);
  for (const row of triggers) {
    const next = await reencryptCell('project_git_triggers', row.id, 'encrypted_webhook_secret', row.encrypted_webhook_secret, row.webhook_secret_iv, row.key_version);
    if (next) {
      await env.DB.prepare(
        `UPDATE project_git_triggers SET encrypted_webhook_secret = ?, webhook_secret_iv = ?, key_version = ?, updated_at = ? WHERE id = ?`
      )
        .bind(next.ciphertext, next.iv, targetVersion, now, row.id)
        .run();
      rotated += 1;
    }
  }

  const webhooks = await listRowsSafe<{
    id: string;
    encrypted_signing_secret: string | null;
    signing_secret_iv: string | null;
    key_version: string | null;
  }>(env.DB, `SELECT id, encrypted_signing_secret, signing_secret_iv, key_version FROM alert_webhooks WHERE encrypted_signing_secret IS NOT NULL`);
  for (const row of webhooks) {
    const next = await reencryptCell('alert_webhooks', row.id, 'encrypted_signing_secret', row.encrypted_signing_secret, row.signing_secret_iv, row.key_version);
    if (next) {
      await env.DB.prepare(
        `UPDATE alert_webhooks SET encrypted_signing_secret = ?, signing_secret_iv = ?, key_version = ?, updated_at = ? WHERE id = ?`
      )
        .bind(next.ciphertext, next.iv, targetVersion, now, row.id)
        .run();
      rotated += 1;
    }
  }

  const users = await listRowsSafe<{
    id: string;
    mfa_secret_encrypted: string | null;
    mfa_secret_iv: string | null;
  }>(env.DB, `SELECT id, mfa_secret_encrypted, mfa_secret_iv FROM users WHERE mfa_secret_encrypted IS NOT NULL`);
  for (const row of users) {
    const next = await reencryptCell('users', row.id, 'mfa_secret_encrypted', row.mfa_secret_encrypted, row.mfa_secret_iv, null);
    if (next) {
      await env.DB.prepare(
        `UPDATE users SET mfa_secret_encrypted = ?, mfa_secret_iv = ?, updated_at = ? WHERE id = ?`
      )
        .bind(next.ciphertext, next.iv, now, row.id)
        .run();
      rotated += 1;
    }
  }

  const oauthStates = await listRowsSafe<{
    id: string;
    code_verifier_encrypted: string | null;
    code_verifier_iv: string | null;
    consumed_at: string | null;
  }>(env.DB, `SELECT id, code_verifier_encrypted, code_verifier_iv, consumed_at FROM oauth_states`);
  for (const row of oauthStates) {
    if (row.code_verifier_encrypted === '[CONSUMED]' && row.consumed_at) {
      if (row.code_verifier_iv) {
        await env.DB.prepare(`UPDATE oauth_states SET code_verifier_iv = '' WHERE id = ?`).bind(row.id).run();
      }
      continue;
    }
    if (!row.code_verifier_encrypted || !row.code_verifier_iv) {
      scanned += 1;
      failed.push({
        table: 'oauth_states',
        id: row.id,
        column: !row.code_verifier_encrypted ? 'code_verifier_encrypted' : 'code_verifier_iv',
        reason: !row.code_verifier_encrypted
          ? 'Unconsumed oauth_states record is missing code_verifier_encrypted'
          : 'Unconsumed oauth_states record is missing code_verifier_iv',
      });
      continue;
    }
    const next = await reencryptCell('oauth_states', row.id, 'code_verifier_encrypted', row.code_verifier_encrypted, row.code_verifier_iv, null);
    if (next) {
      await env.DB.prepare(
        `UPDATE oauth_states SET code_verifier_encrypted = ?, code_verifier_iv = ? WHERE id = ?`
      )
        .bind(next.ciphertext, next.iv, row.id)
        .run();
      rotated += 1;
    }
  }

  const userOauthStates = await listRowsSafe<{
    id: string;
    code_verifier_encrypted: string | null;
    code_verifier_iv: string | null;
  }>(env.DB, `SELECT id, code_verifier_encrypted, code_verifier_iv FROM user_oauth_states`);
  for (const row of userOauthStates) {
    const next = await reencryptCell('user_oauth_states', row.id, 'code_verifier_encrypted', row.code_verifier_encrypted, row.code_verifier_iv, null);
    if (next) {
      await env.DB.prepare(
        `UPDATE user_oauth_states SET code_verifier_encrypted = ?, code_verifier_iv = ? WHERE id = ?`
      )
        .bind(next.ciphertext, next.iv, row.id)
        .run();
      rotated += 1;
    }
  }

  const proxyMappings = await listRowsSafe<{
    id: string;
    jwt_secret_encrypted: string | null;
    jwt_secret_iv: string | null;
    jwt_prev_secret_encrypted: string | null;
    jwt_prev_secret_iv: string | null;
  }>(
    env.DB,
    `SELECT id, jwt_secret_encrypted, jwt_secret_iv, jwt_prev_secret_encrypted, jwt_prev_secret_iv FROM worker_proxy_mappings WHERE jwt_secret_encrypted IS NOT NULL OR jwt_prev_secret_encrypted IS NOT NULL`
  );
  for (const row of proxyMappings) {
    const nextJwt = await reencryptCell('worker_proxy_mappings', row.id, 'jwt_secret_encrypted', row.jwt_secret_encrypted, row.jwt_secret_iv, null);
    const nextPrev = await reencryptCell('worker_proxy_mappings', row.id, 'jwt_prev_secret_encrypted', row.jwt_prev_secret_encrypted, row.jwt_prev_secret_iv, null);
    if (nextJwt || nextPrev) {
      await env.DB.prepare(
        `UPDATE worker_proxy_mappings SET
           jwt_secret_encrypted = COALESCE(?, jwt_secret_encrypted),
           jwt_secret_iv = COALESCE(?, jwt_secret_iv),
           jwt_prev_secret_encrypted = COALESCE(?, jwt_prev_secret_encrypted),
           jwt_prev_secret_iv = COALESCE(?, jwt_prev_secret_iv),
           updated_at = ?
         WHERE id = ?`
      )
        .bind(nextJwt?.ciphertext ?? null, nextJwt?.iv ?? null, nextPrev?.ciphertext ?? null, nextPrev?.iv ?? null, now, row.id)
        .run();
      rotated += [nextJwt, nextPrev].filter(Boolean).length;
    }
  }

  return {
    targetVersion,
    scanned,
    rotated,
    skipped,
    failed,
  };
}

/**
 * Retires a legacy `_wm_system_secrets` / APP_KV auto-generated encryption key ONLY after
 * verifying that:
 * 1) An explicit external ENCRYPTION_KEY is configured and valid.
 * 2) 100% of encrypted records decrypt using ONLY the explicit primary ENCRYPTION_KEY
 *    (so retiring the legacy D1 key cannot orphan any credentials).
 */
export async function retireLegacyD1AutoKey(env: WorkerEnv): Promise<{
  retiredD1: boolean;
  retiredKv: boolean;
  verifiedRecords: number;
}> {
  const configured = env.ENCRYPTION_KEY;
  if (!configured) {
    throw new Error('Cannot retire legacy D1 auto-key without an explicit ENCRYPTION_KEY configured.');
  }
  const check = validateEncryptionKeyMaterial(configured, { strictProduction: isProductionRuntime(env) });
  if (!check.valid) {
    throw new Error(check.error || 'Cannot retire legacy D1 auto-key: ENCRYPTION_KEY is invalid.');
  }

  // Verify decryption strictly with primary ENCRYPTION_KEY only (no ENCRYPTION_KEY_PREVIOUS)
  const primaryOnlyEnv: WorkerEnv = {
    ...env,
    ENCRYPTION_KEY: configured,
    ENCRYPTION_KEY_PREVIOUS: undefined,
  };
  const report = await verifyAllEncryptedSecrets(primaryOnlyEnv);
  if (!report.ok) {
    throw new Error(
      `Refusing to retire legacy D1 auto-key: ${report.failedRecords.length} record(s) still fail decryption under primary ENCRYPTION_KEY alone. Run key rotation first.`
    );
  }

  let retiredD1 = false;
  const tbl = await env.DB.prepare(
    `SELECT name FROM sqlite_master WHERE type = 'table' AND name = '_wm_system_secrets'`
  )
    .first<{ name: string }>()
    .catch(() => null);
  if (tbl?.name) {
    const del = await env.DB.prepare(`DELETE FROM _wm_system_secrets WHERE key_name = ?`)
      .bind('auto_encryption_key')
      .run();
    retiredD1 = (del.meta?.changes ?? 0) > 0;
  }

  let retiredKv = false;
  if (env.APP_KV) {
    const existing = await env.APP_KV.get('system:auto_encryption_key').catch(() => null);
    if (existing) {
      await env.APP_KV.delete('system:auto_encryption_key');
      retiredKv = true;
    }
  }

  return {
    retiredD1,
    retiredKv,
    verifiedRecords: report.checkedCount,
  };
}

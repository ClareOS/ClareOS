import fs from 'node:fs';
import path from 'node:path';
import { sha256 } from '@noble/hashes/sha2.js';
import { bytesToHex, randomBytes, utf8ToBytes } from '@noble/hashes/utils.js';
import { afterEach, describe, expect, it } from 'vitest';
import {
  decryptSecret,
  encryptSecret,
  generateUuid,
  toBase64Url,
  validateEncryptionKeyMaterial,
} from '../src/worker/crypto';
import {
  decryptSecretWithEnv,
  ensureAutoEncryptionKey,
  getEncryptionKey,
} from '../src/worker/security';
import {
  exportLegacyD1AutoEncryptionKey,
  inspectLegacyAutoEncryptionKey,
  retireLegacyD1AutoKey,
  rotateAllEncryptedSecrets,
  verifyAllEncryptedSecrets,
} from '../src/worker/services/encryption-rotation';
import { createTestEnv } from './test-harness';

async function createLegacyV1Ciphertext(plaintext: string, masterKey: string): Promise<{ ciphertext: string; iv: string }> {
  const keyBytes = sha256(utf8ToBytes(masterKey));
  const key = await crypto.subtle.importKey('raw', keyBytes, { name: 'AES-GCM', length: 256 }, false, ['encrypt']);
  const iv = randomBytes(12);
  const enc = await crypto.subtle.encrypt(
    { name: 'AES-GCM', iv: Uint8Array.from(iv) },
    key,
    utf8ToBytes(plaintext)
  );
  return {
    ciphertext: toBase64Url(new Uint8Array(enc)),
    iv: toBase64Url(iv),
  };
}

describe('F-01 Encryption Key Management & Rotation Adversarial Suite', () => {
  const cleanups: Array<() => void> = [];

  afterEach(() => {
    while (cleanups.length > 0) {
      cleanups.pop()?.();
    }
    globalThis.__wmFallbackEncKey = undefined;
    globalThis.__wmFallbackEncKeyStore = undefined;
    globalThis.__wmFallbackEncKeyDb = undefined;
    globalThis.__wmAutoEncKeyLoaded = false;
  });

  it('rejects missing production ENCRYPTION_KEY and enforces ALLOW_AUTO_ENCRYPTION_KEY=false in wrangler.toml', async () => {
    const ctx = createTestEnv();
    cleanups.push(ctx.cleanup);

    const wranglerToml = fs.readFileSync(path.resolve(process.cwd(), 'wrangler.toml'), 'utf8');
    expect(wranglerToml).toMatch(/ALLOW_AUTO_ENCRYPTION_KEY\s*=\s*"false"/);

    const prodNoKey = {
      ...ctx.env,
      ENCRYPTION_KEY: undefined,
      ENVIRONMENT: 'production',
      ALLOW_AUTO_ENCRYPTION_KEY: 'true',
      APP_URL: 'https://clareos.example.com',
    };

    await expect(ensureAutoEncryptionKey(prodNoKey)).rejects.toThrow(/must be configured in production/i);
    expect(() => getEncryptionKey(prodNoKey)).toThrow(/must be configured in production/i);

    const apiRes = await ctx.app.fetch(
      new Request('https://clareos.example.com/api/health'),
      prodNoKey
    );
    expect(apiRes.status).toBe(503);
  });

  it('rejects invalid key lengths, weak placeholders, and non-256-bit passphrases in production without exposing key value', async () => {
    const ctx = createTestEnv();
    cleanups.push(ctx.cleanup);

    const badProdKeys = [
      'short-key',
      '1234567890123456',
      '0'.repeat(64),
      'a'.repeat(64),
      'changeme-not-a-real-production-encryption-key-material',
      'plain-ascii-passphrase-with-punctuation-32chars!!',
      'not-base64!@#$%^&*()_+=not-base64-at-all-32bytes',
      'MDEyMzQ1Njc4OWFiY2RlZg==', // 16 bytes only (128-bit, not 256-bit)
      'dGVzdC1lbmNyeXB0aW9uLW1hc3Rlci1rZXkK ', // trailing space
    ];

    for (const badKey of badProdKeys) {
      const check = validateEncryptionKeyMaterial(badKey, { strictProduction: true });
      expect(check.valid).toBe(false);
      expect(check.error || '').not.toContain(badKey);

      const env = { ...ctx.env, ENVIRONMENT: 'production', ENCRYPTION_KEY: badKey };
      await expect(ensureAutoEncryptionKey(env)).rejects.toThrow();
      expect(() => getEncryptionKey(env)).toThrow();
    }

    // Valid 64-char hex and 32-byte base64 keys succeed
    const validHex = bytesToHex(randomBytes(32));
    const validB64 = Buffer.from(randomBytes(32)).toString('base64');
    expect(validateEncryptionKeyMaterial(validHex, { strictProduction: true }).valid).toBe(true);
    expect(validateEncryptionKeyMaterial(validB64, { strictProduction: true }).valid).toBe(true);
  });

  it('exports legacy D1 auto-key, verifies decryptability, rotates all secret tables to new 256-bit key, and safely retires D1 key', async () => {
    const ctx = createTestEnv();
    cleanups.push(ctx.cleanup);

    // Simulate legacy installation that created an auto_encryption_key in D1 _wm_system_secrets
    const legacyD1Key = bytesToHex(randomBytes(32));
    const now = new Date().toISOString();
    await ctx.db
      .prepare(
        `CREATE TABLE IF NOT EXISTS _wm_system_secrets (
          key_name TEXT PRIMARY KEY,
          key_value TEXT NOT NULL,
          created_at TEXT NOT NULL
        )`
      )
      .run();
    await ctx.db
      .prepare(`INSERT INTO _wm_system_secrets (key_name, key_value, created_at) VALUES (?, ?, ?)`)
      .bind('auto_encryption_key', legacyD1Key, now)
      .run();

    // Seed encrypted secrets across tables using pre-remediation legacy v1 ciphertexts
    const orgId = generateUuid();
    const userId = generateUuid();
    const acctId = generateUuid();
    const projId = generateUuid();
    const bindingId = generateUuid();
    const triggerId = generateUuid();
    const webhookId = generateUuid();
    const proxyId = generateUuid();

    const encMfa = await createLegacyV1Ciphertext('JBSWY3DPEHPK3PXP', legacyD1Key);
    await ctx.db
      .prepare(
        `INSERT INTO users (id, email, full_name, password_hash, mfa_enabled, mfa_secret_encrypted, mfa_secret_iv, created_at, updated_at)
         VALUES (?, 'legacy@example.com', 'Legacy Admin', 'hash', 1, ?, ?, ?, ?)`
      )
      .bind(userId, encMfa.ciphertext, encMfa.iv, now, now)
      .run();

    await ctx.db
      .prepare(`INSERT INTO organizations (id, name, slug, owner_user_id, created_at, updated_at) VALUES (?, 'Legacy Org', 'legacy-org', ?, ?, ?)`)
      .bind(orgId, userId, now, now)
      .run();

    const encApiTok = await createLegacyV1Ciphertext('cfat_legacy_api_token_secret_987', legacyD1Key);
    await ctx.db
      .prepare(
        `INSERT INTO cloudflare_accounts (id, organization_id, account_name, cf_account_id, auth_type, encrypted_api_token, api_token_iv, key_version, status, created_at, updated_at)
         VALUES (?, ?, 'Legacy CF', ?, 'api_token', ?, ?, 'v1', 'connected', ?, ?)`
      )
      .bind(acctId, orgId, 'a'.repeat(32), encApiTok.ciphertext, encApiTok.iv, now, now)
      .run();

    const encBinding = await createLegacyV1Ciphertext('binding_super_secret_val', legacyD1Key);
    await ctx.db
      .prepare(`INSERT INTO worker_projects (id, organization_id, name, slug, created_at, updated_at) VALUES (?, ?, 'P1', 'p1', ?, ?)`)
      .bind(projId, orgId, now, now)
      .run();
    await ctx.db
      .prepare(
        `INSERT INTO worker_bindings (id, organization_id, project_id, environment_name, binding_type, binding_name, encrypted_value, value_iv, key_version, created_at, updated_at)
         VALUES (?, ?, ?, 'production', 'secret_text', 'API_SECRET', ?, ?, 'v1', ?, ?)`
      )
      .bind(bindingId, orgId, projId, encBinding.ciphertext, encBinding.iv, now, now)
      .run();

    const encHook = await createLegacyV1Ciphertext('whsec_legacy_git_secret', legacyD1Key);
    await ctx.db
      .prepare(
        `INSERT INTO project_git_triggers (id, project_id, organization_id, provider, repo_full_name, branch_pattern, webhook_token, encrypted_webhook_secret, webhook_secret_iv, key_version, enabled, created_at, updated_at)
         VALUES (?, ?, ?, 'github', 'org/repo', 'main', 'tok1', ?, ?, 'v1', 1, ?, ?)`
      )
      .bind(triggerId, projId, orgId, encHook.ciphertext, encHook.iv, now, now)
      .run();

    const encAlert = await createLegacyV1Ciphertext('alert_hmac_legacy_key', legacyD1Key);
    await ctx.db
      .prepare(
        `INSERT INTO alert_webhooks (id, organization_id, name, provider, target_url, encrypted_signing_secret, signing_secret_iv, key_version, events_json, enabled, created_at, updated_at)
         VALUES (?, ?, 'Alert 1', 'webhook', 'https://hooks.example.com/notify', ?, ?, 'v1', '["deployment.failed"]', 1, ?, ?)`
      )
      .bind(webhookId, orgId, encAlert.ciphertext, encAlert.iv, now, now)
      .run();

    const encProxyJwt = await createLegacyV1Ciphertext('proxy_jwt_legacy_hmac_secret', legacyD1Key);
    await ctx.db
      .prepare(
        `INSERT INTO worker_proxy_mappings (id, organization_id, primary_cloudflare_account_id, primary_zone_id, primary_zone_name, proxy_worker_script_name, public_hostname, route_pattern, secondary_cloudflare_account_id, secondary_worker_script_name, upstream_worker_url, jwt_secret_encrypted, jwt_secret_iv, status, created_at, updated_at)
         VALUES (?, ?, ?, 'z1', 'example.com', 'clareos-proxy', 'api.example.com', 'api.example.com/*', ?, 'up', 'https://up.sub.workers.dev', ?, ?, 'active', ?, ?)`
      )
      .bind(proxyId, orgId, acctId, acctId, encProxyJwt.ciphertext, encProxyJwt.iv, now, now)
      .run();

    // Step 1: Inspect & export legacy D1 key before cutover
    const inspection = await inspectLegacyAutoEncryptionKey(ctx.db, ctx.kv);
    expect(inspection.d1Present).toBe(true);
    const exported = await exportLegacyD1AutoEncryptionKey(ctx.db);
    expect(exported.found).toBe(true);
    expect(exported.keyValue).toBe(legacyD1Key);

    // Step 2: Provision new production 256-bit key + put exported key in ENCRYPTION_KEY_PREVIOUS
    const newProdKey = Buffer.from(randomBytes(32)).toString('base64');
    const migrationEnv = {
      ...ctx.env,
      ENVIRONMENT: 'production',
      ENCRYPTION_KEY: newProdKey,
      ENCRYPTION_KEY_VERSION: 'v2',
      ENCRYPTION_KEY_PREVIOUS: `v1:${exported.keyValue}`,
    };

    // Cannot retire legacy D1 key BEFORE rotating records onto new primary key
    await expect(retireLegacyD1AutoKey(migrationEnv)).rejects.toThrow(/Run key rotation first/i);

    const preVerify = await verifyAllEncryptedSecrets(migrationEnv);
    expect(preVerify.ok).toBe(true);
    expect(preVerify.checkedCount).toBe(6);
    expect(preVerify.legacyV1Count).toBe(6);

    // Step 3: Rotate all encrypted secrets to v2 under newProdKey
    const rotation = await rotateAllEncryptedSecrets(migrationEnv, { targetVersion: 'v2' });
    expect(rotation.failed).toHaveLength(0);
    expect(rotation.rotated).toBe(6);

    // Step 4: Verify decryption works WITHOUT ENCRYPTION_KEY_PREVIOUS
    const cutoverEnv = {
      ...migrationEnv,
      ENCRYPTION_KEY_PREVIOUS: undefined,
    };
    const postVerify = await verifyAllEncryptedSecrets(cutoverEnv);
    expect(postVerify.ok).toBe(true);
    expect(postVerify.v2Count).toBe(6);
    expect(postVerify.legacyV1Count).toBe(0);

    const acctRow = await ctx.db
      .prepare(`SELECT encrypted_api_token, api_token_iv, key_version FROM cloudflare_accounts WHERE id = ?`)
      .bind(acctId)
      .first<{ encrypted_api_token: string; api_token_iv: string; key_version: string }>();
    expect(acctRow?.key_version).toBe('v2');
    expect(acctRow?.encrypted_api_token.startsWith('v2:v2:')).toBe(true);
    expect(await decryptSecretWithEnv(acctRow!.encrypted_api_token, acctRow!.api_token_iv, cutoverEnv)).toBe(
      'cfat_legacy_api_token_secret_987'
    );

    // Step 5: Safe retirement succeeds now that zero records depend on legacy D1 key
    const retired = await retireLegacyD1AutoKey(cutoverEnv);
    expect(retired.retiredD1).toBe(true);
    expect(retired.verifiedRecords).toBe(6);
    const afterInspect = await inspectLegacyAutoEncryptionKey(ctx.db, ctx.kv);
    expect(afterInspect.d1Present).toBe(false);
  });

  it('rejects wrong encryption key, tampered ciphertext, tampered IV, and version downgrade tampering', async () => {
    const key1 = Buffer.from(randomBytes(32)).toString('base64');
    const key2 = Buffer.from(randomBytes(32)).toString('base64');

    const enc = await encryptSecret('super-sensitive-cloudflare-token', key1, 'v2');
    expect(enc.ciphertext.startsWith('v2:v2:')).toBe(true);

    // Wrong key fails AES-GCM authentication
    await expect(decryptSecret(enc.ciphertext, enc.iv, key2)).rejects.toThrow();

    // Tampered ciphertext payload fails
    const parts = enc.ciphertext.split(':');
    const tamperedPayload = parts[2].slice(0, -2) + (parts[2].endsWith('AA') ? 'BB' : 'AA');
    await expect(decryptSecret(`v2:v2:${tamperedPayload}`, enc.iv, key1)).rejects.toThrow();

    // Tampered version tag in envelope fails AAD check even with right key
    await expect(decryptSecret(`v2:v1:${parts[2]}`, enc.iv, key1)).rejects.toThrow();

    // Tampered IV fails
    const tamperedIv = enc.iv.slice(0, -2) + (enc.iv.endsWith('AA') ? 'BB' : 'AA');
    await expect(decryptSecret(enc.ciphertext, tamperedIv, key1)).rejects.toThrow();
  });

  it('Phase 1E: safely skips/normalizes consumed oauth_states rows (new and legacy non-empty IV) while rotating valid unconsumed states and rejecting invalid records', async () => {
    const ctx = createTestEnv();
    cleanups.push(ctx.cleanup);

    const now = new Date().toISOString();
    const future = new Date(Date.now() + 600_000).toISOString();
    const orgId = generateUuid();
    const userId = generateUuid();

    await ctx.db
      .prepare(`INSERT INTO users (id, email, full_name, password_hash, created_at, updated_at) VALUES (?, 'enc-oauth@example.com', 'Enc User', 'hash', ?, ?)`)
      .bind(userId, now, now)
      .run();
    await ctx.db
      .prepare(`INSERT INTO organizations (id, name, slug, owner_user_id, created_at, updated_at) VALUES (?, 'Enc Org', 'enc-org', ?, ?, ?)`)
      .bind(orgId, userId, now, now)
      .run();

    // 1. Newly consumed oauth_states row (both code_verifier_encrypted='[CONSUMED]' and code_verifier_iv='')
    await ctx.db
      .prepare(
        `INSERT INTO oauth_states (id, organization_id, user_id, state_hash, code_verifier_encrypted, code_verifier_iv, redirect_uri, scopes, expires_at, consumed_at, created_at, flow_source)
         VALUES ('os-consumed-clean', ?, ?, 'hash-clean', '[CONSUMED]', '', 'https://app.local/cb', 'account-settings.read', ?, ?, ?, 'integrations')`
      )
      .bind(orgId, userId, future, now, now)
      .run();

    // 2. Legacy pre-1E consumed row (code_verifier_encrypted='[CONSUMED]' WITH non-empty code_verifier_iv)
    await ctx.db
      .prepare(
        `INSERT INTO oauth_states (id, organization_id, user_id, state_hash, code_verifier_encrypted, code_verifier_iv, redirect_uri, scopes, expires_at, consumed_at, created_at, flow_source)
         VALUES ('os-consumed-legacy-iv', ?, ?, 'hash-legacy', '[CONSUMED]', 'legacyNonEmptyIv1234', 'https://app.local/cb', 'account-settings.read', ?, ?, ?, 'integrations')`
      )
      .bind(orgId, userId, future, now, now)
      .run();

    // 3. Valid unconsumed encrypted oauth_states row under key v1
    const oldKey = ctx.env.ENCRYPTION_KEY!;
    const encVerifier = await encryptSecret('pkce-verifier-secret-unconsumed', oldKey, 'v1');
    await ctx.db
      .prepare(
        `INSERT INTO oauth_states (id, organization_id, user_id, state_hash, code_verifier_encrypted, code_verifier_iv, redirect_uri, scopes, expires_at, consumed_at, created_at, flow_source)
         VALUES ('os-unconsumed-valid', ?, ?, 'hash-unconsumed', ?, ?, 'https://app.local/cb', 'account-settings.read', ?, NULL, ?, 'integrations')`
      )
      .bind(orgId, userId, encVerifier.ciphertext, encVerifier.iv, future, now)
      .run();

    // Verify readability passes (consumed rows skipped, unconsumed row checked & readable)
    const verifyBefore = await verifyAllEncryptedSecrets(ctx.env);
    expect(verifyBefore.ok).toBe(true);
    expect(verifyBefore.checkedCount).toBe(1);
    expect(verifyBefore.failedRecords).toHaveLength(0);

    // Rotate to new v2 key -> unconsumed row rotates cleanly, legacy consumed row skips decryption and normalizes IV to ''
    const rotatedKey = Buffer.from(randomBytes(32)).toString('base64');
    const rotationEnv = {
      ...ctx.env,
      ENCRYPTION_KEY: rotatedKey,
      ENCRYPTION_KEY_VERSION: 'v2',
      ENCRYPTION_KEY_PREVIOUS: `v1:${oldKey}`,
    };

    const rotation = await rotateAllEncryptedSecrets(rotationEnv, { targetVersion: 'v2' });
    expect(rotation.failed).toHaveLength(0);
    expect(rotation.rotated).toBe(1);

    const legacyAfterRotation = await ctx.db
      .prepare(`SELECT code_verifier_encrypted, code_verifier_iv FROM oauth_states WHERE id = 'os-consumed-legacy-iv'`)
      .first<{ code_verifier_encrypted: string; code_verifier_iv: string }>();
    expect(legacyAfterRotation?.code_verifier_encrypted).toBe('[CONSUMED]');
    expect(legacyAfterRotation?.code_verifier_iv).toBe('');

    const unconsumedAfterRotation = await ctx.db
      .prepare(`SELECT code_verifier_encrypted, code_verifier_iv FROM oauth_states WHERE id = 'os-unconsumed-valid'`)
      .first<{ code_verifier_encrypted: string; code_verifier_iv: string }>();
    expect(unconsumedAfterRotation?.code_verifier_encrypted.startsWith('v2:v2:')).toBe(true);

    const cutoverEnv = { ...rotationEnv, ENCRYPTION_KEY_PREVIOUS: undefined };
    const verifyAfter = await verifyAllEncryptedSecrets(cutoverEnv);
    expect(verifyAfter.ok).toBe(true);
    expect(verifyAfter.checkedCount).toBe(1);
    expect(
      await decryptSecretWithEnv(
        unconsumedAfterRotation!.code_verifier_encrypted,
        unconsumedAfterRotation!.code_verifier_iv,
        cutoverEnv
      )
    ).toBe('pkce-verifier-secret-unconsumed');

    // 4. Invalid / unconsumed corrupted records MUST still fail verification & rotation!
    await ctx.db
      .prepare(
        `INSERT INTO oauth_states (id, organization_id, user_id, state_hash, code_verifier_encrypted, code_verifier_iv, redirect_uri, scopes, expires_at, consumed_at, created_at, flow_source)
         VALUES ('os-unconsumed-corrupted', ?, ?, 'hash-corrupt', '[CONSUMED]', 'stillHasIv', 'https://app.local/cb', 'account-settings.read', ?, NULL, ?, 'integrations')`
      )
      .bind(orgId, userId, future, now)
      .run();

    const verifyCorrupt = await verifyAllEncryptedSecrets(cutoverEnv);
    expect(verifyCorrupt.ok).toBe(false);
    expect(verifyCorrupt.failedRecords.some((r) => r.table === 'oauth_states' && r.id === 'os-unconsumed-corrupted')).toBe(true);

    const rotateCorrupt = await rotateAllEncryptedSecrets(cutoverEnv, { targetVersion: 'v2' });
    expect(rotateCorrupt.failed.some((r) => r.table === 'oauth_states' && r.id === 'os-unconsumed-corrupted')).toBe(true);
  });

  it('Phase 1E.2: fails verification and rotation on unconsumed oauth_states rows with missing IV or missing ciphertext while preserving consumed and valid rows', async () => {
    const ctx = createTestEnv();
    cleanups.push(ctx.cleanup);

    const now = new Date().toISOString();
    const future = new Date(Date.now() + 600_000).toISOString();
    const orgId = generateUuid();
    const userId = generateUuid();

    await ctx.db
      .prepare(`INSERT INTO users (id, email, full_name, password_hash, created_at, updated_at) VALUES (?, 'enc-empty-iv@example.com', 'Enc Empty IV', 'hash', ?, ?)`)
      .bind(userId, now, now)
      .run();
    await ctx.db
      .prepare(`INSERT INTO organizations (id, name, slug, owner_user_id, created_at, updated_at) VALUES (?, 'Enc Empty Org', 'enc-empty-org', ?, ?, ?)`)
      .bind(orgId, userId, now, now)
      .run();

    // Legitimate consumed rows (empty IV and legacy non-empty IV)
    await ctx.db
      .prepare(
        `INSERT INTO oauth_states (id, organization_id, user_id, state_hash, code_verifier_encrypted, code_verifier_iv, redirect_uri, scopes, expires_at, consumed_at, created_at, flow_source)
         VALUES ('os-1e2-consumed-empty', ?, ?, 'h-1', '[CONSUMED]', '', 'https://app.local/cb', 'account-settings.read', ?, ?, ?, 'integrations')`
      )
      .bind(orgId, userId, future, now, now)
      .run();
    await ctx.db
      .prepare(
        `INSERT INTO oauth_states (id, organization_id, user_id, state_hash, code_verifier_encrypted, code_verifier_iv, redirect_uri, scopes, expires_at, consumed_at, created_at, flow_source)
         VALUES ('os-1e2-consumed-legacy', ?, ?, 'h-2', '[CONSUMED]', 'legacyIvValue1234', 'https://app.local/cb', 'account-settings.read', ?, ?, ?, 'integrations')`
      )
      .bind(orgId, userId, future, now, now)
      .run();

    // Valid unconsumed encrypted row
    const oldKey = ctx.env.ENCRYPTION_KEY!;
    const encValid = await encryptSecret('valid-pkce-verifier-1e2', oldKey, 'v1');
    await ctx.db
      .prepare(
        `INSERT INTO oauth_states (id, organization_id, user_id, state_hash, code_verifier_encrypted, code_verifier_iv, redirect_uri, scopes, expires_at, consumed_at, created_at, flow_source)
         VALUES ('os-1e2-valid', ?, ?, 'h-3', ?, ?, 'https://app.local/cb', 'account-settings.read', ?, NULL, ?, 'integrations')`
      )
      .bind(orgId, userId, encValid.ciphertext, encValid.iv, future, now)
      .run();

    // Unconsumed row with missing IV (must NOT be silently skipped)
    await ctx.db
      .prepare(
        `INSERT INTO oauth_states (id, organization_id, user_id, state_hash, code_verifier_encrypted, code_verifier_iv, redirect_uri, scopes, expires_at, consumed_at, created_at, flow_source)
         VALUES ('os-1e2-missing-iv', ?, ?, 'h-4', ?, '', 'https://app.local/cb', 'account-settings.read', ?, NULL, ?, 'integrations')`
      )
      .bind(orgId, userId, encValid.ciphertext, future, now)
      .run();

    // Unconsumed row with missing ciphertext (must NOT be silently skipped)
    await ctx.db
      .prepare(
        `INSERT INTO oauth_states (id, organization_id, user_id, state_hash, code_verifier_encrypted, code_verifier_iv, redirect_uri, scopes, expires_at, consumed_at, created_at, flow_source)
         VALUES ('os-1e2-missing-cipher', ?, ?, 'h-5', '', ?, 'https://app.local/cb', 'account-settings.read', ?, NULL, ?, 'integrations')`
      )
      .bind(orgId, userId, encValid.iv, future, now)
      .run();

    const verifyReport = await verifyAllEncryptedSecrets(ctx.env);
    expect(verifyReport.ok).toBe(false);
    expect(
      verifyReport.failedRecords.some(
        (r) => r.table === 'oauth_states' && r.id === 'os-1e2-missing-iv' && r.column === 'code_verifier_iv'
      )
    ).toBe(true);
    expect(
      verifyReport.failedRecords.some(
        (r) => r.table === 'oauth_states' && r.id === 'os-1e2-missing-cipher' && r.column === 'code_verifier_encrypted'
      )
    ).toBe(true);

    const nextKey = Buffer.from(randomBytes(32)).toString('base64');
    const rotationEnv = {
      ...ctx.env,
      ENCRYPTION_KEY: nextKey,
      ENCRYPTION_KEY_VERSION: 'v2',
      ENCRYPTION_KEY_PREVIOUS: `v1:${oldKey}`,
    };
    const rotateReport = await rotateAllEncryptedSecrets(rotationEnv, { targetVersion: 'v2' });
    expect(rotateReport.rotated).toBe(1);
    expect(
      rotateReport.failed.some(
        (r) => r.table === 'oauth_states' && r.id === 'os-1e2-missing-iv' && r.column === 'code_verifier_iv'
      )
    ).toBe(true);
    expect(
      rotateReport.failed.some(
        (r) => r.table === 'oauth_states' && r.id === 'os-1e2-missing-cipher' && r.column === 'code_verifier_encrypted'
      )
    ).toBe(true);

    // Valid row rotated & legacy consumed row normalized even alongside failing malformed rows
    const validAfter = await ctx.db
      .prepare(`SELECT code_verifier_encrypted, code_verifier_iv FROM oauth_states WHERE id = 'os-1e2-valid'`)
      .first<{ code_verifier_encrypted: string; code_verifier_iv: string }>();
    expect(validAfter?.code_verifier_encrypted.startsWith('v2:v2:')).toBe(true);
    expect(
      await decryptSecretWithEnv(validAfter!.code_verifier_encrypted, validAfter!.code_verifier_iv, {
        ...rotationEnv,
        ENCRYPTION_KEY_PREVIOUS: undefined,
      })
    ).toBe('valid-pkce-verifier-1e2');

    const legacyConsumedAfter = await ctx.db
      .prepare(`SELECT code_verifier_encrypted, code_verifier_iv FROM oauth_states WHERE id = 'os-1e2-consumed-legacy'`)
      .first<{ code_verifier_encrypted: string; code_verifier_iv: string }>();
    expect(legacyConsumedAfter?.code_verifier_encrypted).toBe('[CONSUMED]');
    expect(legacyConsumedAfter?.code_verifier_iv).toBe('');
  });
});

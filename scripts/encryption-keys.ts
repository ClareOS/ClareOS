import 'dotenv/config';
import fs from 'node:fs';
import path from 'node:path';
import { LocalD1Database } from '../src/runtime/d1-sqlite';
import { LocalKVNamespace } from '../src/runtime/kv-local';
import { LocalQueue } from '../src/runtime/queue-local';
import { LocalR2Bucket } from '../src/runtime/r2-local';
import {
  exportLegacyD1AutoEncryptionKey,
  inspectLegacyAutoEncryptionKey,
  retireLegacyD1AutoKey,
  rotateAllEncryptedSecrets,
  verifyAllEncryptedSecrets,
} from '../src/worker/services/encryption-rotation';
import type { WorkerEnv } from '../src/worker/types';

function createCliEnv(dbPath: string): WorkerEnv {
  const dataDir = path.dirname(dbPath);
  const db = new LocalD1Database(dbPath);
  return {
    DB: db,
    SOURCE_BUCKET: new LocalR2Bucket(path.join(dataDir, 'r2')),
    APP_KV: new LocalKVNamespace(),
    DEPLOY_QUEUE: new LocalQueue(),
    ENVIRONMENT: process.env.ENVIRONMENT || 'production',
    APP_URL: process.env.APP_URL,
    ENCRYPTION_KEY: process.env.ENCRYPTION_KEY,
    ENCRYPTION_KEY_PREVIOUS: process.env.ENCRYPTION_KEY_PREVIOUS,
    ENCRYPTION_KEY_VERSION: process.env.ENCRYPTION_KEY_VERSION || 'v2',
    ALLOW_AUTO_ENCRYPTION_KEY: 'false',
  };
}

async function main() {
  const args = process.argv.slice(2);
  const command = args[0] || '--inspect';
  const dbIdx = args.indexOf('--db');
  const dbPath =
    dbIdx !== -1 && args[dbIdx + 1]
      ? path.resolve(process.cwd(), args[dbIdx + 1])
      : path.resolve(process.cwd(), '.data', 'worker-manager.db');

  if (!fs.existsSync(dbPath)) {
    console.error(`Database file not found: ${dbPath}`);
    process.exit(1);
  }

  const env = createCliEnv(dbPath);

  if (command === '--inspect') {
    const info = await inspectLegacyAutoEncryptionKey(env.DB, env.APP_KV);
    console.log(JSON.stringify(info, null, 2));
    return;
  }

  if (command === '--export-legacy') {
    const outIdx = args.indexOf('--out');
    const exported = await exportLegacyD1AutoEncryptionKey(env.DB);
    if (!exported.found || !exported.keyValue) {
      console.log('No legacy _wm_system_secrets auto_encryption_key record found.');
      return;
    }
    if (outIdx !== -1 && args[outIdx + 1]) {
      const target = path.resolve(process.cwd(), args[outIdx + 1]);
      fs.writeFileSync(target, `${exported.keyValue}\n`, { encoding: 'utf8', mode: 0o600 });
      console.log(`Exported legacy key (fingerprint=${exported.fingerprint}) to ${target} with mode 0600.`);
    } else {
      console.log(
        JSON.stringify(
          {
            found: true,
            createdAt: exported.createdAt,
            fingerprint: exported.fingerprint,
            legacyKeyValue: exported.keyValue,
          },
          null,
          2
        )
      );
    }
    return;
  }

  if (command === '--verify') {
    const report = await verifyAllEncryptedSecrets(env);
    console.log(JSON.stringify(report, null, 2));
    if (!report.ok) {
      process.exit(1);
    }
    return;
  }

  if (command === '--rotate') {
    const versionIdx = args.indexOf('--version');
    const targetVersion = versionIdx !== -1 && args[versionIdx + 1] ? args[versionIdx + 1] : env.ENCRYPTION_KEY_VERSION;
    const force = args.includes('--force');
    const report = await rotateAllEncryptedSecrets(env, { targetVersion, force });
    console.log(JSON.stringify(report, null, 2));
    if (report.failed.length > 0) {
      process.exit(1);
    }
    return;
  }

  if (command === '--retire-legacy-d1-key') {
    const res = await retireLegacyD1AutoKey(env);
    console.log(JSON.stringify(res, null, 2));
    return;
  }

  console.error(
    'Usage: tsx scripts/encryption-keys.ts [--inspect|--export-legacy [--out file]|--verify|--rotate [--version v2] [--force]|--retire-legacy-d1-key] [--db path]'
  );
  process.exit(1);
}

main().catch((err) => {
  console.error('Encryption key tool failed:', err instanceof Error ? err.message : String(err));
  process.exit(1);
});

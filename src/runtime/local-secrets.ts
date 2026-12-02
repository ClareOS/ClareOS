import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { validateEncryptionKeyMaterial } from '../worker/crypto';
import { enforcePrivateFilePermissions, ensurePrivateDirectory } from './sqlite-security';

export interface LocalSecretResolution {
  value: string;
  source: 'env' | 'file' | 'generated';
  filePath: string | null;
}

function writeNewSecretFile(filePath: string, value: string): void {
  const dir = path.dirname(filePath);
  ensurePrivateDirectory(dir);
  try {
    fs.writeFileSync(filePath, `${value}\n`, { encoding: 'utf8', mode: 0o600, flag: 'wx' });
  } catch (err) {
    const code = (err as NodeJS.ErrnoException | undefined)?.code;
    if (code === 'EEXIST') {
      // Another process created it first; verify it's non-empty rather than overwriting.
      const existing = fs.readFileSync(filePath, 'utf8').trim();
      if (existing.length > 0) {
        enforcePrivateFilePermissions(filePath);
        return;
      }
    }
    fs.writeFileSync(filePath, `${value}\n`, { encoding: 'utf8', mode: 0o600 });
  }
  enforcePrivateFilePermissions(filePath);
}

export function resolveOrInitializeLocalEncryptionKey(params: {
  dataDir: string;
  configuredKey?: string | null;
  strictProduction: boolean;
}): LocalSecretResolution {
  const envVal = params.configuredKey?.trim();
  if (envVal) {
    const check = validateEncryptionKeyMaterial(envVal, { strictProduction: params.strictProduction });
    if (!check.valid) {
      throw new Error(check.error || 'Configured ENCRYPTION_KEY is invalid.');
    }
    return { value: envVal, source: 'env', filePath: null };
  }

  const keyPath = path.join(params.dataDir, 'local-encryption.key');
  if (fs.existsSync(keyPath)) {
    const existing = fs.readFileSync(keyPath, 'utf8').trim();
    if (existing.length > 0) {
      const check = validateEncryptionKeyMaterial(existing, { strictProduction: params.strictProduction });
      if (!check.valid) {
        throw new Error(
          `Existing local encryption key at ${keyPath} is invalid or corrupted (${check.error || 'invalid format'}). Refusing to overwrite existing key file to protect existing encrypted records.`
        );
      }
      ensurePrivateDirectory(params.dataDir);
      enforcePrivateFilePermissions(keyPath);
      return { value: existing, source: 'file', filePath: keyPath };
    }
  }

  const generated = crypto.randomBytes(32).toString('hex');
  writeNewSecretFile(keyPath, generated);
  const persisted = fs.readFileSync(keyPath, 'utf8').trim();
  return {
    value: persisted || generated,
    source: persisted && persisted !== generated ? 'file' : 'generated',
    filePath: keyPath,
  };
}

export function resolveOrInitializeLocalSessionSecret(params: {
  dataDir: string;
  configuredSecret?: string | null;
}): LocalSecretResolution {
  const envVal = params.configuredSecret?.trim();
  if (envVal) {
    if (envVal.length < 32) {
      throw new Error('Configured SESSION_SECRET must be at least 32 characters long.');
    }
    return { value: envVal, source: 'env', filePath: null };
  }

  const secretPath = path.join(params.dataDir, 'local-session.secret');
  if (fs.existsSync(secretPath)) {
    const existing = fs.readFileSync(secretPath, 'utf8').trim();
    if (existing.length > 0) {
      if (existing.length < 32) {
        throw new Error(
          `Existing local session secret at ${secretPath} is shorter than 32 characters. Refusing to overwrite existing secret file.`
        );
      }
      ensurePrivateDirectory(params.dataDir);
      enforcePrivateFilePermissions(secretPath);
      return { value: existing, source: 'file', filePath: secretPath };
    }
  }

  const generated = crypto.randomBytes(32).toString('hex');
  writeNewSecretFile(secretPath, generated);
  const persisted = fs.readFileSync(secretPath, 'utf8').trim();
  return {
    value: persisted || generated,
    source: persisted && persisted !== generated ? 'file' : 'generated',
    filePath: secretPath,
  };
}

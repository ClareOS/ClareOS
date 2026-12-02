import fs from 'node:fs';
import type { DatabaseSync } from 'node:sqlite';

export function isPosixPermissionPlatform(): boolean {
  return process.platform !== 'win32';
}

export function ensurePrivateDirectory(dirPath: string): void {
  fs.mkdirSync(dirPath, { recursive: true, mode: 0o700 });
  if (isPosixPermissionPlatform() && fs.existsSync(dirPath)) {
    fs.chmodSync(dirPath, 0o700);
  }
}

export function enforcePrivateFilePermissions(filePath: string): void {
  if (!filePath || filePath === ':memory:' || !isPosixPermissionPlatform()) {
    return;
  }
  if (fs.existsSync(filePath)) {
    fs.chmodSync(filePath, 0o600);
  }
}

export function enforcePrivateSqliteFilePermissions(dbPath?: string | null): void {
  if (!dbPath || dbPath === ':memory:' || !isPosixPermissionPlatform()) {
    return;
  }
  for (const candidate of [dbPath, `${dbPath}-wal`, `${dbPath}-shm`]) {
    if (fs.existsSync(candidate)) {
      fs.chmodSync(candidate, 0o600);
    }
  }
}

export interface WalCheckpointResult {
  busy: number;
  log: number;
  checkpointed: number;
}

export function checkpointAndCloseSqliteDb(
  db: DatabaseSync,
  options?: { dbPath?: string | null; label?: string }
): WalCheckpointResult | null {
  const dbPath = options?.dbPath;
  const label = options?.label ?? 'SQLite database';
  const isFileBacked = Boolean(dbPath && dbPath !== ':memory:');

  let checkpointResult: WalCheckpointResult | null = null;
  let checkpointError: Error | null = null;

  if (isFileBacked) {
    try {
      const row = db.prepare('PRAGMA wal_checkpoint(TRUNCATE);').get() as
        | { busy?: number; log?: number; checkpointed?: number }
        | undefined;
      checkpointResult = {
        busy: Number(row?.busy ?? 0),
        log: Number(row?.log ?? 0),
        checkpointed: Number(row?.checkpointed ?? 0),
      };
      if (checkpointResult.busy !== 0) {
        checkpointError = new Error(
          `${label} WAL checkpoint incomplete (busy=${checkpointResult.busy}, log=${checkpointResult.log}, checkpointed=${checkpointResult.checkpointed}).`
        );
      }
    } catch (err) {
      checkpointError = err instanceof Error ? err : new Error(String(err));
    }
  }

  let closeError: Error | null = null;
  try {
    db.close();
  } catch (err) {
    closeError = err instanceof Error ? err : new Error(String(err));
  }

  if (isFileBacked) {
    try {
      enforcePrivateSqliteFilePermissions(dbPath);
    } catch {
      // Best-effort post-close permission tightening on any remaining database files
    }
  }

  if (checkpointError && closeError) {
    throw new Error(`${checkpointError.message}; close also failed: ${closeError.message}`);
  }
  if (checkpointError) {
    throw checkpointError;
  }
  if (closeError) {
    throw closeError;
  }

  return checkpointResult;
}

import path from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import { InvalidKvTtlError, validateKvExpirationTtl } from '../proxy-worker/kv-ttl';
import type { KVNamespaceLike } from '../worker/types';
import {
  checkpointAndCloseSqliteDb,
  enforcePrivateSqliteFilePermissions,
  ensurePrivateDirectory,
} from './sqlite-security';

export interface LocalKVNamespaceOptions {
  dbPath?: string;
  db?: DatabaseSync;
  nowFn?: () => number;
  pruneIntervalWrites?: number;
}

export interface LocalKVListResult {
  keys: Array<{ name: string; expiration?: number }>;
  list_complete: boolean;
  cursor?: string;
}

function escapeLikePrefix(prefix: string): string {
  return prefix.replace(/[\\%_]/g, '\\$&');
}

export class LocalKVNamespace implements KVNamespaceLike {
  private readonly db: DatabaseSync;
  private readonly dbPath: string | null;
  private readonly ownsDb: boolean;
  private readonly nowFn: () => number;
  private readonly pruneIntervalWrites: number;
  private writeCounter = 0;
  private writeQueue: Promise<unknown> = Promise.resolve();
  private closed = false;

  constructor(options?: string | LocalKVNamespaceOptions) {
    const opts: LocalKVNamespaceOptions =
      typeof options === 'string' ? { dbPath: options } : (options ?? {});

    this.nowFn = opts.nowFn ?? (() => Date.now());
    this.pruneIntervalWrites = Math.max(1, opts.pruneIntervalWrites ?? 50);

    if (opts.db) {
      this.db = opts.db;
      this.dbPath = opts.dbPath ?? null;
      this.ownsDb = false;
    } else {
      const dbPath = opts.dbPath || ':memory:';
      this.dbPath = dbPath;
      if (dbPath !== ':memory:') {
        ensurePrivateDirectory(path.dirname(dbPath));
      }
      this.db = new DatabaseSync(dbPath);
      this.ownsDb = true;
      if (dbPath !== ':memory:') {
        this.db.exec('PRAGMA journal_mode = WAL; PRAGMA synchronous = NORMAL; PRAGMA busy_timeout = 5000;');
      } else {
        this.db.exec('PRAGMA busy_timeout = 5000;');
      }
    }

    this.db.exec(
      `CREATE TABLE IF NOT EXISTS local_kv (
        key TEXT PRIMARY KEY,
        value TEXT NOT NULL,
        expires_at INTEGER,
        updated_at INTEGER NOT NULL
      );
      CREATE INDEX IF NOT EXISTS idx_local_kv_expires_at ON local_kv (expires_at);`
    );

    if (this.dbPath && this.dbPath !== ':memory:') {
      enforcePrivateSqliteFilePermissions(this.dbPath);
    }
  }

  private enqueueWrite<T>(fn: () => T): Promise<T> {
    const run = async (): Promise<T> => {
      if (this.closed) {
        throw new Error('LocalKVNamespace is closed');
      }
      return fn();
    };
    const next = this.writeQueue.then(run, run);
    this.writeQueue = next.then(
      () => undefined,
      () => undefined
    );
    return next;
  }

  private runInTransaction<T>(fn: () => T): T {
    this.db.exec('BEGIN IMMEDIATE');
    try {
      const result = fn();
      this.db.exec('COMMIT');
      return result;
    } catch (err) {
      try {
        this.db.exec('ROLLBACK');
      } catch {
        // Ignore if no transaction is active
      }
      throw err;
    }
  }

  async get(key: string): Promise<string | null> {
    if (this.closed) {
      throw new Error('LocalKVNamespace is closed');
    }
    const now = this.nowFn();
    const row = this.db
      .prepare(`SELECT value, expires_at FROM local_kv WHERE key = ?`)
      .get(key) as { value: string; expires_at: number | null } | undefined;

    if (!row) return null;

    if (row.expires_at !== null && row.expires_at <= now) {
      await this.enqueueWrite(() => {
        this.db
          .prepare(`DELETE FROM local_kv WHERE key = ? AND expires_at IS NOT NULL AND expires_at <= ?`)
          .run(key, now);
      });
      return null;
    }

    return row.value;
  }

  async put(
    key: string,
    value: string,
    options?: { expirationTtl?: number; expiration?: number }
  ): Promise<void> {
    const now = this.nowFn();
    let expiresAt: number | null = null;

    if (options?.expirationTtl !== undefined) {
      const validatedTtl = validateKvExpirationTtl(options.expirationTtl, 'LocalKVNamespace');
      expiresAt = now + validatedTtl * 1000;
    } else if (options?.expiration !== undefined) {
      if (typeof options.expiration !== 'number' || !Number.isFinite(options.expiration) || options.expiration <= 0) {
        throw new InvalidKvTtlError(
          Number(options.expiration),
          'Invalid KV expiration timestamp: expected a positive finite epoch second.'
        );
      }
      const expirationMs = Math.floor(options.expiration) * 1000;
      const effectiveTtlSeconds = Math.floor((expirationMs - now) / 1000);
      validateKvExpirationTtl(effectiveTtlSeconds, 'LocalKVNamespace');
      expiresAt = expirationMs;
    }

    await this.enqueueWrite(() => {
      this.runInTransaction(() => {
        this.db
          .prepare(
            `INSERT INTO local_kv (key, value, expires_at, updated_at)
             VALUES (?, ?, ?, ?)
             ON CONFLICT(key) DO UPDATE SET
               value = excluded.value,
               expires_at = excluded.expires_at,
               updated_at = excluded.updated_at`
          )
          .run(key, value, expiresAt, now);

        this.writeCounter += 1;
        if (this.writeCounter % this.pruneIntervalWrites === 0) {
          this.db
            .prepare(
              `DELETE FROM local_kv
               WHERE key IN (
                 SELECT key FROM local_kv
                 WHERE expires_at IS NOT NULL AND expires_at <= ?
                 LIMIT 200
               )`
            )
            .run(now);
        }
      });
    });
  }

  async delete(key: string): Promise<void> {
    await this.enqueueWrite(() => {
      this.db.prepare(`DELETE FROM local_kv WHERE key = ?`).run(key);
    });
  }

  async list(options?: { prefix?: string; limit?: number; cursor?: string }): Promise<LocalKVListResult> {
    if (this.closed) {
      throw new Error('LocalKVNamespace is closed');
    }
    const now = this.nowFn();
    const rawLimit = options?.limit ?? 1000;
    const limit = Math.max(1, Math.min(1000, Math.floor(Number.isFinite(rawLimit) ? rawLimit : 1000)));
    const prefix = options?.prefix ?? '';
    const cursor = options?.cursor;

    const conditions: string[] = ['(expires_at IS NULL OR expires_at > ?)'];
    const params: Array<string | number> = [now];

    if (prefix.length > 0) {
      conditions.push(`key LIKE ? ESCAPE '\\'`);
      params.push(`${escapeLikePrefix(prefix)}%`);
    }
    if (cursor !== undefined && cursor.length > 0) {
      conditions.push(`key > ?`);
      params.push(cursor);
    }

    const sql = `SELECT key, expires_at
      FROM local_kv
      WHERE ${conditions.join(' AND ')}
      ORDER BY key ASC
      LIMIT ?`;
    params.push(limit + 1);

    const rows = this.db.prepare(sql).all(...params) as Array<{ key: string; expires_at: number | null }>;
    const hasMore = rows.length > limit;
    const page = hasMore ? rows.slice(0, limit) : rows;
    const nextCursor = hasMore && page.length > 0 ? page[page.length - 1].key : undefined;

    return {
      keys: page.map((r) => ({
        name: r.key,
        ...(r.expires_at !== null ? { expiration: Math.floor(r.expires_at / 1000) } : {}),
      })),
      list_complete: !hasMore,
      ...(nextCursor ? { cursor: nextCursor } : {}),
    };
  }

  async pruneExpired(limit = 500): Promise<number> {
    const safeLimit = Math.max(1, Math.min(5000, Math.floor(limit)));
    const now = this.nowFn();
    return this.enqueueWrite(() =>
      this.runInTransaction(() => {
        const res = this.db
          .prepare(
            `DELETE FROM local_kv
             WHERE key IN (
               SELECT key FROM local_kv
               WHERE expires_at IS NOT NULL AND expires_at <= ?
               LIMIT ?
             )`
          )
          .run(now, safeLimit);
        return Number(res.changes ?? 0);
      })
    );
  }

  async close(): Promise<void> {
    if (this.closed) return;
    await this.writeQueue.catch(() => undefined);
    if (this.closed) return;
    this.closed = true;
    if (this.ownsDb) {
      checkpointAndCloseSqliteDb(this.db, {
        dbPath: this.dbPath,
        label: 'LocalKVNamespace',
      });
    }
  }
}

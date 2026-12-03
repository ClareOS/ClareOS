import { createHash } from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import type { D1DatabaseLike, D1PreparedStatementLike } from '../worker/types';
import {
  checkpointAndCloseSqliteDb,
  enforcePrivateSqliteFilePermissions,
  ensurePrivateDirectory,
} from './sqlite-security';

function stripLeadingSqlComments(sql: string): string {
  let s = sql.trimStart();
  while (s.length > 0) {
    if (s.startsWith('--')) {
      const nl = s.indexOf('\n');
      s = nl === -1 ? '' : s.slice(nl + 1).trimStart();
    } else if (s.startsWith('/*')) {
      const end = s.indexOf('*/');
      s = end === -1 ? '' : s.slice(end + 2).trimStart();
    } else {
      break;
    }
  }
  return s;
}

export function isMutatingSqlStatement(sql: string): boolean {
  const cleaned = stripLeadingSqlComments(sql);
  if (!cleaned) return false;
  if (/^(?:INSERT|UPDATE|DELETE|REPLACE|CREATE|ALTER|DROP|VACUUM|REINDEX|ATTACH|DETACH|BEGIN|COMMIT|ROLLBACK|SAVEPOINT|RELEASE)\b/i.test(cleaned)) {
    return true;
  }
  if (/^WITH\b/i.test(cleaned)) {
    return /\b(?:INSERT|UPDATE|DELETE|REPLACE)\b/i.test(cleaned);
  }
  if (/^PRAGMA\s+[A-Za-z0-9_.]+\s*=/i.test(cleaned) || /^PRAGMA\s+wal_checkpoint\b/i.test(cleaned)) {
    return true;
  }
  return false;
}

class SqlitePreparedStatement implements D1PreparedStatementLike {
  private readonly db: DatabaseSync;
  private readonly query: string;
  private readonly params: unknown[];
  private readonly enqueueWrite: <T>(fn: () => T | Promise<T>) => Promise<T>;
  private readonly assertOpen: () => void;

  constructor(
    db: DatabaseSync,
    query: string,
    params: unknown[] = [],
    enqueueWrite: <T>(fn: () => T | Promise<T>) => Promise<T>,
    assertOpen: () => void
  ) {
    this.db = db;
    this.query = query;
    this.params = params;
    this.enqueueWrite = enqueueWrite;
    this.assertOpen = assertOpen;
  }

  bind(...values: unknown[]): D1PreparedStatementLike {
    return new SqlitePreparedStatement(this.db, this.query, values, this.enqueueWrite, this.assertOpen);
  }

  private normalizeParams(): Array<string | number | Uint8Array | null> {
    return this.params.map((v) => {
      if (v === undefined || v === null) return null;
      if (typeof v === 'boolean') return v ? 1 : 0;
      if (typeof v === 'string' || typeof v === 'number' || v instanceof Uint8Array) return v;
      return String(v);
    });
  }

  execDirectFirst<T = Record<string, unknown>>(colName?: string): T | null {
    this.assertOpen();
    const stmt = this.db.prepare(this.query);
    const row = stmt.get(...this.normalizeParams()) as Record<string, unknown> | undefined;
    if (!row) return null;
    if (colName) {
      return (row[colName] as T) ?? null;
    }
    return row as T;
  }

  execDirectAll<T = Record<string, unknown>>(): {
    results: T[];
    success: boolean;
    meta?: Record<string, unknown>;
  } {
    this.assertOpen();
    const stmt = this.db.prepare(this.query);
    if (stmt.columns().length === 0) {
      const res = stmt.run(...this.normalizeParams());
      return {
        results: [],
        success: true,
        meta: {
          changes: Number(res.changes ?? 0),
          last_row_id: Number(res.lastInsertRowid ?? 0),
        },
      };
    }
    const results = stmt.all(...this.normalizeParams()) as T[];
    return { results, success: true, meta: { changes: results.length } };
  }

  execDirectRun(): { success: boolean; meta?: { changes?: number; last_row_id?: number } } {
    this.assertOpen();
    const stmt = this.db.prepare(this.query);
    const res = stmt.run(...this.normalizeParams());
    return {
      success: true,
      meta: {
        changes: Number(res.changes ?? 0),
        last_row_id: Number(res.lastInsertRowid ?? 0),
      },
    };
  }

  async first<T = Record<string, unknown>>(colName?: string): Promise<T | null> {
    if (isMutatingSqlStatement(this.query)) {
      return this.enqueueWrite(() => this.execDirectFirst<T>(colName));
    }
    return this.execDirectFirst<T>(colName);
  }

  async all<T = Record<string, unknown>>(): Promise<{
    results: T[];
    success: boolean;
    meta?: Record<string, unknown>;
  }> {
    if (isMutatingSqlStatement(this.query)) {
      return this.enqueueWrite(() => this.execDirectAll<T>());
    }
    return this.execDirectAll<T>();
  }

  async run(): Promise<{ success: boolean; meta?: { changes?: number; last_row_id?: number } }> {
    return this.enqueueWrite(() => this.execDirectRun());
  }
}

export class LocalD1Database implements D1DatabaseLike {
  public readonly raw: DatabaseSync;
  private readonly dbPath: string;
  private writeQueue: Promise<unknown> = Promise.resolve();
  private closed = false;

  constructor(dbPath: string) {
    this.dbPath = dbPath;
    if (dbPath !== ':memory:') {
      ensurePrivateDirectory(path.dirname(dbPath));
    }
    this.raw = new DatabaseSync(dbPath);
    if (dbPath !== ':memory:') {
      this.raw.exec(
        'PRAGMA journal_mode = WAL; PRAGMA synchronous = NORMAL; PRAGMA busy_timeout = 5000; PRAGMA foreign_keys = ON;'
      );
      enforcePrivateSqliteFilePermissions(dbPath);
    } else {
      this.raw.exec('PRAGMA busy_timeout = 5000; PRAGMA foreign_keys = ON;');
    }
  }

  private assertOpen = (): void => {
    if (this.closed) {
      throw new Error('LocalD1Database is closed');
    }
  };

  private enqueueWrite = <T>(fn: () => T | Promise<T>): Promise<T> => {
    const run = async (): Promise<T> => {
      this.assertOpen();
      return await fn();
    };
    const next = this.writeQueue.then(run, run);
    this.writeQueue = next.then(
      () => undefined,
      () => undefined
    );
    return next;
  };

  prepare(query: string): D1PreparedStatementLike {
    this.assertOpen();
    return new SqlitePreparedStatement(this.raw, query, [], this.enqueueWrite, this.assertOpen);
  }

  async batch<T = unknown>(statements: D1PreparedStatementLike[]): Promise<T[]> {
    return this.enqueueWrite(async (): Promise<T[]> => {
      const results: T[] = [];
      this.raw.exec('BEGIN IMMEDIATE');
      try {
        for (const stmt of statements) {
          if (stmt instanceof SqlitePreparedStatement) {
            results.push(stmt.execDirectAll() as T);
          } else {
            results.push((await stmt.all()) as T);
          }
        }
        this.raw.exec('COMMIT');
        return results;
      } catch (err) {
        try {
          this.raw.exec('ROLLBACK');
        } catch {
          // Ignore if no transaction is active
        }
        throw err;
      }
    });
  }

  async exec(query: string): Promise<unknown> {
    if (isMutatingSqlStatement(query) || query.includes(';')) {
      return this.enqueueWrite(() => {
        this.raw.exec(query);
        return { success: true };
      });
    }
    this.assertOpen();
    this.raw.exec(query);
    return { success: true };
  }

  applyMigrations(migrationsDir: string): void {
    this.assertOpen();
    if (!fs.existsSync(migrationsDir)) return;
    this.raw.exec(
      `CREATE TABLE IF NOT EXISTS _wm_migrations (
        name TEXT PRIMARY KEY,
        applied_at TEXT NOT NULL,
        checksum TEXT,
        status TEXT NOT NULL DEFAULT 'applied',
        error_message TEXT
      );`
    );

    const cols = this.raw.prepare(`PRAGMA table_info(_wm_migrations)`).all() as Array<{ name: string }>;
    const colNames = new Set(cols.map((c) => c.name));
    if (!colNames.has('checksum')) {
      this.raw.exec(`ALTER TABLE _wm_migrations ADD COLUMN checksum TEXT`);
    }
    if (!colNames.has('status')) {
      this.raw.exec(`ALTER TABLE _wm_migrations ADD COLUMN status TEXT NOT NULL DEFAULT 'applied'`);
    }
    if (!colNames.has('error_message')) {
      this.raw.exec(`ALTER TABLE _wm_migrations ADD COLUMN error_message TEXT`);
    }

    const appliedRows = this.raw
      .prepare(`SELECT name, checksum, status FROM _wm_migrations`)
      .all() as Array<{ name: string; checksum: string | null; status: string | null }>;
    const rowMap = new Map(appliedRows.map((r) => [r.name, r]));

    // Handle pre-existing database created before _wm_migrations existed
    if (rowMap.size === 0) {
      const usersTable = this.raw
        .prepare(`SELECT name FROM sqlite_master WHERE type = 'table' AND name = 'users'`)
        .get() as { name?: string } | undefined;
      if (usersTable?.name) {
        const nowIso = new Date().toISOString();
        this.raw
          .prepare(`INSERT OR IGNORE INTO _wm_migrations (name, applied_at, status) VALUES (?, ?, 'applied')`)
          .run('0001_initial.sql', nowIso);
        rowMap.set('0001_initial.sql', { name: '0001_initial.sql', checksum: null, status: 'applied' });
      }
    }

    const files = fs
      .readdirSync(migrationsDir)
      .filter((f) => f.endsWith('.sql'))
      .sort();

    for (const file of files) {
      const sql = fs.readFileSync(path.join(migrationsDir, file), 'utf8');
      const checksum = createHash('sha256').update(sql).digest('hex');
      const existing = rowMap.get(file);

      if (existing && (existing.status ?? 'applied') === 'applied') {
        if (existing.checksum && existing.checksum !== checksum) {
          // Allow seamless in-place upgrade from recognized prior migration checksums
          // whose resulting schema is equivalent or strengthened in-place.
          const SUPERSEDED_MIGRATION_CHECKSUMS: Record<string, { old: string[]; current: string }> = {
            '0005_identity_and_rbac.sql': {
              old: ['570ad0328e7a404c9b7f21c51534fd2a3db96a096c57514a0098ad171be93890'],
              current: 'e75425fab2980e7c2b06c0d90ccdc96e6b32e10cfcbb188e9c0d23acea42e1db',
            },
            '0034_phaseD_catalog_template_promotion.sql': {
              old: [
                '715a50bb4ac98db6e432857dc9c0fa0466351b84cdf007ee680e9e3ce2bc870e',
                'e95542d7cc3d7b0c409d5dfe593ba8867018da01efc473dd0334d317d90cec34',
                '41d10cd3653e7d1fc992dc91650855351fa5ed55cc772056f587da12ff01b255',
                '645e88ade5fdacdf128b2587feba973ada543455bd02f6a0b06de4a14f05f2cd',
              ],
              current: '8dc1c4a7211af65a4d860de6e82f064ad8987bd834eeb0f2f054d96ab6692961',
            },
            '0035_phaseD_integrity_closeout.sql': {
              old: ['8e0796deb571886160572edf29552d5a9eb073ad87c8f2edff24cc6cf2544260'],
              current: '7ee9cfced1bed68dfcfe65816fefd9df8804c6c7c20cba04264a6fb4f497b004',
            },
          };
          const upgradeSpec = SUPERSEDED_MIGRATION_CHECKSUMS[file];
          if (
            upgradeSpec &&
            upgradeSpec.old.includes(existing.checksum) &&
            checksum === upgradeSpec.current
          ) {
            this.raw
              .prepare(`UPDATE _wm_migrations SET checksum = ? WHERE name = ?`)
              .run(checksum, file);
            continue;
          }
          throw new Error(`Migration checksum drift detected for "${file}"`);
        }
        continue;
      }

      const needsTableRebuild = /\bDROP\s+TABLE\b/i.test(sql);
      if (needsTableRebuild) {
        this.raw.exec('PRAGMA foreign_keys = OFF;');
      }
      this.raw.exec('BEGIN');
      try {
        this.raw.exec(sql);
        this.raw
          .prepare(
            `INSERT INTO _wm_migrations (name, applied_at, checksum, status, error_message)
             VALUES (?, ?, ?, 'applied', NULL)
             ON CONFLICT(name) DO UPDATE SET
               applied_at = excluded.applied_at,
               checksum = excluded.checksum,
               status = 'applied',
               error_message = NULL`
          )
          .run(file, new Date().toISOString(), checksum);
        this.raw.exec('COMMIT');
        if (needsTableRebuild) {
          this.raw.exec('PRAGMA foreign_keys = ON;');
          const fkViolations = this.raw.prepare('PRAGMA foreign_key_check;').all();
          if (fkViolations.length > 0) {
            throw new Error(`Foreign key integrity violation after migration "${file}"`);
          }
          const leftoverTemp = this.raw
            .prepare(
              `SELECT name FROM sqlite_master
               WHERE type = 'table'
                 AND (name LIKE '\\_mig%' ESCAPE '\\' OR name LIKE '%\\_new' ESCAPE '\\')`
            )
            .all() as Array<{ name: string }>;
          if (leftoverTemp.length > 0) {
            throw new Error(
              `Leftover staging/rebuild tables detected after migration "${file}": ${leftoverTemp.map((r) => r.name).join(', ')}`
            );
          }
        }
      } catch (err) {
        try {
          this.raw.exec('ROLLBACK');
        } catch {
          // Ignore if no transaction is active
        }
        if (needsTableRebuild) {
          this.raw.exec('PRAGMA foreign_keys = ON;');
        }
        const errMsg = err instanceof Error ? err.message : String(err);
        this.raw
          .prepare(
            `INSERT INTO _wm_migrations (name, applied_at, checksum, status, error_message)
             VALUES (?, ?, ?, 'failed', ?)
             ON CONFLICT(name) DO UPDATE SET
               applied_at = excluded.applied_at,
               checksum = excluded.checksum,
               status = 'failed',
               error_message = excluded.error_message`
          )
          .run(file, new Date().toISOString(), checksum, errMsg);
        throw err;
      }
    }

    enforcePrivateSqliteFilePermissions(this.dbPath);
  }

  async close(): Promise<void> {
    if (this.closed) return;
    await this.writeQueue.catch(() => undefined);
    if (this.closed) return;
    this.closed = true;
    checkpointAndCloseSqliteDb(this.raw, {
      dbPath: this.dbPath,
      label: 'LocalD1Database',
    });
  }
}

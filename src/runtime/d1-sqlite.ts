import { createHash } from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import type { D1DatabaseLike, D1PreparedStatementLike } from '../worker/types';

class SqlitePreparedStatement implements D1PreparedStatementLike {
  private readonly db: DatabaseSync;
  private readonly query: string;
  private readonly params: unknown[];

  constructor(db: DatabaseSync, query: string, params: unknown[] = []) {
    this.db = db;
    this.query = query;
    this.params = params;
  }

  bind(...values: unknown[]): D1PreparedStatementLike {
    return new SqlitePreparedStatement(this.db, this.query, values);
  }

  private normalizeParams(): Array<string | number | Uint8Array | null> {
    return this.params.map((v) => {
      if (v === undefined || v === null) return null;
      if (typeof v === 'boolean') return v ? 1 : 0;
      if (typeof v === 'string' || typeof v === 'number' || v instanceof Uint8Array) return v;
      return String(v);
    });
  }

  async first<T = Record<string, unknown>>(colName?: string): Promise<T | null> {
    const stmt = this.db.prepare(this.query);
    const row = stmt.get(...this.normalizeParams()) as Record<string, unknown> | undefined;
    if (!row) return null;
    if (colName) {
      return (row[colName] as T) ?? null;
    }
    return row as T;
  }

  async all<T = Record<string, unknown>>(): Promise<{
    results: T[];
    success: boolean;
    meta?: Record<string, unknown>;
  }> {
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

  async run(): Promise<{ success: boolean; meta?: { changes?: number; last_row_id?: number } }> {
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
}

export class LocalD1Database implements D1DatabaseLike {
  public readonly raw: DatabaseSync;
  private batchQueue: Promise<unknown> = Promise.resolve();

  constructor(dbPath: string) {
    if (dbPath !== ':memory:') {
      fs.mkdirSync(path.dirname(dbPath), { recursive: true });
    }
    this.raw = new DatabaseSync(dbPath);
    this.raw.exec('PRAGMA journal_mode = WAL; PRAGMA foreign_keys = ON;');
  }

  prepare(query: string): D1PreparedStatementLike {
    return new SqlitePreparedStatement(this.raw, query);
  }

  async batch<T = unknown>(statements: D1PreparedStatementLike[]): Promise<T[]> {
    const runBatch = async (): Promise<T[]> => {
      const results: T[] = [];
      this.raw.exec('BEGIN');
      try {
        for (const stmt of statements) {
          results.push((await stmt.all()) as T);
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
    };

    const next = this.batchQueue.then(runBatch, runBatch);
    this.batchQueue = next.then(
      () => undefined,
      () => undefined
    );
    return next;
  }

  async exec(query: string): Promise<unknown> {
    this.raw.exec(query);
    return { success: true };
  }

  applyMigrations(migrationsDir: string): void {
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
          // Allow seamless in-place upgrade from the pre-P0.1 0034 migration checksum
          // to the FK-safe snapshot/restore 0034 checksum (identical resulting schema).
          const isSuperseded0034Upgrade =
            file === '0034_phaseD_catalog_template_promotion.sql' &&
            existing.checksum === '715a50bb4ac98db6e432857dc9c0fa0466351b84cdf007ee680e9e3ce2bc870e' &&
            checksum === 'e95542d7cc3d7b0c409d5dfe593ba8867018da01efc473dd0334d317d90cec34';
          if (isSuperseded0034Upgrade) {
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
  }
}

import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { LocalD1Database } from '../src/runtime/d1-sqlite';
import { sha256Hex } from '../src/worker/crypto';
import { REQUIRED_MIGRATIONS } from '../src/worker/d1-bootstrap';

/**
 * Inspects a D1 SQL migration file for destructive operations, retry hazards,
 * and silent data-loss patterns unless wrapped in a fail-closed SQLite rebuild.
 */
export function inspectMigrationSqlSafety(filename: string, sql: string): string[] {
  const issues: string[] = [];
  const stripped = sql
    .replace(/--[^\r\n]*/g, '')
    .replace(/\/\*[\s\S]*?\*\//g, '')
    .trim();

  if (!stripped) return issues;

  if (/\bTRUNCATE\s+TABLE\b/i.test(stripped)) {
    issues.push(`${filename}: TRUNCATE TABLE is forbidden in D1 migrations.`);
  }

  if (/\bALTER\s+TABLE\s+[`"[\w]+\s+DROP\s+COLUMN\b/i.test(stripped)) {
    issues.push(`${filename}: ALTER TABLE ... DROP COLUMN is destructive and forbidden without explicit rebuild.`);
  }

  if (/\bPRAGMA\s+foreign_keys\s*=\s*(?:OFF|0|false)\b/i.test(stripped)) {
    issues.push(`${filename}: PRAGMA foreign_keys = OFF is forbidden inside D1 migrations because D1 ignores FK pragma toggles in transactions.`);
  }

  const ifNotExistsRebuildMatches = Array.from(
    stripped.matchAll(/\bCREATE\s+TABLE\s+IF\s+NOT\s+EXISTS\s+[`"]?((?:_mig\d{4}_[a-z0-9_]+|[a-z0-9_]+_new))[`"]?\b/gi)
  );
  for (const m of ifNotExistsRebuildMatches) {
    issues.push(
      `${filename}: CREATE TABLE IF NOT EXISTS "${m[1]}" masks stale leftover rebuild/backup tables on retry; omit IF NOT EXISTS so interrupted runs fail closed.`
    );
  }

  const insertIgnoreNewMatches = Array.from(
    stripped.matchAll(/\bINSERT\s+OR\s+IGNORE\s+INTO\s+[`"]?([a-z0-9_]+_new)[`"]?\b/gi)
  );
  for (const m of insertIgnoreNewMatches) {
    issues.push(
      `${filename}: INSERT OR IGNORE INTO "${m[1]}" can silently discard rows before DROP TABLE; use strict INSERT INTO.`
    );
  }

  const insertIgnoreFromBackupMatches = Array.from(
    stripped.matchAll(/\bINSERT\s+OR\s+IGNORE\s+INTO\s+[`"]?([a-z0-9_]+)[`"]?[\s\S]*?\bFROM\s+[`"]?(_mig\d{4}_[a-z0-9_]+)[`"]?\b/gi)
  );
  for (const m of insertIgnoreFromBackupMatches) {
    issues.push(
      `${filename}: INSERT OR IGNORE INTO "${m[1]}" FROM "${m[2]}" can silently discard restored dependent rows; use strict INSERT INTO.`
    );
  }

  const dropTableMatches = Array.from(stripped.matchAll(/\bDROP\s+TABLE\s+(?:IF\s+EXISTS\s+)?([`"\w]+)/gi));
  for (const match of dropTableMatches) {
    const tableName = match[1].replace(/[`"]/g, '');
    const isEphemeralStagingTable = /^_mig\d{4}_[a-z0-9_]+$/i.test(tableName);
    if (isEphemeralStagingTable) {
      const escapedName = tableName.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
      const createdInSameFileRe = new RegExp(
        `CREATE\\s+TABLE\\s+(?:IF\\s+NOT\\s+EXISTS\\s+)?["\`]?${escapedName}["\`]?\\b`,
        'i'
      );
      if (createdInSameFileRe.test(stripped)) {
        continue;
      }
    }
    const rebuildRe = new RegExp(
      `CREATE\\s+TABLE\\s+(?:IF\\s+NOT\\s+EXISTS\\s+)?["\`]?${tableName}_new["\`]?[\\s\\S]*` +
        `INSERT\\s+(?:OR\\s+IGNORE\\s+)?INTO\\s+["\`]?${tableName}_new["\`]?[\\s\\S]*` +
        `DROP\\s+TABLE\\s+(?:IF\\s+EXISTS\\s+)?["\`]?${tableName}["\`]?[\\s\\S]*` +
        `ALTER\\s+TABLE\\s+["\`]?${tableName}_new["\`]?\\s+RENAME\\s+TO\\s+["\`]?${tableName}["\`]?`,
      'i'
    );
    if (!rebuildRe.test(stripped)) {
      issues.push(`${filename}: DROP TABLE "${tableName}" is unsafe outside a full *_new table rebuild.`);
    }
  }

  return issues;
}

export function verifyLocalDatabaseIntegrity(dbPath: string): {
  leftoverTempTables: string[];
  foreignKeyViolations: unknown[];
  missingMigrations: string[];
} {
  const db = new LocalD1Database(dbPath);
  try {
    const leftoverRows = db.raw
      .prepare(
        `SELECT name FROM sqlite_master
         WHERE type = 'table'
           AND (name LIKE '\\_mig%' ESCAPE '\\' OR name LIKE '%\\_new' ESCAPE '\\')
         ORDER BY name`
      )
      .all() as Array<{ name: string }>;
    const leftoverTempTables = leftoverRows.map((r) => r.name);

    const foreignKeyViolations = db.raw.prepare('PRAGMA foreign_key_check;').all();

    const appliedRows = db.raw
      .prepare(`SELECT name, status FROM _wm_migrations WHERE COALESCE(status, 'applied') = 'applied'`)
      .all() as Array<{ name: string; status: string }>;
    const appliedSet = new Set(appliedRows.map((r) => r.name));
    const missingMigrations = REQUIRED_MIGRATIONS.filter((m) => !appliedSet.has(m));

    return { leftoverTempTables, foreignKeyViolations, missingMigrations };
  } finally {
    db.raw.close();
  }
}

export function main() {
  const args = new Set(process.argv.slice(2));
  if (args.has('--remote')) {
    console.error('Refusing --remote in scripts/migrate-d1.ts: this runner operates strictly on local SQLite D1 files.');
    process.exit(1);
  }

  const migrationsDir = path.resolve(process.cwd(), 'migrations');

  if (!fs.existsSync(migrationsDir)) {
    console.error(`Migrations directory not found: ${migrationsDir}`);
    process.exit(1);
  }

  const diskFiles = fs
    .readdirSync(migrationsDir)
    .filter((f) => f.endsWith('.sql'))
    .sort();

  const requiredList = [...REQUIRED_MIGRATIONS];
  const missingOnDisk = requiredList.filter((m) => !diskFiles.includes(m));
  const extraOnDisk = diskFiles.filter((m) => !requiredList.includes(m as (typeof REQUIRED_MIGRATIONS)[number]));

  if (missingOnDisk.length > 0 || extraOnDisk.length > 0) {
    console.error('Migration manifest mismatch between migrations/ and src/worker/d1-bootstrap.ts');
    if (missingOnDisk.length > 0) console.error('Missing SQL files:', missingOnDisk.join(', '));
    if (extraOnDisk.length > 0) console.error('Unregistered SQL files:', extraOnDisk.join(', '));
    process.exit(1);
  }

  const safetyViolations: string[] = [];
  const manifest = diskFiles.map((file) => {
    const content = fs.readFileSync(path.join(migrationsDir, file), 'utf8');
    safetyViolations.push(...inspectMigrationSqlSafety(file, content));
    return { file, sha256: sha256Hex(content), bytes: Buffer.byteLength(content, 'utf8') };
  });

  if (safetyViolations.length > 0) {
    console.error('D1 migration SQL safety check failed:');
    for (const issue of safetyViolations) {
      console.error(`  - ${issue}`);
    }
    process.exit(1);
  }

  const dbArg = process.argv.find((a) => a.startsWith('--db='));
  const dbPath = dbArg ? dbArg.slice(5) : path.resolve(process.cwd(), '.data/worker-manager.db');

  if (args.has('--apply-local')) {
    const db = new LocalD1Database(dbPath);
    try {
      db.applyMigrations(migrationsDir);
    } finally {
      db.raw.close();
    }
    const check = verifyLocalDatabaseIntegrity(dbPath);
    if (
      check.leftoverTempTables.length > 0 ||
      check.foreignKeyViolations.length > 0 ||
      check.missingMigrations.length > 0
    ) {
      console.error(`Post-migration integrity verification failed for ${dbPath}:`, JSON.stringify(check));
      process.exit(1);
    }
    console.log(`Applied and verified ${manifest.length} migrations cleanly to ${dbPath}`);
  } else if (args.has('--verify-local')) {
    const check = verifyLocalDatabaseIntegrity(dbPath);
    if (
      check.leftoverTempTables.length > 0 ||
      check.foreignKeyViolations.length > 0 ||
      check.missingMigrations.length > 0
    ) {
      console.error(`Local database integrity verification failed for ${dbPath}:`, JSON.stringify(check));
      process.exit(1);
    }
    console.log(`Verified local D1 database integrity at ${dbPath} (${manifest.length} migrations applied, 0 FK violations).`);
  } else {
    console.log(`Verified ${manifest.length} D1 migrations match REQUIRED_MIGRATIONS and passed SQL safety checks:`);
    for (const item of manifest) {
      console.log(`  - ${item.file} (${item.bytes} B, sha256:${item.sha256.slice(0, 12)})`);
    }
  }
}

const isDirectEntry =
  typeof process !== 'undefined' &&
  Boolean(process.argv[1]) &&
  path.resolve(process.argv[1]) === path.resolve(fileURLToPath(import.meta.url));

if (isDirectEntry) {
  main();
}

import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { LocalD1Database } from '../src/runtime/d1-sqlite';
import { sha256Hex } from '../src/worker/crypto';
import { REQUIRED_MIGRATIONS } from '../src/worker/d1-bootstrap';

/**
 * Inspects a D1 SQL migration file for destructive operations unless wrapped in
 * an explicit SQLite rebuild pattern (CREATE TABLE <t>_new -> INSERT -> DROP TABLE <t> -> RENAME).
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

export function main() {
  const args = new Set(process.argv.slice(2));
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

  const manifest = diskFiles.map((file) => {
    const content = fs.readFileSync(path.join(migrationsDir, file), 'utf8');
    return { file, sha256: sha256Hex(content), bytes: Buffer.byteLength(content, 'utf8') };
  });

  if (args.has('--apply-local')) {
    const dbArg = process.argv.find((a) => a.startsWith('--db='));
    const dbPath = dbArg ? dbArg.slice(5) : path.resolve(process.cwd(), '.data/worker-manager.db');
    const db = new LocalD1Database(dbPath);
    db.applyMigrations(migrationsDir);
    console.log(`Applied ${manifest.length} migrations cleanly to ${dbPath}`);
  } else {
    console.log(`Verified ${manifest.length} D1 migrations match REQUIRED_MIGRATIONS:`);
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

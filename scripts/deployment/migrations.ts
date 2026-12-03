import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { redactSecrets } from '../../src/worker/crypto';
import { REQUIRED_MIGRATIONS } from '../../src/worker/d1-bootstrap';
import type { CliRunnerFn, DeployEnvironment } from './validation';

export const REQUIRED_CORE_APPLICATION_TABLES = [
  'd1_migrations',
  'users',
  'organizations',
  'organization_members',
  'sessions',
  'audit_logs',
  'cloudflare_accounts',
  'worker_projects',
  'project_files',
  'deployment_batches',
  'application_templates',
  'application_installations',
] as const;

export function parseWranglerD1TableNames(output: string): string[] {
  let response: unknown;

  try {
    response = JSON.parse(output);
  } catch {
    throw new Error('Wrangler returned malformed JSON for D1 table inspection.');
  }

  if (!Array.isArray(response) || response.length === 0) {
    throw new Error('Wrangler returned an invalid D1 table-inspection response.');
  }

  const names: string[] = [];
  const seen = new Set<string>();

  for (const result of response) {
    if (
      typeof result !== 'object' ||
      result === null ||
      !('success' in result) ||
      result.success !== true ||
      !('results' in result) ||
      !Array.isArray(result.results)
    ) {
      throw new Error('Wrangler returned an unsuccessful or invalid D1 table-inspection result.');
    }

    for (const row of result.results) {
      if (
        typeof row !== 'object' ||
        row === null ||
        !('name' in row) ||
        typeof row.name !== 'string' ||
        row.name.length === 0
      ) {
        throw new Error('D1 table inspection contains a row without a valid table name.');
      }

      if (seen.has(row.name)) {
        throw new Error(`D1 table inspection contains a duplicate table: ${row.name}`);
      }

      seen.add(row.name);
      names.push(row.name);
    }
  }

  return names;
}

export function validateD1MigrationTableState(
  tables: readonly string[]
): { fresh: boolean } {
  const hasMigrationTable = tables.includes('d1_migrations');
  const applicationTables = tables.filter((name) => name !== 'd1_migrations');

  if (!hasMigrationTable && applicationTables.length > 0) {
    throw new Error(
      `Remote D1 database contains application tables but has no d1_migrations history table (${applicationTables.join(', ')}). Refusing to apply migrations without verified history.`
    );
  }

  return { fresh: !hasMigrationTable };
}

export function validateWranglerD1MigrationHistory(output: string): string[] {
  let response: unknown;

  try {
    response = JSON.parse(output);
  } catch {
    throw new Error('Wrangler returned malformed JSON for D1 migration history.');
  }

  if (!Array.isArray(response) || response.length === 0) {
    throw new Error('Wrangler returned an invalid or empty D1 migration-history response.');
  }

  const rows: unknown[] = [];

  for (const result of response) {
    if (
      typeof result !== 'object' ||
      result === null ||
      !('success' in result) ||
      result.success !== true ||
      !('results' in result) ||
      !Array.isArray(result.results)
    ) {
      throw new Error('Wrangler returned an unsuccessful or invalid D1 migration-history result.');
    }

    rows.push(...result.results);
  }

  if (rows.length === 0) {
    throw new Error('D1 migration history is empty despite the presence of d1_migrations.');
  }

  const appliedNames: string[] = [];
  const seen = new Set<string>();
  const migrationIndexes = new Map<string, number>(
    REQUIRED_MIGRATIONS.map((name, index) => [name, index])
  );

  for (const row of rows) {
    if (
      typeof row !== 'object' ||
      row === null ||
      !('name' in row) ||
      typeof row.name !== 'string' ||
      row.name.length === 0
    ) {
      throw new Error('D1 migration history contains a row without a valid migration name.');
    }

    const name = row.name;

    if (!migrationIndexes.has(name)) {
      throw new Error(`D1 migration history contains an unknown migration: ${name}`);
    }

    if (seen.has(name)) {
      throw new Error(`D1 migration history contains a duplicate migration: ${name}`);
    }

    seen.add(name);
    appliedNames.push(name);
  }

  let previousIndex = -1;

  for (const name of appliedNames) {
    const index = migrationIndexes.get(name)!;

    if (index <= previousIndex) {
      throw new Error(`D1 migration history is out of order at migration: ${name}`);
    }

    previousIndex = index;
  }

  for (let index = 0; index < appliedNames.length; index += 1) {
    if (migrationIndexes.get(appliedNames[index]) !== index) {
      throw new Error(
        `D1 migration history is missing a required migration before: ${appliedNames[index]}`
      );
    }
  }

  return appliedNames;
}

export function computePendingMigrations(
  appliedNames: readonly string[],
  requiredMigrations: readonly string[] = REQUIRED_MIGRATIONS
): { applied: string[]; pending: string[]; upToDate: boolean } {
  const expectedPrefix = requiredMigrations.slice(0, appliedNames.length);
  for (let i = 0; i < appliedNames.length; i++) {
    if (appliedNames[i] !== expectedPrefix[i]) {
      throw new Error(
        `Applied migration at position ${i + 1} is "${appliedNames[i]}", expected "${expectedPrefix[i] || 'none'}".`
      );
    }
  }
  const applied = [...appliedNames];
  const pending = requiredMigrations.slice(appliedNames.length);
  return {
    applied,
    pending,
    upToDate: pending.length === 0,
  };
}

export function validatePostMigrationSchemaState(input: {
  tables: readonly string[];
  migrationHistoryOutput?: string | null;
  requiredMigrations?: readonly string[];
}): { appliedCount: number; tableCount: number } {
  const required = input.requiredMigrations ?? REQUIRED_MIGRATIONS;
  const tableSet = new Set(input.tables);

  if (!tableSet.has('d1_migrations')) {
    throw new Error(
      'Post-migration schema check failed: d1_migrations table is missing (D1 database has no initialized schema). Blocking Worker deployment.'
    );
  }

  const leftoverTempTables = input.tables.filter((name) => /^_mig\d+/i.test(name) || /_new$/i.test(name));
  if (leftoverTempTables.length > 0) {
    throw new Error(
      `Post-migration schema check failed: leftover migration temp tables detected (${leftoverTempTables.join(', ')}). Blocking Worker deployment.`
    );
  }

  const missingCoreTables = REQUIRED_CORE_APPLICATION_TABLES.filter((table) => !tableSet.has(table));
  if (missingCoreTables.length > 0) {
    throw new Error(
      `Post-migration schema check failed: missing required application table(s): ${missingCoreTables.join(', ')}. Blocking Worker deployment.`
    );
  }

  if (!input.migrationHistoryOutput || !input.migrationHistoryOutput.trim()) {
    throw new Error(
      'Post-migration schema check failed: d1_migrations history query returned no output. Blocking Worker deployment.'
    );
  }

  const applied = validateWranglerD1MigrationHistory(input.migrationHistoryOutput);
  const { pending } = computePendingMigrations(applied, required);
  if (pending.length > 0) {
    throw new Error(
      `Post-migration schema check failed: ${pending.length} pending migration(s) remain (${pending.join(', ')}). Blocking Worker deployment.`
    );
  }

  return {
    appliedCount: applied.length,
    tableCount: input.tables.length,
  };
}

export function runD1HistoryQuery(
  baseExecuteCommand: string[],
  runCli: CliRunnerFn
): string {
  const historyCommand = [...baseExecuteCommand];
  const commandIndex = historyCommand.indexOf('--command');
  if (commandIndex < 0 || !historyCommand[commandIndex + 1]) {
    throw new Error('Cannot safely construct the read-only D1 migration-history query.');
  }
  historyCommand[commandIndex + 1] = 'SELECT name FROM d1_migrations ORDER BY id;';

  console.log(`    $ ${historyCommand.join(' ')}`);
  const historyResult = runCli(historyCommand[0], historyCommand.slice(1));
  if (historyResult.stderr) {
    process.stderr.write(redactSecrets(historyResult.stderr));
  }
  if (historyResult.status !== 0) {
    throw new Error(
      `Remote D1 migration-history query failed with exit code ${historyResult.status ?? 'unknown'}.`
    );
  }
  return historyResult.stdout.trim();
}

export function createStage5ProofFile(params: {
  appliedCount: number;
  tableCount: number;
  env: DeployEnvironment;
  databaseName: string | null;
}): { path: string; token: string } {
  const proofToken = crypto.randomUUID();
  const proofPath = path.join(os.tmpdir(), `clareos-stage5-proof-${crypto.randomUUID()}.json`);
  fs.writeFileSync(
    proofPath,
    JSON.stringify({
      token: proofToken,
      appliedMigrations: params.appliedCount,
      tableCount: params.tableCount,
      env: params.env,
      databaseName: params.databaseName,
      verifiedAtMs: Date.now(),
    }),
    { encoding: 'utf8', mode: 0o600 }
  );
  return { path: proofPath, token: proofToken };
}

import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { redactSecrets } from '../../src/worker/crypto';
import { REQUIRED_MIGRATIONS } from '../../src/worker/d1-bootstrap';
import { type CliRunnerFn, defaultRunCli, type DeployEnvironment } from './validation';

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

export const REQUIRED_CRITICAL_INDEXES = [
  'idx_users_email',
  'idx_organizations_slug',
  'idx_org_members_org',
  'idx_sessions_token_hash',
  'idx_cf_accounts_org',
  'idx_worker_projects_org',
  'idx_deploy_batches_org',
  'idx_deployments_org',
  'idx_app_installs_org_status',
] as const;

export const REQUIRED_CRITICAL_COLUMNS: Record<string, readonly string[]> = {
  users: ['id', 'email', 'password_hash'],
  organizations: ['id', 'slug', 'owner_user_id'],
  organization_members: ['id', 'organization_id', 'user_id', 'role'],
  sessions: ['id', 'user_id', 'token_hash', 'expires_at'],
  cloudflare_accounts: ['id', 'organization_id', 'cf_account_id'],
  worker_projects: ['id', 'organization_id', 'name'],
  deployment_batches: ['id', 'organization_id', 'status'],
  application_installations: ['id', 'organization_id', 'lifecycle_status'],
};

export function parseWranglerD1Rows<T extends Record<string, unknown>>(output: string): T[] | null {
  const trimmed = output.trim();
  if (!trimmed || (!trimmed.startsWith('[') && !trimmed.startsWith('{'))) {
    return null;
  }

  let response: unknown;
  try {
    response = JSON.parse(trimmed);
  } catch {
    throw new Error('Wrangler returned malformed JSON for D1 schema inspection.');
  }

  if (!Array.isArray(response) || response.length === 0) {
    throw new Error('Wrangler returned an invalid D1 schema-inspection response.');
  }

  const rows: T[] = [];
  for (const result of response) {
    if (
      typeof result !== 'object' ||
      result === null ||
      !('success' in result) ||
      result.success !== true ||
      !('results' in result) ||
      !Array.isArray(result.results)
    ) {
      throw new Error('Wrangler returned an unsuccessful or invalid D1 schema-inspection result.');
    }
    for (const row of result.results) {
      if (typeof row === 'object' && row !== null) {
        rows.push(row as T);
      }
    }
  }

  return rows;
}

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

export function isInternalD1SystemTable(name: string): boolean {
  return /^(?:sqlite_|_cf_)/i.test(name);
}

export function validateD1MigrationTableState(
  tables: readonly string[]
): { fresh: boolean } {
  const hasMigrationTable = tables.includes('d1_migrations');
  const applicationTables = tables.filter(
    (name) => name !== 'd1_migrations' && !isInternalD1SystemTable(name)
  );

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
  indexes?: readonly string[];
  tableColumns?: Record<string, readonly string[]>;
  foreignKeyViolations?: number;
}): { appliedCount: number; tableCount: number; indexCount?: number } {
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

  if (input.indexes !== undefined) {
    const indexSet = new Set(input.indexes);
    const missingIndexes = REQUIRED_CRITICAL_INDEXES.filter((idx) => !indexSet.has(idx));
    if (missingIndexes.length > 0) {
      throw new Error(
        `Post-migration schema check failed: missing required index(es): ${missingIndexes.join(', ')}. Blocking Worker deployment.`
      );
    }
  }

  if (input.tableColumns !== undefined) {
    for (const [table, requiredCols] of Object.entries(REQUIRED_CRITICAL_COLUMNS)) {
      const actualCols = input.tableColumns[table];
      if (!actualCols) continue;
      const colSet = new Set(actualCols);
      const missingCols = requiredCols.filter((col) => !colSet.has(col));
      if (missingCols.length > 0) {
        throw new Error(
          `Post-migration schema check failed: table "${table}" is missing required column(s): ${missingCols.join(', ')}. Blocking Worker deployment.`
        );
      }
    }
  }

  if (input.foreignKeyViolations !== undefined && input.foreignKeyViolations > 0) {
    throw new Error(
      `Post-migration schema check failed: detected ${input.foreignKeyViolations} foreign key constraint violation(s). Blocking Worker deployment.`
    );
  }

  const applicationTableCount = input.tables.filter((name) => !isInternalD1SystemTable(name)).length;

  return {
    appliedCount: applied.length,
    tableCount: applicationTableCount,
    ...(input.indexes !== undefined ? { indexCount: input.indexes.length } : {}),
  };
}

function buildD1SqlCommand(baseExecuteCommand: string[], sql: string): string[] {
  const cmd = [...baseExecuteCommand];
  const commandIndex = cmd.indexOf('--command');
  if (commandIndex < 0 || !cmd[commandIndex + 1]) {
    throw new Error('Cannot safely construct the read-only D1 schema verification query.');
  }
  cmd[commandIndex + 1] = sql;
  return cmd;
}

function runD1SqlCommand(
  baseExecuteCommand: string[],
  sql: string,
  runCli: CliRunnerFn
): string {
  const cmd = buildD1SqlCommand(baseExecuteCommand, sql);

  console.log(`    $ ${cmd.join(' ')}`);
  const result = runCli(cmd[0], cmd.slice(1));
  if (result.stderr) {
    process.stderr.write(redactSecrets(result.stderr));
  }
  if (result.status !== 0) {
    throw new Error(
      `Remote D1 query "${sql.slice(0, 48)}" failed with exit code ${result.status ?? 'unknown'}.`
    );
  }
  return result.stdout.trim();
}

export function runD1HistoryQuery(
  baseExecuteCommand: string[],
  runCli: CliRunnerFn
): string {
  return runD1SqlCommand(baseExecuteCommand, 'SELECT name FROM d1_migrations ORDER BY id;', runCli);
}

export function runD1SchemaIntegrityAudit(
  baseExecuteCommand: string[],
  runCli: CliRunnerFn
): {
  indexes?: string[];
  tableColumns?: Record<string, string[]>;
  foreignKeyViolations?: number;
} {
  const indexOutput = runD1SqlCommand(
    baseExecuteCommand,
    "SELECT name FROM sqlite_schema WHERE type = 'index' AND name NOT LIKE 'sqlite_%' AND name NOT LIKE '_cf_%' ORDER BY name;",
    runCli
  );
  const indexRows = parseWranglerD1Rows<{ name?: unknown }>(indexOutput);
  if (indexRows === null) {
    return {};
  }
  const indexes = indexRows
    .map((r) => (typeof r.name === 'string' ? r.name : ''))
    .filter((name) => name.length > 0);

  const tableColumns: Record<string, string[]> = {};
  for (const tableName of Object.keys(REQUIRED_CRITICAL_COLUMNS)) {
    const colOutput = runD1SqlCommand(baseExecuteCommand, `PRAGMA table_info(${tableName});`, runCli);
    const colRows = parseWranglerD1Rows<{ name?: unknown }>(colOutput);
    if (colRows === null) {
      return { indexes };
    }
    tableColumns[tableName] = colRows
      .map((r) => (typeof r.name === 'string' ? r.name : ''))
      .filter((name) => name.length > 0);
  }

  const fkCmd = buildD1SqlCommand(baseExecuteCommand, 'PRAGMA foreign_key_check;');
  console.log(`    $ ${fkCmd.join(' ')}`);
  const fkRes = runCli(fkCmd[0], fkCmd.slice(1));
  if (fkRes.status !== 0) {
    const combinedOutput = `${fkRes.stderr || ''}\n${fkRes.stdout || ''}`;
    if (/(?:not authori[sz]ed|SQLITE_AUTH)/i.test(combinedOutput)) {
      console.log(
        '    [schema-verify] Remote D1 restricts PRAGMA foreign_key_check (SQLITE_AUTH); continuing with table, index, and column verification.'
      );
      return { indexes, tableColumns };
    }
    if (fkRes.stderr) {
      process.stderr.write(redactSecrets(fkRes.stderr));
    }
    throw new Error(
      `Remote D1 query "PRAGMA foreign_key_check;" failed with exit code ${fkRes.status ?? 'unknown'}.`
    );
  }
  if (fkRes.stderr) {
    process.stderr.write(redactSecrets(fkRes.stderr));
  }
  const fkRows = parseWranglerD1Rows<Record<string, unknown>>(fkRes.stdout.trim());
  if (fkRows === null) {
    return { indexes, tableColumns };
  }

  return {
    indexes,
    tableColumns,
    foreignKeyViolations: fkRows.length,
  };
}

export function parseWranglerD1MigrationsListOutput(output: string): {
  noPending: boolean;
  pending: string[];
} {
  const clean = output.replace(/\u001b\[[0-9;]*m/g, '').trim();
  if (!clean) {
    throw new Error('Wrangler `d1 migrations list` returned empty output; refusing to assume migration state.');
  }

  if (/no migrations to apply/i.test(clean)) {
    return { noPending: true, pending: [] };
  }

  const pending: string[] = [];
  const seen = new Set<string>();
  for (const match of clean.matchAll(/\b(\d{4}_[A-Za-z0-9_]+\.sql)\b/g)) {
    const name = match[1];
    if (!seen.has(name)) {
      seen.add(name);
      pending.push(name);
    }
  }

  if (pending.length > 0 || /migrations to be applied/i.test(clean)) {
    return { noPending: pending.length === 0, pending };
  }

  throw new Error(
    `Unrecognized output from Wrangler \`d1 migrations list\` (${clean.slice(0, 200)}).`
  );
}

export function verifyRemoteD1MigrationsApplied(params: {
  databaseName: string;
  env: DeployEnvironment;
  resolvedConfigPath: string | null;
  runCli?: CliRunnerFn;
}): { pending: string[]; verified: boolean } {
  const runCli = params.runCli ?? defaultRunCli;
  const envArgs = params.env === 'production' ? [] : ['--env', params.env];
  const cfgArgs = params.resolvedConfigPath ? ['--config', params.resolvedConfigPath] : [];

  const listRes = runCli('bunx', [
    '--no-install',
    'wrangler',
    'd1',
    'migrations',
    'list',
    params.databaseName,
    '--remote',
    ...cfgArgs,
    ...envArgs,
  ]);
  if (listRes.status !== 0) {
    throw new Error(
      `Failed to verify remote D1 migrations list on ${params.databaseName} (${redactSecrets((listRes.stderr || listRes.stdout || '').trim())}).`
    );
  }

  const listOut = parseWranglerD1MigrationsListOutput(`${listRes.stdout || ''}\n${listRes.stderr || ''}`);
  if (!listOut.noPending || listOut.pending.length > 0) {
    throw new Error(
      `Remote D1 database "${params.databaseName}" has pending migration(s): ${listOut.pending.join(', ')}`
    );
  }

  const execBase = [
    'bunx',
    '--no-install',
    'wrangler',
    'd1',
    'execute',
    params.databaseName,
    '--remote',
    '--json',
    '--command',
    'SELECT name FROM d1_migrations ORDER BY id;',
    ...cfgArgs,
    ...envArgs,
  ];

  const histRes = runCli(execBase[0], execBase.slice(1));
  if (histRes.status !== 0) {
    throw new Error(
      `Failed to query remote d1_migrations history on "${params.databaseName}" (${redactSecrets((histRes.stderr || histRes.stdout || '').trim())}).`
    );
  }

  const extractVerifyD1Rows = <T extends Record<string, unknown>>(output: string): T[] => {
    const parsed = JSON.parse(output.trim()) as unknown;
    if (!Array.isArray(parsed) || parsed.length === 0) {
      throw new Error('Wrangler returned an invalid D1 schema-inspection response.');
    }
    const rows: T[] = [];
    for (const item of parsed) {
      if (
        typeof item !== 'object' ||
        item === null ||
        (item as { success?: unknown }).success === false ||
        !Array.isArray((item as { results?: unknown }).results)
      ) {
        throw new Error('Wrangler returned an unsuccessful or invalid D1 schema-inspection result.');
      }
      for (const row of (item as { results: unknown[] }).results) {
        if (typeof row === 'object' && row !== null) {
          rows.push(row as T);
        }
      }
    }
    return rows;
  };

  const histRows = extractVerifyD1Rows<{ name?: unknown }>(histRes.stdout || '');
  const appliedSet = new Set(
    histRows.map((r) => (typeof r.name === 'string' ? r.name : '')).filter((n) => n.length > 0)
  );
  const missing = REQUIRED_MIGRATIONS.filter((m) => !appliedSet.has(m));
  if (missing.length > 0) {
    throw new Error(
      `Remote D1 database "${params.databaseName}" is missing ${missing.length} required migration(s): ${missing.join(', ')}`
    );
  }

  const failedCmd = execBase.map((arg) =>
    arg.startsWith('SELECT name FROM d1_migrations')
      ? "SELECT COUNT(*) AS failed_count FROM _wm_migrations WHERE status = 'failed';"
      : arg
  );
  const failedRes = runCli(failedCmd[0], failedCmd.slice(1));
  if (failedRes.status === 0 && (failedRes.stdout || '').trim()) {
    const failedRows = extractVerifyD1Rows<{ failed_count?: unknown }>(failedRes.stdout || '');
    const failedCount = Number(failedRows?.[0]?.failed_count ?? 0);
    if (Number.isFinite(failedCount) && failedCount > 0) {
      throw new Error(
        `Remote D1 database "${params.databaseName}" has ${failedCount} failed migration record(s) in _wm_migrations.`
      );
    }
  }

  return { pending: [], verified: true };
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

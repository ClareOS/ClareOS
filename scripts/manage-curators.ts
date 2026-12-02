import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { LocalD1Database } from '../src/runtime/d1-sqlite';
import {
  provisionCatalogCurator,
  revokeCatalogCuratorAccess,
  type PlatformCuratorRow,
} from '../src/worker/services/catalog-curator-service';
import type { WorkerEnv } from '../src/worker/types';

function readFlag(args: string[], name: string): string | undefined {
  const prefix = `--${name}=`;
  const direct = args.find((a) => a.startsWith(prefix));
  if (direct) return direct.slice(prefix.length);
  const idx = args.indexOf(`--${name}`);
  if (idx >= 0 && args[idx + 1] && !args[idx + 1].startsWith('--')) {
    return args[idx + 1];
  }
  return undefined;
}

function createCliEnv(dbPath: string): WorkerEnv {
  const migrationsDir = path.resolve(process.cwd(), 'migrations');
  const db = new LocalD1Database(dbPath);
  db.applyMigrations(migrationsDir);
  return {
    DB: db,
    APP_KV: {
      get: async () => null,
      put: async () => undefined,
      delete: async () => undefined,
    },
    SOURCE_BUCKET: {
      get: async () => null,
      put: async () => undefined,
      delete: async () => undefined,
      list: async () => ({ objects: [] }),
    },
    ENCRYPTION_KEY: 'cli-curator-management-noop-key',
  };
}

export async function runManageCuratorsCli(argv: string[]): Promise<number> {
  const command = argv[0];
  const dbPath = readFlag(argv, 'db') || path.resolve(process.cwd(), '.data/worker-manager.db');

  if (!command || !['list', 'grant', 'revoke'].includes(command)) {
    console.error(
      'Usage: tsx scripts/manage-curators.ts <list|grant|revoke> [--user-id=<id> | --email=<email>] [--by=<operator>] [--reason=<text>] [--notes=<text>] [--db=<path>]'
    );
    return 1;
  }

  const env = createCliEnv(dbPath);

  if (command === 'list') {
    const rows = await env.DB.prepare(
      `SELECT c.*, u.email, u.full_name, u.email_verified
       FROM platform_catalog_curators c
       LEFT JOIN users u ON u.id = c.user_id
       ORDER BY c.updated_at DESC`
    ).all<
      PlatformCuratorRow & { email?: string; full_name?: string; email_verified?: number }
    >();

    if (rows.results.length === 0) {
      console.log('No database-provisioned platform catalog curators found.');
      return 0;
    }

    for (const r of rows.results) {
      console.log(
        `${r.user_id} | ${r.status.toUpperCase()} | ${r.email || 'unknown'} | verified=${r.email_verified === 1 ? 'yes' : 'no'} | source=${r.provision_source} | by=${r.provisioned_by}`
      );
    }
    return 0;
  }

  let userId = readFlag(argv, 'user-id')?.trim();
  const email = readFlag(argv, 'email')?.trim().toLowerCase();

  if (!userId && email) {
    const userRow = await env.DB.prepare(`SELECT id FROM users WHERE LOWER(email) = ?`)
      .bind(email)
      .first<{ id: string }>();
    if (!userRow) {
      console.error(`User with email "${email}" was not found.`);
      return 1;
    }
    userId = userRow.id;
  }

  if (!userId) {
    console.error('Either --user-id=<id> or --email=<email> is required.');
    return 1;
  }

  // Note: --by supplies an unauthenticated operator label (CLI trust derives from host/DB access control).
  const operator = readFlag(argv, 'by')?.trim() || process.env.USER || 'platform_operator_cli';

  if (command === 'grant') {
    const notes = readFlag(argv, 'notes') || 'Provisioned via operator CLI bootstrap.';
    const row = await provisionCatalogCurator(env, {
      userId,
      provisionedBy: operator,
      provisionSource: 'cli_bootstrap',
      notes,
    });
    console.log(
      `Granted platform catalog curator privileges to ${row.user_id} (status=${row.status}, by=${row.provisioned_by}).`
    );
    return 0;
  }

  if (command === 'revoke') {
    const reason = readFlag(argv, 'reason') || 'Revoked by platform operator via CLI';
    const row = await revokeCatalogCuratorAccess(env, {
      userId,
      revokedBy: operator,
      reason,
    });
    console.log(
      `Revoked platform catalog curator privileges for ${row.user_id} (status=${row.status}, by=${row.revoked_by}).`
    );
    return 0;
  }

  return 1;
}

const isDirectEntry =
  typeof process !== 'undefined' &&
  Boolean(process.argv[1]) &&
  path.resolve(process.argv[1]) === path.resolve(fileURLToPath(import.meta.url));

if (isDirectEntry) {
  runManageCuratorsCli(process.argv.slice(2))
    .then((code) => process.exit(code))
    .catch((err) => {
      console.error(err instanceof Error ? err.message : String(err));
      process.exit(1);
    });
}

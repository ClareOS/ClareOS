import { execFileSync, spawnSync } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';
import { REQUIRED_MIGRATIONS } from '../src/worker/d1-bootstrap';

export interface WranglerBuildGateInput {
  env: Record<string, string | undefined>;
  ancestorCommands?: string[];
  nowMs?: number;
}

export interface WranglerBuildGateResult {
  allowed: boolean;
  mode: 'stage5-verified' | 'dry-run';
  reason: string;
}

export function collectAncestorProcessCommands(startPid: number = process.ppid, maxDepth = 6): string[] {
  const commands: string[] = [];
  let currentPid = startPid;
  for (let i = 0; i < maxDepth && Number.isInteger(currentPid) && currentPid > 1; i++) {
    try {
      const output = execFileSync('ps', ['-o', 'ppid=,args=', '-p', String(currentPid)], {
        encoding: 'utf8',
        stdio: ['ignore', 'pipe', 'ignore'],
      }).trim();
      if (!output) break;
      const match = output.match(/^(\d+)\s+(.*)$/);
      if (!match) break;
      const parentPid = Number(match[1]);
      const cmdLine = match[2].trim();
      if (cmdLine) commands.push(cmdLine);
      if (!Number.isInteger(parentPid) || parentPid === currentPid) break;
      currentPid = parentPid;
    } catch {
      break;
    }
  }
  return commands;
}

export function evaluateWranglerBuildGate(input: WranglerBuildGateInput): WranglerBuildGateResult {
  const { env } = input;
  const nowMs = input.nowMs ?? Date.now();

  if (env.CF_PAGES === '1') {
    throw new Error(
      'Blocked Cloudflare Pages build: ClareOS is a Cloudflare Worker with D1/KV/R2 bindings and must deploy via Cloudflare Workers Builds (`bun run deploy:workers-ci`) or `bun run deploy -- --approve-migrations`.'
    );
  }

  const proofFile = env.CLAREOS_STAGE5_PROOF_FILE?.trim();
  const proofToken = env.CLAREOS_STAGE5_PROOF_TOKEN?.trim();
  if (proofFile && proofToken) {
    if (!fs.existsSync(proofFile)) {
      throw new Error(
        `Blocked Wrangler deployment: Stage 5 schema-verification proof file "${proofFile}" does not exist.`
      );
    }
    let parsed: {
      token?: unknown;
      appliedMigrations?: unknown;
      verifiedAtMs?: unknown;
      env?: unknown;
      databaseName?: unknown;
    };
    try {
      parsed = JSON.parse(fs.readFileSync(proofFile, 'utf8'));
    } catch {
      throw new Error('Blocked Wrangler deployment: unreadable Stage 5 schema-verification proof.');
    }
    if (parsed.token !== proofToken) {
      throw new Error('Blocked Wrangler deployment: Stage 5 proof token mismatch.');
    }
    if (
      typeof parsed.appliedMigrations !== 'number' ||
      parsed.appliedMigrations < REQUIRED_MIGRATIONS.length
    ) {
      throw new Error(
        `Blocked Wrangler deployment: Stage 5 verified only ${String(parsed.appliedMigrations)}/${REQUIRED_MIGRATIONS.length} migrations.`
      );
    }
    if (typeof parsed.verifiedAtMs !== 'number' || nowMs - parsed.verifiedAtMs > 10 * 60 * 1000 || parsed.verifiedAtMs > nowMs + 60_000) {
      throw new Error('Blocked Wrangler deployment: Stage 5 schema-verification proof has expired.');
    }
    return {
      allowed: true,
      mode: 'stage5-verified',
      reason: `Stage 5 D1 schema proof verified (${parsed.appliedMigrations}/${REQUIRED_MIGRATIONS.length} migrations for ${String(parsed.env)}:${String(parsed.databaseName)}).`,
    };
  }

  if (env.CLAREOS_WRANGLER_DRY_RUN === '1') {
    const ancestors = input.ancestorCommands ?? collectAncestorProcessCommands();
    const isWranglerDryRun = ancestors.some((cmd) => /wrangler/i.test(cmd) && /--dry-run\b/.test(cmd));
    if (isWranglerDryRun) {
      return {
        allowed: true,
        mode: 'dry-run',
        reason: 'Wrangler dry-run bundle validation permitted without live upload.',
      };
    }
    throw new Error(
      'Blocked Wrangler build: CLAREOS_WRANGLER_DRY_RUN=1 is only valid when invoked by `wrangler deploy --dry-run`.'
    );
  }

  if (env.WORKERS_CI === '1' || env.CF_WORKERS_CI === '1') {
    throw new Error(
      'Blocked unverified Cloudflare Workers Builds deployment: running bare `wrangler deploy` bypasses D1 migrations and Stage 5 schema verification. Set the Cloudflare Workers Builds Deploy Command to `bun run deploy:workers-ci`.'
    );
  }

  throw new Error(
    'Blocked direct `wrangler deploy`: production and environment deployments cannot bypass D1 migration and Stage 5 post-migration schema verification. Run `bun run deploy -- --approve-migrations` or configure Cloudflare Workers Builds Deploy Command as `bun run deploy:workers-ci`.'
  );
}

function main(): void {
  const gate = evaluateWranglerBuildGate({ env: process.env });
  console.log(`[wrangler-build-guard] ${gate.reason}`);
  const viteBin = path.resolve(process.cwd(), 'node_modules', '.bin', 'vite');
  const cmd = fs.existsSync(viteBin) ? viteBin : 'vite';
  const res = spawnSync(cmd, ['build'], {
    cwd: process.cwd(),
    stdio: 'inherit',
    shell: false,
  });
  if (res.status !== 0) {
    process.exit(res.status ?? 1);
  }
}

const isDirectEntry =
  typeof process !== 'undefined' &&
  Boolean(process.argv[1]) &&
  path.resolve(process.argv[1]).endsWith('wrangler-build-guard.ts');

if (isDirectEntry) {
  try {
    main();
  } catch (err) {
    console.error(`[wrangler-build-guard] ${err instanceof Error ? err.message : String(err)}`);
    process.exit(1);
  }
}

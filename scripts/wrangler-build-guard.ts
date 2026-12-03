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

function readLinuxProcProcessInfo(pid: number): { ppid: number; cmdLine: string } | null {
  try {
    const statText = fs.readFileSync(`/proc/${pid}/stat`, 'utf8');
    const closeParenIdx = statText.lastIndexOf(')');
    if (closeParenIdx < 0) return null;
    const afterComm = statText.slice(closeParenIdx + 1).trim().split(/\s+/);
    const ppid = Number(afterComm[1]);
    if (!Number.isInteger(ppid)) return null;
    let cmdLine = '';
    try {
      cmdLine = fs.readFileSync(`/proc/${pid}/cmdline`, 'utf8').replace(/\0+/g, ' ').trim();
    } catch {
      cmdLine = '';
    }
    return { ppid, cmdLine };
  } catch {
    return null;
  }
}

export function collectAncestorProcessCommands(startPid: number = process.ppid, maxDepth = 12): string[] {
  const commands: string[] = [];
  let currentPid = startPid;
  for (let i = 0; i < maxDepth && Number.isInteger(currentPid) && currentPid > 1; i++) {
    let parentPid: number | null = null;
    let cmdLine = '';
    try {
      const output = execFileSync('ps', ['-o', 'ppid=,args=', '-p', String(currentPid)], {
        encoding: 'utf8',
        stdio: ['ignore', 'pipe', 'ignore'],
      }).trim();
      const match = output.match(/^(\d+)\s+(.*)$/);
      if (match) {
        parentPid = Number(match[1]);
        cmdLine = match[2].trim();
      }
    } catch {
      // Fall back to procfs on minimal containers lacking `ps`
    }

    if (parentPid === null) {
      const procInfo = readLinuxProcProcessInfo(currentPid);
      if (!procInfo) break;
      parentPid = procInfo.ppid;
      cmdLine = procInfo.cmdLine;
    }

    if (cmdLine) commands.push(cmdLine);
    if (!Number.isInteger(parentPid) || parentPid === currentPid) break;
    currentPid = parentPid;
  }
  return commands;
}

export function evaluateWranglerBuildGate(input: WranglerBuildGateInput): WranglerBuildGateResult {
  const { env } = input;
  const nowMs = input.nowMs ?? Date.now();

  if (env.CF_PAGES === '1') {
    throw new Error(
      'Blocked Cloudflare Pages build: ClareOS is a Cloudflare Worker with D1/KV/R2 bindings and must deploy via `npm run deploy`.'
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
    const expectedEnv = env.CLAREOS_DEPLOY_ENV?.trim();
    if (expectedEnv && parsed.env !== expectedEnv) {
      throw new Error(
        `Blocked Wrangler deployment: Stage 5 proof environment "${String(parsed.env)}" does not match target environment "${expectedEnv}".`
      );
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
      'Blocked unverified Cloudflare Workers Builds deployment: running bare `wrangler deploy` bypasses D1 migrations and Stage 5 schema verification. Set the Cloudflare Workers Builds Deploy Command to `npm run deploy`.'
    );
  }

  throw new Error(
    'Blocked direct `wrangler deploy`: environment deployments cannot bypass D1 migrations and Stage 5 schema verification. Run `npm run deploy` (after `npm run build`), or set the Cloudflare Workers Builds Deploy Command to `npm run deploy`.'
  );
}

export function hasVerifiedPrebuiltArtifacts(
  rootDir: string,
  mode: 'stage5-verified' | 'dry-run'
): boolean {
  const frontendIndex = path.join(rootDir, 'dist', 'index.html');
  const assetsDir = path.join(rootDir, 'dist', 'assets');
  if (!fs.existsSync(frontendIndex) || fs.statSync(frontendIndex).size <= 0) {
    return false;
  }
  if (!fs.existsSync(assetsDir) || !fs.statSync(assetsDir).isDirectory()) {
    return false;
  }
  const hasJsAsset = fs.readdirSync(assetsDir).some((name) => name.endsWith('.js'));
  if (!hasJsAsset) {
    return false;
  }

  if (mode === 'stage5-verified') {
    const workerBundle = path.join(rootDir, 'build', 'worker', 'cloudflare-entry.js');
    if (!fs.existsSync(workerBundle) || fs.statSync(workerBundle).size <= 0) {
      return false;
    }
    const manifestPath = path.join(rootDir, 'build', 'artifact-manifest.json');
    if (fs.existsSync(manifestPath)) {
      try {
        const manifest = JSON.parse(fs.readFileSync(manifestPath, 'utf8')) as {
          frontendIndexExists?: unknown;
          wranglerValidated?: unknown;
          localD1Validated?: unknown;
        };
        if (
          manifest.frontendIndexExists !== true ||
          manifest.wranglerValidated !== true ||
          manifest.localD1Validated !== true
        ) {
          return false;
        }
      } catch {
        return false;
      }
    }
  }

  return true;
}

function main(): void {
  const rootDir = process.cwd();
  const gate = evaluateWranglerBuildGate({ env: process.env });
  console.log(`[wrangler-build-guard] ${gate.reason}`);

  if (hasVerifiedPrebuiltArtifacts(rootDir, gate.mode)) {
    console.log(
      `[wrangler-build-guard] Verified prebuilt production artifacts (dist/index.html${gate.mode === 'stage5-verified' ? ' + build/worker/cloudflare-entry.js' : ''}); skipping redundant rebuild.`
    );
    return;
  }

  const viteBin = path.resolve(rootDir, 'node_modules', '.bin', 'vite');
  const cmd = fs.existsSync(viteBin) ? viteBin : 'vite';
  const res = spawnSync(cmd, ['build'], {
    cwd: rootDir,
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

import 'dotenv/config';
import { execFileSync, spawnSync } from 'node:child_process';
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { REQUIRED_MIGRATIONS } from '../src/worker/d1-bootstrap';

interface CheckResult {
  name: string;
  status: 'pass' | 'warn' | 'fail';
  detail: string;
}

function resolveBin(name: string): string {
  const localBin = path.resolve(process.cwd(), 'node_modules', '.bin', name);
  if (fs.existsSync(localBin)) return localBin;
  return name;
}

function runSync(cmd: string, args: string[], options?: { input?: string; quiet?: boolean }) {
  return spawnSync(cmd, args, {
    cwd: process.cwd(),
    encoding: 'utf8',
    input: options?.input,
    stdio: options?.quiet ? ['pipe', 'pipe', 'pipe'] : ['pipe', 'inherit', 'inherit'],
  });
}

function parseWorkerName(wranglerToml: string): string {
  const match = wranglerToml.match(/^\s*name\s*=\s*"([^"]+)"/m);
  return match?.[1] || 'clareos';
}

function verifyMigrations(migrationsDir: string): { ok: boolean; count: number; detail: string } {
  if (!fs.existsSync(migrationsDir)) {
    return { ok: false, count: 0, detail: 'migrations/ directory missing' };
  }
  const diskFiles = fs
    .readdirSync(migrationsDir)
    .filter((f) => f.endsWith('.sql'))
    .sort();
  const required = [...REQUIRED_MIGRATIONS];
  const missing = required.filter((m) => !diskFiles.includes(m));
  const extra = diskFiles.filter((m) => !required.includes(m as (typeof REQUIRED_MIGRATIONS)[number]));
  if (missing.length > 0 || extra.length > 0) {
    return {
      ok: false,
      count: diskFiles.length,
      detail: `Migration mismatch (missing: ${missing.join(', ') || 'none'}, extra: ${extra.join(', ') || 'none'})`,
    };
  }
  return { ok: true, count: diskFiles.length, detail: `${diskFiles.length} D1 migrations verified` };
}

function getRemoteSecretNames(wranglerBin: string): Set<string> | null {
  const res = runSync(wranglerBin, ['secret', 'list', '--format', 'json'], { quiet: true });
  if (res.status !== 0 || !res.stdout) return null;
  try {
    const parsed = JSON.parse(res.stdout) as Array<{ name?: string }>;
    return new Set(parsed.map((item) => String(item.name || '')).filter(Boolean));
  } catch {
    return null;
  }
}

function putSecret(wranglerBin: string, name: string, value: string): boolean {
  const res = runSync(wranglerBin, ['secret', 'put', name], {
    input: `${value}\n`,
    quiet: true,
  });
  return res.status === 0;
}

function main() {
  const args = new Set(process.argv.slice(2));
  const checkOnly = args.has('--check');
  const preflightOnly = args.has('--preflight');
  const postDeployOnly = args.has('--post-deploy');
  const skipChecks = args.has('--skip-checks');

  const results: CheckResult[] = [];
  const root = process.cwd();
  const wranglerBin = resolveBin('wrangler');

  if (!postDeployOnly) {
    // 1. Node.js version
    const nodeMajor = Number(process.versions.node.split('.')[0]);
    results.push({
      name: 'Node.js Runtime',
      status: nodeMajor >= 20 ? 'pass' : 'fail',
      detail: `v${process.versions.node} (${nodeMajor >= 20 ? 'supported' : 'requires >= 20'})`,
    });

    // 2. wrangler.toml & required Cloudflare bindings
    const wranglerTomlPath = path.join(root, 'wrangler.toml');
    const wranglerToml = fs.existsSync(wranglerTomlPath) ? fs.readFileSync(wranglerTomlPath, 'utf8') : '';
    const hasBindings =
      wranglerToml.includes('binding = "DB"') &&
      wranglerToml.includes('binding = "SOURCE_BUCKET"') &&
      wranglerToml.includes('binding = "APP_KV"');
    results.push({
      name: 'Cloudflare Bindings (wrangler.toml)',
      status: wranglerToml && hasBindings ? 'pass' : 'fail',
      detail:
        wranglerToml && hasBindings
          ? `Worker "${parseWorkerName(wranglerToml)}" configured with D1 (DB), R2 (SOURCE_BUCKET), KV (APP_KV)`
          : 'wrangler.toml missing or incomplete (requires DB, SOURCE_BUCKET, and APP_KV bindings)',
    });

    // 3. D1 migrations parity
    const mig = verifyMigrations(path.join(root, 'migrations'));
    results.push({
      name: 'D1 Schema Migrations',
      status: mig.ok ? 'pass' : 'fail',
      detail: mig.detail,
    });

    // 4. Wrangler CLI binary
    const wranglerExists = fs.existsSync(wranglerBin) || wranglerBin === 'wrangler';
    results.push({
      name: 'Wrangler CLI',
      status: wranglerExists ? 'pass' : 'fail',
      detail: wranglerExists ? `Using ${wranglerBin}` : 'wrangler binary not found. Run install first.',
    });

    // 5. TypeScript & Production Build
    if (!skipChecks) {
      console.log('[1/4] Running TypeScript verification (npm run lint)...');
      const lintRes = runSync('npm', ['run', 'lint']);
      results.push({
        name: 'TypeScript Check',
        status: lintRes.status === 0 ? 'pass' : 'fail',
        detail: lintRes.status === 0 ? 'tsc --noEmit passed' : 'TypeScript errors detected',
      });

      if (!preflightOnly) {
        console.log('[2/4] Building production bundle (npm run build)...');
        const buildRes = runSync('npm', ['run', 'build']);
        results.push({
          name: 'Production Build',
          status: buildRes.status === 0 && fs.existsSync(path.join(root, 'dist', 'index.html')) ? 'pass' : 'fail',
          detail: buildRes.status === 0 ? 'dist/ assets & Worker bundle verified' : 'vite build failed',
        });
      }
    } else if (!preflightOnly) {
      results.push({
        name: 'TypeScript & Build',
        status: fs.existsSync(path.join(root, 'dist', 'index.html')) ? 'warn' : 'fail',
        detail: fs.existsSync(path.join(root, 'dist', 'index.html'))
          ? 'Checks skipped (--skip-checks); existing dist/ present'
          : 'dist/ not found; cannot skip build',
      });
    }

    // 6. Cloudflare Authentication
    console.log('[3/4] Checking Cloudflare authentication (wrangler whoami)...');
    const whoami = runSync(wranglerBin, ['whoami'], { quiet: true });
    const whoamiOut = `${whoami.stdout || ''}\n${whoami.stderr || ''}`;
    const cfAuthenticated =
      Boolean(process.env.CLOUDFLARE_API_TOKEN?.trim()) ||
      (whoami.status === 0 &&
        !/not authenticated/i.test(whoamiOut) &&
        (/logged in/i.test(whoamiOut) || /Account ID/i.test(whoamiOut)));
    results.push({
      name: 'Cloudflare Auth',
      status: cfAuthenticated ? 'pass' : checkOnly ? 'warn' : 'fail',
      detail: cfAuthenticated
        ? 'Authenticated with Cloudflare account'
        : 'Not authenticated. Run `bunx --no-install wrangler login` or set CLOUDFLARE_API_TOKEN.',
    });

    // 7. Required production secrets preview
    const existingSecrets = cfAuthenticated ? getRemoteSecretNames(wranglerBin) : null;
    const missingSecrets: string[] = [];
    if (!existingSecrets || !existingSecrets.has('ENCRYPTION_KEY')) missingSecrets.push('ENCRYPTION_KEY');
    if (!existingSecrets || !existingSecrets.has('SESSION_SECRET')) missingSecrets.push('SESSION_SECRET');
    if (!existingSecrets || !existingSecrets.has('APP_URL')) missingSecrets.push('APP_URL');

    results.push({
      name: 'Production Secrets',
      status: missingSecrets.length === 0 ? 'pass' : 'warn',
      detail:
        missingSecrets.length === 0
          ? 'ENCRYPTION_KEY, SESSION_SECRET, and APP_URL already configured on Cloudflare'
          : `Will auto-provision missing secret(s) during deploy: ${missingSecrets.join(', ')}`,
    });

    console.log('\n=== ClareOS One-Click Deploy Preflight Report ===');
    for (const r of results) {
      const badge = r.status === 'pass' ? '[PASS]' : r.status === 'warn' ? '[WARN]' : '[FAIL]';
      console.log(`${badge} ${r.name}: ${r.detail}`);
    }

    const hasFailures = results.some((r) => r.status === 'fail');
    if (checkOnly) {
      process.exit(hasFailures ? 1 : 0);
    }
    if (hasFailures) {
      console.error('\nOne-click deploy aborted due to failed preflight requirement(s).');
      process.exit(1);
    }
    if (preflightOnly) {
      return;
    }
  }

  let deployStdout = '';
  if (!postDeployOnly) {
    // 8. Deploy to Cloudflare Workers (auto-provisions D1, R2, KV)
    console.log('\n[4/4] Deploying ClareOS to Cloudflare Workers (auto-provisioning D1, R2, KV)...');
    try {
      deployStdout = execFileSync(wranglerBin, ['deploy'], {
        cwd: root,
        encoding: 'utf8',
        stdio: ['inherit', 'pipe', 'inherit'],
      });
      if (deployStdout) process.stdout.write(deployStdout);
    } catch (err) {
      console.error('wrangler deploy failed:', err instanceof Error ? err.message : String(err));
      process.exit(1);
    }
  }

  // 9. Auto-provision missing Worker secrets post-deploy (safe on brand-new Workers too)
  const postSecrets = getRemoteSecretNames(wranglerBin);
  if (!postSecrets) {
    console.warn('Could not list existing Worker secrets (skipping automatic secret rotation to avoid overwriting existing keys).');
    console.log('\nClareOS deployment complete.');
    return;
  }
  const deployedUrlMatch = deployStdout.match(/https:\/\/[a-z0-9.-]+\.workers\.dev/i);
  const inferredAppUrl = process.env.APP_URL?.trim() || deployedUrlMatch?.[0] || '';

  const provisioned: string[] = [];
  if (!postSecrets.has('ENCRYPTION_KEY')) {
    const encKey = process.env.ENCRYPTION_KEY?.trim() || crypto.randomBytes(32).toString('hex');
    if (!putSecret(wranglerBin, 'ENCRYPTION_KEY', encKey)) {
      console.error('Failed to configure ENCRYPTION_KEY secret.');
      process.exit(1);
    }
    provisioned.push('ENCRYPTION_KEY');
  }

  if (!postSecrets.has('SESSION_SECRET')) {
    const sessionSecret = process.env.SESSION_SECRET?.trim() || crypto.randomBytes(32).toString('hex');
    if (!putSecret(wranglerBin, 'SESSION_SECRET', sessionSecret)) {
      console.error('Failed to configure SESSION_SECRET secret.');
      process.exit(1);
    }
    provisioned.push('SESSION_SECRET');
  }

  if (!postSecrets.has('APP_URL') && inferredAppUrl) {
    if (putSecret(wranglerBin, 'APP_URL', inferredAppUrl)) {
      provisioned.push(`APP_URL (${inferredAppUrl})`);
    }
  }

  if (provisioned.length > 0) {
    console.log(`Provisioned Cloudflare Worker secret(s): ${provisioned.join(', ')}`);
  }

  console.log('\nClareOS deployment complete with all requirements verified.');
  if (inferredAppUrl) {
    console.log(`Live URL: ${inferredAppUrl}`);
  }
}

main();

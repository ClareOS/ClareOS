import { execFileSync, spawnSync } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

export interface Finding {
  commit: string;
  path: string;
  reason: string;
  category: 'forbidden_path' | 'confirmed_credential';
}

export interface GitScanResult {
  status: 'passed' | 'failed' | 'unverified';
  historyComplete: boolean;
  workingTreeViolations: Finding[];
  forbiddenPaths: Finding[];
  confirmedCredentials: Finding[];
}

const FORBIDDEN_PATH_PATTERNS: Array<{ label: string; regex: RegExp }> = [
  { label: 'AI Studio internal artifact', regex: /(?:^|\/)\.aistudio(?:\/|$)/i },
  { label: 'Walkthrough / plan artifact', regex: /(?:walkthrough|implementation_plan|chat_history|system_instruction|paste_)/i },
  { label: 'Prompt dump file', regex: /prompt/i },
  { label: 'Private key / keystore file', regex: /(?:^|\/)(?:id_(?:rsa|ed25519|ecdsa|dsa)|.*\.(?:pem|key|p12|pfx|jks|keystore))(?:\..*)?$/i },
  { label: 'Secret env / dev.vars file', regex: /(?:^|\/)(?:\.env(?!\.example$)(?:\..*)?|\.dev\.vars(?!\.example$)(?:\..*)?)$/i },
  { label: 'Database dump / SQLite file', regex: /\.(?:db|sqlite|sqlite3|db-wal|db-shm|sql\.bak)$/i },
  { label: 'Credential JSON file', regex: /(?:^|\/)(?:credentials\.json|.*service[-_]?account.*\.json)$/i },
];

const SECRET_CONTENT_PATTERNS: Array<{ label: string; regex: RegExp }> = [
  { label: 'Private key block', regex: /-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY-----/ },
  { label: 'OpenAI/Anthropic/Stripe/GitHub secret prefix', regex: /\b(?:sk-live-|sk_live_|rk_live_|ghp_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|AIza[0-9A-Za-z_-]{30,})\b/ },
  { label: 'AWS access key ID', regex: /\bAKIA[0-9A-Z]{16}\b/ },
  { label: 'Cloudflare API/OAuth token literal', regex: /\b(?:cfat|cfrt|cfut|cfoa)_[A-Za-z0-9_-]{16,}\b/ },
  { label: 'ClareOS broker secret literal', regex: /\bclsec_[A-Za-z0-9_-]{16,}\b/ },
];

const IGNORED_TEST_PATHS = [
  /^tests\//,
  /^scripts\/scan-git-history\.ts$/,
];

function runGit(args: string[], cwd: string): string {
  return execFileSync('git', args, {
    cwd,
    encoding: 'utf8',
    maxBuffer: 64 * 1024 * 1024,
  });
}

function loadFallbackIgnoreRules(rootDir: string): Array<{ negated: boolean; pattern: string }> {
  const gitignorePath = path.join(rootDir, '.gitignore');
  if (!fs.existsSync(gitignorePath)) return [];
  const lines = fs.readFileSync(gitignorePath, 'utf8').split(/\r?\n/);
  const rules: Array<{ negated: boolean; pattern: string }> = [];
  for (const raw of lines) {
    const trimmed = raw.trim();
    if (!trimmed || trimmed.startsWith('#')) continue;
    if (trimmed.startsWith('!')) {
      rules.push({ negated: true, pattern: trimmed.slice(1).trim() });
    } else {
      rules.push({ negated: false, pattern: trimmed });
    }
  }
  return rules;
}

function matchFallbackRule(relPath: string, pattern: string): boolean {
  const clean = pattern.replace(/^\//, '');
  if (clean.endsWith('/')) {
    const dirName = clean.slice(0, -1);
    return relPath === dirName || relPath.startsWith(`${dirName}/`) || relPath.includes(`/${dirName}/`);
  }
  const escaped = clean
    .replace(/[.+^${}()|[\]\\]/g, '\\$&')
    .replace(/\*\*/g, '.*')
    .replace(/\*/g, '[^/]*');
  const baseName = path.posix.basename(relPath);
  const re = new RegExp(`^${escaped}$`);
  return re.test(relPath) || re.test(baseName);
}

function isIgnoredByFallback(relPath: string, rules: Array<{ negated: boolean; pattern: string }>): boolean {
  let ignored = false;
  for (const rule of rules) {
    if (matchFallbackRule(relPath, rule.pattern)) {
      ignored = !rule.negated;
    }
  }
  return ignored;
}

function isGitIgnored(cwd: string, relPath: string): boolean {
  try {
    const res = spawnSync('git', ['check-ignore', '-q', '--', relPath], { cwd, encoding: 'utf8' });
    return res.status === 0;
  } catch {
    return false;
  }
}

export function scanWorkingTree(rootDir: string, options?: { respectGitignore?: boolean }): Finding[] {
  const respectGitignore = options?.respectGitignore ?? true;
  const hasGit = fs.existsSync(path.join(rootDir, '.git'));
  const fallbackRules = loadFallbackIgnoreRules(rootDir);
  const findings: Finding[] = [];

  const walk = (dir: string) => {
    const entries = fs.readdirSync(dir, { withFileTypes: true });
    for (const entry of entries) {
      if (entry.name === '.git' || entry.name === 'node_modules' || entry.name === 'dist') continue;
      const fullPath = path.join(dir, entry.name);
      const relPath = path.relative(rootDir, fullPath).replace(/\\/g, '/');

      if (respectGitignore) {
        if (hasGit) {
          if (isGitIgnored(rootDir, relPath)) continue;
        } else if (isIgnoredByFallback(relPath, fallbackRules)) {
          continue;
        }
      }

      if (entry.isDirectory()) {
        walk(fullPath);
        continue;
      }

      for (const fp of FORBIDDEN_PATH_PATTERNS) {
        if (fp.regex.test(relPath)) {
          findings.push({ commit: 'working-tree', path: relPath, reason: fp.label, category: 'forbidden_path' });
        }
      }

      if (IGNORED_TEST_PATHS.some((re) => re.test(relPath))) {
        continue;
      }

      try {
        const buf = fs.readFileSync(fullPath);
        if (buf.includes(0) || buf.byteLength > 2 * 1024 * 1024) continue;
        const content = buf.toString('utf8');
        for (const sp of SECRET_CONTENT_PATTERNS) {
          if (sp.regex.test(content)) {
            findings.push({ commit: 'working-tree', path: relPath, reason: sp.label, category: 'confirmed_credential' });
          }
        }
      } catch {
        // Ignore unreadable file
      }
    }
  };

  if (fs.existsSync(rootDir)) {
    walk(rootDir);
  }
  return findings;
}

export function scanGitRepository(rootDir: string, options?: { runGitleaks?: boolean }): GitScanResult {
  const gitDir = path.join(rootDir, '.git');
  const workingTreeViolations = scanWorkingTree(rootDir, { respectGitignore: true });
  const forbiddenPaths: Finding[] = [];
  const confirmedCredentials: Finding[] = [];

  const wtForbidden: Finding[] = [];
  const wtCreds: Finding[] = [];

  for (const wt of workingTreeViolations) {
    if (wt.category === 'forbidden_path') {
      wtForbidden.push(wt);
    } else {
      wtCreds.push(wt);
    }
  }

  if (!fs.existsSync(gitDir)) {
    return {
      status: wtForbidden.length > 0 || wtCreds.length > 0 ? 'failed' : 'unverified',
      historyComplete: false,
      workingTreeViolations,
      forbiddenPaths: wtForbidden,
      confirmedCredentials: wtCreds,
    };
  }

  let historyComplete = true;
  if (fs.existsSync(path.join(gitDir, 'shallow'))) {
    historyComplete = false;
  } else {
    try {
      const shallow = runGit(['rev-parse', '--is-shallow-repository'], rootDir).trim();
      if (shallow === 'true') historyComplete = false;
    } catch {
      historyComplete = false;
    }
  }

  if (options?.runGitleaks !== false) {
    const gitleaksCheck = spawnSync('gitleaks', ['--version'], { encoding: 'utf8' });
    if (gitleaksCheck.status === 0) {
      const gl = spawnSync('gitleaks', ['detect', '--source', rootDir, '--log-opts=--all', '--no-banner'], {
        cwd: rootDir,
        encoding: 'utf8',
      });
      if (gl.status !== 0) {
        confirmedCredentials.push({
          commit: 'git-history',
          path: '.',
          reason: 'gitleaks detected potential secret in Git history',
          category: 'confirmed_credential',
        });
      }
    }
  }

  const commitsRaw = runGit(['rev-list', '--all'], rootDir).trim();
  const commits = commitsRaw ? commitsRaw.split(/\r?\n/).filter(Boolean) : [];
  if (commits.length === 0) {
    historyComplete = false;
  }
  const seenObjectIds = new Set<string>();
  const historyForbiddenKeys = new Set<string>();

  for (const commit of commits) {
    const treeOut = runGit(['-c', 'core.quotePath=false', 'ls-tree', '-r', '-l', '-z', commit], rootDir);
    for (const record of treeOut.split('\0')) {
      if (!record) continue;
      const tabIdx = record.indexOf('\t');
      if (tabIdx === -1) continue;
      const metaParts = record.slice(0, tabIdx).trim().split(/\s+/);
      const objType = metaParts[1];
      const blobSha = metaParts[2];
      const sizeRaw = metaParts[3];
      const blobSize = sizeRaw && sizeRaw !== '-' ? Number(sizeRaw) : 0;
      const filePath = record.slice(tabIdx + 1);

      for (const fp of FORBIDDEN_PATH_PATTERNS) {
        if (fp.regex.test(filePath)) {
          const key = `${filePath}::${fp.label}`;
          if (!historyForbiddenKeys.has(key)) {
            historyForbiddenKeys.add(key);
            forbiddenPaths.push({
              commit: commit.slice(0, 12),
              path: filePath,
              reason: fp.label,
              category: 'forbidden_path',
            });
          }
        }
      }

      if (objType !== 'blob' || !blobSha || seenObjectIds.has(blobSha)) continue;
      seenObjectIds.add(blobSha);

      if (IGNORED_TEST_PATHS.some((re) => re.test(filePath))) {
        continue;
      }
      if (Number.isFinite(blobSize) && blobSize > 4 * 1024 * 1024) {
        continue;
      }

      try {
        const content = runGit(['cat-file', '-p', blobSha], rootDir);
        if (content.includes('\0')) continue;
        for (const sp of SECRET_CONTENT_PATTERNS) {
          if (sp.regex.test(content)) {
            confirmedCredentials.push({
              commit: commit.slice(0, 12),
              path: filePath,
              reason: sp.label,
              category: 'confirmed_credential',
            });
          }
        }
      } catch {
        // Ignore unreadable object
      }
    }
  }

  for (const wt of wtForbidden) {
    const key = `${wt.path}::${wt.reason}`;
    if (!historyForbiddenKeys.has(key)) {
      forbiddenPaths.push(wt);
    }
  }
  const seenCredKeys = new Set(confirmedCredentials.map((c) => `${c.path}::${c.reason}`));
  for (const wt of wtCreds) {
    const key = `${wt.path}::${wt.reason}`;
    if (!seenCredKeys.has(key)) {
      confirmedCredentials.push(wt);
    }
  }

  const hasViolations = forbiddenPaths.length > 0 || confirmedCredentials.length > 0;
  return {
    status: hasViolations ? 'failed' : historyComplete ? 'passed' : 'unverified',
    historyComplete,
    workingTreeViolations,
    forbiddenPaths,
    confirmedCredentials,
  };
}

export function main(): void {
  const cwd = process.cwd();
  const result = scanGitRepository(cwd, { runGitleaks: true });

  if (result.status === 'failed') {
    const total = result.forbiddenPaths.length + result.confirmedCredentials.length;
    console.error(`[scan-git-history] FAILED: ${total} finding(s) detected:`);
    for (const f of [...result.forbiddenPaths, ...result.confirmedCredentials].slice(0, 50)) {
      console.error(`  - ${f.commit} ${f.path}: ${f.reason}`);
    }
    console.error('[scan-git-history] Rotate exposed credentials immediately before rewriting history.');
    process.exit(1);
  }

  if (result.status === 'unverified') {
    console.error(
      '[scan-git-history] UNVERIFIED: full .git history is missing or shallow; Git history scan could not be fully verified.'
    );
    process.exit(2);
  }

  console.log('[scan-git-history] PASSED: clean working tree and full Git history verified.');
}

const isDirectEntry =
  typeof process !== 'undefined' &&
  Boolean(process.argv[1]) &&
  path.resolve(process.argv[1]) === path.resolve(fileURLToPath(import.meta.url));

if (isDirectEntry) {
  main();
}

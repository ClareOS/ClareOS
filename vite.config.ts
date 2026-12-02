import tailwindcss from '@tailwindcss/vite';
import react from '@vitejs/plugin-react';
import fs from 'fs';
import path from 'path';
import {defineConfig} from 'vite';

const FORBIDDEN_EXACT_NAMES = new Set([
  'aistudio',
  '.aistudio',
  '.git',
  '.npmrc',
  '.dev.vars',
  'wrangler.toml',
  'wrangler.json',
  'wrangler.jsonc',
]);

const FORBIDDEN_FILENAME_PATTERNS: RegExp[] = [
  /^\.env(?:\..*)?$/i,
  /^\.dev\.vars(?:\..*)?$/i,
  /prompt/i,
  /^paste_/i,
  /chat_history/i,
  /system_instruction/i,
  /walkthrough/i,
  /implementation_plan/i,
  /service[-_]?account/i,
  /credentials/i,
  /^id_(?:rsa|ed25519|ecdsa|dsa)(?:\..*)?$/i,
  /\.(?:pem|key|p12|pfx|jks|keystore)$/i,
  /\.(?:db|sqlite|sqlite3|db-wal|db-shm|sql\.bak)$/i,
];

export function isForbiddenArtifactName(entryName: string, options?: {allowMaps?: boolean}): boolean {
  const lower = entryName.toLowerCase();
  if (FORBIDDEN_EXACT_NAMES.has(lower)) return true;
  if (!options?.allowMaps && lower.endsWith('.map')) return true;
  return FORBIDDEN_FILENAME_PATTERNS.some((re) => re.test(entryName));
}

const SKIP_SOURCE_WALK_DIRS = new Set([
  'node_modules',
  '.git',
  'dist',
  'build',
  'coverage',
  '.data',
  '.wrangler',
]);

const FORBIDDEN_SOURCE_EXACT_NAMES = new Set([
  'aistudio',
  '.aistudio',
  '.npmrc',
  '.dev.vars',
]);

const FORBIDDEN_SOURCE_FILENAME_PATTERNS: RegExp[] = [
  /^paste_/i,
  /chat_history/i,
  /system_instruction/i,
  /walkthrough/i,
  /implementation_plan/i,
  /prompt/i,
  /service[-_]?account/i,
  /^credentials\.json$/i,
  /^id_(?:rsa|ed25519|ecdsa|dsa)(?:\..*)?$/i,
  /\.(?:pem|key|p12|pfx|jks|keystore)$/i,
  /\.(?:db|sqlite|sqlite3|db-wal|db-shm|sql\.bak)$/i,
  /\.map$/i,
];

/**
 * Validates the distributable source tree so internal AI Studio artifacts,
 * walkthroughs, prompt dumps, private keys, DB files, and sourcemaps fail closed
 * during build or source packaging rather than silently entering archives.
 */
export function validateDistributableSourceTree(
  projectRoot: string,
  options?: {ignoreRootDirs?: string[]}
): void {
  if (!fs.existsSync(projectRoot)) return;
  const ignoreRootDirs = new Set(options?.ignoreRootDirs ?? []);
  const walk = (dir: string, relDir: string) => {
    for (const entry of fs.readdirSync(dir, {withFileTypes: true})) {
      if (SKIP_SOURCE_WALK_DIRS.has(entry.name)) {
        continue;
      }
      if (!relDir && entry.isDirectory() && ignoreRootDirs.has(entry.name)) {
        continue;
      }
      const lower = entry.name.toLowerCase();
      const relPath = relDir ? `${relDir}/${entry.name}` : entry.name;
      const full = path.join(dir, entry.name);
      const isPermittedAssetSubdir = entry.isDirectory() && relPath === 'public/assets/aistudio';
      const isForbiddenInAssetSubdir =
        relDir === 'public/assets/aistudio' &&
        (entry.isDirectory() || !/\.(?:png|jpe?g|webp|svg|gif|ico)$/i.test(entry.name));

      if (
        isForbiddenInAssetSubdir ||
        (!isPermittedAssetSubdir && FORBIDDEN_SOURCE_EXACT_NAMES.has(lower)) ||
        FORBIDDEN_SOURCE_FILENAME_PATTERNS.some((re) => re.test(entry.name))
      ) {
        throw new Error(
          `Build aborted: forbidden internal/sensitive artifact "${relPath}" detected in distributable source tree (${full}). Remove it before packaging or building.`
        );
      }

      // Inside source/test/public/migrations subtrees, also reject .env* and wrangler.* secrets/configs
      if (
        relDir &&
        (/^\.env(?:\..*)?$/i.test(entry.name) ||
          /^\.dev\.vars(?:\..*)?$/i.test(entry.name) ||
          /^wrangler\.(?:toml|json|jsonc)$/i.test(entry.name))
      ) {
        throw new Error(
          `Build aborted: forbidden config/secret file "${relPath}" detected inside source directory (${full}).`
        );
      }

      if (entry.isDirectory()) {
        walk(full, relPath);
      }
    }
  };
  walk(projectRoot, '');
}

/**
 * Recursively scans a directory (including dotfiles and nested subdirectories)
 * and throws immediately if any forbidden internal, secret, key, prompt,
 * database, or sourcemap artifact is present. Never silently strips and continues.
 */
export function validateArtifactTree(
  rootDir: string,
  options?: {allowMaps?: boolean; label?: string}
): void {
  if (!fs.existsSync(rootDir)) return;
  const label = options?.label || rootDir;
  const walk = (dir: string, relDir: string) => {
    for (const entry of fs.readdirSync(dir, {withFileTypes: true})) {
      const full = path.join(dir, entry.name);
      const relPath = relDir ? `${relDir}/${entry.name}` : entry.name;
      const isPermittedAssetSubdir = entry.isDirectory() && relPath === 'assets/aistudio';
      const isForbiddenInAssetSubdir =
        relDir === 'assets/aistudio' &&
        (entry.isDirectory() || !/\.(?:png|jpe?g|webp|svg|gif|ico)$/i.test(entry.name));
      if (isForbiddenInAssetSubdir || (!isPermittedAssetSubdir && isForbiddenArtifactName(entry.name, options))) {
        throw new Error(
          `Build aborted: forbidden artifact "${entry.name}" detected in ${label} (${full}). Remove it before building.`
        );
      }
      if (entry.isDirectory()) {
        walk(full, relPath);
      }
    }
  };
  walk(rootDir, '');
}

export default defineConfig(() => {
  return {
    build: {
      sourcemap: false,
    },
    plugins: [
      react(),
      tailwindcss(),
      {
        name: 'guard-public-dir-artifacts',
        apply: 'build',
        buildStart(): void {
          validateDistributableSourceTree(path.resolve(import.meta.dirname), {
            ignoreRootDirs: ['.aistudio'],
          });
          validateArtifactTree(path.resolve(import.meta.dirname, 'public'), {label: 'public'});
          validateArtifactTree(path.resolve(import.meta.dirname, 'src/assets'), {label: 'src/assets'});
        },
      },
      // Copies src/assets into dist/ so root-relative URLs like
      // "/src/assets/images/..." (e.g. generate_image output) still resolve
      // in production builds, then strictly verifies dist/ before completing.
      {
        name: 'copy-and-verify-dist-assets',
        apply: 'build',
        closeBundle(error?: Error): void {
          if (error) {
            return;
          }
          const distDir = path.resolve(import.meta.dirname, 'dist');
          const srcAssets = path.resolve(import.meta.dirname, 'src/assets');
          const distAssets = path.resolve(distDir, 'src/assets');
          if (fs.existsSync(distDir) && fs.existsSync(srcAssets)) {
            validateArtifactTree(srcAssets, {label: 'src/assets'});
            fs.cpSync(srcAssets, distAssets, {recursive: true, force: true});
          }
          validateArtifactTree(distDir, {label: 'dist'});
        },
      },
    ],
    resolve: {
      alias: {
        '@': path.resolve(import.meta.dirname, '.'),
      },
    },
    server: {
      allowedHosts: true as const,
      // HMR is disabled in AI Studio via DISABLE_HMR env var.
      // Do not modify—file watching is disabled to prevent flickering during agent edits.
      hmr: process.env.DISABLE_HMR !== 'true',
      // Disable file watching when DISABLE_HMR is true to save CPU during agent edits.
      watch: process.env.DISABLE_HMR === 'true' ? null : {},
    },
  };
});

import { validateUpstreamUrl } from '../../proxy-worker/proxy-config';
import { ProxyError } from '../../proxy-worker/proxy-errors';
import { safeOutboundFetch } from '../../proxy-worker/upstream-fetch';
import { generateUuid, redactSecrets, sha256Hex } from '../crypto';
import {
  MAX_UPLOAD_BYTES,
  MAX_ZIP_ENTRIES,
  ZipValidationError,
  getRawZipEntryName,
  inferModuleContentType,
  loadAndValidateZipArchive,
  readSafeZipEntry,
  sanitizeModulePath,
} from '../security';
import type { D1PreparedStatementLike, WorkerEnv } from '../types';
import { validateProjectSource } from './projects';

export const MAX_IMPORT_FILES = Math.min(MAX_ZIP_ENTRIES, 200);

export const SUPPORTED_GITHUB_EXTENSIONS = [
  '.ts',
  '.tsx',
  '.js',
  '.mjs',
  '.cjs',
  '.json',
  '.html',
  '.css',
  '.sql',
  '.toml',
  '.jsonc',
  '.yaml',
  '.yml',
  '.lock',
] as const;

export class ArchiveLimitExceededError extends Error {
  public readonly status = 413;
  constructor(message: string) {
    super(message);
    this.name = 'ArchiveLimitExceededError';
  }
}

export class GitSyncError extends Error {
  public readonly httpStatus: number;
  constructor(message: string, httpStatus = 400) {
    super(message);
    this.name = 'GitSyncError';
    this.httpStatus = httpStatus;
  }
}

export function isSafeRepoFullName(repo: string): boolean {
  const parts = repo.split('/');
  if (parts.length !== 2) return false;
  return parts.every((seg) => seg.length > 0 && seg !== '.' && seg !== '..' && !seg.startsWith('.'));
}

export function normalizeSafeSubdirPrefix(rawSubdir: string | undefined): string {
  if (!rawSubdir || !rawSubdir.trim()) return '';
  if (rawSubdir.includes('\0')) {
    throw new GitSyncError('Invalid subdir path', 400);
  }
  const normalized = rawSubdir.replace(/\\/g, '/').replace(/^\/+|\/+$/g, '').trim();
  if (!normalized) return '';
  const segments = normalized.split('/').filter(Boolean);
  for (const seg of segments) {
    if (seg === '.' || seg === '..') {
      throw new GitSyncError('Subdir cannot contain path traversal segments', 400);
    }
  }
  return `${segments.join('/')}/`;
}

export function isAllowedGithubArchiveHost(hostname: string): boolean {
  const lower = hostname.toLowerCase();
  return (
    lower === 'github.com' ||
    lower === 'api.github.com' ||
    lower === 'codeload.github.com' ||
    lower.endsWith('.github.com') ||
    lower.endsWith('.githubusercontent.com')
  );
}

export async function readResponseBytesWithLimit(res: Response, maxBytes: number): Promise<Uint8Array> {
  const declaredLen = Number(res.headers.get('content-length') || 0);
  if (Number.isFinite(declaredLen) && declaredLen > maxBytes) {
    try {
      await res.body?.cancel();
    } catch {
      // ignore stream cancel error
    }
    throw new ArchiveLimitExceededError(`Repository archive exceeds ${maxBytes} byte limit`);
  }

  if (res.body && typeof res.body.getReader === 'function') {
    const reader = res.body.getReader();
    const chunks: Uint8Array[] = [];
    let totalBytes = 0;
    try {
      while (true) {
        const { done, value } = await reader.read();
        if (done) break;
        if (!value) continue;
        totalBytes += value.byteLength;
        if (totalBytes > maxBytes) {
          await reader.cancel('Archive exceeds maximum allowed size').catch(() => undefined);
          throw new ArchiveLimitExceededError(`Repository archive exceeds ${maxBytes} byte limit`);
        }
        chunks.push(value);
      }
    } finally {
      reader.releaseLock();
    }
    const merged = new Uint8Array(totalBytes);
    let offset = 0;
    for (const chunk of chunks) {
      merged.set(chunk, offset);
      offset += chunk.byteLength;
    }
    return merged;
  }

  const buf = await res.arrayBuffer();
  if (buf.byteLength > maxBytes) {
    throw new ArchiveLimitExceededError(`Repository archive exceeds ${maxBytes} byte limit`);
  }
  return new Uint8Array(buf);
}

export interface ExtractedRepoFile {
  cleanPath: string;
  mime: string;
  sizeBytes: number;
  contentText: string;
  checksum: string;
}

export async function fetchAndExtractGithubZipball(
  env: WorkerEnv,
  params: {
    repoFullName: string;
    ref: string;
    subdir?: string;
    githubToken?: string | null;
  }
): Promise<{ files: ExtractedRepoFile[]; totalBytes: number }> {
  const repo = params.repoFullName.trim();
  const ref = params.ref.trim();
  if (!isSafeRepoFullName(repo)) {
    throw new GitSyncError('Invalid GitHub repository name', 400);
  }
  if (!ref) {
    throw new GitSyncError('Git ref or commit SHA is required', 400);
  }

  const subdirPrefix = normalizeSafeSubdirPrefix(params.subdir);
  const baseHeaders: Record<string, string> = {
    'User-Agent': 'ClareOS-Control-Plane',
    Accept: 'application/vnd.github+json',
  };
  if (params.githubToken?.trim()) {
    baseHeaders.Authorization = `Bearer ${params.githubToken.trim()}`;
  }

  const archiveUrl = `https://api.github.com/repos/${repo}/zipball/${encodeURIComponent(ref)}`;

  let res: Response;
  try {
    const fetched = await safeOutboundFetch(archiveUrl, {
      method: 'GET',
      headers: baseHeaders,
      timeoutMs: 15000,
      allowRedirects: true,
      maxRedirects: 3,
      fetchImpl: env.fetchImpl,
      dnsLookup: env.dnsLookup,
      validateUrl: (rawUrl) => {
        const check = validateUpstreamUrl(rawUrl, { allowCustomHttpsOrigin: true });
        if (!check.valid || !check.hostname || !isAllowedGithubArchiveHost(check.hostname)) {
          return {
            valid: false,
            error: 'Blocked unsafe or non-GitHub archive download URL or redirect target',
          };
        }
        return check;
      },
      stripHeadersOnCrossOriginRedirect: ['authorization', 'cookie', 'x-api-key'],
    });
    res = fetched.response;
  } catch (err) {
    if (err instanceof ProxyError) {
      throw new GitSyncError(err.message, 400);
    }
    throw err;
  }

  if (!res.ok) {
    throw new GitSyncError(
      `GitHub returned HTTP ${res.status} for "${repo}@${ref}". Ensure the repository and ref exist (or configure a GitHub token for private repositories).`,
      res.status === 404 ? 404 : res.status >= 500 ? 502 : 400
    );
  }

  const buf = await readResponseBytesWithLimit(res, MAX_UPLOAD_BYTES);
  const zip = await loadAndValidateZipArchive(buf);
  const extractedFiles: ExtractedRepoFile[] = [];
  let totalBytes = 0;

  for (const [entryName, entry] of Object.entries(zip.files)) {
    if (entry.dir) continue;
    const rawEntryName = getRawZipEntryName(entry, entryName);
    const normalizedRaw = rawEntryName.replace(/\\/g, '/');
    if (
      normalizedRaw.includes('\0') ||
      normalizedRaw.startsWith('/') ||
      /^[a-zA-Z]:/.test(normalizedRaw) ||
      normalizedRaw.split('/').some((seg) => seg === '..')
    ) {
      continue;
    }

    // GitHub zipball prefixes all paths with "<owner>-<repo>-<sha>/"
    const firstSlash = normalizedRaw.indexOf('/');
    const strippedRoot = firstSlash >= 0 ? normalizedRaw.slice(firstSlash + 1) : normalizedRaw;
    if (!strippedRoot) continue;
    if (subdirPrefix && !strippedRoot.startsWith(subdirPrefix)) continue;

    const relativePath = subdirPrefix ? strippedRoot.slice(subdirPrefix.length) : strippedRoot;
    if (!relativePath || relativePath.startsWith('node_modules/') || relativePath.startsWith('.git/')) {
      continue;
    }
    if (!SUPPORTED_GITHUB_EXTENSIONS.some((ext) => relativePath.toLowerCase().endsWith(ext))) {
      continue;
    }

    let cleanPath: string;
    try {
      cleanPath = sanitizeModulePath(relativePath);
    } catch {
      continue;
    }

    if (extractedFiles.length >= MAX_IMPORT_FILES) {
      throw new ArchiveLimitExceededError(
        `Repository exceeds maximum of ${MAX_IMPORT_FILES} supported files per project import`
      );
    }

    const { text: contentText, byteLength: sizeBytes } = await readSafeZipEntry(
      entry,
      cleanPath,
      MAX_UPLOAD_BYTES - totalBytes
    );
    totalBytes += sizeBytes;

    extractedFiles.push({
      cleanPath,
      mime: inferModuleContentType(cleanPath),
      sizeBytes,
      contentText,
      checksum: sha256Hex(contentText),
    });
  }

  if (extractedFiles.length === 0) {
    throw new GitSyncError('No supported Worker source files (.ts, .js, .json, etc.) found in repository path', 400);
  }

  return { files: extractedFiles, totalBytes };
}

export async function syncProjectFilesFromGithub(
  env: WorkerEnv,
  params: {
    organizationId: string;
    projectId: string;
    mainModule: string;
    repoFullName: string;
    ref: string;
    subdir?: string;
    githubToken?: string | null;
    pruneDeletedGitFiles?: boolean;
    validateAgainstMainModule?: boolean;
    managedSource?: 'git' | 'manual';
  }
): Promise<{
  syncedCount: number;
  deletedCount: number;
  files: Array<{ filePath: string; sizeBytes: number }>;
  warnings: string[];
}> {
  let extracted: { files: ExtractedRepoFile[]; totalBytes: number };
  try {
    extracted = await fetchAndExtractGithubZipball(env, {
      repoFullName: params.repoFullName,
      ref: params.ref,
      subdir: params.subdir,
      githubToken: params.githubToken,
    });
  } catch (err) {
    if (err instanceof ArchiveLimitExceededError || err instanceof ZipValidationError || err instanceof GitSyncError) {
      throw err;
    }
    if (err instanceof ProxyError) {
      const status = err.status >= 400 && err.status < 500 ? err.status : 502;
      throw new GitSyncError(redactSecrets(err.message), status);
    }
    throw new GitSyncError(
      redactSecrets(err instanceof Error ? err.message : 'Failed to fetch repository archive from GitHub'),
      502
    );
  }

  const existingRows = await env.DB.prepare(
    `SELECT id, file_path, managed_source, content_text, r2_key
     FROM project_files
     WHERE project_id = ? AND organization_id = ?`
  )
    .bind(params.projectId, params.organizationId)
    .all<{
      id: string;
      file_path: string;
      managed_source: string | null;
      content_text: string | null;
      r2_key: string | null;
    }>();

  const existingByPath = new Map(existingRows.results.map((r) => [r.file_path, r]));
  const extractedPathSet = new Set(extracted.files.map((f) => f.cleanPath));
  const pruneGitFiles = Boolean(params.pruneDeletedGitFiles);

  const filesToDelete = pruneGitFiles
    ? existingRows.results.filter((r) => r.managed_source === 'git' && !extractedPathSet.has(r.file_path))
    : [];

  let validationWarnings: string[] = [];
  if (params.validateAgainstMainModule !== false) {
    const deleteIds = new Set(filesToDelete.map((d) => d.id));
    const mergedForValidation: Array<{ filePath: string; contentText: string }> = [];

    for (const existing of existingRows.results) {
      if (deleteIds.has(existing.id) || extractedPathSet.has(existing.file_path)) {
        continue;
      }
      let text = existing.content_text ?? '';
      if (!text && existing.r2_key && env.SOURCE_BUCKET) {
        const obj = await env.SOURCE_BUCKET.get(existing.r2_key);
        if (obj) text = await obj.text();
      }
      mergedForValidation.push({ filePath: existing.file_path, contentText: text });
    }
    for (const f of extracted.files) {
      mergedForValidation.push({ filePath: f.cleanPath, contentText: f.contentText });
    }

    const validation = validateProjectSource(params.mainModule, mergedForValidation);
    if (!validation.valid) {
      throw new GitSyncError(
        `Synced repository archive failed Worker source validation: ${validation.errors.join(' ')}`,
        400
      );
    }
    validationWarnings = validation.warnings;
  }

  const now = new Date().toISOString();
  const managedSource = params.managedSource || 'git';

  for (const file of extracted.files) {
    const r2Key = `orgs/${params.organizationId}/projects/${params.projectId}/files/${file.cleanPath}`;
    await env.SOURCE_BUCKET.put(r2Key, file.contentText, {
      httpMetadata: { contentType: file.mime },
    });
  }

  const statements: D1PreparedStatementLike[] = [];
  for (const file of extracted.files) {
    const r2Key = `orgs/${params.organizationId}/projects/${params.projectId}/files/${file.cleanPath}`;
    const existing = existingByPath.get(file.cleanPath);
    if (existing) {
      statements.push(
        env.DB.prepare(
          `UPDATE project_files
           SET content_type = ?, size_bytes = ?, checksum_sha256 = ?, content_text = ?, r2_key = ?, managed_source = ?, updated_at = ?
           WHERE id = ?`
        ).bind(file.mime, file.sizeBytes, file.checksum, file.contentText, r2Key, managedSource, now, existing.id)
      );
    } else {
      statements.push(
        env.DB.prepare(
          `INSERT INTO project_files (
            id, organization_id, project_id, file_path, content_type, size_bytes,
            checksum_sha256, content_text, r2_key, managed_source, created_at, updated_at
          ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
        ).bind(
          generateUuid(),
          params.organizationId,
          params.projectId,
          file.cleanPath,
          file.mime,
          file.sizeBytes,
          file.checksum,
          file.contentText,
          r2Key,
          managedSource,
          now,
          now
        )
      );
    }
  }

  for (const stale of filesToDelete) {
    statements.push(
      env.DB.prepare(`DELETE FROM project_files WHERE id = ? AND organization_id = ?`).bind(
        stale.id,
        params.organizationId
      )
    );
  }

  statements.push(env.DB.prepare(`UPDATE worker_projects SET updated_at = ? WHERE id = ?`).bind(now, params.projectId));

  await env.DB.batch(statements);

  for (const stale of filesToDelete) {
    if (stale.r2_key && env.SOURCE_BUCKET?.delete) {
      await env.SOURCE_BUCKET.delete(stale.r2_key).catch(() => undefined);
    }
  }

  return {
    syncedCount: extracted.files.length,
    deletedCount: filesToDelete.length,
    files: extracted.files.map((f) => ({ filePath: f.cleanPath, sizeBytes: f.sizeBytes })),
    warnings: validationWarnings,
  };
}

import { encryptSecret, generateUuid, sha256Hex } from '../crypto';
import { decryptSecretWithEnv, getEncryptionKey, inferModuleContentType, sanitizeModulePath } from '../security';
import type { WorkerEnv } from '../types';

export interface ProjectFileRecord {
  id: string;
  file_path: string;
  content_type: string;
  size_bytes: number;
  checksum_sha256: string;
  content_text: string | null;
  r2_key: string | null;
}

export interface SnapshotPackage {
  revisionId: string;
  projectId: string;
  mainModule: string;
  compatibilityDate: string;
  compatibilityFlags: string[];
  observabilityEnabled: boolean;
  files: Array<{
    filePath: string;
    contentType: string;
    sizeBytes: number;
    checksumSha256: string;
    contentText: string;
  }>;
  bindingsSummary: Array<{
    environmentName: string;
    cloudflareAccountId: string | null;
    bindingType: string;
    bindingName: string;
    plainValue: string | null;
    encryptedValue: string | null;
    valueIv: string | null;
    resourceId: string | null;
    metadataJson: string;
  }>;
  createdAt: string;
}

/**
 * Validates project files before snapshot or deployment.
 */
export function validateProjectSource(
  mainModule: string,
  files: Array<{ filePath: string; contentText: string }>
): { valid: boolean; errors: string[]; warnings: string[] } {
  const errors: string[] = [];
  const warnings: string[] = [];

  if (files.length === 0) {
    errors.push('Project has no source files. Add at least one module file.');
    return { valid: false, errors, warnings };
  }

  let normalizedMain = '';
  try {
    normalizedMain = sanitizeModulePath(mainModule);
  } catch (err) {
    errors.push(err instanceof Error ? err.message : 'Invalid main module path');
  }

  const paths = new Set<string>();
  let totalBytes = 0;

  for (const f of files) {
    try {
      const clean = sanitizeModulePath(f.filePath);
      if (paths.has(clean)) {
        errors.push(`Duplicate module path: ${clean}`);
      }
      paths.add(clean);
    } catch (err) {
      errors.push(err instanceof Error ? err.message : `Invalid path: ${f.filePath}`);
    }

    const bytes = new TextEncoder().encode(f.contentText || '').length;
    totalBytes += bytes;
    if (bytes === 0) {
      warnings.push(`File ${f.filePath} is empty.`);
    }
  }

  if (normalizedMain && !paths.has(normalizedMain)) {
    errors.push(`Main module "${normalizedMain}" was not found in project files.`);
  }

  if (totalBytes > 10 * 1024 * 1024) {
    errors.push('Total uncompressed package size exceeds the 10 MB Worker upload limit.');
  }

  const mainFile = files.find((f) => {
    try {
      return sanitizeModulePath(f.filePath) === normalizedMain;
    } catch {
      return false;
    }
  });

  if (mainFile && !/export\s+default/.test(mainFile.contentText) && !/addEventListener\s*\(\s*['"]fetch['"]/.test(mainFile.contentText)) {
    warnings.push(
      `Main module "${normalizedMain}" does not appear to contain "export default" (ES Module Worker handler). Ensure it exports a valid fetch/scheduled/queue handler.`
    );
  }

  return { valid: errors.length === 0, errors, warnings };
}

/**
 * Creates an immutable revision snapshot in R2 + D1 for a Worker project.
 */
export async function createProjectRevisionSnapshot(
  env: WorkerEnv,
  params: {
    organizationId: string;
    projectId: string;
    userId: string;
    message?: string;
  }
): Promise<{
  revisionId: string;
  revisionNumber: number;
  r2SnapshotKey: string;
  checksumSha256: string;
}> {
  const project = await env.DB.prepare(
    `SELECT * FROM worker_projects WHERE id = ? AND organization_id = ?`
  )
    .bind(params.projectId, params.organizationId)
    .first<{
      id: string;
      main_module: string;
      compatibility_date: string;
      compatibility_flags_json: string;
      observability_enabled: number;
    }>();

  if (!project) {
    throw new Error('Project not found');
  }

  const fileRows = await env.DB.prepare(
    `SELECT id, file_path, content_type, size_bytes, checksum_sha256, content_text, r2_key
     FROM project_files
     WHERE project_id = ? AND organization_id = ?
     ORDER BY file_path ASC`
  )
    .bind(params.projectId, params.organizationId)
    .all<ProjectFileRecord>();

  const resolvedFiles: SnapshotPackage['files'] = [];
  for (const row of fileRows.results) {
    let text = row.content_text ?? '';
    if (!text && row.r2_key) {
      const obj = await env.SOURCE_BUCKET.get(row.r2_key);
      if (obj) {
        text = await obj.text();
      }
    }
    resolvedFiles.push({
      filePath: row.file_path,
      contentType: row.content_type || inferModuleContentType(row.file_path),
      sizeBytes: row.size_bytes,
      checksumSha256: row.checksum_sha256,
      contentText: text,
    });
  }

  const validation = validateProjectSource(
    project.main_module,
    resolvedFiles.map((f) => ({ filePath: f.filePath, contentText: f.contentText }))
  );
  if (!validation.valid) {
    throw new Error(`Source validation failed: ${validation.errors.join(' ')}`);
  }

  const bindingsRows = await env.DB.prepare(
    `SELECT environment_name, cloudflare_account_id, binding_type, binding_name,
            plain_value, encrypted_value, value_iv, resource_id, metadata_json
     FROM worker_bindings
     WHERE project_id = ? AND organization_id = ?`
  )
    .bind(params.projectId, params.organizationId)
    .all<{
      environment_name: string;
      cloudflare_account_id: string | null;
      binding_type: string;
      binding_name: string;
      plain_value: string | null;
      encrypted_value: string | null;
      value_iv: string | null;
      resource_id: string | null;
      metadata_json: string;
    }>();

  const revisionId = generateUuid();
  const now = new Date().toISOString();
  const r2SnapshotKey = `orgs/${params.organizationId}/projects/${params.projectId}/revisions/${revisionId}.json`;

  const snapshot: SnapshotPackage = {
    revisionId,
    projectId: params.projectId,
    mainModule: project.main_module,
    compatibilityDate: project.compatibility_date,
    compatibilityFlags: JSON.parse(project.compatibility_flags_json || '[]'),
    observabilityEnabled: project.observability_enabled === 1,
    files: resolvedFiles,
    bindingsSummary: bindingsRows.results.map((b) => ({
      environmentName: b.environment_name,
      cloudflareAccountId: b.cloudflare_account_id,
      bindingType: b.binding_type,
      bindingName: b.binding_name,
      plainValue: b.plain_value,
      encryptedValue: b.encrypted_value,
      valueIv: b.value_iv,
      resourceId: b.resource_id,
      metadataJson: b.metadata_json,
    })),
    createdAt: now,
  };

  const serialized = JSON.stringify(snapshot);
  const checksumSha256 = sha256Hex(serialized);

  await env.SOURCE_BUCKET.put(r2SnapshotKey, serialized, {
    httpMetadata: { contentType: 'application/json' },
  });

  const manifest = resolvedFiles.map((f) => ({
    filePath: f.filePath,
    sizeBytes: f.sizeBytes,
    checksumSha256: f.checksumSha256,
  }));

  let revisionNumber = 1;
  let inserted = false;
  let lastErr: unknown;
  for (let attempt = 0; attempt < 8; attempt++) {
    const maxRevRow = await env.DB.prepare(
      `SELECT COALESCE(MAX(revision_number), 0) AS max_rev FROM project_revisions WHERE project_id = ?`
    )
      .bind(params.projectId)
      .first<{ max_rev: number }>();

    revisionNumber = (maxRevRow?.max_rev ?? 0) + 1;

    try {
      await env.DB.prepare(
        `INSERT INTO project_revisions (
          id, organization_id, project_id, revision_number, message,
          main_module, compatibility_date, compatibility_flags_json,
          manifest_json, r2_snapshot_key, checksum_sha256, created_by, created_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
      )
        .bind(
          revisionId,
          params.organizationId,
          params.projectId,
          revisionNumber,
          params.message || `Revision #${revisionNumber}`,
          project.main_module,
          project.compatibility_date,
          project.compatibility_flags_json || '[]',
          JSON.stringify(manifest),
          r2SnapshotKey,
          checksumSha256,
          params.userId,
          now
        )
        .run();
      inserted = true;
      break;
    } catch (err) {
      lastErr = err;
      const msg = (err instanceof Error ? err.message : String(err)).toLowerCase();
      if (msg.includes('unique') || msg.includes('constraint')) {
        continue;
      }
      break;
    }
  }

  if (!inserted) {
    try {
      await env.SOURCE_BUCKET.delete(r2SnapshotKey);
    } catch {
      // Best-effort cleanup
    }
    throw lastErr instanceof Error ? lastErr : new Error('Failed to create project revision');
  }

  await env.DB.prepare(
    `UPDATE worker_projects SET current_revision_id = ?, updated_at = ? WHERE id = ?`
  )
    .bind(revisionId, now, params.projectId)
    .run();

  return { revisionId, revisionNumber, r2SnapshotKey, checksumSha256 };
}

export async function saveProjectBinding(
  env: WorkerEnv,
  params: {
    organizationId: string;
    projectId: string;
    environmentName: string;
    cloudflareAccountId?: string | null;
    bindingType: string;
    bindingName: string;
    value?: string;
    resourceId?: string;
    metadata?: Record<string, unknown>;
    approved?: boolean;
  }
): Promise<{ id: string }> {
  const id = generateUuid();
  const now = new Date().toISOString();
  const isSecret = params.bindingType === 'secret_text';
  let plainValue: string | null = null;
  let encryptedValue: string | null = null;
  let valueIv: string | null = null;
  const keyVersion = env.ENCRYPTION_KEY_VERSION || 'v1';

  if (isSecret) {
    if (!params.value) {
      throw new Error('Secret value is required');
    }
    const enc = await encryptSecret(params.value, getEncryptionKey(env), keyVersion);
    encryptedValue = enc.ciphertext;
    valueIv = enc.iv;
  } else {
    plainValue = params.value ?? null;
  }

  // Upsert by project + env + account + binding_name
  const existing = await env.DB.prepare(
    `SELECT id FROM worker_bindings
     WHERE project_id = ? AND organization_id = ? AND environment_name = ?
       AND COALESCE(cloudflare_account_id, '') = ? AND binding_name = ?`
  )
    .bind(
      params.projectId,
      params.organizationId,
      params.environmentName,
      params.cloudflareAccountId || '',
      params.bindingName
    )
    .first<{ id: string }>();

  if (existing) {
    await env.DB.prepare(
      `UPDATE worker_bindings SET
        binding_type = ?,
        plain_value = ?,
        encrypted_value = ?,
        value_iv = ?,
        key_version = ?,
        resource_id = ?,
        metadata_json = ?,
        approved_at = CASE WHEN ? = 1 THEN ? ELSE approved_at END,
        updated_at = ?
      WHERE id = ?`
    )
      .bind(
        params.bindingType,
        plainValue,
        encryptedValue,
        valueIv,
        keyVersion,
        params.resourceId ?? null,
        JSON.stringify(params.metadata ?? {}),
        params.approved ? 1 : 0,
        now,
        now,
        existing.id
      )
      .run();
    return { id: existing.id };
  }

  await env.DB.prepare(
    `INSERT INTO worker_bindings (
      id, organization_id, project_id, environment_name, cloudflare_account_id,
      binding_type, binding_name, plain_value, encrypted_value, value_iv,
      key_version, resource_id, metadata_json, requires_remote_approval, approved_at,
      created_at, updated_at
    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
  )
    .bind(
      id,
      params.organizationId,
      params.projectId,
      params.environmentName,
      params.cloudflareAccountId ?? null,
      params.bindingType,
      params.bindingName,
      plainValue,
      encryptedValue,
      valueIv,
      keyVersion,
      params.resourceId ?? null,
      JSON.stringify(params.metadata ?? {}),
      params.bindingType === 'kv_namespace' || params.bindingType === 'r2_bucket' || params.bindingType === 'd1' ? 1 : 0,
      params.approved ? now : null,
      now,
      now
    )
    .run();

  return { id };
}

export async function decryptBindingSecret(
  env: WorkerEnv,
  encryptedValue: string,
  valueIv: string
): Promise<string> {
  return decryptSecretWithEnv(encryptedValue, valueIv, env);
}

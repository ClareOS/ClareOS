import type { D1DatabaseLike, R2BucketLike, R2ObjectBodyLike, WorkerEnv } from './types';

const MAX_D1_INLINE_BODY_CHARS = 700_000;
const KV_BLOB_PREFIX = '__r2_blob__:';
const ensuredBlobTables = new WeakMap<object, Promise<boolean>>();

function bytesToBase64(bytes: Uint8Array): string {
  const chunkSize = 0x8000;
  const chunks: string[] = [];
  for (let i = 0; i < bytes.length; i += chunkSize) {
    chunks.push(String.fromCharCode(...bytes.subarray(i, i + chunkSize)));
  }
  return btoa(chunks.join(''));
}

function base64ToBytes(b64: string): Uint8Array {
  const binary = atob(b64);
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) {
    bytes[i] = binary.charCodeAt(i);
  }
  return bytes;
}

function toObjectBody(encoding: 'utf8' | 'base64', body: string): R2ObjectBodyLike {
  return {
    async text(): Promise<string> {
      if (encoding === 'utf8') {
        return body;
      }
      return new TextDecoder().decode(base64ToBytes(body));
    },
    async arrayBuffer(): Promise<ArrayBuffer> {
      const bytes = encoding === 'utf8' ? new TextEncoder().encode(body) : base64ToBytes(body);
      return bytes.buffer.slice(bytes.byteOffset, bytes.byteOffset + bytes.byteLength) as ArrayBuffer;
    },
  };
}

function escapeSqlLike(input: string): string {
  return input.replace(/[\\%_]/g, (ch) => `\\${ch}`);
}

async function ensureSourceBlobsTable(db: D1DatabaseLike, disableRuntimeMutations: boolean): Promise<boolean> {
  const cached = ensuredBlobTables.get(db as object);
  if (cached) {
    return cached;
  }

  const checkPromise = (async () => {
    const existing = await db
      .prepare(`SELECT name FROM sqlite_master WHERE type = 'table' AND name = '_wm_source_blobs'`)
      .first<{ name: string }>();

    if (existing) {
      return true;
    }

    if (disableRuntimeMutations) {
      return false;
    }

    await db
      .prepare(
        `CREATE TABLE IF NOT EXISTS _wm_source_blobs (
          key TEXT PRIMARY KEY,
          body TEXT NOT NULL,
          encoding TEXT NOT NULL DEFAULT 'utf8',
          content_type TEXT,
          size_bytes INTEGER NOT NULL DEFAULT 0,
          updated_at TEXT NOT NULL
        )`
      )
      .run();
    return true;
  })().catch((err) => {
    ensuredBlobTables.delete(db as object);
    throw err;
  });

  ensuredBlobTables.set(db as object, checkPromise);
  return checkPromise;
}

class D1SourceBucketFallback implements R2BucketLike {
  private readonly env: WorkerEnv;

  constructor(env: WorkerEnv) {
    this.env = env;
  }

  private get disableRuntimeMutations(): boolean {
    return this.env.DISABLE_RUNTIME_MIGRATIONS === 'true';
  }

  private async readFromKvWithRetry(kvKey: string): Promise<{ encoding: 'utf8' | 'base64'; body: string } | null> {
    if (!this.env.APP_KV) return null;
    for (let attempt = 0; attempt < 3; attempt++) {
      const raw = await this.env.APP_KV.get(kvKey);
      if (raw !== null) {
        try {
          const parsed = JSON.parse(raw) as { encoding?: 'utf8' | 'base64'; body?: string };
          if ((parsed.encoding === 'utf8' || parsed.encoding === 'base64') && typeof parsed.body === 'string') {
            return { encoding: parsed.encoding, body: parsed.body };
          }
        } catch {
          return { encoding: 'utf8', body: raw };
        }
      }
      if (attempt < 2) {
        await new Promise((resolve) => setTimeout(resolve, 25));
      }
    }
    return null;
  }

  async put(
    key: string,
    value: string | ArrayBuffer | Uint8Array,
    options?: { httpMetadata?: { contentType?: string } }
  ): Promise<{ key: string }> {
    const now = new Date().toISOString();
    const contentType = options?.httpMetadata?.contentType ?? null;

    let encoding: 'utf8' | 'base64';
    let serializedBody: string;
    let sizeBytes: number;
    if (typeof value === 'string') {
      encoding = 'utf8';
      serializedBody = value;
      sizeBytes = new TextEncoder().encode(value).byteLength;
    } else {
      const bytes = value instanceof Uint8Array ? value : new Uint8Array(value);
      encoding = 'base64';
      serializedBody = bytesToBase64(bytes);
      sizeBytes = bytes.byteLength;
    }

    const canUseD1 = await ensureSourceBlobsTable(this.env.DB, this.disableRuntimeMutations);
    const kvKey = `${KV_BLOB_PREFIX}${key}`;

    if (!canUseD1) {
      if (!this.env.APP_KV) {
        throw new Error('Object storage unavailable: bind R2 SOURCE_BUCKET or enable runtime migrations / APP_KV.');
      }
      await this.env.APP_KV.put(
        kvKey,
        JSON.stringify({ encoding, body: serializedBody, contentType, sizeBytes, updatedAt: now })
      );
      return { key };
    }

    if (serializedBody.length > MAX_D1_INLINE_BODY_CHARS && this.env.APP_KV) {
      await this.env.APP_KV.put(
        kvKey,
        JSON.stringify({ encoding, body: serializedBody, contentType, sizeBytes, updatedAt: now })
      );
      await this.env.DB.prepare(
        `INSERT INTO _wm_source_blobs (key, body, encoding, content_type, size_bytes, updated_at)
         VALUES (?, ?, 'kv_ref', ?, ?, ?)
         ON CONFLICT(key) DO UPDATE SET
           body = excluded.body,
           encoding = excluded.encoding,
           content_type = excluded.content_type,
           size_bytes = excluded.size_bytes,
           updated_at = excluded.updated_at`
      )
        .bind(key, kvKey, contentType, sizeBytes, now)
        .run();
      return { key };
    }

    await this.env.DB.prepare(
      `INSERT INTO _wm_source_blobs (key, body, encoding, content_type, size_bytes, updated_at)
       VALUES (?, ?, ?, ?, ?, ?)
       ON CONFLICT(key) DO UPDATE SET
         body = excluded.body,
         encoding = excluded.encoding,
         content_type = excluded.content_type,
         size_bytes = excluded.size_bytes,
         updated_at = excluded.updated_at`
    )
      .bind(key, serializedBody, encoding, contentType, sizeBytes, now)
      .run();

    return { key };
  }

  async get(key: string): Promise<R2ObjectBodyLike | null> {
    const canUseD1 = await ensureSourceBlobsTable(this.env.DB, this.disableRuntimeMutations);
    const kvKey = `${KV_BLOB_PREFIX}${key}`;

    if (!canUseD1) {
      const kvPayload = await this.readFromKvWithRetry(kvKey);
      return kvPayload ? toObjectBody(kvPayload.encoding, kvPayload.body) : null;
    }

    const row = await this.env.DB.prepare(
      `SELECT body, encoding FROM _wm_source_blobs WHERE key = ?`
    )
      .bind(key)
      .first<{ body: string; encoding: string }>();

    if (!row) {
      return null;
    }

    if (row.encoding === 'kv_ref') {
      const kvPayload = await this.readFromKvWithRetry(row.body);
      return kvPayload ? toObjectBody(kvPayload.encoding, kvPayload.body) : null;
    }

    return toObjectBody(row.encoding === 'base64' ? 'base64' : 'utf8', row.body);
  }

  async delete(key: string): Promise<void> {
    const canUseD1 = await ensureSourceBlobsTable(this.env.DB, this.disableRuntimeMutations);
    const kvKey = `${KV_BLOB_PREFIX}${key}`;

    if (canUseD1) {
      const row = await this.env.DB.prepare(
        `SELECT body, encoding FROM _wm_source_blobs WHERE key = ?`
      )
        .bind(key)
        .first<{ body: string; encoding: string }>();
      if (row?.encoding === 'kv_ref' && this.env.APP_KV) {
        await this.env.APP_KV.delete(row.body).catch(() => undefined);
      }
      await this.env.DB.prepare(`DELETE FROM _wm_source_blobs WHERE key = ?`).bind(key).run();
    } else if (this.env.APP_KV) {
      await this.env.APP_KV.delete(kvKey).catch(() => undefined);
    }
  }

  async list(options?: { prefix?: string }): Promise<{
    objects: Array<{ key: string; size: number; uploaded?: string }>;
  }> {
    const canUseD1 = await ensureSourceBlobsTable(this.env.DB, this.disableRuntimeMutations);
    if (!canUseD1) {
      return { objects: [] };
    }

    const prefix = options?.prefix;
    const rows = prefix
      ? await this.env.DB.prepare(
          `SELECT key, size_bytes, updated_at FROM _wm_source_blobs WHERE key LIKE ? ESCAPE '\\' ORDER BY key ASC`
        )
          .bind(`${escapeSqlLike(prefix)}%`)
          .all<{ key: string; size_bytes: number; updated_at: string }>()
      : await this.env.DB.prepare(
          `SELECT key, size_bytes, updated_at FROM _wm_source_blobs ORDER BY key ASC`
        ).all<{ key: string; size_bytes: number; updated_at: string }>();

    return {
      objects: rows.results.map((r) => ({
        key: r.key,
        size: r.size_bytes,
        uploaded: r.updated_at,
      })),
    };
  }
}

export function getSourceBucket(env: WorkerEnv): R2BucketLike {
  if (env.SOURCE_BUCKET) {
    return env.SOURCE_BUCKET;
  }
  return new D1SourceBucketFallback(env);
}

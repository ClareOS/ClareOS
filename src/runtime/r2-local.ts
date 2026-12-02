import fs from 'node:fs';
import path from 'node:path';
import type { R2BucketLike, R2ObjectBodyLike } from '../worker/types';
import { ensurePrivateDirectory } from './sqlite-security';

export class LocalR2Bucket implements R2BucketLike {
  private readonly baseDir: string;

  constructor(baseDir: string) {
    this.baseDir = path.resolve(baseDir);
    ensurePrivateDirectory(this.baseDir);
  }

  private resolveSafePath(key: string): string {
    const cleaned = key.replace(/\\/g, '/').replace(/^\/+/, '');
    const resolved = path.resolve(this.baseDir, cleaned);
    if (!resolved.startsWith(this.baseDir + path.sep) && resolved !== this.baseDir) {
      throw new Error(`Unsafe R2 key path: ${key}`);
    }
    return resolved;
  }

  async put(
    key: string,
    value: string | ArrayBuffer | Uint8Array
  ): Promise<{ key: string }> {
    const filePath = this.resolveSafePath(key);
    fs.mkdirSync(path.dirname(filePath), { recursive: true });
    if (typeof value === 'string') {
      fs.writeFileSync(filePath, value, 'utf8');
    } else if (value instanceof ArrayBuffer) {
      fs.writeFileSync(filePath, Buffer.from(value));
    } else {
      fs.writeFileSync(filePath, Buffer.from(value));
    }
    return { key };
  }

  async get(key: string): Promise<R2ObjectBodyLike | null> {
    const filePath = this.resolveSafePath(key);
    if (!fs.existsSync(filePath)) return null;
    const buf = fs.readFileSync(filePath);
    return {
      async text() {
        return buf.toString('utf8');
      },
      async arrayBuffer() {
        return buf.buffer.slice(buf.byteOffset, buf.byteOffset + buf.byteLength);
      },
    };
  }

  async delete(key: string): Promise<void> {
    const filePath = this.resolveSafePath(key);
    if (fs.existsSync(filePath)) {
      fs.unlinkSync(filePath);
    }
  }

  async list(options?: { prefix?: string }): Promise<{
    objects: Array<{ key: string; size: number; uploaded?: string }>;
  }> {
    const results: Array<{ key: string; size: number; uploaded?: string }> = [];
    const walk = (dir: string) => {
      if (!fs.existsSync(dir)) return;
      for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
        const full = path.join(dir, entry.name);
        if (entry.isDirectory()) {
          walk(full);
        } else {
          const rel = path.relative(this.baseDir, full).replace(/\\/g, '/');
          if (!options?.prefix || rel.startsWith(options.prefix)) {
            const stat = fs.statSync(full);
            results.push({ key: rel, size: stat.size, uploaded: stat.mtime.toISOString() });
          }
        }
      }
    };
    walk(this.baseDir);
    return { objects: results };
  }
}

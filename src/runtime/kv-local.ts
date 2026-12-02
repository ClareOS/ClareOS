import { validateKvExpirationTtl } from '../proxy-worker/kv-ttl';
import type { KVNamespaceLike } from '../worker/types';

interface KvEntry {
  value: string;
  expiresAt?: number;
}

export class LocalKVNamespace implements KVNamespaceLike {
  private readonly store = new Map<string, KvEntry>();

  async get(key: string): Promise<string | null> {
    const entry = this.store.get(key);
    if (!entry) return null;
    if (entry.expiresAt && entry.expiresAt <= Date.now()) {
      this.store.delete(key);
      return null;
    }
    return entry.value;
  }

  async put(key: string, value: string, options?: { expirationTtl?: number }): Promise<void> {
    let expiresAt: number | undefined;
    if (options?.expirationTtl !== undefined) {
      const validatedTtl = validateKvExpirationTtl(options.expirationTtl, `LocalKVNamespace(${key})`);
      expiresAt = Date.now() + validatedTtl * 1000;
    }
    this.store.set(key, { value, expiresAt });
  }

  async delete(key: string): Promise<void> {
    this.store.delete(key);
  }
}

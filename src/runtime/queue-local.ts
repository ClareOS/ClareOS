import { randomUUID } from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import { redactSecrets } from '../worker/crypto';
import type { DeployQueueMessage, QueueLike } from '../worker/types';

export type QueueConsumerFn = (messages: DeployQueueMessage[]) => Promise<void>;

export interface LocalQueueMetrics {
  pendingCount: number;
  deadLetterCount: number;
  retriedCount: number;
  processedCount: number;
}

export interface LocalQueueOptions {
  maxDeliveryAttempts?: number;
  dbPath?: string;
  db?: DatabaseSync;
  nowFn?: () => number;
  leaseDurationMs?: number;
  reclaimOrphanedLocks?: boolean;
}

interface LocalQueueJobRow {
  id: string;
  deployment_id: string;
  organization_id: string;
  payload_json: string;
  attempt: number;
  status: 'pending' | 'processing' | 'dead_letter';
  available_at: number;
  locked_by: string | null;
  locked_until: number | null;
  last_error: string | null;
}

const MAX_SET_TIMEOUT_MS = 2_147_483_647;

export class LocalQueue implements QueueLike<DeployQueueMessage> {
  private readonly db: DatabaseSync;
  private readonly ownsDb: boolean;
  private readonly nowFn: () => number;
  private readonly leaseDurationMs: number;
  private readonly reclaimOrphanedLocks: boolean;
  private readonly instanceId = `lq-${randomUUID()}`;
  private consumer: QueueConsumerFn | null = null;
  private readonly pendingTimers = new Map<string, NodeJS.Timeout>();
  private readonly inFlightExecutions = new Set<Promise<void>>();
  private writeQueue: Promise<unknown> = Promise.resolve();
  private processedCount = 0;
  private retriedCount = 0;
  private readonly maxDeliveryAttempts: number;
  private shuttingDown = false;
  private closed = false;

  constructor(options?: LocalQueueOptions) {
    const opts = options ?? {};
    this.maxDeliveryAttempts = Math.max(1, Math.min(10, opts.maxDeliveryAttempts ?? 3));
    this.nowFn = opts.nowFn ?? (() => Date.now());
    this.leaseDurationMs = Math.max(1000, opts.leaseDurationMs ?? 120_000);
    this.reclaimOrphanedLocks = opts.reclaimOrphanedLocks ?? false;

    if (opts.db) {
      this.db = opts.db;
      this.ownsDb = false;
    } else {
      const dbPath = opts.dbPath || ':memory:';
      if (dbPath !== ':memory:') {
        fs.mkdirSync(path.dirname(dbPath), { recursive: true });
      }
      this.db = new DatabaseSync(dbPath);
      this.ownsDb = true;
      if (dbPath !== ':memory:') {
        this.db.exec('PRAGMA journal_mode = WAL; PRAGMA synchronous = NORMAL; PRAGMA busy_timeout = 5000;');
      } else {
        this.db.exec('PRAGMA busy_timeout = 5000;');
      }
    }

    this.db.exec(
      `CREATE TABLE IF NOT EXISTS local_queue_jobs (
        id TEXT PRIMARY KEY,
        deployment_id TEXT NOT NULL,
        organization_id TEXT NOT NULL,
        payload_json TEXT NOT NULL,
        attempt INTEGER NOT NULL DEFAULT 1,
        status TEXT NOT NULL DEFAULT 'pending',
        available_at INTEGER NOT NULL,
        locked_by TEXT,
        locked_until INTEGER,
        last_error TEXT,
        created_at INTEGER NOT NULL,
        updated_at INTEGER NOT NULL
      );
      CREATE INDEX IF NOT EXISTS idx_local_queue_status_available
        ON local_queue_jobs (status, available_at);
      CREATE INDEX IF NOT EXISTS idx_local_queue_deployment
        ON local_queue_jobs (deployment_id, organization_id, status);`
    );
  }

  get deadLetterMessages(): DeployQueueMessage[] {
    if (this.closed) return [];
    const rows = this.db
      .prepare(`SELECT payload_json FROM local_queue_jobs WHERE status = 'dead_letter' ORDER BY updated_at ASC`)
      .all() as Array<{ payload_json: string }>;
    const parsed: DeployQueueMessage[] = [];
    for (const row of rows) {
      try {
        parsed.push(JSON.parse(row.payload_json) as DeployQueueMessage);
      } catch {
        // Ignore corrupted DLQ payload row
      }
    }
    return parsed;
  }

  private enqueueWrite<T>(fn: () => T): Promise<T> {
    const run = async (): Promise<T> => {
      if (this.closed) {
        throw new Error('LocalQueue is closed');
      }
      return fn();
    };
    const next = this.writeQueue.then(run, run);
    this.writeQueue = next.then(
      () => undefined,
      () => undefined
    );
    return next;
  }

  private runInTransaction<T>(fn: () => T): T {
    this.db.exec('BEGIN IMMEDIATE');
    try {
      const result = fn();
      this.db.exec('COMMIT');
      return result;
    } catch (err) {
      try {
        this.db.exec('ROLLBACK');
      } catch {
        // Ignore if no transaction is active
      }
      throw err;
    }
  }

  private armJobTimer(jobId: string, availableAt: number): void {
    if (this.shuttingDown || this.closed || !this.consumer) return;
    const prev = this.pendingTimers.get(jobId);
    if (prev) {
      clearTimeout(prev);
      this.pendingTimers.delete(jobId);
    }
    const rawDelay = Math.max(0, availableAt - this.nowFn());
    const clampedDelay = Math.min(MAX_SET_TIMEOUT_MS, rawDelay);
    const timer = setTimeout(() => {
      this.pendingTimers.delete(jobId);
      if (rawDelay > MAX_SET_TIMEOUT_MS) {
        this.armJobTimer(jobId, availableAt);
        return;
      }
      const execPromise = this.executeJob(jobId).finally(() => {
        this.inFlightExecutions.delete(execPromise);
      });
      this.inFlightExecutions.add(execPromise);
    }, clampedDelay);
    timer.unref?.();
    this.pendingTimers.set(jobId, timer);
  }

  private async executeJob(jobId: string): Promise<void> {
    if (this.shuttingDown || this.closed || !this.consumer) return;

    const now = this.nowFn();
    let claimed: LocalQueueJobRow | null = null;
    let rescheduleAt: number | null = null;

    try {
      await this.enqueueWrite(() => {
        this.runInTransaction(() => {
          const current = this.db
            .prepare(`SELECT * FROM local_queue_jobs WHERE id = ?`)
            .get(jobId) as LocalQueueJobRow | undefined;
          if (!current || current.status !== 'pending') return;
          if (current.available_at > now) {
            rescheduleAt = current.available_at;
            return;
          }
          const lockedUntil = now + this.leaseDurationMs;
          const upd = this.db
            .prepare(
              `UPDATE local_queue_jobs
               SET status = 'processing', locked_by = ?, locked_until = ?, updated_at = ?
               WHERE id = ? AND status = 'pending' AND available_at <= ?`
            )
            .run(this.instanceId, lockedUntil, now, jobId, now);
          if (Number(upd.changes ?? 0) > 0) {
            claimed = {
              ...current,
              status: 'processing',
              locked_by: this.instanceId,
              locked_until: lockedUntil,
            };
          }
        });
      });
    } catch {
      return;
    }

    if (rescheduleAt !== null) {
      this.armJobTimer(jobId, rescheduleAt);
      return;
    }
    if (!claimed) return;

    const row = claimed as LocalQueueJobRow;
    let message: DeployQueueMessage;
    try {
      message = JSON.parse(row.payload_json) as DeployQueueMessage;
    } catch {
      await this.enqueueWrite(() => {
        this.db
          .prepare(
            `UPDATE local_queue_jobs
             SET status = 'dead_letter', locked_by = NULL, locked_until = NULL, last_error = ?, updated_at = ?
             WHERE id = ? AND locked_by = ?`
          )
          .run('Malformed queue payload JSON', this.nowFn(), row.id, this.instanceId);
      }).catch(() => undefined);
      return;
    }

    try {
      await this.consumer([message]);
      this.processedCount += 1;
      if (!this.closed) {
        await this.enqueueWrite(() => {
          this.db
            .prepare(`DELETE FROM local_queue_jobs WHERE id = ? AND locked_by = ?`)
            .run(row.id, this.instanceId);
        }).catch(() => undefined);
      }
    } catch (err) {
      if (this.closed) return;
      const safeErr = redactSecrets(err instanceof Error ? err.message : String(err)).slice(0, 500);
      const nextAttempt = (message.attempt ?? row.attempt ?? 1) + 1;
      const failNow = this.nowFn();

      if (nextAttempt <= this.maxDeliveryAttempts) {
        this.retriedCount += 1;
        const delaySeconds = Math.min(10, Math.pow(2, nextAttempt - 1));
        const nextAvailableAt = failNow + delaySeconds * 1000;
        const retryMsg: DeployQueueMessage = { ...message, attempt: nextAttempt };
        await this.enqueueWrite(() => {
          this.db
            .prepare(
              `UPDATE local_queue_jobs
               SET status = 'pending',
                   attempt = ?,
                   payload_json = ?,
                   available_at = ?,
                   locked_by = NULL,
                   locked_until = NULL,
                   last_error = ?,
                   updated_at = ?
               WHERE id = ? AND locked_by = ?`
            )
            .run(
              nextAttempt,
              JSON.stringify(retryMsg),
              nextAvailableAt,
              safeErr,
              failNow,
              row.id,
              this.instanceId
            );
        }).catch(() => undefined);
        this.armJobTimer(row.id, nextAvailableAt);
      } else {
        await this.enqueueWrite(() => {
          this.db
            .prepare(
              `UPDATE local_queue_jobs
               SET status = 'dead_letter',
                   locked_by = NULL,
                   locked_until = NULL,
                   last_error = ?,
                   updated_at = ?
               WHERE id = ? AND locked_by = ?`
            )
            .run(safeErr, failNow, row.id, this.instanceId);
        }).catch(() => undefined);
      }
    }
  }

  async recoverPersistedJobs(): Promise<number> {
    if (this.shuttingDown || this.closed || !this.consumer) return 0;
    const now = this.nowFn();
    const pendingRows = await this.enqueueWrite(() =>
      this.runInTransaction(() => {
        if (this.reclaimOrphanedLocks) {
          this.db
            .prepare(
              `UPDATE local_queue_jobs
               SET status = 'pending', locked_by = NULL, locked_until = NULL, updated_at = ?
               WHERE status = 'processing' AND (locked_by IS NULL OR locked_by != ?)`
            )
            .run(now, this.instanceId);
        } else {
          this.db
            .prepare(
              `UPDATE local_queue_jobs
               SET status = 'pending', locked_by = NULL, locked_until = NULL, updated_at = ?
               WHERE status = 'processing' AND locked_until IS NOT NULL AND locked_until <= ?`
            )
            .run(now, now);
        }

        return this.db
          .prepare(
            `SELECT id, available_at
             FROM local_queue_jobs
             WHERE status = 'pending'
             ORDER BY available_at ASC`
          )
          .all() as Array<{ id: string; available_at: number }>;
      })
    );

    for (const row of pendingRows) {
      this.armJobTimer(row.id, row.available_at);
    }
    return pendingRows.length;
  }

  setConsumer(fn: QueueConsumerFn): void {
    this.consumer = fn;
    void this.recoverPersistedJobs().catch(() => undefined);
  }

  async send(message: DeployQueueMessage, options?: { delaySeconds?: number }): Promise<void> {
    if (this.closed) {
      throw new Error('LocalQueue is closed');
    }
    const now = this.nowFn();
    const delayMs = Math.max(0, (options?.delaySeconds ?? 0) * 1000);
    const availableAt = now + delayMs;
    const attempt = Math.max(1, Number(message.attempt) || 1);
    const normalizedMessage: DeployQueueMessage = { ...message, attempt };
    const payloadJson = JSON.stringify(normalizedMessage);

    const armed = await this.enqueueWrite(() =>
      this.runInTransaction(() => {
        const activeProcessing = this.db
          .prepare(
            `SELECT id, attempt FROM local_queue_jobs
             WHERE deployment_id = ? AND organization_id = ? AND status = 'processing'
             LIMIT 1`
          )
          .get(message.deploymentId, message.organizationId) as { id: string; attempt: number } | undefined;

        if (activeProcessing && activeProcessing.attempt >= attempt) {
          return null;
        }

        const existingPending = this.db
          .prepare(
            `SELECT id, attempt, available_at FROM local_queue_jobs
             WHERE deployment_id = ? AND organization_id = ? AND status = 'pending'
             LIMIT 1`
          )
          .get(message.deploymentId, message.organizationId) as
          | { id: string; attempt: number; available_at: number }
          | undefined;

        if (existingPending) {
          if (existingPending.attempt >= attempt) {
            return { id: existingPending.id, availableAt: existingPending.available_at };
          }
          this.db
            .prepare(
              `UPDATE local_queue_jobs
               SET payload_json = ?, attempt = ?, available_at = ?, updated_at = ?
               WHERE id = ?`
            )
            .run(payloadJson, attempt, availableAt, now, existingPending.id);
          return { id: existingPending.id, availableAt };
        }

        const jobId = randomUUID();
        this.db
          .prepare(
            `INSERT INTO local_queue_jobs (
               id, deployment_id, organization_id, payload_json, attempt, status,
               available_at, locked_by, locked_until, last_error, created_at, updated_at
             ) VALUES (?, ?, ?, ?, ?, 'pending', ?, NULL, NULL, NULL, ?, ?)`
          )
          .run(jobId, message.deploymentId, message.organizationId, payloadJson, attempt, availableAt, now, now);
        return { id: jobId, availableAt };
      })
    );

    if (armed) {
      this.armJobTimer(armed.id, armed.availableAt);
    }
  }

  async sendBatch(messages: Array<{ body: DeployQueueMessage; delaySeconds?: number }>): Promise<void> {
    for (const item of messages) {
      await this.send(item.body, { delaySeconds: item.delaySeconds });
    }
  }

  getMetrics(): LocalQueueMetrics {
    if (this.closed) {
      return {
        pendingCount: 0,
        deadLetterCount: 0,
        retriedCount: this.retriedCount,
        processedCount: this.processedCount,
      };
    }
    const pendingRow = this.db
      .prepare(`SELECT COUNT(*) AS cnt FROM local_queue_jobs WHERE status = 'pending'`)
      .get() as { cnt: number };
    const dlqRow = this.db
      .prepare(`SELECT COUNT(*) AS cnt FROM local_queue_jobs WHERE status = 'dead_letter'`)
      .get() as { cnt: number };

    return {
      pendingCount: Math.max(this.pendingTimers.size, Number(pendingRow?.cnt ?? 0)),
      deadLetterCount: Number(dlqRow?.cnt ?? 0),
      retriedCount: this.retriedCount,
      processedCount: this.processedCount,
    };
  }

  shutdown(options?: { drainTimeoutMs?: number }): Promise<void> {
    this.shuttingDown = true;
    for (const t of this.pendingTimers.values()) {
      clearTimeout(t);
    }
    this.pendingTimers.clear();

    const closeOwnedDb = () => {
      if (this.closed) return;
      this.closed = true;
      if (this.ownsDb) {
        try {
          this.db.close();
        } catch {
          // Ignore already-closed handle
        }
      }
    };

    if (this.inFlightExecutions.size === 0) {
      return this.writeQueue.then(
        () => undefined,
        () => undefined
      ).finally(closeOwnedDb);
    }

    const drainMs = Math.max(0, options?.drainTimeoutMs ?? 3000);
    return Promise.race([
      Promise.allSettled(Array.from(this.inFlightExecutions)),
      new Promise<void>((resolve) => {
        const t = setTimeout(resolve, drainMs);
        t.unref?.();
      }),
    ])
      .then(() => this.writeQueue)
      .then(
        () => undefined,
        () => undefined
      )
      .finally(closeOwnedDb);
  }
}

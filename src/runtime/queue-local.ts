import { randomUUID } from 'node:crypto';
import path from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import { redactSecrets } from '../worker/crypto';
import type { DeployQueueMessage, QueueLike } from '../worker/types';
import {
  checkpointAndCloseSqliteDb,
  enforcePrivateSqliteFilePermissions,
  ensurePrivateDirectory,
} from './sqlite-security';

export interface QueueConsumerControls {
  ack: (message: DeployQueueMessage) => void;
  retry: (message: DeployQueueMessage, options?: { delaySeconds?: number }) => void;
  defer: (
    message: DeployQueueMessage,
    options?: { delaySeconds?: number; availableAtMs?: number }
  ) => void;
}

export type QueueConsumerFn = (
  messages: DeployQueueMessage[],
  controls: QueueConsumerControls
) => Promise<void>;

export type PersistedJobAvailabilityResolution =
  | { action: 'ready' }
  | { action: 'defer'; availableAtMs: number }
  | { action: 'drop' };

export type PersistedJobAvailabilityResolver = (job: {
  id: string;
  deploymentId: string;
  organizationId: string;
  status: 'pending' | 'processing';
  attempt: number;
  availableAt: number;
  lockedUntil: number | null;
}) => Promise<PersistedJobAvailabilityResolution>;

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
  resolvePersistedJobAvailability?: PersistedJobAvailabilityResolver;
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
  updated_at: number;
}

const MAX_SET_TIMEOUT_MS = 2_147_483_647;

export class LocalQueue implements QueueLike<DeployQueueMessage> {
  private readonly db: DatabaseSync;
  private readonly dbPath: string | null;
  private readonly ownsDb: boolean;
  private readonly nowFn: () => number;
  private readonly leaseDurationMs: number;
  private readonly reclaimOrphanedLocks: boolean;
  private readonly defaultAvailabilityResolver?: PersistedJobAvailabilityResolver;
  private readonly instanceId = `lq-${randomUUID()}`;
  private consumer: QueueConsumerFn | null = null;
  private readonly pendingTimers = new Map<string, NodeJS.Timeout>();
  private readonly inFlightExecutions = new Set<Promise<void>>();
  private writeQueue: Promise<unknown> = Promise.resolve();
  private recoveryQueue: Promise<unknown> = Promise.resolve();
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
    this.defaultAvailabilityResolver = opts.resolvePersistedJobAvailability;

    if (opts.db) {
      this.db = opts.db;
      this.dbPath = opts.dbPath ?? null;
      this.ownsDb = false;
    } else {
      const dbPath = opts.dbPath || ':memory:';
      this.dbPath = dbPath;
      if (dbPath !== ':memory:') {
        ensurePrivateDirectory(path.dirname(dbPath));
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

    if (this.dbPath && this.dbPath !== ':memory:') {
      enforcePrivateSqliteFilePermissions(this.dbPath);
    }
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

    const dispatchState: {
      disposition: 'ack' | 'retry' | 'defer';
      retryDelaySeconds?: number;
      deferAvailableAtMs?: number;
    } = {
      disposition: 'ack',
    };

    const controls: QueueConsumerControls = {
      ack: () => {
        dispatchState.disposition = 'ack';
      },
      retry: (_msg, options) => {
        dispatchState.disposition = 'retry';
        dispatchState.retryDelaySeconds = options?.delaySeconds;
      },
      defer: (_msg, options) => {
        dispatchState.disposition = 'defer';
        if (options?.availableAtMs !== undefined && Number.isFinite(options.availableAtMs)) {
          dispatchState.deferAvailableAtMs = options.availableAtMs;
        } else {
          const delaySec = Math.max(1, options?.delaySeconds ?? 5);
          dispatchState.deferAvailableAtMs = this.nowFn() + delaySec * 1000;
        }
      },
    };

    try {
      await this.consumer([message], controls);

      if (this.closed) return;

      if (dispatchState.disposition === 'defer') {
        const deferNow = this.nowFn();
        const nextAvailableAt = Math.max(deferNow + 50, dispatchState.deferAvailableAtMs ?? deferNow + 5000);
        await this.enqueueWrite(() => {
          this.db
            .prepare(
              `UPDATE local_queue_jobs
               SET status = 'pending',
                   available_at = ?,
                   locked_by = NULL,
                   locked_until = NULL,
                   updated_at = ?
               WHERE id = ? AND locked_by = ?`
            )
            .run(nextAvailableAt, deferNow, row.id, this.instanceId);
        }).catch(() => undefined);
        this.armJobTimer(row.id, nextAvailableAt);
        return;
      }

      if (dispatchState.disposition === 'retry') {
        const nextAttempt = (message.attempt ?? row.attempt ?? 1) + 1;
        const failNow = this.nowFn();
        if (nextAttempt <= this.maxDeliveryAttempts) {
          this.retriedCount += 1;
          const delaySeconds =
            dispatchState.retryDelaySeconds !== undefined && Number.isFinite(dispatchState.retryDelaySeconds)
              ? Math.max(1, dispatchState.retryDelaySeconds)
              : Math.min(10, Math.pow(2, nextAttempt - 1));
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
                     updated_at = ?
                 WHERE id = ? AND locked_by = ?`
              )
              .run(
                nextAttempt,
                JSON.stringify(retryMsg),
                nextAvailableAt,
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
              .run('Exceeded maximum queue retry attempts', failNow, row.id, this.instanceId);
          }).catch(() => undefined);
        }
        return;
      }

      this.processedCount += 1;
      await this.enqueueWrite(() => {
        this.db
          .prepare(`DELETE FROM local_queue_jobs WHERE id = ? AND locked_by = ?`)
          .run(row.id, this.instanceId);
      }).catch(() => undefined);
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

  async recoverPersistedJobs(options?: {
    resolvePersistedJobAvailability?: PersistedJobAvailabilityResolver;
  }): Promise<number> {
    const runRecovery = async (): Promise<number> => {
      if (this.shuttingDown || this.closed || !this.consumer) return 0;
      const now = this.nowFn();
      const resolver = options?.resolvePersistedJobAvailability ?? this.defaultAvailabilityResolver;

      const candidateRows = this.db
        .prepare(
          `SELECT id, deployment_id, organization_id, payload_json, attempt, status, available_at, locked_by, locked_until, last_error, updated_at
           FROM local_queue_jobs
           WHERE status = 'pending'
              OR (
                status = 'processing'
                AND (
                  (? = 1 AND (locked_by IS NULL OR locked_by != ?))
                  OR (? = 0 AND locked_until IS NOT NULL AND locked_until <= ?)
                )
              )
           ORDER BY available_at ASC`
        )
        .all(
          this.reclaimOrphanedLocks ? 1 : 0,
          this.instanceId,
          this.reclaimOrphanedLocks ? 1 : 0,
          now
        ) as unknown as LocalQueueJobRow[];

      const decisions = new Map<
        string,
        { snapshot: LocalQueueJobRow; resolution: PersistedJobAvailabilityResolution }
      >();

      if (resolver) {
        for (const row of candidateRows) {
          if (this.shuttingDown || this.closed) return 0;
          if (row.status !== 'pending' && row.status !== 'processing') continue;
          const resolution = await resolver({
            id: row.id,
            deploymentId: row.deployment_id,
            organizationId: row.organization_id,
            status: row.status,
            attempt: row.attempt,
            availableAt: row.available_at,
            lockedUntil: row.locked_until,
          });
          decisions.set(row.id, { snapshot: row, resolution });
        }
      }

      if (this.shuttingDown || this.closed || !this.consumer) return 0;
      const commitNow = this.nowFn();

      const pendingRows = await this.enqueueWrite(() =>
        this.runInTransaction(() => {
          if (resolver) {
            for (const { snapshot, resolution } of decisions.values()) {
              if (resolution.action === 'drop') {
                this.db
                  .prepare(
                    `DELETE FROM local_queue_jobs
                     WHERE id = ? AND status = ? AND updated_at = ?`
                  )
                  .run(snapshot.id, snapshot.status, snapshot.updated_at);
              } else if (resolution.action === 'defer') {
                const existingPending = this.db
                  .prepare(
                    `SELECT id, attempt, available_at FROM local_queue_jobs
                     WHERE deployment_id = ? AND organization_id = ? AND status = 'pending' AND id != ?
                     ORDER BY attempt DESC LIMIT 1`
                  )
                  .get(snapshot.deployment_id, snapshot.organization_id, snapshot.id) as
                  | { id: string; attempt: number; available_at: number }
                  | undefined;
                if (existingPending && existingPending.attempt >= snapshot.attempt) {
                  this.db
                    .prepare(`DELETE FROM local_queue_jobs WHERE id = ? AND status = ? AND updated_at = ?`)
                    .run(snapshot.id, snapshot.status, snapshot.updated_at);
                } else {
                  const targetAvailableAt = Math.max(snapshot.available_at, resolution.availableAtMs);
                  this.db
                    .prepare(
                      `UPDATE local_queue_jobs
                       SET status = 'pending',
                           available_at = ?,
                           locked_by = NULL,
                           locked_until = NULL,
                           updated_at = ?
                       WHERE id = ? AND status = ? AND updated_at = ?`
                    )
                    .run(targetAvailableAt, commitNow, snapshot.id, snapshot.status, snapshot.updated_at);
                }
              } else if (snapshot.status === 'processing') {
                const existingPending = this.db
                  .prepare(
                    `SELECT id, attempt FROM local_queue_jobs
                     WHERE deployment_id = ? AND organization_id = ? AND status = 'pending' AND id != ?
                     ORDER BY attempt DESC LIMIT 1`
                  )
                  .get(snapshot.deployment_id, snapshot.organization_id, snapshot.id) as
                  | { id: string; attempt: number }
                  | undefined;
                if (existingPending && existingPending.attempt >= snapshot.attempt) {
                  this.db
                    .prepare(`DELETE FROM local_queue_jobs WHERE id = ? AND status = 'processing' AND updated_at = ?`)
                    .run(snapshot.id, snapshot.updated_at);
                } else {
                  this.db
                    .prepare(
                      `UPDATE local_queue_jobs
                       SET status = 'pending',
                           locked_by = NULL,
                           locked_until = NULL,
                           updated_at = ?
                       WHERE id = ? AND status = 'processing' AND updated_at = ?`
                    )
                    .run(commitNow, snapshot.id, snapshot.updated_at);
                }
              }
            }
          } else if (this.reclaimOrphanedLocks) {
            this.db
              .prepare(
                `UPDATE local_queue_jobs
                 SET status = 'pending', locked_by = NULL, locked_until = NULL, updated_at = ?
                 WHERE status = 'processing' AND (locked_by IS NULL OR locked_by != ?)`
              )
              .run(commitNow, this.instanceId);
          } else {
            this.db
              .prepare(
                `UPDATE local_queue_jobs
                 SET status = 'pending', locked_by = NULL, locked_until = NULL, updated_at = ?
                 WHERE status = 'processing' AND locked_until IS NOT NULL AND locked_until <= ?`
              )
              .run(commitNow, commitNow);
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
    };

    const next = this.recoveryQueue.then(runRecovery, runRecovery);
    this.recoveryQueue = next.then(
      () => undefined,
      () => undefined
    );
    return next;
  }

  setConsumer(fn: QueueConsumerFn, options?: { autoRecover?: boolean }): void {
    this.consumer = fn;
    if (options?.autoRecover !== false) {
      void this.recoverPersistedJobs().catch(() => undefined);
    }
  }

  private upsertNormalizedMessageInTx(
    message: DeployQueueMessage,
    availableAt: number,
    now: number
  ): { id: string; availableAt: number } | null {
    if (
      !message ||
      message.type !== 'deploy_worker' ||
      typeof message.deploymentId !== 'string' ||
      message.deploymentId.trim().length === 0 ||
      typeof message.organizationId !== 'string' ||
      message.organizationId.trim().length === 0
    ) {
      throw new Error('Invalid DeployQueueMessage payload');
    }

    const attempt = Math.max(1, Number(message.attempt) || 1);
    const normalizedMessage: DeployQueueMessage = { ...message, attempt };
    const payloadJson = JSON.stringify(normalizedMessage);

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
  }

  async send(message: DeployQueueMessage, options?: { delaySeconds?: number }): Promise<void> {
    if (this.closed) {
      throw new Error('LocalQueue is closed');
    }
    const now = this.nowFn();
    const delayMs = Math.max(0, (options?.delaySeconds ?? 0) * 1000);
    const availableAt = now + delayMs;

    const armed = await this.enqueueWrite(() =>
      this.runInTransaction(() => this.upsertNormalizedMessageInTx(message, availableAt, now))
    );

    if (armed) {
      this.armJobTimer(armed.id, armed.availableAt);
    }
  }

  async sendBatch(messages: Array<{ body: DeployQueueMessage; delaySeconds?: number }>): Promise<void> {
    if (this.closed) {
      throw new Error('LocalQueue is closed');
    }
    if (!Array.isArray(messages)) {
      throw new Error('sendBatch expects an array of messages');
    }
    if (messages.length === 0) return;

    const now = this.nowFn();
    const armedList = await this.enqueueWrite(() =>
      this.runInTransaction(() => {
        const queued: Array<{ id: string; availableAt: number }> = [];
        for (const item of messages) {
          if (!item || typeof item !== 'object') {
            throw new Error('Invalid batch queue item');
          }
          const rawDelay = item.delaySeconds ?? 0;
          if (typeof rawDelay !== 'number' || !Number.isFinite(rawDelay) || rawDelay < 0) {
            throw new Error('Invalid delaySeconds in batch queue item');
          }
          const availableAt = now + rawDelay * 1000;
          const armed = this.upsertNormalizedMessageInTx(item.body, availableAt, now);
          if (armed) {
            queued.push(armed);
          }
        }
        return queued;
      })
    );

    for (const armed of armedList) {
      this.armJobTimer(armed.id, armed.availableAt);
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

  async shutdown(options?: { drainTimeoutMs?: number }): Promise<void> {
    this.shuttingDown = true;
    for (const t of this.pendingTimers.values()) {
      clearTimeout(t);
    }
    this.pendingTimers.clear();

    if (this.inFlightExecutions.size > 0) {
      const drainMs = Math.max(0, options?.drainTimeoutMs ?? 3000);
      await Promise.race([
        Promise.allSettled(Array.from(this.inFlightExecutions)),
        new Promise<void>((resolve) => {
          const t = setTimeout(resolve, drainMs);
          t.unref?.();
        }),
      ]);
    }

    await this.recoveryQueue.catch(() => undefined);
    await this.writeQueue.catch(() => undefined);

    if (this.closed) return;
    this.closed = true;

    if (this.ownsDb) {
      checkpointAndCloseSqliteDb(this.db, {
        dbPath: this.dbPath,
        label: 'LocalQueue',
      });
    }
  }
}

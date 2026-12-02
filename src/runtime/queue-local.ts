import type { DeployQueueMessage, QueueLike } from '../worker/types';

export type QueueConsumerFn = (messages: DeployQueueMessage[]) => Promise<void>;

export interface LocalQueueMetrics {
  pendingCount: number;
  deadLetterCount: number;
  retriedCount: number;
  processedCount: number;
}

export class LocalQueue implements QueueLike<DeployQueueMessage> {
  private consumer: QueueConsumerFn | null = null;
  private readonly pendingTimers = new Set<NodeJS.Timeout>();
  public readonly deadLetterMessages: DeployQueueMessage[] = [];
  private processedCount = 0;
  private retriedCount = 0;
  private readonly maxDeliveryAttempts: number;

  constructor(options?: { maxDeliveryAttempts?: number }) {
    this.maxDeliveryAttempts = Math.max(1, Math.min(10, options?.maxDeliveryAttempts ?? 3));
  }

  setConsumer(fn: QueueConsumerFn): void {
    this.consumer = fn;
  }

  async send(message: DeployQueueMessage, options?: { delaySeconds?: number }): Promise<void> {
    const delayMs = Math.max(0, (options?.delaySeconds ?? 0) * 1000);
    const timer = setTimeout(async () => {
      this.pendingTimers.delete(timer);
      if (!this.consumer) return;
      try {
        await this.consumer([message]);
        this.processedCount += 1;
      } catch {
        const nextAttempt = (message.attempt ?? 1) + 1;
        if (nextAttempt <= this.maxDeliveryAttempts) {
          this.retriedCount += 1;
          const retryMsg: DeployQueueMessage = { ...message, attempt: nextAttempt };
          await this.send(retryMsg, { delaySeconds: Math.min(10, Math.pow(2, nextAttempt - 1)) });
        } else {
          this.deadLetterMessages.push(message);
        }
      }
    }, delayMs);
    this.pendingTimers.add(timer);
  }

  async sendBatch(messages: Array<{ body: DeployQueueMessage; delaySeconds?: number }>): Promise<void> {
    for (const item of messages) {
      await this.send(item.body, { delaySeconds: item.delaySeconds });
    }
  }

  getMetrics(): LocalQueueMetrics {
    return {
      pendingCount: this.pendingTimers.size,
      deadLetterCount: this.deadLetterMessages.length,
      retriedCount: this.retriedCount,
      processedCount: this.processedCount,
    };
  }

  shutdown(): void {
    for (const t of this.pendingTimers) {
      clearTimeout(t);
    }
    this.pendingTimers.clear();
  }
}

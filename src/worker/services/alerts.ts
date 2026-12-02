import { isPrivateOrLoopbackHost, isValidPublicHostname, normalizeHostname } from '../../proxy-worker/proxy-config';
import { safeOutboundFetch } from '../../proxy-worker/upstream-fetch';
import { encryptSecret, generateUuid, hmacSha256Hex, redactSecrets } from '../crypto';
import { decryptSecretWithEnv, getEncryptionKey } from '../security';
import type { WorkerEnv } from '../types';

export type AlertEventType =
  | 'deployment.failed'
  | 'worker.drift_detected'
  | 'proxy.unhealthy'
  | 'proxy.recovered'
  | 'canary.auto_rollback'
  | 'canary.degraded'
  | 'canary.recovered'
  | 'git.deploy_triggered'
  | 'git.sync_failed'
  | 'account.token_expiring'
  | 'app.health_failed'
  | 'app.health_degraded'
  | 'app.health_recovered'
  | 'incident.opened'
  | 'incident.acknowledged'
  | 'incident.resolved';

export const ALL_ALERT_EVENTS: AlertEventType[] = [
  'deployment.failed',
  'worker.drift_detected',
  'proxy.unhealthy',
  'proxy.recovered',
  'canary.auto_rollback',
  'canary.degraded',
  'canary.recovered',
  'git.deploy_triggered',
  'git.sync_failed',
  'account.token_expiring',
  'app.health_failed',
  'app.health_degraded',
  'app.health_recovered',
  'incident.opened',
  'incident.acknowledged',
  'incident.resolved',
];

export interface AlertWebhookRow {
  id: string;
  organization_id: string;
  name: string;
  provider: 'slack' | 'discord' | 'webhook';
  target_url: string;
  encrypted_signing_secret: string | null;
  signing_secret_iv: string | null;
  key_version: string;
  events_json: string;
  enabled: number;
  last_triggered_at: string | null;
  last_status_code: number | null;
  last_error: string | null;
  created_at: string;
  updated_at: string;
}

export function validateAlertWebhookUrl(rawUrl: string): { valid: boolean; normalizedUrl?: string; hostname?: string; error?: string } {
  const raw = typeof rawUrl === 'string' ? rawUrl.trim() : '';
  if (!raw || /[\x00-\x1f\x7f\s\\]/.test(raw) || raw.includes('@') || raw.includes('#')) {
    return { valid: false, error: 'Webhook URL contains disallowed characters, credentials, or fragments.' };
  }
  let parsed: URL;
  try {
    parsed = new URL(raw);
  } catch {
    return { valid: false, error: 'Webhook URL is invalid.' };
  }
  if (parsed.protocol !== 'https:') {
    return { valid: false, error: 'Webhook URL must use HTTPS.' };
  }
  if (parsed.username || parsed.password || parsed.hash) {
    return { valid: false, error: 'Webhook URL must not embed credentials or fragments.' };
  }
  if (parsed.port && parsed.port !== '443') {
    return { valid: false, error: 'Custom non-443 ports are not permitted on webhook URLs.' };
  }
  const host = normalizeHostname(parsed.hostname);
  if (!host || isPrivateOrLoopbackHost(host) || !isValidPublicHostname(host)) {
    return { valid: false, error: 'Private, loopback, or non-public webhook hosts are blocked.' };
  }
  return { valid: true, normalizedUrl: parsed.toString(), hostname: host };
}

function formatWebhookBody(
  provider: 'slack' | 'discord' | 'webhook',
  payload: {
    eventType: string;
    severity: 'info' | 'warning' | 'critical';
    title: string;
    summary: string;
    details?: Record<string, unknown>;
    timestamp: string;
  }
): string {
  if (provider === 'slack') {
    const badge = payload.severity === 'critical' ? '[CRITICAL]' : payload.severity === 'warning' ? '[WARN]' : '[INFO]';
    return JSON.stringify({
      text: `${badge} ClareOS · ${payload.title}: ${payload.summary}`,
      blocks: [
        {
          type: 'section',
          text: {
            type: 'mrkdwn',
            text: `*${badge} ${payload.title}*\n${payload.summary}\n_Event:_ \`${payload.eventType}\` · _Time:_ ${payload.timestamp}`,
          },
        },
      ],
    });
  }

  if (provider === 'discord') {
    const color = payload.severity === 'critical' ? 0xdc2626 : payload.severity === 'warning' ? 0xd97706 : 0xea580c;
    return JSON.stringify({
      content: `**ClareOS Alert — ${payload.title}**`,
      embeds: [
        {
          title: payload.title,
          description: payload.summary,
          color,
          fields: Object.entries(payload.details || {})
            .slice(0, 6)
            .map(([k, v]) => ({
              name: k,
              value: String(v ?? '').slice(0, 200) || '—',
              inline: true,
            })),
          timestamp: payload.timestamp,
        },
      ],
    });
  }

  return JSON.stringify({
    source: 'clareos',
    eventType: payload.eventType,
    severity: payload.severity,
    title: payload.title,
    summary: payload.summary,
    details: payload.details || {},
    timestamp: payload.timestamp,
  });
}

async function deliverToWebhook(
  env: WorkerEnv,
  webhook: AlertWebhookRow,
  payload: {
    eventType: string;
    severity: 'info' | 'warning' | 'critical';
    title: string;
    summary: string;
    details?: Record<string, unknown>;
  }
): Promise<{ status: 'sent' | 'failed'; httpStatus: number | null; errorMessage: string | null }> {
  const urlCheck = validateAlertWebhookUrl(webhook.target_url);
  if (!urlCheck.valid || !urlCheck.normalizedUrl || !urlCheck.hostname) {
    return { status: 'failed', httpStatus: null, errorMessage: urlCheck.error || 'Blocked URL' };
  }

  const timestamp = new Date().toISOString();
  const body = formatWebhookBody(webhook.provider, { ...payload, timestamp });
  const headers: Record<string, string> = {
    'Content-Type': 'application/json',
    'User-Agent': 'ClareOS-Alerts/1.0',
    'X-ClareOS-Event': payload.eventType,
  };

  if (webhook.encrypted_signing_secret && webhook.signing_secret_iv) {
    try {
      const secret = await decryptSecretWithEnv(
        webhook.encrypted_signing_secret,
        webhook.signing_secret_iv,
        env
      );
      const sig = await hmacSha256Hex(secret, body);
      headers['X-ClareOS-Signature-256'] = `sha256=${sig}`;
    } catch {
      // Proceed without signature if decryption fails
    }
  }

  let status: 'sent' | 'failed' = 'failed';
  let httpStatus: number | null = null;
  let errorMessage: string | null = null;

  try {
    const { response: res } = await safeOutboundFetch(urlCheck.normalizedUrl, {
      method: 'POST',
      headers,
      body,
      timeoutMs: 8000,
      allowRedirects: true,
      maxRedirects: 3,
      fetchImpl: env.fetchImpl,
      dnsLookup: env.dnsLookup,
      validateUrl: validateAlertWebhookUrl,
      stripHeadersOnCrossOriginRedirect: ['x-clareos-signature-256', 'authorization', 'cookie', 'x-api-key'],
    });
    httpStatus = res.status;
    if (res.ok) {
      status = 'sent';
    } else {
      errorMessage = `Webhook endpoint returned HTTP ${res.status}`;
    }
  } catch (err) {
    errorMessage = redactSecrets(err instanceof Error ? err.message : 'Webhook delivery failed');
  }

  await env.DB.prepare(
    `INSERT INTO alert_deliveries (
      id, organization_id, webhook_id, event_type, title, payload_json,
      status, http_status, error_message, created_at
    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
  )
    .bind(
      generateUuid(),
      webhook.organization_id,
      webhook.id,
      payload.eventType,
      payload.title,
      body.slice(0, 4000),
      status,
      httpStatus,
      errorMessage,
      timestamp
    )
    .run();

  await env.DB.prepare(
    `UPDATE alert_webhooks SET
      last_triggered_at = ?,
      last_status_code = ?,
      last_error = ?,
      updated_at = ?
     WHERE id = ?`
  )
    .bind(timestamp, httpStatus, errorMessage, timestamp, webhook.id)
    .run();

  return { status, httpStatus, errorMessage };
}

export async function dispatchAlertEvent(
  env: WorkerEnv,
  params: {
    organizationId: string;
    eventType: AlertEventType;
    severity: 'info' | 'warning' | 'critical';
    title: string;
    summary: string;
    details?: Record<string, unknown>;
  }
): Promise<{ delivered: number; failed: number }> {
  try {
    const rows = await env.DB.prepare(
      `SELECT * FROM alert_webhooks WHERE organization_id = ? AND enabled = 1`
    )
      .bind(params.organizationId)
      .all<AlertWebhookRow>();

    let delivered = 0;
    let failed = 0;

    for (const hook of rows.results) {
      let subscribed: string[] = [];
      try {
        subscribed = JSON.parse(hook.events_json || '[]');
      } catch {
        subscribed = [];
      }
      if (subscribed.length > 0 && !subscribed.includes('all') && !subscribed.includes(params.eventType)) {
        continue;
      }

      const res = await deliverToWebhook(env, hook, {
        eventType: params.eventType,
        severity: params.severity,
        title: params.title,
        summary: params.summary,
        details: params.details,
      });
      if (res.status === 'sent') delivered++;
      else failed++;
    }

    return { delivered, failed };
  } catch {
    return { delivered: 0, failed: 0 };
  }
}

export async function dispatchAlertEventsWithDedupe(
  env: WorkerEnv,
  params: {
    organizationId: string;
    eventTypes: AlertEventType[];
    severity: 'info' | 'warning' | 'critical';
    title: string;
    summary: string;
    details?: Record<string, unknown>;
  }
): Promise<{ delivered: number; failed: number; results: Array<{ webhookId: string; webhookName: string; provider: string; status: 'sent' | 'failed'; httpStatus: number | null; errorMessage: string | null }> }> {
  try {
    const rows = await env.DB.prepare(
      `SELECT * FROM alert_webhooks WHERE organization_id = ? AND enabled = 1`
    )
      .bind(params.organizationId)
      .all<AlertWebhookRow>();

    let delivered = 0;
    let failed = 0;
    const results: Array<{
      webhookId: string;
      webhookName: string;
      provider: string;
      status: 'sent' | 'failed';
      httpStatus: number | null;
      errorMessage: string | null;
    }> = [];

    const primaryEvent = params.eventTypes[0] || 'incident.opened';

    for (const hook of rows.results) {
      let subscribed: string[] = [];
      try {
        subscribed = JSON.parse(hook.events_json || '[]');
      } catch {
        subscribed = [];
      }
      const matchedEvent =
        subscribed.length === 0 || subscribed.includes('all')
          ? primaryEvent
          : params.eventTypes.find((evt) => subscribed.includes(evt));
      if (!matchedEvent) {
        continue;
      }

      const res = await deliverToWebhook(env, hook, {
        eventType: matchedEvent,
        severity: params.severity,
        title: params.title,
        summary: params.summary,
        details: params.details,
      });
      if (res.status === 'sent') delivered++;
      else failed++;

      results.push({
        webhookId: hook.id,
        webhookName: hook.name,
        provider: hook.provider,
        status: res.status,
        httpStatus: res.httpStatus,
        errorMessage: res.errorMessage,
      });
    }

    return { delivered, failed, results };
  } catch (err) {
    return {
      delivered: 0,
      failed: 0,
      results: [
        {
          webhookId: 'system',
          webhookName: 'Alert dispatcher',
          provider: 'webhook',
          status: 'failed',
          httpStatus: null,
          errorMessage: redactSecrets(err instanceof Error ? err.message : 'Alert dispatch failed'),
        },
      ],
    };
  }
}

export async function createAlertWebhook(
  env: WorkerEnv,
  params: {
    organizationId: string;
    userId: string;
    name: string;
    provider: 'slack' | 'discord' | 'webhook';
    targetUrl: string;
    signingSecret?: string;
    events: AlertEventType[];
  }
): Promise<{ id: string }> {
  const urlCheck = validateAlertWebhookUrl(params.targetUrl);
  if (!urlCheck.valid || !urlCheck.normalizedUrl) {
    throw new Error(urlCheck.error || 'Invalid webhook URL');
  }

  let encryptedSecret: string | null = null;
  let secretIv: string | null = null;
  if (params.signingSecret && params.signingSecret.trim().length > 0) {
    const enc = await encryptSecret(params.signingSecret.trim(), getEncryptionKey(env), env.ENCRYPTION_KEY_VERSION || 'v1');
    encryptedSecret = enc.ciphertext;
    secretIv = enc.iv;
  }

  const id = generateUuid();
  const now = new Date().toISOString();
  await env.DB.prepare(
    `INSERT INTO alert_webhooks (
      id, organization_id, name, provider, target_url,
      encrypted_signing_secret, signing_secret_iv, key_version,
      events_json, enabled, created_by, created_at, updated_at
    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 1, ?, ?, ?)`
  )
    .bind(
      id,
      params.organizationId,
      params.name.trim(),
      params.provider,
      urlCheck.normalizedUrl,
      encryptedSecret,
      secretIv,
      env.ENCRYPTION_KEY_VERSION || 'v1',
      JSON.stringify(params.events.length > 0 ? params.events : ALL_ALERT_EVENTS),
      params.userId,
      now,
      now
    )
    .run();

  return { id };
}

export async function testAlertWebhook(
  env: WorkerEnv,
  organizationId: string,
  webhookId: string
) {
  const hook = await env.DB.prepare(
    `SELECT * FROM alert_webhooks WHERE id = ? AND organization_id = ?`
  )
    .bind(webhookId, organizationId)
    .first<AlertWebhookRow>();

  if (!hook) {
    throw new Error('Alert webhook not found');
  }

  return deliverToWebhook(env, hook, {
    eventType: 'deployment.failed',
    severity: 'info',
    title: 'ClareOS Test Alert',
    summary: `Connectivity test from ClareOS to "${hook.name}" (${hook.provider}).`,
    details: { webhookId: hook.id, provider: hook.provider },
  });
}

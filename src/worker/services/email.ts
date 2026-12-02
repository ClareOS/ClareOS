import { validateUpstreamUrl } from '../../proxy-worker/proxy-config';
import { redactSecrets } from '../crypto';
import type { WorkerEnv } from '../types';

function readEnvSetting(env: WorkerEnv, key: keyof WorkerEnv): string | undefined {
  const envVal = env[key];
  if (typeof envVal === 'string' && envVal.trim()) {
    return envVal.trim();
  }
  if (typeof process !== 'undefined' && process.env) {
    const procVal = process.env[key as string];
    if (typeof procVal === 'string' && procVal.trim()) {
      return procVal.trim();
    }
  }
  return undefined;
}

function containsHeaderControlChars(value: string): boolean {
  return /[\r\n\0]/.test(value);
}

export function isEmailDeliveryConfigured(env: WorkerEnv): boolean {
  const resendKey = readEnvSetting(env, 'RESEND_API_KEY');
  const webhookUrl = readEnvSetting(env, 'EMAIL_WEBHOOK_URL');
  if (resendKey) {
    const from = readEnvSetting(env, 'EMAIL_FROM');
    return Boolean(from && !containsHeaderControlChars(from));
  }
  if (webhookUrl) {
    const valid = validateUpstreamUrl(webhookUrl, { allowCustomHttpsOrigin: true });
    return valid.valid;
  }
  return false;
}

export async function sendTransactionalEmail(
  env: WorkerEnv,
  params: {
    to: string;
    subject: string;
    text: string;
    html: string;
  }
): Promise<{ sent: boolean; provider: 'resend' | 'webhook' }> {
  const to = params.to.trim();
  const subject = params.subject.trim();
  if (!to || !subject || containsHeaderControlChars(to) || containsHeaderControlChars(subject)) {
    throw new Error('Invalid transactional email recipient or subject.');
  }

  const fetchFn = env.fetchImpl ?? fetch;
  const resendKey = readEnvSetting(env, 'RESEND_API_KEY');
  const emailFrom = readEnvSetting(env, 'EMAIL_FROM');

  if (resendKey) {
    if (!emailFrom || containsHeaderControlChars(emailFrom)) {
      throw new Error('EMAIL_FROM must be configured when RESEND_API_KEY is enabled.');
    }
    const res = await fetchFn('https://api.resend.com/emails', {
      method: 'POST',
      headers: {
        Authorization: `Bearer ${resendKey}`,
        'Content-Type': 'application/json',
      },
      body: JSON.stringify({
        from: emailFrom,
        to: [to],
        subject,
        text: params.text,
        html: params.html,
      }),
    });
    if (!res.ok) {
      throw new Error(`Transactional email delivery failed via Resend (HTTP ${res.status}).`);
    }
    return { sent: true, provider: 'resend' };
  }

  const webhookUrl = readEnvSetting(env, 'EMAIL_WEBHOOK_URL');
  if (webhookUrl) {
    const valid = validateUpstreamUrl(webhookUrl, { allowCustomHttpsOrigin: true });
    if (!valid.valid || !valid.normalizedUrl) {
      throw new Error(redactSecrets(valid.error || 'EMAIL_WEBHOOK_URL must be a safe public HTTPS URL.'));
    }
    const webhookSecret = readEnvSetting(env, 'EMAIL_WEBHOOK_SECRET');
    const headers: Record<string, string> = {
      'Content-Type': 'application/json',
    };
    if (webhookSecret) {
      headers.Authorization = `Bearer ${webhookSecret}`;
    }
    const res = await fetchFn(valid.normalizedUrl, {
      method: 'POST',
      headers,
      body: JSON.stringify({
        from: emailFrom || undefined,
        to,
        subject,
        text: params.text,
        html: params.html,
      }),
    });
    if (!res.ok) {
      throw new Error(`Transactional email delivery failed via webhook (HTTP ${res.status}).`);
    }
    return { sent: true, provider: 'webhook' };
  }

  throw new Error('Outbound transactional email provider is not configured.');
}

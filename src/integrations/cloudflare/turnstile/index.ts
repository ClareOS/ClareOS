import { sha256Hex } from '../../../worker/crypto';
import { decryptSecretWithEnv } from '../../../worker/security';
import type { WorkerEnv } from '../../../worker/types';
import { createCloudflareSdk, cloudflareJsonRequest, collectPaginated } from '../client';
import { normalizeCloudflareError } from '../errors';
import type { TurnstileVerifyParams, TurnstileVerifyResult } from '../types';

export const CLOUDFLARE_TURNSTILE_SITEVERIFY_URL =
  'https://challenges.cloudflare.com/turnstile/v0/siteverify';

const TURNSTILE_MAX_AGE_MS = 5 * 60 * 1000;

export function isTurnstileConfigured(env: Partial<WorkerEnv> | undefined): {
  enabled: boolean;
  siteKey: string | null;
  hasSecret: boolean;
} {
  const siteKey = env?.CLOUDFLARE_TURNSTILE_SITE_KEY?.trim() || null;
  const secretKey = env?.CLOUDFLARE_TURNSTILE_SECRET_KEY?.trim() || null;
  const explicit = env?.TURNSTILE_ENABLED;
  const enabled = explicit === 'true' || Boolean(explicit !== 'false' && secretKey && siteKey);
  return {
    enabled,
    siteKey: enabled ? siteKey : null,
    hasSecret: Boolean(secretKey),
  };
}

function getAllowedTurnstileHostnames(
  env: Partial<WorkerEnv>,
  expectedHostname?: string,
  extraHostnames?: string[]
): string[] {
  const allowed = new Set<string>();
  if (expectedHostname) {
    allowed.add(expectedHostname.toLowerCase());
  }
  if (Array.isArray(extraHostnames)) {
    for (const part of extraHostnames) {
      const h = part.trim().toLowerCase();
      if (h) allowed.add(h);
    }
  }
  const csv = env.TURNSTILE_ALLOWED_HOSTNAMES;
  if (csv) {
    for (const part of csv.split(',')) {
      const h = part.trim().toLowerCase();
      if (h) allowed.add(h);
    }
  }
  if (env.APP_URL) {
    try {
      allowed.add(new URL(env.APP_URL).hostname.toLowerCase());
    } catch {
      // ignore invalid APP_URL
    }
  }
  return Array.from(allowed);
}

export async function resolveOrgTurnstileSecret(
  env: WorkerEnv,
  organizationId: string
): Promise<{
  configured: boolean;
  enabled: boolean;
  siteKey: string | null;
  secretKey: string | null;
  allowedHostnames: string[];
}> {
  const row = await env.DB.prepare(
    `SELECT enabled, site_key, encrypted_secret_key, secret_key_iv, allowed_hostnames_json
     FROM cloudflare_turnstile_configs WHERE organization_id = ?`
  )
    .bind(organizationId)
    .first<{
      enabled: number;
      site_key: string;
      encrypted_secret_key: string | null;
      secret_key_iv: string | null;
      allowed_hostnames_json: string;
    }>()
    .catch(() => null);

  if (!row) {
    const envCfg = isTurnstileConfigured(env);
    return {
      configured: Boolean(envCfg.siteKey && envCfg.hasSecret),
      enabled: envCfg.enabled,
      siteKey: envCfg.siteKey,
      secretKey: env.CLOUDFLARE_TURNSTILE_SECRET_KEY?.trim() || null,
      allowedHostnames: [],
    };
  }

  let secretKey: string | null = null;
  if (row.encrypted_secret_key && row.secret_key_iv) {
    secretKey = await decryptSecretWithEnv(row.encrypted_secret_key, row.secret_key_iv, env);
  }
  let allowedHostnames: string[] = [];
  try {
    const parsed = JSON.parse(row.allowed_hostnames_json || '[]');
    if (Array.isArray(parsed)) {
      allowedHostnames = parsed.filter((v): v is string => typeof v === 'string' && v.trim().length > 0);
    }
  } catch {
    allowedHostnames = [];
  }

  return {
    configured: Boolean(row.site_key && secretKey),
    enabled: row.enabled === 1,
    siteKey: row.site_key || null,
    secretKey,
    allowedHostnames,
  };
}

export async function verifyTurnstileWithSecret(
  env: Pick<
    WorkerEnv,
    'DB' | 'fetchImpl' | 'TURNSTILE_ALLOWED_HOSTNAMES' | 'APP_URL'
  >,
  params: TurnstileVerifyParams,
  options: {
    secretKey: string | null | undefined;
    enabled: boolean;
    extraAllowedHostnames?: string[];
  }
): Promise<TurnstileVerifyResult> {
  const secret = options.secretKey?.trim();

  if (!options.enabled) {
    return { verified: true, bypassed: true };
  }

  // Fail closed when Turnstile is explicitly enabled without secret key
  if (!secret) {
    return {
      verified: false,
      bypassed: false,
      reason: 'Turnstile is enabled but server verification secret is missing.',
    };
  }

  const token = typeof params.token === 'string' ? params.token.trim() : '';
  if (!token || token.length > 4096) {
    return {
      verified: false,
      bypassed: false,
      reason: 'Turnstile verification token is required.',
    };
  }

  const tokenHash = sha256Hex(token);
  const nowIso = new Date().toISOString();

  // Prune expired used tokens opportunistically
  await env.DB.prepare(`DELETE FROM turnstile_used_tokens WHERE expires_at <= ?`)
    .bind(nowIso)
    .run()
    .catch(() => undefined);

  const alreadyUsed = await env.DB.prepare(
    `SELECT token_hash FROM turnstile_used_tokens WHERE token_hash = ?`
  )
    .bind(tokenHash)
    .first<{ token_hash: string }>();

  if (alreadyUsed) {
    return {
      verified: false,
      bypassed: false,
      reason: 'Turnstile verification token has already been consumed.',
    };
  }

  const form = new URLSearchParams();
  form.set('secret', secret);
  form.set('response', token);
  if (params.remoteIp && params.remoteIp !== 'unknown') {
    form.set('remoteip', params.remoteIp);
  }

  const fetchFn = env.fetchImpl ?? globalThis.fetch.bind(globalThis);
  let verifyRes: Response;
  try {
    verifyRes = await fetchFn(CLOUDFLARE_TURNSTILE_SITEVERIFY_URL, {
      method: 'POST',
      headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
      body: form.toString(),
    });
  } catch {
    return {
      verified: false,
      bypassed: false,
      reason: 'Unable to reach Cloudflare Turnstile verification service.',
    };
  }

  const data = (await verifyRes.json().catch(() => null)) as {
    success?: boolean;
    hostname?: string;
    action?: string;
    challenge_ts?: string;
    'error-codes'?: string[];
  } | null;

  if (!verifyRes.ok || !data?.success) {
    return {
      verified: false,
      bypassed: false,
      reason: data?.['error-codes']?.length
        ? `Turnstile verification failed (${data['error-codes'].join(', ')})`
        : 'Turnstile verification failed.',
    };
  }

  if (params.expectedAction && data.action && data.action !== params.expectedAction) {
    return {
      verified: false,
      bypassed: false,
      reason: 'Turnstile action mismatch.',
    };
  }

  const allowedHosts = getAllowedTurnstileHostnames(env, params.expectedHostname, options.extraAllowedHostnames);
  if (allowedHosts.length > 0 && data.hostname) {
    const gotHost = data.hostname.toLowerCase();
    if (!allowedHosts.includes(gotHost)) {
      return {
        verified: false,
        bypassed: false,
        reason: `Turnstile hostname mismatch (${gotHost}).`,
      };
    }
  }

  if (data.challenge_ts) {
    const tsMs = Date.parse(data.challenge_ts);
    if (!Number.isFinite(tsMs) || Date.now() - tsMs > TURNSTILE_MAX_AGE_MS) {
      return {
        verified: false,
        bypassed: false,
        reason: 'Turnstile challenge token has expired.',
      };
    }
  }

  // Record consumed token atomically for replay protection
  const expiresAtIso = new Date(Date.now() + 10 * 60 * 1000).toISOString();
  const insertRes = await env.DB.prepare(
    `INSERT OR IGNORE INTO turnstile_used_tokens (token_hash, action, hostname, expires_at, created_at)
     VALUES (?, ?, ?, ?, ?)`
  )
    .bind(
      tokenHash,
      data.action ?? params.expectedAction ?? null,
      data.hostname ?? null,
      expiresAtIso,
      nowIso
    )
    .run();

  if (Number(insertRes.meta?.changes ?? 0) === 0) {
    return {
      verified: false,
      bypassed: false,
      reason: 'Turnstile verification token replay detected.',
    };
  }

  return {
    verified: true,
    bypassed: false,
    hostname: data.hostname,
    action: data.action,
    challengeTs: data.challenge_ts,
  };
}

export async function verifyTurnstileToken(
  env: Pick<
    WorkerEnv,
    | 'DB'
    | 'fetchImpl'
    | 'CLOUDFLARE_TURNSTILE_SECRET_KEY'
    | 'CLOUDFLARE_TURNSTILE_SITE_KEY'
    | 'TURNSTILE_ENABLED'
    | 'TURNSTILE_ALLOWED_HOSTNAMES'
    | 'APP_URL'
  >,
  params: TurnstileVerifyParams
): Promise<TurnstileVerifyResult> {
  const cfg = isTurnstileConfigured(env);
  return verifyTurnstileWithSecret(env, params, {
    secretKey: env.CLOUDFLARE_TURNSTILE_SECRET_KEY,
    enabled: cfg.enabled,
  });
}

// --- Turnstile Widget Management via Cloudflare SDK ---

export interface SanitizedTurnstileWidget {
  sitekey: string;
  name: string;
  mode: string;
  domains: string[];
  bot_fight_mode?: boolean;
  clearance_level?: string;
  region?: string;
  created_on?: string;
  modified_on?: string;
  secretConfigured: boolean;
}

export function sanitizeTurnstileWidget(raw: unknown): SanitizedTurnstileWidget {
  const obj = (raw && typeof raw === 'object' ? raw : {}) as Record<string, unknown>;
  const domains = Array.isArray(obj.domains)
    ? obj.domains.filter((d): d is string => typeof d === 'string')
    : [];
  return {
    sitekey: String(obj.sitekey || ''),
    name: String(obj.name || 'Turnstile Widget'),
    mode: String(obj.mode || 'managed'),
    domains,
    ...(typeof obj.bot_fight_mode === 'boolean' ? { bot_fight_mode: obj.bot_fight_mode } : {}),
    ...(typeof obj.clearance_level === 'string' ? { clearance_level: obj.clearance_level } : {}),
    ...(typeof obj.region === 'string' ? { region: obj.region } : {}),
    ...(typeof obj.created_on === 'string' ? { created_on: obj.created_on } : {}),
    ...(typeof obj.modified_on === 'string' ? { modified_on: obj.modified_on } : {}),
    secretConfigured: Boolean(obj.secret || obj.sitekey),
  };
}

export async function listTurnstileWidgets(env: Pick<WorkerEnv, 'fetchImpl'>, token: string, accountId: string) {
  try {
    const sdk = createCloudflareSdk(token, env);
    const items = await collectPaginated(sdk.turnstile.widgets.list({ account_id: accountId }));
    return items.map(sanitizeTurnstileWidget);
  } catch (err) {
    try {
      const res = await cloudflareJsonRequest<unknown[]>(
        env,
        token,
        `/accounts/${encodeURIComponent(accountId)}/challenges/widgets`
      );
      return (Array.isArray(res.result) ? res.result : []).map(sanitizeTurnstileWidget);
    } catch {
      throw normalizeCloudflareError(err, 'Failed to list Turnstile widgets');
    }
  }
}

export async function createTurnstileWidget(
  env: Pick<WorkerEnv, 'fetchImpl'>,
  token: string,
  accountId: string,
  input: {
    name: string;
    domains: string[];
    mode?: 'non-interactive' | 'invisible' | 'managed';
    botFightMode?: boolean;
  }
) {
  const domains = input.domains.map((d) => d.trim().toLowerCase()).filter(Boolean);
  try {
    const sdk = createCloudflareSdk(token, env);
    const created = await sdk.turnstile.widgets.create({
      account_id: accountId,
      name: input.name.trim(),
      domains,
      mode: input.mode ?? 'managed',
      ...(input.botFightMode !== undefined ? { bot_fight_mode: input.botFightMode } : {}),
    });
    return sanitizeTurnstileWidget(created);
  } catch (err) {
    try {
      const res = await cloudflareJsonRequest<Record<string, unknown>>(
        env,
        token,
        `/accounts/${encodeURIComponent(accountId)}/challenges/widgets`,
        {
          method: 'POST',
          body: JSON.stringify({
            name: input.name.trim(),
            domains,
            mode: input.mode ?? 'managed',
            ...(input.botFightMode !== undefined ? { bot_fight_mode: input.botFightMode } : {}),
          }),
        }
      );
      return sanitizeTurnstileWidget(res.result);
    } catch {
      throw normalizeCloudflareError(err, 'Failed to create Turnstile widget');
    }
  }
}

export async function updateTurnstileWidget(
  env: Pick<WorkerEnv, 'fetchImpl'>,
  token: string,
  accountId: string,
  sitekey: string,
  input: {
    name: string;
    domains: string[];
    mode?: 'non-interactive' | 'invisible' | 'managed';
    botFightMode?: boolean;
  }
) {
  const domains = input.domains.map((d) => d.trim().toLowerCase()).filter(Boolean);
  const res = await cloudflareJsonRequest<Record<string, unknown>>(
    env,
    token,
    `/accounts/${encodeURIComponent(accountId)}/challenges/widgets/${encodeURIComponent(sitekey)}`,
    {
      method: 'PUT',
      body: JSON.stringify({
        name: input.name.trim(),
        domains,
        mode: input.mode ?? 'managed',
        ...(input.botFightMode !== undefined ? { bot_fight_mode: input.botFightMode } : {}),
      }),
    }
  );
  return sanitizeTurnstileWidget(res.result);
}

export async function deleteTurnstileWidget(
  env: Pick<WorkerEnv, 'fetchImpl'>,
  token: string,
  accountId: string,
  sitekey: string
) {
  const res = await cloudflareJsonRequest<Record<string, unknown>>(
    env,
    token,
    `/accounts/${encodeURIComponent(accountId)}/challenges/widgets/${encodeURIComponent(sitekey)}`,
    { method: 'DELETE' }
  );
  return res.result;
}

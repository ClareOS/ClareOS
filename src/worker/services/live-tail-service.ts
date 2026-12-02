import { CloudflareApiException } from '../../integrations/cloudflare';
import { CloudflareApiClient } from '../cloudflare-api';
import { generateUuid, redactSecrets } from '../crypto';
import { recordAuditLog } from '../security';
import type { WorkerEnv } from '../types';
import { resolveAccountToken, type CloudflareAccountRow } from './credentials';

export const MAX_ACTIVE_TAIL_SESSIONS_PER_ORG = 3;
export const DEFAULT_TAIL_DURATION_SECONDS = 900;
export const MIN_TAIL_DURATION_SECONDS = 60;
export const MAX_TAIL_DURATION_SECONDS = 1800;

export interface TailFilterOptions {
  status?: 'all' | 'ok' | 'error';
  level?: 'all' | 'error' | 'warn' | 'info';
  search?: string;
}

export interface LiveTailSessionSummary {
  id: string;
  organization_id: string;
  cloudflare_account_id: string;
  account_name?: string;
  cf_account_id?: string;
  project_id: string | null;
  script_name: string;
  cf_tail_id: string;
  tail_url: string;
  stream_path: string;
  stream_mode: string;
  max_duration_seconds: number;
  filters: TailFilterOptions;
  expires_at: string;
  status: 'active' | 'expired' | 'closed';
  events_streamed: number;
  last_activity_at: string | null;
  closed_at: string | null;
  last_error: string | null;
  created_by: string | null;
  created_at: string;
}

export interface NormalizedTailWireEvent {
  id: string;
  timestamp: string;
  outcome: string;
  scriptName: string;
  level: 'log' | 'info' | 'warn' | 'error' | 'exception';
  message: string;
  requestMethod?: string;
  requestUrl?: string;
  responseStatus?: number;
  logs: Array<{ timestamp: string; level: string; message: string }>;
  exceptions: Array<{ timestamp: string; name: string; message: string }>;
}

interface TailWebSocketLike {
  readyState: number;
  accept?: () => void;
  addEventListener(type: string, listener: (event: unknown) => void): void;
  removeEventListener?(type: string, listener: (event: unknown) => void): void;
  close(code?: number, reason?: string): void;
}

function safeJsonParse<T>(raw: string | null | undefined, fallback: T): T {
  if (!raw) return fallback;
  try {
    return JSON.parse(raw) as T;
  } catch {
    return fallback;
  }
}

export function mapTailSessionRow(row: Record<string, unknown>): LiveTailSessionSummary {
  const id = String(row.id);
  return {
    id,
    organization_id: String(row.organization_id),
    cloudflare_account_id: String(row.cloudflare_account_id),
    account_name: row.account_name ? String(row.account_name) : undefined,
    cf_account_id: row.cf_account_id ? String(row.cf_account_id) : undefined,
    project_id: row.project_id ? String(row.project_id) : null,
    script_name: String(row.script_name),
    cf_tail_id: String(row.cf_tail_id),
    tail_url: String(row.tail_url),
    stream_path: `/api/observability/tails/${id}/stream`,
    stream_mode: String(row.stream_mode || 'sse_proxy'),
    max_duration_seconds: Number(row.max_duration_seconds ?? DEFAULT_TAIL_DURATION_SECONDS),
    filters: safeJsonParse<TailFilterOptions>(row.filters_json as string | null, {}),
    expires_at: String(row.expires_at),
    status: String(row.status || 'active') as LiveTailSessionSummary['status'],
    events_streamed: Number(row.events_streamed ?? 0),
    last_activity_at: row.last_activity_at ? String(row.last_activity_at) : null,
    closed_at: row.closed_at ? String(row.closed_at) : null,
    last_error: row.last_error ? String(row.last_error) : null,
    created_by: row.created_by ? String(row.created_by) : null,
    created_at: String(row.created_at),
  };
}

export async function expireStaleTailSessions(env: WorkerEnv, organizationId: string): Promise<void> {
  const nowIso = new Date().toISOString();
  await env.DB.prepare(
    `UPDATE worker_tail_sessions SET status = 'expired'
     WHERE organization_id = ? AND status = 'active' AND expires_at <= ?`
  )
    .bind(organizationId, nowIso)
    .run();
}

export async function listTailSessions(
  env: WorkerEnv,
  organizationId: string,
  options?: { projectId?: string; scriptName?: string; limit?: number }
): Promise<LiveTailSessionSummary[]> {
  await expireStaleTailSessions(env, organizationId);

  const conditions = ['ts.organization_id = ?'];
  const binds: unknown[] = [organizationId];
  if (options?.projectId) {
    conditions.push('ts.project_id = ?');
    binds.push(options.projectId);
  }
  if (options?.scriptName) {
    conditions.push('LOWER(ts.script_name) = LOWER(?)');
    binds.push(options.scriptName);
  }
  const limit = Math.max(1, Math.min(50, options?.limit ?? 30));

  const rows = await env.DB.prepare(
    `SELECT ts.*, a.account_name, a.cf_account_id
     FROM worker_tail_sessions ts
     JOIN cloudflare_accounts a ON a.id = ts.cloudflare_account_id
     WHERE ${conditions.join(' AND ')}
     ORDER BY ts.created_at DESC
     LIMIT ?`
  )
    .bind(...binds, limit)
    .all<Record<string, unknown>>();

  return rows.results.map(mapTailSessionRow);
}

export async function createLiveTailSession(
  env: WorkerEnv,
  params: {
    organizationId: string;
    actorUserId: string;
    cloudflareAccountId: string;
    scriptName: string;
    projectId?: string | null;
    maxDurationSeconds?: number;
    filters?: TailFilterOptions;
    ipAddress?: string | null;
  }
): Promise<LiveTailSessionSummary> {
  await expireStaleTailSessions(env, params.organizationId);

  const activeCountRow = await env.DB.prepare(
    `SELECT COUNT(*) AS cnt FROM worker_tail_sessions WHERE organization_id = ? AND status = 'active'`
  )
    .bind(params.organizationId)
    .first<{ cnt: number }>();

  if (Number(activeCountRow?.cnt ?? 0) >= MAX_ACTIVE_TAIL_SESSIONS_PER_ORG) {
    throw new Error(
      `Maximum of ${MAX_ACTIVE_TAIL_SESSIONS_PER_ORG} concurrent active Live Tail sessions reached for your organization. Close an existing session first.`
    );
  }

  const account = await env.DB.prepare(
    `SELECT * FROM cloudflare_accounts WHERE id = ? AND organization_id = ?`
  )
    .bind(params.cloudflareAccountId, params.organizationId)
    .first<CloudflareAccountRow>();

  if (!account) {
    throw new Error('Cloudflare account not found');
  }
  if (account.status !== 'connected') {
    throw new Error(
      `Cloudflare account "${account.account_name}" is currently ${account.status} and cannot open a Live Tail session. Reconnect the account first.`
    );
  }

  let validatedProjectId: string | null = null;
  if (params.projectId) {
    const project = await env.DB.prepare(
      `SELECT id FROM worker_projects WHERE id = ? AND organization_id = ?`
    )
      .bind(params.projectId, params.organizationId)
      .first<{ id: string }>();
    if (!project) {
      throw new Error('Application project not found in organization');
    }
    validatedProjectId = project.id;
  }

  const boundedDuration = Math.max(
    MIN_TAIL_DURATION_SECONDS,
    Math.min(MAX_TAIL_DURATION_SECONDS, Math.round(params.maxDurationSeconds ?? DEFAULT_TAIL_DURATION_SECONDS))
  );

  const token = await resolveAccountToken(env, account);
  const cf = new CloudflareApiClient({ fetchFn: env.fetchImpl });
  let tail: { id: string; url: string; expires_at: string };
  try {
    tail = await cf.createWorkerTail(token, account.cf_account_id, params.scriptName);
  } catch (err) {
    if (err instanceof CloudflareApiException) {
      if (err.status === 401 || err.status === 403) {
        throw new Error(
          `Permission error (HTTP ${err.status}): Cloudflare account "${account.account_name}" lacks Workers Tail permissions for "${params.scriptName}".`
        );
      }
      if (err.status === 404) {
        throw new Error(
          `Worker script "${params.scriptName}" was not found on Cloudflare account "${account.account_name}" (HTTP 404). Deploy the Worker before starting Live Tail.`
        );
      }
      throw new Error(
        `Cloudflare Live Tail is unavailable or unsupported for "${params.scriptName}" (HTTP ${err.status}): ${redactSecrets(err.message)}`
      );
    }
    throw err;
  }

  const nowDate = new Date();
  const nowIso = nowDate.toISOString();
  const capExpiryIso = new Date(nowDate.getTime() + boundedDuration * 1000).toISOString();
  const cfExpiryMs = Date.parse(tail.expires_at);
  const effectiveExpiresAt =
    !Number.isNaN(cfExpiryMs) && cfExpiryMs < Date.parse(capExpiryIso) ? new Date(cfExpiryMs).toISOString() : capExpiryIso;

  const id = generateUuid();
  const filters: TailFilterOptions = {
    status: params.filters?.status || 'all',
    level: params.filters?.level || 'all',
    search: params.filters?.search?.trim() || undefined,
  };

  await env.DB.prepare(
    `INSERT INTO worker_tail_sessions (
      id, organization_id, cloudflare_account_id, script_name,
      cf_tail_id, tail_url, expires_at, status, created_by, created_at,
      project_id, stream_mode, max_duration_seconds, filters_json, events_streamed
    ) VALUES (?, ?, ?, ?, ?, ?, ?, 'active', ?, ?, ?, 'sse_proxy', ?, ?, 0)`
  )
    .bind(
      id,
      params.organizationId,
      account.id,
      params.scriptName,
      tail.id,
      tail.url,
      effectiveExpiresAt,
      params.actorUserId,
      nowIso,
      validatedProjectId,
      boundedDuration,
      JSON.stringify(filters)
    )
    .run();

  await recordAuditLog(env, {
    organizationId: params.organizationId,
    actorUserId: params.actorUserId,
    action: 'tail.session_created',
    resourceType: 'worker_tail_session',
    resourceId: id,
    status: 'success',
    ipAddress: params.ipAddress ?? undefined,
    details: {
      scriptName: params.scriptName,
      projectId: validatedProjectId,
      cfTailId: tail.id,
      maxDurationSeconds: boundedDuration,
    },
  });

  return {
    id,
    organization_id: params.organizationId,
    cloudflare_account_id: account.id,
    account_name: account.account_name,
    cf_account_id: account.cf_account_id,
    project_id: validatedProjectId,
    script_name: params.scriptName,
    cf_tail_id: tail.id,
    tail_url: tail.url,
    stream_path: `/api/observability/tails/${id}/stream`,
    stream_mode: 'sse_proxy',
    max_duration_seconds: boundedDuration,
    filters,
    expires_at: effectiveExpiresAt,
    status: 'active',
    events_streamed: 0,
    last_activity_at: null,
    closed_at: null,
    last_error: null,
    created_by: params.actorUserId,
    created_at: nowIso,
  };
}

export async function closeLiveTailSession(
  env: WorkerEnv,
  params: {
    organizationId: string;
    actorUserId: string;
    sessionId: string;
    ipAddress?: string | null;
  }
): Promise<boolean> {
  const session = await env.DB.prepare(
    `SELECT ts.*, a.cf_account_id
     FROM worker_tail_sessions ts
     JOIN cloudflare_accounts a ON a.id = ts.cloudflare_account_id
     WHERE ts.id = ? AND ts.organization_id = ?`
  )
    .bind(params.sessionId, params.organizationId)
    .first<{
      id: string;
      cloudflare_account_id: string;
      script_name: string;
      cf_tail_id: string;
      cf_account_id: string;
    }>();

  if (!session) {
    return false;
  }

  const account = await env.DB.prepare(`SELECT * FROM cloudflare_accounts WHERE id = ?`)
    .bind(session.cloudflare_account_id)
    .first<CloudflareAccountRow>();

  if (account) {
    try {
      const token = await resolveAccountToken(env, account);
      const cf = new CloudflareApiClient({ fetchFn: env.fetchImpl });
      await cf.deleteWorkerTail(token, account.cf_account_id, session.script_name, session.cf_tail_id);
    } catch {
      // Upstream Cloudflare tail may already be closed/expired
    }
  }

  const now = new Date().toISOString();
  await env.DB.prepare(
    `UPDATE worker_tail_sessions SET status = 'closed', closed_at = COALESCE(closed_at, ?) WHERE id = ?`
  )
    .bind(now, params.sessionId)
    .run();

  await recordAuditLog(env, {
    organizationId: params.organizationId,
    actorUserId: params.actorUserId,
    action: 'tail.session_closed',
    resourceType: 'worker_tail_session',
    resourceId: params.sessionId,
    status: 'success',
    ipAddress: params.ipAddress ?? undefined,
    details: { scriptName: session.script_name },
  });

  return true;
}

/**
 * Normalizes a real Cloudflare Workers `trace-v1` wire payload and redacts all secrets/credentials.
 */
export function normalizeCloudflareTailEvent(rawData: unknown, defaultScriptName: string): NormalizedTailWireEvent | null {
  let obj: Record<string, unknown> | null = null;
  if (typeof rawData === 'string') {
    const trimmed = rawData.trim();
    if (!trimmed) return null;
    try {
      obj = JSON.parse(trimmed) as Record<string, unknown>;
    } catch {
      return {
        id: generateUuid(),
        timestamp: new Date().toISOString(),
        outcome: 'log',
        scriptName: defaultScriptName,
        level: 'info',
        message: redactSecrets(trimmed).slice(0, 2000),
        logs: [],
        exceptions: [],
      };
    }
  } else if (rawData && typeof rawData === 'object') {
    obj = rawData as Record<string, unknown>;
  }

  if (!obj) return null;

  const outcome = String(obj.outcome || 'unknown');
  const scriptName = obj.scriptName ? String(obj.scriptName) : defaultScriptName;
  const eventTs =
    typeof obj.eventTimestamp === 'number'
      ? new Date(obj.eventTimestamp).toISOString()
      : new Date().toISOString();

  const evt = (obj.event && typeof obj.event === 'object' ? obj.event : {}) as Record<string, unknown>;
  const req = (evt.request && typeof evt.request === 'object' ? evt.request : {}) as Record<string, unknown>;
  const res = (evt.response && typeof evt.response === 'object' ? evt.response : {}) as Record<string, unknown>;

  const rawLogs = Array.isArray(obj.logs) ? obj.logs : [];
  const logs = rawLogs.slice(0, 40).map((entry) => {
    const rec = (entry && typeof entry === 'object' ? entry : {}) as Record<string, unknown>;
    const msgArr = Array.isArray(rec.message) ? rec.message : [rec.message];
    const msgText = msgArr
      .map((part) => (typeof part === 'string' ? part : JSON.stringify(part ?? '')))
      .join(' ');
    return {
      timestamp:
        typeof rec.timestamp === 'number' ? new Date(rec.timestamp).toISOString() : eventTs,
      level: String(rec.level || 'log'),
      message: redactSecrets(msgText).slice(0, 2000),
    };
  });

  const rawExceptions = Array.isArray(obj.exceptions) ? obj.exceptions : [];
  const exceptions = rawExceptions.slice(0, 20).map((entry) => {
    const rec = (entry && typeof entry === 'object' ? entry : {}) as Record<string, unknown>;
    return {
      timestamp:
        typeof rec.timestamp === 'number' ? new Date(rec.timestamp).toISOString() : eventTs,
      name: redactSecrets(String(rec.name || 'Error')).slice(0, 200),
      message: redactSecrets(String(rec.message || 'Unhandled Worker exception')).slice(0, 2000),
    };
  });

  const requestMethod = req.method ? String(req.method) : undefined;
  const requestUrl = req.url ? redactSecrets(String(req.url)).slice(0, 500) : undefined;
  const responseStatus = typeof res.status === 'number' ? res.status : undefined;

  let level: NormalizedTailWireEvent['level'] = 'info';
  if (exceptions.length > 0 || outcome === 'exception' || outcome === 'exceededCpu' || outcome === 'exceededMemory') {
    level = 'exception';
  } else if (logs.some((l) => l.level === 'error') || (responseStatus !== undefined && responseStatus >= 500)) {
    level = 'error';
  } else if (logs.some((l) => l.level === 'warn') || (responseStatus !== undefined && responseStatus >= 400)) {
    level = 'warn';
  }

  const messageParts: string[] = [];
  if (requestMethod || requestUrl) {
    messageParts.push(`${requestMethod || 'REQ'} ${requestUrl || ''}`.trim());
  }
  if (responseStatus !== undefined) {
    messageParts.push(`HTTP ${responseStatus}`);
  }
  if (exceptions.length > 0) {
    messageParts.push(`${exceptions[0].name}: ${exceptions[0].message}`);
  } else if (logs.length > 0) {
    messageParts.push(logs.map((l) => `[${l.level}] ${l.message}`).join(' | '));
  } else {
    messageParts.push(`Outcome: ${outcome}`);
  }

  return {
    id: generateUuid(),
    timestamp: eventTs,
    outcome,
    scriptName,
    level,
    message: redactSecrets(messageParts.join(' · ')).slice(0, 4000),
    requestMethod,
    requestUrl,
    responseStatus,
    logs,
    exceptions,
  };
}

function matchesTailFilter(event: NormalizedTailWireEvent, filters: TailFilterOptions): boolean {
  if (filters.status === 'error') {
    const isErr =
      event.level === 'error' ||
      event.level === 'exception' ||
      event.outcome === 'exception' ||
      (event.responseStatus !== undefined && event.responseStatus >= 400);
    if (!isErr) return false;
  } else if (filters.status === 'ok') {
    if (event.level === 'error' || event.level === 'exception' || event.outcome !== 'ok') {
      return false;
    }
  }

  if (filters.level && filters.level !== 'all') {
    if (filters.level === 'error' && event.level !== 'error' && event.level !== 'exception') return false;
    if (filters.level === 'warn' && event.level !== 'warn') return false;
    if (filters.level === 'info' && event.level !== 'info' && event.level !== 'log') return false;
  }

  if (filters.search) {
    const q = filters.search.toLowerCase();
    const logText = event.logs.map((l) => `${l.level} ${l.message}`).join(' ');
    const excText = event.exceptions.map((e) => `${e.name} ${e.message}`).join(' ');
    const hay = `${event.scriptName} ${event.outcome} ${event.level} ${event.message} ${event.requestMethod || ''} ${event.requestUrl || ''} ${event.responseStatus ?? ''} ${logText} ${excText}`.toLowerCase();
    if (!hay.includes(q)) return false;
  }

  return true;
}

async function openUpstreamTailWebSocket(
  env: WorkerEnv,
  tailUrl: string
): Promise<TailWebSocketLike> {
  if (!tailUrl.startsWith('wss://')) {
    throw new Error('Upstream Cloudflare Tail URL must use secure WSS transport.');
  }

  if (env.tailWebSocketImpl) {
    return env.tailWebSocketImpl(tailUrl, 'trace-v1');
  }

  // Cloudflare Workers native WebSocket client upgrade (`https://` with Upgrade: websocket)
  const httpsUrl = tailUrl.replace(/^wss:/i, 'https:');
  const hasWorkersWebSocketPair =
    typeof (globalThis as { WebSocketPair?: unknown }).WebSocketPair !== 'undefined';

  if (hasWorkersWebSocketPair && !env.fetchImpl) {
    const upgradeRes = (await fetch(httpsUrl, {
      headers: {
        Upgrade: 'websocket',
        'Sec-WebSocket-Protocol': 'trace-v1',
      },
    })) as Response & { webSocket?: TailWebSocketLike };

    if (!upgradeRes.webSocket) {
      throw new Error('Cloudflare Worker WebSocket upgrade did not return a socket.');
    }
    upgradeRes.webSocket.accept?.();
    return upgradeRes.webSocket;
  }

  // Node 22+ standard globalThis.WebSocket
  const WsCtor = (globalThis as unknown as {
    WebSocket?: new (url: string, protocols?: string | string[]) => TailWebSocketLike;
  }).WebSocket;

  if (typeof WsCtor !== 'function') {
    throw new Error('WebSocket client transport is not available in the current runtime.');
  }

  return new WsCtor(tailUrl, 'trace-v1');
}

function encodeSseFrame(event: string, data: unknown): Uint8Array {
  const payload = `event: ${event}\ndata: ${JSON.stringify(data)}\n\n`;
  return new TextEncoder().encode(payload);
}

async function decodeMessageData(raw: unknown): Promise<string> {
  if (typeof raw === 'string') return raw;
  if (raw instanceof ArrayBuffer) return new TextDecoder().decode(new Uint8Array(raw));
  if (ArrayBuffer.isView(raw)) {
    return new TextDecoder().decode(new Uint8Array(raw.buffer, raw.byteOffset, raw.byteLength));
  }
  if (raw && typeof (raw as { text?: () => Promise<string> }).text === 'function') {
    return await (raw as { text: () => Promise<string> }).text();
  }
  return String(raw ?? '');
}

/**
 * Authenticated server-side SSE proxy bridging a persisted Cloudflare Worker Tail WSS stream
 * to the browser without exposing Cloudflare tokens or raw tail credentials.
 */
export async function createTailSseStreamResponse(
  env: WorkerEnv,
  organizationId: string,
  sessionId: string,
  signal?: AbortSignal
): Promise<Response> {
  await expireStaleTailSessions(env, organizationId);

  const sessionRow = await env.DB.prepare(
    `SELECT * FROM worker_tail_sessions WHERE id = ? AND organization_id = ?`
  )
    .bind(sessionId, organizationId)
    .first<Record<string, unknown>>();

  if (!sessionRow) {
    return Response.json({ error: 'Tail session not found' }, { status: 404 });
  }

  const session = mapTailSessionRow(sessionRow);
  if (session.status !== 'active') {
    return Response.json(
      { error: `Tail session is ${session.status} and cannot be streamed.`, status: session.status },
      { status: 409 }
    );
  }

  const expiryMs = Date.parse(session.expires_at);
  const remainingMs = Number.isNaN(expiryMs)
    ? session.max_duration_seconds * 1000
    : Math.max(0, Math.min(session.max_duration_seconds * 1000, expiryMs - Date.now()));

  if (remainingMs <= 0) {
    await env.DB.prepare(`UPDATE worker_tail_sessions SET status = 'expired' WHERE id = ?`)
      .bind(session.id)
      .run();
    return Response.json({ error: 'Tail session has expired.', status: 'expired' }, { status: 409 });
  }

  let upstreamWs: TailWebSocketLike | null = null;
  let closed = false;
  let heartbeatTimer: ReturnType<typeof setInterval> | null = null;
  let expiryTimer: ReturnType<typeof setTimeout> | null = null;
  let eventsCount = session.events_streamed;

  const stream = new ReadableStream<Uint8Array>({
    async start(controller) {
      const enqueue = (event: string, data: unknown) => {
        if (closed) return;
        try {
          controller.enqueue(encodeSseFrame(event, data));
        } catch {
          cleanup();
        }
      };

      const cleanup = () => {
        if (closed) return;
        closed = true;
        if (heartbeatTimer) {
          clearInterval(heartbeatTimer);
          heartbeatTimer = null;
        }
        if (expiryTimer) {
          clearTimeout(expiryTimer);
          expiryTimer = null;
        }
        if (upstreamWs) {
          try {
            upstreamWs.close(1000, 'Client disconnected');
          } catch {
            // ignore socket close failure
          }
          upstreamWs = null;
        }
        try {
          controller.close();
        } catch {
          // already closed
        }
      };

      if (signal?.aborted) {
        cleanup();
        return;
      }

      signal?.addEventListener('abort', () => {
        cleanup();
      });

      try {
        upstreamWs = await openUpstreamTailWebSocket(env, session.tail_url);
      } catch (err) {
        const safeErr = redactSecrets(err instanceof Error ? err.message : 'Unable to connect upstream Live Tail WebSocket');
        await env.DB.prepare(
          `UPDATE worker_tail_sessions SET last_error = ?, last_activity_at = ? WHERE id = ?`
        )
          .bind(safeErr, new Date().toISOString(), session.id)
          .run()
          .catch(() => undefined);
        enqueue('error', { message: safeErr });
        cleanup();
        return;
      }

      enqueue('connected', {
        sessionId: session.id,
        scriptName: session.script_name,
        expiresAt: session.expires_at,
        maxDurationSeconds: session.max_duration_seconds,
      });

      const flushStats = async (lastError?: string | null) => {
        const now = new Date().toISOString();
        await env.DB.prepare(
          `UPDATE worker_tail_sessions SET
            events_streamed = ?,
            last_activity_at = ?,
            last_error = COALESCE(?, last_error)
           WHERE id = ?`
        )
          .bind(eventsCount, now, lastError ?? null, session.id)
          .run()
          .catch(() => undefined);
      };

      upstreamWs.addEventListener('open', () => {
        enqueue('connected', {
          sessionId: session.id,
          scriptName: session.script_name,
          upstreamReady: true,
        });
      });

      upstreamWs.addEventListener('message', (evt) => {
        const rawPayload =
          evt && typeof evt === 'object' && 'data' in evt
            ? (evt as { data: unknown }).data
            : evt;
        void decodeMessageData(rawPayload)
          .then(async (text) => {
            const normalized = normalizeCloudflareTailEvent(text, session.script_name);
            if (!normalized) return;
            if (!matchesTailFilter(normalized, session.filters)) return;
            eventsCount += 1;
            enqueue('tail', normalized);
            await flushStats(null);
          })
          .catch(() => undefined);
      });

      upstreamWs.addEventListener('error', (evt) => {
        const errMsg = redactSecrets(
          evt && typeof evt === 'object' && 'message' in evt
            ? String((evt as { message: unknown }).message)
            : 'Upstream Cloudflare Live Tail WebSocket reported an error.'
        );
        void flushStats(errMsg);
        enqueue('error', { message: errMsg });
        cleanup();
      });

      upstreamWs.addEventListener('close', (evt) => {
        const code = evt && typeof evt === 'object' && 'code' in evt ? Number((evt as { code: unknown }).code) : 1000;
        const reason =
          evt && typeof evt === 'object' && 'reason' in evt ? redactSecrets(String((evt as { reason: unknown }).reason || '')) : '';
        enqueue('closed', { code, reason: reason || 'Upstream tail stream closed.' });
        cleanup();
      });

      heartbeatTimer = setInterval(() => {
        enqueue('heartbeat', { ts: new Date().toISOString(), eventsStreamed: eventsCount });
      }, 15_000);
      heartbeatTimer.unref?.();

      expiryTimer = setTimeout(() => {
        void env.DB.prepare(
          `UPDATE worker_tail_sessions SET status = 'expired', closed_at = COALESCE(closed_at, ?) WHERE id = ?`
        )
          .bind(new Date().toISOString(), session.id)
          .run()
          .catch(() => undefined);
        enqueue('expired', { sessionId: session.id, message: 'Live Tail session max duration reached.' });
        cleanup();
      }, remainingMs);
      expiryTimer.unref?.();
    },
    cancel() {
      if (heartbeatTimer) clearInterval(heartbeatTimer);
      if (expiryTimer) clearTimeout(expiryTimer);
      if (upstreamWs) {
        try {
          upstreamWs.close(1000, 'Stream cancelled');
        } catch {
          // ignore
        }
      }
      closed = true;
    },
  });

  return new Response(stream, {
    status: 200,
    headers: {
      'Content-Type': 'text/event-stream; charset=utf-8',
      'Cache-Control': 'no-cache, no-transform',
      Connection: 'keep-alive',
      'X-Accel-Buffering': 'no',
    },
  });
}

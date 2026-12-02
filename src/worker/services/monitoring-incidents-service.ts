import { GoogleGenAI, ThinkingLevel, Type } from '@google/genai';
import { validateUpstreamUrl } from '../../proxy-worker/proxy-config';
import { resolveAndValidateUpstreamDns, safeOutboundFetch } from '../../proxy-worker/upstream-fetch';
import { generateUuid, redactAiPayload, redactSecrets } from '../crypto';
import { recordAuditLog } from '../security';
import { hasPermission, type AuthContext, type WorkerEnv } from '../types';
import { dispatchAlertEventsWithDedupe } from './alerts';
import { runDomainHealthDiagnostics } from './domains-service';
import { isEmailDeliveryConfigured, sendTransactionalEmail } from './email';

export type MonitoringState =
  | 'not_configured'
  | 'not_yet_checked'
  | 'healthy'
  | 'degraded'
  | 'failed'
  | 'unavailable';

export type IncidentSeverity = 'critical' | 'warning' | 'info';
export type IncidentStatus = 'open' | 'acknowledged' | 'investigating' | 'resolved';
export type MonitoringSourceType = 'custom_domain' | 'workers_dev' | 'proxy' | 'route' | 'manual';

export interface ApplicationMonitoringConfigRecord {
  id: string;
  organizationId: string;
  projectId: string;
  projectName?: string;
  projectSlug?: string;
  enabled: boolean;
  intervalSeconds: number;
  targetUrl: string | null;
  sourceType: MonitoringSourceType;
  expectedStatusMin: number;
  expectedStatusMax: number;
  expectedBodySubstring: string | null;
  latencyDegradedMs: number;
  failureThreshold: number;
  recoveryThreshold: number;
  notifyOnFailure: boolean;
  notifyOnRecovery: boolean;
  notifyEmail: string | null;
  currentState: MonitoringState;
  consecutiveFailures: number;
  consecutiveSuccesses: number;
  lastCheckAt: string | null;
  lastSuccessAt: string | null;
  lastFailureAt: string | null;
  lastRecoveredAt: string | null;
  lastHttpStatus: number | null;
  lastLatencyMs: number | null;
  lastTlsStatus: string | null;
  lastTlsExpiresAt: string | null;
  lastDnsStatus: string | null;
  lastError: string | null;
  updatedAt: string;
  createdAt: string;
}

export interface NotificationChannelStatus {
  webhooks: {
    attempted: number;
    delivered: number;
    failed: number;
    results: Array<{
      webhookId: string;
      webhookName: string;
      provider: string;
      status: 'sent' | 'failed';
      httpStatus: number | null;
      errorMessage: string | null;
    }>;
  };
  email: {
    configured: boolean;
    recipient: string | null;
    status: 'sent' | 'failed' | 'not_configured' | 'skipped';
    provider: string | null;
    errorMessage: string | null;
  };
}

export interface MonitoringIncidentEventRecord {
  id: string;
  incidentId: string;
  eventType:
    | 'opened'
    | 'failure_recorded'
    | 'degraded_recorded'
    | 'recovered'
    | 'status_changed'
    | 'notification_sent'
    | 'notification_failed'
    | 'note_added'
    | 'ai_explanation_generated';
  message: string;
  metadata: Record<string, unknown>;
  actorUserId: string | null;
  actorName: string | null;
  actorEmail: string | null;
  createdAt: string;
}

export interface MonitoringIncidentRecord {
  id: string;
  organizationId: string;
  projectId: string | null;
  projectName: string | null;
  projectSlug: string | null;
  fingerprint: string;
  title: string;
  summary: string;
  severity: IncidentSeverity;
  status: IncidentStatus;
  triggerSource: 'health_monitor' | 'deployment' | 'proxy' | 'canary' | 'manual';
  targetUrl: string | null;
  relatedDeploymentId: string | null;
  relatedAccountId: string | null;
  failureCount: number;
  consecutiveFailures: number;
  firstSeenAt: string;
  lastSeenAt: string;
  acknowledgedAt: string | null;
  acknowledgedBy: string | null;
  resolvedAt: string | null;
  resolvedBy: string | null;
  resolutionNote: string | null;
  notificationStatus: Record<string, unknown>;
  createdAt: string;
  updatedAt: string;
}

export interface WebsiteHealthProbeInput {
  organizationId: string;
  projectId: string;
  targetUrl: string;
  sourceType: MonitoringSourceType;
  expectedStatusMin?: number;
  expectedStatusMax?: number;
  expectedBodySubstring?: string | null;
  latencyDegradedMs?: number;
  accountId?: string | null;
  zoneId?: string | null;
  mappingId?: string | null;
  previewEnvironmentId?: string | null;
  isScheduled?: boolean;
  checkedBy?: string | null;
}

export interface WebsiteHealthProbeResult {
  id: string;
  projectId: string;
  targetUrl: string;
  sourceType: MonitoringSourceType;
  checkStatus: 'succeeded' | 'failed' | 'unavailable';
  monitoringState: MonitoringState;
  degradedReason: string | null;
  httpStatus: number | null;
  responseTimeMs: number | null;
  sslStatus: string | null;
  tlsExpiresAt: string | null;
  tlsIssuer: string | null;
  dnsStatus: string | null;
  routeStatus: string | null;
  responseBytesRead: number;
  errorMessage: string | null;
  diagnostics: Record<string, unknown>;
  isScheduled: boolean;
  checkedBy: string | null;
  checkedAt: string;
}

export interface UnifiedMonitoringLogEntry {
  id: string;
  timestamp: string;
  source: 'deployment' | 'build' | 'proxy' | 'health_check' | 'incident' | 'audit';
  severity: 'info' | 'warning' | 'error' | 'success';
  projectId: string | null;
  projectName: string | null;
  scriptName: string | null;
  title: string;
  message: string;
  actor: string | null;
  metadata: Record<string, unknown>;
}

export interface ErrorDoctorDiagnosis {
  subjectType: 'incident' | 'application';
  subjectId: string;
  projectId: string | null;
  projectName: string | null;
  generatedAt: string;
  overallStatus: MonitoringState | 'unknown';
  headline: string;
  plainLanguageSummary: string;
  evidence: Array<{
    id: string;
    timestamp: string;
    source: string;
    severity: 'info' | 'warning' | 'error';
    fact: string;
    detail?: string;
  }>;
  hypotheses: Array<{
    confidence: 'high' | 'medium' | 'low';
    title: string;
    reasoning: string;
    supportingEvidence: string[];
  }>;
  systemChecks: Array<{
    key: string;
    label: string;
    status: 'ok' | 'warning' | 'error' | 'unavailable';
    detail: string;
  }>;
  recommendedActions: Array<{
    title: string;
    instruction: string;
    targetTab: 'sites_apps' | 'projects' | 'deployments' | 'domains' | 'monitoring' | 'accounts' | 'security_center';
  }>;
  auditIncluded: boolean;
  securityIncluded: boolean;
  advisoryNotice: string;
}

export interface IncidentAiExplanationResult {
  available: boolean;
  advisoryOnly: true;
  model: string | null;
  reason?: string;
  explanation?: {
    summary: string;
    likelyCauses: string[];
    nextInvestigationSteps: string[];
    cautions: string[];
  };
  generatedAt: string;
}

const MAX_PROBE_BODY_BYTES = 65536;
const AI_MODEL = 'gemini-4-hydrogen';

function safeJsonParse<T>(raw: string | null | undefined, fallback: T): T {
  if (!raw) return fallback;
  try {
    return JSON.parse(raw) as T;
  } catch {
    return fallback;
  }
}

function isCloudflareWorkersRuntime(): boolean {
  try {
    if (typeof navigator !== 'undefined' && navigator.userAgent === 'Cloudflare-Workers') {
      return true;
    }
    if (typeof (globalThis as { WebSocketPair?: unknown }).WebSocketPair !== 'undefined') {
      return true;
    }
  } catch {
    // ignore runtime check failures
  }
  return false;
}

function mapMonitoringConfigRow(row: Record<string, unknown>): ApplicationMonitoringConfigRecord {
  return {
    id: String(row.id),
    organizationId: String(row.organization_id),
    projectId: String(row.project_id),
    projectName: row.project_name ? String(row.project_name) : undefined,
    projectSlug: row.project_slug ? String(row.project_slug) : undefined,
    enabled: Number(row.enabled ?? 0) === 1,
    intervalSeconds: Number(row.interval_seconds ?? 300),
    targetUrl: row.target_url ? String(row.target_url) : null,
    sourceType: String(row.source_type || 'custom_domain') as MonitoringSourceType,
    expectedStatusMin: Number(row.expected_status_min ?? 200),
    expectedStatusMax: Number(row.expected_status_max ?? 399),
    expectedBodySubstring: row.expected_body_substring ? String(row.expected_body_substring) : null,
    latencyDegradedMs: Number(row.latency_degraded_ms ?? 2500),
    failureThreshold: Number(row.failure_threshold ?? 2),
    recoveryThreshold: Number(row.recovery_threshold ?? 1),
    notifyOnFailure: Number(row.notify_on_failure ?? 1) === 1,
    notifyOnRecovery: Number(row.notify_on_recovery ?? 1) === 1,
    notifyEmail: row.notify_email ? String(row.notify_email) : null,
    currentState: String(row.current_state || 'not_yet_checked') as MonitoringState,
    consecutiveFailures: Number(row.consecutive_failures ?? 0),
    consecutiveSuccesses: Number(row.consecutive_successes ?? 0),
    lastCheckAt: row.last_check_at ? String(row.last_check_at) : null,
    lastSuccessAt: row.last_success_at ? String(row.last_success_at) : null,
    lastFailureAt: row.last_failure_at ? String(row.last_failure_at) : null,
    lastRecoveredAt: row.last_recovered_at ? String(row.last_recovered_at) : null,
    lastHttpStatus: row.last_http_status != null ? Number(row.last_http_status) : null,
    lastLatencyMs: row.last_latency_ms != null ? Number(row.last_latency_ms) : null,
    lastTlsStatus: row.last_tls_status ? String(row.last_tls_status) : null,
    lastTlsExpiresAt: row.last_tls_expires_at ? String(row.last_tls_expires_at) : null,
    lastDnsStatus: row.last_dns_status ? String(row.last_dns_status) : null,
    lastError: row.last_error ? String(row.last_error) : null,
    updatedAt: String(row.updated_at),
    createdAt: String(row.created_at),
  };
}

function mapIncidentRow(row: Record<string, unknown>): MonitoringIncidentRecord {
  return {
    id: String(row.id),
    organizationId: String(row.organization_id),
    projectId: row.project_id ? String(row.project_id) : null,
    projectName: row.project_name ? String(row.project_name) : null,
    projectSlug: row.project_slug ? String(row.project_slug) : null,
    fingerprint: String(row.fingerprint),
    title: String(row.title),
    summary: String(row.summary),
    severity: String(row.severity || 'warning') as IncidentSeverity,
    status: String(row.status || 'open') as IncidentStatus,
    triggerSource: String(row.trigger_source || 'health_monitor') as MonitoringIncidentRecord['triggerSource'],
    targetUrl: row.target_url ? String(row.target_url) : null,
    relatedDeploymentId: row.related_deployment_id ? String(row.related_deployment_id) : null,
    relatedAccountId: row.related_account_id ? String(row.related_account_id) : null,
    failureCount: Number(row.failure_count ?? 1),
    consecutiveFailures: Number(row.consecutive_failures ?? 1),
    firstSeenAt: String(row.first_seen_at),
    lastSeenAt: String(row.last_seen_at),
    acknowledgedAt: row.acknowledged_at ? String(row.acknowledged_at) : null,
    acknowledgedBy: row.acknowledged_by ? String(row.acknowledged_by) : null,
    resolvedAt: row.resolved_at ? String(row.resolved_at) : null,
    resolvedBy: row.resolved_by ? String(row.resolved_by) : null,
    resolutionNote: row.resolution_note ? String(row.resolution_note) : null,
    notificationStatus: safeJsonParse<Record<string, unknown>>(row.notification_status_json as string | null, {}),
    createdAt: String(row.created_at),
    updatedAt: String(row.updated_at),
  };
}

function mapIncidentEventRow(row: Record<string, unknown>): MonitoringIncidentEventRecord {
  return {
    id: String(row.id),
    incidentId: String(row.incident_id),
    eventType: String(row.event_type) as MonitoringIncidentEventRecord['eventType'],
    message: String(row.message),
    metadata: safeJsonParse<Record<string, unknown>>(row.metadata_json as string | null, {}),
    actorUserId: row.actor_user_id ? String(row.actor_user_id) : null,
    actorName: row.actor_name ? String(row.actor_name) : null,
    actorEmail: row.actor_email ? String(row.actor_email) : null,
    createdAt: String(row.created_at),
  };
}

async function readBoundedResponseText(
  response: Response,
  maxBytes: number
): Promise<{ text: string; bytesRead: number; truncated: boolean }> {
  if (!response.body) {
    return { text: '', bytesRead: 0, truncated: false };
  }
  const reader = response.body.getReader();
  const chunks: Uint8Array[] = [];
  let totalBytes = 0;
  let truncated = false;

  try {
    while (true) {
      const { value, done } = await reader.read();
      if (done) break;
      if (!value || value.byteLength === 0) continue;

      const remaining = maxBytes - totalBytes;
      if (remaining <= 0) {
        truncated = true;
        await reader.cancel().catch(() => undefined);
        break;
      }

      if (value.byteLength > remaining) {
        chunks.push(value.subarray(0, remaining));
        totalBytes += remaining;
        truncated = true;
        await reader.cancel().catch(() => undefined);
        break;
      }

      chunks.push(value);
      totalBytes += value.byteLength;
    }
  } catch {
    // Return what we safely read so far
  } finally {
    try {
      reader.releaseLock();
    } catch {
      // ignore release errors
    }
  }

  const combined = new Uint8Array(totalBytes);
  let offset = 0;
  for (const chunk of chunks) {
    combined.set(chunk, offset);
    offset += chunk.byteLength;
  }

  const text = new TextDecoder('utf-8', { fatal: false }).decode(combined);
  return { text, bytesRead: totalBytes, truncated };
}

async function inspectNodeTlsCertificate(
  hostname: string,
  pinnedAddress: string,
  portNumber: number
): Promise<{
  verified: boolean;
  authorized: boolean;
  authorizationError: string | null;
  expiresAt: string | null;
  issuer: string | null;
  expired: boolean;
  expiringSoon: boolean;
}> {
  if (isCloudflareWorkersRuntime()) {
    return {
      verified: false,
      authorized: true,
      authorizationError: null,
      expiresAt: null,
      issuer: null,
      expired: false,
      expiringSoon: false,
    };
  }

  let tlsMod: typeof import('node:tls');
  try {
    tlsMod = await import('node:tls');
    if (typeof tlsMod.connect !== 'function') {
      throw new Error('node:tls connect unavailable');
    }
  } catch {
    return {
      verified: false,
      authorized: true,
      authorizationError: null,
      expiresAt: null,
      issuer: null,
      expired: false,
      expiringSoon: false,
    };
  }

  return new Promise((resolve) => {
    let settled = false;
    const finish = (result: {
      verified: boolean;
      authorized: boolean;
      authorizationError: string | null;
      expiresAt: string | null;
      issuer: string | null;
      expired: boolean;
      expiringSoon: boolean;
    }) => {
      if (settled) return;
      settled = true;
      resolve(result);
    };

    try {
      const socket = tlsMod.connect({
        host: pinnedAddress,
        port: portNumber,
        servername: hostname,
        rejectUnauthorized: false,
      });

      const timer = setTimeout(() => {
        try {
          socket.destroy();
        } catch {
          // ignore destroy error
        }
        finish({
          verified: false,
          authorized: true,
          authorizationError: null,
          expiresAt: null,
          issuer: null,
          expired: false,
          expiringSoon: false,
        });
      }, 2500);

      socket.once('secureConnect', () => {
        clearTimeout(timer);
        try {
          const cert = socket.getPeerCertificate(false);
          const validToRaw = cert && typeof cert.valid_to === 'string' ? cert.valid_to : null;
          const expiresMs = validToRaw ? Date.parse(validToRaw) : NaN;
          const expiresAt = !Number.isNaN(expiresMs) ? new Date(expiresMs).toISOString() : null;
          const issuerObj = cert && cert.issuer ? (cert.issuer as unknown as Record<string, string>) : null;
          const issuer = issuerObj ? issuerObj.O || issuerObj.CN || null : null;
          const nowMs = Date.now();
          const expired = !Number.isNaN(expiresMs) && expiresMs <= nowMs;
          const expiringSoon = !Number.isNaN(expiresMs) && !expired && expiresMs - nowMs <= 14 * 86_400_000;
          const authErr = socket.authorizationError ? String(socket.authorizationError) : null;
          socket.end();
          finish({
            verified: Boolean(cert && Object.keys(cert).length > 0),
            authorized: Boolean(socket.authorized),
            authorizationError: authErr,
            expiresAt,
            issuer,
            expired,
            expiringSoon,
          });
        } catch {
          socket.end();
          finish({
            verified: false,
            authorized: true,
            authorizationError: null,
            expiresAt: null,
            issuer: null,
            expired: false,
            expiringSoon: false,
          });
        }
      });

      socket.once('error', () => {
        clearTimeout(timer);
        finish({
          verified: false,
          authorized: true,
          authorizationError: null,
          expiresAt: null,
          issuer: null,
          expired: false,
          expiringSoon: false,
        });
      });
    } catch {
      finish({
        verified: false,
        authorized: true,
        authorizationError: null,
        expiresAt: null,
        issuer: null,
        expired: false,
        expiringSoon: false,
      });
    }
  });
}

/**
 * Shared Phase 2F probe engine reused by manual Phase 2E checks and scheduled background monitors.
 * Enforces SSRF URL & DNS validation on every outbound probe and redirect hop, bounded reads,
 * optional body substring validation, latency degradation thresholds, and Node TLS cert inspection.
 */
export async function executeWebsiteHealthProbe(
  env: WorkerEnv,
  input: WebsiteHealthProbeInput
): Promise<WebsiteHealthProbeResult> {
  const allowCustom = input.sourceType !== 'workers_dev';
  const validation = validateUpstreamUrl(input.targetUrl, { allowCustomHttpsOrigin: allowCustom });
  if (!validation.valid || !validation.normalizedUrl || !validation.hostname) {
    throw new Error(validation.error || 'Target URL failed SSRF / HTTPS validation.');
  }

  const normalizedUrl = validation.normalizedUrl;
  const parsedTarget = new URL(normalizedUrl);
  let dnsStatus: string | null = null;
  let sslStatus: string | null = parsedTarget.protocol === 'https:' ? 'unverified' : 'insecure';
  let tlsExpiresAt: string | null = null;
  let tlsIssuer: string | null = null;
  let routeStatus: string | null = input.sourceType === 'workers_dev' ? 'workers_dev_active' : null;

  const diagnosticsDetail: Record<string, unknown> = {
    hostname: parsedTarget.hostname,
    sourceType: input.sourceType,
    isScheduled: Boolean(input.isScheduled),
  };

  if (input.accountId && input.zoneId) {
    try {
      const domReport = await runDomainHealthDiagnostics(
        env,
        input.organizationId,
        input.accountId,
        input.zoneId,
        parsedTarget.hostname,
        input.mappingId ?? undefined
      );
      dnsStatus = domReport.readiness.dnsConfigured;
      routeStatus = domReport.readiness.cloudflareRouteActive;
      const sslCheck = domReport.checks.find((c) => c.key === 'ssl');
      if (sslCheck) {
        sslStatus = sslCheck.status === 'healthy' ? 'active' : sslCheck.status === 'warning' ? 'pending' : sslCheck.status;
      }
      diagnosticsDetail.domainReadiness = domReport.readiness;
    } catch (err) {
      diagnosticsDetail.domainDiagnosticsError = redactSecrets(
        err instanceof Error ? err.message : 'Domain diagnostic lookup unavailable'
      );
    }
  }

  const expectedMin = input.expectedStatusMin ?? 200;
  const expectedMax = input.expectedStatusMax ?? 499;
  const latencyDegradedMs = Math.max(100, Math.min(30000, input.latencyDegradedMs ?? 2500));
  const expectedSubstring = input.expectedBodySubstring?.trim() || null;

  const startedAt = Date.now();
  let checkStatus: 'succeeded' | 'failed' | 'unavailable' = 'unavailable';
  let monitoringState: MonitoringState = 'unavailable';
  let degradedReason: string | null = null;
  let httpStatus: number | null = null;
  let responseTimeMs: number | null = null;
  let responseBytesRead = 0;
  let errorMessage: string | null = null;

  try {
    const { response, finalUrl, redirectCount } = await safeOutboundFetch(normalizedUrl, {
      method: 'GET',
      timeoutMs: 6000,
      allowRedirects: true,
      maxRedirects: 3,
      fetchImpl: env.fetchImpl,
      dnsLookup: env.dnsLookup,
      validateUrl: (u) => validateUpstreamUrl(u, { allowCustomHttpsOrigin: true }),
    });

    responseTimeMs = Math.max(1, Date.now() - startedAt);
    httpStatus = response.status;
    diagnosticsDetail.finalUrl = finalUrl;
    diagnosticsDetail.redirectCount = redirectCount;

    const bodyRead = await readBoundedResponseText(response, MAX_PROBE_BODY_BYTES);
    responseBytesRead = bodyRead.bytesRead;
    diagnosticsDetail.responseBytesRead = bodyRead.bytesRead;
    diagnosticsDetail.responseTruncated = bodyRead.truncated;

    if (!dnsStatus) dnsStatus = 'resolved';
    if (!routeStatus) routeStatus = response.status < 500 ? 'active' : 'error';

    // Optional real TLS peer certificate inspection on Node live network probes
    if (!env.fetchImpl && parsedTarget.protocol === 'https:') {
      try {
        const finalHost = new URL(finalUrl).hostname;
        const finalPort = Number(new URL(finalUrl).port || '443');
        const dnsInfo = await resolveAndValidateUpstreamDns(finalHost, {
          dnsLookup: env.dnsLookup,
          enforceDnsResolution: true,
        });
        const firstIp = dnsInfo?.records[0]?.address;
        if (firstIp) {
          const tlsInfo = await inspectNodeTlsCertificate(finalHost, firstIp, finalPort);
          if (tlsInfo.verified) {
            tlsExpiresAt = tlsInfo.expiresAt;
            tlsIssuer = tlsInfo.issuer;
            diagnosticsDetail.tlsVerified = true;
            diagnosticsDetail.tlsAuthorized = tlsInfo.authorized;
            if (tlsInfo.expired) {
              sslStatus = 'expired';
            } else if (!tlsInfo.authorized) {
              sslStatus = 'invalid';
              diagnosticsDetail.tlsError = tlsInfo.authorizationError;
            } else if (tlsInfo.expiringSoon) {
              sslStatus = 'expiring_soon';
            } else {
              sslStatus = 'active';
            }
          }
        }
      } catch {
        // Keep TLS metadata unverified if inspection fails
      }
    }

    if (parsedTarget.protocol === 'https:' && (!sslStatus || sslStatus === 'unverified')) {
      sslStatus = 'active';
    }

    const statusInRange = response.status >= expectedMin && response.status <= expectedMax;
    const substringOk = !expectedSubstring || bodyRead.text.includes(expectedSubstring);
    diagnosticsDetail.expectedStatusRange = `${expectedMin}-${expectedMax}`;
    if (expectedSubstring) {
      diagnosticsDetail.expectedBodySubstringMatched = substringOk;
    }

    if (sslStatus === 'expired' || sslStatus === 'invalid') {
      checkStatus = 'failed';
      monitoringState = 'failed';
      errorMessage =
        sslStatus === 'expired'
          ? `TLS certificate has expired${tlsExpiresAt ? ` (${tlsExpiresAt})` : ''}.`
          : 'TLS certificate validation failed for the target hostname.';
    } else if (!statusInRange) {
      checkStatus = 'failed';
      monitoringState = 'failed';
      errorMessage = `Endpoint returned HTTP ${response.status} (expected ${expectedMin}–${expectedMax}).`;
    } else if (!substringOk) {
      checkStatus = 'failed';
      monitoringState = 'failed';
      errorMessage = 'Endpoint responded with HTTP OK, but expected response body text was missing.';
    } else {
      checkStatus = 'succeeded';
      if (sslStatus === 'expiring_soon') {
        monitoringState = 'degraded';
        degradedReason = `TLS certificate expires soon${tlsExpiresAt ? ` (${tlsExpiresAt.slice(0, 10)})` : ''}.`;
      } else if (responseTimeMs > latencyDegradedMs) {
        monitoringState = 'degraded';
        degradedReason = `Slow response latency (${responseTimeMs}ms exceeded ${latencyDegradedMs}ms threshold).`;
      } else {
        monitoringState = 'healthy';
      }
    }
  } catch (err) {
    responseTimeMs = Math.max(1, Date.now() - startedAt);
    const rawMsg = redactSecrets(err instanceof Error ? err.message : 'Endpoint health probe could not reach target');
    const isPolicyError =
      typeof err === 'object' &&
      err !== null &&
      (('category' in err && (err as { category?: unknown }).category === 'INVALID_UPSTREAM_URL') ||
        ('code' in err && (err as { code?: unknown }).code === 'INVALID_UPSTREAM_URL'));

    if (isPolicyError) {
      checkStatus = 'failed';
      monitoringState = 'failed';
      routeStatus = 'blocked';
    } else {
      // Probe runtime outage / network unreachable / timeout -> never interpret as healthy or count toward site outage alarm
      checkStatus = 'unavailable';
      monitoringState = 'unavailable';
      if (!dnsStatus && /enotfound|dns|resolve|lookup/i.test(rawMsg)) {
        dnsStatus = 'unresolved';
      }
    }
    errorMessage = rawMsg;
  }

  const checkId = generateUuid();
  const checkedAt = new Date().toISOString();

  await env.DB.prepare(
    `INSERT INTO application_health_checks (
      id, organization_id, project_id, preview_environment_id, target_url, source_type, check_status,
      http_status, response_time_ms, ssl_status, dns_status, route_status,
      error_message, diagnostics_json, checked_by, checked_at,
      is_scheduled, degraded_reason, tls_expires_at, tls_issuer, response_bytes_read
    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
  )
    .bind(
      checkId,
      input.organizationId,
      input.projectId,
      input.previewEnvironmentId ?? null,
      normalizedUrl,
      input.sourceType,
      checkStatus,
      httpStatus,
      responseTimeMs,
      sslStatus,
      dnsStatus,
      routeStatus,
      errorMessage,
      redactSecrets(
        JSON.stringify({
          ...diagnosticsDetail,
          monitoringState,
          degradedReason,
          tlsExpiresAt,
          tlsIssuer,
        })
      ).slice(0, 8000),
      input.checkedBy ?? null,
      checkedAt,
      input.isScheduled ? 1 : 0,
      degradedReason,
      tlsExpiresAt,
      tlsIssuer,
      responseBytesRead
    )
    .run();

  return {
    id: checkId,
    projectId: input.projectId,
    targetUrl: normalizedUrl,
    sourceType: input.sourceType,
    checkStatus,
    monitoringState,
    degradedReason,
    httpStatus,
    responseTimeMs,
    sslStatus,
    tlsExpiresAt,
    tlsIssuer,
    dnsStatus,
    routeStatus,
    responseBytesRead,
    errorMessage,
    diagnostics: {
      ...diagnosticsDetail,
      monitoringState,
      degradedReason,
      tlsExpiresAt,
      tlsIssuer,
    },
    isScheduled: Boolean(input.isScheduled),
    checkedBy: input.checkedBy ?? null,
    checkedAt,
  };
}

export async function getApplicationMonitoringConfig(
  env: WorkerEnv,
  organizationId: string,
  projectId: string
): Promise<ApplicationMonitoringConfigRecord | null> {
  const row = await env.DB.prepare(
    `SELECT c.*, p.name AS project_name, p.slug AS project_slug
     FROM application_monitoring_configs c
     JOIN worker_projects p ON p.id = c.project_id
     WHERE c.organization_id = ? AND c.project_id = ?`
  )
    .bind(organizationId, projectId)
    .first<Record<string, unknown>>();
  return row ? mapMonitoringConfigRow(row) : null;
}

export async function listApplicationMonitoringConfigs(
  env: WorkerEnv,
  organizationId: string
): Promise<ApplicationMonitoringConfigRecord[]> {
  const rows = await env.DB.prepare(
    `SELECT c.*, p.name AS project_name, p.slug AS project_slug
     FROM application_monitoring_configs c
     JOIN worker_projects p ON p.id = c.project_id
     WHERE c.organization_id = ?
     ORDER BY c.enabled DESC, c.updated_at DESC`
  )
    .bind(organizationId)
    .all<Record<string, unknown>>();
  return rows.results.map(mapMonitoringConfigRow);
}

export async function getMonitoringSummariesByProject(
  env: WorkerEnv,
  organizationId: string
): Promise<{
  configsByProjectId: Map<string, ApplicationMonitoringConfigRecord>;
  activeIncidentByProjectId: Map<string, MonitoringIncidentRecord>;
}> {
  const [configs, incidentsRes] = await Promise.all([
    listApplicationMonitoringConfigs(env, organizationId),
    env.DB.prepare(
      `SELECT i.*, p.name AS project_name, p.slug AS project_slug
       FROM monitoring_incidents i
       LEFT JOIN worker_projects p ON p.id = i.project_id
       WHERE i.organization_id = ? AND i.status != 'resolved'
       ORDER BY i.last_seen_at DESC`
    )
      .bind(organizationId)
      .all<Record<string, unknown>>(),
  ]);

  const configsByProjectId = new Map<string, ApplicationMonitoringConfigRecord>();
  for (const cfg of configs) {
    configsByProjectId.set(cfg.projectId, cfg);
  }

  const activeIncidentByProjectId = new Map<string, MonitoringIncidentRecord>();
  for (const row of incidentsRes.results) {
    const inc = mapIncidentRow(row);
    if (inc.projectId && !activeIncidentByProjectId.has(inc.projectId)) {
      activeIncidentByProjectId.set(inc.projectId, inc);
    }
  }

  return { configsByProjectId, activeIncidentByProjectId };
}

async function resolveDefaultTargetForProject(
  env: WorkerEnv,
  organizationId: string,
  projectId: string,
  projectSlug: string
): Promise<{ url: string; sourceType: MonitoringSourceType; accountId: string | null; zoneId: string | null; mappingId: string | null } | null> {
  const [domainRow, proxyRow, versionRow, invRow, deployRow] = await Promise.all([
    env.DB.prepare(
      `SELECT id, hostname, route_pattern, cf_zone_id, cloudflare_account_id
       FROM domain_mappings
       WHERE organization_id = ? AND (project_id = ? OR LOWER(target_script_name) = LOWER(?))
       ORDER BY CASE WHEN status = 'active' THEN 0 ELSE 1 END, updated_at DESC LIMIT 1`
    )
      .bind(organizationId, projectId, projectSlug)
      .first<{ id: string; hostname: string; route_pattern: string | null; cf_zone_id: string; cloudflare_account_id: string }>(),
    env.DB.prepare(
      `SELECT public_hostname FROM worker_proxy_mappings
       WHERE organization_id = ? AND LOWER(secondary_worker_script_name) = LOWER(?)
       ORDER BY updated_at DESC LIMIT 1`
    )
      .bind(organizationId, projectSlug)
      .first<{ public_hostname: string }>(),
    env.DB.prepare(
      `SELECT dv.cloudflare_account_id, dv.script_name, a.workers_dev_subdomain
       FROM deployment_versions dv
       JOIN cloudflare_accounts a ON a.id = dv.cloudflare_account_id
       WHERE dv.organization_id = ? AND dv.project_id = ? AND dv.is_active = 1
       LIMIT 1`
    )
      .bind(organizationId, projectId)
      .first<{ cloudflare_account_id: string; script_name: string; workers_dev_subdomain: string | null }>(),
    env.DB.prepare(
      `SELECT i.cloudflare_account_id, i.script_name, i.workers_dev_url, a.workers_dev_subdomain
       FROM account_worker_inventory i
       JOIN cloudflare_accounts a ON a.id = i.cloudflare_account_id
       WHERE i.organization_id = ? AND i.is_deleted_remote = 0
         AND (i.managed_project_id = ? OR LOWER(i.script_name) = LOWER(?))
       LIMIT 1`
    )
      .bind(organizationId, projectId, projectSlug)
      .first<{ cloudflare_account_id: string; script_name: string; workers_dev_url: string | null; workers_dev_subdomain: string | null }>(),
    env.DB.prepare(
      `SELECT workers_dev_url, cloudflare_account_id FROM deployments
       WHERE organization_id = ? AND project_id = ? AND workers_dev_url IS NOT NULL
       ORDER BY created_at DESC LIMIT 1`
    )
      .bind(organizationId, projectId)
      .first<{ workers_dev_url: string; cloudflare_account_id: string }>(),
  ]);

  if (domainRow?.hostname) {
    return {
      url: `https://${domainRow.hostname.trim().toLowerCase()}/`,
      sourceType: domainRow.route_pattern ? 'route' : 'custom_domain',
      accountId: domainRow.cloudflare_account_id,
      zoneId: domainRow.cf_zone_id,
      mappingId: domainRow.id,
    };
  }
  if (proxyRow?.public_hostname) {
    return {
      url: `https://${proxyRow.public_hostname.trim().toLowerCase()}/`,
      sourceType: 'proxy',
      accountId: null,
      zoneId: null,
      mappingId: null,
    };
  }
  if (versionRow?.workers_dev_subdomain) {
    return {
      url: `https://${versionRow.script_name}.${versionRow.workers_dev_subdomain}.workers.dev/`,
      sourceType: 'workers_dev',
      accountId: versionRow.cloudflare_account_id,
      zoneId: null,
      mappingId: null,
    };
  }
  if (invRow) {
    const wUrl =
      invRow.workers_dev_url ||
      (invRow.workers_dev_subdomain ? `https://${invRow.script_name}.${invRow.workers_dev_subdomain}.workers.dev/` : null);
    if (wUrl) {
      return {
        url: wUrl.endsWith('/') ? wUrl : `${wUrl}/`,
        sourceType: 'workers_dev',
        accountId: invRow.cloudflare_account_id,
        zoneId: null,
        mappingId: null,
      };
    }
  }
  if (deployRow?.workers_dev_url) {
    return {
      url: deployRow.workers_dev_url.endsWith('/') ? deployRow.workers_dev_url : `${deployRow.workers_dev_url}/`,
      sourceType: 'workers_dev',
      accountId: deployRow.cloudflare_account_id,
      zoneId: null,
      mappingId: null,
    };
  }
  return null;
}

export async function upsertApplicationMonitoringConfig(
  env: WorkerEnv,
  params: {
    organizationId: string;
    projectId: string;
    actorUserId: string;
    ipAddress?: string | null;
    enabled: boolean;
    intervalSeconds: number;
    targetUrl?: string | null;
    sourceType?: MonitoringSourceType;
    expectedStatusMin?: number;
    expectedStatusMax?: number;
    expectedBodySubstring?: string | null;
    latencyDegradedMs?: number;
    failureThreshold?: number;
    recoveryThreshold?: number;
    notifyOnFailure?: boolean;
    notifyOnRecovery?: boolean;
    notifyEmail?: string | null;
  }
): Promise<ApplicationMonitoringConfigRecord> {
  const project = await env.DB.prepare(
    `SELECT id, name, slug FROM worker_projects WHERE id = ? AND organization_id = ?`
  )
    .bind(params.projectId, params.organizationId)
    .first<{ id: string; name: string; slug: string }>();

  if (!project) {
    throw new Error('Application project not found');
  }

  const intervalSeconds = Math.max(60, Math.min(86400, Math.round(params.intervalSeconds)));
  const expectedStatusMin = Math.max(100, Math.min(599, Math.round(params.expectedStatusMin ?? 200)));
  const expectedStatusMax = Math.max(expectedStatusMin, Math.min(599, Math.round(params.expectedStatusMax ?? 399)));
  const latencyDegradedMs = Math.max(100, Math.min(30000, Math.round(params.latencyDegradedMs ?? 2500)));
  const failureThreshold = Math.max(1, Math.min(10, Math.round(params.failureThreshold ?? 2)));
  const recoveryThreshold = Math.max(1, Math.min(5, Math.round(params.recoveryThreshold ?? 1)));

  let normalizedTargetUrl: string | null = params.targetUrl?.trim() || null;
  let sourceType: MonitoringSourceType = params.sourceType || 'custom_domain';

  if (normalizedTargetUrl) {
    const check = validateUpstreamUrl(normalizedTargetUrl, { allowCustomHttpsOrigin: sourceType !== 'workers_dev' });
    if (!check.valid || !check.normalizedUrl) {
      throw new Error(check.error || 'Monitoring target URL failed SSRF / HTTPS validation.');
    }
    normalizedTargetUrl = check.normalizedUrl;
  } else {
    const fallbackTarget = await resolveDefaultTargetForProject(env, params.organizationId, params.projectId, project.slug);
    if (fallbackTarget) {
      normalizedTargetUrl = fallbackTarget.url;
      sourceType = fallbackTarget.sourceType;
    }
  }

  if (params.enabled && !normalizedTargetUrl) {
    throw new Error(
      'Cannot enable scheduled monitoring without a deployed Worker URL, custom domain, or valid public HTTPS target URL.'
    );
  }

  let notifyEmail: string | null = params.notifyEmail?.trim() || null;
  if (notifyEmail) {
    if (/[\r\n\0]/.test(notifyEmail) || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(notifyEmail)) {
      throw new Error('Notification email address is invalid.');
    }
  }

  const existing = await env.DB.prepare(
    `SELECT * FROM application_monitoring_configs WHERE organization_id = ? AND project_id = ?`
  )
    .bind(params.organizationId, params.projectId)
    .first<Record<string, unknown>>();

  const now = new Date().toISOString();
  const initialState: MonitoringState = existing
    ? (String(existing.current_state || 'not_yet_checked') as MonitoringState)
    : normalizedTargetUrl
      ? 'not_yet_checked'
      : 'not_configured';

  const nextState: MonitoringState =
    !normalizedTargetUrl && !params.enabled
      ? 'not_configured'
      : initialState === 'not_configured' && normalizedTargetUrl
        ? 'not_yet_checked'
        : initialState;

  if (existing) {
    await env.DB.prepare(
      `UPDATE application_monitoring_configs SET
        enabled = ?,
        interval_seconds = ?,
        target_url = ?,
        source_type = ?,
        expected_status_min = ?,
        expected_status_max = ?,
        expected_body_substring = ?,
        latency_degraded_ms = ?,
        failure_threshold = ?,
        recovery_threshold = ?,
        notify_on_failure = ?,
        notify_on_recovery = ?,
        notify_email = ?,
        current_state = ?,
        updated_by = ?,
        updated_at = ?
       WHERE id = ?`
    )
      .bind(
        params.enabled ? 1 : 0,
        intervalSeconds,
        normalizedTargetUrl,
        sourceType,
        expectedStatusMin,
        expectedStatusMax,
        params.expectedBodySubstring?.trim() || null,
        latencyDegradedMs,
        failureThreshold,
        recoveryThreshold,
        params.notifyOnFailure !== false ? 1 : 0,
        params.notifyOnRecovery !== false ? 1 : 0,
        notifyEmail,
        nextState,
        params.actorUserId,
        now,
        String(existing.id)
      )
      .run();
  } else {
    await env.DB.prepare(
      `INSERT INTO application_monitoring_configs (
        id, organization_id, project_id, enabled, interval_seconds, target_url, source_type,
        expected_status_min, expected_status_max, expected_body_substring, latency_degraded_ms,
        failure_threshold, recovery_threshold, notify_on_failure, notify_on_recovery, notify_email,
        current_state, consecutive_failures, consecutive_successes, updated_by, created_at, updated_at
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0, 0, ?, ?, ?)`
    )
      .bind(
        generateUuid(),
        params.organizationId,
        params.projectId,
        params.enabled ? 1 : 0,
        intervalSeconds,
        normalizedTargetUrl,
        sourceType,
        expectedStatusMin,
        expectedStatusMax,
        params.expectedBodySubstring?.trim() || null,
        latencyDegradedMs,
        failureThreshold,
        recoveryThreshold,
        params.notifyOnFailure !== false ? 1 : 0,
        params.notifyOnRecovery !== false ? 1 : 0,
        notifyEmail,
        nextState,
        params.actorUserId,
        now,
        now
      )
      .run();
  }

  await recordAuditLog(env, {
    organizationId: params.organizationId,
    actorUserId: params.actorUserId,
    action: 'monitoring.config_updated',
    resourceType: 'application_monitoring_config',
    resourceId: params.projectId,
    status: 'success',
    ipAddress: params.ipAddress ?? undefined,
    details: {
      projectId: params.projectId,
      enabled: params.enabled,
      intervalSeconds,
      targetUrl: normalizedTargetUrl,
      failureThreshold,
      recoveryThreshold,
    },
  });

  const saved = await getApplicationMonitoringConfig(env, params.organizationId, params.projectId);
  return saved!;
}

async function addIncidentEvent(
  env: WorkerEnv,
  params: {
    organizationId: string;
    incidentId: string;
    eventType: MonitoringIncidentEventRecord['eventType'];
    message: string;
    metadata?: Record<string, unknown>;
    actorUserId?: string | null;
  }
): Promise<void> {
  await env.DB.prepare(
    `INSERT INTO monitoring_incident_events (
      id, organization_id, incident_id, event_type, message, metadata_json, actor_user_id, created_at
    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)`
  )
    .bind(
      generateUuid(),
      params.organizationId,
      params.incidentId,
      params.eventType,
      redactSecrets(params.message).slice(0, 1000),
      redactSecrets(JSON.stringify(params.metadata || {})).slice(0, 4000),
      params.actorUserId ?? null,
      new Date().toISOString()
    )
    .run();
}

async function deliverIncidentNotifications(
  env: WorkerEnv,
  params: {
    organizationId: string;
    incidentId: string;
    transition: 'opened' | 'degraded' | 'resolved';
    severity: IncidentSeverity;
    title: string;
    summary: string;
    projectName: string | null;
    targetUrl: string | null;
    notifyEmail: string | null;
  }
): Promise<NotificationChannelStatus> {
  const eventTypes: Parameters<typeof dispatchAlertEventsWithDedupe>[1]['eventTypes'] =
    params.transition === 'resolved'
      ? ['incident.resolved', 'app.health_recovered']
      : params.transition === 'degraded'
        ? ['app.health_degraded', 'incident.opened']
        : ['incident.opened', 'app.health_failed'];

  const webhookDispatch = await dispatchAlertEventsWithDedupe(env, {
    organizationId: params.organizationId,
    eventTypes,
    severity: params.severity,
    title: params.title,
    summary: params.summary,
    details: {
      incidentId: params.incidentId,
      project: params.projectName || 'Application',
      targetUrl: params.targetUrl || '—',
      transition: params.transition,
    },
  });

  const emailConfigured = isEmailDeliveryConfigured(env);
  let emailStatus: NotificationChannelStatus['email'] = {
    configured: emailConfigured,
    recipient: params.notifyEmail,
    status: params.notifyEmail ? (emailConfigured ? 'failed' : 'not_configured') : 'skipped',
    provider: null,
    errorMessage: params.notifyEmail && !emailConfigured ? 'Email provider (RESEND_API_KEY / EMAIL_WEBHOOK_URL) is not configured.' : null,
  };

  if (params.notifyEmail && emailConfigured) {
    try {
      const sentRes = await sendTransactionalEmail(env, {
        to: params.notifyEmail,
        subject: `[ClareOS Incident ${params.transition.toUpperCase()}] ${params.title}`,
        text: `${params.title}\n\n${params.summary}\n\nTarget: ${params.targetUrl || 'N/A'}\nIncident ID: ${params.incidentId}`,
        html: `<h3>${params.title.replace(/</g, '&lt;')}</h3><p>${params.summary.replace(/</g, '&lt;')}</p><p><strong>Target:</strong> ${(params.targetUrl || 'N/A').replace(/</g, '&lt;')}</p>`,
      });
      emailStatus = {
        configured: true,
        recipient: params.notifyEmail,
        status: sentRes.sent ? 'sent' : 'failed',
        provider: sentRes.provider,
        errorMessage: null,
      };
    } catch (err) {
      emailStatus = {
        configured: true,
        recipient: params.notifyEmail,
        status: 'failed',
        provider: null,
        errorMessage: redactSecrets(err instanceof Error ? err.message : 'Email delivery failed'),
      };
    }
  }

  const channelSummary: NotificationChannelStatus = {
    webhooks: {
      attempted: webhookDispatch.results.length,
      delivered: webhookDispatch.delivered,
      failed: webhookDispatch.failed,
      results: webhookDispatch.results,
    },
    email: emailStatus,
  };

  const anyFailed = webhookDispatch.failed > 0 || emailStatus.status === 'failed' || emailStatus.status === 'not_configured';
  const anySent = webhookDispatch.delivered > 0 || emailStatus.status === 'sent';

  if (anySent) {
    await addIncidentEvent(env, {
      organizationId: params.organizationId,
      incidentId: params.incidentId,
      eventType: 'notification_sent',
      message: `Notification delivered (${webhookDispatch.delivered} webhook(s)${emailStatus.status === 'sent' ? `, email to ${params.notifyEmail}` : ''}).`,
      metadata: channelSummary as unknown as Record<string, unknown>,
    });
  }
  if (anyFailed) {
    const reasons: string[] = [];
    for (const r of webhookDispatch.results.filter((x) => x.status === 'failed')) {
      reasons.push(`Webhook "${r.webhookName}": ${r.errorMessage || 'failed'}`);
    }
    if (emailStatus.status === 'failed' || emailStatus.status === 'not_configured') {
      reasons.push(`Email (${params.notifyEmail}): ${emailStatus.errorMessage || emailStatus.status}`);
    }
    await addIncidentEvent(env, {
      organizationId: params.organizationId,
      incidentId: params.incidentId,
      eventType: 'notification_failed',
      message: `Notification delivery issue: ${reasons.join('; ') || 'provider unavailable'}`,
      metadata: channelSummary as unknown as Record<string, unknown>,
    });
  }

  await env.DB.prepare(
    `UPDATE monitoring_incidents SET notification_status_json = ?, updated_at = ? WHERE id = ?`
  )
    .bind(JSON.stringify(channelSummary), new Date().toISOString(), params.incidentId)
    .run();

  return channelSummary;
}

/**
 * Evaluates a completed probe against monitoring thresholds and incident deduplication/recovery policy.
 * - Probe runtime outages (`unavailable`) never increment website consecutive failure counters or trigger false outage alerts.
 * - Deduplicates open/acknowledged/investigating incidents by deterministic fingerprint so repeated failures update failure_count instead of creating alert storms.
 */
export async function recordProbeOutcomeIntoMonitorAndIncidents(
  env: WorkerEnv,
  params: {
    organizationId: string;
    projectId: string;
    probe: WebsiteHealthProbeResult;
    actorUserId?: string | null;
  }
): Promise<{
  monitoringConfig: ApplicationMonitoringConfigRecord | null;
  incident: MonitoringIncidentRecord | null;
  incidentAction: 'none' | 'opened' | 'updated' | 'recovered';
}> {
  const now = params.probe.checkedAt;
  const project = await env.DB.prepare(
    `SELECT id, name, slug FROM worker_projects WHERE id = ? AND organization_id = ?`
  )
    .bind(params.projectId, params.organizationId)
    .first<{ id: string; name: string; slug: string }>();

  let cfgRow = await env.DB.prepare(
    `SELECT * FROM application_monitoring_configs WHERE organization_id = ? AND project_id = ?`
  )
    .bind(params.organizationId, params.projectId)
    .first<Record<string, unknown>>();

  // Probe unavailable (monitoring network/DNS probe outage): record telemetry without incrementing site failure policy
  if (params.probe.monitoringState === 'unavailable') {
    if (cfgRow) {
      await env.DB.prepare(
        `UPDATE application_monitoring_configs SET
          current_state = 'unavailable',
          last_check_at = ?,
          last_http_status = ?,
          last_latency_ms = ?,
          last_tls_status = ?,
          last_tls_expires_at = COALESCE(?, last_tls_expires_at),
          last_dns_status = ?,
          last_error = ?,
          updated_at = ?
         WHERE id = ?`
      )
        .bind(
          now,
          params.probe.httpStatus,
          params.probe.responseTimeMs,
          params.probe.sslStatus,
          params.probe.tlsExpiresAt,
          params.probe.dnsStatus,
          params.probe.errorMessage,
          now,
          String(cfgRow.id)
        )
        .run();
    }
    const updatedCfg = cfgRow ? await getApplicationMonitoringConfig(env, params.organizationId, params.projectId) : null;
    return { monitoringConfig: updatedCfg, incident: null, incidentAction: 'none' };
  }

  const failureThreshold = cfgRow ? Number(cfgRow.failure_threshold ?? 2) : 2;
  const recoveryThreshold = cfgRow ? Number(cfgRow.recovery_threshold ?? 1) : 1;
  const notifyOnFailure = cfgRow ? Number(cfgRow.notify_on_failure ?? 1) === 1 : true;
  const notifyOnRecovery = cfgRow ? Number(cfgRow.notify_on_recovery ?? 1) === 1 : true;
  const notifyEmail = cfgRow?.notify_email ? String(cfgRow.notify_email) : null;

  let consecutiveFailures = cfgRow ? Number(cfgRow.consecutive_failures ?? 0) : 0;
  let consecutiveSuccesses = cfgRow ? Number(cfgRow.consecutive_successes ?? 0) : 0;
  let lastRecoveredAt = cfgRow?.last_recovered_at ? String(cfgRow.last_recovered_at) : null;

  const isFailed = params.probe.monitoringState === 'failed';
  const isDegraded = params.probe.monitoringState === 'degraded';
  const isHealthy = params.probe.monitoringState === 'healthy';

  if (isFailed || isDegraded) {
    consecutiveFailures += 1;
    consecutiveSuccesses = 0;
  } else if (isHealthy) {
    consecutiveSuccesses += 1;
    if (consecutiveSuccesses >= recoveryThreshold && consecutiveFailures > 0) {
      lastRecoveredAt = now;
    }
    if (consecutiveSuccesses >= recoveryThreshold) {
      consecutiveFailures = 0;
    }
  }

  if (cfgRow) {
    await env.DB.prepare(
      `UPDATE application_monitoring_configs SET
        current_state = ?,
        consecutive_failures = ?,
        consecutive_successes = ?,
        last_check_at = ?,
        last_success_at = CASE WHEN ? IN ('healthy', 'degraded') THEN ? ELSE last_success_at END,
        last_failure_at = CASE WHEN ? IN ('failed', 'degraded') THEN ? ELSE last_failure_at END,
        last_recovered_at = ?,
        last_http_status = ?,
        last_latency_ms = ?,
        last_tls_status = ?,
        last_tls_expires_at = COALESCE(?, last_tls_expires_at),
        last_dns_status = ?,
        last_error = ?,
        updated_at = ?
       WHERE id = ?`
    )
      .bind(
        params.probe.monitoringState,
        consecutiveFailures,
        consecutiveSuccesses,
        now,
        params.probe.monitoringState,
        now,
        params.probe.monitoringState,
        now,
        lastRecoveredAt,
        params.probe.httpStatus,
        params.probe.responseTimeMs,
        params.probe.sslStatus,
        params.probe.tlsExpiresAt,
        params.probe.dnsStatus,
        params.probe.errorMessage || params.probe.degradedReason || null,
        now,
        String(cfgRow.id)
      )
      .run();
  }

  const fingerprint = `app-health:${params.projectId}:${params.probe.targetUrl.toLowerCase()}`;
  const openIncidentRow = await env.DB.prepare(
    `SELECT * FROM monitoring_incidents
     WHERE organization_id = ? AND fingerprint = ? AND status != 'resolved'
     ORDER BY created_at DESC LIMIT 1`
  )
    .bind(params.organizationId, fingerprint)
    .first<Record<string, unknown>>();

  let incidentAction: 'none' | 'opened' | 'updated' | 'recovered' = 'none';
  let resultIncident: MonitoringIncidentRecord | null = null;

  if ((isFailed || isDegraded) && consecutiveFailures >= failureThreshold) {
    const latestDeploy = await env.DB.prepare(
      `SELECT id, cloudflare_account_id FROM deployments
       WHERE organization_id = ? AND project_id = ?
       ORDER BY created_at DESC LIMIT 1`
    )
      .bind(params.organizationId, params.projectId)
      .first<{ id: string; cloudflare_account_id: string }>();

    const severity: IncidentSeverity = isFailed ? 'critical' : 'warning';
    const summaryText =
      params.probe.errorMessage ||
      params.probe.degradedReason ||
      `Health check entered ${params.probe.monitoringState} state.`;

    if (openIncidentRow) {
      const incId = String(openIncidentRow.id);
      const nextCount = Number(openIncidentRow.failure_count ?? 1) + 1;
      const upgradedSeverity =
        openIncidentRow.severity === 'critical' || severity === 'critical' ? 'critical' : 'warning';

      await env.DB.prepare(
        `UPDATE monitoring_incidents SET
          summary = ?,
          severity = ?,
          failure_count = ?,
          consecutive_failures = ?,
          last_seen_at = ?,
          related_deployment_id = COALESCE(?, related_deployment_id),
          related_account_id = COALESCE(?, related_account_id),
          updated_at = ?
         WHERE id = ?`
      )
        .bind(
          redactSecrets(summaryText).slice(0, 1000),
          upgradedSeverity,
          nextCount,
          consecutiveFailures,
          now,
          latestDeploy?.id ?? null,
          latestDeploy?.cloudflare_account_id ?? null,
          now,
          incId
        )
        .run();

      await addIncidentEvent(env, {
        organizationId: params.organizationId,
        incidentId: incId,
        eventType: isFailed ? 'failure_recorded' : 'degraded_recorded',
        message: `${isFailed ? 'Failed' : 'Degraded'} probe #${nextCount}: ${summaryText}`,
        metadata: {
          healthCheckId: params.probe.id,
          httpStatus: params.probe.httpStatus,
          responseTimeMs: params.probe.responseTimeMs,
        },
        actorUserId: params.actorUserId ?? null,
      });

      incidentAction = 'updated';
      const refreshed = await getIncidentById(env, params.organizationId, incId);
      resultIncident = refreshed;
    } else {
      const incId = generateUuid();
      const title = `${project?.name || 'Application'}: ${isFailed ? 'Endpoint Health Check Failing' : 'Performance / TLS Degraded'}`;

      await env.DB.prepare(
        `INSERT INTO monitoring_incidents (
          id, organization_id, project_id, fingerprint, title, summary, severity, status,
          trigger_source, target_url, related_deployment_id, related_account_id,
          failure_count, consecutive_failures, first_seen_at, last_seen_at,
          notification_status_json, created_at, updated_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, 'open', 'health_monitor', ?, ?, ?, ?, ?, ?, ?, '{}', ?, ?)`
      )
        .bind(
          incId,
          params.organizationId,
          params.projectId,
          fingerprint,
          title,
          redactSecrets(summaryText).slice(0, 1000),
          severity,
          params.probe.targetUrl,
          latestDeploy?.id ?? null,
          latestDeploy?.cloudflare_account_id ?? null,
          consecutiveFailures,
          consecutiveFailures,
          now,
          now,
          now,
          now
        )
        .run();

      await addIncidentEvent(env, {
        organizationId: params.organizationId,
        incidentId: incId,
        eventType: 'opened',
        message: `Incident opened after ${consecutiveFailures} consecutive ${isFailed ? 'failed' : 'degraded'} check(s): ${summaryText}`,
        metadata: {
          healthCheckId: params.probe.id,
          httpStatus: params.probe.httpStatus,
          responseTimeMs: params.probe.responseTimeMs,
          relatedDeploymentId: latestDeploy?.id ?? null,
        },
        actorUserId: params.actorUserId ?? null,
      });

      if (notifyOnFailure) {
        await deliverIncidentNotifications(env, {
          organizationId: params.organizationId,
          incidentId: incId,
          transition: isFailed ? 'opened' : 'degraded',
          severity,
          title,
          summary: summaryText,
          projectName: project?.name ?? null,
          targetUrl: params.probe.targetUrl,
          notifyEmail,
        });
      }

      incidentAction = 'opened';
      resultIncident = await getIncidentById(env, params.organizationId, incId);
    }
  } else if (isHealthy && openIncidentRow && consecutiveSuccesses >= recoveryThreshold) {
    const incId = String(openIncidentRow.id);
    const resolutionNote = `Auto-resolved after ${consecutiveSuccesses} consecutive healthy probe(s) (HTTP ${params.probe.httpStatus ?? 200}, ${params.probe.responseTimeMs ?? 0}ms).`;

    await env.DB.prepare(
      `UPDATE monitoring_incidents SET
        status = 'resolved',
        consecutive_failures = 0,
        resolved_at = ?,
        resolution_note = ?,
        updated_at = ?
       WHERE id = ?`
    )
      .bind(now, resolutionNote, now, incId)
      .run();

    await addIncidentEvent(env, {
      organizationId: params.organizationId,
      incidentId: incId,
      eventType: 'recovered',
      message: resolutionNote,
      metadata: {
        healthCheckId: params.probe.id,
        httpStatus: params.probe.httpStatus,
        responseTimeMs: params.probe.responseTimeMs,
      },
      actorUserId: params.actorUserId ?? null,
    });

    if (notifyOnRecovery) {
      await deliverIncidentNotifications(env, {
        organizationId: params.organizationId,
        incidentId: incId,
        transition: 'resolved',
        severity: 'info',
        title: `Recovered: ${String(openIncidentRow.title)}`,
        summary: resolutionNote,
        projectName: project?.name ?? null,
        targetUrl: params.probe.targetUrl,
        notifyEmail,
      });
    }

    incidentAction = 'recovered';
    resultIncident = await getIncidentById(env, params.organizationId, incId);
  }

  const updatedCfg = cfgRow ? await getApplicationMonitoringConfig(env, params.organizationId, params.projectId) : null;
  return {
    monitoringConfig: updatedCfg,
    incident: resultIncident,
    incidentAction,
  };
}

export interface ScheduledHealthMonitorRunSummary {
  dueCount: number;
  executedCount: number;
  skippedLockedCount: number;
  healthyCount: number;
  degradedCount: number;
  failedCount: number;
  unavailableCount: number;
  incidentsOpened: number;
  incidentsResolved: number;
}

/**
 * Bounded, fairness-capped scheduled monitor runner with atomic D1 locking to prevent overlapping probes.
 */
export async function runScheduledApplicationHealthChecks(
  env: WorkerEnv,
  options?: {
    organizationId?: string;
    maxBatch?: number;
    maxPerOrg?: number;
    forceDue?: boolean;
  }
): Promise<ScheduledHealthMonitorRunSummary> {
  const maxBatch = Math.max(1, Math.min(50, options?.maxBatch ?? 20));
  const maxPerOrg = Math.max(1, Math.min(10, options?.maxPerOrg ?? 5));
  const nowDate = new Date();
  const nowIso = nowDate.toISOString();
  const lockExpiryIso = new Date(nowDate.getTime() + 120_000).toISOString();

  const summary: ScheduledHealthMonitorRunSummary = {
    dueCount: 0,
    executedCount: 0,
    skippedLockedCount: 0,
    healthyCount: 0,
    degradedCount: 0,
    failedCount: 0,
    unavailableCount: 0,
    incidentsOpened: 0,
    incidentsResolved: 0,
  };

  if (!env?.DB) return summary;

  const candidatesRes = options?.organizationId
    ? await env.DB.prepare(
        `SELECT c.*, p.slug AS project_slug
         FROM application_monitoring_configs c
         JOIN worker_projects p ON p.id = c.project_id
         WHERE c.organization_id = ? AND c.enabled = 1 AND c.target_url IS NOT NULL
         ORDER BY COALESCE(c.last_check_at, '1970-01-01T00:00:00.000Z') ASC
         LIMIT 100`
      )
        .bind(options.organizationId)
        .all<Record<string, unknown>>()
    : await env.DB.prepare(
        `SELECT c.*, p.slug AS project_slug
         FROM application_monitoring_configs c
         JOIN worker_projects p ON p.id = c.project_id
         WHERE c.enabled = 1 AND c.target_url IS NOT NULL
         ORDER BY COALESCE(c.last_check_at, '1970-01-01T00:00:00.000Z') ASC
         LIMIT 200`
      ).all<Record<string, unknown>>();

  const nowMs = nowDate.getTime();
  const perOrgCounts = new Map<string, number>();
  const batchToRun: Record<string, unknown>[] = [];

  for (const row of candidatesRes.results) {
    const orgId = String(row.organization_id);
    const intervalMs = Math.max(60, Number(row.interval_seconds ?? 300)) * 1000;
    const lastMs = row.last_check_at ? Date.parse(String(row.last_check_at)) : 0;
    const isDue = options?.forceDue || !lastMs || Number.isNaN(lastMs) || nowMs - lastMs >= intervalMs;
    if (!isDue) continue;

    summary.dueCount += 1;

    if (row.lock_until && String(row.lock_until) > nowIso) {
      summary.skippedLockedCount += 1;
      continue;
    }

    const orgUsed = perOrgCounts.get(orgId) ?? 0;
    if (orgUsed >= maxPerOrg) continue;

    perOrgCounts.set(orgId, orgUsed + 1);
    batchToRun.push(row);
    if (batchToRun.length >= maxBatch) break;
  }

  for (const row of batchToRun) {
    const configId = String(row.id);
    const orgId = String(row.organization_id);
    const projectId = String(row.project_id);
    const lockId = generateUuid();

    const lockRes = await env.DB.prepare(
      `UPDATE application_monitoring_configs SET lock_id = ?, lock_until = ?
       WHERE id = ? AND (lock_until IS NULL OR lock_until <= ?)`
    )
      .bind(lockId, lockExpiryIso, configId, nowIso)
      .run();

    if (Number(lockRes.meta?.changes ?? 0) === 0) {
      summary.skippedLockedCount += 1;
      continue;
    }

    try {
      const targetUrl = String(row.target_url);
      const sourceType = String(row.source_type || 'custom_domain') as MonitoringSourceType;
      const probe = await executeWebsiteHealthProbe(env, {
        organizationId: orgId,
        projectId,
        targetUrl,
        sourceType,
        expectedStatusMin: Number(row.expected_status_min ?? 200),
        expectedStatusMax: Number(row.expected_status_max ?? 399),
        expectedBodySubstring: row.expected_body_substring ? String(row.expected_body_substring) : null,
        latencyDegradedMs: Number(row.latency_degraded_ms ?? 2500),
        isScheduled: true,
        checkedBy: null,
      });

      summary.executedCount += 1;
      if (probe.monitoringState === 'healthy') summary.healthyCount += 1;
      else if (probe.monitoringState === 'degraded') summary.degradedCount += 1;
      else if (probe.monitoringState === 'failed') summary.failedCount += 1;
      else summary.unavailableCount += 1;

      const outcome = await recordProbeOutcomeIntoMonitorAndIncidents(env, {
        organizationId: orgId,
        projectId,
        probe,
      });
      if (outcome.incidentAction === 'opened') summary.incidentsOpened += 1;
      if (outcome.incidentAction === 'recovered') summary.incidentsResolved += 1;
    } catch {
      summary.unavailableCount += 1;
    } finally {
      await env.DB.prepare(
        `UPDATE application_monitoring_configs SET lock_id = NULL, lock_until = NULL WHERE id = ? AND lock_id = ?`
      )
        .bind(configId, lockId)
        .run()
        .catch(() => undefined);
    }
  }

  return summary;
}

export async function getIncidentById(
  env: WorkerEnv,
  organizationId: string,
  incidentId: string
): Promise<MonitoringIncidentRecord | null> {
  const row = await env.DB.prepare(
    `SELECT i.*, p.name AS project_name, p.slug AS project_slug
     FROM monitoring_incidents i
     LEFT JOIN worker_projects p ON p.id = i.project_id
     WHERE i.id = ? AND i.organization_id = ?`
  )
    .bind(incidentId, organizationId)
    .first<Record<string, unknown>>();
  return row ? mapIncidentRow(row) : null;
}

export async function listIncidents(
  env: WorkerEnv,
  organizationId: string,
  filters?: {
    status?: IncidentStatus | 'all' | 'active';
    severity?: IncidentSeverity | 'all';
    projectId?: string;
    limit?: number;
  }
): Promise<{
  incidents: MonitoringIncidentRecord[];
  counts: {
    open: number;
    acknowledged: number;
    investigating: number;
    resolved: number;
    criticalActive: number;
  };
}> {
  const conditions = ['i.organization_id = ?'];
  const binds: unknown[] = [organizationId];

  if (filters?.status === 'active') {
    conditions.push(`i.status IN ('open', 'acknowledged', 'investigating')`);
  } else if (filters?.status && filters.status !== 'all') {
    conditions.push(`i.status = ?`);
    binds.push(filters.status);
  }
  if (filters?.severity && filters.severity !== 'all') {
    conditions.push(`i.severity = ?`);
    binds.push(filters.severity);
  }
  if (filters?.projectId) {
    conditions.push(`i.project_id = ?`);
    binds.push(filters.projectId);
  }

  const cappedLimit = Math.max(1, Math.min(200, filters?.limit ?? 60));

  const [rows, countsRow] = await Promise.all([
    env.DB.prepare(
      `SELECT i.*, p.name AS project_name, p.slug AS project_slug
       FROM monitoring_incidents i
       LEFT JOIN worker_projects p ON p.id = i.project_id
       WHERE ${conditions.join(' AND ')}
       ORDER BY CASE WHEN i.status = 'resolved' THEN 1 ELSE 0 END ASC, i.last_seen_at DESC
       LIMIT ?`
    )
      .bind(...binds, cappedLimit)
      .all<Record<string, unknown>>(),
    env.DB.prepare(
      `SELECT
        SUM(CASE WHEN status = 'open' THEN 1 ELSE 0 END) AS open_cnt,
        SUM(CASE WHEN status = 'acknowledged' THEN 1 ELSE 0 END) AS ack_cnt,
        SUM(CASE WHEN status = 'investigating' THEN 1 ELSE 0 END) AS inv_cnt,
        SUM(CASE WHEN status = 'resolved' THEN 1 ELSE 0 END) AS res_cnt,
        SUM(CASE WHEN status != 'resolved' AND severity = 'critical' THEN 1 ELSE 0 END) AS crit_active
       FROM monitoring_incidents
       WHERE organization_id = ?`
    )
      .bind(organizationId)
      .first<Record<string, number>>(),
  ]);

  return {
    incidents: rows.results.map(mapIncidentRow),
    counts: {
      open: Number(countsRow?.open_cnt ?? 0),
      acknowledged: Number(countsRow?.ack_cnt ?? 0),
      investigating: Number(countsRow?.inv_cnt ?? 0),
      resolved: Number(countsRow?.res_cnt ?? 0),
      criticalActive: Number(countsRow?.crit_active ?? 0),
    },
  };
}

export async function getIncidentDetails(
  env: WorkerEnv,
  organizationId: string,
  incidentId: string
): Promise<{
  incident: MonitoringIncidentRecord;
  events: MonitoringIncidentEventRecord[];
  relatedChecks: Array<Record<string, unknown>>;
  relatedDeployments: Array<Record<string, unknown>>;
}> {
  const incident = await getIncidentById(env, organizationId, incidentId);
  if (!incident) {
    throw new Error('Incident not found');
  }

  const [eventsRes, checksRes, deploymentsRes] = await Promise.all([
    env.DB.prepare(
      `SELECT e.*, u.full_name AS actor_name, u.email AS actor_email
       FROM monitoring_incident_events e
       LEFT JOIN users u ON u.id = e.actor_user_id
       WHERE e.organization_id = ? AND e.incident_id = ?
       ORDER BY e.created_at DESC
       LIMIT 100`
    )
      .bind(organizationId, incidentId)
      .all<Record<string, unknown>>(),
    incident.projectId
      ? env.DB.prepare(
          `SELECT id, target_url, source_type, check_status, http_status, response_time_ms,
                  ssl_status, dns_status, route_status, error_message, is_scheduled,
                  degraded_reason, tls_expires_at, checked_at
           FROM application_health_checks
           WHERE organization_id = ? AND project_id = ? AND preview_environment_id IS NULL
           ORDER BY checked_at DESC, rowid DESC
           LIMIT 15`
        )
          .bind(organizationId, incident.projectId)
          .all<Record<string, unknown>>()
      : Promise.resolve({ results: [] as Record<string, unknown>[] }),
    incident.projectId
      ? env.DB.prepare(
          `SELECT d.id, d.target_script_name, d.environment_name, d.status, d.error_code, d.error_message,
                  d.cf_version_id, d.created_at, d.completed_at, a.account_name
           FROM deployments d
           JOIN cloudflare_accounts a ON a.id = d.cloudflare_account_id
           WHERE d.organization_id = ? AND d.project_id = ? AND LOWER(d.environment_name) NOT LIKE 'preview-%'
           ORDER BY d.created_at DESC
           LIMIT 10`
        )
          .bind(organizationId, incident.projectId)
          .all<Record<string, unknown>>()
      : Promise.resolve({ results: [] as Record<string, unknown>[] }),
  ]);

  return {
    incident,
    events: eventsRes.results.map(mapIncidentEventRow),
    relatedChecks: checksRes.results,
    relatedDeployments: deploymentsRes.results,
  };
}

export async function transitionIncidentStatus(
  env: WorkerEnv,
  params: {
    organizationId: string;
    incidentId: string;
    actorUserId: string;
    status: IncidentStatus;
    note?: string | null;
    ipAddress?: string | null;
  }
): Promise<MonitoringIncidentRecord> {
  const existing = await getIncidentById(env, params.organizationId, params.incidentId);
  if (!existing) {
    throw new Error('Incident not found');
  }

  const now = new Date().toISOString();
  const ackAt =
    params.status === 'acknowledged' || params.status === 'investigating'
      ? existing.acknowledgedAt || now
      : existing.acknowledgedAt;
  const ackBy =
    params.status === 'acknowledged' || params.status === 'investigating'
      ? existing.acknowledgedBy || params.actorUserId
      : existing.acknowledgedBy;
  const resolvedAt = params.status === 'resolved' ? now : null;
  const resolvedBy = params.status === 'resolved' ? params.actorUserId : null;
  const resolutionNote = params.status === 'resolved' ? params.note?.trim() || existing.resolutionNote || 'Resolved manually' : existing.resolutionNote;

  await env.DB.prepare(
    `UPDATE monitoring_incidents SET
      status = ?,
      acknowledged_at = ?,
      acknowledged_by = ?,
      resolved_at = ?,
      resolved_by = ?,
      resolution_note = ?,
      updated_at = ?
     WHERE id = ? AND organization_id = ?`
  )
    .bind(
      params.status,
      ackAt,
      ackBy,
      resolvedAt,
      resolvedBy,
      resolutionNote,
      now,
      params.incidentId,
      params.organizationId
    )
    .run();

  await addIncidentEvent(env, {
    organizationId: params.organizationId,
    incidentId: params.incidentId,
    eventType: 'status_changed',
    message: `Status updated from ${existing.status} to ${params.status}${params.note?.trim() ? `: ${params.note.trim()}` : ''}`,
    metadata: { from: existing.status, to: params.status },
    actorUserId: params.actorUserId,
  });

  if (params.status === 'acknowledged' || params.status === 'resolved') {
    const evt = params.status === 'acknowledged' ? 'incident.acknowledged' : 'incident.resolved';
    const dispatch = await dispatchAlertEventsWithDedupe(env, {
      organizationId: params.organizationId,
      eventTypes: [evt],
      severity: 'info',
      title: `${params.status === 'acknowledged' ? 'Acknowledged' : 'Resolved'}: ${existing.title}`,
      summary: params.note?.trim() || `Incident moved to ${params.status}.`,
      details: { incidentId: existing.id, projectId: existing.projectId || '—', status: params.status },
    });
    if (dispatch.results.length > 0) {
      if (dispatch.delivered > 0) {
        await addIncidentEvent(env, {
          organizationId: params.organizationId,
          incidentId: params.incidentId,
          eventType: 'notification_sent',
          message: `Transition webhook notification delivered (${dispatch.delivered}/${dispatch.results.length}).`,
          metadata: { transition: params.status, results: dispatch.results },
          actorUserId: params.actorUserId,
        });
      }
      if (dispatch.failed > 0) {
        const failedMsgs = dispatch.results
          .filter((r) => r.status === 'failed')
          .map((r) => `${r.webhookName}: ${r.errorMessage || 'failed'}`)
          .join('; ');
        await addIncidentEvent(env, {
          organizationId: params.organizationId,
          incidentId: params.incidentId,
          eventType: 'notification_failed',
          message: `Transition webhook notification failed: ${failedMsgs}`,
          metadata: { transition: params.status, results: dispatch.results },
          actorUserId: params.actorUserId,
        });
      }
    }
  }

  await recordAuditLog(env, {
    organizationId: params.organizationId,
    actorUserId: params.actorUserId,
    action: `monitoring.incident_${params.status}`,
    resourceType: 'monitoring_incident',
    resourceId: params.incidentId,
    status: 'success',
    ipAddress: params.ipAddress ?? undefined,
    details: { previousStatus: existing.status, newStatus: params.status },
  });

  const updated = await getIncidentById(env, params.organizationId, params.incidentId);
  return updated!;
}

export async function addIncidentNote(
  env: WorkerEnv,
  params: {
    organizationId: string;
    incidentId: string;
    actorUserId: string;
    note: string;
    ipAddress?: string | null;
  }
): Promise<MonitoringIncidentEventRecord> {
  const existing = await getIncidentById(env, params.organizationId, params.incidentId);
  if (!existing) {
    throw new Error('Incident not found');
  }
  const cleanNote = redactSecrets(params.note.trim());
  if (!cleanNote) {
    throw new Error('Incident note cannot be empty.');
  }

  await addIncidentEvent(env, {
    organizationId: params.organizationId,
    incidentId: params.incidentId,
    eventType: 'note_added',
    message: cleanNote,
    actorUserId: params.actorUserId,
  });

  await recordAuditLog(env, {
    organizationId: params.organizationId,
    actorUserId: params.actorUserId,
    action: 'monitoring.incident_note_added',
    resourceType: 'monitoring_incident',
    resourceId: params.incidentId,
    status: 'success',
    ipAddress: params.ipAddress ?? undefined,
  });

  const row = await env.DB.prepare(
    `SELECT e.*, u.full_name AS actor_name, u.email AS actor_email
     FROM monitoring_incident_events e
     LEFT JOIN users u ON u.id = e.actor_user_id
     WHERE e.incident_id = ? AND e.organization_id = ?
     ORDER BY e.created_at DESC LIMIT 1`
  )
    .bind(params.incidentId, params.organizationId)
    .first<Record<string, unknown>>();

  return mapIncidentEventRow(row!);
}

export async function queryUnifiedMonitoringLogs(
  env: WorkerEnv,
  auth: AuthContext,
  filters?: {
    source?: 'all' | 'deployment' | 'build' | 'proxy' | 'health_check' | 'incident' | 'audit';
    severity?: 'all' | 'error' | 'warning' | 'info' | 'success';
    projectId?: string;
    search?: string;
    hours?: number;
    limit?: number;
  }
): Promise<{
  logs: UnifiedMonitoringLogEntry[];
  auditIncluded: boolean;
  totalBeforeLimit: number;
}> {
  const orgId = auth.organizationId;
  const auditIncluded = hasPermission(auth, 'audit.read');
  const sourceFilter = filters?.source || 'all';
  const severityFilter = filters?.severity || 'all';
  const hours = Math.max(1, Math.min(24 * 30, filters?.hours ?? 24 * 7));
  const sinceIso = new Date(Date.now() - hours * 3600_000).toISOString();
  const cappedLimit = Math.max(10, Math.min(200, filters?.limit ?? 100));
  const projectFilter = filters?.projectId?.trim() || '';
  const searchLower = filters?.search?.trim().toLowerCase() || '';

  const projectsRes = await env.DB.prepare(
    `SELECT id, name, slug FROM worker_projects WHERE organization_id = ?`
  )
    .bind(orgId)
    .all<{ id: string; name: string; slug: string }>();

  const projectMap = new Map(projectsRes.results.map((p) => [p.id, p]));
  const selectedProject = projectFilter ? projectMap.get(projectFilter) || null : null;

  const want = (s: UnifiedMonitoringLogEntry['source']) => sourceFilter === 'all' || sourceFilter === s;

  const [deploymentsRes, buildsRes, proxyRes, healthRes, incEventsRes, auditRes] = await Promise.all([
    want('deployment')
      ? env.DB.prepare(
          `SELECT d.id, d.project_id, d.target_script_name, d.environment_name, d.mode, d.status,
                  d.cf_version_id, d.cf_deployment_id, d.revision_id,
                  d.error_code, d.error_message, d.duration_ms, d.created_at, d.completed_at, a.account_name
           FROM deployments d
           JOIN cloudflare_accounts a ON a.id = d.cloudflare_account_id
           WHERE d.organization_id = ? AND d.created_at >= ? ${projectFilter ? 'AND d.project_id = ?' : ''}
           ORDER BY d.created_at DESC LIMIT 80`
        )
          .bind(...(projectFilter ? [orgId, sinceIso, projectFilter] : [orgId, sinceIso]))
          .all<Record<string, unknown>>()
      : Promise.resolve({ results: [] as Record<string, unknown>[] }),
    want('build')
      ? env.DB.prepare(
          `SELECT id, project_id, environment_name, runner_type, status, build_command, error_message, created_at, completed_at
           FROM project_build_runs
           WHERE organization_id = ? AND created_at >= ? ${projectFilter ? 'AND project_id = ?' : ''}
           ORDER BY created_at DESC LIMIT 60`
        )
          .bind(...(projectFilter ? [orgId, sinceIso, projectFilter] : [orgId, sinceIso]))
          .all<Record<string, unknown>>()
      : Promise.resolve({ results: [] as Record<string, unknown>[] }),
    want('proxy')
      ? env.DB.prepare(
          `SELECT l.id, l.public_hostname, l.http_method, l.request_path, l.upstream_hostname,
                  l.response_status, l.latency_ms, l.error_category, l.error_message, l.created_at,
                  m.worker_project_id, m.secondary_worker_script_name
           FROM worker_proxy_logs l
           LEFT JOIN worker_proxy_mappings m ON m.id = l.mapping_id
           WHERE l.organization_id = ? AND l.created_at >= ?
           ORDER BY l.created_at DESC LIMIT 100`
        )
          .bind(orgId, sinceIso)
          .all<Record<string, unknown>>()
      : Promise.resolve({ results: [] as Record<string, unknown>[] }),
    want('health_check')
      ? env.DB.prepare(
          `SELECT id, project_id, target_url, source_type, check_status, http_status, response_time_ms,
                  ssl_status, dns_status, route_status, error_message, is_scheduled, degraded_reason, checked_at
           FROM application_health_checks
           WHERE organization_id = ? AND checked_at >= ? AND preview_environment_id IS NULL ${projectFilter ? 'AND project_id = ?' : ''}
           ORDER BY checked_at DESC, rowid DESC LIMIT 100`
        )
          .bind(...(projectFilter ? [orgId, sinceIso, projectFilter] : [orgId, sinceIso]))
          .all<Record<string, unknown>>()
      : Promise.resolve({ results: [] as Record<string, unknown>[] }),
    want('incident')
      ? env.DB.prepare(
          `SELECT e.id, e.incident_id, e.event_type, e.message, e.created_at,
                  i.project_id, i.title AS incident_title, i.severity AS incident_severity, i.target_url,
                  u.full_name AS actor_name, u.email AS actor_email
           FROM monitoring_incident_events e
           JOIN monitoring_incidents i ON i.id = e.incident_id
           LEFT JOIN users u ON u.id = e.actor_user_id
           WHERE e.organization_id = ? AND e.created_at >= ? ${projectFilter ? 'AND i.project_id = ?' : ''}
           ORDER BY e.created_at DESC LIMIT 100`
        )
          .bind(...(projectFilter ? [orgId, sinceIso, projectFilter] : [orgId, sinceIso]))
          .all<Record<string, unknown>>()
      : Promise.resolve({ results: [] as Record<string, unknown>[] }),
    want('audit') && auditIncluded
      ? env.DB.prepare(
          `SELECT l.id, l.action, l.resource_type, l.resource_id, l.status, l.details_json, l.created_at,
                  u.full_name AS actor_name, u.email AS actor_email
           FROM audit_logs l
           LEFT JOIN users u ON u.id = l.actor_user_id
           WHERE l.organization_id = ? AND l.created_at >= ?
           ORDER BY l.created_at DESC LIMIT 100`
        )
          .bind(orgId, sinceIso)
          .all<Record<string, unknown>>()
      : Promise.resolve({ results: [] as Record<string, unknown>[] }),
  ]);

  const entries: UnifiedMonitoringLogEntry[] = [];

  for (const d of deploymentsRes.results) {
    const pid = d.project_id ? String(d.project_id) : null;
    const proj = pid ? projectMap.get(pid) : undefined;
    const statusStr = String(d.status);
    entries.push({
      id: `dep:${String(d.id)}`,
      timestamp: String(d.completed_at || d.created_at),
      source: 'deployment',
      severity:
        statusStr === 'Failed' ? 'error' : statusStr === 'Retrying' || statusStr === 'Cancelled' ? 'warning' : statusStr === 'Success' ? 'success' : 'info',
      projectId: pid,
      projectName: proj?.name || null,
      scriptName: String(d.target_script_name),
      title: `Deployment ${statusStr} · ${String(d.target_script_name)}`,
      message: redactSecrets(
        d.error_message
          ? String(d.error_message)
          : `${String(d.account_name)} (${String(d.environment_name)})${d.duration_ms != null ? ` in ${String(d.duration_ms)}ms` : ''}`
      ),
      actor: null,
      metadata: {
        deploymentId: d.id,
        accountName: d.account_name,
        environmentName: d.environment_name,
        cfVersionId: d.cf_version_id || null,
        cfDeploymentId: d.cf_deployment_id || null,
        mode: d.mode,
        errorCode: d.error_code,
      },
    });
  }

  for (const b of buildsRes.results) {
    const pid = String(b.project_id);
    const proj = projectMap.get(pid);
    const st = String(b.status);
    entries.push({
      id: `build:${String(b.id)}`,
      timestamp: String(b.completed_at || b.created_at),
      source: 'build',
      severity: st === 'failed' ? 'error' : st === 'runner_unavailable' ? 'warning' : st === 'succeeded' ? 'success' : 'info',
      projectId: pid,
      projectName: proj?.name || null,
      scriptName: proj?.slug || null,
      title: `Build ${st} (${String(b.runner_type)})`,
      message: redactSecrets(
        b.error_message ? String(b.error_message) : `${b.build_command ? String(b.build_command) : 'Build job'} · ${String(b.environment_name)}`
      ),
      actor: null,
      metadata: { buildId: b.id, environmentName: b.environment_name, runnerType: b.runner_type },
    });
  }

  for (const p of proxyRes.results) {
    const pid = p.worker_project_id ? String(p.worker_project_id) : null;
    const scriptName = p.secondary_worker_script_name ? String(p.secondary_worker_script_name) : null;
    if (projectFilter) {
      const matches = pid === projectFilter || (selectedProject && scriptName?.toLowerCase() === selectedProject.slug.toLowerCase());
      if (!matches) continue;
    }
    const statusCode = Number(p.response_status ?? 0);
    const proj = pid ? projectMap.get(pid) : undefined;
    entries.push({
      id: `proxy:${String(p.id)}`,
      timestamp: String(p.created_at),
      source: 'proxy',
      severity: statusCode >= 500 || p.error_message ? 'error' : statusCode >= 400 ? 'warning' : 'info',
      projectId: pid,
      projectName: proj?.name || null,
      scriptName,
      title: `Proxy ${String(p.http_method)} ${String(p.public_hostname)}${String(p.request_path)} → HTTP ${statusCode}`,
      message: redactSecrets(
        p.error_message ? `${String(p.error_category || 'proxy_error')}: ${String(p.error_message)}` : `Latency ${String(p.latency_ms)}ms`
      ),
      actor: null,
      metadata: { status: statusCode, latencyMs: p.latency_ms, upstreamHostname: p.upstream_hostname },
    });
  }

  for (const h of healthRes.results) {
    const pid = String(h.project_id);
    const proj = projectMap.get(pid);
    const st = String(h.check_status);
    const degraded = Boolean(h.degraded_reason);
    entries.push({
      id: `hc:${String(h.id)}`,
      timestamp: String(h.checked_at),
      source: 'health_check',
      severity: st === 'failed' ? 'error' : st === 'unavailable' || degraded ? 'warning' : 'success',
      projectId: pid,
      projectName: proj?.name || null,
      scriptName: proj?.slug || null,
      title: `${Number(h.is_scheduled ?? 0) === 1 ? 'Scheduled' : 'Manual'} Health Check · ${degraded ? 'degraded' : st}`,
      message: redactSecrets(
        h.error_message
          ? String(h.error_message)
          : h.degraded_reason
            ? String(h.degraded_reason)
            : `${String(h.target_url)} · HTTP ${String(h.http_status ?? '—')} (${String(h.response_time_ms ?? 0)}ms)`
      ),
      actor: null,
      metadata: {
        healthCheckId: h.id,
        httpStatus: h.http_status,
        responseTimeMs: h.response_time_ms,
        sslStatus: h.ssl_status,
        dnsStatus: h.dns_status,
        routeStatus: h.route_status,
        targetUrl: h.target_url,
      },
    });
  }

  for (const ie of incEventsRes.results) {
    const pid = ie.project_id ? String(ie.project_id) : null;
    const proj = pid ? projectMap.get(pid) : undefined;
    const evt = String(ie.event_type);
    entries.push({
      id: `inc:${String(ie.id)}`,
      timestamp: String(ie.created_at),
      source: 'incident',
      severity:
        evt === 'recovered'
          ? 'success'
          : evt === 'opened' || evt === 'failure_recorded' || evt === 'notification_failed'
            ? 'error'
            : evt === 'degraded_recorded'
              ? 'warning'
              : 'info',
      projectId: pid,
      projectName: proj?.name || null,
      scriptName: proj?.slug || null,
      title: `Incident (${evt.replace(/_/g, ' ')}) · ${String(ie.incident_title)}`,
      message: redactSecrets(String(ie.message)),
      actor: ie.actor_email ? String(ie.actor_email) : ie.actor_name ? String(ie.actor_name) : null,
      metadata: { incidentId: ie.incident_id, targetUrl: ie.target_url },
    });
  }

  for (const a of auditRes.results) {
    const details = safeJsonParse<Record<string, unknown>>(a.details_json as string | null, {});
    const pid = details.projectId ? String(details.projectId) : a.resource_type === 'worker_project' && a.resource_id ? String(a.resource_id) : null;
    if (projectFilter && pid !== projectFilter && String(a.resource_id || '') !== projectFilter) {
      continue;
    }
    const proj = pid ? projectMap.get(pid) : undefined;
    const st = String(a.status);
    entries.push({
      id: `audit:${String(a.id)}`,
      timestamp: String(a.created_at),
      source: 'audit',
      severity: st === 'failure' || st === 'denied' ? 'error' : 'info',
      projectId: pid,
      projectName: proj?.name || null,
      scriptName: (details.scriptName ? String(details.scriptName) : proj?.slug) || null,
      title: `Audit · ${String(a.action)}`,
      message: redactSecrets(`${String(a.resource_type)}${a.resource_id ? ` (${String(a.resource_id)})` : ''} · status ${st}`),
      actor: a.actor_email ? String(a.actor_email) : a.actor_name ? String(a.actor_name) : null,
      metadata: details,
    });
  }

  const filtered = entries.filter((item) => {
    if (severityFilter !== 'all' && item.severity !== severityFilter) return false;
    if (searchLower) {
      const hay = `${item.title} ${item.message} ${item.projectName || ''} ${item.scriptName || ''} ${item.source}`.toLowerCase();
      if (!hay.includes(searchLower)) return false;
    }
    return true;
  });

  filtered.sort((a, b) => (a.timestamp < b.timestamp ? 1 : a.timestamp > b.timestamp ? -1 : 0));

  return {
    logs: filtered.slice(0, cappedLimit),
    auditIncluded,
    totalBeforeLimit: filtered.length,
  };
}

/**
 * Deterministic Error Doctor investigation engine.
 * Aggregates health checks, deployments, builds, domain mappings, bindings, proxy logs,
 * and permission-gated audit & security posture signals. Always operates without AI keys.
 */
export async function diagnoseApplication(
  env: WorkerEnv,
  auth: AuthContext,
  projectId: string,
  incidentContext?: MonitoringIncidentRecord | null
): Promise<ErrorDoctorDiagnosis> {
  const project = await env.DB.prepare(
    `SELECT * FROM worker_projects WHERE id = ? AND organization_id = ?`
  )
    .bind(projectId, auth.organizationId)
    .first<Record<string, unknown>>();

  if (!project) {
    throw new Error('Application project not found');
  }

  const auditIncluded = hasPermission(auth, 'audit.read');
  const securityIncluded = hasPermission(auth, 'security.manage');
  const projectSlug = String(project.slug);
  const projectName = String(project.name);

  const [
    monitorCfg,
    checksRes,
    deploymentsRes,
    attemptsRes,
    buildsRes,
    bindingsRes,
    domainsRes,
    proxyRes,
    accountsRes,
    accessCfg,
    accessAppStatesRes,
    turnstileCfg,
    auditRes,
  ] = await Promise.all([
    getApplicationMonitoringConfig(env, auth.organizationId, projectId),
    env.DB.prepare(
      `SELECT * FROM application_health_checks WHERE organization_id = ? AND project_id = ? AND preview_environment_id IS NULL
       ORDER BY checked_at DESC, rowid DESC LIMIT 10`
    )
      .bind(auth.organizationId, projectId)
      .all<Record<string, unknown>>(),
    env.DB.prepare(
      `SELECT d.*, a.account_name, a.status AS account_status
       FROM deployments d
       JOIN cloudflare_accounts a ON a.id = d.cloudflare_account_id
       WHERE d.organization_id = ? AND d.project_id = ? AND LOWER(d.environment_name) NOT LIKE 'preview-%'
       ORDER BY d.created_at DESC LIMIT 8`
    )
      .bind(auth.organizationId, projectId)
      .all<Record<string, unknown>>(),
    env.DB.prepare(
      `SELECT da.* FROM deployment_attempts da
       JOIN deployments d ON d.id = da.deployment_id
       WHERE da.organization_id = ? AND d.project_id = ?
       ORDER BY da.started_at DESC LIMIT 8`
    )
      .bind(auth.organizationId, projectId)
      .all<Record<string, unknown>>(),
    env.DB.prepare(
      `SELECT * FROM project_build_runs WHERE organization_id = ? AND project_id = ? ORDER BY created_at DESC LIMIT 5`
    )
      .bind(auth.organizationId, projectId)
      .all<Record<string, unknown>>(),
    env.DB.prepare(
      `SELECT binding_type, binding_name, resource_id, encrypted_value, value_iv, requires_remote_approval, approved_at
       FROM worker_bindings WHERE organization_id = ? AND project_id = ?`
    )
      .bind(auth.organizationId, projectId)
      .all<Record<string, unknown>>(),
    env.DB.prepare(
      `SELECT hostname, route_pattern, status, last_diagnostics_json FROM domain_mappings
       WHERE organization_id = ? AND (project_id = ? OR LOWER(target_script_name) = LOWER(?))`
    )
      .bind(auth.organizationId, projectId, projectSlug)
      .all<Record<string, unknown>>(),
    env.DB.prepare(
      `SELECT l.id, l.http_method, l.public_hostname, l.request_path, l.response_status, l.latency_ms, l.error_category, l.error_message, l.created_at
       FROM worker_proxy_logs l
       JOIN worker_proxy_mappings m ON m.id = l.mapping_id
       WHERE l.organization_id = ? AND (m.worker_project_id = ? OR LOWER(m.secondary_worker_script_name) = LOWER(?))
       ORDER BY l.created_at DESC LIMIT 10`
    )
      .bind(auth.organizationId, projectId, projectSlug)
      .all<Record<string, unknown>>(),
    env.DB.prepare(
      `SELECT id, account_name, status, status_message, sync_status, sync_error FROM cloudflare_accounts WHERE organization_id = ?`
    )
      .bind(auth.organizationId)
      .all<Record<string, unknown>>(),
    securityIncluded
      ? env.DB.prepare(`SELECT enabled, team_domain, audience_tag FROM cloudflare_access_configs WHERE organization_id = ? LIMIT 1`)
          .bind(auth.organizationId)
          .first<{ enabled: number; team_domain: string | null; audience_tag: string | null }>()
          .catch(() => null)
      : Promise.resolve(null),
    securityIncluded
      ? env.DB.prepare(
          `SELECT id, app_name, app_domain, verification_status, policy_count, issues_json, last_verified_at
           FROM cloudflare_access_app_states
           WHERE organization_id = ?
           ORDER BY updated_at DESC LIMIT 20`
        )
          .bind(auth.organizationId)
          .all<Record<string, unknown>>()
          .catch(() => ({ results: [] as Record<string, unknown>[] }))
      : Promise.resolve({ results: [] as Record<string, unknown>[] }),
    securityIncluded
      ? env.DB.prepare(`SELECT enabled, site_key, encrypted_secret_key FROM cloudflare_turnstile_configs WHERE organization_id = ? LIMIT 1`)
          .bind(auth.organizationId)
          .first<{ enabled: number; site_key: string | null; encrypted_secret_key: string | null }>()
          .catch(() => null)
      : Promise.resolve(null),
    auditIncluded
      ? env.DB.prepare(
          `SELECT id, action, resource_type, resource_id, status, details_json, created_at
           FROM audit_logs WHERE organization_id = ? ORDER BY created_at DESC LIMIT 40`
        )
          .bind(auth.organizationId)
          .all<Record<string, unknown>>()
      : Promise.resolve({ results: [] as Record<string, unknown>[] }),
  ]);

  const evidence: ErrorDoctorDiagnosis['evidence'] = [];
  const hypotheses: ErrorDoctorDiagnosis['hypotheses'] = [];
  const systemChecks: ErrorDoctorDiagnosis['systemChecks'] = [];
  const recommendedActions: ErrorDoctorDiagnosis['recommendedActions'] = [];

  const latestCheck = checksRes.results[0] || null;
  const latestDeploy = deploymentsRes.results[0] || null;
  const latestAttempt = attemptsRes.results[0] || null;
  const latestBuild = buildsRes.results[0] || null;

  // Populate factual evidence timeline
  for (const hc of checksRes.results.slice(0, 4)) {
    const st = String(hc.check_status);
    evidence.push({
      id: `hc:${String(hc.id)}`,
      timestamp: String(hc.checked_at),
      source: Number(hc.is_scheduled ?? 0) === 1 ? 'Scheduled Health Probe' : 'Manual Health Probe',
      severity: st === 'failed' ? 'error' : st === 'unavailable' || hc.degraded_reason ? 'warning' : 'info',
      fact: `HTTP ${hc.http_status ?? '—'} · ${st}${hc.response_time_ms != null ? ` (${String(hc.response_time_ms)}ms)` : ''} at ${String(hc.target_url)}`,
      detail: hc.error_message ? redactSecrets(String(hc.error_message)) : hc.degraded_reason ? String(hc.degraded_reason) : undefined,
    });
  }

  for (const dep of deploymentsRes.results.slice(0, 3)) {
    const st = String(dep.status);
    evidence.push({
      id: `dep:${String(dep.id)}`,
      timestamp: String(dep.completed_at || dep.created_at),
      source: 'Deployment Engine',
      severity: st === 'Failed' ? 'error' : st === 'Retrying' ? 'warning' : 'info',
      fact: `Deployment ${st} to ${String(dep.account_name)} (${String(dep.environment_name)})`,
      detail: dep.error_message ? redactSecrets(String(dep.error_message)) : undefined,
    });
  }

  if (latestBuild && (latestBuild.status === 'failed' || latestBuild.status === 'runner_unavailable')) {
    evidence.push({
      id: `build:${String(latestBuild.id)}`,
      timestamp: String(latestBuild.completed_at || latestBuild.created_at),
      source: 'Build Pipeline',
      severity: latestBuild.status === 'failed' ? 'error' : 'warning',
      fact: `Build ${String(latestBuild.status)} (${String(latestBuild.runner_type)})`,
      detail: latestBuild.error_message ? redactSecrets(String(latestBuild.error_message)) : undefined,
    });
  }

  for (const px of proxyRes.results.slice(0, 3).filter((r) => Number(r.response_status ?? 0) >= 500 || r.error_message)) {
    evidence.push({
      id: `proxy:${String(px.id)}`,
      timestamp: String(px.created_at),
      source: 'Worker Proxy',
      severity: 'error',
      fact: `${String(px.http_method)} ${String(px.public_hostname)}${String(px.request_path)} returned HTTP ${String(px.response_status)}`,
      detail: px.error_message ? redactSecrets(String(px.error_message)) : undefined,
    });
  }

  if (auditIncluded) {
    for (const a of auditRes.results) {
      const d = safeJsonParse<Record<string, unknown>>(a.details_json as string | null, {});
      if (String(a.resource_id || '') === projectId || String(d.projectId || '') === projectId) {
        evidence.push({
          id: `audit:${String(a.id)}`,
          timestamp: String(a.created_at),
          source: 'Audit Log',
          severity: a.status === 'failure' || a.status === 'denied' ? 'warning' : 'info',
          fact: `${String(a.action)} (${String(a.status)})`,
        });
      }
      if (evidence.length >= 16) break;
    }
  }

  evidence.sort((a, b) => (a.timestamp < b.timestamp ? 1 : a.timestamp > b.timestamp ? -1 : 0));

  // Evaluate system checks & generate evidence-backed hypotheses
  const brokenAccounts = accountsRes.results.filter((a) => String(a.status) !== 'connected');
  if (accountsRes.results.length === 0) {
    systemChecks.push({ key: 'account', label: 'Cloudflare Account', status: 'error', detail: 'No Cloudflare account connected.' });
    hypotheses.push({
      confidence: 'high',
      title: 'Hypothesis: Missing or unlinked Cloudflare account credentials',
      reasoning: 'No connected Cloudflare account exists for this organization.',
      supportingEvidence: ['0 connected accounts found in organization inventory.'],
    });
    recommendedActions.push({
      title: 'Connect a Cloudflare Account',
      instruction: 'Open Workspace > Cloudflare Accounts and add a valid API token or OAuth connection.',
      targetTab: 'accounts',
    });
  } else if (brokenAccounts.length > 0) {
    const b = brokenAccounts[0];
    systemChecks.push({
      key: 'account',
      label: 'Cloudflare Account',
      status: 'error',
      detail: `${String(b.account_name)} is ${String(b.status)}${b.status_message ? `: ${redactSecrets(String(b.status_message))}` : ''}`,
    });
    hypotheses.push({
      confidence: 'high',
      title: 'Hypothesis: Expired or unauthorized Cloudflare account token',
      reasoning: `Account "${String(b.account_name)}" currently reports status "${String(b.status)}".`,
      supportingEvidence: [String(b.status_message || b.sync_error || 'Account status requires re-authentication.')],
    });
    recommendedActions.push({
      title: 'Repair Cloudflare Credentials',
      instruction: `Re-verify or rotate the API token for "${String(b.account_name)}" under Accounts.`,
      targetTab: 'accounts',
    });
  } else {
    systemChecks.push({ key: 'account', label: 'Cloudflare Account', status: 'ok', detail: `${accountsRes.results.length} connected account(s) active.` });
  }

  // Bindings check
  const unlinkedBindings = bindingsRes.results.filter(
    (b) => ['d1', 'kv_namespace', 'r2_bucket', 'queue', 'service'].includes(String(b.binding_type)) && !b.resource_id
  );
  const brokenSecrets = bindingsRes.results.filter(
    (b) => String(b.binding_type) === 'secret_text' && (!b.encrypted_value || !b.value_iv)
  );
  if (unlinkedBindings.length > 0 || brokenSecrets.length > 0) {
    const names = [...unlinkedBindings, ...brokenSecrets].map((b) => String(b.binding_name));
    systemChecks.push({
      key: 'bindings',
      label: 'Worker Bindings',
      status: 'error',
      detail: `Incomplete binding(s): ${names.join(', ')}.`,
    });
    hypotheses.push({
      confidence: 'high',
      title: 'Hypothesis: Missing runtime binding or unencrypted secret',
      reasoning: `Worker code referencing ${names.join(', ')} can throw 500 Internal Error / Worker Exception (HTTP 1101) when those bindings lack linked resource IDs.`,
      supportingEvidence: [`Unlinked or incomplete bindings: ${names.join(', ')}`],
    });
    recommendedActions.push({
      title: 'Link or Provision Missing Bindings',
      instruction: `Open Sites & Apps or Projects > Bindings to link resource IDs for ${names.join(', ')}.`,
      targetTab: 'projects',
    });
  } else {
    systemChecks.push({
      key: 'bindings',
      label: 'Worker Bindings',
      status: 'ok',
      detail: bindingsRes.results.length === 0 ? 'Stateless Worker (0 bindings).' : `${bindingsRes.results.length} binding(s) linked.`,
    });
  }

  // Domain & DNS check
  const badDomains = domainsRes.results.filter((d) => String(d.status) === 'error' || String(d.status) === 'pending');
  if (badDomains.length > 0) {
    systemChecks.push({
      key: 'domains',
      label: 'Domain & DNS Routing',
      status: badDomains.some((d) => d.status === 'error') ? 'error' : 'warning',
      detail: badDomains.map((d) => `${String(d.hostname)} (${String(d.status)})`).join(', '),
    });
    hypotheses.push({
      confidence: 'high',
      title: 'Hypothesis: Custom domain DNS or Cloudflare Worker route mismatch',
      reasoning: 'One or more domain mappings for this application are not yet active.',
      supportingEvidence: badDomains.map((d) => {
        const diag = safeJsonParse<{ summary?: string; error?: string }>(
          d.last_diagnostics_json as string | null,
          {}
        );
        return `${String(d.hostname)}: ${String(diag.error || diag.summary || d.status)}`;
      }),
    });
    recommendedActions.push({
      title: 'Run Domain Diagnostics',
      instruction: 'Verify DNS records, proxy status, and Worker routes in Domains & Routing.',
      targetTab: 'domains',
    });
  } else {
    systemChecks.push({
      key: 'domains',
      label: 'Domain & DNS Routing',
      status: domainsRes.results.length > 0 ? 'ok' : 'warning',
      detail: domainsRes.results.length > 0 ? `${domainsRes.results.length} custom domain mapping(s) active.` : 'Using workers.dev or Worker Proxy route.',
    });
  }

  // Health & Deployment correlation
  if (latestCheck) {
    const hcStatus = String(latestCheck.check_status);
    const httpCode = latestCheck.http_status != null ? Number(latestCheck.http_status) : null;
    const sslSt = latestCheck.ssl_status ? String(latestCheck.ssl_status) : null;

    systemChecks.push({
      key: 'health_probe',
      label: 'Latest Endpoint Probe',
      status: hcStatus === 'succeeded' && !latestCheck.degraded_reason ? 'ok' : hcStatus === 'failed' ? 'error' : 'warning',
      detail: latestCheck.error_message
        ? redactSecrets(String(latestCheck.error_message))
        : latestCheck.degraded_reason
          ? String(latestCheck.degraded_reason)
          : `HTTP ${httpCode ?? '—'} in ${String(latestCheck.response_time_ms ?? 0)}ms`,
    });

    if (sslSt === 'expired' || sslSt === 'invalid' || sslSt === 'expiring_soon') {
      hypotheses.push({
        confidence: 'high',
        title: `Hypothesis: TLS certificate issue (${sslSt})`,
        reasoning: `HTTPS probe reported TLS status "${sslSt}"${latestCheck.tls_expires_at ? ` (expires ${String(latestCheck.tls_expires_at)})` : ''}.`,
        supportingEvidence: [String(latestCheck.error_message || latestCheck.degraded_reason || `TLS status ${sslSt}`)],
      });
      recommendedActions.push({
        title: 'Inspect Edge SSL/TLS Configuration',
        instruction: 'Check Cloudflare SSL/TLS Universal Certificate status in Domains & Routing.',
        targetTab: 'domains',
      });
    } else if (httpCode != null && httpCode >= 500) {
      hypotheses.push({
        confidence: 'high',
        title: 'Hypothesis: Worker runtime exception or upstream failure (HTTP 5xx)',
        reasoning: `The deployed endpoint returned HTTP ${httpCode}. This typically indicates an unhandled exception inside fetch(), an unlinked binding, or a bad upstream response.`,
        supportingEvidence: [
          `Latest probe (${String(latestCheck.checked_at)}) returned HTTP ${httpCode}.`,
          ...(latestDeploy ? [`Latest deployment (${String(latestDeploy.status)}) created ${String(latestDeploy.created_at)}.`] : []),
        ],
      });
      recommendedActions.push({
        title: 'Stream Real-Time Worker Live Tail',
        instruction: 'Open Monitoring > Edge Analytics & Live Tail to watch live console logs and uncaught exceptions while hitting the endpoint.',
        targetTab: 'monitoring',
      });
    } else if (httpCode === 404 || httpCode === 403 || httpCode === 401) {
      hypotheses.push({
        confidence: 'medium',
        title: `Hypothesis: Request rejected at route or access layer (HTTP ${httpCode})`,
        reasoning: `Endpoint returned HTTP ${httpCode}. Verify Worker URL path expectations or whether Cloudflare Access / Turnstile is gating traffic.`,
        supportingEvidence: [`Probe to ${String(latestCheck.target_url)} received HTTP ${httpCode}.`],
      });
    } else if (hcStatus === 'unavailable') {
      hypotheses.push({
        confidence: 'medium',
        title: 'Hypothesis: Probe unreachable due to DNS propagation or network restriction',
        reasoning: 'The monitoring probe could not complete an outbound connection; this does not necessarily mean the Worker itself returned a 5xx error.',
        supportingEvidence: [String(latestCheck.error_message || 'Outbound probe unreachable.')],
      });
    }
  } else {
    systemChecks.push({ key: 'health_probe', label: 'Latest Endpoint Probe', status: 'unavailable', detail: 'No health check recorded yet.' });
  }

  if (latestDeploy && (latestDeploy.status === 'Failed' || latestAttempt?.status === 'Failed')) {
    hypotheses.push({
      confidence: 'high',
      title: 'Hypothesis: Recent deployment failure left stale or incomplete Worker code',
      reasoning: `Most recent deployment failed${latestDeploy.error_message ? `: ${redactSecrets(String(latestDeploy.error_message))}` : '.'}`,
      supportingEvidence: [`Deployment ${String(latestDeploy.id)} failed at ${String(latestDeploy.completed_at || latestDeploy.created_at)}`],
    });
    recommendedActions.push({
      title: 'Inspect Deployment Attempt Logs & Roll Back if Needed',
      instruction: 'Check Releases > Deployments for the failing attempt message or roll back to the previous active version.',
      targetTab: 'deployments',
    });
  }

  if (securityIncluded) {
    const accessActive = Boolean(accessCfg?.enabled === 1 && accessCfg.team_domain);
    const turnstileActive = Boolean(turnstileCfg?.enabled === 1 && turnstileCfg.site_key);
    const accessStates = accessAppStatesRes.results || [];
    const accessProblemStates = accessStates.filter(
      (s) => s.verification_status === 'configuration_error' || s.verification_status === 'partially_configured'
    );

    for (const s of accessProblemStates.slice(0, 3)) {
      const issues = safeJsonParse<string[]>(s.issues_json as string | null, []);
      evidence.push({
        id: `sec-access:${String(s.id)}`,
        timestamp: String(s.last_verified_at || new Date().toISOString()),
        source: 'Security Center',
        severity: s.verification_status === 'configuration_error' ? 'error' : 'warning',
        fact: `Cloudflare Access app "${String(s.app_name || s.app_domain)}" reports ${String(s.verification_status)}`,
        detail: issues.length > 0 ? issues.join(' · ') : undefined,
      });
    }
    evidence.sort((a, b) => (a.timestamp < b.timestamp ? 1 : a.timestamp > b.timestamp ? -1 : 0));

    systemChecks.push({
      key: 'security',
      label: 'Edge Security Posture',
      status: accessProblemStates.length > 0 ? 'warning' : accessActive || turnstileActive ? 'ok' : 'warning',
      detail: accessProblemStates.length > 0
        ? `${accessProblemStates.length} Cloudflare Access app(s) report configuration issues.`
        : accessActive
          ? `Cloudflare Access enabled (${accessCfg?.team_domain}) · ${accessStates.length} verified Access app(s)`
          : turnstileActive
            ? 'Turnstile bot protection enabled'
            : 'No Zero Trust Access / Turnstile enforcement enabled for org',
    });

    if (accessProblemStates.length > 0) {
      hypotheses.push({
        confidence: 'medium',
        title: 'Hypothesis: Cloudflare Access policy misconfiguration impacting endpoint access',
        reasoning: 'One or more verified Cloudflare Access application states report partial or errored configuration.',
        supportingEvidence: accessProblemStates.map((s) => `${String(s.app_domain || s.app_name)}: ${String(s.verification_status)}`),
      });
      recommendedActions.push({
        title: 'Inspect Edge Security & Access Policies',
        instruction: 'Open Security Center to review Zero Trust Access policies, Turnstile settings, and zone security events.',
        targetTab: 'security_center',
      });
    } else if (latestCheck && (Number(latestCheck.http_status) === 401 || Number(latestCheck.http_status) === 403) && (accessActive || turnstileActive)) {
      recommendedActions.push({
        title: 'Review Edge Security & WAF Events',
        instruction: 'Open Security Center to confirm whether Cloudflare Access, WAF rules, or Turnstile challenged the health probe.',
        targetTab: 'security_center',
      });
    }
  } else {
    systemChecks.push({
      key: 'security',
      label: 'Edge Security Posture',
      status: 'unavailable',
      detail: 'Requires security.manage permission to inspect WAF/Access/Turnstile configuration.',
    });
  }

  if (hypotheses.length === 0) {
    hypotheses.push({
      confidence: 'low',
      title: 'Hypothesis: No active configuration or deployment blocker detected',
      reasoning: 'Checks, bindings, and account credentials appear healthy based on available telemetry.',
      supportingEvidence: ['No failing health probes or failed deployments in recent history.'],
    });
  }

  if (recommendedActions.length === 0) {
    recommendedActions.push({
      title: 'Run a Fresh Health Probe or Live Tail',
      instruction: 'Trigger a live probe or open Worker Live Tail to capture real-time traffic diagnostics.',
      targetTab: 'monitoring',
    });
  }

  const overallStatus: ErrorDoctorDiagnosis['overallStatus'] = monitorCfg
    ? monitorCfg.currentState
    : latestCheck
      ? latestCheck.check_status === 'failed'
        ? 'failed'
        : latestCheck.check_status === 'unavailable'
          ? 'unavailable'
          : latestCheck.degraded_reason
            ? 'degraded'
            : 'healthy'
      : 'unknown';

  const headline = incidentContext
    ? incidentContext.title
    : overallStatus === 'failed'
      ? `${projectName}: Endpoint Health Failure Detected`
      : overallStatus === 'degraded'
        ? `${projectName}: Performance or TLS Degradation`
        : overallStatus === 'unavailable'
          ? `${projectName}: Verification Temporarily Unavailable`
          : `${projectName}: Diagnostic Summary`;

  const plainLanguageSummary = incidentContext
    ? `${incidentContext.summary} (${incidentContext.failureCount} recorded occurrence(s); current status: ${incidentContext.status}).`
    : latestCheck?.error_message
      ? redactSecrets(String(latestCheck.error_message))
      : latestCheck?.degraded_reason
        ? String(latestCheck.degraded_reason)
        : latestDeploy?.error_message
          ? redactSecrets(String(latestDeploy.error_message))
          : 'No active errors detected across recent health checks, deployments, bindings, or domain mappings.';

  return {
    subjectType: incidentContext ? 'incident' : 'application',
    subjectId: incidentContext ? incidentContext.id : projectId,
    projectId,
    projectName,
    generatedAt: new Date().toISOString(),
    overallStatus,
    headline,
    plainLanguageSummary,
    evidence,
    hypotheses,
    systemChecks,
    recommendedActions,
    auditIncluded,
    securityIncluded,
    advisoryNotice:
      'Deterministic diagnostics aggregate real health checks, deployments, builds, domains, bindings, and proxy logs. Hypotheses require operator verification before making changes.',
  };
}

export async function diagnoseIncident(
  env: WorkerEnv,
  auth: AuthContext,
  incidentId: string
): Promise<ErrorDoctorDiagnosis> {
  const incident = await getIncidentById(env, auth.organizationId, incidentId);
  if (!incident) {
    throw new Error('Incident not found');
  }

  if (incident.projectId) {
    return diagnoseApplication(env, auth, incident.projectId, incident);
  }

  return {
    subjectType: 'incident',
    subjectId: incident.id,
    projectId: null,
    projectName: null,
    generatedAt: new Date().toISOString(),
    overallStatus: incident.status === 'resolved' ? 'healthy' : 'failed',
    headline: incident.title,
    plainLanguageSummary: incident.summary,
    evidence: [
      {
        id: `inc:${incident.id}`,
        timestamp: incident.lastSeenAt,
        source: incident.triggerSource,
        severity: incident.severity === 'critical' ? 'error' : 'warning',
        fact: incident.title,
        detail: incident.summary,
      },
    ],
    hypotheses: [
      {
        confidence: 'medium',
        title: 'Hypothesis: Infrastructure or operational alert triggered incident',
        reasoning: incident.summary,
        supportingEvidence: [`First seen at ${incident.firstSeenAt}, ${incident.failureCount} occurrence(s).`],
      },
    ],
    systemChecks: [],
    recommendedActions: [
      {
        title: 'Review Unified Monitoring Logs',
        instruction: 'Filter Monitoring > Unified Logs around the first-seen timestamp for correlated failures.',
        targetTab: 'monitoring',
      },
    ],
    auditIncluded: hasPermission(auth, 'audit.read'),
    securityIncluded: hasPermission(auth, 'security.manage'),
    advisoryNotice:
      'Deterministic diagnostics summarize recorded telemetry. Verify before mutating production resources.',
  };
}

/**
 * Optional advisory-only AI incident explainer.
 * Enforces GEMINI_API_KEY check, organization ai_enabled policy, ai_usage_daily quota,
 * secret/PII redaction via redactAiPayload, and never mutates infrastructure or incident status.
 */
export async function explainIncidentWithAi(
  env: WorkerEnv,
  auth: AuthContext,
  incidentId: string
): Promise<IncidentAiExplanationResult> {
  const generatedAt = new Date().toISOString();
  const apiKey = env.GEMINI_API_KEY || (typeof process !== 'undefined' ? process.env?.GEMINI_API_KEY : undefined);
  if (!apiKey || !apiKey.trim()) {
    return {
      available: false,
      advisoryOnly: true,
      model: null,
      reason: 'AI explanation unavailable: GEMINI_API_KEY is not configured. Deterministic Error Doctor diagnostics remain active.',
      generatedAt,
    };
  }

  const org = await env.DB.prepare(`SELECT ai_enabled FROM organizations WHERE id = ?`)
    .bind(auth.organizationId)
    .first<{ ai_enabled?: number }>();
  if (!org || Number(org.ai_enabled ?? 1) !== 1) {
    return {
      available: false,
      advisoryOnly: true,
      model: null,
      reason: 'AI explanation is disabled by organization policy.',
      generatedAt,
    };
  }

  const diagnosis = await diagnoseIncident(env, auth, incidentId);
  const details = await getIncidentDetails(env, auth.organizationId, incidentId);

  const rawPrompt = [
    `Incident Title: ${details.incident.title}`,
    `Severity: ${details.incident.severity} | Status: ${details.incident.status}`,
    `Summary: ${details.incident.summary}`,
    `Target URL: ${details.incident.targetUrl || 'N/A'}`,
    `Evidence:\n${diagnosis.evidence.slice(0, 10).map((e) => `- [${e.timestamp}] (${e.source}) ${e.fact}${e.detail ? ` — ${e.detail}` : ''}`).join('\n')}`,
    `System Checks:\n${diagnosis.systemChecks.map((s) => `- ${s.label}: ${s.status} (${s.detail})`).join('\n')}`,
    `Deterministic Hypotheses:\n${diagnosis.hypotheses.map((h) => `- ${h.title}: ${h.reasoning}`).join('\n')}`,
  ].join('\n\n');

  const safePrompt = redactAiPayload(rawPrompt);

  // Enforce org daily quota matching /api/ai/*
  const proc = typeof process !== 'undefined' ? process.env : undefined;
  const rawReq = Number(env.AI_DAILY_ORG_REQUEST_LIMIT ?? proc?.AI_DAILY_ORG_REQUEST_LIMIT ?? 200);
  const rawChar = Number(env.AI_DAILY_ORG_CHAR_LIMIT ?? proc?.AI_DAILY_ORG_CHAR_LIMIT ?? 500_000);
  const reqLimit = Number.isFinite(rawReq) && rawReq >= 1 ? Math.min(100_000, Math.floor(rawReq)) : 200;
  const charLimit = Number.isFinite(rawChar) && rawChar >= 100 ? Math.min(50_000_000, Math.floor(rawChar)) : 500_000;
  const dayUtc = generatedAt.slice(0, 10);

  const updatedQuota = await env.DB.prepare(
    `INSERT INTO ai_usage_daily (organization_id, day_utc, request_count, char_count, updated_at)
     VALUES (?, ?, 1, ?, ?)
     ON CONFLICT(organization_id, day_utc) DO UPDATE SET
       request_count = ai_usage_daily.request_count + 1,
       char_count = ai_usage_daily.char_count + excluded.char_count,
       updated_at = excluded.updated_at
     WHERE ai_usage_daily.request_count < ?
       AND ai_usage_daily.char_count + excluded.char_count <= ?
     RETURNING request_count, char_count`
  )
    .bind(auth.organizationId, dayUtc, Math.max(1, safePrompt.length), generatedAt, reqLimit, charLimit)
    .first<{ request_count: number; char_count: number }>();

  if (!updatedQuota) {
    return {
      available: false,
      advisoryOnly: true,
      model: AI_MODEL,
      reason: 'Organization daily AI quota exceeded. Deterministic Error Doctor diagnostics remain available.',
      generatedAt,
    };
  }

  try {
    const ai = new GoogleGenAI({
      apiKey: apiKey.trim(),
      httpOptions: {
        headers: {
          'User-Agent': 'aistudio-build',
        },
      },
    });

    const response = await ai.models.generateContent({
      model: AI_MODEL,
      contents: safePrompt,
      config: {
        systemInstruction:
          'You are an advisory SRE assistant inside ClareOS. Explain the incident in plain, cautious language strictly grounded in the provided redacted evidence. Never claim actions were taken, never invent metrics, and remind the operator to verify hypotheses before applying fixes.',
        thinkingConfig: { thinkingLevel: ThinkingLevel.LOW },
        responseMimeType: 'application/json',
        responseSchema: {
          type: Type.OBJECT,
          properties: {
            summary: { type: Type.STRING },
            likelyCauses: { type: Type.ARRAY, items: { type: Type.STRING } },
            nextInvestigationSteps: { type: Type.ARRAY, items: { type: Type.STRING } },
            cautions: { type: Type.ARRAY, items: { type: Type.STRING } },
          },
          required: ['summary', 'likelyCauses', 'nextInvestigationSteps', 'cautions'],
        },
      },
    });

    const parsedJson = JSON.parse((response.text || '{}').trim()) as {
      summary?: string;
      likelyCauses?: string[];
      nextInvestigationSteps?: string[];
      cautions?: string[];
    };

    await addIncidentEvent(env, {
      organizationId: auth.organizationId,
      incidentId,
      eventType: 'ai_explanation_generated',
      message: `Advisory AI explanation generated (${AI_MODEL}).`,
      actorUserId: auth.userId,
    });

    await recordAuditLog(env, {
      organizationId: auth.organizationId,
      actorUserId: auth.userId,
      action: 'monitoring.incident_ai_explain',
      resourceType: 'monitoring_incident',
      resourceId: incidentId,
      status: 'success',
      details: { model: AI_MODEL, promptChars: safePrompt.length },
    });

    return {
      available: true,
      advisoryOnly: true,
      model: AI_MODEL,
      explanation: {
        summary: redactSecrets(parsedJson.summary || 'Advisory analysis complete.'),
        likelyCauses: Array.isArray(parsedJson.likelyCauses) ? parsedJson.likelyCauses.map((x) => redactSecrets(String(x))) : [],
        nextInvestigationSteps: Array.isArray(parsedJson.nextInvestigationSteps)
          ? parsedJson.nextInvestigationSteps.map((x) => redactSecrets(String(x)))
          : [],
        cautions: Array.isArray(parsedJson.cautions)
          ? parsedJson.cautions.map((x) => redactSecrets(String(x)))
          : ['Verify evidence and Worker logs before changing production routes or bindings.'],
      },
      generatedAt,
    };
  } catch (err) {
    return {
      available: false,
      advisoryOnly: true,
      model: AI_MODEL,
      reason: redactSecrets(err instanceof Error ? err.message : 'AI explanation request failed'),
      generatedAt,
    };
  }
}

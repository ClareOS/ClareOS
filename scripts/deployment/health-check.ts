import { redactSecrets } from '../../src/worker/crypto';
import { REQUIRED_MIGRATIONS } from '../../src/worker/d1-bootstrap';

export function extractDeployedWorkerUrl(wranglerOutput: string, workerName?: string | null): string | null {
  const matches = wranglerOutput.match(/https:\/\/[a-z0-9.-]+/gi) || [];
  const normalizedCandidates: string[] = [];
  for (const raw of matches) {
    try {
      const url = new URL(raw);
      if (url.protocol === 'https:') {
        normalizedCandidates.push(url.origin);
      }
    } catch {
      // ignore invalid URL fragments
    }
  }
  if (normalizedCandidates.length === 0) return null;

  if (workerName) {
    const exactWorkersDev = normalizedCandidates.find((u) => {
      const host = new URL(u).hostname.toLowerCase();
      return host.startsWith(`${workerName.toLowerCase()}.`) && host.endsWith('.workers.dev');
    });
    if (exactWorkersDev) return exactWorkersDev;
  }

  const anyWorkersDev = normalizedCandidates.find((u) => new URL(u).hostname.toLowerCase().endsWith('.workers.dev'));
  if (anyWorkersDev) return anyWorkersDev;

  const nonCloudflareApi = normalizedCandidates.find(
    (u) => !['developers.cloudflare.com', 'dash.cloudflare.com', 'api.cloudflare.com'].includes(new URL(u).hostname)
  );
  return nonCloudflareApi || null;
}

export function validateLiveHealthPayload(
  body: unknown,
  expectedMinMigrations: number = REQUIRED_MIGRATIONS.length
): { valid: boolean; reason?: string } {
  if (!body || typeof body !== 'object') {
    return { valid: false, reason: 'Health endpoint returned non-JSON or empty payload.' };
  }
  const payload = body as {
    ok?: unknown;
    status?: unknown;
    database?: unknown;
    code?: unknown;
    migrations?: { required?: unknown; applied?: unknown; missingCount?: unknown };
  };
  if (payload.ok !== true || payload.status !== 'healthy' || payload.database !== 'ready') {
    return {
      valid: false,
      reason: `status=${String(payload.status)}, database=${String(payload.database)}, code=${String(payload.code ?? 'none')}`,
    };
  }
  const applied = typeof payload.migrations?.applied === 'number' ? payload.migrations.applied : 0;
  const required =
    typeof payload.migrations?.required === 'number' ? payload.migrations.required : expectedMinMigrations;
  const missingCount =
    typeof payload.migrations?.missingCount === 'number'
      ? payload.migrations.missingCount
      : Math.max(0, required - applied);
  if (applied < expectedMinMigrations || required < expectedMinMigrations || missingCount !== 0) {
    return {
      valid: false,
      reason: `migrations applied=${applied}/${required} (expected >=${expectedMinMigrations}), missingCount=${missingCount}`,
    };
  }
  return { valid: true };
}

export async function verifyLiveHealthEndpoint(
  baseUrl: string,
  retryDelaysMs: readonly number[] = [0, 2000, 3500]
): Promise<void> {
  const healthUrl = `${baseUrl.replace(/\/+$/, '')}/api/health`;
  let lastStatus = 0;
  let lastDetail = '';

  for (const waitMs of retryDelaysMs) {
    if (waitMs > 0) {
      await new Promise((resolve) => setTimeout(resolve, waitMs));
    }
    try {
      const res = await fetch(healthUrl, { method: 'GET' });
      lastStatus = res.status;
      if (res.ok) {
        const body = await res.json().catch(() => null);
        const check = validateLiveHealthPayload(body);
        if (check.valid) {
          console.log(
            `[health-check] Verified live deployment healthy & schema-ready: GET ${healthUrl} -> HTTP ${res.status} (${REQUIRED_MIGRATIONS.length}/${REQUIRED_MIGRATIONS.length} migrations)`
          );
          return;
        }
        lastDetail = `HTTP ${res.status} (${check.reason || 'invalid health payload'})`;
      } else {
        lastDetail = `HTTP ${res.status}`;
      }
    } catch (err) {
      lastDetail = err instanceof Error ? err.message : String(err);
    }
  }

  throw new Error(
    `[health-check] Deployment health verification failed for ${healthUrl} after retries (${redactSecrets(lastDetail || `HTTP ${lastStatus}`)}).`
  );
}

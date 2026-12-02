import { normalizeBrokerBaseUrl } from '../src/integrations/clareos-auth/broker-client';

interface ProbeResult {
  path: string;
  url: string;
  ok: boolean;
  status: number | null;
  classification: 'healthy' | 'not_deployed' | 'unexpected_status' | 'network_error' | 'expected_404';
  note: string;
}

async function probeEndpoint(
  baseUrl: string,
  path: string,
  options?: { expectNotOidc?: boolean }
): Promise<ProbeResult> {
  const url = `${baseUrl}${path}`;
  const controller = new AbortController();
  const timeout = setTimeout(() => controller.abort(), 8000);
  try {
    const res = await fetch(url, {
      method: 'GET',
      redirect: 'manual',
      signal: controller.signal,
      headers: { Accept: 'application/json' },
    });
    const text = await res.text().catch(() => '');

    if (options?.expectNotOidc && res.status === 404) {
      return {
        path,
        url,
        ok: true,
        status: res.status,
        classification: 'expected_404',
        note: 'Expected 404 (ClareOS/auth is a Cloudflare OAuth broker, not a ClareOS user OIDC IdP).',
      };
    }

    if (res.status >= 200 && res.status < 300) {
      return {
        path,
        url,
        ok: true,
        status: res.status,
        classification: 'healthy',
        note: 'HTTP 2xx',
      };
    }

    const cf1042 = res.status === 404 && /1042|Worker Not Found|error code: 1042/i.test(text);
    return {
      path,
      url,
      ok: false,
      status: res.status,
      classification: cf1042 || res.status === 404 ? 'not_deployed' : 'unexpected_status',
      note: cf1042 ? 'Cloudflare Error 1042 (Worker Not Found)' : `HTTP ${res.status}`,
    };
  } catch (err) {
    return {
      path,
      url,
      ok: false,
      status: null,
      classification: 'network_error',
      note: err instanceof Error ? err.message : 'Network error',
    };
  } finally {
    clearTimeout(timeout);
  }
}

async function main(): Promise<void> {
  const args = new Set(process.argv.slice(2));
  const strict = args.has('--strict');
  const brokerEnabled = String(process.env.CLAREOS_BROKER_ENABLED ?? 'false').trim().toLowerCase() === 'true';
  const rawBaseUrl = process.env.CLAREOS_BROKER_BASE_URL?.trim() || '';
  if (!rawBaseUrl) {
    console.log(
      JSON.stringify(
        {
          brokerBaseUrl: null,
          brokerEnabled,
          strict,
          status: 'NOT_CONFIGURED',
          probes: [],
        },
        null,
        2
      )
    );
    if (strict || brokerEnabled) {
      console.error('[broker:check] FAILED: CLAREOS_BROKER_BASE_URL is required when --strict or CLAREOS_BROKER_ENABLED=true.');
      process.exit(1);
    }
    console.log('[broker:check] Skipped: CLAREOS_BROKER_BASE_URL is not configured and CLAREOS_BROKER_ENABLED=false.');
    return;
  }
  const allowLocalHttp =
    String(process.env.CLAREOS_BROKER_ALLOW_LOCAL_HTTP ?? 'false').trim().toLowerCase() === 'true';
  const isProduction = String(process.env.ENVIRONMENT ?? '').trim().toLowerCase() === 'production';

  const baseUrl = normalizeBrokerBaseUrl(rawBaseUrl, { allowLocalHttp, isProduction });

  const results = await Promise.all([
    probeEndpoint(baseUrl, '/health'),
    probeEndpoint(baseUrl, '/ready'),
    probeEndpoint(baseUrl, '/api/v1/integrations/config'),
    probeEndpoint(baseUrl, '/api/v1/integrations/openapi.json'),
    probeEndpoint(baseUrl, '/.well-known/openid-configuration', { expectNotOidc: true }),
  ]);

  const requiredProbes = results.slice(0, 4);
  const allRequiredHealthy = requiredProbes.every((r) => r.ok);
  const anyNotDeployed = requiredProbes.some((r) => r.classification === 'not_deployed');
  const summaryStatus = allRequiredHealthy ? 'HEALTHY' : anyNotDeployed ? 'NOT_DEPLOYED' : 'UNHEALTHY';

  console.log(
    JSON.stringify(
      {
        brokerBaseUrl: baseUrl,
        brokerEnabled,
        strict,
        status: summaryStatus,
        probes: results,
      },
      null,
      2
    )
  );

  if (!allRequiredHealthy && (strict || brokerEnabled)) {
    console.error(
      `[broker:check] FAILED: Central Broker ${baseUrl} returned status=${summaryStatus} while strict/enabled gate is active.`
    );
    process.exit(1);
  }

  console.log(
    `[broker:check] Completed: ${baseUrl} status=${summaryStatus} (CLAREOS_BROKER_ENABLED=${brokerEnabled}).`
  );
}

main().catch((err) => {
  console.error('[broker:check] Error:', err instanceof Error ? err.message : String(err));
  process.exit(1);
});

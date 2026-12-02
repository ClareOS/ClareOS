import type { WorkerEnv } from '../../../worker/types';
import { CLOUDFLARE_API_BASE } from '../client';
import type {
  CloudflareCapabilityEntry,
  CloudflarePermissionProbeReport,
  CloudflareServiceCapabilityKey,
} from '../types';

interface ProbeTarget {
  service: CloudflareServiceCapabilityKey;
  label: string;
  path: (accountId: string) => string;
}

const PROBE_TARGETS: ProbeTarget[] = [
  {
    service: 'workers',
    label: 'Workers Scripts',
    path: (id) => `/accounts/${encodeURIComponent(id)}/workers/scripts`,
  },
  {
    service: 'd1',
    label: 'D1 Databases',
    path: (id) => `/accounts/${encodeURIComponent(id)}/d1/database?per_page=5`,
  },
  {
    service: 'r2',
    label: 'R2 Object Storage',
    path: (id) => `/accounts/${encodeURIComponent(id)}/r2/buckets`,
  },
  {
    service: 'kv',
    label: 'Workers KV',
    path: (id) => `/accounts/${encodeURIComponent(id)}/storage/kv/namespaces?per_page=5`,
  },
  {
    service: 'queues',
    label: 'Queues',
    path: (id) => `/accounts/${encodeURIComponent(id)}/queues`,
  },
  {
    service: 'durableObjects',
    label: 'Durable Objects',
    path: (id) => `/accounts/${encodeURIComponent(id)}/workers/durable_objects/namespaces?per_page=5`,
  },
  {
    service: 'dns',
    label: 'Zones & DNS',
    path: (id) => `/zones?account.id=${encodeURIComponent(id)}&per_page=5`,
  },
  {
    service: 'analytics',
    label: 'Workers Analytics',
    path: (id) => `/accounts/${encodeURIComponent(id)}/analytics_engine/sql`,
  },
  {
    service: 'security',
    label: 'WAF & Rulesets',
    path: (id) => `/accounts/${encodeURIComponent(id)}/rulesets?per_page=5`,
  },
  {
    service: 'access',
    label: 'Cloudflare Access',
    path: (id) => `/accounts/${encodeURIComponent(id)}/access/apps?per_page=5`,
  },
  {
    service: 'turnstile',
    label: 'Cloudflare Turnstile',
    path: (id) => `/accounts/${encodeURIComponent(id)}/challenges/widgets?per_page=5`,
  },
  {
    service: 'ai',
    label: 'Workers AI & AI Gateway',
    path: (id) => `/accounts/${encodeURIComponent(id)}/ai/models/search?per_page=1`,
  },
];

export async function probeAccountPermissions(
  env: Pick<WorkerEnv, 'fetchImpl'>,
  token: string,
  accountId: string,
  grantedScopes: string[] = []
): Promise<CloudflarePermissionProbeReport> {
  const fetchFn = env.fetchImpl ?? globalThis.fetch.bind(globalThis);
  const capabilities = {} as Record<CloudflareServiceCapabilityKey, CloudflareCapabilityEntry>;

  await Promise.all(
    PROBE_TARGETS.map(async (target) => {
      try {
        const method = target.service === 'analytics' ? 'POST' : 'GET';
        const res = await fetchFn(`${CLOUDFLARE_API_BASE}${target.path(accountId)}`, {
          method,
          headers: {
            Authorization: `Bearer ${token}`,
            ...(method === 'POST' ? { 'Content-Type': 'text/plain' } : {}),
          },
          ...(method === 'POST' ? { body: 'SELECT 1' } : {}),
        });

        if (res.status === 200 || (target.service === 'analytics' && res.status === 400)) {
          // 400 on analytics SQL (e.g., invalid table) means endpoint is authorized rather than 401/403
          capabilities[target.service] = {
            service: target.service,
            label: target.label,
            state: 'granted',
            httpStatus: res.status,
          };
        } else if (res.status === 401 || res.status === 403) {
          capabilities[target.service] = {
            service: target.service,
            label: target.label,
            state: 'denied',
            httpStatus: res.status,
            message: 'Missing token/OAuth permission for this service',
          };
        } else if (res.status === 404) {
          capabilities[target.service] = {
            service: target.service,
            label: target.label,
            state: 'unknown',
            httpStatus: res.status,
            message: 'Service not provisioned or unavailable on current plan',
          };
        } else {
          capabilities[target.service] = {
            service: target.service,
            label: target.label,
            state: 'unknown',
            httpStatus: res.status,
          };
        }
      } catch (err) {
        capabilities[target.service] = {
          service: target.service,
          label: target.label,
          state: 'unknown',
          message: err instanceof Error ? err.message : 'Probe error',
        };
      }
    })
  );

  return {
    checkedAt: new Date().toISOString(),
    accountId,
    grantedScopes,
    capabilities,
  };
}

export function getRequiredPermissionsForService(service: CloudflareServiceCapabilityKey): string[] {
  switch (service) {
    case 'workers':
      return ['Account: Workers Scripts:Edit', 'Account: Workers Routes:Edit'];
    case 'd1':
      return ['Account: D1:Edit'];
    case 'r2':
      return ['Account: Workers R2 Storage:Edit'];
    case 'kv':
      return ['Account: Workers KV Storage:Edit'];
    case 'queues':
      return ['Account: Queues:Edit'];
    case 'durableObjects':
      return ['Account: Workers Scripts:Read'];
    case 'dns':
      return ['Zone: Zone:Read', 'Zone: DNS:Edit'];
    case 'analytics':
      return ['Account: Account Analytics:Read'];
    case 'security':
      return ['Account: Account Rulesets:Edit', 'Zone: Firewall Services:Edit'];
    case 'access':
      return ['Account: Access: Apps and Policies:Edit'];
    case 'turnstile':
      return ['Account: Turnstile:Edit'];
    case 'ai':
      return ['Account: Workers AI:Edit', 'Account: AI Gateway:Edit'];
  }
}

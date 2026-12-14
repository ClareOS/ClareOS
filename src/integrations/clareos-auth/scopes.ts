import {
  CLOUDFLARE_OAUTH_FEATURES,
  CLOUDFLARE_SCOPE_MAP,
  CLOUDFLARE_SCOPE_SET,
  aggregateCloudflareOAuthScopes,
} from '../cloudflare/oauth';

/**
 * Canonical Cloudflare OAuth scopes and capability presets supported by the
 * optional external ClareOS Auth broker (`CLAREOS_BROKER_BASE_URL`).
 *
 * Every scope identifier MUST exist verbatim in Cloudflare's canonical 384-scope catalog
 * (`CLOUDFLARE_CANONICAL_SCOPES` / `CLOUDFLARE_SCOPE_SET`). Unsupported OIDC/offline
 * scopes (e.g. `offline_access`) and legacy colon scopes (e.g. `account:read`,
 * `workers:read`, `workers:write`, `zone:read`, `dns_records:*`) are disallowed.
 */

const ACCOUNT_IDENTITY_FEATURE = CLOUDFLARE_OAUTH_FEATURES.find((f) => f.id === 'account_identity');

export const DEFAULT_BROKER_MINIMAL_SCOPES = (
  ACCOUNT_IDENTITY_FEATURE?.scopes ?? [
    'account-settings.read',
    'memberships.read',
    'user-details.read',
  ]
) as readonly string[];

export const CLAREOS_WORKSPACE_BROKER_SCOPES = [
  'account-settings.read',
  'memberships.read',
  'user-details.read',
  'workers-scripts.metadata_read',
  'workers-scripts.content_read',
  'workers-scripts.edit',
  'workers-routes.write',
  'workers-tail.read',
  'workers-observability.read',
  'd1.read',
  'd1.write',
  'workers-kv-storage.read',
  'workers-kv-storage.write',
  'workers-r2.read',
  'workers-r2.write',
  'workers-r2-bucket-item.read',
  'workers-r2-bucket-item.write',
  'queues.read',
  'queues.write',
  'zone.read',
  'dns.read',
  'dns.write',
  'cache.purge',
  'ai.read',
  'ai.write',
  'aig.read',
  'aig.run',
  'access.read',
  'access.write',
  'zone-waf.read',
  'zone-waf.write',
  'account-waf.read',
  'account-waf.write',
  'challenge-widgets.read',
  'challenge-widgets.write',
  'analytics.read',
  'account-analytics.read',
] as const;

export const WORKERS_CORE_BROKER_SCOPES = [
  'account-settings.read',
  'memberships.read',
  'user-details.read',
  'workers-scripts.metadata_read',
  'workers-scripts.content_read',
  'workers-scripts.edit',
  'workers-routes.write',
  'workers-tail.read',
  'workers-observability.read',
  'd1.read',
  'd1.write',
  'workers-kv-storage.read',
  'workers-kv-storage.write',
  'workers-r2.read',
  'workers-r2.write',
  'queues.read',
  'queues.write',
  'analytics.read',
  'account-analytics.read',
] as const;

export interface BrokerScopePreset {
  id: 'minimal' | 'workers_core' | 'full_workspace';
  label: string;
  description: string;
  scopes: readonly string[];
  highRisk: boolean;
}

export const BROKER_SCOPE_PRESETS: readonly BrokerScopePreset[] = [
  {
    id: 'minimal',
    label: 'Read-Only Account Discovery',
    description: 'Inspect Cloudflare user profile, account memberships, and settings.',
    scopes: DEFAULT_BROKER_MINIMAL_SCOPES,
    highRisk: false,
  },
  {
    id: 'workers_core',
    label: 'Workers, KV, D1, R2 & Queues',
    description: 'Deploy Workers, manage KV/D1/R2/Queues bindings, routes, tailing, and analytics.',
    scopes: WORKERS_CORE_BROKER_SCOPES,
    highRisk: true,
  },
  {
    id: 'full_workspace',
    label: 'Full ClareOS Platform Capabilities',
    description: 'Workers, storage, DNS/Zones, Cache Purge, WAF, Zero Trust Access, Turnstile, and Workers AI.',
    scopes: CLAREOS_WORKSPACE_BROKER_SCOPES,
    highRisk: true,
  },
] as const;

export function isCanonicalBrokerScope(scope: string): boolean {
  return CLOUDFLARE_SCOPE_SET.has(scope);
}

export function resolveRequestedBrokerScopes(input?: {
  scopes?: string[];
  preset?: BrokerScopePreset['id'];
  minimal?: boolean;
}): { scopes: string[]; confirmHighRisk: boolean } {
  if (input?.scopes && input.scopes.length > 0) {
    const resolved = aggregateCloudflareOAuthScopes({
      includedScopes: input.scopes,
    });
    const needsConfirm = resolved.scopes.some((s) => {
      const def = CLOUDFLARE_SCOPE_MAP.get(s);
      return def ? def.accessCategory !== 'read' : true;
    });
    return { scopes: resolved.scopes, confirmHighRisk: needsConfirm };
  }
  if (input?.minimal || input?.preset === 'minimal') {
    const resolved = aggregateCloudflareOAuthScopes({
      includedScopes: [...DEFAULT_BROKER_MINIMAL_SCOPES],
    });
    return { scopes: resolved.scopes, confirmHighRisk: false };
  }
  const preset = BROKER_SCOPE_PRESETS.find((p) => p.id === (input?.preset || 'full_workspace')) ?? BROKER_SCOPE_PRESETS[2];
  const resolved = aggregateCloudflareOAuthScopes({
    includedScopes: [...preset.scopes],
  });
  return { scopes: resolved.scopes, confirmHighRisk: preset.highRisk };
}


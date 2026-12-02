/**
 * Canonical Cloudflare OAuth scopes and capability presets supported by ClareOS Auth
 * (`https://auth.clareos.workers.dev`). Verified against `ClareOS/auth` scope catalogue.
 */

export const DEFAULT_BROKER_MINIMAL_SCOPES = [
  'user-details.read',
  'account:read',
  'offline_access',
] as const;

export const CLAREOS_WORKSPACE_BROKER_SCOPES = [
  'user-details.read',
  'offline_access',
  'account:read',
  'workers:read',
  'workers:write',
  'workers-scripts.read',
  'workers-scripts.write',
  'workers-routes.read',
  'workers-routes.write',
  'workers-tail.read',
  'workers-observability.read',
  'd1.metadata_read',
  'd1.read',
  'd1.write',
  'workers-kv-storage.metadata_read',
  'workers-kv-storage.read',
  'workers-kv-storage.write',
  'workers-r2.metadata_read',
  'workers-r2.read',
  'workers-r2.write',
  'workers-r2-bucket-item.read',
  'workers-r2-bucket-item.write',
  'queues.metadata_read',
  'queues.read',
  'queues.write',
  'zone:read',
  'zone.read',
  'dns.read',
  'dns.write',
  'dns_records:read',
  'dns_records:edit',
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
    description: 'Inspect Cloudflare profile, permitted accounts, and offline refresh token.',
    scopes: DEFAULT_BROKER_MINIMAL_SCOPES,
    highRisk: false,
  },
  {
    id: 'workers_core',
    label: 'Workers, KV, D1, R2 & Queues',
    description: 'Deploy Workers, manage KV/D1/R2/Queues bindings, routes, tailing, and analytics.',
    scopes: [
      'user-details.read',
      'offline_access',
      'account:read',
      'workers:read',
      'workers:write',
      'workers-scripts.read',
      'workers-scripts.write',
      'workers-routes.read',
      'workers-routes.write',
      'workers-tail.read',
      'workers-observability.read',
      'd1.metadata_read',
      'd1.read',
      'd1.write',
      'workers-kv-storage.metadata_read',
      'workers-kv-storage.read',
      'workers-kv-storage.write',
      'workers-r2.metadata_read',
      'workers-r2.read',
      'workers-r2.write',
      'queues.metadata_read',
      'queues.read',
      'queues.write',
      'analytics.read',
      'account-analytics.read',
    ],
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

export function resolveRequestedBrokerScopes(input?: {
  scopes?: string[];
  preset?: BrokerScopePreset['id'];
  minimal?: boolean;
}): { scopes: string[]; confirmHighRisk: boolean } {
  if (input?.scopes && input.scopes.length > 0) {
    const deduped = Array.from(new Set(input.scopes.map((s) => s.trim()).filter(Boolean)));
    const needsConfirm = deduped.some(
      (s) => s.includes(':write') || s.includes('.write') || s.includes(':edit') || s.includes('purge')
    );
    return { scopes: deduped, confirmHighRisk: needsConfirm };
  }
  if (input?.minimal || input?.preset === 'minimal') {
    return { scopes: [...DEFAULT_BROKER_MINIMAL_SCOPES], confirmHighRisk: false };
  }
  const preset = BROKER_SCOPE_PRESETS.find((p) => p.id === (input?.preset || 'full_workspace')) ?? BROKER_SCOPE_PRESETS[2];
  return { scopes: [...preset.scopes], confirmHighRisk: preset.highRisk };
}

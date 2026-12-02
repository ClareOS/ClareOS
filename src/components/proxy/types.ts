import type { ProxyMapping, ProxyRouteRecord } from '../../types/api';

export type ProxySubTab = 'overview' | 'create' | 'mappings' | 'details' | 'logs';

export interface SecondaryWorkerChoice {
  scriptName: string;
  workersDevEnabled: boolean;
  workersDevUrl: string | null;
  accountSubdomain: string | null;
}

export type ProxyDeleteConfirm =
  | { type: 'mapping'; mapping: ProxyMapping }
  | { type: 'route'; route: ProxyRouteRecord };

export interface ProxyTestResult {
  healthy: boolean;
  status: number | null;
  latencyMs: number;
  correlationId?: string | null;
  bodyPreview?: string;
  error?: string | null;
}

export function suggestWildcardPattern(hostname: string, zoneName: string): string {
  const host = hostname.trim().toLowerCase();
  const zone = zoneName.trim().toLowerCase();
  if (!host || !zone) return '';
  if (host === zone) return `${zone}/*`;
  const suffix = `.${zone}`;
  if (!host.endsWith(suffix)) return `${host}/*`;
  const sub = host.slice(0, -suffix.length);
  const parts = sub.split('.');
  if (parts.length >= 2) {
    return `*.${parts.slice(1).join('.')}.${zone}/*`;
  }
  return `*.${zone}/*`;
}

import {
  CLOUDFLARE_OAUTH_AUTH_URL,
  CLOUDFLARE_OAUTH_OPENID_CONFIG_URL,
  CLOUDFLARE_OAUTH_REVOKE_URL,
  CLOUDFLARE_OAUTH_TOKEN_URL,
  CLOUDFLARE_OAUTH_USERINFO_URL,
} from '../../../worker/cloudflare-api';
import { createLegacyCloudflareClient } from '../client';
import type { WorkerEnv } from '../../../worker/types';

export {
  CLOUDFLARE_OAUTH_AUTH_URL,
  CLOUDFLARE_OAUTH_OPENID_CONFIG_URL,
  CLOUDFLARE_OAUTH_REVOKE_URL,
  CLOUDFLARE_OAUTH_TOKEN_URL,
  CLOUDFLARE_OAUTH_USERINFO_URL,
};

export interface CloudflareOAuthFlowConfig {
  clientId: string;
  clientSecret?: string;
  redirectUri: string;
  scopes: string;
}

export type CloudflareOAuthFeatureId =
  | 'account_identity'
  | 'zones_read'
  | 'dns_edit'
  | 'workers_read'
  | 'workers_write'
  | 'analytics_read';

export interface CloudflareOAuthFeatureDefinition {
  id: CloudflareOAuthFeatureId;
  label: string;
  description: string;
  required: boolean;
  defaultSelected: boolean;
  scopes: readonly string[];
  highRisk: boolean;
}

export const CLOUDFLARE_REQUIRED_BASELINE_SCOPES = [
  'openid',
  'profile',
  'email',
  'offline_access',
  'account:read',
] as const;

export const CLOUDFLARE_OAUTH_FEATURES: readonly CloudflareOAuthFeatureDefinition[] = [
  {
    id: 'account_identity',
    label: 'Account Discovery & Identity',
    description: 'Read authorized Cloudflare account list, OpenID profile, and refresh tokens.',
    required: true,
    defaultSelected: true,
    scopes: CLOUDFLARE_REQUIRED_BASELINE_SCOPES,
    highRisk: false,
  },
  {
    id: 'zones_read',
    label: 'Zones & Domains Read',
    description: 'Inspect domains and DNS zones inside authorized Cloudflare accounts.',
    required: false,
    defaultSelected: false,
    scopes: ['zone:read'],
    highRisk: false,
  },
  {
    id: 'dns_edit',
    label: 'DNS Records Management',
    description: 'Create and update DNS records for Worker proxy custom hostnames.',
    required: false,
    defaultSelected: false,
    scopes: ['zone:read', 'dns_records:edit'],
    highRisk: true,
  },
  {
    id: 'workers_read',
    label: 'Workers Inventory & Read',
    description: 'List deployed Workers scripts, bindings, and configuration metadata.',
    required: false,
    defaultSelected: true,
    scopes: ['workers-platform.read'],
    highRisk: false,
  },
  {
    id: 'workers_write',
    label: 'Workers Deployment & Management',
    description: 'Deploy Worker scripts, routes, versions, and environment bindings.',
    required: false,
    defaultSelected: false,
    scopes: ['workers-platform.read', 'workers-platform.write'],
    highRisk: true,
  },
  {
    id: 'analytics_read',
    label: 'Analytics & Telemetry Read',
    description: 'Read account and Worker analytics metrics for observability dashboards.',
    required: false,
    defaultSelected: false,
    scopes: ['analytics:read'],
    highRisk: false,
  },
] as const;

export const ALLOWED_CLOUDFLARE_OAUTH_SCOPES = new Set<string>(
  CLOUDFLARE_OAUTH_FEATURES.flatMap((feature) => feature.scopes)
);

export function parseScopeString(raw: string | null | undefined): string[] {
  if (!raw) return [];
  return Array.from(
    new Set(
      raw
        .split(/[\s,]+/)
        .map((s) => s.trim())
        .filter(Boolean)
    )
  );
}

export function resolveCloudflareFeatureScopes(input?: {
  featureIds?: string[];
  extraScopes?: string[];
  configuredDefaultScopes?: string;
}): {
  featureIds: CloudflareOAuthFeatureId[];
  scopes: string[];
  scopeString: string;
} {
  const selectedFeatures = new Set<CloudflareOAuthFeatureId>(['account_identity']);

  if (input?.featureIds && input.featureIds.length > 0) {
    for (const rawId of input.featureIds) {
      const match = CLOUDFLARE_OAUTH_FEATURES.find((f) => f.id === rawId);
      if (match) {
        selectedFeatures.add(match.id);
      }
    }
  } else {
    // Least-privilege default: only features marked defaultSelected (account_identity + workers_read)
    for (const feature of CLOUDFLARE_OAUTH_FEATURES) {
      if (feature.required || feature.defaultSelected) {
        selectedFeatures.add(feature.id);
      }
    }
  }

  const scopes = new Set<string>(CLOUDFLARE_REQUIRED_BASELINE_SCOPES);
  for (const feature of CLOUDFLARE_OAUTH_FEATURES) {
    if (selectedFeatures.has(feature.id)) {
      for (const scope of feature.scopes) {
        scopes.add(scope);
      }
    }
  }

  if (input?.extraScopes && input.extraScopes.length > 0) {
    for (const scope of input.extraScopes) {
      const cleaned = scope.trim();
      if (cleaned && ALLOWED_CLOUDFLARE_OAUTH_SCOPES.has(cleaned)) {
        scopes.add(cleaned);
      }
    }
  } else if (
    (!input?.featureIds || input.featureIds.length === 0) &&
    input?.configuredDefaultScopes
  ) {
    for (const scope of parseScopeString(input.configuredDefaultScopes)) {
      if (ALLOWED_CLOUDFLARE_OAUTH_SCOPES.has(scope)) {
        scopes.add(scope);
      }
    }
  }

  const orderedFeatures = CLOUDFLARE_OAUTH_FEATURES.filter((f) => selectedFeatures.has(f.id)).map((f) => f.id);
  const scopeList = Array.from(scopes);

  return {
    featureIds: orderedFeatures,
    scopes: scopeList,
    scopeString: scopeList.join(' '),
  };
}

export function evaluateGrantedFeatureAccess(grantedScopesInput: string | string[]) {
  const grantedSet = new Set(
    Array.isArray(grantedScopesInput) ? grantedScopesInput : parseScopeString(grantedScopesInput)
  );

  const grantedFeatures: CloudflareOAuthFeatureId[] = [];
  const missingFeatures: Array<{
    id: CloudflareOAuthFeatureId;
    label: string;
    description: string;
    missingScopes: string[];
    requiredScopes: string[];
  }> = [];

  for (const feature of CLOUDFLARE_OAUTH_FEATURES) {
    const missingScopes = feature.scopes.filter((s) => !grantedSet.has(s));
    if (missingScopes.length === 0) {
      grantedFeatures.push(feature.id);
    } else {
      missingFeatures.push({
        id: feature.id,
        label: feature.label,
        description: feature.description,
        missingScopes,
        requiredScopes: [...feature.scopes],
      });
    }
  }

  return {
    grantedScopes: Array.from(grantedSet),
    grantedFeatures,
    missingFeatures,
  };
}

export function buildCloudflareAuthorizeUrl(params: {
  clientId: string;
  redirectUri: string;
  scopes: string;
  state: string;
  codeChallenge: string;
}): string {
  const url = new URL(CLOUDFLARE_OAUTH_AUTH_URL);
  url.searchParams.set('response_type', 'code');
  url.searchParams.set('client_id', params.clientId);
  url.searchParams.set('redirect_uri', params.redirectUri);
  url.searchParams.set('scope', params.scopes);
  url.searchParams.set('state', params.state);
  url.searchParams.set('code_challenge', params.codeChallenge);
  url.searchParams.set('code_challenge_method', 'S256');
  return url.toString();
}

export async function exchangeCloudflareOAuthCode(
  env: Pick<WorkerEnv, 'fetchImpl'>,
  params: {
    clientId: string;
    clientSecret?: string;
    code: string;
    redirectUri: string;
    codeVerifier: string;
  }
) {
  const client = createLegacyCloudflareClient(env);
  return client.exchangeOAuthCode(params);
}

export async function refreshCloudflareOAuthToken(
  env: Pick<WorkerEnv, 'fetchImpl'>,
  params: {
    clientId: string;
    clientSecret?: string;
    refreshToken: string;
  }
) {
  const client = createLegacyCloudflareClient(env);
  return client.refreshOAuthToken(params);
}

export async function fetchCloudflareOAuthUserInfo(env: Pick<WorkerEnv, 'fetchImpl'>, accessToken: string) {
  const client = createLegacyCloudflareClient(env);
  return client.getOAuthUserInfo(accessToken);
}

export async function revokeCloudflareOAuthToken(
  env: Pick<WorkerEnv, 'fetchImpl'>,
  params: {
    clientId: string;
    clientSecret?: string;
    token: string;
    tokenTypeHint?: 'access_token' | 'refresh_token';
  }
) {
  const client = createLegacyCloudflareClient(env);
  return client.revokeOAuthToken(params);
}

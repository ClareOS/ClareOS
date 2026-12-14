import {
  CLOUDFLARE_OAUTH_AUTH_URL,
  CLOUDFLARE_OAUTH_OPENID_CONFIG_URL,
  CLOUDFLARE_OAUTH_REVOKE_URL,
  CLOUDFLARE_OAUTH_TOKEN_URL,
  CLOUDFLARE_OAUTH_USERINFO_URL,
} from '../../../worker/cloudflare-api';
import { createLegacyCloudflareClient } from '../client';
import type { WorkerEnv } from '../../../worker/types';
import {
  CloudflareScopeAggregationError,
  DEFAULT_MAX_AUTHORIZE_URL_LENGTH,
  aggregateCloudflareOAuthScopes,
} from './aggregator';
import {
  CLOUDFLARE_OAUTH_FEATURES,
  DEFAULT_CLOUDFLARE_PERMISSION_PROFILE_ID,
  type CloudflareOAuthFeatureId,
} from './profiles';
import { CLOUDFLARE_SCOPE_SET } from './registry';

export {
  CLOUDFLARE_OAUTH_AUTH_URL,
  CLOUDFLARE_OAUTH_OPENID_CONFIG_URL,
  CLOUDFLARE_OAUTH_REVOKE_URL,
  CLOUDFLARE_OAUTH_TOKEN_URL,
  CLOUDFLARE_OAUTH_USERINFO_URL,
};

export * from './groups';
export * from './registry';
export * from './profiles';
export * from './aggregator';
export * from './scope-response';

export interface CloudflareOAuthFlowConfig {
  clientId: string;
  clientSecret?: string;
  redirectUri: string;
  scopes: string;
}

export const ALLOWED_CLOUDFLARE_OAUTH_SCOPES = CLOUDFLARE_SCOPE_SET;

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

/**
 * Resolves Cloudflare OAuth scopes strictly via the canonical scope aggregation engine.
 * Never auto-injects unsupported OIDC/offline scopes (openid, profile, email, offline_access).
 */
export function resolveCloudflareFeatureScopes(input?: {
  featureIds?: string[];
  extraScopes?: string[];
  profileIds?: string[];
  groupIds?: string[];
  excludedScopes?: string[];
  defaultProfileId?: string;
  maxAuthorizeUrlLength?: number;
  clientId?: string;
  redirectUri?: string;
}): {
  featureIds: CloudflareOAuthFeatureId[];
  scopes: string[];
  scopeString: string;
  scopeCount: number;
  scopeBytes: number;
  estimatedAuthorizeUrlLength: number;
} {
  const hasExplicitFeatures = Boolean(input?.featureIds && input.featureIds.length > 0);
  const hasExplicitProfilesOrGroups = Boolean(
    (input?.profileIds && input.profileIds.length > 0) ||
      (input?.groupIds && input.groupIds.length > 0) ||
      (input?.extraScopes && input.extraScopes.length > 0)
  );

  const effectiveFeatureIds = hasExplicitFeatures
    ? input!.featureIds
    : hasExplicitProfilesOrGroups
      ? undefined
      : CLOUDFLARE_OAUTH_FEATURES.filter((f) => f.required || f.defaultSelected).map((f) => f.id);

  const aggregated = aggregateCloudflareOAuthScopes({
    profileIds: input?.profileIds,
    groupIds: input?.groupIds,
    featureIds: effectiveFeatureIds,
    includedScopes: input?.extraScopes,
    excludedScopes: input?.excludedScopes,
    defaultProfileId: input?.defaultProfileId || DEFAULT_CLOUDFLARE_PERMISSION_PROFILE_ID,
    maxAuthorizeUrlLength: input?.maxAuthorizeUrlLength,
    clientId: input?.clientId,
    redirectUri: input?.redirectUri,
  });

  return {
    featureIds: aggregated.featureIds,
    scopes: aggregated.scopes,
    scopeString: aggregated.scopeString,
    scopeCount: aggregated.scopeCount,
    scopeBytes: aggregated.scopeBytes,
    estimatedAuthorizeUrlLength: aggregated.estimatedAuthorizeUrlLength,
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
    const missingCanonical = feature.scopes.filter((s) => !grantedSet.has(s));
    const satisfiedByLegacy =
      Boolean(feature.legacyAcceptedScopes?.length) &&
      feature.legacyAcceptedScopes!.every((legacyScope) => grantedSet.has(legacyScope));

    if (missingCanonical.length === 0 || satisfiedByLegacy) {
      grantedFeatures.push(feature.id);
    } else {
      missingFeatures.push({
        id: feature.id,
        label: feature.label,
        description: feature.description,
        missingScopes: missingCanonical,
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
  maxUrlLength?: number;
}): string {
  const url = new URL(CLOUDFLARE_OAUTH_AUTH_URL);
  url.searchParams.set('response_type', 'code');
  url.searchParams.set('client_id', params.clientId);
  url.searchParams.set('redirect_uri', params.redirectUri);
  url.searchParams.set('scope', params.scopes);
  url.searchParams.set('state', params.state);
  url.searchParams.set('code_challenge', params.codeChallenge);
  url.searchParams.set('code_challenge_method', 'S256');
  const finalUrl = url.toString();
  const limit = params.maxUrlLength ?? DEFAULT_MAX_AUTHORIZE_URL_LENGTH;
  if (finalUrl.length > limit) {
    throw new CloudflareScopeAggregationError(
      'OAUTH_SCOPE_LIMIT_EXCEEDED',
      `Generated Cloudflare authorize URL length (${finalUrl.length} chars) exceeds limit (${limit} chars). Reduce selected scopes rather than truncating.`,
      {
        estimatedAuthorizeUrlLength: finalUrl.length,
        maxAuthorizeUrlLength: limit,
      }
    );
  }
  return finalUrl;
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

import { CLOUDFLARE_OAUTH_AUTH_URL } from '../../../worker/cloudflare-api';
import {
  CLOUDFLARE_PERMISSION_GROUPS,
  CLOUDFLARE_PERMISSION_GROUP_MAP,
  type CloudflarePermissionGroupId,
} from './groups';
import {
  CLOUDFLARE_BUILT_IN_PROFILE_MAP,
  CLOUDFLARE_OAUTH_FEATURES,
  DEFAULT_CLOUDFLARE_PERMISSION_PROFILE_ID,
  type CloudflareOAuthFeatureId,
} from './profiles';
import {
  CLOUDFLARE_ACCESS_CATEGORY_ORDER,
  CLOUDFLARE_CANONICAL_SCOPES,
  CLOUDFLARE_SCOPE_MAP,
  CLOUDFLARE_SCOPE_SET,
  classifyScopeAccessCategory,
} from './registry';

export const DEFAULT_MAX_SCOPE_BYTES = 16384;
export const DEFAULT_MAX_AUTHORIZE_URL_LENGTH = 16384;
export const MIN_AUTHORIZE_URL_LENGTH = 1024;
export const MAX_CONFIGURABLE_AUTHORIZE_URL_LENGTH = 32768;

const UNSUPPORTED_OIDC_SCOPES = new Set(['openid', 'profile', 'email', 'offline', 'offline_access']);

const GROUP_TOKEN_LOOKUP = new Map<string, string>();
for (const group of CLOUDFLARE_PERMISSION_GROUPS) {
  GROUP_TOKEN_LOOKUP.set(group.id.toLowerCase(), group.name);
  GROUP_TOKEN_LOOKUP.set(group.name.toLowerCase(), group.name);
}

export type CloudflareScopeAggregationErrorCode =
  | 'UNKNOWN_SCOPE'
  | 'GROUP_NAME_NOT_SCOPE'
  | 'UNSUPPORTED_OIDC_SCOPE'
  | 'UNKNOWN_PROFILE'
  | 'UNKNOWN_CUSTOM_PROFILE'
  | 'UNKNOWN_GROUP'
  | 'UNKNOWN_FEATURE'
  | 'UNREGISTERED_CLIENT_SCOPE'
  | 'OAUTH_SCOPE_LIMIT_EXCEEDED'
  | 'EMPTY_SCOPE_SELECTION';

export interface CloudflareGroupBreakdownEntry {
  groupId: CloudflarePermissionGroupId;
  name: string;
  totalCount: number;
  selectedCount: number;
  readCount: number;
  writeCount: number;
  adminCount: number;
  scopeBytes: number;
}

export interface CustomPermissionProfileInput {
  id: string;
  name: string;
  baseProfileIds?: string[];
  selectedGroups?: string[];
  includedScopes?: string[];
  excludedScopes?: string[];
}

export interface AggregateCloudflareScopesInput {
  profileIds?: string[];
  customProfiles?: CustomPermissionProfileInput[];
  groupIds?: string[];
  featureIds?: string[];
  includedScopes?: string[];
  excludedScopes?: string[];
  fallbackToDefaultProfile?: boolean;
  defaultProfileId?: string;
  allowEmpty?: boolean;
  registeredClientScopes?: Iterable<string>;
  maxScopeBytes?: number;
  maxAuthorizeUrlLength?: number;
  clientId?: string;
  redirectUri?: string;
}

export interface AggregateCloudflareScopesResult {
  scopes: string[];
  scopeString: string;
  scopeCount: number;
  scopeBytes: number;
  maxScopeBytes: number;
  estimatedAuthorizeUrlLength: number;
  maxAuthorizeUrlLength: number;
  profileIds: string[];
  groupIds: CloudflarePermissionGroupId[];
  featureIds: CloudflareOAuthFeatureId[];
  groupBreakdown: CloudflareGroupBreakdownEntry[];
}

export class CloudflareScopeAggregationError extends Error {
  public readonly code: CloudflareScopeAggregationErrorCode;
  public readonly details: Record<string, unknown>;

  constructor(
    code: CloudflareScopeAggregationErrorCode,
    message: string,
    details: Record<string, unknown> = {}
  ) {
    super(message);
    this.name = 'CloudflareScopeAggregationError';
    this.code = code;
    this.details = details;
  }
}

function validateScopeToken(
  rawScope: string,
  registeredSet: Set<string> | null
): string {
  const scope = rawScope.trim();
  if (!scope) {
    throw new CloudflareScopeAggregationError('UNKNOWN_SCOPE', 'Empty scope identifier is not permitted.');
  }

  if (UNSUPPORTED_OIDC_SCOPES.has(scope.toLowerCase())) {
    throw new CloudflareScopeAggregationError(
      'UNSUPPORTED_OIDC_SCOPE',
      `Scope "${scope}" is not a valid Cloudflare resource permission scope. ClareOS does not inject OIDC/offline placeholder scopes.`,
      { invalidScopes: [scope] }
    );
  }

  if (GROUP_TOKEN_LOOKUP.has(scope.toLowerCase())) {
    const groupName = GROUP_TOKEN_LOOKUP.get(scope.toLowerCase());
    throw new CloudflareScopeAggregationError(
      'GROUP_NAME_NOT_SCOPE',
      `Permission group "${groupName}" cannot be sent as a Cloudflare OAuth scope string. Select canonical scopes instead.`,
      { invalidScopes: [scope], groupName }
    );
  }

  if (!CLOUDFLARE_SCOPE_SET.has(scope)) {
    throw new CloudflareScopeAggregationError(
      'UNKNOWN_SCOPE',
      `Unknown or non-canonical Cloudflare OAuth scope "${scope}". Only the 384 exact canonical Cloudflare scopes are permitted.`,
      { invalidScopes: [scope] }
    );
  }

  if (registeredSet && !registeredSet.has(scope)) {
    throw new CloudflareScopeAggregationError(
      'UNREGISTERED_CLIENT_SCOPE',
      `Scope "${scope}" is not enabled on the registered Cloudflare OAuth client.`,
      { invalidScopes: [scope] }
    );
  }

  return scope;
}

export function estimateCloudflareAuthorizeUrlLength(params: {
  scopeString: string;
  clientId?: string;
  redirectUri?: string;
}): number {
  const search = new URLSearchParams({
    client_id: params.clientId || '00000000-0000-0000-0000-000000000000',
    redirect_uri: params.redirectUri || 'https://app.example.com/api/integrations/cloudflare/callback',
    response_type: 'code',
    scope: params.scopeString,
    state: 'x'.repeat(43),
    code_challenge: 'y'.repeat(43),
    code_challenge_method: 'S256',
  });
  return `${CLOUDFLARE_OAUTH_AUTH_URL}?${search.toString()}`.length;
}

export function aggregateCloudflareOAuthScopes(
  input: AggregateCloudflareScopesInput = {}
): AggregateCloudflareScopesResult {
  const maxScopeBytes = input.maxScopeBytes ?? DEFAULT_MAX_SCOPE_BYTES;
  const maxAuthorizeUrlLength = input.maxAuthorizeUrlLength ?? DEFAULT_MAX_AUTHORIZE_URL_LENGTH;
  const registeredSet = input.registeredClientScopes
    ? new Set(Array.from(input.registeredClientScopes, (s) => s.trim()).filter(Boolean))
    : null;

  const collected = new Set<string>();
  const resolvedProfileIds = new Set<string>();
  const resolvedGroupIds = new Set<CloudflarePermissionGroupId>();
  const resolvedFeatureIds = new Set<CloudflareOAuthFeatureId>();
  const deferredExclusions = new Set<string>();

  const hasExplicitSelection = Boolean(
    (input.profileIds && input.profileIds.length > 0) ||
      (input.customProfiles && input.customProfiles.length > 0) ||
      (input.groupIds && input.groupIds.length > 0) ||
      (input.featureIds && input.featureIds.length > 0) ||
      (input.includedScopes && input.includedScopes.length > 0)
  );

  const applyBuiltInProfile = (profileId: string) => {
    const profile = CLOUDFLARE_BUILT_IN_PROFILE_MAP.get(profileId as never);
    if (!profile) {
      throw new CloudflareScopeAggregationError(
        'UNKNOWN_PROFILE',
        `Unknown Cloudflare permission profile "${profileId}".`,
        { profileId }
      );
    }
    resolvedProfileIds.add(profile.id);
    for (const scope of profile.scopes) {
      collected.add(validateScopeToken(scope, registeredSet));
    }
  };

  const applyGroup = (groupId: string) => {
    const group = CLOUDFLARE_PERMISSION_GROUP_MAP.get(groupId as CloudflarePermissionGroupId);
    if (!group) {
      throw new CloudflareScopeAggregationError(
        'UNKNOWN_GROUP',
        `Unknown Cloudflare permission group "${groupId}".`,
        { groupId }
      );
    }
    resolvedGroupIds.add(group.id);
    for (const entry of CLOUDFLARE_CANONICAL_SCOPES) {
      if (entry.groupId === group.id) {
        collected.add(validateScopeToken(entry.scope, registeredSet));
      }
    }
  };

  if (input.profileIds) {
    for (const profileId of input.profileIds) {
      applyBuiltInProfile(profileId);
    }
  }

  if (input.customProfiles) {
    for (const custom of input.customProfiles) {
      resolvedProfileIds.add(custom.id);
      for (const baseId of custom.baseProfileIds ?? []) {
        applyBuiltInProfile(baseId);
      }
      for (const groupId of custom.selectedGroups ?? []) {
        applyGroup(groupId);
      }
      for (const scope of custom.includedScopes ?? []) {
        collected.add(validateScopeToken(scope, registeredSet));
      }
      for (const scope of custom.excludedScopes ?? []) {
        deferredExclusions.add(validateScopeToken(scope, null));
      }
    }
  }

  if (input.groupIds) {
    for (const groupId of input.groupIds) {
      applyGroup(groupId);
    }
  }

  if (input.featureIds && input.featureIds.length > 0) {
    const seenFeatures = new Set<string>();
    for (const rawFeatureId of input.featureIds) {
      const normalizedFeatureId = rawFeatureId.trim();
      if (!normalizedFeatureId) {
        throw new CloudflareScopeAggregationError(
          'UNKNOWN_FEATURE',
          'Empty or blank Cloudflare OAuth feature identifier is not permitted.',
          { featureId: rawFeatureId }
        );
      }
      if (seenFeatures.has(normalizedFeatureId)) {
        continue;
      }
      seenFeatures.add(normalizedFeatureId);
      const feature = CLOUDFLARE_OAUTH_FEATURES.find((f) => f.id === normalizedFeatureId);
      if (!feature) {
        throw new CloudflareScopeAggregationError(
          'UNKNOWN_FEATURE',
          `Unknown Cloudflare OAuth feature "${rawFeatureId}".`,
          { featureId: rawFeatureId }
        );
      }
      resolvedFeatureIds.add(feature.id);
      for (const scope of feature.scopes) {
        collected.add(validateScopeToken(scope, registeredSet));
      }
    }
  }

  if (input.includedScopes) {
    for (const scope of input.includedScopes) {
      collected.add(validateScopeToken(scope, registeredSet));
    }
  }

  if (!hasExplicitSelection && input.fallbackToDefaultProfile !== false) {
    const defaultProfile =
      input.defaultProfileId && CLOUDFLARE_BUILT_IN_PROFILE_MAP.has(input.defaultProfileId as never)
        ? input.defaultProfileId
        : DEFAULT_CLOUDFLARE_PERMISSION_PROFILE_ID;
    applyBuiltInProfile(defaultProfile);
  }

  for (const scope of input.excludedScopes ?? []) {
    deferredExclusions.add(validateScopeToken(scope, null));
  }

  for (const excluded of deferredExclusions) {
    collected.delete(excluded);
  }

  const scopes = Array.from(collected).sort((a, b) => {
    const defA = CLOUDFLARE_SCOPE_MAP.get(a);
    const defB = CLOUDFLARE_SCOPE_MAP.get(b);
    const catA = defA ? CLOUDFLARE_ACCESS_CATEGORY_ORDER[defA.accessCategory] : 1;
    const catB = defB ? CLOUDFLARE_ACCESS_CATEGORY_ORDER[defB.accessCategory] : 1;
    if (catA !== catB) return catA - catB;
    return a.localeCompare(b);
  });
  if (scopes.length === 0 && !input.allowEmpty) {
    throw new CloudflareScopeAggregationError(
      'EMPTY_SCOPE_SELECTION',
      'At least one valid Cloudflare OAuth permission scope must be selected.'
    );
  }

  const scopeString = scopes.join(' ');
  const scopeBytes = new TextEncoder().encode(scopeString).length;
  const estimatedAuthorizeUrlLength = estimateCloudflareAuthorizeUrlLength({
    scopeString,
    clientId: input.clientId,
    redirectUri: input.redirectUri,
  });

  const groupCounts = new Map<
    CloudflarePermissionGroupId,
    { total: number; selected: number; read: number; write: number; admin: number; scopes: string[] }
  >();
  for (const group of CLOUDFLARE_PERMISSION_GROUPS) {
    groupCounts.set(group.id, { total: 0, selected: 0, read: 0, write: 0, admin: 0, scopes: [] });
  }
  for (const entry of CLOUDFLARE_CANONICAL_SCOPES) {
    const bucket = groupCounts.get(entry.groupId)!;
    bucket.total += 1;
    if (collected.has(entry.scope)) {
      bucket.selected += 1;
      bucket.scopes.push(entry.scope);
      const category = classifyScopeAccessCategory(entry.accessType);
      if (category === 'read') bucket.read += 1;
      else if (category === 'admin') bucket.admin += 1;
      else bucket.write += 1;
    }
  }

  const groupBreakdown: CloudflareGroupBreakdownEntry[] = CLOUDFLARE_PERMISSION_GROUPS.map((group) => {
    const bucket = groupCounts.get(group.id)!;
    return {
      groupId: group.id,
      name: group.name,
      totalCount: bucket.total,
      selectedCount: bucket.selected,
      readCount: bucket.read,
      writeCount: bucket.write,
      adminCount: bucket.admin,
      scopeBytes: new TextEncoder().encode(bucket.scopes.join(' ')).length,
    };
  });

  if (scopeBytes > maxScopeBytes || estimatedAuthorizeUrlLength > maxAuthorizeUrlLength) {
    const suggestedSplitByGroup = groupBreakdown
      .filter((entry) => entry.selectedCount > 0)
      .map((entry) => ({
        groupId: entry.groupId,
        groupName: entry.name,
        scopeCount: entry.selectedCount,
        scopeBytes: entry.scopeBytes,
      }));
    throw new CloudflareScopeAggregationError(
      'OAUTH_SCOPE_LIMIT_EXCEEDED',
      `Selected OAuth scopes require ${scopeBytes} bytes (estimated authorize URL ${estimatedAuthorizeUrlLength} chars), exceeding configured limit (${maxScopeBytes} scope bytes / ${maxAuthorizeUrlLength} URL chars). Split authorization into smaller group or profile selections rather than truncating scopes.`,
      {
        scopeCount: scopes.length,
        scopeBytes,
        maxScopeBytes,
        estimatedAuthorizeUrlLength,
        maxAuthorizeUrlLength,
        suggestedSplitByGroup,
      }
    );
  }

  const effectiveFeatureIds = CLOUDFLARE_OAUTH_FEATURES.filter((f) =>
    f.scopes.every((scope) => collected.has(scope))
  ).map((f) => f.id);
  void resolvedFeatureIds;

  return {
    scopes,
    scopeString,
    scopeCount: scopes.length,
    scopeBytes,
    maxScopeBytes,
    estimatedAuthorizeUrlLength,
    maxAuthorizeUrlLength,
    profileIds: Array.from(resolvedProfileIds),
    groupIds: Array.from(resolvedGroupIds),
    featureIds: effectiveFeatureIds,
    groupBreakdown,
  };
}

export function partitionExistingCloudflareScopes(existingScopes: readonly string[]): {
  validCanonicalScopes: string[];
  droppedNonCanonicalScopes: string[];
} {
  const validCanonicalScopes: string[] = [];
  const droppedNonCanonicalScopes: string[] = [];
  const seen = new Set<string>();

  for (const raw of existingScopes) {
    const scope = typeof raw === 'string' ? raw.trim() : '';
    if (!scope || seen.has(scope)) continue;
    seen.add(scope);
    if (CLOUDFLARE_SCOPE_SET.has(scope)) {
      validCanonicalScopes.push(scope);
    } else {
      droppedNonCanonicalScopes.push(scope);
    }
  }

  return { validCanonicalScopes, droppedNonCanonicalScopes };
}

export function getScopeDefinitionsForSelection(scopes: readonly string[]) {
  return scopes
    .map((scope) => CLOUDFLARE_SCOPE_MAP.get(scope))
    .filter((entry): entry is NonNullable<typeof entry> => Boolean(entry));
}

import { partitionExistingCloudflareScopes } from './aggregator';
import { CLOUDFLARE_SCOPE_SET } from './registry';

export type CloudflareScopeGrantStatus =
  | 'provider_confirmed_full'
  | 'provider_confirmed_partial'
  | 'omitted_identical_inferred'
  | 'explicit_empty_unconfirmed'
  | 'invalid_provider_scope'
  | 'unknown_unconfirmed';

export type CloudflareScopeResponseProvenance =
  | 'provider_explicit'
  | 'omitted_inferred'
  | 'explicit_empty'
  | 'provider_invalid'
  | 'unknown';

export interface CloudflareTokenScopeResponseResolution {
  scopeGrantStatus: CloudflareScopeGrantStatus;
  provenance: CloudflareScopeResponseProvenance;
  scopeConfirmedByProvider: boolean;
  failClosed: boolean;
  needsUserAttention: boolean;
  requestedScopes: string[];
  rawProviderScopes: string[];
  effectiveGrantedScopes: string[];
  missingRequestedScopes: string[];
  extraGrantedScopes: string[];
  rejectedProviderScopes: string[];
  lostPreviouslyGrantedScopes: string[];
  grantedScopeString: string;
}

export interface CloudflareScopeDiscrepancySummary {
  scopeGrantStatus: CloudflareScopeGrantStatus;
  provenance: CloudflareScopeResponseProvenance;
  scopeConfirmedByProvider: boolean;
  needsUserAttention: boolean;
  requestedScopes: string[];
  grantedScopes: string[];
  missingRequestedScopes: string[];
  lostPreviouslyGrantedScopes: string[];
  extraGrantedScopes: string[];
  rejectedProviderScopes: string[];
}

function dedupeTrimmedTokens(tokens: readonly unknown[]): string[] {
  const seen = new Set<string>();
  const result: string[] = [];
  for (const item of tokens) {
    if (typeof item !== 'string') continue;
    const trimmed = item.trim();
    if (!trimmed || seen.has(trimmed)) continue;
    seen.add(trimmed);
    result.push(trimmed);
  }
  return result;
}

function parseRawProviderScopeTokens(raw: string): string[] {
  return dedupeTrimmedTokens(raw.split(/[\s,]+/));
}

export function resolveCloudflareTokenScopeResponse(params: {
  providerScope: unknown;
  requestedScopes: readonly string[];
  previousGrantedScopes?: readonly string[];
  omittedFallbackScopes?: readonly string[];
}): CloudflareTokenScopeResponseResolution {
  const requestedPartition = partitionExistingCloudflareScopes(dedupeTrimmedTokens(params.requestedScopes));
  const requestedCanonicalScopes =
    requestedPartition.validCanonicalScopes.length > 0
      ? requestedPartition.validCanonicalScopes
      : dedupeTrimmedTokens(params.requestedScopes);
  const requestedSet = new Set(requestedCanonicalScopes);

  const previousPartition = partitionExistingCloudflareScopes(params.previousGrantedScopes ?? []);
  const previousCanonicalScopes = previousPartition.validCanonicalScopes;

  // 1. Omitted or null `scope` (RFC 6749 §5.1): inferred, NOT provider-confirmed.
  if (params.providerScope === undefined || params.providerScope === null) {
    const omittedCandidatePartition = partitionExistingCloudflareScopes(
      params.omittedFallbackScopes !== undefined
        ? dedupeTrimmedTokens(params.omittedFallbackScopes)
        : requestedCanonicalScopes
    );
    const effectiveGrantedScopes = omittedCandidatePartition.validCanonicalScopes;

    if (effectiveGrantedScopes.length === 0) {
      return {
        scopeGrantStatus: 'invalid_provider_scope',
        provenance: 'provider_invalid',
        scopeConfirmedByProvider: false,
        failClosed: true,
        needsUserAttention: true,
        requestedScopes: requestedCanonicalScopes,
        rawProviderScopes: [],
        effectiveGrantedScopes: [],
        missingRequestedScopes: requestedCanonicalScopes,
        extraGrantedScopes: [],
        rejectedProviderScopes: [],
        lostPreviouslyGrantedScopes: previousCanonicalScopes,
        grantedScopeString: '',
      };
    }

    const effectiveSet = new Set(effectiveGrantedScopes);
    const missingRequestedScopes = requestedCanonicalScopes.filter((s) => !effectiveSet.has(s));
    const extraGrantedScopes = effectiveGrantedScopes.filter((s) => !requestedSet.has(s));
    const lostPreviouslyGrantedScopes = previousCanonicalScopes.filter((s) => !effectiveSet.has(s));

    return {
      scopeGrantStatus: 'omitted_identical_inferred',
      provenance: 'omitted_inferred',
      scopeConfirmedByProvider: false,
      failClosed: false,
      needsUserAttention: true,
      requestedScopes: requestedCanonicalScopes,
      rawProviderScopes: [],
      effectiveGrantedScopes,
      missingRequestedScopes,
      extraGrantedScopes,
      rejectedProviderScopes: [],
      lostPreviouslyGrantedScopes,
      grantedScopeString: effectiveGrantedScopes.join(' '),
    };
  }

  // 2. Non-string `scope` field is invalid -> fail closed.
  if (typeof params.providerScope !== 'string') {
    return {
      scopeGrantStatus: 'invalid_provider_scope',
      provenance: 'provider_invalid',
      scopeConfirmedByProvider: false,
      failClosed: true,
      needsUserAttention: true,
      requestedScopes: requestedCanonicalScopes,
      rawProviderScopes: [],
      effectiveGrantedScopes: [],
      missingRequestedScopes: requestedCanonicalScopes,
      extraGrantedScopes: [],
      rejectedProviderScopes: [],
      lostPreviouslyGrantedScopes: previousCanonicalScopes,
      grantedScopeString: '',
    };
  }

  // 3. Explicit empty or whitespace-only `scope` ("", "   ") -> NEVER treat as omitted; fail closed.
  if (params.providerScope.trim().length === 0) {
    return {
      scopeGrantStatus: 'explicit_empty_unconfirmed',
      provenance: 'explicit_empty',
      scopeConfirmedByProvider: false,
      failClosed: true,
      needsUserAttention: true,
      requestedScopes: requestedCanonicalScopes,
      rawProviderScopes: [],
      effectiveGrantedScopes: [],
      missingRequestedScopes: requestedCanonicalScopes,
      extraGrantedScopes: [],
      rejectedProviderScopes: [],
      lostPreviouslyGrantedScopes: previousCanonicalScopes,
      grantedScopeString: '',
    };
  }

  // 4. Explicit non-empty string -> validate strictly against canonical 384 Cloudflare scopes.
  const rawProviderScopes = parseRawProviderScopeTokens(params.providerScope);
  const effectiveGrantedScopes: string[] = [];
  const rejectedProviderScopes: string[] = [];

  for (const token of rawProviderScopes) {
    if (CLOUDFLARE_SCOPE_SET.has(token)) {
      effectiveGrantedScopes.push(token);
    } else {
      rejectedProviderScopes.push(token);
    }
  }

  // 5. If zero valid canonical scopes remain, fail closed as invalid_provider_scope.
  if (effectiveGrantedScopes.length === 0) {
    return {
      scopeGrantStatus: 'invalid_provider_scope',
      provenance: 'provider_invalid',
      scopeConfirmedByProvider: false,
      failClosed: true,
      needsUserAttention: true,
      requestedScopes: requestedCanonicalScopes,
      rawProviderScopes,
      effectiveGrantedScopes: [],
      missingRequestedScopes: requestedCanonicalScopes,
      extraGrantedScopes: [],
      rejectedProviderScopes,
      lostPreviouslyGrantedScopes: previousCanonicalScopes,
      grantedScopeString: '',
    };
  }

  const effectiveSet = new Set(effectiveGrantedScopes);
  const missingRequestedScopes = requestedCanonicalScopes.filter((s) => !effectiveSet.has(s));
  const extraGrantedScopes = effectiveGrantedScopes.filter((s) => !requestedSet.has(s));
  const lostPreviouslyGrantedScopes = previousCanonicalScopes.filter((s) => !effectiveSet.has(s));

  const isPartial = missingRequestedScopes.length > 0 || lostPreviouslyGrantedScopes.length > 0;
  const scopeGrantStatus: CloudflareScopeGrantStatus = isPartial
    ? 'provider_confirmed_partial'
    : 'provider_confirmed_full';

  return {
    scopeGrantStatus,
    provenance: 'provider_explicit',
    scopeConfirmedByProvider: true,
    failClosed: false,
    needsUserAttention:
      isPartial || extraGrantedScopes.length > 0 || rejectedProviderScopes.length > 0,
    requestedScopes: requestedCanonicalScopes,
    rawProviderScopes,
    effectiveGrantedScopes,
    missingRequestedScopes,
    extraGrantedScopes,
    rejectedProviderScopes,
    lostPreviouslyGrantedScopes,
    grantedScopeString: effectiveGrantedScopes.join(' '),
  };
}

export function buildScopeDiscrepancySummary(
  resolution: CloudflareTokenScopeResponseResolution
): CloudflareScopeDiscrepancySummary {
  return {
    scopeGrantStatus: resolution.scopeGrantStatus,
    provenance: resolution.provenance,
    scopeConfirmedByProvider: resolution.scopeConfirmedByProvider,
    needsUserAttention: resolution.needsUserAttention,
    requestedScopes: resolution.requestedScopes,
    grantedScopes: resolution.effectiveGrantedScopes,
    missingRequestedScopes: resolution.missingRequestedScopes,
    lostPreviouslyGrantedScopes: resolution.lostPreviouslyGrantedScopes,
    extraGrantedScopes: resolution.extraGrantedScopes,
    rejectedProviderScopes: resolution.rejectedProviderScopes,
  };
}

export function formatCloudflareScopeStatusMessage(
  resolution: CloudflareTokenScopeResponseResolution,
  accountCount: number,
  options?: { isRefresh?: boolean }
): string {
  const acctLabel = `${accountCount} Cloudflare account(s)`;
  if (resolution.scopeGrantStatus === 'explicit_empty_unconfirmed') {
    return 'Cloudflare returned an explicit empty scope field; no permissions were confirmed and authorization could not be activated.';
  }
  if (resolution.scopeGrantStatus === 'invalid_provider_scope') {
    return 'Cloudflare returned no valid canonical permission scopes; authorization could not be activated.';
  }

  const parts: string[] = [];
  if (resolution.scopeGrantStatus === 'omitted_identical_inferred') {
    parts.push(
      options?.isRefresh
        ? 'OAuth access token refreshed (Cloudflare omitted scope; existing permissions retained as inferred, not explicitly re-confirmed).'
        : `Connected ${acctLabel} via OAuth 2.0 PKCE (Cloudflare omitted scope; permissions inferred from requested grant and unconfirmed by provider).`
    );
  } else if (options?.isRefresh) {
    parts.push('OAuth access token refreshed');
  } else {
    parts.push(`Connected ${acctLabel} via OAuth 2.0 PKCE`);
  }

  if (resolution.lostPreviouslyGrantedScopes.length > 0) {
    parts.push(
      `Cloudflare did not return ${resolution.lostPreviouslyGrantedScopes.length} previously granted scope(s).`
    );
  } else if (resolution.missingRequestedScopes.length > 0) {
    parts.push(
      `${resolution.missingRequestedScopes.length} requested scope(s) were not granted by Cloudflare.`
    );
  }

  if (resolution.extraGrantedScopes.length > 0) {
    parts.push(
      `${resolution.extraGrantedScopes.length} unrequested canonical scope(s) returned by Cloudflare.`
    );
  }

  if (resolution.rejectedProviderScopes.length > 0) {
    parts.push(
      `${resolution.rejectedProviderScopes.length} unrecognized/non-canonical scope(s) ignored.`
    );
  }

  return parts.join(' ');
}

const INACTIVE_CONNECTION_STATUSES = new Set(['disconnected', 'revoked', 'error', 'expired']);

function normalizeStoredScopeGrantStatus(
  stored: string | null | undefined,
  computedMissingLength: number
): {
  status: CloudflareScopeGrantStatus;
  provenance: CloudflareScopeResponseProvenance;
  isAuthoritative: boolean;
} {
  if (stored === 'provider_confirmed_full') {
    if (computedMissingLength > 0) {
      return {
        status: 'provider_confirmed_partial',
        provenance: 'provider_explicit',
        isAuthoritative: true,
      };
    }
    return {
      status: 'provider_confirmed_full',
      provenance: 'provider_explicit',
      isAuthoritative: true,
    };
  }
  if (stored === 'provider_confirmed_partial' || stored === 'partial') {
    return {
      status: 'provider_confirmed_partial',
      provenance: 'provider_explicit',
      isAuthoritative: true,
    };
  }
  if (stored === 'omitted_identical_inferred' || stored === 'unknown_omitted') {
    return {
      status: 'omitted_identical_inferred',
      provenance: 'omitted_inferred',
      isAuthoritative: true,
    };
  }
  if (stored === 'explicit_empty_unconfirmed') {
    return {
      status: 'explicit_empty_unconfirmed',
      provenance: 'explicit_empty',
      isAuthoritative: true,
    };
  }
  if (stored === 'invalid_provider_scope') {
    return {
      status: 'invalid_provider_scope',
      provenance: 'provider_invalid',
      isAuthoritative: true,
    };
  }
  return {
    status: 'unknown_unconfirmed',
    provenance: 'unknown',
    isAuthoritative: false,
  };
}

export function deriveScopeGrantMetadata(input: {
  storedScopeGrantStatus?: string | null;
  status?: string | null;
  requestedScopes: readonly string[];
  grantedScopes: readonly string[];
  missingScopes?: readonly string[];
  hasAuthoritativeMetadata?: boolean;
  metadataInconsistent?: boolean;
  extraGrantedScopes?: readonly string[];
  rejectedProviderScopes?: readonly string[];
}): {
  scopeGrantStatus: CloudflareScopeGrantStatus;
  scopeResponseProvenance: CloudflareScopeResponseProvenance;
  scopeConfirmedByProvider: boolean;
  needsUserAttention: boolean;
  missingRequestedScopes: string[];
  historicalScopeGrantStatus: CloudflareScopeGrantStatus;
} {
  const grantedSet = new Set(input.grantedScopes);
  const computedMissing =
    input.missingScopes && input.missingScopes.length > 0
      ? [...input.missingScopes]
      : input.requestedScopes.filter((s) => !grantedSet.has(s));

  const normalized = normalizeStoredScopeGrantStatus(
    input.storedScopeGrantStatus,
    computedMissing.length
  );
  const historicalScopeGrantStatus = normalized.status;
  const isInactive = Boolean(input.status && INACTIVE_CONNECTION_STATUSES.has(input.status));
  const isFailClosedGrantStatus =
    normalized.status === 'explicit_empty_unconfirmed' ||
    normalized.status === 'invalid_provider_scope';

  if (input.hasAuthoritativeMetadata === false || input.metadataInconsistent === true || !normalized.isAuthoritative) {
    const fallbackStatus: CloudflareScopeGrantStatus = isFailClosedGrantStatus
      ? normalized.status
      : 'unknown_unconfirmed';
    const fallbackProvenance: CloudflareScopeResponseProvenance = isFailClosedGrantStatus
      ? normalized.provenance
      : 'unknown';
    return {
      scopeGrantStatus: fallbackStatus,
      scopeResponseProvenance: fallbackProvenance,
      scopeConfirmedByProvider: false,
      needsUserAttention: true,
      missingRequestedScopes: computedMissing,
      historicalScopeGrantStatus,
    };
  }

  if (isInactive) {
    return {
      scopeGrantStatus: isFailClosedGrantStatus ? normalized.status : 'unknown_unconfirmed',
      scopeResponseProvenance: isFailClosedGrantStatus ? normalized.provenance : 'unknown',
      scopeConfirmedByProvider: false,
      needsUserAttention: true,
      missingRequestedScopes: computedMissing,
      historicalScopeGrantStatus,
    };
  }

  const scopeConfirmedByProvider = normalized.provenance === 'provider_explicit';
  const hasExtrasOrRejected =
    (input.extraGrantedScopes?.length ?? 0) > 0 ||
    (input.rejectedProviderScopes?.length ?? 0) > 0;

  return {
    scopeGrantStatus: normalized.status,
    scopeResponseProvenance: normalized.provenance,
    scopeConfirmedByProvider,
    needsUserAttention:
      normalized.status !== 'provider_confirmed_full' ||
      computedMissing.length > 0 ||
      hasExtrasOrRejected,
    missingRequestedScopes: computedMissing,
    historicalScopeGrantStatus,
  };
}

import {
  CLOUDFLARE_BUILT_IN_PROFILES,
  CLOUDFLARE_CANONICAL_SCOPES,
  CLOUDFLARE_PERMISSION_GROUPS,
  CloudflareScopeAggregationError,
  DEFAULT_CLOUDFLARE_PERMISSION_PROFILE_ID,
  DEFAULT_MAX_AUTHORIZE_URL_LENGTH,
  aggregateCloudflareOAuthScopes,
  isBuiltInPermissionProfileId,
  partitionExistingCloudflareScopes,
  type AggregateCloudflareScopesResult,
  type CloudflarePermissionGroupId,
  type CloudflarePermissionProfileId,
  type CustomPermissionProfileInput,
} from '../../integrations/cloudflare/oauth';
import { generateUuid } from '../crypto';
import type { D1DatabaseLike, WorkerEnv } from '../types';

/**
 * Legacy `/api/accounts/oauth/*` onboarding calls `upsertOAuthCloudflareAccount`, which probes
 * Workers Scripts endpoints directly after OAuth callback. When no explicit D1 permission
 * configuration exists (`isDefault === true`), the legacy `/api/accounts/oauth/*` endpoints append
 * these 3 Workers Scripts scopes to `basic_account_management` (8 + 3 = 11 scopes).
 * Integration flows (`/api/integrations/cloudflare/*`) resolve strictly to the default profile (8 scopes).
 * Once an explicit D1 permission configuration is saved, both endpoint families use the saved D1 config.
 */
export const ACCOUNTS_CONNECT_DEFAULT_EXTRA_SCOPES = [
  'workers-scripts.metadata_read',
  'workers-scripts.content_read',
  'workers-scripts.edit',
] as const;

export type CloudflareScopeResolutionMode =
  | 'default_configuration'
  | 'saved_configuration'
  | 'additional_scopes'
  | 'explicit_override';

export interface CloudflareScopeSelectionInput {
  profileIds?: string[];
  customProfileIds?: string[];
  groupIds?: string[];
  featureIds?: string[];
  includedScopes?: string[];
  excludedScopes?: string[];
  maxAuthorizeUrlLength?: number;
}

export interface CloudflarePermissionProfileRow {
  id: string;
  organization_id: string;
  created_by: string | null;
  name: string;
  slug: string;
  description: string;
  base_profile_ids_json: string;
  selected_groups_json: string;
  included_scopes_json: string;
  excluded_scopes_json: string;
  created_at: string;
  updated_at: string;
}

export interface CloudflarePermissionConfigRow {
  id: string;
  organization_id: string;
  user_id: string;
  active_profile_ids_json: string;
  custom_profile_ids_json: string;
  selected_groups_json: string;
  included_scopes_json: string;
  excluded_scopes_json: string;
  max_authorize_url_length: number;
  resolved_scopes_count: number;
  resolved_scope_bytes: number;
  updated_by: string | null;
  created_at: string;
  updated_at: string;
}

export interface CustomPermissionProfileDto {
  id: string;
  organizationId: string;
  createdBy: string | null;
  name: string;
  slug: string;
  description: string;
  baseProfileIds: string[];
  selectedGroups: string[];
  includedScopes: string[];
  excludedScopes: string[];
  resolvedScopeCount: number;
  resolvedScopeBytes: number;
  resolvedScopes: string[];
  createdAt: string;
  updatedAt: string;
}

export interface ActivePermissionConfigDto {
  id: string | null;
  organizationId: string;
  userId: string;
  isDefault: boolean;
  defaultProfileId: CloudflarePermissionProfileId;
  activeProfileIds: string[];
  customProfileIds: string[];
  selectedGroups: string[];
  includedScopes: string[];
  excludedScopes: string[];
  maxAuthorizeUrlLength: number;
  updatedAt: string | null;
}

function parseJsonStringArray(raw: string | null | undefined): string[] {
  if (!raw) return [];
  try {
    const parsed = JSON.parse(raw);
    return Array.isArray(parsed)
      ? parsed.filter((v): v is string => typeof v === 'string' && v.trim().length > 0)
      : [];
  } catch {
    return [];
  }
}

export function slugifyProfileName(name: string): string {
  const base = name
    .trim()
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, '-')
    .replace(/^-+|-+$/g, '')
    .slice(0, 64);
  return base || `profile-${Date.now().toString(36)}`;
}

export function getConfiguredDefaultProfileId(
  env: Pick<WorkerEnv, 'CLOUDFLARE_OAUTH_DEFAULT_PROFILE'>
): CloudflarePermissionProfileId {
  const raw = (
    env.CLOUDFLARE_OAUTH_DEFAULT_PROFILE ||
    process.env.CLOUDFLARE_OAUTH_DEFAULT_PROFILE ||
    ''
  ).trim();
  if (raw && isBuiltInPermissionProfileId(raw)) {
    return raw;
  }
  return DEFAULT_CLOUDFLARE_PERMISSION_PROFILE_ID;
}

function hydrateCustomProfileDto(row: CloudflarePermissionProfileRow): CustomPermissionProfileDto {
  const baseProfileIds = parseJsonStringArray(row.base_profile_ids_json);
  const selectedGroups = parseJsonStringArray(row.selected_groups_json);
  const includedScopes = parseJsonStringArray(row.included_scopes_json);
  const excludedScopes = parseJsonStringArray(row.excluded_scopes_json);

  let resolvedScopes: string[] = [];
  let resolvedScopeCount = 0;
  let resolvedScopeBytes = 0;
  try {
    const resolved = aggregateCloudflareOAuthScopes({
      profileIds: baseProfileIds,
      groupIds: selectedGroups,
      includedScopes,
      excludedScopes,
      fallbackToDefaultProfile: false,
      allowEmpty: true,
    });
    resolvedScopes = resolved.scopes;
    resolvedScopeCount = resolved.scopeCount;
    resolvedScopeBytes = resolved.scopeBytes;
  } catch {
    resolvedScopes = [];
  }

  return {
    id: row.id,
    organizationId: row.organization_id,
    createdBy: row.created_by,
    name: row.name,
    slug: row.slug,
    description: row.description,
    baseProfileIds,
    selectedGroups,
    includedScopes,
    excludedScopes,
    resolvedScopeCount,
    resolvedScopeBytes,
    resolvedScopes,
    createdAt: row.created_at,
    updatedAt: row.updated_at,
  };
}

export async function listCustomPermissionProfiles(
  db: D1DatabaseLike,
  organizationId: string
): Promise<CustomPermissionProfileDto[]> {
  const rows = await db
    .prepare(
      `SELECT * FROM cloudflare_oauth_permission_profiles
       WHERE organization_id = ?
       ORDER BY updated_at DESC, name ASC`
    )
    .bind(organizationId)
    .all<CloudflarePermissionProfileRow>();

  return rows.results.map(hydrateCustomProfileDto);
}

export async function getActivePermissionConfig(
  db: D1DatabaseLike,
  organizationId: string,
  userId: string,
  env: Pick<WorkerEnv, 'CLOUDFLARE_OAUTH_DEFAULT_PROFILE'>
): Promise<ActivePermissionConfigDto> {
  const defaultProfileId = getConfiguredDefaultProfileId(env);
  const row = await db
    .prepare(
      `SELECT * FROM cloudflare_oauth_permission_configs
       WHERE organization_id = ? AND user_id = ?`
    )
    .bind(organizationId, userId)
    .first<CloudflarePermissionConfigRow>();

  if (!row) {
    return {
      id: null,
      organizationId,
      userId,
      isDefault: true,
      defaultProfileId,
      activeProfileIds: [defaultProfileId],
      customProfileIds: [],
      selectedGroups: [],
      includedScopes: [],
      excludedScopes: [],
      maxAuthorizeUrlLength: DEFAULT_MAX_AUTHORIZE_URL_LENGTH,
      updatedAt: null,
    };
  }

  return {
    id: row.id,
    organizationId: row.organization_id,
    userId: row.user_id,
    isDefault: false,
    defaultProfileId,
    activeProfileIds: parseJsonStringArray(row.active_profile_ids_json),
    customProfileIds: parseJsonStringArray(row.custom_profile_ids_json),
    selectedGroups: parseJsonStringArray(row.selected_groups_json),
    includedScopes: parseJsonStringArray(row.included_scopes_json),
    excludedScopes: parseJsonStringArray(row.excluded_scopes_json),
    maxAuthorizeUrlLength: row.max_authorize_url_length || DEFAULT_MAX_AUTHORIZE_URL_LENGTH,
    updatedAt: row.updated_at,
  };
}

export function buildSelectedCustomProfileInputs(
  customProfiles: CustomPermissionProfileDto[],
  selectedCustomProfileIds: readonly string[]
): CustomPermissionProfileInput[] {
  if (selectedCustomProfileIds.length === 0) return [];
  const byId = new Map(customProfiles.map((p) => [p.id, p]));
  const matched: CustomPermissionProfileInput[] = [];
  for (const id of selectedCustomProfileIds) {
    const found = byId.get(id);
    if (!found) {
      throw new CloudflareScopeAggregationError(
        'UNKNOWN_CUSTOM_PROFILE',
        `Custom permission profile "${id}" not found in this organization.`,
        { customProfileId: id }
      );
    }
    matched.push({
      id: found.id,
      name: found.name,
      baseProfileIds: found.baseProfileIds,
      selectedGroups: found.selectedGroups,
      includedScopes: found.includedScopes,
      excludedScopes: found.excludedScopes,
    });
  }
  return matched;
}

export async function saveActivePermissionConfig(params: {
  db: D1DatabaseLike;
  organizationId: string;
  userId: string;
  env: Pick<WorkerEnv, 'CLOUDFLARE_OAUTH_DEFAULT_PROFILE' | 'CLOUDFLARE_OAUTH_CLIENT_ID'>;
  activeProfileIds: string[];
  customProfileIds: string[];
  selectedGroups: string[];
  includedScopes: string[];
  excludedScopes: string[];
  maxAuthorizeUrlLength?: number;
}): Promise<{
  config: ActivePermissionConfigDto;
  resolved: AggregateCloudflareScopesResult;
}> {
  const customProfiles = await listCustomPermissionProfiles(params.db, params.organizationId);
  const selectedCustomInputs = buildSelectedCustomProfileInputs(
    customProfiles,
    params.customProfileIds
  );

  const maxAuthorizeUrlLength = params.maxAuthorizeUrlLength ?? DEFAULT_MAX_AUTHORIZE_URL_LENGTH;
  const resolved = aggregateCloudflareOAuthScopes({
    profileIds: params.activeProfileIds,
    customProfiles: selectedCustomInputs,
    groupIds: params.selectedGroups,
    includedScopes: params.includedScopes,
    excludedScopes: params.excludedScopes,
    fallbackToDefaultProfile: false,
    allowEmpty: false,
    maxAuthorizeUrlLength,
    clientId: params.env.CLOUDFLARE_OAUTH_CLIENT_ID,
  });

  const nowIso = new Date().toISOString();
  const id = generateUuid();

  await params.db
    .prepare(
      `INSERT INTO cloudflare_oauth_permission_configs (
        id, organization_id, user_id,
        active_profile_ids_json, custom_profile_ids_json, selected_groups_json,
        included_scopes_json, excluded_scopes_json,
        max_authorize_url_length, resolved_scopes_count, resolved_scope_bytes,
        updated_by, created_at, updated_at
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
      ON CONFLICT(organization_id, user_id) DO UPDATE SET
        active_profile_ids_json = excluded.active_profile_ids_json,
        custom_profile_ids_json = excluded.custom_profile_ids_json,
        selected_groups_json = excluded.selected_groups_json,
        included_scopes_json = excluded.included_scopes_json,
        excluded_scopes_json = excluded.excluded_scopes_json,
        max_authorize_url_length = excluded.max_authorize_url_length,
        resolved_scopes_count = excluded.resolved_scopes_count,
        resolved_scope_bytes = excluded.resolved_scope_bytes,
        updated_by = excluded.updated_by,
        updated_at = excluded.updated_at`
    )
    .bind(
      id,
      params.organizationId,
      params.userId,
      JSON.stringify(params.activeProfileIds),
      JSON.stringify(params.customProfileIds),
      JSON.stringify(params.selectedGroups),
      JSON.stringify(params.includedScopes),
      JSON.stringify(params.excludedScopes),
      maxAuthorizeUrlLength,
      resolved.scopeCount,
      resolved.scopeBytes,
      params.userId,
      nowIso,
      nowIso
    )
    .run();

  const saved = await getActivePermissionConfig(
    params.db,
    params.organizationId,
    params.userId,
    params.env
  );

  return { config: saved, resolved };
}

export async function createCustomPermissionProfile(params: {
  db: D1DatabaseLike;
  organizationId: string;
  userId: string;
  name: string;
  description?: string;
  baseProfileIds?: string[];
  selectedGroups?: string[];
  includedScopes?: string[];
  excludedScopes?: string[];
}): Promise<CustomPermissionProfileDto> {
  const baseProfileIds = params.baseProfileIds ?? [];
  const selectedGroups = params.selectedGroups ?? [];
  const includedScopes = params.includedScopes ?? [];
  const excludedScopes = params.excludedScopes ?? [];

  aggregateCloudflareOAuthScopes({
    profileIds: baseProfileIds,
    groupIds: selectedGroups,
    includedScopes,
    excludedScopes,
    fallbackToDefaultProfile: false,
    allowEmpty: false,
  });

  const baseSlug = slugifyProfileName(params.name);
  let slug = baseSlug;
  const existingSlug = await params.db
    .prepare(
      `SELECT id FROM cloudflare_oauth_permission_profiles WHERE organization_id = ? AND slug = ?`
    )
    .bind(params.organizationId, slug)
    .first<{ id: string }>();
  if (existingSlug) {
    slug = `${baseSlug.slice(0, 52)}-${generateUuid().slice(0, 6)}`;
  }

  const id = generateUuid();
  const nowIso = new Date().toISOString();

  await params.db
    .prepare(
      `INSERT INTO cloudflare_oauth_permission_profiles (
        id, organization_id, created_by, name, slug, description,
        base_profile_ids_json, selected_groups_json, included_scopes_json, excluded_scopes_json,
        created_at, updated_at
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
    )
    .bind(
      id,
      params.organizationId,
      params.userId,
      params.name.trim(),
      slug,
      (params.description || '').trim(),
      JSON.stringify(baseProfileIds),
      JSON.stringify(selectedGroups),
      JSON.stringify(includedScopes),
      JSON.stringify(excludedScopes),
      nowIso,
      nowIso
    )
    .run();

  const row = await params.db
    .prepare(`SELECT * FROM cloudflare_oauth_permission_profiles WHERE id = ? AND organization_id = ?`)
    .bind(id, params.organizationId)
    .first<CloudflarePermissionProfileRow>();

  return hydrateCustomProfileDto(row!);
}

export async function updateCustomPermissionProfile(params: {
  db: D1DatabaseLike;
  organizationId: string;
  profileId: string;
  name?: string;
  description?: string;
  baseProfileIds?: string[];
  selectedGroups?: string[];
  includedScopes?: string[];
  excludedScopes?: string[];
}): Promise<CustomPermissionProfileDto | null> {
  const existing = await params.db
    .prepare(`SELECT * FROM cloudflare_oauth_permission_profiles WHERE id = ? AND organization_id = ?`)
    .bind(params.profileId, params.organizationId)
    .first<CloudflarePermissionProfileRow>();
  if (!existing) return null;

  const current = hydrateCustomProfileDto(existing);
  const nextName = params.name !== undefined ? params.name.trim() : current.name;
  const nextDescription = params.description !== undefined ? params.description.trim() : current.description;
  const nextBaseProfileIds = params.baseProfileIds ?? current.baseProfileIds;
  const nextSelectedGroups = params.selectedGroups ?? current.selectedGroups;
  const nextIncludedScopes = params.includedScopes ?? current.includedScopes;
  const nextExcludedScopes = params.excludedScopes ?? current.excludedScopes;

  aggregateCloudflareOAuthScopes({
    profileIds: nextBaseProfileIds,
    groupIds: nextSelectedGroups,
    includedScopes: nextIncludedScopes,
    excludedScopes: nextExcludedScopes,
    fallbackToDefaultProfile: false,
    allowEmpty: false,
  });

  const nowIso = new Date().toISOString();
  await params.db
    .prepare(
      `UPDATE cloudflare_oauth_permission_profiles SET
        name = ?,
        description = ?,
        base_profile_ids_json = ?,
        selected_groups_json = ?,
        included_scopes_json = ?,
        excluded_scopes_json = ?,
        updated_at = ?
      WHERE id = ? AND organization_id = ?`
    )
    .bind(
      nextName,
      nextDescription,
      JSON.stringify(nextBaseProfileIds),
      JSON.stringify(nextSelectedGroups),
      JSON.stringify(nextIncludedScopes),
      JSON.stringify(nextExcludedScopes),
      nowIso,
      params.profileId,
      params.organizationId
    )
    .run();

  const updated = await params.db
    .prepare(`SELECT * FROM cloudflare_oauth_permission_profiles WHERE id = ? AND organization_id = ?`)
    .bind(params.profileId, params.organizationId)
    .first<CloudflarePermissionProfileRow>();

  return updated ? hydrateCustomProfileDto(updated) : null;
}

function hasNonEmptySelection(ov?: CloudflareScopeSelectionInput): boolean {
  return Boolean(
    ov &&
      ((ov.profileIds && ov.profileIds.length > 0) ||
        (ov.customProfileIds && ov.customProfileIds.length > 0) ||
        (ov.groupIds && ov.groupIds.length > 0) ||
        (ov.featureIds && ov.featureIds.length > 0) ||
        (ov.includedScopes && ov.includedScopes.length > 0) ||
        (ov.excludedScopes && ov.excludedScopes.length > 0))
  );
}

export async function resolveEffectiveCloudflareOAuthScopes(params: {
  env: WorkerEnv;
  organizationId: string;
  userId: string;
  mode?: 'auto' | CloudflareScopeResolutionMode;
  override?: CloudflareScopeSelectionInput;
  existingGrantedScopes?: readonly string[];
  redirectUri?: string;
  fallbackStrategy?: 'default_profile' | 'accounts_connect_default';
}): Promise<{
  config: ActivePermissionConfigDto;
  customProfiles: CustomPermissionProfileDto[];
  resolved: AggregateCloudflareScopesResult;
  mode: CloudflareScopeResolutionMode;
  source: 'request_override' | 'd1_config' | 'default_profile';
  additiveDetails?: {
    preservedExistingScopes: string[];
    droppedNonCanonicalExistingScopes: string[];
    baselineScopeCount: number;
    newlyRequestedScopes: string[];
    addedScopes: string[];
  };
}> {
  const [customProfiles, savedConfig] = await Promise.all([
    listCustomPermissionProfiles(params.env.DB, params.organizationId),
    getActivePermissionConfig(params.env.DB, params.organizationId, params.userId, params.env),
  ]);

  const clientId = params.env.CLOUDFLARE_OAUTH_CLIENT_ID || process.env.CLOUDFLARE_OAUTH_CLIENT_ID;
  const ov = params.override;

  const resolveBaseline = (options?: { bypassLimits?: boolean }): {
    resolved: AggregateCloudflareScopesResult;
    mode: 'saved_configuration' | 'default_configuration';
    source: 'd1_config' | 'default_profile';
  } => {
    const urlLimit = options?.bypassLimits
      ? 65536
      : (ov?.maxAuthorizeUrlLength ?? savedConfig.maxAuthorizeUrlLength);
    const byteLimit = options?.bypassLimits ? 65536 : undefined;

    if (!savedConfig.isDefault) {
      const validCustomIds = savedConfig.customProfileIds.filter((id) =>
        customProfiles.some((p) => p.id === id)
      );
      const customInputs = buildSelectedCustomProfileInputs(customProfiles, validCustomIds);
      const resolved = aggregateCloudflareOAuthScopes({
        profileIds: savedConfig.activeProfileIds,
        customProfiles: customInputs,
        groupIds: savedConfig.selectedGroups,
        includedScopes: savedConfig.includedScopes,
        excludedScopes: savedConfig.excludedScopes,
        fallbackToDefaultProfile:
          savedConfig.activeProfileIds.length === 0 &&
          validCustomIds.length === 0 &&
          savedConfig.selectedGroups.length === 0 &&
          savedConfig.includedScopes.length === 0,
        defaultProfileId: savedConfig.defaultProfileId,
        maxScopeBytes: byteLimit,
        maxAuthorizeUrlLength: urlLimit,
        clientId,
        redirectUri: params.redirectUri,
      });
      return { resolved, mode: 'saved_configuration', source: 'd1_config' };
    }

    const defaultIncluded =
      params.fallbackStrategy === 'accounts_connect_default'
        ? [...ACCOUNTS_CONNECT_DEFAULT_EXTRA_SCOPES]
        : [];

    const resolved = aggregateCloudflareOAuthScopes({
      profileIds: [savedConfig.defaultProfileId],
      includedScopes: defaultIncluded,
      maxScopeBytes: byteLimit,
      maxAuthorizeUrlLength: urlLimit,
      clientId,
      redirectUri: params.redirectUri,
    });
    return { resolved, mode: 'default_configuration', source: 'default_profile' };
  };

  const requestedMode = params.mode ?? 'auto';

  if (requestedMode === 'additional_scopes') {
    const baseline = resolveBaseline({ bypassLimits: true });
    const hasAdditionalSelection = Boolean(
      ov &&
        ((ov.profileIds && ov.profileIds.length > 0) ||
          (ov.customProfileIds && ov.customProfileIds.length > 0) ||
          (ov.groupIds && ov.groupIds.length > 0) ||
          (ov.featureIds && ov.featureIds.length > 0) ||
          (ov.includedScopes && ov.includedScopes.length > 0))
    );

    let additionalProfileIds: string[] = [];
    let additionalGroupIds: CloudflarePermissionGroupId[] = [];
    let additionalScopes: string[] = [];

    if (hasAdditionalSelection && ov) {
      const customInputs = buildSelectedCustomProfileInputs(
        customProfiles,
        ov.customProfileIds ?? []
      );
      const additionalAggregated = aggregateCloudflareOAuthScopes({
        profileIds: ov.profileIds,
        customProfiles: customInputs,
        groupIds: ov.groupIds,
        featureIds: ov.featureIds,
        includedScopes: ov.includedScopes,
        fallbackToDefaultProfile: false,
        allowEmpty: true,
        maxScopeBytes: 65536,
        maxAuthorizeUrlLength: 65536,
        clientId,
        redirectUri: params.redirectUri,
      });
      additionalProfileIds = additionalAggregated.profileIds;
      additionalGroupIds = additionalAggregated.groupIds;
      additionalScopes = additionalAggregated.scopes;
    }

    const existingPartition = partitionExistingCloudflareScopes(params.existingGrantedScopes ?? []);
    const existingCanonicalSet = new Set(existingPartition.validCanonicalScopes);
    const mergedScopeSet = new Set<string>([
      ...existingPartition.validCanonicalScopes,
      ...baseline.resolved.scopes,
      ...additionalScopes,
    ]);

    const resolved = aggregateCloudflareOAuthScopes({
      includedScopes: Array.from(mergedScopeSet),
      maxAuthorizeUrlLength: ov?.maxAuthorizeUrlLength ?? savedConfig.maxAuthorizeUrlLength,
      clientId,
      redirectUri: params.redirectUri,
    });

    resolved.profileIds = Array.from(new Set([...baseline.resolved.profileIds, ...additionalProfileIds]));
    resolved.groupIds = Array.from(
      new Set([...baseline.resolved.groupIds, ...additionalGroupIds])
    ) as CloudflarePermissionGroupId[];

    return {
      config: savedConfig,
      customProfiles,
      resolved,
      mode: 'additional_scopes',
      source: hasAdditionalSelection ? 'request_override' : baseline.source,
      additiveDetails: {
        preservedExistingScopes: existingPartition.validCanonicalScopes,
        droppedNonCanonicalExistingScopes: existingPartition.droppedNonCanonicalScopes,
        baselineScopeCount: baseline.resolved.scopeCount,
        newlyRequestedScopes: additionalScopes,
        addedScopes: resolved.scopes.filter((s) => !existingCanonicalSet.has(s)),
      },
    };
  }

  if (requestedMode === 'saved_configuration' || requestedMode === 'default_configuration') {
    const baseline = resolveBaseline();
    return {
      config: savedConfig,
      customProfiles,
      resolved: baseline.resolved,
      mode: baseline.mode,
      source: baseline.source,
    };
  }

  if (requestedMode === 'explicit_override' || (requestedMode === 'auto' && hasNonEmptySelection(ov))) {
    const effectiveOv = ov ?? {};
    const customInputs = buildSelectedCustomProfileInputs(
      customProfiles,
      effectiveOv.customProfileIds ?? []
    );
    const resolved = aggregateCloudflareOAuthScopes({
      profileIds: effectiveOv.profileIds,
      customProfiles: customInputs,
      groupIds: effectiveOv.groupIds,
      featureIds: effectiveOv.featureIds,
      includedScopes: effectiveOv.includedScopes,
      excludedScopes: effectiveOv.excludedScopes,
      fallbackToDefaultProfile:
        !effectiveOv.featureIds?.length &&
        !effectiveOv.profileIds?.length &&
        !effectiveOv.customProfileIds?.length &&
        !effectiveOv.groupIds?.length &&
        !effectiveOv.includedScopes?.length,
      defaultProfileId: savedConfig.defaultProfileId,
      maxAuthorizeUrlLength: effectiveOv.maxAuthorizeUrlLength ?? savedConfig.maxAuthorizeUrlLength,
      clientId,
      redirectUri: params.redirectUri,
    });
    return {
      config: savedConfig,
      customProfiles,
      resolved,
      mode: 'explicit_override',
      source: 'request_override',
    };
  }

  const baseline = resolveBaseline();
  return {
    config: savedConfig,
    customProfiles,
    resolved: baseline.resolved,
    mode: baseline.mode,
    source: baseline.source,
  };
}

export function buildPermissionRegistryPayload(params: {
  config: ActivePermissionConfigDto;
  customProfiles: CustomPermissionProfileDto[];
  resolved: AggregateCloudflareScopesResult;
}) {
  const enabledSet = new Set(params.resolved.scopes);
  const scopes = CLOUDFLARE_CANONICAL_SCOPES.map((entry) => ({
    ...entry,
    enabled: enabledSet.has(entry.scope),
  }));

  const groups = CLOUDFLARE_PERMISSION_GROUPS.map((group) => {
    const breakdown = params.resolved.groupBreakdown.find((b) => b.groupId === group.id);
    return {
      ...group,
      totalCount: breakdown?.totalCount ?? 0,
      selectedCount: breakdown?.selectedCount ?? 0,
      readCount: breakdown?.readCount ?? 0,
      writeCount: breakdown?.writeCount ?? 0,
      adminCount: breakdown?.adminCount ?? 0,
      scopeBytes: breakdown?.scopeBytes ?? 0,
    };
  });

  const builtInProfiles = CLOUDFLARE_BUILT_IN_PROFILES.map((profile) => {
    const agg = aggregateCloudflareOAuthScopes({
      profileIds: [profile.id],
      maxScopeBytes: 32768,
      maxAuthorizeUrlLength: 32768,
    });
    return {
      id: profile.id,
      name: profile.name,
      description: profile.description,
      isFullAccess: profile.isFullAccess,
      recommendedFor: profile.recommendedFor,
      groupIds: [...profile.groupIds],
      scopes: [...profile.scopes],
      scopeCount: agg.scopeCount,
      scopeBytes: agg.scopeBytes,
    };
  });

  return {
    totalCanonicalScopes: CLOUDFLARE_CANONICAL_SCOPES.length,
    groups,
    scopes,
    builtInProfiles,
    customProfiles: params.customProfiles,
    activeConfig: params.config,
    resolution: params.resolved,
  };
}

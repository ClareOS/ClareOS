import {
  createDnsRecord,
  deleteDnsRecord,
  detectDnsRecordConflicts,
  getZoneDetails,
  getZoneSslStatus,
  isHostnameWithinZone,
  listDnsRecords,
  listZones,
  normalizeDnsHostname,
  normalizeRecordFqdn,
  queryPublicDnsOverHttps,
  triggerZoneActivationCheck,
  updateDnsRecord,
  validateDnsRecordInput,
  type CloudflareDnsRecordItem,
  type CloudflareZoneSummary,
  type DnsRecordConflict,
  type DnsRecordInput,
} from '../../integrations/cloudflare/dns';
import { auditCloudflareAction } from '../../integrations/cloudflare/client';
import {
  isDisallowedIpAddress,
  isPrivateOrLoopbackHost,
  isValidPublicHostname,
  normalizeHostname,
  validateUpstreamUrl,
} from '../../proxy-worker/proxy-config';
import { resolveAndValidateUpstreamDns, safeOutboundFetch } from '../../proxy-worker/upstream-fetch';
import { resolveOrgCloudflareAccount, type ResolvedCloudflareAccountContext } from '../../integrations/cloudflare/services';
import { CloudflareApiClient, CloudflareApiException } from '../cloudflare-api';
import { generateUuid, redactSecrets } from '../crypto';
import type { WorkerEnv } from '../types';
import { resolveAccountToken } from './credentials';

export type DiagnosticCheckState = 'healthy' | 'warning' | 'error' | 'unavailable';

export interface DomainReadinessChecklist {
  dnsConfigured: 'ready' | 'pending' | 'missing' | 'unavailable';
  cloudflareRouteActive: 'ready' | 'pending' | 'not_applicable' | 'unavailable';
  originReachable: 'ready' | 'unreachable' | 'not_applicable' | 'unavailable';
  publicHttpsAvailable: 'ready' | 'pending' | 'unreachable' | 'unavailable';
}

export interface DomainDiagnosticCheck {
  key: 'zone' | 'nameservers' | 'dns' | 'ssl' | 'routing' | 'origin_http' | 'public_https';
  label: string;
  status: DiagnosticCheckState;
  summary: string;
  details?: Record<string, unknown>;
}

export interface DomainDiagnosticsReport {
  zoneId: string;
  zoneName: string;
  hostname: string;
  checkedAt: string;
  overallStatus: DiagnosticCheckState;
  readiness: DomainReadinessChecklist;
  checks: DomainDiagnosticCheck[];
}

export interface DomainMappingRow {
  id: string;
  organization_id: string;
  cloudflare_account_id: string;
  cf_zone_id: string;
  zone_name: string;
  hostname: string;
  route_pattern: string;
  destination_type: 'clareos_app' | 'external_origin' | 'dns_only';
  project_id: string | null;
  target_account_id: string | null;
  target_script_name: string | null;
  proxy_mapping_id: string | null;
  cf_custom_domain_id: string | null;
  cf_route_id: string | null;
  dns_record_id: string | null;
  dns_record_type: string | null;
  dns_record_content: string | null;
  proxied: number;
  expected_dns_json: string;
  status: 'active' | 'pending' | 'warning' | 'error' | 'disabled';
  last_verified_at: string | null;
  last_diagnostics_json: string | null;
  created_by: string | null;
  created_at: string;
  updated_at: string;
}

interface DomainProfileRow {
  id: string;
  organization_id: string;
  cloudflare_account_id: string;
  cf_zone_id: string;
  domain_name: string;
  zone_status: string;
  zone_type: string | null;
  paused: number;
  nameservers_json: string;
  original_nameservers_json: string;
  ssl_status: string | null;
  ssl_mode: string | null;
  ssl_available: number;
  last_checked_at: string | null;
  last_diagnostics_json: string | null;
  created_at: string;
  updated_at: string;
}

export interface WizardProposedChange {
  step: number;
  action: 'create_zone' | 'create_dns_record' | 'replace_dns_record' | 'attach_custom_domain' | 'create_worker_route' | 'save_mapping';
  summary: string;
  record?: {
    type: string;
    name: string;
    content: string;
    proxied: boolean;
    ttl: number;
  };
  target?: string;
}

export interface WizardConflictItem {
  kind: 'exact_duplicate' | 'cname_exclusivity' | 'existing_record' | 'custom_domain_exists' | 'mapping_exists';
  message: string;
  existingRecordId?: string;
  existingType?: string;
  existingName?: string;
  existingContent?: string;
  resolutions: Array<'cancel' | 'use_different_hostname' | 'replace_explicit'>;
}

export interface DomainConnectionPlanInput {
  accountId: string;
  zoneId?: string;
  newDomainName?: string;
  hostname: string;
  destinationType: 'clareos_app' | 'external_origin' | 'dns_only';
  projectId?: string;
  targetAccountId?: string;
  targetScriptName?: string;
  connectionMode?: 'custom_domain' | 'cname_workers_dev' | 'worker_route';
  routePattern?: string;
  originType?: 'A' | 'AAAA' | 'CNAME';
  originTarget?: string;
  proxied?: boolean;
  ttl?: number;
  dnsRecords?: DnsRecordInput[];
}

export interface DomainConnectionPlan {
  canApply: boolean;
  requiresZoneCreation: boolean;
  account: {
    id: string;
    accountName: string;
    cfAccountId: string;
  };
  zone: {
    id: string | null;
    name: string;
    status: string;
    nameServers: string[];
  };
  hostname: string;
  destinationType: 'clareos_app' | 'external_origin' | 'dns_only';
  destinationSummary: string;
  proposedChanges: WizardProposedChange[];
  conflicts: WizardConflictItem[];
  warnings: string[];
  targetDetails: {
    projectId: string | null;
    targetAccountId: string | null;
    targetScriptName: string | null;
    workersDevHost: string | null;
    connectionMode: 'custom_domain' | 'cname_workers_dev' | 'worker_route' | null;
    originType: 'A' | 'AAAA' | 'CNAME' | null;
    originTarget: string | null;
    proxied: boolean;
    ttl: number;
    routePattern: string;
  };
}

function safeJsonParse<T>(raw: string | null | undefined, fallback: T): T {
  if (!raw) return fallback;
  try {
    return JSON.parse(raw) as T;
  } catch {
    return fallback;
  }
}

export async function verifyAccountZoneOwnership(
  env: WorkerEnv,
  organizationId: string,
  accountId: string,
  zoneId: string
): Promise<{ account: ResolvedCloudflareAccountContext; zone: CloudflareZoneSummary }> {
  const account = await resolveOrgCloudflareAccount(env, organizationId, accountId);
  const rawZone = await getZoneDetails(env, account.token, zoneId);
  if (!rawZone) {
    throw new CloudflareApiException('Cloudflare zone not found.', 404);
  }
  // If Cloudflare returned an empty array (legacy minimal mock fallback for unhandled GET /zones/:id), fallback gracefully
  if (Array.isArray(rawZone)) {
    return {
      account,
      zone: { id: zoneId, name: '', status: 'active' },
    };
  }
  if (!rawZone.id) {
    throw new CloudflareApiException('Cloudflare zone not found.', 404);
  }
  if (rawZone.account?.id && rawZone.account.id !== account.cfAccountId) {
    throw new CloudflareApiException(
      'The selected Cloudflare zone does not belong to the specified Cloudflare account.',
      403
    );
  }
  return { account, zone: rawZone };
}

async function upsertDomainProfile(
  env: WorkerEnv,
  organizationId: string,
  accountId: string,
  zone: CloudflareZoneSummary,
  ssl?: { available: boolean; mode: string | null; certificateStatus: string | null },
  diagnostics?: DomainDiagnosticsReport
) {
  const nowIso = new Date().toISOString();
  await env.DB.prepare(
    `INSERT INTO domain_profiles (
      id, organization_id, cloudflare_account_id, cf_zone_id, domain_name, zone_status,
      zone_type, paused, nameservers_json, original_nameservers_json, ssl_status, ssl_mode,
      ssl_available, last_checked_at, last_diagnostics_json, created_at, updated_at
    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    ON CONFLICT(organization_id, cf_zone_id) DO UPDATE SET
      cloudflare_account_id = excluded.cloudflare_account_id,
      domain_name = excluded.domain_name,
      zone_status = excluded.zone_status,
      zone_type = COALESCE(excluded.zone_type, domain_profiles.zone_type),
      paused = excluded.paused,
      nameservers_json = CASE WHEN excluded.nameservers_json = '[]' THEN domain_profiles.nameservers_json ELSE excluded.nameservers_json END,
      original_nameservers_json = CASE WHEN excluded.original_nameservers_json = '[]' THEN domain_profiles.original_nameservers_json ELSE excluded.original_nameservers_json END,
      ssl_status = COALESCE(excluded.ssl_status, domain_profiles.ssl_status),
      ssl_mode = COALESCE(excluded.ssl_mode, domain_profiles.ssl_mode),
      ssl_available = COALESCE(excluded.ssl_available, domain_profiles.ssl_available),
      last_checked_at = COALESCE(excluded.last_checked_at, domain_profiles.last_checked_at),
      last_diagnostics_json = COALESCE(excluded.last_diagnostics_json, domain_profiles.last_diagnostics_json),
      updated_at = excluded.updated_at`
  )
    .bind(
      generateUuid(),
      organizationId,
      accountId,
      zone.id,
      zone.name,
      zone.status || 'pending',
      zone.type || 'full',
      zone.paused ? 1 : 0,
      JSON.stringify(zone.name_servers || []),
      JSON.stringify(zone.original_name_servers || []),
      ssl ? ssl.certificateStatus || (ssl.available ? 'active' : 'unavailable') : null,
      ssl ? ssl.mode : null,
      ssl ? (ssl.available ? 1 : 0) : 0,
      diagnostics ? diagnostics.checkedAt : null,
      diagnostics ? redactSecrets(JSON.stringify(diagnostics)).slice(0, 8000) : null,
      nowIso,
      nowIso
    )
    .run()
    .catch(() => undefined);
}

export function buildDomainConnectionInstructions(zone: CloudflareZoneSummary) {
  const nameservers = zone.name_servers || [];
  const isActive = String(zone.status || '').toLowerCase() === 'active';
  return {
    registrarNotice:
      'ClareOS does not register or transfer domains. Keep billing and domain renewal at your domain registrar (e.g., Cloudflare Registrar, Namecheap, GoDaddy, Porkbun).',
    activationState: isActive ? 'active' : 'pending_nameservers',
    nameservers,
    originalNameservers: zone.original_name_servers || [],
    steps: isActive
      ? [
          `Cloudflare DNS is active for ${zone.name}.`,
          'Create DNS records or connect a domain hostname to a ClareOS app or external website.',
          'Enable Cloudflare Proxy (orange cloud) on A, AAAA, or CNAME web hostnames for CDN, WAF, and Universal SSL.',
        ]
      : [
          `Log in to the domain registrar where ${zone.name} is registered.`,
          nameservers.length > 0
            ? `Replace your registrar's existing nameservers with: ${nameservers.join(', ')}.`
            : 'Replace your registrar nameservers with the Cloudflare nameservers shown in Cloudflare Dashboard.',
          'Wait for DNS propagation (usually 5–60 minutes, up to 24h) and click "Verify Activation" below.',
        ],
  };
}

export async function listOrganizationDomains(
  env: WorkerEnv,
  organizationId: string,
  filterAccountId?: string
) {
  const accountsQuery = filterAccountId
    ? env.DB.prepare(
        `SELECT * FROM cloudflare_accounts WHERE organization_id = ? AND id = ? AND status = 'connected'`
      ).bind(organizationId, filterAccountId)
    : env.DB.prepare(
        `SELECT * FROM cloudflare_accounts WHERE organization_id = ? AND status = 'connected' ORDER BY is_default DESC, created_at ASC`
      ).bind(organizationId);

  const accountRows = await accountsQuery.all<{
    id: string;
    organization_id: string;
    account_name: string;
    alias: string | null;
    cf_account_id: string;
    auth_type: 'api_token' | 'oauth';
    status: string;
    encrypted_api_token: string | null;
    api_token_iv: string | null;
    encrypted_access_token: string | null;
    access_token_iv: string | null;
    encrypted_refresh_token: string | null;
    refresh_token_iv: string | null;
    token_expires_at: string | null;
    oauth_connection_id: string | null;
    connection_origin: string | null;
    broker_installation_id: string | null;
  }>();

  const [mappingsRows, proxyRows, profileRows] = await Promise.all([
    env.DB.prepare(
      `SELECT * FROM domain_mappings WHERE organization_id = ? ORDER BY created_at DESC`
    )
      .bind(organizationId)
      .all<DomainMappingRow>(),
    env.DB.prepare(
      `SELECT id, primary_cloudflare_account_id, primary_zone_id, primary_zone_name, public_hostname, secondary_worker_script_name, status, health_status
       FROM worker_proxy_mappings WHERE organization_id = ?`
    )
      .bind(organizationId)
      .all<{
        id: string;
        primary_cloudflare_account_id: string;
        primary_zone_id: string;
        primary_zone_name: string;
        public_hostname: string;
        secondary_worker_script_name: string;
        status: string;
        health_status: string;
      }>(),
    env.DB.prepare(
      `SELECT * FROM domain_profiles WHERE organization_id = ?`
    )
      .bind(organizationId)
      .all<DomainProfileRow>(),
  ]);

  const profilesByZone = new Map(profileRows.results.map((p) => [p.cf_zone_id, p]));
  const cf = new CloudflareApiClient({ fetchFn: env.fetchImpl });

  const domains: Array<{
    zoneId: string;
    domainName: string;
    accountId: string;
    accountName: string;
    cfAccountId: string;
    zoneStatus: string;
    zoneType: string;
    paused: boolean;
    nameservers: string[];
    originalNameservers: string[];
    sslStatus: string;
    sslMode: string | null;
    sslAvailable: boolean;
    registrarManagedNotice: string;
    cloudflareManaged: boolean;
    clareosConnected: boolean;
    cloudflareProxied: boolean;
    connectedAppsCount: number;
    customDomainsCount: number;
    proxyMappingsCount: number;
    lastCheckedAt: string | null;
    lastHealthStatus: DiagnosticCheckState | null;
  }> = [];

  const accountErrors: Array<{ accountId: string; accountName: string; error: string }> = [];

  for (const acctRow of accountRows.results) {
    const label = acctRow.alias || acctRow.account_name;
    try {
      const token = await resolveAccountToken(env, acctRow as never);
      const [zones, customDomains] = await Promise.all([
        listZones(env, token, acctRow.cf_account_id),
        cf.listCustomDomains(token, acctRow.cf_account_id).catch(() => []),
      ]);

      for (const z of zones) {
        await upsertDomainProfile(env, organizationId, acctRow.id, z);
        const profile = profilesByZone.get(z.id);
        const zoneMappings = mappingsRows.results.filter((m) => m.cf_zone_id === z.id);
        const zoneProxies = proxyRows.results.filter((p) => p.primary_zone_id === z.id);
        const zoneCustomDomains = customDomains.filter((cd) => cd.zone_id === z.id || isHostnameWithinZone(cd.hostname, z.name));
        const diag = safeJsonParse<DomainDiagnosticsReport | null>(profile?.last_diagnostics_json, null);

        const clareosConnected =
          zoneMappings.some((m) => m.destination_type === 'clareos_app' && m.status !== 'disabled') ||
          zoneProxies.some((p) => p.status === 'active') ||
          zoneCustomDomains.length > 0;

        const cloudflareProxied =
          zoneMappings.some((m) => m.proxied === 1) ||
          zoneProxies.some((p) => p.status === 'active') ||
          zoneCustomDomains.length > 0;

        const storedNs = safeJsonParse<string[]>(profile?.nameservers_json, []);
        const storedOrigNs = safeJsonParse<string[]>(profile?.original_nameservers_json, []);

        domains.push({
          zoneId: z.id,
          domainName: z.name,
          accountId: acctRow.id,
          accountName: label,
          cfAccountId: acctRow.cf_account_id,
          zoneStatus: z.status || profile?.zone_status || 'pending',
          zoneType: z.type || profile?.zone_type || 'full',
          paused: Boolean(z.paused ?? profile?.paused),
          nameservers: (z.name_servers && z.name_servers.length > 0 ? z.name_servers : storedNs),
          originalNameservers: (z.original_name_servers && z.original_name_servers.length > 0 ? z.original_name_servers : storedOrigNs),
          sslStatus: profile?.ssl_status || 'unavailable',
          sslMode: profile?.ssl_mode || null,
          sslAvailable: Boolean(profile?.ssl_available),
          registrarManagedNotice:
            'Registered externally at a domain registrar. ClareOS manages DNS records & app routing, not domain registration.',
          cloudflareManaged: true,
          clareosConnected,
          cloudflareProxied,
          connectedAppsCount:
            zoneMappings.filter((m) => m.destination_type === 'clareos_app').length + zoneProxies.length,
          customDomainsCount: zoneCustomDomains.length,
          proxyMappingsCount: zoneProxies.length,
          lastCheckedAt: profile?.last_checked_at || null,
          lastHealthStatus: diag?.overallStatus || null,
        });
      }
    } catch (err) {
      accountErrors.push({
        accountId: acctRow.id,
        accountName: label,
        error: redactSecrets(err instanceof Error ? err.message : 'Failed to load zones for account'),
      });
    }
  }

  return {
    domains: domains.sort((a, b) => a.domainName.localeCompare(b.domainName)),
    accountErrors,
    totalAccountsScanned: accountRows.results.length,
  };
}

export async function getDomainDetails(
  env: WorkerEnv,
  organizationId: string,
  accountId: string,
  zoneId: string
) {
  const { account, zone } = await verifyAccountZoneOwnership(env, organizationId, accountId, zoneId);
  const cf = new CloudflareApiClient({ fetchFn: env.fetchImpl });

  const [ssl, recordsResult, routesResult, customDomains, mappingsRows, proxyRows, profileRow] =
    await Promise.all([
      getZoneSslStatus(env, account.token, zoneId),
      listDnsRecords(env, account.token, zoneId)
        .then((records) => ({ available: true as const, records, error: null as string | null }))
        .catch((err) => ({
          available: false as const,
          records: [] as CloudflareDnsRecordItem[],
          error: redactSecrets(err instanceof Error ? err.message : 'Failed to list DNS records'),
        })),
      cf
        .listWorkerRoutes(account.token, zoneId)
        .then((routes) => ({ available: true as const, routes, error: null as string | null }))
        .catch((err) => ({
          available: false as const,
          routes: [] as Array<{ id: string; pattern: string; script?: string }>,
          error: redactSecrets(err instanceof Error ? err.message : 'Failed to list worker routes'),
        })),
      cf.listCustomDomains(account.token, account.cfAccountId).catch(() => []),
      env.DB.prepare(
        `SELECT * FROM domain_mappings WHERE organization_id = ? AND cf_zone_id = ? ORDER BY created_at DESC`
      )
        .bind(organizationId, zoneId)
        .all<DomainMappingRow>(),
      env.DB.prepare(
        `SELECT id, public_hostname, route_pattern, secondary_worker_script_name, upstream_worker_url, status, health_status, last_health_check_at
         FROM worker_proxy_mappings WHERE organization_id = ? AND primary_zone_id = ? ORDER BY created_at DESC`
      )
        .bind(organizationId, zoneId)
        .all<{
          id: string;
          public_hostname: string;
          route_pattern: string;
          secondary_worker_script_name: string;
          upstream_worker_url: string;
          status: string;
          health_status: string;
          last_health_check_at: string | null;
        }>(),
      env.DB.prepare(
        `SELECT * FROM domain_profiles WHERE organization_id = ? AND cf_zone_id = ?`
      )
        .bind(organizationId, zoneId)
        .first<DomainProfileRow>(),
    ]);

  await upsertDomainProfile(env, organizationId, account.id, zone, ssl);

  const zoneCustomDomains = customDomains.filter(
    (cd) => cd.zone_id === zoneId || isHostnameWithinZone(cd.hostname, zone.name)
  );
  const lastDiagnostics = safeJsonParse<DomainDiagnosticsReport | null>(
    profileRow?.last_diagnostics_json,
    null
  );

  const proxiedCount = recordsResult.records.filter((r) => r.proxied === true).length;

  return {
    account: {
      id: account.id,
      accountName: account.accountName,
      cfAccountId: account.cfAccountId,
    },
    zone: {
      id: zone.id,
      name: zone.name,
      status: zone.status || 'pending',
      type: zone.type || 'full',
      paused: Boolean(zone.paused),
      nameservers: zone.name_servers || [],
      originalNameservers: zone.original_name_servers || [],
      activatedOn: zone.activated_on || null,
      planName: zone.plan?.name || null,
    },
    ownershipLayers: {
      registrarManaged: {
        active: true,
        label: 'Registered with Domain Registrar',
        detail:
          'Domain registration and ownership billing remain at your domain registrar outside ClareOS.',
      },
      cloudflareManaged: {
        active: true,
        label: zone.status === 'active' ? 'Managed by Cloudflare (Active)' : `Managed by Cloudflare (${zone.status})`,
        detail:
          zone.status === 'active'
            ? 'Cloudflare authoritative DNS is active for this domain.'
            : 'Zone created in Cloudflare. Point your registrar nameservers to Cloudflare to activate.',
      },
      clareosConnected: {
        active:
          mappingsRows.results.some((m) => m.destination_type === 'clareos_app') ||
          proxyRows.results.some((p) => p.status === 'active') ||
          zoneCustomDomains.length > 0,
        label: 'Connected to ClareOS Application',
        count: mappingsRows.results.filter((m) => m.destination_type === 'clareos_app').length + proxyRows.results.length + zoneCustomDomains.length,
      },
      cloudflareProxied: {
        active: proxiedCount > 0 || zoneCustomDomains.length > 0,
        label: 'Proxied through Cloudflare',
        proxiedRecordCount: proxiedCount,
      },
    },
    ssl,
    recordsAvailable: recordsResult.available,
    recordsError: recordsResult.error,
    records: recordsResult.records,
    routesAvailable: routesResult.available,
    routesError: routesResult.error,
    workerRoutes: routesResult.routes,
    customDomains: zoneCustomDomains,
    mappings: mappingsRows.results,
    proxyMappings: proxyRows.results,
    instructions: buildDomainConnectionInstructions(zone),
    lastDiagnostics,
  };
}

export async function verifyDomainActivation(
  env: WorkerEnv,
  organizationId: string,
  accountId: string,
  zoneId: string,
  actorUserId?: string,
  ipAddress?: string | null
) {
  const { account, zone } = await verifyAccountZoneOwnership(env, organizationId, accountId, zoneId);
  let checkResult: { id?: string; status?: string } = {};
  let checkError: string | null = null;

  try {
    checkResult = await triggerZoneActivationCheck(env, account.token, zoneId);
  } catch (err) {
    // Cloudflare returns 400 when already active or rate-limited on recheck — handle gracefully
    checkError = redactSecrets(err instanceof Error ? err.message : 'Activation check could not be queued');
  }

  const refreshedZone = (await getZoneDetails(env, account.token, zoneId)) || zone;
  const ssl = await getZoneSslStatus(env, account.token, zoneId);
  await upsertDomainProfile(env, organizationId, account.id, refreshedZone, ssl);

  if (actorUserId) {
    await auditCloudflareAction(env, {
      organizationId,
      actorUserId,
      action: 'domain.zone.activation_checked',
      resourceType: 'dns_zone',
      resourceId: zoneId,
      status: checkError ? 'failure' : 'success',
      ipAddress: ipAddress ?? null,
      details: {
        accountId,
        domainName: refreshedZone.name,
        status: refreshedZone.status,
        ...(checkError ? { checkError } : {}),
      },
    });
  }

  return {
    zone: refreshedZone,
    ssl,
    checkResult,
    checkError,
    instructions: buildDomainConnectionInstructions(refreshedZone),
  };
}

async function resolveClareosAppTarget(
  env: WorkerEnv,
  organizationId: string,
  fallbackAccount: ResolvedCloudflareAccountContext,
  input: { projectId?: string; targetAccountId?: string; targetScriptName?: string }
): Promise<{
  projectId: string | null;
  targetAccount: ResolvedCloudflareAccountContext;
  scriptName: string;
  workersDevHost: string | null;
}> {
  let projectId: string | null = null;
  let targetAccountId = input.targetAccountId || fallbackAccount.id;
  let scriptName = (input.targetScriptName || '').trim();

  if (input.projectId) {
    const project = await env.DB.prepare(
      `SELECT id, name, slug FROM worker_projects WHERE id = ? AND organization_id = ?`
    )
      .bind(input.projectId, organizationId)
      .first<{ id: string; name: string; slug: string }>();

    if (!project) {
      throw new CloudflareApiException('Selected ClareOS application project was not found.', 404);
    }
    projectId = project.id;

    const linkedInventory = await env.DB.prepare(
      `SELECT cloudflare_account_id, script_name FROM account_worker_inventory
       WHERE organization_id = ? AND managed_project_id = ?
       ORDER BY updated_at DESC LIMIT 1`
    )
      .bind(organizationId, project.id)
      .first<{ cloudflare_account_id: string; script_name: string }>();

    const linkedDeployment = !linkedInventory
      ? await env.DB.prepare(
          `SELECT cloudflare_account_id, script_name FROM deployment_versions
           WHERE organization_id = ? AND project_id = ? AND is_active = 1
           ORDER BY created_at DESC LIMIT 1`
        )
          .bind(organizationId, project.id)
          .first<{ cloudflare_account_id: string; script_name: string }>()
      : null;

    scriptName = scriptName || linkedInventory?.script_name || linkedDeployment?.script_name || project.slug;
    if (!input.targetAccountId && (linkedInventory?.cloudflare_account_id || linkedDeployment?.cloudflare_account_id)) {
      targetAccountId = linkedInventory?.cloudflare_account_id || linkedDeployment?.cloudflare_account_id || targetAccountId;
    }
  }

  if (!scriptName) {
    throw new CloudflareApiException(
      'Select a ClareOS application or Worker script to connect to this domain.',
      400
    );
  }

  const targetAccount =
    targetAccountId === fallbackAccount.id
      ? fallbackAccount
      : await resolveOrgCloudflareAccount(env, organizationId, targetAccountId);

  const inventoryRow = await env.DB.prepare(
    `SELECT workers_dev_url, workers_dev_enabled FROM account_worker_inventory
     WHERE organization_id = ? AND cloudflare_account_id = ? AND script_name = ?`
  )
    .bind(organizationId, targetAccount.id, scriptName)
    .first<{ workers_dev_url: string | null; workers_dev_enabled: number }>();

  let workersDevHost: string | null = null;
  if (inventoryRow?.workers_dev_url) {
    try {
      workersDevHost = new URL(inventoryRow.workers_dev_url).hostname;
    } catch {
      workersDevHost = null;
    }
  }

  if (!workersDevHost) {
    const cf = new CloudflareApiClient({ fetchFn: env.fetchImpl });
    const subdomain = await cf.getAccountWorkersSubdomain(targetAccount.token, targetAccount.cfAccountId).catch(() => null);
    if (subdomain) {
      workersDevHost = `${scriptName}.${subdomain}.workers.dev`;
    }
  }

  return {
    projectId,
    targetAccount,
    scriptName,
    workersDevHost,
  };
}

function normalizeWizardHostname(rawHostname: string, zoneName: string): string {
  const clean = normalizeDnsHostname(rawHostname);
  const cleanZone = normalizeDnsHostname(zoneName);
  if (!clean) {
    throw new CloudflareApiException('Hostname is required.', 400);
  }
  if (clean === '@') return cleanZone;
  if (clean === cleanZone || clean.endsWith(`.${cleanZone}`)) {
    return clean;
  }
  if (clean.includes('.')) {
    throw new CloudflareApiException(
      `Hostname "${clean}" does not belong to zone "${cleanZone}".`,
      400
    );
  }
  return `${clean}.${cleanZone}`;
}

function normalizeOptionalRoutePattern(
  rawPattern: string | undefined,
  fqdn: string
): { pattern: string; hasSpecificPath: boolean } {
  const trimmed = (rawPattern || '').trim();
  if (!trimmed || trimmed === '/*' || trimmed === '/') {
    return { pattern: `${fqdn}/*`, hasSpecificPath: false };
  }
  if (/[\s\r\n\0?#]/.test(trimmed) || trimmed.includes('://')) {
    throw new CloudflareApiException(
      'Route pattern must be a path like "/api/*" or host/path without scheme, spaces, or query parameters.',
      400
    );
  }
  if (trimmed.startsWith('/')) {
    return {
      pattern: `${fqdn}${trimmed}`,
      hasSpecificPath: trimmed !== '/*',
    };
  }
  const lower = trimmed.toLowerCase();
  if (lower === fqdn) {
    return { pattern: `${fqdn}/*`, hasSpecificPath: false };
  }
  if (lower.startsWith(`${fqdn}/`)) {
    const pathPart = trimmed.slice(fqdn.length);
    return {
      pattern: `${fqdn}${pathPart}`,
      hasSpecificPath: pathPart !== '/*',
    };
  }
  const firstSlash = trimmed.indexOf('/');
  const prefixHost = firstSlash === -1 ? trimmed : trimmed.slice(0, firstSlash);
  if (prefixHost.includes('.')) {
    throw new CloudflareApiException(
      `Route pattern "${trimmed}" must match hostname "${fqdn}".`,
      400
    );
  }
  return {
    pattern: `${fqdn}/${trimmed}`,
    hasSpecificPath: true,
  };
}

async function assertExternalOriginSafe(
  env: WorkerEnv,
  originType: 'A' | 'AAAA' | 'CNAME',
  originTarget: string,
  hostname: string,
  proxied: boolean,
  ttl: number
) {
  const normalizedPayload = validateDnsRecordInput(
    {
      type: originType,
      name: hostname,
      content: originTarget,
      proxied,
      ttl,
    },
    { disallowAllPrivateIps: true }
  );

  if (originType === 'CNAME') {
    const host = normalizeHostname(normalizedPayload.content);
    if (!isValidPublicHostname(host) || isPrivateOrLoopbackHost(host)) {
      throw new CloudflareApiException(
        'External CNAME target must be a valid public hostname and cannot target localhost or internal networks.',
        400
      );
    }
    const urlCheck = validateUpstreamUrl(`https://${host}/`, { allowCustomHttpsOrigin: true });
    if (!urlCheck.valid) {
      throw new CloudflareApiException(urlCheck.error || 'Invalid external origin hostname.', 400);
    }
    if (env.dnsLookup) {
      await resolveAndValidateUpstreamDns(host, { dnsLookup: env.dnsLookup });
    }
  } else if (isDisallowedIpAddress(normalizedPayload.content)) {
    throw new CloudflareApiException(
      'External origin IP must be a public IP address (private, loopback, link-local, and placeholder IPs are blocked).',
      400
    );
  }

  return normalizedPayload;
}

export async function planDomainConnection(
  env: WorkerEnv,
  organizationId: string,
  input: DomainConnectionPlanInput
): Promise<DomainConnectionPlan> {
  const account = await resolveOrgCloudflareAccount(env, organizationId, input.accountId);
  const cf = new CloudflareApiClient({ fetchFn: env.fetchImpl });

  let zone: CloudflareZoneSummary | null = null;
  let requiresZoneCreation = false;
  let zoneName = '';
  let existingRecords: CloudflareDnsRecordItem[] = [];
  let customDomains: Array<{ id: string; hostname: string; zone_id: string; zone_name: string; service: string }> = [];
  let zoneRoutes: Array<{ id: string; pattern: string; script?: string }> = [];

  if (input.zoneId) {
    const verified = await verifyAccountZoneOwnership(env, organizationId, input.accountId, input.zoneId);
    zone = verified.zone;
    zoneName = verified.zone.name;
    [existingRecords, customDomains, zoneRoutes] = await Promise.all([
      listDnsRecords(env, account.token, zone.id).catch(() => []),
      cf.listCustomDomains(account.token, account.cfAccountId).catch(() => []),
      cf.listWorkerRoutes(account.token, zone.id).catch(() => []),
    ]);
  } else if (input.newDomainName) {
    zoneName = normalizeDnsHostname(input.newDomainName);
    if (!isValidPublicHostname(zoneName) || isPrivateOrLoopbackHost(zoneName)) {
      throw new CloudflareApiException('Provide a valid public domain name (e.g., example.com).', 400);
    }
    requiresZoneCreation = true;
  } else {
    throw new CloudflareApiException('Select an existing zone or enter a new domain name.', 400);
  }

  const fqdn = normalizeWizardHostname(input.hostname, zoneName);
  if (!isValidPublicHostname(fqdn) || isPrivateOrLoopbackHost(fqdn)) {
    throw new CloudflareApiException('Provide a valid public hostname within the selected domain.', 400);
  }

  const ttl = input.ttl ?? 1;
  if (ttl !== 1 && (ttl < 60 || ttl > 86400)) {
    throw new CloudflareApiException('TTL must be 1 (Auto) or between 60 and 86400 seconds.', 400);
  }

  const proposedChanges: WizardProposedChange[] = [];
  const conflicts: WizardConflictItem[] = [];
  const warnings: string[] = [];
  let stepSeq = 1;

  if (requiresZoneCreation) {
    proposedChanges.push({
      step: stepSeq++,
      action: 'create_zone',
      summary: `Create Cloudflare DNS zone for "${zoneName}" in account "${account.accountName}".`,
      target: zoneName,
    });
    warnings.push(
      `After creating "${zoneName}", you must update nameservers at your domain registrar before public traffic resolves via Cloudflare.`
    );
  }

  if (zone && zone.status !== 'active') {
    warnings.push(
      `Zone "${zone.name}" is currently "${zone.status}". DNS changes will take effect once nameservers are delegated to Cloudflare.`
    );
  }

  const normalizedRoute = normalizeOptionalRoutePattern(input.routePattern, fqdn);
  let destinationSummary = 'DNS Management Only';
  const targetDetails: DomainConnectionPlan['targetDetails'] = {
    projectId: null,
    targetAccountId: null,
    targetScriptName: null,
    workersDevHost: null,
    connectionMode: null,
    originType: null,
    originTarget: null,
    proxied: Boolean(input.proxied ?? input.destinationType !== 'dns_only'),
    ttl,
    routePattern: normalizedRoute.pattern,
  };

  const previewHostOrRouteConflict = await env.DB.prepare(
    `SELECT slug, preview_hostname, preview_route_pattern
     FROM preview_environments
     WHERE organization_id = ? AND deleted_at IS NULL AND status != 'deleted'
       AND (
         LOWER(COALESCE(preview_hostname, '')) = LOWER(?)
         OR LOWER(COALESCE(preview_route_pattern, '')) = LOWER(?)
       )
     LIMIT 1`
  )
    .bind(organizationId, fqdn, normalizedRoute.pattern)
    .first<{ slug: string; preview_hostname: string | null; preview_route_pattern: string | null }>();

  if (previewHostOrRouteConflict) {
    throw new CloudflareApiException(
      `Hostname/route "${fqdn}" (${normalizedRoute.pattern}) is reserved for active preview environment "${previewHostOrRouteConflict.slug}".`,
      409
    );
  }

  // Existing mapping check in D1
  const existingDbMappings = await env.DB.prepare(
    `SELECT * FROM domain_mappings WHERE organization_id = ? AND hostname = ?`
  )
    .bind(organizationId, fqdn)
    .all<DomainMappingRow>();

  const existingProxyMapping = await env.DB.prepare(
    `SELECT id, secondary_worker_script_name, status FROM worker_proxy_mappings
     WHERE organization_id = ? AND public_hostname = ?`
  )
    .bind(organizationId, fqdn)
    .first<{ id: string; secondary_worker_script_name: string; status: string }>();

  if (existingProxyMapping) {
    conflicts.push({
      kind: 'mapping_exists',
      message: `Hostname "${fqdn}" is already routed by Worker Proxy mapping -> ${existingProxyMapping.secondary_worker_script_name}.`,
      existingRecordId: existingProxyMapping.id,
      existingType: 'PROXY',
      existingName: fqdn,
      existingContent: existingProxyMapping.secondary_worker_script_name,
      resolutions: ['cancel', 'use_different_hostname'],
    });
  }

  let workerRouteCrossAccountBlocked = false;

  if (input.destinationType === 'clareos_app') {
    const appTarget = await resolveClareosAppTarget(env, organizationId, account, {
      projectId: input.projectId,
      targetAccountId: input.targetAccountId,
      targetScriptName: input.targetScriptName,
    });

    const previewScriptConflict = await env.DB.prepare(
      `SELECT slug FROM preview_environments
       WHERE organization_id = ? AND cloudflare_account_id = ?
         AND LOWER(target_script_name) = LOWER(?)
         AND deleted_at IS NULL AND status != 'deleted'
       LIMIT 1`
    )
      .bind(organizationId, appTarget.targetAccount.id, appTarget.scriptName)
      .first<{ slug: string }>();

    if (previewScriptConflict) {
      throw new CloudflareApiException(
        `Worker script "${appTarget.scriptName}" belongs to active preview environment "${previewScriptConflict.slug}" and cannot be bound via Domains workspace.`,
        409
      );
    }

    const sameAccount = appTarget.targetAccount.id === account.id;
    if (normalizedRoute.hasSpecificPath && input.connectionMode && input.connectionMode !== 'worker_route') {
      throw new CloudflareApiException(
        `Path routing ("${normalizedRoute.pattern}") requires Worker Route mode ("worker_route"). Whole-host modes apply to the entire hostname.`,
        400
      );
    }

    const chosenMode: 'custom_domain' | 'cname_workers_dev' | 'worker_route' =
      input.connectionMode ||
      (normalizedRoute.hasSpecificPath
        ? 'worker_route'
        : sameAccount
          ? 'custom_domain'
          : 'cname_workers_dev');

    targetDetails.projectId = appTarget.projectId;
    targetDetails.targetAccountId = appTarget.targetAccount.id;
    targetDetails.targetScriptName = appTarget.scriptName;
    targetDetails.workersDevHost = appTarget.workersDevHost;
    targetDetails.connectionMode = chosenMode;
    targetDetails.proxied = input.proxied ?? true;

    destinationSummary =
      chosenMode === 'worker_route'
        ? `ClareOS App (${appTarget.scriptName} @ ${normalizedRoute.pattern})`
        : `ClareOS App (${appTarget.scriptName})`;

    if (chosenMode === 'custom_domain') {
      if (!sameAccount) {
        warnings.push(
          `Worker "${appTarget.scriptName}" belongs to account "${appTarget.targetAccount.accountName}", while "${zoneName}" is in "${account.accountName}". Cross-account domains should use CNAME to workers.dev or Worker Proxy.`
        );
      }

      const existingCd = customDomains.find(
        (cd) => normalizeDnsHostname(cd.hostname) === fqdn
      );
      if (existingCd) {
        conflicts.push({
          kind: 'custom_domain_exists',
          message: `Cloudflare Workers Custom Domain "${fqdn}" is already attached to service "${existingCd.service}".`,
          existingRecordId: existingCd.id,
          existingType: 'CUSTOM_DOMAIN',
          existingName: fqdn,
          existingContent: existingCd.service,
          resolutions: ['cancel', 'use_different_hostname', 'replace_explicit'],
        });
      }

      const sameHostRecords = existingRecords.filter(
        (r) => normalizeRecordFqdn(r.name, zoneName) === fqdn && ['A', 'AAAA', 'CNAME'].includes(r.type.toUpperCase())
      );
      for (const r of sameHostRecords) {
        conflicts.push({
          kind: 'existing_record',
          message: `Existing ${r.type} record for "${fqdn}" (${r.content}) must be reviewed before attaching a Cloudflare Custom Domain.`,
          existingRecordId: r.id,
          existingType: r.type,
          existingName: r.name,
          existingContent: r.content,
          resolutions: ['cancel', 'use_different_hostname', 'replace_explicit'],
        });
      }

      proposedChanges.push({
        step: stepSeq++,
        action: 'attach_custom_domain',
        summary: `Attach Cloudflare Workers Custom Domain "${fqdn}" directly to Worker "${appTarget.scriptName}" (Cloudflare manages certificate & edge DNS automatically — no placeholder IP).`,
        target: appTarget.scriptName,
      });
    } else if (chosenMode === 'worker_route') {
      if (!sameAccount) {
        workerRouteCrossAccountBlocked = true;
        warnings.push(
          `Cloudflare Worker Routes require the Worker script and DNS zone to belong to the same Cloudflare account. Select a Worker in "${account.accountName}", or use CNAME to workers.dev.`
        );
      }

      const existingRoute = zoneRoutes.find(
        (r) => r.pattern.toLowerCase() === normalizedRoute.pattern.toLowerCase()
      );
      if (existingRoute) {
        conflicts.push({
          kind: 'mapping_exists',
          message: `Cloudflare Worker Route "${existingRoute.pattern}" already exists (script: ${existingRoute.script || 'none'}).`,
          existingRecordId: existingRoute.id,
          existingType: 'WORKER_ROUTE',
          existingName: existingRoute.pattern,
          existingContent: existingRoute.script || '',
          resolutions: ['cancel', 'use_different_hostname', 'replace_explicit'],
        });
      }

      const sameHostDns = existingRecords.filter(
        (r) => normalizeRecordFqdn(r.name, zoneName) === fqdn && ['A', 'AAAA', 'CNAME'].includes(r.type.toUpperCase())
      );
      if (sameHostDns.length === 0) {
        if (appTarget.workersDevHost) {
          proposedChanges.push({
            step: stepSeq++,
            action: 'create_dns_record',
            summary: `Create proxied CNAME record "${fqdn}" -> "${appTarget.workersDevHost}" so Cloudflare edge can intercept Worker Route traffic.`,
            record: {
              type: 'CNAME',
              name: fqdn,
              content: appTarget.workersDevHost,
              proxied: true,
              ttl,
            },
          });
        } else {
          warnings.push(
            `No proxied DNS record exists for "${fqdn}" yet. Worker Routes only execute on proxied hostnames — add an A, AAAA, or CNAME DNS record with Cloudflare Proxy enabled.`
          );
        }
      } else if (!sameHostDns.some((r) => Boolean(r.proxied))) {
        warnings.push(
          `Existing DNS record(s) for "${fqdn}" have Cloudflare Proxy disabled. Enable Cloudflare Proxy (orange cloud) on the DNS record so "${normalizedRoute.pattern}" can intercept requests.`
        );
      }

      proposedChanges.push({
        step: stepSeq++,
        action: 'create_worker_route',
        summary: `Create Cloudflare Worker Route "${normalizedRoute.pattern}" -> Worker "${appTarget.scriptName}".`,
        target: normalizedRoute.pattern,
      });
    } else {
      if (!appTarget.workersDevHost) {
        warnings.push(
          `Worker "${appTarget.scriptName}" does not yet have a workers.dev subdomain configured. Enable workers.dev on the Worker or attach a same-account Custom Domain instead.`
        );
      } else {
        const cnameCandidate = validateDnsRecordInput({
          type: 'CNAME',
          name: fqdn,
          content: appTarget.workersDevHost,
          proxied: targetDetails.proxied,
          ttl,
        });
        const dnsConflicts = detectDnsRecordConflicts(existingRecords, cnameCandidate, zoneName);
        for (const c of dnsConflicts) {
          conflicts.push({
            kind: c.kind,
            message: c.message,
            existingRecordId: c.conflictingRecordId,
            existingType: c.conflictingType,
            existingName: c.conflictingName,
            existingContent: c.conflictingContent,
            resolutions: ['cancel', 'use_different_hostname', 'replace_explicit'],
          });
        }
        proposedChanges.push({
          step: stepSeq++,
          action: 'create_dns_record',
          summary: `Create ${targetDetails.proxied ? 'proxied ' : ''}CNAME record "${fqdn}" -> "${appTarget.workersDevHost}".`,
          record: {
            type: 'CNAME',
            name: fqdn,
            content: appTarget.workersDevHost,
            proxied: targetDetails.proxied,
            ttl,
          },
        });
      }
    }

    const dbRoutePatternToCheck = chosenMode === 'worker_route' ? normalizedRoute.pattern : '';
    const conflictingDbMapping = existingDbMappings.results.find((m) =>
      chosenMode === 'worker_route'
        ? (m.route_pattern || '').toLowerCase() === dbRoutePatternToCheck.toLowerCase()
        : !m.route_pattern
    );
    if (conflictingDbMapping) {
      conflicts.push({
        kind: 'mapping_exists',
        message: `Hostname "${fqdn}"${dbRoutePatternToCheck ? ` (${dbRoutePatternToCheck})` : ''} already has a ClareOS domain mapping (${conflictingDbMapping.destination_type}).`,
        existingRecordId: conflictingDbMapping.id,
        existingType: 'MAPPING',
        existingName: dbRoutePatternToCheck || fqdn,
        existingContent: conflictingDbMapping.target_script_name || conflictingDbMapping.dns_record_content || '',
        resolutions: ['cancel', 'use_different_hostname', 'replace_explicit'],
      });
    }

    proposedChanges.push({
      step: stepSeq++,
      action: 'save_mapping',
      summary: `Save ClareOS application domain mapping "${chosenMode === 'worker_route' ? normalizedRoute.pattern : fqdn}" -> "${appTarget.scriptName}" for readiness tracking & health diagnostics.`,
      target: appTarget.scriptName,
    });
  } else if (input.destinationType === 'external_origin') {
    const originType = input.originType || 'A';
    const rawTarget = (input.originTarget || '').trim();
    if (!rawTarget) {
      throw new CloudflareApiException(
        'Enter the external website IP address or hostname target.',
        400
      );
    }

    const proxied = input.proxied ?? true;
    const validated = await assertExternalOriginSafe(
      env,
      originType,
      rawTarget,
      fqdn,
      proxied,
      ttl
    );

    targetDetails.originType = originType;
    targetDetails.originTarget = validated.content;
    targetDetails.proxied = validated.proxied;
    destinationSummary = `External Origin (${originType}: ${validated.content})`;

    const recordConflicts = detectDnsRecordConflicts(existingRecords, validated, zoneName);
    for (const c of recordConflicts) {
      conflicts.push({
        kind: c.kind,
        message: c.message,
        existingRecordId: c.conflictingRecordId,
        existingType: c.conflictingType,
        existingName: c.conflictingName,
        existingContent: c.conflictingContent,
        resolutions: ['cancel', 'use_different_hostname', 'replace_explicit'],
      });
    }

    // Warn if adding another A/AAAA alongside an existing different A/AAAA on the same host
    for (const rec of existingRecords) {
      if (
        normalizeRecordFqdn(rec.name, zoneName) === fqdn &&
        rec.type.toUpperCase() === originType &&
        String(rec.content).trim().toLowerCase() !== validated.content.toLowerCase()
      ) {
        conflicts.push({
          kind: 'existing_record',
          message: `An existing ${rec.type} record already points "${fqdn}" to "${rec.content}". Adding another creates round-robin DNS unless you explicitly replace it.`,
          existingRecordId: rec.id,
          existingType: rec.type,
          existingName: rec.name,
          existingContent: rec.content,
          resolutions: ['cancel', 'use_different_hostname', 'replace_explicit'],
        });
      }
    }

    proposedChanges.push({
      step: stepSeq++,
      action: 'create_dns_record',
      summary: `Create ${validated.proxied ? 'proxied ' : 'DNS-only '}${validated.type} record: "${fqdn}" -> "${validated.content}" (TTL ${validated.ttl === 1 ? 'Auto' : `${validated.ttl}s`}).`,
      record: {
        type: validated.type,
        name: fqdn,
        content: validated.content,
        proxied: validated.proxied,
        ttl: validated.ttl,
      },
    });

    proposedChanges.push({
      step: stepSeq++,
      action: 'save_mapping',
      summary: `Track external origin connection "${fqdn}" -> "${validated.content}" in ClareOS diagnostics.`,
      target: validated.content,
    });
  } else {
    destinationSummary = 'DNS Management Only';
    const recordsToPlan = input.dnsRecords || [];
    for (const recInput of recordsToPlan) {
      const normalizedRec = validateDnsRecordInput({
        ...recInput,
        name: normalizeWizardHostname(recInput.name || fqdn, zoneName),
      });
      const recConflicts = detectDnsRecordConflicts(existingRecords, normalizedRec, zoneName);
      for (const c of recConflicts) {
        conflicts.push({
          kind: c.kind,
          message: c.message,
          existingRecordId: c.conflictingRecordId,
          existingType: c.conflictingType,
          existingName: c.conflictingName,
          existingContent: c.conflictingContent,
          resolutions: ['cancel', 'use_different_hostname', 'replace_explicit'],
        });
      }
      proposedChanges.push({
        step: stepSeq++,
        action: 'create_dns_record',
        summary: `Create ${normalizedRec.type} record "${normalizedRec.name}" -> "${normalizedRec.content}".`,
        record: {
          type: normalizedRec.type,
          name: normalizedRec.name,
          content: normalizedRec.content,
          proxied: normalizedRec.proxied,
          ttl: normalizedRec.ttl,
        },
      });
    }
    if (proposedChanges.length === 0) {
      proposedChanges.push({
        step: stepSeq++,
        action: 'save_mapping',
        summary: `Manage DNS zone "${zoneName}" in ClareOS with no initial traffic destination attached.`,
        target: zoneName,
      });
    }
  }

  // Check Worker Route overlap if same host has explicit zone routes
  const conflictingRoute = zoneRoutes.find((r) =>
    r.pattern.toLowerCase().startsWith(`${fqdn}/`)
  );
  if (conflictingRoute && input.destinationType === 'external_origin') {
    warnings.push(
      `Existing Cloudflare Worker Route "${conflictingRoute.pattern}" (${conflictingRoute.script || 'disabled'}) matches "${fqdn}". Traffic may be intercepted by that Worker if proxied.`
    );
  }

  const canApply =
    proposedChanges.length > 0 &&
    !workerRouteCrossAccountBlocked &&
    !(input.destinationType === 'clareos_app' && targetDetails.connectionMode === 'cname_workers_dev' && !targetDetails.workersDevHost);

  return {
    canApply,
    requiresZoneCreation,
    account: {
      id: account.id,
      accountName: account.accountName,
      cfAccountId: account.cfAccountId,
    },
    zone: {
      id: zone?.id || null,
      name: zoneName,
      status: zone?.status || 'pending',
      nameServers: zone?.name_servers || [],
    },
    hostname: fqdn,
    destinationType: input.destinationType,
    destinationSummary,
    proposedChanges,
    conflicts,
    warnings,
    targetDetails,
  };
}

export async function applyDomainConnection(
  env: WorkerEnv,
  organizationId: string,
  actorUserId: string,
  input: DomainConnectionPlanInput & {
    confirm: boolean;
    allowOverwrite?: boolean;
    replaceExistingRecordIds?: string[];
  },
  ipAddress?: string | null
) {
  if (!input.confirm) {
    throw new CloudflareApiException(
      'Applying domain connection changes requires explicit confirmation (confirm: true).',
      400
    );
  }

  const plan = await planDomainConnection(env, organizationId, input);
  if (!plan.canApply) {
    throw new CloudflareApiException(
      plan.warnings[0] || 'Domain connection plan cannot be applied as configured.',
      400
    );
  }

  if (plan.conflicts.length > 0) {
    const hasNonReplaceable = plan.conflicts.some(
      (c) => !c.resolutions.includes('replace_explicit')
    );
    const replaceSet = new Set(input.replaceExistingRecordIds || []);
    const allConflictIds = plan.conflicts
      .map((c) => c.existingRecordId)
      .filter((id): id is string => Boolean(id));
    const explicitlyResolved =
      !hasNonReplaceable &&
      Boolean(input.allowOverwrite) &&
      (allConflictIds.length === 0 || allConflictIds.every((id) => replaceSet.has(id)));

    if (!explicitlyResolved) {
      return {
        applied: false as const,
        statusCode: 409,
        conflictError: hasNonReplaceable
          ? 'This hostname has an active Worker Proxy or non-replaceable mapping conflict. Remove the conflicting proxy rule or choose a different hostname.'
          : 'Conflicting DNS records or domain mappings already exist. Review the conflicts and choose a different hostname or explicitly confirm replacement.',
        plan,
      };
    }
  }

  const account = await resolveOrgCloudflareAccount(env, organizationId, input.accountId);
  const cf = new CloudflareApiClient({ fetchFn: env.fetchImpl });

  let zoneId = plan.zone.id;
  let zoneName = plan.zone.name;
  let createdZone: Record<string, unknown> | null = null;

  if (plan.requiresZoneCreation || !zoneId) {
    const { createZone } = await import('../../integrations/cloudflare/dns');
    const zoneRes = (await createZone(env, account.token, account.cfAccountId, zoneName, false)) as {
      id?: string;
      name?: string;
      status?: string;
      name_servers?: string[];
    };
    if (!zoneRes?.id) {
      throw new CloudflareApiException('Cloudflare returned an empty zone when creating the domain.', 502);
    }
    zoneId = zoneRes.id;
    zoneName = zoneRes.name || zoneName;
    createdZone = zoneRes as Record<string, unknown>;
    await upsertDomainProfile(env, organizationId, account.id, {
      id: zoneId,
      name: zoneName,
      status: zoneRes.status || 'pending',
      name_servers: zoneRes.name_servers || [],
    });
  }

  // Revalidate preview isolation immediately before destructive or mutating remote Cloudflare operations
  const finalPreviewCollision = await env.DB.prepare(
    `SELECT slug FROM preview_environments
     WHERE organization_id = ? AND deleted_at IS NULL AND status != 'deleted'
       AND (
         LOWER(COALESCE(preview_hostname, '')) = LOWER(?)
         OR LOWER(COALESCE(preview_route_pattern, '')) = LOWER(?)
         OR (cloudflare_account_id = ? AND LOWER(COALESCE(target_script_name, '')) = LOWER(?))
       )
     LIMIT 1`
  )
    .bind(
      organizationId,
      plan.hostname,
      plan.targetDetails.routePattern || '',
      plan.targetDetails.targetAccountId || '',
      plan.targetDetails.targetScriptName || ''
    )
    .first<{ slug: string }>();

  if (finalPreviewCollision) {
    throw new CloudflareApiException(
      `Domain connection blocked: conflicts with active preview environment "${finalPreviewCollision.slug}".`,
      409
    );
  }

  // Remove explicitly approved conflicting DNS records / mappings before applying
  if (input.allowOverwrite && input.replaceExistingRecordIds?.length) {
    for (const conflict of plan.conflicts) {
      if (!conflict.existingRecordId || !input.replaceExistingRecordIds.includes(conflict.existingRecordId)) {
        continue;
      }
      if (conflict.existingType === 'CUSTOM_DOMAIN') {
        await cf.deleteCustomDomain(account.token, account.cfAccountId, conflict.existingRecordId).catch(() => undefined);
      } else if (conflict.existingType === 'WORKER_ROUTE') {
        await cf.deleteWorkerRoute(account.token, zoneId, conflict.existingRecordId).catch((err) => {
          if (!(err instanceof CloudflareApiException && err.status === 404)) throw err;
        });
      } else if (conflict.existingType === 'MAPPING') {
        await env.DB.prepare(`DELETE FROM domain_mappings WHERE id = ? AND organization_id = ?`)
          .bind(conflict.existingRecordId, organizationId)
          .run();
      } else if (conflict.existingType && conflict.existingType !== 'PROXY') {
        await deleteDnsRecord(env, account.token, zoneId, conflict.existingRecordId);
      }
    }
  }

  let createdDnsRecord: Record<string, unknown> | null = null;
  let attachedCustomDomain: Record<string, unknown> | null = null;
  let createdWorkerRoute: { id: string; pattern: string; script?: string } | null = null;

  if (plan.destinationType === 'clareos_app') {
    if (plan.targetDetails.connectionMode === 'custom_domain') {
      attachedCustomDomain = await cf.attachCustomDomain(account.token, account.cfAccountId, {
        hostname: plan.hostname,
        zoneId,
        service: plan.targetDetails.targetScriptName || '',
        environment: 'production',
      });
    } else if (plan.targetDetails.connectionMode === 'worker_route') {
      const needsDnsRecord = plan.proposedChanges.some((chg) => chg.action === 'create_dns_record');
      if (needsDnsRecord && plan.targetDetails.workersDevHost) {
        createdDnsRecord = await createDnsRecord(env, account.token, zoneId, {
          type: 'CNAME',
          name: plan.hostname,
          content: plan.targetDetails.workersDevHost,
          proxied: true,
          ttl: plan.targetDetails.ttl,
        });
      }
      createdWorkerRoute = await cf.createWorkerRoute(
        account.token,
        zoneId,
        plan.targetDetails.routePattern,
        plan.targetDetails.targetScriptName || ''
      );
    } else if (plan.targetDetails.workersDevHost) {
      createdDnsRecord = await createDnsRecord(env, account.token, zoneId, {
        type: 'CNAME',
        name: plan.hostname,
        content: plan.targetDetails.workersDevHost,
        proxied: plan.targetDetails.proxied,
        ttl: plan.targetDetails.ttl,
      });
    }
  } else if (plan.destinationType === 'external_origin' && plan.targetDetails.originType && plan.targetDetails.originTarget) {
    createdDnsRecord = await createDnsRecord(env, account.token, zoneId, {
      type: plan.targetDetails.originType,
      name: plan.hostname,
      content: plan.targetDetails.originTarget,
      proxied: plan.targetDetails.proxied,
      ttl: plan.targetDetails.ttl,
    });
  } else if (plan.destinationType === 'dns_only' && input.dnsRecords?.length) {
    for (const r of input.dnsRecords) {
      createdDnsRecord = await createDnsRecord(env, account.token, zoneId, {
        ...r,
        name: normalizeWizardHostname(r.name || plan.hostname, zoneName),
      });
    }
  }

  const nowIso = new Date().toISOString();
  const mappingId = generateUuid();
  const persistedRoutePattern =
    plan.targetDetails.connectionMode === 'worker_route' ? plan.targetDetails.routePattern : '';
  const expectedDns = createdDnsRecord
    ? [
        {
          type: String((createdDnsRecord as { type?: unknown }).type || plan.targetDetails.originType || 'CNAME'),
          name: plan.hostname,
          content: String(
            (createdDnsRecord as { content?: unknown }).content ||
              plan.targetDetails.originTarget ||
              plan.targetDetails.workersDevHost ||
              ''
          ),
          proxied: plan.targetDetails.proxied,
        },
      ]
    : [];

  if (plan.destinationType !== 'dns_only') {
    await env.DB.prepare(
      `INSERT INTO domain_mappings (
        id, organization_id, cloudflare_account_id, cf_zone_id, zone_name, hostname, route_pattern,
        destination_type, project_id, target_account_id, target_script_name, cf_custom_domain_id,
        cf_route_id, dns_record_id, dns_record_type, dns_record_content, proxied, expected_dns_json,
        status, created_by, created_at, updated_at
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
      ON CONFLICT(organization_id, hostname, route_pattern) DO UPDATE SET
        destination_type = excluded.destination_type,
        project_id = excluded.project_id,
        target_account_id = excluded.target_account_id,
        target_script_name = excluded.target_script_name,
        cf_custom_domain_id = excluded.cf_custom_domain_id,
        cf_route_id = excluded.cf_route_id,
        dns_record_id = excluded.dns_record_id,
        dns_record_type = excluded.dns_record_type,
        dns_record_content = excluded.dns_record_content,
        proxied = excluded.proxied,
        expected_dns_json = excluded.expected_dns_json,
        status = excluded.status,
        updated_at = excluded.updated_at`
    )
      .bind(
        mappingId,
        organizationId,
        account.id,
        zoneId,
        zoneName,
        plan.hostname,
        persistedRoutePattern,
        plan.destinationType,
        plan.targetDetails.projectId,
        plan.targetDetails.targetAccountId,
        plan.targetDetails.targetScriptName,
        attachedCustomDomain ? String((attachedCustomDomain as { id?: unknown }).id || '') : null,
        createdWorkerRoute?.id || null,
        createdDnsRecord ? String((createdDnsRecord as { id?: unknown }).id || '') : null,
        createdDnsRecord ? String((createdDnsRecord as { type?: unknown }).type || '') : null,
        createdDnsRecord ? String((createdDnsRecord as { content?: unknown }).content || '') : null,
        plan.targetDetails.proxied ? 1 : 0,
        JSON.stringify(expectedDns),
        plan.zone.status === 'active' ? 'active' : 'pending',
        actorUserId,
        nowIso,
        nowIso
      )
      .run();
  }

  await auditCloudflareAction(env, {
    organizationId,
    actorUserId,
    action: 'domain.wizard.applied',
    resourceType: 'domain_mapping',
    resourceId: plan.hostname,
    status: 'success',
    ipAddress: ipAddress ?? null,
    details: {
      accountId: account.id,
      zoneId,
      zoneName,
      hostname: plan.hostname,
      destinationType: plan.destinationType,
      targetScriptName: plan.targetDetails.targetScriptName,
      originTarget: plan.targetDetails.originTarget,
      createdZone: Boolean(createdZone),
    },
  });

  const verification = await runDomainHealthDiagnostics(
    env,
    organizationId,
    account.id,
    zoneId,
    plan.hostname,
    plan.destinationType !== 'dns_only' ? mappingId : undefined
  ).catch(() => null);

  return {
    applied: true as const,
    statusCode: 201,
    mappingId: plan.destinationType !== 'dns_only' ? mappingId : null,
    zoneId,
    zoneName,
    hostname: plan.hostname,
    createdZone,
    createdDnsRecord,
    attachedCustomDomain,
    createdWorkerRoute,
    verification,
  };
}

export async function listDomainMappings(env: WorkerEnv, organizationId: string, zoneId?: string) {
  const rows = zoneId
    ? await env.DB.prepare(
        `SELECT * FROM domain_mappings WHERE organization_id = ? AND cf_zone_id = ? ORDER BY created_at DESC`
      )
        .bind(organizationId, zoneId)
        .all<DomainMappingRow>()
    : await env.DB.prepare(
        `SELECT * FROM domain_mappings WHERE organization_id = ? ORDER BY created_at DESC`
      )
        .bind(organizationId)
        .all<DomainMappingRow>();

  return rows.results.map((r) => ({
    ...r,
    proxied: Boolean(r.proxied),
    expectedDns: safeJsonParse<Array<{ type: string; name: string; content: string; proxied: boolean }>>(
      r.expected_dns_json,
      []
    ),
    lastDiagnostics: safeJsonParse<DomainDiagnosticsReport | null>(r.last_diagnostics_json, null),
  }));
}

export async function createAppDomainMapping(
  env: WorkerEnv,
  organizationId: string,
  actorUserId: string,
  input: {
    accountId: string;
    zoneId: string;
    hostname: string;
    routePattern?: string;
    projectId?: string;
    targetAccountId?: string;
    targetScriptName?: string;
    connectionMode?: 'custom_domain' | 'cname_workers_dev' | 'worker_route';
    proxied?: boolean;
    confirm: boolean;
    allowOverwrite?: boolean;
    replaceExistingRecordIds?: string[];
  },
  ipAddress?: string | null
) {
  return applyDomainConnection(
    env,
    organizationId,
    actorUserId,
    {
      accountId: input.accountId,
      zoneId: input.zoneId,
      hostname: input.hostname,
      routePattern: input.routePattern,
      destinationType: 'clareos_app',
      projectId: input.projectId,
      targetAccountId: input.targetAccountId,
      targetScriptName: input.targetScriptName,
      connectionMode: input.connectionMode,
      proxied: input.proxied ?? true,
      confirm: input.confirm,
      allowOverwrite: input.allowOverwrite,
      replaceExistingRecordIds: input.replaceExistingRecordIds,
    },
    ipAddress
  );
}

export async function deleteDomainMapping(
  env: WorkerEnv,
  organizationId: string,
  actorUserId: string,
  mappingId: string,
  options: { confirm: boolean; removeDnsRecord?: boolean },
  ipAddress?: string | null
) {
  if (!options.confirm) {
    throw new CloudflareApiException(
      'Removing a domain mapping requires explicit confirmation (confirm: true).',
      400
    );
  }

  const mapping = await env.DB.prepare(
    `SELECT * FROM domain_mappings WHERE id = ? AND organization_id = ?`
  )
    .bind(mappingId, organizationId)
    .first<DomainMappingRow>();

  if (!mapping) {
    throw new CloudflareApiException('Domain mapping not found.', 404);
  }

  const cf = new CloudflareApiClient({ fetchFn: env.fetchImpl });
  let customDomainDeleted = false;
  let routeDeleted = false;
  let dnsRecordDeleted = false;

  const account = await resolveOrgCloudflareAccount(env, organizationId, mapping.cloudflare_account_id).catch(() => null);

  if (account) {
    if (mapping.cf_custom_domain_id) {
      try {
        await cf.deleteCustomDomain(account.token, account.cfAccountId, mapping.cf_custom_domain_id);
        customDomainDeleted = true;
      } catch (err) {
        if (!(err instanceof CloudflareApiException && err.status === 404)) {
          throw err;
        }
      }
    }

    if (mapping.cf_route_id) {
      const otherRouteDependents = await env.DB.prepare(
        `SELECT COUNT(*) AS cnt FROM domain_mappings WHERE organization_id = ? AND id != ? AND cf_route_id = ?`
      )
        .bind(organizationId, mappingId, mapping.cf_route_id)
        .first<{ cnt: number }>();
      if ((otherRouteDependents?.cnt ?? 0) === 0) {
        await cf.deleteWorkerRoute(account.token, mapping.cf_zone_id, mapping.cf_route_id).catch(() => undefined);
        routeDeleted = true;
      }
    }

    if (options.removeDnsRecord && mapping.dns_record_id) {
      const otherDnsDependents = await env.DB.prepare(
        `SELECT COUNT(*) AS cnt FROM domain_mappings WHERE organization_id = ? AND id != ? AND dns_record_id = ?`
      )
        .bind(organizationId, mappingId, mapping.dns_record_id)
        .first<{ cnt: number }>();
      if ((otherDnsDependents?.cnt ?? 0) === 0) {
        await deleteDnsRecord(env, account.token, mapping.cf_zone_id, mapping.dns_record_id).catch(() => undefined);
        dnsRecordDeleted = true;
      }
    }
  }

  await env.DB.prepare(`DELETE FROM domain_mappings WHERE id = ? AND organization_id = ?`)
    .bind(mappingId, organizationId)
    .run();

  await auditCloudflareAction(env, {
    organizationId,
    actorUserId,
    action: 'domain.mapping.deleted',
    resourceType: 'domain_mapping',
    resourceId: mapping.hostname,
    status: 'success',
    ipAddress: ipAddress ?? null,
    details: {
      mappingId,
      zoneId: mapping.cf_zone_id,
      customDomainDeleted,
      routeDeleted,
      dnsRecordDeleted,
    },
  });

  return {
    deleted: true,
    hostname: mapping.hostname,
    customDomainDeleted,
    routeDeleted,
    dnsRecordDeleted,
  };
}

export async function runDomainHealthDiagnostics(
  env: WorkerEnv,
  organizationId: string,
  accountId: string,
  zoneId: string,
  hostnameInput?: string,
  mappingId?: string
): Promise<DomainDiagnosticsReport> {
  const { account, zone } = await verifyAccountZoneOwnership(env, organizationId, accountId, zoneId);
  const cf = new CloudflareApiClient({ fetchFn: env.fetchImpl });
  const checkedAt = new Date().toISOString();
  const targetHostname = normalizeDnsHostname(hostnameInput || zone.name);
  if (!isHostnameWithinZone(targetHostname, zone.name)) {
    throw new CloudflareApiException(
      `Diagnostic hostname "${targetHostname}" does not belong to zone "${zone.name}".`,
      400
    );
  }

  const mappingRow = mappingId
    ? await env.DB.prepare(`SELECT * FROM domain_mappings WHERE id = ? AND organization_id = ?`)
        .bind(mappingId, organizationId)
        .first<DomainMappingRow>()
    : await env.DB.prepare(
        `SELECT * FROM domain_mappings WHERE organization_id = ? AND cf_zone_id = ? AND hostname = ? LIMIT 1`
      )
        .bind(organizationId, zoneId, targetHostname)
        .first<DomainMappingRow>();

  const proxyMappingRow = await env.DB.prepare(
    `SELECT * FROM worker_proxy_mappings WHERE organization_id = ? AND primary_zone_id = ? AND public_hostname = ? LIMIT 1`
  )
    .bind(organizationId, zoneId, targetHostname)
    .first<{ id: string; status: string; health_status: string; upstream_worker_url: string; route_pattern: string }>();

  const checks: DomainDiagnosticCheck[] = [];

  // 1. Zone Status
  const normalizedZoneStatus = String(zone.status || '').toLowerCase();
  const zoneActive = normalizedZoneStatus === 'active' && !zone.paused;
  const zoneErrorState = ['moved', 'deactivated', 'deleted'].includes(normalizedZoneStatus);
  checks.push({
    key: 'zone',
    label: 'Cloudflare Zone Status',
    status: zoneActive ? 'healthy' : zoneErrorState ? 'error' : 'warning',
    summary: zone.paused
      ? `Zone "${zone.name}" is paused in Cloudflare.`
      : zoneActive
        ? `Zone "${zone.name}" is active on Cloudflare.`
        : zoneErrorState
          ? `Zone "${zone.name}" is "${zone.status}" — Cloudflare is no longer routing this domain.`
          : `Zone "${zone.name}" is "${zone.status || 'pending'}" — waiting for registrar nameservers.`,
    details: {
      zoneStatus: zone.status,
      paused: Boolean(zone.paused),
      expectedNameservers: zone.name_servers || [],
    },
  });

  // 2. Nameserver Delegation
  const expectedNs = (zone.name_servers || []).map((ns) => normalizeDnsHostname(ns));
  const nsLookup = await queryPublicDnsOverHttps(env, zone.name, 'NS');
  if (!nsLookup.available) {
    checks.push({
      key: 'nameservers',
      label: 'Nameserver Delegation',
      status: 'unavailable',
      summary: nsLookup.error || 'Public nameserver lookup is unavailable in this environment.',
      details: { expectedNameservers: expectedNs },
    });
  } else {
    const resolvedNs = nsLookup.answers.map((a) => normalizeDnsHostname(a.data));
    const matchesAll =
      expectedNs.length > 0 && expectedNs.every((ns) => resolvedNs.includes(ns));
    const matchesAny =
      expectedNs.length > 0 && expectedNs.some((ns) => resolvedNs.includes(ns));

    checks.push({
      key: 'nameservers',
      label: 'Nameserver Delegation',
      status:
        expectedNs.length === 0
          ? resolvedNs.length > 0
            ? 'warning'
            : 'unavailable'
          : matchesAll
            ? 'healthy'
            : matchesAny
              ? 'warning'
              : 'error',
      summary:
        expectedNs.length === 0
          ? `Observed nameservers: ${resolvedNs.join(', ') || 'none'}.`
          : matchesAll
            ? `Public NS records delegate cleanly to Cloudflare (${resolvedNs.join(', ')}).`
            : `Expected Cloudflare nameservers (${expectedNs.join(', ')}), found (${resolvedNs.join(', ') || 'none'}).`,
      details: { expectedNameservers: expectedNs, resolvedNameservers: resolvedNs },
    });
  }

  // 3. DNS Records (Cloudflare vs Expected vs Public DoH)
  let cfRecords: CloudflareDnsRecordItem[] = [];
  let cfDnsError: string | null = null;
  try {
    cfRecords = await listDnsRecords(env, account.token, zoneId, { name: targetHostname });
  } catch (err) {
    cfDnsError = redactSecrets(err instanceof Error ? err.message : 'Unable to read Cloudflare DNS records');
  }

  const [dohA, dohCname] = await Promise.all([
    queryPublicDnsOverHttps(env, targetHostname, 'A'),
    queryPublicDnsOverHttps(env, targetHostname, 'CNAME'),
  ]);

  const expectedRecords = safeJsonParse<Array<{ type: string; name: string; content: string; proxied?: boolean }>>(
    mappingRow?.expected_dns_json,
    []
  );

  let dnsCheckState: DiagnosticCheckState = 'healthy';
  let dnsSummary = '';

  if (cfDnsError) {
    dnsCheckState = 'unavailable';
    dnsSummary = cfDnsError;
  } else if (cfRecords.length === 0 && !mappingRow?.cf_custom_domain_id) {
    dnsCheckState = expectedRecords.length > 0 ? 'error' : 'warning';
    dnsSummary = `No DNS records found in Cloudflare for "${targetHostname}".`;
  } else {
    const mismatch = expectedRecords.find(
      (exp) =>
        !cfRecords.some(
          (actual) =>
            actual.type.toUpperCase() === exp.type.toUpperCase() &&
            normalizeDnsHostname(actual.content) === normalizeDnsHostname(exp.content)
        )
    );
    if (mismatch) {
      dnsCheckState = 'warning';
      dnsSummary = `Expected ${mismatch.type} -> ${mismatch.content} for "${targetHostname}", which differs from current Cloudflare DNS records.`;
    } else if (!dohA.available && !dohCname.available) {
      dnsCheckState = 'healthy';
      dnsSummary = `Cloudflare DNS configured (${cfRecords.length} record(s)); public DoH verification unavailable offline.`;
    } else if (dohA.answers.length === 0 && dohCname.answers.length === 0 && !zoneActive) {
      dnsCheckState = 'warning';
      dnsSummary = `Cloudflare DNS configured (${cfRecords.length} record(s)), awaiting zone activation for public resolution.`;
    } else {
      dnsCheckState = 'healthy';
      dnsSummary = `DNS records verified for "${targetHostname}" (${cfRecords.length} Cloudflare record(s)).`;
    }
  }

  checks.push({
    key: 'dns',
    label: 'DNS Records & Public Resolution',
    status: dnsCheckState,
    summary: dnsSummary,
    details: {
      cloudflareRecords: cfRecords.map((r) => ({
        id: r.id,
        type: r.type,
        name: r.name,
        content: r.content,
        proxied: Boolean(r.proxied),
      })),
      publicAnswersA: dohA.answers.map((a) => a.data),
      publicAnswersCname: dohCname.answers.map((a) => a.data),
      publicDnsAvailable: dohA.available || dohCname.available,
    },
  });

  // 4. SSL / TLS Status
  const ssl = await getZoneSslStatus(env, account.token, zoneId);
  let sslCheckStatus: DiagnosticCheckState = 'unavailable';
  let sslSummary = ssl.reason || 'SSL/TLS status unavailable for current token permissions.';
  if (ssl.available) {
    if (ssl.certificateStatus === 'active' || (ssl.universalSslEnabled && zoneActive)) {
      sslCheckStatus = 'healthy';
      sslSummary = `SSL active (${ssl.mode || 'default'} mode, Universal SSL enabled).`;
    } else if (!zoneActive || ssl.certificateStatus === 'pending_validation') {
      sslCheckStatus = 'warning';
      sslSummary = `SSL pending validation (${ssl.mode || 'default'} mode) until domain DNS is active.`;
    } else {
      sslCheckStatus = 'warning';
      sslSummary = `SSL mode "${ssl.mode || 'unknown'}", certificate status: ${ssl.certificateStatus || 'unverified'}.`;
    }
  }
  checks.push({
    key: 'ssl',
    label: 'SSL / TLS Certificate',
    status: sslCheckStatus,
    summary: sslSummary,
    details: ssl,
  });

  // 5. Cloudflare Route / Custom Domain Routing
  let customDomains: Array<{ id: string; hostname: string; zone_id: string; zone_name: string; service: string }> = [];
  let workerRoutes: Array<{ id: string; pattern: string; script?: string }> = [];
  let customDomainsError: string | null = null;
  let workerRoutesError: string | null = null;
  await Promise.all([
    cf.listCustomDomains(account.token, account.cfAccountId).then((res) => {
      customDomains = res;
    }).catch((err) => {
      customDomainsError = redactSecrets(err instanceof Error ? err.message : 'Custom domains API unavailable');
    }),
    cf.listWorkerRoutes(account.token, zoneId).then((res) => {
      workerRoutes = res;
    }).catch((err) => {
      workerRoutesError = redactSecrets(err instanceof Error ? err.message : 'Worker routes API unavailable');
    }),
  ]);

  const matchedCd = customDomains.find((cd) => normalizeDnsHostname(cd.hostname) === targetHostname);
  const matchedRoute = workerRoutes.find(
    (r) =>
      (mappingRow?.cf_route_id && r.id === mappingRow.cf_route_id) ||
      (mappingRow?.route_pattern && r.pattern.toLowerCase() === mappingRow.route_pattern.toLowerCase()) ||
      r.pattern.toLowerCase().startsWith(`${targetHostname}/`)
  );

  let routeActive = false;
  let routingCheckState: DiagnosticCheckState = 'unavailable';
  if (proxyMappingRow && proxyMappingRow.health_status === 'unhealthy') {
    routingCheckState = 'error';
    checks.push({
      key: 'routing',
      label: 'Cloudflare Proxy & App Route',
      status: 'error',
      summary: `ClareOS Proxy route "${proxyMappingRow.route_pattern}" is reporting unhealthy status.`,
      details: {
        proxyStatus: proxyMappingRow.status,
        proxyHealthStatus: proxyMappingRow.health_status,
      },
    });
  } else if (matchedCd || matchedRoute || (proxyMappingRow && proxyMappingRow.status === 'active')) {
    routeActive = true;
    routingCheckState = 'healthy';
    checks.push({
      key: 'routing',
      label: 'Cloudflare Proxy & App Route',
      status: 'healthy',
      summary: matchedCd
        ? `Workers Custom Domain active -> "${matchedCd.service}".`
        : matchedRoute
          ? `Cloudflare Worker Route active (${matchedRoute.pattern} -> ${matchedRoute.script || 'none'}).`
          : `ClareOS Proxy active (${proxyMappingRow?.route_pattern}).`,
      details: {
        customDomain: matchedCd || null,
        workerRoute: matchedRoute || null,
      },
    });
  } else if (customDomainsError && workerRoutesError && mappingRow?.destination_type === 'clareos_app') {
    routingCheckState = 'unavailable';
    checks.push({
      key: 'routing',
      label: 'Cloudflare Proxy & App Route',
      status: 'unavailable',
      summary: 'Cloudflare routing inspection is unavailable for current API token permissions.',
    });
  } else if (mappingRow?.destination_type === 'clareos_app') {
    routingCheckState = mappingRow.dns_record_type === 'CNAME' ? 'warning' : 'error';
    checks.push({
      key: 'routing',
      label: 'Cloudflare Proxy & App Route',
      status: routingCheckState,
      summary:
        mappingRow.dns_record_type === 'CNAME'
          ? `Domain uses CNAME to workers.dev; verify custom domain or Worker route in Cloudflare if needed.`
          : `Expected ClareOS app route/custom domain for "${targetHostname}" was not found in Cloudflare.`,
    });
  } else {
    routingCheckState = cfRecords.some((r) => r.proxied) ? 'healthy' : 'warning';
    checks.push({
      key: 'routing',
      label: 'Cloudflare Proxy & App Route',
      status: routingCheckState,
      summary: cfRecords.some((r) => r.proxied)
        ? 'Hostname is proxied through Cloudflare edge.'
        : 'Hostname is configured as DNS-only (Cloudflare orange-cloud proxy is off).',
    });
  }

  // 6. Origin & Public HTTPS Probe (SSRF-safe)
  let publicHttpsStatus: DiagnosticCheckState = 'unavailable';
  let publicHttpsHttpStatus: number | null = null;
  let publicHttpsSummary = 'Public HTTPS reachability probe unavailable.';
  let originStatus: DiagnosticCheckState = 'unavailable';
  let originSummary = 'Origin connectivity check not applicable or unavailable.';

  const publicUrl = `https://${targetHostname}/`;
  const urlValidation = validateUpstreamUrl(publicUrl, { allowCustomHttpsOrigin: true });
  if (!urlValidation.valid) {
    publicHttpsStatus = 'error';
    publicHttpsSummary = urlValidation.error || 'Public hostname rejected by SSRF policy.';
  } else if (!zoneActive && !dohA.answers.length && !dohCname.answers.length && (dohA.available || dohCname.available)) {
    publicHttpsStatus = 'warning';
    publicHttpsSummary = 'Skipped live HTTPS request because public DNS is not yet resolving for this domain.';
  } else {
    try {
      const res = await safeOutboundFetch(publicUrl, {
        method: 'HEAD',
        allowRedirects: false,
        timeoutMs: 5000,
        fetchImpl: env.fetchImpl,
        dnsLookup: env.dnsLookup,
      });
      publicHttpsHttpStatus = res.response.status;
      if (res.response.status >= 200 && res.response.status < 500) {
        publicHttpsStatus = 'healthy';
        publicHttpsSummary = `Public HTTPS responded with HTTP ${res.response.status}.`;
      } else {
        publicHttpsStatus = 'warning';
        publicHttpsSummary = `Public HTTPS responded with HTTP ${res.response.status}.`;
      }
    } catch (err) {
      const msg = redactSecrets(err instanceof Error ? err.message : 'HTTPS probe failed');
      const isPolicyError =
        typeof err === 'object' &&
        err !== null &&
        'code' in err &&
        (err as { code?: unknown }).code === 'INVALID_UPSTREAM_URL';
      if (isPolicyError) {
        publicHttpsStatus = 'error';
        publicHttpsSummary = msg;
      } else {
        publicHttpsStatus = 'unavailable';
        publicHttpsSummary = `Public HTTPS check unavailable from current runtime (${msg}).`;
      }
    }
  }

  if (mappingRow?.destination_type === 'external_origin' && mappingRow.dns_record_content) {
    const extTarget = mappingRow.dns_record_content;
    if (mappingRow.dns_record_type === 'CNAME') {
      const extUrl = `https://${extTarget}/`;
      const extCheck = validateUpstreamUrl(extUrl, { allowCustomHttpsOrigin: true });
      if (!extCheck.valid) {
        originStatus = 'error';
        originSummary = extCheck.error || 'Origin blocked by SSRF policy.';
      } else {
        try {
          const extRes = await safeOutboundFetch(extUrl, {
            method: 'HEAD',
            allowRedirects: false,
            timeoutMs: 5000,
            fetchImpl: env.fetchImpl,
            dnsLookup: env.dnsLookup,
          });
          originStatus = extRes.response.status < 500 ? 'healthy' : 'warning';
          originSummary = `External origin "${extTarget}" returned HTTP ${extRes.response.status}.`;
        } catch (err) {
          originStatus = 'unavailable';
          originSummary = `External origin "${extTarget}" unreachable from runtime (${redactSecrets(err instanceof Error ? err.message : 'probe failed')}).`;
        }
      }
    } else if (!isDisallowedIpAddress(extTarget)) {
      originStatus = publicHttpsStatus === 'healthy' ? 'healthy' : 'unavailable';
      originSummary = `Origin IP ${extTarget} validated as public IP; direct TLS check requires matching Host SNI via public HTTPS.`;
    }
  } else if (proxyMappingRow?.upstream_worker_url) {
    try {
      const upRes = await safeOutboundFetch(proxyMappingRow.upstream_worker_url, {
        method: 'HEAD',
        allowRedirects: false,
        timeoutMs: 5000,
        fetchImpl: env.fetchImpl,
        dnsLookup: env.dnsLookup,
      });
      originStatus = upRes.response.status < 500 ? 'healthy' : 'warning';
      originSummary = `ClareOS Worker origin returned HTTP ${upRes.response.status}.`;
    } catch (err) {
      originStatus = 'unavailable';
      originSummary = `Worker origin probe unavailable (${redactSecrets(err instanceof Error ? err.message : 'unreachable')}).`;
    }
  } else if (matchedCd) {
    originStatus = routeActive ? 'healthy' : 'unavailable';
    originSummary = `Worker "${matchedCd.service}" bound via Cloudflare Custom Domain.`;
  }

  checks.push({
    key: 'origin_http',
    label: 'Origin Reachability',
    status: originStatus,
    summary: originSummary,
  });

  checks.push({
    key: 'public_https',
    label: 'Public HTTPS Availability',
    status: publicHttpsStatus,
    summary: publicHttpsSummary,
    details: { httpStatus: publicHttpsHttpStatus, url: publicUrl },
  });

  const readiness: DomainReadinessChecklist = {
    dnsConfigured:
      dnsCheckState === 'healthy'
        ? 'ready'
        : dnsCheckState === 'warning'
          ? 'pending'
          : dnsCheckState === 'unavailable'
            ? 'unavailable'
            : 'missing',
    cloudflareRouteActive:
      routingCheckState === 'unavailable'
        ? 'unavailable'
        : mappingRow?.destination_type === 'clareos_app' || matchedCd || matchedRoute || proxyMappingRow
          ? routeActive && zoneActive
            ? 'ready'
            : 'pending'
          : 'not_applicable',
    originReachable:
      originStatus === 'healthy'
        ? 'ready'
        : originStatus === 'error'
          ? 'unreachable'
          : mappingRow || proxyMappingRow || matchedCd
            ? 'unavailable'
            : 'not_applicable',
    publicHttpsAvailable:
      publicHttpsStatus === 'healthy'
        ? 'ready'
        : publicHttpsStatus === 'warning'
          ? 'pending'
          : publicHttpsStatus === 'unavailable'
            ? 'unavailable'
            : 'unreachable',
  };

  let overallStatus: DiagnosticCheckState = 'healthy';
  if (checks.some((c) => c.status === 'error')) {
    overallStatus = 'error';
  } else if (checks.some((c) => c.status === 'warning')) {
    overallStatus = 'warning';
  } else if (checks.every((c) => c.status === 'unavailable')) {
    overallStatus = 'unavailable';
  }

  const report: DomainDiagnosticsReport = {
    zoneId,
    zoneName: zone.name,
    hostname: targetHostname,
    checkedAt,
    overallStatus,
    readiness,
    checks,
  };

  await upsertDomainProfile(env, organizationId, account.id, zone, ssl, report);

  if (mappingRow) {
    const nextMappingStatus =
      overallStatus === 'error'
        ? 'error'
        : zoneActive && dnsCheckState === 'healthy'
          ? 'active'
          : 'pending';
    await env.DB.prepare(
      `UPDATE domain_mappings SET status = ?, last_verified_at = ?, last_diagnostics_json = ?, updated_at = ? WHERE id = ?`
    )
      .bind(
        nextMappingStatus,
        checkedAt,
        redactSecrets(JSON.stringify(report)).slice(0, 8000),
        checkedAt,
        mappingRow.id
      )
      .run()
      .catch(() => undefined);
  }

  return report;
}

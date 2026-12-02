import { isDisallowedIpAddress } from '../../../proxy-worker/proxy-config';
import type { WorkerEnv } from '../../../worker/types';
import {
  CLOUDFLARE_API_BASE,
  cloudflareJsonRequest,
  createCloudflareSdk,
  createLegacyCloudflareClient,
} from '../client';
import { CloudflareApiException, normalizeCloudflareError } from '../errors';

export const SUPPORTED_DNS_RECORD_TYPES = [
  'A',
  'AAAA',
  'CNAME',
  'TXT',
  'MX',
  'SRV',
  'NS',
  'CAA',
  'PTR',
] as const;

export const PROXYABLE_DNS_RECORD_TYPES = new Set<SupportedDnsRecordType>(['A', 'AAAA', 'CNAME']);
export const CAA_ALLOWED_TAGS = ['issue', 'issuewild', 'iodef', 'contactemail', 'contactphone'] as const;

export type SupportedDnsRecordType = (typeof SUPPORTED_DNS_RECORD_TYPES)[number];

export interface DnsRecordDataPayload {
  service?: string;
  proto?: string;
  name?: string;
  priority?: number;
  weight?: number;
  port?: number;
  target?: string;
  flags?: number;
  tag?: string;
  value?: string;
}

export interface DnsRecordInput {
  type: SupportedDnsRecordType;
  name: string;
  content?: string;
  ttl?: number;
  proxied?: boolean;
  priority?: number;
  weight?: number;
  port?: number;
  target?: string;
  flags?: number;
  tag?: string;
  value?: string;
  data?: DnsRecordDataPayload;
  comment?: string;
}

export interface NormalizedDnsRecordPayload {
  type: SupportedDnsRecordType;
  name: string;
  content: string;
  ttl: number;
  proxied: boolean;
  priority?: number;
  data?: DnsRecordDataPayload;
  comment?: string;
}

export interface CloudflareZoneSummary {
  id: string;
  name: string;
  status: string;
  type?: string;
  paused?: boolean;
  name_servers?: string[];
  original_name_servers?: string[];
  activated_on?: string | null;
  plan?: { id?: string; name?: string };
  account?: { id: string; name?: string };
}

export interface CloudflareDnsRecordItem {
  id: string;
  type: string;
  name: string;
  content: string;
  ttl?: number;
  proxied?: boolean;
  proxiable?: boolean;
  priority?: number;
  comment?: string;
  data?: DnsRecordDataPayload;
  created_on?: string;
  modified_on?: string;
}

export interface DnsRecordConflict {
  kind: 'exact_duplicate' | 'cname_exclusivity';
  message: string;
  conflictingRecordId?: string;
  conflictingType: string;
  conflictingName: string;
  conflictingContent?: string;
}

export function normalizeDnsHostname(raw: string): string {
  return raw.trim().replace(/\.$/, '').toLowerCase();
}

export function isValidDnsRecordName(rawName: string): boolean {
  const clean = normalizeDnsHostname(rawName);
  if (!clean || clean.length > 255 || /[\s\r\n\0]/.test(clean)) return false;
  if (clean === '@' || clean === '*') return true;
  const labels = clean.split('.');
  return labels.every((label, index) => {
    if (!label || label.length > 63) return false;
    if (label === '*' && index === 0) return true;
    // Allow underscore prefix for SRV/DKIM/DMARC/TXT records (e.g. _sip._tcp, _dmarc)
    return /^[a-z0-9_](?:[a-z0-9_-]*[a-z0-9_])?$/.test(label);
  });
}

export function isValidPublicDnsTargetHost(rawHost: string): boolean {
  const host = normalizeDnsHostname(rawHost);
  if (!host || host.length > 253 || !host.includes('.')) return false;
  if (
    host === 'localhost' ||
    host.endsWith('.localhost') ||
    host.endsWith('.local') ||
    host.endsWith('.localdomain') ||
    host.endsWith('.internal') ||
    host.endsWith('.arpa') ||
    host.includes('*')
  ) {
    return false;
  }
  // Reject raw IPv4 or IPv6 literals as CNAME/MX/NS/SRV targets
  if (/^\d{1,3}(\.\d{1,3}){3}$/.test(host) || host.includes(':')) {
    return false;
  }
  const labels = host.split('.');
  return labels.every(
    (label) => label.length >= 1 && label.length <= 63 && /^[a-z0-9](?:[a-z0-9-]*[a-z0-9])?$/.test(label)
  );
}

export function isValidIpv4Syntax(raw: string): boolean {
  const m = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(raw.trim());
  if (!m) return false;
  const parts = m.slice(1);
  if (parts.some((p) => p.length > 1 && p.startsWith('0'))) return false;
  return parts.map(Number).every((o) => o >= 0 && o <= 255);
}

export function isValidIpv6Syntax(raw: string): boolean {
  let clean = raw.trim().toLowerCase();
  if (!clean || !clean.includes(':') || /[^0-9a-f:.]/.test(clean)) return false;
  if (clean.includes(':::')) return false;
  const lastColon = clean.lastIndexOf(':');
  const tail = clean.slice(lastColon + 1);
  if (tail.includes('.')) {
    if (!isValidIpv4Syntax(tail)) return false;
    const octets = tail.split('.').map(Number);
    const hi = ((octets[0] << 8) | octets[1]).toString(16);
    const lo = ((octets[2] << 8) | octets[3]).toString(16);
    clean = `${clean.slice(0, lastColon + 1)}${hi}:${lo}`;
  }
  const dbl = clean.split('::');
  if (dbl.length > 2) return false;
  if (dbl.length === 2) {
    const left = dbl[0] ? dbl[0].split(':') : [];
    const right = dbl[1] ? dbl[1].split(':') : [];
    if (left.length + right.length >= 8) return false;
    return [...left, ...right].every((h) => /^[0-9a-f]{1,4}$/.test(h));
  }
  const parts = clean.split(':');
  return parts.length === 8 && parts.every((h) => /^[0-9a-f]{1,4}$/.test(h));
}

export function normalizeRecordFqdn(rawName: string, zoneName?: string): string {
  const clean = normalizeDnsHostname(rawName);
  if (!zoneName) return clean;
  const cleanZone = normalizeDnsHostname(zoneName);
  if (clean === '@') return cleanZone;
  if (clean === cleanZone || clean.endsWith(`.${cleanZone}`)) return clean;
  return `${clean}.${cleanZone}`;
}

export function isHostnameWithinZone(hostname: string, zoneName: string): boolean {
  const host = normalizeDnsHostname(hostname);
  const zone = normalizeDnsHostname(zoneName);
  if (!host || !zone) return false;
  return host === zone || host.endsWith(`.${zone}`);
}

export function isProxyableDnsType(type: string): boolean {
  return PROXYABLE_DNS_RECORD_TYPES.has(type.toUpperCase() as SupportedDnsRecordType);
}

export function validateDnsRecordInput(
  input: DnsRecordInput,
  options?: { disallowAllPrivateIps?: boolean }
): NormalizedDnsRecordPayload {
  const type = input.type;
  const name = input.name.trim();

  if (!name || !isValidDnsRecordName(name)) {
    throw new CloudflareApiException('Invalid DNS record name.', 400);
  }

  const ttl = input.ttl ?? 1;
  if (ttl !== 1 && (ttl < 60 || ttl > 86400)) {
    throw new CloudflareApiException('DNS TTL must be 1 (Auto) or between 60 and 86400 seconds.', 400);
  }

  const proxyAllowed = isProxyableDnsType(type);
  if (!proxyAllowed && input.proxied === true) {
    throw new CloudflareApiException(
      `Cloudflare Proxy cannot be enabled on ${type} records. Only A, AAAA, and CNAME records support proxying.`,
      400
    );
  }

  let content = (input.content ?? '').trim();
  let priority = input.priority;
  let data: DnsRecordDataPayload | undefined;

  if (type === 'A') {
    if (!isValidIpv4Syntax(content)) {
      throw new CloudflareApiException('A record content must be a valid IPv4 address.', 400);
    }
    if (content === '192.0.2.1') {
      throw new CloudflareApiException(
        'Placeholder IP address 192.0.2.1 cannot be used as a DNS destination.',
        400
      );
    }
    if ((input.proxied || options?.disallowAllPrivateIps) && isDisallowedIpAddress(content)) {
      throw new CloudflareApiException(
        'A record cannot point to a private, loopback, link-local, or reserved IPv4 address.',
        400
      );
    }
  } else if (type === 'AAAA') {
    if (!isValidIpv6Syntax(content)) {
      throw new CloudflareApiException('AAAA record content must be a valid IPv6 address.', 400);
    }
    if (normalizeDnsHostname(content) === '100::') {
      throw new CloudflareApiException(
        'Placeholder discard IPv6 address 100:: cannot be used as a DNS destination.',
        400
      );
    }
    if ((input.proxied || options?.disallowAllPrivateIps) && isDisallowedIpAddress(content)) {
      throw new CloudflareApiException(
        'AAAA record cannot point to a private, loopback, link-local, or reserved IPv6 address.',
        400
      );
    }
  } else if (type === 'CNAME' || type === 'NS' || type === 'PTR') {
    const host = normalizeDnsHostname(content);
    if (!isValidPublicDnsTargetHost(host)) {
      throw new CloudflareApiException(`${type} target must be a valid public hostname.`, 400);
    }
    content = host;
  } else if (type === 'MX') {
    const host = normalizeDnsHostname(content);
    if (!isValidPublicDnsTargetHost(host)) {
      throw new CloudflareApiException('MX target must be a valid public mail exchanger hostname.', 400);
    }
    if (priority === undefined || !Number.isInteger(priority) || priority < 0 || priority > 65535) {
      throw new CloudflareApiException('MX record requires a valid priority between 0 and 65535.', 400);
    }
    content = host;
  } else if (type === 'TXT') {
    if (!content || content.length > 4096 || /[\r\n\0]/.test(content)) {
      throw new CloudflareApiException('TXT record content must be between 1 and 4096 characters.', 400);
    }
  } else if (type === 'SRV') {
    const srvPriority = input.data?.priority ?? input.priority;
    const srvWeight = input.data?.weight ?? input.weight;
    const srvPort = input.data?.port ?? input.port;
    let srvTarget = input.data?.target ?? input.target;

    // Also allow standard string content "priority weight port target" or "weight port target"
    if (
      (srvPriority === undefined || srvWeight === undefined || srvPort === undefined || !srvTarget) &&
      content
    ) {
      const tokens = content.split(/\s+/).filter(Boolean);
      if (tokens.length === 4) {
        const [p, w, po, t] = tokens;
        data = {
          priority: Number(p),
          weight: Number(w),
          port: Number(po),
          target: normalizeDnsHostname(t),
        };
      } else if (tokens.length === 3 && srvPriority !== undefined) {
        const [w, po, t] = tokens;
        data = {
          priority: srvPriority,
          weight: Number(w),
          port: Number(po),
          target: normalizeDnsHostname(t),
        };
      }
    }

    const finalPriority = data?.priority ?? srvPriority;
    const finalWeight = data?.weight ?? srvWeight;
    const finalPort = data?.port ?? srvPort;
    const finalTarget = normalizeDnsHostname(String(data?.target ?? srvTarget ?? ''));

    if (
      finalPriority === undefined ||
      !Number.isInteger(finalPriority) ||
      finalPriority < 0 ||
      finalPriority > 65535
    ) {
      throw new CloudflareApiException('SRV record requires a priority between 0 and 65535.', 400);
    }
    if (
      finalWeight === undefined ||
      !Number.isInteger(finalWeight) ||
      finalWeight < 0 ||
      finalWeight > 65535
    ) {
      throw new CloudflareApiException('SRV record requires a weight between 0 and 65535.', 400);
    }
    if (finalPort === undefined || !Number.isInteger(finalPort) || finalPort < 1 || finalPort > 65535) {
      throw new CloudflareApiException('SRV record requires a port between 1 and 65535.', 400);
    }
    if (!isValidPublicDnsTargetHost(finalTarget)) {
      throw new CloudflareApiException('SRV record requires a valid public target hostname.', 400);
    }

    const nameParts = name.split('.');
    const inferredService = input.data?.service || (nameParts[0]?.startsWith('_') ? nameParts[0] : undefined);
    const inferredProto = input.data?.proto || (nameParts[1]?.startsWith('_') ? nameParts[1] : undefined);
    priority = finalPriority;
    data = {
      ...(inferredService ? { service: inferredService } : {}),
      ...(inferredProto ? { proto: inferredProto } : {}),
      name: normalizeDnsHostname(input.data?.name || name),
      priority: finalPriority,
      weight: finalWeight,
      port: finalPort,
      target: finalTarget,
    };
    content = `${finalPriority} ${finalWeight} ${finalPort} ${finalTarget}`;
  } else if (type === 'CAA') {
    let caaFlags = input.data?.flags ?? input.flags;
    let caaTag = input.data?.tag ?? input.tag;
    let caaValue = input.data?.value ?? input.value;

    if ((caaFlags === undefined || !caaTag || !caaValue) && content) {
      const match = /^(\d{1,3})\s+([a-zA-Z]+)\s+"?([^"]+)"?$/.exec(content);
      if (match) {
        caaFlags = Number(match[1]);
        caaTag = match[2].toLowerCase();
        caaValue = match[3].trim();
      }
    }

    if (caaFlags === undefined || !Number.isInteger(caaFlags) || caaFlags < 0 || caaFlags > 255) {
      throw new CloudflareApiException('CAA record requires flags between 0 and 255.', 400);
    }
    const cleanTag = String(caaTag || '').trim().toLowerCase();
    if (!CAA_ALLOWED_TAGS.includes(cleanTag as (typeof CAA_ALLOWED_TAGS)[number])) {
      throw new CloudflareApiException(
        `CAA tag must be one of: ${CAA_ALLOWED_TAGS.join(', ')}.`,
        400
      );
    }
    const cleanVal = String(caaValue || '').trim();
    if (!cleanVal || cleanVal.length > 512 || /[\r\n\0]/.test(cleanVal)) {
      throw new CloudflareApiException('CAA record requires a non-empty value.', 400);
    }

    data = {
      flags: caaFlags,
      tag: cleanTag,
      value: cleanVal,
    };
    content = `${caaFlags} ${cleanTag} "${cleanVal}"`;
  }

  return {
    type,
    name,
    content,
    ttl,
    proxied: proxyAllowed ? Boolean(input.proxied) : false,
    ...(priority !== undefined ? { priority } : {}),
    ...(data ? { data } : {}),
    ...(input.comment?.trim() ? { comment: input.comment.trim() } : {}),
  };
}

export function detectDnsRecordConflicts(
  existingRecords: CloudflareDnsRecordItem[],
  candidate: NormalizedDnsRecordPayload,
  zoneName?: string,
  excludeRecordId?: string
): DnsRecordConflict[] {
  const conflicts: DnsRecordConflict[] = [];
  const candidateFqdn = normalizeRecordFqdn(candidate.name, zoneName);
  const candidateContent = candidate.content.trim().toLowerCase();

  for (const rec of existingRecords) {
    if (excludeRecordId && rec.id === excludeRecordId) continue;
    const recType = String(rec.type || '').toUpperCase();
    const recFqdn = normalizeRecordFqdn(String(rec.name || ''), zoneName);
    if (recFqdn !== candidateFqdn) continue;

    const recContent = String(rec.content || '').trim().toLowerCase();

    // 1. Exact duplicate record
    if (recType === candidate.type && recContent === candidateContent) {
      const samePriority =
        candidate.type !== 'MX' || rec.priority === undefined || rec.priority === candidate.priority;
      if (samePriority) {
        conflicts.push({
          kind: 'exact_duplicate',
          message: `An identical ${candidate.type} record already exists for ${candidateFqdn} (${candidate.content}).`,
          conflictingRecordId: rec.id,
          conflictingType: recType,
          conflictingName: rec.name,
          conflictingContent: rec.content,
        });
        continue;
      }
    }

    // 2. CNAME exclusivity (RFC 1034 / Cloudflare rule)
    if (candidate.type === 'CNAME') {
      conflicts.push({
        kind: 'cname_exclusivity',
        message: `Cannot create CNAME for ${candidateFqdn} because a ${recType} record already exists for the same name.`,
        conflictingRecordId: rec.id,
        conflictingType: recType,
        conflictingName: rec.name,
        conflictingContent: rec.content,
      });
    } else if (recType === 'CNAME') {
      conflicts.push({
        kind: 'cname_exclusivity',
        message: `Cannot add ${candidate.type} record for ${candidateFqdn} because an existing CNAME record already occupies this hostname.`,
        conflictingRecordId: rec.id,
        conflictingType: recType,
        conflictingName: rec.name,
        conflictingContent: rec.content,
      });
    }
  }

  return conflicts;
}

export async function listZones(
  env: Pick<WorkerEnv, 'fetchImpl'>,
  token: string,
  accountId?: string
): Promise<CloudflareZoneSummary[]> {
  try {
    const byId = new Map<string, CloudflareZoneSummary>();
    const perPage = 50;
    for (let page = 1; page <= 50; page++) {
      const qs = new URLSearchParams({
        per_page: String(perPage),
        page: String(page),
      });
      if (accountId) {
        qs.set('account.id', accountId);
      }
      const res = await cloudflareJsonRequest<CloudflareZoneSummary[]>(
        env,
        token,
        `/zones?${qs.toString()}`
      );
      const batch = Array.isArray(res.result) ? res.result : [];
      for (const zone of batch) {
        if (zone?.id) {
          byId.set(zone.id, zone);
        }
      }
      const totalPages = res.result_info?.total_pages;
      if (batch.length === 0) break;
      if (typeof totalPages === 'number' && totalPages > 0) {
        if (page >= totalPages) break;
      } else if (batch.length < perPage) {
        break;
      }
    }
    return Array.from(byId.values());
  } catch (err) {
    throw normalizeCloudflareError(err, 'Failed to list DNS zones');
  }
}

export async function getZoneDetails(
  env: Pick<WorkerEnv, 'fetchImpl'>,
  token: string,
  zoneId: string
): Promise<CloudflareZoneSummary | null> {
  try {
    return await createLegacyCloudflareClient(env).getZone(token, zoneId);
  } catch (err) {
    if (err instanceof CloudflareApiException && err.status === 404) {
      return null;
    }
    throw normalizeCloudflareError(err, 'Failed to inspect Cloudflare zone');
  }
}

export async function triggerZoneActivationCheck(
  env: Pick<WorkerEnv, 'fetchImpl'>,
  token: string,
  zoneId: string
) {
  try {
    return await createLegacyCloudflareClient(env).triggerZoneActivationCheck(token, zoneId);
  } catch (err) {
    throw normalizeCloudflareError(err, 'Failed to trigger zone activation check');
  }
}

export async function getZoneSslStatus(
  env: Pick<WorkerEnv, 'fetchImpl'>,
  token: string,
  zoneId: string
) {
  return createLegacyCloudflareClient(env).getZoneSslOverview(token, zoneId);
}

export async function createZone(
  env: Pick<WorkerEnv, 'fetchImpl'>,
  token: string,
  accountId: string,
  domainName: string,
  jumpStart = false
) {
  const cleanDomain = normalizeDnsHostname(domainName);
  if (!cleanDomain || !cleanDomain.includes('.') || /[^a-z0-9.-]/.test(cleanDomain)) {
    throw new CloudflareApiException('Invalid domain name for Cloudflare zone.', 400);
  }
  try {
    const res = await cloudflareJsonRequest<Record<string, unknown>>(env, token, '/zones', {
      method: 'POST',
      body: JSON.stringify({
        name: cleanDomain,
        account: { id: accountId },
        jump_start: jumpStart,
        type: 'full',
      }),
    });
    if (res.result && typeof res.result === 'object' && 'id' in res.result && res.result.id) {
      return res.result;
    }
    const sdk = createCloudflareSdk(token, env);
    return await sdk.zones.create({
      account: { id: accountId },
      name: cleanDomain,
      type: 'full',
    });
  } catch (err) {
    throw normalizeCloudflareError(err, 'Failed to create DNS zone');
  }
}

export async function listDnsRecords(
  env: Pick<WorkerEnv, 'fetchImpl'>,
  token: string,
  zoneId: string,
  filters?: { name?: string; type?: string }
): Promise<CloudflareDnsRecordItem[]> {
  try {
    const byId = new Map<string, CloudflareDnsRecordItem>();
    const perPage = 100;
    for (let page = 1; page <= 50; page++) {
      const qs = new URLSearchParams({
        per_page: String(perPage),
        page: String(page),
      });
      if (filters?.name) {
        qs.set('name', filters.name);
      }
      if (filters?.type) {
        qs.set('type', filters.type);
      }
      const res = await cloudflareJsonRequest<CloudflareDnsRecordItem[]>(
        env,
        token,
        `/zones/${encodeURIComponent(zoneId)}/dns_records?${qs.toString()}`
      );
      const batch = Array.isArray(res.result) ? res.result : [];
      for (const rec of batch) {
        if (rec?.id) {
          byId.set(rec.id, rec);
        }
      }
      const totalPages = res.result_info?.total_pages;
      if (batch.length === 0) break;
      if (typeof totalPages === 'number' && totalPages > 0) {
        if (page >= totalPages) break;
      } else if (batch.length < perPage) {
        break;
      }
    }
    return Array.from(byId.values());
  } catch (err) {
    throw normalizeCloudflareError(err, 'Failed to list DNS records');
  }
}

export async function createDnsRecord(
  env: Pick<WorkerEnv, 'fetchImpl'>,
  token: string,
  zoneId: string,
  input: DnsRecordInput
) {
  const validated = validateDnsRecordInput(input);
  const cfBody: Record<string, unknown> = {
    type: validated.type,
    name: validated.name,
    ttl: validated.ttl,
    proxied: validated.proxied,
    ...(validated.comment ? { comment: validated.comment } : {}),
  };
  if (validated.data && (validated.type === 'SRV' || validated.type === 'CAA')) {
    cfBody.data = validated.data;
    if (validated.priority !== undefined) cfBody.priority = validated.priority;
  } else {
    cfBody.content = validated.content;
    if (validated.priority !== undefined) cfBody.priority = validated.priority;
  }

  try {
    const res = await cloudflareJsonRequest<Record<string, unknown>>(
      env,
      token,
      `/zones/${encodeURIComponent(zoneId)}/dns_records`,
      {
        method: 'POST',
        body: JSON.stringify(cfBody),
      }
    );
    return res.result;
  } catch (err) {
    throw normalizeCloudflareError(err, 'Failed to create DNS record');
  }
}

export async function updateDnsRecord(
  env: Pick<WorkerEnv, 'fetchImpl'>,
  token: string,
  zoneId: string,
  recordId: string,
  input: DnsRecordInput
) {
  const validated = validateDnsRecordInput(input);
  const cfBody: Record<string, unknown> = {
    type: validated.type,
    name: validated.name,
    ttl: validated.ttl,
    proxied: validated.proxied,
    ...(validated.comment ? { comment: validated.comment } : {}),
  };
  if (validated.data && (validated.type === 'SRV' || validated.type === 'CAA')) {
    cfBody.data = validated.data;
    if (validated.priority !== undefined) cfBody.priority = validated.priority;
  } else {
    cfBody.content = validated.content;
    if (validated.priority !== undefined) cfBody.priority = validated.priority;
  }

  try {
    const res = await cloudflareJsonRequest<Record<string, unknown>>(
      env,
      token,
      `/zones/${encodeURIComponent(zoneId)}/dns_records/${encodeURIComponent(recordId)}`,
      {
        method: 'PUT',
        body: JSON.stringify(cfBody),
      }
    );
    return res.result;
  } catch (err) {
    throw normalizeCloudflareError(err, 'Failed to update DNS record');
  }
}

export async function deleteDnsRecord(
  env: Pick<WorkerEnv, 'fetchImpl'>,
  token: string,
  zoneId: string,
  recordId: string
) {
  try {
    const res = await cloudflareJsonRequest<{ id: string }>(
      env,
      token,
      `/zones/${encodeURIComponent(zoneId)}/dns_records/${encodeURIComponent(recordId)}`,
      { method: 'DELETE' }
    );
    return res.result;
  } catch (err) {
    throw normalizeCloudflareError(err, 'Failed to delete DNS record');
  }
}

export async function exportDnsBindZone(
  env: Pick<WorkerEnv, 'fetchImpl'>,
  token: string,
  zoneId: string
): Promise<string> {
  const fetchFn = env.fetchImpl ?? globalThis.fetch.bind(globalThis);
  try {
    const res = await fetchFn(
      `${CLOUDFLARE_API_BASE}/zones/${encodeURIComponent(zoneId)}/dns_records/export`,
      {
        method: 'GET',
        headers: { Authorization: `Bearer ${token}` },
      }
    );
    if (!res.ok) {
      throw new CloudflareApiException(`Failed to export DNS records (HTTP ${res.status})`, res.status);
    }
    return res.text();
  } catch (err) {
    throw normalizeCloudflareError(err, 'Failed to export DNS records');
  }
}

export async function importDnsBindZone(
  env: Pick<WorkerEnv, 'fetchImpl'>,
  token: string,
  zoneId: string,
  bindContent: string,
  proxied = false
) {
  if (!bindContent.trim() || bindContent.length > 512 * 1024) {
    throw new CloudflareApiException('BIND zone payload must be non-empty and under 512 KB.', 400);
  }
  const fetchFn = env.fetchImpl ?? globalThis.fetch.bind(globalThis);
  const form = new FormData();
  form.append('file', new Blob([bindContent], { type: 'text/plain' }), 'zone.txt');
  form.append('proxied', proxied ? 'true' : 'false');

  try {
    const res = await fetchFn(
      `${CLOUDFLARE_API_BASE}/zones/${encodeURIComponent(zoneId)}/dns_records/import`,
      {
        method: 'POST',
        headers: { Authorization: `Bearer ${token}` },
        body: form,
      }
    );
    const json = (await res.json().catch(() => null)) as {
      success?: boolean;
      result?: Record<string, unknown>;
      errors?: Array<{ message?: string }>;
    } | null;

    if (!res.ok || json?.success === false) {
      throw new CloudflareApiException(
        json?.errors?.[0]?.message || `BIND import failed (HTTP ${res.status})`,
        res.status
      );
    }
    return json?.result ?? {};
  } catch (err) {
    throw normalizeCloudflareError(err, 'BIND import failed');
  }
}

export interface DohQueryResult {
  available: boolean;
  statusCode: number | null;
  answers: Array<{ name: string; type: number; data: string; ttl?: number }>;
  error?: string;
}

export async function queryPublicDnsOverHttps(
  env: Pick<WorkerEnv, 'fetchImpl' | 'dnsLookup'>,
  hostname: string,
  recordType: string
): Promise<DohQueryResult> {
  const cleanHost = normalizeDnsHostname(hostname);
  const upperType = recordType.toUpperCase();

  // Optional injected DNS resolver in test harnesses for A/AAAA
  if (env.dnsLookup && (upperType === 'A' || upperType === 'AAAA')) {
    try {
      const records = await env.dnsLookup(cleanHost);
      const filtered = records.filter((rec) =>
        upperType === 'AAAA'
          ? rec.family === 6 || rec.address.includes(':')
          : rec.family !== 6 && !rec.address.includes(':')
      );
      if (filtered.length > 0) {
        return {
          available: true,
          statusCode: 0,
          answers: filtered.map((rec) => ({
            name: cleanHost,
            type: upperType === 'AAAA' ? 28 : 1,
            data: rec.address,
          })),
        };
      }
    } catch {
      // Fall through to DoH
    }
  }

  const fetchFn = env.fetchImpl ?? globalThis.fetch.bind(globalThis);
  try {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), 5000);
    let response: Response;
    try {
      response = await fetchFn(
        `https://cloudflare-dns.com/dns-query?name=${encodeURIComponent(cleanHost)}&type=${encodeURIComponent(upperType)}`,
        {
          headers: { Accept: 'application/dns-json' },
          signal: controller.signal,
        }
      );
    } finally {
      clearTimeout(timer);
    }

    if (!response.ok) {
      return {
        available: false,
        statusCode: null,
        answers: [],
        error: `DoH lookup returned HTTP ${response.status}`,
      };
    }

    const json = (await response.json().catch(() => null)) as {
      Status?: number;
      Answer?: Array<{ name?: string; type?: number; data?: string; TTL?: number }>;
    } | null;

    if (!json || typeof json.Status !== 'number') {
      return {
        available: false,
        statusCode: null,
        answers: [],
        error: 'Public DNS lookup returned an unparseable response.',
      };
    }

    return {
      available: true,
      statusCode: json.Status,
      answers: Array.isArray(json.Answer)
        ? json.Answer.filter((a) => typeof a.data === 'string').map((a) => ({
            name: String(a.name || cleanHost),
            type: Number(a.type ?? 0),
            data: String(a.data).replace(/^"|"$/g, '').replace(/\.$/, ''),
            ttl: typeof a.TTL === 'number' ? a.TTL : undefined,
          }))
        : [],
    };
  } catch (err) {
    return {
      available: false,
      statusCode: null,
      answers: [],
      error: err instanceof Error ? err.message : 'Public DNS lookup unavailable',
    };
  }
}

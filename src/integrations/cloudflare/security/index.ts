import type { WorkerEnv } from '../../../worker/types';
import { CLOUDFLARE_API_BASE, createCloudflareSdk, cloudflareJsonRequest, collectPaginated } from '../client';
import { CloudflareApiException, normalizeCloudflareError } from '../errors';

export type WafCustomRuleAction =
  | 'block'
  | 'managed_challenge'
  | 'js_challenge'
  | 'challenge'
  | 'log'
  | 'skip';

export interface WafCustomRuleInput {
  id?: string;
  expression: string;
  action: WafCustomRuleAction;
  description?: string;
  enabled?: boolean;
  action_parameters?: Record<string, unknown>;
}

export interface WafExpressionValidationResult {
  valid: boolean;
  errors: string[];
  warnings: string[];
  fieldsUsed: string[];
  complexity: 'simple' | 'moderate' | 'complex';
}

export type FirewallRuleMode =
  | 'block'
  | 'challenge'
  | 'whitelist'
  | 'js_challenge'
  | 'managed_challenge';

export type FirewallRuleTarget = 'ip' | 'ip_range' | 'country' | 'asn';

export interface FirewallAccessRuleInput {
  mode: FirewallRuleMode;
  target: FirewallRuleTarget;
  value: string;
  notes?: string;
}

export interface NormalizedSecurityEvent {
  action: string;
  category: string;
  clientCountryName: string;
  clientIP: string;
  clientRequestHTTPMethodName: string;
  clientRequestPath: string;
  datetime: string;
  rayName: string;
  ruleId: string;
  source: string;
  zoneId?: string;
  zoneName?: string;
}

export interface SecurityEventsQueryResult {
  available: boolean;
  availabilityStatus: 'available' | 'unavailable' | 'configuration_error';
  unavailableReason: string | null;
  errorStatus?: number;
  events: NormalizedSecurityEvent[];
}

const KNOWN_WAF_FIELDS = new Set([
  'ip.src',
  'ip.geoip.country',
  'ip.geoip.continent',
  'ip.geoip.asnum',
  'http.host',
  'http.request.uri',
  'http.request.uri.path',
  'http.request.uri.query',
  'http.request.full_uri',
  'http.request.method',
  'http.request.version',
  'http.user_agent',
  'http.referer',
  'http.cookie',
  'http.x_forwarded_for',
  'cf.threat_score',
  'cf.bot_management.score',
  'cf.bot_management.verified_bot',
  'cf.verified_bot_category',
  'cf.waf.score',
  'cf.client.bot',
  'ssl',
]);

const COMPARISON_OPERATORS = [
  'eq',
  'ne',
  'lt',
  'le',
  'gt',
  'ge',
  'contains',
  'matches',
  'in',
  'strict wildcard',
  'wildcard',
  '==',
  '!=',
  '<=',
  '>=',
  '<',
  '>',
  '~',
];

export function validateWafExpression(rawExpression: string): WafExpressionValidationResult {
  const expr = typeof rawExpression === 'string' ? rawExpression.trim() : '';
  const errors: string[] = [];
  const warnings: string[] = [];

  if (!expr) {
    errors.push('Rule expression is required.');
    return { valid: false, errors, warnings, fieldsUsed: [], complexity: 'simple' };
  }
  if (expr.length < 3) {
    errors.push('Rule expression is too short to form a valid Cloudflare filter.');
  }
  if (expr.length > 4000) {
    errors.push('Rule expression exceeds Cloudflare 4,000-character limit.');
  }
  if (/[\x00-\x08\x0B\x0C\x0E-\x1F\x7F]/.test(expr)) {
    errors.push('Rule expression contains invalid control characters.');
  }

  // Balance parentheses & quotes
  let depth = 0;
  let inQuotes = false;
  let escapeNext = false;
  for (let i = 0; i < expr.length; i++) {
    const ch = expr[i];
    if (escapeNext) {
      escapeNext = false;
      continue;
    }
    if (inQuotes) {
      if (ch === '\\') {
        escapeNext = true;
      } else if (ch === '"') {
        inQuotes = false;
      }
      continue;
    }
    if (ch === '"') {
      inQuotes = true;
    } else if (ch === '(') {
      depth++;
    } else if (ch === ')') {
      depth--;
      if (depth < 0) {
        errors.push('Expression has an unexpected closing parenthesis ")".');
        break;
      }
    }
  }
  if (inQuotes) {
    errors.push('Expression has an unclosed double quote (").');
  }
  if (depth > 0) {
    errors.push('Expression has an unclosed opening parenthesis "(".');
  }

  // Check empty parens and dangling logical operators
  if (/\(\s*\)/.test(expr)) {
    errors.push('Expression contains empty parentheses "()".');
  }
  const strippedOutsideQuotes = expr.replace(/"(?:\\.|[^"\\])*"/g, '""');
  if (/^(and|or)\b/i.test(strippedOutsideQuotes) || /\b(and|or|not)\s*$/i.test(strippedOutsideQuotes)) {
    errors.push('Expression starts or ends with a dangling logical operator (and/or/not).');
  }
  if (/\b(and|or)\s+(and|or)\b/i.test(strippedOutsideQuotes)) {
    errors.push('Expression contains consecutive logical operators (and/or).');
  }
  if (/===|!==/.test(strippedOutsideQuotes)) {
    errors.push('Use Cloudflare wirefilter operators (eq, ne, ==, !=) instead of === or !==.');
  }

  // Extract field-like identifiers outside quotes
  const fieldMatches = strippedOutsideQuotes.match(/\b(?:ip|http|cf|ssl|raw)(?:\.[a-z0-9_]+)*\b/g) || [];
  const fieldsUsed = Array.from(new Set(fieldMatches));
  const hasOperator = COMPARISON_OPERATORS.some((op) => {
    if (/^[a-z]/.test(op)) {
      return new RegExp(`\\b${op.replace(/\s+/g, '\\s+')}\\b`, 'i').test(strippedOutsideQuotes);
    }
    return strippedOutsideQuotes.includes(op);
  });

  if (fieldsUsed.length === 0 && !/^(true|false|not\s+ssl|ssl)$/i.test(strippedOutsideQuotes)) {
    errors.push('Expression must reference a valid Cloudflare request field (for example ip.src, http.request.uri.path, or ip.geoip.country).');
  } else if (!hasOperator && !/^(?:not\s+)?ssl$/i.test(strippedOutsideQuotes)) {
    errors.push('Expression must include a Cloudflare comparison operator (such as eq, ne, contains, matches, or in).');
  }

  for (const field of fieldsUsed) {
    if (!KNOWN_WAF_FIELDS.has(field)) {
      warnings.push(`Field "${field}" is not in the standard starter catalog — verify your Cloudflare plan supports it before enforcing.`);
    }
  }

  const logicalCount = (strippedOutsideQuotes.match(/\b(and|or)\b/gi) || []).length;
  const complexity: 'simple' | 'moderate' | 'complex' =
    logicalCount >= 3 || expr.length > 260 ? 'complex' : logicalCount >= 1 ? 'moderate' : 'simple';

  return {
    valid: errors.length === 0,
    errors,
    warnings,
    fieldsUsed,
    complexity,
  };
}

function isValidIpv4(value: string): boolean {
  const parts = value.split('.');
  if (parts.length !== 4) return false;
  return parts.every((part) => {
    if (!/^\d{1,3}$/.test(part)) return false;
    if (part.length > 1 && part.startsWith('0')) return false;
    const n = Number(part);
    return n >= 0 && n <= 255;
  });
}

function isValidIpv6(value: string): boolean {
  if (!value.includes(':') || value.length > 45) return false;
  if (/[^0-9a-fA-F:]/.test(value)) return false;
  const doubleColons = value.split('::').length - 1;
  if (doubleColons > 1) return false;
  const halves = value.split('::');
  const left = halves[0] ? halves[0].split(':') : [];
  const right = halves[1] ? halves[1].split(':') : [];
  if (doubleColons === 0 && left.length !== 8) return false;
  if (doubleColons === 1 && left.length + right.length >= 8) return false;
  return [...left, ...right].every((g) => /^[0-9a-fA-F]{1,4}$/.test(g));
}

export function validateFirewallAccessRuleInput(input: FirewallAccessRuleInput): {
  valid: boolean;
  normalizedValue: string;
  error?: string;
} {
  const raw = (input.value || '').trim();
  if (!raw) {
    return { valid: false, normalizedValue: raw, error: 'Target value is required.' };
  }

  if (input.target === 'ip') {
    if (raw.includes('/')) {
      return { valid: false, normalizedValue: raw, error: 'Single IP target cannot include a CIDR prefix. Choose "CIDR Range" instead.' };
    }
    if (!isValidIpv4(raw) && !isValidIpv6(raw)) {
      return { valid: false, normalizedValue: raw, error: 'Enter a valid IPv4 (for example 203.0.113.10) or IPv6 address.' };
    }
    return { valid: true, normalizedValue: raw };
  }

  if (input.target === 'ip_range') {
    const slashIdx = raw.indexOf('/');
    if (slashIdx <= 0) {
      return { valid: false, normalizedValue: raw, error: 'CIDR range must include prefix length (for example 203.0.113.0/24 or 2001:db8::/32).' };
    }
    const addr = raw.slice(0, slashIdx);
    const prefixStr = raw.slice(slashIdx + 1);
    if (!/^\d{1,3}$/.test(prefixStr)) {
      return { valid: false, normalizedValue: raw, error: 'Invalid CIDR prefix length.' };
    }
    const prefix = Number(prefixStr);
    if (isValidIpv4(addr)) {
      if (prefix < 0 || prefix > 32) {
        return { valid: false, normalizedValue: raw, error: 'IPv4 CIDR prefix must be between /0 and /32.' };
      }
      return { valid: true, normalizedValue: `${addr}/${prefix}` };
    }
    if (isValidIpv6(addr)) {
      if (prefix < 0 || prefix > 128) {
        return { valid: false, normalizedValue: raw, error: 'IPv6 CIDR prefix must be between /0 and /128.' };
      }
      return { valid: true, normalizedValue: `${addr}/${prefix}` };
    }
    return { valid: false, normalizedValue: raw, error: 'CIDR range address must be valid IPv4 or IPv6.' };
  }

  if (input.target === 'country') {
    const code = raw.toUpperCase();
    if (!/^[A-Z0-9]{2}$/.test(code) || !/^(?:[A-Z]{2}|T1)$/.test(code)) {
      return { valid: false, normalizedValue: code, error: 'Country must be a 2-letter ISO country code (for example US, GB, DE) or T1 for Tor.' };
    }
    return { valid: true, normalizedValue: code };
  }

  if (input.target === 'asn') {
    const stripped = raw.toUpperCase().replace(/^AS/, '');
    if (!/^\d{1,10}$/.test(stripped) || Number(stripped) <= 0) {
      return { valid: false, normalizedValue: raw, error: 'ASN must be a positive AS number (for example AS13335 or 13335).' };
    }
    return { valid: true, normalizedValue: `AS${stripped}` };
  }

  return { valid: false, normalizedValue: raw, error: 'Unsupported firewall access target type.' };
}

export async function listAccountRulesets(env: Pick<WorkerEnv, 'fetchImpl'>, token: string, accountId: string) {
  try {
    const sdk = createCloudflareSdk(token, env);
    return await collectPaginated(sdk.rulesets.list({ account_id: accountId }));
  } catch (err) {
    try {
      const res = await cloudflareJsonRequest<unknown[]>(
        env,
        token,
        `/accounts/${encodeURIComponent(accountId)}/rulesets`
      );
      return Array.isArray(res.result) ? res.result : [];
    } catch {
      throw normalizeCloudflareError(err, 'Failed to list account WAF rulesets');
    }
  }
}

export async function listZoneRulesets(env: Pick<WorkerEnv, 'fetchImpl'>, token: string, zoneId: string) {
  try {
    const sdk = createCloudflareSdk(token, env);
    return await collectPaginated(sdk.rulesets.list({ zone_id: zoneId }));
  } catch (err) {
    try {
      const res = await cloudflareJsonRequest<unknown[]>(
        env,
        token,
        `/zones/${encodeURIComponent(zoneId)}/rulesets`
      );
      return Array.isArray(res.result) ? res.result : [];
    } catch {
      throw normalizeCloudflareError(err, 'Failed to list zone WAF rulesets');
    }
  }
}

export async function getZoneWafCustomRuleset(env: Pick<WorkerEnv, 'fetchImpl'>, token: string, zoneId: string) {
  try {
    const res = await cloudflareJsonRequest<Record<string, unknown>>(
      env,
      token,
      `/zones/${encodeURIComponent(zoneId)}/rulesets/phases/http_request_firewall_custom/entrypoint`
    );
    return res.result;
  } catch (err) {
    if (err instanceof CloudflareApiException && err.status === 404) {
      return { id: null, phase: 'http_request_firewall_custom', rules: [] };
    }
    throw normalizeCloudflareError(err, 'Failed to fetch zone WAF custom ruleset');
  }
}

export async function getZoneWafManagedRuleset(env: Pick<WorkerEnv, 'fetchImpl'>, token: string, zoneId: string) {
  try {
    const res = await cloudflareJsonRequest<Record<string, unknown>>(
      env,
      token,
      `/zones/${encodeURIComponent(zoneId)}/rulesets/phases/http_request_firewall_managed/entrypoint`
    );
    return {
      available: true,
      unavailableReason: null as string | null,
      ruleset: res.result,
    };
  } catch (err) {
    if (err instanceof CloudflareApiException && err.status === 404) {
      return {
        available: true,
        unavailableReason: null as string | null,
        ruleset: { id: null, phase: 'http_request_firewall_managed', rules: [] },
      };
    }
    const normalized = normalizeCloudflareError(err, 'Unable to read managed WAF ruleset entrypoint');
    return {
      available: false,
      unavailableReason: normalized.message,
      ruleset: null,
    };
  }
}

export async function updateZoneWafCustomRuleset(
  env: Pick<WorkerEnv, 'fetchImpl'>,
  token: string,
  zoneId: string,
  rules: WafCustomRuleInput[]
) {
  const res = await cloudflareJsonRequest<Record<string, unknown>>(
    env,
    token,
    `/zones/${encodeURIComponent(zoneId)}/rulesets/phases/http_request_firewall_custom/entrypoint`,
    {
      method: 'PUT',
      body: JSON.stringify({
        rules: rules.map((r) => ({
          ...(r.id ? { id: r.id } : {}),
          expression: r.expression.trim(),
          action: r.action,
          description: r.description?.trim() || undefined,
          enabled: r.enabled ?? true,
          ...(r.action_parameters ? { action_parameters: r.action_parameters } : {}),
        })),
      }),
    }
  );
  return res.result;
}

export async function listZoneFirewallAccessRules(
  env: Pick<WorkerEnv, 'fetchImpl'>,
  token: string,
  zoneId: string
) {
  const res = await cloudflareJsonRequest<unknown[]>(
    env,
    token,
    `/zones/${encodeURIComponent(zoneId)}/firewall/access_rules/rules?per_page=50`
  );
  return Array.isArray(res.result) ? res.result : [];
}

export async function createZoneFirewallAccessRule(
  env: Pick<WorkerEnv, 'fetchImpl'>,
  token: string,
  zoneId: string,
  input: FirewallAccessRuleInput
) {
  const validation = validateFirewallAccessRuleInput(input);
  if (!validation.valid) {
    throw new CloudflareApiException(validation.error || 'Invalid firewall rule target', 400);
  }
  const res = await cloudflareJsonRequest<Record<string, unknown>>(
    env,
    token,
    `/zones/${encodeURIComponent(zoneId)}/firewall/access_rules/rules`,
    {
      method: 'POST',
      body: JSON.stringify({
        mode: input.mode,
        configuration: {
          target: input.target,
          value: validation.normalizedValue,
        },
        notes: input.notes?.trim() || 'Managed via ClareOS Security Center',
      }),
    }
  );
  return res.result;
}

export async function updateZoneFirewallAccessRule(
  env: Pick<WorkerEnv, 'fetchImpl'>,
  token: string,
  zoneId: string,
  ruleId: string,
  input: {
    mode?: FirewallRuleMode;
    notes?: string;
  }
) {
  const res = await cloudflareJsonRequest<Record<string, unknown>>(
    env,
    token,
    `/zones/${encodeURIComponent(zoneId)}/firewall/access_rules/rules/${encodeURIComponent(ruleId)}`,
    {
      method: 'PATCH',
      body: JSON.stringify({
        ...(input.mode ? { mode: input.mode } : {}),
        ...(input.notes !== undefined ? { notes: input.notes.trim() } : {}),
      }),
    }
  );
  return res.result;
}

export async function deleteZoneFirewallAccessRule(
  env: Pick<WorkerEnv, 'fetchImpl'>,
  token: string,
  zoneId: string,
  ruleId: string
) {
  const res = await cloudflareJsonRequest<Record<string, unknown>>(
    env,
    token,
    `/zones/${encodeURIComponent(zoneId)}/firewall/access_rules/rules/${encodeURIComponent(ruleId)}`,
    { method: 'DELETE' }
  );
  return res.result;
}

function classifySecurityEventCategory(sourceRaw: unknown, actionRaw: unknown): string {
  const source = String(sourceRaw || '').toLowerCase();
  const action = String(actionRaw || '').toLowerCase();

  if (source.includes('firewallmanaged') || source.includes('waf') || source.includes('managed')) {
    return 'Managed WAF';
  }
  if (source.includes('firewallcustom') || source.includes('custom')) {
    return 'Custom WAF Rule';
  }
  if (source.includes('ratelimit')) {
    return 'Rate Limiting';
  }
  if (source.includes('bic') || source.includes('bot') || source.includes('superbotfight') || source.includes('sbfm')) {
    return 'Bot Protection';
  }
  if (source.includes('ua') || source.includes('useragent')) {
    return 'User-Agent Block';
  }
  if (source.includes('ip') || source.includes('access') || source.includes('zone_lockdown')) {
    return 'IP & Country Access';
  }
  if (source.includes('securitylevel') || action.includes('challenge')) {
    return 'Challenge & Threat Level';
  }
  return source ? source : 'Firewall Event';
}

export async function queryZoneSecurityEventsDetailed(
  env: Pick<WorkerEnv, 'fetchImpl'>,
  token: string,
  zoneId: string,
  options?: {
    sinceIso?: string;
    untilIso?: string;
    limit?: number;
    zoneName?: string;
    actionFilter?: string;
    categoryFilter?: string;
  }
): Promise<SecurityEventsQueryResult> {
  const fetchFn = env.fetchImpl ?? globalThis.fetch.bind(globalThis);
  const untilIso = options?.untilIso ?? new Date().toISOString();
  const sinceIso = options?.sinceIso ?? new Date(Date.now() - 24 * 60 * 60 * 1000).toISOString();
  const limit = Math.max(1, Math.min(100, options?.limit ?? 50));

  const query = `query SecurityEvents($zoneTag: string!, $since: Time!, $until: Time!, $limit: Int!) {
    viewer {
      zones(filter: { zoneTag: $zoneTag }) {
        firewallEventsAdaptive(
          filter: { datetime_geq: $since, datetime_leq: $until }
          limit: $limit
          orderBy: [datetime_DESC]
        ) {
          action
          clientCountryName
          clientIP
          clientRequestHTTPMethodName
          clientRequestPath
          datetime
          rayName
          ruleId
          source
        }
      }
    }
  }`;

  let res: Response;
  try {
    res = await fetchFn(`${CLOUDFLARE_API_BASE}/graphql`, {
      method: 'POST',
      headers: {
        Authorization: `Bearer ${token}`,
        'Content-Type': 'application/json',
      },
      body: JSON.stringify({
        query,
        variables: { zoneTag: zoneId, since: sinceIso, until: untilIso, limit },
      }),
    });
  } catch (err) {
    return {
      available: false,
      availabilityStatus: 'unavailable',
      unavailableReason: err instanceof Error ? err.message : 'Unable to reach Cloudflare GraphQL Analytics API.',
      events: [],
    };
  }

  const json = (await res.json().catch(() => null)) as {
    data?: {
      viewer?: {
        zones?: Array<{
          firewallEventsAdaptive?: Array<Record<string, unknown>>;
        }>;
      };
    };
    errors?: Array<{ message?: string; extensions?: { code?: string } }>;
  } | null;

  if (!res.ok || (json?.errors && json.errors.length > 0 && !json.data?.viewer?.zones)) {
    const errMsg =
      json?.errors?.[0]?.message ||
      (res.status === 401 || res.status === 403
        ? 'Cloudflare credential lacks Analytics / Security Events read permission or plan entitlement for GraphQL telemetry.'
        : `Security events telemetry unavailable (HTTP ${res.status}).`);
    return {
      available: false,
      availabilityStatus: res.status === 401 || res.status === 403 ? 'unavailable' : 'configuration_error',
      unavailableReason: errMsg,
      errorStatus: res.status,
      events: [],
    };
  }

  const rawEvents = json?.data?.viewer?.zones?.[0]?.firewallEventsAdaptive ?? [];
  let normalized: NormalizedSecurityEvent[] = rawEvents.map((ev) => {
    const action = String(ev.action || '');
    const source = String(ev.source || '');
    return {
      action,
      category: classifySecurityEventCategory(source, action),
      clientCountryName: String(ev.clientCountryName || ''),
      clientIP: String(ev.clientIP || ''),
      clientRequestHTTPMethodName: String(ev.clientRequestHTTPMethodName || ''),
      clientRequestPath: String(ev.clientRequestPath || ''),
      datetime: String(ev.datetime || ''),
      rayName: String(ev.rayName || ''),
      ruleId: String(ev.ruleId || ''),
      source,
      zoneId,
      zoneName: options?.zoneName,
    };
  });

  if (options?.actionFilter) {
    const targetAction = options.actionFilter.trim().toLowerCase();
    normalized = normalized.filter((e) => e.action.toLowerCase() === targetAction);
  }
  if (options?.categoryFilter) {
    const targetCategory = options.categoryFilter.trim().toLowerCase();
    normalized = normalized.filter(
      (e) => e.category.toLowerCase().includes(targetCategory) || e.source.toLowerCase().includes(targetCategory)
    );
  }

  return {
    available: true,
    availabilityStatus: 'available',
    unavailableReason: null,
    events: normalized,
  };
}

export async function queryZoneSecurityEvents(
  env: Pick<WorkerEnv, 'fetchImpl'>,
  token: string,
  zoneId: string,
  options?: { sinceIso?: string; untilIso?: string; limit?: number }
) {
  const result = await queryZoneSecurityEventsDetailed(env, token, zoneId, options);
  if (!result.available) {
    throw new CloudflareApiException(
      result.unavailableReason || 'Security events GraphQL query failed',
      result.errorStatus || 502
    );
  }
  return result.events;
}

import { GoogleGenAI, ThinkingLevel, Type } from '@google/genai';
import {
  auditCloudflareAction,
  CloudflareApiException,
  createDnsRecord,
  createZoneFirewallAccessRule,
  detectDnsRecordConflicts,
  listDnsRecords,
  normalizeCloudflareError,
  resolveOrgCloudflareAccount,
  runWorkersAiInference,
  updateDnsRecord,
  validateDnsRecordInput,
  validateFirewallAccessRuleInput,
  validateWafExpression,
  type DnsRecordInput,
  type FirewallAccessRuleInput,
  type WafCustomRuleAction,
} from '../../integrations/cloudflare';
import { isDisallowedIpAddress } from '../../proxy-worker/proxy-config';
import { generateUuid, redactAiPayload, redactSecrets } from '../crypto';
import type { AuthContext, PermissionKey, WorkerEnv } from '../types';
import { hasPermission } from '../types';
import { updateManagedAiGateway } from './cloudflare-ai-service';
import { verifyAccountZoneOwnership } from './domains-service';
import { addOrUpdateSingleWafCustomRule } from './security-center-service';

export type AiWorkflowDomain = 'dns' | 'proxy' | 'security' | 'worker' | 'deployment' | 'ai_gateway';

export type AiWorkflowActionType =
  | 'advisory_only'
  | 'create_dns_record'
  | 'update_dns_record'
  | 'create_waf_custom_rule'
  | 'create_firewall_access_rule'
  | 'update_ai_gateway';

export interface ProposedChangePayload {
  actionType: AiWorkflowActionType;
  title: string;
  summary: string;
  target: {
    accountId?: string;
    zoneId?: string;
    zoneName?: string;
    gatewayId?: string;
    recordId?: string;
  };
  parameters: Record<string, unknown>;
}

export interface AiProposalRecordView {
  id: string;
  domain: AiWorkflowDomain;
  title: string;
  summary: string;
  actionType: AiWorkflowActionType;
  requiredPermission: PermissionKey | null;
  target: Record<string, unknown>;
  parameters: Record<string, unknown>;
  validationStatus: 'valid' | 'invalid';
  validationErrors: string[];
  validationWarnings: string[];
  status: 'proposed' | 'executed' | 'rejected' | 'failed';
  executedResult: unknown;
  createdAt: string;
  confirmedAt: string | null;
  executedAt: string | null;
}

interface ProposalRow {
  id: string;
  organization_id: string;
  cloudflare_account_id: string | null;
  actor_user_id: string | null;
  domain: AiWorkflowDomain;
  title: string;
  summary: string;
  action_type: AiWorkflowActionType;
  target_json: string;
  proposal_json: string;
  validation_status: 'valid' | 'invalid';
  validation_errors_json: string;
  status: 'proposed' | 'executed' | 'rejected' | 'failed';
  executed_result_json: string | null;
  created_at: string;
  confirmed_at: string | null;
  executed_at: string | null;
}

const GEMINI_MODEL = 'gemini-4-hydrogen';

function safeJsonParse<T>(raw: string | null | undefined, fallback: T): T {
  if (!raw) return fallback;
  try {
    return JSON.parse(raw) as T;
  } catch {
    return fallback;
  }
}

export function getRequiredPermissionForAction(
  domain: AiWorkflowDomain,
  actionType: AiWorkflowActionType
): PermissionKey | null {
  if (actionType === 'advisory_only') return null;
  if (domain === 'security' || actionType === 'create_waf_custom_rule' || actionType === 'create_firewall_access_rule') {
    return 'security.manage';
  }
  if (domain === 'proxy') return 'proxy.write';
  if (domain === 'worker' || domain === 'deployment') return 'projects.write';
  return 'resources.write';
}

function toProposalView(row: ProposalRow, warnings: string[] = []): AiProposalRecordView {
  return {
    id: row.id,
    domain: row.domain,
    title: row.title,
    summary: row.summary,
    actionType: row.action_type,
    requiredPermission: getRequiredPermissionForAction(row.domain, row.action_type),
    target: safeJsonParse<Record<string, unknown>>(row.target_json, {}),
    parameters: safeJsonParse<Record<string, unknown>>(row.proposal_json, {}),
    validationStatus: row.validation_status,
    validationErrors: safeJsonParse<string[]>(row.validation_errors_json, []),
    validationWarnings: warnings,
    status: row.status,
    executedResult: row.executed_result_json ? safeJsonParse<unknown>(row.executed_result_json, null) : null,
    createdAt: row.created_at,
    confirmedAt: row.confirmed_at,
    executedAt: row.executed_at,
  };
}

export async function validateProposedInfrastructureChange(
  env: WorkerEnv,
  organizationId: string,
  domain: AiWorkflowDomain,
  proposal: ProposedChangePayload
): Promise<{ valid: boolean; errors: string[]; warnings: string[]; normalizedParameters: Record<string, unknown> }> {
  const errors: string[] = [];
  const warnings: string[] = [];
  let normalizedParameters: Record<string, unknown> = { ...proposal.parameters };

  if (proposal.actionType === 'advisory_only') {
    return { valid: true, errors: [], warnings: [], normalizedParameters };
  }

  const accountId = typeof proposal.target.accountId === 'string' ? proposal.target.accountId.trim() : '';
  if (!accountId) {
    errors.push('Target Cloudflare accountId is required to validate proposed changes.');
    return { valid: false, errors, warnings, normalizedParameters };
  }

  if (proposal.actionType === 'create_dns_record' || proposal.actionType === 'update_dns_record') {
    if (domain !== 'dns' && domain !== 'proxy') {
      errors.push(`Action "${proposal.actionType}" is not permitted for workflow domain "${domain}".`);
      return { valid: false, errors, warnings, normalizedParameters };
    }
    const zoneId = typeof proposal.target.zoneId === 'string' ? proposal.target.zoneId.trim() : '';
    if (!zoneId) {
      errors.push('Target zoneId is required for DNS record proposals.');
      return { valid: false, errors, warnings, normalizedParameters };
    }
    if (proposal.actionType === 'update_dns_record' && !proposal.target.recordId) {
      errors.push('Target recordId is required when proposing a DNS record update.');
      return { valid: false, errors, warnings, normalizedParameters };
    }

    try {
      const ownership = await verifyAccountZoneOwnership(env, organizationId, accountId, zoneId);
      const rawRecord = proposal.parameters as unknown as DnsRecordInput;
      const validated = validateDnsRecordInput(rawRecord, { disallowAllPrivateIps: true });

      // Guard against AI suggesting private, loopback, or metadata IP targets for public DNS records
      if ((validated.type === 'A' || validated.type === 'AAAA') && isDisallowedIpAddress(validated.content)) {
        errors.push(`Proposed DNS target IP "${validated.content}" is a restricted private, loopback, or link-local address.`);
      }

      if (errors.length === 0) {
        const existingRecords = await listDnsRecords(env, ownership.account.token, zoneId).catch(() => []);
        const conflicts = detectDnsRecordConflicts(
          existingRecords,
          { ...validated, name: validated.name },
          proposal.actionType === 'update_dns_record' ? proposal.target.recordId : undefined
        );
        for (const c of conflicts) {
          if (c.kind === 'exact_duplicate' || c.kind === 'cname_exclusivity') {
            errors.push(c.message);
          } else {
            warnings.push(c.message);
          }
        }
        normalizedParameters = validated as unknown as Record<string, unknown>;
      }
    } catch (err) {
      errors.push(redactSecrets(err instanceof Error ? err.message : 'DNS validation failed'));
    }

    return { valid: errors.length === 0, errors, warnings, normalizedParameters };
  }

  if (proposal.actionType === 'create_waf_custom_rule') {
    if (domain !== 'security') {
      errors.push(`Action "create_waf_custom_rule" is restricted to security workflow.`);
      return { valid: false, errors, warnings, normalizedParameters };
    }
    const zoneId = typeof proposal.target.zoneId === 'string' ? proposal.target.zoneId.trim() : '';
    if (!zoneId) {
      errors.push('Target zoneId is required for WAF custom rule proposals.');
      return { valid: false, errors, warnings, normalizedParameters };
    }
    const expression = String(proposal.parameters.expression || '').trim();
    const action = String(proposal.parameters.action || 'managed_challenge') as WafCustomRuleAction;
    const allowedActions: WafCustomRuleAction[] = [
      'block',
      'managed_challenge',
      'js_challenge',
      'challenge',
      'log',
      'skip',
    ];
    if (!allowedActions.includes(action)) {
      errors.push(`Unsupported WAF custom rule action "${action}".`);
    }
    const exprCheck = validateWafExpression(expression);
    if (!exprCheck.valid) {
      errors.push(...exprCheck.errors);
    }
    warnings.push(...exprCheck.warnings);

    try {
      await verifyAccountZoneOwnership(env, organizationId, accountId, zoneId);
    } catch (err) {
      errors.push(redactSecrets(err instanceof Error ? err.message : 'Zone ownership check failed'));
    }

    normalizedParameters = {
      expression,
      action,
      description: String(proposal.parameters.description || proposal.title).slice(0, 200),
      enabled: proposal.parameters.enabled !== false,
    };
    return { valid: errors.length === 0, errors, warnings, normalizedParameters };
  }

  if (proposal.actionType === 'create_firewall_access_rule') {
    if (domain !== 'security') {
      errors.push('Action "create_firewall_access_rule" is restricted to security workflow.');
      return { valid: false, errors, warnings, normalizedParameters };
    }
    const zoneId = typeof proposal.target.zoneId === 'string' ? proposal.target.zoneId.trim() : '';
    if (!zoneId) {
      errors.push('Target zoneId is required for IP/Country firewall proposals.');
      return { valid: false, errors, warnings, normalizedParameters };
    }

    const input: FirewallAccessRuleInput = {
      mode: String(proposal.parameters.mode || 'managed_challenge') as FirewallAccessRuleInput['mode'],
      target: String(proposal.parameters.target || 'ip') as FirewallAccessRuleInput['target'],
      value: String(proposal.parameters.value || ''),
      notes: typeof proposal.parameters.notes === 'string' ? proposal.parameters.notes : proposal.title,
    };
    const check = validateFirewallAccessRuleInput(input);
    if (!check.valid) {
      errors.push(check.error || 'Invalid firewall rule input.');
    }

    try {
      await verifyAccountZoneOwnership(env, organizationId, accountId, zoneId);
    } catch (err) {
      errors.push(redactSecrets(err instanceof Error ? err.message : 'Zone ownership check failed'));
    }

    normalizedParameters = {
      mode: input.mode,
      target: input.target,
      value: check.normalizedValue || input.value,
      notes: input.notes,
    };
    return { valid: errors.length === 0, errors, warnings, normalizedParameters };
  }

  if (proposal.actionType === 'update_ai_gateway') {
    if (domain !== 'ai_gateway') {
      errors.push('Action "update_ai_gateway" is restricted to AI Gateway workflows.');
      return { valid: false, errors, warnings, normalizedParameters };
    }
    const gatewayId = typeof proposal.target.gatewayId === 'string' ? proposal.target.gatewayId.trim().toLowerCase() : '';
    if (!/^[a-z0-9][a-z0-9-]{1,62}$/.test(gatewayId)) {
      errors.push('Valid target gatewayId is required for AI Gateway updates.');
    }
    const cacheTtl =
      proposal.parameters.cacheTtl !== undefined ? Number(proposal.parameters.cacheTtl) : undefined;
    const rateLimitingInterval =
      proposal.parameters.rateLimitingInterval !== undefined
        ? Number(proposal.parameters.rateLimitingInterval)
        : undefined;
    const rateLimitingLimit =
      proposal.parameters.rateLimitingLimit !== undefined
        ? Number(proposal.parameters.rateLimitingLimit)
        : undefined;

    if (cacheTtl !== undefined && (!Number.isInteger(cacheTtl) || cacheTtl < 0 || cacheTtl > 2_592_000)) {
      errors.push('cacheTtl must be an integer between 0 and 2,592,000 seconds.');
    }
    if (
      rateLimitingInterval !== undefined &&
      (!Number.isInteger(rateLimitingInterval) || rateLimitingInterval < 0 || rateLimitingInterval > 86_400)
    ) {
      errors.push('rateLimitingInterval must be an integer between 0 and 86,400 seconds.');
    }
    if (
      rateLimitingLimit !== undefined &&
      (!Number.isInteger(rateLimitingLimit) || rateLimitingLimit < 0 || rateLimitingLimit > 100_000)
    ) {
      errors.push('rateLimitingLimit must be an integer between 0 and 100,000.');
    }

    try {
      await resolveOrgCloudflareAccount(env, organizationId, accountId);
    } catch (err) {
      errors.push(redactSecrets(err instanceof Error ? err.message : 'Account resolution failed'));
    }

    normalizedParameters = {
      ...(typeof proposal.parameters.collectLogs === 'boolean'
        ? { collectLogs: proposal.parameters.collectLogs }
        : {}),
      ...(typeof proposal.parameters.cacheInvalidateOnUpdate === 'boolean'
        ? { cacheInvalidateOnUpdate: proposal.parameters.cacheInvalidateOnUpdate }
        : {}),
      ...(cacheTtl !== undefined ? { cacheTtl } : {}),
      ...(rateLimitingInterval !== undefined ? { rateLimitingInterval } : {}),
      ...(rateLimitingLimit !== undefined ? { rateLimitingLimit } : {}),
      ...(proposal.parameters.rateLimitingTechnique === 'fixed' ||
      proposal.parameters.rateLimitingTechnique === 'sliding'
        ? { rateLimitingTechnique: proposal.parameters.rateLimitingTechnique }
        : {}),
    };
    return { valid: errors.length === 0, errors, warnings, normalizedParameters };
  }

  errors.push(`Unsupported proposed action type: ${String(proposal.actionType)}`);
  return { valid: false, errors, warnings, normalizedParameters };
}

export async function diagnoseAndProposeWorkflowChange(
  env: WorkerEnv,
  organizationId: string,
  actorUserId: string,
  input: {
    domain: AiWorkflowDomain;
    question: string;
    accountId?: string;
    zoneId?: string;
    gatewayId?: string;
    context?: Record<string, unknown>;
    workersAiModel?: string;
    candidateProposal?: ProposedChangePayload;
  },
  ipAddress?: string | null
): Promise<{
  providerUsed: 'gemini' | 'workers-ai' | 'deterministic_validation';
  analysis: {
    summary: string;
    explanation: string;
    recommendations: string[];
  };
  proposal: AiProposalRecordView | null;
}> {
  const safeQuestion = redactAiPayload(input.question.trim());
  const safeContext = redactAiPayload(JSON.stringify(input.context ?? {}, null, 2).slice(0, 12_000));

  let providerUsed: 'gemini' | 'workers-ai' | 'deterministic_validation' = 'deterministic_validation';
  let summary = '';
  let explanation = '';
  let recommendations: string[] = [];
  let rawProposal: ProposedChangePayload | null = input.candidateProposal ?? null;

  const geminiKey =
    env.GEMINI_API_KEY || (typeof process !== 'undefined' ? process.env?.GEMINI_API_KEY : undefined);

  if (!rawProposal && geminiKey && geminiKey.trim()) {
    providerUsed = 'gemini';
    const ai = new GoogleGenAI({
      apiKey: geminiKey.trim(),
      httpOptions: { headers: { 'User-Agent': 'aistudio-build' } },
    });
    const promptText = [
      `Domain: ${input.domain}`,
      input.accountId ? `Account ID: ${input.accountId}` : '',
      input.zoneId ? `Zone ID: ${input.zoneId}` : '',
      input.gatewayId ? `AI Gateway ID: ${input.gatewayId}` : '',
      `Question / Symptom:\n${safeQuestion}`,
      `Sanitized Context:\n${safeContext}`,
    ]
      .filter(Boolean)
      .join('\n\n');

    const response = await ai.models.generateContent({
      model: GEMINI_MODEL,
      contents: promptText,
      config: {
        systemInstruction:
          'You are a Cloudflare & ClareOS infrastructure advisor. Provide clear, plain-English explanations and concrete remediation steps. If a single safe infrastructure change fits cleanly, return an optional structured proposedAction using one of: advisory_only, create_dns_record, create_waf_custom_rule, create_firewall_access_rule, update_ai_gateway with a JSON string in proposedParametersJson. Never invent private IPs or bypass security controls.',
        thinkingConfig: { thinkingLevel: ThinkingLevel.MEDIUM },
        responseMimeType: 'application/json',
        responseSchema: {
          type: Type.OBJECT,
          properties: {
            summary: { type: Type.STRING },
            explanation: { type: Type.STRING },
            recommendations: { type: Type.ARRAY, items: { type: Type.STRING } },
            proposedAction: {
              type: Type.STRING,
              description:
                'One of: advisory_only, create_dns_record, create_waf_custom_rule, create_firewall_access_rule, update_ai_gateway',
            },
            proposedTitle: { type: Type.STRING },
            proposedParametersJson: { type: Type.STRING },
          },
          required: ['summary', 'explanation', 'recommendations'],
        },
      },
    });

    const parsedJson = safeJsonParse<{
      summary?: string;
      explanation?: string;
      recommendations?: string[];
      proposedAction?: string;
      proposedTitle?: string;
      proposedParametersJson?: string;
    }>((response.text || '{}').trim(), {});

    summary = parsedJson.summary || 'Analysis completed.';
    explanation = parsedJson.explanation || summary;
    recommendations = Array.isArray(parsedJson.recommendations) ? parsedJson.recommendations : [];

    const actionCandidate = parsedJson.proposedAction as AiWorkflowActionType | undefined;
    if (
      actionCandidate &&
      actionCandidate !== 'advisory_only' &&
      [
        'create_dns_record',
        'update_dns_record',
        'create_waf_custom_rule',
        'create_firewall_access_rule',
        'update_ai_gateway',
      ].includes(actionCandidate)
    ) {
      const parsedParams = safeJsonParse<Record<string, unknown>>(parsedJson.proposedParametersJson, {});
      rawProposal = {
        actionType: actionCandidate,
        title: parsedJson.proposedTitle || summary,
        summary,
        target: {
          accountId: input.accountId,
          zoneId: input.zoneId,
          gatewayId: input.gatewayId,
        },
        parameters: parsedParams,
      };
    }
  } else if (!rawProposal && input.accountId && input.workersAiModel) {
    providerUsed = 'workers-ai';
    const ctx = await resolveOrgCloudflareAccount(env, organizationId, input.accountId);
    const result = await runWorkersAiInference(
      env,
      ctx.token,
      ctx.cfAccountId,
      input.workersAiModel,
      {
        messages: [
          {
            role: 'system',
            content:
              'You are a Cloudflare & ClareOS infrastructure SRE. Explain the issue concisely in plain English and provide concrete safe remediation steps.',
          },
          {
            role: 'user',
            content: `Domain: ${input.domain}\nQuestion: ${safeQuestion}\nContext: ${safeContext}`,
          },
        ],
      },
      { timeoutMs: 25_000 }
    );
    const responseText =
      result && typeof result === 'object' && typeof (result as { response?: unknown }).response === 'string'
        ? (result as { response: string }).response
        : JSON.stringify(result);
    summary = `Workers AI (${input.workersAiModel}) analysis completed.`;
    explanation = redactSecrets(responseText);
    recommendations = ['Review diagnostics above and verify changes before applying to Cloudflare.'];
  } else if (!rawProposal) {
    throw new CloudflareApiException(
      'AI assistant is unavailable: configure GEMINI_API_KEY on the server or provide a connected Cloudflare account with a Workers AI model.',
      503
    );
  } else {
    summary = rawProposal.summary || rawProposal.title;
    explanation = rawProposal.summary || 'Proposed configuration change staged for deterministic validation.';
    recommendations = ['Review validation result and explicitly confirm to apply changes.'];
  }

  let proposalView: AiProposalRecordView | null = null;
  if (rawProposal) {
    const validation = await validateProposedInfrastructureChange(
      env,
      organizationId,
      input.domain,
      rawProposal
    );
    const proposalId = generateUuid();
    const nowIso = new Date().toISOString();
    const accountRef =
      typeof rawProposal.target.accountId === 'string' && rawProposal.target.accountId.trim()
        ? await resolveOrgCloudflareAccount(env, organizationId, rawProposal.target.accountId)
            .then((c) => c.id)
            .catch(() => null)
        : null;

    await env.DB.prepare(
      `INSERT INTO ai_proposed_changes (
        id, organization_id, cloudflare_account_id, actor_user_id, domain, title, summary, action_type,
        target_json, proposal_json, validation_status, validation_errors_json, status, created_at
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'proposed', ?)`
    )
      .bind(
        proposalId,
        organizationId,
        accountRef,
        actorUserId,
        input.domain,
        rawProposal.title.slice(0, 160),
        rawProposal.summary.slice(0, 600),
        rawProposal.actionType,
        JSON.stringify(rawProposal.target || {}),
        JSON.stringify(validation.normalizedParameters),
        validation.valid ? 'valid' : 'invalid',
        JSON.stringify(validation.errors),
        nowIso
      )
      .run();

    const saved = await env.DB.prepare(`SELECT * FROM ai_proposed_changes WHERE id = ?`)
      .bind(proposalId)
      .first<ProposalRow>();
    if (saved) {
      proposalView = toProposalView(saved, validation.warnings);
    }
  }

  await auditCloudflareAction(env, {
    organizationId,
    actorUserId,
    action: 'ai.workflow.analyzed',
    resourceType: 'ai_proposed_change',
    resourceId: proposalView?.id ?? null,
    status: 'success',
    ipAddress: ipAddress ?? null,
    details: {
      domain: input.domain,
      providerUsed,
      hasProposal: Boolean(proposalView),
      validationStatus: proposalView?.validationStatus ?? null,
    },
  });

  return {
    providerUsed,
    analysis: {
      summary,
      explanation,
      recommendations,
    },
    proposal: proposalView,
  };
}

export async function listAiWorkflowProposals(env: WorkerEnv, organizationId: string, limit = 30) {
  const rows = await env.DB.prepare(
    `SELECT * FROM ai_proposed_changes WHERE organization_id = ? ORDER BY created_at DESC LIMIT ?`
  )
    .bind(organizationId, Math.max(1, Math.min(100, limit)))
    .all<ProposalRow>();
  return (rows.results || []).map((row) => toProposalView(row));
}

export async function rejectAiWorkflowProposal(
  env: WorkerEnv,
  auth: AuthContext,
  proposalId: string,
  ipAddress?: string | null
) {
  const row = await env.DB.prepare(
    `SELECT * FROM ai_proposed_changes WHERE id = ? AND organization_id = ?`
  )
    .bind(proposalId, auth.organizationId)
    .first<ProposalRow>();
  if (!row) {
    throw new CloudflareApiException('Proposed change not found.', 404);
  }
  if (row.status !== 'proposed') {
    throw new CloudflareApiException(`Proposed change is already "${row.status}".`, 400);
  }
  const nowIso = new Date().toISOString();
  await env.DB.prepare(
    `UPDATE ai_proposed_changes SET status = 'rejected', confirmed_at = ? WHERE id = ? AND organization_id = ?`
  )
    .bind(nowIso, proposalId, auth.organizationId)
    .run();

  await auditCloudflareAction(env, {
    organizationId: auth.organizationId,
    actorUserId: auth.userId,
    action: 'ai.workflow_proposal.rejected',
    resourceType: 'ai_proposed_change',
    resourceId: proposalId,
    status: 'success',
    ipAddress: ipAddress ?? null,
    details: { domain: row.domain, actionType: row.action_type },
  });

  const updated = await env.DB.prepare(`SELECT * FROM ai_proposed_changes WHERE id = ?`).bind(proposalId).first<ProposalRow>();
  return updated ? toProposalView(updated) : null;
}

export async function confirmAndExecuteAiProposal(
  env: WorkerEnv,
  auth: AuthContext,
  proposalId: string,
  options: { confirm: boolean },
  ipAddress?: string | null
): Promise<AiProposalRecordView> {
  if (!options.confirm) {
    throw new CloudflareApiException(
      'Executing an AI-proposed change requires explicit confirmation (confirm: true).',
      400
    );
  }

  const row = await env.DB.prepare(
    `SELECT * FROM ai_proposed_changes WHERE id = ? AND organization_id = ?`
  )
    .bind(proposalId, auth.organizationId)
    .first<ProposalRow>();
  if (!row) {
    throw new CloudflareApiException('Proposed change not found.', 404);
  }
  if (row.status !== 'proposed') {
    throw new CloudflareApiException(`Proposed change has already been "${row.status}".`, 409);
  }
  if (row.validation_status !== 'valid') {
    await auditCloudflareAction(env, {
      organizationId: auth.organizationId,
      actorUserId: auth.userId,
      action: 'ai.workflow_proposal.blocked_invalid',
      resourceType: 'ai_proposed_change',
      resourceId: proposalId,
      status: 'denied',
      ipAddress: ipAddress ?? null,
      details: { domain: row.domain, actionType: row.action_type },
    });
    throw new CloudflareApiException(
      'Cannot execute an AI-proposed change that failed deterministic validation.',
      400
    );
  }

  const requiredPerm = getRequiredPermissionForAction(row.domain, row.action_type);
  if (requiredPerm && !hasPermission(auth, requiredPerm)) {
    await auditCloudflareAction(env, {
      organizationId: auth.organizationId,
      actorUserId: auth.userId,
      action: 'ai.workflow_proposal.permission_denied',
      resourceType: 'ai_proposed_change',
      resourceId: proposalId,
      status: 'denied',
      ipAddress: ipAddress ?? null,
      details: { requiredPermission: requiredPerm, role: auth.role },
    });
    throw new CloudflareApiException(
      `Forbidden: executing this ${row.domain} change requires "${requiredPerm}" permission.`,
      403
    );
  }

  const target = safeJsonParse<ProposedChangePayload['target']>(row.target_json, {});
  const params = safeJsonParse<Record<string, unknown>>(row.proposal_json, {});

  // Re-run deterministic validator at confirmation time to prevent TOCTOU drift
  const recheck = await validateProposedInfrastructureChange(env, auth.organizationId, row.domain, {
    actionType: row.action_type,
    title: row.title,
    summary: row.summary,
    target,
    parameters: params,
  });
  if (!recheck.valid) {
    await env.DB.prepare(
      `UPDATE ai_proposed_changes SET validation_status = 'invalid', validation_errors_json = ?, status = 'failed' WHERE id = ?`
    )
      .bind(JSON.stringify(recheck.errors), proposalId)
      .run();
    throw new CloudflareApiException(
      recheck.errors[0] || 'Proposed change failed re-validation prior to execution.',
      400
    );
  }

  const confirmedIso = new Date().toISOString();
  let executedResult: unknown = null;

  try {
    if (row.action_type === 'advisory_only') {
      executedResult = { acknowledged: true };
    } else if (row.action_type === 'create_dns_record') {
      const accountId = String(target.accountId || '');
      const zoneId = String(target.zoneId || '');
      const ownership = await verifyAccountZoneOwnership(env, auth.organizationId, accountId, zoneId);
      executedResult = await createDnsRecord(
        env,
        ownership.account.token,
        zoneId,
        recheck.normalizedParameters as unknown as DnsRecordInput
      );
    } else if (row.action_type === 'update_dns_record') {
      const accountId = String(target.accountId || '');
      const zoneId = String(target.zoneId || '');
      const recordId = String(target.recordId || '');
      const ownership = await verifyAccountZoneOwnership(env, auth.organizationId, accountId, zoneId);
      executedResult = await updateDnsRecord(
        env,
        ownership.account.token,
        zoneId,
        recordId,
        recheck.normalizedParameters as unknown as DnsRecordInput
      );
    } else if (row.action_type === 'create_waf_custom_rule') {
      const accountId = String(target.accountId || '');
      const zoneId = String(target.zoneId || '');
      executedResult = await addOrUpdateSingleWafCustomRule(env, auth.organizationId, accountId, zoneId, {
        rule: {
          expression: String(recheck.normalizedParameters.expression || ''),
          action: String(recheck.normalizedParameters.action || 'managed_challenge') as WafCustomRuleAction,
          description: String(recheck.normalizedParameters.description || row.title),
          enabled: recheck.normalizedParameters.enabled !== false,
        },
      });
    } else if (row.action_type === 'create_firewall_access_rule') {
      const accountId = String(target.accountId || '');
      const zoneId = String(target.zoneId || '');
      const ownership = await verifyAccountZoneOwnership(env, auth.organizationId, accountId, zoneId);
      executedResult = await createZoneFirewallAccessRule(env, ownership.account.token, zoneId, {
        mode: String(recheck.normalizedParameters.mode) as FirewallAccessRuleInput['mode'],
        target: String(recheck.normalizedParameters.target) as FirewallAccessRuleInput['target'],
        value: String(recheck.normalizedParameters.value),
        notes: typeof recheck.normalizedParameters.notes === 'string' ? recheck.normalizedParameters.notes : undefined,
      });
    } else if (row.action_type === 'update_ai_gateway') {
      const accountId = String(target.accountId || '');
      const gatewayId = String(target.gatewayId || '');
      executedResult = await updateManagedAiGateway(
        env,
        auth.organizationId,
        accountId,
        gatewayId,
        auth.userId,
        {
          ...(typeof recheck.normalizedParameters.collectLogs === 'boolean'
            ? { collectLogs: recheck.normalizedParameters.collectLogs }
            : {}),
          ...(typeof recheck.normalizedParameters.cacheInvalidateOnUpdate === 'boolean'
            ? { cacheInvalidateOnUpdate: recheck.normalizedParameters.cacheInvalidateOnUpdate }
            : {}),
          ...(typeof recheck.normalizedParameters.cacheTtl === 'number'
            ? { cacheTtl: recheck.normalizedParameters.cacheTtl }
            : {}),
          ...(typeof recheck.normalizedParameters.rateLimitingInterval === 'number'
            ? { rateLimitingInterval: recheck.normalizedParameters.rateLimitingInterval }
            : {}),
          ...(typeof recheck.normalizedParameters.rateLimitingLimit === 'number'
            ? { rateLimitingLimit: recheck.normalizedParameters.rateLimitingLimit }
            : {}),
          ...(recheck.normalizedParameters.rateLimitingTechnique === 'fixed' ||
          recheck.normalizedParameters.rateLimitingTechnique === 'sliding'
            ? { rateLimitingTechnique: recheck.normalizedParameters.rateLimitingTechnique }
            : {}),
          applyToCloudflare: true,
        },
        ipAddress
      );
    }

    const executedIso = new Date().toISOString();
    await env.DB.prepare(
      `UPDATE ai_proposed_changes
       SET status = 'executed', confirmed_at = ?, executed_at = ?, executed_result_json = ?
       WHERE id = ? AND organization_id = ?`
    )
      .bind(confirmedIso, executedIso, JSON.stringify(executedResult ?? { ok: true }), proposalId, auth.organizationId)
      .run();

    await auditCloudflareAction(env, {
      organizationId: auth.organizationId,
      actorUserId: auth.userId,
      action: 'ai.workflow_proposal.executed',
      resourceType: 'ai_proposed_change',
      resourceId: proposalId,
      status: 'success',
      ipAddress: ipAddress ?? null,
      details: { domain: row.domain, actionType: row.action_type, target },
    });

    const updated = await env.DB.prepare(`SELECT * FROM ai_proposed_changes WHERE id = ?`)
      .bind(proposalId)
      .first<ProposalRow>();
    return toProposalView(updated || row, recheck.warnings);
  } catch (err) {
    const norm = normalizeCloudflareError(err, 'Failed to execute proposed change');
    const safeMsg = redactSecrets(norm.message);
    await env.DB.prepare(
      `UPDATE ai_proposed_changes
       SET status = 'failed', confirmed_at = ?, executed_at = ?, executed_result_json = ?
       WHERE id = ? AND organization_id = ?`
    )
      .bind(confirmedIso, new Date().toISOString(), JSON.stringify({ error: safeMsg }), proposalId, auth.organizationId)
      .run();

    await auditCloudflareAction(env, {
      organizationId: auth.organizationId,
      actorUserId: auth.userId,
      action: 'ai.workflow_proposal.failed',
      resourceType: 'ai_proposed_change',
      resourceId: proposalId,
      status: 'failure',
      ipAddress: ipAddress ?? null,
      details: { domain: row.domain, actionType: row.action_type, error: safeMsg },
    });

    throw err;
  }
}

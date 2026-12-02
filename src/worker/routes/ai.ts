import { Hono } from 'hono';
import { GoogleGenAI, ThinkingLevel, Type } from '@google/genai';
import { z } from 'zod';
import { redactAiPayload, redactSecrets } from '../crypto';
import {
  authMiddleware,
  checkRateLimit,
  getClientIp,
  recordAuditLog,
  requirePermission,
  requireVerifiedEmail,
} from '../security';
import { CloudflareApiException } from '../../integrations/cloudflare';
import {
  confirmAndExecuteAiProposal,
  diagnoseAndProposeWorkflowChange,
  listAiWorkflowProposals,
  rejectAiWorkflowProposal,
} from '../services/ai-workflows-service';
import type { AppVariables, WorkerEnv } from '../types';

const aiRoutes = new Hono<{ Bindings: WorkerEnv; Variables: AppVariables }>();

const AI_MODEL = 'gemini-4-hydrogen';

function resolveGeminiClient(env: WorkerEnv): GoogleGenAI | null {
  const apiKey = env.GEMINI_API_KEY || (typeof process !== 'undefined' ? process.env?.GEMINI_API_KEY : undefined);
  if (!apiKey || !apiKey.trim()) {
    return null;
  }
  return new GoogleGenAI({
    apiKey: apiKey.trim(),
    httpOptions: {
      headers: {
        'User-Agent': 'aistudio-build',
      },
    },
  });
}

function resolveDailyLimits(env: WorkerEnv): { reqLimit: number; charLimit: number } {
  const proc = typeof process !== 'undefined' ? process.env : undefined;
  const rawReq = Number(env.AI_DAILY_ORG_REQUEST_LIMIT ?? proc?.AI_DAILY_ORG_REQUEST_LIMIT ?? 200);
  const rawChar = Number(env.AI_DAILY_ORG_CHAR_LIMIT ?? proc?.AI_DAILY_ORG_CHAR_LIMIT ?? 500_000);
  return {
    reqLimit: Number.isFinite(rawReq) && rawReq >= 1 ? Math.min(100_000, Math.floor(rawReq)) : 200,
    charLimit: Number.isFinite(rawChar) && rawChar >= 100 ? Math.min(50_000_000, Math.floor(rawChar)) : 500_000,
  };
}

async function checkOrgAiEnabled(
  env: WorkerEnv,
  organizationId: string
): Promise<{ enabled: true } | { enabled: false; status: 403; error: string }> {
  const org = await env.DB.prepare(`SELECT ai_enabled FROM organizations WHERE id = ?`)
    .bind(organizationId)
    .first<{ ai_enabled?: number }>();

  if (!org || Number(org.ai_enabled ?? 1) !== 1) {
    return {
      enabled: false,
      status: 403,
      error: 'AI assistant features are disabled by organization policy.',
    };
  }
  return { enabled: true };
}

async function checkAndConsumeOrgAiQuota(
  env: WorkerEnv,
  organizationId: string,
  inputChars: number
): Promise<
  | { allowed: true; requestCount: number; charCount: number; reqLimit: number; charLimit: number }
  | { allowed: false; status: 403 | 429; error: string }
> {
  const policy = await checkOrgAiEnabled(env, organizationId);
  if (!policy.enabled) {
    return { allowed: false, status: policy.status, error: policy.error };
  }

  const { reqLimit, charLimit } = resolveDailyLimits(env);
  const safeChars = Math.max(1, Math.floor(inputChars));
  if (safeChars > charLimit) {
    return {
      allowed: false,
      status: 429,
      error: `Daily AI organization character quota exceeded (limit: ${charLimit} chars/day).`,
    };
  }

  const dayUtc = new Date().toISOString().slice(0, 10);
  const nowIso = new Date().toISOString();

  const updated = await env.DB.prepare(
    `INSERT INTO ai_usage_daily (organization_id, day_utc, request_count, char_count, updated_at)
     VALUES (?, ?, 1, ?, ?)
     ON CONFLICT(organization_id, day_utc) DO UPDATE SET
       request_count = ai_usage_daily.request_count + 1,
       char_count = ai_usage_daily.char_count + excluded.char_count,
       updated_at = excluded.updated_at
     WHERE ai_usage_daily.request_count < ?
       AND ai_usage_daily.char_count + excluded.char_count <= ?
     RETURNING request_count, char_count`
  )
    .bind(organizationId, dayUtc, safeChars, nowIso, reqLimit, charLimit)
    .first<{ request_count: number; char_count: number }>();

  if (!updated) {
    return {
      allowed: false,
      status: 429,
      error: `Organization daily AI quota exceeded (max ${reqLimit} requests / ${charLimit} chars per UTC day).`,
    };
  }

  return {
    allowed: true,
    requestCount: updated.request_count,
    charCount: updated.char_count,
    reqLimit,
    charLimit,
  };
}

aiRoutes.get('/api/ai/status', authMiddleware(), async (c) => {
  const apiKey = c.env.GEMINI_API_KEY || (typeof process !== 'undefined' ? process.env?.GEMINI_API_KEY : undefined);
  return c.json({
    configured: Boolean(apiKey && apiKey.trim()),
    model: AI_MODEL,
  });
});

aiRoutes.get('/api/ai/quota', authMiddleware(), async (c) => {
  const auth = c.get('auth');
  const apiKey = c.env.GEMINI_API_KEY || (typeof process !== 'undefined' ? process.env?.GEMINI_API_KEY : undefined);
  const org = await c.env.DB.prepare(`SELECT ai_enabled FROM organizations WHERE id = ?`)
    .bind(auth.organizationId)
    .first<{ ai_enabled?: number }>();
  const { reqLimit, charLimit } = resolveDailyLimits(c.env);
  const dayUtc = new Date().toISOString().slice(0, 10);
  const usage = await c.env.DB.prepare(
    `SELECT request_count, char_count FROM ai_usage_daily WHERE organization_id = ? AND day_utc = ?`
  )
    .bind(auth.organizationId, dayUtc)
    .first<{ request_count: number; char_count: number }>();

  return c.json({
    configured: Boolean(apiKey && apiKey.trim()),
    orgAiEnabled: Number(org?.ai_enabled ?? 1) === 1,
    model: AI_MODEL,
    dailyUsage: {
      requests: usage?.request_count ?? 0,
      requestLimit: reqLimit,
      inputChars: usage?.char_count ?? 0,
      charLimit,
    },
  });
});

aiRoutes.post('/api/ai/code-assist', authMiddleware(), requireVerifiedEmail('sensitive'), requirePermission('ai.use'), async (c) => {
  const auth = c.get('auth');
  const rl = await checkRateLimit(c.env, `ai:${auth.organizationId}:${auth.userId}`, 30, 60);
  if (rl.unavailable) {
    return c.json({ error: 'Rate limiting service is temporarily unavailable.' }, 503);
  }
  if (!rl.allowed) {
    return c.json({ error: 'AI rate limit exceeded. Please wait a minute and retry.' }, 429);
  }

  const orgPolicy = await checkOrgAiEnabled(c.env, auth.organizationId);
  if (!orgPolicy.enabled) {
    await recordAuditLog(c.env, {
      organizationId: auth.organizationId,
      actorUserId: auth.userId,
      action: 'ai.code_assist',
      resourceType: 'ai_assistant',
      status: 'denied',
      ipAddress: getClientIp(c),
      details: { reason: orgPolicy.error },
    });
    return c.json({ error: orgPolicy.error }, orgPolicy.status);
  }

  const ai = resolveGeminiClient(c.env);
  if (!ai) {
    return c.json({ error: 'Gemini AI is unavailable: GEMINI_API_KEY is not configured in server secrets.' }, 503);
  }

  const body = await c.req.json().catch(() => null);
  const parsed = z
    .object({
      instruction: z.string().min(3).max(4000),
      mode: z.enum(['generate', 'refactor', 'explain']).default('generate'),
      projectName: z.string().max(120).optional(),
      filePath: z.string().max(240).optional(),
      currentCode: z.string().max(40000).optional(),
    })
    .safeParse(body);

  if (!parsed.success) {
    return c.json({ error: 'Invalid AI code assist payload', issues: parsed.error.flatten() }, 400);
  }

  const rawPrompt = [
    `Mode: ${parsed.data.mode}`,
    parsed.data.projectName ? `Worker Project: ${parsed.data.projectName}` : '',
    parsed.data.filePath ? `Active File: ${parsed.data.filePath}` : '',
    parsed.data.currentCode ? `Current Code:\n\`\`\`\n${parsed.data.currentCode}\n\`\`\`` : '',
    `User Request: ${parsed.data.instruction}`,
  ]
    .filter(Boolean)
    .join('\n\n');

  const safePrompt = redactAiPayload(rawPrompt);
  const quota = await checkAndConsumeOrgAiQuota(c.env, auth.organizationId, safePrompt.length);
  if (!quota.allowed) {
    await recordAuditLog(c.env, {
      organizationId: auth.organizationId,
      actorUserId: auth.userId,
      action: 'ai.code_assist',
      resourceType: 'ai_assistant',
      status: 'denied',
      ipAddress: getClientIp(c),
      details: { reason: quota.error, mode: parsed.data.mode },
    });
    return c.json({ error: quota.error }, quota.status);
  }

  try {
    const response = await ai.models.generateContent({
      model: AI_MODEL,
      contents: safePrompt,
      config: {
        systemInstruction:
          'You are a senior Cloudflare Workers TypeScript/JavaScript engineer inside the ClareOS control plane. Generate clean, idiomatic Web Standards / Cloudflare Workers module syntax (`export default { async fetch(request, env, ctx) { ... } }`). When mode is generate or refactor, always provide the complete updated module file in `code` with concise technical explanation in `explanation`. When mode is explain, leave `code` empty and give a thorough architectural breakdown in `explanation`.',
        thinkingConfig: { thinkingLevel: ThinkingLevel.HIGH },
        responseMimeType: 'application/json',
        responseSchema: {
          type: Type.OBJECT,
          properties: {
            explanation: { type: Type.STRING, description: 'Concise explanation of the code or changes.' },
            code: { type: Type.STRING, description: 'Full updated Cloudflare Worker module source code, if applicable.' },
          },
          required: ['explanation'],
        },
      },
    });

    const parsedJson = JSON.parse((response.text || '{}').trim()) as { explanation?: string; code?: string };

    await recordAuditLog(c.env, {
      organizationId: auth.organizationId,
      actorUserId: auth.userId,
      action: 'ai.code_assist',
      resourceType: 'ai_assistant',
      status: 'success',
      ipAddress: getClientIp(c),
      details: { mode: parsed.data.mode, filePath: parsed.data.filePath, promptChars: safePrompt.length },
    });

    return c.json({
      explanation: parsedJson.explanation || 'Completed.',
      code: parsedJson.code || '',
    });
  } catch (err) {
    return c.json(
      { error: redactSecrets(err instanceof Error ? err.message : 'Gemini AI request failed') },
      502
    );
  }
});

aiRoutes.post('/api/ai/diagnose', authMiddleware(), requireVerifiedEmail('sensitive'), requirePermission('ai.use'), async (c) => {
  const auth = c.get('auth');
  const rl = await checkRateLimit(c.env, `ai:${auth.organizationId}:${auth.userId}`, 30, 60);
  if (rl.unavailable) {
    return c.json({ error: 'Rate limiting service is temporarily unavailable.' }, 503);
  }
  if (!rl.allowed) {
    return c.json({ error: 'AI rate limit exceeded. Please wait a minute and retry.' }, 429);
  }

  const orgPolicy = await checkOrgAiEnabled(c.env, auth.organizationId);
  if (!orgPolicy.enabled) {
    await recordAuditLog(c.env, {
      organizationId: auth.organizationId,
      actorUserId: auth.userId,
      action: 'ai.diagnose',
      resourceType: 'ai_assistant',
      status: 'denied',
      ipAddress: getClientIp(c),
      details: { reason: orgPolicy.error },
    });
    return c.json({ error: orgPolicy.error }, orgPolicy.status);
  }

  const ai = resolveGeminiClient(c.env);
  if (!ai) {
    return c.json({ error: 'Gemini AI is unavailable: GEMINI_API_KEY is not configured in server secrets.' }, 503);
  }

  const body = await c.req.json().catch(() => null);
  const parsed = z
    .object({
      contextType: z.enum(['deployment', 'proxy', 'worker', 'general']).default('deployment'),
      errorMessage: z.string().min(2).max(8000),
      logs: z.string().max(16000).optional(),
      metadata: z.record(z.string(), z.unknown()).optional(),
    })
    .safeParse(body);

  if (!parsed.success) {
    return c.json({ error: 'Invalid AI diagnosis payload', issues: parsed.error.flatten() }, 400);
  }

  const rawPrompt = [
    `Incident Type: ${parsed.data.contextType}`,
    `Error Message:\n${parsed.data.errorMessage}`,
    parsed.data.logs ? `Execution Logs:\n${parsed.data.logs}` : '',
    parsed.data.metadata ? `Metadata:\n${JSON.stringify(parsed.data.metadata, null, 2)}` : '',
  ]
    .filter(Boolean)
    .join('\n\n');

  const safePrompt = redactAiPayload(rawPrompt);
  const quota = await checkAndConsumeOrgAiQuota(c.env, auth.organizationId, safePrompt.length);
  if (!quota.allowed) {
    await recordAuditLog(c.env, {
      organizationId: auth.organizationId,
      actorUserId: auth.userId,
      action: 'ai.diagnose',
      resourceType: 'ai_assistant',
      status: 'denied',
      ipAddress: getClientIp(c),
      details: { reason: quota.error, contextType: parsed.data.contextType },
    });
    return c.json({ error: quota.error }, quota.status);
  }

  try {
    const response = await ai.models.generateContent({
      model: AI_MODEL,
      contents: safePrompt,
      config: {
        systemInstruction:
          'You are a Cloudflare Workers, D1, R2, and Edge Proxy SRE diagnosing failures in ClareOS. Identify the exact root cause and give actionable, specific remediation steps.',
        thinkingConfig: { thinkingLevel: ThinkingLevel.MEDIUM },
        responseMimeType: 'application/json',
        responseSchema: {
          type: Type.OBJECT,
          properties: {
            summary: { type: Type.STRING },
            rootCause: { type: Type.STRING },
            remediationSteps: {
              type: Type.ARRAY,
              items: { type: Type.STRING },
            },
          },
          required: ['summary', 'rootCause', 'remediationSteps'],
        },
      },
    });

    const parsedJson = JSON.parse((response.text || '{}').trim()) as {
      summary?: string;
      rootCause?: string;
      remediationSteps?: string[];
    };

    await recordAuditLog(c.env, {
      organizationId: auth.organizationId,
      actorUserId: auth.userId,
      action: 'ai.diagnose',
      resourceType: 'ai_assistant',
      status: 'success',
      ipAddress: getClientIp(c),
      details: { contextType: parsed.data.contextType, promptChars: safePrompt.length },
    });

    return c.json({
      summary: parsedJson.summary || 'Diagnosis complete.',
      rootCause: parsedJson.rootCause || 'Unknown root cause.',
      remediationSteps: Array.isArray(parsedJson.remediationSteps) ? parsedJson.remediationSteps : [],
    });
  } catch (err) {
    return c.json(
      { error: redactSecrets(err instanceof Error ? err.message : 'Gemini diagnosis failed') },
      502
    );
  }
});

aiRoutes.post('/api/ai/sql-assist', authMiddleware(), requireVerifiedEmail('sensitive'), requirePermission('ai.use'), async (c) => {
  const auth = c.get('auth');
  const rl = await checkRateLimit(c.env, `ai:${auth.organizationId}:${auth.userId}`, 30, 60);
  if (rl.unavailable) {
    return c.json({ error: 'Rate limiting service is temporarily unavailable.' }, 503);
  }
  if (!rl.allowed) {
    return c.json({ error: 'AI rate limit exceeded. Please wait a minute and retry.' }, 429);
  }

  const orgPolicy = await checkOrgAiEnabled(c.env, auth.organizationId);
  if (!orgPolicy.enabled) {
    await recordAuditLog(c.env, {
      organizationId: auth.organizationId,
      actorUserId: auth.userId,
      action: 'ai.sql_assist',
      resourceType: 'ai_assistant',
      status: 'denied',
      ipAddress: getClientIp(c),
      details: { reason: orgPolicy.error },
    });
    return c.json({ error: orgPolicy.error }, orgPolicy.status);
  }

  const ai = resolveGeminiClient(c.env);
  if (!ai) {
    return c.json({ error: 'Gemini AI is unavailable: GEMINI_API_KEY is not configured in server secrets.' }, 503);
  }

  const body = await c.req.json().catch(() => null);
  const parsed = z
    .object({
      prompt: z.string().min(3).max(2000),
      databaseName: z.string().max(120).optional(),
      tables: z
        .array(z.object({ name: z.string(), sql: z.string().nullable().optional() }))
        .max(50)
        .optional(),
    })
    .safeParse(body);

  if (!parsed.success) {
    return c.json({ error: 'Invalid SQL assist payload', issues: parsed.error.flatten() }, 400);
  }

  const schemaSummary = (parsed.data.tables || [])
    .map((t) => (t.sql ? t.sql : `TABLE ${t.name}`))
    .join('\n');
  const safePrompt = redactAiPayload(
    `Database: ${parsed.data.databaseName || 'D1 SQLite'}\nSchema:\n${schemaSummary || '(no tables provided)'}\n\nRequest: ${parsed.data.prompt}`
  );

  const quota = await checkAndConsumeOrgAiQuota(c.env, auth.organizationId, safePrompt.length);
  if (!quota.allowed) {
    await recordAuditLog(c.env, {
      organizationId: auth.organizationId,
      actorUserId: auth.userId,
      action: 'ai.sql_assist',
      resourceType: 'ai_assistant',
      status: 'denied',
      ipAddress: getClientIp(c),
      details: { reason: quota.error, databaseName: parsed.data.databaseName },
    });
    return c.json({ error: quota.error }, quota.status);
  }

  try {
    const response = await ai.models.generateContent({
      model: AI_MODEL,
      contents: safePrompt,
      config: {
        systemInstruction:
          'Generate valid SQLite / Cloudflare D1 SQL for the provided schema. Prefer safe read queries unless mutations are explicitly requested.',
        thinkingConfig: { thinkingLevel: ThinkingLevel.LOW },
        responseMimeType: 'application/json',
        responseSchema: {
          type: Type.OBJECT,
          properties: {
            sql: { type: Type.STRING, description: 'Executable SQLite/D1 SQL statement' },
            explanation: { type: Type.STRING, description: 'Brief explanation of the query' },
            isWriteOperation: { type: Type.BOOLEAN },
          },
          required: ['sql', 'explanation', 'isWriteOperation'],
        },
      },
    });

    const parsedJson = JSON.parse((response.text || '{}').trim()) as {
      sql?: string;
      explanation?: string;
      isWriteOperation?: boolean;
    };

    await recordAuditLog(c.env, {
      organizationId: auth.organizationId,
      actorUserId: auth.userId,
      action: 'ai.sql_assist',
      resourceType: 'ai_assistant',
      status: 'success',
      ipAddress: getClientIp(c),
      details: { databaseName: parsed.data.databaseName, promptChars: safePrompt.length },
    });

    return c.json({
      sql: parsedJson.sql || '',
      explanation: parsedJson.explanation || '',
      isWriteOperation: Boolean(parsedJson.isWriteOperation),
    });
  } catch (err) {
    return c.json(
      { error: redactSecrets(err instanceof Error ? err.message : 'Gemini SQL generation failed') },
      502
    );
  }
});

aiRoutes.get('/api/ai/workflows/proposals', authMiddleware(), requirePermission('ai.use'), async (c) => {
  const auth = c.get('auth');
  const limit = Number(c.req.query('limit') || 30);
  const proposals = await listAiWorkflowProposals(
    c.env,
    auth.organizationId,
    Number.isFinite(limit) ? limit : 30
  );
  return c.json({ proposals });
});

aiRoutes.post(
  '/api/ai/workflows/diagnose-and-propose',
  authMiddleware(),
  requireVerifiedEmail('sensitive'),
  requirePermission('ai.use'),
  async (c) => {
    const auth = c.get('auth');
    const rl = await checkRateLimit(c.env, `ai:${auth.organizationId}:${auth.userId}`, 30, 60);
    if (rl.unavailable) {
      return c.json({ error: 'Rate limiting service is temporarily unavailable.' }, 503);
    }
    if (!rl.allowed) {
      return c.json({ error: 'AI rate limit exceeded. Please wait a minute and retry.' }, 429);
    }

    const body = await c.req.json().catch(() => null);
    const parsed = z
      .object({
        domain: z.enum(['dns', 'proxy', 'security', 'worker', 'deployment', 'ai_gateway']),
        question: z.string().min(3).max(4000),
        accountId: z.string().max(100).optional(),
        zoneId: z.string().max(100).optional(),
        gatewayId: z.string().max(100).optional(),
        context: z.record(z.string(), z.unknown()).optional(),
        workersAiModel: z.string().max(160).optional(),
        candidateProposal: z
          .object({
            actionType: z.enum([
              'advisory_only',
              'create_dns_record',
              'update_dns_record',
              'create_waf_custom_rule',
              'create_firewall_access_rule',
              'update_ai_gateway',
            ]),
            title: z.string().min(2).max(160),
            summary: z.string().min(2).max(600),
            target: z
              .object({
                accountId: z.string().optional(),
                zoneId: z.string().optional(),
                zoneName: z.string().optional(),
                gatewayId: z.string().optional(),
                recordId: z.string().optional(),
              })
              .default({}),
            parameters: z.record(z.string(), z.unknown()).default({}),
          })
          .optional(),
      })
      .safeParse(body);

    if (!parsed.success) {
      return c.json({ error: 'Invalid workflow AI request payload', issues: parsed.error.flatten() }, 400);
    }

    const inputChars =
      parsed.data.question.length +
      JSON.stringify(parsed.data.context ?? {}).length +
      JSON.stringify(parsed.data.candidateProposal ?? {}).length;

    const quota = await checkAndConsumeOrgAiQuota(c.env, auth.organizationId, inputChars);
    if (!quota.allowed) {
      return c.json({ error: quota.error }, quota.status);
    }

    try {
      const result = await diagnoseAndProposeWorkflowChange(
        c.env,
        auth.organizationId,
        auth.userId,
        parsed.data,
        getClientIp(c)
      );
      return c.json(result);
    } catch (err) {
      if (err instanceof CloudflareApiException) {
        const status = (err.status >= 400 && err.status < 600 ? err.status : 400) as Parameters<typeof c.json>[1];
        return c.json({ error: redactSecrets(err.message), rayId: err.rayId, cfCode: err.cfCode }, status);
      }
      return c.json(
        { error: redactSecrets(err instanceof Error ? err.message : 'Workflow AI analysis failed') },
        502
      );
    }
  }
);

aiRoutes.post(
  '/api/ai/workflows/proposals/:proposalId/confirm',
  authMiddleware(),
  requireVerifiedEmail('sensitive'),
  requirePermission('ai.use'),
  async (c) => {
    const auth = c.get('auth');
    const proposalId = c.req.param('proposalId') || '';
    const body = await c.req.json().catch(() => null);
    const confirmed = body?.confirm === true;

    try {
      const proposal = await confirmAndExecuteAiProposal(
        c.env,
        auth,
        proposalId,
        { confirm: confirmed },
        getClientIp(c)
      );
      return c.json({ proposal });
    } catch (err) {
      if (err instanceof CloudflareApiException) {
        const status = (err.status >= 400 && err.status < 600 ? err.status : 400) as Parameters<typeof c.json>[1];
        return c.json({ error: redactSecrets(err.message), rayId: err.rayId, cfCode: err.cfCode }, status);
      }
      return c.json({ error: redactSecrets(err instanceof Error ? err.message : 'Proposal execution failed') }, 400);
    }
  }
);

aiRoutes.post(
  '/api/ai/workflows/proposals/:proposalId/reject',
  authMiddleware(),
  requireVerifiedEmail('sensitive'),
  requirePermission('ai.use'),
  async (c) => {
    const auth = c.get('auth');
    const proposalId = c.req.param('proposalId') || '';
    try {
      const proposal = await rejectAiWorkflowProposal(c.env, auth, proposalId, getClientIp(c));
      return c.json({ proposal });
    } catch (err) {
      if (err instanceof CloudflareApiException) {
        const status = (err.status >= 400 && err.status < 600 ? err.status : 400) as Parameters<typeof c.json>[1];
        return c.json({ error: redactSecrets(err.message) }, status);
      }
      return c.json({ error: redactSecrets(err instanceof Error ? err.message : 'Failed to reject proposal') }, 400);
    }
  }
);

export { aiRoutes };

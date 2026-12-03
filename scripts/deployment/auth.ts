import { redactSecrets } from '../../src/worker/crypto';
import {
  ACCOUNT_ID_REGEX,
  type CliRunnerFn,
  defaultRunCli,
} from './validation';

export type CloudflareAuthSource = 'workers-builds-native' | 'oauth' | 'env-api-token';

export interface CloudflareAccountSummary {
  id: string;
  name: string;
}

export interface CloudflareAuthVerificationResult {
  accountId: string;
  accountIds: string[];
  accounts: CloudflareAccountSummary[];
  authType: string | null;
  authSource: CloudflareAuthSource;
  workersBuildsNative: boolean;
  email: string | null;
  tokenPermissions: string[];
}

export interface WorkersBuildsAuthAssessment {
  workersCiDetected: boolean;
  authenticated: boolean;
  workersBuildsNativeVerified: boolean;
  localEnvTokenDetected: boolean;
  authSource: CloudflareAuthSource | 'unauthenticated';
  reason: string;
}

export function parseWranglerWhoAmIDetails(output: string): {
  loggedIn: boolean | null;
  authType: string | null;
  email: string | null;
  accounts: CloudflareAccountSummary[];
  accountIds: string[];
  tokenPermissions: string[];
} {
  const clean = output.replace(/\u001b\[[0-9;]*m/g, '');
  const accountsById = new Map<string, CloudflareAccountSummary>();
  let loggedIn: boolean | null = null;
  let authType: string | null = null;
  let email: string | null = null;
  const tokenPermissions: string[] = [];

  const trimmed = clean.trim();
  const jsonStart = trimmed.indexOf('{');
  if (jsonStart >= 0) {
    try {
      const parsed = JSON.parse(trimmed.slice(jsonStart)) as {
        loggedIn?: unknown;
        authType?: unknown;
        email?: unknown;
        accounts?: Array<{ id?: unknown; name?: unknown }>;
        tokenPermissions?: unknown;
      };
      if (typeof parsed.loggedIn === 'boolean') {
        loggedIn = parsed.loggedIn;
      }
      if (typeof parsed.authType === 'string' && parsed.authType.trim()) {
        authType = parsed.authType.trim();
      }
      if (typeof parsed.email === 'string' && parsed.email.trim()) {
        email = parsed.email.trim();
      }
      if (Array.isArray(parsed.tokenPermissions)) {
        for (const perm of parsed.tokenPermissions) {
          if (typeof perm === 'string' && perm.trim()) {
            tokenPermissions.push(perm.trim());
          }
        }
      }
      if (Array.isArray(parsed.accounts)) {
        for (const account of parsed.accounts) {
          if (typeof account?.id === 'string' && ACCOUNT_ID_REGEX.test(account.id.trim())) {
            const id = account.id.trim().toLowerCase();
            const name = typeof account.name === 'string' && account.name.trim() ? account.name.trim() : id;
            accountsById.set(id, { id, name });
          }
        }
      }
    } catch {
      // Fall back to text/table extraction below
    }
  }

  for (const match of clean.matchAll(/[│|]\s*([^│|\n]+?)\s*[│|]\s*([0-9a-f]{32})\s*[│|]/gi)) {
    const name = match[1].trim();
    const id = match[2].toLowerCase();
    if (!accountsById.has(id)) {
      accountsById.set(id, { id, name: name && !/^Account Name$/i.test(name) ? name : id });
    }
  }

  for (const match of clean.matchAll(/dash\.cloudflare\.com\/([0-9a-f]{32})\/api-tokens/gi)) {
    const id = match[1].toLowerCase();
    if (!accountsById.has(id)) {
      accountsById.set(id, { id, name: id });
    }
  }

  for (const match of clean.matchAll(/Account ID\s*:\s*([0-9a-f]{32})/gi)) {
    const id = match[1].toLowerCase();
    if (!accountsById.has(id)) {
      accountsById.set(id, { id, name: id });
    }
  }

  if (!authType) {
    if (/logged in with an OAuth Token/i.test(clean)) authType = 'OAuth Token';
    else if (/logged in with an Account API Token/i.test(clean)) authType = 'Account API Token';
    else if (/logged in with a User API Token/i.test(clean)) authType = 'User API Token';
  }

  const accounts = [...accountsById.values()];
  return {
    loggedIn,
    authType,
    email,
    accounts,
    accountIds: accounts.map((a) => a.id),
    tokenPermissions,
  };
}

export function parseWranglerWhoAmIAccountIds(output: string): string[] {
  return parseWranglerWhoAmIDetails(output).accountIds;
}

export function assessWorkersBuildsAuthReadiness(
  envVars: Record<string, string | undefined>,
  whoamiOutput: string,
  whoamiStatus: number | null
): WorkersBuildsAuthAssessment {
  const workersCiDetected = envVars.WORKERS_CI === '1' || envVars.CF_WORKERS_CI === '1';
  const localEnvTokenDetected = Boolean(envVars.CLOUDFLARE_API_TOKEN?.trim()) && !workersCiDetected;
  const details = parseWranglerWhoAmIDetails(whoamiOutput);

  if (whoamiStatus !== 0 || details.loggedIn === false || details.accountIds.length === 0) {
    return {
      workersCiDetected,
      authenticated: false,
      workersBuildsNativeVerified: false,
      localEnvTokenDetected,
      authSource: 'unauthenticated',
      reason: localEnvTokenDetected
        ? 'A local CLOUDFLARE_API_TOKEN is set in the environment, but Wrangler authentication failed or could not verify an account; local tokens do not prove native Workers Builds authentication works.'
        : 'Not authenticated with Cloudflare. Connect your repository in Cloudflare Workers Builds or run `wrangler login`, then re-run `npm run deploy`.',
    };
  }

  if (workersCiDetected) {
    return {
      workersCiDetected: true,
      authenticated: true,
      workersBuildsNativeVerified: true,
      localEnvTokenDetected: false,
      authSource: 'workers-builds-native',
      reason: `Authenticated inside Cloudflare Workers Builds (${details.authType || 'native CI session'}) for account ${details.accountIds[0]}.`,
    };
  }

  if (details.authType === 'OAuth Token' && !localEnvTokenDetected) {
    return {
      workersCiDetected: false,
      authenticated: true,
      workersBuildsNativeVerified: false,
      localEnvTokenDetected: false,
      authSource: 'oauth',
      reason: `Authenticated via Cloudflare OAuth session (${details.email || details.accountIds[0]}).`,
    };
  }

  return {
    workersCiDetected: false,
    authenticated: true,
    workersBuildsNativeVerified: false,
    localEnvTokenDetected: true,
    authSource: 'env-api-token',
    reason:
      'Authenticated via local CLOUDFLARE_API_TOKEN outside Cloudflare Workers Builds; this proves local CLI access only and does NOT verify native Workers Builds Git integration.',
  };
}

export function verifyCloudflareAuthentication(options?: {
  expectedAccountId?: string | null;
  envVars?: Record<string, string | undefined>;
  runCli?: CliRunnerFn;
}): CloudflareAuthVerificationResult {
  const runCli = options?.runCli ?? defaultRunCli;
  const envVars = options?.envVars ?? process.env;

  let result = runCli('bunx', ['--no-install', 'wrangler', 'whoami', '--json']);
  let output = `${result.stdout || ''}\n${result.stderr || ''}`;

  if (result.status !== 0 && /unknown argument|unknown option/i.test(output)) {
    result = runCli('bunx', ['--no-install', 'wrangler', 'whoami']);
    output = `${result.stdout || ''}\n${result.stderr || ''}`;
  }

  if (result.status !== 0) {
    const cleanErr = redactSecrets(output.trim());
    throw new Error(
      `Not authenticated with Cloudflare (${cleanErr || 'wrangler whoami failed'}). Connect Git in Cloudflare Workers Builds or run \`wrangler login\`, then re-run \`npm run deploy\`.`
    );
  }

  let details = parseWranglerWhoAmIDetails(output);
  if (details.accountIds.length === 0 && !/"accounts"\s*:/i.test(output)) {
    const fallback = runCli('bunx', ['--no-install', 'wrangler', 'whoami']);
    if (fallback.status === 0) {
      output = `${fallback.stdout || ''}\n${fallback.stderr || ''}`;
      details = parseWranglerWhoAmIDetails(output);
    }
  }

  if (details.loggedIn === false || details.accountIds.length === 0) {
    throw new Error(
      'Not authenticated with Cloudflare (no verifiable Account ID returned). Connect Git in Cloudflare Workers Builds or run `wrangler login`, then re-run `npm run deploy`.'
    );
  }

  const expected = options?.expectedAccountId?.trim().toLowerCase();
  if (expected && !details.accountIds.includes(expected)) {
    throw new Error(
      `Authenticated Wrangler account (${details.accountIds.join(', ')}) does not match the intended Cloudflare account ${expected}.`
    );
  }
  if (!expected && details.accountIds.length !== 1) {
    throw new Error(
      'Multiple Cloudflare accounts were reported by Wrangler. Set CLOUDFLARE_ACCOUNT_ID to select the intended account explicitly.'
    );
  }

  const assessment = assessWorkersBuildsAuthReadiness(envVars, output, result.status);
  const resolvedAccountId = expected || details.accountIds[0];

  return {
    accountId: resolvedAccountId,
    accountIds: details.accountIds,
    accounts: details.accounts,
    authType: details.authType,
    authSource: assessment.authSource === 'unauthenticated' ? 'env-api-token' : assessment.authSource,
    workersBuildsNative: assessment.workersBuildsNativeVerified,
    email: details.email,
    tokenPermissions: details.tokenPermissions,
  };
}

export function fetchWhoAmIInfo(
  runCli: CliRunnerFn = defaultRunCli
): {
  loggedIn: boolean;
  authType: string | null;
  email: string | null;
  accounts: CloudflareAccountSummary[];
  accountIds: string[];
  tokenPermissions: string[];
} {
  let res = runCli('bunx', ['--no-install', 'wrangler', 'whoami', '--json']);
  let output = `${res.stdout || ''}\n${res.stderr || ''}`.trim();

  if (res.status !== 0 && /unknown argument|unknown option/i.test(output)) {
    res = runCli('bunx', ['--no-install', 'wrangler', 'whoami']);
    output = `${res.stdout || ''}\n${res.stderr || ''}`.trim();
  }

  if (res.status !== 0) {
    const cleanErr = redactSecrets(output);
    throw new Error(
      `Cloudflare Wrangler authentication verification failed (${cleanErr || 'exit code non-zero'}). Connect Git in Cloudflare Workers Builds or run \`wrangler login\`.`
    );
  }

  const trimmed = (res.stdout || '').trim();
  const jsonStart = trimmed.indexOf('{');
  if (jsonStart >= 0) {
    let parsed: {
      loggedIn?: unknown;
      authType?: unknown;
      email?: unknown;
      accounts?: Array<{ id?: unknown; name?: unknown }>;
      tokenPermissions?: unknown;
    };
    try {
      parsed = JSON.parse(trimmed.slice(jsonStart)) as typeof parsed;
    } catch {
      throw new Error('Wrangler whoami returned malformed JSON; refusing to continue.');
    }
    if (parsed.loggedIn === false) {
      throw new Error('Cloudflare session is not authenticated (loggedIn=false).');
    }
    const details = parseWranglerWhoAmIDetails(trimmed);
    if (details.accountIds.length === 0) {
      throw new Error('Cloudflare session is not authenticated (no Cloudflare Account ID returned).');
    }
    return {
      loggedIn: true,
      authType: details.authType,
      email: details.email,
      accounts: details.accounts,
      accountIds: details.accountIds,
      tokenPermissions: details.tokenPermissions,
    };
  }

  const details = parseWranglerWhoAmIDetails(output);
  if (details.accountIds.length === 0) {
    throw new Error(
      'Wrangler whoami returned malformed JSON or no verifiable Cloudflare Account ID; refusing to continue.'
    );
  }

  return {
    loggedIn: true,
    authType: details.authType,
    email: details.email,
    accounts: details.accounts,
    accountIds: details.accountIds,
    tokenPermissions: details.tokenPermissions,
  };
}

export function verifyAuthenticatedCloudflareAccount(
  expectedAccountId?: string | null,
  runCli: CliRunnerFn = defaultRunCli
): string {
  return verifyCloudflareAuthentication({ expectedAccountId, runCli }).accountId;
}

export async function verifyTokenAccountConsistencyViaApi(params: {
  accountId: string;
  apiToken: string;
  fetchFn?: typeof fetch;
  timeoutMs?: number;
  retryDelaysMs?: readonly number[];
}): Promise<{ verified: boolean; accountName?: string }> {
  const fetchImpl = params.fetchFn ?? fetch;
  const timeoutMs = params.timeoutMs ?? 15_000;
  const retryDelays = params.retryDelaysMs ?? [25, 50];

  interface CloudflareAccountEnvelope {
    success?: boolean;
    errors?: Array<{ code?: number; message?: string }>;
    result?: { id?: string; name?: string };
  }

  let lastResponse: Response | null = null;
  let lastBody: CloudflareAccountEnvelope | null = null;

  for (let attempt = 0; attempt <= retryDelays.length; attempt++) {
    if (attempt > 0) {
      await new Promise((resolve) => setTimeout(resolve, retryDelays[attempt - 1]));
    }
    let response: Response;
    try {
      const signal = typeof AbortSignal !== 'undefined' && typeof AbortSignal.timeout === 'function'
        ? AbortSignal.timeout(timeoutMs)
        : undefined;
      response = await fetchImpl(
        `https://api.cloudflare.com/client/v4/accounts/${encodeURIComponent(params.accountId)}`,
        {
          method: 'GET',
          headers: {
            Authorization: `Bearer ${params.apiToken}`,
            'Content-Type': 'application/json',
          },
          ...(signal ? { signal } : {}),
        }
      );
    } catch (err) {
      if (attempt < retryDelays.length) {
        continue;
      }
      const detail = redactSecrets(err instanceof Error ? err.message : String(err));
      throw new Error(
        `Cloudflare API network failure while verifying account ownership (${detail || 'request failed'}). Treating account state as unknown.`
      );
    }

    let body: CloudflareAccountEnvelope | null = null;
    try {
      body = (await response.json()) as CloudflareAccountEnvelope;
    } catch {
      body = null;
    }

    lastResponse = response;
    lastBody = body;

    if ((response.status === 429 || response.status >= 500) && attempt < retryDelays.length) {
      continue;
    }
    break;
  }

  const response = lastResponse!;
  const body = lastBody;

  const errSummary = redactSecrets(
    body?.errors?.map((e) => `${e.message || 'error'}${e.code ? ` [code: ${e.code}]` : ''}`).join('; ') ||
      `HTTP ${response.status}`
  );

  if (response.status === 401) {
    throw new Error(
      `Cloudflare authentication failed while verifying account ${params.accountId} (${errSummary}). Verify Workers Builds authorization or CLOUDFLARE_API_TOKEN.`
    );
  }
  if (response.status === 403) {
    throw new Error(
      `Cloudflare API permission denied while verifying account ${params.accountId} (${errSummary}). Ensure the token has Account/D1/Workers permissions.`
    );
  }
  if (response.status === 404) {
    throw new Error(
      `Wrong Cloudflare account: authenticated token cannot access account ${params.accountId} (${errSummary}).`
    );
  }
  if (response.status === 429) {
    throw new Error(
      `Cloudflare API rate limited while verifying account ${params.accountId} (${errSummary}). Retry deployment shortly.`
    );
  }
  if (!response.ok || body?.success === false || !body?.result?.id) {
    throw new Error(
      `Cloudflare API returned an error while verifying account ${params.accountId} (${errSummary}).`
    );
  }
  if (body.result.id.toLowerCase() !== params.accountId.toLowerCase()) {
    throw new Error(
      `Account mismatch: Cloudflare API resolved account ${body.result.id}, expected ${params.accountId}.`
    );
  }

  return { verified: true, accountName: body.result.name };
}

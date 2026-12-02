import { generateUuid, redactSecrets } from '../crypto';
import type { WorkerEnv } from '../types';
import type {
  CatalogBuildManifestReport,
  CatalogClassification,
  CatalogCloudflareServiceId,
  CatalogComplexity,
  CatalogDeploymentTarget,
  CatalogDependencyRiskItem,
  CatalogEnvVarItem,
  CatalogEvaluationChecks,
  CatalogEvaluationRunRecord,
  CatalogExternalServiceItem,
  CatalogLicenseCategory,
  CatalogLicenseFindings,
  CatalogRequiredBindingItem,
  CatalogRunStatus,
  CatalogSecretDeclarationItem,
  CatalogSecurityFindingItem,
  CatalogServiceSupportItem,
} from '../../types/api';
import { inspectProjectBuildManifest } from './build-execution';
import {
  extractGithubRateLimit,
  fetchGithubJson,
  githubApiFetchOptions,
} from './catalog-discovery-service';
import {
  invalidateStalePromotionCandidatesForRepo,
  mapEvaluationRunRow,
  type CatalogEvaluationRunRow,
  type CatalogRepositoryRow,
} from './catalog-shared';
import { readResponseBytesWithLimit } from './git-source';
import { safeOutboundFetch } from '../../proxy-worker/upstream-fetch';
import {
  parseWranglerConfig,
  validateNormalizedWranglerConfig,
  type NormalizedWranglerConfig,
} from './wrangler-parser';

export const EVALUATOR_VERSION = 'phaseB-static-v1';

const MAX_FILES_PER_EVAL = 25;
const MAX_FILE_BYTES = 262_144; // 256 KB per file
const MAX_TOTAL_BYTES = 2_097_152; // 2 MB per evaluation
const MAX_WORKFLOW_FILES = 5;
const MAX_ENTRY_FILES = 4;
const STALE_DAYS_THRESHOLD = 365;
const MAX_EVAL_RETRIES = 5;
const EVALUATION_LOCK_TTL_MS = 10 * 60 * 1000;

const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const HEX32_RE = /^[0-9a-f]{32}$/i;

const SECRET_VALUE_PATTERNS: Array<{ ruleName: string; pattern: RegExp; label: string }> = [
  { ruleName: 'stripe_secret_key', pattern: /\bsk_(?:live|test)_[A-Za-z0-9]{12,}\b/, label: 'Stripe secret key' },
  { ruleName: 'github_oauth_token', pattern: /\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b/, label: 'GitHub token' },
  { ruleName: 'github_fine_grained_pat', pattern: /\bgithub_pat_[A-Za-z0-9_]{20,}\b/, label: 'GitHub fine-grained PAT' },
  { ruleName: 'slack_token', pattern: /\bxox[baprs]-[A-Za-z0-9-]{10,}\b/, label: 'Slack token' },
  { ruleName: 'aws_access_key', pattern: /\bAKIA[0-9A-Z]{16}\b/, label: 'AWS access key' },
  { ruleName: 'openai_api_key', pattern: /\bsk-proj-[A-Za-z0-9_-]{20,}\b/, label: 'OpenAI API key' },
  { ruleName: 'anthropic_api_key', pattern: /\bsk-ant-[A-Za-z0-9_-]{20,}\b/, label: 'Anthropic API key' },
  { ruleName: 'google_api_key', pattern: /\bAIza[0-9A-Za-z_-]{30,}\b/, label: 'Google API key' },
  { ruleName: 'private_key_block', pattern: /-----BEGIN (?:RSA |EC |OPENSSH |PGP )?PRIVATE KEY-----/, label: 'Private key block' },
  { ruleName: 'bearer_credential', pattern: /\bBearer\s+[A-Za-z0-9._~+/-]{28,}\b/, label: 'Hardcoded Bearer credential' },
];

const SENSITIVE_VAR_NAME_RE =
  /(?:SECRET|PASSWORD|PASSWD|PRIVATE_KEY|API_KEY|API_TOKEN|ACCESS_TOKEN|REFRESH_TOKEN|AUTH_TOKEN|BOT_TOKEN|CLIENT_SECRET|SIGNING_KEY|WEBHOOK_SECRET|ENCRYPTION_KEY|SERVICE_ROLE_KEY|DATABASE_URL)/i;

const SAFE_PLACEHOLDER_RE =
  /^(?:|\{\{[^}]+\}\}|<[^>]+>|\$\{\{[^}]+\}\}|\$\{[^}]+\}|your[-_a-z0-9]*|replace[-_ ]?me|changeme|change[-_ ]?me|example[-_a-z0-9]*|sample[-_a-z0-9]*|dummy[-_a-z0-9]*|test[-_a-z0-9]*|placeholder[-_a-z0-9]*|xxx+|\*{3,}|dev[-_ ]?only|local[-_ ]?dev|http:\/\/localhost[:/\w.-]*|postgres(?:ql)?:\/\/(?:user|postgres):(?:pass|password)@localhost[:/\w.-]*)$/i;

const LIFECYCLE_SCRIPT_NAMES = [
  'preinstall',
  'install',
  'postinstall',
  'prepare',
  'prepublish',
  'prepublishOnly',
  'prepack',
];

const NATIVE_ADDON_PACKAGES: Record<string, string> = {
  sharp: 'Uses native libvips C++ binaries incompatible with Cloudflare Workers V8 isolates.',
  'better-sqlite3': 'Native SQLite N-API addon cannot run in Cloudflare Workers (use Cloudflare D1 instead).',
  sqlite3: 'Native C++ SQLite addon cannot run in Cloudflare Workers (use Cloudflare D1 instead).',
  bcrypt: 'Native C++ addon cannot run in Cloudflare Workers (use Web Crypto PBKDF2 or bcryptjs).',
  argon2: 'Native C++ addon cannot run in Cloudflare Workers (use Web Crypto or WASM argon2).',
  canvas: 'Native Cairo C++ bindings cannot run in Cloudflare Workers.',
  'node-gyp': 'Requires native C/C++ compilation incompatible with Cloudflare Workers.',
  'prebuild-install': 'Downloads prebuilt native Node binaries incompatible with Cloudflare Workers.',
  fsevents: 'macOS native filesystem watcher cannot run in Cloudflare Workers.',
  re2: 'Native C++ RE2 binding cannot run in Cloudflare Workers.',
  '@grpc/grpc-js': 'Uses Node HTTP/2 & net sockets that fail in standard Cloudflare Workers.',
  oracledb: 'Native Oracle client driver incompatible with Cloudflare Workers.',
  'sodium-native': 'Native libsodium bindings cannot run in Cloudflare Workers.',
  leveldown: 'Native LevelDB bindings cannot run in Cloudflare Workers.',
  rocksdb: 'Native RocksDB bindings cannot run in Cloudflare Workers.',
  puppeteer: 'Launches local Chromium binary; requires @cloudflare/puppeteer + Browser Rendering instead.',
  playwright: 'Launches local browser binaries incompatible with Cloudflare Workers.',
};

const EXTERNAL_SERVICE_SIGNATURES: Array<{
  provider: string;
  label: string;
  classification: CatalogExternalServiceItem['classification'];
  packages: string[];
  envPrefixes: string[];
  notes: string;
}> = [
  {
    provider: 'postgresql',
    label: 'PostgreSQL / Neon / Supabase Postgres',
    classification: 'external_service',
    packages: ['pg', 'postgres', '@neondatabase/serverless', '@prisma/client', 'drizzle-orm'],
    envPrefixes: ['DATABASE_URL', 'POSTGRES_URL', 'PGHOST', 'PGPASSWORD', 'NEON_DATABASE_URL'],
    notes: 'Requires an external PostgreSQL database host and connection string (or Cloudflare Hyperdrive).',
  },
  {
    provider: 'mysql',
    label: 'MySQL / PlanetScale / MariaDB',
    classification: 'external_service',
    packages: ['mysql2', 'mariadb', '@planetscale/database'],
    envPrefixes: ['MYSQL_URL', 'PLANETSCALE_DATABASE_URL'],
    notes: 'Requires external MySQL-compatible database connectivity.',
  },
  {
    provider: 'mongodb',
    label: 'MongoDB',
    classification: 'external_service',
    packages: ['mongodb', 'mongoose'],
    envPrefixes: ['MONGODB_URI', 'MONGO_URL'],
    notes: 'Requires an external MongoDB cluster and connection URI.',
  },
  {
    provider: 'redis',
    label: 'Redis / Upstash Redis',
    classification: 'external_service',
    packages: ['redis', 'ioredis', '@upstash/redis'],
    envPrefixes: ['REDIS_URL', 'UPSTASH_REDIS_REST_URL', 'UPSTASH_REDIS_REST_TOKEN'],
    notes: 'Requires external Redis/Upstash service credentials (note: raw TCP redis/ioredis may require Hyperdrive or HTTP client).',
  },
  {
    provider: 'openai',
    label: 'OpenAI API',
    classification: 'external_service',
    packages: ['openai'],
    envPrefixes: ['OPENAI_API_KEY'],
    notes: 'Requires an OpenAI API key credential.',
  },
  {
    provider: 'anthropic',
    label: 'Anthropic Claude API',
    classification: 'external_service',
    packages: ['@anthropic-ai/sdk'],
    envPrefixes: ['ANTHROPIC_API_KEY'],
    notes: 'Requires an Anthropic API key credential.',
  },
  {
    provider: 'google_gemini',
    label: 'Google Gemini API',
    classification: 'external_service',
    packages: ['@google/genai', '@google/generative-ai'],
    envPrefixes: ['GEMINI_API_KEY', 'GOOGLE_API_KEY'],
    notes: 'Requires a Google Gemini API key credential.',
  },
  {
    provider: 'stripe',
    label: 'Stripe Billing API',
    classification: 'external_service',
    packages: ['stripe'],
    envPrefixes: ['STRIPE_SECRET_KEY', 'STRIPE_WEBHOOK_SECRET'],
    notes: 'Requires Stripe API credentials and webhook signing secret.',
  },
  {
    provider: 'supabase',
    label: 'Supabase Platform',
    classification: 'external_service',
    packages: ['@supabase/supabase-js'],
    envPrefixes: ['SUPABASE_URL', 'SUPABASE_ANON_KEY', 'SUPABASE_SERVICE_ROLE_KEY'],
    notes: 'Requires an external Supabase project URL and API keys.',
  },
  {
    provider: 'clerk',
    label: 'Clerk Authentication',
    classification: 'external_service',
    packages: ['@clerk/backend', '@clerk/nextjs', '@clerk/clerk-sdk-node'],
    envPrefixes: ['CLERK_SECRET_KEY', 'CLERK_PUBLISHABLE_KEY'],
    notes: 'Requires a Clerk application and secret keys.',
  },
  {
    provider: 'resend',
    label: 'Resend / SendGrid Email',
    classification: 'external_service',
    packages: ['resend', '@sendgrid/mail', 'postmark', 'nodemailer'],
    envPrefixes: ['RESEND_API_KEY', 'SENDGRID_API_KEY', 'POSTMARK_SERVER_TOKEN', 'SMTP_HOST'],
    notes: 'Requires an external email delivery provider and API key.',
  },
  {
    provider: 'aws',
    label: 'AWS Services (S3 / SES / SQS)',
    classification: 'external_service',
    packages: ['@aws-sdk/client-s3', '@aws-sdk/client-ses', '@aws-sdk/client-sqs', 'aws-sdk'],
    envPrefixes: ['AWS_ACCESS_KEY_ID', 'AWS_SECRET_ACCESS_KEY'],
    notes: 'Requires AWS IAM credentials and external cloud resources.',
  },
  {
    provider: 'sentry',
    label: 'Sentry Telemetry',
    classification: 'optional_integration',
    packages: ['@sentry/cloudflare', '@sentry/node', '@sentry/nextjs'],
    envPrefixes: ['SENTRY_DSN', 'SENTRY_AUTH_TOKEN'],
    notes: 'Optional external error tracking via Sentry DSN.',
  },
];

const SUPPORTED_SERVICE_DEFS: Array<{
  service: CatalogCloudflareServiceId;
  label: string;
  supportedByClareos: boolean;
  notes: string;
}> = [
  {
    service: 'workers',
    label: 'Cloudflare Workers',
    supportedByClareos: true,
    notes: 'Directly supported by the ClareOS Worker module deployment engine.',
  },
  {
    service: 'd1',
    label: 'Cloudflare D1',
    supportedByClareos: true,
    notes: 'Supported by ClareOS D1 binding attachment and provisioning.',
  },
  {
    service: 'r2',
    label: 'Cloudflare R2',
    supportedByClareos: true,
    notes: 'Supported by ClareOS R2 bucket binding attachment and provisioning.',
  },
  {
    service: 'kv',
    label: 'Workers KV',
    supportedByClareos: true,
    notes: 'Supported by ClareOS KV namespace binding attachment and provisioning.',
  },
  {
    service: 'durable_objects',
    label: 'Durable Objects',
    supportedByClareos: true,
    notes: 'Supported by ClareOS Durable Object bindings and migrations.',
  },
  {
    service: 'queues',
    label: 'Cloudflare Queues',
    supportedByClareos: true,
    notes: 'Supported by ClareOS Queue producer bindings and consumer sync.',
  },
  {
    service: 'services',
    label: 'Service Bindings',
    supportedByClareos: true,
    notes: 'Supported by ClareOS Worker-to-Worker service bindings.',
  },
  {
    service: 'workers_ai',
    label: 'Workers AI ([ai])',
    supportedByClareos: false,
    notes: 'Detected in repository, but [ai] binding attachment is not supported in the ClareOS Worker deployment engine yet.',
  },
  {
    service: 'vectorize',
    label: 'Vectorize ([[vectorize]])',
    supportedByClareos: false,
    notes: 'Detected in repository, but Vectorize provisioning and binding attachment are not supported by ClareOS yet.',
  },
  {
    service: 'browser_rendering',
    label: 'Browser Rendering ([browser])',
    supportedByClareos: false,
    notes: 'Detected in repository, but Browser Rendering binding attachment is not supported by ClareOS yet.',
  },
  {
    service: 'hyperdrive',
    label: 'Hyperdrive ([[hyperdrive]])',
    supportedByClareos: false,
    notes: 'Detected in repository, but Hyperdrive provisioning and binding attachment are not supported by ClareOS yet.',
  },
];

export class CatalogEvaluationError extends Error {
  public readonly status: number;
  constructor(message: string, status = 400) {
    super(message);
    this.name = 'CatalogEvaluationError';
    this.status = status;
  }
}

interface GithubCommitResponse {
  sha?: string;
}

interface GithubTreeResponse {
  sha?: string;
  truncated?: boolean;
  tree?: Array<{ path?: string; type?: string; size?: number }>;
}

interface GithubContentResponse {
  type?: string;
  size?: number;
  encoding?: string;
  content?: string;
  name?: string;
  path?: string;
}

function maskSecretPreview(rawSecret: string): string {
  const clean = rawSecret.trim();
  if (clean.length <= 6) return '****';
  return `${clean.slice(0, 5)}...****`;
}

function isSafeCommitOrRef(ref: string): boolean {
  return Boolean(ref && !ref.includes('..') && /^[A-Za-z0-9._-]{1,128}$/.test(ref));
}

function isSafeRelativeConfigPath(rawPath: string): boolean {
  const trimmed = rawPath.trim();
  if (!trimmed || trimmed.includes('\0') || trimmed.includes('\\')) return false;
  if (trimmed.startsWith('/') || /^[A-Za-z]:/.test(trimmed)) return false;
  const segments = trimmed.split('/');
  return !segments.some((s) => s === '..');
}

function parseUtcTimestampMs(ts: string | null | undefined): number | null {
  if (!ts) return null;
  const trimmed = ts.trim();
  if (!trimmed) return null;
  const normalized = trimmed.includes('T') ? trimmed : `${trimmed.replace(' ', 'T')}Z`;
  const ms = Date.parse(normalized);
  return Number.isFinite(ms) ? ms : null;
}

function sanitizePreservedUnknown(val: unknown, depth = 0): unknown {
  if (depth > 8) return '[TRUNCATED]';
  if (typeof val === 'string') {
    const matched = SECRET_VALUE_PATTERNS.some((r) => r.pattern.test(val));
    return matched ? '[REDACTED]' : redactSecrets(val);
  }
  if (Array.isArray(val)) {
    return val.map((item) => sanitizePreservedUnknown(item, depth + 1));
  }
  if (val && typeof val === 'object') {
    const out: Record<string, unknown> = {};
    for (const [k, v] of Object.entries(val as Record<string, unknown>)) {
      if (SENSITIVE_VAR_NAME_RE.test(k) && typeof v === 'string' && v.trim() && !SAFE_PLACEHOLDER_RE.test(v)) {
        out[k] = '[REDACTED]';
      } else {
        out[k] = sanitizePreservedUnknown(v, depth + 1);
      }
    }
    return out;
  }
  return val;
}

function decodeGithubFileContent(payload: GithubContentResponse): string | null {
  if (typeof payload.content !== 'string') return null;
  if (!payload.encoding || payload.encoding === 'utf-8' || payload.encoding === 'utf8') {
    return payload.content;
  }
  if (payload.encoding === 'base64') {
    const cleaned = payload.content.replace(/\s+/g, '');
    if (typeof Buffer !== 'undefined') {
      return Buffer.from(cleaned, 'base64').toString('utf8');
    }
    const binary = atob(cleaned);
    const bytes = new Uint8Array(binary.length);
    for (let i = 0; i < binary.length; i++) {
      bytes[i] = binary.charCodeAt(i);
    }
    return new TextDecoder().decode(bytes);
  }
  return null;
}

async function fetchGithubBoundedFile(
  env: WorkerEnv,
  repoFullName: string,
  commitSha: string,
  repoPath: string,
  authHeaders: Record<string, string>,
  remainingTotalBytes: number
): Promise<
  | { ok: true; contentText: string; bytesUsed: number; rateLimitRemaining: number | null }
  | { ok: false; reason: string; rateLimitRemaining: number | null; notFound?: boolean }
> {
  const encodedPath = repoPath
    .split('/')
    .map((seg) => encodeURIComponent(seg))
    .join('/');
  const url = `https://api.github.com/repos/${repoFullName}/contents/${encodedPath}?ref=${encodeURIComponent(commitSha)}`;

  const { response } = await safeOutboundFetch(url, githubApiFetchOptions(env, authHeaders));
  const rateLimit = extractGithubRateLimit(response.headers);

  if (!response.ok) {
    return {
      ok: false,
      reason: response.status === 404 ? 'Not found at commit' : `GitHub HTTP ${response.status}`,
      rateLimitRemaining: rateLimit.remaining,
      notFound: response.status === 404,
    };
  }

  const maxFetchBytes = Math.min(MAX_FILE_BYTES * 2, Math.max(4096, remainingTotalBytes * 2));
  const rawBytes = await readResponseBytesWithLimit(response, maxFetchBytes);
  const rawText = new TextDecoder().decode(rawBytes);

  const contentType = response.headers.get('content-type') || '';
  if (contentType.includes('application/json') || rawText.trimStart().startsWith('{')) {
    try {
      const parsed = JSON.parse(rawText) as GithubContentResponse;
      if (parsed && typeof parsed === 'object' && ('content' in parsed || 'type' in parsed)) {
        if (parsed.type && parsed.type !== 'file') {
          return { ok: false, reason: `Not a regular file (${parsed.type})`, rateLimitRemaining: rateLimit.remaining };
        }
        if (typeof parsed.size === 'number' && parsed.size > MAX_FILE_BYTES) {
          return {
            ok: false,
            reason: `File size (${parsed.size} bytes) exceeds ${MAX_FILE_BYTES}-byte static limit`,
            rateLimitRemaining: rateLimit.remaining,
          };
        }
        const decoded = decodeGithubFileContent(parsed);
        if (decoded === null) {
          return {
            ok: false,
            reason: `Unsupported file encoding (${parsed.encoding || 'unknown'})`,
            rateLimitRemaining: rateLimit.remaining,
          };
        }
        const byteLen = new TextEncoder().encode(decoded).byteLength;
        if (byteLen > MAX_FILE_BYTES || byteLen > remainingTotalBytes) {
          return {
            ok: false,
            reason: 'Decoded file exceeds evaluation byte budget',
            rateLimitRemaining: rateLimit.remaining,
          };
        }
        return { ok: true, contentText: decoded, bytesUsed: byteLen, rateLimitRemaining: rateLimit.remaining };
      }
    } catch {
      // Fall through to raw text if file itself is JSON (e.g. package.json via raw response)
    }
  }

  if (rawBytes.byteLength > MAX_FILE_BYTES || rawBytes.byteLength > remainingTotalBytes) {
    return {
      ok: false,
      reason: 'File exceeds evaluation byte budget',
      rateLimitRemaining: rateLimit.remaining,
    };
  }
  return {
    ok: true,
    contentText: rawText,
    bytesUsed: rawBytes.byteLength,
    rateLimitRemaining: rateLimit.remaining,
  };
}

function isHardcodedNonPlaceholderId(val: string | undefined | null): boolean {
  if (!val) return false;
  const trimmed = val.trim();
  if (!trimmed) return false;
  if (SAFE_PLACEHOLDER_RE.test(trimmed)) return false;
  if (/^(?:your[-_]|placeholder|example|replace|xxx|<|\$\{)/i.test(trimmed)) return false;
  return UUID_RE.test(trimmed) || HEX32_RE.test(trimmed) || trimmed.length >= 16;
}

function parseEnvExampleFile(
  filePath: string,
  contentText: string,
  source: 'env_example' | 'dev_vars_example'
): {
  vars: CatalogEnvVarItem[];
  secrets: CatalogSecretDeclarationItem[];
  securityFindings: CatalogSecurityFindingItem[];
} {
  const vars: CatalogEnvVarItem[] = [];
  const secrets: CatalogSecretDeclarationItem[] = [];
  const securityFindings: CatalogSecurityFindingItem[] = [];

  const lines = contentText.replace(/\r\n/g, '\n').split('\n');
  for (const rawLine of lines) {
    const trimmed = rawLine.trim();
    if (!trimmed || trimmed.startsWith('#')) continue;
    const eqIdx = trimmed.indexOf('=');
    if (eqIdx <= 0) continue;
    const key = trimmed
      .slice(0, eqIdx)
      .replace(/^export\s+/i, '')
      .trim();
    let val = trimmed.slice(eqIdx + 1).trim();
    if ((val.startsWith('"') && val.endsWith('"')) || (val.startsWith("'") && val.endsWith("'"))) {
      val = val.slice(1, -1).trim();
    }
    if (!/^[A-Za-z_][A-Za-z0-9_]*$/.test(key)) continue;

    const isPlaceholder = SAFE_PLACEHOLDER_RE.test(val);
    const matchedSecretPattern = SECRET_VALUE_PATTERNS.find((rule) => rule.pattern.test(val));
    const isSensitiveName = SENSITIVE_VAR_NAME_RE.test(key);
    const matchedExt = EXTERNAL_SERVICE_SIGNATURES.find((sig) =>
      sig.envPrefixes.some((p) => key.toUpperCase() === p || key.toUpperCase().startsWith(`${p}_`))
    );

    if (matchedSecretPattern) {
      securityFindings.push({
        id: `sec-${filePath}-${key}`,
        type: 'exposed_secret',
        severity: 'critical',
        title: `Exposed ${matchedSecretPattern.label} in ${filePath}`,
        message: `Variable "${key}" in ${filePath} contains what appears to be a real credential value matching ${matchedSecretPattern.ruleName}.`,
        filePath,
        redactedPreview: maskSecretPreview(val),
        ruleName: matchedSecretPattern.ruleName,
      });
    } else if (isSensitiveName && val.length > 0 && !isPlaceholder) {
      securityFindings.push({
        id: `sec-lit-${filePath}-${key}`,
        type: 'exposed_secret',
        severity: 'critical',
        title: `Literal secret value in ${filePath} (${key})`,
        message: `Sensitive variable "${key}" in ${filePath} contains a non-placeholder literal value instead of a safe example placeholder.`,
        filePath,
        redactedPreview: maskSecretPreview(val),
        ruleName: 'non_placeholder_sensitive_env',
      });
    }

    const varClass: CatalogEnvVarItem['classification'] = matchedExt
      ? matchedExt.classification === 'optional_integration'
        ? 'optional_integration'
        : isSensitiveName
          ? 'required_credential'
          : 'external_service'
      : isSensitiveName
        ? 'required_credential'
        : 'configuration_var';

    const hasSecretLiteral = Boolean(matchedSecretPattern) || redactSecrets(val) !== val;
    const safePreview =
      isSensitiveName || hasSecretLiteral
        ? isPlaceholder && !hasSecretLiteral
          ? val
          : '[REDACTED]'
        : val.slice(0, 60) || null;

    vars.push({
      name: key,
      source,
      classification: varClass,
      required: isSensitiveName || Boolean(matchedExt && matchedExt.classification === 'external_service'),
      hasDefaultOrExample: val.length > 0,
      exampleValuePreview: safePreview,
      sensitiveHint: isSensitiveName || hasSecretLiteral,
      sourceFile: filePath,
    });

    if (isSensitiveName) {
      secrets.push({
        name: key,
        source,
        classification:
          matchedExt?.classification === 'optional_integration' ? 'optional_integration' : 'required_credential',
        required: matchedExt?.classification !== 'optional_integration',
        provider: matchedExt?.provider || null,
        sourceFile: filePath,
        notes: matchedExt?.notes || `Declared as credential/secret in ${filePath}.`,
      });
    }
  }

  return { vars, secrets, securityFindings };
}

function classifyLicense(params: {
  repoSpdx: string | null;
  repoLicenseName: string | null;
  packageJsonLicense: string | null;
  licenseFileText: string | null;
}): CatalogLicenseFindings {
  const detectedFrom: CatalogLicenseFindings['detectedFrom'] = [];
  let spdx = params.repoSpdx ? params.repoSpdx.trim() : null;
  let name = params.repoLicenseName ? params.repoLicenseName.trim() : null;

  if (spdx || name) detectedFrom.push('github_metadata');
  if (params.packageJsonLicense && params.packageJsonLicense.trim()) {
    detectedFrom.push('package_json');
    if (!spdx || spdx === 'NOASSERTION') {
      spdx = params.packageJsonLicense.trim();
    }
  }

  let inferredFromFile: string | null = null;
  if (params.licenseFileText) {
    detectedFrom.push('license_file');
    const txt = params.licenseFileText;
    if (/Permission is hereby granted, free of charge/i.test(txt) || /\bMIT License\b/i.test(txt)) {
      inferredFromFile = 'MIT';
    } else if (/Apache License[\s,]+Version 2\.0/i.test(txt)) {
      inferredFromFile = 'Apache-2.0';
    } else if (/GNU AFFERO GENERAL PUBLIC LICENSE/i.test(txt)) {
      inferredFromFile = 'AGPL-3.0';
    } else if (/GNU GENERAL PUBLIC LICENSE/i.test(txt)) {
      inferredFromFile = 'GPL-3.0';
    } else if (/GNU LESSER GENERAL PUBLIC LICENSE/i.test(txt)) {
      inferredFromFile = 'LGPL-3.0';
    } else if (/Mozilla Public License Version 2\.0/i.test(txt)) {
      inferredFromFile = 'MPL-2.0';
    } else if (/Server Side Public License/i.test(txt) || /\bSSPL\b/i.test(txt)) {
      inferredFromFile = 'SSPL-1.0';
    } else if (/Business Source License/i.test(txt)) {
      inferredFromFile = 'BSL-1.1';
    } else if (/BSD 3-Clause/i.test(txt) || /Redistribution and use in source and binary forms/i.test(txt)) {
      inferredFromFile = 'BSD-3-Clause';
    } else if (/ISC License/i.test(txt)) {
      inferredFromFile = 'ISC';
    } else if (/All rights reserved/i.test(txt) && !/MIT|Apache|BSD|ISC/i.test(txt)) {
      inferredFromFile = 'PROPRIETARY';
    }
    if ((!spdx || spdx === 'NOASSERTION') && inferredFromFile) {
      spdx = inferredFromFile;
    }
  }

  const effective = (spdx || name || '').trim();
  const upper = effective.toUpperCase();

  let category: CatalogLicenseCategory = 'none_detected';
  if (detectedFrom.length === 0 || !effective) {
    category = 'none_detected';
  } else if (upper === 'NOASSERTION' || upper === 'OTHER' || upper === 'UNKNOWN') {
    category = 'unknown';
  } else if (
    ['MIT', 'APACHE-2.0', 'BSD-2-CLAUSE', 'BSD-3-CLAUSE', 'ISC', 'UNLICENSE', '0BSD', 'CC0-1.0', 'WTFPL', 'ZLIB'].includes(
      upper
    ) ||
    upper.includes('MIT') ||
    upper.includes('APACHE-2.0') ||
    upper.includes('BSD')
  ) {
    category = 'permissive_open_source';
  } else if (
    upper.startsWith('GPL') ||
    upper.startsWith('AGPL') ||
    upper.startsWith('LGPL') ||
    upper.startsWith('MPL') ||
    upper.includes('GPL')
  ) {
    category = 'copyleft_open_source';
  } else if (
    upper.startsWith('SSPL') ||
    upper.startsWith('BSL') ||
    upper.startsWith('BUSL') ||
    upper.includes('ELASTIC-2.0') ||
    upper.includes('COMMONS-CLAUSE')
  ) {
    category = 'source_available_or_restricted';
  } else if (upper === 'UNLICENSED' || upper.includes('PROPRIETARY') || upper.startsWith('SEE LICENSE')) {
    category = 'proprietary';
  } else {
    category = 'unknown';
  }

  const isClearForCommercialUse = category === 'permissive_open_source';
  const requiresLegalReview = category !== 'permissive_open_source';

  const noticeMap: Record<CatalogLicenseCategory, string> = {
    permissive_open_source: `Permissive open-source licence (${spdx || name}).`,
    copyleft_open_source: `Copyleft open-source licence (${spdx || name}); legal review recommended before distribution.`,
    source_available_or_restricted: `Source-available or restricted licence (${spdx || name}); commercial usage terms must be verified.`,
    proprietary: `Proprietary or UNLICENSED (${spdx || name}); redistribution or hosted reuse requires explicit authorization.`,
    unknown: `Licence could not be positively identified (${spdx || name || 'NOASSERTION'}); never assumed permissive.`,
    none_detected: 'No licence metadata or LICENSE file detected; never assumed permissive.',
  };

  return {
    spdxId: spdx && spdx !== 'NOASSERTION' ? spdx : inferredFromFile,
    licenseName: name || spdx || null,
    category,
    detectedFrom: Array.from(new Set(detectedFrom)),
    isClearForCommercialUse,
    requiresLegalReview,
    notice: noticeMap[category],
  };
}

function extractReadmeHeadline(readmeText: string | null): string | null {
  if (!readmeText) return null;
  const lines = readmeText.replace(/\r\n/g, '\n').split('\n');
  for (const line of lines) {
    const clean = line.trim();
    if (!clean || clean.startsWith('![') || clean.startsWith('[![') || clean.startsWith('<')) continue;
    return clean.replace(/^#+\s*/, '').slice(0, 220);
  }
  return null;
}

function detectWorkflowInsights(workflowFiles: Array<{ filePath: string; contentText: string }>): {
  workflows: CatalogEvaluationChecks['workflows'];
  secretNames: Set<string>;
} {
  const workflows: CatalogEvaluationChecks['workflows'] = [];
  const secretNames = new Set<string>();

  for (const wf of workflowFiles) {
    const usesWranglerAction =
      /cloudflare\/wrangler-action|wrangler\s+deploy|wrangler\s+publish/i.test(wf.contentText);
    const usesPagesAction =
      /cloudflare\/pages-action|wrangler\s+pages\s+deploy/i.test(wf.contentText);
    const matches = Array.from(wf.contentText.matchAll(/\$\{\{\s*secrets\.([A-Za-z0-9_]+)\s*\}\}/g)).map(
      (m) => m[1]
    );
    const uniqueSecrets = Array.from(new Set(matches));
    for (const s of uniqueSecrets) secretNames.add(s);

    workflows.push({
      filePath: wf.filePath,
      usesWranglerAction,
      usesPagesAction,
      secretNames: uniqueSecrets,
    });
  }
  return { workflows, secretNames };
}

function addDaysIso(baseMs: number, delayMinutes: number): string {
  return new Date(baseMs + delayMinutes * 60 * 1000).toISOString();
}

export async function evaluateCatalogRepository(
  env: WorkerEnv,
  repositoryId: string,
  options?: {
    refreshCommit?: boolean;
    githubToken?: string | null;
  }
): Promise<CatalogEvaluationRunRecord> {
  const repoRow = await env.DB.prepare(`SELECT * FROM catalog_repositories WHERE id = ?`)
    .bind(repositoryId)
    .first<CatalogRepositoryRow>();

  if (!repoRow) {
    throw new CatalogEvaluationError('Catalog repository not found.', 404);
  }

  const authHeaders: Record<string, string> = options?.githubToken?.trim()
    ? { Authorization: `Bearer ${options.githubToken.trim()}` }
    : {};

  const nowMs = Date.now();
  const nowIso = new Date(nowMs).toISOString();
  let commitSha = repoRow.latest_commit_sha || '';
  let commitFetchFailure: string | null = null;
  let rateLimitRemaining: number | null = null;

  if (!commitSha || options?.refreshCommit) {
    try {
      const commitUrl = `https://api.github.com/repos/${repoRow.repo_full_name}/commits/${encodeURIComponent(
        repoRow.default_branch || 'main'
      )}`;
      const commitRes = await fetchGithubJson<GithubCommitResponse>(env, commitUrl, authHeaders);
      rateLimitRemaining = commitRes.rateLimit.remaining ?? rateLimitRemaining;
      if (commitRes.ok && commitRes.data?.sha) {
        commitSha = commitRes.data.sha;
        if (!isSafeCommitOrRef(commitSha)) {
          commitFetchFailure = 'GitHub returned an invalid commit SHA format.';
        } else {
          await env.DB.prepare(
            `UPDATE catalog_repositories
             SET latest_commit_sha = ?,
                 evaluation_retry_count = CASE WHEN latest_commit_sha IS NOT ? THEN 0 ELSE evaluation_retry_count END,
                 next_evaluation_retry_at = CASE WHEN latest_commit_sha IS NOT ? THEN NULL ELSE next_evaluation_retry_at END,
                 updated_at = ?
             WHERE id = ?`
          )
            .bind(commitSha, commitSha, commitSha, nowIso, repoRow.id)
            .run();
          await invalidateStalePromotionCandidatesForRepo(env, repoRow.id).catch(() => 0);
        }
      } else if (!commitSha) {
        commitFetchFailure = `Unable to resolve commit SHA (GitHub HTTP ${commitRes.status}).`;
      } else if (options?.refreshCommit && !commitRes.ok) {
        commitFetchFailure = `Failed to refresh latest commit SHA (GitHub HTTP ${commitRes.status}).`;
      }
    } catch (err) {
      if (!commitSha || options?.refreshCommit) {
        commitFetchFailure = redactSecrets(err instanceof Error ? err.message : 'Commit lookup failed');
      }
    }
  } else if (!isSafeCommitOrRef(commitSha)) {
    commitFetchFailure = 'Stored repository commit SHA format is invalid.';
  }

  const lockedCommitSha = isSafeCommitOrRef(commitSha) ? commitSha : 'unresolved-commit';

  // Recover any expired running evaluation locks before attempting lock acquisition
  const activeRunningRows = await env.DB.prepare(
    `SELECT id, created_at, lock_expires_at
     FROM catalog_evaluation_runs
     WHERE catalog_repository_id = ? AND evaluation_status = 'running'`
  )
    .bind(repoRow.id)
    .all<{ id: string; created_at: string; lock_expires_at?: string | null }>();

  for (const activeRun of activeRunningRows.results) {
    const expiresMs =
      parseUtcTimestampMs(activeRun.lock_expires_at) ??
      ((parseUtcTimestampMs(activeRun.created_at) ?? nowMs) + EVALUATION_LOCK_TTL_MS);

    if (expiresMs > nowMs) {
      throw new CatalogEvaluationError('Evaluation is already running for this repository.', 409);
    }

    const timeoutReason = 'Interrupted evaluation run exceeded lock timeout and was marked failed.';
    const recoverRes = await env.DB.prepare(
      `UPDATE catalog_evaluation_runs
       SET evaluation_status = 'failed',
           suggested_classification = 'needs_review',
           blocking_reasons_json = ?,
           evaluated_at = ?
       WHERE id = ? AND catalog_repository_id = ? AND evaluation_status = 'running'`
    )
      .bind(JSON.stringify([timeoutReason]), nowIso, activeRun.id, repoRow.id)
      .run();

    if (Number(recoverRes.meta?.changes ?? 0) > 0 && !repoRow.latest_evaluation_id) {
      await env.DB.prepare(
        `UPDATE catalog_repositories
         SET evaluation_status = 'failed',
             suggested_classification = 'needs_review',
             last_evaluation_error = ?,
             updated_at = ?
         WHERE id = ? AND latest_evaluation_id IS NULL`
      )
        .bind(timeoutReason, nowIso, repoRow.id)
        .run();
    }
  }

  const runId = generateUuid();
  const lockExpiresAt = new Date(nowMs + EVALUATION_LOCK_TTL_MS).toISOString();

  try {
    await env.DB.prepare(
      `INSERT INTO catalog_evaluation_runs (
        id, catalog_repository_id, repository_commit_sha, evaluator_version, evaluation_status,
        suggested_classification, deployment_target, complexity,
        checks_json, supported_services_json, required_bindings_json,
        environment_variables_json, secret_declarations_json, external_services_json,
        build_manifest_json, dependency_risks_json, security_findings_json,
        license_findings_json, blocking_reasons_json, warning_reasons_json,
        lock_expires_at, evaluated_at, created_at
      ) VALUES (?, ?, ?, ?, 'running', 'needs_review', 'unsupported_or_unclear', 'unknown',
        '{}', '[]', '[]', '[]', '[]', '[]', '{}', '[]', '[]', '{}', '[]', '[]', ?, NULL, ?)`
    )
      .bind(runId, repoRow.id, lockedCommitSha, EVALUATOR_VERSION, lockExpiresAt, nowIso)
      .run();
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    if (/UNIQUE|constraint/i.test(msg)) {
      throw new CatalogEvaluationError('Evaluation is already running for this repository.', 409);
    }
    throw err;
  }

  let finalRunStatus: CatalogRunStatus = 'completed';
  let finalClassification: CatalogClassification = 'needs_review';
  let finalTarget: CatalogDeploymentTarget = 'unsupported_or_unclear';
  let finalComplexity: CatalogComplexity = 'unknown';

  const blockingReasons: string[] = [];
  const warningReasons: string[] = [];
  const filesInspected: string[] = [];
  const missingOrFailedFiles: Array<{ path: string; reason: string }> = [];
  const securityFindings: CatalogSecurityFindingItem[] = [];
  const dependencyRisks: CatalogDependencyRiskItem[] = [];
  const requiredBindings: CatalogRequiredBindingItem[] = [];
  const envVars: CatalogEnvVarItem[] = [];
  const secretDeclarations: CatalogSecretDeclarationItem[] = [];
  const externalServicesMap = new Map<string, CatalogExternalServiceItem>();

  let treeTruncated = false;
  let incompleteReason: string | null = commitFetchFailure;

  const subdirPrefix = repoRow.subdir_path ? `${repoRow.subdir_path.replace(/\/+$/, '')}/` : '';

  const buildEmptyChecks = (): CatalogEvaluationChecks => ({
    repositoryPath: repoRow.subdir_path || '/',
    commitSha: lockedCommitSha,
    treeTruncated,
    filesInspected,
    missingOrFailedFiles,
    incompleteReason,
    rateLimitRemaining,
    wrangler: {
      foundFiles: [],
      parsedFormat: 'none',
      valid: null,
      compatibilityDate: null,
      compatibilityFlags: [],
      environments: [],
      hasMigrations: false,
      hasBuildConfig: false,
      hasAssetsConfig: false,
      hasPagesConfig: false,
      hardcodedAccountId: false,
      hardcodedZoneIds: false,
      hardcodedResourceIds: [],
      validationErrors: [],
      validationWarnings: [],
      preservedUnknownKeys: [],
      preservedUnknownSnapshot: {},
    },
    workflows: [],
    classificationTrace: {
      precedenceRuleMatched: 'incomplete',
      rationale: incompleteReason || 'Evaluation could not complete all static inspections.',
      isArchivedOrDeprecated: repoRow.archived === 1 || repoRow.disabled === 1,
      isStaleRepo: false,
      isExampleOrStarter: false,
      isFrameworkOrLibrary: false,
      readmeHeadline: null,
    },
    auditNotice:
      'Automated static analysis only. Does not represent administrator approval, production security sign-off, or live Cloudflare deployment verification.',
  });

  const buildEmptyBuild = (): CatalogBuildManifestReport => ({
    hasPackageJson: false,
    packageName: null,
    packageManager: 'unknown',
    lockfileDetected: null,
    scripts: {},
    runtimeDependencies: {},
    devDependencies: {},
    configuredBuildCommand: null,
    suggestedBuildCommand: null,
    outputDirectory: null,
    configuredCwd: null,
    hasStaticAssets: false,
    staticAssetsDirectory: null,
    hasTypeScriptConfig: false,
    isPreBuiltModuleDeployable: false,
    requiresExternalBuildRunner: false,
    clareosEngineCompatible: false,
    frameworkDetected: null,
    entryModule: null,
    entryModuleFound: false,
    lifecycleScripts: [],
    blockers: [],
    warnings: [],
  });

  let finalChecks: CatalogEvaluationChecks = buildEmptyChecks();
  let finalBuild: CatalogBuildManifestReport = buildEmptyBuild();
  let finalServices: CatalogServiceSupportItem[] = SUPPORTED_SERVICE_DEFS.map((s) => ({
    service: s.service,
    label: s.label,
    detectedInRepo: false,
    requiredByApp: false,
    supportedByClareos: s.supportedByClareos,
    supportStatus: s.supportedByClareos ? 'supported' : 'not_supported',
    evidence: [],
    notes: s.notes,
  }));
  let finalLicense: CatalogLicenseFindings = classifyLicense({
    repoSpdx: repoRow.license_spdx,
    repoLicenseName: repoRow.license_name,
    packageJsonLicense: null,
    licenseFileText: null,
  });

  try {
    if (commitFetchFailure) {
      finalRunStatus = 'incomplete';
      finalClassification = 'needs_review';
      blockingReasons.push(commitFetchFailure);
    } else {
      // Fetch git tree (non-recursive binary download — metadata JSON only)
      const treeUrl = `https://api.github.com/repos/${repoRow.repo_full_name}/git/trees/${encodeURIComponent(
        lockedCommitSha
      )}?recursive=1`;

      let treeEntries: Array<{ path: string; type: string; size?: number }> = [];
      let treeOk = false;

      try {
        const treeRes = await fetchGithubJson<GithubTreeResponse>(env, treeUrl, authHeaders);
        rateLimitRemaining = treeRes.rateLimit.remaining ?? rateLimitRemaining;
        if (!treeRes.ok || !treeRes.data || !Array.isArray(treeRes.data.tree)) {
          incompleteReason = `Unable to fetch repository file tree at commit ${lockedCommitSha.slice(0, 7)} (GitHub HTTP ${treeRes.status}).`;
          missingOrFailedFiles.push({ path: '(git tree)', reason: incompleteReason });
        } else {
          treeOk = true;
          treeTruncated = Boolean(treeRes.data.truncated);
          treeEntries = treeRes.data.tree
            .filter((e): e is { path: string; type: string; size?: number } => Boolean(e.path && e.type))
            .map((e) => ({ path: e.path.replace(/\\/g, '/').replace(/^\/+/, ''), type: e.type, size: e.size }));
        }
      } catch (err) {
        incompleteReason = redactSecrets(err instanceof Error ? err.message : 'Git tree fetch failed');
        missingOrFailedFiles.push({ path: '(git tree)', reason: incompleteReason });
      }

      if (!treeOk) {
        finalRunStatus = 'incomplete';
        finalClassification = 'needs_review';
        blockingReasons.push(incompleteReason || 'Repository tree could not be retrieved from GitHub.');
      } else {
        const blobPaths = treeEntries.filter((e) => e.type === 'blob').map((e) => e.path);
        const blobSet = new Set(blobPaths);
        const subdirPaths = subdirPrefix
          ? blobPaths.filter((p) => p.startsWith(subdirPrefix)).map((p) => p.slice(subdirPrefix.length))
          : blobPaths;

        const subdirSet = new Set(subdirPaths);
        const toFullPath = (rel: string) => `${subdirPrefix}${rel}`;

        const candidateFiles: Array<{ repoPath: string; relPath: string; important: boolean }> = [];
        const seenRepoPaths = new Set<string>();
        const addCandidate = (repoPath: string, relPath: string, important: boolean) => {
          if (seenRepoPaths.has(repoPath)) return;
          if (!blobSet.has(repoPath)) return;
          seenRepoPaths.add(repoPath);
          candidateFiles.push({ repoPath, relPath, important });
        };

        // Pass 1: Manifests, Wrangler configs, README, LICENSE, env examples, build configs, workflows
        const importantNames = [
          'wrangler.toml',
          'wrangler.jsonc',
          'wrangler.json',
          'package.json',
          'package-lock.json',
          'pnpm-lock.yaml',
          'yarn.lock',
          'bun.lock',
          'bun.lockb',
          '.dev.vars.example',
          '.env.example',
          '.env.local.example',
          '.env.sample',
        ];
        const secondaryNames = [
          'tsconfig.json',
          'README.md',
          'readme.md',
          'LICENSE',
          'LICENSE.md',
          'LICENSE.txt',
          'COPYING',
          'Dockerfile',
          'open-next.config.ts',
          'open-next.config.mjs',
          'open-next.config.js',
        ];

        for (const name of importantNames) {
          addCandidate(toFullPath(name), name, true);
        }
        for (const name of secondaryNames) {
          addCandidate(toFullPath(name), name, false);
        }

        const buildConfigRe =
          /^(?:vite|next|astro|svelte|nuxt|remix|react-router|webpack|rollup|esbuild|open-next)\.config\.(?:js|mjs|cjs|ts|mts)$/i;
        for (const rel of subdirPaths) {
          if (buildConfigRe.test(rel)) {
            addCandidate(toFullPath(rel), rel, true);
          }
        }

        if (subdirPrefix) {
          for (const rootFile of [
            'package.json',
            'package-lock.json',
            'pnpm-lock.yaml',
            'yarn.lock',
            'bun.lock',
            'bun.lockb',
            'pnpm-workspace.yaml',
            'turbo.json',
            'tsconfig.json',
            'LICENSE',
            'LICENSE.md',
            'LICENSE.txt',
          ]) {
            addCandidate(rootFile, `__root__/${rootFile}`, false);
          }
        }

        const workflowPaths = blobPaths
          .filter((p) => /^\.github\/workflows\/[^/]+\.(?:yml|yaml)$/i.test(p))
          .slice(0, MAX_WORKFLOW_FILES);
        for (const wfPath of workflowPaths) {
          addCandidate(wfPath, wfPath, false);
        }

        const fetchedByRepoPath = new Map<string, string>();
        let totalBytesUsed = 0;
        let filesAttempted = 0;

        const fetchList = async (list: Array<{ repoPath: string; relPath: string; important: boolean }>) => {
          for (const item of list) {
            if (filesAttempted >= MAX_FILES_PER_EVAL) {
              if (item.important) {
                missingOrFailedFiles.push({ path: item.repoPath, reason: 'Exceeded maximum file inspection limit' });
                incompleteReason = incompleteReason || 'Reached maximum static file inspection limit.';
              }
              break;
            }
            if (totalBytesUsed >= MAX_TOTAL_BYTES) {
              if (item.important) {
                missingOrFailedFiles.push({ path: item.repoPath, reason: 'Exceeded 2 MB static inspection byte limit' });
                incompleteReason = incompleteReason || 'Reached static inspection byte limit.';
              }
              break;
            }
            filesAttempted++;
            try {
              const res = await fetchGithubBoundedFile(
                env,
                repoRow.repo_full_name,
                lockedCommitSha,
                item.repoPath,
                authHeaders,
                MAX_TOTAL_BYTES - totalBytesUsed
              );
              if (res.rateLimitRemaining !== null) rateLimitRemaining = res.rateLimitRemaining;
              if (res.ok) {
                fetchedByRepoPath.set(item.repoPath, res.contentText);
                filesInspected.push(item.repoPath);
                totalBytesUsed += res.bytesUsed;
              } else {
                missingOrFailedFiles.push({ path: item.repoPath, reason: res.reason });
                if (item.important) {
                  incompleteReason = incompleteReason || `Failed to inspect ${item.repoPath}: ${res.reason}`;
                }
              }
            } catch (err) {
              const errMsg = redactSecrets(err instanceof Error ? err.message : 'File fetch failed');
              missingOrFailedFiles.push({ path: item.repoPath, reason: errMsg });
              if (item.important) {
                incompleteReason = incompleteReason || `Failed to inspect ${item.repoPath}: ${errMsg}`;
              }
            }
          }
        };

        await fetchList(candidateFiles);

        // Parse Wrangler early to find explicit main entrypoint for Pass 2 fetch
        const wranglerFoundPaths = ['wrangler.toml', 'wrangler.jsonc', 'wrangler.json'].filter((n) =>
          subdirSet.has(n)
        );
        let primaryWranglerFile: { name: string; repoPath: string; text: string } | null = null;
        for (const name of wranglerFoundPaths) {
          const rp = toFullPath(name);
          const text = fetchedByRepoPath.get(rp);
          if (text !== undefined) {
            primaryWranglerFile = { name, repoPath: rp, text };
            break;
          }
        }

        let parsedWrangler: NormalizedWranglerConfig | null = null;
        let rawWranglerObj: Record<string, unknown> | null = null;
        let wranglerParseError: string | null = null;

        if (primaryWranglerFile) {
          const res = parseWranglerConfig(primaryWranglerFile.text, { fileName: primaryWranglerFile.name });
          if (res.ok) {
            parsedWrangler = res.config;
            rawWranglerObj = res.rawObject;
          } else {
            wranglerParseError = `${primaryWranglerFile.name}: ${res.error}`;
          }
        }

        // Pass 2: Entrypoint & Pages functions source inspection (bounded)
        const entryCandidates: Array<{ repoPath: string; relPath: string; important: boolean }> = [];
        const addEntry = (rel: string, important: boolean) => {
          const clean = rel.replace(/^\.\//, '');
          const rp = toFullPath(clean);
          if (!seenRepoPaths.has(rp) && blobSet.has(rp)) {
            seenRepoPaths.add(rp);
            entryCandidates.push({ repoPath: rp, relPath: clean, important });
          }
        };

        if (parsedWrangler?.main) {
          addEntry(parsedWrangler.main, true);
        }
        const pkgTextSubdir = fetchedByRepoPath.get(toFullPath('package.json'));
        if (pkgTextSubdir) {
          try {
            const pJson = JSON.parse(pkgTextSubdir) as Record<string, unknown>;
            if (typeof pJson.main === 'string') addEntry(pJson.main, false);
            if (typeof pJson.module === 'string') addEntry(pJson.module, false);
          } catch {
            // handled later
          }
        }
        for (const fallbackEntry of [
          'src/index.ts',
          'src/index.js',
          'src/worker.ts',
          'src/worker.js',
          'index.ts',
          'index.js',
          'worker.ts',
          'worker.js',
        ]) {
          addEntry(fallbackEntry, false);
        }
        const pagesFunctions = subdirPaths
          .filter((p) => /^functions\/.+\.(?:ts|js|mts|mjs)$/i.test(p))
          .slice(0, 2);
        for (const pf of pagesFunctions) {
          addEntry(pf, false);
        }

        await fetchList(entryCandidates.slice(0, MAX_ENTRY_FILES));

        // Assemble subdir virtual files list for build & validation reuse
        const subdirFiles: Array<{ filePath: string; contentText: string }> = [];
        const rootFiles = new Map<string, string>();
        const workflowFiles: Array<{ filePath: string; contentText: string }> = [];

        for (const [rp, contentText] of fetchedByRepoPath.entries()) {
          if (/^\.github\/workflows\//.test(rp)) {
            workflowFiles.push({ filePath: rp, contentText });
          }
          if (subdirPrefix) {
            if (rp.startsWith(subdirPrefix)) {
              subdirFiles.push({ filePath: rp.slice(subdirPrefix.length), contentText });
            } else {
              rootFiles.set(rp, contentText);
            }
          } else {
            subdirFiles.push({ filePath: rp, contentText });
          }
        }

        // Reuse inspectProjectBuildManifest (with root fallback for lockfile/packageManager/tsconfig ONLY — never inherit root deps/scripts/env)
        const filesForBuild = [...subdirFiles];
        for (const lockName of ['pnpm-lock.yaml', 'yarn.lock', 'bun.lock', 'bun.lockb', 'package-lock.json']) {
          if (!subdirSet.has(lockName) && rootFiles.has(lockName)) {
            filesForBuild.push({ filePath: lockName, contentText: rootFiles.get(lockName)! });
          }
        }
        const subdirMap = new Map(subdirFiles.map((f) => [f.filePath, f.contentText]));
        let rootPkgLicense: string | null = null;
        if (rootFiles.has('package.json')) {
          try {
            const rootPkgParsed = JSON.parse(rootFiles.get('package.json')!) as Record<string, unknown>;
            if (typeof rootPkgParsed.license === 'string') {
              rootPkgLicense = rootPkgParsed.license;
            }
            if (!subdirMap.has('package.json') && typeof rootPkgParsed.packageManager === 'string') {
              filesForBuild.push({
                filePath: 'package.json',
                contentText: JSON.stringify({ packageManager: rootPkgParsed.packageManager }),
              });
            }
          } catch {
            // ignore malformed unrelated root package.json for monorepo subdirs
          }
        }
        if (!subdirMap.has('tsconfig.json') && rootFiles.has('tsconfig.json')) {
          filesForBuild.push({ filePath: 'tsconfig.json', contentText: rootFiles.get('tsconfig.json')! });
        }

        const manifest = inspectProjectBuildManifest(filesForBuild, {
          mainModule: parsedWrangler?.main || undefined,
          buildConfig: parsedWrangler?.build || null,
          assetsConfig: parsedWrangler?.assets || null,
          runnerConfigured: false,
        });

        let packageJsonObj: Record<string, unknown> = {};
        let packageJsonParseError = false;
        const pkgJsonRaw = subdirMap.get('package.json') || null;
        if (pkgJsonRaw) {
          try {
            packageJsonObj = JSON.parse(pkgJsonRaw) as Record<string, unknown>;
          } catch {
            packageJsonParseError = true;
            blockingReasons.push('package.json could not be parsed as valid JSON.');
          }
        }

        // Wrangler Validation + Preserved Unknowns + Hardcoded IDs
        let wranglerValid: boolean | null = null;
        const validationErrors: string[] = [];
        const validationWarnings: string[] = [];
        const hardcodedResourceIds: string[] = [];
        let hardcodedAccountId = false;
        let hardcodedZoneIds = false;
        let hasPagesConfig = false;
        let preservedUnknownKeys: string[] = [];
        let preservedUnknownSnapshot: Record<string, unknown> = {};

        if (wranglerParseError) {
          wranglerValid = false;
          validationErrors.push(wranglerParseError);
          blockingReasons.push(`Invalid Wrangler configuration syntax: ${wranglerParseError}`);
        } else if (parsedWrangler && rawWranglerObj) {
          const valRes = validateNormalizedWranglerConfig(parsedWrangler, {
            projectFiles: subdirFiles,
          });
          wranglerValid = valRes.valid;
          validationErrors.push(...valRes.errors);
          validationWarnings.push(...valRes.warnings);

          preservedUnknownSnapshot = sanitizePreservedUnknown(parsedWrangler.preservedUnknown) as Record<
            string,
            unknown
          >;
          preservedUnknownKeys = Object.keys(preservedUnknownSnapshot);
          hasPagesConfig = Boolean(rawWranglerObj.pages_build_output_dir);

          if (parsedWrangler.account_id) {
            hardcodedAccountId = true;
            securityFindings.push({
              id: 'sec-wrangler-account-id',
              type: 'hardcoded_account_or_zone_id',
              severity: 'warning',
              title: 'Hardcoded Cloudflare account_id in Wrangler config',
              message: `${primaryWranglerFile?.repoPath} contains a hardcoded account_id. ClareOS binds deployments dynamically to the selected account.`,
              filePath: primaryWranglerFile?.repoPath || 'wrangler.toml',
            });
          }

          for (const rt of parsedWrangler.routes) {
            if (rt.zone_id) {
              hardcodedZoneIds = true;
            }
          }
          if (typeof rawWranglerObj.zone_id === 'string' && rawWranglerObj.zone_id.trim()) {
            hardcodedZoneIds = true;
          }
          if (hardcodedZoneIds) {
            securityFindings.push({
              id: 'sec-wrangler-zone-id',
              type: 'hardcoded_account_or_zone_id',
              severity: 'warning',
              title: 'Hardcoded Cloudflare zone_id in Wrangler config',
              message: `${primaryWranglerFile?.repoPath} contains hardcoded zone_id values that may need remapping per target domain.`,
              filePath: primaryWranglerFile?.repoPath || 'wrangler.toml',
            });
          }

          // Inspect bindings & hardcoded IDs
          const wrPath = primaryWranglerFile?.repoPath || 'wrangler.toml';
          for (const d of parsedWrangler.d1_databases) {
            const hc = isHardcodedNonPlaceholderId(d.database_id);
            if (hc && d.database_id) hardcodedResourceIds.push(`d1:${d.binding}`);
            requiredBindings.push({
              bindingName: d.binding,
              bindingType: 'd1',
              required: true,
              supportedByClareos: true,
              resourceName: d.database_name || null,
              hasHardcodedId: hc,
              sourceFile: wrPath,
            });
          }
          for (const k of parsedWrangler.kv_namespaces) {
            const hc = isHardcodedNonPlaceholderId(k.id);
            if (hc) hardcodedResourceIds.push(`kv:${k.binding}`);
            requiredBindings.push({
              bindingName: k.binding,
              bindingType: 'kv_namespace',
              required: true,
              supportedByClareos: true,
              resourceName: k.id || null,
              hasHardcodedId: hc,
              sourceFile: wrPath,
            });
          }
          for (const r of parsedWrangler.r2_buckets) {
            requiredBindings.push({
              bindingName: r.binding,
              bindingType: 'r2_bucket',
              required: true,
              supportedByClareos: true,
              resourceName: r.bucket_name || null,
              hasHardcodedId: false,
              sourceFile: wrPath,
            });
          }
          for (const dob of parsedWrangler.durable_objects) {
            requiredBindings.push({
              bindingName: dob.name,
              bindingType: 'durable_object_namespace',
              required: true,
              supportedByClareos: true,
              resourceName: dob.class_name,
              hasHardcodedId: false,
              sourceFile: wrPath,
            });
          }
          for (const qp of parsedWrangler.queues_producers) {
            requiredBindings.push({
              bindingName: qp.binding,
              bindingType: 'queue_producer',
              required: true,
              supportedByClareos: true,
              resourceName: qp.queue,
              hasHardcodedId: false,
              sourceFile: wrPath,
            });
          }
          for (const qc of parsedWrangler.queues_consumers) {
            requiredBindings.push({
              bindingName: qc.queue,
              bindingType: 'queue_consumer',
              required: true,
              supportedByClareos: true,
              resourceName: qc.queue,
              hasHardcodedId: false,
              sourceFile: wrPath,
            });
          }
          for (const svc of parsedWrangler.services) {
            requiredBindings.push({
              bindingName: svc.binding,
              bindingType: 'service',
              required: true,
              supportedByClareos: true,
              resourceName: svc.service,
              hasHardcodedId: false,
              sourceFile: wrPath,
            });
          }

          if (hardcodedResourceIds.length > 0) {
            securityFindings.push({
              id: 'sec-wrangler-resource-ids',
              type: 'hardcoded_resource_id',
              severity: 'warning',
              title: 'Hardcoded Cloudflare resource IDs in Wrangler config',
              message: `Found hardcoded resource IDs (${hardcodedResourceIds.join(', ')}); new environments must provision or remap these resources.`,
              filePath: wrPath,
            });
          }

          // Inspect [vars] and declared secrets (top-level + env.<name>)
          for (const [varKey, varVal] of Object.entries(parsedWrangler.vars)) {
            const matchedPattern = SECRET_VALUE_PATTERNS.find((rule) => rule.pattern.test(varVal));
            const sensitiveName = SENSITIVE_VAR_NAME_RE.test(varKey);
            const hasSecretLiteral = Boolean(matchedPattern) || redactSecrets(varVal) !== varVal;
            if (matchedPattern || (sensitiveName && varVal && !SAFE_PLACEHOLDER_RE.test(varVal))) {
              securityFindings.push({
                id: `sec-wrangler-var-${varKey}`,
                type: matchedPattern ? 'exposed_secret' : 'sensitive_var_in_wrangler',
                severity: 'critical',
                title: `Credential literal in plain Wrangler [vars]: "${varKey}"`,
                message: `Wrangler [vars] are plaintext and should never store secrets or API keys.`,
                filePath: wrPath,
                redactedPreview: maskSecretPreview(varVal),
                ruleName: matchedPattern?.ruleName || 'sensitive_wrangler_var',
              });
            }
            envVars.push({
              name: varKey,
              source: 'wrangler',
              classification: sensitiveName || hasSecretLiteral ? 'required_credential' : 'configuration_var',
              required: false,
              hasDefaultOrExample: varVal.length > 0,
              exampleValuePreview:
                sensitiveName || hasSecretLiteral ? '[REDACTED]' : varVal.slice(0, 60),
              sensitiveHint: sensitiveName || hasSecretLiteral,
              sourceFile: wrPath,
            });
          }

          for (const [envName, envSec] of Object.entries(parsedWrangler.environments)) {
            if (envSec.main && !isSafeRelativeConfigPath(envSec.main)) {
              securityFindings.push({
                id: `sec-unsafe-env-main-${envName}`,
                type: 'unsafe_config_path',
                severity: 'critical',
                title: `Unsafe path in Wrangler [env.${envName}].main`,
                message: `Environment "${envName}" specifies an unsafe entrypoint path outside the repository boundary.`,
                filePath: wrPath,
              });
            }
            for (const [varKey, varVal] of Object.entries(envSec.vars)) {
              const matchedPattern = SECRET_VALUE_PATTERNS.find((rule) => rule.pattern.test(varVal));
              const sensitiveName = SENSITIVE_VAR_NAME_RE.test(varKey);
              const hasSecretLiteral = Boolean(matchedPattern) || redactSecrets(varVal) !== varVal;
              if (matchedPattern || (sensitiveName && varVal && !SAFE_PLACEHOLDER_RE.test(varVal))) {
                securityFindings.push({
                  id: `sec-wrangler-env-${envName}-var-${varKey}`,
                  type: matchedPattern ? 'exposed_secret' : 'sensitive_var_in_wrangler',
                  severity: 'critical',
                  title: `Credential literal in Wrangler [env.${envName}.vars]: "${varKey}"`,
                  message: `Wrangler environment [vars] are plaintext and should never store secrets or API keys.`,
                  filePath: wrPath,
                  redactedPreview: maskSecretPreview(varVal),
                  ruleName: matchedPattern?.ruleName || 'sensitive_wrangler_var',
                });
              }
              envVars.push({
                name: `env.${envName}.${varKey}`,
                source: 'wrangler',
                classification: sensitiveName || hasSecretLiteral ? 'required_credential' : 'configuration_var',
                required: false,
                hasDefaultOrExample: varVal.length > 0,
                exampleValuePreview:
                  sensitiveName || hasSecretLiteral ? '[REDACTED]' : varVal.slice(0, 60),
                sensitiveHint: sensitiveName || hasSecretLiteral,
                sourceFile: wrPath,
              });
            }
            for (const d of envSec.d1_databases) {
              const hc = isHardcodedNonPlaceholderId(d.database_id);
              if (hc) hardcodedResourceIds.push(`env.${envName}.d1:${d.binding}`);
              requiredBindings.push({
                bindingName: d.binding,
                bindingType: 'd1',
                required: true,
                supportedByClareos: true,
                resourceName: d.database_name || null,
                hasHardcodedId: hc,
                sourceFile: `${wrPath} [env.${envName}]`,
              });
            }
            for (const k of envSec.kv_namespaces) {
              const hc = isHardcodedNonPlaceholderId(k.id);
              if (hc) hardcodedResourceIds.push(`env.${envName}.kv:${k.binding}`);
              requiredBindings.push({
                bindingName: k.binding,
                bindingType: 'kv_namespace',
                required: true,
                supportedByClareos: true,
                resourceName: k.id || null,
                hasHardcodedId: hc,
                sourceFile: `${wrPath} [env.${envName}]`,
              });
            }
            for (const r of envSec.r2_buckets) {
              requiredBindings.push({
                bindingName: r.binding,
                bindingType: 'r2_bucket',
                required: true,
                supportedByClareos: true,
                resourceName: r.bucket_name || null,
                hasHardcodedId: false,
                sourceFile: `${wrPath} [env.${envName}]`,
              });
            }
            for (const dob of envSec.durable_objects) {
              requiredBindings.push({
                bindingName: dob.name,
                bindingType: 'durable_object_namespace',
                required: true,
                supportedByClareos: true,
                resourceName: dob.class_name,
                hasHardcodedId: false,
                sourceFile: `${wrPath} [env.${envName}]`,
              });
            }
            for (const qp of envSec.queues_producers) {
              requiredBindings.push({
                bindingName: qp.binding,
                bindingType: 'queue_producer',
                required: true,
                supportedByClareos: true,
                resourceName: qp.queue,
                hasHardcodedId: false,
                sourceFile: `${wrPath} [env.${envName}]`,
              });
            }
            for (const qc of envSec.queues_consumers) {
              requiredBindings.push({
                bindingName: qc.queue,
                bindingType: 'queue_consumer',
                required: true,
                supportedByClareos: true,
                resourceName: qc.queue,
                hasHardcodedId: false,
                sourceFile: `${wrPath} [env.${envName}]`,
              });
            }
            for (const svc of envSec.services) {
              requiredBindings.push({
                bindingName: svc.binding,
                bindingType: 'service',
                required: true,
                supportedByClareos: true,
                resourceName: svc.service,
                hasHardcodedId: false,
                sourceFile: `${wrPath} [env.${envName}]`,
              });
            }
          }

          for (const secName of parsedWrangler.secret_names) {
            secretDeclarations.push({
              name: secName,
              source: 'wrangler_secrets',
              classification: 'required_credential',
              required: true,
              provider: null,
              sourceFile: wrPath,
              notes: 'Declared in Wrangler secrets configuration.',
            });
          }

          // Detect unsafe paths in Wrangler
          for (const issue of valRes.issues) {
            if (issue.path === 'main' && /Unsafe/i.test(issue.title)) {
              securityFindings.push({
                id: 'sec-unsafe-main-path',
                type: 'unsafe_config_path',
                severity: 'critical',
                title: issue.title,
                message: issue.message,
                filePath: wrPath,
              });
            }
            if ((issue.path === 'build.cwd' || issue.path === 'assets.directory') && /Unsafe/i.test(issue.title)) {
              securityFindings.push({
                id: `sec-unsafe-${issue.path}`,
                type: 'unsafe_config_path',
                severity: 'critical',
                title: issue.title,
                message: issue.message,
                filePath: wrPath,
              });
            }
          }
        }

        // Scan .dev.vars.example / .env.example files strictly within this catalog entry
        for (const [fileName, sourceTag] of [
          ['.dev.vars.example', 'dev_vars_example'],
          ['.env.example', 'env_example'],
          ['.env.local.example', 'env_example'],
          ['.env.sample', 'env_example'],
        ] as const) {
          const content = subdirMap.get(fileName);
          if (content !== undefined) {
            const parsedEnv = parseEnvExampleFile(toFullPath(fileName), content, sourceTag);
            envVars.push(...parsedEnv.vars);
            secretDeclarations.push(...parsedEnv.secrets);
            securityFindings.push(...parsedEnv.securityFindings);
          }
        }

        // Scope workflows for monorepo subdirs so unrelated root workflows don't bleed across entries
        const cleanSubdir = subdirPrefix.replace(/\/+$/, '');
        const subdirLeaf = cleanSubdir ? cleanSubdir.split('/').pop() || '' : '';
        const relevantWorkflowFiles = !cleanSubdir
          ? workflowFiles
          : workflowFiles.filter(
              (wf) =>
                wf.contentText.includes(cleanSubdir) ||
                (subdirLeaf.length >= 3 && wf.filePath.toLowerCase().includes(subdirLeaf.toLowerCase()))
            );

        // Scan inspected source / config / relevant workflow files strictly within this entry for secret literals
        const filesToSecretScan: Array<{ path: string; text: string }> = [
          ...subdirFiles.map((f) => ({ path: toFullPath(f.filePath), text: f.contentText })),
          ...(cleanSubdir ? relevantWorkflowFiles.map((wf) => ({ path: wf.filePath, text: wf.contentText })) : []),
        ];
        for (const { path: rp, text } of filesToSecretScan) {
          if (
            rp.endsWith('.example') ||
            rp.endsWith('.sample') ||
            rp.endsWith('wrangler.toml') ||
            rp.endsWith('wrangler.json') ||
            rp.endsWith('wrangler.jsonc')
          ) {
            continue;
          }
          for (const rule of SECRET_VALUE_PATTERNS) {
            const m = text.match(rule.pattern);
            if (m && m[0]) {
              securityFindings.push({
                id: `sec-leak-${rp}-${rule.ruleName}`,
                type: 'exposed_secret',
                severity: 'critical',
                title: `Hardcoded ${rule.label} detected in ${rp}`,
                message: `Static source inspection matched ${rule.ruleName} in "${rp}". Raw secret is redacted.`,
                filePath: rp,
                redactedPreview: maskSecretPreview(m[0]),
                ruleName: rule.ruleName,
              });
              break;
            }
          }
        }

        // Workflows analysis
        const wfAnalysis = detectWorkflowInsights(relevantWorkflowFiles);
        for (const wfSecret of wfAnalysis.secretNames) {
          if (wfSecret === 'GITHUB_TOKEN') continue;
          if (!secretDeclarations.some((s) => s.name === wfSecret)) {
            secretDeclarations.push({
              name: wfSecret,
              source: 'workflow',
              classification: wfSecret.startsWith('CLOUDFLARE_') ? 'optional_integration' : 'required_credential',
              required: !wfSecret.startsWith('CLOUDFLARE_'),
              provider: wfSecret.startsWith('CLOUDFLARE_') ? 'cloudflare' : null,
              sourceFile: '.github/workflows',
              notes: 'Referenced in GitHub Actions workflow.',
            });
          }
        }

        // Detect all 11 Cloudflare services accurately (Wrangler + source/package hints)
        const serviceEvidence = new Map<CatalogCloudflareServiceId, Set<string>>();
        for (const def of SUPPORTED_SERVICE_DEFS) serviceEvidence.set(def.service, new Set<string>());
        const addSvcEvidence = (svc: CatalogCloudflareServiceId, ev: string) => {
          serviceEvidence.get(svc)?.add(ev);
        };

        const allDeps = { ...manifest.dependencies, ...manifest.devDependencies };
        const allCodeText = subdirFiles
          .filter((f) => /\.(?:ts|tsx|js|jsx|mjs|cjs)$/i.test(f.filePath))
          .map((f) => f.contentText)
          .join('\n');

        if (parsedWrangler) {
          if (parsedWrangler.name || parsedWrangler.main) addSvcEvidence('workers', 'wrangler core Worker config');
          if (parsedWrangler.d1_databases.length > 0 || Object.values(parsedWrangler.environments).some((e) => e.d1_databases.length > 0)) {
            addSvcEvidence('d1', 'wrangler d1_databases');
          }
          if (parsedWrangler.r2_buckets.length > 0 || Object.values(parsedWrangler.environments).some((e) => e.r2_buckets.length > 0)) {
            addSvcEvidence('r2', 'wrangler r2_buckets');
          }
          if (parsedWrangler.kv_namespaces.length > 0 || Object.values(parsedWrangler.environments).some((e) => e.kv_namespaces.length > 0)) {
            addSvcEvidence('kv', 'wrangler kv_namespaces');
          }
          if (
            parsedWrangler.durable_objects.length > 0 ||
            parsedWrangler.migrations.length > 0 ||
            Object.values(parsedWrangler.environments).some((e) => e.durable_objects.length > 0)
          ) {
            addSvcEvidence('durable_objects', 'wrangler durable_objects');
          }
          if (
            parsedWrangler.queues_producers.length > 0 ||
            parsedWrangler.queues_consumers.length > 0 ||
            Object.values(parsedWrangler.environments).some(
              (e) => e.queues_producers.length > 0 || e.queues_consumers.length > 0
            )
          ) {
            addSvcEvidence('queues', 'wrangler queues');
          }
          if (parsedWrangler.services.length > 0 || Object.values(parsedWrangler.environments).some((e) => e.services.length > 0)) {
            addSvcEvidence('services', 'wrangler services');
          }
        }

        // Check unsupported Cloudflare services in top-level Wrangler & environments
        const checkUnsupportedSection = (obj: Record<string, unknown> | null | undefined, scopeLabel: string) => {
          if (!obj) return;
          if (obj.ai && typeof obj.ai === 'object') {
            const aiObj = obj.ai as Record<string, unknown>;
            const bName = typeof aiObj.binding === 'string' ? aiObj.binding : 'AI';
            addSvcEvidence('workers_ai', `${scopeLabel}.ai (${bName})`);
            requiredBindings.push({
              bindingName: bName,
              bindingType: 'ai',
              required: true,
              supportedByClareos: false,
              resourceName: null,
              hasHardcodedId: false,
              sourceFile: primaryWranglerFile?.repoPath || 'wrangler.toml',
              notes: 'Workers AI [ai] binding is not currently supported by the ClareOS deployment engine.',
            });
          }
          if (Array.isArray(obj.vectorize) && obj.vectorize.length > 0) {
            for (const entry of obj.vectorize) {
              const vObj = (entry && typeof entry === 'object' ? entry : {}) as Record<string, unknown>;
              const bName = typeof vObj.binding === 'string' ? vObj.binding : 'VECTORIZE';
              const idxName = typeof vObj.index_name === 'string' ? vObj.index_name : null;
              addSvcEvidence('vectorize', `${scopeLabel}.vectorize (${bName})`);
              requiredBindings.push({
                bindingName: bName,
                bindingType: 'vectorize',
                required: true,
                supportedByClareos: false,
                resourceName: idxName,
                hasHardcodedId: false,
                sourceFile: primaryWranglerFile?.repoPath || 'wrangler.toml',
                notes: 'Vectorize index bindings are not currently supported by ClareOS.',
              });
            }
          }
          if (obj.browser && typeof obj.browser === 'object') {
            const bObj = obj.browser as Record<string, unknown>;
            const bName = typeof bObj.binding === 'string' ? bObj.binding : 'BROWSER';
            addSvcEvidence('browser_rendering', `${scopeLabel}.browser (${bName})`);
            requiredBindings.push({
              bindingName: bName,
              bindingType: 'browser',
              required: true,
              supportedByClareos: false,
              resourceName: null,
              hasHardcodedId: false,
              sourceFile: primaryWranglerFile?.repoPath || 'wrangler.toml',
              notes: 'Browser Rendering [browser] bindings are not currently supported by ClareOS.',
            });
          }
          if (Array.isArray(obj.hyperdrive) && obj.hyperdrive.length > 0) {
            for (const entry of obj.hyperdrive) {
              const hObj = (entry && typeof entry === 'object' ? entry : {}) as Record<string, unknown>;
              const bName = typeof hObj.binding === 'string' ? hObj.binding : 'HYPERDRIVE';
              const hId = typeof hObj.id === 'string' ? hObj.id : null;
              const hc = isHardcodedNonPlaceholderId(hId);
              if (hc) hardcodedResourceIds.push(`hyperdrive:${bName}`);
              addSvcEvidence('hyperdrive', `${scopeLabel}.hyperdrive (${bName})`);
              requiredBindings.push({
                bindingName: bName,
                bindingType: 'hyperdrive',
                required: true,
                supportedByClareos: false,
                resourceName: hId,
                hasHardcodedId: hc,
                sourceFile: primaryWranglerFile?.repoPath || 'wrangler.toml',
                notes: 'Hyperdrive bindings are not currently supported by ClareOS.',
              });
            }
          }
        };

        checkUnsupportedSection(rawWranglerObj, 'wrangler');
        if (parsedWrangler) {
          for (const [envName, envSec] of Object.entries(parsedWrangler.environments)) {
            checkUnsupportedSection(envSec.preservedUnknown, `wrangler.env.${envName}`);
          }
        }

        if ('@cloudflare/ai' in allDeps || /\benv\.AI\.run\b/.test(allCodeText)) {
          addSvcEvidence('workers_ai', 'package/source Workers AI usage');
        }
        if ('@cloudflare/puppeteer' in allDeps || /\benv\.BROWSER\b/.test(allCodeText)) {
          addSvcEvidence('browser_rendering', 'package/source Browser Rendering usage');
        }
        if (/\bexport\s+(?:declare\s+)?class\s+\w+\s+extends\s+DurableObject\b/.test(allCodeText)) {
          addSvcEvidence('durable_objects', 'DurableObject class in source');
        }

        finalServices = SUPPORTED_SERVICE_DEFS.map((def) => {
          const ev = Array.from(serviceEvidence.get(def.service) || []);
          const detected = ev.length > 0;
          return {
            service: def.service,
            label: def.label,
            detectedInRepo: detected,
            requiredByApp: detected,
            supportedByClareos: def.supportedByClareos,
            supportStatus: def.supportedByClareos ? 'supported' : 'not_supported',
            evidence: ev,
            notes: def.notes,
          };
        });

        // Lifecycle scripts & Dependency risks
        const lifecycleScripts: CatalogBuildManifestReport['lifecycleScripts'] = [];
        for (const sName of LIFECYCLE_SCRIPT_NAMES) {
          if (manifest.scripts[sName]) {
            lifecycleScripts.push({ name: sName, command: manifest.scripts[sName] });
            dependencyRisks.push({
              packageName: 'package.json',
              category: 'lifecycle_script',
              severity: 'warning',
              message: `Package declares "${sName}" lifecycle script ("${manifest.scripts[sName]}"). ClareOS never executes repo install/lifecycle scripts.`,
              sourceFile: subdirMap.has('package.json') ? toFullPath('package.json') : 'package.json',
            });
            securityFindings.push({
              id: `sec-lifecycle-${sName}`,
              type: 'lifecycle_script',
              severity: 'warning',
              title: `Package lifecycle script "${sName}" detected`,
              message: `package.json contains "${sName}": "${manifest.scripts[sName].slice(0, 120)}". Ignored safely during static evaluation.`,
              filePath: subdirMap.has('package.json') ? toFullPath('package.json') : 'package.json',
            });
          }
        }

        for (const [pkg, reason] of Object.entries(NATIVE_ADDON_PACKAGES)) {
          if (pkg in manifest.dependencies || pkg in manifest.devDependencies) {
            const isRuntimeDep = pkg in manifest.dependencies;
            if (pkg === 'puppeteer' && '@cloudflare/puppeteer' in allDeps) continue;
            dependencyRisks.push({
              packageName: pkg,
              category: 'native_addon',
              severity: isRuntimeDep ? 'blocking' : 'warning',
              message: reason,
              sourceFile: 'package.json',
            });
          }
        }

        // Detect Node-only runtime APIs in inspected source
        const nodejsCompatEnabled = Boolean(
          parsedWrangler?.compatibility_flags.some((f) => f === 'nodejs_compat' || f === 'nodejs_compat_v2') ||
            (rawWranglerObj?.node_compat === true)
        );

        const hardNodePatterns: Array<{ re: RegExp; api: string; desc: string }> = [
          { re: /from\s+['"](?:node:)?child_process['"]|require\(['"](?:node:)?child_process['"]\)/, api: 'child_process', desc: 'Spawns OS subprocesses via child_process, unsupported on Cloudflare Workers.' },
          { re: /from\s+['"](?:node:)?fs(?:\/promises)?['"]|require\(['"](?:node:)?fs(?:\/promises)?['"]\)/, api: 'node:fs', desc: 'Reads/writes local host filesystem via fs, unsupported on Cloudflare Workers.' },
          { re: /from\s+['"](?:node:)?net['"]|require\(['"](?:node:)?net['"]\)/, api: 'node:net', desc: 'Opens raw Node TCP listeners/sockets via net.' },
          { re: /from\s+['"](?:node:)?dgram['"]|require\(['"](?:node:)?dgram['"]\)/, api: 'node:dgram', desc: 'Opens raw UDP sockets via dgram, unsupported on Cloudflare Workers.' },
          { re: /from\s+['"](?:node:)?tls['"]|require\(['"](?:node:)?tls['"]\)/, api: 'node:tls', desc: 'Uses Node TLS server/socket APIs unsupported in standard Cloudflare Workers.' },
          { re: /from\s+['"](?:node:)?cluster['"]|require\(['"](?:node:)?cluster['"]\)/, api: 'node:cluster', desc: 'Uses multi-process Node cluster module unsupported in V8 isolates.' },
          { re: /from\s+['"](?:node:)?vm['"]|require\(['"](?:node:)?vm['"]\)/, api: 'node:vm', desc: 'Uses dynamic Node vm contexts unsupported in Cloudflare Workers.' },
          { re: /from\s+['"](?:node:)?(?:inspector|v8)['"]|require\(['"](?:node:)?(?:inspector|v8)['"]\)/, api: 'node:inspector', desc: 'Uses Node V8 inspector/profiler APIs unsupported in Cloudflare Workers.' },
          { re: /from\s+['"](?:node:)?worker_threads['"]|require\(['"](?:node:)?worker_threads['"]\)/, api: 'worker_threads', desc: 'Uses Node worker_threads incompatible with V8 isolates.' },
          { re: /\bapp\.listen\s*\(|\bfastify\.listen\s*\(|\bhttp\.createServer\s*\(/, api: 'http.listen', desc: 'Starts a persistent Node HTTP server listener instead of Worker fetch handler.' },
        ];
        for (const np of hardNodePatterns) {
          if (np.re.test(allCodeText)) {
            dependencyRisks.push({
              packageName: np.api,
              category: 'node_only_runtime',
              severity: 'blocking',
              message: np.desc,
              sourceFile: 'source',
              mitigatedByNodejsCompat: false,
            });
          }
        }

        const partialNodePatterns: Array<{ re: RegExp; api: string }> = [
          { re: /from\s+['"]node:(?:crypto|buffer|stream|events|util|path)['"]/, api: 'node:* builtin' },
        ];
        for (const pnp of partialNodePatterns) {
          if (pnp.re.test(allCodeText)) {
            dependencyRisks.push({
              packageName: pnp.api,
              category: 'node_only_runtime',
              severity: nodejsCompatEnabled ? 'info' : 'warning',
              message: nodejsCompatEnabled
                ? 'Uses Node builtin APIs supported under Wrangler compatibility_flags = ["nodejs_compat"].'
                : 'Uses Node builtin APIs without "nodejs_compat" in wrangler compatibility_flags.',
              sourceFile: 'source',
              mitigatedByNodejsCompat: nodejsCompatEnabled,
            });
          }
        }

        // External services detection from dependencies & env vars
        for (const sig of EXTERNAL_SERVICE_SIGNATURES) {
          const matchedPkgs = sig.packages.filter((p) => p in manifest.dependencies);
          const matchedEnvKeys = envVars
            .filter((ev) => sig.envPrefixes.some((pref) => ev.name.toUpperCase() === pref || ev.name.toUpperCase().startsWith(`${pref}_`)))
            .map((ev) => ev.name);
          if (matchedPkgs.length > 0 || matchedEnvKeys.length > 0) {
            externalServicesMap.set(sig.provider, {
              provider: sig.provider,
              label: sig.label,
              classification: sig.classification,
              required: sig.classification === 'external_service',
              evidence: [
                ...matchedPkgs.map((p) => `package.json:${p}`),
                ...matchedEnvKeys.map((k) => `env:${k}`),
              ],
              requiredEnvKeys: matchedEnvKeys,
              notes: sig.notes,
            });
          }
        }

        // Detect Deployment Target & Framework
        let frameworkDetected: string | null = null;
        if ('@opennextjs/cloudflare' in allDeps) frameworkDetected = 'OpenNext Cloudflare';
        else if ('@cloudflare/next-on-pages' in allDeps) frameworkDetected = 'Next.js on Pages';
        else if ('@astrojs/cloudflare' in allDeps) frameworkDetected = 'Astro Cloudflare';
        else if ('@sveltejs/adapter-cloudflare' in allDeps) frameworkDetected = 'SvelteKit Cloudflare';
        else if ('@remix-run/cloudflare' in allDeps) frameworkDetected = 'Remix Cloudflare';
        else if ('@react-router/cloudflare' in allDeps) frameworkDetected = 'React Router Cloudflare';
        else if ('hono' in allDeps) frameworkDetected = 'Hono';
        else if ('itty-router' in allDeps) frameworkDetected = 'itty-router';
        else if ('next' in allDeps) frameworkDetected = 'Next.js';
        else if ('nuxt' in allDeps) frameworkDetected = 'Nuxt';
        else if ('@sveltejs/kit' in allDeps) frameworkDetected = 'SvelteKit';
        else if ('astro' in allDeps) frameworkDetected = 'Astro';
        else if ('express' in allDeps || 'fastify' in allDeps) frameworkDetected = 'Node HTTP Server';

        const hasHybridConfigFile = subdirPaths.some((p) =>
          /^(?:next|astro|svelte|nuxt|remix|react-router|open-next)\.config\./i.test(p)
        );
        const isHybridFramework = Boolean(
          frameworkDetected &&
            [
              'OpenNext Cloudflare',
              'Next.js on Pages',
              'Astro Cloudflare',
              'SvelteKit Cloudflare',
              'Remix Cloudflare',
              'React Router Cloudflare',
              'Next.js',
              'Nuxt',
              'SvelteKit',
              'Astro',
            ].includes(frameworkDetected)
        ) || hasHybridConfigFile;

        const hasPagesWorkflow = wfAnalysis.workflows.some((w) => w.usesPagesAction);
        const hasPagesFunctions = pagesFunctions.length > 0;
        const hasAssets = Boolean(parsedWrangler?.assets?.directory || parsedWrangler?.assets?.binding);
        const hasWorkerSignal = Boolean(
          parsedWrangler?.main ||
            /export\s+default\s*\{[\s\S]*?\bfetch\s*\(|export\s+default\s+app\b|addEventListener\(['"]fetch['"]/m.test(
              allCodeText
            )
        );
        const hasDockerfileOnly = subdirSet.has('Dockerfile') && !parsedWrangler && !hasWorkerSignal;

        if (hasPagesConfig || (hasPagesFunctions && !parsedWrangler?.main) || (hasPagesWorkflow && !parsedWrangler?.main)) {
          finalTarget = 'cloudflare_pages';
        } else if (isHybridFramework) {
          finalTarget = 'hybrid_framework';
        } else if (hasAssets) {
          finalTarget = 'workers_with_static_assets';
        } else if (hasWorkerSignal || parsedWrangler) {
          finalTarget = 'cloudflare_workers';
        } else {
          finalTarget = 'unsupported_or_unclear';
        }

        // Entrypoint detection
        const candidateEntry = parsedWrangler?.main
          ? parsedWrangler.main.replace(/^\.\//, '')
          : ['src/index.ts', 'src/index.js', 'src/worker.ts', 'index.ts', 'index.js'].find((p) => subdirSet.has(p)) ||
            null;
        const entryModuleFound = Boolean(candidateEntry && subdirSet.has(candidateEntry));

        const runtimeDepCount = Object.keys(manifest.dependencies).length;
        const requiresExternalBuildRunner = Boolean(
          manifest.configuredBuildCommand ||
            hasAssets ||
            runtimeDepCount > 0 ||
            finalTarget === 'hybrid_framework' ||
            finalTarget === 'cloudflare_pages'
        );

        const isPreBuiltModuleDeployable = Boolean(
          finalTarget === 'cloudflare_workers' &&
            entryModuleFound &&
            !manifest.configuredBuildCommand &&
            !hasAssets &&
            runtimeDepCount === 0
        );

        const unsupportedDetectedServices = finalServices.filter((s) => s.detectedInRepo && !s.supportedByClareos);
        const clareosEngineCompatible = Boolean(
          (finalTarget === 'cloudflare_workers' || finalTarget === 'workers_with_static_assets') &&
            unsupportedDetectedServices.length === 0 &&
            !dependencyRisks.some((r) => r.severity === 'blocking')
        );

        finalBuild = {
          hasPackageJson: manifest.hasPackageJson,
          packageName: manifest.packageName,
          packageManager: manifest.packageManager,
          lockfileDetected: manifest.lockfileDetected,
          scripts: manifest.scripts,
          runtimeDependencies: manifest.dependencies,
          devDependencies: manifest.devDependencies,
          configuredBuildCommand: manifest.configuredBuildCommand,
          suggestedBuildCommand: manifest.suggestedBuildCommand,
          outputDirectory:
            (rawWranglerObj?.pages_build_output_dir ? String(rawWranglerObj.pages_build_output_dir) : null) ||
            manifest.configuredAssetsDirectory ||
            null,
          configuredCwd: manifest.configuredCwd,
          hasStaticAssets: hasAssets,
          staticAssetsDirectory: manifest.configuredAssetsDirectory,
          hasTypeScriptConfig: manifest.hasTypeScriptConfig,
          isPreBuiltModuleDeployable,
          requiresExternalBuildRunner,
          clareosEngineCompatible,
          frameworkDetected,
          entryModule: candidateEntry,
          entryModuleFound,
          lifecycleScripts,
          blockers: [...manifest.blockers],
          warnings: [...manifest.warnings],
        };

        // Licence evaluation
        const licenseFileText =
          subdirMap.get('LICENSE') ||
          subdirMap.get('LICENSE.md') ||
          subdirMap.get('LICENSE.txt') ||
          subdirMap.get('COPYING') ||
          rootFiles.get('LICENSE') ||
          rootFiles.get('LICENSE.md') ||
          rootFiles.get('LICENSE.txt') ||
          null;

        const pkgLicenseStr =
          typeof packageJsonObj.license === 'string' ? packageJsonObj.license : rootPkgLicense;

        finalLicense = classifyLicense({
          repoSpdx: repoRow.license_spdx,
          repoLicenseName: repoRow.license_name,
          packageJsonLicense: pkgLicenseStr,
          licenseFileText,
        });

        // Metadata heuristics for classification precedence
        const readmeText = subdirMap.get('README.md') || subdirMap.get('readme.md') || null;
        const readmeHeadline = extractReadmeHeadline(readmeText);
        const metaText = `${repoRow.repo_full_name} ${repoRow.subdir_path} ${repoRow.description} ${repoRow.topics_json} ${
          readmeHeadline || ''
        }`.toLowerCase();

        const isDeprecatedInText =
          Boolean(packageJsonObj.deprecated) ||
          /\b(?:deprecated|no longer maintained|unmaintained|end of life|archived repository)\b/i.test(
            `${repoRow.description}\n${(readmeText || '').slice(0, 1200)}`
          );
        const isArchivedOrDeprecated = repoRow.archived === 1 || repoRow.disabled === 1 || isDeprecatedInText;

        let isStaleRepo = false;
        if (repoRow.repo_pushed_at) {
          const pushedMs = Date.parse(repoRow.repo_pushed_at);
          if (Number.isFinite(pushedMs)) {
            const ageDays = (Date.now() - pushedMs) / (1000 * 60 * 60 * 24);
            if (ageDays > STALE_DAYS_THRESHOLD) {
              isStaleRepo = true;
              warningReasons.push(
                `Repository has not been pushed to in over ${Math.floor(ageDays)} days (stale activity warning; not automatically marked deprecated).`
              );
            }
          }
        }

        const isExampleOrStarter =
          Boolean(repoRow.subdir_path && /^(?:examples|templates|starters|demos)\//i.test(repoRow.subdir_path)) ||
          /\b(?:example|starter|template|demo|boilerplate|tutorial|hello[- ]world|quickstart)\b/i.test(metaText);

        const isFrameworkOrLibrary =
          !parsedWrangler &&
          !hasPagesFunctions &&
          (Boolean(packageJsonObj.exports || packageJsonObj.types || packageJsonObj.typings || packageJsonObj.peerDependencies) ||
            /\b(?:sdk|library|framework|plugin|adapter|middleware|toolkit|cli package|client library)\b/i.test(metaText));

        const nonDeployableDocsOrOtherLang =
          hasDockerfileOnly ||
          (!parsedWrangler &&
            !hasPagesFunctions &&
            !hasWorkerSignal &&
            !manifest.hasPackageJson &&
            !isFrameworkOrLibrary) ||
          /\b(?:awesome-|documentation only|docs only)\b/i.test(metaText);

        if (treeTruncated) {
          incompleteReason = incompleteReason || 'GitHub repository tree was truncated due to repository size.';
        }

        const hasCriticalSecurity = securityFindings.some((s) => s.severity === 'critical');
        const hasBlockingDepRisk = dependencyRisks.some((d) => d.severity === 'blocking');
        const hasUnsupportedServices = unsupportedDetectedServices.length > 0;
        const hasRequiredExternalSvc =
          Array.from(externalServicesMap.values()).some((e) => e.required) ||
          secretDeclarations.some((s) => s.required);

        // Populate blocking & warning reasons truthfully
        if (hasCriticalSecurity) {
          for (const sf of securityFindings.filter((f) => f.severity === 'critical')) {
            blockingReasons.push(`${sf.title}: ${sf.message}`);
          }
        }
        if (hasUnsupportedServices) {
          blockingReasons.push(
            `Uses Cloudflare service(s) not currently supported by ClareOS deployment engine: ${unsupportedDetectedServices
              .map((s) => s.label)
              .join(', ')}.`
          );
        }
        if (finalTarget === 'cloudflare_pages') {
          blockingReasons.push('Targets Cloudflare Pages, which is not supported by the ClareOS Worker deployment engine.');
        } else if (finalTarget === 'hybrid_framework') {
          blockingReasons.push(
            `Targets hybrid framework (${frameworkDetected || 'SSR meta-framework'}), which requires external Build Runner / Wrangler CLI.`
          );
        } else if (finalTarget === 'unsupported_or_unclear') {
          blockingReasons.push('No supported Cloudflare Worker deployment target was found.');
        }
        for (const br of dependencyRisks.filter((d) => d.severity === 'blocking')) {
          blockingReasons.push(`${br.packageName}: ${br.message}`);
        }
        if (validationErrors.length > 0) {
          blockingReasons.push(...validationErrors);
        }

        if (manifest.blockers.length > 0) {
          blockingReasons.push(...manifest.blockers);
        }
        if (manifest.warnings.length > 0) {
          warningReasons.push(...manifest.warnings);
        }
        for (const wr of validationWarnings) warningReasons.push(wr);
        for (const sf of securityFindings.filter((f) => f.severity === 'warning')) {
          warningReasons.push(`${sf.title}: ${sf.message}`);
        }
        if (finalLicense.requiresLegalReview) {
          warningReasons.push(finalLicense.notice);
        }

        // Deterministic classification precedence (fail-closed: incomplete & critical security always outrank deprecation)
        let precedenceRuleMatched = '';
        let rationale = '';

        const hasRoutesOrDomains = Boolean(
          parsedWrangler &&
            (parsedWrangler.routes.length > 0 ||
              parsedWrangler.custom_domains.length > 0 ||
              Object.values(parsedWrangler.environments).some(
                (e) => e.routes.length > 0 || e.custom_domains.length > 0
              ))
        );
        const hasEnvironments = Boolean(parsedWrangler && Object.keys(parsedWrangler.environments).length > 0);
        const hasUnmitigatedNodeApis = dependencyRisks.some(
          (d) => d.category !== 'lifecycle_script' && d.severity !== 'info'
        );
        const hasUnresolvedEnvVars = envVars.some((v) => v.required || v.sensitiveHint || !v.hasDefaultOrExample);
        const hasBuildScript = Boolean(manifest.scripts.build);

        if (incompleteReason) {
          finalRunStatus = 'incomplete';
          finalClassification = 'needs_review';
          precedenceRuleMatched = '1_incomplete_evaluation';
          rationale = `Static inspection incomplete: ${incompleteReason}`;
        } else if (hasCriticalSecurity || Boolean(wranglerParseError) || packageJsonParseError) {
          finalRunStatus = 'completed';
          finalClassification = 'needs_review';
          precedenceRuleMatched = '2_critical_security_or_config_error';
          rationale = wranglerParseError
            ? 'Wrangler configuration syntax error requires manual review.'
            : packageJsonParseError
              ? 'Malformed package.json requires manual review.'
              : 'Critical security or path safety finding requires manual review.';
        } else if (isArchivedOrDeprecated) {
          finalClassification = 'deprecated';
          precedenceRuleMatched = '3_archived_or_deprecated';
          rationale = repoRow.archived
            ? 'Repository is marked archived on GitHub.'
            : repoRow.disabled
              ? 'Repository is marked disabled on GitHub.'
              : 'Repository metadata/README explicitly indicates deprecation.';
        } else if (nonDeployableDocsOrOtherLang && finalTarget === 'unsupported_or_unclear') {
          finalClassification = 'not_deployable';
          precedenceRuleMatched = '4_not_deployable';
          rationale = hasDockerfileOnly
            ? 'Repository appears to target a non-Workers container/server runtime.'
            : 'Repository appears to be documentation or lacks a deployable Cloudflare runtime entrypoint.';
        } else if (isFrameworkOrLibrary) {
          finalClassification = 'framework_or_library';
          precedenceRuleMatched = '5_framework_or_library';
          rationale = 'Repository is structured as a library, SDK, adapter, or framework package rather than a standalone deployed app.';
        } else if (
          finalTarget === 'cloudflare_pages' ||
          finalTarget === 'hybrid_framework' ||
          hasUnsupportedServices ||
          hasBlockingDepRisk
        ) {
          finalClassification = 'requires_manual_migration';
          precedenceRuleMatched = '6_requires_manual_migration';
          rationale =
            'Requires manual migration or unsupported platform features before ClareOS Worker deployment can proceed.';
        } else if (finalTarget === 'unsupported_or_unclear') {
          finalClassification = 'not_deployable';
          precedenceRuleMatched = '6b_unclear_target_not_deployable';
          rationale = 'No Cloudflare Workers entrypoint or Wrangler configuration detected.';
        } else if (hasRequiredExternalSvc) {
          finalClassification = 'requires_external_services';
          precedenceRuleMatched = '7_requires_external_services';
          rationale = 'Requires external third-party services or external API credentials before deployment.';
        } else if (isExampleOrStarter) {
          finalClassification = 'example_or_starter';
          precedenceRuleMatched = '8_example_or_starter';
          rationale = 'Identified as a starter template, example app, or tutorial repository.';
        } else if (
          !parsedWrangler ||
          wranglerValid !== true ||
          !isPreBuiltModuleDeployable ||
          requiresExternalBuildRunner ||
          requiredBindings.length > 0 ||
          hardcodedAccountId ||
          hardcodedZoneIds ||
          hardcodedResourceIds.length > 0 ||
          validationWarnings.length > 0 ||
          finalTarget === 'workers_with_static_assets' ||
          hasPagesConfig ||
          hasUnmitigatedNodeApis ||
          manifest.blockers.length > 0 ||
          manifest.warnings.length > 0 ||
          hasBuildScript ||
          hasRoutesOrDomains ||
          hasEnvironments ||
          preservedUnknownKeys.length > 0 ||
          hasUnresolvedEnvVars
        ) {
          finalClassification = 'deployable_with_config';
          precedenceRuleMatched = '9_deployable_with_config';
          rationale =
            'Compatible with Cloudflare Workers, but requires resource binding, variable/build/route configuration, or external bundling prior to upload.';
        } else {
          finalClassification = 'ready_to_deploy';
          precedenceRuleMatched = '10_ready_to_deploy_automated_candidate';
          rationale =
            'Automated static evaluation passed: pre-built Cloudflare Worker module with valid Wrangler config and no unresolved external dependencies or security blockers.';
        }

        // Complexity scoring
        if (finalTarget === 'unsupported_or_unclear' && finalClassification === 'not_deployable') {
          finalComplexity = 'unknown';
        } else if (
          finalTarget === 'hybrid_framework' ||
          hasUnsupportedServices ||
          requiredBindings.length >= 3 ||
          externalServicesMap.size >= 2
        ) {
          finalComplexity = 'high';
        } else if (
          requiredBindings.length > 0 ||
          requiresExternalBuildRunner ||
          externalServicesMap.size === 1 ||
          secretDeclarations.length > 0
        ) {
          finalComplexity = 'medium';
        } else {
          finalComplexity = 'low';
        }

        finalChecks = {
          repositoryPath: repoRow.subdir_path || '/',
          commitSha: lockedCommitSha,
          treeTruncated,
          filesInspected,
          missingOrFailedFiles,
          incompleteReason,
          rateLimitRemaining,
          wrangler: {
            foundFiles: wranglerFoundPaths.map(toFullPath),
            parsedFormat: parsedWrangler?.format || 'none',
            valid: wranglerValid,
            compatibilityDate: parsedWrangler?.compatibility_date || null,
            compatibilityFlags: parsedWrangler?.compatibility_flags || [],
            environments: parsedWrangler ? Object.keys(parsedWrangler.environments) : [],
            hasMigrations: Boolean(parsedWrangler && parsedWrangler.migrations.length > 0),
            hasBuildConfig: Boolean(parsedWrangler?.build),
            hasAssetsConfig: hasAssets,
            hasPagesConfig,
            hardcodedAccountId,
            hardcodedZoneIds,
            hardcodedResourceIds,
            validationErrors,
            validationWarnings,
            preservedUnknownKeys,
            preservedUnknownSnapshot,
          },
          workflows: wfAnalysis.workflows,
          classificationTrace: {
            precedenceRuleMatched,
            rationale,
            isArchivedOrDeprecated,
            isStaleRepo,
            isExampleOrStarter,
            isFrameworkOrLibrary,
            readmeHeadline,
          },
          auditNotice:
            'Automated static analysis only. Does not represent administrator approval, production security sign-off, or live Cloudflare deployment verification.',
        };
      }
    }
  } catch (err) {
    finalRunStatus = 'failed';
    finalClassification = 'needs_review';
    const safeErr = redactSecrets(err instanceof Error ? err.message : 'Static evaluation error');
    incompleteReason = safeErr;
    blockingReasons.push(safeErr);
    finalChecks = buildEmptyChecks();
  }

  const completedIso = new Date().toISOString();
  const dedupedBlocking = Array.from(new Set(blockingReasons));
  const dedupedWarnings = Array.from(new Set(warningReasons));
  const externalServices = Array.from(externalServicesMap.values());

  const updateRunRes = await env.DB.prepare(
    `UPDATE catalog_evaluation_runs
     SET evaluation_status = ?, suggested_classification = ?, deployment_target = ?, complexity = ?,
         checks_json = ?, supported_services_json = ?, required_bindings_json = ?,
         environment_variables_json = ?, secret_declarations_json = ?, external_services_json = ?,
         build_manifest_json = ?, dependency_risks_json = ?, security_findings_json = ?,
         license_findings_json = ?, blocking_reasons_json = ?, warning_reasons_json = ?,
         evaluated_at = ?
     WHERE id = ? AND catalog_repository_id = ? AND evaluation_status = 'running'`
  )
    .bind(
      finalRunStatus,
      finalClassification,
      finalTarget,
      finalComplexity,
      JSON.stringify(finalChecks),
      JSON.stringify(finalServices),
      JSON.stringify(requiredBindings),
      JSON.stringify(envVars),
      JSON.stringify(secretDeclarations),
      JSON.stringify(externalServices),
      JSON.stringify(finalBuild),
      JSON.stringify(dependencyRisks),
      JSON.stringify(securityFindings),
      JSON.stringify(finalLicense),
      JSON.stringify(dedupedBlocking),
      JSON.stringify(dedupedWarnings),
      completedIso,
      runId,
      repoRow.id
    )
    .run();

  if (Number(updateRunRes.meta?.changes ?? 0) !== 1) {
    throw new CatalogEvaluationError(
      'Evaluation lock was lost or superseded before run completion.',
      409
    );
  }

  const isTransient = finalRunStatus === 'incomplete' || finalRunStatus === 'failed';
  const nextRetryCount = isTransient ? Number(repoRow.evaluation_retry_count ?? 0) + 1 : 0;
  const nextRetryAt = isTransient
    ? addDaysIso(Date.now(), Math.min(60, Math.pow(2, nextRetryCount) * 5))
    : null;

  // Preserve valid completed evaluation pointer if an incomplete/failed retry occurred after a prior completed evaluation
  const previousCompleted = repoRow.latest_evaluation_id
    ? await env.DB.prepare(
        `SELECT id FROM catalog_evaluation_runs
         WHERE id = ? AND catalog_repository_id = ? AND evaluation_status = 'completed'`
      )
        .bind(repoRow.latest_evaluation_id, repoRow.id)
        .first<{ id: string }>()
    : null;

  if (isTransient && previousCompleted) {
    await env.DB.prepare(
      `UPDATE catalog_repositories
       SET evaluation_retry_count = ?,
           next_evaluation_retry_at = ?,
           last_evaluation_error = ?,
           updated_at = ?
       WHERE id = ?`
    )
      .bind(nextRetryCount, nextRetryAt, incompleteReason, completedIso, repoRow.id)
      .run();
  } else {
    await env.DB.prepare(
      `UPDATE catalog_repositories
       SET latest_evaluation_id = ?,
           last_evaluated_commit_sha = CASE WHEN ? = 'completed' THEN ? ELSE last_evaluated_commit_sha END,
           last_evaluated_at = ?,
           evaluation_status = ?,
           suggested_classification = ?,
           evaluation_retry_count = ?,
           next_evaluation_retry_at = ?,
           last_evaluation_error = ?,
           updated_at = ?
       WHERE id = ?`
    )
      .bind(
        runId,
        finalRunStatus,
        lockedCommitSha,
        completedIso,
        finalRunStatus,
        finalClassification,
        nextRetryCount,
        nextRetryAt,
        isTransient ? incompleteReason : null,
        completedIso,
        repoRow.id
      )
      .run();
  }

  if (finalRunStatus === 'completed') {
    await invalidateStalePromotionCandidatesForRepo(env, repoRow.id).catch(() => 0);
  }

  const savedRow = await env.DB.prepare(`SELECT * FROM catalog_evaluation_runs WHERE id = ?`)
    .bind(runId)
    .first<CatalogEvaluationRunRow>();
  if (!savedRow) {
    throw new CatalogEvaluationError('Evaluation run disappeared after saving.', 500);
  }
  return mapEvaluationRunRow(savedRow);
}

export async function listCatalogRepositoryEvaluations(
  env: WorkerEnv,
  repositoryId: string,
  limit = 25
): Promise<CatalogEvaluationRunRecord[]> {
  const repo = await env.DB.prepare(`SELECT id FROM catalog_repositories WHERE id = ?`)
    .bind(repositoryId)
    .first<{ id: string }>();
  if (!repo) {
    throw new CatalogEvaluationError('Catalog repository not found.', 404);
  }

  const rows = await env.DB.prepare(
    `SELECT * FROM catalog_evaluation_runs
     WHERE catalog_repository_id = ?
     ORDER BY COALESCE(evaluated_at, created_at) DESC, created_at DESC
     LIMIT ?`
  )
    .bind(repositoryId, Math.max(1, Math.min(50, limit)))
    .all<CatalogEvaluationRunRow>();

  return rows.results.map(mapEvaluationRunRow);
}

export async function getCatalogEvaluationRun(
  env: WorkerEnv,
  repositoryId: string,
  evaluationId: string
): Promise<CatalogEvaluationRunRecord> {
  const row = await env.DB.prepare(
    `SELECT * FROM catalog_evaluation_runs WHERE id = ? AND catalog_repository_id = ?`
  )
    .bind(evaluationId, repositoryId)
    .first<CatalogEvaluationRunRow>();
  if (!row) {
    throw new CatalogEvaluationError('Evaluation run not found.', 404);
  }
  return mapEvaluationRunRow(row);
}

export async function runScheduledCatalogEvaluation(
  env: WorkerEnv,
  options?: {
    batchLimit?: number;
    githubToken?: string | null;
  }
): Promise<{
  evaluatedCount: number;
  completedCount: number;
  incompleteCount: number;
  failedCount: number;
  skippedCount: number;
  rateLimited: boolean;
}> {
  const batchLimit = Math.max(1, Math.min(20, options?.batchLimit ?? 5));
  const nowIso = new Date().toISOString();

  const candidates = await env.DB.prepare(
    `SELECT id, repo_full_name, subdir_path, evaluation_status, latest_commit_sha, last_evaluated_commit_sha
     FROM catalog_repositories
     WHERE evaluation_retry_count < ?
       AND (next_evaluation_retry_at IS NULL OR next_evaluation_retry_at <= ?)
       AND (
         evaluation_status = 'not_evaluated'
         OR (latest_commit_sha IS NOT NULL AND (last_evaluated_commit_sha IS NULL OR latest_commit_sha != last_evaluated_commit_sha))
         OR evaluation_status IN ('incomplete', 'failed')
       )
     ORDER BY
       CASE WHEN evaluation_status = 'not_evaluated' THEN 0
            WHEN latest_commit_sha IS NOT NULL AND (last_evaluated_commit_sha IS NULL OR latest_commit_sha != last_evaluated_commit_sha) THEN 1
            ELSE 2 END ASC,
       is_official_cloudflare DESC,
       stars_count DESC
     LIMIT ?`
  )
    .bind(MAX_EVAL_RETRIES, nowIso, batchLimit)
    .all<{ id: string }>();

  let evaluatedCount = 0;
  let completedCount = 0;
  let incompleteCount = 0;
  let failedCount = 0;
  let skippedCount = 0;
  let rateLimited = false;

  for (const cand of candidates.results) {
    if (rateLimited) {
      skippedCount++;
      continue;
    }
    try {
      const run = await evaluateCatalogRepository(env, cand.id, {
        refreshCommit: false,
        githubToken: options?.githubToken,
      });
      evaluatedCount++;
      if (run.evaluationStatus === 'completed') completedCount++;
      else if (run.evaluationStatus === 'incomplete') incompleteCount++;
      else failedCount++;

      if (
        (run.checks.rateLimitRemaining !== null && run.checks.rateLimitRemaining <= 2) ||
        /HTTP (?:403|429)/.test(run.checks.incompleteReason || '')
      ) {
        rateLimited = true;
      }
    } catch (err) {
      if (err instanceof CatalogEvaluationError && err.status === 409) {
        skippedCount++;
      } else {
        failedCount++;
      }
    }
  }

  return {
    evaluatedCount,
    completedCount,
    incompleteCount,
    failedCount,
    skippedCount,
    rateLimited,
  };
}

import { argon2id } from '@noble/hashes/argon2.js';
import { sha256 } from '@noble/hashes/sha2.js';
import { bytesToHex, randomBytes, utf8ToBytes } from '@noble/hashes/utils.js';

const textEncoder = new TextEncoder();
const textDecoder = new TextDecoder();

function toArrayBuffer(bytes: Uint8Array): ArrayBuffer {
  const copy = new Uint8Array(bytes.byteLength);
  copy.set(bytes);
  return copy.buffer;
}

export function generateUuid(): string {
  return crypto.randomUUID();
}

export function generateSecureToken(bytesLength = 32): string {
  const bytes = randomBytes(bytesLength);
  return toBase64Url(bytes);
}

export function toBase64Url(bytes: Uint8Array): string {
  let binary = '';
  for (let i = 0; i < bytes.length; i++) {
    binary += String.fromCharCode(bytes[i]);
  }
  return btoa(binary).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

export function fromBase64Url(str: string): Uint8Array {
  const padded = str.replace(/-/g, '+').replace(/_/g, '/') + '==='.slice((str.length + 3) % 4);
  const binary = atob(padded);
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) {
    bytes[i] = binary.charCodeAt(i);
  }
  return bytes;
}

export function sha256Hex(input: string | Uint8Array): string {
  const data = typeof input === 'string' ? utf8ToBytes(input) : input;
  return bytesToHex(sha256(data));
}

export async function generatePkcePair(): Promise<{ codeVerifier: string; codeChallenge: string }> {
  const codeVerifier = generateSecureToken(32);
  const digest = sha256(utf8ToBytes(codeVerifier));
  const codeChallenge = toBase64Url(digest);
  return { codeVerifier, codeChallenge };
}

export function constantTimeEqual(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) {
    diff |= a[i] ^ b[i];
  }
  return diff === 0;
}

export const ARGON2ID_RECOMMENDED = { m: 19456, t: 2, p: 1, dkLen: 32 } as const;
const ARGON2ID_MIN_M = 4096;
const ARGON2ID_MAX_M = 65536;
const ARGON2ID_MIN_T = 1;
const ARGON2ID_MAX_T = 10;
const ARGON2ID_MIN_P = 1;
const ARGON2ID_MAX_P = 4;

/**
 * Hash password using Argon2id (OWASP-recommended parameters tuned for Workers/Node latency).
 * Format: $argon2id$v=19$m=19456,t=2,p=1$<salt_b64>$<hash_b64>
 */
export function hashPasswordArgon2id(password: string): string {
  const salt = randomBytes(16);
  const { m, t, p, dkLen } = ARGON2ID_RECOMMENDED;
  const dk = argon2id(utf8ToBytes(password), salt, { m, t, p, dkLen });
  return `$argon2id$v=19$m=${m},t=${t},p=${p}$${toBase64Url(salt)}$${toBase64Url(dk)}`;
}

function parseArgon2idHash(storedHash: string): {
  m: number;
  t: number;
  p: number;
  salt: Uint8Array;
  expected: Uint8Array;
} | null {
  const parts = storedHash.split('$');
  if (parts.length !== 6 || parts[0] !== '' || parts[1] !== 'argon2id' || parts[2] !== 'v=19') {
    return null;
  }
  const paramPairs = parts[3].split(',');
  const params: Record<string, number> = {};
  for (const pair of paramPairs) {
    const eqIdx = pair.indexOf('=');
    if (eqIdx <= 0) return null;
    const k = pair.slice(0, eqIdx);
    const v = Number(pair.slice(eqIdx + 1));
    if (!Number.isInteger(v)) return null;
    params[k] = v;
  }
  const { m, t, p } = params;
  if (
    typeof m !== 'number' ||
    typeof t !== 'number' ||
    typeof p !== 'number' ||
    m < ARGON2ID_MIN_M ||
    m > ARGON2ID_MAX_M ||
    t < ARGON2ID_MIN_T ||
    t > ARGON2ID_MAX_T ||
    p < ARGON2ID_MIN_P ||
    p > ARGON2ID_MAX_P
  ) {
    return null;
  }
  const salt = fromBase64Url(parts[4]);
  const expected = fromBase64Url(parts[5]);
  if (salt.length < 8 || salt.length > 64 || expected.length < 16 || expected.length > 64) {
    return null;
  }
  return { m, t, p, salt, expected };
}

export function needsPasswordRehash(storedHash: string): boolean {
  const parsed = parseArgon2idHash(storedHash);
  if (!parsed) return true;
  return parsed.m < ARGON2ID_RECOMMENDED.m || parsed.t < ARGON2ID_RECOMMENDED.t;
}

export function verifyPasswordArgon2id(password: string, storedHash: string): boolean {
  try {
    const parsed = parseArgon2idHash(storedHash);
    if (!parsed) {
      return false;
    }
    const derived = argon2id(utf8ToBytes(password), parsed.salt, {
      m: parsed.m,
      t: parsed.t,
      p: parsed.p,
      dkLen: parsed.expected.length,
    });
    return constantTimeEqual(derived, parsed.expected);
  } catch {
    return false;
  }
}

export interface EncryptionKeyValidationResult {
  valid: boolean;
  format?: 'hex' | 'base64' | 'passphrase';
  rawBytes?: Uint8Array;
  error?: string;
}

const KNOWN_WEAK_KEY_PATTERNS = [
  /^(changeme|replace-me|default|secret|password|test-key|dummy|placeholder)/i,
  /(?:^|[-_])(changeme|replace-me|placeholder|passphrase|super-weak|weak|test-key|dummy)(?:$|[-_])/i,
  /^0+$/,
  /^f+$/i,
  /^a+$/i,
];

function decodeStrictBase64Any(raw: string): Uint8Array | null {
  if (!/^[A-Za-z0-9+/_-]+={0,2}$/.test(raw)) return null;
  // Hyphenated lowercase slugs (e.g. "my-readable-passphrase-words") are not random base64url keys
  if (/^[a-z0-9]+(?:-[a-z0-9]+){2,}$/.test(raw)) return null;
  const standard = raw.replace(/-/g, '+').replace(/_/g, '/');
  const padLen = (4 - (standard.length % 4)) % 4;
  const padded = standard.endsWith('=') ? standard : standard + '='.repeat(padLen);
  if (padded.length % 4 !== 0) return null;
  try {
    const bin = atob(padded);
    const out = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) {
      out[i] = bin.charCodeAt(i);
    }
    return out;
  } catch {
    return null;
  }
}

function hasSufficientByteEntropy(bytes: Uint8Array): boolean {
  if (bytes.length < 32) return false;
  const distinct = new Set<number>();
  for (let i = 0; i < bytes.length; i++) {
    distinct.add(bytes[i]);
  }
  return distinct.size >= 8;
}

/**
 * Validates encryption key material without ever returning or logging the secret value.
 * Production mode requires a valid 256-bit (32+ byte) hex or base64/base64url key.
 */
export function validateEncryptionKeyMaterial(
  rawKey: string,
  options?: { strictProduction?: boolean }
): EncryptionKeyValidationResult {
  if (typeof rawKey !== 'string' || rawKey.length === 0) {
    return { valid: false, error: 'Encryption key is empty.' };
  }
  if (rawKey !== rawKey.trim() || /[\x00-\x1f\x7f\s]/.test(rawKey)) {
    return { valid: false, error: 'Encryption key must not contain whitespace or control characters.' };
  }
  if (KNOWN_WEAK_KEY_PATTERNS.some((re) => re.test(rawKey))) {
    return { valid: false, error: 'Encryption key appears to be a weak or placeholder value.' };
  }

  if (/^[0-9a-f]{64}$/i.test(rawKey)) {
    const rawBytes = new Uint8Array(32);
    for (let i = 0; i < 32; i++) {
      rawBytes[i] = parseInt(rawKey.slice(i * 2, i * 2 + 2), 16);
    }
    if (!hasSufficientByteEntropy(rawBytes)) {
      return { valid: false, error: 'Hex encryption key has insufficient byte diversity.' };
    }
    return { valid: true, format: 'hex', rawBytes };
  }

  const decodedB64 = decodeStrictBase64Any(rawKey);
  if (decodedB64 && decodedB64.length >= 32) {
    if (!hasSufficientByteEntropy(decodedB64)) {
      return { valid: false, error: 'Base64 encryption key has insufficient byte diversity.' };
    }
    return { valid: true, format: 'base64', rawBytes: decodedB64 };
  }

  if (options?.strictProduction) {
    return {
      valid: false,
      error:
        'Production ENCRYPTION_KEY must be a random 256-bit key encoded as 32-byte base64/base64url or 64-char hex (e.g. openssl rand -base64 32).',
    };
  }

  const utf8Bytes = utf8ToBytes(rawKey);
  if (utf8Bytes.length < 32 || !hasSufficientByteEntropy(utf8Bytes)) {
    return {
      valid: false,
      error: 'Development ENCRYPTION_KEY must be at least 32 bytes with sufficient character diversity.',
    };
  }
  return { valid: true, format: 'passphrase', rawBytes: utf8Bytes };
}

function resolveKeyMaterialBytes(masterSecret: string): Uint8Array {
  const parsed = validateEncryptionKeyMaterial(masterSecret, { strictProduction: false });
  if (parsed.rawBytes) {
    return parsed.rawBytes;
  }
  return utf8ToBytes(masterSecret);
}

async function deriveAes256KeyLegacyV1(masterSecret: string): Promise<CryptoKey> {
  // Legacy v1 derivation preserved strictly for decrypting pre-remediation ciphertexts during rotation.
  const rawHash = sha256(utf8ToBytes(masterSecret));
  return crypto.subtle.importKey('raw', toArrayBuffer(rawHash), { name: 'AES-GCM', length: 256 }, false, [
    'encrypt',
    'decrypt',
  ]);
}

async function deriveAes256KeyV2(masterSecret: string, keyVersion: string): Promise<CryptoKey> {
  const material = resolveKeyMaterialBytes(masterSecret);
  const ikm = await crypto.subtle.importKey('raw', toArrayBuffer(material), 'HKDF', false, ['deriveKey']);
  return crypto.subtle.deriveKey(
    {
      name: 'HKDF',
      hash: 'SHA-256',
      salt: toArrayBuffer(textEncoder.encode('clareos-aes256-gcm-v2')),
      info: toArrayBuffer(textEncoder.encode(`clareos-secret:${keyVersion}`)),
    },
    ikm,
    { name: 'AES-GCM', length: 256 },
    false,
    ['encrypt', 'decrypt']
  );
}

const SAFE_KEY_VERSION_RE = /^[a-zA-Z0-9._-]{1,32}$/;

export function normalizeKeyVersion(keyVersion = 'v1'): string {
  const clean = String(keyVersion || 'v1').trim();
  return SAFE_KEY_VERSION_RE.test(clean) ? clean : 'v1';
}

export function parseCiphertextEnvelope(ciphertext: string): {
  envelopeVersion: 'v1-legacy' | 'v2';
  keyVersion: string | null;
  payloadB64Url: string;
} {
  if (ciphertext.startsWith('v2:')) {
    const parts = ciphertext.split(':');
    if (parts.length !== 3 || !parts[1] || !parts[2] || !SAFE_KEY_VERSION_RE.test(parts[1])) {
      throw new Error('Malformed v2 ciphertext envelope');
    }
    return {
      envelopeVersion: 'v2',
      keyVersion: parts[1],
      payloadB64Url: parts[2],
    };
  }
  return {
    envelopeVersion: 'v1-legacy',
    keyVersion: null,
    payloadB64Url: ciphertext,
  };
}

export async function encryptSecret(
  plaintext: string,
  masterKey: string,
  keyVersion = 'v1'
): Promise<{ ciphertext: string; iv: string; keyVersion: string }> {
  if (!masterKey) {
    throw new Error('Encryption key is not configured');
  }
  const safeVersion = normalizeKeyVersion(keyVersion);
  const key = await deriveAes256KeyV2(masterKey, safeVersion);
  const ivBytes = randomBytes(12);
  const encoded = textEncoder.encode(plaintext);
  const aad = textEncoder.encode(`v2:${safeVersion}`);
  const encrypted = await crypto.subtle.encrypt(
    { name: 'AES-GCM', iv: toArrayBuffer(ivBytes), additionalData: toArrayBuffer(aad) },
    key,
    toArrayBuffer(encoded)
  );
  return {
    ciphertext: `v2:${safeVersion}:${toBase64Url(new Uint8Array(encrypted))}`,
    iv: toBase64Url(ivBytes),
    keyVersion: safeVersion,
  };
}

export async function decryptSecret(
  ciphertext: string,
  iv: string,
  masterKey: string
): Promise<string> {
  if (!masterKey) {
    throw new Error('Encryption key is not configured');
  }
  const envelope = parseCiphertextEnvelope(ciphertext);
  const ivBytes = fromBase64Url(iv);
  const cipherBytes = fromBase64Url(envelope.payloadB64Url);

  if (envelope.envelopeVersion === 'v2' && envelope.keyVersion) {
    const key = await deriveAes256KeyV2(masterKey, envelope.keyVersion);
    const aad = textEncoder.encode(`v2:${envelope.keyVersion}`);
    const decrypted = await crypto.subtle.decrypt(
      { name: 'AES-GCM', iv: toArrayBuffer(ivBytes), additionalData: toArrayBuffer(aad) },
      key,
      toArrayBuffer(cipherBytes)
    );
    return textDecoder.decode(decrypted);
  }

  const legacyKey = await deriveAes256KeyLegacyV1(masterKey);
  const decrypted = await crypto.subtle.decrypt(
    { name: 'AES-GCM', iv: toArrayBuffer(ivBytes) },
    legacyKey,
    toArrayBuffer(cipherBytes)
  );
  return textDecoder.decode(decrypted);
}

/**
 * Redacts potential secrets/tokens from error messages or logs before persisting or returning.
 */
export function redactSecrets(input: string): string {
  return input
    .replace(/-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----/g, '[REDACTED_PRIVATE_KEY]')
    .replace(/Bearer\s+[A-Za-z0-9\-._~+/]+=*/gi, 'Bearer [REDACTED]')
    .replace(/Basic\s+[A-Za-z0-9+/=]+/gi, 'Basic [REDACTED]')
    .replace(/([A-Za-z0-9_-]{16,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,})/g, '[REDACTED_JWT]')
    .replace(/(cfat_|cfoa_|cfrt_|cfut_|v1\.[a-f0-9]{20,})[A-Za-z0-9_-]*/gi, '[REDACTED_CF_TOKEN]')
    .replace(/\b(?:sk|rk)-(?:ant-|proj-|live-|test-)?[A-Za-z0-9_-]{16,}\b/g, '[REDACTED_API_KEY]')
    .replace(/\bgsk_[A-Za-z0-9_-]{16,}\b/g, '[REDACTED_API_KEY]')
    .replace(/\bAIza[0-9A-Za-z_-]{20,}\b/g, '[REDACTED_GOOGLE_KEY]')
    .replace(/\bAKIA[0-9A-Z]{16}\b/g, '[REDACTED_AWS_KEY]')
    .replace(/\bxox[baprs]-[A-Za-z0-9-]{10,}\b/g, '[REDACTED_SLACK_TOKEN]')
    .replace(/\bclsec_[A-Za-z0-9_-]{8,}\b/g, '[REDACTED_CLAREOS_SECRET]')
    .replace(/\b(?:gh[pousr]_[A-Za-z0-9]{12,}|github_pat_[A-Za-z0-9_]{12,})\b/g, '[REDACTED_GITHUB_TOKEN]')
    .replace(/([a-z][a-z0-9+.-]*:\/\/)([^:@\s/]+):([^@\s/]+)@/gi, '$1[REDACTED]@')
    .replace(
      /([?&](?:token|access_token|id_token|refresh_token|api_key|apikey|key|secret|client_secret|password|passwd|pwd|code|oauth_code|signature|sig|auth|session|session_id|sid|jwt|bearer|credential|private_key|x-amz-signature|x-amz-security-token)=)[^&#\s]*/gi,
      '$1[REDACTED]'
    )
    .replace(
      /\b(client_secret|password|api_key|access_token|refresh_token|jwt_secret|session_token|installation_secret|github_token)=[^&\s]+/gi,
      '$1=[REDACTED]'
    )
    .replace(
      /("(?:installationSecret|handoffCode|codeVerifier|clientSecret|accessToken|refreshToken|apiToken|githubToken|signingSecret|webhookSecret)"\s*:\s*")[^"]*(")/gi,
      '$1[REDACTED]$2'
    )
    .replace(
      /\b(authorization|x-api-key|x-clareos-installation-secret|cookie|set-cookie)\s*:\s*[^\r\n]+/gi,
      '$1: [REDACTED]'
    );
}

const SHORT_SECRET_LEFT_DELIMITER_RE = /[\s"'`({\[=:,;<>|&]/;
const SHORT_SECRET_RIGHT_DELIMITER_RE = /[\s"'`)}\]=:,;.!?<>|&]/;
const EXISTING_REDACTED_SPAN_RE = /\[REDACTED(?:_[A-Z0-9_]+)?\]/g;

function hasSafeShortSecretLeftBoundary(
  text: string,
  start: number,
  secret: string,
  acceptedEnds: Set<number>
): boolean {
  if (start === 0) return true;
  const firstChar = secret[0];
  if (/\s/.test(firstChar)) return true;
  const prevChar = text[start - 1];
  if (/[A-Za-z0-9_]/.test(firstChar)) {
    return !/[A-Za-z0-9_]/.test(prevChar);
  }
  if (SHORT_SECRET_LEFT_DELIMITER_RE.test(prevChar)) {
    return true;
  }
  return acceptedEnds.has(start) && text.startsWith(secret, start - secret.length);
}

function hasSafeShortSecretRightBoundary(text: string, end: number, secret: string): boolean {
  if (end === text.length) return true;
  const lastChar = secret[secret.length - 1];
  if (/\s/.test(lastChar)) return true;
  const nextChar = text[end];
  if (/[A-Za-z0-9_]/.test(lastChar)) {
    return !/[A-Za-z0-9_]/.test(nextChar);
  }
  if (SHORT_SECRET_RIGHT_DELIMITER_RE.test(nextChar)) {
    return true;
  }
  let lookEnd = end;
  while (text.startsWith(secret, lookEnd)) {
    lookEnd += secret.length;
  }
  if (lookEnd === end) return false;
  return lookEnd === text.length || SHORT_SECRET_RIGHT_DELIMITER_RE.test(text[lookEnd]);
}

function isJsonPropertyKeyAt(text: string, start: number, end: number): boolean {
  if (start <= 0 || end >= text.length) return false;
  if (text[start - 1] !== '"' || text[end] !== '"') return false;
  const beforeQuote = text.slice(Math.max(0, start - 32), start - 1);
  const afterQuote = text.slice(end + 1, Math.min(text.length, end + 32));
  return /[{,]\s*$/.test(beforeQuote) && /^\s*:/.test(afterQuote);
}

/**
 * Redacts all known plaintext secret values of any length (including 1-3 character secrets),
 * handling special characters, overlapping secrets, and repeated occurrences without corrupting
 * unrelated words, URLs, identifiers, timestamps, JSON keys, or existing [REDACTED] placeholders.
 */
export function redactKnownSecrets(input: string, knownSecrets: Iterable<string>): string {
  if (!input) return '';
  let masked = redactSecrets(input);

  const uniqueSecrets = Array.from(
    new Set(
      Array.from(knownSecrets).filter(
        (s): s is string => typeof s === 'string' && s.length > 0 && !/^\s+$/.test(s)
      )
    )
  ).sort((a, b) => b.length - a.length);

  if (uniqueSecrets.length === 0) {
    return masked;
  }

  const protectedSpans: Array<{ start: number; end: number }> = [];
  EXISTING_REDACTED_SPAN_RE.lastIndex = 0;
  let redMatch: RegExpExecArray | null;
  while ((redMatch = EXISTING_REDACTED_SPAN_RE.exec(masked)) !== null) {
    protectedSpans.push({ start: redMatch.index, end: redMatch.index + redMatch[0].length });
  }

  const intervals: Array<{ start: number; end: number }> = [];

  for (const secret of uniqueSecrets) {
    const isShort = secret.length < 4;
    const acceptedEndsForSecret = new Set<number>();
    let searchPos = 0;

    while (searchPos <= masked.length - secret.length) {
      const idx = masked.indexOf(secret, searchPos);
      if (idx === -1) break;
      searchPos = idx + 1;

      const start = idx;
      const end = idx + secret.length;

      if (protectedSpans.some((span) => start < span.end && end > span.start)) {
        continue;
      }

      if (isShort) {
        if (isJsonPropertyKeyAt(masked, start, end)) {
          continue;
        }
        if (
          !hasSafeShortSecretLeftBoundary(masked, start, secret, acceptedEndsForSecret) ||
          !hasSafeShortSecretRightBoundary(masked, end, secret)
        ) {
          continue;
        }
      }

      acceptedEndsForSecret.add(end);
      intervals.push({ start, end });
    }
  }

  if (intervals.length === 0) {
    return masked;
  }

  intervals.sort((a, b) => a.start - b.start || b.end - a.end);

  const merged: Array<{ start: number; end: number }> = [];
  for (const interval of intervals) {
    const prev = merged[merged.length - 1];
    if (!prev || interval.start > prev.end) {
      merged.push({ ...interval });
    } else if (interval.end > prev.end) {
      prev.end = interval.end;
    }
  }

  let cursor = 0;
  let out = '';
  for (const span of merged) {
    out += masked.slice(cursor, span.start) + '[REDACTED]';
    cursor = span.end;
  }
  out += masked.slice(cursor);

  masked = redactSecrets(out);
  return masked;
}

export function redactKnownSecretsInValue(value: unknown, knownSecrets: Iterable<string>, depth = 0): unknown {
  if (depth > 8 || value === null || value === undefined) return value;
  if (typeof value === 'string') return redactKnownSecrets(value, knownSecrets);
  if (typeof value === 'number' || typeof value === 'boolean') return value;
  if (Array.isArray(value)) {
    return value.map((item) => redactKnownSecretsInValue(item, knownSecrets, depth + 1));
  }
  if (typeof value === 'object') {
    const clean: Record<string, unknown> = {};
    for (const [k, v] of Object.entries(value as Record<string, unknown>)) {
      clean[k] = redactKnownSecretsInValue(v, knownSecrets, depth + 1);
    }
    return clean;
  }
  return redactKnownSecrets(String(value), knownSecrets);
}

export function redactAiPayload(input: string): string {
  return redactSecrets(input)
    .replace(/-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----/g, '[REDACTED_PRIVATE_KEY]')
    .replace(/\bAIza[0-9A-Za-z_-]{20,}\b/g, '[REDACTED_GOOGLE_KEY]')
    .replace(/\b(?:sk|rk)-(?:proj-|live-|test-)?[A-Za-z0-9_-]{16,}\b/g, '[REDACTED_API_KEY]')
    .replace(/\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b/g, '[REDACTED_GITHUB_TOKEN]')
    .replace(/\bgithub_pat_[A-Za-z0-9_]{20,}\b/g, '[REDACTED_GITHUB_TOKEN]')
    .replace(/\bAKIA[0-9A-Z]{16}\b/g, '[REDACTED_AWS_KEY]')
    .replace(/\bxox[baprs]-[A-Za-z0-9-]{10,}\b/g, '[REDACTED_SLACK_TOKEN]')
    .replace(/\bre_[A-Za-z0-9_]{16,}\b/g, '[REDACTED_RESEND_KEY]')
    .replace(/\b(?:postgres(?:ql)?|mysql|mariadb|mongodb(?:\+srv)?|rediss?):\/\/[^\s"'`]+/gi, '[REDACTED_DB_URL]')
    .replace(
      /\b([A-Z0-9_]*(?:API_KEY|SECRET|TOKEN|PASSWORD|PRIVATE_KEY|CLIENT_SECRET|ENCRYPTION_KEY|SESSION_SECRET|WEBHOOK_SECRET)[A-Z0-9_]*)\s*[:=]\s*(?:"[^"\r\n]*"|'[^'\r\n]*'|[^\s\r\n,;]+)/g,
      '$1=[REDACTED]'
    );
}

export async function hmacSha256Hex(secret: string, message: string): Promise<string> {
  const key = await crypto.subtle.importKey(
    'raw',
    toArrayBuffer(textEncoder.encode(secret)),
    { name: 'HMAC', hash: 'SHA-256' },
    false,
    ['sign']
  );
  const sig = await crypto.subtle.sign('HMAC', key, toArrayBuffer(textEncoder.encode(message)));
  return bytesToHex(new Uint8Array(sig));
}

export async function verifyHmacSha256Hex(
  secret: string,
  message: string,
  providedHex: string
): Promise<boolean> {
  try {
    const clean = providedHex.trim().replace(/^sha256=/i, '').toLowerCase();
    if (!/^[a-f0-9]{64}$/.test(clean)) return false;
    const expected = await hmacSha256Hex(secret, message);
    return constantTimeEqual(textEncoder.encode(expected), textEncoder.encode(clean));
  } catch {
    return false;
  }
}

// ---------------------------------------------------------------------------
// RFC 4648 Base32 + RFC 6238 TOTP MFA
// ---------------------------------------------------------------------------
const BASE32_ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';

export function toBase32(bytes: Uint8Array): string {
  let bits = 0;
  let value = 0;
  let output = '';
  for (let i = 0; i < bytes.length; i++) {
    value = (value << 8) | bytes[i];
    bits += 8;
    while (bits >= 5) {
      output += BASE32_ALPHABET[(value >>> (bits - 5)) & 31];
      bits -= 5;
    }
  }
  if (bits > 0) {
    output += BASE32_ALPHABET[(value << (5 - bits)) & 31];
  }
  return output;
}

export function fromBase32(base32: string): Uint8Array {
  const clean = base32.toUpperCase().replace(/[^A-Z2-7]/g, '');
  let bits = 0;
  let value = 0;
  const out: number[] = [];
  for (let i = 0; i < clean.length; i++) {
    const idx = BASE32_ALPHABET.indexOf(clean[i]);
    if (idx === -1) continue;
    value = (value << 5) | idx;
    bits += 5;
    if (bits >= 8) {
      out.push((value >>> (bits - 8)) & 0xff);
      bits -= 8;
    }
  }
  return new Uint8Array(out);
}

export function generateTotpSecret(): string {
  return toBase32(randomBytes(20));
}

export function buildTotpUri(
  secret: string,
  email: string,
  issuer = 'ClareOS'
): string {
  const normalizedEmail = email.trim().toLowerCase();

  const label = `${encodeURIComponent(issuer)}:${encodeURIComponent(normalizedEmail)}`;

  const params = new URLSearchParams({
    secret,
    issuer,
    algorithm: 'SHA1',
    digits: '6',
    period: '30',
  });

  return `otpauth://totp/${label}?${params.toString()}`;
}

export async function generateTotpCode(secretBase32: string, timestampMs = Date.now(), stepSeconds = 30): Promise<string> {
  const keyBytes = fromBase32(secretBase32);
  const counter = Math.floor(timestampMs / 1000 / stepSeconds);
  const msg = new Uint8Array(8);
  let tmp = counter;
  for (let i = 7; i >= 0; i--) {
    msg[i] = tmp & 0xff;
    tmp = Math.floor(tmp / 256);
  }
  const cryptoKey = await crypto.subtle.importKey(
    'raw',
    toArrayBuffer(keyBytes),
    { name: 'HMAC', hash: 'SHA-1' },
    false,
    ['sign']
  );
  const hmac = new Uint8Array(await crypto.subtle.sign('HMAC', cryptoKey, toArrayBuffer(msg)));
  const offset = hmac[hmac.length - 1] & 0x0f;
  const codeInt =
    (((hmac[offset] & 0x7f) << 24) |
      ((hmac[offset + 1] & 0xff) << 16) |
      ((hmac[offset + 2] & 0xff) << 8) |
      (hmac[offset + 3] & 0xff)) %
    1000000;
  return String(codeInt).padStart(6, '0');
}

export async function verifyTotpCodeWithCounter(
  secretBase32: string,
  code: string,
  timestampMs = Date.now(),
  windowSteps = 1
): Promise<{ valid: boolean; counter?: number }> {
  const normalized = code.replace(/\s+/g, '');
  if (!/^\d{6}$/.test(normalized)) return { valid: false };
  const providedBytes = textEncoder.encode(normalized);
  const stepSeconds = 30;
  const baseCounter = Math.floor(timestampMs / 1000 / stepSeconds);
  for (let offset = -windowSteps; offset <= windowSteps; offset++) {
    const candidate = await generateTotpCode(secretBase32, timestampMs + offset * 30_000, stepSeconds);
    if (constantTimeEqual(textEncoder.encode(candidate), providedBytes)) {
      return { valid: true, counter: baseCounter + offset };
    }
  }
  return { valid: false };
}

export async function verifyTotpCode(
  secretBase32: string,
  code: string,
  timestampMs = Date.now(),
  windowSteps = 1
): Promise<boolean> {
  const res = await verifyTotpCodeWithCounter(secretBase32, code, timestampMs, windowSteps);
  return res.valid;
}

export function generateRecoveryCodes(count = 8): string[] {
  const codes: string[] = [];
  for (let i = 0; i < count; i++) {
    const raw = bytesToHex(randomBytes(5)).toUpperCase();
    codes.push(`${raw.slice(0, 5)}-${raw.slice(5, 10)}`);
  }
  return codes;
}

// ---------------------------------------------------------------------------
// WebAuthn / Passkey Verification (Pure WebCrypto ES256 & RS256)
// ---------------------------------------------------------------------------
function derSigToP1363(der: Uint8Array, size = 32): Uint8Array {
  if (der.length === size * 2) return der;
  if (der[0] !== 0x30) throw new Error('Invalid ECDSA DER signature');
  let offset = 2;
  if (der[1] & 0x80) {
    offset = 2 + (der[1] & 0x7f);
  }
  if (der[offset] !== 0x02) throw new Error('Invalid DER r integer');
  const rLen = der[offset + 1];
  const rBytes = der.slice(offset + 2, offset + 2 + rLen);
  offset += 2 + rLen;
  if (der[offset] !== 0x02) throw new Error('Invalid DER s integer');
  const sLen = der[offset + 1];
  const sBytes = der.slice(offset + 2, offset + 2 + sLen);

  const out = new Uint8Array(size * 2);
  const rTrim = rBytes.length > size ? rBytes.slice(rBytes.length - size) : rBytes;
  const sTrim = sBytes.length > size ? sBytes.slice(sBytes.length - size) : sBytes;
  out.set(rTrim, size - rTrim.length);
  out.set(sTrim, size * 2 - sTrim.length);
  return out;
}

export async function verifyWebAuthnSignature(params: {
  publicKeySpkiBase64Url: string;
  algorithm: number; // -7 = ES256, -257 = RS256
  authenticatorData: Uint8Array;
  clientDataJsonBytes: Uint8Array;
  signatureBytes: Uint8Array;
}): Promise<boolean> {
  try {
    const spki = fromBase64Url(params.publicKeySpkiBase64Url);
    const clientHash = sha256(params.clientDataJsonBytes);
    const signedData = new Uint8Array(params.authenticatorData.length + clientHash.length);
    signedData.set(params.authenticatorData, 0);
    signedData.set(clientHash, params.authenticatorData.length);

    if (params.algorithm === -7) {
      const key = await crypto.subtle.importKey(
        'spki',
        toArrayBuffer(spki),
        { name: 'ECDSA', namedCurve: 'P-256' },
        false,
        ['verify']
      );
      const rawSig = derSigToP1363(params.signatureBytes, 32);
      return await crypto.subtle.verify(
        { name: 'ECDSA', hash: 'SHA-256' },
        key,
        toArrayBuffer(rawSig),
        toArrayBuffer(signedData)
      );
    }

    if (params.algorithm === -257) {
      const key = await crypto.subtle.importKey(
        'spki',
        toArrayBuffer(spki),
        { name: 'RSASSA-PKCS1-v1_5', hash: 'SHA-256' },
        false,
        ['verify']
      );
      return await crypto.subtle.verify(
        { name: 'RSASSA-PKCS1-v1_5' },
        key,
        toArrayBuffer(params.signatureBytes),
        toArrayBuffer(signedData)
      );
    }

    return false;
  } catch {
    return false;
  }
}

export function parseAuthenticatorData(authData: Uint8Array): {
  rpIdHashHex: string;
  userPresent: boolean;
  userVerified: boolean;
  attestedCredentialData: boolean;
  extensionData: boolean;
  signCount: number;
} {
  if (authData.length < 37) {
    throw new Error('Malformed authenticatorData');
  }
  const rpIdHashHex = bytesToHex(authData.slice(0, 32));
  const flags = authData[32];
  const signCount =
    ((authData[33] << 24) >>> 0) | (authData[34] << 16) | (authData[35] << 8) | authData[36];
  return {
    rpIdHashHex,
    userPresent: (flags & 0x01) !== 0,
    userVerified: (flags & 0x04) !== 0,
    attestedCredentialData: (flags & 0x40) !== 0,
    extensionData: (flags & 0x80) !== 0,
    signCount,
  };
}

// ---------------------------------------------------------------------------
// Strict RFC 8949 CBOR Decoder & COSE_Key -> X.509 SPKI DER (ES256 & RS256)
// ---------------------------------------------------------------------------
export class WebAuthnRegistrationError extends Error {
  public readonly status: number;
  constructor(message: string, status = 400) {
    super(message);
    this.name = 'WebAuthnRegistrationError';
    this.status = status;
  }
}

type CborMap = Map<number | string, unknown>;

function readCborUint(bytes: Uint8Array, offset: number, additionalInfo: number): { value: number; nextOffset: number } {
  if (additionalInfo < 24) {
    return { value: additionalInfo, nextOffset: offset };
  }
  if (additionalInfo === 24) {
    if (offset + 1 > bytes.length) throw new WebAuthnRegistrationError('Truncated CBOR uint8');
    return { value: bytes[offset], nextOffset: offset + 1 };
  }
  if (additionalInfo === 25) {
    if (offset + 2 > bytes.length) throw new WebAuthnRegistrationError('Truncated CBOR uint16');
    return { value: (bytes[offset] << 8) | bytes[offset + 1], nextOffset: offset + 2 };
  }
  if (additionalInfo === 26) {
    if (offset + 4 > bytes.length) throw new WebAuthnRegistrationError('Truncated CBOR uint32');
    const val =
      ((bytes[offset] << 24) >>> 0) |
      (bytes[offset + 1] << 16) |
      (bytes[offset + 2] << 8) |
      bytes[offset + 3];
    return { value: val, nextOffset: offset + 4 };
  }
  if (additionalInfo === 27) {
    if (offset + 8 > bytes.length) throw new WebAuthnRegistrationError('Truncated CBOR uint64');
    let big = 0n;
    for (let i = 0; i < 8; i++) {
      big = (big << 8n) | BigInt(bytes[offset + i]);
    }
    if (big > BigInt(Number.MAX_SAFE_INTEGER)) {
      throw new WebAuthnRegistrationError('CBOR integer exceeds safe integer range');
    }
    return { value: Number(big), nextOffset: offset + 8 };
  }
  throw new WebAuthnRegistrationError('Unsupported or indefinite CBOR length encoding');
}

export function decodeCborPrefix(
  bytes: Uint8Array,
  startOffset = 0,
  depth = 0
): { value: unknown; bytesRead: number } {
  if (depth > 16) {
    throw new WebAuthnRegistrationError('CBOR nesting depth exceeded');
  }
  if (startOffset >= bytes.length) {
    throw new WebAuthnRegistrationError('Unexpected end of CBOR input');
  }

  const initial = bytes[startOffset];
  const majorType = initial >>> 5;
  const additionalInfo = initial & 0x1f;
  let offset = startOffset + 1;

  if (majorType === 0) {
    const { value, nextOffset } = readCborUint(bytes, offset, additionalInfo);
    return { value, bytesRead: nextOffset - startOffset };
  }

  if (majorType === 1) {
    const { value, nextOffset } = readCborUint(bytes, offset, additionalInfo);
    const neg = -1 - value;
    if (!Number.isSafeInteger(neg)) {
      throw new WebAuthnRegistrationError('CBOR negative integer exceeds safe range');
    }
    return { value: neg, bytesRead: nextOffset - startOffset };
  }

  if (majorType === 2) {
    const { value: len, nextOffset } = readCborUint(bytes, offset, additionalInfo);
    offset = nextOffset;
    if (offset + len > bytes.length) {
      throw new WebAuthnRegistrationError('Truncated CBOR byte string');
    }
    return { value: bytes.slice(offset, offset + len), bytesRead: offset + len - startOffset };
  }

  if (majorType === 3) {
    const { value: len, nextOffset } = readCborUint(bytes, offset, additionalInfo);
    offset = nextOffset;
    if (offset + len > bytes.length) {
      throw new WebAuthnRegistrationError('Truncated CBOR text string');
    }
    let decoded: string;
    try {
      decoded = new TextDecoder('utf-8', { fatal: true }).decode(bytes.slice(offset, offset + len));
    } catch {
      throw new WebAuthnRegistrationError('Invalid UTF-8 in CBOR text string');
    }
    return { value: decoded, bytesRead: offset + len - startOffset };
  }

  if (majorType === 4) {
    const { value: count, nextOffset } = readCborUint(bytes, offset, additionalInfo);
    offset = nextOffset;
    if (count > 1024) {
      throw new WebAuthnRegistrationError('CBOR array too large');
    }
    const arr: unknown[] = [];
    for (let i = 0; i < count; i++) {
      const item = decodeCborPrefix(bytes, offset, depth + 1);
      arr.push(item.value);
      offset += item.bytesRead;
    }
    return { value: arr, bytesRead: offset - startOffset };
  }

  if (majorType === 5) {
    const { value: count, nextOffset } = readCborUint(bytes, offset, additionalInfo);
    offset = nextOffset;
    if (count > 256) {
      throw new WebAuthnRegistrationError('CBOR map too large');
    }
    const map: CborMap = new Map();
    for (let i = 0; i < count; i++) {
      const keyRes = decodeCborPrefix(bytes, offset, depth + 1);
      offset += keyRes.bytesRead;
      if (typeof keyRes.value !== 'number' && typeof keyRes.value !== 'string') {
        throw new WebAuthnRegistrationError('Unsupported CBOR map key type');
      }
      if (map.has(keyRes.value)) {
        throw new WebAuthnRegistrationError('Duplicate key in CBOR map');
      }
      const valRes = decodeCborPrefix(bytes, offset, depth + 1);
      offset += valRes.bytesRead;
      map.set(keyRes.value, valRes.value);
    }
    return { value: map, bytesRead: offset - startOffset };
  }

  if (majorType === 7) {
    if (additionalInfo === 20) return { value: false, bytesRead: 1 };
    if (additionalInfo === 21) return { value: true, bytesRead: 1 };
    if (additionalInfo === 22) return { value: null, bytesRead: 1 };
    throw new WebAuthnRegistrationError('Unsupported CBOR simple/float value');
  }

  throw new WebAuthnRegistrationError('Unsupported CBOR major type');
}

export function decodeCbor(bytes: Uint8Array): unknown {
  const res = decodeCborPrefix(bytes, 0, 0);
  if (res.bytesRead !== bytes.length) {
    throw new WebAuthnRegistrationError('Trailing bytes in CBOR payload');
  }
  return res.value;
}

function encodeDerLength(len: number): Uint8Array {
  if (len < 0x80) return new Uint8Array([len]);
  if (len <= 0xff) return new Uint8Array([0x81, len]);
  if (len <= 0xffff) return new Uint8Array([0x82, (len >>> 8) & 0xff, len & 0xff]);
  throw new WebAuthnRegistrationError('DER object exceeds supported length');
}

function concatBytes(...parts: Uint8Array[]): Uint8Array {
  const total = parts.reduce((sum, p) => sum + p.length, 0);
  const out = new Uint8Array(total);
  let pos = 0;
  for (const p of parts) {
    out.set(p, pos);
    pos += p.length;
  }
  return out;
}

function encodeDerIntegerUnsigned(rawBytes: Uint8Array): Uint8Array {
  let start = 0;
  while (start < rawBytes.length - 1 && rawBytes[start] === 0) {
    start++;
  }
  const trimmed = rawBytes.slice(start);
  const needsZeroPad = (trimmed[0] & 0x80) !== 0;
  const content = needsZeroPad ? concatBytes(new Uint8Array([0x00]), trimmed) : trimmed;
  return concatBytes(new Uint8Array([0x02]), encodeDerLength(content.length), content);
}

function encodeDerSequence(content: Uint8Array): Uint8Array {
  return concatBytes(new Uint8Array([0x30]), encodeDerLength(content.length), content);
}

function encodeDerBitString(content: Uint8Array): Uint8Array {
  return concatBytes(new Uint8Array([0x03]), encodeDerLength(content.length + 1), new Uint8Array([0x00]), content);
}

const EC_P256_SPKI_PREFIX = new Uint8Array([
  0x30, 0x59, 0x30, 0x13, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, 0x06, 0x08, 0x2a,
  0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07, 0x03, 0x42, 0x00, 0x04,
]);

// AlgorithmIdentifier SEQUENCE { OID 1.2.840.113549.1.1.1 (rsaEncryption), NULL }
const RSA_ALG_ID_DER = new Uint8Array([
  0x30, 0x0d, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01, 0x05, 0x00,
]);

export async function coseKeyToSpki(coseVal: unknown): Promise<{
  algorithm: -7 | -257;
  spkiBytes: Uint8Array;
  spkiBase64Url: string;
}> {
  if (!(coseVal instanceof Map)) {
    throw new WebAuthnRegistrationError('COSE public key must be a CBOR map');
  }
  const kty = coseVal.get(1);
  const alg = coseVal.get(3);

  if (kty === 2) {
    // EC2 P-256 (ES256 = -7)
    if (alg !== -7) {
      throw new WebAuthnRegistrationError('Unsupported EC2 COSE algorithm (only ES256/-7 is supported)');
    }
    const crv = coseVal.get(-1);
    const x = coseVal.get(-2);
    const y = coseVal.get(-3);
    if (crv !== 1 || !(x instanceof Uint8Array) || !(y instanceof Uint8Array) || x.length !== 32 || y.length !== 32) {
      throw new WebAuthnRegistrationError('Malformed ES256 COSE public key parameters');
    }
    const spkiBytes = concatBytes(EC_P256_SPKI_PREFIX, x, y);
    try {
      await crypto.subtle.importKey(
        'spki',
        toArrayBuffer(spkiBytes),
        { name: 'ECDSA', namedCurve: 'P-256' },
        false,
        ['verify']
      );
    } catch {
      throw new WebAuthnRegistrationError('Invalid P-256 EC public key point in COSE key');
    }
    return { algorithm: -7, spkiBytes, spkiBase64Url: toBase64Url(spkiBytes) };
  }

  if (kty === 3) {
    // RSA (RS256 = -257)
    if (alg !== -257) {
      throw new WebAuthnRegistrationError('Unsupported RSA COSE algorithm (only RS256/-257 is supported)');
    }
    const n = coseVal.get(-1);
    const e = coseVal.get(-2);
    if (
      !(n instanceof Uint8Array) ||
      !(e instanceof Uint8Array) ||
      n.length < 256 ||
      n.length > 1024 ||
      e.length === 0 ||
      e.length > 8
    ) {
      throw new WebAuthnRegistrationError('Malformed or undersized RS256 COSE public key parameters');
    }
    // Modulus must have MSB >= 2048-bit active and exponent must be odd >= 3
    if (n[0] === 0 || (e[e.length - 1] & 1) === 0 || (e.length === 1 && e[0] < 3)) {
      throw new WebAuthnRegistrationError('Invalid RS256 modulus or exponent in COSE key');
    }
    const rsaPubKeyDer = encodeDerSequence(concatBytes(encodeDerIntegerUnsigned(n), encodeDerIntegerUnsigned(e)));
    const spkiBytes = encodeDerSequence(concatBytes(RSA_ALG_ID_DER, encodeDerBitString(rsaPubKeyDer)));
    try {
      await crypto.subtle.importKey(
        'spki',
        toArrayBuffer(spkiBytes),
        { name: 'RSASSA-PKCS1-v1_5', hash: 'SHA-256' },
        false,
        ['verify']
      );
    } catch {
      throw new WebAuthnRegistrationError('Invalid RSA SPKI key derived from COSE key');
    }
    return { algorithm: -257, spkiBytes, spkiBase64Url: toBase64Url(spkiBytes) };
  }

  throw new WebAuthnRegistrationError('Unsupported WebAuthn key algorithm or key type (only ES256 and RS256 are supported)');
}

function decodeStrictBase64Url(str: string, label: string): Uint8Array {
  if (!str || !/^[A-Za-z0-9_-]+$/.test(str)) {
    throw new WebAuthnRegistrationError(`Malformed base64url encoding for ${label}`);
  }
  try {
    return fromBase64Url(str);
  } catch {
    throw new WebAuthnRegistrationError(`Invalid base64url payload for ${label}`);
  }
}

export async function verifyWebAuthnRegistrationCeremony(params: {
  attestationObjectBase64Url: string;
  clientDataJsonBase64Url: string;
  expectedChallenge: string;
  expectedOrigin: string;
  expectedRpId: string;
  requireUserVerification: boolean;
  clientProvidedCredentialId?: string;
  clientProvidedAuthenticatorDataBase64Url?: string;
  clientProvidedPublicKeySpkiBase64Url?: string;
  clientProvidedAlgorithm?: number;
}): Promise<{
  credentialId: string;
  publicKeySpki: string;
  algorithm: -7 | -257;
  signCount: number;
  userPresent: boolean;
  userVerified: boolean;
  fmt: string;
}> {
  const clientDataBytes = decodeStrictBase64Url(params.clientDataJsonBase64Url, 'clientDataJSON');
  let clientJson: { type?: unknown; challenge?: unknown; origin?: unknown; crossOrigin?: unknown };
  try {
    clientJson = JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(clientDataBytes)) as {
      type?: unknown;
      challenge?: unknown;
      origin?: unknown;
      crossOrigin?: unknown;
    };
  } catch {
    throw new WebAuthnRegistrationError('Malformed WebAuthn clientDataJSON');
  }

  if (
    clientJson.type !== 'webauthn.create' ||
    typeof clientJson.challenge !== 'string' ||
    typeof clientJson.origin !== 'string' ||
    clientJson.crossOrigin === true
  ) {
    throw new WebAuthnRegistrationError('Invalid WebAuthn clientDataJSON type, challenge, or origin');
  }

  const expectedChBytes = utf8ToBytes(params.expectedChallenge);
  const actualChBytes = utf8ToBytes(clientJson.challenge);
  if (!constantTimeEqual(expectedChBytes, actualChBytes)) {
    throw new WebAuthnRegistrationError('WebAuthn registration challenge mismatch');
  }

  try {
    if (new URL(clientJson.origin).origin !== new URL(params.expectedOrigin).origin) {
      throw new WebAuthnRegistrationError('WebAuthn origin mismatch');
    }
  } catch (err) {
    if (err instanceof WebAuthnRegistrationError) throw err;
    throw new WebAuthnRegistrationError('Invalid WebAuthn origin');
  }

  const attBytes = decodeStrictBase64Url(params.attestationObjectBase64Url, 'attestationObject');
  const attObj = decodeCbor(attBytes);
  if (!(attObj instanceof Map)) {
    throw new WebAuthnRegistrationError('WebAuthn attestationObject must be a CBOR map');
  }
  for (const key of attObj.keys()) {
    if (key !== 'fmt' && key !== 'authData' && key !== 'attStmt') {
      throw new WebAuthnRegistrationError('Unexpected field in WebAuthn attestationObject');
    }
  }

  const fmt = attObj.get('fmt');
  const authData = attObj.get('authData');
  const attStmt = attObj.get('attStmt');
  if (typeof fmt !== 'string' || !(authData instanceof Uint8Array) || !(attStmt instanceof Map)) {
    throw new WebAuthnRegistrationError('Incomplete or malformed WebAuthn attestationObject');
  }

  if (params.clientProvidedAuthenticatorDataBase64Url !== undefined) {
    const clientAuthData = decodeStrictBase64Url(params.clientProvidedAuthenticatorDataBase64Url, 'authenticatorData');
    if (!constantTimeEqual(clientAuthData, authData)) {
      throw new WebAuthnRegistrationError('authenticatorData mismatch with attestationObject');
    }
  }

  // W3C WebAuthn Section 6.1 / 6.5.1:
  // rpIdHash(32) + flags(1) + signCount(4) + aaguid(16) + credIdLen(2) + credId(>=1) + coseKey(>=1)
  if (authData.length < 56) {
    throw new WebAuthnRegistrationError('Malformed WebAuthn attested authenticatorData');
  }

  const headerInfo = parseAuthenticatorData(authData);
  const expectedRpHashHex = sha256Hex(params.expectedRpId);
  if (!constantTimeEqual(utf8ToBytes(headerInfo.rpIdHashHex), utf8ToBytes(expectedRpHashHex))) {
    throw new WebAuthnRegistrationError('WebAuthn RP ID hash mismatch');
  }
  if (!headerInfo.userPresent) {
    throw new WebAuthnRegistrationError('WebAuthn user presence flag (UP) is required');
  }
  if (!headerInfo.attestedCredentialData) {
    throw new WebAuthnRegistrationError('WebAuthn attested credential data flag (AT) is required');
  }
  if (params.requireUserVerification && !headerInfo.userVerified) {
    throw new WebAuthnRegistrationError('WebAuthn user verification flag (UV) is required by policy');
  }

  const credIdLen = (authData[53] << 8) | authData[54];
  if (credIdLen < 1 || credIdLen > 1023 || 55 + credIdLen >= authData.length) {
    throw new WebAuthnRegistrationError('Invalid credentialId length in WebAuthn authenticatorData');
  }

  const credIdBytes = authData.slice(55, 55 + credIdLen);
  const credentialId = toBase64Url(credIdBytes);
  if (params.clientProvidedCredentialId !== undefined) {
    const clientCredBytes = decodeStrictBase64Url(params.clientProvidedCredentialId, 'credentialId');
    if (!constantTimeEqual(clientCredBytes, credIdBytes)) {
      throw new WebAuthnRegistrationError('Submitted credentialId does not match attested credential data');
    }
  }

  const coseOffset = 55 + credIdLen;
  const coseDecoded = decodeCborPrefix(authData, coseOffset, 0);
  const afterCoseOffset = coseOffset + coseDecoded.bytesRead;

  if (headerInfo.extensionData) {
    if (afterCoseOffset >= authData.length) {
      throw new WebAuthnRegistrationError('Missing authenticatorData extension payload');
    }
    const extDecoded = decodeCborPrefix(authData, afterCoseOffset, 0);
    if (!(extDecoded.value instanceof Map) || afterCoseOffset + extDecoded.bytesRead !== authData.length) {
      throw new WebAuthnRegistrationError('Malformed trailing bytes in authenticatorData extensions');
    }
  } else if (afterCoseOffset !== authData.length) {
    throw new WebAuthnRegistrationError('Unexpected trailing bytes after COSE public key in authenticatorData');
  }

  const extractedKey = await coseKeyToSpki(coseDecoded.value);

  if (params.clientProvidedAlgorithm !== undefined && params.clientProvidedAlgorithm !== extractedKey.algorithm) {
    throw new WebAuthnRegistrationError('Submitted algorithm does not match attested COSE key algorithm');
  }

  if (params.clientProvidedPublicKeySpkiBase64Url !== undefined) {
    const clientSpkiBytes = decodeStrictBase64Url(params.clientProvidedPublicKeySpkiBase64Url, 'publicKeySpki');
    if (!constantTimeEqual(clientSpkiBytes, extractedKey.spkiBytes)) {
      throw new WebAuthnRegistrationError('Submitted publicKeySpki does not match attested COSE public key');
    }
  }

  // Validate attestation statement according to fmt
  if (fmt === 'none') {
    if (attStmt.size !== 0) {
      throw new WebAuthnRegistrationError('Invalid non-empty attStmt for none attestation format');
    }
  } else if (fmt === 'packed') {
    const stmtAlg = attStmt.get('alg');
    const stmtSig = attStmt.get('sig');
    if (attStmt.has('x5c') || attStmt.has('ecdaaKeyId')) {
      throw new WebAuthnRegistrationError('Unsupported packed CA/ECDAA attestation certificate chain');
    }
    if (stmtAlg !== extractedKey.algorithm || !(stmtSig instanceof Uint8Array) || stmtSig.length === 0) {
      throw new WebAuthnRegistrationError('Malformed packed self-attestation statement');
    }
    for (const k of attStmt.keys()) {
      if (k !== 'alg' && k !== 'sig') {
        throw new WebAuthnRegistrationError('Unexpected field in packed attestation statement');
      }
    }
    const validSelfAtt = await verifyWebAuthnSignature({
      publicKeySpkiBase64Url: extractedKey.spkiBase64Url,
      algorithm: extractedKey.algorithm,
      authenticatorData: authData,
      clientDataJsonBytes: clientDataBytes,
      signatureBytes: stmtSig,
    });
    if (!validSelfAtt) {
      throw new WebAuthnRegistrationError('Invalid packed self-attestation cryptographic signature');
    }
  } else {
    throw new WebAuthnRegistrationError(`Unsupported WebAuthn attestation format: ${fmt}`);
  }

  return {
    credentialId,
    publicKeySpki: extractedKey.spkiBase64Url,
    algorithm: extractedKey.algorithm,
    signCount: headerInfo.signCount,
    userPresent: headerInfo.userPresent,
    userVerified: headerInfo.userVerified,
    fmt,
  };
}




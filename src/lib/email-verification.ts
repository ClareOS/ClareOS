export type EmailVerificationStatus = 'idle' | 'verifying' | 'success' | 'error';

export type EmailVerificationErrorCode =
  | 'TOKEN_MALFORMED'
  | 'TOKEN_INVALID'
  | 'TOKEN_EXPIRED'
  | 'TOKEN_ALREADY_USED'
  | 'RATE_LIMITED'
  | 'API_ERROR';

export interface EmailVerificationResult {
  action: 'none' | 'success' | 'error';
  status: EmailVerificationStatus;
  code?: EmailVerificationErrorCode;
  message?: string;
  cleanedUrl?: string;
}

export type ExtractedVerifyToken =
  | { status: 'absent' }
  | { status: 'malformed'; cleanedUrl: string }
  | { status: 'valid'; token: string; cleanedUrl: string };

const SAFE_VERIFY_TOKEN_RE = /^[A-Za-z0-9_-]{16,256}$/;

// In-memory single-flight / deduplication tracking keyed by SHA-256 or raw token in memory only.
// Never persisted to storage or logged.
const inFlightVerifications = new Map<string, Promise<EmailVerificationResult>>();
const completedVerifications = new Map<string, EmailVerificationResult>();

export function resetEmailVerificationDedupeForTests(): void {
  inFlightVerifications.clear();
  completedVerifications.clear();
}

/**
 * Extracts ONLY the exact `verifyToken` query parameter and builds a cleaned
 * relative URL (`pathname + remainingSearch + hash`) suitable for `history.replaceState`.
 * Unrelated parameters (`token`, `resetToken`, `code`, `state`, etc.) are ignored.
 */
export function extractVerifyTokenFromLocation(
  search: string,
  pathname = '/',
  hash = ''
): ExtractedVerifyToken {
  if (!search) {
    return { status: 'absent' };
  }

  const params = new URLSearchParams(search);
  if (!params.has('verifyToken')) {
    return { status: 'absent' };
  }

  const raw = params.get('verifyToken') ?? '';
  params.delete('verifyToken');

  const safePath = pathname && pathname.startsWith('/') ? pathname : '/';
  const remaining = params.toString();
  const safeHash = hash && hash.startsWith('#') ? hash : hash ? `#${hash}` : '';
  const cleanedUrl = `${safePath}${remaining ? `?${remaining}` : ''}${safeHash}`;

  const trimmed = raw.trim();
  if (!SAFE_VERIFY_TOKEN_RE.test(trimmed)) {
    return { status: 'malformed', cleanedUrl };
  }

  return {
    status: 'valid',
    token: trimmed,
    cleanedUrl,
  };
}

function classifyVerificationFailure(err: unknown): {
  code: EmailVerificationErrorCode;
  message: string;
} {
  const errObj = err as { status?: number; message?: string; data?: { code?: string; error?: string } } | null;
  const serverCode = errObj?.data?.code;
  const rawMessage = errObj?.data?.error || errObj?.message || 'Email verification failed.';

  if (serverCode === 'TOKEN_EXPIRED' || /expired/i.test(rawMessage)) {
    return {
      code: 'TOKEN_EXPIRED',
      message: 'This verification link has expired. Sign in and request a new verification email.',
    };
  }
  if (serverCode === 'TOKEN_ALREADY_USED' || /already been used/i.test(rawMessage)) {
    return {
      code: 'TOKEN_ALREADY_USED',
      message: 'This verification link has already been used.',
    };
  }
  if (serverCode === 'TOKEN_MALFORMED') {
    return {
      code: 'TOKEN_MALFORMED',
      message: 'The verification link is malformed or incomplete.',
    };
  }
  if (serverCode === 'TOKEN_INVALID' || errObj?.status === 400) {
    return {
      code: 'TOKEN_INVALID',
      message: 'This verification link is invalid or no longer active.',
    };
  }
  if (errObj?.status === 429) {
    return {
      code: 'RATE_LIMITED',
      message: 'Too many verification attempts. Please wait a few minutes and try again.',
    };
  }
  return {
    code: 'API_ERROR',
    message: rawMessage || 'Unable to verify email address right now. Please try again.',
  };
}

export interface OneClickVerifyOptions {
  search: string;
  pathname?: string;
  hash?: string;
  replaceHistory?: (cleanedUrl: string) => void;
  postVerify: (token: string) => Promise<void>;
}

/**
 * Processes a one-click `?verifyToken=...` URL safely:
 * 1. Ignores unrelated query params.
 * 2. Strips `verifyToken` from browser history immediately before any network call.
 * 3. Rejects malformed tokens locally without leaking the token.
 * 4. Deduplicates concurrent or repeated mounts (e.g., React StrictMode) per token.
 * 5. Never marks the user verified unless `postVerify` resolves from the server.
 */
export async function submitOneClickEmailVerification(
  options: OneClickVerifyOptions
): Promise<EmailVerificationResult> {
  const extracted = extractVerifyTokenFromLocation(
    options.search,
    options.pathname,
    options.hash
  );

  if (extracted.status === 'absent') {
    return { action: 'none', status: 'idle' };
  }

  // Always clean the URL immediately so sensitive tokens do not linger in address bar/history/referrers.
  if (options.replaceHistory) {
    try {
      options.replaceHistory(extracted.cleanedUrl);
    } catch {
      // Non-fatal in constrained test environments
    }
  }

  if (extracted.status === 'malformed') {
    return {
      action: 'error',
      status: 'error',
      code: 'TOKEN_MALFORMED',
      message: 'The email verification link is malformed or incomplete.',
      cleanedUrl: extracted.cleanedUrl,
    };
  }

  const token = extracted.token;

  const previous = completedVerifications.get(token);
  if (previous) {
    return { ...previous, cleanedUrl: extracted.cleanedUrl };
  }

  const inFlight = inFlightVerifications.get(token);
  if (inFlight) {
    return inFlight;
  }

  const promise = (async (): Promise<EmailVerificationResult> => {
    try {
      await options.postVerify(token);
      const successResult: EmailVerificationResult = {
        action: 'success',
        status: 'success',
        message: 'Email address verified. Your account is now confirmed.',
        cleanedUrl: extracted.cleanedUrl,
      };
      completedVerifications.set(token, successResult);
      return successResult;
    } catch (err) {
      const classified = classifyVerificationFailure(err);
      const errorResult: EmailVerificationResult = {
        action: 'error',
        status: 'error',
        code: classified.code,
        message: classified.message,
        cleanedUrl: extracted.cleanedUrl,
      };
      // Prevent replaying definitively dead tokens on accidental remounts; allow transient API/rate-limit retries on fresh page load
      if (
        classified.code === 'TOKEN_INVALID' ||
        classified.code === 'TOKEN_EXPIRED' ||
        classified.code === 'TOKEN_ALREADY_USED' ||
        classified.code === 'TOKEN_MALFORMED'
      ) {
        completedVerifications.set(token, errorResult);
      }
      return errorResult;
    } finally {
      inFlightVerifications.delete(token);
    }
  })();

  inFlightVerifications.set(token, promise);
  return promise;
}

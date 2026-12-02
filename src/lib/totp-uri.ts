export interface ValidatedTotpProvisioningUri {
  valid: true;
  uri: string;
  issuer: string;
  account: string;
  algorithm: string;
  digits: string;
  period: string;
}

export interface InvalidTotpProvisioningUri {
  valid: false;
  reason: string;
}

const BASE32_SECRET_RE = /^[A-Z2-7]+=*$/i;

/**
 * Validates an `otpauth://totp/` provisioning URI before rendering a QR code.
 * Never returns or embeds the secret in error messages.
 */
export function validateTotpProvisioningUri(
  uri: unknown
): ValidatedTotpProvisioningUri | InvalidTotpProvisioningUri {
  if (typeof uri !== 'string') {
    return { valid: false, reason: 'Missing authenticator provisioning URI.' };
  }
  const trimmed = uri.trim();
  if (!trimmed.startsWith('otpauth://totp/')) {
    return {
      valid: false,
      reason: 'Authenticator provisioning URI must start with otpauth://totp/.',
    };
  }

  let parsed: URL;
  try {
    parsed = new URL(trimmed);
  } catch {
    return { valid: false, reason: 'Authenticator provisioning URI is malformed.' };
  }

  if (parsed.protocol !== 'otpauth:' || parsed.hostname.toLowerCase() !== 'totp') {
    return {
      valid: false,
      reason: 'Authenticator provisioning URI must target a valid TOTP endpoint.',
    };
  }

  const rawLabel = parsed.pathname.startsWith('/') ? parsed.pathname.slice(1) : parsed.pathname;
  if (!rawLabel) {
    return { valid: false, reason: 'Authenticator provisioning URI is missing the account label.' };
  }

  const colonIdx = rawLabel.indexOf(':');
  if (colonIdx <= 0 || colonIdx === rawLabel.length - 1) {
    return {
      valid: false,
      reason: 'Authenticator provisioning URI must separate issuer and account with a literal colon.',
    };
  }

  const labelIssuer = decodeURIComponent(rawLabel.slice(0, colonIdx)).trim();
  const labelAccount = decodeURIComponent(rawLabel.slice(colonIdx + 1)).trim();
  if (!labelIssuer || !labelAccount) {
    return {
      valid: false,
      reason: 'Authenticator provisioning URI is missing issuer or account details.',
    };
  }

  const secret = parsed.searchParams.get('secret')?.trim() ?? '';
  if (secret.length < 16 || !BASE32_SECRET_RE.test(secret)) {
    return {
      valid: false,
      reason: 'Authenticator provisioning URI is missing a valid Base32 secret.',
    };
  }

  const queryIssuer = parsed.searchParams.get('issuer')?.trim() || labelIssuer;
  const algorithm = (parsed.searchParams.get('algorithm') || 'SHA1').toUpperCase();
  const digits = parsed.searchParams.get('digits') || '6';
  const period = parsed.searchParams.get('period') || '30';

  if (algorithm !== 'SHA1' || digits !== '6' || period !== '30') {
    return {
      valid: false,
      reason: 'Authenticator provisioning URI has unsupported TOTP parameters.',
    };
  }

  return {
    valid: true,
    uri: trimmed,
    issuer: queryIssuer,
    account: labelAccount,
    algorithm,
    digits,
    period,
  };
}

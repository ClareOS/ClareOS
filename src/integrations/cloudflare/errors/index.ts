import Cloudflare from 'cloudflare';
import { CloudflareApiException } from '../../../worker/cloudflare-api';
import { redactSecrets } from '../../../worker/crypto';

export { CloudflareApiException, redactSecrets };

export function normalizeCloudflareError(err: unknown, fallbackMessage = 'Cloudflare API request failed'): CloudflareApiException {
  if (err instanceof CloudflareApiException) {
    return err;
  }

  if (err instanceof Cloudflare.APIError) {
    const status = typeof err.status === 'number' ? err.status : 502;
    const cfErrors = Array.isArray((err as { errors?: Array<{ code?: number; message?: string }> }).errors)
      ? (err as { errors: Array<{ code?: number; message?: string }> }).errors
      : [];
    const firstCode = cfErrors[0]?.code;
    const rawMessage = cfErrors[0]?.message || err.message || fallbackMessage;
    const headers = (err as { headers?: Headers }).headers;
    const rayId = headers?.get?.('cf-ray') ?? undefined;
    const retryAfterHeader = headers?.get?.('retry-after');
    const retryAfterSeconds = retryAfterHeader ? Number(retryAfterHeader) : undefined;
    return new CloudflareApiException(redactSecrets(rawMessage), status, {
      cfCode: firstCode,
      rayId,
      retryAfterSeconds: Number.isFinite(retryAfterSeconds) ? retryAfterSeconds : undefined,
    });
  }

  if (err instanceof Error) {
    const maybeStatus = (err as unknown as { status?: unknown }).status;
    const status = typeof maybeStatus === 'number' ? maybeStatus : 502;
    return new CloudflareApiException(redactSecrets(err.message || fallbackMessage), status);
  }

  return new CloudflareApiException(redactSecrets(fallbackMessage), 502);
}

export function isAuthOrPermissionError(err: unknown): boolean {
  if (err instanceof CloudflareApiException) {
    return err.status === 401 || err.status === 403;
  }
  if (err instanceof Cloudflare.APIError) {
    return err.status === 401 || err.status === 403;
  }
  return false;
}

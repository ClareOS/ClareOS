import type { WorkerEnv } from '../../../worker/types';

export type CloudflareCapabilityState = 'granted' | 'denied' | 'unknown';

export type CloudflareServiceCapabilityKey =
  | 'workers'
  | 'd1'
  | 'r2'
  | 'kv'
  | 'queues'
  | 'durableObjects'
  | 'dns'
  | 'analytics'
  | 'security'
  | 'access'
  | 'turnstile'
  | 'ai';

export interface CloudflareCapabilityEntry {
  service: CloudflareServiceCapabilityKey;
  label: string;
  state: CloudflareCapabilityState;
  httpStatus?: number;
  message?: string;
}

export interface CloudflarePermissionProbeReport {
  checkedAt: string;
  accountId: string;
  grantedScopes: string[];
  capabilities: Record<CloudflareServiceCapabilityKey, CloudflareCapabilityEntry>;
}

export interface CloudflareSdkContext {
  env: WorkerEnv;
  token: string;
  accountId?: string;
  organizationId?: string;
  actorUserId?: string;
}

export interface CloudflareAccessClaims {
  sub: string;
  email?: string;
  name?: string;
  aud: string[];
  iss: string;
  exp: number;
  iat?: number;
  nbf?: number;
  identityNonce?: string;
  custom?: Record<string, unknown>;
}

export interface TurnstileVerifyParams {
  token?: string | null;
  remoteIp?: string | null;
  expectedAction?: string;
  expectedHostname?: string;
}

export interface TurnstileVerifyResult {
  verified: boolean;
  bypassed: boolean;
  reason?: string;
  hostname?: string;
  action?: string;
  challengeTs?: string;
}

import { useEffect, useId, useState } from 'react';
import { KeyRound, Lock, ShieldCheck } from 'lucide-react';
import { apiFetch, formatDateTime } from '../../lib/api';
import type { CloudflareAccount, SecurityPostureReport, TurnstileOrgConfigPublic } from '../../types/api';
import { StatusIndicator } from '../StatusIndicator';
import { Button } from '../ui/Button';
import { Card } from '../ui/Card';
import { FeedbackBanner } from '../ui/FeedbackBanner';
import { FormField, Input } from '../ui/FormControls';
import { useToast } from '../ui/ToastProvider';

interface AccessConfigState {
  teamDomain: string;
  audienceTag: string;
  enabled: boolean;
  enforceAdminRoutes: boolean;
  autoProvisionUsers: boolean;
  updatedAt?: string | null;
}

interface SecurityConfigurationSectionProps {
  selectedAccount: CloudflareAccount | undefined;
  accessConfig: AccessConfigState;
  turnstileConfig: TurnstileOrgConfigPublic | null;
  posture: SecurityPostureReport | null;
  canManage: boolean;
  onRefresh: () => Promise<void>;
}

export function SecurityConfigurationSection({
  selectedAccount,
  accessConfig,
  turnstileConfig,
  posture,
  canManage,
  onRefresh,
}: SecurityConfigurationSectionProps) {
  const toast = useToast();
  const baseId = useId();

  // Zero Trust Access SSO Org Settings
  const [teamDomain, setTeamDomain] = useState(accessConfig.teamDomain);
  const [audienceTag, setAudienceTag] = useState(accessConfig.audienceTag);
  const [accessEnabled, setAccessEnabled] = useState(accessConfig.enabled);
  const [enforceAdmin, setEnforceAdmin] = useState(accessConfig.enforceAdminRoutes);
  const [autoProvision, setAutoProvision] = useState(accessConfig.autoProvisionUsers);
  const [savingAccess, setSavingAccess] = useState(false);

  // Turnstile Org Settings
  const [siteKey, setSiteKey] = useState(turnstileConfig?.siteKey || '');
  const [secretKey, setSecretKey] = useState('');
  const [tsEnabled, setTsEnabled] = useState(Boolean(turnstileConfig?.enabled));
  const [allowedHostnames, setAllowedHostnames] = useState(
    (turnstileConfig?.allowedHostnames || []).join(', ')
  );
  const [enforceLogin, setEnforceLogin] = useState(Boolean(turnstileConfig?.enforceOnLogin));
  const [enforceRegister, setEnforceRegister] = useState(Boolean(turnstileConfig?.enforceOnRegister));
  const [savingTurnstile, setSavingTurnstile] = useState(false);

  useEffect(() => {
    setTeamDomain(accessConfig.teamDomain || '');
    setAudienceTag(accessConfig.audienceTag || '');
    setAccessEnabled(Boolean(accessConfig.enabled));
    setEnforceAdmin(Boolean(accessConfig.enforceAdminRoutes));
    setAutoProvision(Boolean(accessConfig.autoProvisionUsers));
  }, [accessConfig]);

  useEffect(() => {
    if (!turnstileConfig) return;
    setSiteKey(turnstileConfig.siteKey || '');
    setTsEnabled(Boolean(turnstileConfig.enabled));
    setAllowedHostnames((turnstileConfig.allowedHostnames || []).join(', '));
    setEnforceLogin(Boolean(turnstileConfig.enforceOnLogin));
    setEnforceRegister(Boolean(turnstileConfig.enforceOnRegister));
  }, [turnstileConfig]);

  const handleSaveAccess = async (e: React.FormEvent) => {
    e.preventDefault();
    setSavingAccess(true);
    try {
      await apiFetch('/api/security/access-config', {
        method: 'PUT',
        body: JSON.stringify({
          teamDomain: teamDomain.trim(),
          audienceTag: audienceTag.trim(),
          enabled: accessEnabled,
          enforceAdminRoutes: enforceAdmin,
          autoProvisionUsers: autoProvision,
        }),
      });
      toast.success('Saved organization Cloudflare Access configuration.');
      await onRefresh();
    } catch (err) {
      toast.error(err instanceof Error ? err.message : 'Failed to save Access configuration');
    } finally {
      setSavingAccess(false);
    }
  };

  const handleSaveTurnstile = async (e: React.FormEvent) => {
    e.preventDefault();
    setSavingTurnstile(true);
    try {
      const hostnames = allowedHostnames
        .split(',')
        .map((h) => h.trim())
        .filter(Boolean);
      await apiFetch('/api/security/turnstile-config', {
        method: 'PUT',
        body: JSON.stringify({
          siteKey: siteKey.trim(),
          ...(secretKey.trim() ? { secretKey: secretKey.trim() } : {}),
          enabled: tsEnabled,
          allowedHostnames: hostnames,
          enforceOnLogin: enforceLogin,
          enforceOnRegister: enforceRegister,
        }),
      });
      setSecretKey('');
      toast.success('Saved organization Turnstile configuration with encrypted secret.');
      await onRefresh();
    } catch (err) {
      toast.error(err instanceof Error ? err.message : 'Failed to save Turnstile configuration');
    } finally {
      setSavingTurnstile(false);
    }
  };

  return (
    <div className="space-y-6 text-xs">
      {/* Turnstile Encrypted Org Configuration */}
      <Card padding="md" className="space-y-4">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div className="flex items-center gap-2">
            <KeyRound className="w-4 h-4 text-zinc-500" aria-hidden="true" />
            <div>
              <h2 className="text-sm font-semibold text-zinc-950 dark:text-zinc-50">
                Organization Turnstile Configuration
              </h2>
              <p className="text-zinc-500 dark:text-zinc-400">
                Store your Turnstile sitekey and secret key for server-side verification. Secret keys are encrypted at rest with AES-256-GCM and never returned to the browser.
              </p>
            </div>
          </div>
          <StatusIndicator
            status={
              turnstileConfig?.enabled && turnstileConfig.secretConfigured
                ? 'enabled'
                : turnstileConfig?.secretConfigured
                  ? 'disabled'
                  : 'not_configured'
            }
          />
        </div>

        <form onSubmit={handleSaveTurnstile} className="space-y-3">
          <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
            <FormField id={`${baseId}-ts-sitekey`} label="Turnstile Sitekey" required>
              <Input
                id={`${baseId}-ts-sitekey`}
                type="text"
                required
                mono
                readOnly={!canManage}
                value={siteKey}
                onChange={(e) => setSiteKey(e.target.value)}
                placeholder="0x4AAAAAAA..."
              />
            </FormField>
            <FormField
              id={`${baseId}-ts-secret`}
              label={
                turnstileConfig?.secretConfigured
                  ? 'Secret Key (Configured & Encrypted — leave blank to keep)'
                  : 'Secret Key (Encrypted at rest)'
              }
              required={!turnstileConfig?.secretConfigured && tsEnabled}
            >
              <Input
                id={`${baseId}-ts-secret`}
                type="password"
                mono
                readOnly={!canManage}
                autoComplete="new-password"
                value={secretKey}
                onChange={(e) => setSecretKey(e.target.value)}
                placeholder={turnstileConfig?.secretConfigured ? '•••••••••••••••• (stored encrypted)' : '0x4AAAAAAA...'}
              />
            </FormField>
          </div>

          <FormField id={`${baseId}-ts-hosts`} label="Allowed Verification Hostnames (comma-separated)">
            <Input
              id={`${baseId}-ts-hosts`}
              type="text"
              mono
              readOnly={!canManage}
              value={allowedHostnames}
              onChange={(e) => setAllowedHostnames(e.target.value)}
              placeholder="clareos.example.com, login.example.com"
            />
          </FormField>

          <div className="flex flex-wrap gap-4">
            <label className="inline-flex items-center gap-2 cursor-pointer">
              <input
                type="checkbox"
                checked={tsEnabled}
                disabled={!canManage}
                onChange={(e) => setTsEnabled(e.target.checked)}
                className="accent-orange-600"
              />
              <span>Enable Turnstile Verification</span>
            </label>
            <label className="inline-flex items-center gap-2 cursor-pointer">
              <input
                type="checkbox"
                checked={enforceLogin}
                disabled={!canManage}
                onChange={(e) => setEnforceLogin(e.target.checked)}
                className="accent-orange-600"
              />
              <span>Require on Passwordless Login</span>
            </label>
            <label className="inline-flex items-center gap-2 cursor-pointer">
              <input
                type="checkbox"
                checked={enforceRegister}
                disabled={!canManage}
                onChange={(e) => setEnforceRegister(e.target.checked)}
                className="accent-orange-600"
              />
              <span>Require on Registration</span>
            </label>
          </div>

          {turnstileConfig?.lastVerifiedAt && (
            <FeedbackBanner
              variant={turnstileConfig.lastVerifyStatus === 'verified' ? 'success' : 'warning'}
              message={`Last server-side verification (${formatDateTime(turnstileConfig.lastVerifiedAt)}): ${turnstileConfig.lastVerifyMessage || turnstileConfig.lastVerifyStatus}`}
            />
          )}

          {canManage && (
            <div className="flex justify-end">
              <Button type="submit" variant="primary" size="sm" loading={savingTurnstile}>
                Save Turnstile Configuration
              </Button>
            </div>
          )}
        </form>
      </Card>

      {/* Organization Zero Trust Access SSO Policy */}
      <Card padding="md" className="space-y-4">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div className="flex items-center gap-2">
            <Lock className="w-4 h-4 text-zinc-500" aria-hidden="true" />
            <div>
              <h2 className="text-sm font-semibold text-zinc-950 dark:text-zinc-50">
                Organization Zero Trust Access SSO Configuration
              </h2>
              <p className="text-zinc-500 dark:text-zinc-400">
                Cryptographically verify <span className="font-mono">Cf-Access-Jwt-Assertion</span> headers against your Cloudflare Access team JWKS endpoint and Audience tag.
              </p>
            </div>
          </div>
          <StatusIndicator status={accessConfig.enabled ? 'enabled' : 'not_configured'} />
        </div>

        <form onSubmit={handleSaveAccess} className="space-y-3">
          <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
            <FormField id={`${baseId}-access-domain`} label="Cloudflare Access Team Domain" required>
              <Input
                id={`${baseId}-access-domain`}
                type="text"
                required
                mono
                readOnly={!canManage}
                value={teamDomain}
                onChange={(e) => setTeamDomain(e.target.value)}
                placeholder="myteam.cloudflareaccess.com"
              />
            </FormField>
            <FormField id={`${baseId}-access-aud`} label="Application Audience (AUD) Tag" required>
              <Input
                id={`${baseId}-access-aud`}
                type="text"
                required
                mono
                readOnly={!canManage}
                value={audienceTag}
                onChange={(e) => setAudienceTag(e.target.value)}
                placeholder="64-char Cloudflare Access AUD hash"
              />
            </FormField>
          </div>
          <div className="flex flex-wrap gap-4">
            <label className="inline-flex items-center gap-2 cursor-pointer">
              <input
                type="checkbox"
                checked={accessEnabled}
                disabled={!canManage}
                onChange={(e) => setAccessEnabled(e.target.checked)}
                className="accent-orange-600"
              />
              <span>Enable Access SSO Login Bridge</span>
            </label>
            <label className="inline-flex items-center gap-2 cursor-pointer">
              <input
                type="checkbox"
                checked={enforceAdmin}
                disabled={!canManage}
                onChange={(e) => setEnforceAdmin(e.target.checked)}
                className="accent-orange-600"
              />
              <span>Enforce Access JWT on Admin Routes</span>
            </label>
            <label className="inline-flex items-center gap-2 cursor-pointer">
              <input
                type="checkbox"
                checked={autoProvision}
                disabled={!canManage}
                onChange={(e) => setAutoProvision(e.target.checked)}
                className="accent-orange-600"
              />
              <span>Auto-provision Verified Access Users</span>
            </label>
          </div>
          {canManage && (
            <div className="flex justify-end">
              <Button type="submit" variant="primary" size="sm" loading={savingAccess}>
                Save Access Configuration
              </Button>
            </div>
          )}
        </form>
      </Card>

      {/* Account Credential & Security API Capability Diagnostics */}
      <Card padding="md" className="space-y-3">
        <div className="flex items-center gap-2">
          <ShieldCheck className="w-4 h-4 text-zinc-500" aria-hidden="true" />
          <div>
            <h3 className="text-sm font-semibold text-zinc-950 dark:text-zinc-50">
              Account Security Capability Status
            </h3>
            <p className="text-zinc-500 dark:text-zinc-400">
              Verified API reachability for {selectedAccount?.alias || selectedAccount?.accountName || 'selected account'}.
            </p>
          </div>
        </div>
        {posture ? (
          <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-5 gap-2">
            {Object.entries({
              'WAF Rulesets': posture.capabilities.wafAvailable,
              'IP & Country Rules': posture.capabilities.firewallRulesAvailable,
              'Security Events (GraphQL)': posture.capabilities.securityEventsAvailable,
              'Zero Trust Access': posture.capabilities.accessAvailable,
              'Turnstile Widgets': posture.capabilities.turnstileAvailable,
            }).map(([label, ok]) => (
              <div
                key={label}
                className="rounded-lg border border-zinc-200 dark:border-zinc-800 px-3 py-2 flex items-center justify-between gap-2"
              >
                <span className="font-medium text-zinc-800 dark:text-zinc-200">{label}</span>
                <StatusIndicator status={ok ? 'available' : 'unavailable'} compact />
              </div>
            ))}
          </div>
        ) : (
          <div className="text-zinc-500 dark:text-zinc-400">
            Select a connected Cloudflare account and click Refresh to verify API capabilities.
          </div>
        )}
      </Card>
    </div>
  );
}

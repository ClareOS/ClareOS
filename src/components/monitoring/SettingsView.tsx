import React, { useEffect, useId, useState } from 'react';
import { Copy, Globe, Shield, Sparkles } from 'lucide-react';
import { apiFetch } from '../../lib/api';
import type { ThemePreference } from '../../lib/theme';
import type { AuthUser } from '../../types/api';
import { DocHelpButton } from '../DocsView';
import { CloudflareOAuthPanel } from '../integrations/CloudflareOAuthPanel';
import { Button } from '../ui/Button';
import { SectionCard } from '../ui/Card';
import { FeedbackBanner } from '../ui/FeedbackBanner';
import { FormField, Input, Switch } from '../ui/FormControls';
import { PageHeader } from '../ui/PageHeader';
import { ThemeSwitcher } from '../ui/ThemeSwitcher';
import { useToast } from '../ui/ToastProvider';

interface SettingsViewProps {
  currentUser: AuthUser;
  theme: 'light' | 'dark';
  themePreference?: ThemePreference;
  onChangeTheme?: (next: ThemePreference) => void;
  onToggleTheme: () => void;
  onOrganizationUpdated?: () => Promise<void>;
  onOpenDoc?: (docPath: string, anchor?: string | null) => void;
  onOpenPermissions?: () => void;
}

interface AiQuotaStatus {
  configured: boolean;
  orgAiEnabled: boolean;
  model: string;
  dailyUsage: {
    requests: number;
    requestLimit: number;
    inputChars: number;
    charLimit: number;
  };
}

interface SsoProviderCallbackInfo {
  provider: 'google' | 'github' | 'microsoft';
  configured: boolean;
  appUrlConfigured?: boolean;
  redirectUri: string | null;
  redirectUriOverridden?: boolean;
}

interface AccountsOAuthConfigInfo {
  configured: boolean;
  redirectUri: string | null;
  redirectUriOverridden?: boolean;
}

export function SettingsView({
  currentUser,
  theme,
  themePreference,
  onChangeTheme,
  onToggleTheme,
  onOrganizationUpdated,
  onOpenDoc,
  onOpenPermissions,
}: SettingsViewProps) {
  const toast = useToast();
  const baseId = useId();
  const [aiQuota, setAiQuota] = useState<AiQuotaStatus | null>(null);
  const [ssoCallbacks, setSsoCallbacks] = useState<SsoProviderCallbackInfo[]>([]);
  const [accountsOAuthConfig, setAccountsOAuthConfig] = useState<AccountsOAuthConfigInfo | null>(null);
  const [syncInterval, setSyncInterval] = useState(currentUser.syncIntervalMinutes || 15);
  const [orgName, setOrgName] = useState(currentUser.organizationName);
  const [aiEnabled, setAiEnabled] = useState(currentUser.aiEnabled ?? true);
  const [saving, setSaving] = useState(false);
  const [feedback, setFeedback] = useState<{ type: 'success' | 'error'; message: string } | null>(null);

  const canManageOrgSettings =
    currentUser.permissions?.includes('org.settings') ||
    currentUser.role === 'org_admin' ||
    currentUser.role === 'super_admin';

  const canManageAccounts =
    currentUser.permissions?.includes('accounts.write') ||
    currentUser.role !== 'viewer';

  useEffect(() => {
    setOrgName(currentUser.organizationName);
    setSyncInterval(currentUser.syncIntervalMinutes || 15);
    setAiEnabled(currentUser.aiEnabled ?? true);
  }, [currentUser.organizationName, currentUser.syncIntervalMinutes, currentUser.aiEnabled]);

  useEffect(() => {
    apiFetch<AiQuotaStatus>('/api/ai/quota')
      .then(setAiQuota)
      .catch(() => null);
    apiFetch<{ providers: SsoProviderCallbackInfo[] }>('/api/auth/oauth/providers')
      .then((res) => setSsoCallbacks(res.providers || []))
      .catch(() => setSsoCallbacks([]));
    apiFetch<AccountsOAuthConfigInfo>('/api/accounts/oauth/config')
      .then(setAccountsOAuthConfig)
      .catch(() => setAccountsOAuthConfig(null));
  }, [currentUser.organizationId]);

  const handleSaveOrg = async (e: React.FormEvent) => {
    e.preventDefault();
    setSaving(true);
    setFeedback(null);
    try {
      await apiFetch('/api/organization', {
        method: 'PATCH',
        body: JSON.stringify({
          name: orgName,
          syncIntervalMinutes: Number(syncInterval),
          aiEnabled,
        }),
      });
      if (onOrganizationUpdated) {
        await onOrganizationUpdated().catch(() => {});
      }
      const updatedQuota = await apiFetch<AiQuotaStatus>('/api/ai/quota').catch(() => null);
      if (updatedQuota) setAiQuota(updatedQuota);
      setFeedback({ type: 'success', message: 'Organization settings saved.' });
      toast.success('Organization settings saved.');
    } catch (err) {
      setFeedback({ type: 'error', message: err instanceof Error ? err.message : 'Failed to save organization settings' });
    } finally {
      setSaving(false);
    }
  };

  const activeThemePref: ThemePreference = themePreference ?? theme;
  const handleThemeChange = (next: ThemePreference) => {
    if (onChangeTheme) {
      onChangeTheme(next);
    } else if (next !== theme) {
      onToggleTheme();
    }
  };

  return (
    <div className="space-y-6 max-w-3xl">
      <PageHeader
        eyebrow="Governance & Security"
        title="Settings"
        description="Appearance, organization synchronization preferences, AI governance, OAuth configuration, and encryption posture."
        actions={
          <DocHelpButton
            label="Settings Reference"
            onClick={onOpenDoc ? () => onOpenDoc('configuration/settings-overview.md') : undefined}
          />
        }
      />

      {feedback && (
        <FeedbackBanner
          variant={feedback.type}
          message={feedback.message}
          onDismiss={() => setFeedback(null)}
        />
      )}

      {/* Theme */}
      <SectionCard
        title="Interface Theme"
        description="Switch between Obsidian Orange Dark Mode, Warm Light Mode, or OS System preference. Your choice persists automatically."
        variant="neutral"
      >
        <div className="flex flex-wrap items-center justify-between gap-4">
          <div className="text-xs text-zinc-600 dark:text-zinc-300">
            Active palette:{' '}
            <span className="font-medium text-zinc-950 dark:text-zinc-50 capitalize">{activeThemePref}</span>
          </div>
          <ThemeSwitcher preference={activeThemePref} onChange={handleThemeChange} variant="segmented" />
        </div>
      </SectionCard>

      {/* Organization Settings */}
      <SectionCard
        title="Organization Preferences & AI Governance"
        description="Control workspace display naming, background Cloudflare synchronization cadence, and AI assistant access."
      >
        <form onSubmit={handleSaveOrg} className="space-y-4 text-xs">
          <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
            <FormField id={`${baseId}-org-name`} label="Organization Name" required>
              <Input
                id={`${baseId}-org-name`}
                type="text"
                required
                disabled={!canManageOrgSettings}
                value={orgName}
                onChange={(e) => setOrgName(e.target.value)}
              />
            </FormField>
            <FormField
              id={`${baseId}-sync-int`}
              label="Scheduled Sync Interval (Minutes)"
              hint="Minimum 5 minutes, maximum 1440 minutes."
            >
              <Input
                id={`${baseId}-sync-int`}
                type="number"
                mono
                min={5}
                max={1440}
                disabled={!canManageOrgSettings}
                value={syncInterval}
                onChange={(e) => setSyncInterval(Number(e.target.value))}
              />
            </FormField>
          </div>

          <div className="pt-3 border-t border-zinc-200 dark:border-zinc-800 space-y-3">
            <div className="flex flex-wrap items-center justify-between gap-3">
              <div className="flex items-center gap-2 font-medium text-zinc-950 dark:text-zinc-50">
                <Sparkles className="w-4 h-4 text-orange-600 dark:text-orange-400 shrink-0" aria-hidden="true" />
                <span>AI Code, Diagnostic &amp; SQL Assistance</span>
              </div>
              {aiQuota && (
                <div className="font-mono text-[11px] tabular-nums text-zinc-500 dark:text-zinc-400">
                  Daily quota: {aiQuota.dailyUsage.requests}/{aiQuota.dailyUsage.requestLimit} reqs ·{' '}
                  {Math.round(aiQuota.dailyUsage.inputChars / 1000)}k/{Math.round(aiQuota.dailyUsage.charLimit / 1000)}k chars
                </div>
              )}
            </div>
            <Switch
              id={`${baseId}-ai-enabled`}
              checked={aiEnabled}
              onChange={setAiEnabled}
              disabled={!canManageOrgSettings}
              label="Enable AI assistance for this organization"
              description="When disabled, all server-side AI code, diagnostic, and SQL generation endpoints are blocked for workspace members. Secrets and credentials are automatically redacted before any prompt is transmitted."
            />
          </div>

          {canManageOrgSettings && (
            <Button type="submit" variant="primary" size="md" loading={saving}>
              {saving ? 'Saving...' : 'Save Preferences'}
            </Button>
          )}
        </form>
      </SectionCard>

      {/* Universal & Self-Hosted OAuth / SSO Callback URLs */}
      <SectionCard
        title="OAuth & SSO Callback URLs"
        description="Universal callback endpoints resolve automatically from your deployment origin or can be overridden per provider for self-hosted instances and reverse proxies."
        icon={Globe}
        variant="neutral"
      >
        <div className="space-y-3 text-xs">
          {[
            ...(['google', 'github'] as const).map((provider) => {
              const info = ssoCallbacks.find((p) => p.provider === provider);
              const label = provider === 'google' ? 'Google SSO Callback' : 'GitHub SSO Callback';
              const envVar = provider === 'google' ? 'AUTH_GOOGLE_REDIRECT_URI' : 'AUTH_GITHUB_REDIRECT_URI';
              return {
                key: provider,
                label,
                envVar,
                uri: info?.redirectUri ?? null,
                overridden: Boolean(info?.redirectUriOverridden),
                configured: Boolean(info?.configured),
              };
            }),
            {
              key: 'cloudflare-accounts',
              label: 'Cloudflare Account OAuth Callback',
              envVar: 'CLOUDFLARE_OAUTH_REDIRECT_URI',
              uri: accountsOAuthConfig?.redirectUri ?? null,
              overridden: Boolean(accountsOAuthConfig?.redirectUriOverridden),
              configured: Boolean(accountsOAuthConfig?.configured),
            },
          ].map((row) => (
            <div
              key={row.key}
              className="p-2.5 rounded-lg border border-zinc-200 dark:border-zinc-800 bg-zinc-50/70 dark:bg-zinc-950/60 space-y-1.5"
            >
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div className="flex items-center gap-2 font-medium text-zinc-950 dark:text-zinc-50">
                  <span>{row.label}</span>
                  <span className="px-1.5 py-0.5 rounded bg-white dark:bg-zinc-900 border border-zinc-200 dark:border-zinc-700 font-mono text-[10px] text-zinc-600 dark:text-zinc-300">
                    {row.overridden ? 'Custom Override' : row.uri ? 'Dynamic Origin' : 'Origin Required'}
                  </span>
                </div>
                <span className="font-mono text-[10px] text-zinc-500 dark:text-zinc-400">
                  {row.configured ? 'Provider Active' : 'Not Configured'}
                </span>
              </div>

              {row.uri ? (
                <div className="flex items-center gap-2">
                  <code className="flex-1 px-2.5 py-1.5 rounded-md bg-white dark:bg-zinc-950 border border-zinc-200 dark:border-zinc-800 font-mono text-[11px] text-zinc-800 dark:text-zinc-200 break-all">
                    {row.uri}
                  </code>
                  <Button
                    type="button"
                    variant="outline"
                    size="sm"
                    onClick={() => {
                      navigator.clipboard?.writeText(row.uri!);
                      toast.info(`Copied ${row.label}.`);
                    }}
                    aria-label={`Copy ${row.label}`}
                  >
                    <Copy className="w-3.5 h-3.5" />
                  </Button>
                </div>
              ) : (
                <div className="text-[11px] text-amber-700 dark:text-amber-300">
                  Set <code className="font-mono">APP_URL</code>, <code className="font-mono">ALLOWED_HOSTS</code>, or{' '}
                  <code className="font-mono">{row.envVar}</code> to resolve this callback URL.
                </div>
              )}
            </div>
          ))}

          <div className="text-[11px] text-zinc-500 dark:text-zinc-400 leading-relaxed pt-1">
            Self-hosted resolution order: explicit server override (<code className="font-mono">AUTH_GOOGLE_REDIRECT_URI</code>,{' '}
            <code className="font-mono">AUTH_GITHUB_REDIRECT_URI</code>,{' '}
            <code className="font-mono">CLOUDFLARE_OAUTH_REDIRECT_URI</code>), followed by canonical{' '}
            <code className="font-mono">APP_URL</code> or trusted <code className="font-mono">ALLOWED_HOSTS</code> /{' '}
            <code className="font-mono">ALLOWED_CORS_ORIGINS</code>.
          </div>
        </div>
      </SectionCard>

      {/* Cloudflare OAuth 2.0 + PKCE Integration */}
      <SectionCard title="Cloudflare Account Integration (OAuth 2.0 + PKCE)" icon={Shield} variant="neutral">
        <div className="space-y-4">
          <div className="text-xs text-zinc-600 dark:text-zinc-300">
            <span className="font-medium text-zinc-950 dark:text-zinc-50">Credential Vault: </span>
            <span>AES-256-GCM (Web Crypto) · Argon2id Password Hashing · CSRF &amp; HTTP-Only Cookies</span>
          </div>
          <CloudflareOAuthPanel
            canManage={canManageAccounts}
            onConnectionChanged={onOrganizationUpdated}
            onOpenPermissions={onOpenPermissions}
          />
        </div>
      </SectionCard>
    </div>
  );
}

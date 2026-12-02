import React, { useEffect, useId, useState } from 'react';
import { Shield, Sparkles } from 'lucide-react';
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

export function SettingsView({
  currentUser,
  theme,
  themePreference,
  onChangeTheme,
  onToggleTheme,
  onOrganizationUpdated,
  onOpenDoc,
}: SettingsViewProps) {
  const toast = useToast();
  const baseId = useId();
  const [aiQuota, setAiQuota] = useState<AiQuotaStatus | null>(null);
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
          />
        </div>
      </SectionCard>
    </div>
  );
}

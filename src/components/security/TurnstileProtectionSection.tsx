import { useState } from 'react';
import { CheckCircle2, Copy, Edit3, Eye, EyeOff, KeyRound, Plus, Trash2 } from 'lucide-react';
import { apiFetch } from '../../lib/api';
import type { TurnstileOrgConfigPublic, TurnstileWidgetSummary } from '../../types/api';
import { StatusIndicator } from '../StatusIndicator';
import { Button } from '../ui/Button';
import { Card } from '../ui/Card';
import { ConfirmDialog } from '../ui/ConfirmDialog';
import { FeedbackBanner } from '../ui/FeedbackBanner';
import { FormField, Input, Select } from '../ui/FormControls';
import { useToast } from '../ui/ToastProvider';

interface TurnstileProtectionSectionProps {
  accountId: string;
  widgets: TurnstileWidgetSummary[];
  widgetsAvailable: boolean;
  widgetsUnavailableReason: string | null;
  turnstileConfig: TurnstileOrgConfigPublic | null;
  canManage: boolean;
  loading: boolean;
  onRefresh: () => Promise<void>;
  onJumpToConfig: () => void;
}

function maskSitekey(key: string): string {
  if (!key || key.length <= 10) return key;
  return `${key.slice(0, 6)}••••${key.slice(-4)}`;
}

export function TurnstileProtectionSection({
  accountId,
  widgets,
  widgetsAvailable,
  widgetsUnavailableReason,
  turnstileConfig,
  canManage,
  loading,
  onRefresh,
  onJumpToConfig,
}: TurnstileProtectionSectionProps) {
  const toast = useToast();

  // Create / Edit Widget state
  const [editingWidget, setEditingWidget] = useState<TurnstileWidgetSummary | null>(null);
  const [widgetName, setWidgetName] = useState('');
  const [widgetDomains, setWidgetDomains] = useState('');
  const [widgetMode, setWidgetMode] = useState<'managed' | 'invisible' | 'non-interactive'>('managed');
  const [savingWidget, setSavingWidget] = useState(false);
  const [revealedSitekeys, setRevealedSitekeys] = useState<Record<string, boolean>>({});
  const [confirmDeleteWidget, setConfirmDeleteWidget] = useState<TurnstileWidgetSummary | null>(null);

  // Server-side verification test
  const [testToken, setTestToken] = useState('');
  const [testHostname, setTestHostname] = useState('');
  const [verifyingToken, setVerifyingToken] = useState(false);
  const [verifyFeedback, setVerifyFeedback] = useState<{ ok: boolean; message: string } | null>(null);

  const resetWidgetForm = () => {
    setEditingWidget(null);
    setWidgetName('');
    setWidgetDomains('');
    setWidgetMode('managed');
  };

  const handleSaveWidget = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!accountId || !widgetName.trim() || !widgetDomains.trim()) return;
    const domains = widgetDomains
      .split(',')
      .map((d) => d.trim())
      .filter(Boolean);
    if (domains.length === 0) return;

    setSavingWidget(true);
    try {
      if (editingWidget) {
        await apiFetch(`/api/security/${accountId}/turnstile/widgets/${editingWidget.sitekey}`, {
          method: 'PUT',
          body: JSON.stringify({
            name: widgetName.trim(),
            domains,
            mode: widgetMode,
          }),
        });
        toast.success('Updated Turnstile widget.');
      } else {
        await apiFetch(`/api/security/${accountId}/turnstile/widgets`, {
          method: 'POST',
          body: JSON.stringify({
            name: widgetName.trim(),
            domains,
            mode: widgetMode,
          }),
        });
        toast.success('Created Turnstile widget.');
      }
      resetWidgetForm();
      await onRefresh();
    } catch (err) {
      toast.error(err instanceof Error ? err.message : 'Failed to save Turnstile widget');
    } finally {
      setSavingWidget(false);
    }
  };

  const handleDeleteWidget = async () => {
    if (!accountId || !confirmDeleteWidget) return;
    setSavingWidget(true);
    try {
      await apiFetch(`/api/security/${accountId}/turnstile/widgets/${confirmDeleteWidget.sitekey}`, {
        method: 'DELETE',
        body: JSON.stringify({ confirm: true }),
      });
      toast.success(`Deleted Turnstile widget "${confirmDeleteWidget.name}".`);
      setConfirmDeleteWidget(null);
      await onRefresh();
    } catch (err) {
      toast.error(err instanceof Error ? err.message : 'Failed to delete Turnstile widget');
      setConfirmDeleteWidget(null);
    } finally {
      setSavingWidget(false);
    }
  };

  const handleVerifyTestToken = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!testToken.trim()) return;
    setVerifyingToken(true);
    setVerifyFeedback(null);
    try {
      const res = await apiFetch<{ result: { verified: boolean; hostname?: string; reason?: string } }>(
        '/api/security/turnstile/verify',
        {
          method: 'POST',
          body: JSON.stringify({
            token: testToken.trim(),
            ...(testHostname.trim() ? { expectedHostname: testHostname.trim() } : {}),
          }),
        }
      );
      setVerifyFeedback({
        ok: true,
        message: `Verified Turnstile challenge${res.result.hostname ? ` for ${res.result.hostname}` : ''}. Single-use replay lock recorded.`,
      });
      setTestToken('');
      await onRefresh();
    } catch (err) {
      setVerifyFeedback({
        ok: false,
        message: err instanceof Error ? err.message : 'Turnstile verification failed',
      });
    } finally {
      setVerifyingToken(false);
    }
  };

  const orgEnabled = Boolean(turnstileConfig?.enabled && turnstileConfig.secretConfigured);

  return (
    <div className="space-y-6 text-xs">
      {/* Status Banner */}
      <Card padding="md" className="flex flex-wrap items-center justify-between gap-3">
        <div className="space-y-0.5">
          <div className="flex items-center gap-2">
            <h2 className="text-sm font-semibold text-zinc-950 dark:text-zinc-50">
              Turnstile Bot Challenge Posture
            </h2>
            <StatusIndicator status={orgEnabled ? 'protected' : turnstileConfig?.envConfigured ? 'partially_configured' : 'not_configured'} compact />
          </div>
          <p className="text-zinc-500 dark:text-zinc-400">
            {orgEnabled
              ? `Organization Turnstile enforcement active (sitekey ${maskSitekey(turnstileConfig?.siteKey || '')}, encrypted secret stored).`
              : turnstileConfig?.envConfigured
                ? 'Platform environment Turnstile fallback is active; configure organization keys in Security Configuration for tenant-specific secrets.'
                : 'No server-side Turnstile verification secret is stored yet. Configure your encrypted secret key in Security Configuration.'}
          </p>
        </div>
        <Button variant="outline" size="xs" onClick={onJumpToConfig}>
          Open Turnstile Settings
        </Button>
      </Card>

      {/* Turnstile Widgets */}
      <Card padding="md" className="space-y-4">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div>
            <h2 className="text-sm font-semibold text-zinc-950 dark:text-zinc-50">
              Account Turnstile Widgets ({widgets.length})
            </h2>
            <p className="text-zinc-500 dark:text-zinc-400">
              Manage Turnstile sitekeys and allowed hostnames. Widget secret keys are redacted in API responses.
            </p>
          </div>
          {!widgetsAvailable && <StatusIndicator status="unavailable" />}
        </div>

        {!widgetsAvailable ? (
          <FeedbackBanner
            variant="warning"
            message={
              widgetsUnavailableReason ||
              'Turnstile widgets could not be listed with current Cloudflare API token permissions.'
            }
          />
        ) : (
          <>
            {canManage && (
              <form
                onSubmit={handleSaveWidget}
                className="grid grid-cols-1 md:grid-cols-12 gap-2 items-end rounded-xl border border-zinc-200 dark:border-zinc-800 bg-zinc-50/60 dark:bg-zinc-950/50 p-3"
              >
                <div className="md:col-span-3">
                  <FormField label={editingWidget ? 'Edit Widget Name' : 'Widget Name'} required>
                    <Input
                      type="text"
                      compact
                      required
                      aria-label="Turnstile widget name"
                      value={widgetName}
                      onChange={(e) => setWidgetName(e.target.value)}
                      placeholder="ClareOS Login Protection"
                    />
                  </FormField>
                </div>
                <div className="md:col-span-5">
                  <FormField label="Allowed Hostnames (comma-separated)" required>
                    <Input
                      type="text"
                      compact
                      mono
                      required
                      aria-label="Turnstile allowed domains"
                      value={widgetDomains}
                      onChange={(e) => setWidgetDomains(e.target.value)}
                      placeholder="app.example.com, login.example.com"
                    />
                  </FormField>
                </div>
                <div className="md:col-span-2">
                  <FormField label="Challenge Mode">
                    <Select
                      compact
                      aria-label="Turnstile widget mode"
                      value={widgetMode}
                      onChange={(e) => setWidgetMode(e.target.value as typeof widgetMode)}
                    >
                      <option value="managed">Managed</option>
                      <option value="invisible">Invisible</option>
                      <option value="non-interactive">Non-Interactive</option>
                    </Select>
                  </FormField>
                </div>
                <div className="md:col-span-2 flex gap-1.5">
                  <Button type="submit" variant="primary" size="sm" loading={savingWidget || loading} className="flex-1">
                    <Plus className="w-3.5 h-3.5" aria-hidden="true" />
                    <span>{editingWidget ? 'Save' : 'Create'}</span>
                  </Button>
                  {editingWidget && (
                    <Button type="button" variant="outline" size="sm" onClick={resetWidgetForm}>
                      Cancel
                    </Button>
                  )}
                </div>
              </form>
            )}

            <div className="overflow-x-auto border border-zinc-200 dark:border-zinc-800 rounded-xl">
              <table className="w-full text-left border-collapse">
                <thead>
                  <tr className="border-b border-zinc-200 dark:border-zinc-800 bg-zinc-50/80 dark:bg-zinc-950/60 text-zinc-500 dark:text-zinc-400">
                    <th className="py-2 px-3 font-medium">Widget</th>
                    <th className="py-2 px-3 font-medium">Sitekey</th>
                    <th className="py-2 px-3 font-medium">Mode</th>
                    <th className="py-2 px-3 font-medium">Allowed Domains</th>
                    <th className="py-2 px-3 font-medium text-right">Actions</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-zinc-100 dark:divide-zinc-800/80">
                  {widgets.length === 0 ? (
                    <tr>
                      <td colSpan={5} className="py-6 text-center text-zinc-500 dark:text-zinc-400">
                        No Turnstile widgets configured on this Cloudflare account.
                      </td>
                    </tr>
                  ) : (
                    widgets.map((w) => {
                      const revealed = Boolean(revealedSitekeys[w.sitekey]);
                      return (
                        <tr key={w.sitekey} className="hover:bg-zinc-50/90 dark:hover:bg-zinc-800/40 transition-colors">
                          <td className="py-2 px-3">
                            <div className="font-medium text-zinc-950 dark:text-zinc-50">{w.name}</div>
                            <div className="text-[11px] text-zinc-400">Secret redacted by server</div>
                          </td>
                          <td className="py-2 px-3 font-mono text-zinc-600 dark:text-zinc-300">
                            <div className="inline-flex items-center gap-1">
                              <span>{revealed ? w.sitekey : maskSitekey(w.sitekey)}</span>
                              <button
                                type="button"
                                onClick={() =>
                                  setRevealedSitekeys((prev) => ({ ...prev, [w.sitekey]: !prev[w.sitekey] }))
                                }
                                aria-label={revealed ? `Hide sitekey for ${w.name}` : `Reveal sitekey for ${w.name}`}
                                className="p-1 text-zinc-400 hover:text-zinc-700 dark:hover:text-zinc-200"
                              >
                                {revealed ? <EyeOff className="w-3 h-3" /> : <Eye className="w-3 h-3" />}
                              </button>
                              <button
                                type="button"
                                onClick={() => {
                                  navigator.clipboard?.writeText(w.sitekey);
                                  toast.info('Copied Turnstile sitekey.');
                                }}
                                aria-label={`Copy sitekey for ${w.name}`}
                                className="p-1 text-zinc-400 hover:text-zinc-700 dark:hover:text-zinc-200"
                              >
                                <Copy className="w-3 h-3" />
                              </button>
                            </div>
                          </td>
                          <td className="py-2 px-3 font-mono">{w.mode}</td>
                          <td className="py-2 px-3 font-mono text-zinc-500 dark:text-zinc-400">
                            {(w.domains || []).join(', ') || '—'}
                          </td>
                          <td className="py-2 px-3 text-right whitespace-nowrap">
                            {canManage && (
                              <div className="inline-flex items-center gap-1">
                                <Button
                                  variant="ghost"
                                  size="xs"
                                  title="Edit Turnstile widget"
                                  onClick={() => {
                                    setEditingWidget(w);
                                    setWidgetName(w.name);
                                    setWidgetDomains((w.domains || []).join(', '));
                                    setWidgetMode((w.mode as typeof widgetMode) || 'managed');
                                  }}
                                >
                                  <Edit3 className="w-3.5 h-3.5" />
                                </Button>
                                <Button
                                  variant="ghost"
                                  size="xs"
                                  title="Delete Turnstile widget"
                                  onClick={() => setConfirmDeleteWidget(w)}
                                  className="text-red-600 dark:text-red-400"
                                >
                                  <Trash2 className="w-3.5 h-3.5" />
                                </Button>
                              </div>
                            )}
                          </td>
                        </tr>
                      );
                    })
                  )}
                </tbody>
              </table>
            </div>
          </>
        )}
      </Card>

      {/* Server-side Verification Test */}
      {canManage && (
        <Card padding="md" className="space-y-3">
          <div className="flex items-center gap-2">
            <KeyRound className="w-4 h-4 text-zinc-500" aria-hidden="true" />
            <div>
              <h3 className="text-sm font-semibold text-zinc-950 dark:text-zinc-50">
                Test Server-Side Token Verification
              </h3>
              <p className="text-zinc-500 dark:text-zinc-400">
                Verify a client Turnstile response token against Cloudflare siteverify using your encrypted organization secret (enforces single-use replay & expiry checks).
              </p>
            </div>
          </div>

          <form onSubmit={handleVerifyTestToken} className="grid grid-cols-1 md:grid-cols-12 gap-2 items-end">
            <div className="md:col-span-6">
              <FormField label="Turnstile Response Token" required>
                <Input
                  compact
                  mono
                  required
                  type="text"
                  value={testToken}
                  onChange={(e) => setTestToken(e.target.value)}
                  placeholder="Paste cf-turnstile-response token"
                />
              </FormField>
            </div>
            <div className="md:col-span-4">
              <FormField label="Expected Hostname (optional)">
                <Input
                  compact
                  mono
                  type="text"
                  value={testHostname}
                  onChange={(e) => setTestHostname(e.target.value)}
                  placeholder="app.example.com"
                />
              </FormField>
            </div>
            <div className="md:col-span-2">
              <Button type="submit" variant="secondary" size="sm" loading={verifyingToken} className="w-full">
                <CheckCircle2 className="w-3.5 h-3.5" aria-hidden="true" />
                <span>Verify Token</span>
              </Button>
            </div>
          </form>

          {verifyFeedback && (
            <FeedbackBanner
              variant={verifyFeedback.ok ? 'success' : 'error'}
              message={verifyFeedback.message}
              onDismiss={() => setVerifyFeedback(null)}
            />
          )}
        </Card>
      )}

      <ConfirmDialog
        open={confirmDeleteWidget !== null}
        onClose={() => !savingWidget && setConfirmDeleteWidget(null)}
        onConfirm={handleDeleteWidget}
        busy={savingWidget}
        variant="danger"
        title="Delete Turnstile Widget"
        message="Sites using this Turnstile sitekey will stop passing bot verification checks."
        detail={confirmDeleteWidget?.name}
        confirmLabel="Delete Widget"
      />
    </div>
  );
}

import { useState } from 'react';
import { CheckCircle2, Edit3, Lock, Plus, ShieldCheck, Trash2, Users } from 'lucide-react';
import { apiFetch, formatDateTime } from '../../lib/api';
import type {
  SanitizedIdentityProviderItem,
  SecurityAccessAppItem,
  SecurityAccessPolicyItem,
} from '../../types/api';
import { StatusIndicator } from '../StatusIndicator';
import { Button } from '../ui/Button';
import { Card } from '../ui/Card';
import { ConfirmDialog } from '../ui/ConfirmDialog';
import { FeedbackBanner } from '../ui/FeedbackBanner';
import { FormField, Input, Select } from '../ui/FormControls';
import { ModalDialog } from '../ui/ModalDialog';
import { useToast } from '../ui/ToastProvider';

interface ZeroTrustAccessSectionProps {
  accountId: string;
  applications: SecurityAccessAppItem[];
  identityProviders: SanitizedIdentityProviderItem[];
  appsAvailability: { available: boolean; reason: string | null };
  idpsAvailability: { available: boolean; reason: string | null };
  canManage: boolean;
  loading: boolean;
  onRefresh: () => Promise<void>;
}

type SelectorType = 'email_domain' | 'email' | 'ip' | 'country' | 'everyone';

function parsePolicySelector(include?: Array<Record<string, unknown>>): { type: SelectorType; value: string } {
  const first = Array.isArray(include) && include.length > 0 ? include[0] : null;
  if (!first) return { type: 'email_domain', value: '' };
  if (first.email_domain && typeof (first.email_domain as { domain?: unknown }).domain === 'string') {
    return { type: 'email_domain', value: (first.email_domain as { domain: string }).domain };
  }
  if (first.email && typeof (first.email as { email?: unknown }).email === 'string') {
    return { type: 'email', value: (first.email as { email: string }).email };
  }
  if (first.ip && typeof (first.ip as { ip?: unknown }).ip === 'string') {
    return { type: 'ip', value: (first.ip as { ip: string }).ip };
  }
  const geoObj = (first.geo || first.country) as { country_code?: unknown } | undefined;
  if (geoObj && typeof geoObj.country_code === 'string') {
    return { type: 'country', value: geoObj.country_code };
  }
  if (first.everyone) {
    return { type: 'everyone', value: '' };
  }
  return { type: 'email_domain', value: '' };
}

function buildPolicyInclude(type: SelectorType, value: string): Array<Record<string, unknown>> {
  const clean = value.trim();
  if (type === 'email_domain') return [{ email_domain: { domain: clean } }];
  if (type === 'email') return [{ email: { email: clean } }];
  if (type === 'ip') return [{ ip: { ip: clean } }];
  if (type === 'country') return [{ geo: { country_code: clean.toUpperCase() } }];
  return [{ everyone: {} }];
}

function summarizeInclude(include?: Array<Record<string, unknown>>): string {
  const parsed = parsePolicySelector(include);
  if (parsed.type === 'everyone') return 'Everyone';
  if (!parsed.value) return 'Custom selector';
  return `${parsed.type}: ${parsed.value}`;
}

export function ZeroTrustAccessSection({
  accountId,
  applications,
  identityProviders,
  appsAvailability,
  idpsAvailability,
  canManage,
  loading,
  onRefresh,
}: ZeroTrustAccessSectionProps) {
  const toast = useToast();

  // Create / Edit App state
  const [editingApp, setEditingApp] = useState<SecurityAccessAppItem | null>(null);
  const [appName, setAppName] = useState('');
  const [appDomain, setAppDomain] = useState('');
  const [appType, setAppType] = useState<'self_hosted' | 'saas' | 'app_launcher'>('self_hosted');
  const [appDuration, setAppDuration] = useState('24h');
  const [savingApp, setSavingApp] = useState(false);
  const [verifyingAppId, setVerifyingAppId] = useState<string | null>(null);
  const [confirmDeleteApp, setConfirmDeleteApp] = useState<SecurityAccessAppItem | null>(null);

  // Policies Modal state
  const [policyApp, setPolicyApp] = useState<SecurityAccessAppItem | null>(null);
  const [appPolicies, setAppPolicies] = useState<SecurityAccessPolicyItem[]>([]);
  const [loadingPolicies, setLoadingPolicies] = useState(false);
  const [editingPolicy, setEditingPolicy] = useState<SecurityAccessPolicyItem | null>(null);
  const [policyName, setPolicyName] = useState('');
  const [policyDecision, setPolicyDecision] = useState<'allow' | 'deny' | 'bypass' | 'non_identity'>('allow');
  const [policySelectorType, setPolicySelectorType] = useState<SelectorType>('email_domain');
  const [policySelectorValue, setPolicySelectorValue] = useState('');
  const [policyPrecedence, setPolicyPrecedence] = useState('1');
  const [savingPolicy, setSavingPolicy] = useState(false);
  const [confirmDeletePolicy, setConfirmDeletePolicy] = useState<SecurityAccessPolicyItem | null>(null);

  const resetAppForm = () => {
    setEditingApp(null);
    setAppName('');
    setAppDomain('');
    setAppType('self_hosted');
    setAppDuration('24h');
  };

  const resetPolicyForm = () => {
    setEditingPolicy(null);
    setPolicyName('');
    setPolicyDecision('allow');
    setPolicySelectorType('email_domain');
    setPolicySelectorValue('');
    setPolicyPrecedence(String(appPolicies.length + 1));
  };

  const handleSaveApp = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!accountId || !appName.trim() || !appDomain.trim()) return;
    setSavingApp(true);
    try {
      if (editingApp) {
        await apiFetch(`/api/security/${accountId}/access/apps/${editingApp.id}`, {
          method: 'PUT',
          body: JSON.stringify({
            name: appName.trim(),
            domain: appDomain.trim(),
            type: appType,
            sessionDuration: appDuration.trim() || '24h',
          }),
        });
        toast.success('Updated Zero Trust Access application.');
      } else {
        await apiFetch(`/api/security/${accountId}/access/apps`, {
          method: 'POST',
          body: JSON.stringify({
            name: appName.trim(),
            domain: appDomain.trim(),
            type: appType,
            sessionDuration: appDuration.trim() || '24h',
          }),
        });
        toast.success('Created Zero Trust Access application.');
      }
      resetAppForm();
      await onRefresh();
    } catch (err) {
      toast.error(err instanceof Error ? err.message : 'Failed to save Access application');
    } finally {
      setSavingApp(false);
    }
  };

  const handleVerifyApp = async (app: SecurityAccessAppItem) => {
    if (!accountId) return;
    setVerifyingAppId(app.id);
    try {
      const res = await apiFetch<{
        verification: { status: string; policyCount: number; issues: string[]; warnings: string[] };
      }>(`/api/security/${accountId}/access/apps/${app.id}/verify`, { method: 'POST' });
      const v = res.verification;
      if (v.status === 'protected') {
        toast.success(`Verified "${app.name}": ${v.policyCount} active policy rule(s) enforced.`);
      } else {
        toast.info(v.issues[0] || v.warnings[0] || `Access verification status: ${v.status}`);
      }
      await onRefresh();
    } catch (err) {
      toast.error(err instanceof Error ? err.message : 'Failed to verify Access protection');
    } finally {
      setVerifyingAppId(null);
    }
  };

  const handleDeleteApp = async () => {
    if (!accountId || !confirmDeleteApp) return;
    setSavingApp(true);
    try {
      await apiFetch(`/api/security/${accountId}/access/apps/${confirmDeleteApp.id}`, {
        method: 'DELETE',
        body: JSON.stringify({ confirm: true }),
      });
      toast.success(`Deleted Access app "${confirmDeleteApp.name}".`);
      setConfirmDeleteApp(null);
      await onRefresh();
    } catch (err) {
      toast.error(err instanceof Error ? err.message : 'Failed to delete Access app');
      setConfirmDeleteApp(null);
    } finally {
      setSavingApp(false);
    }
  };

  const openAppPolicies = async (app: SecurityAccessAppItem) => {
    if (!accountId) return;
    setPolicyApp(app);
    setLoadingPolicies(true);
    setEditingPolicy(null);
    try {
      const res = await apiFetch<{ policies: SecurityAccessPolicyItem[] }>(
        `/api/security/${accountId}/access/apps/${app.id}/policies`
      );
      const list = res.policies || [];
      setAppPolicies(list);
      setPolicyPrecedence(String(list.length + 1));
    } catch (err) {
      toast.error(err instanceof Error ? err.message : 'Failed to load Access policies');
      setAppPolicies([]);
    } finally {
      setLoadingPolicies(false);
    }
  };

  const handleSavePolicy = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!accountId || !policyApp || !policyName.trim()) return;
    if (policySelectorType !== 'everyone' && !policySelectorValue.trim()) {
      toast.error('Please enter a match value for the selected identity or network rule.');
      return;
    }

    setSavingPolicy(true);
    const include = buildPolicyInclude(policySelectorType, policySelectorValue);
    const precedence = Math.max(1, Math.min(1000, Number(policyPrecedence) || 1));

    try {
      if (editingPolicy) {
        await apiFetch(
          `/api/security/${accountId}/access/apps/${policyApp.id}/policies/${editingPolicy.id}`,
          {
            method: 'PUT',
            body: JSON.stringify({
              name: policyName.trim(),
              decision: policyDecision,
              include,
              precedence,
            }),
          }
        );
        toast.success('Updated Access policy.');
      } else {
        await apiFetch(`/api/security/${accountId}/access/apps/${policyApp.id}/policies`, {
          method: 'POST',
          body: JSON.stringify({
            name: policyName.trim(),
            decision: policyDecision,
            include,
            precedence,
          }),
        });
        toast.success('Created Access policy.');
      }
      resetPolicyForm();
      await openAppPolicies(policyApp);
    } catch (err) {
      toast.error(err instanceof Error ? err.message : 'Failed to save Access policy');
    } finally {
      setSavingPolicy(false);
    }
  };

  const handleDeletePolicy = async () => {
    if (!accountId || !policyApp || !confirmDeletePolicy) return;
    setSavingPolicy(true);
    try {
      await apiFetch(
        `/api/security/${accountId}/access/apps/${policyApp.id}/policies/${confirmDeletePolicy.id}`,
        { method: 'DELETE', body: JSON.stringify({ confirm: true }) }
      );
      toast.success(`Deleted policy "${confirmDeletePolicy.name}".`);
      setConfirmDeletePolicy(null);
      await openAppPolicies(policyApp);
    } catch (err) {
      toast.error(err instanceof Error ? err.message : 'Failed to delete Access policy');
      setConfirmDeletePolicy(null);
    } finally {
      setSavingPolicy(false);
    }
  };

  return (
    <div className="space-y-6 text-xs">
      {/* Access Applications */}
      <Card padding="md" className="space-y-4">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div>
            <h2 className="text-sm font-semibold text-zinc-950 dark:text-zinc-50">
              Cloudflare Access Applications ({applications.length})
            </h2>
            <p className="text-zinc-500 dark:text-zinc-400">
              Protect internal hostnames and admin consoles with identity-based Zero Trust policies. Applications require at least one verified policy before traffic is gated.
            </p>
          </div>
          {!appsAvailability.available && <StatusIndicator status="unavailable" />}
        </div>

        {!appsAvailability.available ? (
          <FeedbackBanner
            variant="warning"
            message={
              appsAvailability.reason ||
              'Cloudflare Access applications are unavailable with current API token scopes.'
            }
          />
        ) : (
          <>
            {canManage && (
              <form
                onSubmit={handleSaveApp}
                className="grid grid-cols-1 md:grid-cols-12 gap-2 items-end rounded-xl border border-zinc-200 dark:border-zinc-800 bg-zinc-50/60 dark:bg-zinc-950/50 p-3"
              >
                <div className="md:col-span-3">
                  <FormField label={editingApp ? 'Edit Application Name' : 'Application Name'} required>
                    <Input
                      type="text"
                      compact
                      required
                      aria-label="Access application name"
                      value={appName}
                      onChange={(e) => setAppName(e.target.value)}
                      placeholder="ClareOS Control Plane"
                    />
                  </FormField>
                </div>
                <div className="md:col-span-4">
                  <FormField label="Protected Hostname / Domain" required>
                    <Input
                      type="text"
                      compact
                      mono
                      required
                      aria-label="Access application domain"
                      value={appDomain}
                      onChange={(e) => setAppDomain(e.target.value)}
                      placeholder="control.example.com"
                    />
                  </FormField>
                </div>
                <div className="md:col-span-2">
                  <FormField label="Type">
                    <Select compact value={appType} onChange={(e) => setAppType(e.target.value as typeof appType)}>
                      <option value="self_hosted">Self-Hosted</option>
                      <option value="saas">SaaS</option>
                      <option value="app_launcher">App Launcher</option>
                    </Select>
                  </FormField>
                </div>
                <div className="md:col-span-1">
                  <FormField label="Session">
                    <Input
                      type="text"
                      compact
                      mono
                      aria-label="Session duration"
                      value={appDuration}
                      onChange={(e) => setAppDuration(e.target.value)}
                      placeholder="24h"
                    />
                  </FormField>
                </div>
                <div className="md:col-span-2 flex gap-1.5">
                  <Button type="submit" variant="primary" size="sm" loading={savingApp || loading} className="flex-1">
                    {editingApp ? 'Save' : 'Create App'}
                  </Button>
                  {editingApp && (
                    <Button type="button" variant="outline" size="sm" onClick={resetAppForm}>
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
                    <th className="py-2 px-3 font-medium">Application</th>
                    <th className="py-2 px-3 font-medium">Protected Domain</th>
                    <th className="py-2 px-3 font-medium">Protection Status</th>
                    <th className="py-2 px-3 font-medium">Session</th>
                    <th className="py-2 px-3 font-medium text-right">Actions</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-zinc-100 dark:divide-zinc-800/80">
                  {applications.length === 0 ? (
                    <tr>
                      <td colSpan={5} className="py-6 text-center text-zinc-500 dark:text-zinc-400">
                        No Cloudflare Access applications configured on this account yet.
                      </td>
                    </tr>
                  ) : (
                    applications.map((app) => (
                      <tr key={app.id} className="hover:bg-zinc-50/90 dark:hover:bg-zinc-800/40 transition-colors">
                        <td className="py-2 px-3">
                          <div className="font-medium text-zinc-950 dark:text-zinc-50">{app.name}</div>
                          {app.verificationIssues && app.verificationIssues.length > 0 && (
                            <div className="text-[11px] text-amber-700 dark:text-amber-300 mt-0.5">
                              {app.verificationIssues[0]}
                            </div>
                          )}
                        </td>
                        <td className="py-2 px-3 font-mono text-zinc-600 dark:text-zinc-300">{app.domain}</td>
                        <td className="py-2 px-3">
                          <div className="flex flex-col items-start gap-0.5">
                            <StatusIndicator status={app.verificationStatus || 'not_configured'} compact />
                            {app.lastVerifiedAt && (
                              <span className="text-[10px] text-zinc-400 font-mono">
                                {app.verifiedPolicyCount ?? 0} policies · {formatDateTime(app.lastVerifiedAt)}
                              </span>
                            )}
                          </div>
                        </td>
                        <td className="py-2 px-3 font-mono text-zinc-500 dark:text-zinc-400">
                          {app.session_duration || '24h'}
                        </td>
                        <td className="py-2 px-3 text-right whitespace-nowrap">
                          <div className="inline-flex items-center gap-1.5">
                            {canManage && (
                              <Button
                                variant="outline"
                                size="xs"
                                loading={verifyingAppId === app.id}
                                onClick={() => void handleVerifyApp(app)}
                                title="Verify Access policies & domain binding"
                              >
                                <ShieldCheck className="w-3 h-3" aria-hidden="true" />
                                <span>Verify</span>
                              </Button>
                            )}
                            <Button variant="outline" size="xs" onClick={() => void openAppPolicies(app)}>
                              <Lock className="w-3 h-3" aria-hidden="true" />
                              <span>Policies</span>
                            </Button>
                            {canManage && (
                              <>
                                <Button
                                  variant="ghost"
                                  size="xs"
                                  title="Edit Access application"
                                  onClick={() => {
                                    setEditingApp(app);
                                    setAppName(app.name);
                                    setAppDomain(app.domain);
                                    setAppType((app.type as typeof appType) || 'self_hosted');
                                    setAppDuration(app.session_duration || '24h');
                                  }}
                                >
                                  <Edit3 className="w-3.5 h-3.5" />
                                </Button>
                                <Button
                                  variant="ghost"
                                  size="xs"
                                  title="Delete Access application"
                                  onClick={() => setConfirmDeleteApp(app)}
                                  className="text-red-600 dark:text-red-400"
                                >
                                  <Trash2 className="w-3.5 h-3.5" />
                                </Button>
                              </>
                            )}
                          </div>
                        </td>
                      </tr>
                    ))
                  )}
                </tbody>
              </table>
            </div>
          </>
        )}
      </Card>

      {/* Sanitized Identity Providers Visibility */}
      <Card padding="md" className="space-y-3">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div className="flex items-center gap-2">
            <Users className="w-4 h-4 text-zinc-500" aria-hidden="true" />
            <div>
              <h3 className="text-sm font-semibold text-zinc-950 dark:text-zinc-50">
                Identity Providers ({identityProviders.length})
              </h3>
              <p className="text-zinc-500 dark:text-zinc-400">
                Connected Cloudflare Zero Trust login providers. Client secrets and SCIM tokens are redacted on the server.
              </p>
            </div>
          </div>
          {!idpsAvailability.available && <StatusIndicator status="unavailable" />}
        </div>

        {!idpsAvailability.available ? (
          <FeedbackBanner
            variant="warning"
            message={
              idpsAvailability.reason ||
              'Identity provider configuration is unavailable with current Cloudflare API token permissions.'
            }
          />
        ) : identityProviders.length === 0 ? (
          <div className="rounded-xl border border-zinc-200 dark:border-zinc-800 p-4 text-zinc-500 dark:text-zinc-400">
            No identity providers discovered on this Cloudflare account (One-Time PIN email login may still be available in Cloudflare Dashboard).
          </div>
        ) : (
          <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
            {identityProviders.map((idp) => (
              <div
                key={idp.id}
                className="rounded-xl border border-zinc-200 dark:border-zinc-800 p-3 flex items-start justify-between gap-2"
              >
                <div className="space-y-1">
                  <div className="font-semibold text-zinc-950 dark:text-zinc-50">{idp.name}</div>
                  <div className="font-mono text-[11px] text-zinc-500">Type: {idp.type}</div>
                  <div className="text-[11px] text-zinc-500 dark:text-zinc-400">
                    {idp.hasClientSecret ? 'Client secret configured (redacted)' : 'No client secret stored'}
                    {idp.scimEnabled ? ' · SCIM sync enabled' : ''}
                  </div>
                </div>
                <StatusIndicator status="connected" compact />
              </div>
            ))}
          </div>
        )}
      </Card>

      {/* Access Policies Modal */}
      <ModalDialog
        open={policyApp !== null}
        onClose={() => setPolicyApp(null)}
        title={policyApp ? `Access Policies — ${policyApp.name}` : 'Access Policies'}
        subtitle={policyApp?.domain}
        maxWidthClass="max-w-2xl"
      >
        {policyApp && (
          <div className="space-y-4 text-xs">
            {loadingPolicies ? (
              <div className="py-4 text-zinc-500">Loading attached policies...</div>
            ) : (
              <div className="divide-y divide-zinc-100 dark:divide-zinc-800/80 border border-zinc-200 dark:border-zinc-800 rounded-xl">
                {appPolicies.length === 0 ? (
                  <div className="p-4 text-zinc-500 dark:text-zinc-400">
                    No policies attached yet. Add at least one policy before verifying protection.
                  </div>
                ) : (
                  appPolicies.map((p) => (
                    <div key={p.id} className="px-3 py-2.5 flex flex-wrap items-center justify-between gap-2">
                      <div className="space-y-0.5">
                        <div className="font-medium text-zinc-950 dark:text-zinc-50">
                          {p.precedence !== undefined ? `#${p.precedence} · ` : ''}
                          {p.name}
                        </div>
                        <div className="font-mono text-[11px] text-zinc-500">{summarizeInclude(p.include)}</div>
                      </div>
                      <div className="flex items-center gap-2">
                        <StatusIndicator status={p.decision} compact />
                        {canManage && (
                          <>
                            <Button
                              variant="ghost"
                              size="xs"
                              onClick={() => {
                                setEditingPolicy(p);
                                setPolicyName(p.name);
                                setPolicyDecision(p.decision as typeof policyDecision);
                                const parsed = parsePolicySelector(p.include);
                                setPolicySelectorType(parsed.type);
                                setPolicySelectorValue(parsed.value);
                                setPolicyPrecedence(String(p.precedence ?? 1));
                              }}
                            >
                              <Edit3 className="w-3.5 h-3.5" />
                            </Button>
                            <Button
                              variant="ghost"
                              size="xs"
                              onClick={() => setConfirmDeletePolicy(p)}
                              className="text-red-600 dark:text-red-400"
                            >
                              <Trash2 className="w-3.5 h-3.5" />
                            </Button>
                          </>
                        )}
                      </div>
                    </div>
                  ))
                )}
              </div>
            )}

            {canManage && (
              <form onSubmit={handleSavePolicy} className="space-y-3 border-t border-zinc-200 dark:border-zinc-800 pt-3">
                <div className="flex items-center justify-between">
                  <span className="font-semibold text-zinc-950 dark:text-zinc-50">
                    {editingPolicy ? `Edit Policy — ${editingPolicy.name}` : 'Add Access Policy'}
                  </span>
                  {editingPolicy && (
                    <Button type="button" variant="ghost" size="xs" onClick={resetPolicyForm}>
                      Cancel Edit
                    </Button>
                  )}
                </div>

                <div className="grid grid-cols-1 sm:grid-cols-12 gap-2">
                  <div className="sm:col-span-5">
                    <FormField label="Policy Name" required>
                      <Input
                        type="text"
                        required
                        compact
                        value={policyName}
                        onChange={(e) => setPolicyName(e.target.value)}
                        placeholder="Allow Staff Emails"
                      />
                    </FormField>
                  </div>
                  <div className="sm:col-span-4">
                    <FormField label="Decision">
                      <Select
                        compact
                        value={policyDecision}
                        onChange={(e) => setPolicyDecision(e.target.value as typeof policyDecision)}
                      >
                        <option value="allow">Allow</option>
                        <option value="deny">Deny</option>
                        <option value="bypass">Bypass</option>
                        <option value="non_identity">Service Auth (Non-Identity)</option>
                      </Select>
                    </FormField>
                  </div>
                  <div className="sm:col-span-3">
                    <FormField label="Precedence">
                      <Input
                        type="number"
                        compact
                        min={1}
                        max={1000}
                        value={policyPrecedence}
                        onChange={(e) => setPolicyPrecedence(e.target.value)}
                      />
                    </FormField>
                  </div>
                </div>

                <div className="grid grid-cols-1 sm:grid-cols-12 gap-2">
                  <div className="sm:col-span-5">
                    <FormField label="Match Selector">
                      <Select
                        compact
                        value={policySelectorType}
                        onChange={(e) => setPolicySelectorType(e.target.value as SelectorType)}
                      >
                        <option value="email_domain">Email Domain</option>
                        <option value="email">Exact Email</option>
                        <option value="ip">IP / CIDR Range</option>
                        <option value="country">Country Code</option>
                        <option value="everyone">Everyone</option>
                      </Select>
                    </FormField>
                  </div>
                  <div className="sm:col-span-7">
                    <FormField label={policySelectorType === 'everyone' ? 'Applies to Everyone' : 'Selector Value'}>
                      <Input
                        type="text"
                        compact
                        mono
                        disabled={policySelectorType === 'everyone'}
                        required={policySelectorType !== 'everyone'}
                        value={policySelectorValue}
                        onChange={(e) => setPolicySelectorValue(e.target.value)}
                        placeholder={
                          policySelectorType === 'email_domain'
                            ? 'company.com'
                            : policySelectorType === 'email'
                              ? 'admin@company.com'
                              : policySelectorType === 'ip'
                                ? '203.0.113.0/24'
                                : policySelectorType === 'country'
                                  ? 'US'
                                  : 'All users'
                        }
                      />
                    </FormField>
                  </div>
                </div>

                <div className="flex justify-end gap-2">
                  <Button type="submit" variant="primary" size="sm" loading={savingPolicy}>
                    <Plus className="w-3.5 h-3.5" aria-hidden="true" />
                    <span>{editingPolicy ? 'Save Policy Changes' : 'Add Policy'}</span>
                  </Button>
                </div>
              </form>
            )}
          </div>
        )}
      </ModalDialog>

      <ConfirmDialog
        open={confirmDeleteApp !== null}
        onClose={() => !savingApp && setConfirmDeleteApp(null)}
        onConfirm={handleDeleteApp}
        busy={savingApp}
        variant="danger"
        title="Delete Cloudflare Access Application"
        message="Users will no longer authenticate through this Access application."
        detail={confirmDeleteApp?.name}
        confirmLabel="Delete Application"
      />

      <ConfirmDialog
        open={confirmDeletePolicy !== null}
        onClose={() => !savingPolicy && setConfirmDeletePolicy(null)}
        onConfirm={handleDeletePolicy}
        busy={savingPolicy}
        variant="danger"
        title="Delete Access Policy"
        message="Removing this policy changes who can reach the protected Access application."
        detail={confirmDeletePolicy?.name}
        confirmLabel="Delete Policy"
      />
    </div>
  );
}

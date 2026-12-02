import { useEffect, useState } from 'react';
import { CheckCircle2, KeyRound, Lock, Plus, RefreshCw, ShieldCheck, Trash2 } from 'lucide-react';
import { apiFetch, formatDateTime } from '../../lib/api';
import type {
  AiGatewayProviderMeta,
  AiProviderCredentialPublic,
  ManagedAiGatewayItem,
} from '../../types/api';
import { Button } from '../ui/Button';
import { Card } from '../ui/Card';
import { ConfirmDialog } from '../ui/ConfirmDialog';
import { FeedbackBanner } from '../ui/FeedbackBanner';
import { FormField, Input, Select } from '../ui/FormControls';
import { useToast } from '../ui/ToastProvider';

interface AiProvidersSectionProps {
  accountId: string;
  providers: AiGatewayProviderMeta[];
  credentials: AiProviderCredentialPublic[];
  gateways: ManagedAiGatewayItem[];
  canWrite: boolean;
  canDelete: boolean;
  loading: boolean;
  onRefresh: () => Promise<void>;
}

const VERIFY_BADGE: Record<AiProviderCredentialPublic['lastVerifyStatus'], string> = {
  verified: 'bg-emerald-50 text-emerald-700 border-emerald-200 dark:bg-emerald-950/40 dark:text-emerald-300 dark:border-emerald-800',
  failed: 'bg-red-50 text-red-700 border-red-200 dark:bg-red-950/40 dark:text-red-300 dark:border-red-800',
  unsupported: 'bg-zinc-100 text-zinc-700 border-zinc-200 dark:bg-zinc-800 dark:text-zinc-300 dark:border-zinc-700',
  unverified: 'bg-amber-50 text-amber-700 border-amber-200 dark:bg-amber-950/40 dark:text-amber-300 dark:border-amber-800',
};

export function AiProvidersSection({
  accountId,
  providers,
  credentials,
  gateways,
  canWrite,
  canDelete,
  loading,
  onRefresh,
}: AiProvidersSectionProps) {
  const toast = useToast();
  const [busy, setBusy] = useState(false);
  const [verifyingId, setVerifyingId] = useState<string | null>(null);
  const [confirmDelete, setConfirmDelete] = useState<AiProviderCredentialPublic | null>(null);

  const [editingId, setEditingId] = useState<string | null>(null);
  const [provider, setProvider] = useState<AiGatewayProviderMeta['id']>('openai');
  const [authMethod, setAuthMethod] = useState<'api_key' | 'cf_account_token' | 'header_token'>('api_key');
  const [label, setLabel] = useState('default');
  const [secret, setSecret] = useState('');
  const [gatewayId, setGatewayId] = useState('');
  const [baseUrl, setBaseUrl] = useState('');

  const selectedMeta = providers.find((p) => p.id === provider);
  const configuredProviderIds = new Set(credentials.map((c) => c.provider));

  useEffect(() => {
    setEditingId(null);
    setSecret('');
    setGatewayId('');
    setBaseUrl('');
    setConfirmDelete(null);
  }, [accountId]);

  useEffect(() => {
    if (selectedMeta && !selectedMeta.authMethods.includes(authMethod)) {
      setAuthMethod(selectedMeta.authMethods[0]);
    }
  }, [selectedMeta, authMethod]);

  const handleSave = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!accountId || !secret.trim()) return;
    setBusy(true);
    try {
      const endpoint = editingId
        ? `/api/ai/cloudflare/${accountId}/providers/${editingId}`
        : `/api/ai/cloudflare/${accountId}/providers`;
      await apiFetch(endpoint, {
        method: editingId ? 'PUT' : 'POST',
        body: JSON.stringify({
          provider,
          authMethod,
          label: label.trim() || 'default',
          secret: secret.trim(),
          gatewayId: gatewayId.trim() || null,
          baseUrl: baseUrl.trim() || null,
        }),
      });
      toast.success(
        editingId
          ? `Rotated encrypted credential "${label}".`
          : `Saved encrypted ${selectedMeta?.displayName || provider} credential.`
      );
      setSecret('');
      setEditingId(null);
      await onRefresh();
    } catch (err) {
      toast.error(err instanceof Error ? err.message : 'Failed to save provider credential');
    } finally {
      setBusy(false);
    }
  };

  const handleVerify = async (credId: string) => {
    if (!accountId) return;
    setVerifyingId(credId);
    try {
      const res = await apiFetch<{ credential: AiProviderCredentialPublic }>(
        `/api/ai/cloudflare/${accountId}/providers/${credId}/verify`,
        { method: 'POST' }
      );
      if (res.credential.lastVerifyStatus === 'verified') {
        toast.success(res.credential.lastVerifyMessage || 'Credential verified.');
      } else if (res.credential.lastVerifyStatus === 'unsupported') {
        toast.info(res.credential.lastVerifyMessage || 'Direct verification unavailable for this provider.');
      } else {
        toast.error(res.credential.lastVerifyMessage || 'Credential verification failed.');
      }
      await onRefresh();
    } catch (err) {
      toast.error(err instanceof Error ? err.message : 'Verification failed');
    } finally {
      setVerifyingId(null);
    }
  };

  const handleDelete = async () => {
    if (!accountId || !confirmDelete) return;
    setBusy(true);
    try {
      await apiFetch(
        `/api/ai/cloudflare/${accountId}/providers/${confirmDelete.id}`,
        { method: 'DELETE', body: JSON.stringify({ confirm: true }) }
      );
      toast.success(`Removed credential "${confirmDelete.label}".`);
      setConfirmDelete(null);
      await onRefresh();
    } catch (err) {
      toast.error(err instanceof Error ? err.message : 'Failed to remove credential');
      setConfirmDelete(null);
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="space-y-5 text-xs">
      <FeedbackBanner
        variant="info"
        message="Provider keys are encrypted server-side with AES-256-GCM before storage in D1. Raw secrets are never stored in browser storage or returned in API responses."
      />

      {canWrite && (
        <Card padding="md" className="space-y-4">
          <div className="flex items-center justify-between">
            <div>
              <h2 className="text-sm font-semibold text-zinc-950 dark:text-zinc-50">
                {editingId ? 'Rotate Provider Credential' : 'Configure AI Provider Credential'}
              </h2>
              <p className="text-zinc-500 dark:text-zinc-400">
                {selectedMeta?.description || 'Store encrypted API credentials for Cloudflare AI Gateway routing.'}
              </p>
            </div>
            {editingId && (
              <Button
                variant="ghost"
                size="xs"
                onClick={() => {
                  setEditingId(null);
                  setSecret('');
                }}
              >
                Cancel rotation
              </Button>
            )}
          </div>

          <form onSubmit={handleSave} className="grid grid-cols-1 sm:grid-cols-12 gap-3 items-end">
            <FormField label="AI Provider" className="sm:col-span-3">
              <Select
                value={provider}
                onChange={(e) => setProvider(e.target.value as AiGatewayProviderMeta['id'])}
              >
                {providers.map((p) => (
                  <option key={p.id} value={p.id}>
                    {p.displayName}
                  </option>
                ))}
              </Select>
            </FormField>

            <FormField label="Credential Label" className="sm:col-span-2">
              <Input
                type="text"
                compact
                required
                value={label}
                onChange={(e) => setLabel(e.target.value)}
                placeholder="production"
              />
            </FormField>

            <FormField label="Gateway Scope (Optional)" className="sm:col-span-3">
              <Select value={gatewayId} onChange={(e) => setGatewayId(e.target.value)}>
                <option value="">All Gateways on Account</option>
                {gateways.map((gw) => (
                  <option key={gw.id} value={gw.id}>
                    {gw.id}
                  </option>
                ))}
              </Select>
            </FormField>

            <FormField
              label={editingId ? 'New Secret / API Key' : 'API Key / Secret'}
              className="sm:col-span-4"
            >
              <Input
                type="password"
                compact
                required
                autoComplete="new-password"
                value={secret}
                onChange={(e) => setSecret(e.target.value)}
                placeholder="sk-... (never displayed again)"
              />
            </FormField>

            {selectedMeta && selectedMeta.authMethods.length > 1 && (
              <FormField label="Authentication Method" className="sm:col-span-4">
                <Select
                  value={authMethod}
                  onChange={(e) =>
                    setAuthMethod(e.target.value as 'api_key' | 'cf_account_token' | 'header_token')
                  }
                >
                  {selectedMeta.authMethods.map((method) => (
                    <option key={method} value={method}>
                      {method}
                    </option>
                  ))}
                </Select>
              </FormField>
            )}

            {selectedMeta?.requiresBaseUrl && (
              <FormField label="HTTPS Endpoint Base URL (SSRF-validated)" className="sm:col-span-8">
                <Input
                  type="url"
                  compact
                  required
                  value={baseUrl}
                  onChange={(e) => setBaseUrl(e.target.value)}
                  placeholder="https://api.example.com/v1"
                />
              </FormField>
            )}

            <div className={`${selectedMeta?.requiresBaseUrl || (selectedMeta && selectedMeta.authMethods.length > 1) ? 'sm:col-span-4' : 'sm:col-span-12'} flex justify-end`}>
              <Button type="submit" variant="primary" size="sm" loading={busy || loading}>
                <Plus className="w-3.5 h-3.5" />
                <span>{editingId ? 'Save Rotated Key' : 'Encrypt & Store Credential'}</span>
              </Button>
            </div>
          </form>
        </Card>
      )}

      <div className="grid grid-cols-1 lg:grid-cols-12 gap-5">
        <Card padding="md" className="lg:col-span-5 space-y-3">
          <h3 className="text-sm font-semibold text-zinc-950 dark:text-zinc-50">
            Supported AI Gateway Providers
          </h3>
          <div className="divide-y divide-zinc-100 dark:divide-zinc-800/80 border border-zinc-200 dark:border-zinc-800 rounded-xl">
            {providers.map((p) => {
              const isConfigured = configuredProviderIds.has(p.id) || p.id === 'workers-ai';
              return (
                <div key={p.id} className="p-3 flex items-center justify-between gap-2">
                  <div className="min-w-0">
                    <div className="font-medium text-zinc-900 dark:text-zinc-100">{p.displayName}</div>
                    <div className="text-[11px] text-zinc-500 dark:text-zinc-400 truncate">
                      {p.docsHint}
                    </div>
                  </div>
                  <span
                    className={`shrink-0 px-2 py-0.5 rounded-md border text-[10px] font-medium ${
                      isConfigured
                        ? 'bg-emerald-50 text-emerald-700 border-emerald-200 dark:bg-emerald-950/40 dark:text-emerald-300 dark:border-emerald-800'
                        : 'bg-zinc-100 text-zinc-600 border-zinc-200 dark:bg-zinc-800 dark:text-zinc-400 dark:border-zinc-700'
                    }`}
                  >
                    {p.id === 'workers-ai' && !configuredProviderIds.has(p.id)
                      ? 'Account Token'
                      : isConfigured
                        ? 'configured'
                        : 'not_configured'}
                  </span>
                </div>
              );
            })}
          </div>
        </Card>

        <Card padding="none" className="lg:col-span-7 overflow-hidden">
          <div className="px-4 py-3 border-b border-zinc-200 dark:border-zinc-800 flex items-center justify-between">
            <div className="flex items-center gap-2">
              <KeyRound className="w-4 h-4 text-orange-600" />
              <h3 className="text-sm font-semibold text-zinc-950 dark:text-zinc-50">
                Stored Encrypted Credentials
              </h3>
            </div>
            <Button variant="ghost" size="xs" onClick={() => void onRefresh()} loading={loading}>
              <RefreshCw className="w-3.5 h-3.5" />
            </Button>
          </div>
          <div className="overflow-x-auto">
            <table className="w-full text-left border-collapse">
              <thead>
                <tr className="border-b border-zinc-200 dark:border-zinc-800 bg-zinc-50/80 dark:bg-zinc-950/60 text-zinc-500 dark:text-zinc-400">
                  <th className="py-2.5 px-3 font-medium">Provider / Label</th>
                  <th className="py-2.5 px-3 font-medium">Status</th>
                  <th className="py-2.5 px-3 font-medium">Verification</th>
                  <th className="py-2.5 px-3 font-medium text-right">Actions</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-zinc-100 dark:divide-zinc-800/80">
                {credentials.length === 0 ? (
                  <tr>
                    <td colSpan={4} className="py-8 text-center text-zinc-500 dark:text-zinc-400">
                      No custom provider credentials stored yet. Workers AI uses your connected Cloudflare account automatically.
                    </td>
                  </tr>
                ) : (
                  credentials.map((cred) => (
                    <tr key={cred.id} className="hover:bg-zinc-50/90 dark:hover:bg-zinc-800/40">
                      <td className="py-2.5 px-3">
                        <div className="font-medium text-zinc-950 dark:text-zinc-50">
                          {cred.providerDisplayName}{' '}
                          <span className="font-mono text-zinc-500">({cred.label})</span>
                        </div>
                        <div className="text-[11px] text-zinc-500 dark:text-zinc-400">
                          {cred.gatewayId ? `Gateway: ${cred.gatewayId}` : 'Account-wide'}
                          {cred.baseUrl ? ` · ${cred.baseUrl}` : ''}
                        </div>
                      </td>
                      <td className="py-2.5 px-3">
                        <span className="inline-flex items-center gap-1 px-2 py-0.5 rounded-md border border-emerald-200 bg-emerald-50 text-emerald-700 dark:bg-emerald-950/40 dark:text-emerald-300 dark:border-emerald-800 text-[11px] font-medium">
                          <Lock className="w-3 h-3" /> configured
                        </span>
                      </td>
                      <td className="py-2.5 px-3">
                        <span
                          className={`inline-flex items-center gap-1 px-2 py-0.5 rounded-md border text-[11px] font-medium ${VERIFY_BADGE[cred.lastVerifyStatus]}`}
                        >
                          {cred.lastVerifyStatus === 'verified' && <CheckCircle2 className="w-3 h-3" />}
                          {cred.lastVerifyStatus}
                        </span>
                        {cred.lastVerifyMessage && (
                          <div className="text-[10px] text-zinc-500 dark:text-zinc-400 mt-0.5 max-w-[200px] truncate">
                            {cred.lastVerifyMessage}
                          </div>
                        )}
                        {cred.lastVerifiedAt && (
                          <div className="text-[10px] font-mono text-zinc-400">
                            {formatDateTime(cred.lastVerifiedAt)}
                          </div>
                        )}
                      </td>
                      <td className="py-2.5 px-3 text-right whitespace-nowrap">
                        <div className="inline-flex items-center gap-1.5">
                          {canWrite && (
                            <Button
                              variant="outline"
                              size="xs"
                              onClick={() => void handleVerify(cred.id)}
                              loading={verifyingId === cred.id}
                            >
                              <ShieldCheck className="w-3 h-3" />
                              <span>Verify</span>
                            </Button>
                          )}
                          {canWrite && (
                            <Button
                              variant="outline"
                              size="xs"
                              onClick={() => {
                                setEditingId(cred.id);
                                setProvider(cred.provider);
                                setAuthMethod(cred.authMethod);
                                setLabel(cred.label);
                                setGatewayId(cred.gatewayId || '');
                                setBaseUrl(cred.baseUrl || '');
                                setSecret('');
                              }}
                            >
                              Rotate
                            </Button>
                          )}
                          {canDelete && (
                            <Button
                              variant="ghost"
                              size="xs"
                              onClick={() => setConfirmDelete(cred)}
                              className="text-red-600 dark:text-red-400"
                              aria-label={`Remove credential ${cred.label}`}
                            >
                              <Trash2 className="w-3.5 h-3.5" />
                            </Button>
                          )}
                        </div>
                      </td>
                    </tr>
                  ))
                )}
              </tbody>
            </table>
          </div>
        </Card>
      </div>

      <ConfirmDialog
        open={confirmDelete !== null}
        onClose={() => !busy && setConfirmDelete(null)}
        onConfirm={() => void handleDelete()}
        busy={busy}
        variant="danger"
        title="Remove Provider Credential"
        message="This permanently removes the encrypted provider secret from ClareOS. Future Gateway Playground requests for this provider will fail unless another credential is configured."
        detail={confirmDelete ? `${confirmDelete.providerDisplayName} (${confirmDelete.label})` : undefined}
        confirmLabel="Remove Credential"
      />
    </div>
  );
}

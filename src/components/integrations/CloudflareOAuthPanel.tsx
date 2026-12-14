import React, { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import {
  AlertTriangle,
  CheckCircle2,
  Cloud,
  Copy,
  ExternalLink,
  KeyRound,
  Link2Off,
  Lock,
  RefreshCw,
  ShieldCheck,
  ShieldOff,
} from 'lucide-react';
import { apiFetch, formatDateTime, formatRelativeTime } from '../../lib/api';
import type {
  CloudflareIntegrationStatus,
  CloudflareOAuthConnection,
  CloudflareOAuthFeatureId,
} from '../../types/api';
import { StatusIndicator } from '../StatusIndicator';
import { Button } from '../ui/Button';
import { Card } from '../ui/Card';
import { ConfirmDialog } from '../ui/ConfirmDialog';
import { FeedbackBanner } from '../ui/FeedbackBanner';
import { useToast } from '../ui/ToastProvider';

interface CloudflareOAuthPanelProps {
  canManage: boolean;
  compact?: boolean;
  onConnectionChanged?: () => Promise<void> | void;
  onSuccessClose?: () => void;
  onOpenPermissions?: () => void;
}

export function CloudflareOAuthPanel({
  canManage,
  compact = false,
  onConnectionChanged,
  onSuccessClose,
  onOpenPermissions,
}: CloudflareOAuthPanelProps) {
  const toast = useToast();
  const [status, setStatus] = useState<CloudflareIntegrationStatus | null>(null);
  const [loading, setLoading] = useState(true);
  const [connecting, setConnecting] = useState(false);
  const [busyAction, setBusyAction] = useState<string | null>(null);
  const [userModifiedFeatures, setUserModifiedFeatures] = useState(false);
  const userModifiedFeaturesRef = useRef(false);
  const [selectedFeatures, setSelectedFeatures] = useState<Set<CloudflareOAuthFeatureId>>(
    () => new Set()
  );
  const [feedback, setFeedback] = useState<{
    type: 'success' | 'error' | 'info';
    message: string;
  } | null>(null);
  const [fallbackAuthUrl, setFallbackAuthUrl] = useState<string | null>(null);
  const [editingRedirectUri, setEditingRedirectUri] = useState(false);
  const [customRedirectUri, setCustomRedirectUri] = useState('');
  const [confirmAction, setConfirmAction] = useState<{
    kind: 'disconnect' | 'revoke';
    connection: CloudflareOAuthConnection;
  } | null>(null);
  const pollTimerRef = useRef<number | null>(null);
  const expectedCallbackOriginRef = useRef<string | null>(null);

  const loadStatus = useCallback(async () => {
    try {
      const data = await apiFetch<CloudflareIntegrationStatus>('/api/integrations/cloudflare/status');
      setStatus(data);
      if (!userModifiedFeaturesRef.current) {
        setSelectedFeatures(new Set(data.defaultFeatures ?? []));
      }
    } catch (err) {
      setFeedback({
        type: 'error',
        message: err instanceof Error ? err.message : 'Failed to load Cloudflare OAuth integration status.',
      });
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    loadStatus();
    return () => {
      if (pollTimerRef.current) {
        window.clearInterval(pollTimerRef.current);
      }
    };
  }, [loadStatus]);

  useEffect(() => {
    const onMessage = async (event: MessageEvent) => {
      const allowedOrigin =
        event.origin === window.location.origin ||
        (expectedCallbackOriginRef.current !== null && event.origin === expectedCallbackOriginRef.current);
      if (!allowedOrigin) return;
      const data = event.data as
        | {
            type?: string;
            oauthEvent?: string;
            success?: boolean;
            message?: string;
            accountsConnected?: number;
          }
        | undefined;
      if (!data) return;

      const isResult = data.type === 'CLOUDFLARE_OAUTH_RESULT';
      const isLegacySuccess = data.type === 'OAUTH_AUTH_SUCCESS';
      const isLegacyError = data.type === 'OAUTH_AUTH_ERROR';

      if (!isResult && !isLegacySuccess && !isLegacyError) return;

      if (pollTimerRef.current) {
        window.clearInterval(pollTimerRef.current);
        pollTimerRef.current = null;
      }

      setConnecting(false);
      setFallbackAuthUrl(null);

      const ok = isResult ? Boolean(data.success) : isLegacySuccess;
      const msg =
        data.message ||
        (ok
          ? 'Cloudflare OAuth authorization completed.'
          : 'Cloudflare OAuth authorization did not complete.');

      setFeedback({ type: ok ? 'success' : 'error', message: msg });
      if (ok) {
        toast.success(msg);
        await loadStatus();
        await onConnectionChanged?.();
        onSuccessClose?.();
      } else {
        toast.error(msg);
        await loadStatus();
      }
    };

    window.addEventListener('message', onMessage);
    return () => window.removeEventListener('message', onMessage);
  }, [loadStatus, onConnectionChanged, onSuccessClose, toast]);

  const useSavedD1PermissionConfig = Boolean(
    !userModifiedFeatures && status?.activePermissionSummary && !status.activePermissionSummary.isDefault
  );

  const requestedScopesPreview = useMemo(() => {
    if (!status) return [];
    if (useSavedD1PermissionConfig) {
      return status.defaultScopes ?? [];
    }
    const scopeSet = new Set<string>();
    for (const feature of status.featureCatalog) {
      if (feature.required || selectedFeatures.has(feature.id)) {
        for (const s of feature.scopes) scopeSet.add(s);
      }
    }
    return Array.from(scopeSet);
  }, [selectedFeatures, status, useSavedD1PermissionConfig]);

  const toggleFeature = (id: CloudflareOAuthFeatureId, required: boolean) => {
    if (required) return;
    userModifiedFeaturesRef.current = true;
    setUserModifiedFeatures(true);
    setSelectedFeatures((prev) => {
      const next = new Set(prev);
      if (next.has(id)) {
        next.delete(id);
      } else {
        next.add(id);
      }
      next.add('account_identity');
      return next;
    });
  };

  const startConnectFlow = async (options?: {
    featuresOverride?: CloudflareOAuthFeatureId[];
    connectionId?: string;
  }) => {
    if (!canManage) return;
    setConnecting(true);
    setFeedback(null);
    setFallbackAuthUrl(null);

    const params = new URLSearchParams({
      mode: 'json',
    });
    const shouldUseSavedD1Config =
      !options?.featuresOverride && useSavedD1PermissionConfig;

    if (!shouldUseSavedD1Config) {
      const featuresList = options?.featuresOverride ?? Array.from(selectedFeatures);
      params.set('features', featuresList.join(','));
    }
    if (options?.connectionId) {
      params.set('connectionId', options.connectionId);
    }
    const trimmedCustomRedirect = customRedirectUri.trim();
    if (trimmedCustomRedirect && trimmedCustomRedirect !== (status?.redirectUri || '')) {
      params.set('redirectUri', trimmedCustomRedirect);
    }

    try {
      const res = await apiFetch<{
        url: string;
        redirectUri: string;
        scopes: string;
      }>(`/api/integrations/cloudflare/connect?${params.toString()}`);

      try {
        expectedCallbackOriginRef.current = new URL(res.redirectUri).origin;
      } catch {
        expectedCallbackOriginRef.current = null;
      }

      const popup = window.open(
        res.url,
        'clareos_cloudflare_oauth',
        'width=640,height=760,menubar=no,toolbar=no'
      );

      if (!popup) {
        setConnecting(false);
        setFallbackAuthUrl(res.url);
        setFeedback({
          type: 'info',
          message: 'Popup was blocked by your browser. Use the button below to continue to Cloudflare.',
        });
        return;
      }

      setFeedback({
        type: 'info',
        message: 'Waiting for you to select Cloudflare account(s) and approve permissions in the Cloudflare window...',
      });

      if (pollTimerRef.current) {
        window.clearInterval(pollTimerRef.current);
      }
      pollTimerRef.current = window.setInterval(() => {
        if (popup.closed) {
          if (pollTimerRef.current) {
            window.clearInterval(pollTimerRef.current);
            pollTimerRef.current = null;
          }
          setConnecting(false);
          loadStatus();
          onConnectionChanged?.();
        }
      }, 600);
    } catch (err) {
      setConnecting(false);
      setFeedback({
        type: 'error',
        message: err instanceof Error ? err.message : 'Unable to start Cloudflare OAuth 2.0 flow.',
      });
    }
  };

  const handleRefreshToken = async (connectionId: string) => {
    setBusyAction(`refresh:${connectionId}`);
    setFeedback(null);
    try {
      await apiFetch('/api/integrations/cloudflare/refresh', {
        method: 'POST',
        body: JSON.stringify({ connectionId }),
      });
      toast.success('Cloudflare OAuth access token refreshed.');
      setFeedback({ type: 'success', message: 'Cloudflare OAuth access token refreshed.' });
      await loadStatus();
      await onConnectionChanged?.();
    } catch (err) {
      const msg = err instanceof Error ? err.message : 'Failed to refresh Cloudflare OAuth token.';
      setFeedback({ type: 'error', message: msg });
      await loadStatus();
    } finally {
      setBusyAction(null);
    }
  };

  const executeConfirmedAction = async () => {
    if (!confirmAction) return;
    const { kind, connection } = confirmAction;
    setBusyAction(`${kind}:${connection.id}`);
    setFeedback(null);
    try {
      const endpoint =
        kind === 'disconnect'
          ? '/api/integrations/cloudflare/disconnect'
          : '/api/integrations/cloudflare/revoke';
      await apiFetch(endpoint, {
        method: 'POST',
        body: JSON.stringify({ connectionId: connection.id }),
      });
      const msg =
        kind === 'disconnect'
          ? 'Disconnected from ClareOS. Local tokens were wiped; your Cloudflare projects remain intact.'
          : 'Cloudflare OAuth authorization revoked and local tokens wiped.';
      toast.success(msg);
      setFeedback({ type: 'success', message: msg });
      setConfirmAction(null);
      await loadStatus();
      await onConnectionChanged?.();
    } catch (err) {
      setFeedback({
        type: 'error',
        message: err instanceof Error ? err.message : `Failed to ${kind} Cloudflare connection.`,
      });
    } finally {
      setBusyAction(null);
    }
  };

  if (loading && !status) {
    return (
      <div className="py-6 text-xs text-zinc-500 dark:text-zinc-400">
        Loading Cloudflare OAuth 2.0 integration status...
      </div>
    );
  }

  const connections = status?.connections ?? [];
  const activeOrRecentConnections = connections.filter(
    (conn) => conn.status === 'connected' || conn.status === 'expired' || conn.status === 'error'
  );

  return (
    <div className="space-y-4 text-xs">
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div className="flex items-start gap-2.5 min-w-0">
          <div className="w-9 h-9 rounded-lg bg-orange-500/10 border border-orange-500/25 flex items-center justify-center shrink-0">
            <Cloud className="w-4.5 h-4.5 text-orange-600 dark:text-orange-400" aria-hidden="true" />
          </div>
          <div className="min-w-0 space-y-1">
            <div className="flex flex-wrap items-center gap-2">
              <span className="text-sm font-semibold text-zinc-950 dark:text-zinc-50">
                Cloudflare OAuth 2.0 (PKCE)
              </span>
              <StatusIndicator status={status?.configured ? 'Active' : 'Pending'} />
            </div>
            <p className="text-zinc-600 dark:text-zinc-300 leading-relaxed">
              {status?.description ||
                'Authorize ClareOS via Cloudflare OAuth 2.0 (Authorization Code + PKCE). Only accounts explicitly granted during consent will be connected.'}
            </p>
          </div>
        </div>
      </div>

      {feedback && (
        <FeedbackBanner
          variant={feedback.type}
          message={feedback.message}
          onDismiss={() => setFeedback(null)}
        />
      )}

      {fallbackAuthUrl && (
        <Card variant="compact" padding="sm" className="flex flex-wrap items-center justify-between gap-2">
          <span className="text-zinc-700 dark:text-zinc-300">
            Open Cloudflare consent screen directly:
          </span>
          <Button
            type="button"
            variant="primary"
            size="sm"
            onClick={() => window.location.assign(fallbackAuthUrl)}
          >
            <ExternalLink className="w-3.5 h-3.5" aria-hidden="true" />
            <span>Continue to Cloudflare</span>
          </Button>
        </Card>
      )}

      {/* Existing User-Scoped OAuth Connections */}
      {activeOrRecentConnections.length > 0 && (
        <div className="space-y-3">
          {activeOrRecentConnections.map((conn) => {
            const isExpired = conn.status === 'expired' || conn.tokenHealth === 'expired';
            return (
              <Card key={conn.id} variant="neutral" padding="sm" className="space-y-3">
                <div className="flex flex-wrap items-start justify-between gap-2">
                  <div className="space-y-1 min-w-0">
                    <div className="flex flex-wrap items-center gap-2">
                      <StatusIndicator
                        status={conn.status === 'connected' && !isExpired ? 'Active' : isExpired ? 'Expired' : 'Error'}
                      />
                      <span className="font-semibold text-zinc-950 dark:text-zinc-50">
                        {conn.subjectEmail || conn.subjectName || 'Cloudflare OAuth Connection'}
                      </span>
                      <span className="px-1.5 py-0.5 rounded bg-zinc-100 dark:bg-zinc-800 border border-zinc-200 dark:border-zinc-700 font-mono text-[10px] text-zinc-600 dark:text-zinc-300">
                        {conn.authMethod === 'pkce_confidential' ? 'PKCE + Secret' : 'PKCE S256 (none)'}
                      </span>
                    </div>
                    <div className="flex flex-wrap items-center gap-x-3 gap-y-1 text-[11px] text-zinc-500 dark:text-zinc-400">
                      <span>Connected {formatRelativeTime(conn.connectedAt)}</span>
                      {conn.lastSyncedAt && <span>Synced {formatDateTime(conn.lastSyncedAt)}</span>}
                      {conn.tokenExpiresAt && <span>Expires {formatDateTime(conn.tokenExpiresAt)}</span>}
                    </div>
                  </div>
                </div>

                {conn.statusMessage && (
                  <div className="text-[11px] text-zinc-600 dark:text-zinc-300">
                    {conn.statusMessage}
                  </div>
                )}

                {/* Explicitly Authorized Cloudflare Accounts */}
                <div className="space-y-1.5">
                  <div className="text-[11px] font-medium text-zinc-700 dark:text-zinc-300">
                    Explicitly Authorized Cloudflare Accounts ({conn.authorizedAccounts.length})
                  </div>
                  <div className="grid grid-cols-1 sm:grid-cols-2 gap-2">
                    {conn.authorizedAccounts.map((acct) => (
                      <div
                        key={acct.id}
                        className="p-2 rounded-lg bg-zinc-50/80 dark:bg-zinc-950/60 border border-zinc-200/80 dark:border-zinc-800 min-w-0"
                      >
                        <div className="font-medium text-zinc-950 dark:text-zinc-50 truncate">{acct.name}</div>
                        <div className="font-mono text-[11px] text-zinc-500 dark:text-zinc-400 truncate">
                          {acct.id}
                        </div>
                      </div>
                    ))}
                  </div>
                </div>

                {/* Granted Permissions / Scopes */}
                <div className="space-y-1.5">
                  <div className="text-[11px] font-medium text-zinc-700 dark:text-zinc-300">
                    Granted Scopes
                  </div>
                  <div className="flex flex-wrap gap-1.5">
                    {conn.grantedScopes.map((scope) => (
                      <span
                        key={scope}
                        className="inline-flex items-center gap-1 px-2 py-0.5 rounded-md bg-emerald-500/10 border border-emerald-500/25 text-emerald-800 dark:text-emerald-300 font-mono text-[10px]"
                      >
                        <CheckCircle2 className="w-2.5 h-2.5 shrink-0" aria-hidden="true" />
                        <span>{scope}</span>
                      </span>
                    ))}
                  </div>
                </div>

                {/* Incremental Scope Upgrade Prompt for Features Requiring Additional Scopes */}
                {conn.missingFeatures.length > 0 && canManage && (
                  <div className="p-2.5 rounded-lg bg-amber-500/10 border border-amber-500/25 space-y-2">
                    <div className="flex items-start gap-2 text-amber-900 dark:text-amber-200">
                      <AlertTriangle className="w-3.5 h-3.5 shrink-0 mt-0.5" aria-hidden="true" />
                      <div className="space-y-0.5">
                        <div className="font-medium">
                          Optional features require additional Cloudflare scopes
                        </div>
                        <div className="text-[11px] opacity-90">
                          Not yet granted:{' '}
                          {conn.missingFeatures.map((f) => `${f.label} (${f.missingScopes.join(', ')})`).join(' · ')}
                        </div>
                      </div>
                    </div>
                    <Button
                      type="button"
                      variant="outline"
                      size="sm"
                      disabled={connecting}
                      onClick={() => {
                        const upgraded = Array.from(
                          new Set([
                            ...conn.grantedFeatures,
                            ...conn.missingFeatures.map((m) => m.id),
                          ])
                        ) as CloudflareOAuthFeatureId[];
                        startConnectFlow({ featuresOverride: upgraded, connectionId: conn.id });
                      }}
                    >
                      <ShieldCheck className="w-3.5 h-3.5" aria-hidden="true" />
                      <span>Grant Additional Scopes</span>
                    </Button>
                  </div>
                )}

                {canManage && (
                  <div className="flex flex-wrap items-center gap-2 pt-2 border-t border-zinc-200 dark:border-zinc-800">
                    <Button
                      type="button"
                      variant="outline"
                      size="sm"
                      disabled={busyAction !== null || !conn.hasRefreshToken}
                      loading={busyAction === `refresh:${conn.id}`}
                      onClick={() => handleRefreshToken(conn.id)}
                    >
                      <RefreshCw className="w-3.5 h-3.5" aria-hidden="true" />
                      <span>Refresh Token</span>
                    </Button>
                    <Button
                      type="button"
                      variant="outline"
                      size="sm"
                      disabled={connecting || busyAction !== null}
                      onClick={() => startConnectFlow({ connectionId: conn.id })}
                    >
                      <ExternalLink className="w-3.5 h-3.5" aria-hidden="true" />
                      <span>Re-authorize Accounts</span>
                    </Button>
                    <Button
                      type="button"
                      variant="outline"
                      size="sm"
                      disabled={busyAction !== null}
                      onClick={() => setConfirmAction({ kind: 'disconnect', connection: conn })}
                    >
                      <Link2Off className="w-3.5 h-3.5" aria-hidden="true" />
                      <span>Disconnect from ClareOS</span>
                    </Button>
                    <Button
                      type="button"
                      variant="danger"
                      size="sm"
                      disabled={busyAction !== null}
                      onClick={() => setConfirmAction({ kind: 'revoke', connection: conn })}
                    >
                      <ShieldOff className="w-3.5 h-3.5" aria-hidden="true" />
                      <span>Revoke Cloudflare Authorization</span>
                    </Button>
                  </div>
                )}
              </Card>
            );
          })}
        </div>
      )}

      {/* Active D1 Permission Profile Summary + Full 384-Scope Manager Link */}
      {status?.activePermissionSummary && (
        <Card variant="compact" padding="sm" className="flex flex-wrap items-center justify-between gap-2.5">
          <div className="min-w-0 space-y-0.5">
            <div className="flex items-center gap-1.5 font-medium text-zinc-950 dark:text-zinc-50">
              <KeyRound className="w-3.5 h-3.5 text-orange-600 dark:text-orange-400 shrink-0" aria-hidden="true" />
              <span>
                Active OAuth Permission Profile:{' '}
                <span className="font-mono">
                  {status.activePermissionSummary.activeProfileIds.length > 0
                    ? status.activePermissionSummary.activeProfileIds.join(' + ')
                    : 'Custom Scope Set'}
                </span>
              </span>
            </div>
            <div className="text-[11px] text-zinc-500 dark:text-zinc-400 font-mono tabular-nums">
              {status.activePermissionSummary.scopeCount} canonical scope(s) ·{' '}
              {status.activePermissionSummary.scopeBytes} bytes
              {!status.activePermissionSummary.isDefault && !userModifiedFeatures
                ? ' · Saved D1 config will be used on Connect'
                : ''}
            </div>
          </div>
          {onOpenPermissions && (
            <Button type="button" variant="outline" size="xs" onClick={onOpenPermissions}>
              <KeyRound className="w-3 h-3" aria-hidden="true" />
              <span>Manage 384 Scopes</span>
            </Button>
          )}
        </Card>
      )}

      {/* Feature / Least-Privilege Scope Selection */}
      {status && (
        <div className="space-y-2.5">
          <div className="flex items-center justify-between gap-2">
            <span className="font-medium text-zinc-950 dark:text-zinc-50">
              Quick Feature Permissions (Least Privilege)
            </span>
            <span className="text-[11px] text-zinc-500 dark:text-zinc-400">
              {requestedScopesPreview.length} scope(s) selected
            </span>
          </div>

          <div className={`grid gap-2 ${compact ? 'grid-cols-1' : 'grid-cols-1 sm:grid-cols-2'}`}>
            {status.featureCatalog.map((feature) => {
              const checked = feature.required || selectedFeatures.has(feature.id);
              return (
                <label
                  key={feature.id}
                  className={`flex items-start gap-2.5 p-2.5 rounded-lg border transition-colors ${
                    checked
                      ? 'border-orange-400/60 dark:border-orange-500/40 bg-orange-50/40 dark:bg-orange-500/5'
                      : 'border-zinc-200 dark:border-zinc-800 bg-white dark:bg-zinc-900'
                  } ${feature.required || !canManage ? 'cursor-default' : 'cursor-pointer'}`}
                >
                  <input
                    type="checkbox"
                    checked={checked}
                    disabled={feature.required || !canManage}
                    onChange={() => toggleFeature(feature.id, feature.required)}
                    className="mt-0.5 shrink-0 accent-orange-600"
                  />
                  <div className="min-w-0 space-y-0.5">
                    <div className="flex items-center gap-1.5 font-medium text-zinc-950 dark:text-zinc-50">
                      <span>{feature.label}</span>
                      {feature.required && (
                        <span className="text-[10px] font-mono uppercase px-1.5 py-0.2 rounded bg-zinc-200/80 dark:bg-zinc-800 text-zinc-600 dark:text-zinc-300">
                          Required
                        </span>
                      )}
                    </div>
                    <div className="text-[11px] text-zinc-500 dark:text-zinc-400 leading-snug">
                      {feature.description}
                    </div>
                    <div className="font-mono text-[10px] text-zinc-500 dark:text-zinc-400 break-all">
                      {feature.scopes.join(', ')}
                    </div>
                  </div>
                </label>
              );
            })}
          </div>
        </div>
      )}

      {/* Redirect URI & PKCE Security Metadata */}
      {status && (() => {
        const effectiveRedirectUri = customRedirectUri.trim() || status.redirectUri || '';
        const isCustomOverride = Boolean(
          (customRedirectUri.trim() && customRedirectUri.trim() !== (status.redirectUri || '')) ||
            status.redirectUriOverridden
        );
        return (
          <Card variant="compact" padding="sm" className="space-y-2.5">
            <div className="flex flex-wrap items-center justify-between gap-2 text-[11px]">
              <span className="inline-flex items-center gap-1.5 font-medium text-zinc-800 dark:text-zinc-200">
                <Lock className="w-3.5 h-3.5 text-orange-600 dark:text-orange-400 shrink-0" aria-hidden="true" />
                <span>
                  Authorization Code + PKCE (S256 ·{' '}
                  {status.tokenEndpointAuthMethod === 'none'
                    ? 'Public Client, no client secret required'
                    : 'Confidential Client'}
                  )
                </span>
              </span>
              <span className="px-1.5 py-0.5 rounded bg-zinc-100 dark:bg-zinc-800 border border-zinc-200 dark:border-zinc-700 font-mono text-[10px] text-zinc-600 dark:text-zinc-300">
                {isCustomOverride ? 'Custom Override' : effectiveRedirectUri ? 'Dynamic Origin' : 'Not Resolved'}
              </span>
            </div>

            <div>
              <div className="flex flex-wrap items-center justify-between gap-2 mb-1">
                <div className="text-[11px] text-zinc-500 dark:text-zinc-400">
                  Authorized Redirect URI (register in Cloudflare Dashboard)
                </div>
                {canManage && (
                  <div className="flex items-center gap-2">
                    {customRedirectUri.trim() && (
                      <button
                        type="button"
                        onClick={() => {
                          setCustomRedirectUri('');
                          setEditingRedirectUri(false);
                        }}
                        className="text-[11px] font-medium text-zinc-600 dark:text-zinc-300 hover:text-zinc-950 dark:hover:text-zinc-50 underline"
                      >
                        Reset to Default
                      </button>
                    )}
                    <button
                      type="button"
                      onClick={() => setEditingRedirectUri((prev) => !prev)}
                      className="text-[11px] font-medium text-orange-600 dark:text-orange-400 hover:underline"
                    >
                      {editingRedirectUri ? 'Hide Custom URL' : 'Customize Callback URL'}
                    </button>
                  </div>
                )}
              </div>

              {effectiveRedirectUri ? (
                <div className="flex items-center gap-2">
                  <code className="flex-1 p-2 rounded-lg bg-white dark:bg-zinc-950 border border-zinc-200 dark:border-zinc-800 font-mono text-[11px] break-all">
                    {effectiveRedirectUri}
                  </code>
                  <Button
                    type="button"
                    variant="outline"
                    size="sm"
                    onClick={() => {
                      navigator.clipboard?.writeText(effectiveRedirectUri);
                      toast.info('Copied Authorized Redirect URI.');
                    }}
                    aria-label="Copy Authorized Redirect URI"
                  >
                    <Copy className="w-3.5 h-3.5" />
                  </Button>
                </div>
              ) : (
                <div className="p-2 rounded-lg bg-amber-500/10 border border-amber-500/25 text-[11px] text-amber-800 dark:text-amber-300">
                  No canonical callback URL resolved yet. Set <code className="font-mono">APP_URL</code>,{' '}
                  <code className="font-mono">ALLOWED_HOSTS</code>, or{' '}
                  <code className="font-mono">CLOUDFLARE_OAUTH_REDIRECT_URI</code> on the server, or enter a custom
                  callback URL below.
                </div>
              )}

              {editingRedirectUri && canManage && (
                <div className="mt-2 space-y-1.5">
                  <input
                    type="url"
                    aria-label="Custom Cloudflare OAuth Callback URL"
                    value={customRedirectUri}
                    onChange={(e) => setCustomRedirectUri(e.target.value)}
                    placeholder={
                      status.redirectUri ||
                      `${typeof window !== 'undefined' ? window.location.origin : 'https://your-domain.example'}${status.callbackPath}`
                    }
                    className="w-full px-2.5 py-1.5 rounded-lg bg-white dark:bg-zinc-950 border border-zinc-200 dark:border-zinc-700 font-mono text-[11px] text-zinc-900 dark:text-zinc-100 placeholder:text-zinc-400 focus:outline-none focus:ring-2 focus:ring-orange-500/40"
                  />
                  <div className="text-[10px] text-zinc-500 dark:text-zinc-400">
                    Self-hosted instances can specify a custom callback URL on a trusted origin (or set{' '}
                    <code className="font-mono">CLOUDFLARE_OAUTH_REDIRECT_URI</code> server-side).
                  </div>
                </div>
              )}
            </div>

            {!status.configured && (
              <div className="text-[11px] text-amber-700 dark:text-amber-300">
                Set <code className="font-mono">CLOUDFLARE_OAUTH_CLIENT_ID</code> in your server configuration to enable
                one-click Cloudflare OAuth authorization. No client secret is required for PKCE public clients.
              </div>
            )}
          </Card>
        );
      })()}

      {/* Primary CTA */}
      <div className="flex flex-wrap items-center justify-between gap-2 pt-1">
        <div className="text-[11px] text-zinc-500 dark:text-zinc-400">
          Tokens are encrypted at rest (AES-256-GCM) and strictly isolated to your ClareOS user and workspace.
        </div>
        {canManage && (
          <Button
            type="button"
            variant="primary"
            size="md"
            loading={connecting}
            disabled={connecting || !status?.configured}
            onClick={() => startConnectFlow()}
          >
            <ExternalLink className="w-3.5 h-3.5" aria-hidden="true" />
            <span>{connecting ? 'Connecting Cloudflare...' : 'Connect Cloudflare'}</span>
          </Button>
        )}
      </div>

      {/* Disconnect vs Revoke Confirmation Dialog */}
      <ConfirmDialog
        open={Boolean(confirmAction)}
        onClose={() => setConfirmAction(null)}
        onConfirm={executeConfirmedAction}
        busy={busyAction !== null}
        variant={confirmAction?.kind === 'revoke' ? 'danger' : 'warning'}
        title={
          confirmAction?.kind === 'revoke'
            ? 'Revoke Cloudflare OAuth Authorization?'
            : 'Disconnect Cloudflare from ClareOS?'
        }
        message={
          confirmAction?.kind === 'revoke'
            ? 'This revokes your OAuth grant upstream at Cloudflare (dash.cloudflare.com/oauth2/revoke) and permanently wipes all encrypted tokens stored in ClareOS.'
            : 'This removes encrypted OAuth tokens from ClareOS and stops sync without revoking your grant upstream on Cloudflare. Your existing ClareOS projects and deployments are preserved.'
        }
        confirmLabel={confirmAction?.kind === 'revoke' ? 'Revoke Authorization' : 'Disconnect'}
      />
    </div>
  );
}

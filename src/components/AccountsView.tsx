import React, { useEffect, useMemo, useRef, useState } from 'react';
import {
  AlertTriangle,
  CheckCircle2,
  CheckSquare,
  Cloud,
  ExternalLink,
  KeyRound,
  Plus,
  RefreshCw,
  Search,
  ShieldCheck,
  Square,
  Star,
  Trash2,
  Upload,
  X,
  Zap,
} from 'lucide-react';
import { apiFetch, formatDateTime, formatRelativeTime } from '../lib/api';
import type { CloudflareAccount, Role } from '../types/api';
import { DocHelpButton } from './DocsView';
import { CloudflareOAuthPanel } from './integrations/CloudflareOAuthPanel';
import { StatusIndicator } from './StatusIndicator';
import { Button } from './ui/Button';
import { Card, MetricCard } from './ui/Card';
import { ConfirmDialog } from './ui/ConfirmDialog';
import { EmptyState } from './ui/EmptyState';
import { FeedbackBanner } from './ui/FeedbackBanner';
import { FormField, Input, Select, Textarea } from './ui/FormControls';
import { ModalDialog } from './ui/ModalDialog';
import { PageHeader } from './ui/PageHeader';
import { useToast } from './ui/ToastProvider';

interface AccountsViewProps {
  accounts: CloudflareAccount[];
  userRole: Role;
  onRefresh: () => Promise<void>;
  onOpenDoc?: (docPath: string, anchor?: string | null) => void;
  onOpenPermissions?: () => void;
}

function parseLabelsInput(raw: string): string[] {
  return Array.from(
    new Set(
      raw
        .split(',')
        .map((s) => s.trim())
        .filter((s) => s.length > 0 && s.length <= 40)
    )
  ).slice(0, 15);
}

function renderTokenHealthStatus(acct: CloudflareAccount) {
  const health = acct.tokenHealth;
  if (health === 'expired' || acct.status === 'expired') {
    return (
      <span className="inline-flex items-center gap-1 text-xs font-medium text-red-700 dark:text-red-400 whitespace-nowrap">
        <AlertTriangle className="w-3 h-3 shrink-0" />
        <span>Token Expired</span>
      </span>
    );
  }
  if (health === 'expiring_soon') {
    return (
      <span className="inline-flex items-center gap-1 text-xs font-medium text-amber-700 dark:text-amber-400 whitespace-nowrap">
        <AlertTriangle className="w-3 h-3 shrink-0" />
        <span>Expires &lt;24h</span>
      </span>
    );
  }
  if (health === 'error' || acct.status === 'error') {
    return (
      <span className="inline-flex items-center gap-1 text-xs font-medium text-red-700 dark:text-red-400 whitespace-nowrap">
        <AlertTriangle className="w-3 h-3 shrink-0" />
        <span>Verify Needed</span>
      </span>
    );
  }
  return (
    <span className="inline-flex items-center gap-1 text-xs font-medium text-emerald-700 dark:text-emerald-400 whitespace-nowrap">
      <CheckCircle2 className="w-3 h-3 shrink-0" />
      <span>Healthy</span>
    </span>
  );
}

export function AccountsView({
  accounts,
  userRole,
  onRefresh,
  onOpenDoc,
  onOpenPermissions,
}: AccountsViewProps) {
  const toast = useToast();
  const [search, setSearch] = useState('');
  const [statusFilter, setStatusFilter] = useState('');
  const [authFilter, setAuthFilter] = useState('');
  const [groupFilter, setGroupFilter] = useState('');
  const [sortBy, setSortBy] = useState<'account_name' | 'worker_count' | 'last_synced_at' | 'status'>('account_name');
  const [sortOrder, setSortOrder] = useState<'asc' | 'desc'>('asc');
  const [page, setPage] = useState(1);
  const pageSize = 15;

  const [selectedIds, setSelectedIds] = useState<Set<string>>(new Set());
  const [wizardOpen, setWizardOpen] = useState(false);
  const [wizardTab, setWizardTab] = useState<'api_token' | 'oauth'>('api_token');
  const [rotateAccount, setRotateAccount] = useState<CloudflareAccount | null>(null);
  const [bulkImportOpen, setBulkImportOpen] = useState(false);
  const [confirmDisconnectAccount, setConfirmDisconnectAccount] = useState<CloudflareAccount | null>(null);

  // Token / Edit form state
  const [accountName, setAccountName] = useState('');
  const [cfAccountId, setCfAccountId] = useState('');
  const [apiToken, setApiToken] = useState('');
  const [alias, setAlias] = useState('');
  const [accountGroup, setAccountGroup] = useState('');
  const [labelsInput, setLabelsInput] = useState('');
  const [isDefault, setIsDefault] = useState(false);
  const [wizardLoading, setWizardLoading] = useState(false);
  const [feedback, setFeedback] = useState<{ type: 'success' | 'error'; message: string } | null>(null);

  // Bulk import state
  const [bulkRawText, setBulkRawText] = useState('');
  const [bulkSyncOnImport, setBulkSyncOnImport] = useState(true);
  const [bulkResults, setBulkResults] = useState<
    Array<{ cfAccountId: string; accountName?: string; success: boolean; error?: string }> | null
  >(null);

  // OAuth config state
  const [oauthConfig, setOauthConfig] = useState<{
    configured: boolean;
    redirectUri: string | null;
    redirectUriOverridden?: boolean;
    scopes: string;
  } | null>(null);
  const expectedOAuthOriginRef = useRef<string | null>(null);

  const [busyAccountId, setBusyAccountId] = useState<string | null>(null);
  const [bulkSyncing, setBulkSyncing] = useState(false);

  // Quick Connect modal state
  const [quickConnectAccount, setQuickConnectAccount] = useState<CloudflareAccount | null>(null);
  const [quickConnectToken, setQuickConnectToken] = useState('');
  const [quickConnectLoading, setQuickConnectLoading] = useState(false);
  const [quickConnectStatus, setQuickConnectStatus] = useState<{
    type: 'success' | 'error' | 'info';
    message: string;
    oauthConfigured?: boolean;
    oauthUrl?: string;
    permissions?: string[];
  } | null>(null);

  const canModify = userRole !== 'viewer';
  const canDelete = userRole === 'org_admin' || userRole === 'super_admin';

  useEffect(() => {
    apiFetch<{
      configured: boolean;
      redirectUri: string | null;
      redirectUriOverridden?: boolean;
      scopes: string;
    }>('/api/accounts/oauth/config')
      .then(setOauthConfig)
      .catch(() => setOauthConfig(null));
  }, []);

  useEffect(() => {
    const handleMessage = (event: MessageEvent) => {
      const allowedOrigin =
        event.origin === window.location.origin ||
        (expectedOAuthOriginRef.current !== null && event.origin === expectedOAuthOriginRef.current);
      if (!allowedOrigin) {
        return;
      }
      if (
        event.data?.type === 'OAUTH_AUTH_SUCCESS' ||
        (event.data?.type === 'CLOUDFLARE_OAUTH_RESULT' && event.data?.success)
      ) {
        const msg = event.data.message || 'Cloudflare OAuth connected.';
        setFeedback({ type: 'success', message: msg });
        toast.success(msg);
        setWizardOpen(false);
        setQuickConnectAccount(null);
        setQuickConnectStatus(null);
        onRefresh();
      } else if (
        event.data?.type === 'OAUTH_AUTH_ERROR' ||
        (event.data?.type === 'CLOUDFLARE_OAUTH_RESULT' && event.data?.success === false)
      ) {
        setFeedback({ type: 'error', message: event.data.message || 'Cloudflare OAuth failed.' });
      }
    };
    window.addEventListener('message', handleMessage);
    return () => window.removeEventListener('message', handleMessage);
  }, [onRefresh, toast]);

  const availableGroups = useMemo(
    () =>
      Array.from(
        new Set(accounts.map((a) => a.accountGroup).filter((g): g is string => Boolean(g && g.trim())))
      ).sort(),
    [accounts]
  );

  const healthStats = useMemo(() => {
    const connected = accounts.filter((a) => a.status === 'connected').length;
    const issues = accounts.filter(
      (a) => a.status === 'error' || a.status === 'expired' || a.tokenHealth === 'expired' || a.tokenHealth === 'error'
    ).length;
    const expiringSoon = accounts.filter((a) => a.tokenHealth === 'expiring_soon').length;
    const defaultAcct = accounts.find((a) => a.isDefault) || null;
    return { total: accounts.length, connected, issues, expiringSoon, defaultAcct };
  }, [accounts]);

  const filtered = accounts
    .filter((a) => {
      if (statusFilter && a.status !== statusFilter) return false;
      if (authFilter && a.authType !== authFilter) return false;
      if (groupFilter && (a.accountGroup || '') !== groupFilter) return false;
      if (search) {
        const q = search.toLowerCase();
        const labelMatch = (a.labels || []).some((l) => l.toLowerCase().includes(q));
        return (
          a.accountName.toLowerCase().includes(q) ||
          a.cfAccountId.toLowerCase().includes(q) ||
          (a.alias || '').toLowerCase().includes(q) ||
          (a.accountGroup || '').toLowerCase().includes(q) ||
          labelMatch
        );
      }
      return true;
    })
    .sort((a, b) => {
      if (Boolean(a.isDefault) !== Boolean(b.isDefault)) {
        return a.isDefault ? -1 : 1;
      }
      let cmp = 0;
      if (sortBy === 'account_name') cmp = (a.alias || a.accountName).localeCompare(b.alias || b.accountName);
      else if (sortBy === 'worker_count') cmp = a.workerCount - b.workerCount;
      else if (sortBy === 'status') cmp = a.status.localeCompare(b.status);
      else if (sortBy === 'last_synced_at') {
        cmp = (a.lastSyncedAt || '').localeCompare(b.lastSyncedAt || '');
      }
      return sortOrder === 'asc' ? cmp : -cmp;
    });

  const totalPages = Math.max(1, Math.ceil(filtered.length / pageSize));
  const paged = filtered.slice((page - 1) * pageSize, page * pageSize);

  const hasActiveFilters = Boolean(search || statusFilter || authFilter || groupFilter);

  const clearFilters = () => {
    setSearch('');
    setStatusFilter('');
    setAuthFilter('');
    setGroupFilter('');
    setPage(1);
  };

  const toggleSelect = (id: string) => {
    setSelectedIds((prev) => {
      const next = new Set(prev);
      if (next.has(id)) next.delete(id);
      else next.add(id);
      return next;
    });
  };

  const toggleSelectAllPage = () => {
    const pageIds = paged.map((a) => a.id);
    const allSelected = pageIds.length > 0 && pageIds.every((id) => selectedIds.has(id));
    setSelectedIds((prev) => {
      const next = new Set(prev);
      if (allSelected) {
        pageIds.forEach((id) => next.delete(id));
      } else {
        pageIds.forEach((id) => next.add(id));
      }
      return next;
    });
  };

  const resetFormFields = () => {
    setAccountName('');
    setCfAccountId('');
    setApiToken('');
    setAlias('');
    setAccountGroup('');
    setLabelsInput('');
    setIsDefault(false);
  };

  const handleConnectToken = async (e: React.FormEvent) => {
    e.preventDefault();
    setWizardLoading(true);
    setFeedback(null);
    try {
      await apiFetch('/api/accounts/token', {
        method: 'POST',
        body: JSON.stringify({
          accountName: accountName.trim() || undefined,
          cfAccountId: cfAccountId.trim(),
          apiToken: apiToken.trim(),
          alias: alias.trim() || null,
          accountGroup: accountGroup.trim() || null,
          labels: parseLabelsInput(labelsInput),
          isDefault,
        }),
      });
      resetFormFields();
      setWizardOpen(false);
      const msg = 'Cloudflare account verified, encrypted, and synchronized.';
      setFeedback({ type: 'success', message: msg });
      toast.success(msg);
      await onRefresh();
    } catch (err) {
      setFeedback({ type: 'error', message: err instanceof Error ? err.message : 'Failed to connect account' });
    } finally {
      setWizardLoading(false);
    }
  };

  const handleSetDefault = async (acct: CloudflareAccount) => {
    setBusyAccountId(acct.id);
    setFeedback(null);
    try {
      await apiFetch(`/api/accounts/${acct.id}`, {
        method: 'PATCH',
        body: JSON.stringify({ isDefault: true }),
      });
      const msg = `"${acct.alias || acct.accountName}" is now your organization's default Cloudflare account.`;
      setFeedback({ type: 'success', message: msg });
      toast.success(msg);
      await onRefresh();
    } catch (err) {
      setFeedback({ type: 'error', message: err instanceof Error ? err.message : 'Failed to set default account' });
    } finally {
      setBusyAccountId(null);
    }
  };

  const handleBulkImportSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setWizardLoading(true);
    setBulkResults(null);
    setFeedback(null);
    try {
      const trimmed = bulkRawText.trim();
      let entries: Array<{
        accountName?: string;
        cfAccountId: string;
        apiToken: string;
        accountGroup?: string;
        alias?: string;
        labels?: string[];
      }> = [];

      if (trimmed.startsWith('[')) {
        const parsed = JSON.parse(trimmed);
        if (!Array.isArray(parsed)) throw new Error('JSON must be an array of account objects');
        entries = parsed;
      } else {
        const lines = trimmed
          .split(/\r?\n/)
          .map((l) => l.trim())
          .filter((l) => l && !l.startsWith('#'));
        entries = lines.map((line) => {
          const [namePart, idPart, tokenPart, groupPart, aliasPart, labelsPart] = line
            .split(',')
            .map((s) => s.trim());
          if (!idPart || !tokenPart) {
            throw new Error(`Invalid CSV line (need accountName,cfAccountId,apiToken): "${line}"`);
          }
          return {
            accountName: namePart || undefined,
            cfAccountId: idPart,
            apiToken: tokenPart,
            accountGroup: groupPart || undefined,
            alias: aliasPart || undefined,
            labels: labelsPart ? labelsPart.split('|').map((s) => s.trim()).filter(Boolean) : undefined,
          };
        });
      }

      if (entries.length === 0) {
        throw new Error('Provide at least one account row to import.');
      }

      const res = await apiFetch<{
        results: Array<{ cfAccountId: string; accountName?: string; success: boolean; error?: string }>;
      }>('/api/accounts/bulk-import', {
        method: 'POST',
        body: JSON.stringify({ accounts: entries, syncInventory: bulkSyncOnImport }),
      });

      setBulkResults(res.results);
      const ok = res.results.filter((r) => r.success).length;
      const fail = res.results.length - ok;
      setFeedback({
        type: fail === 0 ? 'success' : 'error',
        message: `Bulk import completed: ${ok} verified & connected, ${fail} failed.`,
      });
      await onRefresh();
    } catch (err) {
      setFeedback({ type: 'error', message: err instanceof Error ? err.message : 'Bulk import failed' });
    } finally {
      setWizardLoading(false);
    }
  };

  const handleTest = async (id: string) => {
    setBusyAccountId(id);
    setFeedback(null);
    try {
      const res = await apiFetch<{ success: boolean; permissions?: string[]; error?: string }>(
        `/api/accounts/${id}/test`,
        { method: 'POST' }
      );
      const msg = `Connection verified. Active permissions: ${(res.permissions || []).join(', ')}`;
      setFeedback({ type: 'success', message: msg });
      toast.success('Cloudflare credentials verified.');
      await onRefresh();
    } catch (err) {
      setFeedback({ type: 'error', message: err instanceof Error ? err.message : 'Test failed' });
      await onRefresh();
    } finally {
      setBusyAccountId(null);
    }
  };

  interface QuickConnectResponse {
    mode: 'refreshed' | 'reauth_oauth' | 'reauthenticated' | 'verified' | 'reauth_required';
    success: boolean;
    message?: string;
    error?: string;
    url?: string;
    redirectUri?: string;
    oauthConfigured?: boolean;
    permissions?: string[];
    account?: CloudflareAccount | null;
  }

  const getAccountsOAuthRedirectUri = () => {
    if (oauthConfig?.redirectUriOverridden && oauthConfig.redirectUri) {
      return oauthConfig.redirectUri;
    }
    return `${window.location.origin}/api/accounts/oauth/callback`;
  };

  const recordExpectedOAuthOrigin = (redirectUri?: string | null) => {
    if (!redirectUri) {
      expectedOAuthOriginRef.current = null;
      return;
    }
    try {
      expectedOAuthOriginRef.current = new URL(redirectUri).origin;
    } catch {
      expectedOAuthOriginRef.current = null;
    }
  };

  const handleQuickConnect = async (acct: CloudflareAccount) => {
    setBusyAccountId(acct.id);
    setFeedback(null);
    setQuickConnectToken('');
    setQuickConnectStatus(null);
    try {
      const redirectUri = getAccountsOAuthRedirectUri();
      const res = await apiFetch<QuickConnectResponse>(`/api/accounts/${acct.id}/quick-connect`, {
        method: 'POST',
        body: JSON.stringify({ mode: 'auto', redirectUri }),
      });

      if (res.mode === 'refreshed' && res.success) {
        const msg = res.message || `Refreshed credentials for "${acct.alias || acct.accountName}".`;
        setFeedback({ type: 'success', message: msg });
        toast.success(msg);
        await onRefresh();
        return;
      }

      if (res.mode === 'reauth_oauth' && res.url) {
        recordExpectedOAuthOrigin(res.redirectUri || redirectUri);
        const popup = window.open(res.url, 'cloudflare_oauth', 'width=640,height=740');
        if (!popup) {
          setQuickConnectAccount(res.account || acct);
          setQuickConnectStatus({
            type: 'error',
            message: 'Popup blocked by browser. Allow popups or use the OAuth link / API token fallback below.',
            oauthConfigured: res.oauthConfigured,
            oauthUrl: res.url,
          });
        } else {
          setFeedback({
            type: 'success',
            message: res.message || `Opened Cloudflare OAuth window for "${acct.alias || acct.accountName}".`,
          });
        }
        await onRefresh();
        return;
      }

      setQuickConnectAccount(res.account || acct);
      setQuickConnectStatus({
        type: res.success ? 'success' : 'error',
        message:
          res.error ||
          res.message ||
          (res.success ? 'Credentials verified.' : 'Re-authentication required for this account.'),
        oauthConfigured: res.oauthConfigured,
        permissions: res.permissions,
      });
      await onRefresh();
    } catch (err) {
      const msg = err instanceof Error ? err.message : 'Quick Connect failed';
      setQuickConnectAccount(acct);
      setQuickConnectStatus({
        type: 'error',
        message: msg,
        oauthConfigured: oauthConfig?.configured,
      });
      setFeedback({ type: 'error', message: msg });
    } finally {
      setBusyAccountId(null);
    }
  };

  const handleQuickConnectVerifyAgain = async () => {
    if (!quickConnectAccount) return;
    setQuickConnectLoading(true);
    try {
      const redirectUri = getAccountsOAuthRedirectUri();
      const res = await apiFetch<QuickConnectResponse>(
        `/api/accounts/${quickConnectAccount.id}/quick-connect`,
        {
          method: 'POST',
          body: JSON.stringify({ mode: 'refresh', redirectUri }),
        }
      );
      if (res.mode === 'reauth_oauth' && res.url) {
        recordExpectedOAuthOrigin(res.redirectUri || redirectUri);
        const popup = window.open(res.url, 'cloudflare_oauth', 'width=640,height=740');
        if (!popup) {
          setQuickConnectStatus({
            type: 'error',
            message: 'Popup was blocked by browser. Allow popups or paste a fresh API token below.',
            oauthConfigured: res.oauthConfigured,
            oauthUrl: res.url,
          });
        } else {
          setQuickConnectStatus({
            type: 'info',
            message: 'Complete authorization in the Cloudflare OAuth popup window.',
            oauthConfigured: res.oauthConfigured,
          });
        }
      } else {
        if (res.account) setQuickConnectAccount(res.account);
        const msg = res.error || res.message || (res.success ? 'Account credentials verified.' : 'Verification failed.');
        setQuickConnectStatus({
          type: res.success ? 'success' : 'error',
          message: msg,
          oauthConfigured: res.oauthConfigured,
          permissions: res.permissions,
        });
        if (res.success) {
          toast.success(msg);
          setFeedback({ type: 'success', message: msg });
        }
      }
      await onRefresh();
    } catch (err) {
      setQuickConnectStatus({
        type: 'error',
        message: err instanceof Error ? err.message : 'Refresh failed',
        oauthConfigured: oauthConfig?.configured,
      });
    } finally {
      setQuickConnectLoading(false);
    }
  };

  const handleQuickConnectSubmitToken = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!quickConnectAccount || !quickConnectToken.trim()) return;
    setQuickConnectLoading(true);
    try {
      const res = await apiFetch<QuickConnectResponse>(
        `/api/accounts/${quickConnectAccount.id}/quick-connect`,
        {
          method: 'POST',
          body: JSON.stringify({ apiToken: quickConnectToken.trim() }),
        }
      );
      const msg = res.message || 'Account re-authenticated and token encrypted.';
      setQuickConnectToken('');
      setQuickConnectAccount(null);
      setQuickConnectStatus(null);
      setFeedback({ type: 'success', message: msg });
      toast.success(msg);
      await onRefresh();
    } catch (err) {
      setQuickConnectStatus({
        type: 'error',
        message: err instanceof Error ? err.message : 'Re-authentication failed',
        oauthConfigured: oauthConfig?.configured,
      });
    } finally {
      setQuickConnectLoading(false);
    }
  };

  const handleQuickConnectOAuth = async () => {
    if (!quickConnectAccount) return;
    setQuickConnectLoading(true);
    try {
      const redirectUri = getAccountsOAuthRedirectUri();
      const res = await apiFetch<QuickConnectResponse>(
        `/api/accounts/${quickConnectAccount.id}/quick-connect`,
        {
          method: 'POST',
          body: JSON.stringify({ mode: 'oauth', redirectUri }),
        }
      );
      if (res.url) {
        recordExpectedOAuthOrigin(res.redirectUri || redirectUri);
        const popup = window.open(res.url, 'cloudflare_oauth', 'width=640,height=740');
        if (!popup) {
          setQuickConnectStatus({
            type: 'error',
            message: 'Popup blocked by browser. Allow popups to complete OAuth authorization.',
            oauthConfigured: true,
            oauthUrl: res.url,
          });
        } else {
          setQuickConnectStatus({
            type: 'info',
            message: 'Complete authorization in the Cloudflare OAuth popup window.',
            oauthConfigured: true,
          });
        }
      }
    } catch (err) {
      setQuickConnectStatus({
        type: 'error',
        message: err instanceof Error ? err.message : 'Unable to start OAuth re-authentication',
        oauthConfigured: oauthConfig?.configured,
      });
    } finally {
      setQuickConnectLoading(false);
    }
  };

  const handleSync = async (id: string) => {
    setBusyAccountId(id);
    setFeedback(null);
    try {
      const res = await apiFetch<{ result: { scriptsCount: number; accountName: string } }>(
        `/api/accounts/${id}/sync`,
        { method: 'POST' }
      );
      const msg = `Synchronized ${res.result.scriptsCount} Worker(s) from ${res.result.accountName}.`;
      setFeedback({ type: 'success', message: msg });
      toast.success(msg);
      await onRefresh();
    } catch (err) {
      setFeedback({ type: 'error', message: err instanceof Error ? err.message : 'Sync failed' });
      await onRefresh();
    } finally {
      setBusyAccountId(null);
    }
  };

  const handleBulkSync = async () => {
    if (selectedIds.size === 0) return;
    setBulkSyncing(true);
    setFeedback(null);
    try {
      const res = await apiFetch<{ results: Array<{ success: boolean; accountName: string; error?: string }> }>(
        '/api/workers/sync',
        {
          method: 'POST',
          body: JSON.stringify({ accountIds: Array.from(selectedIds) }),
        }
      );
      const ok = res.results.filter((r) => r.success).length;
      const fail = res.results.length - ok;
      setFeedback({
        type: fail === 0 ? 'success' : 'error',
        message: `Bulk sync finished: ${ok} succeeded, ${fail} failed.`,
      });
      await onRefresh();
    } catch (err) {
      setFeedback({ type: 'error', message: err instanceof Error ? err.message : 'Bulk sync failed' });
    } finally {
      setBulkSyncing(false);
    }
  };

  const executeDisconnect = async () => {
    if (!confirmDisconnectAccount) return;
    const acct = confirmDisconnectAccount;
    setBusyAccountId(acct.id);
    setFeedback(null);
    try {
      await apiFetch(`/api/accounts/${acct.id}`, { method: 'DELETE' });
      const msg = `Disconnected account "${acct.accountName}".`;
      setFeedback({ type: 'success', message: msg });
      toast.success(msg);
      setSelectedIds((prev) => {
        const next = new Set(prev);
        next.delete(acct.id);
        return next;
      });
      setConfirmDisconnectAccount(null);
      await onRefresh();
    } catch (err) {
      setFeedback({ type: 'error', message: err instanceof Error ? err.message : 'Disconnect failed' });
    } finally {
      setBusyAccountId(null);
    }
  };

  const handleRotateSave = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!rotateAccount) return;
    setWizardLoading(true);
    setFeedback(null);
    try {
      await apiFetch(`/api/accounts/${rotateAccount.id}`, {
        method: 'PATCH',
        body: JSON.stringify({
          accountName: accountName.trim() || undefined,
          apiToken: apiToken.trim() || undefined,
          alias: alias.trim() || null,
          accountGroup: accountGroup.trim() || null,
          labels: parseLabelsInput(labelsInput),
          isDefault,
        }),
      });
      setRotateAccount(null);
      resetFormFields();
      const msg = 'Account details, metadata, and credentials updated.';
      setFeedback({ type: 'success', message: msg });
      toast.success(msg);
      await onRefresh();
    } catch (err) {
      setFeedback({ type: 'error', message: err instanceof Error ? err.message : 'Update failed' });
    } finally {
      setWizardLoading(false);
    }
  };

  const allOnPageSelected = paged.length > 0 && paged.every((a) => selectedIds.has(a.id));

  return (
    <div className="space-y-6">
      <PageHeader
        eyebrow="Control Plane"
        title="Cloudflare Multi-Account Center"
        description="Organize accounts into environment groups, assign aliases and tags, monitor token health, and bulk import credentials."
        actions={
          <>
            <DocHelpButton
              label="Account Guide"
              onClick={onOpenDoc ? () => onOpenDoc('tutorials/connect-cloudflare.md') : undefined}
            />
            {onOpenPermissions && (
              <Button variant="outline" size="md" onClick={onOpenPermissions}>
                <KeyRound className="w-3.5 h-3.5" aria-hidden="true" />
                <span>OAuth Permissions</span>
              </Button>
            )}
            {selectedIds.size > 0 && canModify && (
              <div className="flex items-center gap-2">
                <Button
                  variant="outline"
                  size="md"
                  onClick={handleBulkSync}
                  disabled={bulkSyncing}
                  loading={bulkSyncing}
                >
                  {!bulkSyncing && <RefreshCw className="w-3.5 h-3.5" aria-hidden="true" />}
                  <span>Sync Selected ({selectedIds.size})</span>
                </Button>
                <Button variant="ghost" size="md" onClick={() => setSelectedIds(new Set())}>
                  Clear Selection
                </Button>
              </div>
            )}
            {canModify && (
              <>
                <Button
                  variant="outline"
                  size="md"
                  onClick={() => {
                    setBulkImportOpen(true);
                    setBulkResults(null);
                    setFeedback(null);
                  }}
                >
                  <Upload className="w-3.5 h-3.5" aria-hidden="true" />
                  <span>Bulk Import</span>
                </Button>
                <Button
                  variant="primary"
                  size="md"
                  onClick={() => {
                    resetFormFields();
                    setWizardOpen(true);
                    setFeedback(null);
                  }}
                >
                  <Plus className="w-3.5 h-3.5" aria-hidden="true" />
                  <span>Connect Account</span>
                </Button>
              </>
            )}
          </>
        }
      />

      {/* Multi-Account Health KPI Strip */}
      <div className="grid grid-cols-2 lg:grid-cols-4 gap-4">
        <MetricCard
          label="Connected Accounts"
          value={`${healthStats.connected} / ${healthStats.total}`}
          variant="emerald"
          icon={CheckCircle2}
          hint="Verified credentials"
        />
        <MetricCard
          label="Token Attention"
          value={healthStats.issues}
          variant={healthStats.issues > 0 ? 'rose' : healthStats.expiringSoon > 0 ? 'amber' : 'emerald'}
          icon={AlertTriangle}
          hint={healthStats.expiringSoon > 0 ? `${healthStats.expiringSoon} expiring within 24h` : 'All tokens healthy'}
        />
        <MetricCard
          label="Environment Groups"
          value={availableGroups.length}
          variant="indigo"
          icon={Cloud}
          hint="Organized deployment tiers"
        />
        <MetricCard
          label="Default Target Account"
          value={healthStats.defaultAcct ? healthStats.defaultAcct.alias || healthStats.defaultAcct.accountName : 'Unset'}
          variant="orange"
          icon={Star}
          hint="Primary fallback account"
        />
      </div>

      {feedback && (
        <FeedbackBanner
          variant={feedback.type}
          message={feedback.message}
          onDismiss={() => setFeedback(null)}
        />
      )}

      {/* Search & Filters Toolbar */}
      <Card variant="neutral" padding="sm" className="flex flex-wrap items-center gap-3">
        <div className="relative w-full sm:flex-1 sm:min-w-[220px]">
          <Search className="w-4 h-4 text-zinc-400 absolute left-3 top-1/2 -translate-y-1/2 pointer-events-none" aria-hidden="true" />
          <Input
            type="text"
            aria-label="Search accounts"
            value={search}
            onChange={(e) => {
              setSearch(e.target.value);
              setPage(1);
            }}
            placeholder="Search name, alias, tag, group, or 32-char Account ID..."
            className="pl-9 pr-8"
          />
          {search && (
            <button
              type="button"
              onClick={() => {
                setSearch('');
                setPage(1);
              }}
              aria-label="Clear search"
              className="absolute right-2 top-1/2 -translate-y-1/2 p-1 text-zinc-400 hover:text-zinc-700 dark:hover:text-zinc-200"
            >
              <X className="w-3.5 h-3.5" />
            </button>
          )}
        </div>

        {availableGroups.length > 0 && (
          <Select
            aria-label="Filter by environment group"
            value={groupFilter}
            onChange={(e) => {
              setGroupFilter(e.target.value);
              setPage(1);
            }}
            className="w-full sm:w-auto sm:min-w-[140px]"
          >
            <option value="">All Groups</option>
            {availableGroups.map((g) => (
              <option key={g} value={g}>
                Group: {g}
              </option>
            ))}
          </Select>
        )}

        <Select
          aria-label="Filter by account status"
          value={statusFilter}
          onChange={(e) => {
            setStatusFilter(e.target.value);
            setPage(1);
          }}
          className="w-full sm:w-auto sm:min-w-[130px]"
        >
          <option value="">All Statuses</option>
          <option value="connected">Connected</option>
          <option value="error">Error</option>
          <option value="expired">Expired</option>
          <option value="disconnected">Disconnected</option>
        </Select>

        <Select
          aria-label="Filter by authentication method"
          value={authFilter}
          onChange={(e) => {
            setAuthFilter(e.target.value);
            setPage(1);
          }}
          className="w-full sm:w-auto sm:min-w-[130px]"
        >
          <option value="">All Auth Types</option>
          <option value="api_token">API Token</option>
          <option value="oauth">OAuth 2.0</option>
        </Select>

        <Select
          aria-label="Sort accounts"
          value={`${sortBy}:${sortOrder}`}
          onChange={(e) => {
            const [col, ord] = e.target.value.split(':') as [typeof sortBy, 'asc' | 'desc'];
            setSortBy(col);
            setSortOrder(ord);
          }}
          className="w-full sm:w-auto sm:min-w-[140px]"
        >
          <option value="account_name:asc">Name (A–Z)</option>
          <option value="account_name:desc">Name (Z–A)</option>
          <option value="worker_count:desc">Workers (High–Low)</option>
          <option value="last_synced_at:desc">Recently Synced</option>
          <option value="status:asc">Status</option>
        </Select>
      </Card>

      {/* Accounts Table */}
      <Card variant="neutral" padding="none" className="overflow-hidden">
        {paged.length === 0 ? (
          <EmptyState
            icon={Cloud}
            title={accounts.length === 0 ? 'No Cloudflare accounts connected' : 'No accounts match your filters'}
            description={
              accounts.length === 0
                ? 'Connect an API token or authorize via Cloudflare OAuth to manage Workers, resources, and bulk deployments.'
                : 'Adjust or clear your active search and filter criteria to view connected accounts.'
            }
            action={
              hasActiveFilters ? (
                <Button variant="outline" size="md" onClick={clearFilters}>
                  Clear Filters
                </Button>
              ) : canModify ? (
                <Button
                  variant="primary"
                  size="md"
                  onClick={() => {
                    resetFormFields();
                    setWizardOpen(true);
                  }}
                >
                  <Plus className="w-3.5 h-3.5" aria-hidden="true" />
                  <span>Connect Account</span>
                </Button>
              ) : undefined
            }
          />
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left border-collapse">
              <thead>
                <tr className="border-b border-zinc-200 dark:border-zinc-800 bg-zinc-50/80 dark:bg-zinc-950/60 text-xs font-medium text-zinc-500 dark:text-zinc-400">
                  <th className="py-3 px-3 sm:px-4 w-10">
                    <button
                      type="button"
                      onClick={toggleSelectAllPage}
                      aria-label={allOnPageSelected ? 'Deselect all on page' : 'Select all on page'}
                      aria-pressed={allOnPageSelected}
                      className="p-1 rounded hover:bg-zinc-200/70 dark:hover:bg-zinc-800 transition-colors"
                    >
                      {allOnPageSelected ? (
                        <CheckSquare className="w-4 h-4 text-orange-600 dark:text-orange-400" />
                      ) : (
                        <Square className="w-4 h-4 text-zinc-400" />
                      )}
                    </button>
                  </th>
                  <th className="py-3 px-3 sm:px-4">Account &amp; Organization</th>
                  <th className="hidden lg:table-cell py-3 px-4">Account ID</th>
                  <th className="hidden md:table-cell py-3 px-4">Credentials &amp; Health</th>
                  <th className="py-3 px-3 sm:px-4">Status</th>
                  <th className="hidden xl:table-cell py-3 px-4">Last Sync</th>
                  <th className="hidden sm:table-cell py-3 px-4 text-right">Workers</th>
                  <th className="py-3 px-3 sm:px-4 text-right">Actions</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-zinc-100 dark:divide-zinc-800/80 text-xs">
                {paged.map((acct) => (
                  <tr key={acct.id} className="hover:bg-zinc-50/90 dark:hover:bg-zinc-800/40 transition-colors">
                    <td className="py-3 px-3 sm:px-4">
                      <button
                        type="button"
                        onClick={() => toggleSelect(acct.id)}
                        aria-label={`Select ${acct.accountName}`}
                        aria-pressed={selectedIds.has(acct.id)}
                        className="p-1 rounded hover:bg-zinc-200/70 dark:hover:bg-zinc-800 transition-colors"
                      >
                        {selectedIds.has(acct.id) ? (
                          <CheckSquare className="w-4 h-4 text-orange-600 dark:text-orange-400" />
                        ) : (
                          <Square className="w-4 h-4 text-zinc-400" />
                        )}
                      </button>
                    </td>
                    <td className="py-3 px-3 sm:px-4 min-w-0">
                      <div className="flex flex-wrap items-center gap-1.5">
                        <span className="font-medium text-zinc-950 dark:text-zinc-50">
                          {acct.alias || acct.accountName}
                        </span>
                        {acct.alias && acct.alias !== acct.accountName && (
                          <span className="text-[11px] text-zinc-500 dark:text-zinc-400">({acct.accountName})</span>
                        )}
                        {acct.isDefault && (
                          <span className="inline-flex items-center gap-1 text-[11px] font-semibold text-amber-600 dark:text-amber-400">
                            <span aria-hidden="true">·</span>
                            <Star className="w-3 h-3 fill-current" />
                            <span>Default</span>
                          </span>
                        )}
                      </div>
                      {(acct.accountGroup || (acct.labels && acct.labels.length > 0)) && (
                        <div className="flex flex-wrap items-center gap-1.5 mt-1 text-[11px] text-zinc-500 dark:text-zinc-400">
                          {acct.accountGroup && <span>{acct.accountGroup}</span>}
                          {acct.accountGroup && acct.labels && acct.labels.length > 0 && (
                            <span aria-hidden="true">·</span>
                          )}
                          {acct.labels && acct.labels.length > 0 && (
                            <span>{acct.labels.join(', ')}</span>
                          )}
                        </div>
                      )}
                      <div className="md:hidden mt-1 flex flex-wrap items-center gap-1.5 text-[11px] text-zinc-500 dark:text-zinc-400 font-mono">
                        <span>{acct.authType === 'api_token' ? 'Token' : 'OAuth'}</span>
                        <span aria-hidden="true">·</span>
                        <span>{acct.workerCount} workers</span>
                        <span aria-hidden="true">·</span>
                        <span>{acct.cfAccountId.slice(0, 8)}...</span>
                      </div>
                      {acct.statusMessage && (
                        <div className="text-[11px] text-zinc-500 dark:text-zinc-400 truncate max-w-[260px] mt-0.5">
                          {acct.statusMessage}
                        </div>
                      )}
                    </td>
                    <td className="hidden lg:table-cell py-3 px-4 font-mono tabular-nums text-zinc-600 dark:text-zinc-300 whitespace-nowrap">
                      {acct.cfAccountId}
                    </td>
                    <td className="hidden md:table-cell py-3 px-4 text-zinc-600 dark:text-zinc-300 space-y-1 whitespace-nowrap">
                      <div className="flex items-center gap-2">
                        <span>{acct.authType === 'api_token' ? 'API Token' : 'Cloudflare OAuth'}</span>
                        <span aria-hidden="true" className="text-zinc-300 dark:text-zinc-700">·</span>
                        {renderTokenHealthStatus(acct)}
                      </div>
                      <div className="text-[11px] text-zinc-400 dark:text-zinc-500 font-mono">
                        AES-256-GCM · {acct.keyVersion}
                        {acct.tokenExpiresAt ? ` · exp ${formatRelativeTime(acct.tokenExpiresAt)}` : ''}
                      </div>
                    </td>
                    <td className="py-3 px-3 sm:px-4">
                      <StatusIndicator status={acct.status} />
                    </td>
                    <td className="hidden xl:table-cell py-3 px-4 font-mono tabular-nums text-zinc-500 dark:text-zinc-400 whitespace-nowrap">
                      <div>{formatRelativeTime(acct.lastSyncedAt)}</div>
                      {acct.lastSyncedAt && (
                        <div className="text-[11px]">{formatDateTime(acct.lastSyncedAt)}</div>
                      )}
                    </td>
                    <td className="hidden sm:table-cell py-3 px-4 text-right font-mono tabular-nums font-medium text-zinc-950 dark:text-zinc-50">
                      {acct.workerCount}
                    </td>
                    <td className="py-3 px-4">
                      <div className="flex items-center justify-end gap-1.5">
                        {canModify && (
                          <>
                            {!acct.isDefault && acct.status === 'connected' && (
                              <button
                                type="button"
                                onClick={() => handleSetDefault(acct)}
                                disabled={busyAccountId === acct.id}
                                title="Set as default account"
                                aria-label={`Set ${acct.accountName} as default account`}
                                className="min-h-[30px] min-w-[30px] inline-flex items-center justify-center rounded-md border border-zinc-200 dark:border-zinc-800 bg-white dark:bg-zinc-900 hover:bg-zinc-100 dark:hover:bg-zinc-800 text-zinc-500 hover:text-amber-600 dark:hover:text-amber-400 disabled:opacity-50 transition-colors"
                              >
                                <Star className="w-3.5 h-3.5" />
                              </button>
                            )}
                            <button
                              type="button"
                              onClick={() => handleQuickConnect(acct)}
                              disabled={busyAccountId === acct.id}
                              title="Quick Connect: refresh token or re-authenticate this account"
                              aria-label={`Quick Connect ${acct.accountName}`}
                              className="min-h-[30px] px-2.5 py-1 inline-flex items-center gap-1 rounded-md border border-zinc-200 dark:border-zinc-700 bg-white dark:bg-zinc-900 hover:bg-zinc-100 dark:hover:bg-zinc-800 text-zinc-800 dark:text-zinc-200 font-medium whitespace-nowrap shrink-0 disabled:opacity-50 transition-colors"
                            >
                              <Zap className="w-3.5 h-3.5 text-orange-600 dark:text-orange-400 shrink-0" aria-hidden="true" />
                              <span>Quick Connect</span>
                            </button>
                            <button
                              type="button"
                              onClick={() => handleTest(acct.id)}
                              disabled={busyAccountId === acct.id}
                              title="Verify credentials & permissions"
                              className="min-h-[30px] px-2.5 py-1 rounded-md border border-zinc-200 dark:border-zinc-800 bg-white dark:bg-zinc-900 hover:bg-zinc-100 dark:hover:bg-zinc-800 text-zinc-700 dark:text-zinc-200 font-medium whitespace-nowrap disabled:opacity-50 transition-colors"
                            >
                              Test
                            </button>
                            <button
                              type="button"
                              onClick={() => handleSync(acct.id)}
                              disabled={busyAccountId === acct.id}
                              title="Synchronize Worker inventory"
                              className="min-h-[30px] px-2.5 py-1 rounded-md border border-zinc-200 dark:border-zinc-800 bg-white dark:bg-zinc-900 hover:bg-zinc-100 dark:hover:bg-zinc-800 text-zinc-700 dark:text-zinc-200 font-medium whitespace-nowrap disabled:opacity-50 transition-colors"
                            >
                              Sync
                            </button>
                            <button
                              type="button"
                              onClick={() => {
                                setRotateAccount(acct);
                                setAccountName(acct.accountName);
                                setAlias(acct.alias || '');
                                setAccountGroup(acct.accountGroup || '');
                                setLabelsInput((acct.labels || []).join(', '));
                                setIsDefault(Boolean(acct.isDefault));
                                setApiToken('');
                              }}
                              title="Edit alias, group, tags, or rotate API token"
                              aria-label={`Edit or rotate token for ${acct.accountName}`}
                              className="min-h-[30px] min-w-[30px] inline-flex items-center justify-center rounded-md border border-zinc-200 dark:border-zinc-800 bg-white dark:bg-zinc-900 hover:bg-zinc-100 dark:hover:bg-zinc-800 text-zinc-600 dark:text-zinc-300 transition-colors"
                            >
                              <KeyRound className="w-3.5 h-3.5" />
                            </button>
                          </>
                        )}
                        {canDelete && (
                          <button
                            type="button"
                            onClick={() => setConfirmDisconnectAccount(acct)}
                            disabled={busyAccountId === acct.id}
                            title="Disconnect account"
                            aria-label={`Disconnect ${acct.accountName}`}
                            className="min-h-[30px] min-w-[30px] inline-flex items-center justify-center rounded-md border border-zinc-200 dark:border-zinc-800 bg-white dark:bg-zinc-900 hover:bg-red-50 dark:hover:bg-red-950/40 text-red-600 dark:text-red-400 disabled:opacity-50 transition-colors"
                          >
                            <Trash2 className="w-3.5 h-3.5" />
                          </button>
                        )}
                      </div>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}

        {totalPages > 1 && (
          <div className="px-4 py-3 border-t border-zinc-200/80 dark:border-zinc-800 bg-zinc-50/70 dark:bg-zinc-950/50 flex items-center justify-between text-xs text-zinc-500 dark:text-zinc-400">
            <span className="font-mono tabular-nums">
              Page {page} of {totalPages} ({filtered.length} accounts)
            </span>
            <div className="flex items-center gap-2">
              <button
                type="button"
                disabled={page <= 1}
                onClick={() => setPage((p) => p - 1)}
                className="min-h-[30px] px-3 py-1 rounded-md border border-zinc-200 dark:border-zinc-800 bg-white dark:bg-zinc-900 text-zinc-700 dark:text-zinc-200 hover:bg-zinc-50 dark:hover:bg-zinc-800 disabled:opacity-40 transition-colors"
              >
                Previous
              </button>
              <button
                type="button"
                disabled={page >= totalPages}
                onClick={() => setPage((p) => p + 1)}
                className="min-h-[30px] px-3 py-1 rounded-md border border-zinc-200 dark:border-zinc-800 bg-white dark:bg-zinc-900 text-zinc-700 dark:text-zinc-200 hover:bg-zinc-50 dark:hover:bg-zinc-800 disabled:opacity-40 transition-colors"
              >
                Next
              </button>
            </div>
          </div>
        )}
      </Card>

      {/* Disconnect Account Confirmation */}
      <ConfirmDialog
        open={Boolean(confirmDisconnectAccount)}
        onClose={() => setConfirmDisconnectAccount(null)}
        onConfirm={executeDisconnect}
        variant="danger"
        title="Disconnect Cloudflare Account"
        message="Are you sure you want to disconnect this account and remove its encrypted credentials from ClareOS?"
        detail={
          confirmDisconnectAccount
            ? `${confirmDisconnectAccount.alias || confirmDisconnectAccount.accountName} (${confirmDisconnectAccount.cfAccountId})`
            : undefined
        }
        confirmLabel="Disconnect Account"
        busy={busyAccountId === confirmDisconnectAccount?.id}
      />

      {/* Connect Account Wizard Modal */}
      <ModalDialog
        open={wizardOpen}
        onClose={() => setWizardOpen(false)}
        title="Connect Cloudflare Account"
        subtitle="Authenticate using a scoped Cloudflare API Token or OAuth 2.0 PKCE."
        maxWidthClass="max-w-lg"
        preventClose={wizardLoading}
      >
        <div className="space-y-5">
          <div role="tablist" className="flex items-center gap-1 p-1 bg-zinc-100/90 dark:bg-zinc-950 border border-zinc-200/90 dark:border-zinc-800 rounded-lg">
            <button
              type="button"
              role="tab"
              aria-selected={wizardTab === 'api_token'}
              onClick={() => setWizardTab('api_token')}
              className={`flex-1 min-h-[32px] py-1.5 px-3 text-xs font-medium rounded-md transition-colors ${
                wizardTab === 'api_token'
                  ? 'bg-white dark:bg-zinc-800 text-zinc-950 dark:text-zinc-50 shadow-xs ring-1 ring-zinc-200/70 dark:ring-zinc-700/70'
                  : 'text-zinc-600 dark:text-zinc-400 hover:text-zinc-950 dark:hover:text-zinc-100'
              }`}
            >
              API Token Wizard
            </button>
            <button
              type="button"
              role="tab"
              aria-selected={wizardTab === 'oauth'}
              onClick={() => setWizardTab('oauth')}
              className={`flex-1 min-h-[32px] py-1.5 px-3 text-xs font-medium rounded-md transition-colors ${
                wizardTab === 'oauth'
                  ? 'bg-white dark:bg-zinc-800 text-zinc-950 dark:text-zinc-50 shadow-xs ring-1 ring-zinc-200/70 dark:ring-zinc-700/70'
                  : 'text-zinc-600 dark:text-zinc-400 hover:text-zinc-950 dark:hover:text-zinc-100'
              }`}
            >
              Cloudflare OAuth 2.0
            </button>
          </div>

          {wizardTab === 'api_token' ? (
            <form onSubmit={handleConnectToken} className="space-y-4">
              <Card variant="compact" padding="sm" className="text-xs text-zinc-600 dark:text-zinc-300 space-y-1">
                <div className="flex items-center gap-1.5 font-semibold text-zinc-950 dark:text-zinc-50">
                  <ShieldCheck className="w-3.5 h-3.5 text-orange-600 dark:text-orange-400" />
                  <span>Required Cloudflare API Token Permissions</span>
                </div>
                <p>
                  Create a scoped token in Cloudflare Dashboard with{' '}
                  <span className="font-mono text-zinc-950 dark:text-zinc-100">Account Settings:Read</span> and{' '}
                  <span className="font-mono text-zinc-950 dark:text-zinc-100">Workers Scripts:Edit</span>.
                </p>
              </Card>

              <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                <FormField id="connect-display-name" label="Display Name">
                  <Input
                    id="connect-display-name"
                    type="text"
                    value={accountName}
                    onChange={(e) => setAccountName(e.target.value)}
                    placeholder="Production EU Account"
                  />
                </FormField>
                <FormField id="connect-alias" label="Friendly Alias (Optional)">
                  <Input
                    id="connect-alias"
                    type="text"
                    value={alias}
                    onChange={(e) => setAlias(e.target.value)}
                    placeholder="eu-edge-primary"
                  />
                </FormField>
              </div>

              <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                <FormField id="connect-group" label="Environment Group">
                  <Input
                    id="connect-group"
                    type="text"
                    value={accountGroup}
                    onChange={(e) => setAccountGroup(e.target.value)}
                    placeholder="production / staging / sandbox"
                  />
                </FormField>
                <FormField id="connect-labels" label="Labels (comma-separated)">
                  <Input
                    id="connect-labels"
                    type="text"
                    value={labelsInput}
                    onChange={(e) => setLabelsInput(e.target.value)}
                    placeholder="eu-west, critical, tier-1"
                  />
                </FormField>
              </div>

              <FormField id="connect-cf-id" label="Cloudflare Account ID (32-character hex)" required>
                <Input
                  id="connect-cf-id"
                  type="text"
                  required
                  mono
                  pattern="[a-fA-F0-9]{32}"
                  value={cfAccountId}
                  onChange={(e) => setCfAccountId(e.target.value)}
                  placeholder="e.g. 01a2b3c4d5e6f7a8b9c0d1e2f3a4b5c6"
                />
              </FormField>

              <FormField id="connect-api-token" label="API Token (encrypted at rest via AES-256-GCM)" required>
                <Input
                  id="connect-api-token"
                  type="password"
                  required
                  mono
                  value={apiToken}
                  onChange={(e) => setApiToken(e.target.value)}
                  placeholder="Paste Cloudflare API Token"
                />
              </FormField>

              <label className="inline-flex items-center gap-2 text-xs text-zinc-700 dark:text-zinc-300 cursor-pointer">
                <input
                  type="checkbox"
                  checked={isDefault}
                  onChange={(e) => setIsDefault(e.target.checked)}
                  className="rounded border-zinc-300 dark:border-zinc-700 accent-orange-600"
                />
                <span>Set as organization default account</span>
              </label>

              <div className="flex justify-end gap-2 pt-3 border-t border-zinc-200 dark:border-zinc-800">
                <Button variant="outline" size="md" onClick={() => setWizardOpen(false)}>
                  Cancel
                </Button>
                <Button type="submit" variant="primary" size="md" loading={wizardLoading}>
                  {wizardLoading ? 'Verifying with Cloudflare...' : 'Verify & Connect'}
                </Button>
              </div>
            </form>
          ) : (
            <div className="space-y-4">
              <CloudflareOAuthPanel
                canManage={canModify}
                compact
                onConnectionChanged={onRefresh}
                onSuccessClose={() => setWizardOpen(false)}
                onOpenPermissions={() => {
                  setWizardOpen(false);
                  onOpenPermissions?.();
                }}
              />
              <div className="flex justify-end pt-2 border-t border-zinc-200 dark:border-zinc-800">
                <Button variant="outline" size="md" onClick={() => setWizardOpen(false)}>
                  Close
                </Button>
              </div>
            </div>
          )}
        </div>
      </ModalDialog>

      {/* Bulk Account Import Modal */}
      <ModalDialog
        open={bulkImportOpen}
        onClose={() => setBulkImportOpen(false)}
        title="Bulk Import Cloudflare Accounts (CSV or JSON)"
        subtitle="Verify, encrypt, and import up to 50 Cloudflare accounts in a single operation."
        maxWidthClass="max-w-2xl"
        preventClose={wizardLoading}
      >
        <form onSubmit={handleBulkImportSubmit} className="space-y-4 text-xs">
          <Card variant="compact" padding="sm" className="text-zinc-600 dark:text-zinc-400 space-y-1">
            <div className="font-medium text-zinc-900 dark:text-zinc-100">Supported Formats (up to 50 accounts per batch):</div>
            <div>
              CSV: <code className="font-mono">accountName,cfAccountId,apiToken,accountGroup,alias,tag1|tag2</code>
            </div>
            <div>
              JSON: <code className="font-mono">{'[{"accountName":"Prod","cfAccountId":"...","apiToken":"...","accountGroup":"production"}]'}</code>
            </div>
          </Card>

          <Textarea
            rows={7}
            required
            mono
            aria-label="Bulk import CSV or JSON entries"
            value={bulkRawText}
            onChange={(e) => setBulkRawText(e.target.value)}
            placeholder={'Prod US,01a2b3c4d5e6f7a8b9c0d1e2f3a4b5c6,cf_token_here,production,us-east,edge|primary\nStaging EU,fedcba9876543210fedcba9876543210,cf_token_here,staging,eu-west,qa'}
          />

          <label className="inline-flex items-center gap-2 text-xs text-zinc-700 dark:text-zinc-300 cursor-pointer">
            <input
              type="checkbox"
              checked={bulkSyncOnImport}
              onChange={(e) => setBulkSyncOnImport(e.target.checked)}
              className="rounded border-zinc-300 dark:border-zinc-700 accent-orange-600"
            />
            <span>Automatically synchronize Worker inventory after verification</span>
          </label>

          {bulkResults && (
            <div className="max-h-40 overflow-y-auto border border-zinc-200 dark:border-zinc-800 rounded-lg divide-y divide-zinc-100 dark:divide-zinc-800/80">
              {bulkResults.map((r, i) => (
                <div key={`${r.cfAccountId}-${i}`} className="px-3 py-2 flex items-center justify-between gap-2">
                  <span className="font-mono text-[11px] truncate">
                    {r.accountName || r.cfAccountId} ({r.cfAccountId.slice(0, 8)})
                  </span>
                  {r.success ? (
                    <span className="text-emerald-600 dark:text-emerald-400 font-medium">Verified</span>
                  ) : (
                    <span className="text-red-600 dark:text-red-400 truncate max-w-[260px]">{r.error}</span>
                  )}
                </div>
              ))}
            </div>
          )}

          <div className="flex justify-end gap-2 pt-3 border-t border-zinc-200 dark:border-zinc-800">
            <Button variant="outline" size="md" onClick={() => setBulkImportOpen(false)}>
              Close
            </Button>
            <Button type="submit" variant="primary" size="md" loading={wizardLoading}>
              {wizardLoading ? 'Verifying Batch...' : 'Verify & Import Accounts'}
            </Button>
          </div>
        </form>
      </ModalDialog>

      {/* Rotate Token / Edit Metadata Modal */}
      <ModalDialog
        open={Boolean(rotateAccount)}
        onClose={() => setRotateAccount(null)}
        title="Edit Account & Credentials"
        subtitle={rotateAccount ? `${rotateAccount.cfAccountId}` : undefined}
        maxWidthClass="max-w-md"
        preventClose={wizardLoading}
      >
        <form onSubmit={handleRotateSave} className="space-y-4 text-xs">
          <FormField id="edit-acct-name" label="Account Name" required>
            <Input
              id="edit-acct-name"
              type="text"
              required
              value={accountName}
              onChange={(e) => setAccountName(e.target.value)}
            />
          </FormField>
          <div className="grid grid-cols-2 gap-3">
            <FormField id="edit-acct-alias" label="Alias">
              <Input
                id="edit-acct-alias"
                type="text"
                value={alias}
                onChange={(e) => setAlias(e.target.value)}
                placeholder="eu-prod-01"
              />
            </FormField>
            <FormField id="edit-acct-group" label="Group">
              <Input
                id="edit-acct-group"
                type="text"
                value={accountGroup}
                onChange={(e) => setAccountGroup(e.target.value)}
                placeholder="production"
              />
            </FormField>
          </div>
          <FormField id="edit-acct-labels" label="Labels (comma-separated)">
            <Input
              id="edit-acct-labels"
              type="text"
              value={labelsInput}
              onChange={(e) => setLabelsInput(e.target.value)}
              placeholder="edge, primary, eu"
            />
          </FormField>
          <FormField
            id="edit-acct-token"
            label="New API Token"
            hint="Leave blank to keep the existing encrypted token."
          >
            <Input
              id="edit-acct-token"
              type="password"
              mono
              value={apiToken}
              onChange={(e) => setApiToken(e.target.value)}
              placeholder="Enter replacement API token"
            />
          </FormField>
          <label className="inline-flex items-center gap-2 text-xs text-zinc-700 dark:text-zinc-300 cursor-pointer">
            <input
              type="checkbox"
              checked={isDefault}
              onChange={(e) => setIsDefault(e.target.checked)}
              className="rounded border-zinc-300 dark:border-zinc-700 accent-orange-600"
            />
            <span>Set as organization default account</span>
          </label>
          <div className="flex justify-end gap-2 pt-3 border-t border-zinc-200 dark:border-zinc-800">
            <Button variant="outline" size="md" onClick={() => setRotateAccount(null)}>
              Cancel
            </Button>
            <Button type="submit" variant="primary" size="md" loading={wizardLoading}>
              {wizardLoading ? 'Saving...' : 'Save Changes'}
            </Button>
          </div>
        </form>
      </ModalDialog>

      {/* Quick Connect Targeted Re-authentication / Refresh Modal */}
      <ModalDialog
        open={Boolean(quickConnectAccount)}
        onClose={() => {
          setQuickConnectAccount(null);
          setQuickConnectToken('');
          setQuickConnectStatus(null);
        }}
        title={
          quickConnectAccount
            ? `Quick Connect: ${quickConnectAccount.alias || quickConnectAccount.accountName}`
            : 'Quick Connect'
        }
        subtitle={
          quickConnectAccount
            ? `Cloudflare Account ${quickConnectAccount.cfAccountId} (${quickConnectAccount.authType === 'oauth' ? 'OAuth 2.0' : 'API Token'})`
            : undefined
        }
        maxWidthClass="max-w-lg"
        preventClose={quickConnectLoading}
      >
        {quickConnectAccount && (
          <div className="space-y-4 text-xs">
            {quickConnectStatus && (
              <FeedbackBanner
                variant={
                  quickConnectStatus.type === 'success'
                    ? 'success'
                    : quickConnectStatus.type === 'info'
                      ? 'info'
                      : 'error'
                }
                message={quickConnectStatus.message}
              />
            )}

            {quickConnectStatus?.oauthUrl && (
              <Card variant="compact" padding="sm" className="flex items-center justify-between gap-2">
                <span className="text-[11px] text-zinc-600 dark:text-zinc-300">
                  Open the Cloudflare OAuth authorization flow manually:
                </span>
                <Button
                  type="button"
                  variant="outline"
                  size="sm"
                  onClick={() => window.open(quickConnectStatus.oauthUrl, 'cloudflare_oauth', 'width=640,height=740')}
                  className="whitespace-nowrap shrink-0"
                >
                  <ExternalLink className="w-3.5 h-3.5" aria-hidden="true" />
                  <span>Open OAuth Window</span>
                </Button>
              </Card>
            )}

            {quickConnectStatus?.permissions && quickConnectStatus.permissions.length > 0 && (
              <Card variant="compact" padding="sm" className="space-y-1">
                <div className="text-[11px] font-medium text-zinc-500 dark:text-zinc-400">
                  Verified Permissions
                </div>
                <div className="font-mono text-[11px] text-zinc-800 dark:text-zinc-200">
                  {quickConnectStatus.permissions.join(', ')}
                </div>
              </Card>
            )}

            <div className="flex flex-wrap items-center justify-between gap-2 p-3 rounded-lg border border-zinc-200 dark:border-zinc-800 bg-zinc-50/70 dark:bg-zinc-950/60">
              <div className="space-y-0.5">
                <div className="font-medium text-zinc-950 dark:text-zinc-50">
                  {quickConnectAccount.authType === 'oauth'
                    ? 'Refresh OAuth Session'
                    : 'Verify Stored API Token'}
                </div>
                <div className="text-[11px] text-zinc-500 dark:text-zinc-400">
                  Test current encrypted credentials or exchange OAuth refresh token.
                </div>
              </div>
              <Button
                type="button"
                variant="outline"
                size="sm"
                onClick={handleQuickConnectVerifyAgain}
                loading={quickConnectLoading}
                className="whitespace-nowrap shrink-0"
              >
                <RefreshCw className="w-3.5 h-3.5" aria-hidden="true" />
                <span>Verify &amp; Refresh</span>
              </Button>
            </div>

            {(oauthConfig?.configured || quickConnectStatus?.oauthConfigured) && (
              <div className="flex flex-wrap items-center justify-between gap-2 p-3 rounded-lg border border-zinc-200 dark:border-zinc-800">
                <div className="space-y-0.5">
                  <div className="font-medium text-zinc-950 dark:text-zinc-50">
                    Re-authorize via Cloudflare OAuth
                  </div>
                  <div className="text-[11px] text-zinc-500 dark:text-zinc-400">
                    Launch PKCE consent window to renew access &amp; refresh tokens.
                  </div>
                </div>
                <Button
                  type="button"
                  variant="outline"
                  size="sm"
                  onClick={handleQuickConnectOAuth}
                  disabled={quickConnectLoading}
                  className="whitespace-nowrap shrink-0"
                >
                  <ExternalLink className="w-3.5 h-3.5" aria-hidden="true" />
                  <span>Authorize OAuth</span>
                </Button>
              </div>
            )}

            <form onSubmit={handleQuickConnectSubmitToken} className="space-y-3 pt-1">
              <FormField
                id="quick-connect-token"
                label="Re-authenticate with New API Token"
                hint="Replaces credentials for this specific Cloudflare Account ID and encrypts with AES-256-GCM."
              >
                <Input
                  id="quick-connect-token"
                  type="password"
                  mono
                  value={quickConnectToken}
                  onChange={(e) => setQuickConnectToken(e.target.value)}
                  placeholder="Paste replacement Cloudflare API Token"
                />
              </FormField>
              <div className="flex justify-end gap-2 pt-3 border-t border-zinc-200 dark:border-zinc-800">
                <Button
                  type="button"
                  variant="outline"
                  size="md"
                  onClick={() => {
                    setQuickConnectAccount(null);
                    setQuickConnectToken('');
                    setQuickConnectStatus(null);
                  }}
                >
                  Close
                </Button>
                <Button
                  type="submit"
                  variant="primary"
                  size="md"
                  disabled={!quickConnectToken.trim() || quickConnectLoading}
                  loading={quickConnectLoading}
                >
                  <Zap className="w-3.5 h-3.5" aria-hidden="true" />
                  <span>Reconnect Account</span>
                </Button>
              </div>
            </form>
          </div>
        )}
      </ModalDialog>
    </div>
  );
}

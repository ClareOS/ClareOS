import { useCallback, useEffect, useId, useRef, useState } from 'react';
import { Activity, FileText, Layers, Plus, RefreshCw, Shield } from 'lucide-react';
import { apiFetch } from '../lib/api';
import type {
  CloudflareAccount,
  DnsCheckResult,
  ProxyHeaderPolicy,
  ProxyHealthCheckRecord,
  ProxyHostnameMetric,
  ProxyLogEntry,
  ProxyMapping,
  ProxyOperationRecord,
  ProxyOverviewStats,
  ProxyRouteRecord,
  ProxyUpstreamMetric,
  ProxyZone,
  ProxyZoneRoute,
  Role,
} from '../types/api';
import { AiWorkflowAdvisor } from './ai/AiWorkflowAdvisor';
import { DocHelpButton } from './DocsView';
import { ProxyCreateWizard } from './proxy/ProxyCreateWizard';
import { ProxyDetailsPanel } from './proxy/ProxyDetailsPanel';
import { ProxyLogsPanel } from './proxy/ProxyLogsPanel';
import { ProxyMappingsPanel } from './proxy/ProxyMappingsPanel';
import { ProxyOverviewPanel } from './proxy/ProxyOverviewPanel';
import {
  suggestWildcardPattern,
  type ProxyDeleteConfirm,
  type ProxySubTab,
  type ProxyTestResult,
  type SecondaryWorkerChoice,
} from './proxy/types';
import { Button } from './ui/Button';
import { ConfirmDialog } from './ui/ConfirmDialog';
import { FeedbackBanner } from './ui/FeedbackBanner';
import { PageHeader } from './ui/PageHeader';
import { Tabs, type TabOption } from './ui/Tabs';
import { useToast } from './ui/ToastProvider';

interface WorkerProxyViewProps {
  accounts: CloudflareAccount[];
  userRole: Role;
  onOpenDoc?: (docPath: string, anchor?: string | null) => void;
}

export function WorkerProxyView({ accounts, userRole, onOpenDoc }: WorkerProxyViewProps) {
  const toast = useToast();
  const baseId = useId();
  const [subTab, setSubTab] = useState<ProxySubTab>('overview');
  const [overview, setOverview] = useState<ProxyOverviewStats | null>(null);
  const [recentErrors, setRecentErrors] = useState<ProxyLogEntry[]>([]);
  const [recentOperations, setRecentOperations] = useState<ProxyOperationRecord[]>([]);
  const [mappings, setMappings] = useState<ProxyMapping[]>([]);
  const [routes, setRoutes] = useState<ProxyRouteRecord[]>([]);
  const [logs, setLogs] = useState<ProxyLogEntry[]>([]);
  const [metricsByHostname, setMetricsByHostname] = useState<ProxyHostnameMetric[]>([]);
  const [metricsByUpstream, setMetricsByUpstream] = useState<ProxyUpstreamMetric[]>([]);

  // Details view state
  const [selectedMapping, setSelectedMapping] = useState<ProxyMapping | null>(null);
  const [detailOperations, setDetailOperations] = useState<ProxyOperationRecord[]>([]);
  const [detailHealthChecks, setDetailHealthChecks] = useState<ProxyHealthCheckRecord[]>([]);
  const [detailMetrics, setDetailMetrics] = useState<{
    totalRequests: number;
    successfulRequests: number;
    failedRequests: number;
    avgLatencyMs: number;
  } | null>(null);
  const [loadingDetails, setLoadingDetails] = useState(false);

  const [loading, setLoading] = useState(true);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);
  const [infoMsg, setInfoMsg] = useState<string | null>(null);

  // Filters
  const [mappingSearch, setMappingSearch] = useState('');
  const [logHostFilter, setLogHostFilter] = useState('');
  const [logStatusFilter, setLogStatusFilter] = useState('');

  // Create Wizard State
  const connectedAccounts = accounts.filter((a) => a.status === 'connected');
  const [primaryAccountId, setPrimaryAccountId] = useState('');
  const [zones, setZones] = useState<ProxyZone[]>([]);
  const [zonesLoading, setZonesLoading] = useState(false);
  const [selectedZoneId, setSelectedZoneId] = useState('');
  const [zoneRoutes, setZoneRoutes] = useState<ProxyZoneRoute[]>([]);
  const [proxyScriptName, setProxyScriptName] = useState('clareos-proxy');

  const [secondaryAccountId, setSecondaryAccountId] = useState('');
  const [secondaryWorkers, setSecondaryWorkers] = useState<SecondaryWorkerChoice[]>([]);
  const [loadingSecWorkers, setLoadingSecWorkers] = useState(false);
  const [selectedScriptName, setSelectedScriptName] = useState('');
  const [urlInspectResult, setUrlInspectResult] = useState<{
    workersDevUrl: string | null;
    accountSubdomain: string | null;
    scriptSubdomainEnabled: boolean;
    setupRequired: string | null;
  } | null>(null);
  const [inspectingUrl, setInspectingUrl] = useState(false);
  const [enablingSubdomain, setEnablingSubdomain] = useState(false);
  const [useCustomOrigin, setUseCustomOrigin] = useState(false);
  const [customUpstreamUrl, setCustomUpstreamUrl] = useState('');

  const [publicHostname, setPublicHostname] = useState('');
  const [routePattern, setRoutePattern] = useState('');
  const [routePatternEdited, setRoutePatternEdited] = useState(false);
  const [healthCheckPath, setHealthCheckPath] = useState('/');
  const [headerPolicy, setHeaderPolicy] = useState<ProxyHeaderPolicy>({
    forwardAuthorization: false,
    forwardCookies: false,
    addForwardedHost: true,
  });
  const [gwRateLimit, setGwRateLimit] = useState('');
  const [gwRequireApiKey, setGwRequireApiKey] = useState(false);
  const [gwApiKey, setGwApiKey] = useState('');
  const [showGwApiKey, setShowGwApiKey] = useState(false);
  const [gwRequireJwt, setGwRequireJwt] = useState(false);
  const [gwJwtSecret, setGwJwtSecret] = useState('');
  const [showGwJwtSecret, setShowGwJwtSecret] = useState(false);
  const [gwCorsEnabled, setGwCorsEnabled] = useState(false);
  const [gwCorsOrigin, setGwCorsOrigin] = useState('*');
  const [gwIpAllowlist, setGwIpAllowlist] = useState('');
  const [allowTakeoverExistingRoute, setAllowTakeoverExistingRoute] = useState(false);
  const [autoCreateDnsRecord, setAutoCreateDnsRecord] = useState(false);
  const [dnsCheckResult, setDnsCheckResult] = useState<DnsCheckResult | null>(null);
  const [checkingDns, setCheckingDns] = useState(false);
  const [creatingDnsRecord, setCreatingDnsRecord] = useState(false);
  const [confirmRemoteChanges, setConfirmRemoteChanges] = useState(false);
  const [creating, setCreating] = useState(false);
  const [wizardSteps, setWizardSteps] = useState<ProxyOperationRecord['steps']>([]);

  // Action & Edit states
  const [testingId, setTestingId] = useState<string | null>(null);
  const [retryingId, setRetryingId] = useState<string | null>(null);
  const [deletingRouteId, setDeletingRouteId] = useState<string | null>(null);
  const [deleteConfirm, setDeleteConfirm] = useState<ProxyDeleteConfirm | null>(null);
  const [deleteBusy, setDeleteBusy] = useState(false);
  const [testResult, setTestResult] = useState<ProxyTestResult | null>(null);

  const [editHostname, setEditHostname] = useState('');
  const [editSecondaryAccountId, setEditSecondaryAccountId] = useState('');
  const [editSecondaryWorkers, setEditSecondaryWorkers] = useState<SecondaryWorkerChoice[]>([]);
  const [editSecondaryScriptName, setEditSecondaryScriptName] = useState('');
  const [editUpstream, setEditUpstream] = useState('');
  const [editUseCustomOrigin, setEditUseCustomOrigin] = useState(false);
  const [editHealthPath, setEditHealthPath] = useState('/');
  const [editPolicy, setEditPolicy] = useState<ProxyHeaderPolicy>({
    forwardAuthorization: false,
    forwardCookies: false,
    addForwardedHost: true,
  });
  const [editGwRateLimit, setEditGwRateLimit] = useState('');
  const [editGwRequireApiKey, setEditGwRequireApiKey] = useState(false);
  const [editGwApiKey, setEditGwApiKey] = useState('');
  const [showEditGwApiKey, setShowEditGwApiKey] = useState(false);
  const [editGwRequireJwt, setEditGwRequireJwt] = useState(false);
  const [editGwJwtSecret, setEditGwJwtSecret] = useState('');
  const [showEditGwJwtSecret, setShowEditGwJwtSecret] = useState(false);
  const [editGwCorsEnabled, setEditGwCorsEnabled] = useState(false);
  const [editGwCorsOrigin, setEditGwCorsOrigin] = useState('*');
  const [editGwIpAllowlist, setEditGwIpAllowlist] = useState('');
  const [savingEdit, setSavingEdit] = useState(false);
  const pendingEditAccountSyncRef = useRef(false);

  const loadMappingDetails = useCallback(async (mappingId: string) => {
    setLoadingDetails(true);
    try {
      const details = await apiFetch<{
        mapping: ProxyMapping;
        operations: ProxyOperationRecord[];
        healthChecks: ProxyHealthCheckRecord[];
        metrics: {
          totalRequests: number;
          successfulRequests: number;
          failedRequests: number;
          avgLatencyMs: number;
        };
      }>(`/api/proxy/mappings/${mappingId}`);
      setSelectedMapping(details.mapping);
      setDetailOperations(details.operations);
      setDetailHealthChecks(details.healthChecks);
      setDetailMetrics(details.metrics);
      pendingEditAccountSyncRef.current = false;
      setEditHostname(details.mapping.public_hostname);
      setEditSecondaryAccountId(details.mapping.secondary_cloudflare_account_id);
      setEditSecondaryScriptName(details.mapping.secondary_worker_script_name);
      setEditUpstream(details.mapping.upstream_worker_url);
      let isCustomOrigin = false;
      try {
        isCustomOrigin = !new URL(details.mapping.upstream_worker_url).hostname.toLowerCase().endsWith('.workers.dev');
      } catch {
        isCustomOrigin = false;
      }
      setEditUseCustomOrigin(isCustomOrigin);
      setEditHealthPath(details.mapping.health_check_path || '/');
      setEditPolicy(
        details.mapping.headerPolicy || {
          forwardAuthorization: false,
          forwardCookies: false,
          addForwardedHost: true,
        }
      );
      const gp = details.mapping.gatewayPolicy;
      setEditGwRateLimit(gp?.rateLimitPerMinute ? String(gp.rateLimitPerMinute) : '');
      setEditGwRequireApiKey(Boolean(gp?.requireApiKey));
      setEditGwApiKey('');
      setEditGwRequireJwt(Boolean(gp?.requireJwt));
      setEditGwJwtSecret('');
      setEditGwCorsEnabled(Boolean(gp?.corsEnabled));
      setEditGwCorsOrigin(gp?.corsAllowOrigin || '*');
      setEditGwIpAllowlist((gp?.ipAllowlist || []).join(', '));
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : 'Failed to load proxy mapping details');
    } finally {
      setLoadingDetails(false);
    }
  }, []);

  const loadProxyData = useCallback(async () => {
    setLoading(true);
    try {
      const [ovRes, mapRes, routeRes, logRes] = await Promise.all([
        apiFetch<{
          overview: ProxyOverviewStats;
          recentErrors: ProxyLogEntry[];
          recentOperations: ProxyOperationRecord[];
        }>('/api/proxy/overview'),
        apiFetch<{ mappings: ProxyMapping[] }>('/api/proxy/mappings'),
        apiFetch<{ routes: ProxyRouteRecord[] }>('/api/proxy/routes'),
        apiFetch<{
          logs: ProxyLogEntry[];
          metricsByHostname: ProxyHostnameMetric[];
          metricsByUpstream: ProxyUpstreamMetric[];
        }>('/api/proxy/logs?limit=100'),
      ]);
      setOverview(ovRes.overview);
      setRecentErrors(ovRes.recentErrors || []);
      setRecentOperations(ovRes.recentOperations || []);
      setMappings(mapRes.mappings || []);
      setRoutes(routeRes.routes || []);
      setLogs(logRes.logs || []);
      setMetricsByHostname(logRes.metricsByHostname || []);
      setMetricsByUpstream(logRes.metricsByUpstream || []);
      if (selectedMapping) {
        const stillExists = mapRes.mappings.some((m) => m.id === selectedMapping.id);
        if (stillExists) {
          await loadMappingDetails(selectedMapping.id);
        } else {
          setSelectedMapping(null);
        }
      }
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : 'Failed to load proxy state');
    } finally {
      setLoading(false);
    }
  }, [selectedMapping?.id, loadMappingDetails]);

  useEffect(() => {
    loadProxyData();
  }, []);

  useEffect(() => {
    if (!primaryAccountId) {
      setZones([]);
      setSelectedZoneId('');
      setZoneRoutes([]);
      setDnsCheckResult(null);
      return;
    }
    setZonesLoading(true);
    apiFetch<{ zones: ProxyZone[] }>(`/api/proxy/accounts/${primaryAccountId}/zones`)
      .then((res) => {
        setZones(res.zones);
        setSelectedZoneId(res.zones[0]?.id || '');
      })
      .catch((err) => {
        setErrorMsg(err instanceof Error ? err.message : 'Failed to fetch zones for Primary account');
        setZones([]);
      })
      .finally(() => setZonesLoading(false));
  }, [primaryAccountId]);

  useEffect(() => {
    setDnsCheckResult(null);
    if (!primaryAccountId || !selectedZoneId) {
      setZoneRoutes([]);
      return;
    }
    apiFetch<{ workerRoutes: ProxyZoneRoute[] }>(
      `/api/proxy/accounts/${primaryAccountId}/zones/${selectedZoneId}/routes`
    )
      .then((res) => setZoneRoutes(res.workerRoutes))
      .catch(() => setZoneRoutes([]));
  }, [primaryAccountId, selectedZoneId]);

  useEffect(() => {
    if (!secondaryAccountId) {
      setSecondaryWorkers([]);
      setSelectedScriptName('');
      setUrlInspectResult(null);
      return;
    }
    setLoadingSecWorkers(true);
    apiFetch<{ workers: SecondaryWorkerChoice[] }>(`/api/proxy/accounts/${secondaryAccountId}/workers`)
      .then((res) => {
        setSecondaryWorkers(res.workers);
        setSelectedScriptName(res.workers[0]?.scriptName || '');
      })
      .catch(() => setSecondaryWorkers([]))
      .finally(() => setLoadingSecWorkers(false));
  }, [secondaryAccountId]);

  useEffect(() => {
    if (!editSecondaryAccountId || subTab !== 'details') {
      setEditSecondaryWorkers([]);
      return;
    }
    let cancelled = false;
    apiFetch<{ workers: SecondaryWorkerChoice[] }>(`/api/proxy/accounts/${editSecondaryAccountId}/workers`)
      .then((res) => {
        if (cancelled) return;
        setEditSecondaryWorkers(res.workers);
        if (pendingEditAccountSyncRef.current) {
          pendingEditAccountSyncRef.current = false;
          const first = res.workers[0];
          if (first) {
            setEditSecondaryScriptName(first.scriptName);
            if (first.workersDevUrl) {
              setEditUpstream(first.workersDevUrl);
              setEditUseCustomOrigin(false);
            }
          } else {
            setEditSecondaryScriptName('');
          }
        }
      })
      .catch(() => {
        if (!cancelled) {
          pendingEditAccountSyncRef.current = false;
          setEditSecondaryWorkers([]);
        }
      });
    return () => {
      cancelled = true;
    };
  }, [editSecondaryAccountId, subTab]);

  const handleEditSecondaryAccountChange = (nextAccountId: string) => {
    pendingEditAccountSyncRef.current = true;
    setEditSecondaryAccountId(nextAccountId);
  };

  const inspectWorkerUrl = async (accountId: string, scriptName: string) => {
    if (!accountId || !scriptName) {
      setUrlInspectResult(null);
      return;
    }
    setInspectingUrl(true);
    try {
      const info = await apiFetch<{
        workersDevUrl: string | null;
        accountSubdomain: string | null;
        scriptSubdomainEnabled: boolean;
        setupRequired: string | null;
      }>(`/api/proxy/accounts/${accountId}/workers/${encodeURIComponent(scriptName)}/url`);
      setUrlInspectResult(info);
    } catch {
      setUrlInspectResult(null);
    } finally {
      setInspectingUrl(false);
    }
  };

  useEffect(() => {
    if (secondaryAccountId && selectedScriptName) {
      inspectWorkerUrl(secondaryAccountId, selectedScriptName);
    } else {
      setUrlInspectResult(null);
    }
  }, [secondaryAccountId, selectedScriptName]);

  const selectedZone = zones.find((z) => z.id === selectedZoneId);
  useEffect(() => {
    if (!routePatternEdited && publicHostname && selectedZone?.name) {
      setRoutePattern(suggestWildcardPattern(publicHostname, selectedZone.name));
    }
  }, [publicHostname, selectedZone?.name, routePatternEdited]);

  const handleEnableSubdomain = async () => {
    if (!secondaryAccountId || !selectedScriptName) return;
    setEnablingSubdomain(true);
    setErrorMsg(null);
    try {
      const res = await apiFetch<{ workersDevUrl: string }>(
        `/api/proxy/accounts/${secondaryAccountId}/workers/${encodeURIComponent(selectedScriptName)}/enable-subdomain`,
        { method: 'POST', body: JSON.stringify({}) }
      );
      setInfoMsg(`Enabled workers.dev route: ${res.workersDevUrl}`);
      toast.success('Enabled workers.dev route.');
      await inspectWorkerUrl(secondaryAccountId, selectedScriptName);
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : 'Failed to enable workers.dev route');
    } finally {
      setEnablingSubdomain(false);
    }
  };

  const handleCheckDns = async () => {
    if (!primaryAccountId || !selectedZoneId || !publicHostname.trim()) return;
    setCheckingDns(true);
    setErrorMsg(null);
    try {
      const res = await apiFetch<DnsCheckResult>(
        `/api/proxy/accounts/${primaryAccountId}/zones/${selectedZoneId}/dns-check?hostname=${encodeURIComponent(
          publicHostname.trim().toLowerCase()
        )}`
      );
      setDnsCheckResult(res);
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : 'Failed to inspect DNS records');
    } finally {
      setCheckingDns(false);
    }
  };

  const handleCreateProxiedDns = async () => {
    if (!primaryAccountId || !selectedZoneId || !publicHostname.trim()) return;
    setCreatingDnsRecord(true);
    setErrorMsg(null);
    try {
      const res = await apiFetch<{ created: boolean; record: { id: string; name: string; type: string } }>(
        `/api/proxy/accounts/${primaryAccountId}/zones/${selectedZoneId}/dns-records`,
        {
          method: 'POST',
          body: JSON.stringify({
            hostname: publicHostname.trim().toLowerCase(),
            type: 'A',
            content: '192.0.2.1',
          }),
        }
      );
      setInfoMsg(`Created proxied ${res.record.type} record for ${res.record.name} in Cloudflare DNS.`);
      toast.success(`Created proxied DNS record for ${res.record.name}.`);
      await handleCheckDns();
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : 'Failed to create proxied DNS record');
    } finally {
      setCreatingDnsRecord(false);
    }
  };

  const handleCreateMapping = async (e: React.FormEvent) => {
    e.preventDefault();
    setErrorMsg(null);
    setInfoMsg(null);
    setCreating(true);
    setWizardSteps([]);
    try {
      const payload = {
        primaryCloudflareAccountId: primaryAccountId,
        primaryZoneId: selectedZoneId,
        proxyWorkerScriptName: proxyScriptName.trim() || 'clareos-proxy',
        publicHostname: publicHostname.trim().toLowerCase(),
        routePattern: routePattern.trim() || undefined,
        secondaryCloudflareAccountId: secondaryAccountId,
        secondaryWorkerScriptName: selectedScriptName,
        upstreamWorkerUrl: useCustomOrigin ? customUpstreamUrl.trim() : urlInspectResult?.workersDevUrl || undefined,
        allowCustomHttpsOrigin: useCustomOrigin,
        healthCheckPath: healthCheckPath.trim() || '/',
        headerPolicy,
        gatewayPolicy: {
          rateLimitPerMinute: gwRateLimit.trim() ? Number(gwRateLimit.trim()) : null,
          requireApiKey: gwRequireApiKey,
          apiKey: gwApiKey.trim() || undefined,
          requireJwt: gwRequireJwt,
          jwtSecret: gwJwtSecret.trim() || undefined,
          corsEnabled: gwCorsEnabled,
          corsAllowOrigin: gwCorsOrigin.trim() || '*',
          ipAllowlist: gwIpAllowlist
            .split(',')
            .map((s) => s.trim())
            .filter(Boolean),
        },
        allowTakeoverExistingRoute,
        autoCreateDnsRecord,
        confirmRemoteChanges: true,
      };
      const created = await apiFetch<{
        mappingId: string;
        publicHostname: string;
        routePattern: string;
        upstreamWorkerUrl: string;
        steps?: ProxyOperationRecord['steps'];
      }>('/api/proxy/mappings', {
        method: 'POST',
        body: JSON.stringify(payload),
      });
      setWizardSteps(created.steps || []);
      setInfoMsg(
        `Proxy mapping active: ${created.publicHostname} -> ${created.upstreamWorkerUrl} (Route: ${created.routePattern}).`
      );
      toast.success(`Proxy active: ${created.publicHostname}`);
      setPublicHostname('');
      setRoutePattern('');
      setRoutePatternEdited(false);
      setConfirmRemoteChanges(false);
      setDnsCheckResult(null);
      await loadProxyData();
      await loadMappingDetails(created.mappingId);
      setSubTab('details');
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : 'Failed to create proxy mapping');
    } finally {
      setCreating(false);
    }
  };

  const handleToggleMapping = async (m: ProxyMapping) => {
    const action = m.status === 'active' ? 'disable' : 'enable';
    setErrorMsg(null);
    try {
      await apiFetch(`/api/proxy/mappings/${m.id}/${action}`, {
        method: 'POST',
        body: JSON.stringify({}),
      });
      const msg = `Mapping ${m.public_hostname} is now ${action === 'enable' ? 'active' : 'disabled'}.`;
      setInfoMsg(msg);
      toast.success(msg);
      await loadProxyData();
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : `Failed to ${action} mapping`);
    }
  };

  const handleRetryMapping = async (m: ProxyMapping) => {
    setRetryingId(m.id);
    setErrorMsg(null);
    try {
      await apiFetch(`/api/proxy/mappings/${m.id}/retry`, {
        method: 'POST',
        body: JSON.stringify({}),
      });
      setInfoMsg(`Retried proxy provisioning for ${m.public_hostname}.`);
      toast.success(`Retried setup for ${m.public_hostname}.`);
      await loadProxyData();
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : 'Retry failed');
    } finally {
      setRetryingId(null);
    }
  };

  const handleTestMapping = async (m: ProxyMapping, e2e = false) => {
    setTestingId(m.id);
    setTestResult(null);
    setErrorMsg(null);
    try {
      const res = await apiFetch<ProxyTestResult>(`/api/proxy/mappings/${m.id}/test`, {
        method: 'POST',
        body: JSON.stringify({ path: m.health_check_path || '/', testE2EForward: e2e }),
      });
      setTestResult(res);
      toast[res.healthy ? 'success' : 'error'](
        res.healthy ? `Proxy healthy (${res.latencyMs}ms)` : `Proxy test failed (HTTP ${res.status ?? 'N/A'})`
      );
      await loadProxyData();
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : 'Proxy test failed');
    } finally {
      setTestingId(null);
    }
  };

  const executeConfirmedDelete = async () => {
    if (!deleteConfirm) return;
    setDeleteBusy(true);
    setErrorMsg(null);
    setInfoMsg(null);
    try {
      if (deleteConfirm.type === 'mapping') {
        const m = deleteConfirm.mapping;
        const sharedCount = mappings.filter(
          (other) =>
            other.id !== m.id &&
            other.primary_zone_id === m.primary_zone_id &&
            other.route_pattern === m.route_pattern
        ).length;
        const res = await apiFetch<{ sharedRoutePreserved: boolean; routeDeleted: boolean }>(
          `/api/proxy/mappings/${m.id}?deleteUnusedRoute=${sharedCount === 0 ? 'true' : 'false'}`,
          { method: 'DELETE' }
        );
        const msg = res.sharedRoutePreserved
          ? `Deleted mapping "${m.public_hostname}". Shared wildcard route "${m.route_pattern}" was preserved for remaining mappings.`
          : `Deleted mapping "${m.public_hostname}"${res.routeDeleted ? ` and unused route "${m.route_pattern}"` : ''}.`;
        setInfoMsg(msg);
        toast.success(`Deleted proxy mapping ${m.public_hostname}.`);
        if (selectedMapping?.id === m.id) {
          setSelectedMapping(null);
        }
        setDeleteConfirm(null);
        await loadProxyData();
      } else {
        const r = deleteConfirm.route;
        setDeletingRouteId(r.id);
        await apiFetch(`/api/proxy/routes/${r.id}`, { method: 'DELETE' });
        setInfoMsg(`Deleted Worker Route "${r.pattern}" from zone "${r.zone_name}".`);
        toast.success(`Deleted Worker Route "${r.pattern}".`);
        setDeleteConfirm(null);
        setDeletingRouteId(null);
        await loadProxyData();
      }
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : 'Delete operation failed');
      setDeleteConfirm(null);
      setDeletingRouteId(null);
    } finally {
      setDeleteBusy(false);
    }
  };

  const openDetails = async (m: ProxyMapping) => {
    setSelectedMapping(m);
    setTestResult(null);
    setSubTab('details');
    await loadMappingDetails(m.id);
  };

  const handleSaveEdit = async () => {
    if (!selectedMapping) return;
    setSavingEdit(true);
    setErrorMsg(null);
    try {
      const upstreamChanged = editUpstream.trim() !== selectedMapping.upstream_worker_url;
      await apiFetch(`/api/proxy/mappings/${selectedMapping.id}`, {
        method: 'PATCH',
        body: JSON.stringify({
          publicHostname: editHostname.trim().toLowerCase(),
          secondaryCloudflareAccountId: editSecondaryAccountId,
          secondaryWorkerScriptName: editSecondaryScriptName,
          upstreamWorkerUrl: upstreamChanged ? editUpstream.trim() : undefined,
          allowCustomHttpsOrigin: editUseCustomOrigin,
          healthCheckPath: editHealthPath.trim() || '/',
          headerPolicy: editPolicy,
          gatewayPolicy: {
            rateLimitPerMinute: editGwRateLimit.trim() ? Number(editGwRateLimit.trim()) : null,
            requireApiKey: editGwRequireApiKey,
            apiKey: editGwApiKey.trim() || undefined,
            requireJwt: editGwRequireJwt,
            jwtSecret: editGwJwtSecret.trim() || undefined,
            corsEnabled: editGwCorsEnabled,
            corsAllowOrigin: editGwCorsOrigin.trim() || '*',
            ipAllowlist: editGwIpAllowlist
              .split(',')
              .map((s) => s.trim())
              .filter(Boolean),
          },
        }),
      });
      setInfoMsg(
        `Updated proxy settings for ${editHostname.trim().toLowerCase()} and re-synced Primary Proxy Worker.`
      );
      toast.success('Updated proxy settings and synced Worker.');
      await loadProxyData();
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : 'Failed to save changes');
    } finally {
      setSavingEdit(false);
    }
  };

  const conflictingRoute = zoneRoutes.find(
    (r) =>
      r.pattern.toLowerCase() === routePattern.trim().toLowerCase() &&
      r.script &&
      r.script !== (proxyScriptName.trim() || 'clareos-proxy')
  );

  const reusableSharedRoute = zoneRoutes.find(
    (r) =>
      r.pattern.toLowerCase() === routePattern.trim().toLowerCase() &&
      r.script === (proxyScriptName.trim() || 'clareos-proxy')
  );

  const visibleMappings = mappings.filter((m) => {
    if (!mappingSearch) return true;
    const q = mappingSearch.toLowerCase();
    return (
      m.public_hostname.toLowerCase().includes(q) ||
      m.secondary_worker_script_name.toLowerCase().includes(q) ||
      m.primary_zone_name.toLowerCase().includes(q) ||
      m.secondary_account_name.toLowerCase().includes(q)
    );
  });

  const visibleLogs = logs.filter((l) => {
    if (logHostFilter && !l.public_hostname.toLowerCase().includes(logHostFilter.toLowerCase())) {
      return false;
    }
    if (logStatusFilter === 'errors' && l.response_status < 400 && !l.error_category) {
      return false;
    }
    if (logStatusFilter === 'ok' && (l.response_status >= 400 || Boolean(l.error_category))) {
      return false;
    }
    return true;
  });

  const primaryAccountSelected = connectedAccounts.find((a) => a.id === primaryAccountId);
  const secondaryAccountSelected = connectedAccounts.find((a) => a.id === secondaryAccountId);
  const resolvedPreviewUpstream = useCustomOrigin ? customUpstreamUrl.trim() : urlInspectResult?.workersDevUrl || '';

  const activePolicyCount = [
    Boolean(gwRateLimit.trim()),
    Boolean(gwIpAllowlist.trim()),
    gwCorsEnabled,
    gwRequireApiKey,
    gwRequireJwt,
  ].filter(Boolean).length;

  const proxyTabs: Array<TabOption<ProxySubTab>> = [
    { id: 'overview', label: 'Proxy Overview', icon: Activity },
    { id: 'mappings', label: 'Proxy Mappings', icon: Layers, badge: mappings.length },
    { id: 'create', label: 'Create Proxy', icon: Plus },
    { id: 'details', label: 'Proxy Details', icon: Shield },
    { id: 'logs', label: 'Proxy Logs', icon: FileText, badge: logs.length },
  ];

  return (
    <div className="space-y-6">
      <PageHeader
        eyebrow="Delivery & Traffic"
        title="Worker Proxy Gateway"
        description="Expose Workers deployed in secondary Cloudflare accounts through custom hostnames and wildcard Worker Routes managed in a single Primary Account."
        actions={
          <>
            <DocHelpButton
              label="Proxy Guide"
              onClick={onOpenDoc ? () => onOpenDoc('user-guide/proxy-management.md') : undefined}
            />
            <Button variant="outline" size="sm" onClick={loadProxyData}>
              <RefreshCw className={`w-3.5 h-3.5 ${loading ? 'animate-spin' : ''}`} />
              <span>Refresh</span>
            </Button>
            {userRole !== 'viewer' && (
              <Button variant="primary" size="sm" onClick={() => setSubTab('create')}>
                <Plus className="w-3.5 h-3.5" />
                <span>Create Proxy Mapping</span>
              </Button>
            )}
          </>
        }
      />

      <Tabs
        tabs={proxyTabs}
        activeTab={subTab}
        onChange={setSubTab}
        variant="segmented"
        ariaLabel="Worker proxy sections"
      />

      {errorMsg && <FeedbackBanner variant="error" message={errorMsg} onDismiss={() => setErrorMsg(null)} />}
      {infoMsg && <FeedbackBanner variant="success" message={infoMsg} onDismiss={() => setInfoMsg(null)} />}

      {subTab === 'overview' && (
        <ProxyOverviewPanel
          loading={loading}
          overview={overview}
          metricsByHostname={metricsByHostname}
          recentOperations={recentOperations}
          recentErrors={recentErrors}
          onNavigateTab={setSubTab}
        />
      )}

      {subTab === 'create' && (
        <ProxyCreateWizard
          baseId={baseId}
          userRole={userRole}
          connectedAccounts={connectedAccounts}
          primaryAccountId={primaryAccountId}
          onPrimaryAccountChange={setPrimaryAccountId}
          zones={zones}
          zonesLoading={zonesLoading}
          selectedZoneId={selectedZoneId}
          onSelectedZoneChange={setSelectedZoneId}
          proxyScriptName={proxyScriptName}
          onProxyScriptNameChange={setProxyScriptName}
          secondaryAccountId={secondaryAccountId}
          onSecondaryAccountChange={setSecondaryAccountId}
          secondaryWorkers={secondaryWorkers}
          loadingSecWorkers={loadingSecWorkers}
          selectedScriptName={selectedScriptName}
          onSelectedScriptNameChange={setSelectedScriptName}
          urlInspectResult={urlInspectResult}
          inspectingUrl={inspectingUrl}
          enablingSubdomain={enablingSubdomain}
          onEnableSubdomain={handleEnableSubdomain}
          useCustomOrigin={useCustomOrigin}
          onUseCustomOriginChange={setUseCustomOrigin}
          customUpstreamUrl={customUpstreamUrl}
          onCustomUpstreamUrlChange={setCustomUpstreamUrl}
          publicHostname={publicHostname}
          onPublicHostnameChange={(val) => {
            setPublicHostname(val);
            setDnsCheckResult(null);
          }}
          routePattern={routePattern}
          onRoutePatternChange={(val) => {
            setRoutePatternEdited(true);
            setRoutePattern(val);
          }}
          healthCheckPath={healthCheckPath}
          onHealthCheckPathChange={setHealthCheckPath}
          reusableSharedRoute={reusableSharedRoute}
          conflictingRoute={conflictingRoute}
          allowTakeoverExistingRoute={allowTakeoverExistingRoute}
          onAllowTakeoverChange={setAllowTakeoverExistingRoute}
          checkingDns={checkingDns}
          onCheckDns={handleCheckDns}
          dnsCheckResult={dnsCheckResult}
          creatingDnsRecord={creatingDnsRecord}
          onCreateProxiedDns={handleCreateProxiedDns}
          headerPolicy={headerPolicy}
          onHeaderPolicyChange={setHeaderPolicy}
          autoCreateDnsRecord={autoCreateDnsRecord}
          onAutoCreateDnsRecordChange={setAutoCreateDnsRecord}
          activePolicyCount={activePolicyCount}
          gwRateLimit={gwRateLimit}
          onGwRateLimitChange={setGwRateLimit}
          gwIpAllowlist={gwIpAllowlist}
          onGwIpAllowlistChange={setGwIpAllowlist}
          gwCorsEnabled={gwCorsEnabled}
          onGwCorsEnabledChange={setGwCorsEnabled}
          gwCorsOrigin={gwCorsOrigin}
          onGwCorsOriginChange={setGwCorsOrigin}
          gwRequireApiKey={gwRequireApiKey}
          onGwRequireApiKeyChange={setGwRequireApiKey}
          gwApiKey={gwApiKey}
          onGwApiKeyChange={setGwApiKey}
          showGwApiKey={showGwApiKey}
          onToggleShowGwApiKey={() => setShowGwApiKey((v) => !v)}
          gwRequireJwt={gwRequireJwt}
          onGwRequireJwtChange={setGwRequireJwt}
          gwJwtSecret={gwJwtSecret}
          onGwJwtSecretChange={setGwJwtSecret}
          showGwJwtSecret={showGwJwtSecret}
          onToggleShowGwJwtSecret={() => setShowGwJwtSecret((v) => !v)}
          selectedZone={selectedZone}
          primaryAccountSelected={primaryAccountSelected}
          secondaryAccountSelected={secondaryAccountSelected}
          resolvedPreviewUpstream={resolvedPreviewUpstream}
          confirmRemoteChanges={confirmRemoteChanges}
          onConfirmRemoteChangesChange={setConfirmRemoteChanges}
          wizardSteps={wizardSteps}
          creating={creating}
          onSubmit={handleCreateMapping}
        />
      )}

      {subTab === 'mappings' && (
        <ProxyMappingsPanel
          loading={loading}
          userRole={userRole}
          mappingsCount={mappings.length}
          visibleMappings={visibleMappings}
          routes={routes}
          mappingSearch={mappingSearch}
          onMappingSearchChange={setMappingSearch}
          testingId={testingId}
          retryingId={retryingId}
          deletingRouteId={deletingRouteId}
          onOpenCreate={() => setSubTab('create')}
          onOpenDetails={openDetails}
          onTestMapping={handleTestMapping}
          onRetryMapping={handleRetryMapping}
          onToggleMapping={handleToggleMapping}
          onRequestDelete={setDeleteConfirm}
        />
      )}

      {subTab === 'details' && (
        <ProxyDetailsPanel
          baseId={baseId}
          userRole={userRole}
          connectedAccounts={connectedAccounts}
          selectedMapping={selectedMapping}
          detailOperations={detailOperations}
          detailHealthChecks={detailHealthChecks}
          detailMetrics={detailMetrics}
          loadingDetails={loadingDetails}
          retryingId={retryingId}
          testingId={testingId}
          testResult={testResult}
          editHostname={editHostname}
          onEditHostnameChange={setEditHostname}
          editSecondaryAccountId={editSecondaryAccountId}
          onEditSecondaryAccountIdChange={handleEditSecondaryAccountChange}
          editSecondaryWorkers={editSecondaryWorkers}
          editSecondaryScriptName={editSecondaryScriptName}
          onEditSecondaryScriptNameChange={setEditSecondaryScriptName}
          editUpstream={editUpstream}
          onEditUpstreamChange={setEditUpstream}
          editUseCustomOrigin={editUseCustomOrigin}
          onEditUseCustomOriginChange={setEditUseCustomOrigin}
          editHealthPath={editHealthPath}
          onEditHealthPathChange={setEditHealthPath}
          editPolicy={editPolicy}
          onEditPolicyChange={setEditPolicy}
          editGwRateLimit={editGwRateLimit}
          onEditGwRateLimitChange={setEditGwRateLimit}
          editGwIpAllowlist={editGwIpAllowlist}
          onEditGwIpAllowlistChange={setEditGwIpAllowlist}
          editGwCorsEnabled={editGwCorsEnabled}
          onEditGwCorsEnabledChange={setEditGwCorsEnabled}
          editGwCorsOrigin={editGwCorsOrigin}
          onEditGwCorsOriginChange={setEditGwCorsOrigin}
          editGwRequireApiKey={editGwRequireApiKey}
          onEditGwRequireApiKeyChange={setEditGwRequireApiKey}
          editGwApiKey={editGwApiKey}
          onEditGwApiKeyChange={setEditGwApiKey}
          showEditGwApiKey={showEditGwApiKey}
          onToggleShowEditGwApiKey={() => setShowEditGwApiKey((v) => !v)}
          editGwRequireJwt={editGwRequireJwt}
          onEditGwRequireJwtChange={setEditGwRequireJwt}
          editGwJwtSecret={editGwJwtSecret}
          onEditGwJwtSecretChange={setEditGwJwtSecret}
          showEditGwJwtSecret={showEditGwJwtSecret}
          onToggleShowEditGwJwtSecret={() => setShowEditGwJwtSecret((v) => !v)}
          savingEdit={savingEdit}
          onBrowseMappings={() => setSubTab('mappings')}
          onRetryMapping={handleRetryMapping}
          onTestMapping={handleTestMapping}
          onSaveEdit={handleSaveEdit}
        />
      )}

      {subTab === 'logs' && (
        <ProxyLogsPanel
          loading={loading}
          logsCount={logs.length}
          visibleLogs={visibleLogs}
          metricsByHostname={metricsByHostname}
          metricsByUpstream={metricsByUpstream}
          logHostFilter={logHostFilter}
          onLogHostFilterChange={setLogHostFilter}
          logStatusFilter={logStatusFilter}
          onLogStatusFilterChange={setLogStatusFilter}
        />
      )}

      <ConfirmDialog
        open={deleteConfirm !== null}
        onClose={() => !deleteBusy && setDeleteConfirm(null)}
        onConfirm={executeConfirmedDelete}
        busy={deleteBusy}
        variant="danger"
        title={deleteConfirm?.type === 'mapping' ? 'Delete Proxy Mapping' : 'Delete Shared Worker Route'}
        message={
          deleteConfirm?.type === 'mapping'
            ? 'Deleting this mapping removes its hostname routing from the Primary Proxy Worker. If no other mappings share its wildcard route, the route will also be deleted from Cloudflare.'
            : 'Deleting this unused Worker Route permanently removes it from the Cloudflare zone.'
        }
        detail={
          deleteConfirm?.type === 'mapping'
            ? `${deleteConfirm.mapping.public_hostname} -> ${deleteConfirm.mapping.upstream_worker_url}`
            : deleteConfirm
              ? `${deleteConfirm.route.pattern} (${deleteConfirm.route.zone_name})`
              : undefined
        }
        confirmLabel={deleteConfirm?.type === 'mapping' ? 'Delete Mapping' : 'Delete Route'}
      />

      {connectedAccounts.length > 0 && (
        <AiWorkflowAdvisor
          domain="proxy"
          title="Worker Proxy AI Advisor"
          description="Analyze routing health, TLS/header policies, or request DNS/security staging with mandatory backend validation and explicit confirmation."
          placeholder="e.g., Why is my proxy hostname returning 522 or suggest DNS/WAF hardening for this route"
          accountId={primaryAccountId || connectedAccounts[0]?.id}
          zoneId={selectedZoneId || undefined}
          context={{ mappingCount: mappings.length, routeCount: routes.length }}
          onExecuted={loadProxyData}
        />
      )}
    </div>
  );
}

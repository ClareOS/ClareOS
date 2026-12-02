import { useCallback, useEffect, useState } from 'react';
import {
  Activity,
  Bot,
  KeyRound,
  LayoutDashboard,
  Play,
  RefreshCw,
  Sparkles,
} from 'lucide-react';
import { apiFetch } from '../lib/api';
import type {
  AiGatewayProviderMeta,
  AiProviderCredentialPublic,
  CloudflareAccount,
  CloudflareAiOverviewReport,
  CloudflareAiSection,
  ManagedAiGatewayItem,
  PermissionKey,
  Role,
  WorkersAiModelItem,
} from '../types/api';
import { AiAnalyticsSection } from './ai/AiAnalyticsSection';
import { AiGatewaysSection } from './ai/AiGatewaysSection';
import { AiOverviewSection } from './ai/AiOverviewSection';
import { AiPlaygroundSection } from './ai/AiPlaygroundSection';
import { AiProvidersSection } from './ai/AiProvidersSection';
import { AiWorkflowAdvisor } from './ai/AiWorkflowAdvisor';
import { WorkersAiSection } from './ai/WorkersAiSection';
import { Button } from './ui/Button';
import { Card } from './ui/Card';
import { DocHelpButton } from './ui/DocHelpButton';
import { EmptyState } from './ui/EmptyState';
import { FeedbackBanner } from './ui/FeedbackBanner';
import { Select } from './ui/FormControls';
import { PageHeader } from './ui/PageHeader';
import { Tabs, type TabOption } from './ui/Tabs';

interface CloudflareAiViewProps {
  accounts: CloudflareAccount[];
  userRole: Role;
  userPermissions?: PermissionKey[];
  onOpenDoc?: (docPath: string, anchor?: string | null) => void;
}

export function CloudflareAiView({
  accounts,
  userRole,
  userPermissions,
  onOpenDoc,
}: CloudflareAiViewProps) {
  const connectedAccounts = accounts.filter((a) => a.status === 'connected');
  const [selectedAccountId, setSelectedAccountId] = useState(
    connectedAccounts.find((a) => a.isDefault)?.id || connectedAccounts[0]?.id || ''
  );
  const [activeSection, setActiveSection] = useState<CloudflareAiSection>('overview');
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const canUseAi = userPermissions ? userPermissions.includes('ai.use') : userRole !== 'viewer';
  const canWrite = userPermissions
    ? userPermissions.includes('resources.write')
    : userRole === 'developer' || userRole === 'org_admin' || userRole === 'super_admin';
  const canDelete = userPermissions
    ? userPermissions.includes('resources.destructive')
    : userRole === 'developer' || userRole === 'org_admin' || userRole === 'super_admin';

  // Overview state
  const [overview, setOverview] = useState<CloudflareAiOverviewReport | null>(null);

  // Workers AI catalog state
  const [modelsAvailable, setModelsAvailable] = useState(true);
  const [modelsAvailabilityStatus, setModelsAvailabilityStatus] = useState<
    'available' | 'permission_denied' | 'unavailable'
  >('available');
  const [modelsUnavailableReason, setModelsUnavailableReason] = useState<string | null>(null);
  const [models, setModels] = useState<WorkersAiModelItem[]>([]);
  const [taskCategories, setTaskCategories] = useState<Array<{ name: string; count: number }>>([]);
  const [modelSearch, setModelSearch] = useState('');
  const [committedModelSearch, setCommittedModelSearch] = useState('');
  const [selectedTask, setSelectedTask] = useState('');

  // Gateways state
  const [gateways, setGateways] = useState<ManagedAiGatewayItem[]>([]);
  const [gatewaysAvailable, setGatewaysAvailable] = useState(true);
  const [gatewaysError, setGatewaysError] = useState<string | null>(null);

  // Providers & credentials state
  const [providerCatalog, setProviderCatalog] = useState<AiGatewayProviderMeta[]>([]);
  const [providerCredentials, setProviderCredentials] = useState<AiProviderCredentialPublic[]>([]);

  // Cross-tab selections
  const [analyticsGatewayId, setAnalyticsGatewayId] = useState('');
  const [playgroundInitialModel, setPlaygroundInitialModel] = useState<string | undefined>(undefined);

  useEffect(() => {
    if (!selectedAccountId && connectedAccounts.length > 0) {
      setSelectedAccountId(
        connectedAccounts.find((a) => a.isDefault)?.id || connectedAccounts[0].id
      );
    }
  }, [connectedAccounts, selectedAccountId]);

  useEffect(() => {
    setOverview(null);
    setModels([]);
    setTaskCategories([]);
    setGateways([]);
    setProviderCredentials([]);
    setAnalyticsGatewayId('');
    setPlaygroundInitialModel(undefined);
    setError(null);
  }, [selectedAccountId]);

  const loadOverview = useCallback(async () => {
    if (!selectedAccountId || !canUseAi) return;
    setLoading(true);
    setError(null);
    try {
      const res = await apiFetch<{ overview: CloudflareAiOverviewReport }>(
        `/api/ai/cloudflare/${selectedAccountId}/overview`
      );
      setOverview(res.overview);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to load AI overview');
    } finally {
      setLoading(false);
    }
  }, [selectedAccountId, canUseAi]);

  const loadModels = useCallback(
    async (overrideSearch?: string) => {
      if (!selectedAccountId || !canUseAi) return;
      const effectiveSearch = overrideSearch !== undefined ? overrideSearch : committedModelSearch;
      setLoading(true);
      setError(null);
      try {
        const qs = new URLSearchParams();
        if (effectiveSearch.trim()) qs.set('search', effectiveSearch.trim());
        if (selectedTask.trim()) qs.set('task', selectedTask.trim());
        const suffix = qs.toString() ? `?${qs.toString()}` : '';
        const res = await apiFetch<{
          models: WorkersAiModelItem[];
          taskCategories?: Array<{ name: string; count: number }>;
          available?: boolean;
          status?: 'available' | 'permission_denied' | 'unavailable';
          reason?: string | null;
        }>(`/api/ai/cloudflare/${selectedAccountId}/models${suffix}`);

        setModels(res.models || []);
        setTaskCategories(res.taskCategories || []);
        setModelsAvailable(res.available !== false);
        setModelsAvailabilityStatus(res.status || 'available');
        setModelsUnavailableReason(res.reason ?? null);
      } catch (err) {
        setError(err instanceof Error ? err.message : 'Failed to load Workers AI model catalog');
      } finally {
        setLoading(false);
      }
    },
    [selectedAccountId, committedModelSearch, selectedTask, canUseAi]
  );

  const loadGateways = useCallback(async () => {
    if (!selectedAccountId || !canUseAi) return;
    setLoading(true);
    setError(null);
    try {
      const res = await apiFetch<{
        managedGateways?: ManagedAiGatewayItem[];
        cloudflareAvailable?: boolean;
        cloudflareError?: string | null;
      }>(`/api/ai/cloudflare/${selectedAccountId}/gateways`);
      const next = res.managedGateways || [];
      setGateways(next);
      setGatewaysAvailable(res.cloudflareAvailable !== false);
      setGatewaysError(res.cloudflareError ?? null);
      setAnalyticsGatewayId((prev) =>
        prev && next.some((g) => g.id === prev) ? prev : next[0]?.id || ''
      );
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to list AI Gateways');
    } finally {
      setLoading(false);
    }
  }, [selectedAccountId, canUseAi]);

  const loadProviders = useCallback(async () => {
    if (!selectedAccountId || !canUseAi) return;
    setLoading(true);
    setError(null);
    try {
      const res = await apiFetch<{
        providers: AiGatewayProviderMeta[];
        credentials: AiProviderCredentialPublic[];
      }>(`/api/ai/cloudflare/${selectedAccountId}/providers`);
      setProviderCatalog(res.providers || []);
      setProviderCredentials(res.credentials || []);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to load AI provider credentials');
    } finally {
      setLoading(false);
    }
  }, [selectedAccountId, canUseAi]);

  const refreshActiveSection = useCallback(async () => {
    if (activeSection === 'overview') await loadOverview();
    else if (activeSection === 'workers_ai') await loadModels();
    else if (activeSection === 'gateways') await loadGateways();
    else if (activeSection === 'providers') {
      await Promise.all([loadProviders(), loadGateways()]);
    } else if (activeSection === 'analytics') {
      await loadGateways();
    } else if (activeSection === 'playground') {
      await Promise.all([loadModels(), loadGateways(), loadProviders()]);
    }
  }, [activeSection, loadOverview, loadModels, loadGateways, loadProviders]);

  useEffect(() => {
    void refreshActiveSection();
  }, [refreshActiveSection]);

  const tabs: Array<TabOption<CloudflareAiSection>> = [
    { id: 'overview', label: 'AI Overview', icon: LayoutDashboard },
    { id: 'workers_ai', label: 'Workers AI', icon: Sparkles, badge: models.length || undefined },
    { id: 'gateways', label: 'AI Gateways', icon: Bot, badge: gateways.length || undefined },
    {
      id: 'providers',
      label: 'Providers & Credentials',
      icon: KeyRound,
      badge: providerCredentials.length || undefined,
    },
    { id: 'analytics', label: 'Usage & Analytics', icon: Activity },
    { id: 'playground', label: 'AI Playground', icon: Play },
  ];

  return (
    <div className="space-y-6">
      <PageHeader
        eyebrow="Compute & Edge Code"
        title="Cloudflare AI & AI Gateway"
        description="Discover live Workers AI models, manage Cloudflare AI Gateways, encrypt provider credentials, inspect analytics, and test controlled inference."
        actions={
          <>
            <DocHelpButton
              label="AI Features Guide"
              onClick={onOpenDoc ? () => onOpenDoc('user-guide/ai-features.md') : undefined}
            />
            <Select
              aria-label="Target Cloudflare account"
              value={selectedAccountId}
              onChange={(e) => setSelectedAccountId(e.target.value)}
              className="w-full sm:w-auto sm:min-w-[200px]"
            >
              {connectedAccounts.length === 0 && <option value="">No connected accounts</option>}
              {connectedAccounts.map((a) => (
                <option key={a.id} value={a.id}>
                  {a.alias || a.accountName}
                </option>
              ))}
            </Select>
            <Button
              variant="outline"
              size="md"
              disabled={!selectedAccountId || loading || !canUseAi}
              onClick={() => void refreshActiveSection()}
            >
              <RefreshCw className={`w-3.5 h-3.5 ${loading ? 'animate-spin' : ''}`} />
              <span>Refresh</span>
            </Button>
          </>
        }
      />

      {error && <FeedbackBanner variant="error" message={error} onDismiss={() => setError(null)} />}

      <Tabs
        variant="segmented"
        tabs={tabs}
        activeTab={activeSection}
        onChange={setActiveSection}
        ariaLabel="Cloudflare AI sections"
      />

      {connectedAccounts.length === 0 || !canUseAi ? (
        <Card padding="none">
          <EmptyState
            icon={Bot}
            title={!canUseAi ? 'AI access restricted for your role' : 'No connected Cloudflare accounts'}
            description={
              !canUseAi
                ? 'Request ai.use permission from your organization administrator to manage Workers AI and AI Gateways.'
                : 'Connect a Cloudflare account to browse Workers AI models, configure AI Gateways, and inspect AI telemetry.'
            }
          />
        </Card>
      ) : activeSection === 'overview' ? (
        <div className="space-y-5">
          <AiOverviewSection
            overview={overview}
            loading={loading}
            onRefresh={() => void loadOverview()}
            onSelectSection={setActiveSection}
          />
          <AiWorkflowAdvisor
            domain="ai_gateway"
            title="AI Gateway Configuration Advisor"
            description="Ask ClareOS AI to recommend AI Gateway caching/rate-limiting adjustments. Proposals are deterministically validated and require your confirmation before applying."
            placeholder="e.g. Recommend cache TTL and rate limits for our production gateway..."
            accountId={selectedAccountId}
            gatewayId={gateways[0]?.id}
            context={{
              gatewaysCount: gateways.length,
              workersAiAvailable: overview?.workersAi.available ?? false,
            }}
            onExecuted={loadGateways}
          />
        </div>
      ) : activeSection === 'workers_ai' ? (
        <WorkersAiSection
          accountId={selectedAccountId}
          available={modelsAvailable}
          availabilityStatus={modelsAvailabilityStatus}
          unavailableReason={modelsUnavailableReason}
          models={models}
          taskCategories={taskCategories}
          search={modelSearch}
          selectedTask={selectedTask}
          loading={loading}
          onChangeSearch={setModelSearch}
          onChangeTask={setSelectedTask}
          onSearchSubmit={() => {
            setCommittedModelSearch(modelSearch);
            void loadModels(modelSearch);
          }}
          onOpenInPlayground={(modelName) => {
            setPlaygroundInitialModel(modelName);
            setActiveSection('playground');
          }}
        />
      ) : activeSection === 'gateways' ? (
        <AiGatewaysSection
          accountId={selectedAccountId}
          gateways={gateways}
          cloudflareAvailable={gatewaysAvailable}
          cloudflareError={gatewaysError}
          canWrite={canWrite}
          canDelete={canDelete}
          loading={loading}
          onRefresh={loadGateways}
          onSelectForAnalytics={(gwId) => {
            setAnalyticsGatewayId(gwId);
            setActiveSection('analytics');
          }}
        />
      ) : activeSection === 'providers' ? (
        <AiProvidersSection
          accountId={selectedAccountId}
          providers={providerCatalog}
          credentials={providerCredentials}
          gateways={gateways}
          canWrite={canWrite}
          canDelete={canDelete}
          loading={loading}
          onRefresh={loadProviders}
        />
      ) : activeSection === 'analytics' ? (
        <AiAnalyticsSection
          accountId={selectedAccountId}
          gateways={gateways}
          selectedGatewayId={analyticsGatewayId}
          onSelectGatewayId={setAnalyticsGatewayId}
        />
      ) : (
        <AiPlaygroundSection
          accountId={selectedAccountId}
          models={models}
          gateways={gateways}
          providers={providerCatalog}
          credentials={providerCredentials}
          initialModel={playgroundInitialModel}
        />
      )}
    </div>
  );
}

import { useCallback, useEffect, useState } from 'react';
import {
  Activity,
  GlobeLock,
  KeyRound,
  Lock,
  RefreshCw,
  Settings2,
  Shield,
  ShieldAlert,
  ShieldCheck,
} from 'lucide-react';
import { apiFetch } from '../lib/api';
import type {
  CloudflareAccount,
  PermissionKey,
  Role,
  SanitizedIdentityProviderItem,
  SecurityAccessAppItem,
  SecurityCenterSection,
  SecurityEventEntry,
  SecurityFirewallRuleItem,
  SecurityPostureReport,
  TurnstileOrgConfigPublic,
  TurnstileWidgetSummary,
  WafRulesetsResponse,
} from '../types/api';
import { AiWorkflowAdvisor } from './ai/AiWorkflowAdvisor';
import { IpCountryProtectionSection } from './security/IpCountryProtectionSection';
import { SecurityConfigurationSection } from './security/SecurityConfigurationSection';
import { SecurityEventsSection } from './security/SecurityEventsSection';
import { SecurityOverviewSection } from './security/SecurityOverviewSection';
import { TurnstileProtectionSection } from './security/TurnstileProtectionSection';
import { WafFirewallSection } from './security/WafFirewallSection';
import { ZeroTrustAccessSection } from './security/ZeroTrustAccessSection';
import { Button } from './ui/Button';
import { Card, MetricCard } from './ui/Card';
import { DocHelpButton } from './ui/DocHelpButton';
import { EmptyState } from './ui/EmptyState';
import { FeedbackBanner } from './ui/FeedbackBanner';
import { Select } from './ui/FormControls';
import { PageHeader } from './ui/PageHeader';
import { Tabs, type TabOption } from './ui/Tabs';

interface SecurityCenterViewProps {
  accounts: CloudflareAccount[];
  userRole: Role;
  userPermissions?: PermissionKey[];
  onOpenDoc?: (docPath: string, anchor?: string | null) => void;
}

interface ZoneSummary {
  id: string;
  name: string;
  status: string;
}

interface AccessConfigState {
  teamDomain: string;
  audienceTag: string;
  enabled: boolean;
  enforceAdminRoutes: boolean;
  autoProvisionUsers: boolean;
  updatedAt?: string | null;
}

const DEFAULT_ACCESS_CONFIG: AccessConfigState = {
  teamDomain: '',
  audienceTag: '',
  enabled: false,
  enforceAdminRoutes: false,
  autoProvisionUsers: false,
  updatedAt: null,
};

const POSTURE_LABEL: Record<string, string> = {
  protected: 'Protected',
  partially_configured: 'Partial',
  not_configured: 'Unconfigured',
  unavailable: 'Unavailable',
  configuration_error: 'Error',
};

export function SecurityCenterView({
  accounts,
  userRole,
  userPermissions,
  onOpenDoc,
}: SecurityCenterViewProps) {
  const connectedAccounts = accounts.filter((a) => a.status === 'connected');
  const [selectedAccountId, setSelectedAccountId] = useState(
    connectedAccounts.find((a) => a.isDefault)?.id || connectedAccounts[0]?.id || ''
  );
  const [activeSection, setActiveSection] = useState<SecurityCenterSection>('overview');
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const canManage = userPermissions
    ? userPermissions.includes('security.manage')
    : userRole === 'org_admin' || userRole === 'super_admin';

  // Shared zone selection state
  const [zones, setZones] = useState<ZoneSummary[]>([]);
  const [selectedZoneId, setSelectedZoneId] = useState('');

  // Overview posture
  const [posture, setPosture] = useState<SecurityPostureReport | null>(null);

  // WAF & Firewall rules
  const [wafData, setWafData] = useState<WafRulesetsResponse | null>(null);
  const [firewallRules, setFirewallRules] = useState<SecurityFirewallRuleItem[]>([]);
  const [firewallAvailable, setFirewallAvailable] = useState(true);
  const [firewallUnavailableReason, setFirewallUnavailableReason] = useState<string | null>(null);

  // Security events filters & telemetry
  const [eventsZoneId, setEventsZoneId] = useState('');
  const [eventsHours, setEventsHours] = useState(24);
  const [eventsAction, setEventsAction] = useState('');
  const [eventsCategory, setEventsCategory] = useState('');
  const [eventsSearch, setEventsSearch] = useState('');
  const [eventsAvailable, setEventsAvailable] = useState(true);
  const [eventsUnavailableReason, setEventsUnavailableReason] = useState<string | null>(null);
  const [securityEvents, setSecurityEvents] = useState<SecurityEventEntry[]>([]);
  const [eventsSinceIso, setEventsSinceIso] = useState<string | null>(null);
  const [eventsUntilIso, setEventsUntilIso] = useState<string | null>(null);

  // Zero Trust Access
  const [accessConfig, setAccessConfig] = useState<AccessConfigState>(DEFAULT_ACCESS_CONFIG);
  const [accessApps, setAccessApps] = useState<SecurityAccessAppItem[]>([]);
  const [accessIdps, setAccessIdps] = useState<SanitizedIdentityProviderItem[]>([]);
  const [appsAvailability, setAppsAvailability] = useState<{ available: boolean; reason: string | null }>({
    available: true,
    reason: null,
  });
  const [idpsAvailability, setIdpsAvailability] = useState<{ available: boolean; reason: string | null }>({
    available: true,
    reason: null,
  });

  // Turnstile
  const [turnstileConfig, setTurnstileConfig] = useState<TurnstileOrgConfigPublic | null>(null);
  const [widgets, setWidgets] = useState<TurnstileWidgetSummary[]>([]);
  const [widgetsAvailable, setWidgetsAvailable] = useState(true);
  const [widgetsUnavailableReason, setWidgetsUnavailableReason] = useState<string | null>(null);

  useEffect(() => {
    if (!selectedAccountId && connectedAccounts.length > 0) {
      setSelectedAccountId(connectedAccounts.find((a) => a.isDefault)?.id || connectedAccounts[0].id);
    }
  }, [connectedAccounts, selectedAccountId]);

  useEffect(() => {
    setEventsZoneId('');
    setPosture(null);
    setWafData(null);
    setFirewallRules([]);
    setSecurityEvents([]);
    setAccessApps([]);
    setAccessIdps([]);
    setWidgets([]);
  }, [selectedAccountId]);

  const loadZones = useCallback(async () => {
    if (!selectedAccountId) {
      setZones([]);
      setSelectedZoneId('');
      return;
    }
    try {
      const res = await apiFetch<{ zones: ZoneSummary[] }>(`/api/dns/${selectedAccountId}/zones`);
      const nextZones = res.zones || [];
      setZones(nextZones);
      setSelectedZoneId((prev) =>
        prev && nextZones.some((z) => z.id === prev) ? prev : nextZones[0]?.id || ''
      );
    } catch {
      setZones([]);
      setSelectedZoneId('');
    }
  }, [selectedAccountId]);

  const loadOverview = useCallback(async () => {
    if (!selectedAccountId || !canManage) return;
    setLoading(true);
    setError(null);
    try {
      const query = selectedZoneId ? `?zoneId=${encodeURIComponent(selectedZoneId)}` : '';
      const res = await apiFetch<{ posture: SecurityPostureReport }>(
        `/api/security/${selectedAccountId}/posture${query}`
      );
      setPosture(res.posture);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to load Security Center posture');
    } finally {
      setLoading(false);
    }
  }, [selectedAccountId, selectedZoneId, canManage]);

  const loadWaf = useCallback(async () => {
    if (!selectedAccountId || !canManage) return;
    setLoading(true);
    setError(null);
    try {
      const query = selectedZoneId ? `?zoneId=${encodeURIComponent(selectedZoneId)}` : '';
      const res = await apiFetch<WafRulesetsResponse>(`/api/security/${selectedAccountId}/waf/rulesets${query}`);
      setWafData(res);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to load WAF rulesets');
    } finally {
      setLoading(false);
    }
  }, [selectedAccountId, selectedZoneId, canManage]);

  const loadFirewallRules = useCallback(async () => {
    if (!selectedAccountId || !selectedZoneId || !canManage) return;
    setLoading(true);
    setError(null);
    try {
      const res = await apiFetch<{
        rules: SecurityFirewallRuleItem[];
        available?: boolean;
        unavailableReason?: string | null;
      }>(`/api/security/${selectedAccountId}/firewall/zones/${selectedZoneId}/rules`);
      setFirewallRules(res.rules || []);
      setFirewallAvailable(res.available !== false);
      setFirewallUnavailableReason(res.unavailableReason ?? null);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to load IP & Country firewall rules');
    } finally {
      setLoading(false);
    }
  }, [selectedAccountId, selectedZoneId, canManage]);

  const loadEvents = useCallback(async () => {
    if (!selectedAccountId || !canManage) return;
    setLoading(true);
    setError(null);
    try {
      const params = new URLSearchParams({
        hours: String(eventsHours),
        limit: '50',
      });
      if (eventsZoneId) params.set('zoneId', eventsZoneId);
      if (eventsAction) params.set('action', eventsAction);
      if (eventsCategory) params.set('category', eventsCategory);
      if (eventsSearch.trim()) params.set('search', eventsSearch.trim());

      const res = await apiFetch<{
        available: boolean;
        unavailableReason: string | null;
        events: SecurityEventEntry[];
        sinceIso: string | null;
        untilIso: string | null;
      }>(`/api/security/${selectedAccountId}/events?${params.toString()}`);

      setEventsAvailable(res.available);
      setEventsUnavailableReason(res.unavailableReason ?? null);
      setSecurityEvents(res.events || []);
      setEventsSinceIso(res.sinceIso ?? null);
      setEventsUntilIso(res.untilIso ?? null);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to load Cloudflare security events');
    } finally {
      setLoading(false);
    }
  }, [selectedAccountId, eventsZoneId, eventsHours, eventsAction, eventsCategory, eventsSearch, canManage]);

  const loadAccess = useCallback(async () => {
    if (!canManage) return;
    setLoading(true);
    setError(null);
    try {
      const [cfgRes, appsRes] = await Promise.all([
        apiFetch<{ config: AccessConfigState }>('/api/security/access-config'),
        selectedAccountId
          ? apiFetch<{
              applications: SecurityAccessAppItem[];
              identityProviders: SanitizedIdentityProviderItem[];
              appsAvailability?: { available: boolean; reason: string | null };
              idpsAvailability?: { available: boolean; reason: string | null };
            }>(`/api/security/${selectedAccountId}/access/apps`)
          : Promise.resolve({
              applications: [],
              identityProviders: [],
              appsAvailability: { available: false, reason: 'Select a Cloudflare account first.' },
              idpsAvailability: { available: false, reason: 'Select a Cloudflare account first.' },
            }),
      ]);
      setAccessConfig(cfgRes.config || DEFAULT_ACCESS_CONFIG);
      setAccessApps(appsRes.applications || []);
      setAccessIdps(appsRes.identityProviders || []);
      setAppsAvailability(appsRes.appsAvailability || { available: true, reason: null });
      setIdpsAvailability(appsRes.idpsAvailability || { available: true, reason: null });
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to load Zero Trust Access settings');
    } finally {
      setLoading(false);
    }
  }, [selectedAccountId, canManage]);

  const loadTurnstile = useCallback(async () => {
    if (!canManage) return;
    setLoading(true);
    setError(null);
    try {
      const [cfgRes, widgetRes] = await Promise.all([
        apiFetch<{ config: TurnstileOrgConfigPublic }>('/api/security/turnstile-config'),
        selectedAccountId
          ? apiFetch<{
              widgets: TurnstileWidgetSummary[];
              available?: boolean;
              unavailableReason?: string | null;
            }>(`/api/security/${selectedAccountId}/turnstile/widgets`)
          : Promise.resolve({
              widgets: [],
              available: false,
              unavailableReason: 'Select a Cloudflare account first.',
            }),
      ]);
      setTurnstileConfig(cfgRes.config);
      setWidgets(widgetRes.widgets || []);
      setWidgetsAvailable(widgetRes.available !== false);
      setWidgetsUnavailableReason(widgetRes.unavailableReason ?? null);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to load Turnstile protection');
    } finally {
      setLoading(false);
    }
  }, [selectedAccountId, canManage]);

  const loadConfiguration = useCallback(async () => {
    if (!canManage) return;
    setLoading(true);
    setError(null);
    try {
      const query = selectedZoneId ? `?zoneId=${encodeURIComponent(selectedZoneId)}` : '';
      const [accessRes, turnstileRes, postureRes] = await Promise.all([
        apiFetch<{ config: AccessConfigState }>('/api/security/access-config'),
        apiFetch<{ config: TurnstileOrgConfigPublic }>('/api/security/turnstile-config'),
        selectedAccountId
          ? apiFetch<{ posture: SecurityPostureReport }>(
              `/api/security/${selectedAccountId}/posture${query}`
            ).catch(() => ({ posture: null }))
          : Promise.resolve({ posture: null }),
      ]);
      setAccessConfig(accessRes.config || DEFAULT_ACCESS_CONFIG);
      setTurnstileConfig(turnstileRes.config);
      if (postureRes.posture) {
        setPosture(postureRes.posture);
      }
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to load security configuration');
    } finally {
      setLoading(false);
    }
  }, [selectedAccountId, selectedZoneId, canManage]);

  const refreshActiveSection = useCallback(async () => {
    if (activeSection === 'overview') await loadOverview();
    else if (activeSection === 'firewall') await loadWaf();
    else if (activeSection === 'ip_country') await loadFirewallRules();
    else if (activeSection === 'events') await loadEvents();
    else if (activeSection === 'access') await loadAccess();
    else if (activeSection === 'turnstile') await loadTurnstile();
    else await loadConfiguration();
  }, [
    activeSection,
    loadOverview,
    loadWaf,
    loadFirewallRules,
    loadEvents,
    loadAccess,
    loadTurnstile,
    loadConfiguration,
  ]);

  useEffect(() => {
    void loadZones();
  }, [loadZones]);

  useEffect(() => {
    void refreshActiveSection();
  }, [refreshActiveSection]);

  const selectedAccount = connectedAccounts.find((a) => a.id === selectedAccountId);
  const selectedZone = zones.find((z) => z.id === selectedZoneId);
  const customRuleCount = wafData?.customRuleset?.rules?.length ?? 0;

  const tabs: Array<TabOption<SecurityCenterSection>> = [
    { id: 'overview', label: 'Security Overview', icon: ShieldCheck },
    { id: 'firewall', label: 'Firewall Rules', icon: ShieldAlert, badge: customRuleCount || undefined },
    { id: 'ip_country', label: 'IP & Country Protection', icon: GlobeLock, badge: firewallRules.length || undefined },
    { id: 'events', label: 'Security Events', icon: Activity },
    { id: 'access', label: 'Zero Trust Access', icon: Lock, badge: accessApps.length || undefined },
    { id: 'turnstile', label: 'Turnstile Protection', icon: KeyRound, badge: widgets.length || undefined },
    { id: 'configuration', label: 'Security Configuration', icon: Settings2 },
  ];

  return (
    <div className="space-y-6">
      <PageHeader
        eyebrow="Governance & Security"
        title="Security Center"
        description="Monitor live domain protection posture and configure WAF firewall rules, IP/Country blocking, security telemetry, Zero Trust Access, and Turnstile."
        actions={
          <>
            <DocHelpButton
              label="Security Guide"
              onClick={onOpenDoc ? () => onOpenDoc('administration/security-hardening.md') : undefined}
            />
            <Select
              aria-label="Target Cloudflare account"
              value={selectedAccountId}
              onChange={(e) => setSelectedAccountId(e.target.value)}
              className="w-full sm:w-auto sm:min-w-[190px]"
            >
              {connectedAccounts.length === 0 && <option value="">No connected accounts</option>}
              {connectedAccounts.map((a) => (
                <option key={a.id} value={a.id}>
                  {a.alias || a.accountName}
                </option>
              ))}
            </Select>
            <Select
              aria-label="Target security zone"
              value={selectedZoneId}
              onChange={(e) => setSelectedZoneId(e.target.value)}
              disabled={zones.length === 0}
              className="w-full sm:w-auto sm:min-w-[180px]"
            >
              {zones.length === 0 && <option value="">No zones discovered</option>}
              {zones.map((z) => (
                <option key={z.id} value={z.id}>
                  {z.name}
                </option>
              ))}
            </Select>
            <Button
              variant="outline"
              size="md"
              disabled={!selectedAccountId || loading || !canManage}
              onClick={() => void refreshActiveSection()}
            >
              <RefreshCw className={`w-3.5 h-3.5 ${loading ? 'animate-spin' : ''}`} />
              <span>Refresh</span>
            </Button>
          </>
        }
      />

      {!canManage && (
        <FeedbackBanner
          variant="warning"
          message="Your role does not include security.manage permissions. Security Center telemetry and configuration require Security Admin or Organization Admin access."
        />
      )}

      {error && <FeedbackBanner variant="error" message={error} onDismiss={() => setError(null)} />}

      <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4">
        <MetricCard
          variant="neutral"
          icon={ShieldCheck}
          label="Protection Posture"
          value={posture ? POSTURE_LABEL[posture.overallStatus] || posture.overallStatus : '—'}
        />
        <MetricCard
          variant="neutral"
          icon={ShieldAlert}
          label="Custom WAF + IP Rules"
          value={customRuleCount + firewallRules.length}
        />
        <MetricCard
          variant="neutral"
          icon={Lock}
          label="Zero Trust Apps"
          value={accessApps.length}
        />
        <MetricCard
          variant="neutral"
          icon={KeyRound}
          label="Turnstile Widgets"
          value={widgets.length}
        />
      </div>

      <Tabs
        variant="segmented"
        tabs={tabs}
        activeTab={activeSection}
        onChange={setActiveSection}
        ariaLabel="Security Center sections"
      />

      {connectedAccounts.length === 0 ? (
        <Card padding="none">
          <EmptyState
            icon={Shield}
            title="No connected Cloudflare accounts"
            description="Connect a Cloudflare account to inspect security posture, WAF rulesets, security events, Zero Trust Access applications, and Turnstile protection."
          />
        </Card>
      ) : !canManage ? (
        <Card padding="none">
          <EmptyState
            icon={Lock}
            title="Security management access required"
            description="Ask an Organization Admin to grant the security.manage permission to inspect and configure Cloudflare security controls."
          />
        </Card>
      ) : activeSection === 'overview' ? (
        <SecurityOverviewSection
          posture={posture}
          loading={loading}
          onSelectSection={setActiveSection}
          onRefresh={() => void loadOverview()}
        />
      ) : activeSection === 'firewall' ? (
        <WafFirewallSection
          accountId={selectedAccountId}
          zoneId={selectedZoneId}
          zoneName={selectedZone?.name || ''}
          wafData={wafData}
          canManage={canManage}
          loading={loading}
          onRefresh={loadWaf}
        />
      ) : activeSection === 'ip_country' ? (
        <IpCountryProtectionSection
          accountId={selectedAccountId}
          zoneId={selectedZoneId}
          zoneName={selectedZone?.name || ''}
          rules={firewallRules}
          available={firewallAvailable}
          unavailableReason={firewallUnavailableReason}
          canManage={canManage}
          loading={loading}
          onRefresh={loadFirewallRules}
        />
      ) : activeSection === 'events' ? (
        <SecurityEventsSection
          zones={zones}
          selectedZoneId={eventsZoneId}
          onChangeZoneId={setEventsZoneId}
          hours={eventsHours}
          onChangeHours={setEventsHours}
          actionFilter={eventsAction}
          onChangeActionFilter={setEventsAction}
          categoryFilter={eventsCategory}
          onChangeCategoryFilter={setEventsCategory}
          searchQuery={eventsSearch}
          onChangeSearchQuery={setEventsSearch}
          available={eventsAvailable}
          unavailableReason={eventsUnavailableReason}
          events={securityEvents}
          sinceIso={eventsSinceIso}
          untilIso={eventsUntilIso}
          loading={loading}
        />
      ) : activeSection === 'access' ? (
        <ZeroTrustAccessSection
          accountId={selectedAccountId}
          applications={accessApps}
          identityProviders={accessIdps}
          appsAvailability={appsAvailability}
          idpsAvailability={idpsAvailability}
          canManage={canManage}
          loading={loading}
          onRefresh={loadAccess}
        />
      ) : activeSection === 'turnstile' ? (
        <TurnstileProtectionSection
          accountId={selectedAccountId}
          widgets={widgets}
          widgetsAvailable={widgetsAvailable}
          widgetsUnavailableReason={widgetsUnavailableReason}
          turnstileConfig={turnstileConfig}
          canManage={canManage}
          loading={loading}
          onRefresh={loadTurnstile}
          onJumpToConfig={() => setActiveSection('configuration')}
        />
      ) : (
        <SecurityConfigurationSection
          selectedAccount={selectedAccount}
          accessConfig={accessConfig}
          turnstileConfig={turnstileConfig}
          posture={posture}
          canManage={canManage}
          onRefresh={loadConfiguration}
        />
      )}

      {selectedAccountId && (
        <AiWorkflowAdvisor
          domain="security"
          title="Security & WAF AI Advisor"
          description="Ask AI to diagnose WAF or IP access issues and stage validated rule proposals requiring your explicit confirmation."
          placeholder="e.g., Suggest a safe WAF rule to block abusive POST requests to /wp-login.php or analyze IP access policy"
          accountId={selectedAccountId}
          zoneId={selectedZoneId || undefined}
          context={{ activeSection, zoneCount: zones.length }}
          onExecuted={refreshActiveSection}
        />
      )}
    </div>
  );
}

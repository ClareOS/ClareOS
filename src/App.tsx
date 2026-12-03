import { Suspense, lazy, useCallback, useEffect, useMemo, useState } from 'react';
import { ArrowRightLeft, Bell, Briefcase, Loader2, PanelLeftOpen, Search } from 'lucide-react';
import { CommandPalette } from './components/layout/CommandPalette';
import { MobileBottomNavbar, MobileTabletHeader } from './components/layout/MobileTabletNav';
import { ALL_NAV_ITEMS, NAV_SECTIONS, type NavTab, type PaletteEntry } from './components/layout/navigation';
import { NotificationDrawer } from './components/layout/NotificationDrawer';
import { WorkspaceSidebar } from './components/layout/SidebarNav';
import { BrandMark } from './components/ui/BrandMark';
import { FeedbackBanner } from './components/ui/FeedbackBanner';
import { ToastProvider, useToast } from './components/ui/ToastProvider';
import { ApiError, apiFetch, clearAuthTokens, setAuthTokens } from './lib/api';
import type { DocEntry } from './lib/docs-index';

const AccountsView = lazy(() => import('./components/AccountsView').then((m) => ({ default: m.AccountsView })));
const AgencyWorkspaceView = lazy(() =>
  import('./components/AgencyWorkspaceView').then((m) => ({ default: m.AgencyWorkspaceView }))
);
const AuthView = lazy(() => import('./components/AuthView').then((m) => ({ default: m.AuthView })));
const CloudflareAiView = lazy(() =>
  import('./components/ai/CloudflareAiView').then((m) => ({ default: m.CloudflareAiView }))
);
const DeploymentsView = lazy(() => import('./components/DeploymentsView').then((m) => ({ default: m.DeploymentsView })));
const DomainsWorkspaceView = lazy(() =>
  import('./components/domains/DomainsWorkspaceView').then((m) => ({ default: m.DomainsWorkspaceView }))
);
const DocsView = lazy(() => import('./components/DocsView').then((m) => ({ default: m.DocsView })));
const PublicDocsPage = lazy(() => import('./components/DocsView').then((m) => ({ default: m.PublicDocsPage })));
const GitTriggersView = lazy(() => import('./components/GitTriggersView').then((m) => ({ default: m.GitTriggersView })));
const HistoryView = lazy(() => import('./components/HistoryAndVersionsView').then((m) => ({ default: m.HistoryView })));
const VersionsView = lazy(() => import('./components/HistoryAndVersionsView').then((m) => ({ default: m.VersionsView })));
const IdentitySecurityView = lazy(() => import('./components/IdentitySecurityView').then((m) => ({ default: m.IdentitySecurityView })));
const LandingView = lazy(() => import('./components/LandingView').then((m) => ({ default: m.LandingView })));
const MonitoringView = lazy(() => import('./components/MonitoringAndTeamView').then((m) => ({ default: m.MonitoringView })));
import type { MonitoringTab } from './components/monitoring/MonitoringView';
const SettingsView = lazy(() => import('./components/MonitoringAndTeamView').then((m) => ({ default: m.SettingsView })));
const TeamView = lazy(() => import('./components/MonitoringAndTeamView').then((m) => ({ default: m.TeamView })));
const OrganizationsView = lazy(() => import('./components/OrganizationsView').then((m) => ({ default: m.OrganizationsView })));
const OverviewView = lazy(() => import('./components/OverviewView').then((m) => ({ default: m.OverviewView })));
const ProjectsView = lazy(() => import('./components/ProjectsView').then((m) => ({ default: m.ProjectsView })));
const ResourcesView = lazy(() => import('./components/ResourcesView').then((m) => ({ default: m.ResourcesView })));
const SecurityCenterView = lazy(() => import('./components/SecurityCenterView').then((m) => ({ default: m.SecurityCenterView })));
const SitesAppsView = lazy(() =>
  import('./components/sites/SitesAppsView').then((m) => ({ default: m.SitesAppsView }))
);
const WorkerProxyView = lazy(() => import('./components/WorkerProxyView').then((m) => ({ default: m.WorkerProxyView })));
const WorkersView = lazy(() => import('./components/WorkersView').then((m) => ({ default: m.WorkersView })));
import {
  extractVerifyTokenFromLocation,
  submitOneClickEmailVerification,
  type EmailVerificationStatus,
} from './lib/email-verification';
import {
  getSavedExperienceMode,
  getSavedSidebarMode,
  getSavedTabletRailCollapsed,
  isOnboardingDismissed,
  loadCollapsedSections,
  loadFavorites,
  loadRecentItems,
  saveCollapsedSections,
  saveExperienceMode,
  saveFavorites,
  saveRecentItems,
  saveSidebarMode,
  saveTabletRailCollapsed,
  setOnboardingDismissed as persistOnboardingDismissed,
  type ExperienceMode,
  type SavedWorkspaceItem,
  type SidebarMode,
} from './lib/preferences';
import {
  buildPublicPath,
  parsePublicLocation,
  type ParsedPublicLocation,
  type PublicRouteName,
} from './lib/routes';
import {
  applyThemeToDocument,
  getSavedThemePreference,
  resolveTheme,
  type ResolvedTheme,
  type ThemePreference,
} from './lib/theme';
import type {
  AgencySwitchableClient,
  AgencyWorkspaceOverview,
  AuthUser,
  CloudflareAccount,
  DeploymentBatch,
  DeploymentJob,
  OrganizationMembership,
  OverviewMetrics,
  WorkerProject,
  WorkspaceNotification,
} from './types/api';

export default function App() {
  return (
    <ToastProvider>
      <AppShell />
    </ToastProvider>
  );
}

function AppShell() {
  const toast = useToast();
  const [themePreference, setThemePreference] = useState<ThemePreference>(() => getSavedThemePreference());
  const [resolvedTheme, setResolvedTheme] = useState<ResolvedTheme>(() => resolveTheme(getSavedThemePreference()));

  const [user, setUser] = useState<AuthUser | null>(null);
  const [pendingMfaRequired, setPendingMfaRequired] = useState(false);
  const [organizations, setOrganizations] = useState<OrganizationMembership[]>([]);
  const [checkingAuth, setCheckingAuth] = useState(true);
  const [workspaceError, setWorkspaceError] = useState<string | null>(null);
  const [activeTab, setActiveTab] = useState<NavTab>('overview');
  const [mobileMenuOpen, setMobileMenuOpen] = useState(false);

  const [sidebarMode, setSidebarMode] = useState<SidebarMode>(() => getSavedSidebarMode());
  const [experienceMode, setExperienceMode] = useState<ExperienceMode>(() => getSavedExperienceMode());
  const [tabletRailCollapsed, setTabletRailCollapsed] = useState<boolean>(() => getSavedTabletRailCollapsed());
  const [collapsedSections, setCollapsedSections] = useState<Record<string, boolean>>(() =>
    loadCollapsedSections()
  );

  // Favorites, Recent & Onboarding
  const [favorites, setFavorites] = useState<SavedWorkspaceItem[]>([]);
  const [recentItems, setRecentItems] = useState<SavedWorkspaceItem[]>([]);
  const [onboardingDismissed, setOnboardingDismissedState] = useState(false);

  // Core workspace state
  const [metrics, setMetrics] = useState<OverviewMetrics | null>(null);
  const [accounts, setAccounts] = useState<CloudflareAccount[]>([]);
  const [projects, setProjects] = useState<WorkerProject[]>([]);
  const [deployments, setDeployments] = useState<DeploymentJob[]>([]);
  const [batches, setBatches] = useState<DeploymentBatch[]>([]);
  const [notifications, setNotifications] = useState<WorkspaceNotification[]>([]);
  const [dismissedNotifications, setDismissedNotifications] = useState<string[]>(() => {
    if (typeof window === 'undefined') return [];
    try {
      const raw = window.localStorage.getItem('wm_dismissed_notifications');
      return raw ? (JSON.parse(raw) as string[]) : [];
    } catch {
      return [];
    }
  });
  const [preselectedDeployProjectId, setPreselectedDeployProjectId] = useState<string | null>(null);
  const [preselectedSiteAppProjectId, setPreselectedSiteAppProjectId] = useState<string | null>(null);
  const [preselectedProjectId, setPreselectedProjectId] = useState<string | null>(null);
  const [preselectedProjectSubTab, setPreselectedProjectSubTab] = useState<
    'code' | 'wrangler' | 'bindings' | 'builds' | 'settings' | null
  >(null);
  const [monitoringFocus, setMonitoringFocus] = useState<{
    tab: MonitoringTab;
    scriptName?: string | null;
    projectId?: string | null;
  }>({ tab: 'monitors', scriptName: null, projectId: null });
  const [syncingAll, setSyncingAll] = useState(false);
  const [switchingOrg, setSwitchingOrg] = useState(false);
  const [switchableClients, setSwitchableClients] = useState<AgencySwitchableClient[]>([]);
  const [switchingClientContext, setSwitchingClientContext] = useState(false);
  const [revokedClientNotice, setRevokedClientNotice] = useState<string | null>(null);
  const [allDocs, setAllDocs] = useState<DocEntry[]>([]);

  useEffect(() => {
    let active = true;
    import('./lib/docs-index')
      .then((mod) => {
        if (active) setAllDocs(mod.ALL_DOCS);
      })
      .catch(() => undefined);
    return () => {
      active = false;
    };
  }, []);

  // Command Palette & Notification Drawer state
  const [paletteOpen, setPaletteOpen] = useState(false);
  const [paletteQuery, setPaletteQuery] = useState('');
  const [paletteActiveIdx, setPaletteActiveIdx] = useState(0);
  const [notificationsOpen, setNotificationsOpen] = useState(false);
  const [publicLocation, setPublicLocation] = useState<ParsedPublicLocation>(() =>
    typeof window === 'undefined'
      ? { route: 'landing', docPath: 'README.md', docAnchor: null }
      : parsePublicLocation(window.location.pathname, window.location.search, window.location.hash)
  );
  const [activeDocPath, setActiveDocPath] = useState(() =>
    typeof window === 'undefined'
      ? 'README.md'
      : parsePublicLocation(window.location.pathname, window.location.search, window.location.hash).docPath
  );
  const [activeDocAnchor, setActiveDocAnchor] = useState<string | null>(() =>
    typeof window === 'undefined'
      ? null
      : parsePublicLocation(window.location.pathname, window.location.search, window.location.hash).docAnchor
  );
  const [emailVerifyStatus, setEmailVerifyStatus] = useState<{
    status: Exclude<EmailVerificationStatus, 'idle'>;
    message: string;
  } | null>(null);

  const navigatePublic = useCallback(
    (route: PublicRouteName, docPath?: string, docAnchor?: string | null) => {
      const nextDocPath = docPath || 'README.md';
      const nextAnchor = docAnchor ?? null;
      setPublicLocation({ route, docPath: nextDocPath, docAnchor: nextAnchor });
      if (typeof window !== 'undefined') {
        const targetUrl = buildPublicPath(route, nextDocPath, nextAnchor);
        const currentUrl = `${window.location.pathname}${window.location.search}${window.location.hash}`;
        if (currentUrl !== targetUrl) {
          window.history.pushState({}, '', targetUrl);
        }
        if (!nextAnchor) {
          window.scrollTo({ top: 0, behavior: 'auto' });
        }
      }
    },
    []
  );

  useEffect(() => {
    if (typeof window === 'undefined') return;
    const onPopState = () => {
      const parsed = parsePublicLocation(window.location.pathname, window.location.search, window.location.hash);
      setPublicLocation(parsed);
      if (parsed.route === 'docs') {
        setActiveDocPath(parsed.docPath);
        setActiveDocAnchor(parsed.docAnchor);
        if (user) {
          setActiveTab('docs');
        }
      }
    };
    window.addEventListener('popstate', onPopState);
    return () => window.removeEventListener('popstate', onPopState);
  }, [user]);

  // Sync per-org persisted preferences when organization changes
  useEffect(() => {
    if (!user?.organizationId) return;
    setFavorites(loadFavorites(user.organizationId));
    setRecentItems(loadRecentItems(user.organizationId));
    setOnboardingDismissedState(isOnboardingDismissed(user.organizationId));
  }, [user?.organizationId]);

  const recordRecent = useCallback(
    (entry: Omit<SavedWorkspaceItem, 'timestamp'>) => {
      if (!user?.organizationId) return;
      setRecentItems((prev) => {
        const filtered = prev.filter((i) => i.id !== entry.id);
        const next: SavedWorkspaceItem[] = [{ ...entry, timestamp: Date.now() }, ...filtered].slice(0, 10);
        saveRecentItems(next, user.organizationId);
        return next;
      });
    },
    [user?.organizationId]
  );

  const toggleFavorite = useCallback(
    (entry: Omit<SavedWorkspaceItem, 'timestamp'>) => {
      if (!user?.organizationId) return;
      setFavorites((prev) => {
        const exists = prev.some((i) => i.id === entry.id);
        const next = exists
          ? prev.filter((i) => i.id !== entry.id)
          : [{ ...entry, timestamp: Date.now() }, ...prev].slice(0, 20);
        saveFavorites(next, user.organizationId);
        return next;
      });
    },
    [user?.organizationId]
  );

  const handleDismissOnboarding = useCallback(() => {
    setOnboardingDismissedState(true);
    persistOnboardingDismissed(true, user?.organizationId);
  }, [user?.organizationId]);

  const handleRestoreOnboarding = useCallback(() => {
    setOnboardingDismissedState(false);
    persistOnboardingDismissed(false, user?.organizationId);
  }, [user?.organizationId]);

  const navigateToTab = useCallback(
    (tab: NavTab) => {
      setActiveTab(tab);
      if (tab !== 'overview' && tab !== 'docs') {
        const navMeta = ALL_NAV_ITEMS.find((i) => i.id === tab);
        if (navMeta) {
          recordRecent({
            id: `page:${tab}`,
            kind: 'page',
            label: navMeta.label,
            targetTab: tab,
          });
        }
      }
    },
    [recordRecent]
  );

  const openDoc = useCallback(
    (docPath: string, anchor?: string | null) => {
      setActiveDocPath(docPath);
      setActiveDocAnchor(anchor ?? null);
      setActiveTab('docs');
      const foundDoc = allDocs.find((d) => d.path === docPath);
      if (foundDoc && docPath !== 'README.md') {
        recordRecent({
          id: `doc:${docPath}`,
          kind: 'doc',
          label: foundDoc.title,
          targetTab: 'docs',
          docPath,
        });
      }
    },
    [allDocs, recordRecent]
  );

  useEffect(() => {
    setResolvedTheme(applyThemeToDocument(themePreference));
    if (themePreference !== 'system' || typeof window === 'undefined' || typeof window.matchMedia !== 'function') {
      return;
    }
    const mq = window.matchMedia('(prefers-color-scheme: dark)');
    const onMediaChange = () => {
      setResolvedTheme(applyThemeToDocument('system'));
    };
    mq.addEventListener?.('change', onMediaChange);
    return () => mq.removeEventListener?.('change', onMediaChange);
  }, [themePreference]);

  const toggleTheme = useCallback(() => {
    setThemePreference((prev) => {
      if (prev === 'dark') return 'light';
      if (prev === 'light') return 'system';
      return 'dark';
    });
  }, []);

  const updateSidebarMode = useCallback((next: SidebarMode) => {
    setSidebarMode(next);
    saveSidebarMode(next);
  }, []);

  const updateExperienceMode = useCallback((next: ExperienceMode) => {
    setExperienceMode(next);
    saveExperienceMode(next);
  }, []);

  const refreshNotifications = useCallback(async () => {
    try {
      const res = await apiFetch<{ notifications: WorkspaceNotification[] }>('/api/monitoring/notifications');
      setNotifications(res.notifications || []);
    } catch {
      // Non-fatal
    }
  }, []);

  const fetchOptionalWorkspaceSlice = useCallback(async <T,>(fn: () => Promise<T>, fallback: T): Promise<T> => {
    try {
      return await fn();
    } catch (err) {
      if (err instanceof ApiError && err.status === 403) {
        return fallback;
      }
      throw err;
    }
  }, []);

  const refreshWorkspace = useCallback(async () => {
    try {
      setWorkspaceError(null);
      const [meRes, overviewRes, accountsRes, projectsRes, deploymentsRes, notifRes, agencyRes] = await Promise.all([
        apiFetch<{
          user: AuthUser;
          organizations?: OrganizationMembership[];
          csrfToken: string;
          revokedClientContextNotice?: string | null;
        }>('/api/auth/me'),
        fetchOptionalWorkspaceSlice(
          () => apiFetch<{ metrics: OverviewMetrics | null }>('/api/monitoring/overview'),
          { metrics: null }
        ),
        fetchOptionalWorkspaceSlice(
          () => apiFetch<{ accounts: CloudflareAccount[] }>('/api/accounts?pageSize=100'),
          { accounts: [] }
        ),
        fetchOptionalWorkspaceSlice(
          () => apiFetch<{ projects: WorkerProject[] }>('/api/projects'),
          { projects: [] }
        ),
        fetchOptionalWorkspaceSlice(
          () => apiFetch<{ deployments: DeploymentJob[]; batches: DeploymentBatch[] }>('/api/deployments?pageSize=50'),
          { deployments: [], batches: [] }
        ),
        apiFetch<{ notifications: WorkspaceNotification[] }>('/api/monitoring/notifications').catch(() => ({
          notifications: [],
        })),
        apiFetch<AgencyWorkspaceOverview>('/api/agency/workspace').catch(() => null),
      ]);
      setAuthTokens(meRes.csrfToken);
      setUser(meRes.user);
      if (meRes.revokedClientContextNotice) {
        setRevokedClientNotice(meRes.revokedClientContextNotice);
      }
      if (meRes.organizations) setOrganizations(meRes.organizations);
      setMetrics(overviewRes.metrics);
      setAccounts(accountsRes.accounts);
      setProjects(projectsRes.projects);
      setDeployments(deploymentsRes.deployments);
      setBatches(deploymentsRes.batches);
      setNotifications(notifRes.notifications || []);
      setSwitchableClients(agencyRes?.switchableClients || []);
    } catch (err) {
      const message = err instanceof Error ? err.message : 'Unable to refresh workspace data';
      setWorkspaceError(message);
      throw err;
    }
  }, [fetchOptionalWorkspaceSlice]);

  useEffect(() => {
    apiFetch<{
      user: AuthUser;
      organizations?: OrganizationMembership[];
      csrfToken: string;
      mfaRequired?: boolean;
      revokedClientContextNotice?: string | null;
    }>('/api/auth/me')
      .then((res) => {
        if (res.mfaRequired) {
          setAuthTokens(res.csrfToken);
          setPendingMfaRequired(true);
          setUser(null);
          setPublicLocation((prev) =>
            prev.route === 'landing' ? { route: 'login', docPath: 'README.md', docAnchor: null } : prev
          );
          return;
        }
        setPendingMfaRequired(false);
        setAuthTokens(res.csrfToken);
        setUser(res.user);
        if (res.revokedClientContextNotice) {
          setRevokedClientNotice(res.revokedClientContextNotice);
        }
        if (typeof window !== 'undefined') {
          const initialParsed = parsePublicLocation(
            window.location.pathname,
            window.location.search,
            window.location.hash
          );
          if (initialParsed.route === 'docs') {
            setActiveDocPath(initialParsed.docPath);
            setActiveDocAnchor(initialParsed.docAnchor);
            setActiveTab('docs');
          } else {
            const urlParams = new URLSearchParams(window.location.search);
            const tabParam = urlParams.get('tab');
            const cfOAuthStatus = urlParams.get('cf_oauth');
            const matchedNavTab = tabParam && ALL_NAV_ITEMS.some((item) => item.id === tabParam);
            if (matchedNavTab) {
              setActiveTab(tabParam as NavTab);
            } else if (tabParam === 'settings' || cfOAuthStatus) {
              setActiveTab('settings');
            }
            if (cfOAuthStatus === 'connected') {
              const count = Number(urlParams.get('accounts') || '1');
              toast.success(
                `Connected ${Number.isFinite(count) && count > 0 ? count : 1} Cloudflare account(s) via OAuth 2.0 PKCE.`
              );
              window.history.replaceState({}, '', '/');
            } else if (cfOAuthStatus === 'error') {
              toast.error(urlParams.get('cf_oauth_message') || 'Cloudflare OAuth authorization failed.');
              window.history.replaceState({}, '', '/');
            } else if (
              initialParsed.route === 'login' ||
              initialParsed.route === 'register' ||
              initialParsed.route === 'forgot-password' ||
              initialParsed.route === 'reset-password' ||
              initialParsed.route === 'verify-email'
            ) {
              window.history.replaceState({}, '', '/');
            }
          }
        }
        if (res.organizations) setOrganizations(res.organizations);
        return Promise.all([
          fetchOptionalWorkspaceSlice(
            () => apiFetch<{ metrics: OverviewMetrics | null }>('/api/monitoring/overview'),
            { metrics: null }
          ),
          fetchOptionalWorkspaceSlice(
            () => apiFetch<{ accounts: CloudflareAccount[] }>('/api/accounts?pageSize=100'),
            { accounts: [] }
          ),
          fetchOptionalWorkspaceSlice(
            () => apiFetch<{ projects: WorkerProject[] }>('/api/projects'),
            { projects: [] }
          ),
          fetchOptionalWorkspaceSlice(
            () => apiFetch<{ deployments: DeploymentJob[]; batches: DeploymentBatch[] }>('/api/deployments?pageSize=50'),
            { deployments: [], batches: [] }
          ),
          apiFetch<{ notifications: WorkspaceNotification[] }>('/api/monitoring/notifications').catch(() => ({
            notifications: [],
          })),
          apiFetch<AgencyWorkspaceOverview>('/api/agency/workspace').catch(() => null),
        ])
          .then(([overviewRes, accountsRes, projectsRes, deploymentsRes, notifRes, agencyRes]) => {
            setMetrics(overviewRes.metrics);
            setAccounts(accountsRes.accounts);
            setProjects(projectsRes.projects);
            setDeployments(deploymentsRes.deployments);
            setBatches(deploymentsRes.batches);
            setNotifications(notifRes.notifications || []);
            setSwitchableClients(agencyRes?.switchableClients || []);
          })
          .catch((err) => {
            setWorkspaceError(err instanceof Error ? err.message : 'Failed to load workspace resources');
          });
      })
      .catch(() => {
        setUser(null);
      })
      .finally(() => {
        setCheckingAuth(false);
      });
  }, [fetchOptionalWorkspaceSlice]);

  useEffect(() => {
    if (typeof window === 'undefined') return;
    const extracted = extractVerifyTokenFromLocation(
      window.location.search,
      window.location.pathname,
      window.location.hash
    );
    if (extracted.status === 'absent') return;

    setPublicLocation({ route: 'verify-email', docPath: 'README.md', docAnchor: null });
    if (extracted.status === 'valid') {
      setEmailVerifyStatus({
        status: 'verifying',
        message: 'Verifying your email address...',
      });
    }

    let active = true;
    submitOneClickEmailVerification({
      search: window.location.search,
      pathname: window.location.pathname,
      hash: window.location.hash,
      replaceHistory: (cleanedUrl) => {
        window.history.replaceState({}, '', cleanedUrl);
      },
      postVerify: async (token) => {
        await apiFetch('/api/auth/verify-email', {
          method: 'POST',
          body: JSON.stringify({ token }),
        });
      },
    }).then((result) => {
      if (!active || result.action === 'none') return;
      if (result.action === 'success') {
        setEmailVerifyStatus({
          status: 'success',
          message: result.message || 'Email address verified.',
        });
        apiFetch<{ user: AuthUser; csrfToken?: string; mfaRequired?: boolean }>('/api/auth/me')
          .then((meRes) => {
            if (!active || meRes.mfaRequired || !meRes.user) return;
            setAuthTokens(meRes.csrfToken);
            setUser(meRes.user);
          })
          .catch(() => {
            // stays on AuthView
          });
      } else if (result.action === 'error') {
        setEmailVerifyStatus({
          status: 'error',
          message: result.message || 'Email verification failed.',
        });
      }
    });

    return () => {
      active = false;
    };
  }, []);

  const handleAuthenticated = async (authedUser: AuthUser) => {
    setPendingMfaRequired(false);
    setUser(authedUser);
    if (typeof window !== 'undefined') {
      const currentParsed = parsePublicLocation(
        window.location.pathname,
        window.location.search,
        window.location.hash
      );
      if (currentParsed.route !== 'landing' && currentParsed.route !== 'docs') {
        window.history.replaceState({}, '', '/');
      }
    }
    await refreshWorkspace().catch(() => {});
  };

  const handleSwitchOrg = async (organizationId: string) => {
    if (!organizationId || organizationId === user?.organizationId) return;
    setSwitchingOrg(true);
    try {
      const res = await apiFetch<{ csrfToken: string }>('/api/auth/switch-organization', {
        method: 'POST',
        body: JSON.stringify({ organizationId }),
      });
      setAuthTokens(res.csrfToken);
      await refreshWorkspace();
      const targetOrg = organizations.find((o) => o.organizationId === organizationId);
      toast.success(`Switched workspace to ${targetOrg?.organizationName || 'selected organization'}.`);
    } catch (err) {
      toast.error(err instanceof Error ? err.message : 'Failed to switch organization');
    } finally {
      setSwitchingOrg(false);
    }
  };

  const handleSwitchClientContext = useCallback(
    async (clientOrganizationId: string) => {
      if (!clientOrganizationId) return;
      setSwitchingClientContext(true);
      try {
        const res = await apiFetch<{ agencyContext: { clientOrganizationName: string } }>(
          '/api/agency/context/switch',
          {
            method: 'POST',
            body: JSON.stringify({ clientOrganizationId }),
          }
        );
        setRevokedClientNotice(null);
        await refreshWorkspace();
        toast.success(`Switched into delegated client context: ${res.agencyContext.clientOrganizationName}.`);
      } catch (err) {
        toast.error(err instanceof Error ? err.message : 'Unable to switch client context');
      } finally {
        setSwitchingClientContext(false);
      }
    },
    [refreshWorkspace, toast]
  );

  const handleClearClientContext = useCallback(async () => {
    setSwitchingClientContext(true);
    try {
      await apiFetch('/api/agency/context/clear', { method: 'POST', body: JSON.stringify({}) });
      await refreshWorkspace();
      toast.success('Returned to home agency workspace.');
    } catch (err) {
      toast.error(err instanceof Error ? err.message : 'Unable to return to home workspace');
    } finally {
      setSwitchingClientContext(false);
    }
  }, [refreshWorkspace, toast]);

  const handleLogout = useCallback(async () => {
    try {
      await apiFetch('/api/auth/logout', { method: 'POST' });
    } finally {
      clearAuthTokens();
      setPendingMfaRequired(false);
      setUser(null);
      setOrganizations([]);
      setSwitchableClients([]);
      setRevokedClientNotice(null);
      setAccounts([]);
      setProjects([]);
      setDeployments([]);
      setBatches([]);
      setNotifications([]);
      setMetrics(null);
      setPaletteOpen(false);
      setNotificationsOpen(false);
      setMobileMenuOpen(false);
      setPublicLocation({ route: 'login', docPath: 'README.md', docAnchor: null });
      if (typeof window !== 'undefined') {
        window.history.replaceState({}, '', '/login');
      }
    }
  }, []);

  const handleSyncAll = useCallback(async () => {
    setSyncingAll(true);
    try {
      await apiFetch('/api/workers/sync', { method: 'POST', body: JSON.stringify({}) });
      await refreshWorkspace();
      toast.success('Synchronized Cloudflare accounts and Worker inventory.');
    } catch (err) {
      toast.error(err instanceof Error ? err.message : 'Account synchronization failed');
    } finally {
      setSyncingAll(false);
    }
  }, [refreshWorkspace, toast]);

  // Global Cmd+K / Ctrl+K, Cmd+B / Ctrl+B sidebar toggle, & Escape handling
  useEffect(() => {
    if (!user) return;
    const onKeyDown = (e: KeyboardEvent) => {
      if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === 'k') {
        e.preventDefault();
        setPaletteOpen((prev) => !prev);
        setPaletteQuery('');
        setPaletteActiveIdx(0);
      } else if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === 'b') {
        e.preventDefault();
        updateSidebarMode(sidebarMode === 'hidden' ? 'expanded' : sidebarMode === 'expanded' ? 'collapsed' : 'hidden');
      } else if (e.key === 'Escape') {
        if (paletteOpen) setPaletteOpen(false);
        if (notificationsOpen) setNotificationsOpen(false);
        if (mobileMenuOpen) setMobileMenuOpen(false);
      }
    };
    window.addEventListener('keydown', onKeyDown);
    return () => window.removeEventListener('keydown', onKeyDown);
  }, [user, paletteOpen, notificationsOpen, mobileMenuOpen, sidebarMode, updateSidebarMode]);

  const paletteEntries = useMemo<PaletteEntry[]>(() => {
    const list: PaletteEntry[] = [];

    for (const fav of favorites) {
      list.push({
        id: `fav:${fav.id}`,
        category: 'Favorite',
        title: fav.label,
        subtitle: fav.docPath ? `Pinned Documentation · ${fav.docPath}` : 'Pinned Workspace Page',
        keywords: `pinned favorite star ${fav.label}`,
        onSelect: () => {
          if (fav.docPath) openDoc(fav.docPath);
          else navigateToTab(fav.targetTab as NavTab);
          setPaletteOpen(false);
        },
      });
    }

    for (const item of ALL_NAV_ITEMS) {
      list.push({
        id: `nav:${item.id}`,
        category: 'Navigation',
        title: item.label,
        subtitle: `${item.sectionTitle} · Open ${item.label}`,
        keywords: item.keywords,
        onSelect: () => {
          navigateToTab(item.id);
          setPaletteOpen(false);
        },
      });
    }

    // Settings quick sections
    list.push(
      {
        id: 'setting:theme',
        category: 'Settings',
        title: 'Interface Theme (Light / Dark / System)',
        subtitle: 'Settings · Switch workspace appearance and contrast',
        keywords: 'appearance dark midnight blue light system theme',
        onSelect: () => {
          navigateToTab('settings');
          setPaletteOpen(false);
        },
      },
      {
        id: 'setting:org-sync',
        category: 'Settings',
        title: 'Organization Preferences & Sync Interval',
        subtitle: 'Settings · Rename workspace or change Cloudflare sync cadence',
        keywords: 'organization sync interval minutes preferences',
        onSelect: () => {
          navigateToTab('settings');
          setPaletteOpen(false);
        },
      },
      {
        id: 'setting:oauth',
        category: 'Settings',
        title: 'Cloudflare OAuth 2.0 & Credential Vault',
        subtitle: 'Settings · Inspect OAuth redirect URI and encryption posture',
        keywords: 'oauth redirect uri aes-256 encryption credentials',
        onSelect: () => {
          navigateToTab('settings');
          setPaletteOpen(false);
        },
      },
      {
        id: 'setting:mfa',
        category: 'Settings',
        title: 'MFA (TOTP) & WebAuthn Passkeys',
        subtitle: 'Security & Identity · Configure 2FA, recovery codes, and passkeys',
        keywords: 'security mfa totp 2fa passkey webauthn sessions',
        onSelect: () => {
          navigateToTab('security');
          setPaletteOpen(false);
        },
      }
    );

    list.push(
      {
        id: 'action:sync',
        category: 'Action',
        title: 'Sync All Accounts & Workers',
        subtitle: 'Pull latest Cloudflare Worker inventory across connected accounts',
        keywords: 'refresh inventory cloudflare',
        onSelect: () => {
          setPaletteOpen(false);
          handleSyncAll();
        },
      },
      {
        id: 'action:sidebar-expanded',
        category: 'Action',
        title: 'Show Expanded Sidebar',
        subtitle: 'Display full navigation rail with icons and labels',
        keywords: 'sidebar show expand navigation panel',
        onSelect: () => {
          updateSidebarMode('expanded');
          setPaletteOpen(false);
        },
      },
      {
        id: 'action:sidebar-collapsed',
        category: 'Action',
        title: 'Collapse Sidebar to Icons',
        subtitle: 'Switch navigation rail to compact icon-only mode',
        keywords: 'sidebar collapse compact icons',
        onSelect: () => {
          updateSidebarMode('collapsed');
          setPaletteOpen(false);
        },
      },
      {
        id: 'action:sidebar-hidden',
        category: 'Action',
        title: 'Hide Sidebar',
        subtitle: 'Close sidebar completely and reclaim full workspace width',
        keywords: 'sidebar hide close full width',
        onSelect: () => {
          updateSidebarMode('hidden');
          setPaletteOpen(false);
        },
      },
      {
        id: 'action:theme-dark',
        category: 'Action',
        title: 'Use Cloud Dark Mode',
        subtitle: 'Switch ClareOS interface to midnight-blue dark gradient mode',
        keywords: 'theme appearance dark night midnight blue',
        onSelect: () => {
          setThemePreference('dark');
          setPaletteOpen(false);
        },
      },
      {
        id: 'action:theme-light',
        category: 'Action',
        title: 'Use Light Mode',
        subtitle: 'Switch ClareOS interface to crisp cloud Light Mode',
        keywords: 'theme appearance light bright',
        onSelect: () => {
          setThemePreference('light');
          setPaletteOpen(false);
        },
      },
      {
        id: 'action:theme-system',
        category: 'Action',
        title: 'Match System Appearance',
        subtitle: 'Automatically follow operating system light or dark preference',
        keywords: 'theme appearance system os auto',
        onSelect: () => {
          setThemePreference('system');
          setPaletteOpen(false);
        },
      },
      {
        id: 'action:mode-guided',
        category: 'Action',
        title: 'Switch to Guided Workspace Mode',
        subtitle: 'Organize navigation into 8 beginner-friendly lifecycle hubs',
        keywords: 'mode guided beginner navigation hubs',
        onSelect: () => {
          updateExperienceMode('guided');
          setPaletteOpen(false);
        },
      },
      {
        id: 'action:mode-developer',
        category: 'Action',
        title: 'Switch to Developer Workspace Mode',
        subtitle: 'Show full modular navigation for technical workflows',
        keywords: 'mode developer advanced modules navigation',
        onSelect: () => {
          updateExperienceMode('developer');
          setPaletteOpen(false);
        },
      },
      {
        id: 'action:notifications',
        category: 'Action',
        title: 'Open Notification Center',
        subtitle: 'Review deployment errors, expiring tokens, and proxy health alerts',
        keywords: 'alerts drawer notifications',
        onSelect: () => {
          setPaletteOpen(false);
          setNotificationsOpen(true);
          refreshNotifications();
        },
      }
    );

    for (const acct of accounts) {
      list.push({
        id: `acct:${acct.id}`,
        category: 'Account',
        title: acct.alias ? `${acct.alias} (${acct.accountName})` : acct.accountName,
        subtitle: `${acct.cfAccountId} · ${acct.workerCount} workers · ${acct.status}`,
        keywords: `${acct.accountGroup || ''} ${(acct.labels || []).join(' ')} ${acct.cfAccountId}`,
        onSelect: () => {
          navigateToTab('accounts');
          setPaletteOpen(false);
        },
      });
    }

    for (const proj of projects) {
      list.push({
        id: `proj:${proj.id}`,
        category: 'Project',
        title: proj.name,
        subtitle: `${proj.slug} · ${proj.main_module}`,
        keywords: `${proj.slug} ${proj.description || ''}`,
        onSelect: () => {
          navigateToTab('projects');
          setPaletteOpen(false);
        },
      });
    }

    for (const batch of batches.slice(0, 12)) {
      list.push({
        id: `batch:${batch.id}`,
        category: 'Deployment',
        title: `${batch.project_name} (${batch.environment_name})`,
        subtitle: `${batch.succeeded_jobs}/${batch.total_jobs} succeeded · ${batch.status}`,
        keywords: `${batch.project_name} ${batch.status} ${batch.environment_name}`,
        onSelect: () => {
          navigateToTab('deployments');
          setPaletteOpen(false);
        },
      });
    }

    // All live Documentation guides
    for (const doc of allDocs) {
      list.push({
        id: `doc:${doc.path}`,
        category: 'Documentation',
        title: doc.title,
        subtitle: `${doc.section} · ${doc.path}`,
        keywords: `${doc.headings.map((h) => h.text).join(' ')} ${doc.summary}`,
        onSelect: () => {
          openDoc(doc.path);
          setPaletteOpen(false);
        },
      });
    }

    return list;
  }, [
    favorites,
    accounts,
    projects,
    batches,
    allDocs,
    handleSyncAll,
    refreshNotifications,
    openDoc,
    navigateToTab,
    updateSidebarMode,
    updateExperienceMode,
  ]);

  const filteredPalette = useMemo(() => {
    const q = paletteQuery.trim().toLowerCase();
    if (!q) return paletteEntries.slice(0, 14);
    return paletteEntries
      .filter(
        (entry) =>
          entry.title.toLowerCase().includes(q) ||
          entry.subtitle.toLowerCase().includes(q) ||
          entry.category.toLowerCase().includes(q) ||
          entry.keywords.toLowerCase().includes(q)
      )
      .slice(0, 18);
  }, [paletteEntries, paletteQuery]);

  const activeNotifications = useMemo(
    () => notifications.filter((n) => !dismissedNotifications.includes(n.id)),
    [notifications, dismissedNotifications]
  );

  const dismissNotification = (id: string) => {
    setDismissedNotifications((prev) => {
      const next = Array.from(new Set([...prev, id])).slice(-200);
      window.localStorage.setItem('wm_dismissed_notifications', JSON.stringify(next));
      return next;
    });
  };

  const clearAllNotifications = () => {
    const allIds = notifications.map((n) => n.id);
    setDismissedNotifications((prev) => {
      const next = Array.from(new Set([...prev, ...allIds])).slice(-200);
      window.localStorage.setItem('wm_dismissed_notifications', JSON.stringify(next));
      return next;
    });
  };

  const toggleSection = (sectionId: string) => {
    setCollapsedSections((prev) => {
      const next = { ...prev, [sectionId]: !prev[sectionId] };
      saveCollapsedSections(next);
      return next;
    });
  };

  const setAllSectionsCollapsed = (collapsed: boolean) => {
    const next: Record<string, boolean> = {};
    for (const section of NAV_SECTIONS) {
      next[section.id] = collapsed;
    }
    setCollapsedSections(next);
    saveCollapsedSections(next);
  };

  const toggleTabletRail = () => {
    setTabletRailCollapsed((prev) => {
      const next = !prev;
      saveTabletRailCollapsed(next);
      return next;
    });
  };

  const getNavItemCount = (id: NavTab): number | null => {
    if (id === 'accounts' && accounts.length > 0) return accounts.length;
    if (id === 'workers' && metrics && metrics.totalWorkers > 0) return metrics.totalWorkers;
    if ((id === 'projects' || id === 'sites_apps') && projects.length > 0) return projects.length;
    return null;
  };

  if (!user && publicLocation.route === 'docs') {
    return (
      <Suspense fallback={<div className="min-h-screen flex items-center justify-center text-xs text-zinc-500">Loading documentation...</div>}>
        <PublicDocsPage
          activeDocPath={publicLocation.docPath}
          activeAnchor={publicLocation.docAnchor}
          onSelectDoc={(docPath, anchor) => navigatePublic('docs', docPath, anchor)}
          onNavigatePublic={navigatePublic}
          themePreference={themePreference}
          onChangeTheme={setThemePreference}
        />
      </Suspense>
    );
  }

  if (checkingAuth) {
    return (
      <div className="min-h-screen flex items-center justify-center p-6">
        <div className="flex flex-col items-center gap-4 text-center">
          <BrandMark size="xl" />
          <div className="space-y-1">
            <div className="text-sm font-semibold text-zinc-950 dark:text-zinc-50">ClareOS</div>
            <div className="flex items-center justify-center gap-2 text-xs text-zinc-500 dark:text-zinc-400">
              <Loader2 className="w-3.5 h-3.5 animate-spin text-orange-600 dark:text-orange-400" aria-hidden="true" />
              <span>Loading workspace...</span>
            </div>
          </div>
        </div>
      </div>
    );
  }

  if (!user) {
    if (publicLocation.route === 'landing' && !pendingMfaRequired) {
      return (
        <Suspense fallback={<div className="min-h-screen flex items-center justify-center text-xs text-zinc-500">Loading ClareOS...</div>}>
          <LandingView
            onNavigatePublic={navigatePublic}
            themePreference={themePreference}
            onChangeTheme={setThemePreference}
          />
        </Suspense>
      );
    }

    const authModeMap: Partial<
      Record<PublicRouteName, 'login' | 'register' | 'forgot' | 'reset' | 'verify_email'>
    > = {
      login: 'login',
      register: 'register',
      'forgot-password': 'forgot',
      'reset-password': 'reset',
      'verify-email': 'verify_email',
    };

    return (
      <Suspense fallback={<div className="min-h-screen flex items-center justify-center text-xs text-zinc-500">Loading authentication...</div>}>
        <AuthView
          initialMode={authModeMap[publicLocation.route] ?? 'login'}
          initialMfaRequired={pendingMfaRequired}
          onNavigatePublic={navigatePublic}
          onAuthenticated={handleAuthenticated}
          themePreference={themePreference}
          onChangeTheme={setThemePreference}
          emailVerificationStatus={emailVerifyStatus}
          onDismissEmailVerification={() => setEmailVerifyStatus(null)}
        />
      </Suspense>
    );
  }

  const isSidebarHidden = sidebarMode === 'hidden';

  return (
    <div className="min-h-screen text-zinc-900 dark:text-zinc-100 flex overflow-x-clip max-w-full">
      <WorkspaceSidebar
        user={user}
        organizations={organizations}
        switchableClients={switchableClients}
        switchingOrg={switchingOrg}
        switchingClientContext={switchingClientContext}
        sidebarMode={sidebarMode}
        experienceMode={experienceMode}
        mobileMenuOpen={mobileMenuOpen}
        tabletRailCollapsed={tabletRailCollapsed}
        activeTab={activeTab}
        activeDocPath={activeDocPath}
        favorites={favorites}
        collapsedSections={collapsedSections}
        activeNotificationCount={activeNotifications.length}
        themePreference={themePreference}
        getNavItemCount={getNavItemCount}
        onUpdateSidebarMode={updateSidebarMode}
        onChangeExperienceMode={updateExperienceMode}
        onOpenMobileMenu={() => setMobileMenuOpen(true)}
        onCloseMobileMenu={() => setMobileMenuOpen(false)}
        onToggleTabletRail={toggleTabletRail}
        onOpenPalette={() => {
          setPaletteOpen(true);
          setPaletteQuery('');
          setPaletteActiveIdx(0);
        }}
        onOpenNotifications={() => {
          setNotificationsOpen(true);
          refreshNotifications();
        }}
        onSwitchOrg={handleSwitchOrg}
        onSwitchClientContext={handleSwitchClientContext}
        onClearClientContext={handleClearClientContext}
        onToggleSection={toggleSection}
        onSetAllSectionsCollapsed={setAllSectionsCollapsed}
        onNavigateTab={navigateToTab}
        onOpenDoc={(path) => openDoc(path)}
        onToggleFavorite={toggleFavorite}
        onChangeTheme={setThemePreference}
        onLogout={handleLogout}
      />

      {/* Floating Desktop Restore Controls when Sidebar is Hidden */}
      {isSidebarHidden && (
        <div className="hidden lg:inline-flex fixed bottom-4 left-4 z-30 items-center gap-1.5 p-1.5 rounded-xl border border-zinc-200 dark:border-zinc-800 bg-white/95 dark:bg-zinc-900/95 backdrop-blur-md shadow-popover">
          <button
            type="button"
            onClick={() => updateSidebarMode('expanded')}
            aria-label="Show sidebar"
            className="min-h-[34px] inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-zinc-900 hover:bg-zinc-800 dark:bg-zinc-100 dark:hover:bg-zinc-200 text-xs font-medium text-white dark:text-zinc-900 transition-colors whitespace-nowrap"
          >
            <PanelLeftOpen className="w-3.5 h-3.5 shrink-0" aria-hidden="true" />
            <span>Sidebar</span>
          </button>
          <button
            type="button"
            onClick={() => {
              setPaletteOpen(true);
              setPaletteQuery('');
              setPaletteActiveIdx(0);
            }}
            aria-label="Open Command Palette"
            className="min-h-[34px] min-w-[34px] inline-flex items-center justify-center rounded-lg border border-zinc-200 dark:border-zinc-800 text-zinc-600 dark:text-zinc-300 hover:bg-zinc-100 dark:hover:bg-zinc-800 transition-colors"
          >
            <Search className="w-4 h-4" aria-hidden="true" />
          </button>
          <button
            type="button"
            onClick={() => {
              setNotificationsOpen(true);
              refreshNotifications();
            }}
            aria-label="Notifications"
            className="relative min-h-[34px] min-w-[34px] inline-flex items-center justify-center rounded-lg border border-zinc-200 dark:border-zinc-800 text-zinc-600 dark:text-zinc-300 hover:bg-zinc-100 dark:hover:bg-zinc-800 transition-colors"
          >
            <Bell className="w-4 h-4" aria-hidden="true" />
            {activeNotifications.length > 0 && (
              <span className="absolute -top-1.5 -right-1.5 min-w-[18px] h-[18px] px-1 rounded-full bg-rose-600 text-white text-[10px] font-mono font-semibold tabular-nums flex items-center justify-center">
                {activeNotifications.length > 9 ? '9+' : activeNotifications.length}
              </span>
            )}
          </button>
        </div>
      )}

      {/* Main Content Area (Custom Mobile/Tablet Header + Navbar on <lg, immediate workspace on lg+) */}
      <div className="flex-1 flex flex-col min-w-0 overflow-x-clip">
        <MobileTabletHeader
          user={user}
          organizations={organizations}
          switchableClients={switchableClients}
          switchingOrg={switchingOrg}
          switchingClientContext={switchingClientContext}
          activeTab={activeTab}
          activeNotificationCount={activeNotifications.length}
          themePreference={themePreference}
          tabletRailCollapsed={tabletRailCollapsed}
          onToggleTabletRail={toggleTabletRail}
          onOpenMenu={() => setMobileMenuOpen(true)}
          onOpenPalette={() => {
            setPaletteOpen(true);
            setPaletteQuery('');
            setPaletteActiveIdx(0);
          }}
          onOpenNotifications={() => {
            setNotificationsOpen(true);
            refreshNotifications();
          }}
          onSwitchOrg={handleSwitchOrg}
          onSwitchClientContext={handleSwitchClientContext}
          onClearClientContext={handleClearClientContext}
          onNavigateTab={navigateToTab}
          onOpenDoc={(path) => openDoc(path)}
          onChangeTheme={setThemePreference}
        />

        <main className={`flex-1 px-3.5 pt-4 pb-20 sm:px-5 sm:pt-5 sm:pb-20 md:px-6 md:pb-8 w-full mx-auto space-y-4 sm:space-y-6 ${isSidebarHidden ? 'max-w-[1440px]' : 'max-w-7xl'}`}>
          {user.agencyContext?.isDelegatedContext && (
            <div
              role="region"
              aria-label="Active delegated client context"
              className="rounded-xl border border-orange-300/90 dark:border-orange-500/40 bg-orange-50/80 dark:bg-orange-950/30 px-4 py-3 flex flex-col md:flex-row md:items-center justify-between gap-3"
            >
              <div className="flex items-start md:items-center gap-3 min-w-0">
                <div className="w-8 h-8 rounded-lg bg-orange-600 text-white flex items-center justify-center shrink-0">
                  <Briefcase className="w-4 h-4" aria-hidden="true" />
                </div>
                <div className="min-w-0">
                  <div className="text-xs font-semibold text-orange-950 dark:text-orange-100 flex items-center gap-2 flex-wrap">
                    <span>Operating Client: {user.agencyContext.clientOrganizationName}</span>
                    <span className="font-mono text-[11px] font-normal text-orange-800/80 dark:text-orange-200/80">
                      via {user.agencyContext.agencyName}
                    </span>
                  </div>
                  <div className="text-[11px] text-orange-900/80 dark:text-orange-200/80 truncate">
                    Delegated scopes: {user.agencyContext.effectiveLevels.join(', ')}
                  </div>
                </div>
              </div>
              <div className="flex flex-wrap items-center gap-2 shrink-0">
                <button
                  type="button"
                  onClick={() => navigateToTab('agency')}
                  className="px-2.5 py-1.5 rounded-lg border border-orange-300 dark:border-orange-500/50 bg-white/80 dark:bg-zinc-900 text-xs font-medium text-orange-950 dark:text-orange-100"
                >
                  Agency Workspace
                </button>
                <button
                  type="button"
                  disabled={switchingClientContext}
                  onClick={handleClearClientContext}
                  className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-orange-600 hover:bg-orange-500 text-white text-xs font-medium transition-colors"
                >
                  <ArrowRightLeft className="w-3.5 h-3.5" aria-hidden="true" />
                  <span>Return to Agency</span>
                </button>
              </div>
            </div>
          )}

          {revokedClientNotice && (
            <FeedbackBanner
              variant="warning"
              title="Delegated client context cleared"
              message={revokedClientNotice}
              onDismiss={() => setRevokedClientNotice(null)}
            />
          )}

          {emailVerifyStatus && (
            <FeedbackBanner
              variant={
                emailVerifyStatus.status === 'success'
                  ? 'success'
                  : emailVerifyStatus.status === 'error'
                    ? 'error'
                    : 'info'
              }
              message={emailVerifyStatus.message}
              action={
                <button
                  type="button"
                  onClick={() => openDoc('troubleshooting/authentication.md')}
                  className="text-xs font-medium underline whitespace-nowrap"
                >
                  Verification Guide
                </button>
              }
              onDismiss={
                emailVerifyStatus.status !== 'verifying' ? () => setEmailVerifyStatus(null) : undefined
              }
            />
          )}

          {workspaceError && (
            <FeedbackBanner
              variant="error"
              title="Workspace refresh issue"
              message={workspaceError}
              onDismiss={() => setWorkspaceError(null)}
              action={
                <button
                  type="button"
                  onClick={() => refreshWorkspace().catch(() => {})}
                  className="px-2.5 py-1 rounded-md border border-red-300 dark:border-red-800 font-medium hover:bg-red-100 dark:hover:bg-red-900/40"
                >
                  Retry
                </button>
              }
            />
          )}

          <Suspense fallback={<div className="min-h-[240px] flex items-center justify-center text-xs text-zinc-500">Loading view...</div>}>
          {activeTab === 'overview' && (
            <OverviewView
              metrics={metrics}
              accounts={accounts}
              deployments={deployments}
              batches={batches}
              projectsCount={projects.length}
              organizationName={user.organizationName}
              currentUser={user}
              favorites={favorites}
              recentItems={recentItems}
              onboardingDismissed={onboardingDismissed}
              onDismissOnboarding={handleDismissOnboarding}
              onRestoreOnboarding={handleRestoreOnboarding}
              onToggleFavorite={toggleFavorite}
              onNavigate={(tab) => navigateToTab(tab as NavTab)}
              onOpenDoc={openDoc}
              onSyncAll={handleSyncAll}
              syncing={syncingAll}
            />
          )}

          {activeTab === 'accounts' && (
            <AccountsView
              accounts={accounts}
              userRole={user.role}
              onRefresh={refreshWorkspace}
              onOpenDoc={openDoc}
            />
          )}

          {activeTab === 'workers' && (
            <WorkersView
              accounts={accounts}
              userRole={user.role}
              onOpenDoc={openDoc}
            />
          )}

          {activeTab === 'cloudflare_ai' && (
            <CloudflareAiView
              accounts={accounts}
              userRole={user.role}
              userPermissions={user.permissions}
              onOpenDoc={openDoc}
            />
          )}

          {activeTab === 'resources' && (
            <ResourcesView
              accounts={accounts}
              projects={projects}
              userRole={user.role}
              userPermissions={user.permissions}
              onRefresh={refreshWorkspace}
              onOpenDoc={openDoc}
              onOpenDomainsWorkspace={() => navigateToTab('domains')}
            />
          )}

          {activeTab === 'domains' && (
            <DomainsWorkspaceView
              accounts={accounts}
              projects={projects}
              userRole={user.role}
              userPermissions={user.permissions}
              onRefresh={refreshWorkspace}
              onOpenDoc={openDoc}
            />
          )}

          {activeTab === 'sites_apps' && (
            <SitesAppsView
              accounts={accounts}
              projects={projects}
              userRole={user.role}
              userPermissions={user.permissions}
              isCatalogCurator={Boolean(user.isCatalogCurator && !user.agencyContext?.isDelegatedContext)}
              experienceMode={experienceMode}
              preselectedProjectId={preselectedSiteAppProjectId}
              onChangeExperienceMode={updateExperienceMode}
              onRefreshWorkspace={refreshWorkspace}
              onNavigateTab={navigateToTab}
              onOpenMonitoring={(tab, scriptName) => {
                setMonitoringFocus({ tab, scriptName: scriptName ?? null, projectId: null });
                navigateToTab('monitoring');
              }}
              onOpenProjectSection={(projId, section) => {
                setPreselectedProjectId(projId);
                setPreselectedProjectSubTab(section);
                navigateToTab('projects');
              }}
              onOpenDeploymentsForProject={(projId) => {
                setPreselectedDeployProjectId(projId);
                navigateToTab('deployments');
              }}
              onOpenDoc={openDoc}
            />
          )}

          {activeTab === 'projects' && (
            <ProjectsView
              projects={projects}
              accounts={accounts}
              userRole={user.role}
              userPermissions={user.permissions}
              preselectedProjectId={preselectedProjectId}
              initialSubTab={preselectedProjectSubTab}
              onRefresh={refreshWorkspace}
              onOpenDoc={openDoc}
              onNavigateToDeploy={(projId) => {
                setPreselectedDeployProjectId(projId);
                navigateToTab('deployments');
              }}
            />
          )}

          {activeTab === 'cicd' && (
            <GitTriggersView
              projects={projects}
              accounts={accounts}
              userRole={user.role}
              onRefresh={refreshWorkspace}
              onOpenDoc={openDoc}
            />
          )}

          {activeTab === 'deployments' && (
            <DeploymentsView
              projects={projects}
              accounts={accounts}
              deployments={deployments}
              batches={batches}
              userRole={user.role}
              userPermissions={user.permissions}
              preselectedProjectId={preselectedDeployProjectId}
              onRefresh={refreshWorkspace}
              onOpenDoc={openDoc}
            />
          )}

          {activeTab === 'proxy' && (
            <WorkerProxyView accounts={accounts} userRole={user.role} onOpenDoc={openDoc} />
          )}

          {activeTab === 'history' && (
            <HistoryView batches={batches} deployments={deployments} onOpenDoc={openDoc} />
          )}

          {activeTab === 'versions' && (
            <VersionsView
              projects={projects}
              userRole={user.role}
              onOpenDoc={openDoc}
              onRollbackStarted={async () => {
                await refreshWorkspace();
                navigateToTab('deployments');
              }}
            />
          )}

          {activeTab === 'monitoring' && (
            <MonitoringView
              metrics={metrics}
              accounts={accounts}
              projects={projects}
              userRole={user.role}
              userPermissions={user.permissions}
              initialTab={monitoringFocus.tab}
              initialScriptName={monitoringFocus.scriptName}
              initialProjectId={monitoringFocus.projectId}
              onNavigateTab={navigateToTab}
              onOpenApplication={(projId) => {
                setPreselectedSiteAppProjectId(projId);
                navigateToTab('sites_apps');
              }}
              onOpenDeploymentsForProject={(projId) => {
                setPreselectedDeployProjectId(projId);
                navigateToTab('deployments');
              }}
              onOpenDoc={openDoc}
            />
          )}

          {activeTab === 'agency' && (
            <AgencyWorkspaceView
              currentUser={user}
              onRefreshWorkspace={refreshWorkspace}
              onSwitchClientContext={handleSwitchClientContext}
              onClearClientContext={handleClearClientContext}
              onNavigateTab={navigateToTab}
              onOpenDoc={openDoc}
            />
          )}

          {activeTab === 'organizations' && (
            <OrganizationsView
              currentUser={user}
              onSwitchedOrganization={refreshWorkspace}
              onOpenDoc={openDoc}
            />
          )}

          {activeTab === 'security_center' && (
            <SecurityCenterView
              accounts={accounts}
              userRole={user.role}
              userPermissions={user.permissions}
              onOpenDoc={openDoc}
            />
          )}

          {activeTab === 'team' && <TeamView currentUser={user} onOpenDoc={openDoc} />}

          {activeTab === 'security' && (
            <IdentitySecurityView currentUser={user} onUserUpdated={refreshWorkspace} onOpenDoc={openDoc} />
          )}

          {activeTab === 'settings' && (
            <SettingsView
              currentUser={user}
              theme={resolvedTheme}
              themePreference={themePreference}
              onChangeTheme={setThemePreference}
              onToggleTheme={toggleTheme}
              onOrganizationUpdated={refreshWorkspace}
              onOpenDoc={openDoc}
            />
          )}

          {activeTab === 'docs' && (
            <DocsView
              activeDocPath={activeDocPath}
              activeAnchor={activeDocAnchor}
              favorites={favorites}
              onToggleFavorite={toggleFavorite}
              onSelectDoc={(path, anchor) => {
                openDoc(path, anchor);
              }}
            />
          )}
          </Suspense>
        </main>

        <MobileBottomNavbar
          activeTab={activeTab}
          mobileMenuOpen={mobileMenuOpen}
          getNavItemCount={getNavItemCount}
          onNavigateTab={navigateToTab}
          onOpenMenu={() => setMobileMenuOpen(true)}
        />
      </div>

      <CommandPalette
        open={paletteOpen}
        query={paletteQuery}
        activeIdx={paletteActiveIdx}
        entries={filteredPalette}
        onClose={() => setPaletteOpen(false)}
        onQueryChange={setPaletteQuery}
        onActiveIdxChange={setPaletteActiveIdx}
      />

      <NotificationDrawer
        open={notificationsOpen}
        organizationName={user.organizationName}
        notifications={activeNotifications}
        onClose={() => setNotificationsOpen(false)}
        onRefresh={refreshNotifications}
        onDismiss={dismissNotification}
        onClearAll={clearAllNotifications}
        onInspect={navigateToTab}
        onInspectNotification={(item) => {
          if (item.category === 'incident') {
            setMonitoringFocus({ tab: 'incidents', scriptName: null });
          } else if (item.category === 'alert') {
            setMonitoringFocus({ tab: 'alerts', scriptName: null });
          }
          navigateToTab(item.targetTab as NavTab);
        }}
      />
    </div>
  );
}

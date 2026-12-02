import { useCallback, useEffect, useMemo, useState } from 'react';
import {
  Activity,
  AlertTriangle,
  ArrowRightLeft,
  BookOpen,
  Briefcase,
  CheckCircle2,
  Copy,
  Globe,
  KeyRound,
  Lock,
  PauseCircle,
  PlayCircle,
  Plus,
  RefreshCw,
  Rocket,
  Search,
  ShieldAlert,
  ShieldCheck,
  Trash2,
  UserMinus,
  UserPlus,
  Users,
  XCircle,
} from 'lucide-react';
import { apiFetch, formatDateTime, formatRelativeTime } from '../lib/api';
import type { NavTab } from './layout/navigation';
import { FeedbackBanner } from './ui/FeedbackBanner';
import { useToast } from './ui/ToastProvider';
import type {
  AgencyMultiClientDashboard,
  AgencyWorkspaceOverview,
  AuthUser,
  ClientDelegationControls,
  DelegatedAccessLevel,
} from '../types/api';

type AgencyTab = 'dashboard' | 'clients' | 'team' | 'client_controls' | 'audit';

interface AgencyTeamMember {
  userId: string;
  email: string;
  fullName: string;
  role: string;
  mfaEnabled: boolean;
  createdAt: string;
}

interface AgencyAuditEvent {
  id: string;
  action: string;
  resourceType: string;
  resourceId: string | null;
  status: string;
  actorEmail: string | null;
  actorName: string | null;
  details: Record<string, unknown>;
  createdAt: string;
}

interface AgencyWorkspaceViewProps {
  currentUser: AuthUser;
  onRefreshWorkspace: () => Promise<void>;
  onSwitchClientContext: (clientOrganizationId: string) => Promise<void>;
  onClearClientContext: () => Promise<void>;
  onNavigateTab: (tab: NavTab) => void;
  onOpenDoc: (docPath: string) => void;
}

const LEVEL_BADGE_LABELS: Record<DelegatedAccessLevel, string> = {
  overview: 'Overview',
  monitoring: 'Monitoring',
  deployments: 'Deployments',
  domains: 'Domains',
  infrastructure: 'Infrastructure',
  admin: 'Admin',
};

export function AgencyWorkspaceView({
  currentUser,
  onRefreshWorkspace,
  onSwitchClientContext,
  onClearClientContext,
  onNavigateTab,
  onOpenDoc,
}: AgencyWorkspaceViewProps) {
  const toast = useToast();
  const isDelegated = Boolean(currentUser.agencyContext?.isDelegatedContext);

  const [tab, setTab] = useState<AgencyTab>('dashboard');
  const [loading, setLoading] = useState(true);
  const [refreshing, setRefreshing] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const [overview, setOverview] = useState<AgencyWorkspaceOverview | null>(null);
  const [dashboard, setDashboard] = useState<AgencyMultiClientDashboard | null>(null);
  const [clientControls, setClientControls] = useState<ClientDelegationControls | null>(null);
  const [agencyTeam, setAgencyTeam] = useState<AgencyTeamMember[]>([]);
  const [auditEvents, setAuditEvents] = useState<AgencyAuditEvent[]>([]);

  const [dashboardSearch, setDashboardSearch] = useState('');

  // Create Agency Profile state
  const [agencyName, setAgencyName] = useState(`${currentUser.organizationName} Agency`);
  const [agencyEmail, setAgencyEmail] = useState(currentUser.email);
  const [agencyDescription, setAgencyDescription] = useState('');
  const [creatingAgency, setCreatingAgency] = useState(false);

  // Invite Client (Agency -> Client)
  const [inviteTarget, setInviteTarget] = useState('');
  const [inviteNotifyEmail, setInviteNotifyEmail] = useState('');
  const [inviteMessage, setInviteMessage] = useState('');
  const [inviteLevels, setInviteLevels] = useState<DelegatedAccessLevel[]>(['overview', 'monitoring', 'deployments']);
  const [sendingInvite, setSendingInvite] = useState(false);
  const [latestIssuedInvite, setLatestIssuedInvite] = useState<{
    token: string;
    target: string;
    notificationError?: string;
    emailDelivered?: boolean;
  } | null>(null);

  // Accept invite by token (for either side)
  const [acceptTokenInput, setAcceptTokenInput] = useState('');
  const [acceptTokenLevels, setAcceptTokenLevels] = useState<DelegatedAccessLevel[]>(['overview', 'monitoring']);
  const [acceptingByToken, setAcceptingByToken] = useState(false);

  // Client-initiated invite to agency
  const [clientInviteAgencyId, setClientInviteAgencyId] = useState('');
  const [clientInviteLevels, setClientInviteLevels] = useState<DelegatedAccessLevel[]>(['overview', 'monitoring']);
  const [clientInviteMessage, setClientInviteMessage] = useState('');
  const [sendingClientInvite, setSendingClientInvite] = useState(false);

  // Member assignment form
  const [assignRelId, setAssignRelId] = useState('');
  const [assignUserId, setAssignUserId] = useState('');
  const [assignMaxLevels, setAssignMaxLevels] = useState<DelegatedAccessLevel[]>([
    'overview',
    'monitoring',
    'deployments',
    'domains',
    'infrastructure',
  ]);
  const [assigningMember, setAssigningMember] = useState(false);

  // Client permission editor drafts
  const [editingLevelsMap, setEditingLevelsMap] = useState<Record<string, DelegatedAccessLevel[]>>({});
  const [busyActionId, setBusyActionId] = useState<string | null>(null);

  const loadAgencyData = useCallback(
    async (opts?: { silent?: boolean }) => {
      if (opts?.silent) setRefreshing(true);
      else setLoading(true);
      setError(null);
      try {
        const [ov, dash] = await Promise.all([
          apiFetch<AgencyWorkspaceOverview>('/api/agency/workspace'),
          apiFetch<AgencyMultiClientDashboard>(
            `/api/agency/dashboard${dashboardSearch.trim() ? `?search=${encodeURIComponent(dashboardSearch.trim())}` : ''}`
          ),
        ]);
        setOverview(ov);
        setDashboard(dash);

        if (!assignRelId && ov.relationships.length > 0) {
          const activeRel = ov.relationships.find((r) => r.status === 'active');
          if (activeRel) setAssignRelId(activeRel.id);
        }

        if (!isDelegated) {
          const [controlsRes, teamRes, auditRes] = await Promise.all([
            apiFetch<ClientDelegationControls>('/api/agency/client/controls').catch(() => null),
            apiFetch<{ members: AgencyTeamMember[] }>('/api/agency/team').catch(() => ({ members: [] })),
            apiFetch<{ events: AgencyAuditEvent[] }>('/api/agency/audit').catch(() => ({ events: [] })),
          ]);
          setClientControls(controlsRes);
          setAgencyTeam(teamRes.members || []);
          setAuditEvents(auditRes.events || []);

          if (controlsRes) {
            const draftMap: Record<string, DelegatedAccessLevel[]> = {};
            for (const r of controlsRes.relationships) {
              draftMap[r.id] = r.grantedLevels;
            }
            setEditingLevelsMap(draftMap);
          }
          if (!assignUserId && teamRes.members.length > 0) {
            setAssignUserId(teamRes.members[0].userId);
          }
        } else {
          setClientControls(null);
        }
      } catch (err) {
        setError(err instanceof Error ? err.message : 'Unable to load agency workspace.');
      } finally {
        setLoading(false);
        setRefreshing(false);
      }
    },
    [assignRelId, assignUserId, dashboardSearch, isDelegated]
  );

  useEffect(() => {
    loadAgencyData();
  }, [loadAgencyData]);

  const toggleLevelSelection = (
    list: DelegatedAccessLevel[],
    level: DelegatedAccessLevel,
    setter: (next: DelegatedAccessLevel[]) => void
  ) => {
    if (level === 'overview') {
      if (!list.includes('overview')) setter(['overview', ...list]);
      return;
    }
    const next = list.includes(level) ? list.filter((l) => l !== level) : [...list, level];
    if (!next.includes('overview')) next.unshift('overview');
    setter(next);
  };

  const handleCreateAgencyProfile = async (e: React.FormEvent) => {
    e.preventDefault();
    setCreatingAgency(true);
    try {
      await apiFetch('/api/agency/profile', {
        method: 'POST',
        body: JSON.stringify({
          agencyName,
          contactEmail: agencyEmail || null,
          description: agencyDescription,
        }),
      });
      toast.success('Agency workspace activated for this organization.');
      await loadAgencyData({ silent: true });
    } catch (err) {
      toast.error(err instanceof Error ? err.message : 'Failed to create agency workspace.');
    } finally {
      setCreatingAgency(false);
    }
  };

  const handleSendAgencyInvite = async (e: React.FormEvent) => {
    e.preventDefault();
    setSendingInvite(true);
    setLatestIssuedInvite(null);
    try {
      const res = await apiFetch<{
        invitation: {
          id: string;
          inviteToken: string;
          targetClientIdentifier: string;
          notificationStatus: { emailDelivered?: boolean; error?: string };
        };
      }>('/api/agency/invitations', {
        method: 'POST',
        body: JSON.stringify({
          targetIdentifier: inviteTarget,
          requestedLevels: inviteLevels,
          notifyEmail: inviteNotifyEmail || null,
          message: inviteMessage,
        }),
      });
      setLatestIssuedInvite({
        token: res.invitation.inviteToken,
        target: res.invitation.targetClientIdentifier,
        emailDelivered: res.invitation.notificationStatus?.emailDelivered,
        notificationError: res.invitation.notificationStatus?.error,
      });
      setInviteTarget('');
      setInviteNotifyEmail('');
      setInviteMessage('');
      toast.success('Client invitation recorded.');
      await loadAgencyData({ silent: true });
    } catch (err) {
      toast.error(err instanceof Error ? err.message : 'Failed to create client invitation.');
    } finally {
      setSendingInvite(false);
    }
  };

  const handleSendClientToAgencyInvite = async (e: React.FormEvent) => {
    e.preventDefault();
    setSendingClientInvite(true);
    try {
      const res = await apiFetch<{
        invitation: { inviteToken: string; targetClientIdentifier: string };
      }>('/api/agency/client/invitations', {
        method: 'POST',
        body: JSON.stringify({
          targetIdentifier: clientInviteAgencyId,
          requestedLevels: clientInviteLevels,
          message: clientInviteMessage,
        }),
      });
      setLatestIssuedInvite({
        token: res.invitation.inviteToken,
        target: clientInviteAgencyId,
      });
      setClientInviteAgencyId('');
      setClientInviteMessage('');
      toast.success('Invitation sent to target agency.');
      await loadAgencyData({ silent: true });
    } catch (err) {
      toast.error(err instanceof Error ? err.message : 'Failed to invite agency.');
    } finally {
      setSendingClientInvite(false);
    }
  };

  const handleAcceptByToken = async (e: React.FormEvent) => {
    e.preventDefault();
    setAcceptingByToken(true);
    try {
      await apiFetch('/api/agency/invitations/accept', {
        method: 'POST',
        body: JSON.stringify({
          inviteToken: acceptTokenInput.trim(),
          grantedLevels: acceptTokenLevels,
        }),
      });
      setAcceptTokenInput('');
      toast.success('Agency relationship approved and activated.');
      await loadAgencyData({ silent: true });
      await onRefreshWorkspace();
    } catch (err) {
      toast.error(err instanceof Error ? err.message : 'Unable to accept invitation token.');
    } finally {
      setAcceptingByToken(false);
    }
  };

  const handleInvitationAction = async (
    id: string,
    action: 'accept' | 'reject' | 'revoke',
    grantedLevels?: DelegatedAccessLevel[]
  ) => {
    setBusyActionId(id);
    try {
      await apiFetch(`/api/agency/invitations/${id}/${action}`, {
        method: 'POST',
        body: JSON.stringify(action === 'accept' && grantedLevels ? { grantedLevels } : {}),
      });
      toast.success(
        action === 'accept'
          ? 'Invitation accepted.'
          : action === 'reject'
            ? 'Invitation rejected.'
            : 'Invitation revoked.'
      );
      await loadAgencyData({ silent: true });
    } catch (err) {
      toast.error(err instanceof Error ? err.message : `Failed to ${action} invitation.`);
    } finally {
      setBusyActionId(null);
    }
  };

  const handleRelationshipStatus = async (
    side: 'agency' | 'client',
    relationshipId: string,
    action: 'suspend' | 'restore' | 'revoke'
  ) => {
    setBusyActionId(relationshipId);
    try {
      const base =
        side === 'client'
          ? `/api/agency/client/relationships/${relationshipId}/${action}`
          : `/api/agency/relationships/${relationshipId}/${action}`;
      await apiFetch(base, {
        method: 'POST',
        body: JSON.stringify({}),
      });
      toast.success(`Relationship ${action === 'restore' ? 'restored' : action === 'suspend' ? 'suspended' : 'revoked'}.`);
      await loadAgencyData({ silent: true });
      await onRefreshWorkspace();
    } catch (err) {
      toast.error(err instanceof Error ? err.message : `Failed to ${action} relationship.`);
    } finally {
      setBusyActionId(null);
    }
  };

  const handleSaveClientPermissions = async (relationshipId: string) => {
    const levels = editingLevelsMap[relationshipId] || ['overview'];
    setBusyActionId(relationshipId);
    try {
      await apiFetch(`/api/agency/client/relationships/${relationshipId}/permissions`, {
        method: 'PATCH',
        body: JSON.stringify({ grantedLevels: levels }),
      });
      toast.success('Updated delegated permissions for this agency.');
      await loadAgencyData({ silent: true });
    } catch (err) {
      toast.error(err instanceof Error ? err.message : 'Failed to update delegated permissions.');
    } finally {
      setBusyActionId(null);
    }
  };

  const handleAssignMember = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!assignRelId || !assignUserId) return;
    setAssigningMember(true);
    try {
      await apiFetch(`/api/agency/relationships/${assignRelId}/assignments`, {
        method: 'POST',
        body: JSON.stringify({
          agencyUserId: assignUserId,
          maxLevels: assignMaxLevels,
        }),
      });
      toast.success('Agency team member assigned to client.');
      await loadAgencyData({ silent: true });
    } catch (err) {
      toast.error(err instanceof Error ? err.message : 'Failed to assign member.');
    } finally {
      setAssigningMember(false);
    }
  };

  const handleRemoveAssignment = async (relationshipId: string, userId: string) => {
    setBusyActionId(`${relationshipId}:${userId}`);
    try {
      await apiFetch(`/api/agency/relationships/${relationshipId}/assignments/${userId}`, {
        method: 'DELETE',
      });
      toast.success('Member unassigned and active delegated sessions cleared.');
      await loadAgencyData({ silent: true });
    } catch (err) {
      toast.error(err instanceof Error ? err.message : 'Failed to remove assignment.');
    } finally {
      setBusyActionId(null);
    }
  };

  const levelCatalog = useMemo(() => overview?.accessLevelsCatalog || [], [overview]);
  const activeClients = useMemo(
    () => (overview?.relationships || []).filter((r) => r.status === 'active'),
    [overview]
  );

  if (loading) {
    return (
      <div className="rounded-xl border border-zinc-200 dark:border-zinc-800 bg-white dark:bg-zinc-900/60 p-8 text-center text-xs text-zinc-500 dark:text-zinc-400">
        Loading Agency & Multi-Client Workspace...
      </div>
    );
  }

  return (
    <div className="space-y-6">
      {/* Header */}
      <div className="flex flex-col lg:flex-row lg:items-center lg:justify-between gap-4 border-b border-zinc-200/80 dark:border-zinc-800 pb-4">
        <div className="space-y-1">
          <div className="flex items-center gap-2">
            <Briefcase className="w-5 h-5 text-orange-600 dark:text-orange-400" aria-hidden="true" />
            <h1 className="text-xl font-semibold tracking-tight text-zinc-950 dark:text-zinc-50">
              Agency & Multi-Client Workspace
            </h1>
            {overview?.agencyProfile && (
              <span
                className={`px-2 py-0.5 rounded-md text-[11px] font-medium border ${
                  overview.agencyProfile.status === 'active'
                    ? 'border-emerald-200 bg-emerald-50 text-emerald-700 dark:border-emerald-500/30 dark:bg-emerald-500/10 dark:text-emerald-300'
                    : 'border-amber-200 bg-amber-50 text-amber-700 dark:border-amber-500/30 dark:bg-amber-500/10 dark:text-amber-300'
                }`}
              >
                {overview.agencyProfile.agencyName} ({overview.agencyProfile.status})
              </span>
            )}
          </div>
          <p className="text-xs text-zinc-500 dark:text-zinc-400 max-w-3xl">
            Operate authorized client organizations with explicit client-controlled permissions, verified context switching, and strict tenant isolation.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          {(overview?.switchableClients.length || 0) > 0 && (
            <div className="flex items-center gap-1.5">
              <label htmlFor="agency-page-client-switcher" className="sr-only">
                Switch active client context
              </label>
              <select
                id="agency-page-client-switcher"
                value={isDelegated ? currentUser.agencyContext?.clientOrganizationId : '__home__'}
                onChange={(e) => {
                  const val = e.target.value;
                  if (val === '__home__') onClearClientContext();
                  else onSwitchClientContext(val);
                }}
                className="min-h-[36px] px-3 py-1.5 rounded-lg border border-zinc-200 dark:border-zinc-800 bg-white dark:bg-zinc-900 text-xs font-medium text-zinc-800 dark:text-zinc-100"
              >
                <option value="__home__">
                  Home Agency ({overview?.homeOrganization.organizationName})
                </option>
                {overview?.switchableClients.map((client) => (
                  <option key={client.clientOrganizationId} value={client.clientOrganizationId}>
                    Switch to: {client.clientOrganizationName}
                  </option>
                ))}
              </select>
            </div>
          )}

          {isDelegated && (
            <button
              type="button"
              onClick={onClearClientContext}
              className="min-h-[36px] inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-orange-600 hover:bg-orange-500 text-white text-xs font-medium transition-colors"
            >
              <ArrowRightLeft className="w-3.5 h-3.5" aria-hidden="true" />
              <span>Return to Agency</span>
            </button>
          )}

          <button
            type="button"
            onClick={() => loadAgencyData({ silent: true })}
            disabled={refreshing}
            className="min-h-[36px] inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg border border-zinc-200 dark:border-zinc-800 bg-white dark:bg-zinc-900 text-xs font-medium text-zinc-700 dark:text-zinc-200 hover:bg-zinc-50 dark:hover:bg-zinc-800 transition-colors"
          >
            <RefreshCw className={`w-3.5 h-3.5 ${refreshing ? 'animate-spin' : ''}`} aria-hidden="true" />
            <span>Refresh</span>
          </button>

          <button
            type="button"
            onClick={() => onOpenDoc('administration/organizations.md')}
            className="min-h-[36px] inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg border border-zinc-200 dark:border-zinc-800 bg-white dark:bg-zinc-900 text-xs font-medium text-zinc-700 dark:text-zinc-200 hover:bg-zinc-50 dark:hover:bg-zinc-800 transition-colors"
          >
            <BookOpen className="w-3.5 h-3.5" aria-hidden="true" />
            <span>Delegation Docs</span>
          </button>
        </div>
      </div>

      {error && <FeedbackBanner variant="error" title="Agency workspace error" message={error} onDismiss={() => setError(null)} />}

      {isDelegated && (
        <FeedbackBanner
          variant="info"
          title={`Delegated client context active: ${currentUser.agencyContext?.clientOrganizationName}`}
          message={`Viewing client workspace with delegated scopes (${currentUser.agencyContext?.effectiveLevels.join(', ')}). Client delegation controls and home agency mutations stay disabled until you return to ${currentUser.agencyContext?.homeOrganizationName}.`}
          action={
            <button
              type="button"
              onClick={onClearClientContext}
              className="px-2.5 py-1 rounded-md border border-blue-300 dark:border-blue-700 text-xs font-medium hover:bg-blue-100 dark:hover:bg-blue-900/40"
            >
              Return to Agency
            </button>
          }
        />
      )}

      {/* Navigation Tabs */}
      <div role="tablist" aria-label="Agency workspace sections" className="flex flex-wrap gap-1.5 border-b border-zinc-200 dark:border-zinc-800 pb-3">
        {(
          [
            { id: 'dashboard', label: 'Multi-Client Dashboard', count: dashboard?.totals.assignedClients },
            { id: 'clients', label: 'Connected Clients & Invites', count: overview?.relationships.length },
            { id: 'team', label: 'Agency Team & Assignments', count: agencyTeam.length || undefined },
            { id: 'client_controls', label: 'Client Access Controls', count: clientControls?.relationships.length },
            { id: 'audit', label: 'Agency Audit', count: auditEvents.length || undefined },
          ] as Array<{ id: AgencyTab; label: string; count?: number }>
        ).map((item) => {
          const disabledInDelegated =
            isDelegated && (item.id === 'client_controls' || item.id === 'team' || item.id === 'audit');
          return (
            <button
              key={item.id}
              type="button"
              role="tab"
              aria-selected={tab === item.id}
              disabled={disabledInDelegated}
              onClick={() => setTab(item.id)}
              className={`px-3 py-1.5 rounded-lg text-xs font-medium inline-flex items-center gap-2 transition-colors ${
                tab === item.id
                  ? 'bg-zinc-900 text-white dark:bg-zinc-100 dark:text-zinc-900'
                  : disabledInDelegated
                    ? 'text-zinc-400 dark:text-zinc-600 cursor-not-allowed'
                    : 'text-zinc-600 dark:text-zinc-300 bg-zinc-100/70 dark:bg-zinc-900 hover:bg-zinc-200/70 dark:hover:bg-zinc-800'
              }`}
            >
              <span>{item.label}</span>
              {item.count !== undefined && (
                <span className="font-mono tabular-nums text-[11px] opacity-80">{item.count}</span>
              )}
            </button>
          );
        })}
      </div>

      {/* TAB 1: MULTI-CLIENT DASHBOARD */}
      {tab === 'dashboard' && (
        <div className="space-y-5">
          {!overview?.agencyProfile && (
            <div className="rounded-xl border border-zinc-200 dark:border-zinc-800 bg-white dark:bg-zinc-900/60 p-5 space-y-4">
              <div className="space-y-1">
                <h2 className="text-sm font-semibold text-zinc-950 dark:text-zinc-50">
                  Enable Agency Workspace for {overview?.homeOrganization.organizationName}
                </h2>
                <p className="text-xs text-zinc-500 dark:text-zinc-400">
                  Activating an agency workspace does not merge or create client organizations, and does not grant access to any external organization until that client explicitly approves an invitation.
                </p>
              </div>
              {overview?.homeOrganization.canAdminAgency ? (
                <form onSubmit={handleCreateAgencyProfile} className="grid grid-cols-1 md:grid-cols-3 gap-3 items-end">
                  <div>
                    <label htmlFor="agency-name-input" className="block text-xs font-medium text-zinc-700 dark:text-zinc-300 mb-1">
                      Agency Display Name
                    </label>
                    <input
                      id="agency-name-input"
                      required
                      value={agencyName}
                      onChange={(e) => setAgencyName(e.target.value)}
                      className="w-full px-3 py-2 rounded-lg border border-zinc-200 dark:border-zinc-800 bg-white dark:bg-zinc-950 text-xs"
                    />
                  </div>
                  <div>
                    <label htmlFor="agency-email-input" className="block text-xs font-medium text-zinc-700 dark:text-zinc-300 mb-1">
                      Agency Contact Email
                    </label>
                    <input
                      id="agency-email-input"
                      type="email"
                      value={agencyEmail}
                      onChange={(e) => setAgencyEmail(e.target.value)}
                      className="w-full px-3 py-2 rounded-lg border border-zinc-200 dark:border-zinc-800 bg-white dark:bg-zinc-950 text-xs"
                    />
                  </div>
                  <div className="flex gap-2">
                    <input
                      aria-label="Agency description"
                      placeholder="Short operational summary (optional)"
                      value={agencyDescription}
                      onChange={(e) => setAgencyDescription(e.target.value)}
                      className="flex-1 px-3 py-2 rounded-lg border border-zinc-200 dark:border-zinc-800 bg-white dark:bg-zinc-950 text-xs"
                    />
                    <button
                      type="submit"
                      disabled={creatingAgency}
                      className="px-4 py-2 rounded-lg bg-orange-600 hover:bg-orange-500 text-white text-xs font-medium whitespace-nowrap"
                    >
                      {creatingAgency ? 'Activating...' : 'Activate Agency'}
                    </button>
                  </div>
                </form>
              ) : (
                <p className="text-xs text-amber-700 dark:text-amber-300">
                  Ask an organization administrator to activate the agency workspace, or switch to the Client Access Controls tab to manage incoming agency invitations for this organization.
                </p>
              )}
            </div>
          )}

          {/* Aggregate KPI Cards */}
          <div className="grid grid-cols-2 lg:grid-cols-4 gap-3">
            <div className="rounded-xl border border-zinc-200 dark:border-zinc-800 bg-white dark:bg-zinc-900/60 p-4">
              <div className="text-[11px] font-medium text-zinc-500 dark:text-zinc-400">Assigned Active Clients</div>
              <div className="mt-1 text-2xl font-semibold font-mono tabular-nums text-zinc-950 dark:text-zinc-50">
                {dashboard?.totals.assignedClients ?? 0}
              </div>
            </div>
            <div className="rounded-xl border border-zinc-200 dark:border-zinc-800 bg-white dark:bg-zinc-900/60 p-4">
              <div className="text-[11px] font-medium text-zinc-500 dark:text-zinc-400">Open Client Incidents</div>
              <div className="mt-1 text-2xl font-semibold font-mono tabular-nums text-rose-600 dark:text-rose-400">
                {dashboard?.totals.openIncidents ?? 0}
              </div>
            </div>
            <div className="rounded-xl border border-zinc-200 dark:border-zinc-800 bg-white dark:bg-zinc-900/60 p-4">
              <div className="text-[11px] font-medium text-zinc-500 dark:text-zinc-400">Degraded / Failing Monitors</div>
              <div className="mt-1 text-2xl font-semibold font-mono tabular-nums text-amber-600 dark:text-amber-400">
                {dashboard?.totals.degradedOrFailingMonitors ?? 0}
              </div>
            </div>
            <div className="rounded-xl border border-zinc-200 dark:border-zinc-800 bg-white dark:bg-zinc-900/60 p-4">
              <div className="text-[11px] font-medium text-zinc-500 dark:text-zinc-400">Failed Client Deployments</div>
              <div className="mt-1 text-2xl font-semibold font-mono tabular-nums text-zinc-950 dark:text-zinc-50">
                {dashboard?.totals.failedDeployments ?? 0}
              </div>
            </div>
          </div>

          {/* Search bar */}
          <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3">
            <div className="relative max-w-sm flex-1">
              <Search className="w-3.5 h-3.5 text-zinc-400 absolute left-3 top-1/2 -translate-y-1/2" aria-hidden="true" />
              <input
                value={dashboardSearch}
                onChange={(e) => setDashboardSearch(e.target.value)}
                placeholder="Filter assigned client organizations..."
                className="w-full pl-8 pr-3 py-2 rounded-lg border border-zinc-200 dark:border-zinc-800 bg-white dark:bg-zinc-900 text-xs"
              />
            </div>
            <span className="text-[11px] text-zinc-500 dark:text-zinc-400">
              Only active relationships explicitly assigned to your user appear here. Ungranted scopes remain restricted.
            </span>
          </div>

          {!dashboard || dashboard.clients.length === 0 ? (
            <div className="rounded-xl border border-dashed border-zinc-300 dark:border-zinc-800 p-8 text-center space-y-2">
              <div className="text-sm font-medium text-zinc-900 dark:text-zinc-100">
                No assigned client summaries visible
              </div>
              <p className="text-xs text-zinc-500 dark:text-zinc-400 max-w-lg mx-auto">
                Invite a client organization from Connected Clients & Invites, wait for their administrator to approve delegated access, and ensure your agency administrator assigns you to that client relationship.
              </p>
            </div>
          ) : (
            <div className="grid grid-cols-1 xl:grid-cols-2 gap-4">
              {dashboard.clients.map((client) => {
                const isCurrentClient =
                  isDelegated && currentUser.agencyContext?.clientOrganizationId === client.clientOrganizationId;

                return (
                  <div
                    key={client.relationshipId}
                    className={`rounded-xl border p-4 space-y-4 bg-white dark:bg-zinc-900/60 ${
                      isCurrentClient
                        ? 'border-orange-400 dark:border-orange-500/70 ring-1 ring-orange-500/20'
                        : 'border-zinc-200 dark:border-zinc-800'
                    }`}
                  >
                    <div className="flex items-start justify-between gap-3">
                      <div className="min-w-0">
                        <div className="flex items-center gap-2 flex-wrap">
                          <h3 className="text-sm font-semibold text-zinc-950 dark:text-zinc-50 truncate">
                            {client.clientOrganizationName}
                          </h3>
                          <span className="text-[11px] font-mono text-zinc-500 dark:text-zinc-400">
                            /{client.clientOrganizationSlug}
                          </span>
                          {isCurrentClient && (
                            <span className="px-1.5 py-0.5 rounded bg-orange-100 dark:bg-orange-500/20 text-orange-800 dark:text-orange-200 text-[10px] font-semibold">
                              ACTIVE CONTEXT
                            </span>
                          )}
                        </div>
                        <div className="mt-1.5 flex flex-wrap gap-1">
                          {client.effectiveLevels.map((lvl) => (
                            <span
                              key={lvl}
                              className="px-1.5 py-0.5 rounded text-[10px] font-medium bg-zinc-100 dark:bg-zinc-800 text-zinc-700 dark:text-zinc-300 border border-zinc-200/80 dark:border-zinc-700/70"
                            >
                              {LEVEL_BADGE_LABELS[lvl]}
                            </span>
                          ))}
                        </div>
                      </div>

                      <div className="flex items-center gap-1.5 shrink-0">
                        {isCurrentClient ? (
                          <button
                            type="button"
                            onClick={onClearClientContext}
                            className="px-2.5 py-1.5 rounded-lg border border-zinc-200 dark:border-zinc-700 text-xs font-medium hover:bg-zinc-50 dark:hover:bg-zinc-800"
                          >
                            Exit Context
                          </button>
                        ) : (
                          <button
                            type="button"
                            onClick={() => onSwitchClientContext(client.clientOrganizationId)}
                            className="px-3 py-1.5 rounded-lg bg-zinc-900 dark:bg-zinc-100 text-white dark:text-zinc-900 text-xs font-medium hover:opacity-90"
                          >
                            Switch to Client
                          </button>
                        )}
                      </div>
                    </div>

                    {/* Authorized operational panels */}
                    <div className="grid grid-cols-1 sm:grid-cols-3 gap-2.5 text-xs">
                      {/* Monitoring panel */}
                      <div className="rounded-lg border border-zinc-200/80 dark:border-zinc-800 p-3 bg-zinc-50/70 dark:bg-zinc-950/50 space-y-1.5">
                        <div className="flex items-center justify-between text-[11px] font-semibold text-zinc-700 dark:text-zinc-300">
                          <span className="inline-flex items-center gap-1">
                            <Activity className="w-3.5 h-3.5 text-orange-500" aria-hidden="true" />
                            Monitoring
                          </span>
                          {!client.monitoring.authorized && <Lock className="w-3 h-3 text-zinc-400" aria-hidden="true" />}
                        </div>
                        {client.monitoring.authorized ? (
                          <div className="space-y-1 font-mono tabular-nums text-[11px]">
                            <div className="flex justify-between">
                              <span className="text-zinc-500 font-sans">Open incidents</span>
                              <span className={(client.monitoring.openIncidentsCount || 0) > 0 ? 'text-rose-600 dark:text-rose-400 font-semibold' : ''}>
                                {client.monitoring.openIncidentsCount ?? 0}
                              </span>
                            </div>
                            <div className="flex justify-between">
                              <span className="text-zinc-500 font-sans">Healthy monitors</span>
                              <span className="text-emerald-600 dark:text-emerald-400">{client.monitoring.healthyCount ?? 0}</span>
                            </div>
                            <div className="flex justify-between">
                              <span className="text-zinc-500 font-sans">Failing / Degraded</span>
                              <span>{(client.monitoring.failingCount ?? 0) + (client.monitoring.degradedCount ?? 0)}</span>
                            </div>
                          </div>
                        ) : (
                          <p className="text-[11px] text-zinc-500 dark:text-zinc-400">
                            Restricted: not granted by client.
                          </p>
                        )}
                      </div>

                      {/* Deployments panel */}
                      <div className="rounded-lg border border-zinc-200/80 dark:border-zinc-800 p-3 bg-zinc-50/70 dark:bg-zinc-950/50 space-y-1.5">
                        <div className="flex items-center justify-between text-[11px] font-semibold text-zinc-700 dark:text-zinc-300">
                          <span className="inline-flex items-center gap-1">
                            <Rocket className="w-3.5 h-3.5 text-orange-500" aria-hidden="true" />
                            Deployments
                          </span>
                          {!client.deployments.authorized && <Lock className="w-3 h-3 text-zinc-400" aria-hidden="true" />}
                        </div>
                        {client.deployments.authorized ? (
                          <div className="space-y-1 font-mono tabular-nums text-[11px]">
                            <div className="flex justify-between">
                              <span className="text-zinc-500 font-sans">Apps / Workers</span>
                              <span>
                                {client.deployments.projectsCount ?? 0} / {client.deployments.workersCount ?? 0}
                              </span>
                            </div>
                            <div className="flex justify-between">
                              <span className="text-zinc-500 font-sans">Succeeded / Failed</span>
                              <span>
                                {client.deployments.successfulDeployments ?? 0} /{' '}
                                <span className={(client.deployments.failedDeployments || 0) > 0 ? 'text-rose-600 dark:text-rose-400' : ''}>
                                  {client.deployments.failedDeployments ?? 0}
                                </span>
                              </span>
                            </div>
                            <div className="flex justify-between">
                              <span className="text-zinc-500 font-sans">Last release</span>
                              <span className="font-sans">{formatRelativeTime(client.deployments.lastDeploymentAt)}</span>
                            </div>
                          </div>
                        ) : (
                          <p className="text-[11px] text-zinc-500 dark:text-zinc-400">
                            Restricted: not granted by client.
                          </p>
                        )}
                      </div>

                      {/* Domains panel */}
                      <div className="rounded-lg border border-zinc-200/80 dark:border-zinc-800 p-3 bg-zinc-50/70 dark:bg-zinc-950/50 space-y-1.5">
                        <div className="flex items-center justify-between text-[11px] font-semibold text-zinc-700 dark:text-zinc-300">
                          <span className="inline-flex items-center gap-1">
                            <Globe className="w-3.5 h-3.5 text-orange-500" aria-hidden="true" />
                            Domains
                          </span>
                          {!client.domains.authorized && <Lock className="w-3 h-3 text-zinc-400" aria-hidden="true" />}
                        </div>
                        {client.domains.authorized ? (
                          <div className="space-y-1 font-mono tabular-nums text-[11px]">
                            <div className="flex justify-between">
                              <span className="text-zinc-500 font-sans">Domain mappings</span>
                              <span>{client.domains.domainMappingsCount ?? 0}</span>
                            </div>
                            <div className="flex justify-between">
                              <span className="text-zinc-500 font-sans">Verified / Warnings</span>
                              <span>
                                {client.domains.verifiedDomainsCount ?? 0} / {client.domains.warningDomainsCount ?? 0}
                              </span>
                            </div>
                            <div className="flex justify-between">
                              <span className="text-zinc-500 font-sans">Worker proxies</span>
                              <span>{client.domains.proxyMappingsCount ?? 0}</span>
                            </div>
                          </div>
                        ) : (
                          <p className="text-[11px] text-zinc-500 dark:text-zinc-400">
                            Restricted: not granted by client.
                          </p>
                        )}
                      </div>
                    </div>

                    {/* Boundary footer */}
                    <div className="flex flex-wrap items-center justify-between gap-2 pt-2 border-t border-zinc-200/70 dark:border-zinc-800 text-[11px] text-zinc-500 dark:text-zinc-400">
                      <div className="flex flex-wrap items-center gap-3">
                        <span>Overview apps: {client.overview.appsCount}</span>
                        <span>Secrets: {client.secretsAuthorized ? 'Delegated (Admin)' : 'Restricted'}</span>
                        <span>Audit logs: {client.auditAuthorized ? 'Delegated (Admin)' : 'Restricted'}</span>
                      </div>
                      {isCurrentClient && (
                        <div className="flex items-center gap-2">
                          {client.monitoring.authorized && (
                            <button
                              type="button"
                              onClick={() => onNavigateTab('monitoring')}
                              className="text-orange-600 dark:text-orange-400 hover:underline font-medium"
                            >
                              Open Monitoring
                            </button>
                          )}
                          {client.deployments.authorized && (
                            <button
                              type="button"
                              onClick={() => onNavigateTab('sites_apps')}
                              className="text-orange-600 dark:text-orange-400 hover:underline font-medium"
                            >
                              Open Sites & Apps
                            </button>
                          )}
                          {client.domains.authorized && (
                            <button
                              type="button"
                              onClick={() => onNavigateTab('domains')}
                              className="text-orange-600 dark:text-orange-400 hover:underline font-medium"
                            >
                              Open Domains
                            </button>
                          )}
                        </div>
                      )}
                    </div>
                  </div>
                );
              })}
            </div>
          )}
        </div>
      )}

      {/* TAB 2: CONNECTED CLIENTS & INVITES */}
      {tab === 'clients' && (
        <div className="space-y-6">
          {/* Invite client form */}
          <div className="rounded-xl border border-zinc-200 dark:border-zinc-800 bg-white dark:bg-zinc-900/60 p-5 space-y-4">
            <div className="flex items-center justify-between gap-3">
              <div>
                <h2 className="text-sm font-semibold text-zinc-950 dark:text-zinc-50">
                  Invite a Client Organization
                </h2>
                <p className="text-xs text-zinc-500 dark:text-zinc-400">
                  Requests delegated access to an independent ClareOS organization. The client administrator chooses which permissions to approve.
                </p>
              </div>
            </div>

            {!overview?.agencyProfile ? (
              <p className="text-xs text-zinc-500 dark:text-zinc-400">
                Activate your agency workspace in Multi-Client Dashboard before inviting clients.
              </p>
            ) : isDelegated || !overview.homeOrganization.canAdminAgency ? (
              <p className="text-xs text-amber-700 dark:text-amber-300">
                Switch back to your home agency workspace as an organization administrator to send or manage client invitations.
              </p>
            ) : (
              <form onSubmit={handleSendAgencyInvite} className="space-y-4">
                <div className="grid grid-cols-1 md:grid-cols-3 gap-3">
                  <div>
                    <label htmlFor="invite-client-id" className="block text-xs font-medium text-zinc-700 dark:text-zinc-300 mb-1">
                      Client Org Slug, Org ID, or Admin Email
                    </label>
                    <input
                      id="invite-client-id"
                      required
                      value={inviteTarget}
                      onChange={(e) => setInviteTarget(e.target.value)}
                      placeholder="e.g. acme-corp or ops@acme.example"
                      className="w-full px-3 py-2 rounded-lg border border-zinc-200 dark:border-zinc-800 bg-white dark:bg-zinc-950 text-xs"
                    />
                  </div>
                  <div>
                    <label htmlFor="invite-notify-email" className="block text-xs font-medium text-zinc-700 dark:text-zinc-300 mb-1">
                      Notification Email (optional)
                    </label>
                    <input
                      id="invite-notify-email"
                      type="email"
                      value={inviteNotifyEmail}
                      onChange={(e) => setInviteNotifyEmail(e.target.value)}
                      placeholder="client-admin@example.com"
                      className="w-full px-3 py-2 rounded-lg border border-zinc-200 dark:border-zinc-800 bg-white dark:bg-zinc-950 text-xs"
                    />
                  </div>
                  <div>
                    <label htmlFor="invite-message" className="block text-xs font-medium text-zinc-700 dark:text-zinc-300 mb-1">
                      Note for Client Admin (optional)
                    </label>
                    <input
                      id="invite-message"
                      value={inviteMessage}
                      onChange={(e) => setInviteMessage(e.target.value)}
                      placeholder="Scope and purpose of delegation"
                      className="w-full px-3 py-2 rounded-lg border border-zinc-200 dark:border-zinc-800 bg-white dark:bg-zinc-950 text-xs"
                    />
                  </div>
                </div>

                <div>
                  <div className="text-xs font-medium text-zinc-700 dark:text-zinc-300 mb-2">
                    Requested Delegated Access Levels
                  </div>
                  <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 gap-2">
                    {levelCatalog.map((lvl) => {
                      const checked = inviteLevels.includes(lvl.key);
                      return (
                        <label
                          key={lvl.key}
                          className={`flex items-start gap-2.5 p-2.5 rounded-lg border text-xs cursor-pointer transition-colors ${
                            checked
                              ? 'border-orange-300 dark:border-orange-500/50 bg-orange-50/50 dark:bg-orange-950/20'
                              : 'border-zinc-200 dark:border-zinc-800 bg-zinc-50/50 dark:bg-zinc-950/40'
                          }`}
                        >
                          <input
                            type="checkbox"
                            checked={checked}
                            disabled={lvl.key === 'overview'}
                            onChange={() => toggleLevelSelection(inviteLevels, lvl.key, setInviteLevels)}
                            className="mt-0.5"
                          />
                          <div className="min-w-0">
                            <div className="font-medium text-zinc-900 dark:text-zinc-100">{lvl.label}</div>
                            <div className="text-[11px] text-zinc-500 dark:text-zinc-400 mt-0.5">{lvl.summary}</div>
                          </div>
                        </label>
                      );
                    })}
                  </div>
                </div>

                <div className="flex justify-end">
                  <button
                    type="submit"
                    disabled={sendingInvite}
                    className="inline-flex items-center gap-1.5 px-4 py-2 rounded-lg bg-orange-600 hover:bg-orange-500 text-white text-xs font-medium"
                  >
                    <Plus className="w-3.5 h-3.5" aria-hidden="true" />
                    <span>{sendingInvite ? 'Sending Invitation...' : 'Create Client Invitation'}</span>
                  </button>
                </div>
              </form>
            )}

            {latestIssuedInvite && (
              <div className="rounded-lg border border-emerald-200 dark:border-emerald-500/40 bg-emerald-50/60 dark:bg-emerald-950/20 p-3 space-y-2 text-xs">
                <div className="flex items-center justify-between gap-2">
                  <span className="font-medium text-emerald-900 dark:text-emerald-200">
                    One-time invitation token generated for {latestIssuedInvite.target}
                  </span>
                  <button
                    type="button"
                    onClick={() => {
                      navigator.clipboard?.writeText(latestIssuedInvite.token);
                      toast.success('Copied one-time invitation token.');
                    }}
                    className="inline-flex items-center gap-1 px-2 py-1 rounded border border-emerald-300 dark:border-emerald-600 text-[11px]"
                  >
                    <Copy className="w-3 h-3" aria-hidden="true" />
                    <span>Copy Token</span>
                  </button>
                </div>
                <code className="block px-2.5 py-1.5 rounded bg-white/90 dark:bg-zinc-950 font-mono text-[11px] break-all">
                  {latestIssuedInvite.token}
                </code>
                {latestIssuedInvite.notificationError && (
                  <p className="text-[11px] text-amber-700 dark:text-amber-300">
                    Delivery status: {latestIssuedInvite.notificationError} Share the token directly with the client administrator.
                  </p>
                )}
              </div>
            )}
          </div>

          {/* Connected Client Relationships */}
          <div className="rounded-xl border border-zinc-200 dark:border-zinc-800 bg-white dark:bg-zinc-900/60 p-5 space-y-4">
            <h2 className="text-sm font-semibold text-zinc-950 dark:text-zinc-50">
              Connected Client Relationships ({overview?.relationships.length ?? 0})
            </h2>
            {(overview?.relationships.length ?? 0) === 0 ? (
              <p className="text-xs text-zinc-500 dark:text-zinc-400">No connected client organizations yet.</p>
            ) : (
              <div className="space-y-3">
                {overview?.relationships.map((rel) => (
                  <div
                    key={rel.id}
                    className="rounded-lg border border-zinc-200 dark:border-zinc-800 p-4 flex flex-col lg:flex-row lg:items-center justify-between gap-4"
                  >
                    <div className="space-y-1.5 min-w-0">
                      <div className="flex items-center gap-2 flex-wrap">
                        <span className="text-sm font-semibold text-zinc-950 dark:text-zinc-50">
                          {rel.clientOrganizationName}
                        </span>
                        <span className="text-[11px] font-mono text-zinc-500">/{rel.clientOrganizationSlug}</span>
                        <span
                          className={`px-2 py-0.5 rounded text-[10px] font-semibold uppercase ${
                            rel.status === 'active'
                              ? 'bg-emerald-100 text-emerald-800 dark:bg-emerald-500/20 dark:text-emerald-300'
                              : rel.status === 'suspended'
                                ? 'bg-amber-100 text-amber-800 dark:bg-amber-500/20 dark:text-amber-300'
                                : 'bg-zinc-200 text-zinc-700 dark:bg-zinc-800 dark:text-zinc-400'
                          }`}
                        >
                          {rel.status}
                        </span>
                      </div>
                      <div className="flex flex-wrap gap-1.5">
                        {rel.grantedLevels.map((lvl) => (
                          <span key={lvl} className="px-1.5 py-0.5 rounded bg-zinc-100 dark:bg-zinc-800 text-[10px] font-medium">
                            {LEVEL_BADGE_LABELS[lvl]}
                          </span>
                        ))}
                      </div>
                      <div className="text-[11px] text-zinc-500 dark:text-zinc-400">
                        Assigned agency members: {rel.assignedMembers.length} · Approved {formatDateTime(rel.approvedAt)}
                      </div>
                    </div>

                    <div className="flex flex-wrap items-center gap-2 shrink-0">
                      {rel.status === 'active' && rel.assignedToMe && (
                        <button
                          type="button"
                          onClick={() => onSwitchClientContext(rel.clientOrganizationId)}
                          className="px-3 py-1.5 rounded-lg bg-zinc-900 dark:bg-zinc-100 text-white dark:text-zinc-900 text-xs font-medium"
                        >
                          Switch Context
                        </button>
                      )}
                      {!isDelegated && overview?.homeOrganization.canAdminAgency && rel.status === 'active' && (
                        <button
                          type="button"
                          disabled={busyActionId === rel.id}
                          onClick={() => handleRelationshipStatus('agency', rel.id, 'suspend')}
                          className="inline-flex items-center gap-1 px-2.5 py-1.5 rounded-lg border border-amber-300 dark:border-amber-700 text-amber-700 dark:text-amber-300 text-xs font-medium"
                        >
                          <PauseCircle className="w-3.5 h-3.5" aria-hidden="true" />
                          <span>Suspend</span>
                        </button>
                      )}
                      {!isDelegated && overview?.homeOrganization.canAdminAgency && rel.status !== 'revoked' && (
                        <button
                          type="button"
                          disabled={busyActionId === rel.id}
                          onClick={() => handleRelationshipStatus('agency', rel.id, 'revoke')}
                          className="inline-flex items-center gap-1 px-2.5 py-1.5 rounded-lg border border-rose-300 dark:border-rose-700 text-rose-700 dark:text-rose-300 text-xs font-medium"
                        >
                          <Trash2 className="w-3.5 h-3.5" aria-hidden="true" />
                          <span>Remove Relationship</span>
                        </button>
                      )}
                    </div>
                  </div>
                ))}
              </div>
            )}
          </div>

          {/* Pending & Historical Agency Invitations */}
          {(overview?.invitations.length ?? 0) > 0 && (
            <div className="rounded-xl border border-zinc-200 dark:border-zinc-800 bg-white dark:bg-zinc-900/60 p-5 space-y-3">
              <h2 className="text-sm font-semibold text-zinc-950 dark:text-zinc-50">
                Agency Invitation History
              </h2>
              <div className="space-y-2">
                {overview?.invitations.map((inv) => (
                  <div
                    key={inv.id}
                    className="rounded-lg border border-zinc-200/80 dark:border-zinc-800 p-3 flex flex-col sm:flex-row sm:items-center justify-between gap-3 text-xs"
                  >
                    <div className="space-y-1">
                      <div className="flex items-center gap-2 flex-wrap">
                        <span className="font-medium text-zinc-900 dark:text-zinc-100">
                          {inv.targetClientIdentifier}
                        </span>
                        <span className="px-1.5 py-0.5 rounded bg-zinc-100 dark:bg-zinc-800 text-[10px] font-mono">
                          {inv.initiatedBySide === 'agency' ? 'Outgoing' : 'Incoming from Client'}
                        </span>
                        <span className="px-1.5 py-0.5 rounded bg-zinc-100 dark:bg-zinc-800 text-[10px] font-semibold uppercase">
                          {inv.status}
                        </span>
                      </div>
                      <div className="text-[11px] text-zinc-500 dark:text-zinc-400">
                        Requested: {inv.requestedLevels.join(', ')} · Expires {formatDateTime(inv.expiresAt)}
                        {inv.notificationStatus?.error ? ` · ${inv.notificationStatus.error}` : ''}
                      </div>
                    </div>

                    {inv.status === 'pending' && !isDelegated && overview.homeOrganization.canAdminAgency && (
                      <div className="flex items-center gap-2">
                        {inv.initiatedBySide === 'client' ? (
                          <>
                            <button
                              type="button"
                              disabled={busyActionId === inv.id}
                              onClick={() => handleInvitationAction(inv.id, 'accept')}
                              className="px-2.5 py-1 rounded-lg bg-emerald-600 text-white text-xs font-medium"
                            >
                              Accept
                            </button>
                            <button
                              type="button"
                              disabled={busyActionId === inv.id}
                              onClick={() => handleInvitationAction(inv.id, 'reject')}
                              className="px-2.5 py-1 rounded-lg border border-zinc-300 dark:border-zinc-700 text-xs font-medium"
                            >
                              Reject
                            </button>
                          </>
                        ) : (
                          <button
                            type="button"
                            disabled={busyActionId === inv.id}
                            onClick={() => handleInvitationAction(inv.id, 'revoke')}
                            className="px-2.5 py-1 rounded-lg border border-rose-300 dark:border-rose-700 text-rose-700 dark:text-rose-300 text-xs font-medium"
                          >
                            Revoke
                          </button>
                        )}
                      </div>
                    )}
                  </div>
                ))}
              </div>
            </div>
          )}
        </div>
      )}

      {/* TAB 3: AGENCY TEAM & CLIENT ASSIGNMENTS */}
      {tab === 'team' && !isDelegated && (
        <div className="space-y-6">
          <div className="rounded-xl border border-zinc-200 dark:border-zinc-800 bg-white dark:bg-zinc-900/60 p-5 space-y-4">
            <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-2">
              <div>
                <h2 className="text-sm font-semibold text-zinc-950 dark:text-zinc-50">
                  Assign Agency Members to Active Clients
                </h2>
                <p className="text-xs text-zinc-500 dark:text-zinc-400">
                  Agency membership alone never grants access to any client. Each member must be explicitly assigned to specific client relationships, bounded by both their home role and client grants.
                </p>
              </div>
              <button
                type="button"
                onClick={() => onNavigateTab('team')}
                className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg border border-zinc-200 dark:border-zinc-800 text-xs font-medium hover:bg-zinc-50 dark:hover:bg-zinc-800"
              >
                <Users className="w-3.5 h-3.5" aria-hidden="true" />
                <span>Manage Agency Team & Invites</span>
              </button>
            </div>

            {overview?.homeOrganization.canAdminAgency && activeClients.length > 0 && agencyTeam.length > 0 ? (
              <form onSubmit={handleAssignMember} className="space-y-3 border-t border-zinc-200/70 dark:border-zinc-800 pt-4">
                <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
                  <div>
                    <label htmlFor="assign-rel" className="block text-xs font-medium mb-1">
                      Client Relationship
                    </label>
                    <select
                      id="assign-rel"
                      value={assignRelId}
                      onChange={(e) => setAssignRelId(e.target.value)}
                      className="w-full px-3 py-2 rounded-lg border border-zinc-200 dark:border-zinc-800 bg-white dark:bg-zinc-950 text-xs"
                    >
                      {activeClients.map((rel) => (
                        <option key={rel.id} value={rel.id}>
                          {rel.clientOrganizationName} (Granted: {rel.grantedLevels.join(', ')})
                        </option>
                      ))}
                    </select>
                  </div>
                  <div>
                    <label htmlFor="assign-user" className="block text-xs font-medium mb-1">
                      Agency Member
                    </label>
                    <select
                      id="assign-user"
                      value={assignUserId}
                      onChange={(e) => setAssignUserId(e.target.value)}
                      className="w-full px-3 py-2 rounded-lg border border-zinc-200 dark:border-zinc-800 bg-white dark:bg-zinc-950 text-xs"
                    >
                      {agencyTeam.map((m) => (
                        <option key={m.userId} value={m.userId}>
                          {m.fullName} ({m.email}) · {m.role}
                        </option>
                      ))}
                    </select>
                  </div>
                </div>

                <div>
                  <div className="text-xs font-medium mb-1.5">Maximum Allowed Levels for This Assignment</div>
                  <div className="flex flex-wrap gap-2">
                    {levelCatalog.map((lvl) => (
                      <label key={lvl.key} className="inline-flex items-center gap-1.5 px-2.5 py-1 rounded-lg border border-zinc-200 dark:border-zinc-800 text-xs">
                        <input
                          type="checkbox"
                          checked={assignMaxLevels.includes(lvl.key)}
                          disabled={lvl.key === 'overview'}
                          onChange={() => toggleLevelSelection(assignMaxLevels, lvl.key, setAssignMaxLevels)}
                        />
                        <span>{LEVEL_BADGE_LABELS[lvl.key]}</span>
                      </label>
                    ))}
                  </div>
                </div>

                <div className="flex justify-end">
                  <button
                    type="submit"
                    disabled={assigningMember}
                    className="inline-flex items-center gap-1.5 px-4 py-2 rounded-lg bg-zinc-900 dark:bg-zinc-100 text-white dark:text-zinc-900 text-xs font-medium"
                  >
                    <UserPlus className="w-3.5 h-3.5" aria-hidden="true" />
                    <span>{assigningMember ? 'Assigning...' : 'Assign Member'}</span>
                  </button>
                </div>
              </form>
            ) : (
              <p className="text-xs text-zinc-500 dark:text-zinc-400">
                Requires an active client relationship and agency admin privileges to assign members.
              </p>
            )}
          </div>

          <div className="rounded-xl border border-zinc-200 dark:border-zinc-800 bg-white dark:bg-zinc-900/60 p-5 space-y-4">
            <h2 className="text-sm font-semibold text-zinc-950 dark:text-zinc-50">
              Current Client Assignments by Relationship
            </h2>
            {activeClients.length === 0 ? (
              <p className="text-xs text-zinc-500 dark:text-zinc-400">No active client relationships.</p>
            ) : (
              <div className="space-y-3">
                {activeClients.map((rel) => (
                  <div key={rel.id} className="rounded-lg border border-zinc-200/80 dark:border-zinc-800 p-4 space-y-2.5">
                    <div className="flex items-center justify-between gap-2">
                      <div className="text-xs font-semibold text-zinc-950 dark:text-zinc-50">
                        {rel.clientOrganizationName}
                      </div>
                      <div className="text-[11px] text-zinc-500">
                        Client grant: {rel.grantedLevels.join(', ')}
                      </div>
                    </div>
                    {rel.assignedMembers.length === 0 ? (
                      <div className="text-xs text-zinc-500 dark:text-zinc-400">No agency members assigned yet.</div>
                    ) : (
                      <div className="space-y-1.5">
                        {rel.assignedMembers.map((member) => (
                          <div
                            key={member.id}
                            className="flex flex-col sm:flex-row sm:items-center justify-between gap-2 px-3 py-2 rounded-lg bg-zinc-50 dark:bg-zinc-950/60 text-xs"
                          >
                            <div>
                              <span className="font-medium text-zinc-900 dark:text-zinc-100">{member.fullName}</span>{' '}
                              <span className="text-zinc-500">({member.email} · {member.agencyRole})</span>
                              <div className="text-[11px] text-zinc-500">
                                Max assignment levels: {member.maxLevels.join(', ')}
                              </div>
                            </div>
                            {overview?.homeOrganization.canAdminAgency && (
                              <button
                                type="button"
                                disabled={busyActionId === `${rel.id}:${member.agencyUserId}`}
                                onClick={() => handleRemoveAssignment(rel.id, member.agencyUserId)}
                                className="inline-flex items-center gap-1 px-2.5 py-1 rounded border border-rose-300 dark:border-rose-700 text-rose-700 dark:text-rose-300 text-[11px] font-medium self-start sm:self-auto"
                              >
                                <UserMinus className="w-3 h-3" aria-hidden="true" />
                                <span>Unassign</span>
                              </button>
                            )}
                          </div>
                        ))}
                      </div>
                    )}
                  </div>
                ))}
              </div>
            )}
          </div>
        </div>
      )}

      {/* TAB 4: CLIENT DELEGATION CONTROLS (CLIENT ADMIN ONLY) */}
      {tab === 'client_controls' && !isDelegated && (
        <div className="space-y-6">
          <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
            {/* Accept invitation token */}
            <form
              onSubmit={handleAcceptByToken}
              className="rounded-xl border border-zinc-200 dark:border-zinc-800 bg-white dark:bg-zinc-900/60 p-5 space-y-3"
            >
              <div className="flex items-center gap-2">
                <KeyRound className="w-4 h-4 text-orange-500" aria-hidden="true" />
                <h2 className="text-sm font-semibold text-zinc-950 dark:text-zinc-50">
                  Approve Agency Invitation by Token
                </h2>
              </div>
              <p className="text-xs text-zinc-500 dark:text-zinc-400">
                Paste a one-time invitation token received from an agency and choose the exact delegated levels you approve for {currentUser.organizationName}.
              </p>
              <input
                required
                value={acceptTokenInput}
                onChange={(e) => setAcceptTokenInput(e.target.value)}
                placeholder="Paste agency invitation token..."
                className="w-full px-3 py-2 rounded-lg border border-zinc-200 dark:border-zinc-800 bg-white dark:bg-zinc-950 text-xs font-mono"
              />
              <div className="flex flex-wrap gap-2">
                {levelCatalog.map((lvl) => (
                  <label key={lvl.key} className="inline-flex items-center gap-1.5 px-2 py-1 rounded border border-zinc-200 dark:border-zinc-800 text-xs">
                    <input
                      type="checkbox"
                      checked={acceptTokenLevels.includes(lvl.key)}
                      disabled={lvl.key === 'overview'}
                      onChange={() => toggleLevelSelection(acceptTokenLevels, lvl.key, setAcceptTokenLevels)}
                    />
                    <span>{LEVEL_BADGE_LABELS[lvl.key]}</span>
                  </label>
                ))}
              </div>
              <button
                type="submit"
                disabled={acceptingByToken}
                className="px-4 py-2 rounded-lg bg-emerald-600 hover:bg-emerald-500 text-white text-xs font-medium"
              >
                {acceptingByToken ? 'Approving...' : 'Approve & Grant Access'}
              </button>
            </form>

            {/* Client-initiated agency invite */}
            <form
              onSubmit={handleSendClientToAgencyInvite}
              className="rounded-xl border border-zinc-200 dark:border-zinc-800 bg-white dark:bg-zinc-900/60 p-5 space-y-3"
            >
              <div className="flex items-center gap-2">
                <ShieldCheck className="w-4 h-4 text-orange-500" aria-hidden="true" />
                <h2 className="text-sm font-semibold text-zinc-950 dark:text-zinc-50">
                  Invite an Agency to {currentUser.organizationName}
                </h2>
              </div>
              <p className="text-xs text-zinc-500 dark:text-zinc-400">
                Enter an active agency slug or organization ID and pre-select the exact maximum access levels they will receive upon acceptance.
              </p>
              <input
                required
                value={clientInviteAgencyId}
                onChange={(e) => setClientInviteAgencyId(e.target.value)}
                placeholder="Agency slug or agency organization ID"
                className="w-full px-3 py-2 rounded-lg border border-zinc-200 dark:border-zinc-800 bg-white dark:bg-zinc-950 text-xs"
              />
              <input
                value={clientInviteMessage}
                onChange={(e) => setClientInviteMessage(e.target.value)}
                placeholder="Message to agency (optional)"
                className="w-full px-3 py-2 rounded-lg border border-zinc-200 dark:border-zinc-800 bg-white dark:bg-zinc-950 text-xs"
              />
              <div className="flex flex-wrap gap-2">
                {levelCatalog.map((lvl) => (
                  <label key={lvl.key} className="inline-flex items-center gap-1.5 px-2 py-1 rounded border border-zinc-200 dark:border-zinc-800 text-xs">
                    <input
                      type="checkbox"
                      checked={clientInviteLevels.includes(lvl.key)}
                      disabled={lvl.key === 'overview'}
                      onChange={() => toggleLevelSelection(clientInviteLevels, lvl.key, setClientInviteLevels)}
                    />
                    <span>{LEVEL_BADGE_LABELS[lvl.key]}</span>
                  </label>
                ))}
              </div>
              <button
                type="submit"
                disabled={sendingClientInvite}
                className="px-4 py-2 rounded-lg bg-zinc-900 dark:bg-zinc-100 text-white dark:text-zinc-900 text-xs font-medium"
              >
                {sendingClientInvite ? 'Sending...' : 'Invite Agency'}
              </button>
            </form>
          </div>

          {/* Pending incoming invitations for this client org */}
          {clientControls && clientControls.invitations.some((i) => i.status === 'pending') && (
            <div className="rounded-xl border border-zinc-200 dark:border-zinc-800 bg-white dark:bg-zinc-900/60 p-5 space-y-3">
              <h2 className="text-sm font-semibold text-zinc-950 dark:text-zinc-50">
                Pending Agency Invitations for {clientControls.organizationName}
              </h2>
              <div className="space-y-2.5">
                {clientControls.invitations
                  .filter((i) => i.status === 'pending')
                  .map((inv) => (
                    <div
                      key={inv.id}
                      className="rounded-lg border border-zinc-200 dark:border-zinc-800 p-3 flex flex-col sm:flex-row sm:items-center justify-between gap-3 text-xs"
                    >
                      <div className="space-y-1">
                        <div className="font-semibold text-zinc-950 dark:text-zinc-50">
                          {inv.agencyName} <span className="font-mono text-zinc-500">({inv.agencySlug})</span>
                        </div>
                        <div className="text-[11px] text-zinc-500 dark:text-zinc-400">
                          Requested levels: {inv.requestedLevels.join(', ')} · Expires {formatDateTime(inv.expiresAt)}
                        </div>
                        {inv.message && <div className="text-[11px] text-zinc-600 dark:text-zinc-300">“{inv.message}”</div>}
                      </div>

                      {inv.initiatedBySide === 'agency' ? (
                        <div className="flex items-center gap-2 shrink-0">
                          <button
                            type="button"
                            disabled={busyActionId === inv.id}
                            onClick={() => handleInvitationAction(inv.id, 'accept', inv.requestedLevels)}
                            className="inline-flex items-center gap-1 px-3 py-1.5 rounded-lg bg-emerald-600 text-white text-xs font-medium"
                          >
                            <CheckCircle2 className="w-3.5 h-3.5" aria-hidden="true" />
                            <span>Approve</span>
                          </button>
                          <button
                            type="button"
                            disabled={busyActionId === inv.id}
                            onClick={() => handleInvitationAction(inv.id, 'reject')}
                            className="inline-flex items-center gap-1 px-3 py-1.5 rounded-lg border border-zinc-300 dark:border-zinc-700 text-xs font-medium"
                          >
                            <XCircle className="w-3.5 h-3.5" aria-hidden="true" />
                            <span>Reject</span>
                          </button>
                        </div>
                      ) : (
                        <button
                          type="button"
                          disabled={busyActionId === inv.id}
                          onClick={() => handleInvitationAction(inv.id, 'revoke')}
                          className="px-3 py-1.5 rounded-lg border border-rose-300 dark:border-rose-700 text-rose-700 dark:text-rose-300 text-xs font-medium"
                        >
                          Revoke Invite
                        </button>
                      )}
                    </div>
                  ))}
              </div>
            </div>
          )}

          {/* Client relationships & granular permission editor */}
          <div className="rounded-xl border border-zinc-200 dark:border-zinc-800 bg-white dark:bg-zinc-900/60 p-5 space-y-4">
            <h2 className="text-sm font-semibold text-zinc-950 dark:text-zinc-50">
              Authorized Agencies for {currentUser.organizationName}
            </h2>
            {!clientControls || clientControls.relationships.length === 0 ? (
              <p className="text-xs text-zinc-500 dark:text-zinc-400">
                No external agencies currently have access to {currentUser.organizationName}.
              </p>
            ) : (
              <div className="space-y-4">
                {clientControls.relationships.map((rel) => {
                  const draftLevels = editingLevelsMap[rel.id] || rel.grantedLevels;
                  const adminSelected = draftLevels.includes('admin');
                  return (
                    <div key={rel.id} className="rounded-lg border border-zinc-200 dark:border-zinc-800 p-4 space-y-3">
                      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-2">
                        <div>
                          <div className="flex items-center gap-2 flex-wrap">
                            <span className="text-sm font-semibold text-zinc-950 dark:text-zinc-50">
                              {rel.agencyName}
                            </span>
                            <span className="text-[11px] font-mono text-zinc-500">/{rel.agencySlug}</span>
                            <span
                              className={`px-2 py-0.5 rounded text-[10px] font-semibold uppercase ${
                                rel.status === 'active'
                                  ? 'bg-emerald-100 text-emerald-800 dark:bg-emerald-500/20 dark:text-emerald-300'
                                  : rel.status === 'suspended'
                                    ? 'bg-amber-100 text-amber-800 dark:bg-amber-500/20 dark:text-amber-300'
                                    : 'bg-zinc-200 text-zinc-700 dark:bg-zinc-800 dark:text-zinc-400'
                              }`}
                            >
                              {rel.status}
                            </span>
                          </div>
                          {rel.agencyContactEmail && (
                            <div className="text-[11px] text-zinc-500">{rel.agencyContactEmail}</div>
                          )}
                        </div>

                        <div className="flex flex-wrap items-center gap-2">
                          {rel.status === 'active' && (
                            <button
                              type="button"
                              disabled={busyActionId === rel.id}
                              onClick={() => handleRelationshipStatus('client', rel.id, 'suspend')}
                              className="inline-flex items-center gap-1 px-2.5 py-1.5 rounded-lg border border-amber-300 dark:border-amber-700 text-amber-700 dark:text-amber-300 text-xs font-medium"
                            >
                              <PauseCircle className="w-3.5 h-3.5" aria-hidden="true" />
                              <span>Suspend Access</span>
                            </button>
                          )}
                          {rel.status === 'suspended' && (
                            <button
                              type="button"
                              disabled={busyActionId === rel.id}
                              onClick={() => handleRelationshipStatus('client', rel.id, 'restore')}
                              className="inline-flex items-center gap-1 px-2.5 py-1.5 rounded-lg border border-emerald-300 dark:border-emerald-700 text-emerald-700 dark:text-emerald-300 text-xs font-medium"
                            >
                              <PlayCircle className="w-3.5 h-3.5" aria-hidden="true" />
                              <span>Restore Access</span>
                            </button>
                          )}
                          {rel.status !== 'revoked' && (
                            <button
                              type="button"
                              disabled={busyActionId === rel.id}
                              onClick={() => handleRelationshipStatus('client', rel.id, 'revoke')}
                              className="inline-flex items-center gap-1 px-2.5 py-1.5 rounded-lg border border-rose-300 dark:border-rose-700 text-rose-700 dark:text-rose-300 text-xs font-medium"
                            >
                              <ShieldAlert className="w-3.5 h-3.5" aria-hidden="true" />
                              <span>Revoke Permanently</span>
                            </button>
                          )}
                        </div>
                      </div>

                      {rel.status !== 'revoked' && (
                        <div className="space-y-2.5 pt-2 border-t border-zinc-200/70 dark:border-zinc-800">
                          <div className="text-xs font-medium text-zinc-700 dark:text-zinc-300">
                            Delegated Access Levels
                          </div>
                          <div className="flex flex-wrap gap-2">
                            {levelCatalog.map((lvl) => (
                              <label
                                key={lvl.key}
                                className="inline-flex items-center gap-1.5 px-2.5 py-1 rounded-lg border border-zinc-200 dark:border-zinc-800 text-xs"
                              >
                                <input
                                  type="checkbox"
                                  checked={draftLevels.includes(lvl.key)}
                                  disabled={lvl.key === 'overview'}
                                  onChange={() =>
                                    toggleLevelSelection(draftLevels, lvl.key, (next) =>
                                      setEditingLevelsMap((prev) => ({ ...prev, [rel.id]: next }))
                                    )
                                  }
                                />
                                <span>{LEVEL_BADGE_LABELS[lvl.key]}</span>
                              </label>
                            ))}
                          </div>
                          {adminSelected && (
                            <div className="flex items-center gap-2 text-[11px] text-amber-700 dark:text-amber-300">
                              <AlertTriangle className="w-3.5 h-3.5 shrink-0" aria-hidden="true" />
                              <span>
                                Administrative Management includes client secrets, Edge Security controls, and audit logs.
                              </span>
                            </div>
                          )}
                          <div>
                            <button
                              type="button"
                              disabled={busyActionId === rel.id}
                              onClick={() => handleSaveClientPermissions(rel.id)}
                              className="px-3 py-1.5 rounded-lg bg-zinc-900 dark:bg-zinc-100 text-white dark:text-zinc-900 text-xs font-medium"
                            >
                              Save Delegated Permissions
                            </button>
                          </div>
                        </div>
                      )}
                    </div>
                  );
                })}
              </div>
            )}
          </div>
        </div>
      )}

      {/* TAB 5: GOVERNANCE AUDIT */}
      {tab === 'audit' && !isDelegated && (
        <div className="rounded-xl border border-zinc-200 dark:border-zinc-800 bg-white dark:bg-zinc-900/60 p-5 space-y-4">
          <h2 className="text-sm font-semibold text-zinc-950 dark:text-zinc-50">
            Agency & Delegation Governance Audit Trail
          </h2>
          {auditEvents.length === 0 ? (
            <p className="text-xs text-zinc-500 dark:text-zinc-400">No agency audit events recorded yet.</p>
          ) : (
            <div className="space-y-2">
              {auditEvents.map((ev) => (
                <div
                  key={ev.id}
                  className="rounded-lg border border-zinc-200/80 dark:border-zinc-800 p-3 flex flex-col sm:flex-row sm:items-center justify-between gap-2 text-xs"
                >
                  <div className="space-y-0.5">
                    <div className="flex items-center gap-2 flex-wrap">
                      <span className="font-mono font-semibold text-zinc-900 dark:text-zinc-100">{ev.action}</span>
                      <span
                        className={`px-1.5 py-0.5 rounded text-[10px] font-semibold uppercase ${
                          ev.status === 'success'
                            ? 'bg-emerald-100 text-emerald-800 dark:bg-emerald-500/20 dark:text-emerald-300'
                            : ev.status === 'denied'
                              ? 'bg-rose-100 text-rose-800 dark:bg-rose-500/20 dark:text-rose-300'
                              : 'bg-amber-100 text-amber-800 dark:bg-amber-500/20 dark:text-amber-300'
                        }`}
                      >
                        {ev.status}
                      </span>
                    </div>
                    <div className="text-[11px] text-zinc-500 dark:text-zinc-400">
                      Actor: {ev.actorEmail || 'System'} · {formatDateTime(ev.createdAt)}
                    </div>
                  </div>
                  <div className="text-[11px] font-mono text-zinc-500 dark:text-zinc-400 max-w-md truncate">
                    {JSON.stringify(ev.details)}
                  </div>
                </div>
              ))}
            </div>
          )}
        </div>
      )}
    </div>
  );
}

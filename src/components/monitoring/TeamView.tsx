import React, { useCallback, useEffect, useId, useState } from 'react';
import { Eye, EyeOff, Mail, Trash2, UserPlus, Users } from 'lucide-react';
import { apiFetch, formatDateTime } from '../../lib/api';
import type { AuthUser, Role, TeamMember } from '../../types/api';
import { DocHelpButton } from '../DocsView';
import { Button } from '../ui/Button';
import { Card, SectionCard } from '../ui/Card';
import { ConfirmDialog } from '../ui/ConfirmDialog';
import { EmptyState } from '../ui/EmptyState';
import { FeedbackBanner } from '../ui/FeedbackBanner';
import { FormField, Input, Select } from '../ui/FormControls';
import { ModalDialog } from '../ui/ModalDialog';
import { PageHeader } from '../ui/PageHeader';
import { TableSkeleton } from '../ui/Skeleton';
import { useToast } from '../ui/ToastProvider';

interface TeamViewProps {
  currentUser: AuthUser;
  onOpenDoc?: (docPath: string, anchor?: string | null) => void;
}

interface ExtendedTeamMember extends TeamMember {
  customPermissions?: Record<string, boolean>;
  effectivePermissions?: string[];
  email_verified?: number;
}

type TeamConfirm =
  | { type: 'remove-member'; id: string; label: string }
  | { type: 'revoke-invite'; id: string; email: string };

export function TeamView({ currentUser, onOpenDoc }: TeamViewProps) {
  const toast = useToast();
  const baseId = useId();
  const [members, setMembers] = useState<ExtendedTeamMember[]>([]);
  const [invitations, setInvitations] = useState<
    Array<{ id: string; email: string; role: Role; expires_at: string; accepted_at: string | null }>
  >([]);
  const [permCatalog, setPermCatalog] = useState<{
    permissions: string[];
    roles: Record<string, string[]>;
  } | null>(null);
  const [loading, setLoading] = useState(true);
  const [email, setEmail] = useState('');
  const [fullName, setFullName] = useState('');
  const [password, setPassword] = useState('');
  const [showPassword, setShowPassword] = useState(false);
  const [role, setRole] = useState<Role>('developer');
  const [inviteEmail, setInviteEmail] = useState('');
  const [inviteRole, setInviteRole] = useState<Role>('developer');
  const [issuedInviteToken, setIssuedInviteToken] = useState<string | null>(null);
  const [acceptToken, setAcceptToken] = useState('');
  const [editingMemberId, setEditingMemberId] = useState<string | null>(null);
  const [feedback, setFeedback] = useState<{ type: 'success' | 'error'; message: string } | null>(null);
  const [confirmAction, setConfirmAction] = useState<TeamConfirm | null>(null);
  const [confirmBusy, setConfirmBusy] = useState(false);

  const isAdmin = currentUser.role === 'org_admin' || currentUser.role === 'super_admin';

  const loadMembers = useCallback(async () => {
    setLoading(true);
    try {
      const [mRes, invRes, catRes] = await Promise.all([
        apiFetch<{ members: ExtendedTeamMember[] }>('/api/team/members'),
        apiFetch<{
          invitations: Array<{ id: string; email: string; role: Role; expires_at: string; accepted_at: string | null }>;
        }>('/api/team/invitations').catch(() => ({ invitations: [] })),
        apiFetch<{ permissions: string[]; roles: Record<string, string[]> }>('/api/team/permissions-catalog').catch(
          () => null
        ),
      ]);
      setMembers(mRes.members);
      setInvitations(invRes.invitations);
      if (catRes) setPermCatalog(catRes);
    } catch (err) {
      setFeedback({ type: 'error', message: err instanceof Error ? err.message : 'Failed to load team members' });
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    loadMembers();
  }, [loadMembers]);

  const handleAddDirect = async (e: React.FormEvent) => {
    e.preventDefault();
    setFeedback(null);
    try {
      await apiFetch('/api/team/members', {
        method: 'POST',
        body: JSON.stringify({ email, fullName, password, role }),
      });
      setEmail('');
      setFullName('');
      setPassword('');
      setFeedback({ type: 'success', message: 'Organization member added.' });
      toast.success('Organization member added.');
      await loadMembers();
    } catch (err) {
      setFeedback({ type: 'error', message: err instanceof Error ? err.message : 'Failed to add member' });
    }
  };

  const handleCreateInvitation = async (e: React.FormEvent) => {
    e.preventDefault();
    setFeedback(null);
    setIssuedInviteToken(null);
    try {
      const res = await apiFetch<{ inviteToken: string }>('/api/team/invitations', {
        method: 'POST',
        body: JSON.stringify({ email: inviteEmail.trim(), role: inviteRole }),
      });
      setInviteEmail('');
      setIssuedInviteToken(res.inviteToken);
      setFeedback({ type: 'success', message: 'Invitation created. Share the one-time invite token below.' });
      toast.success('Invitation token issued.');
      await loadMembers();
    } catch (err) {
      setFeedback({ type: 'error', message: err instanceof Error ? err.message : 'Failed to create invitation' });
    }
  };

  const handleAcceptInvitation = async (e: React.FormEvent) => {
    e.preventDefault();
    setFeedback(null);
    try {
      await apiFetch('/api/team/invitations/accept', {
        method: 'POST',
        body: JSON.stringify({ inviteToken: acceptToken.trim() }),
      });
      setAcceptToken('');
      setFeedback({ type: 'success', message: 'Invitation accepted. Switch organizations to view the new workspace.' });
      toast.success('Invitation accepted.');
      await loadMembers();
    } catch (err) {
      setFeedback({ type: 'error', message: err instanceof Error ? err.message : 'Failed to accept invitation' });
    }
  };

  const handleRoleChange = async (memberId: string, newRole: Role) => {
    try {
      await apiFetch(`/api/team/members/${memberId}`, {
        method: 'PATCH',
        body: JSON.stringify({ role: newRole }),
      });
      toast.success(`Updated role to ${newRole}.`);
      await loadMembers();
    } catch (err) {
      setFeedback({ type: 'error', message: err instanceof Error ? err.message : 'Failed to update role' });
    }
  };

  const handleTogglePermissionOverride = async (
    member: ExtendedTeamMember,
    perm: string,
    nextVal: boolean | null
  ) => {
    const nextCustom = { ...(member.customPermissions || {}) };
    if (nextVal === null) {
      delete nextCustom[perm];
    } else {
      nextCustom[perm] = nextVal;
    }
    try {
      await apiFetch(`/api/team/members/${member.id}`, {
        method: 'PATCH',
        body: JSON.stringify({ customPermissions: nextCustom }),
      });
      await loadMembers();
    } catch (err) {
      setFeedback({ type: 'error', message: err instanceof Error ? err.message : 'Failed to update custom permission' });
    }
  };

  const executeConfirmAction = async () => {
    if (!confirmAction) return;
    setConfirmBusy(true);
    try {
      if (confirmAction.type === 'remove-member') {
        await apiFetch(`/api/team/members/${confirmAction.id}`, { method: 'DELETE' });
        toast.success(`Removed ${confirmAction.label} from organization.`);
      } else {
        await apiFetch(`/api/team/invitations/${confirmAction.id}`, { method: 'DELETE' });
        toast.success(`Revoked invitation for ${confirmAction.email}.`);
      }
      setConfirmAction(null);
      await loadMembers();
    } catch (err) {
      setFeedback({ type: 'error', message: err instanceof Error ? err.message : 'Action failed' });
      setConfirmAction(null);
    } finally {
      setConfirmBusy(false);
    }
  };

  const editingMember = members.find((m) => m.id === editingMemberId) || null;

  return (
    <div className="space-y-6">
      <PageHeader
        eyebrow="Governance & Security"
        title="Team, Roles & Permissions"
        description={`Organization: ${currentUser.organizationName} · Role-based and per-member granular permissions enforced server-side.`}
        actions={
          <DocHelpButton
            label="RBAC Guide"
            onClick={onOpenDoc ? () => onOpenDoc('administration/users-and-roles.md') : undefined}
          />
        }
      />

      {feedback && (
        <FeedbackBanner
          variant={feedback.type}
          message={feedback.message}
          onDismiss={() => setFeedback(null)}
        />
      )}

      {isAdmin && (
        <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
          <SectionCard
            title="Provision Member Directly"
            description="Create a new user inside this organization with an initial password and role."
            icon={UserPlus}
            variant="neutral"
          >
            <form onSubmit={handleAddDirect} className="space-y-3.5 text-xs">
              <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                <FormField id={`${baseId}-tm-name`} label="Full Name" required>
                  <Input
                    id={`${baseId}-tm-name`}
                    type="text"
                    required
                    value={fullName}
                    onChange={(e) => setFullName(e.target.value)}
                    placeholder="Full Name"
                  />
                </FormField>
                <FormField id={`${baseId}-tm-email`} label="Work Email" required>
                  <Input
                    id={`${baseId}-tm-email`}
                    type="email"
                    required
                    value={email}
                    onChange={(e) => setEmail(e.target.value)}
                    placeholder="engineer@company.com"
                  />
                </FormField>
                <FormField id={`${baseId}-tm-pw`} label="Initial Password (min 8 chars)" required>
                  <div className="relative">
                    <Input
                      id={`${baseId}-tm-pw`}
                      type={showPassword ? 'text' : 'password'}
                      required
                      minLength={8}
                      value={password}
                      onChange={(e) => setPassword(e.target.value)}
                      placeholder="Initial Password"
                      className="pr-9"
                    />
                    <button
                      type="button"
                      onClick={() => setShowPassword((v) => !v)}
                      aria-label={showPassword ? 'Hide initial password' : 'Show initial password'}
                      className="absolute right-2.5 top-1/2 -translate-y-1/2 p-1 text-zinc-400 hover:text-zinc-600 dark:hover:text-zinc-200"
                    >
                      {showPassword ? <EyeOff className="w-3.5 h-3.5" /> : <Eye className="w-3.5 h-3.5" />}
                    </button>
                  </div>
                </FormField>
                <FormField id={`${baseId}-tm-role`} label="Role">
                  <Select
                    id={`${baseId}-tm-role`}
                    value={role}
                    onChange={(e) => setRole(e.target.value as Role)}
                  >
                    <option value="developer">Developer</option>
                    <option value="operator">Operator</option>
                    <option value="org_admin">Organization Admin</option>
                    <option value="viewer">Viewer (Read-Only)</option>
                    {currentUser.role === 'super_admin' && <option value="super_admin">Super Admin</option>}
                  </Select>
                </FormField>
              </div>
              <Button type="submit" variant="primary" size="md">
                Add Member
              </Button>
            </form>
          </SectionCard>

          <SectionCard
            title="Issue Invitation Token"
            description="Generate a single-use token so an existing ClareOS user can join this workspace."
            icon={Mail}
            variant="neutral"
          >
            <form onSubmit={handleCreateInvitation} className="space-y-3.5 text-xs">
              <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                <FormField id={`${baseId}-inv-email`} label="Invitee Email" required>
                  <Input
                    id={`${baseId}-inv-email`}
                    type="email"
                    required
                    value={inviteEmail}
                    onChange={(e) => setInviteEmail(e.target.value)}
                    placeholder="invitee@company.com"
                  />
                </FormField>
                <FormField id={`${baseId}-inv-role`} label="Assigned Role">
                  <Select
                    id={`${baseId}-inv-role`}
                    value={inviteRole}
                    onChange={(e) => setInviteRole(e.target.value as Role)}
                  >
                    <option value="developer">Developer</option>
                    <option value="operator">Operator</option>
                    <option value="org_admin">Organization Admin</option>
                    <option value="viewer">Viewer (Read-Only)</option>
                  </Select>
                </FormField>
              </div>
              <Button type="submit" variant="primary" size="md">
                Generate Invite Token
              </Button>
              {issuedInviteToken && (
                <div className="p-2.5 rounded-lg border border-emerald-200 dark:border-emerald-900 bg-emerald-50 dark:bg-emerald-950/30 flex items-center justify-between gap-2">
                  <code className="font-mono text-[11px] truncate text-emerald-900 dark:text-emerald-200">
                    {issuedInviteToken}
                  </code>
                  <Button
                    variant="outline"
                    size="xs"
                    onClick={() => {
                      navigator.clipboard?.writeText(issuedInviteToken);
                      toast.info('Copied invitation token.');
                    }}
                  >
                    Copy
                  </Button>
                </div>
              )}
            </form>
          </SectionCard>
        </div>
      )}

      <Card variant="compact" padding="sm">
        <form onSubmit={handleAcceptInvitation} className="flex flex-wrap items-center gap-3 text-xs">
          <label htmlFor={`${baseId}-accept-inv`} className="font-medium text-zinc-700 dark:text-zinc-300">
            Accept Organization Invite:
          </label>
          <Input
            id={`${baseId}-accept-inv`}
            type="text"
            compact
            mono
            value={acceptToken}
            onChange={(e) => setAcceptToken(e.target.value)}
            placeholder="Paste invitation token"
            className="w-full sm:flex-1 sm:min-w-[220px]"
          />
          <Button type="submit" variant="outline" size="sm">
            Join Workspace
          </Button>
        </form>
      </Card>

      <SectionCard
        title="Organization Members"
        description={`${members.length} active member(s) with server-verified role and capability bindings.`}
        icon={Users}
        noPadding
      >
        {loading && members.length === 0 ? (
          <TableSkeleton rows={4} columns={5} />
        ) : members.length === 0 ? (
          <EmptyState
            icon={Users}
            title="No organization members found"
            description="Provision members directly or issue one-time invitations to collaborate in this workspace."
          />
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left border-collapse text-xs">
              <thead>
                <tr className="border-b border-zinc-200 dark:border-zinc-800 text-zinc-500 dark:text-zinc-400 bg-zinc-50/80 dark:bg-zinc-950/60">
                  <th className="py-2.5 px-4 font-medium">Member</th>
                  <th className="py-2.5 px-4 font-medium">Role</th>
                  <th className="hidden lg:table-cell py-2.5 px-4 font-medium">Security</th>
                  <th className="hidden md:table-cell py-2.5 px-4 font-medium text-right">Last Login</th>
                  <th className="py-2.5 px-4 font-medium text-right">Actions</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-zinc-100 dark:divide-zinc-800/80">
                {members.map((m) => (
                  <tr key={m.id} className="hover:bg-zinc-50/90 dark:hover:bg-zinc-800/40 transition-colors">
                    <td className="py-3 px-4 min-w-0">
                      <div className="font-medium text-zinc-950 dark:text-zinc-50 truncate">{m.full_name}</div>
                      <div className="text-zinc-500 dark:text-zinc-400 truncate">{m.email}</div>
                      <div className="lg:hidden text-[11px] text-zinc-400 dark:text-zinc-500 mt-0.5">
                        {m.mfa_enabled === 1 ? 'TOTP Enforced' : 'Password/Passkey'}
                      </div>
                    </td>
                    <td className="py-3 px-4">
                      {isAdmin && m.user_id !== currentUser.id ? (
                        <Select
                          compact
                          aria-label={`Role for ${m.full_name}`}
                          value={m.role}
                          onChange={(e) => handleRoleChange(m.id, e.target.value as Role)}
                          className="w-auto font-mono"
                        >
                          <option value="viewer">viewer</option>
                          <option value="operator">operator</option>
                          <option value="developer">developer</option>
                          <option value="org_admin">org_admin</option>
                          {currentUser.role === 'super_admin' && <option value="super_admin">super_admin</option>}
                        </Select>
                      ) : (
                        <span className="font-mono text-zinc-800 dark:text-zinc-200">{m.role}</span>
                      )}
                    </td>
                    <td className="hidden lg:table-cell py-3 px-4 text-zinc-500 dark:text-zinc-400">
                      {m.mfa_enabled === 1 ? 'TOTP Enforced' : 'Password/Passkey'} ·{' '}
                      <span className="font-mono tabular-nums">{Object.keys(m.customPermissions || {}).length}</span> custom overrides
                    </td>
                    <td className="hidden md:table-cell py-3 px-4 text-right font-mono tabular-nums text-zinc-500 dark:text-zinc-400 whitespace-nowrap">
                      {formatDateTime(m.last_login_at)}
                    </td>
                    <td className="py-3 px-4 text-right whitespace-nowrap">
                      <div className="inline-flex items-center gap-2">
                        {isAdmin && m.role !== 'super_admin' && permCatalog && (
                          <Button variant="outline" size="xs" onClick={() => setEditingMemberId(m.id)}>
                            Permissions
                          </Button>
                        )}
                        {isAdmin && m.user_id !== currentUser.id && (
                          <Button
                            variant="ghost"
                            size="xs"
                            onClick={() => setConfirmAction({ type: 'remove-member', id: m.id, label: m.email })}
                            className="text-red-600 dark:text-red-400 hover:bg-red-50 dark:hover:bg-red-950/30"
                          >
                            <Trash2 className="w-3.5 h-3.5" />
                            <span>Remove</span>
                          </Button>
                        )}
                      </div>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </SectionCard>

      {invitations.length > 0 && (
        <SectionCard title="Pending & Recent Invitations" icon={Mail}>
          <div className="divide-y divide-zinc-100 dark:divide-zinc-800/80 text-xs">
            {invitations.map((inv) => (
              <div key={inv.id} className="py-2.5 flex flex-wrap items-center justify-between gap-2">
                <div>
                  <span className="font-medium text-zinc-950 dark:text-zinc-50">{inv.email}</span> ·{' '}
                  <span className="font-mono text-zinc-700 dark:text-zinc-300">{inv.role}</span> ·{' '}
                  <span className="text-zinc-500 dark:text-zinc-400">
                    {inv.accepted_at ? 'Accepted' : `Expires ${formatDateTime(inv.expires_at)}`}
                  </span>
                </div>
                {isAdmin && !inv.accepted_at && (
                  <Button
                    variant="ghost"
                    size="xs"
                    onClick={() => setConfirmAction({ type: 'revoke-invite', id: inv.id, email: inv.email })}
                    className="text-red-600 dark:text-red-400 hover:bg-red-50 dark:hover:bg-red-950/30"
                  >
                    Revoke
                  </Button>
                )}
              </div>
            ))}
          </div>
        </SectionCard>
      )}

      <ModalDialog
        open={editingMember !== null && permCatalog !== null}
        onClose={() => setEditingMemberId(null)}
        title={editingMember ? `Granular Permissions — ${editingMember.full_name}` : 'Granular Permissions'}
        subtitle={
          editingMember
            ? `Base role: ${editingMember.role}. Override individual capabilities beyond or below the default role baseline.`
            : undefined
        }
        maxWidthClass="max-w-3xl"
        footer={
          <Button variant="primary" size="md" onClick={() => setEditingMemberId(null)}>
            Done
          </Button>
        }
      >
        {editingMember && permCatalog && (
          <div className="grid grid-cols-1 sm:grid-cols-2 gap-2.5 text-xs">
            {permCatalog.permissions.map((perm) => {
              const roleDefault = (permCatalog.roles[editingMember.role] || []).includes(perm);
              const overrideVal = editingMember.customPermissions?.[perm];
              const effective = overrideVal !== undefined ? overrideVal : roleDefault;
              return (
                <div
                  key={perm}
                  className="p-2.5 rounded-lg border border-zinc-200 dark:border-zinc-800 flex items-center justify-between gap-2"
                >
                  <span className="font-mono text-[11px] text-zinc-800 dark:text-zinc-200 truncate">{perm}</span>
                  <Select
                    compact
                    aria-label={`Override ${perm} permission`}
                    value={overrideVal === undefined ? 'default' : overrideVal ? 'allow' : 'deny'}
                    onChange={(e) => {
                      const val = e.target.value;
                      handleTogglePermissionOverride(
                        editingMember,
                        perm,
                        val === 'default' ? null : val === 'allow'
                      );
                    }}
                    className={`w-auto font-mono text-[11px] ${
                      effective ? 'text-emerald-600 dark:text-emerald-400' : 'text-zinc-500 dark:text-zinc-400'
                    }`}
                  >
                    <option value="default">Default ({roleDefault ? 'allow' : 'deny'})</option>
                    <option value="allow">Allow</option>
                    <option value="deny">Deny</option>
                  </Select>
                </div>
              );
            })}
          </div>
        )}
      </ModalDialog>

      <ConfirmDialog
        open={confirmAction !== null}
        onClose={() => !confirmBusy && setConfirmAction(null)}
        onConfirm={executeConfirmAction}
        busy={confirmBusy}
        variant="danger"
        title={confirmAction?.type === 'remove-member' ? 'Remove Organization Member' : 'Revoke Workspace Invitation'}
        message={
          confirmAction?.type === 'remove-member'
            ? 'Removing this user immediately revokes their organization access and active sessions.'
            : 'Revoking this invitation invalidates the one-time token so it can no longer be accepted.'
        }
        detail={confirmAction?.type === 'remove-member' ? confirmAction.label : confirmAction?.email}
        confirmLabel={confirmAction?.type === 'remove-member' ? 'Remove Member' : 'Revoke Invitation'}
      />
    </div>
  );
}

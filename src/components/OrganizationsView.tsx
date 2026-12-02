import React, { useCallback, useEffect, useState } from 'react';
import { ArrowRightLeft, Building2, Check, Plus } from 'lucide-react';
import { apiFetch, setAuthTokens } from '../lib/api';
import type { AuthUser, OrganizationMembership } from '../types/api';
import { DocHelpButton } from './DocsView';
import { Button } from './ui/Button';
import { Card, SectionCard } from './ui/Card';
import { EmptyState } from './ui/EmptyState';
import { FeedbackBanner } from './ui/FeedbackBanner';
import { Input, Switch } from './ui/FormControls';
import { PageHeader } from './ui/PageHeader';
import { TableSkeleton } from './ui/Skeleton';
import { useToast } from './ui/ToastProvider';

interface OrganizationsViewProps {
  currentUser: AuthUser;
  onSwitchedOrganization: () => Promise<void>;
  onOpenDoc?: (docPath: string, anchor?: string | null) => void;
}

export function OrganizationsView({ currentUser, onSwitchedOrganization, onOpenDoc }: OrganizationsViewProps) {
  const toast = useToast();
  const [orgs, setOrgs] = useState<OrganizationMembership[]>([]);
  const [loading, setLoading] = useState(true);
  const [newOrgName, setNewOrgName] = useState('');
  const [switchImmediately, setSwitchImmediately] = useState(true);
  const [busy, setBusy] = useState(false);
  const [feedback, setFeedback] = useState<{ type: 'success' | 'error'; message: string } | null>(null);

  const loadOrganizations = useCallback(async () => {
    setLoading(true);
    try {
      const res = await apiFetch<{ organizations: OrganizationMembership[] }>('/api/organizations');
      setOrgs(res.organizations);
    } catch (err) {
      setFeedback({ type: 'error', message: err instanceof Error ? err.message : 'Failed to load organizations' });
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    loadOrganizations();
  }, [loadOrganizations]);

  const handleSwitch = async (organizationId: string) => {
    if (organizationId === currentUser.organizationId) return;
    setBusy(true);
    setFeedback(null);
    try {
      const res = await apiFetch<{ csrfToken: string }>('/api/auth/switch-organization', {
        method: 'POST',
        body: JSON.stringify({ organizationId }),
      });
      setAuthTokens(res.csrfToken);
      await onSwitchedOrganization();
      await loadOrganizations();
      const msg = 'Switched active organization and rotated session token.';
      setFeedback({ type: 'success', message: msg });
      toast.success(msg);
    } catch (err) {
      setFeedback({ type: 'error', message: err instanceof Error ? err.message : 'Failed to switch organization' });
    } finally {
      setBusy(false);
    }
  };

  const handleCreate = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!newOrgName.trim()) return;
    setBusy(true);
    setFeedback(null);
    try {
      const res = await apiFetch<{ csrfToken?: string; switched: boolean }>('/api/organizations', {
        method: 'POST',
        body: JSON.stringify({ name: newOrgName.trim(), switchImmediately }),
      });
      setNewOrgName('');
      if (res.switched && res.csrfToken) {
        setAuthTokens(res.csrfToken);
        await onSwitchedOrganization();
      }
      await loadOrganizations();
      const msg = 'Organization workspace created.';
      setFeedback({ type: 'success', message: msg });
      toast.success(msg);
    } catch (err) {
      setFeedback({ type: 'error', message: err instanceof Error ? err.message : 'Failed to create organization' });
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="space-y-6 max-w-4xl">
      <PageHeader
        eyebrow="Control Plane"
        title="Organizations"
        description="Each organization isolates Cloudflare credentials, Worker projects, deployments, D1/R2/KV resources, and RBAC policies."
        actions={
          <DocHelpButton
            label="Organizations Guide"
            onClick={onOpenDoc ? () => onOpenDoc('administration/organizations.md') : undefined}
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

      <Card variant="neutral" padding="md">
        <form onSubmit={handleCreate} className="space-y-4 text-xs">
          <div className="font-semibold text-sm text-zinc-950 dark:text-zinc-50 flex items-center gap-2">
            <span className="w-7 h-7 rounded-lg bg-zinc-100 dark:bg-zinc-800 text-orange-600 dark:text-orange-400 flex items-center justify-center">
              <Plus className="w-4 h-4" aria-hidden="true" />
            </span>
            <span>Create Organization Workspace</span>
          </div>
          <div className="flex flex-wrap items-center gap-4">
            <Input
              type="text"
              required
              aria-label="New organization name"
              value={newOrgName}
              onChange={(e) => setNewOrgName(e.target.value)}
              placeholder="Organization or Team Name"
              className="w-full sm:flex-1 sm:min-w-56"
            />
            <Switch
              checked={switchImmediately}
              onChange={setSwitchImmediately}
              label="Switch immediately"
            />
            <Button type="submit" variant="primary" size="md" loading={busy}>
              {busy ? 'Creating...' : 'Create Organization'}
            </Button>
          </div>
        </form>
      </Card>

      <SectionCard
        title="Workspace Memberships"
        description="Switch active tenant context cleanly without signing out."
        icon={Building2}
        noPadding
      >
        {loading ? (
          <TableSkeleton rows={3} columns={5} />
        ) : orgs.length === 0 ? (
          <EmptyState
            icon={Building2}
            title="No organizations available"
            description="Create an organization workspace above to manage isolated Cloudflare accounts and teams."
          />
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left border-collapse text-xs">
              <thead>
                <tr className="border-b border-zinc-200 dark:border-zinc-800 bg-zinc-50/80 dark:bg-zinc-950/60 text-zinc-500 dark:text-zinc-400 font-medium">
                  <th className="py-3 px-4">Organization</th>
                  <th className="py-3 px-4">Your Role</th>
                  <th className="py-3 px-4 text-right">Members</th>
                  <th className="py-3 px-4 text-right">CF Accounts</th>
                  <th className="py-3 px-4 text-right">Context</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-zinc-100 dark:divide-zinc-800/80">
                {orgs.map((org) => {
                  const active = org.organizationId === currentUser.organizationId;
                  return (
                    <tr key={org.organizationId} className="hover:bg-zinc-50/90 dark:hover:bg-zinc-800/40 transition-colors">
                      <td className="py-3 px-4 whitespace-nowrap">
                        <div className="flex items-center gap-2 font-semibold text-zinc-950 dark:text-zinc-50">
                          <Building2 className="w-4 h-4 text-orange-600 dark:text-orange-400 shrink-0" aria-hidden="true" />
                          <span>{org.organizationName}</span>
                        </div>
                        <div className="font-mono text-[11px] text-zinc-500 dark:text-zinc-400 mt-0.5">{org.organizationSlug}</div>
                      </td>
                      <td className="py-3 px-4 font-mono whitespace-nowrap">{org.role}</td>
                      <td className="py-3 px-4 text-right font-mono tabular-nums">{org.memberCount ?? 1}</td>
                      <td className="py-3 px-4 text-right font-mono tabular-nums">{org.accountCount ?? 0}</td>
                      <td className="py-3 px-4 text-right whitespace-nowrap">
                        {active ? (
                          <span className="inline-flex items-center gap-1 text-emerald-700 dark:text-emerald-400 font-semibold">
                            <Check className="w-3.5 h-3.5" aria-hidden="true" />
                            <span>Active</span>
                          </span>
                        ) : (
                          <Button
                            variant="outline"
                            size="xs"
                            disabled={busy}
                            onClick={() => handleSwitch(org.organizationId)}
                          >
                            <ArrowRightLeft className="w-3 h-3" aria-hidden="true" />
                            <span>Switch</span>
                          </Button>
                        )}
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        )}
      </SectionCard>
    </div>
  );
}

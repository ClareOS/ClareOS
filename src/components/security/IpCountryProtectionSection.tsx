import { useState } from 'react';
import { Edit3, GlobeLock, Plus, Trash2 } from 'lucide-react';
import { apiFetch } from '../../lib/api';
import type { SecurityFirewallRuleItem } from '../../types/api';
import { StatusIndicator } from '../StatusIndicator';
import { Button } from '../ui/Button';
import { Card } from '../ui/Card';
import { ConfirmDialog } from '../ui/ConfirmDialog';
import { EmptyState } from '../ui/EmptyState';
import { FeedbackBanner } from '../ui/FeedbackBanner';
import { FormField, Input, Select } from '../ui/FormControls';
import { ModalDialog } from '../ui/ModalDialog';
import { useToast } from '../ui/ToastProvider';

interface IpCountryProtectionSectionProps {
  accountId: string;
  zoneId: string;
  zoneName: string;
  rules: SecurityFirewallRuleItem[];
  available: boolean;
  unavailableReason: string | null;
  canManage: boolean;
  loading: boolean;
  onRefresh: () => Promise<void>;
}

export function IpCountryProtectionSection({
  accountId,
  zoneId,
  zoneName,
  rules,
  available,
  unavailableReason,
  canManage,
  loading,
  onRefresh,
}: IpCountryProtectionSectionProps) {
  const toast = useToast();
  const [mode, setMode] = useState<'block' | 'managed_challenge' | 'js_challenge' | 'challenge' | 'whitelist'>('block');
  const [target, setTarget] = useState<'ip' | 'ip_range' | 'country' | 'asn'>('ip');
  const [value, setValue] = useState('');
  const [notes, setNotes] = useState('');
  const [submitting, setSubmitting] = useState(false);

  const [editingRule, setEditingRule] = useState<SecurityFirewallRuleItem | null>(null);
  const [editMode, setEditMode] = useState<'block' | 'managed_challenge' | 'js_challenge' | 'challenge' | 'whitelist'>('block');
  const [editNotes, setEditNotes] = useState('');

  const [confirmDelete, setConfirmDelete] = useState<SecurityFirewallRuleItem | null>(null);

  const handleAddRule = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!accountId || !zoneId || !value.trim()) return;
    setSubmitting(true);
    try {
      await apiFetch(`/api/security/${accountId}/firewall/zones/${zoneId}/rules`, {
        method: 'POST',
        body: JSON.stringify({
          mode,
          target,
          value: value.trim(),
          notes: notes.trim() || undefined,
        }),
      });
      setValue('');
      setNotes('');
      toast.success('Added IP / Country firewall access rule.');
      await onRefresh();
    } catch (err) {
      toast.error(err instanceof Error ? err.message : 'Failed to create firewall rule');
    } finally {
      setSubmitting(false);
    }
  };

  const handleUpdateRule = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!accountId || !zoneId || !editingRule) return;
    setSubmitting(true);
    try {
      await apiFetch(`/api/security/${accountId}/firewall/zones/${zoneId}/rules/${editingRule.id}`, {
        method: 'PATCH',
        body: JSON.stringify({
          mode: editMode,
          notes: editNotes.trim(),
        }),
      });
      toast.success('Updated firewall access rule.');
      setEditingRule(null);
      await onRefresh();
    } catch (err) {
      toast.error(err instanceof Error ? err.message : 'Failed to update firewall rule');
    } finally {
      setSubmitting(false);
    }
  };

  const handleDeleteRule = async () => {
    if (!accountId || !zoneId || !confirmDelete) return;
    setSubmitting(true);
    try {
      await apiFetch(`/api/security/${accountId}/firewall/zones/${zoneId}/rules/${confirmDelete.id}`, {
        method: 'DELETE',
        body: JSON.stringify({ confirm: true }),
      });
      toast.success('Deleted firewall rule.');
      setConfirmDelete(null);
      await onRefresh();
    } catch (err) {
      toast.error(err instanceof Error ? err.message : 'Failed to delete firewall rule');
      setConfirmDelete(null);
    } finally {
      setSubmitting(false);
    }
  };

  if (!zoneId) {
    return (
      <Card padding="none">
        <EmptyState
          icon={GlobeLock}
          title="Select a domain zone"
          description="Choose a Cloudflare zone above to manage IP address, CIDR range, Country code, and ASN access rules."
        />
      </Card>
    );
  }

  const targetPlaceholder =
    target === 'ip'
      ? '203.0.113.10 or 2001:db8::1'
      : target === 'ip_range'
        ? '203.0.113.0/24 or 2001:db8::/32'
        : target === 'country'
          ? 'US, GB, DE'
          : 'AS13335';

  return (
    <div className="space-y-4 text-xs">
      <Card padding="md" className="space-y-4">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div>
            <h2 className="text-sm font-semibold text-zinc-950 dark:text-zinc-50">
              IP, Country & Network Access Controls — {zoneName || zoneId}
            </h2>
            <p className="text-zinc-500 dark:text-zinc-400">
              Allowlist trusted office IPs or block and challenge traffic from specific IP ranges, countries, or ASNs.
            </p>
          </div>
          {!available && <StatusIndicator status="unavailable" />}
        </div>

        {!available ? (
          <FeedbackBanner
            variant="warning"
            message={
              unavailableReason ||
              'IP & Country access rules are unavailable with the current Cloudflare credential or plan.'
            }
          />
        ) : (
          <>
            {canManage && (
              <form
                onSubmit={handleAddRule}
                className="grid grid-cols-1 md:grid-cols-12 gap-2 items-end rounded-xl border border-zinc-200 dark:border-zinc-800 bg-zinc-50/60 dark:bg-zinc-950/50 p-3"
              >
                <div className="md:col-span-2">
                  <FormField label="Action">
                    <Select
                      compact
                      aria-label="Firewall action mode"
                      value={mode}
                      onChange={(e) => setMode(e.target.value as typeof mode)}
                    >
                      <option value="block">Block</option>
                      <option value="managed_challenge">Managed Challenge</option>
                      <option value="js_challenge">JS Challenge</option>
                      <option value="challenge">Interactive Challenge</option>
                      <option value="whitelist">Allowlist</option>
                    </Select>
                  </FormField>
                </div>
                <div className="md:col-span-2">
                  <FormField label="Target Type">
                    <Select
                      compact
                      aria-label="Firewall target type"
                      value={target}
                      onChange={(e) => setTarget(e.target.value as typeof target)}
                    >
                      <option value="ip">IP Address</option>
                      <option value="ip_range">CIDR Range</option>
                      <option value="country">Country Code</option>
                      <option value="asn">ASN</option>
                    </Select>
                  </FormField>
                </div>
                <div className="md:col-span-3">
                  <FormField label="Value" required>
                    <Input
                      type="text"
                      compact
                      mono
                      required
                      aria-label="Firewall target value"
                      value={value}
                      onChange={(e) => setValue(e.target.value)}
                      placeholder={targetPlaceholder}
                    />
                  </FormField>
                </div>
                <div className="md:col-span-3">
                  <FormField label="Reason / Notes">
                    <Input
                      type="text"
                      compact
                      aria-label="Firewall rule notes"
                      value={notes}
                      onChange={(e) => setNotes(e.target.value)}
                      placeholder="Optional note for audit trail"
                    />
                  </FormField>
                </div>
                <div className="md:col-span-2">
                  <Button type="submit" variant="primary" size="sm" loading={submitting || loading} className="w-full">
                    <Plus className="w-3.5 h-3.5" aria-hidden="true" />
                    <span>Add Rule</span>
                  </Button>
                </div>
              </form>
            )}

            <div className="overflow-x-auto border border-zinc-200 dark:border-zinc-800 rounded-xl">
              <table className="w-full text-left border-collapse">
                <thead>
                  <tr className="border-b border-zinc-200 dark:border-zinc-800 bg-zinc-50/80 dark:bg-zinc-950/60 text-zinc-500 dark:text-zinc-400">
                    <th className="py-2 px-3 font-medium">Action</th>
                    <th className="py-2 px-3 font-medium">Target</th>
                    <th className="py-2 px-3 font-medium">Notes</th>
                    <th className="py-2 px-3 font-medium text-right">Actions</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-zinc-100 dark:divide-zinc-800/80">
                  {rules.length === 0 ? (
                    <tr>
                      <td colSpan={4} className="py-6 text-center text-zinc-500 dark:text-zinc-400">
                        No IP, CIDR, Country, or ASN firewall rules configured on this zone.
                      </td>
                    </tr>
                  ) : (
                    rules.map((r) => (
                      <tr key={r.id} className="hover:bg-zinc-50/90 dark:hover:bg-zinc-800/40 transition-colors">
                        <td className="py-2 px-3">
                          <StatusIndicator status={r.mode} compact />
                        </td>
                        <td className="py-2 px-3 font-mono text-zinc-800 dark:text-zinc-200">
                          <span className="text-zinc-500 mr-1">{r.configuration?.target}:</span>
                          {r.configuration?.value}
                        </td>
                        <td className="py-2 px-3 text-zinc-500 dark:text-zinc-400">{r.notes || '—'}</td>
                        <td className="py-2 px-3 text-right whitespace-nowrap">
                          {canManage && (
                            <div className="inline-flex items-center gap-1">
                              <Button
                                variant="ghost"
                                size="xs"
                                title="Edit rule"
                                onClick={() => {
                                  setEditingRule(r);
                                  setEditMode(r.mode as typeof editMode);
                                  setEditNotes(r.notes || '');
                                }}
                              >
                                <Edit3 className="w-3.5 h-3.5" />
                              </Button>
                              <Button
                                variant="ghost"
                                size="xs"
                                title="Delete rule"
                                onClick={() => setConfirmDelete(r)}
                                className="text-red-600 dark:text-red-400"
                              >
                                <Trash2 className="w-3.5 h-3.5" />
                              </Button>
                            </div>
                          )}
                        </td>
                      </tr>
                    ))
                  )}
                </tbody>
              </table>
            </div>
          </>
        )}
      </Card>

      <ModalDialog
        open={editingRule !== null}
        onClose={() => !submitting && setEditingRule(null)}
        title="Edit IP / Country Access Rule"
        subtitle={editingRule ? `${editingRule.configuration?.target}: ${editingRule.configuration?.value}` : undefined}
        maxWidthClass="max-w-md"
      >
        <form onSubmit={handleUpdateRule} className="space-y-3 text-xs">
          <FormField label="Action">
            <Select compact value={editMode} onChange={(e) => setEditMode(e.target.value as typeof editMode)}>
              <option value="block">Block</option>
              <option value="managed_challenge">Managed Challenge</option>
              <option value="js_challenge">JS Challenge</option>
              <option value="challenge">Interactive Challenge</option>
              <option value="whitelist">Allowlist</option>
            </Select>
          </FormField>
          <FormField label="Notes">
            <Input
              compact
              type="text"
              value={editNotes}
              onChange={(e) => setEditNotes(e.target.value)}
              placeholder="Rule justification"
            />
          </FormField>
          <div className="flex justify-end gap-2 pt-2">
            <Button type="button" variant="outline" size="sm" onClick={() => setEditingRule(null)}>
              Cancel
            </Button>
            <Button type="submit" variant="primary" size="sm" loading={submitting}>
              Save Changes
            </Button>
          </div>
        </form>
      </ModalDialog>

      <ConfirmDialog
        open={confirmDelete !== null}
        onClose={() => !submitting && setConfirmDelete(null)}
        onConfirm={handleDeleteRule}
        busy={submitting}
        variant="danger"
        title="Delete Firewall Access Rule"
        message="This removes the IP, CIDR, country, or ASN rule from the selected Cloudflare zone."
        detail={confirmDelete ? `${confirmDelete.mode}: ${confirmDelete.configuration?.target} ${confirmDelete.configuration?.value}` : undefined}
        confirmLabel="Delete Rule"
      />
    </div>
  );
}

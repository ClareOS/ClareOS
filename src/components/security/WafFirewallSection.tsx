import { useEffect, useState } from 'react';
import { CheckCircle2, Code2, Edit3, Plus, Shield, ToggleLeft, ToggleRight, Trash2 } from 'lucide-react';
import { apiFetch } from '../../lib/api';
import type { WafCustomRuleItem, WafExpressionValidationResult, WafRulesetsResponse } from '../../types/api';
import { StatusIndicator } from '../StatusIndicator';
import { Button } from '../ui/Button';
import { Card } from '../ui/Card';
import { ConfirmDialog } from '../ui/ConfirmDialog';
import { EmptyState } from '../ui/EmptyState';
import { FeedbackBanner } from '../ui/FeedbackBanner';
import { FormField, Input, Select, Textarea } from '../ui/FormControls';
import { useToast } from '../ui/ToastProvider';

interface WafFirewallSectionProps {
  accountId: string;
  zoneId: string;
  zoneName: string;
  wafData: WafRulesetsResponse | null;
  canManage: boolean;
  loading: boolean;
  onRefresh: () => Promise<void>;
}

const STARTER_FIELDS = [
  { value: 'http.request.uri.path', label: 'Request Path (http.request.uri.path)' },
  { value: 'ip.src', label: 'Visitor IP (ip.src)' },
  { value: 'ip.geoip.country', label: 'Country Code (ip.geoip.country)' },
  { value: 'http.user_agent', label: 'User Agent (http.user_agent)' },
  { value: 'http.host', label: 'Hostname (http.host)' },
  { value: 'http.request.method', label: 'HTTP Method (http.request.method)' },
];

export function WafFirewallSection({
  accountId,
  zoneId,
  zoneName,
  wafData,
  canManage,
  loading,
  onRefresh,
}: WafFirewallSectionProps) {
  const toast = useToast();
  const customRules: WafCustomRuleItem[] = wafData?.customRuleset?.rules || [];

  // Add / Edit single rule modal/form state
  const [editingRule, setEditingRule] = useState<WafCustomRuleItem | null>(null);
  const [ruleDescription, setRuleDescription] = useState('');
  const [ruleAction, setRuleAction] = useState<WafCustomRuleItem['action']>('managed_challenge');
  const [ruleExpression, setRuleExpression] = useState('');
  const [ruleEnabled, setRuleEnabled] = useState(true);
  const [builderField, setBuilderField] = useState('http.request.uri.path');
  const [builderOp, setBuilderOp] = useState<'eq' | 'contains' | 'ne'>('contains');
  const [builderVal, setBuilderVal] = useState('');
  const [validation, setValidation] = useState<WafExpressionValidationResult | null>(null);
  const [validating, setValidating] = useState(false);
  const [savingRule, setSavingRule] = useState(false);

  // Advanced raw JSON ruleset overwrite
  const [rawJson, setRawJson] = useState('[]');
  const [confirmRawSave, setConfirmRawSave] = useState(false);
  const [rawSaving, setRawSaving] = useState(false);

  // Delete confirm
  const [confirmDeleteRule, setConfirmDeleteRule] = useState<WafCustomRuleItem | null>(null);
  const [deleting, setDeleting] = useState(false);

  useEffect(() => {
    setRawJson(JSON.stringify(customRules, null, 2));
  }, [wafData]);

  const resetForm = () => {
    setEditingRule(null);
    setRuleDescription('');
    setRuleAction('managed_challenge');
    setRuleExpression('');
    setRuleEnabled(true);
    setBuilderVal('');
    setValidation(null);
  };

  const applyBuilderToExpression = () => {
    const val = builderVal.trim();
    if (!val) {
      toast.info('Enter a value to insert into the rule expression.');
      return;
    }
    const formattedVal = builderField === 'ip.src' ? val : `"${val.replace(/"/g, '\\"')}"`;
    const expr = `(${builderField} ${builderOp} ${formattedVal})`;
    setRuleExpression((prev) => (prev.trim() ? `${prev.trim()} and ${expr}` : expr));
    setValidation(null);
  };

  const handleValidateExpression = async (exprToCheck?: string) => {
    const targetExpr = (exprToCheck ?? ruleExpression).trim();
    if (!accountId || !targetExpr) {
      setValidation({
        valid: false,
        errors: ['Enter an expression before validating.'],
        warnings: [],
        fieldsUsed: [],
        complexity: 'simple',
      });
      return null;
    }
    setValidating(true);
    try {
      const res = await apiFetch<{ validation: WafExpressionValidationResult }>(
        `/api/security/${accountId}/waf/validate-expression`,
        {
          method: 'POST',
          body: JSON.stringify({ expression: targetExpr }),
        }
      );
      setValidation(res.validation);
      return res.validation;
    } catch (err) {
      toast.error(err instanceof Error ? err.message : 'Expression validation failed');
      return null;
    } finally {
      setValidating(false);
    }
  };

  const handleSaveRule = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!accountId || !zoneId) return;
    const check = await handleValidateExpression(ruleExpression);
    if (!check?.valid) return;

    setSavingRule(true);
    try {
      if (editingRule?.id) {
        await apiFetch(
          `/api/security/${accountId}/waf/zones/${zoneId}/custom-rules/rules/${editingRule.id}`,
          {
            method: 'PATCH',
            body: JSON.stringify({
              id: editingRule.id,
              description: ruleDescription.trim() || undefined,
              action: ruleAction,
              expression: ruleExpression.trim(),
              enabled: ruleEnabled,
            }),
          }
        );
        toast.success('Updated WAF custom rule.');
      } else {
        await apiFetch(`/api/security/${accountId}/waf/zones/${zoneId}/custom-rules/rules`, {
          method: 'POST',
          body: JSON.stringify({
            description: ruleDescription.trim() || undefined,
            action: ruleAction,
            expression: ruleExpression.trim(),
            enabled: ruleEnabled,
          }),
        });
        toast.success('Added WAF custom rule without overwriting existing rules.');
      }
      resetForm();
      await onRefresh();
    } catch (err) {
      toast.error(err instanceof Error ? err.message : 'Failed to save WAF custom rule');
    } finally {
      setSavingRule(false);
    }
  };

  const handleToggleRule = async (rule: WafCustomRuleItem) => {
    if (!accountId || !zoneId || !rule.id) return;
    setSavingRule(true);
    try {
      await apiFetch(`/api/security/${accountId}/waf/zones/${zoneId}/custom-rules/rules/${rule.id}`, {
        method: 'PATCH',
        body: JSON.stringify({
          id: rule.id,
          expression: rule.expression,
          action: rule.action,
          description: rule.description,
          enabled: rule.enabled === false,
        }),
      });
      toast.success(rule.enabled === false ? 'Enabled WAF rule.' : 'Disabled WAF rule.');
      await onRefresh();
    } catch (err) {
      toast.error(err instanceof Error ? err.message : 'Failed to toggle WAF rule');
    } finally {
      setSavingRule(false);
    }
  };

  const handleDeleteRule = async () => {
    if (!accountId || !zoneId || !confirmDeleteRule?.id) return;
    setDeleting(true);
    try {
      await apiFetch(
        `/api/security/${accountId}/waf/zones/${zoneId}/custom-rules/rules/${confirmDeleteRule.id}`,
        { method: 'DELETE', body: JSON.stringify({ confirm: true }) }
      );
      toast.success('Deleted WAF custom rule.');
      setConfirmDeleteRule(null);
      await onRefresh();
    } catch (err) {
      toast.error(err instanceof Error ? err.message : 'Failed to delete WAF custom rule');
      setConfirmDeleteRule(null);
    } finally {
      setDeleting(false);
    }
  };

  const handleConfirmRawSave = async () => {
    if (!accountId || !zoneId) return;
    setRawSaving(true);
    try {
      const parsed = JSON.parse(rawJson) as WafCustomRuleItem[];
      if (!Array.isArray(parsed)) throw new Error('WAF custom rules must be a JSON array.');
      await apiFetch(`/api/security/${accountId}/waf/zones/${zoneId}/custom-rules`, {
        method: 'PUT',
        body: JSON.stringify({ confirm: true, rules: parsed }),
      });
      toast.success('Updated WAF custom ruleset.');
      setConfirmRawSave(false);
      await onRefresh();
    } catch (err) {
      toast.error(err instanceof Error ? err.message : 'Failed to apply WAF ruleset');
      setConfirmRawSave(false);
    } finally {
      setRawSaving(false);
    }
  };

  if (!zoneId) {
    return (
      <Card padding="none">
        <EmptyState
          icon={Shield}
          title="Select a domain zone"
          description="Choose a Cloudflare zone above to inspect managed WAF rulesets and manage custom firewall rules."
        />
      </Card>
    );
  }

  const managedEntrypointRules = wafData?.managedRulesets?.entrypoint?.rules || [];
  const managedZoneRulesets = wafData?.managedRulesets?.zoneRulesets || [];

  return (
    <div className="space-y-6 text-xs">
      {/* Managed WAF Rulesets */}
      <Card padding="md" className="space-y-3">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div>
            <h2 className="text-sm font-semibold text-zinc-950 dark:text-zinc-50">
              Managed WAF Rulesets — {zoneName || zoneId}
            </h2>
            <p className="text-zinc-500 dark:text-zinc-400">
              Inspect Cloudflare-maintained protection rulesets deployed on your domain.
            </p>
          </div>
          <StatusIndicator
            status={
              !wafData?.availability.managedRulesetsAvailable
                ? 'unavailable'
                : managedEntrypointRules.length > 0 || managedZoneRulesets.length > 0
                  ? 'active'
                  : 'not_configured'
            }
          />
        </div>

        {!wafData?.availability.managedRulesetsAvailable ? (
          <FeedbackBanner
            variant="warning"
            message={
              wafData?.availability.managedRulesetsReason ||
              'Managed WAF rulesets are unavailable with current Cloudflare API token permissions or zone plan.'
            }
          />
        ) : managedEntrypointRules.length === 0 && managedZoneRulesets.length === 0 ? (
          <div className="rounded-xl border border-zinc-200 dark:border-zinc-800 p-3 text-zinc-500 dark:text-zinc-400">
            No managed WAF ruleset overrides are active on this zone entrypoint. Standard Cloudflare Free plan zones may only expose custom rules unless upgraded.
          </div>
        ) : (
          <div className="divide-y divide-zinc-100 dark:divide-zinc-800/80 border border-zinc-200 dark:border-zinc-800 rounded-xl">
            {managedEntrypointRules.map((r, idx) => (
              <div key={r.id || idx} className="px-3 py-2 flex items-center justify-between gap-2">
                <div>
                  <div className="font-medium text-zinc-950 dark:text-zinc-50">
                    {r.description || `Managed Rule #${idx + 1}`}
                  </div>
                  <div className="font-mono text-[11px] text-zinc-500">ID: {r.id || '—'}</div>
                </div>
                <div className="flex items-center gap-2">
                  {r.action && <StatusIndicator status={r.action} compact />}
                  <StatusIndicator status={r.enabled === false ? 'disabled' : 'enabled'} compact />
                </div>
              </div>
            ))}
            {managedZoneRulesets.map((rs, idx) => (
              <div key={rs.id || idx} className="px-3 py-2 flex items-center justify-between gap-2">
                <div>
                  <div className="font-medium text-zinc-950 dark:text-zinc-50">{rs.name || rs.id}</div>
                  {rs.description && <div className="text-zinc-500 dark:text-zinc-400">{rs.description}</div>}
                </div>
                <span className="font-mono text-[11px] text-zinc-500">{rs.phase || rs.kind || 'managed'}</span>
              </div>
            ))}
          </div>
        )}
      </Card>

      {/* Custom WAF Rules Manager */}
      <Card padding="md" className="space-y-4">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div>
            <h2 className="text-sm font-semibold text-zinc-950 dark:text-zinc-50">
              Custom Firewall Rules ({customRules.length})
            </h2>
            <p className="text-zinc-500 dark:text-zinc-400">
              Block, challenge, or log matching HTTP requests before they reach your applications. Adding or editing rules preserves existing rules.
            </p>
          </div>
          {wafData?.availability.customRulesetAvailable === false && (
            <StatusIndicator status="unavailable" />
          )}
        </div>

        {wafData?.availability.customRulesetAvailable === false ? (
          <FeedbackBanner
            variant="warning"
            message={
              wafData.availability.customRulesetReason ||
              'Custom WAF ruleset could not be loaded. Check Zone WAF Read/Write permissions on your Cloudflare credential.'
            }
          />
        ) : (
          <>
            {canManage && (
              <form
                onSubmit={handleSaveRule}
                className="rounded-xl border border-zinc-200 dark:border-zinc-800 bg-zinc-50/60 dark:bg-zinc-950/50 p-3.5 space-y-3"
              >
                <div className="flex items-center justify-between gap-2">
                  <div className="font-semibold text-zinc-950 dark:text-zinc-50">
                    {editingRule ? `Edit Rule: ${editingRule.description || editingRule.id}` : 'Add Custom Firewall Rule'}
                  </div>
                  {editingRule && (
                    <Button type="button" variant="ghost" size="xs" onClick={resetForm}>
                      Cancel Edit
                    </Button>
                  )}
                </div>

                {/* Plain-English Builder Helper */}
                <div className="grid grid-cols-1 md:grid-cols-12 gap-2 items-end">
                  <div className="md:col-span-4">
                    <FormField label="Condition Builder — Match Field">
                      <Select
                        compact
                        value={builderField}
                        onChange={(e) => setBuilderField(e.target.value)}
                      >
                        {STARTER_FIELDS.map((f) => (
                          <option key={f.value} value={f.value}>
                            {f.label}
                          </option>
                        ))}
                      </Select>
                    </FormField>
                  </div>
                  <div className="md:col-span-2">
                    <FormField label="Operator">
                      <Select compact value={builderOp} onChange={(e) => setBuilderOp(e.target.value as typeof builderOp)}>
                        <option value="contains">contains</option>
                        <option value="eq">equals (eq)</option>
                        <option value="ne">not equals (ne)</option>
                      </Select>
                    </FormField>
                  </div>
                  <div className="md:col-span-4">
                    <FormField label="Value">
                      <Input
                        compact
                        mono
                        type="text"
                        value={builderVal}
                        onChange={(e) => setBuilderVal(e.target.value)}
                        placeholder={builderField === 'ip.src' ? '203.0.113.10' : '/wp-login.php'}
                      />
                    </FormField>
                  </div>
                  <div className="md:col-span-2">
                    <Button type="button" variant="outline" size="sm" onClick={applyBuilderToExpression} className="w-full">
                      Insert
                    </Button>
                  </div>
                </div>

                <div className="grid grid-cols-1 md:grid-cols-12 gap-3">
                  <div className="md:col-span-5">
                    <FormField label="Plain-English Rule Name / Description">
                      <Input
                        compact
                        type="text"
                        value={ruleDescription}
                        onChange={(e) => setRuleDescription(e.target.value)}
                        placeholder="Challenge WordPress admin login attempts"
                      />
                    </FormField>
                  </div>
                  <div className="md:col-span-4">
                    <FormField label="Action When Matched">
                      <Select
                        compact
                        value={ruleAction}
                        onChange={(e) => setRuleAction(e.target.value as WafCustomRuleItem['action'])}
                      >
                        <option value="managed_challenge">Managed Challenge (Recommended)</option>
                        <option value="block">Block Request</option>
                        <option value="js_challenge">JS Challenge</option>
                        <option value="log">Log Only</option>
                        <option value="skip">Skip Remaining Rules</option>
                      </Select>
                    </FormField>
                  </div>
                  <div className="md:col-span-3 flex items-end pb-1">
                    <label className="inline-flex items-center gap-2 cursor-pointer">
                      <input
                        type="checkbox"
                        checked={ruleEnabled}
                        onChange={(e) => setRuleEnabled(e.target.checked)}
                        className="accent-orange-600"
                      />
                      <span>Rule enabled immediately</span>
                    </label>
                  </div>
                </div>

                <FormField label="Cloudflare Filter Expression" required>
                  <Textarea
                    rows={2}
                    mono
                    required
                    value={ruleExpression}
                    onChange={(e) => {
                      setRuleExpression(e.target.value);
                      setValidation(null);
                    }}
                    placeholder='(http.request.uri.path contains "/admin" and ip.geoip.country ne "US")'
                  />
                </FormField>

                {validation && (
                  <FeedbackBanner
                    variant={validation.valid ? (validation.warnings.length > 0 ? 'warning' : 'success') : 'error'}
                    message={
                      validation.valid
                        ? validation.warnings[0] ||
                          `Expression syntax valid (${validation.complexity} rule${validation.fieldsUsed.length ? ` · fields: ${validation.fieldsUsed.join(', ')}` : ''}).`
                        : validation.errors.join(' ')
                    }
                  />
                )}

                <div className="flex flex-wrap items-center justify-end gap-2">
                  <Button
                    type="button"
                    variant="outline"
                    size="sm"
                    loading={validating}
                    onClick={() => void handleValidateExpression()}
                  >
                    <CheckCircle2 className="w-3.5 h-3.5" aria-hidden="true" />
                    <span>Validate Expression</span>
                  </Button>
                  <Button type="submit" variant="primary" size="sm" loading={savingRule || loading}>
                    <Plus className="w-3.5 h-3.5" aria-hidden="true" />
                    <span>{editingRule ? 'Save Rule Changes' : 'Add Custom Rule'}</span>
                  </Button>
                </div>
              </form>
            )}

            <div className="overflow-x-auto border border-zinc-200 dark:border-zinc-800 rounded-xl">
              <table className="w-full text-left border-collapse">
                <thead>
                  <tr className="border-b border-zinc-200 dark:border-zinc-800 bg-zinc-50/80 dark:bg-zinc-950/60 text-zinc-500 dark:text-zinc-400">
                    <th className="py-2 px-3 font-medium">Priority / Rule</th>
                    <th className="py-2 px-3 font-medium">Action</th>
                    <th className="py-2 px-3 font-medium">Status</th>
                    <th className="py-2 px-3 font-medium">Expression</th>
                    <th className="py-2 px-3 font-medium text-right">Actions</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-zinc-100 dark:divide-zinc-800/80">
                  {customRules.length === 0 ? (
                    <tr>
                      <td colSpan={5} className="py-6 text-center text-zinc-500 dark:text-zinc-400">
                        No custom WAF rules configured on this zone yet.
                      </td>
                    </tr>
                  ) : (
                    customRules.map((rule, idx) => (
                      <tr key={rule.id || idx} className="hover:bg-zinc-50/90 dark:hover:bg-zinc-800/40 transition-colors">
                        <td className="py-2 px-3">
                          <div className="font-medium text-zinc-950 dark:text-zinc-50">
                            #{idx + 1} · {rule.description || 'Untitled Rule'}
                          </div>
                        </td>
                        <td className="py-2 px-3">
                          <StatusIndicator status={rule.action} compact />
                        </td>
                        <td className="py-2 px-3">
                          <StatusIndicator status={rule.enabled === false ? 'disabled' : 'enabled'} compact />
                        </td>
                        <td className="py-2 px-3 font-mono text-[11px] text-zinc-600 dark:text-zinc-300 max-w-[300px] truncate" title={rule.expression}>
                          {rule.expression}
                        </td>
                        <td className="py-2 px-3 text-right whitespace-nowrap">
                          {canManage && rule.id && (
                            <div className="inline-flex items-center gap-1">
                              <Button
                                variant="ghost"
                                size="xs"
                                title={rule.enabled === false ? 'Enable rule' : 'Disable rule'}
                                onClick={() => void handleToggleRule(rule)}
                              >
                                {rule.enabled === false ? (
                                  <ToggleLeft className="w-4 h-4 text-zinc-400" />
                                ) : (
                                  <ToggleRight className="w-4 h-4 text-emerald-600 dark:text-emerald-400" />
                                )}
                              </Button>
                              <Button
                                variant="ghost"
                                size="xs"
                                title="Edit rule"
                                onClick={() => {
                                  setEditingRule(rule);
                                  setRuleDescription(rule.description || '');
                                  setRuleAction(rule.action);
                                  setRuleExpression(rule.expression);
                                  setRuleEnabled(rule.enabled !== false);
                                  setValidation(null);
                                }}
                              >
                                <Edit3 className="w-3.5 h-3.5" />
                              </Button>
                              <Button
                                variant="ghost"
                                size="xs"
                                title="Delete rule"
                                onClick={() => setConfirmDeleteRule(rule)}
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

            {/* Progressive Disclosure for Raw Ruleset Replacement */}
            <details className="rounded-xl border border-zinc-200 dark:border-zinc-800 p-3 space-y-3">
              <summary className="cursor-pointer inline-flex items-center gap-1.5 font-medium text-zinc-700 dark:text-zinc-300 select-none">
                <Code2 className="w-3.5 h-3.5 text-zinc-400" aria-hidden="true" />
                <span>Advanced Cloudflare Wirefilter JSON (Phase: http_request_firewall_custom)</span>
              </summary>
              <div className="space-y-2 pt-2">
                <p className="text-zinc-500 dark:text-zinc-400">
                  Bulk-replacing the JSON below overwrites all rules in this custom ruleset phase. Prefer the per-rule controls above for everyday edits.
                </p>
                <Textarea
                  rows={7}
                  mono
                  readOnly={!canManage}
                  aria-label="WAF custom rules JSON"
                  value={rawJson}
                  onChange={(e) => setRawJson(e.target.value)}
                />
                {canManage && (
                  <div className="flex justify-end">
                    <Button variant="outline" size="sm" onClick={() => setConfirmRawSave(true)}>
                      Replace Entire Custom Ruleset
                    </Button>
                  </div>
                )}
              </div>
            </details>
          </>
        )}
      </Card>

      <ConfirmDialog
        open={confirmRawSave}
        onClose={() => !rawSaving && setConfirmRawSave(false)}
        onConfirm={handleConfirmRawSave}
        busy={rawSaving}
        variant="warning"
        title="Replace Entire WAF Custom Ruleset"
        message="This overwrites all rules in the http_request_firewall_custom ruleset on Cloudflare for this zone."
        confirmLabel="Replace Ruleset"
      />

      <ConfirmDialog
        open={confirmDeleteRule !== null}
        onClose={() => !deleting && setConfirmDeleteRule(null)}
        onConfirm={handleDeleteRule}
        busy={deleting}
        variant="danger"
        title="Delete WAF Custom Rule"
        message="This removes only the selected rule while keeping your remaining WAF rules intact."
        detail={confirmDeleteRule?.description || confirmDeleteRule?.expression}
        confirmLabel="Delete Rule"
      />
    </div>
  );
}

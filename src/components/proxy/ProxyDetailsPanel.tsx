import type React from 'react';
import { Activity, ArrowRight, ExternalLink, Eye, EyeOff, Play, RotateCcw, Server, Shield } from 'lucide-react';
import { formatRelativeTime } from '../../lib/api';
import type {
  CloudflareAccount,
  ProxyHeaderPolicy,
  ProxyHealthCheckRecord,
  ProxyMapping,
  ProxyOperationRecord,
  Role,
} from '../../types/api';
import { StatusIndicator } from '../StatusIndicator';
import { Button } from '../ui/Button';
import { Card, SectionCard } from '../ui/Card';
import { EmptyState } from '../ui/EmptyState';
import { FeedbackBanner } from '../ui/FeedbackBanner';
import { FormField, Input, Select, Switch } from '../ui/FormControls';
import type { ProxyTestResult, SecondaryWorkerChoice } from './types';

interface ProxyDetailsPanelProps {
  baseId: string;
  userRole: Role;
  connectedAccounts: CloudflareAccount[];
  selectedMapping: ProxyMapping | null;
  detailOperations: ProxyOperationRecord[];
  detailHealthChecks: ProxyHealthCheckRecord[];
  detailMetrics: {
    totalRequests: number;
    successfulRequests: number;
    failedRequests: number;
    avgLatencyMs: number;
  } | null;
  loadingDetails: boolean;
  retryingId: string | null;
  testingId: string | null;
  testResult: ProxyTestResult | null;
  editHostname: string;
  onEditHostnameChange: (val: string) => void;
  editSecondaryAccountId: string;
  onEditSecondaryAccountIdChange: (val: string) => void;
  editSecondaryWorkers: SecondaryWorkerChoice[];
  editSecondaryScriptName: string;
  onEditSecondaryScriptNameChange: (val: string) => void;
  editUpstream: string;
  onEditUpstreamChange: (val: string) => void;
  editUseCustomOrigin: boolean;
  onEditUseCustomOriginChange: (checked: boolean) => void;
  editHealthPath: string;
  onEditHealthPathChange: (val: string) => void;
  editPolicy: ProxyHeaderPolicy;
  onEditPolicyChange: React.Dispatch<React.SetStateAction<ProxyHeaderPolicy>>;
  editGwRateLimit: string;
  onEditGwRateLimitChange: (val: string) => void;
  editGwIpAllowlist: string;
  onEditGwIpAllowlistChange: (val: string) => void;
  editGwCorsEnabled: boolean;
  onEditGwCorsEnabledChange: (checked: boolean) => void;
  editGwCorsOrigin: string;
  onEditGwCorsOriginChange: (val: string) => void;
  editGwRequireApiKey: boolean;
  onEditGwRequireApiKeyChange: (checked: boolean) => void;
  editGwApiKey: string;
  onEditGwApiKeyChange: (val: string) => void;
  showEditGwApiKey: boolean;
  onToggleShowEditGwApiKey: () => void;
  editGwRequireJwt: boolean;
  onEditGwRequireJwtChange: (checked: boolean) => void;
  editGwJwtSecret: string;
  onEditGwJwtSecretChange: (val: string) => void;
  showEditGwJwtSecret: boolean;
  onToggleShowEditGwJwtSecret: () => void;
  savingEdit: boolean;
  onBrowseMappings: () => void;
  onRetryMapping: (m: ProxyMapping) => void;
  onTestMapping: (m: ProxyMapping, e2e?: boolean) => void;
  onSaveEdit: () => void;
}

export function ProxyDetailsPanel({
  baseId,
  userRole,
  connectedAccounts,
  selectedMapping,
  detailOperations,
  detailHealthChecks,
  detailMetrics,
  loadingDetails,
  retryingId,
  testingId,
  testResult,
  editHostname,
  onEditHostnameChange,
  editSecondaryAccountId,
  onEditSecondaryAccountIdChange,
  editSecondaryWorkers,
  editSecondaryScriptName,
  onEditSecondaryScriptNameChange,
  editUpstream,
  onEditUpstreamChange,
  editUseCustomOrigin,
  onEditUseCustomOriginChange,
  editHealthPath,
  onEditHealthPathChange,
  editPolicy,
  onEditPolicyChange,
  editGwRateLimit,
  onEditGwRateLimitChange,
  editGwIpAllowlist,
  onEditGwIpAllowlistChange,
  editGwCorsEnabled,
  onEditGwCorsEnabledChange,
  editGwCorsOrigin,
  onEditGwCorsOriginChange,
  editGwRequireApiKey,
  onEditGwRequireApiKeyChange,
  editGwApiKey,
  onEditGwApiKeyChange,
  showEditGwApiKey,
  onToggleShowEditGwApiKey,
  editGwRequireJwt,
  onEditGwRequireJwtChange,
  editGwJwtSecret,
  onEditGwJwtSecretChange,
  showEditGwJwtSecret,
  onToggleShowEditGwJwtSecret,
  savingEdit,
  onBrowseMappings,
  onRetryMapping,
  onTestMapping,
  onSaveEdit,
}: ProxyDetailsPanelProps) {
  if (!selectedMapping) {
    return (
      <div className="space-y-6">
        <Card padding="lg">
          <EmptyState
            icon={Shield}
            title="No proxy mapping selected"
            description="Select a mapping from the Proxy Mappings tab to inspect its request flow, health history, and edit settings."
            action={
              <Button variant="outline" size="sm" onClick={onBrowseMappings}>
                Browse Proxy Mappings
              </Button>
            }
          />
        </Card>
      </div>
    );
  }

  return (
    <div className="space-y-6">
      <SectionCard
        title={`https://${selectedMapping.public_hostname}`}
        description={`Route Pattern: ${selectedMapping.route_pattern} · Route ID: ${selectedMapping.route_id || 'Pending'} · Route Status: ${selectedMapping.route_status}`}
        icon={Shield}
        actions={
          <div className="flex flex-wrap items-center gap-3">
            <StatusIndicator status={selectedMapping.status} />
            {selectedMapping.operation_status && <StatusIndicator status={selectedMapping.operation_status} />}
            <StatusIndicator status={selectedMapping.health_status} />
            {selectedMapping.status === 'error' && userRole !== 'viewer' && (
              <Button
                variant="warning"
                size="xs"
                onClick={() => onRetryMapping(selectedMapping)}
                loading={retryingId === selectedMapping.id}
              >
                <RotateCcw className="w-3 h-3" />
                <span>{retryingId === selectedMapping.id ? 'Retrying...' : 'Retry Setup'}</span>
              </Button>
            )}
          </div>
        }
      >
        <div className="space-y-4">
          <div className="grid grid-cols-2 md:grid-cols-4 gap-3 text-xs">
            <Card variant="compact" padding="sm">
              <div className="text-[11px] text-zinc-500 dark:text-zinc-400">Primary Account &amp; Zone</div>
              <div className="font-semibold text-zinc-950 dark:text-zinc-50 mt-1 truncate">
                {selectedMapping.primary_account_name} · {selectedMapping.primary_zone_name}
              </div>
            </Card>
            <Card variant="compact" padding="sm">
              <div className="text-[11px] text-zinc-500 dark:text-zinc-400">Secondary Account &amp; Worker</div>
              <div className="font-semibold text-zinc-950 dark:text-zinc-50 mt-1 truncate">
                {selectedMapping.secondary_account_name} ·{' '}
                <span className="font-mono">{selectedMapping.secondary_worker_script_name}</span>
              </div>
            </Card>
            <Card variant="compact" padding="sm">
              <div className="text-[11px] text-zinc-500 dark:text-zinc-400">Mapping Requests</div>
              <div className="font-mono tabular-nums font-semibold text-zinc-950 dark:text-zinc-50 mt-1">
                {detailMetrics?.totalRequests ?? 0}{' '}
                <span className="text-[11px] font-normal text-zinc-500 dark:text-zinc-400">
                  ({detailMetrics?.successfulRequests ?? 0} ok / {detailMetrics?.failedRequests ?? 0} err)
                </span>
              </div>
            </Card>
            <Card variant="compact" padding="sm">
              <div className="text-[11px] text-zinc-500 dark:text-zinc-400">Avg Latency / Last Check</div>
              <div className="font-mono tabular-nums font-semibold text-zinc-950 dark:text-zinc-50 mt-1">
                {detailMetrics?.avgLatencyMs ?? 0}ms ·{' '}
                {selectedMapping.last_health_check_at
                  ? formatRelativeTime(selectedMapping.last_health_check_at)
                  : 'Never'}
              </div>
            </Card>
          </div>

          <Card variant="compact" padding="sm" className="flex flex-wrap items-center gap-2 text-xs font-mono">
            <span>Client</span>
            <ArrowRight className="w-3.5 h-3.5 text-zinc-400 shrink-0" />
            <span className="text-orange-600 dark:text-orange-400">{selectedMapping.public_hostname}</span>
            <ArrowRight className="w-3.5 h-3.5 text-zinc-400 shrink-0" />
            <span>
              {selectedMapping.proxy_worker_script_name} ({selectedMapping.primary_account_name})
            </span>
            <ArrowRight className="w-3.5 h-3.5 text-zinc-400 shrink-0" />
            <span className="text-emerald-700 dark:text-emerald-400 break-all">
              {selectedMapping.upstream_worker_url}
            </span>
          </Card>

          {selectedMapping.deployment_step_error && (
            <FeedbackBanner variant="error" message={`Setup Error: ${selectedMapping.deployment_step_error}`} />
          )}
        </div>
      </SectionCard>

      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        <SectionCard
          title="Edit Mapping, Target Worker & Header Policy"
          description="Modify upstream target, forwarded headers, or edge policies and re-sync the Primary Proxy Worker."
          icon={Server}
        >
          <div className="space-y-4">
            <FormField
              id={`${baseId}-ed-host`}
              label={`Public Proxy Hostname (within ${selectedMapping.route_pattern})`}
            >
              <Input
                id={`${baseId}-ed-host`}
                type="text"
                mono
                value={editHostname}
                onChange={(e) => onEditHostnameChange(e.target.value)}
              />
            </FormField>

            <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
              <FormField id={`${baseId}-ed-sec`} label="Secondary Account">
                <Select
                  id={`${baseId}-ed-sec`}
                  value={editSecondaryAccountId}
                  onChange={(e) => onEditSecondaryAccountIdChange(e.target.value)}
                >
                  {connectedAccounts.map((a) => (
                    <option key={a.id} value={a.id}>
                      {a.alias || a.accountName}
                    </option>
                  ))}
                </Select>
              </FormField>

              <FormField id={`${baseId}-ed-worker`} label="Target Secondary Worker">
                {editSecondaryWorkers.length > 0 ? (
                  <Select
                    id={`${baseId}-ed-worker`}
                    value={editSecondaryScriptName}
                    onChange={(e) => {
                      const nextName = e.target.value;
                      onEditSecondaryScriptNameChange(nextName);
                      const found = editSecondaryWorkers.find((w) => w.scriptName === nextName);
                      if (found?.workersDevUrl) {
                        onEditUpstreamChange(found.workersDevUrl);
                        onEditUseCustomOriginChange(false);
                      }
                    }}
                    className="font-mono"
                  >
                    {editSecondaryScriptName &&
                      !editSecondaryWorkers.some((w) => w.scriptName === editSecondaryScriptName) && (
                        <option key={editSecondaryScriptName} value={editSecondaryScriptName}>
                          {editSecondaryScriptName}
                        </option>
                      )}
                    {editSecondaryWorkers.map((w) => (
                      <option key={w.scriptName} value={w.scriptName}>
                        {w.scriptName}
                      </option>
                    ))}
                  </Select>
                ) : (
                  <Input
                    id={`${baseId}-ed-worker`}
                    type="text"
                    mono
                    value={editSecondaryScriptName}
                    onChange={(e) => onEditSecondaryScriptNameChange(e.target.value)}
                  />
                )}
              </FormField>
            </div>

            <FormField id={`${baseId}-ed-up`} label="Upstream Worker URL">
              <Input
                id={`${baseId}-ed-up`}
                type="url"
                mono
                value={editUpstream}
                onChange={(e) => onEditUpstreamChange(e.target.value)}
              />
              <div className="pt-1.5">
                <Switch
                  id={`${baseId}-ed-custom-origin`}
                  checked={editUseCustomOrigin}
                  onChange={onEditUseCustomOriginChange}
                  label="Allow custom public HTTPS origin (opt-in when not using *.workers.dev)"
                />
              </div>
            </FormField>

            <FormField id={`${baseId}-ed-hc`} label="Health Check Path">
              <Input
                id={`${baseId}-ed-hc`}
                type="text"
                mono
                value={editHealthPath}
                onChange={(e) => onEditHealthPathChange(e.target.value)}
              />
            </FormField>

            <div className="space-y-2.5 text-xs">
              <Switch
                id={`${baseId}-ed-xfh`}
                checked={editPolicy.addForwardedHost}
                onChange={(checked) => onEditPolicyChange((p) => ({ ...p, addForwardedHost: checked }))}
                label="Set sanitized X-Forwarded-Host & X-Forwarded-Proto"
              />
              <Switch
                id={`${baseId}-ed-auth`}
                checked={editPolicy.forwardAuthorization}
                onChange={(checked) => onEditPolicyChange((p) => ({ ...p, forwardAuthorization: checked }))}
                label="Forward Authorization header upstream"
              />
              <Switch
                id={`${baseId}-ed-cookie`}
                checked={editPolicy.forwardCookies}
                onChange={(checked) => onEditPolicyChange((p) => ({ ...p, forwardCookies: checked }))}
                label="Forward Cookies upstream & Set-Cookie downstream"
              />
            </div>

            <div className="pt-3 border-t border-zinc-200 dark:border-zinc-800 space-y-3 text-xs">
              <div className="font-semibold text-zinc-800 dark:text-zinc-200">Edge Gateway Policy</div>
              <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                <FormField id={`${baseId}-ed-rl`} label="Rate Limit (req/min)">
                  <Input
                    id={`${baseId}-ed-rl`}
                    compact
                    mono
                    type="number"
                    min={1}
                    value={editGwRateLimit}
                    onChange={(e) => onEditGwRateLimitChange(e.target.value)}
                    placeholder="Unlimited"
                  />
                </FormField>
                <FormField id={`${baseId}-ed-ip`} label="IP Allowlist (CIDR/IP)">
                  <Input
                    id={`${baseId}-ed-ip`}
                    compact
                    mono
                    type="text"
                    value={editGwIpAllowlist}
                    onChange={(e) => onEditGwIpAllowlistChange(e.target.value)}
                    placeholder="Any IP"
                  />
                </FormField>
              </div>
              <div className="flex flex-wrap items-center gap-3">
                <label className="inline-flex items-center gap-1.5 cursor-pointer">
                  <input
                    type="checkbox"
                    checked={editGwCorsEnabled}
                    onChange={(e) => onEditGwCorsEnabledChange(e.target.checked)}
                    className="accent-orange-600"
                  />
                  <span>CORS Origin</span>
                </label>
                {editGwCorsEnabled && (
                  <Input
                    compact
                    mono
                    type="text"
                    aria-label="CORS origin value"
                    value={editGwCorsOrigin}
                    onChange={(e) => onEditGwCorsOriginChange(e.target.value)}
                    className="max-w-xs"
                  />
                )}
              </div>
              <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                <div className="space-y-1.5">
                  <label className="inline-flex items-center gap-1.5 cursor-pointer">
                    <input
                      type="checkbox"
                      checked={editGwRequireApiKey}
                      onChange={(e) => onEditGwRequireApiKeyChange(e.target.checked)}
                      className="accent-orange-600"
                    />
                    <span>
                      Require API Key{' '}
                      {selectedMapping.gatewayPolicy?.apiKeyConfigured
                        ? `(set ${selectedMapping.gatewayPolicy.apiKeyHint || ''})`
                        : ''}
                    </span>
                  </label>
                  {editGwRequireApiKey && (
                    <div className="relative">
                      <Input
                        compact
                        mono
                        type={showEditGwApiKey ? 'text' : 'password'}
                        aria-label="Edit gateway API key"
                        value={editGwApiKey}
                        onChange={(e) => onEditGwApiKeyChange(e.target.value)}
                        placeholder={
                          selectedMapping.gatewayPolicy?.apiKeyConfigured
                            ? 'Leave blank to keep existing key'
                            : 'Enter new API key'
                        }
                        className="pr-9"
                      />
                      <button
                        type="button"
                        onClick={onToggleShowEditGwApiKey}
                        aria-label={showEditGwApiKey ? 'Hide API key' : 'Show API key'}
                        className="absolute right-2 top-1/2 -translate-y-1/2 p-1 text-zinc-400 hover:text-zinc-600 dark:hover:text-zinc-300"
                      >
                        {showEditGwApiKey ? <EyeOff className="w-3.5 h-3.5" /> : <Eye className="w-3.5 h-3.5" />}
                      </button>
                    </div>
                  )}
                </div>
                <div className="space-y-1.5">
                  <label className="inline-flex items-center gap-1.5 cursor-pointer">
                    <input
                      type="checkbox"
                      checked={editGwRequireJwt}
                      onChange={(e) => onEditGwRequireJwtChange(e.target.checked)}
                      className="accent-orange-600"
                    />
                    <span>Verify HS256 JWT {selectedMapping.gatewayPolicy?.jwtConfigured ? '(configured)' : ''}</span>
                  </label>
                  {editGwRequireJwt && (
                    <div className="relative">
                      <Input
                        compact
                        mono
                        type={showEditGwJwtSecret ? 'text' : 'password'}
                        aria-label="Edit JWT secret"
                        value={editGwJwtSecret}
                        onChange={(e) => onEditGwJwtSecretChange(e.target.value)}
                        placeholder={
                          selectedMapping.gatewayPolicy?.jwtConfigured
                            ? 'Leave blank to keep existing secret'
                            : 'Enter HS256 secret'
                        }
                        className="pr-9"
                      />
                      <button
                        type="button"
                        onClick={onToggleShowEditGwJwtSecret}
                        aria-label={showEditGwJwtSecret ? 'Hide JWT secret' : 'Show JWT secret'}
                        className="absolute right-2 top-1/2 -translate-y-1/2 p-1 text-zinc-400 hover:text-zinc-600 dark:hover:text-zinc-300"
                      >
                        {showEditGwJwtSecret ? <EyeOff className="w-3.5 h-3.5" /> : <Eye className="w-3.5 h-3.5" />}
                      </button>
                    </div>
                  )}
                </div>
              </div>
            </div>

            {userRole !== 'viewer' && (
              <Button variant="primary" size="md" onClick={onSaveEdit} loading={savingEdit}>
                {savingEdit ? 'Saving & Re-syncing Proxy Worker...' : 'Save & Sync Proxy Worker'}
              </Button>
            )}
          </div>
        </SectionCard>

        <SectionCard
          title="End-to-End Proxy Verification"
          description="Test edge forwarding and inspect DNS requirements in Account A."
          icon={Play}
          actions={
            <Button
              variant="outline"
              size="sm"
              onClick={() => onTestMapping(selectedMapping, true)}
              loading={testingId === selectedMapping.id}
            >
              {testingId !== selectedMapping.id && <Play className="w-3.5 h-3.5" />}
              <span>{testingId === selectedMapping.id ? 'Testing...' : 'Run Proxy Test'}</span>
            </Button>
          }
        >
          <div className="space-y-4">
            <p className="text-xs text-zinc-500 dark:text-zinc-400 leading-relaxed">
              Executes a simulated request through the Primary Proxy Router to{' '}
              <code className="font-mono break-all text-zinc-700 dark:text-zinc-300">
                {selectedMapping.upstream_worker_url}
                {selectedMapping.health_check_path}
              </code>{' '}
              and records status, latency, and correlation ID.
            </p>

            {testResult && (
              <Card
                variant={testResult.healthy ? 'emerald' : 'rose'}
                padding="sm"
                className="space-y-2 text-xs font-mono"
              >
                <div className="flex items-center justify-between font-semibold">
                  <span>HTTP Status: {testResult.status ?? 'N/A'}</span>
                  <span>Latency: {testResult.latencyMs}ms</span>
                </div>
                {testResult.correlationId && (
                  <div className="text-[11px] text-zinc-600 dark:text-zinc-400">
                    Correlation ID: {testResult.correlationId}
                  </div>
                )}
                {testResult.error && <div className="text-red-700 dark:text-red-300">{testResult.error}</div>}
                {testResult.bodyPreview && (
                  <pre className="p-2.5 rounded-lg bg-white dark:bg-zinc-950 border border-zinc-200 dark:border-zinc-800 overflow-x-auto text-[11px] max-h-40">
                    {testResult.bodyPreview}
                  </pre>
                )}
              </Card>
            )}

            <div className="pt-3 border-t border-zinc-200 dark:border-zinc-800 text-xs text-zinc-500 dark:text-zinc-400 space-y-1.5 leading-relaxed">
              <div className="font-medium text-zinc-700 dark:text-zinc-300">DNS Checklist (Account A)</div>
              <div>
                Ensure a proxied DNS record (CNAME or A/AAAA placeholder like{' '}
                <code className="font-mono">192.0.2.1</code>) exists for{' '}
                <code className="font-mono">{selectedMapping.public_hostname}</code> in zone{' '}
                <code className="font-mono">{selectedMapping.primary_zone_name}</code> so Cloudflare routes edge
                traffic to the wildcard Worker Route.
              </div>
              <a
                href={`https://${selectedMapping.public_hostname}`}
                target="_blank"
                rel="noreferrer"
                className="inline-flex items-center gap-1 text-orange-600 dark:text-orange-400 hover:underline pt-1"
              >
                <span>Open https://{selectedMapping.public_hostname}</span>
                <ExternalLink className="w-3 h-3" />
              </a>
            </div>
          </div>
        </SectionCard>
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        <SectionCard
          title={`Operation History (${detailOperations.length})`}
          icon={Activity}
          noPadding
          actions={loadingDetails ? <span className="text-[11px] text-zinc-400">Refreshing...</span> : undefined}
        >
          {detailOperations.length === 0 ? (
            <EmptyState
              icon={Activity}
              title="No operations recorded yet"
              description="Provisioning and sync actions for this mapping appear here."
            />
          ) : (
            <div className="divide-y divide-zinc-100 dark:divide-zinc-800/80">
              {detailOperations.map((op) => (
                <div key={op.id} className="p-4 space-y-2 text-xs">
                  <div className="flex items-center justify-between">
                    <span className="font-medium capitalize text-zinc-950 dark:text-zinc-50">
                      {op.action} operation
                    </span>
                    <div className="flex items-center gap-2">
                      <StatusIndicator status={op.operation_status} />
                      <span className="font-mono tabular-nums text-zinc-400">
                        {formatRelativeTime(op.started_at)}
                      </span>
                    </div>
                  </div>
                  {op.error_message && <div className="text-red-600 dark:text-red-400">{op.error_message}</div>}
                  {op.steps.length > 0 && (
                    <div className="space-y-1 pl-3 border-l border-zinc-200 dark:border-zinc-800">
                      {op.steps.map((st, idx) => (
                        <div key={idx} className="text-[11px] text-zinc-600 dark:text-zinc-300">
                          <span className="font-mono font-medium mr-1.5">{st.step}:</span>
                          <span>{st.message}</span>
                        </div>
                      ))}
                    </div>
                  )}
                </div>
              ))}
            </div>
          )}
        </SectionCard>

        <SectionCard title={`Health Check History (${detailHealthChecks.length})`} icon={Shield} noPadding>
          {detailHealthChecks.length === 0 ? (
            <EmptyState
              icon={Shield}
              title="No health checks recorded"
              description="Run a proxy test above to record baseline latency and status codes."
            />
          ) : (
            <div className="overflow-x-auto">
              <table className="w-full text-left border-collapse text-xs">
                <thead>
                  <tr className="border-b border-zinc-200 dark:border-zinc-800 text-zinc-500 dark:text-zinc-400 bg-zinc-50/80 dark:bg-zinc-950/60">
                    <th className="py-2.5 px-4 font-medium">Checked</th>
                    <th className="py-2.5 px-4 font-medium">Status</th>
                    <th className="py-2.5 px-4 font-medium">HTTP</th>
                    <th className="py-2.5 px-4 font-medium text-right">Latency</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-zinc-100 dark:divide-zinc-800/80">
                  {detailHealthChecks.map((hc) => (
                    <tr key={hc.id} className="hover:bg-zinc-50/90 dark:hover:bg-zinc-800/40 transition-colors">
                      <td className="py-2.5 px-4 font-mono tabular-nums text-zinc-500 dark:text-zinc-400 whitespace-nowrap">
                        {formatRelativeTime(hc.checked_at)}
                      </td>
                      <td className="py-2.5 px-4">
                        <StatusIndicator status={hc.health_status} />
                      </td>
                      <td className="py-2.5 px-4 font-mono tabular-nums">{hc.http_status ?? '—'}</td>
                      <td className="py-2.5 px-4 text-right font-mono tabular-nums text-zinc-500 dark:text-zinc-400">
                        {hc.latency_ms}ms
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </SectionCard>
      </div>
    </div>
  );
}

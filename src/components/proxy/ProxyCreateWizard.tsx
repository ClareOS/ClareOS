import type React from 'react';
import { ChevronDown, Eye, EyeOff, Globe, Layers, Server, Shield } from 'lucide-react';
import type {
  CloudflareAccount,
  DnsCheckResult,
  ProxyHeaderPolicy,
  ProxyOperationRecord,
  ProxyZone,
  ProxyZoneRoute,
  Role,
} from '../../types/api';
import { StatusIndicator } from '../StatusIndicator';
import { Button } from '../ui/Button';
import { Card, SectionCard } from '../ui/Card';
import { FormField, Input, Select, Switch } from '../ui/FormControls';
import type { SecondaryWorkerChoice } from './types';

interface ProxyCreateWizardProps {
  baseId: string;
  userRole: Role;
  connectedAccounts: CloudflareAccount[];
  primaryAccountId: string;
  onPrimaryAccountChange: (id: string) => void;
  zones: ProxyZone[];
  zonesLoading: boolean;
  selectedZoneId: string;
  onSelectedZoneChange: (id: string) => void;
  proxyScriptName: string;
  onProxyScriptNameChange: (name: string) => void;
  secondaryAccountId: string;
  onSecondaryAccountChange: (id: string) => void;
  secondaryWorkers: SecondaryWorkerChoice[];
  loadingSecWorkers: boolean;
  selectedScriptName: string;
  onSelectedScriptNameChange: (name: string) => void;
  urlInspectResult: {
    workersDevUrl: string | null;
    accountSubdomain: string | null;
    scriptSubdomainEnabled: boolean;
    setupRequired: string | null;
  } | null;
  inspectingUrl: boolean;
  enablingSubdomain: boolean;
  onEnableSubdomain: () => void;
  useCustomOrigin: boolean;
  onUseCustomOriginChange: (enabled: boolean) => void;
  customUpstreamUrl: string;
  onCustomUpstreamUrlChange: (url: string) => void;
  publicHostname: string;
  onPublicHostnameChange: (host: string) => void;
  routePattern: string;
  onRoutePatternChange: (pattern: string) => void;
  healthCheckPath: string;
  onHealthCheckPathChange: (path: string) => void;
  reusableSharedRoute: ProxyZoneRoute | undefined;
  conflictingRoute: ProxyZoneRoute | undefined;
  allowTakeoverExistingRoute: boolean;
  onAllowTakeoverChange: (allowed: boolean) => void;
  checkingDns: boolean;
  onCheckDns: () => void;
  dnsCheckResult: DnsCheckResult | null;
  creatingDnsRecord: boolean;
  onCreateProxiedDns: () => void;
  headerPolicy: ProxyHeaderPolicy;
  onHeaderPolicyChange: React.Dispatch<React.SetStateAction<ProxyHeaderPolicy>>;
  autoCreateDnsRecord: boolean;
  onAutoCreateDnsRecordChange: (enabled: boolean) => void;
  activePolicyCount: number;
  gwRateLimit: string;
  onGwRateLimitChange: (val: string) => void;
  gwIpAllowlist: string;
  onGwIpAllowlistChange: (val: string) => void;
  gwCorsEnabled: boolean;
  onGwCorsEnabledChange: (enabled: boolean) => void;
  gwCorsOrigin: string;
  onGwCorsOriginChange: (val: string) => void;
  gwRequireApiKey: boolean;
  onGwRequireApiKeyChange: (enabled: boolean) => void;
  gwApiKey: string;
  onGwApiKeyChange: (val: string) => void;
  showGwApiKey: boolean;
  onToggleShowGwApiKey: () => void;
  gwRequireJwt: boolean;
  onGwRequireJwtChange: (enabled: boolean) => void;
  gwJwtSecret: string;
  onGwJwtSecretChange: (val: string) => void;
  showGwJwtSecret: boolean;
  onToggleShowGwJwtSecret: () => void;
  selectedZone: ProxyZone | undefined;
  primaryAccountSelected: CloudflareAccount | undefined;
  secondaryAccountSelected: CloudflareAccount | undefined;
  resolvedPreviewUpstream: string;
  confirmRemoteChanges: boolean;
  onConfirmRemoteChangesChange: (checked: boolean) => void;
  wizardSteps: ProxyOperationRecord['steps'];
  creating: boolean;
  onSubmit: (e: React.FormEvent) => void;
}

export function ProxyCreateWizard({
  baseId,
  userRole,
  connectedAccounts,
  primaryAccountId,
  onPrimaryAccountChange,
  zones,
  zonesLoading,
  selectedZoneId,
  onSelectedZoneChange,
  proxyScriptName,
  onProxyScriptNameChange,
  secondaryAccountId,
  onSecondaryAccountChange,
  secondaryWorkers,
  loadingSecWorkers,
  selectedScriptName,
  onSelectedScriptNameChange,
  urlInspectResult,
  inspectingUrl,
  enablingSubdomain,
  onEnableSubdomain,
  useCustomOrigin,
  onUseCustomOriginChange,
  customUpstreamUrl,
  onCustomUpstreamUrlChange,
  publicHostname,
  onPublicHostnameChange,
  routePattern,
  onRoutePatternChange,
  healthCheckPath,
  onHealthCheckPathChange,
  reusableSharedRoute,
  conflictingRoute,
  allowTakeoverExistingRoute,
  onAllowTakeoverChange,
  checkingDns,
  onCheckDns,
  dnsCheckResult,
  creatingDnsRecord,
  onCreateProxiedDns,
  headerPolicy,
  onHeaderPolicyChange,
  autoCreateDnsRecord,
  onAutoCreateDnsRecordChange,
  activePolicyCount,
  gwRateLimit,
  onGwRateLimitChange,
  gwIpAllowlist,
  onGwIpAllowlistChange,
  gwCorsEnabled,
  onGwCorsEnabledChange,
  gwCorsOrigin,
  onGwCorsOriginChange,
  gwRequireApiKey,
  onGwRequireApiKeyChange,
  gwApiKey,
  onGwApiKeyChange,
  showGwApiKey,
  onToggleShowGwApiKey,
  gwRequireJwt,
  onGwRequireJwtChange,
  gwJwtSecret,
  onGwJwtSecretChange,
  showGwJwtSecret,
  onToggleShowGwJwtSecret,
  selectedZone,
  primaryAccountSelected,
  secondaryAccountSelected,
  resolvedPreviewUpstream,
  confirmRemoteChanges,
  onConfirmRemoteChangesChange,
  wizardSteps,
  creating,
  onSubmit,
}: ProxyCreateWizardProps) {
  return (
    <form onSubmit={onSubmit} className="space-y-6">
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        <SectionCard
          title="1. Primary Gateway Account & Zone (Account A)"
          description="Cloudflare zone and gateway Worker script that accepts public traffic."
          icon={Globe}
          variant="neutral"
        >
          <div className="space-y-4">
            <FormField id={`${baseId}-pri-acct`} label="Primary Cloudflare Account" required>
              <Select
                id={`${baseId}-pri-acct`}
                required
                value={primaryAccountId}
                onChange={(e) => onPrimaryAccountChange(e.target.value)}
              >
                <option value="">Select Primary Account...</option>
                {connectedAccounts.map((a) => (
                  <option key={a.id} value={a.id}>
                    {a.alias || a.accountName} ({a.cfAccountId})
                  </option>
                ))}
              </Select>
            </FormField>

            <FormField id={`${baseId}-pri-zone`} label="Primary Zone" required>
              <Select
                id={`${baseId}-pri-zone`}
                required
                disabled={!primaryAccountId || zonesLoading}
                value={selectedZoneId}
                onChange={(e) => onSelectedZoneChange(e.target.value)}
              >
                <option value="">{zonesLoading ? 'Loading zones...' : 'Select Zone...'}</option>
                {zones.map((z) => (
                  <option key={z.id} value={z.id}>
                    {z.name} ({z.status})
                  </option>
                ))}
              </Select>
            </FormField>

            <FormField
              id={`${baseId}-pri-script`}
              label="Primary Proxy Worker Script Name"
              required
              hint="Deployed in Account A and updated automatically with all hostname mappings."
            >
              <Input
                id={`${baseId}-pri-script`}
                type="text"
                mono
                required
                pattern="^[a-z0-9-]+$"
                value={proxyScriptName}
                onChange={(e) => onProxyScriptNameChange(e.target.value.toLowerCase())}
              />
            </FormField>
          </div>
        </SectionCard>

        <SectionCard
          title="2. Secondary Target Account & Worker (Account B / C)"
          description="Target account and Worker script handling forwarded requests."
          icon={Server}
          variant="neutral"
        >
          <div className="space-y-4">
            <FormField id={`${baseId}-sec-acct`} label="Secondary Cloudflare Account" required>
              <Select
                id={`${baseId}-sec-acct`}
                required
                value={secondaryAccountId}
                onChange={(e) => onSecondaryAccountChange(e.target.value)}
              >
                <option value="">Select Secondary Account...</option>
                {connectedAccounts.map((a) => (
                  <option key={a.id} value={a.id}>
                    {a.alias || a.accountName} ({a.cfAccountId})
                  </option>
                ))}
              </Select>
            </FormField>

            <FormField id={`${baseId}-sec-script`} label="Target Worker Script" required>
              <Select
                id={`${baseId}-sec-script`}
                required
                disabled={!secondaryAccountId || loadingSecWorkers}
                value={selectedScriptName}
                onChange={(e) => onSelectedScriptNameChange(e.target.value)}
                className="font-mono"
              >
                <option value="">
                  {loadingSecWorkers ? 'Loading Cloudflare scripts...' : 'Select Worker script...'}
                </option>
                {secondaryWorkers.map((w) => (
                  <option key={w.scriptName} value={w.scriptName}>
                    {w.scriptName} {w.workersDevUrl ? `(${w.workersDevUrl})` : '(workers.dev disabled)'}
                  </option>
                ))}
              </Select>
            </FormField>

            <Card variant="compact" padding="sm" className="space-y-2.5 text-xs">
              <div className="flex items-center justify-between">
                <span className="font-medium text-zinc-700 dark:text-zinc-300">Verified Upstream URL</span>
                {inspectingUrl && (
                  <span className="text-[11px] text-zinc-500 dark:text-zinc-400">Checking Cloudflare API...</span>
                )}
              </div>

              {urlInspectResult?.workersDevUrl ? (
                <div className="font-mono text-emerald-700 dark:text-emerald-400 break-all">
                  {urlInspectResult.workersDevUrl}
                </div>
              ) : (
                <div className="space-y-2">
                  <div className="text-amber-700 dark:text-amber-400">
                    {urlInspectResult?.setupRequired ||
                      'Select an account and Worker to retrieve its verified workers.dev URL.'}
                  </div>
                  {urlInspectResult?.accountSubdomain && !urlInspectResult?.scriptSubdomainEnabled && (
                    <Button
                      variant="secondary"
                      size="xs"
                      onClick={onEnableSubdomain}
                      loading={enablingSubdomain}
                    >
                      {enablingSubdomain ? 'Enabling...' : 'Enable workers.dev Route on Worker'}
                    </Button>
                  )}
                </div>
              )}

              <div className="pt-1">
                <Switch
                  id={`${baseId}-custom-origin`}
                  checked={useCustomOrigin}
                  onChange={onUseCustomOriginChange}
                  label="Use explicit custom HTTPS origin instead of workers.dev"
                />
              </div>

              {useCustomOrigin && (
                <Input
                  type="url"
                  compact
                  mono
                  required
                  aria-label="Custom HTTPS origin URL"
                  value={customUpstreamUrl}
                  onChange={(e) => onCustomUpstreamUrlChange(e.target.value)}
                  placeholder="https://origin-worker.custom-domain.com"
                />
              )}
            </Card>
          </div>
        </SectionCard>
      </div>

      <SectionCard
        title="3. Public Hostname, Wildcard Worker Route & DNS Readiness"
        description="Bind a public hostname in Account A, verify proxied DNS records, and configure forwarding policies."
        icon={Layers}
      >
        <div className="space-y-5">
          <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
            <FormField
              id={`${baseId}-pub-host`}
              label="Public Proxy Hostname"
              required
              hint={`Must belong to ${selectedZone?.name || 'selected zone'}.`}
            >
              <div className="flex gap-2">
                <Input
                  id={`${baseId}-pub-host`}
                  type="text"
                  mono
                  required
                  value={publicHostname}
                  onChange={(e) => onPublicHostnameChange(e.target.value)}
                  placeholder={selectedZone ? `api.sub.${selectedZone.name}` : 'api.sub.example.com'}
                  className="flex-1 min-w-0"
                />
                <Button
                  variant="outline"
                  size="md"
                  disabled={!primaryAccountId || !selectedZoneId || !publicHostname.trim() || checkingDns}
                  loading={checkingDns}
                  onClick={onCheckDns}
                >
                  {checkingDns ? 'Checking...' : 'Check DNS'}
                </Button>
              </div>
            </FormField>

            <FormField id={`${baseId}-route-pat`} label="Wildcard Worker Route Pattern" required>
              <Input
                id={`${baseId}-route-pat`}
                type="text"
                mono
                required
                value={routePattern}
                onChange={(e) => onRoutePatternChange(e.target.value)}
                placeholder={selectedZone ? `*.sub.${selectedZone.name}/*` : '*.sub.example.com/*'}
              />
              {reusableSharedRoute && (
                <p className="text-[11px] text-emerald-600 dark:text-emerald-400 pt-1">
                  Reuses existing shared route on &quot;{reusableSharedRoute.script}&quot;.
                </p>
              )}
              {conflictingRoute && (
                <div className="text-[11px] text-amber-700 dark:text-amber-400 space-y-1 pt-1">
                  <div>Conflict: route currently points to &quot;{conflictingRoute.script}&quot;.</div>
                  <label className="inline-flex items-center gap-1.5 cursor-pointer">
                    <input
                      type="checkbox"
                      checked={allowTakeoverExistingRoute}
                      onChange={(e) => onAllowTakeoverChange(e.target.checked)}
                      className="accent-orange-600"
                    />
                    <span>Reassign route to {proxyScriptName}</span>
                  </label>
                </div>
              )}
            </FormField>

            <FormField id={`${baseId}-hc-path`} label="Upstream Health Check Path">
              <Input
                id={`${baseId}-hc-path`}
                type="text"
                mono
                value={healthCheckPath}
                onChange={(e) => onHealthCheckPathChange(e.target.value)}
                placeholder="/"
              />
            </FormField>
          </div>

          {dnsCheckResult && (
            <Card variant="compact" padding="sm" className="text-xs space-y-2">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <span className="font-medium text-zinc-950 dark:text-zinc-50">
                  DNS Inspection Result: <span className="font-mono">{dnsCheckResult.hostname}</span>
                </span>
                {dnsCheckResult.permissionGranted && !dnsCheckResult.hasProxiedRecord && userRole !== 'viewer' && (
                  <Button
                    variant="secondary"
                    size="xs"
                    onClick={onCreateProxiedDns}
                    loading={creatingDnsRecord}
                  >
                    {creatingDnsRecord ? 'Creating A Record...' : 'Create Proxied DNS A Record (192.0.2.1)'}
                  </Button>
                )}
              </div>
              <p
                className={
                  dnsCheckResult.hasProxiedRecord
                    ? 'text-emerald-700 dark:text-emerald-400'
                    : 'text-amber-700 dark:text-amber-400'
                }
              >
                {dnsCheckResult.guidance}
              </p>
            </Card>
          )}

          <div className="pt-3 border-t border-zinc-200 dark:border-zinc-800 grid grid-cols-1 sm:grid-cols-2 gap-3 text-xs">
            <Switch
              id={`${baseId}-hdr-xfh`}
              checked={headerPolicy.addForwardedHost}
              onChange={(checked) => onHeaderPolicyChange((p) => ({ ...p, addForwardedHost: checked }))}
              label="Inject sanitized X-Forwarded-Host & X-Forwarded-Proto"
            />
            <Switch
              id={`${baseId}-hdr-auth`}
              checked={headerPolicy.forwardAuthorization}
              onChange={(checked) => onHeaderPolicyChange((p) => ({ ...p, forwardAuthorization: checked }))}
              label="Forward Authorization header upstream (stripped by default)"
            />
            <Switch
              id={`${baseId}-hdr-cookie`}
              checked={headerPolicy.forwardCookies}
              onChange={(checked) => onHeaderPolicyChange((p) => ({ ...p, forwardCookies: checked }))}
              label="Forward Cookies upstream (stripped by default)"
            />
            <Switch
              id={`${baseId}-auto-dns`}
              checked={autoCreateDnsRecord}
              onChange={onAutoCreateDnsRecordChange}
              label="Auto-create proxied DNS A record if missing (requires Zone:DNS:Edit)"
            />
          </div>

          <details className="group rounded-xl border border-zinc-200 dark:border-zinc-800 bg-zinc-50/70 dark:bg-zinc-950/60">
            <summary className="list-none cursor-pointer px-4 py-3 flex items-center justify-between gap-3 text-xs select-none">
              <span className="font-semibold text-zinc-950 dark:text-zinc-50 flex items-center gap-2">
                <Shield className="w-4 h-4 text-orange-600 dark:text-orange-400 shrink-0" />
                <span>Edge Gateway Policies (Enforced at Proxy Edge)</span>
              </span>
              <span className="flex items-center gap-2 text-[11px] font-mono text-zinc-500 dark:text-zinc-400">
                <span>
                  {activePolicyCount > 0
                    ? `${activePolicyCount} active`
                    : 'Optional · rate limit, IP allowlist, CORS, API key, JWT'}
                </span>
                <ChevronDown className="w-3.5 h-3.5 transition-transform group-open:rotate-180" />
              </span>
            </summary>
            <div className="px-4 pb-4 pt-2 border-t border-zinc-200/80 dark:border-zinc-800 space-y-4 text-xs">
              <div className="grid grid-cols-1 md:grid-cols-3 gap-3">
                <FormField id={`${baseId}-gw-rl`} label="Rate Limit (req / min per IP)">
                  <Input
                    id={`${baseId}-gw-rl`}
                    compact
                    mono
                    type="number"
                    min={1}
                    max={100000}
                    value={gwRateLimit}
                    onChange={(e) => onGwRateLimitChange(e.target.value)}
                    placeholder="Unlimited"
                  />
                </FormField>
                <FormField id={`${baseId}-gw-ip`} label="IP Allowlist (comma-separated IPs/CIDRs)">
                  <Input
                    id={`${baseId}-gw-ip`}
                    compact
                    mono
                    type="text"
                    value={gwIpAllowlist}
                    onChange={(e) => onGwIpAllowlistChange(e.target.value)}
                    placeholder="203.0.113.0/24, 198.51.100.4"
                  />
                </FormField>
                <FormField id={`${baseId}-gw-cors`} label="CORS Allow-Origin">
                  <div className="flex items-center gap-2.5">
                    <input
                      type="checkbox"
                      aria-label="Enable CORS headers"
                      checked={gwCorsEnabled}
                      onChange={(e) => onGwCorsEnabledChange(e.target.checked)}
                      className="accent-orange-600"
                    />
                    <Input
                      id={`${baseId}-gw-cors`}
                      compact
                      mono
                      type="text"
                      value={gwCorsOrigin}
                      onChange={(e) => onGwCorsOriginChange(e.target.value)}
                      disabled={!gwCorsEnabled}
                      placeholder="*"
                    />
                  </div>
                </FormField>
              </div>
              <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
                <div className="space-y-2">
                  <Switch
                    id={`${baseId}-gw-apikey-chk`}
                    checked={gwRequireApiKey}
                    onChange={onGwRequireApiKeyChange}
                    label="Require X-API-Key Header (stored as SHA-256 hash)"
                  />
                  {gwRequireApiKey && (
                    <div className="relative">
                      <Input
                        compact
                        mono
                        type={showGwApiKey ? 'text' : 'password'}
                        aria-label="Edge API key"
                        value={gwApiKey}
                        onChange={(e) => onGwApiKeyChange(e.target.value)}
                        placeholder="Enter edge API key"
                        className="pr-9"
                      />
                      <button
                        type="button"
                        onClick={onToggleShowGwApiKey}
                        aria-label={showGwApiKey ? 'Hide API key' : 'Show API key'}
                        className="absolute right-2 top-1/2 -translate-y-1/2 p-1 text-zinc-400 hover:text-zinc-600 dark:hover:text-zinc-300"
                      >
                        {showGwApiKey ? <EyeOff className="w-3.5 h-3.5" /> : <Eye className="w-3.5 h-3.5" />}
                      </button>
                    </div>
                  )}
                </div>
                <div className="space-y-2">
                  <Switch
                    id={`${baseId}-gw-jwt-chk`}
                    checked={gwRequireJwt}
                    onChange={onGwRequireJwtChange}
                    label="Verify HS256 Bearer JWT (AES-256-GCM secret)"
                  />
                  {gwRequireJwt && (
                    <div className="relative">
                      <Input
                        compact
                        mono
                        type={showGwJwtSecret ? 'text' : 'password'}
                        aria-label="HS256 JWT signing secret"
                        value={gwJwtSecret}
                        onChange={(e) => onGwJwtSecretChange(e.target.value)}
                        placeholder="Enter HS256 JWT signing secret"
                        className="pr-9"
                      />
                      <button
                        type="button"
                        onClick={onToggleShowGwJwtSecret}
                        aria-label={showGwJwtSecret ? 'Hide JWT secret' : 'Show JWT secret'}
                        className="absolute right-2 top-1/2 -translate-y-1/2 p-1 text-zinc-400 hover:text-zinc-600 dark:hover:text-zinc-300"
                      >
                        {showGwJwtSecret ? <EyeOff className="w-3.5 h-3.5" /> : <Eye className="w-3.5 h-3.5" />}
                      </button>
                    </div>
                  )}
                </div>
              </div>
            </div>
          </details>

          <Card variant="compact" padding="md" className="text-xs space-y-2">
            <div className="font-semibold text-zinc-950 dark:text-zinc-50">Deployment Review Summary</div>
            <div className="grid grid-cols-1 md:grid-cols-2 gap-2 text-zinc-600 dark:text-zinc-300 font-mono">
              <div>Primary Account: {primaryAccountSelected?.alias || primaryAccountSelected?.accountName || '—'}</div>
              <div>Zone: {selectedZone?.name || '—'}</div>
              <div>Public Hostname: {publicHostname || '—'}</div>
              <div>Route Pattern: {routePattern || '—'}</div>
              <div>
                Secondary Account: {secondaryAccountSelected?.alias || secondaryAccountSelected?.accountName || '—'}
              </div>
              <div className="truncate">Upstream URL: {resolvedPreviewUpstream || '—'}</div>
            </div>
          </Card>

          <Card variant="amber" padding="md" className="text-xs text-zinc-700 dark:text-zinc-300 space-y-2.5">
            <div className="font-semibold text-zinc-950 dark:text-zinc-50">
              DNS &amp; Cloudflare Wildcard Route Requirements
            </div>
            <p className="leading-relaxed">
              Cloudflare Worker Routes (<code className="font-mono">{routePattern || '*.sub.example.com/*'}</code>) match
              proxied traffic after DNS resolution. Wildcard Custom Domains are not supported by Cloudflare. Ensure a
              proxied DNS record exists in Account A before serving live production traffic.
            </p>
            <label className="inline-flex items-center gap-2 font-medium text-zinc-950 dark:text-zinc-50 cursor-pointer">
              <input
                type="checkbox"
                required
                checked={confirmRemoteChanges}
                onChange={(e) => onConfirmRemoteChangesChange(e.target.checked)}
                className="accent-orange-600"
              />
              <span>
                I confirm deploying/updating &quot;{proxyScriptName}&quot; and Worker Route &quot;{routePattern || '*'}
                &quot; in Primary Account A.
              </span>
            </label>
          </Card>

          {wizardSteps.length > 0 && (
            <Card variant="compact" padding="md" className="text-xs space-y-1.5">
              <div className="font-semibold text-zinc-950 dark:text-zinc-50">Execution Steps</div>
              {wizardSteps.map((st, idx) => (
                <div key={idx} className="flex items-center justify-between gap-2">
                  <span className="font-mono">{st.step}</span>
                  <span className="text-zinc-600 dark:text-zinc-300 flex-1">{st.message}</span>
                  <StatusIndicator status={st.status === 'completed' ? 'active' : st.status} />
                </div>
              ))}
            </Card>
          )}

          <div className="flex justify-end">
            <Button
              type="submit"
              variant="primary"
              size="lg"
              loading={creating}
              disabled={creating || userRole === 'viewer'}
            >
              {creating ? 'Deploying Proxy & Configuring Route...' : 'Save, Deploy Proxy & Verify'}
            </Button>
          </div>
        </div>
      </SectionCard>
    </form>
  );
}

import { Activity, Bot, CheckCircle2, KeyRound, Play, RefreshCw, ShieldAlert, Sparkles, XCircle } from 'lucide-react';
import type { CloudflareAiOverviewReport, CloudflareAiSection } from '../../types/api';
import { Button } from '../ui/Button';
import { Card, MetricCard } from '../ui/Card';
import { FeedbackBanner } from '../ui/FeedbackBanner';

interface AiOverviewSectionProps {
  overview: CloudflareAiOverviewReport | null;
  loading: boolean;
  onRefresh: () => void;
  onSelectSection: (section: CloudflareAiSection) => void;
}

export function AiOverviewSection({
  overview,
  loading,
  onRefresh,
  onSelectSection,
}: AiOverviewSectionProps) {
  if (!overview) {
    return (
      <Card padding="md" className="text-xs text-zinc-500 dark:text-zinc-400">
        {loading ? 'Checking Workers AI & AI Gateway availability...' : 'Select a connected Cloudflare account to inspect AI readiness.'}
      </Card>
    );
  }

  const quotaPct =
    overview.platformAssistant.dailyUsage.requestLimit > 0
      ? Math.round(
          (overview.platformAssistant.dailyUsage.requests /
            overview.platformAssistant.dailyUsage.requestLimit) *
            100
        )
      : 0;

  return (
    <div className="space-y-5 text-xs">
      {!overview.workersAi.available && (
        <FeedbackBanner
          variant={overview.workersAi.status === 'permission_denied' ? 'warning' : 'error'}
          message={`Workers AI is ${overview.workersAi.status === 'permission_denied' ? 'restricted by token permissions' : 'unavailable'}: ${overview.workersAi.reason || 'Unable to reach Cloudflare Workers AI.'}${overview.workersAi.permissionsHint ? ` ${overview.workersAi.permissionsHint}` : ''}`}
        />
      )}

      {!overview.aiGateway.available && (
        <FeedbackBanner
          variant="warning"
          message={`AI Gateway discovery unavailable: ${overview.aiGateway.reason || 'Cloudflare API access limited.'}`}
        />
      )}

      <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4">
        <MetricCard
          variant={overview.workersAi.available ? 'emerald' : 'amber'}
          icon={Sparkles}
          label="Workers AI Access"
          value={overview.workersAi.available ? 'Available' : overview.workersAi.status === 'permission_denied' ? 'Restricted' : 'Unavailable'}
        />
        <MetricCard
          variant={overview.aiGateway.available ? 'neutral' : 'amber'}
          icon={Bot}
          label="Cloudflare Gateways"
          value={overview.aiGateway.gatewayCount}
        />
        <MetricCard
          variant="neutral"
          icon={KeyRound}
          label="Configured Provider Keys"
          value={`${overview.providers.configuredCount} / ${overview.providers.supportedCount}`}
        />
        <MetricCard
          variant={overview.platformAssistant.orgAiEnabled ? 'neutral' : 'amber'}
          icon={Activity}
          label="Daily Org AI Quota"
          value={`${overview.platformAssistant.dailyUsage.requests} / ${overview.platformAssistant.dailyUsage.requestLimit} (${quotaPct}%)`}
        />
      </div>

      <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
        <Card padding="md" className="space-y-3">
          <div className="flex items-center justify-between gap-2">
            <div>
              <h2 className="text-sm font-semibold text-zinc-950 dark:text-zinc-50">
                Cloudflare Workers AI &amp; Gateway Diagnostics
              </h2>
              <p className="text-zinc-500 dark:text-zinc-400 mt-0.5">
                Live capability checks against connected Cloudflare account {overview.account.accountName}.
              </p>
            </div>
            <Button variant="outline" size="xs" onClick={onRefresh} loading={loading}>
              <RefreshCw className="w-3.5 h-3.5" />
              <span>Re-check</span>
            </Button>
          </div>

          <div className="divide-y divide-zinc-100 dark:divide-zinc-800/80 border border-zinc-200 dark:border-zinc-800 rounded-xl">
            <div className="p-3 flex items-center justify-between gap-3">
              <div>
                <div className="font-medium text-zinc-900 dark:text-zinc-100">Workers AI Catalog &amp; Inference</div>
                <div className="text-zinc-500 dark:text-zinc-400">
                  {overview.workersAi.available
                    ? 'Account token can query live Cloudflare Workers AI models.'
                    : overview.workersAi.reason || 'Permission check failed.'}
                </div>
              </div>
              {overview.workersAi.available ? (
                <span className="inline-flex items-center gap-1 text-emerald-700 dark:text-emerald-400 font-medium">
                  <CheckCircle2 className="w-4 h-4" /> Ready
                </span>
              ) : (
                <span className="inline-flex items-center gap-1 text-amber-700 dark:text-amber-400 font-medium">
                  <ShieldAlert className="w-4 h-4" /> Restricted
                </span>
              )}
            </div>

            <div className="p-3 flex items-center justify-between gap-3">
              <div>
                <div className="font-medium text-zinc-900 dark:text-zinc-100">Cloudflare AI Gateway API</div>
                <div className="text-zinc-500 dark:text-zinc-400">
                  {overview.aiGateway.available
                    ? `${overview.aiGateway.gatewayCount} gateway(s) discovered on Cloudflare.`
                    : overview.aiGateway.reason || 'Unavailable'}
                </div>
              </div>
              {overview.aiGateway.available ? (
                <span className="inline-flex items-center gap-1 text-emerald-700 dark:text-emerald-400 font-medium">
                  <CheckCircle2 className="w-4 h-4" /> Ready
                </span>
              ) : (
                <span className="inline-flex items-center gap-1 text-red-700 dark:text-red-400 font-medium">
                  <XCircle className="w-4 h-4" /> Unavailable
                </span>
              )}
            </div>

            <div className="p-3 flex items-center justify-between gap-3">
              <div>
                <div className="font-medium text-zinc-900 dark:text-zinc-100">ClareOS Workflow Assistant Policy</div>
                <div className="text-zinc-500 dark:text-zinc-400">
                  {overview.platformAssistant.orgAiEnabled
                    ? overview.platformAssistant.geminiConfigured
                      ? 'Enabled for organization (Gemini server key active).'
                      : 'Enabled for organization (can use Cloudflare Workers AI when Gemini key is unset).'
                    : 'Disabled by organization administrator policy.'}
                </div>
              </div>
              <span
                className={`font-mono font-medium ${
                  overview.platformAssistant.orgAiEnabled
                    ? 'text-emerald-700 dark:text-emerald-400'
                    : 'text-amber-700 dark:text-amber-400'
                }`}
              >
                {overview.platformAssistant.orgAiEnabled ? 'Enabled' : 'Disabled'}
              </span>
            </div>
          </div>
        </Card>

        <Card padding="md" className="space-y-3">
          <h2 className="text-sm font-semibold text-zinc-950 dark:text-zinc-50">
            Quick Navigation &amp; Sync Posture
          </h2>
          <p className="text-zinc-500 dark:text-zinc-400">
            Manage models, gateways, encrypted provider keys, usage telemetry, and controlled test runs.
          </p>

          <div className="grid grid-cols-1 sm:grid-cols-2 gap-2.5 pt-1">
            <Button variant="outline" size="sm" onClick={() => onSelectSection('workers_ai')}>
              <Sparkles className="w-3.5 h-3.5" />
              <span>Browse Workers AI Models</span>
            </Button>
            <Button variant="outline" size="sm" onClick={() => onSelectSection('gateways')}>
              <Bot className="w-3.5 h-3.5" />
              <span>Manage AI Gateways</span>
            </Button>
            <Button variant="outline" size="sm" onClick={() => onSelectSection('providers')}>
              <KeyRound className="w-3.5 h-3.5" />
              <span>Provider Credentials</span>
            </Button>
            <Button variant="outline" size="sm" onClick={() => onSelectSection('analytics')}>
              <Activity className="w-3.5 h-3.5" />
              <span>Usage &amp; Analytics</span>
            </Button>
            <Button variant="primary" size="sm" onClick={() => onSelectSection('playground')} className="sm:col-span-2">
              <Play className="w-3.5 h-3.5" />
              <span>Open Controlled AI Playground</span>
            </Button>
          </div>

          <div className="border-t border-zinc-200 dark:border-zinc-800 pt-3 flex flex-wrap gap-4 text-[11px] text-zinc-500 dark:text-zinc-400">
            <span>Applied Gateways: {overview.gatewayProfilesSummary.applied ?? 0}</span>
            <span>Saved Locally Only: {overview.gatewayProfilesSummary.saved_only ?? 0}</span>
            <span>Config Drift: {overview.gatewayProfilesSummary.drift ?? 0}</span>
            <span>Sync Errors: {overview.gatewayProfilesSummary.error ?? 0}</span>
          </div>
        </Card>
      </div>
    </div>
  );
}

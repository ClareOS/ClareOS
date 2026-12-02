import {
  Activity,
  AlertCircle,
  AlertTriangle,
  AppWindow,
  ArrowRight,
  BookOpen,
  CheckCircle2,
  Circle,
  Clock,
  Cloud,
  Code2,
  Compass,
  Cpu,
  Gauge,
  Globe,
  HelpCircle,
  PieChart,
  RefreshCw,
  Rocket,
  Settings,
  ShieldCheck,
  Star,
  Wrench,
  X,
} from 'lucide-react';
import { formatRelativeTime } from '../lib/api';
import { DOC_HUB_CATEGORIES, type DocHubCategory } from '../lib/docs-index';
import type { SavedWorkspaceItem } from '../lib/preferences';
import type { AuthUser, CloudflareAccount, DeploymentBatch, DeploymentJob, OverviewMetrics } from '../types/api';
import { StatusIndicator } from './StatusIndicator';
import { Button } from './ui/Button';
import { Card, ICON_BADGE_CLASSES, MetricCard, SectionCard, type CardVariant } from './ui/Card';
import { CHART_COLORS, ChartCard, DonutChart, HorizontalBarChart, type BarDatum, type DonutSegment } from './ui/Charts';
import { EmptyState } from './ui/EmptyState';
import { FeedbackBanner } from './ui/FeedbackBanner';
import { PageHeader } from './ui/PageHeader';
import { KpiGridSkeleton } from './ui/Skeleton';

interface OverviewViewProps {
  metrics: OverviewMetrics | null;
  accounts: CloudflareAccount[];
  deployments: DeploymentJob[];
  batches?: DeploymentBatch[];
  projectsCount?: number;
  organizationName?: string;
  currentUser?: AuthUser | null;
  favorites?: SavedWorkspaceItem[];
  recentItems?: SavedWorkspaceItem[];
  onboardingDismissed?: boolean;
  onDismissOnboarding?: () => void;
  onRestoreOnboarding?: () => void;
  onToggleFavorite?: (item: Omit<SavedWorkspaceItem, 'timestamp'>) => void;
  onNavigate: (tab: string) => void;
  onOpenDoc?: (docPath: string, anchor?: string | null) => void;
  onSyncAll: () => Promise<void>;
  syncing: boolean;
}

const HUB_ICON_MAP: Record<DocHubCategory['iconKey'], typeof BookOpen> = {
  rocket: Rocket,
  settings: Settings,
  cloud: Cloud,
  cpu: Cpu,
  shield: ShieldCheck,
  wrench: Wrench,
  book: BookOpen,
  globe: Globe,
  database: Gauge,
  help: HelpCircle,
};

export function OverviewView({
  metrics,
  accounts,
  deployments,
  batches = [],
  projectsCount = 0,
  organizationName,
  currentUser,
  favorites = [],
  recentItems = [],
  onboardingDismissed = false,
  onDismissOnboarding,
  onRestoreOnboarding,
  onToggleFavorite,
  onNavigate,
  onOpenDoc,
  onSyncAll,
  syncing,
}: OverviewViewProps) {
  const totalAccounts = metrics?.totalAccounts ?? 0;
  const connectedAccounts = metrics?.connectedAccounts ?? 0;
  const disconnectedCount = metrics?.disconnectedAccounts ?? 0;
  const totalWorkers = metrics?.totalWorkers ?? 0;
  const successfulDeployments = metrics?.successfulDeployments ?? 0;
  const failedDeployCount = metrics?.failedDeployments ?? 0;
  const runningDeployments = metrics?.runningDeployments ?? 0;

  const accountHealthPct =
    totalAccounts > 0 ? Math.round((connectedAccounts / totalAccounts) * 100) : null;
  const finishedDeployments = successfulDeployments + failedDeployCount;
  const deployPassPct =
    finishedDeployments > 0 ? Math.round((successfulDeployments / finishedDeployments) * 100) : null;

  // Onboarding checklist derived strictly from real workspace state
  const onboardingSteps = [
    {
      id: 'connect-account',
      title: 'Connect a Cloudflare Account',
      description: 'Add a scoped API Token or configure OAuth 2.0 to manage Workers and resources.',
      completed: accounts.length > 0,
      ctaLabel: 'Connect Account',
      onAction: () => onNavigate('accounts'),
      docPath: 'tutorials/connect-cloudflare.md',
    },
    {
      id: 'sync-workers',
      title: 'Synchronize Worker Inventory',
      description: 'Import live Cloudflare Worker scripts, compatibility dates, and bindings.',
      completed: totalWorkers > 0,
      ctaLabel: 'View Workers',
      onAction: () => onNavigate('workers'),
      docPath: 'user-guide/workers.md',
    },
    {
      id: 'create-project',
      title: 'Create or Import a Worker Project',
      description: 'Author edge TypeScript modules in the Projects IDE with encrypted bindings.',
      completed: projectsCount > 0,
      ctaLabel: 'Open Projects',
      onAction: () => onNavigate('projects'),
      docPath: 'tutorials/create-first-worker.md',
    },
    {
      id: 'run-deploy',
      title: 'Launch Your First Deployment',
      description: 'Roll out a revision across one or many Cloudflare accounts with live status.',
      completed: deployments.length > 0,
      ctaLabel: 'Deployments',
      onAction: () => onNavigate('deployments'),
      docPath: 'tutorials/deploy-worker.md',
    },
    {
      id: 'enable-mfa',
      title: 'Harden Operator Security (MFA / Passkey)',
      description: 'Enable TOTP two-factor authentication or register a hardware/platform passkey.',
      completed: Boolean(currentUser?.mfaEnabled),
      ctaLabel: 'Security Settings',
      onAction: () => onNavigate('security'),
      docPath: 'administration/mfa-and-passkeys.md',
    },
  ];
  const completedStepsCount = onboardingSteps.filter((s) => s.completed).length;
  const allOnboarded = completedStepsCount === onboardingSteps.length;
  const onboardingProgressPct = Math.round((completedStepsCount / onboardingSteps.length) * 100);

  // Real data charts
  const accountDistributionSegments: DonutSegment[] = (() => {
    const activeToken = accounts.filter((a) => a.status === 'connected' && a.authType === 'api_token').length;
    const activeOauth = accounts.filter((a) => a.status === 'connected' && a.authType !== 'api_token').length;
    const attention = accounts.filter((a) => a.status !== 'connected').length;
    return [
      { label: 'API Token (Connected)', value: activeToken, color: CHART_COLORS.orange },
      { label: 'OAuth 2.0 (Connected)', value: activeOauth, color: CHART_COLORS.amber },
      { label: 'Disconnected / Error', value: attention, color: CHART_COLORS.rose },
    ];
  })();

  const workersByAccountBars: BarDatum[] = [...accounts]
    .filter((a) => a.workerCount > 0)
    .sort((a, b) => b.workerCount - a.workerCount)
    .slice(0, 6)
    .map((acct, index) => {
      const palette = [
        CHART_COLORS.orange,
        CHART_COLORS.amber,
        CHART_COLORS.emerald,
        CHART_COLORS.teal,
        CHART_COLORS.violet,
        CHART_COLORS.indigo,
      ];
      return {
        label: acct.alias || acct.accountName,
        value: acct.workerCount,
        color: palette[index % palette.length],
        meta: acct.authType === 'api_token' ? 'API Token' : 'OAuth',
      };
    });

  const deploymentOutcomeSegments: DonutSegment[] = [
    { label: 'Succeeded', value: successfulDeployments, color: CHART_COLORS.emerald },
    { label: 'Running / Queued', value: runningDeployments, color: CHART_COLORS.orange },
    { label: 'Failed', value: failedDeployCount, color: CHART_COLORS.rose },
  ];

  const batchComparisonBars: BarDatum[] = batches.slice(0, 5).map((b) => ({
    label: `${b.project_name} (${b.environment_name})`,
    value: b.succeeded_jobs,
    secondaryValue: b.failed_jobs + b.cancelled_jobs,
    color: CHART_COLORS.emerald,
    secondaryColor: CHART_COLORS.rose,
    meta: `r${b.revision_number ?? '?'}`,
  }));

  const isPinned = (id: string) => favorites.some((f) => f.id === id);

  return (
    <div className="space-y-5 sm:space-y-6">
      <PageHeader
        eyebrow={organizationName ? `${organizationName} Workspace` : 'Control Plane'}
        title="Platform Overview"
        description="Live Cloudflare account connectivity, synchronized Worker inventory, deployment telemetry, and built-in documentation."
        actions={
          <>
            {onboardingDismissed && onRestoreOnboarding && !allOnboarded && (
              <Button variant="ghost" size="md" onClick={onRestoreOnboarding}>
                <Compass className="w-3.5 h-3.5" aria-hidden="true" />
                <span>Setup Checklist</span>
              </Button>
            )}
            <Button
              variant="outline"
              size="md"
              onClick={() => onNavigate('sites_apps')}
            >
              <AppWindow className="w-3.5 h-3.5" aria-hidden="true" />
              <span>Sites &amp; Apps</span>
            </Button>
            <Button
              variant="outline"
              size="md"
              onClick={onSyncAll}
              disabled={syncing || accounts.length === 0}
              loading={syncing}
            >
              {!syncing && <RefreshCw className="w-3.5 h-3.5" aria-hidden="true" />}
              <span>{syncing ? 'Synchronizing...' : 'Sync All Accounts'}</span>
            </Button>
            <Button
              variant="primary"
              size="md"
              onClick={() => onNavigate('deployments')}
            >
              <span>New Bulk Deployment</span>
              <ArrowRight className="w-3.5 h-3.5" aria-hidden="true" />
            </Button>
          </>
        }
      />

      {(disconnectedCount > 0 || failedDeployCount > 0) && (
        <FeedbackBanner
          variant="warning"
          title="Attention required"
          message={`${disconnectedCount > 0 ? `${disconnectedCount} Cloudflare account(s) need attention. ` : ''}${
            failedDeployCount > 0 ? `${failedDeployCount} deployment job(s) failed.` : ''
          }`.trim()}
          action={
            <div className="flex items-center gap-2">
              {disconnectedCount > 0 && (
                <button
                  type="button"
                  onClick={() => onNavigate('accounts')}
                  className="px-2.5 py-1 rounded-md border border-amber-300 dark:border-amber-800 font-medium hover:bg-amber-100 dark:hover:bg-amber-900/40 whitespace-nowrap"
                >
                  Inspect Accounts
                </button>
              )}
              {failedDeployCount > 0 && (
                <button
                  type="button"
                  onClick={() => onNavigate('deployments')}
                  className="px-2.5 py-1 rounded-md border border-amber-300 dark:border-amber-800 font-medium hover:bg-amber-100 dark:hover:bg-amber-900/40 whitespace-nowrap"
                >
                  Inspect Deployments
                </button>
              )}
            </div>
          }
        />
      )}

      {/* Dismissible First-Time Onboarding Checklist (backed by genuine workspace checks) */}
      {!onboardingDismissed && !allOnboarded && (
        <SectionCard
          title="Workspace Setup Checklist"
          description={`${completedStepsCount} of ${onboardingSteps.length} core control-plane milestones completed`}
          icon={Compass}
          variant="primary"
          actions={
            <div className="flex items-center gap-3">
              <span className="font-mono tabular-nums text-xs font-semibold text-orange-700 dark:text-orange-300">
                {onboardingProgressPct}%
              </span>
              {onDismissOnboarding && (
                <button
                  type="button"
                  onClick={onDismissOnboarding}
                  aria-label="Dismiss setup checklist"
                  className="p-1.5 rounded-lg text-zinc-400 hover:text-zinc-700 dark:hover:text-zinc-100 hover:bg-zinc-100 dark:hover:bg-zinc-800 transition-colors"
                >
                  <X className="w-3.5 h-3.5" />
                </button>
              )}
            </div>
          }
        >
          <div className="space-y-4">
            <div className="h-1.5 rounded-full bg-zinc-200/80 dark:bg-zinc-800 overflow-hidden">
              <div
                className="h-full rounded-full bg-orange-600 dark:bg-orange-500 transition-all duration-300"
                style={{ width: `${Math.max(onboardingProgressPct, 4)}%` }}
              />
            </div>

            <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 xl:grid-cols-5 gap-2.5 sm:gap-3">
              {onboardingSteps.map((step) => (
                <div
                  key={step.id}
                  className={`p-3.5 rounded-xl border flex flex-col justify-between gap-3 transition-colors ${
                    step.completed
                      ? 'bg-emerald-50/50 dark:bg-emerald-950/20 border-emerald-200/80 dark:border-emerald-800/50'
                      : 'bg-zinc-50/60 dark:bg-zinc-950/50 border-zinc-200/90 dark:border-zinc-800'
                  }`}
                >
                  <div className="space-y-1.5">
                    <div className="flex items-start gap-2">
                      {step.completed ? (
                        <CheckCircle2 className="w-4 h-4 text-emerald-600 dark:text-emerald-400 shrink-0 mt-0.5" />
                      ) : (
                        <Circle className="w-4 h-4 text-orange-600 dark:text-orange-400 shrink-0 mt-0.5" />
                      )}
                      <span className="text-xs font-semibold text-zinc-950 dark:text-zinc-50 leading-snug">
                        {step.title}
                      </span>
                    </div>
                    <p className="text-[11px] text-zinc-500 dark:text-zinc-400 leading-relaxed">
                      {step.description}
                    </p>
                  </div>

                  <div className="flex items-center justify-between gap-2 pt-1">
                    <button
                      type="button"
                      onClick={step.onAction}
                      className={`text-[11px] font-semibold inline-flex items-center gap-1 transition-colors ${
                        step.completed
                          ? 'text-emerald-700 dark:text-emerald-300 hover:underline'
                          : 'text-orange-600 dark:text-orange-400 hover:underline'
                      }`}
                    >
                      <span>{step.completed ? 'Review' : step.ctaLabel}</span>
                      <ArrowRight className="w-3 h-3" />
                    </button>
                    {onOpenDoc && (
                      <button
                        type="button"
                        onClick={() => onOpenDoc(step.docPath)}
                        className="text-[11px] text-zinc-500 dark:text-zinc-400 hover:text-zinc-900 dark:hover:text-zinc-100"
                      >
                        Guide
                      </button>
                    )}
                  </div>
                </div>
              ))}
            </div>
          </div>
        </SectionCard>
      )}

      {/* Colorful Semantic KPI Grid */}
      {!metrics ? (
        <div className="space-y-4">
          <KpiGridSkeleton count={4} />
          <KpiGridSkeleton count={4} />
        </div>
      ) : (
        <div className="space-y-5">
          <div className="space-y-2.5">
            <h2 className="text-[11px] font-semibold uppercase tracking-wider text-zinc-500 dark:text-zinc-400">
              Infrastructure &amp; Inventory
            </h2>
            <div className="grid grid-cols-2 lg:grid-cols-4 gap-3 sm:gap-4">
              <MetricCard
                label="Total Accounts"
                value={totalAccounts}
                variant="orange"
                icon={Cloud}
                hint={`${projectsCount} workspace project(s)`}
                onClick={() => onNavigate('accounts')}
              />
              <MetricCard
                label="Connected Accounts"
                value={connectedAccounts}
                variant="emerald"
                icon={CheckCircle2}
                hint={accountHealthPct !== null ? `${accountHealthPct}% online` : 'No accounts added'}
                onClick={() => onNavigate('accounts')}
              />
              <MetricCard
                label="Disconnected / Errors"
                value={disconnectedCount}
                variant={disconnectedCount > 0 ? 'rose' : 'teal'}
                icon={AlertTriangle}
                hint={disconnectedCount > 0 ? 'Requires re-validation' : 'All credentials valid'}
                onClick={() => onNavigate('accounts')}
              />
              <MetricCard
                label="Synchronized Workers"
                value={totalWorkers}
                variant="amber"
                icon={Cpu}
                hint="Across connected accounts"
                onClick={() => onNavigate('workers')}
              />
            </div>
          </div>

          <div className="space-y-2.5">
            <h2 className="text-[11px] font-semibold uppercase tracking-wider text-zinc-500 dark:text-zinc-400">
              Deployment Pipeline
            </h2>
            <div className="grid grid-cols-2 lg:grid-cols-4 gap-3 sm:gap-4">
              <MetricCard
                label="Successful Deployments"
                value={successfulDeployments}
                variant="teal"
                icon={Rocket}
                hint={deployPassPct !== null ? `${deployPassPct}% completion rate` : 'Ready for rollouts'}
                onClick={() => onNavigate('history')}
              />
              <MetricCard
                label="Failed Deployments"
                value={failedDeployCount}
                variant={failedDeployCount > 0 ? 'pink' : 'violet'}
                icon={AlertCircle}
                hint={failedDeployCount > 0 ? 'Inspect failure logs' : 'Zero recent failures'}
                onClick={() => onNavigate('deployments')}
              />
              <MetricCard
                label="Running / Queued"
                value={runningDeployments}
                variant={runningDeployments > 0 ? 'orange' : 'amber'}
                icon={Activity}
                hint="Active rollout jobs"
                onClick={() => onNavigate('deployments')}
              />
              <MetricCard
                label="Avg Deploy Duration"
                value={metrics.avgDurationMs ? `${metrics.avgDurationMs} ms` : '—'}
                variant="indigo"
                icon={Gauge}
                hint="Mean per-target execution"
                onClick={() => onNavigate('monitoring')}
              />
            </div>
          </div>
        </div>
      )}

      {/* Real-Data Charts Grid */}
      <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-4 sm:gap-5">
        <ChartCard
          title="Account Connectivity & Auth"
          subtitle={`${accounts.length} configured account(s)`}
          icon={PieChart}
          variant="orange"
          empty={accounts.length === 0}
          emptyTitle="No Cloudflare accounts added"
          emptyDescription="Connect an API Token or OAuth account to visualize auth type and connectivity posture."
        >
          <DonutChart
            segments={accountDistributionSegments}
            centerLabel="Accounts"
            centerValue={accounts.length}
          />
        </ChartCard>

        <ChartCard
          title="Workers by Account"
          subtitle="Top synchronized accounts"
          icon={Cpu}
          variant="amber"
          empty={workersByAccountBars.length === 0}
          emptyTitle="No Workers synchronized"
          emptyDescription="Run account synchronization to view how Worker scripts distribute across your Cloudflare accounts."
        >
          <HorizontalBarChart items={workersByAccountBars} primaryLabel="Workers" unit="scripts" />
        </ChartCard>

        <ChartCard
          title="Deployment Outcomes"
          subtitle={batches.length > 0 ? `Latest ${batches.length} batch rollouts` : 'Per-job completion summary'}
          icon={Rocket}
          variant="teal"
          empty={deployments.length === 0 && batches.length === 0}
          emptyTitle="No deployment telemetry yet"
          emptyDescription="Trigger a rollout in Deployments & Canary to view real batch success vs failure distributions."
        >
          {batchComparisonBars.length > 0 ? (
            <HorizontalBarChart
              items={batchComparisonBars}
              primaryLabel="Succeeded"
              secondaryLabel="Failed / Cancelled"
              unit="jobs"
            />
          ) : (
            <DonutChart
              segments={deploymentOutcomeSegments}
              centerLabel="Jobs"
              centerValue={metrics?.totalDeployments ?? deployments.length}
            />
          )}
        </ChartCard>
      </div>

      {/* Quick Actions & Workspace Posture */}
      <div className="grid grid-cols-1 xl:grid-cols-12 gap-5 items-stretch">
        <div className="xl:col-span-8 space-y-2.5">
          <h2 className="text-[11px] font-semibold uppercase tracking-wider text-zinc-500 dark:text-zinc-400">
            Quick Actions
          </h2>
          <div className="grid grid-cols-2 lg:grid-cols-4 gap-3 sm:gap-3.5">
            <Card
              variant="neutral"
              padding="sm"
              onClick={() => onNavigate('accounts')}
              className="flex flex-col justify-between gap-3"
            >
              <div className={`w-8 h-8 rounded-lg flex items-center justify-center ${ICON_BADGE_CLASSES.orange}`}>
                <Cloud className="w-4 h-4" aria-hidden="true" />
              </div>
              <div>
                <div className="text-xs font-semibold text-zinc-950 dark:text-zinc-50">Connect Account</div>
                <p className="text-[11px] text-zinc-500 dark:text-zinc-400 mt-0.5 leading-snug">
                  Add API token or OAuth credential
                </p>
              </div>
            </Card>

            <Card
              variant="neutral"
              padding="sm"
              onClick={() => onNavigate('sites_apps')}
              className="flex flex-col justify-between gap-3"
            >
              <div className={`w-8 h-8 rounded-lg flex items-center justify-center ${ICON_BADGE_CLASSES.emerald}`}>
                <AppWindow className="w-4 h-4" aria-hidden="true" />
              </div>
              <div>
                <div className="text-xs font-semibold text-zinc-950 dark:text-zinc-50">Sites &amp; Apps</div>
                <p className="text-[11px] text-zinc-500 dark:text-zinc-400 mt-0.5 leading-snug">
                  Readiness, health checks &amp; guided launch
                </p>
              </div>
            </Card>

            <Card
              variant="neutral"
              padding="sm"
              onClick={() => onNavigate('projects')}
              className="flex flex-col justify-between gap-3"
            >
              <div className={`w-8 h-8 rounded-lg flex items-center justify-center ${ICON_BADGE_CLASSES.neutral}`}>
                <Code2 className="w-4 h-4" aria-hidden="true" />
              </div>
              <div>
                <div className="text-xs font-semibold text-zinc-950 dark:text-zinc-50">Projects &amp; IDE</div>
                <p className="text-[11px] text-zinc-500 dark:text-zinc-400 mt-0.5 leading-snug">
                  Edit modules, bindings &amp; secrets
                </p>
              </div>
            </Card>

            <Card
              variant="neutral"
              padding="sm"
              onClick={() => onNavigate('proxy')}
              className="flex flex-col justify-between gap-3"
            >
              <div className={`w-8 h-8 rounded-lg flex items-center justify-center ${ICON_BADGE_CLASSES.neutral}`}>
                <Globe className="w-4 h-4" aria-hidden="true" />
              </div>
              <div>
                <div className="text-xs font-semibold text-zinc-950 dark:text-zinc-50">Worker Proxy</div>
                <p className="text-[11px] text-zinc-500 dark:text-zinc-400 mt-0.5 leading-snug">
                  Configure gateway hostnames &amp; SSL
                </p>
              </div>
            </Card>

            <Card
              variant="neutral"
              padding="sm"
              onClick={() => (onOpenDoc ? onOpenDoc('getting-started/dashboard-tour.md') : onNavigate('docs'))}
              className="flex flex-col justify-between gap-3"
            >
              <div className={`w-8 h-8 rounded-lg flex items-center justify-center ${ICON_BADGE_CLASSES.neutral}`}>
                <BookOpen className="w-4 h-4" aria-hidden="true" />
              </div>
              <div>
                <div className="text-xs font-semibold text-zinc-950 dark:text-zinc-50">Dashboard Guide</div>
                <p className="text-[11px] text-zinc-500 dark:text-zinc-400 mt-0.5 leading-snug">
                  Explore workflows &amp; settings docs
                </p>
              </div>
            </Card>
          </div>
        </div>

        <div className="xl:col-span-4 flex flex-col justify-between">
          <h2 className="text-[11px] font-semibold uppercase tracking-wider text-zinc-500 dark:text-zinc-400 mb-2.5">
            Workspace Posture
          </h2>
          <Card variant="neutral" padding="md" className="flex-1 flex flex-col justify-between gap-4">
            <div className="flex items-center justify-between gap-2">
              <div className="flex items-center gap-2">
                <span className={`w-7 h-7 rounded-md flex items-center justify-center ${ICON_BADGE_CLASSES.emerald}`}>
                  <ShieldCheck className="w-3.5 h-3.5" aria-hidden="true" />
                </span>
                <span className="text-xs font-semibold text-zinc-950 dark:text-zinc-50">
                  Operational Health
                </span>
              </div>
              <StatusIndicator status={disconnectedCount > 0 || failedDeployCount > 0 ? 'Partial' : 'Healthy'} />
            </div>

            <div className="space-y-3 text-xs">
              <div className="space-y-1.5">
                <div className="flex items-center justify-between text-zinc-600 dark:text-zinc-300">
                  <span>Account Connectivity</span>
                  <span className="font-mono tabular-nums font-medium">
                    {accountHealthPct !== null ? `${accountHealthPct}%` : '—'}
                  </span>
                </div>
                <div className="h-1.5 rounded-full bg-zinc-100 dark:bg-zinc-800 overflow-hidden">
                  <div
                    className="h-full rounded-full bg-emerald-500 transition-all duration-300"
                    style={{ width: `${accountHealthPct ?? 0}%` }}
                  />
                </div>
              </div>

              <div className="space-y-1.5">
                <div className="flex items-center justify-between text-zinc-600 dark:text-zinc-300">
                  <span>Deployment Reliability</span>
                  <span className="font-mono tabular-nums font-medium">
                    {deployPassPct !== null ? `${deployPassPct}%` : '—'}
                  </span>
                </div>
                <div className="h-1.5 rounded-full bg-zinc-100 dark:bg-zinc-800 overflow-hidden">
                  <div
                    className="h-full rounded-full bg-orange-600 dark:bg-orange-500 transition-all duration-300"
                    style={{ width: `${deployPassPct ?? 0}%` }}
                  />
                </div>
              </div>
            </div>
          </Card>
        </div>
      </div>

      {/* Favorites & Recently Viewed Shortcuts */}
      {(favorites.length > 0 || recentItems.length > 0) && (
        <div className="grid grid-cols-1 lg:grid-cols-2 gap-5">
          <SectionCard
            title="Pinned Favorites"
            description="Quick-jump bookmarks saved in this workspace"
            icon={Star}
            variant="primary"
          >
            {favorites.length === 0 ? (
              <p className="text-xs text-zinc-500 dark:text-zinc-400">
                Pin any navigation page from the sidebar or Documentation guide to keep your most-used tools one click away.
              </p>
            ) : (
              <div className="flex flex-wrap gap-2">
                {favorites.map((item) => (
                  <div
                    key={item.id}
                    className="inline-flex items-center gap-1 rounded-lg border border-zinc-200 dark:border-zinc-800 bg-zinc-50/80 dark:bg-zinc-950/60 px-2.5 py-1.5 text-xs"
                  >
                    <button
                      type="button"
                      onClick={() =>
                        item.docPath && onOpenDoc ? onOpenDoc(item.docPath) : onNavigate(item.targetTab)
                      }
                      className="font-medium text-zinc-800 dark:text-zinc-100 hover:text-orange-600 dark:hover:text-orange-400 transition-colors"
                    >
                      {item.label}
                    </button>
                    {onToggleFavorite && (
                      <button
                        type="button"
                        onClick={() => onToggleFavorite(item)}
                        aria-label={`Remove ${item.label} from favorites`}
                        className="p-0.5 text-zinc-400 hover:text-zinc-700 dark:hover:text-zinc-200 transition-colors"
                      >
                        <X className="w-3 h-3" />
                      </button>
                    )}
                  </div>
                ))}
              </div>
            )}
          </SectionCard>

          <SectionCard
            title="Recently Viewed"
            description="Resume where you left off across views and guides"
            icon={Clock}
            variant="neutral"
          >
            {recentItems.length === 0 ? (
              <p className="text-xs text-zinc-500 dark:text-zinc-400">
                Views, projects, and documentation guides you open appear here automatically.
              </p>
            ) : (
              <div className="flex flex-wrap gap-2">
                {recentItems.slice(0, 6).map((item) => (
                  <button
                    key={item.id}
                    type="button"
                    onClick={() =>
                      item.docPath && onOpenDoc ? onOpenDoc(item.docPath) : onNavigate(item.targetTab)
                    }
                    className="inline-flex items-center gap-1.5 rounded-lg border border-zinc-200 dark:border-zinc-800 bg-zinc-50/80 dark:bg-zinc-950/60 px-2.5 py-1.5 text-xs font-medium text-zinc-700 dark:text-zinc-200 hover:border-zinc-300 dark:hover:border-zinc-700 hover:text-zinc-950 dark:hover:text-white transition-colors"
                  >
                    <span>{item.label}</span>
                    <span className="text-[10px] font-mono tabular-nums text-zinc-400 dark:text-zinc-500">
                      {formatRelativeTime(new Date(item.timestamp).toISOString())}
                    </span>
                  </button>
                ))}
              </div>
            )}
          </SectionCard>
        </div>
      )}

      {/* Prominent Documentation & Help Section on Main Dashboard */}
      <SectionCard
        title="Documentation & Help Center"
        description="Learn ClareOS architecture, configure settings safely, follow step-by-step tutorials, and diagnose issues."
        icon={BookOpen}
        variant="neutral"
        actions={
          <Button
            variant="outline"
            size="sm"
            onClick={() => (onOpenDoc ? onOpenDoc('README.md') : onNavigate('docs'))}
          >
            <BookOpen className="w-3.5 h-3.5" aria-hidden="true" />
            <span>Open Full Documentation</span>
          </Button>
        }
      >
        <div className="grid grid-cols-1 md:grid-cols-2 xl:grid-cols-3 gap-4">
          {DOC_HUB_CATEGORIES.map((cat) => {
            const Icon = HUB_ICON_MAP[cat.iconKey] || BookOpen;
            const variant = cat.accent as CardVariant;
            const docFavId = `doc:${cat.docPath}`;
            return (
              <Card key={cat.id} variant="compact" padding="sm" className="flex flex-col justify-between gap-3">
                <div className="space-y-2.5">
                  <div className="flex items-start justify-between gap-2">
                    <div className="flex items-center gap-2.5 min-w-0">
                      <span
                        className={`w-7 h-7 rounded-md flex items-center justify-center shrink-0 ${ICON_BADGE_CLASSES[variant]}`}
                        aria-hidden="true"
                      >
                        <Icon className="w-3.5 h-3.5" />
                      </span>
                      <button
                        type="button"
                        onClick={() => (onOpenDoc ? onOpenDoc(cat.docPath) : onNavigate('docs'))}
                        className="text-left text-xs font-semibold text-zinc-950 dark:text-zinc-50 hover:text-orange-600 dark:hover:text-orange-400 transition-colors leading-snug"
                      >
                        {cat.title}
                      </button>
                    </div>
                    {onToggleFavorite && (
                      <button
                        type="button"
                        aria-label={isPinned(docFavId) ? `Unpin ${cat.title}` : `Pin ${cat.title}`}
                        onClick={() =>
                          onToggleFavorite({
                            id: docFavId,
                            kind: 'doc',
                            label: cat.title,
                            targetTab: 'docs',
                            docPath: cat.docPath,
                          })
                        }
                        className={`p-1 rounded transition-colors shrink-0 ${
                          isPinned(docFavId)
                            ? 'text-orange-500'
                            : 'text-zinc-400 hover:text-orange-500'
                        }`}
                      >
                        <Star className={`w-3.5 h-3.5 ${isPinned(docFavId) ? 'fill-current' : ''}`} />
                      </button>
                    )}
                  </div>
                  <p className="text-[11px] text-zinc-600 dark:text-zinc-400 leading-relaxed">
                    {cat.description}
                  </p>
                </div>

                <div className="flex flex-wrap items-center gap-1.5 pt-2 border-t border-zinc-200/75 dark:border-zinc-800">
                  {cat.highlights.map((hl) => (
                    <button
                      key={hl.docPath}
                      type="button"
                      onClick={() => (onOpenDoc ? onOpenDoc(hl.docPath, hl.anchor ?? null) : onNavigate('docs'))}
                      className="text-[11px] font-medium px-2 py-1 rounded-md bg-white dark:bg-zinc-900 border border-zinc-200/90 dark:border-zinc-800 text-zinc-700 dark:text-zinc-300 hover:border-zinc-300 dark:hover:border-zinc-700 hover:text-zinc-950 dark:hover:text-white transition-colors"
                    >
                      {hl.label}
                    </button>
                  ))}
                </div>
              </Card>
            );
          })}
        </div>
      </SectionCard>

      {/* Connected Accounts Summary Table */}
      <SectionCard
        title="Cloudflare Accounts"
        description={`${accounts.length} configured account(s) across API Token and OAuth connections`}
        icon={Cloud}
        variant="neutral"
        noPadding
        actions={
          <button
            type="button"
            onClick={() => onNavigate('accounts')}
            className="text-xs font-medium text-orange-600 dark:text-orange-400 hover:underline whitespace-nowrap shrink-0"
          >
            Manage Accounts
          </button>
        }
      >
        {accounts.length === 0 ? (
          <EmptyState
            icon={Cloud}
            title="No Cloudflare accounts connected yet"
            description="Connect your first Cloudflare account using an API Token or Cloudflare OAuth to synchronize existing Workers and enable multi-account deployments."
            action={
              <Button variant="primary" size="md" onClick={() => onNavigate('accounts')}>
                Connect Cloudflare Account
              </Button>
            }
          />
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left border-collapse">
              <thead>
                <tr className="border-b border-zinc-200 dark:border-zinc-800 bg-zinc-50/80 dark:bg-zinc-950/60 text-xs font-medium text-zinc-500 dark:text-zinc-400">
                  <th className="py-2.5 px-3 sm:py-3 sm:px-4">Account Name</th>
                  <th className="hidden lg:table-cell py-3 px-4">Account ID</th>
                  <th className="hidden md:table-cell py-3 px-4">Auth Type</th>
                  <th className="py-2.5 px-3 sm:py-3 sm:px-4">Status</th>
                  <th className="hidden sm:table-cell py-3 px-4">Last Sync</th>
                  <th className="py-2.5 px-3 sm:py-3 sm:px-4 text-right">Workers</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-zinc-100 dark:divide-zinc-800/80 text-xs">
                {accounts.slice(0, 8).map((acct) => (
                  <tr
                    key={acct.id}
                    onClick={() => onNavigate('accounts')}
                    className="hover:bg-zinc-50/90 dark:hover:bg-zinc-800/40 transition-colors cursor-pointer"
                  >
                    <td className="py-2.5 px-3 sm:py-3 sm:px-4 min-w-0">
                      <div className="font-semibold text-zinc-950 dark:text-zinc-50 truncate">
                        {acct.alias ? `${acct.alias} · ${acct.accountName}` : acct.accountName}
                      </div>
                      <div className="md:hidden text-[11px] font-mono text-zinc-500 dark:text-zinc-400 mt-0.5 truncate">
                        {acct.authType === 'api_token' ? 'API Token' : 'OAuth 2.0'} · {formatRelativeTime(acct.lastSyncedAt)}
                      </div>
                    </td>
                    <td className="hidden lg:table-cell py-3 px-4 font-mono tabular-nums text-zinc-500 dark:text-zinc-400 whitespace-nowrap">
                      {acct.cfAccountId}
                    </td>
                    <td className="hidden md:table-cell py-3 px-4 text-zinc-600 dark:text-zinc-300 whitespace-nowrap">
                      {acct.authType === 'api_token' ? 'API Token' : 'OAuth 2.0'}
                    </td>
                    <td className="py-2.5 px-3 sm:py-3 sm:px-4">
                      <StatusIndicator status={acct.status} />
                    </td>
                    <td className="hidden sm:table-cell py-3 px-4 font-mono tabular-nums text-zinc-500 dark:text-zinc-400 whitespace-nowrap">
                      {formatRelativeTime(acct.lastSyncedAt)}
                    </td>
                    <td className="py-2.5 px-3 sm:py-3 sm:px-4 text-right font-mono tabular-nums font-semibold text-zinc-950 dark:text-zinc-50">
                      {acct.workerCount}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </SectionCard>

      {/* Recent Deployment Activity */}
      <SectionCard
        title="Recent Deployment Activity"
        description="Latest per-account deployment executions and queue states"
        icon={Rocket}
        variant="neutral"
        noPadding
        actions={
          <button
            type="button"
            onClick={() => onNavigate('history')}
            className="text-xs font-medium text-orange-600 dark:text-orange-400 hover:underline whitespace-nowrap shrink-0"
          >
            View History
          </button>
        }
      >
        {deployments.length === 0 ? (
          <EmptyState
            icon={Rocket}
            title="No deployments executed yet"
            description="Create a Worker project and launch a deployment batch to track per-account execution progress here."
            action={
              <Button variant="outline" size="md" onClick={() => onNavigate('deployments')}>
                Open Deployments
              </Button>
            }
          />
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left border-collapse">
              <thead>
                <tr className="border-b border-zinc-200 dark:border-zinc-800 bg-zinc-50/80 dark:bg-zinc-950/60 text-xs font-medium text-zinc-500 dark:text-zinc-400">
                  <th className="py-2.5 px-3 sm:py-3 sm:px-4">Project / Script</th>
                  <th className="hidden md:table-cell py-3 px-4">Target Account</th>
                  <th className="hidden lg:table-cell py-3 px-4">Mode</th>
                  <th className="py-2.5 px-3 sm:py-3 sm:px-4">Status</th>
                  <th className="hidden sm:table-cell py-3 px-4 text-right">Duration</th>
                  <th className="hidden sm:table-cell py-3 px-4 text-right">Queued</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-zinc-100 dark:divide-zinc-800/80 text-xs">
                {deployments.slice(0, 8).map((job) => (
                  <tr
                    key={job.id}
                    onClick={() => onNavigate('deployments')}
                    className="hover:bg-zinc-50/90 dark:hover:bg-zinc-800/40 transition-colors cursor-pointer"
                  >
                    <td className="py-2.5 px-3 sm:py-3 sm:px-4 min-w-0">
                      <div className="font-semibold text-zinc-950 dark:text-zinc-50 truncate">
                        {job.target_script_name}
                      </div>
                      <div className="text-zinc-500 dark:text-zinc-400 truncate">
                        {job.project_name} · {job.environment_name}
                      </div>
                      <div className="md:hidden text-[11px] font-mono text-zinc-400 dark:text-zinc-500 mt-0.5 truncate">
                        {job.account_name} · {formatRelativeTime(job.created_at)}
                      </div>
                    </td>
                    <td className="hidden md:table-cell py-3 px-4 text-zinc-700 dark:text-zinc-300 whitespace-nowrap">
                      {job.account_name}
                    </td>
                    <td className="hidden lg:table-cell py-3 px-4 font-mono text-zinc-600 dark:text-zinc-400 whitespace-nowrap">
                      {job.mode}
                    </td>
                    <td className="py-2.5 px-3 sm:py-3 sm:px-4">
                      <StatusIndicator status={job.status} />
                    </td>
                    <td className="hidden sm:table-cell py-3 px-4 text-right font-mono tabular-nums text-zinc-600 dark:text-zinc-400 whitespace-nowrap">
                      {job.duration_ms ? `${job.duration_ms} ms` : '—'}
                    </td>
                    <td className="hidden sm:table-cell py-3 px-4 text-right font-mono tabular-nums text-zinc-500 dark:text-zinc-400 whitespace-nowrap">
                      {formatRelativeTime(job.created_at)}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </SectionCard>
    </div>
  );
}

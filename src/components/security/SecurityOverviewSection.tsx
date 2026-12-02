import { ArrowRight, Info, ShieldAlert, ShieldCheck } from 'lucide-react';
import { formatDateTime } from '../../lib/api';
import type { SecurityCenterSection, SecurityPostureReport } from '../../types/api';
import { StatusIndicator } from '../StatusIndicator';
import { Button } from '../ui/Button';
import { Card } from '../ui/Card';
import { EmptyState } from '../ui/EmptyState';
import { FeedbackBanner } from '../ui/FeedbackBanner';

interface SecurityOverviewSectionProps {
  posture: SecurityPostureReport | null;
  loading: boolean;
  onSelectSection: (section: SecurityCenterSection) => void;
  onRefresh: () => void;
}

export function SecurityOverviewSection({
  posture,
  loading,
  onSelectSection,
  onRefresh,
}: SecurityOverviewSectionProps) {
  if (!posture) {
    return (
      <Card padding="none">
        <EmptyState
          icon={ShieldCheck}
          title={loading ? 'Evaluating security posture...' : 'Security posture not loaded yet'}
          description="Select a connected Cloudflare account and optional zone to inspect live WAF, IP firewall, security event telemetry, Zero Trust Access, and Turnstile protection."
          action={
            <Button variant="outline" size="sm" onClick={onRefresh} disabled={loading}>
              Refresh Posture
            </Button>
          }
        />
      </Card>
    );
  }

  return (
    <div className="space-y-5 text-xs">
      <Card padding="md" className="space-y-3">
        <div className="flex flex-wrap items-start justify-between gap-3">
          <div className="space-y-1">
            <div className="flex flex-wrap items-center gap-2">
              <h2 className="text-sm font-semibold text-zinc-950 dark:text-zinc-50">
                Overall Protection Posture
              </h2>
              <StatusIndicator status={posture.overallStatus} />
            </div>
            <p className="text-zinc-500 dark:text-zinc-400">
              Account: <span className="font-medium text-zinc-800 dark:text-zinc-200">{posture.account.accountName}</span>
              {posture.zone ? (
                <>
                  {' '}· Zone: <span className="font-mono text-zinc-800 dark:text-zinc-200">{posture.zone.name}</span>
                </>
              ) : (
                ' · No Cloudflare zone selected'
              )}
              {' '}· Checked {formatDateTime(posture.checkedAt)}
            </p>
          </div>
          <div className="inline-flex items-center gap-1.5 text-[11px] text-zinc-500 dark:text-zinc-400">
            <Info className="w-3.5 h-3.5 shrink-0" aria-hidden="true" />
            <span>Statuses reflect live Cloudflare configuration and verified policies only.</span>
          </div>
        </div>

        <details className="rounded-lg border border-zinc-200/80 dark:border-zinc-800 bg-zinc-50/70 dark:bg-zinc-950/60 px-3 py-2">
          <summary className="cursor-pointer font-medium text-zinc-700 dark:text-zinc-300 select-none">
            Technical capability summary (Cloudflare API scopes)
          </summary>
          <div className="mt-2 grid grid-cols-2 sm:grid-cols-5 gap-2 pt-2 border-t border-zinc-200/70 dark:border-zinc-800">
            <div>
              <div className="text-zinc-400">WAF Rulesets</div>
              <div className="font-mono font-medium">{posture.capabilities.wafAvailable ? 'Available' : 'Unavailable'}</div>
            </div>
            <div>
              <div className="text-zinc-400">IP Access Rules</div>
              <div className="font-mono font-medium">{posture.capabilities.firewallRulesAvailable ? 'Available' : 'Unavailable'}</div>
            </div>
            <div>
              <div className="text-zinc-400">Security Events</div>
              <div className="font-mono font-medium">{posture.capabilities.securityEventsAvailable ? 'Available' : 'Unavailable'}</div>
            </div>
            <div>
              <div className="text-zinc-400">Zero Trust Access</div>
              <div className="font-mono font-medium">{posture.capabilities.accessAvailable ? 'Available' : 'Unavailable'}</div>
            </div>
            <div>
              <div className="text-zinc-400">Turnstile</div>
              <div className="font-mono font-medium">{posture.capabilities.turnstileAvailable ? 'Available' : 'Unavailable'}</div>
            </div>
          </div>
        </details>
      </Card>

      <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-4">
        {posture.pillars.map((pillar) => (
          <Card key={pillar.key} padding="md" className="flex flex-col justify-between gap-4">
            <div className="space-y-2">
              <div className="flex items-start justify-between gap-2">
                <h3 className="text-sm font-semibold text-zinc-950 dark:text-zinc-50">{pillar.title}</h3>
                <StatusIndicator status={pillar.status} compact />
              </div>
              <p className="font-medium text-zinc-800 dark:text-zinc-200">{pillar.summary}</p>
              <p className="text-zinc-500 dark:text-zinc-400 leading-relaxed">{pillar.detail}</p>
            </div>
            {pillar.nextActionLabel && (
              <div className="pt-2 border-t border-zinc-100 dark:border-zinc-800/80 flex justify-end">
                <Button
                  variant="outline"
                  size="xs"
                  onClick={() => onSelectSection(pillar.targetSection)}
                >
                  <span>{pillar.nextActionLabel}</span>
                  <ArrowRight className="w-3 h-3" aria-hidden="true" />
                </Button>
              </div>
            )}
          </Card>
        ))}
      </div>

      {posture.nextSteps.length > 0 ? (
        <Card padding="md" className="space-y-3">
          <div className="flex items-center gap-2">
            <ShieldAlert className="w-4 h-4 text-amber-600 dark:text-amber-400" aria-hidden="true" />
            <h3 className="text-sm font-semibold text-zinc-950 dark:text-zinc-50">Recommended Next Steps</h3>
          </div>
          <div className="divide-y divide-zinc-100 dark:divide-zinc-800/80 border border-zinc-200 dark:border-zinc-800 rounded-xl">
            {posture.nextSteps.map((step, idx) => (
              <div key={`${step.section}-${idx}`} className="p-3 flex flex-wrap items-center justify-between gap-3">
                <div className="space-y-0.5">
                  <div className="font-medium text-zinc-950 dark:text-zinc-50">{step.title}</div>
                  <div className="text-zinc-500 dark:text-zinc-400">{step.reason}</div>
                </div>
                <Button variant="secondary" size="xs" onClick={() => onSelectSection(step.section)}>
                  Configure
                </Button>
              </div>
            ))}
          </div>
        </Card>
      ) : (
        <FeedbackBanner
          variant="success"
          message="All inspectable security layers on the selected scope have active configuration."
        />
      )}
    </div>
  );
}

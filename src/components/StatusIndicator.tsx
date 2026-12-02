import {
  AlertCircle,
  AlertTriangle,
  Ban,
  CheckCircle2,
  Clock,
  HelpCircle,
  Loader2,
  RefreshCw,
} from 'lucide-react';

interface StatusIndicatorProps {
  status: string;
  compact?: boolean;
}

export function StatusIndicator({ status, compact = false }: StatusIndicatorProps) {
  const normalized = status.trim().toLowerCase();

  let toneClass =
    'bg-zinc-50 dark:bg-zinc-900 text-zinc-700 dark:text-zinc-300 border-zinc-200/90 dark:border-zinc-800';
  let iconClass = 'text-zinc-500 dark:text-zinc-400';
  let dotClass = 'bg-zinc-400 dark:bg-zinc-500';
  let Icon = HelpCircle;
  let spin = false;
  let useDot = false;

  if (
    normalized === 'connected' ||
    normalized === 'success' ||
    normalized === 'succeeded' ||
    normalized === 'completed' ||
    normalized === 'active' ||
    normalized === 'healthy' ||
    normalized === 'verified' ||
    normalized === 'enabled' ||
    normalized === 'protected' ||
    normalized === 'allow' ||
    normalized === 'whitelist' ||
    normalized === 'available'
  ) {
    toneClass =
      'bg-emerald-50/60 dark:bg-emerald-950/35 text-emerald-700 dark:text-emerald-300 border-emerald-200/80 dark:border-emerald-900/70';
    iconClass = 'text-emerald-600 dark:text-emerald-400';
    dotClass = 'bg-emerald-500';
    Icon = CheckCircle2;
    useDot = true;
  } else if (
    normalized === 'failed' ||
    normalized === 'error' ||
    normalized === 'failure' ||
    normalized === 'denied' ||
    normalized === 'deny' ||
    normalized === 'block' ||
    normalized === 'unhealthy' ||
    normalized === 'revoked' ||
    normalized === 'configuration_error' ||
    normalized === 'configuration error'
  ) {
    toneClass =
      'bg-rose-50/70 dark:bg-rose-950/35 text-rose-700 dark:text-rose-300 border-rose-200/80 dark:border-rose-900/70';
    iconClass = 'text-rose-600 dark:text-rose-400';
    dotClass = 'bg-rose-500';
    Icon = AlertCircle;
    useDot = true;
  } else if (
    normalized === 'running' ||
    normalized === 'validating' ||
    normalized === 'syncing' ||
    normalized === 'deploying proxy' ||
    normalized === 'configuring route' ||
    normalized === 'configuring dns' ||
    normalized === 'verifying' ||
    normalized === 'in progress'
  ) {
    toneClass =
      'bg-orange-50/70 dark:bg-orange-950/35 text-orange-700 dark:text-orange-300 border-orange-200/80 dark:border-orange-900/70';
    iconClass = 'text-orange-600 dark:text-orange-400';
    Icon = Loader2;
    spin = true;
  } else if (normalized === 'retrying') {
    toneClass =
      'bg-orange-50/70 dark:bg-orange-950/35 text-orange-700 dark:text-orange-300 border-orange-200/80 dark:border-orange-900/70';
    iconClass = 'text-orange-600 dark:text-orange-400';
    Icon = RefreshCw;
  } else if (
    normalized === 'warning' ||
    normalized === 'partial' ||
    normalized === 'partially_configured' ||
    normalized === 'partially configured' ||
    normalized === 'managed_challenge' ||
    normalized === 'js_challenge' ||
    normalized === 'challenge' ||
    normalized === 'bypass' ||
    normalized === 'external change' ||
    normalized === 'needs_reauth' ||
    normalized === 'expiring'
  ) {
    toneClass =
      'bg-amber-50/70 dark:bg-amber-950/35 text-amber-800 dark:text-amber-300 border-amber-200/80 dark:border-amber-900/70';
    iconClass = 'text-amber-600 dark:text-amber-400';
    Icon = AlertTriangle;
  } else if (
    normalized === 'queued' ||
    normalized === 'pending' ||
    normalized === 'expired' ||
    normalized === 'draft' ||
    normalized === 'paused'
  ) {
    toneClass =
      'bg-amber-50/50 dark:bg-amber-950/25 text-amber-700 dark:text-amber-300 border-amber-200/75 dark:border-amber-900/60';
    iconClass = 'text-amber-600 dark:text-amber-400';
    Icon = Clock;
  } else if (
    normalized === 'cancelled' ||
    normalized === 'disconnected' ||
    normalized === 'disabled' ||
    normalized === 'removed' ||
    normalized === 'deleted' ||
    normalized === 'deleted remotely' ||
    normalized === 'not_configured' ||
    normalized === 'not configured'
  ) {
    toneClass =
      'bg-zinc-100/80 dark:bg-zinc-900 text-zinc-600 dark:text-zinc-400 border-zinc-200/90 dark:border-zinc-800';
    iconClass = 'text-zinc-400 dark:text-zinc-500';
    Icon = Ban;
  } else if (normalized === 'unknown' || normalized === 'unavailable') {
    toneClass =
      'bg-zinc-100/80 dark:bg-zinc-900 text-zinc-600 dark:text-zinc-400 border-zinc-200/90 dark:border-zinc-800';
    iconClass = 'text-zinc-400 dark:text-zinc-500';
    Icon = HelpCircle;
  }

  const displayStatus =
    normalized === 'partially_configured'
      ? 'Partially configured'
      : normalized === 'not_configured'
        ? 'Not configured'
        : normalized === 'configuration_error'
          ? 'Configuration error'
          : normalized === 'protected'
            ? 'Protected'
            : normalized === 'unavailable'
              ? 'Unavailable'
              : status;

  return (
    <span
      className={`inline-flex items-center gap-1.5 rounded-md border font-medium whitespace-nowrap ${
        compact ? 'px-1.5 py-0.5 text-[11px]' : 'px-2 py-0.5 text-[11px]'
      } ${toneClass}`}
    >
      {useDot ? (
        <span className={`w-1.5 h-1.5 rounded-full shrink-0 ${dotClass}`} aria-hidden="true" />
      ) : (
        <Icon className={`w-3 h-3 shrink-0 ${iconClass} ${spin ? 'animate-spin' : ''}`} aria-hidden="true" />
      )}
      <span>{displayStatus}</span>
    </span>
  );
}

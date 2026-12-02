import type { ReactNode } from 'react';
import { AlertCircle, AlertTriangle, CheckCircle2, Info, X } from 'lucide-react';

interface FeedbackBannerProps {
  variant?: 'success' | 'error' | 'warning' | 'info';
  title?: string;
  message: string;
  onDismiss?: () => void;
  action?: ReactNode;
}

export function FeedbackBanner({
  variant = 'info',
  title,
  message,
  onDismiss,
  action,
}: FeedbackBannerProps) {
  const styles =
    variant === 'success'
      ? 'border-emerald-200/90 dark:border-emerald-800/60 bg-emerald-50/70 dark:bg-emerald-950/35 text-emerald-900 dark:text-emerald-200'
      : variant === 'error'
        ? 'border-red-200/90 dark:border-red-800/60 bg-red-50/70 dark:bg-red-950/35 text-red-900 dark:text-red-200'
        : variant === 'warning'
          ? 'border-amber-200/90 dark:border-amber-800/60 bg-amber-50/70 dark:bg-amber-950/35 text-amber-900 dark:text-amber-200'
          : 'border-zinc-200 dark:border-zinc-800 bg-zinc-50/90 dark:bg-zinc-900/90 text-zinc-900 dark:text-zinc-200';

  const Icon =
    variant === 'success'
      ? CheckCircle2
      : variant === 'error'
        ? AlertCircle
        : variant === 'warning'
          ? AlertTriangle
          : Info;

  return (
    <div
      role={variant === 'error' || variant === 'warning' ? 'alert' : 'status'}
      className={`rounded-lg border px-4 py-3 text-xs flex flex-wrap items-center justify-between gap-3 ${styles}`}
    >
      <div className="flex items-start gap-2.5 min-w-0 flex-1">
        <Icon className="w-4 h-4 shrink-0 mt-0.5" aria-hidden="true" />
        <div className="min-w-0 space-y-0.5">
          {title && <div className="font-semibold">{title}</div>}
          <p className="leading-relaxed break-words opacity-95">{message}</p>
        </div>
      </div>
      {(action || onDismiss) && (
        <div className="flex items-center gap-2 shrink-0">
          {action}
          {onDismiss && (
            <button
              type="button"
              onClick={onDismiss}
              aria-label="Dismiss message"
              className="p-1 rounded-md hover:bg-black/5 dark:hover:bg-white/10 text-current opacity-75 hover:opacity-100 transition-opacity"
            >
              <X className="w-3.5 h-3.5" />
            </button>
          )}
        </div>
      )}
    </div>
  );
}

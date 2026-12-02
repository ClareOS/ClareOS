import type { LucideIcon } from 'lucide-react';
import type { ReactNode } from 'react';

export type CardVariant =
  | 'neutral'
  | 'elevated'
  | 'interactive'
  | 'compact'
  | 'primary'
  | 'blue'
  | 'indigo'
  | 'violet'
  | 'cyan'
  | 'teal'
  | 'emerald'
  | 'amber'
  | 'orange'
  | 'pink'
  | 'rose';

const NEUTRAL_SURFACE =
  'bg-white dark:bg-zinc-900/90 border-zinc-200/90 dark:border-zinc-800 shadow-card';

const VARIANT_SURFACE_CLASSES: Record<CardVariant, string> = {
  neutral: NEUTRAL_SURFACE,
  elevated:
    'bg-white dark:bg-zinc-900 border-zinc-200 dark:border-zinc-800 shadow-card-hover',
  interactive:
    'bg-white dark:bg-zinc-900/90 border-zinc-200/90 dark:border-zinc-800 shadow-card hover:border-zinc-300 dark:hover:border-zinc-700 hover:bg-zinc-50/60 dark:hover:bg-zinc-900 transition-colors duration-150',
  compact:
    'bg-zinc-50/90 dark:bg-zinc-950/75 border-zinc-200/80 dark:border-zinc-800/80',
  primary:
    'bg-white dark:bg-zinc-900/95 border-orange-200/90 dark:border-orange-500/30 shadow-card',
  blue: NEUTRAL_SURFACE,
  indigo: NEUTRAL_SURFACE,
  violet: NEUTRAL_SURFACE,
  cyan: NEUTRAL_SURFACE,
  teal: NEUTRAL_SURFACE,
  emerald:
    'bg-white dark:bg-zinc-900/90 border-emerald-200/90 dark:border-emerald-900/60 shadow-card',
  amber:
    'bg-white dark:bg-zinc-900/90 border-amber-200/90 dark:border-amber-900/60 shadow-card',
  orange:
    'bg-white dark:bg-zinc-900/90 border-zinc-200/90 dark:border-zinc-800 shadow-card',
  pink: NEUTRAL_SURFACE,
  rose:
    'bg-white dark:bg-zinc-900/90 border-rose-200/90 dark:border-rose-900/60 shadow-card',
};

const NEUTRAL_ICON_BADGE =
  'bg-zinc-100/90 dark:bg-zinc-800/90 text-zinc-600 dark:text-zinc-300 ring-1 ring-zinc-200/70 dark:ring-zinc-700/70';

export const ICON_BADGE_CLASSES: Record<CardVariant, string> = {
  neutral: NEUTRAL_ICON_BADGE,
  elevated: NEUTRAL_ICON_BADGE,
  interactive:
    'bg-orange-50 dark:bg-orange-500/15 text-orange-600 dark:text-orange-400 ring-1 ring-orange-200/80 dark:ring-orange-500/30',
  compact:
    'bg-white dark:bg-zinc-900 text-zinc-600 dark:text-zinc-300 ring-1 ring-zinc-200/80 dark:ring-zinc-800',
  primary:
    'bg-orange-50 dark:bg-orange-500/15 text-orange-600 dark:text-orange-400 ring-1 ring-orange-200/80 dark:ring-orange-500/30',
  blue: NEUTRAL_ICON_BADGE,
  indigo: NEUTRAL_ICON_BADGE,
  violet: NEUTRAL_ICON_BADGE,
  cyan: NEUTRAL_ICON_BADGE,
  teal: NEUTRAL_ICON_BADGE,
  emerald:
    'bg-emerald-50 dark:bg-emerald-500/15 text-emerald-600 dark:text-emerald-400 ring-1 ring-emerald-200/80 dark:ring-emerald-500/30',
  amber:
    'bg-amber-50 dark:bg-amber-500/15 text-amber-600 dark:text-amber-400 ring-1 ring-amber-200/80 dark:ring-amber-500/30',
  orange:
    'bg-orange-50 dark:bg-orange-500/15 text-orange-600 dark:text-orange-400 ring-1 ring-orange-200/80 dark:ring-orange-500/30',
  pink: NEUTRAL_ICON_BADGE,
  rose:
    'bg-rose-50 dark:bg-rose-500/15 text-rose-600 dark:text-rose-400 ring-1 ring-rose-200/80 dark:ring-rose-500/30',
};

const VALUE_COLOR_CLASSES: Record<CardVariant, string> = {
  neutral: 'text-zinc-950 dark:text-zinc-50',
  elevated: 'text-zinc-950 dark:text-zinc-50',
  interactive: 'text-zinc-950 dark:text-zinc-50',
  compact: 'text-zinc-950 dark:text-zinc-50',
  primary: 'text-zinc-950 dark:text-zinc-50',
  blue: 'text-zinc-950 dark:text-zinc-50',
  indigo: 'text-zinc-950 dark:text-zinc-50',
  violet: 'text-zinc-950 dark:text-zinc-50',
  cyan: 'text-zinc-950 dark:text-zinc-50',
  teal: 'text-zinc-950 dark:text-zinc-50',
  emerald: 'text-emerald-700 dark:text-emerald-300',
  amber: 'text-amber-700 dark:text-amber-300',
  orange: 'text-zinc-950 dark:text-zinc-50',
  pink: 'text-zinc-950 dark:text-zinc-50',
  rose: 'text-rose-700 dark:text-rose-300',
};

const METRIC_ICON_CLASSES: Record<CardVariant, string> = {
  neutral: 'text-zinc-400 dark:text-zinc-500',
  elevated: 'text-zinc-400 dark:text-zinc-500',
  interactive: 'text-orange-600 dark:text-orange-400',
  compact: 'text-zinc-400 dark:text-zinc-500',
  primary: 'text-orange-600 dark:text-orange-400',
  blue: 'text-zinc-400 dark:text-zinc-500',
  indigo: 'text-zinc-400 dark:text-zinc-500',
  violet: 'text-zinc-400 dark:text-zinc-500',
  cyan: 'text-zinc-400 dark:text-zinc-500',
  teal: 'text-zinc-400 dark:text-zinc-500',
  emerald: 'text-emerald-600 dark:text-emerald-400',
  amber: 'text-amber-600 dark:text-amber-400',
  orange: 'text-orange-600 dark:text-orange-400',
  pink: 'text-zinc-400 dark:text-zinc-500',
  rose: 'text-rose-600 dark:text-rose-400',
};

interface CardProps {
  variant?: CardVariant;
  padding?: 'none' | 'sm' | 'md' | 'lg';
  className?: string;
  children: ReactNode;
  onClick?: () => void;
}

const PADDING_MAP = {
  none: '',
  sm: 'p-3.5 sm:p-4',
  md: 'p-4 sm:p-5',
  lg: 'p-5 sm:p-6',
};

export function Card({
  variant = 'neutral',
  padding = 'md',
  className = '',
  children,
  onClick,
}: CardProps) {
  const interactiveHover = onClick
    ? 'cursor-pointer hover:border-zinc-300 dark:hover:border-zinc-700 hover:bg-zinc-50/70 dark:hover:bg-zinc-900 transition-colors duration-150 text-left'
    : '';
  const baseClass = `rounded-xl border ${VARIANT_SURFACE_CLASSES[variant]} ${PADDING_MAP[padding]} ${interactiveHover} ${className}`.trim();

  if (onClick) {
    return (
      <button type="button" onClick={onClick} className={`${baseClass} w-full`}>
        {children}
      </button>
    );
  }

  return <div className={baseClass}>{children}</div>;
}

interface MetricCardProps {
  label: string;
  value: string | number;
  variant?: CardVariant;
  icon?: LucideIcon;
  hint?: string;
  onClick?: () => void;
  className?: string;
}

export function MetricCard({
  label,
  value,
  variant = 'neutral',
  icon: Icon,
  hint,
  onClick,
  className = '',
}: MetricCardProps) {
  return (
    <Card
      variant={variant}
      padding="sm"
      onClick={onClick}
      className={`flex flex-col justify-between gap-2.5 min-h-[84px] sm:min-h-[94px] ${className}`}
    >
      <div className="flex items-center justify-between gap-2">
        <span className="text-[11px] sm:text-xs font-medium text-zinc-500 dark:text-zinc-400 leading-snug truncate">
          {label}
        </span>
        {Icon && (
          <Icon
            className={`w-4 h-4 shrink-0 ${METRIC_ICON_CLASSES[variant]}`}
            aria-hidden="true"
          />
        )}
      </div>
      <div className="space-y-0.5 min-w-0">
        <div
          className={`text-xl sm:text-2xl font-semibold font-mono tabular-nums tracking-tight leading-tight truncate ${VALUE_COLOR_CLASSES[variant]}`}
        >
          {value}
        </div>
        {hint && (
          <p className="text-[11px] text-zinc-500 dark:text-zinc-400 truncate pt-0.5">
            {hint}
          </p>
        )}
      </div>
    </Card>
  );
}

interface SectionCardProps {
  title: string;
  description?: string;
  icon?: LucideIcon;
  variant?: CardVariant;
  actions?: ReactNode;
  noPadding?: boolean;
  className?: string;
  children: ReactNode;
}

export function SectionCard({
  title,
  description,
  icon: Icon,
  variant = 'neutral',
  actions,
  noPadding = false,
  className = '',
  children,
}: SectionCardProps) {
  return (
    <section
      className={`rounded-xl border overflow-hidden ${VARIANT_SURFACE_CLASSES[variant]} ${className}`}
    >
      <div className="px-4 py-3.5 sm:px-5 sm:py-4 border-b border-zinc-200/80 dark:border-zinc-800/90 flex flex-wrap items-center justify-between gap-3">
        <div className="flex items-center gap-2.5 min-w-0">
          {Icon && (
            <span
              className={`w-7 h-7 rounded-lg flex items-center justify-center shrink-0 ${ICON_BADGE_CLASSES[variant]}`}
              aria-hidden="true"
            >
              <Icon className="w-3.5 h-3.5" />
            </span>
          )}
          <div className="min-w-0">
            <h2 className="text-sm font-semibold text-zinc-950 dark:text-zinc-50 leading-snug truncate">
              {title}
            </h2>
            {description && (
              <p className="text-xs text-zinc-500 dark:text-zinc-400 mt-0.5 leading-relaxed">
                {description}
              </p>
            )}
          </div>
        </div>
        {actions && <div className="flex flex-wrap items-center gap-2 shrink-0">{actions}</div>}
      </div>
      <div className={noPadding ? '' : 'p-4 sm:p-5'}>{children}</div>
    </section>
  );
}

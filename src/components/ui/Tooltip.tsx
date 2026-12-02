import type { ReactNode } from 'react';

interface TooltipProps {
  label: string;
  side?: 'right' | 'top' | 'bottom';
  enabled?: boolean;
  className?: string;
  children: ReactNode;
}

export function Tooltip({
  label,
  side = 'right',
  enabled = true,
  className = '',
  children,
}: TooltipProps) {
  if (!enabled) return <>{children}</>;

  const posClass =
    side === 'right'
      ? 'left-full top-1/2 -translate-y-1/2 ml-2'
      : side === 'top'
        ? 'bottom-full left-1/2 -translate-x-1/2 mb-2'
        : 'top-full left-1/2 -translate-x-1/2 mt-2';

  return (
    <div className={`relative group/tooltip inline-flex ${className}`}>
      {children}
      <span
        role="tooltip"
        className={`pointer-events-none opacity-0 group-hover/tooltip:opacity-100 group-focus-within/tooltip:opacity-100 transition-opacity duration-150 absolute z-50 ${posClass} px-2.5 py-1 rounded-md bg-zinc-900 dark:bg-zinc-100 text-white dark:text-zinc-900 text-[11px] font-medium whitespace-nowrap shadow-popover`}
      >
        {label}
      </span>
    </div>
  );
}

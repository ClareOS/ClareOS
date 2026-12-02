import { Monitor, Moon, Sun } from 'lucide-react';
import type { ThemePreference } from '../../lib/theme';

interface ThemeSwitcherProps {
  preference: ThemePreference;
  onChange: (next: ThemePreference) => void;
  variant?: 'segmented' | 'compact';
  iconOnly?: boolean;
  fullWidth?: boolean;
  showTitle?: boolean;
  className?: string;
}

const OPTIONS: Array<{ id: ThemePreference; label: string; icon: typeof Sun }> = [
  { id: 'light', label: 'Light', icon: Sun },
  { id: 'dark', label: 'Dark', icon: Moon },
  { id: 'system', label: 'System', icon: Monitor },
];

export function ThemeSwitcher({
  preference,
  onChange,
  variant = 'segmented',
  iconOnly = false,
  fullWidth = false,
  showTitle = true,
  className = '',
}: ThemeSwitcherProps) {
  if (variant === 'compact') {
    const nextMap: Record<ThemePreference, ThemePreference> = {
      light: 'dark',
      dark: 'system',
      system: 'light',
    };
    const nextPref = nextMap[preference];
    const CurrentIcon = preference === 'dark' ? Moon : preference === 'system' ? Monitor : Sun;

    return (
      <button
        type="button"
        onClick={() => onChange(nextPref)}
        aria-label={`Theme: ${preference}. Switch to ${nextPref} mode`}
        title={showTitle ? `Theme: ${preference[0].toUpperCase()}${preference.slice(1)} (click to switch)` : undefined}
        className={`${
          iconOnly ? 'w-9 h-9 justify-center' : 'min-h-[34px] px-2.5 py-1.5 gap-1.5'
        } inline-flex items-center rounded-lg border border-zinc-200/90 dark:border-zinc-800 bg-white dark:bg-zinc-900 text-xs font-medium text-zinc-700 dark:text-zinc-300 hover:bg-zinc-50 dark:hover:bg-zinc-800/80 hover:border-zinc-300 dark:hover:border-zinc-700 hover:text-zinc-950 dark:hover:text-white transition-colors shrink-0 ${className}`}
      >
        <CurrentIcon className="w-3.5 h-3.5 text-zinc-500 dark:text-zinc-400" aria-hidden="true" />
        {!iconOnly && <span className="hidden xl:inline capitalize">{preference}</span>}
      </button>
    );
  }

  return (
    <div
      role="radiogroup"
      aria-label="Theme preference"
      className={`${
        fullWidth ? 'grid grid-cols-3 w-full' : 'inline-flex items-center'
      } p-1 rounded-lg bg-zinc-100/90 dark:bg-zinc-900 border border-zinc-200/80 dark:border-zinc-800 gap-0.5 ${className}`}
    >
      {OPTIONS.map((opt) => {
        const Icon = opt.icon;
        const active = preference === opt.id;
        return (
          <button
            key={opt.id}
            type="button"
            role="radio"
            aria-checked={active}
            onClick={() => onChange(opt.id)}
            className={`min-h-[28px] inline-flex items-center justify-center gap-1 px-2 py-1 rounded-md text-[11px] sm:text-xs font-medium transition-colors whitespace-nowrap ${
              active
                ? 'bg-white dark:bg-zinc-800 text-zinc-950 dark:text-zinc-50 shadow-xs ring-1 ring-zinc-200/80 dark:ring-zinc-700/80'
                : 'text-zinc-600 dark:text-zinc-400 hover:text-zinc-900 dark:hover:text-zinc-200'
            }`}
          >
            <Icon
              className={`w-3.5 h-3.5 shrink-0 ${active ? 'text-orange-600 dark:text-orange-400' : ''}`}
              aria-hidden="true"
            />
            <span>{opt.label}</span>
          </button>
        );
      })}
    </div>
  );
}

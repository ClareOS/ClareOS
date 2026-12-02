import { Loader2 } from 'lucide-react';
import type { ButtonHTMLAttributes, ReactNode } from 'react';

export type ButtonVariant = 'primary' | 'secondary' | 'outline' | 'ghost' | 'danger' | 'warning';
export type ButtonSize = 'xs' | 'sm' | 'md' | 'lg';

interface ButtonProps extends ButtonHTMLAttributes<HTMLButtonElement> {
  variant?: ButtonVariant;
  size?: ButtonSize;
  loading?: boolean;
  children: ReactNode;
}

const VARIANT_CLASSES: Record<ButtonVariant, string> = {
  primary:
    'bg-orange-600 hover:bg-orange-500 active:bg-orange-700 dark:bg-orange-600 dark:hover:bg-orange-500 dark:active:bg-orange-700 text-white border border-orange-700/20 dark:border-orange-400/25 shadow-xs',
  secondary:
    'bg-zinc-100 hover:bg-zinc-200/80 active:bg-zinc-200 text-zinc-900 border border-zinc-200/90 dark:bg-zinc-800 dark:text-zinc-100 dark:hover:bg-zinc-700/80 dark:border-zinc-700 shadow-xs',
  outline:
    'bg-white dark:bg-zinc-900 border border-zinc-200/95 dark:border-zinc-800 text-zinc-700 dark:text-zinc-200 hover:bg-zinc-50 dark:hover:bg-zinc-800/70 hover:border-zinc-300 dark:hover:border-zinc-700 hover:text-zinc-950 dark:hover:text-white shadow-xs',
  ghost:
    'bg-transparent border border-transparent text-zinc-600 dark:text-zinc-400 hover:bg-zinc-100/90 dark:hover:bg-zinc-800/70 hover:text-zinc-950 dark:hover:text-zinc-100',
  danger:
    'bg-rose-600 hover:bg-rose-700 active:bg-rose-800 text-white border border-rose-700/20 shadow-xs',
  warning:
    'bg-amber-600 hover:bg-amber-700 active:bg-amber-800 text-white border border-amber-700/20 shadow-xs',
};

const SIZE_CLASSES: Record<ButtonSize, string> = {
  xs: 'min-h-[28px] px-2.5 py-1 text-[11px] rounded-md gap-1.5',
  sm: 'min-h-[34px] px-3 py-1.5 text-xs rounded-lg gap-1.5',
  md: 'min-h-[36px] px-3.5 py-2 text-xs rounded-lg gap-2',
  lg: 'min-h-[40px] px-4.5 py-2 text-sm rounded-lg gap-2',
};

export function Button({
  variant = 'outline',
  size = 'md',
  loading = false,
  disabled,
  className = '',
  children,
  type = 'button',
  ...rest
}: ButtonProps) {
  return (
    <button
      type={type}
      disabled={disabled || loading}
      className={`inline-flex items-center justify-center font-medium transition-colors duration-150 whitespace-nowrap shrink-0 disabled:opacity-50 disabled:cursor-not-allowed ${VARIANT_CLASSES[variant]} ${SIZE_CLASSES[size]} ${className}`.trim()}
      {...rest}
    >
      {loading && <Loader2 className="w-3.5 h-3.5 animate-spin shrink-0" aria-hidden="true" />}
      {children}
    </button>
  );
}

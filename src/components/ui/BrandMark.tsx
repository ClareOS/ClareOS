import { useState } from 'react';
import { Cloud } from 'lucide-react';

export const CLAREOS_LOGO_SRC = '/brand/clareos-logo.png';
export const CLAREOS_LIGHT_LOGO_SRC = '/assets/aistudio/clareos-light-logo_bb9695c6.png';
export const CLAREOS_DARK_LOGO_SRC = '/assets/aistudio/clareos-dark-logo_f64c9d70.png';
export const CLAREOS_WORDMARK_SRC = CLAREOS_LIGHT_LOGO_SRC;

interface BrandMarkProps {
  size?: 'sm' | 'md' | 'lg' | 'xl';
  className?: string;
}

const SIZE_CLASSES: Record<NonNullable<BrandMarkProps['size']>, string> = {
  sm: 'w-7 h-7 rounded-lg',
  md: 'w-8 h-8 rounded-lg',
  lg: 'w-10 h-10 rounded-xl',
  xl: 'w-12 h-12 rounded-2xl',
};

const ICON_CLASSES: Record<NonNullable<BrandMarkProps['size']>, string> = {
  sm: 'w-4 h-4',
  md: 'w-4 h-4',
  lg: 'w-5 h-5',
  xl: 'w-6 h-6',
};

export function BrandMark({ size = 'md', className = '' }: BrandMarkProps) {
  const [imgFailed, setImgFailed] = useState(false);

  if (imgFailed) {
    return (
      <div
        className={`${SIZE_CLASSES[size]} bg-gradient-to-br from-orange-600 to-amber-600 text-white flex items-center justify-center shrink-0 shadow-sm ${className}`}
        aria-hidden="true"
      >
        <Cloud className={ICON_CLASSES[size]} />
      </div>
    );
  }

  return (
    <img
      src={CLAREOS_LOGO_SRC}
      alt="ClareOS logo"
      width={1254}
      height={1254}
      referrerPolicy="no-referrer"
      onError={() => setImgFailed(true)}
      className={`${SIZE_CLASSES[size]} object-cover shrink-0 shadow-sm ring-1 ring-black/5 dark:ring-white/10 ${className}`}
    />
  );
}

interface BrandWordmarkProps {
  size?: 'xs' | 'sm' | 'md' | 'lg' | 'sidebar' | 'mobile-header' | 'mobile-drawer';
  className?: string;
  lightLogoClassName?: string;
  darkLogoClassName?: string;
}

const LIGHT_WORDMARK_SIZE_CLASSES: Record<NonNullable<BrandWordmarkProps['size']>, string> = {
  xs: 'h-5 sm:h-6 w-auto',
  sm: 'h-7 w-auto',
  md: 'h-9 sm:h-10 w-auto',
  lg: 'h-10 sm:h-12 w-auto',
  sidebar: 'h-[44px] w-auto max-w-[176px]',
  'mobile-header': 'h-8 sm:h-9 w-auto max-w-[148px] sm:max-w-[180px]',
  'mobile-drawer': 'h-10 w-auto max-w-[190px]',
};

const DARK_WORDMARK_SIZE_CLASSES: Record<NonNullable<BrandWordmarkProps['size']>, string> = {
  xs: 'h-6 sm:h-7 w-auto',
  sm: 'h-8 w-auto',
  md: 'h-11 sm:h-12 w-auto',
  lg: 'h-12 sm:h-14 w-auto',
  sidebar: 'h-[56px] w-auto max-w-[178px]',
  'mobile-header': 'h-[40px] sm:h-[44px] w-auto max-w-[152px] sm:max-w-[184px] -my-1',
  'mobile-drawer': 'h-[50px] w-auto max-w-[195px]',
};

export function BrandWordmark({
  size = 'md',
  className = '',
  lightLogoClassName,
  darkLogoClassName,
}: BrandWordmarkProps) {
  const [lightFailed, setLightFailed] = useState(false);
  const [darkFailed, setDarkFailed] = useState(false);

  const fallbackMarkSize =
    size === 'xs' || size === 'sm' || size === 'sidebar' || size === 'mobile-header' || size === 'mobile-drawer'
      ? 'sm'
      : 'md';

  if (lightFailed && darkFailed) {
    return (
      <div className={`inline-flex items-center gap-2.5 ${className}`}>
        <BrandMark size={fallbackMarkSize} />
        <span className="font-bold text-xl tracking-tight text-zinc-950 dark:text-white">Clare-OS</span>
      </div>
    );
  }

  return (
    <span className={`inline-flex items-center shrink-0 ${className}`}>
      {!lightFailed ? (
        <img
          src={CLAREOS_LIGHT_LOGO_SRC}
          alt="Clare-OS"
          width={953}
          height={262}
          referrerPolicy="no-referrer"
          onError={() => setLightFailed(true)}
          className={`${lightLogoClassName ?? LIGHT_WORDMARK_SIZE_CLASSES[size]} object-contain shrink-0 select-none bg-transparent block dark:hidden`}
        />
      ) : (
        <span className="inline-flex dark:hidden items-center gap-2">
          <BrandMark size={fallbackMarkSize} />
          <span className="font-bold text-lg tracking-tight text-zinc-950">Clare-OS</span>
        </span>
      )}

      {!darkFailed ? (
        <img
          src={CLAREOS_DARK_LOGO_SRC}
          alt="Clare-OS"
          width={2172}
          height={724}
          referrerPolicy="no-referrer"
          onError={() => setDarkFailed(true)}
          className={`${darkLogoClassName ?? DARK_WORDMARK_SIZE_CLASSES[size]} object-contain shrink-0 select-none bg-transparent hidden dark:block`}
        />
      ) : (
        <span className="hidden dark:inline-flex items-center gap-2">
          <BrandMark size={fallbackMarkSize} />
          <span className="font-bold text-lg tracking-tight text-white">Clare-OS</span>
        </span>
      )}
    </span>
  );
}

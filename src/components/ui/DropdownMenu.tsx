import { useEffect, useRef, useState, type ReactNode } from 'react';

interface DropdownMenuProps {
  trigger: (props: { open: boolean; toggle: () => void }) => ReactNode;
  align?: 'left' | 'right';
  widthClass?: string;
  children: (close: () => void) => ReactNode;
}

export function DropdownMenu({
  trigger,
  align = 'right',
  widthClass = 'w-60',
  children,
}: DropdownMenuProps) {
  const [open, setOpen] = useState(false);
  const containerRef = useRef<HTMLDivElement | null>(null);

  useEffect(() => {
    if (!open) return;
    const onPointerDown = (e: MouseEvent) => {
      if (containerRef.current && !containerRef.current.contains(e.target as Node)) {
        setOpen(false);
      }
    };
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === 'Escape') {
        setOpen(false);
      }
    };
    window.addEventListener('mousedown', onPointerDown);
    window.addEventListener('keydown', onKeyDown);
    return () => {
      window.removeEventListener('mousedown', onPointerDown);
      window.removeEventListener('keydown', onKeyDown);
    };
  }, [open]);

  return (
    <div ref={containerRef} className="relative inline-flex">
      {trigger({ open, toggle: () => setOpen((prev) => !prev) })}
      {open && (
        <div
          className={`absolute top-full mt-2 z-50 ${align === 'right' ? 'right-0' : 'left-0'} ${widthClass} max-w-[calc(100vw-1.5rem)] rounded-xl border border-zinc-200 dark:border-zinc-800 bg-white dark:bg-zinc-900 shadow-popover overflow-hidden`}
        >
          {children(() => setOpen(false))}
        </div>
      )}
    </div>
  );
}

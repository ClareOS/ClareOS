import { Search, X } from 'lucide-react';
import type { PaletteEntry } from './navigation';

interface CommandPaletteProps {
  open: boolean;
  query: string;
  activeIdx: number;
  entries: PaletteEntry[];
  onClose: () => void;
  onQueryChange: (q: string) => void;
  onActiveIdxChange: (idx: number) => void;
}

export function CommandPalette({
  open,
  query,
  activeIdx,
  entries,
  onClose,
  onQueryChange,
  onActiveIdxChange,
}: CommandPaletteProps) {
  if (!open) return null;

  return (
    <div
      role="dialog"
      aria-modal="true"
      aria-label="Quick command palette"
      className="fixed inset-0 z-50 bg-zinc-950/60 backdrop-blur-[2px] flex items-start justify-center pt-[10vh] p-4"
      onClick={onClose}
    >
      <div
        className="w-full max-w-xl bg-white dark:bg-zinc-900 border border-zinc-200 dark:border-zinc-800 rounded-xl overflow-hidden shadow-popover"
        onClick={(e) => e.stopPropagation()}
      >
        <div className="px-4 py-3 border-b border-zinc-200 dark:border-zinc-800 flex items-center gap-3">
          <Search className="w-4 h-4 text-zinc-400 dark:text-zinc-500 shrink-0" aria-hidden="true" />
          <input
            type="text"
            autoFocus
            aria-label="Search commands, views, settings, documentation, accounts, and projects"
            value={query}
            onChange={(e) => {
              onQueryChange(e.target.value);
              onActiveIdxChange(0);
            }}
            onKeyDown={(e) => {
              if (e.key === 'ArrowDown') {
                e.preventDefault();
                onActiveIdxChange(Math.min(Math.max(entries.length - 1, 0), activeIdx + 1));
              } else if (e.key === 'ArrowUp') {
                e.preventDefault();
                onActiveIdxChange(Math.max(0, activeIdx - 1));
              } else if (e.key === 'Enter' && entries[activeIdx]) {
                e.preventDefault();
                entries[activeIdx].onSelect();
              }
            }}
            placeholder="Search pages, settings, documentation, accounts, projects, or actions..."
            className="w-full bg-transparent text-sm text-zinc-950 dark:text-zinc-50 placeholder:text-zinc-400 focus:outline-none"
          />
          <button
            type="button"
            onClick={onClose}
            className="p-1 rounded-lg text-zinc-400 hover:text-zinc-700 dark:hover:text-zinc-200"
            aria-label="Close command palette"
          >
            <X className="w-4 h-4" />
          </button>
        </div>
        <div className="max-h-80 overflow-y-auto divide-y divide-zinc-100 dark:divide-zinc-800/80">
          {entries.length === 0 ? (
            <div className="py-10 text-center text-xs text-zinc-500">
              No matching views, settings, docs, or actions found.
            </div>
          ) : (
            entries.map((entry, idx) => {
              const selected = idx === activeIdx;
              return (
                <button
                  key={entry.id}
                  type="button"
                  onMouseEnter={() => onActiveIdxChange(idx)}
                  onClick={entry.onSelect}
                  className={`w-full px-4 py-2.5 text-left flex items-center justify-between gap-4 text-xs transition-colors ${
                    selected
                      ? 'bg-zinc-100 dark:bg-zinc-800 text-zinc-950 dark:text-zinc-50'
                      : 'hover:bg-zinc-50 dark:hover:bg-zinc-800/50'
                  }`}
                >
                  <div className="min-w-0">
                    <div className="font-medium text-zinc-950 dark:text-zinc-50 truncate">{entry.title}</div>
                    <div className="text-[11px] text-zinc-500 dark:text-zinc-400 truncate">
                      {entry.subtitle}
                    </div>
                  </div>
                  <span className="text-[11px] font-medium px-2 py-0.5 rounded bg-zinc-100 dark:bg-zinc-800 text-zinc-600 dark:text-zinc-300 border border-zinc-200/70 dark:border-zinc-700/70 whitespace-nowrap shrink-0">
                    {entry.category}
                  </span>
                </button>
              );
            })
          )}
        </div>
        <div className="px-4 py-2 bg-zinc-50 dark:bg-zinc-950/60 border-t border-zinc-200 dark:border-zinc-800 flex items-center justify-between text-[11px] text-zinc-500">
          <span>Use arrow keys to navigate · Enter to open · Ctrl/Cmd+B toggles sidebar</span>
          <span>Esc to close</span>
        </div>
      </div>
    </div>
  );
}

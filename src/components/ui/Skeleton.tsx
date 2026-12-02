export function Skeleton({ className = '' }: { className?: string }) {
  return (
    <div
      className={`animate-pulse rounded-md bg-zinc-200/75 dark:bg-zinc-800/80 ${className}`.trim()}
      aria-hidden="true"
    />
  );
}

export function TableSkeleton({ rows = 5, columns = 5 }: { rows?: number; columns?: number }) {
  return (
    <div className="p-5 space-y-3 animate-pulse" aria-busy="true" aria-label="Loading data">
      {Array.from({ length: rows }).map((_, r) => (
        <div key={r} className="grid gap-4" style={{ gridTemplateColumns: `repeat(${columns}, minmax(0, 1fr))` }}>
          {Array.from({ length: columns }).map((__, c) => (
            <div
              key={c}
              className={`h-4 rounded-md bg-zinc-200/75 dark:bg-zinc-800/80 ${
                c === 0 ? 'w-4/5' : c === columns - 1 ? 'w-1/2 ml-auto' : 'w-3/4'
              }`}
            />
          ))}
        </div>
      ))}
    </div>
  );
}

export function KpiGridSkeleton({ count = 4 }: { count?: number }) {
  return (
    <div className="grid grid-cols-2 lg:grid-cols-4 gap-4 animate-pulse" aria-busy="true" aria-label="Loading metrics">
      {Array.from({ length: count }).map((_, idx) => (
        <div
          key={idx}
          className="bg-white dark:bg-zinc-900 border border-zinc-200/90 dark:border-zinc-800 rounded-xl p-4 space-y-3"
        >
          <div className="h-3 w-24 rounded bg-zinc-200/80 dark:bg-zinc-800" />
          <div className="h-7 w-16 rounded bg-zinc-200/80 dark:bg-zinc-800" />
        </div>
      ))}
    </div>
  );
}

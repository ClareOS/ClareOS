import type React from 'react';
import { Suspense, lazy } from 'react';
import { Play, Sparkles, Table2, X } from 'lucide-react';
import { Button } from '../ui/Button';
import { SectionCard } from '../ui/Card';
import { Input } from '../ui/FormControls';

const CodeEditor = lazy(() => import('../CodeEditor').then((m) => ({ default: m.CodeEditor })));

interface D1ConsolePanelProps {
  database: { uuid: string; name: string };
  tables: Array<{ name: string; type: string; sql?: string }>;
  sql: string;
  onSqlChange: (sql: string) => void;
  queryLoading: boolean;
  onRunQuery: (sqlOverride?: string) => void;
  results: Array<{ results: Array<Record<string, unknown>>; meta?: Record<string, unknown> }> | null;
  canUseAi: boolean;
  aiSqlPrompt: string;
  onAiSqlPromptChange: (val: string) => void;
  aiSqlLoading: boolean;
  onAiSqlBuild: (e: React.FormEvent) => void;
  onClose: () => void;
}

export function D1ConsolePanel({
  database,
  tables,
  sql,
  onSqlChange,
  queryLoading,
  onRunQuery,
  results,
  canUseAi,
  aiSqlPrompt,
  onAiSqlPromptChange,
  aiSqlLoading,
  onAiSqlBuild,
  onClose,
}: D1ConsolePanelProps) {
  const firstQueryRows = results?.[0]?.results || [];
  const firstQueryCols = firstQueryRows.length > 0 ? Object.keys(firstQueryRows[0]) : [];

  return (
    <SectionCard
      title={`D1 SQL Console — ${database.name}`}
      description={database.uuid}
      icon={Table2}
      noPadding
      actions={
        <>
          <Button variant="primary" size="sm" onClick={() => onRunQuery()} loading={queryLoading}>
            <Play className="w-3.5 h-3.5" />
            <span>{queryLoading ? 'Executing...' : 'Execute SQL'}</span>
          </Button>
          <Button variant="ghost" size="sm" onClick={onClose} aria-label="Close D1 SQL console">
            <X className="w-4 h-4" />
          </Button>
        </>
      }
    >
      <div className="grid grid-cols-1 lg:grid-cols-12">
        <div className="lg:col-span-3 border-b lg:border-b-0 lg:border-r border-zinc-200 dark:border-zinc-800 bg-zinc-50/70 dark:bg-zinc-950/60 p-3.5 space-y-2 text-xs">
          <div className="font-semibold text-zinc-700 dark:text-zinc-300">Schema ({tables.length})</div>
          <div className="space-y-1 max-h-64 overflow-y-auto">
            {tables.length === 0 ? (
              <p className="text-zinc-400 dark:text-zinc-500">No user tables found.</p>
            ) : (
              tables.map((t) => (
                <button
                  key={`${t.type}-${t.name}`}
                  type="button"
                  onClick={() => {
                    const q = `SELECT * FROM "${t.name.replace(/"/g, '""')}" LIMIT 50;`;
                    onSqlChange(q);
                  }}
                  className="w-full text-left px-2.5 py-1.5 rounded-lg hover:bg-white dark:hover:bg-zinc-800/70 font-mono truncate flex items-center justify-between transition-colors"
                >
                  <span className="truncate text-zinc-800 dark:text-zinc-200">{t.name}</span>
                  <span className="text-[10px] text-zinc-400 dark:text-zinc-500">{t.type}</span>
                </button>
              ))
            )}
          </div>
        </div>

        <div className="lg:col-span-9 flex flex-col">
          {canUseAi && (
            <div className="p-3 border-b border-zinc-200 dark:border-zinc-800 bg-zinc-50/80 dark:bg-zinc-950/60">
              <form
                onSubmit={onAiSqlBuild}
                className="flex flex-wrap sm:flex-nowrap items-center gap-2 text-xs"
              >
                <Sparkles className="w-3.5 h-3.5 text-orange-600 dark:text-orange-400 shrink-0" />
                <Input
                  type="text"
                  compact
                  aria-label="Ask Gemini to generate SQL"
                  value={aiSqlPrompt}
                  onChange={(e) => onAiSqlPromptChange(e.target.value)}
                  placeholder="Ask Gemini to write SQL from schema (e.g. count failed deployments per day)"
                  className="flex-1 min-w-0"
                />
                <Button
                  type="submit"
                  variant="secondary"
                  size="xs"
                  disabled={aiSqlLoading || !aiSqlPrompt.trim()}
                  loading={aiSqlLoading}
                >
                  {aiSqlLoading ? 'Generating...' : 'Generate SQL'}
                </Button>
              </form>
            </div>
          )}

          <Suspense fallback={<div className="p-4 text-xs text-zinc-500">Loading SQL editor...</div>}>
            <CodeEditor
              value={sql}
              onChange={onSqlChange}
              language="sql"
              minHeight="160px"
              onSaveShortcut={() => onRunQuery()}
            />
          </Suspense>

          {results && (
            <div className="p-4 border-t border-zinc-200 dark:border-zinc-800 space-y-2 text-xs overflow-x-auto">
              <div className="text-[11px] font-mono tabular-nums text-zinc-500 dark:text-zinc-400">
                Rows returned: {firstQueryRows.length}
                {results[0]?.meta?.duration !== undefined
                  ? ` · Duration: ${String(results[0].meta.duration)}ms`
                  : ''}
              </div>
              {firstQueryRows.length > 0 ? (
                <table className="w-full text-left border-collapse">
                  <thead>
                    <tr className="border-b border-zinc-200 dark:border-zinc-800 text-zinc-500 dark:text-zinc-400">
                      {firstQueryCols.map((col) => (
                        <th key={col} className="py-1.5 px-2.5 font-mono font-medium whitespace-nowrap">
                          {col}
                        </th>
                      ))}
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-zinc-100 dark:divide-zinc-800/80">
                    {firstQueryRows.slice(0, 100).map((row, idx) => (
                      <tr key={idx}>
                        {firstQueryCols.map((col) => (
                          <td key={col} className="py-1.5 px-2.5 font-mono text-[11px] max-w-[260px] truncate">
                            {row[col] === null ? <span className="text-zinc-400 dark:text-zinc-500">NULL</span> : String(row[col])}
                          </td>
                        ))}
                      </tr>
                    ))}
                  </tbody>
                </table>
              ) : (
                <div className="text-zinc-500 dark:text-zinc-400">Statement executed cleanly (0 rows returned).</div>
              )}
            </div>
          )}
        </div>
      </div>
    </SectionCard>
  );
}

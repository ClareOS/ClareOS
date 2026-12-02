import { useEffect, useState } from 'react';
import { Info, Play, Search, Sparkles } from 'lucide-react';
import { apiFetch } from '../../lib/api';
import type { WorkersAiModelItem } from '../../types/api';
import { Button } from '../ui/Button';
import { Card } from '../ui/Card';
import { FeedbackBanner } from '../ui/FeedbackBanner';
import { Input, Select } from '../ui/FormControls';

interface WorkersAiSectionProps {
  accountId: string;
  available: boolean;
  availabilityStatus: 'available' | 'permission_denied' | 'unavailable';
  unavailableReason: string | null;
  models: WorkersAiModelItem[];
  taskCategories: Array<{ name: string; count: number }>;
  search: string;
  selectedTask: string;
  loading: boolean;
  onChangeSearch: (value: string) => void;
  onChangeTask: (value: string) => void;
  onSearchSubmit: () => void;
  onOpenInPlayground: (modelName: string) => void;
}

export function WorkersAiSection({
  accountId,
  available,
  availabilityStatus,
  unavailableReason,
  models,
  taskCategories,
  search,
  selectedTask,
  loading,
  onChangeSearch,
  onChangeTask,
  onSearchSubmit,
  onOpenInPlayground,
}: WorkersAiSectionProps) {
  const [selectedModelName, setSelectedModelName] = useState<string>('');
  const [detailLoading, setDetailLoading] = useState(false);
  const [detailData, setDetailData] = useState<{
    available: boolean;
    model: WorkersAiModelItem | null;
    schema: Record<string, unknown> | null;
    unavailableReason: string | null;
  } | null>(null);

  useEffect(() => {
    setSelectedModelName('');
    setDetailData(null);
  }, [accountId]);

  const activeModel =
    models.find((m) => m.name === selectedModelName) || models[0] || null;

  const handleInspectModel = async (modelName: string) => {
    setSelectedModelName(modelName);
    if (!accountId) return;
    setDetailLoading(true);
    try {
      const res = await apiFetch<{
        available: boolean;
        model: WorkersAiModelItem | null;
        schema: Record<string, unknown> | null;
        unavailableReason: string | null;
      }>(
        `/api/ai/cloudflare/${accountId}/models/detail?model=${encodeURIComponent(modelName)}`
      );
      setDetailData(res);
    } catch (err) {
      setDetailData({
        available: false,
        model: null,
        schema: null,
        unavailableReason: err instanceof Error ? err.message : 'Unable to inspect model schema.',
      });
    } finally {
      setDetailLoading(false);
    }
  };

  return (
    <div className="space-y-4 text-xs">
      {!available && (
        <FeedbackBanner
          variant={availabilityStatus === 'permission_denied' ? 'warning' : 'error'}
          message={
            unavailableReason ||
            'Workers AI model discovery is unavailable for the selected Cloudflare account.'
          }
        />
      )}

      <div className="grid grid-cols-1 lg:grid-cols-12 gap-5">
        <Card padding="md" className="lg:col-span-5 space-y-3">
          <form
            onSubmit={(e) => {
              e.preventDefault();
              onSearchSubmit();
            }}
            className="flex flex-col sm:flex-row gap-2"
          >
            <div className="relative flex-1">
              <Search className="w-3.5 h-3.5 text-zinc-400 absolute left-2.5 top-1/2 -translate-y-1/2" />
              <Input
                type="text"
                compact
                aria-label="Filter Workers AI models"
                value={search}
                onChange={(e) => onChangeSearch(e.target.value)}
                placeholder="Search live Cloudflare models..."
                className="pl-8"
              />
            </div>
            <Select
              aria-label="Filter by Workers AI task"
              value={selectedTask}
              onChange={(e) => onChangeTask(e.target.value)}
              className="sm:w-44"
            >
              <option value="">All task categories</option>
              {taskCategories.map((cat) => (
                <option key={cat.name} value={cat.name}>
                  {cat.name} ({cat.count})
                </option>
              ))}
            </Select>
            <Button type="submit" variant="outline" size="sm" loading={loading}>
              Filter
            </Button>
          </form>

          <div className="border border-zinc-200 dark:border-zinc-800 rounded-xl max-h-[28rem] overflow-y-auto divide-y divide-zinc-100 dark:divide-zinc-800/80">
            {models.length === 0 ? (
              <div className="p-6 text-center text-zinc-500 dark:text-zinc-400">
                {loading
                  ? 'Discovering models from Cloudflare Workers AI...'
                  : available
                    ? 'No live Workers AI models matched your filter.'
                    : 'Model catalog unavailable.'}
              </div>
            ) : (
              models.map((m) => {
                const isSelected = activeModel?.name === m.name;
                return (
                  <button
                    key={m.name}
                    type="button"
                    onClick={() => void handleInspectModel(m.name)}
                    className={`w-full text-left px-3 py-2.5 transition-colors border-l-2 ${
                      isSelected
                        ? 'border-l-orange-600 bg-orange-50/60 dark:bg-orange-500/10'
                        : 'border-l-transparent hover:bg-zinc-50 dark:hover:bg-zinc-800/40'
                    }`}
                  >
                    <div className="font-mono font-medium text-zinc-950 dark:text-zinc-50 truncate">
                      {m.name}
                    </div>
                    <div className="flex items-center justify-between gap-2 mt-0.5">
                      <span className="text-[11px] text-orange-600 dark:text-orange-400">
                        {m.task?.name || 'Uncategorized'}
                      </span>
                      {m.tags.length > 0 && (
                        <span className="text-[10px] text-zinc-400 font-mono truncate max-w-[140px]">
                          {m.tags.slice(0, 2).join(', ')}
                        </span>
                      )}
                    </div>
                  </button>
                );
              })
            )}
          </div>
        </Card>

        <Card padding="md" className="lg:col-span-7 space-y-4">
          {!activeModel ? (
            <div className="py-12 text-center text-zinc-500 dark:text-zinc-400">
              Select a Workers AI model from the live Cloudflare catalog to inspect capabilities and input schema.
            </div>
          ) : (
            <>
              <div className="flex flex-wrap items-start justify-between gap-3 border-b border-zinc-200 dark:border-zinc-800 pb-3">
                <div className="space-y-1 min-w-0">
                  <div className="flex items-center gap-2">
                    <Sparkles className="w-4 h-4 text-orange-600 shrink-0" />
                    <h2 className="text-sm font-mono font-semibold text-zinc-950 dark:text-zinc-50 break-all">
                      {activeModel.name}
                    </h2>
                  </div>
                  <div className="text-zinc-500 dark:text-zinc-400">
                    Task: <span className="font-medium text-zinc-800 dark:text-zinc-200">{activeModel.task?.name || 'Unknown'}</span>
                  </div>
                </div>
                <div className="flex items-center gap-2">
                  <Button
                    variant="outline"
                    size="sm"
                    onClick={() => void handleInspectModel(activeModel.name)}
                    loading={detailLoading}
                  >
                    <Info className="w-3.5 h-3.5" />
                    <span>Inspect Schema</span>
                  </Button>
                  <Button
                    variant="primary"
                    size="sm"
                    onClick={() => onOpenInPlayground(activeModel.name)}
                  >
                    <Play className="w-3.5 h-3.5" />
                    <span>Test in Playground</span>
                  </Button>
                </div>
              </div>

              {activeModel.description && (
                <p className="text-zinc-700 dark:text-zinc-300 leading-relaxed">
                  {activeModel.description}
                </p>
              )}

              {activeModel.properties.length > 0 && (
                <div className="space-y-1.5">
                  <div className="font-medium text-zinc-800 dark:text-zinc-200">Reported Capabilities</div>
                  <div className="grid grid-cols-1 sm:grid-cols-2 gap-2">
                    {activeModel.properties.map((prop) => (
                      <div
                        key={`${prop.property_id}-${String(prop.value)}`}
                        className="px-2.5 py-1.5 rounded-lg border border-zinc-200 dark:border-zinc-800 bg-zinc-50 dark:bg-zinc-950 flex items-center justify-between gap-2"
                      >
                        <span className="font-mono text-[11px] text-zinc-500 dark:text-zinc-400">
                          {prop.property_id}
                        </span>
                        <span className="font-mono text-[11px] text-zinc-900 dark:text-zinc-100">
                          {String(prop.value)}
                        </span>
                      </div>
                    ))}
                  </div>
                </div>
              )}

              {detailData && detailData.model?.name === activeModel.name && (
                <div className="space-y-2 border-t border-zinc-200 dark:border-zinc-800 pt-3">
                  <div className="font-medium text-zinc-800 dark:text-zinc-200">
                    Cloudflare Model Input / Output Schema
                  </div>
                  {detailData.unavailableReason && (
                    <FeedbackBanner variant="warning" message={detailData.unavailableReason} />
                  )}
                  {detailData.schema ? (
                    <pre className="p-3 rounded-xl bg-zinc-50 dark:bg-zinc-950 border border-zinc-200 dark:border-zinc-800 font-mono text-[11px] whitespace-pre-wrap break-all max-h-64 overflow-y-auto">
                      {JSON.stringify(detailData.schema, null, 2)}
                    </pre>
                  ) : null}
                </div>
              )}
            </>
          )}
        </Card>
      </div>
    </div>
  );
}

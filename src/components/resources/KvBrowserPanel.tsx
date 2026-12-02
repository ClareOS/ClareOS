import type React from 'react';
import { Layers, Trash2, X } from 'lucide-react';
import { Button } from '../ui/Button';
import { SectionCard } from '../ui/Card';
import { Input, Textarea } from '../ui/FormControls';

interface KvBrowserPanelProps {
  namespace: { id: string; title: string };
  prefix: string;
  onPrefixChange: (val: string) => void;
  keys: Array<{ name: string; expiration?: number }>;
  selectedKey: string;
  onSelectedKeyChange: (val: string) => void;
  valueText: string;
  onValueTextChange: (val: string) => void;
  ttl: string;
  onTtlChange: (val: string) => void;
  busy: boolean;
  canWrite: boolean;
  onFilterKeys: () => void;
  onReadKey: (keyName: string) => void;
  onSaveEntry: (e: React.FormEvent) => void;
  onDeleteKey: (keyName: string) => void;
  onClose: () => void;
}

export function KvBrowserPanel({
  namespace,
  prefix,
  onPrefixChange,
  keys,
  selectedKey,
  onSelectedKeyChange,
  valueText,
  onValueTextChange,
  ttl,
  onTtlChange,
  busy,
  canWrite,
  onFilterKeys,
  onReadKey,
  onSaveEntry,
  onDeleteKey,
  onClose,
}: KvBrowserPanelProps) {
  return (
    <SectionCard
      title={`KV Namespace Browser — ${namespace.title}`}
      description={namespace.id}
      icon={Layers}
      actions={
        <>
          <Input
            type="text"
            compact
            mono
            aria-label="KV key prefix filter"
            value={prefix}
            onChange={(e) => onPrefixChange(e.target.value)}
            placeholder="Prefix filter..."
            className="w-40"
          />
          <Button variant="outline" size="sm" onClick={onFilterKeys} disabled={busy}>
            Filter
          </Button>
          <Button variant="ghost" size="sm" onClick={onClose} aria-label="Close KV browser">
            <X className="w-4 h-4" />
          </Button>
        </>
      }
    >
      <div className="grid grid-cols-1 lg:grid-cols-12 gap-4 text-xs">
        <div className="lg:col-span-5 border border-zinc-200 dark:border-zinc-800 rounded-xl max-h-72 overflow-y-auto divide-y divide-zinc-100 dark:divide-zinc-800/80">
          {keys.length === 0 ? (
            <div className="p-6 text-center text-zinc-500 dark:text-zinc-400">
              {busy ? 'Loading keys...' : 'No keys match prefix.'}
            </div>
          ) : (
            keys.map((k) => (
              <div
                key={k.name}
                className={`px-3 py-2 flex items-center justify-between gap-2 hover:bg-zinc-50/90 dark:hover:bg-zinc-800/40 transition-colors ${
                  selectedKey === k.name
                    ? 'bg-orange-50/60 dark:bg-orange-950/25 border-l-2 border-l-orange-600'
                    : ''
                }`}
              >
                <button
                  type="button"
                  onClick={() => onReadKey(k.name)}
                  className="text-left font-mono truncate flex-1 text-zinc-800 dark:text-zinc-200"
                >
                  {k.name}
                </button>
                {canWrite && (
                  <button
                    type="button"
                    onClick={() => onDeleteKey(k.name)}
                    aria-label={`Delete KV key ${k.name}`}
                    className="p-1 text-red-600 dark:text-red-400 hover:bg-red-50 dark:hover:bg-red-950/30 rounded"
                  >
                    <Trash2 className="w-3.5 h-3.5" />
                  </button>
                )}
              </div>
            ))
          )}
        </div>

        <form onSubmit={onSaveEntry} className="lg:col-span-7 space-y-3">
          <div className="grid grid-cols-1 sm:grid-cols-3 gap-2">
            <Input
              type="text"
              required
              mono
              aria-label="KV key name"
              value={selectedKey}
              onChange={(e) => onSelectedKeyChange(e.target.value)}
              placeholder="Key name"
              className="sm:col-span-2"
            />
            <Input
              type="number"
              min={60}
              mono
              aria-label="Expiration TTL in seconds"
              value={ttl}
              onChange={(e) => onTtlChange(e.target.value)}
              placeholder="TTL sec (opt)"
            />
          </div>
          <Textarea
            rows={7}
            mono
            aria-label="KV key value"
            value={valueText}
            onChange={(e) => onValueTextChange(e.target.value)}
            readOnly={!canWrite}
            placeholder="Key value (text or JSON)"
          />
          {canWrite && (
            <div className="flex justify-end">
              <Button type="submit" variant="primary" size="sm" loading={busy}>
                Put KV Entry
              </Button>
            </div>
          )}
        </form>
      </div>
    </SectionCard>
  );
}

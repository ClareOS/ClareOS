import type React from 'react';
import { Download, HardDrive, Trash2, Upload, X } from 'lucide-react';
import { formatDateTime } from '../../lib/api';
import { Button } from '../ui/Button';
import { Card, SectionCard } from '../ui/Card';
import { Input } from '../ui/FormControls';

interface R2BrowserPanelProps {
  selectedAccountId: string;
  bucket: { name: string };
  prefix: string;
  onPrefixChange: (val: string) => void;
  objects: Array<{ key: string; size: number; uploaded?: string }>;
  inlineKey: string;
  onInlineKeyChange: (val: string) => void;
  inlineContent: string;
  onInlineContentChange: (val: string) => void;
  busy: boolean;
  canWrite: boolean;
  onSearch: () => void;
  onFileUpload: (e: React.ChangeEvent<HTMLInputElement>) => void;
  onInlinePut: (e: React.FormEvent) => void;
  onDeleteObject: (key: string) => void;
  onClose: () => void;
}

export function R2BrowserPanel({
  selectedAccountId,
  bucket,
  prefix,
  onPrefixChange,
  objects,
  inlineKey,
  onInlineKeyChange,
  inlineContent,
  onInlineContentChange,
  busy,
  canWrite,
  onSearch,
  onFileUpload,
  onInlinePut,
  onDeleteObject,
  onClose,
}: R2BrowserPanelProps) {
  return (
    <SectionCard
      title={`R2 Object Browser — ${bucket.name}`}
      icon={HardDrive}
      actions={
        <>
          <Input
            type="text"
            compact
            mono
            aria-label="R2 object prefix"
            value={prefix}
            onChange={(e) => onPrefixChange(e.target.value)}
            placeholder="Key prefix..."
            className="w-40"
          />
          <Button variant="outline" size="sm" onClick={onSearch} disabled={busy}>
            Search
          </Button>
          {canWrite && (
            <label className="min-h-[36px] inline-flex items-center gap-1.5 px-3 py-1.5 text-xs rounded-lg bg-orange-600 hover:bg-orange-700 text-white font-medium cursor-pointer transition-colors shadow-xs whitespace-nowrap">
              <Upload className="w-3.5 h-3.5" />
              <span>Upload File</span>
              <input type="file" onChange={onFileUpload} className="hidden" />
            </label>
          )}
          <Button variant="ghost" size="sm" onClick={onClose} aria-label="Close R2 browser">
            <X className="w-4 h-4" />
          </Button>
        </>
      }
    >
      <div className="space-y-4 text-xs">
        {canWrite && (
          <Card variant="compact" padding="sm">
            <form onSubmit={onInlinePut} className="grid grid-cols-1 md:grid-cols-12 gap-2 items-center">
              <Input
                type="text"
                required
                compact
                mono
                aria-label="Object key"
                value={inlineKey}
                onChange={(e) => onInlineKeyChange(e.target.value)}
                placeholder="config/settings.json"
                className="md:col-span-4"
              />
              <Input
                type="text"
                required
                compact
                mono
                aria-label="Object text content"
                value={inlineContent}
                onChange={(e) => onInlineContentChange(e.target.value)}
                placeholder='{"featureFlag":true}'
                className="md:col-span-6"
              />
              <Button type="submit" variant="secondary" size="sm" disabled={busy} className="md:col-span-2">
                Create Text Object
              </Button>
            </form>
          </Card>
        )}

        <div className="overflow-x-auto border border-zinc-200 dark:border-zinc-800 rounded-xl">
          <table className="w-full text-left border-collapse">
            <thead>
              <tr className="border-b border-zinc-200 dark:border-zinc-800 bg-zinc-50/80 dark:bg-zinc-950/60 text-zinc-500 dark:text-zinc-400">
                <th className="py-2.5 px-3 font-medium">Object Key</th>
                <th className="py-2.5 px-3 font-medium">Size</th>
                <th className="py-2.5 px-3 font-medium">Uploaded</th>
                <th className="py-2.5 px-3 font-medium text-right">Actions</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-zinc-100 dark:divide-zinc-800/80">
              {objects.length === 0 ? (
                <tr>
                  <td colSpan={4} className="py-8 text-center text-zinc-500 dark:text-zinc-400">
                    {busy ? 'Loading objects...' : 'No objects found in bucket.'}
                  </td>
                </tr>
              ) : (
                objects.map((obj) => (
                  <tr key={obj.key} className="hover:bg-zinc-50/90 dark:hover:bg-zinc-800/40 transition-colors">
                    <td className="py-2.5 px-3 font-mono font-medium text-zinc-950 dark:text-zinc-50">{obj.key}</td>
                    <td className="py-2.5 px-3 font-mono tabular-nums text-zinc-500 dark:text-zinc-400">
                      {obj.size} B
                    </td>
                    <td className="py-2.5 px-3 font-mono tabular-nums text-zinc-500 dark:text-zinc-400 whitespace-nowrap">
                      {obj.uploaded ? formatDateTime(obj.uploaded) : '—'}
                    </td>
                    <td className="py-2.5 px-3 text-right whitespace-nowrap">
                      <div className="inline-flex items-center gap-1.5">
                        <a
                          href={`/api/resources/${selectedAccountId}/r2/${encodeURIComponent(bucket.name)}/object?key=${encodeURIComponent(obj.key)}`}
                          download
                          className="min-h-[30px] inline-flex items-center gap-1 px-2.5 py-1 text-[11px] font-medium rounded-md border border-zinc-200 dark:border-zinc-700 text-zinc-700 dark:text-zinc-200 hover:bg-zinc-50 dark:hover:bg-zinc-800 transition-colors"
                        >
                          <Download className="w-3 h-3" />
                          <span>Download</span>
                        </a>
                        {canWrite && (
                          <Button
                            variant="ghost"
                            size="xs"
                            onClick={() => onDeleteObject(obj.key)}
                            aria-label={`Delete R2 object ${obj.key}`}
                            className="text-red-600 dark:text-red-400 hover:bg-red-50 dark:hover:bg-red-950/30"
                          >
                            <Trash2 className="w-3.5 h-3.5" />
                          </Button>
                        )}
                      </div>
                    </td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </div>
      </div>
    </SectionCard>
  );
}

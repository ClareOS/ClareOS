import { AlertTriangle, CheckCircle2, RefreshCw, X } from 'lucide-react';
import { formatRelativeTime } from '../../lib/api';
import type { WorkspaceNotification } from '../../types/api';
import type { NavTab } from './navigation';

interface NotificationDrawerProps {
  open: boolean;
  organizationName: string;
  notifications: WorkspaceNotification[];
  onClose: () => void;
  onRefresh: () => void;
  onDismiss: (id: string) => void;
  onClearAll: () => void;
  onInspect: (tab: NavTab) => void;
  onInspectNotification?: (item: WorkspaceNotification) => void;
}

export function NotificationDrawer({
  open,
  organizationName,
  notifications,
  onClose,
  onRefresh,
  onDismiss,
  onClearAll,
  onInspect,
  onInspectNotification,
}: NotificationDrawerProps) {
  if (!open) return null;

  return (
    <div
      role="dialog"
      aria-modal="true"
      aria-label="Workspace notifications"
      className="fixed inset-0 z-50 flex justify-end"
    >
      <div className="fixed inset-0 bg-zinc-950/55 backdrop-blur-[2px]" onClick={onClose} />
      <aside className="relative z-10 w-full max-w-md bg-white dark:bg-zinc-950 border-l border-zinc-200 dark:border-zinc-800 flex flex-col h-full shadow-popover">
        <div className="px-5 py-4 border-b border-zinc-200 dark:border-zinc-800 flex items-center justify-between gap-3">
          <div>
            <h2 className="text-sm font-semibold text-zinc-950 dark:text-zinc-50">Workspace Notifications</h2>
            <p className="text-xs text-zinc-500 dark:text-zinc-400">
              {notifications.length} active alert(s) across {organizationName}
            </p>
          </div>
          <div className="flex items-center gap-2">
            <button
              type="button"
              onClick={onRefresh}
              className="p-1.5 rounded-lg border border-zinc-200 dark:border-zinc-800 text-zinc-500 hover:text-zinc-950 dark:hover:text-zinc-100 hover:bg-zinc-50 dark:hover:bg-zinc-900 transition-colors"
              aria-label="Refresh notifications"
            >
              <RefreshCw className="w-3.5 h-3.5" />
            </button>
            {notifications.length > 0 && (
              <button
                type="button"
                onClick={onClearAll}
                className="px-2.5 py-1 rounded-lg border border-zinc-200 dark:border-zinc-800 text-xs text-zinc-600 dark:text-zinc-300 hover:bg-zinc-50 dark:hover:bg-zinc-900 transition-colors"
              >
                Dismiss All
              </button>
            )}
            <button
              type="button"
              onClick={onClose}
              aria-label="Close notifications"
              className="p-1.5 rounded-lg hover:bg-zinc-100 dark:hover:bg-zinc-800 text-zinc-400 hover:text-zinc-700 dark:hover:text-zinc-200 transition-colors"
            >
              <X className="w-4 h-4" />
            </button>
          </div>
        </div>

        <div className="flex-1 overflow-y-auto divide-y divide-zinc-100 dark:divide-zinc-800/80">
          {notifications.length === 0 ? (
            <div className="p-10 text-center space-y-2 text-xs text-zinc-500">
              <CheckCircle2 className="w-7 h-7 text-emerald-500 mx-auto" aria-hidden="true" />
              <div className="font-semibold text-zinc-950 dark:text-zinc-50">All clear</div>
              <p>No active deployment failures, expiring credentials, or proxy health alerts.</p>
            </div>
          ) : (
            notifications.map((item) => (
              <div key={item.id} className="p-4 space-y-2 hover:bg-zinc-50 dark:hover:bg-zinc-900/70 text-xs">
                <div className="flex items-start justify-between gap-2">
                  <div className="flex items-center gap-1.5 font-medium text-zinc-950 dark:text-zinc-50">
                    <AlertTriangle
                      className={`w-3.5 h-3.5 shrink-0 ${
                        item.severity === 'error' ? 'text-rose-600 dark:text-rose-400' : 'text-amber-600 dark:text-amber-400'
                      }`}
                      aria-hidden="true"
                    />
                    <span>{item.title}</span>
                  </div>
                  <button
                    type="button"
                    onClick={() => onDismiss(item.id)}
                    className="text-zinc-400 hover:text-zinc-700 dark:hover:text-zinc-200 shrink-0"
                    aria-label="Dismiss notification"
                  >
                    <X className="w-3.5 h-3.5" />
                  </button>
                </div>
                <p className="text-zinc-600 dark:text-zinc-300 leading-relaxed">{item.message}</p>
                <div className="flex items-center justify-between text-[11px] text-zinc-500">
                  <span>
                    {item.category} · {formatRelativeTime(item.timestamp)}
                  </span>
                  <button
                    type="button"
                    onClick={() => {
                      if (onInspectNotification) {
                        onInspectNotification(item);
                      } else {
                        onInspect(item.targetTab as NavTab);
                      }
                      onClose();
                    }}
                    className="text-orange-600 dark:text-orange-400 font-medium hover:underline"
                  >
                    Inspect
                  </button>
                </div>
              </div>
            ))
          )}
        </div>
      </aside>
    </div>
  );
}

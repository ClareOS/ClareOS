import React, { useCallback, useEffect, useId, useMemo, useRef, useState } from 'react';
import {
  AlertTriangle,
  ChevronDown,
  ChevronRight,
  Copy,
  Pause,
  Play,
  RefreshCw,
  Square,
  Terminal,
  Trash2,
} from 'lucide-react';
import { apiFetch, formatDateTime } from '../../lib/api';
import type { CloudflareAccount, WorkerProject, WorkerTailSession } from '../../types/api';
import { StatusIndicator } from '../StatusIndicator';
import { Button } from '../ui/Button';
import { EmptyState } from '../ui/EmptyState';
import { FeedbackBanner } from '../ui/FeedbackBanner';
import { Input, Select } from '../ui/FormControls';
import { useToast } from '../ui/ToastProvider';

export interface LiveTailStreamLog {
  id: string;
  timestamp: string;
  outcome: string;
  scriptName: string;
  level: 'log' | 'info' | 'warn' | 'error' | 'exception';
  message: string;
  requestMethod?: string;
  requestUrl?: string;
  responseStatus?: number;
  logs?: Array<{ timestamp: string; level: string; message: string }>;
  exceptions?: Array<{ timestamp: string; name: string; message: string }>;
}

interface LiveTailPanelProps {
  accounts: CloudflareAccount[];
  projects?: WorkerProject[];
  selectedAccountId: string;
  tailSessions: WorkerTailSession[];
  canWrite: boolean;
  initialScriptName?: string | null;
  onRefreshSessions: () => Promise<void>;
  onRequestCloseTail: (session: WorkerTailSession) => void;
}

const MAX_TAIL_BUFFER = 300;
const MAX_RECONNECT_ATTEMPTS = 3;

export function LiveTailPanel({
  accounts,
  projects = [],
  selectedAccountId,
  tailSessions,
  canWrite,
  initialScriptName,
  onRefreshSessions,
  onRequestCloseTail,
}: LiveTailPanelProps) {
  const toast = useToast();
  const baseId = useId();
  const connectedAccounts = accounts.filter((a) => a.status === 'connected');

  const [scriptInput, setScriptInput] = useState(initialScriptName || '');
  const [projectIdInput, setProjectIdInput] = useState('');
  const [durationSeconds, setDurationSeconds] = useState(900);
  const [statusFilter, setStatusFilter] = useState<'all' | 'ok' | 'error'>('all');
  const [creating, setCreating] = useState(false);

  const [activeSession, setActiveSession] = useState<WorkerTailSession | null>(null);
  const [streamStatus, setStreamStatus] = useState<
    'idle' | 'connecting' | 'connected' | 'paused' | 'disconnected' | 'expired' | 'closed' | 'error'
  >('idle');
  const [streamNotice, setStreamNotice] = useState<string | null>(null);
  const [logs, setLogs] = useState<LiveTailStreamLog[]>([]);
  const [levelFilter, setLevelFilter] = useState<'all' | 'error' | 'warn' | 'info'>('all');
  const [outcomeFilter, setOutcomeFilter] = useState<'all' | 'ok' | 'exception' | 'other'>('all');
  const [timeWindowSec, setTimeWindowSec] = useState<number>(0);
  const [searchFilter, setSearchFilter] = useState('');
  const [expandedEventId, setExpandedEventId] = useState<string | null>(null);

  const pausedRef = useRef(false);
  const reconnectAttemptsRef = useRef(0);
  const eventSourceRef = useRef<EventSource | null>(null);
  const reconnectTimerRef = useRef<ReturnType<typeof setTimeout> | null>(null);
  const explicitStopRef = useRef(false);
  const lastInitialScriptRef = useRef<string | null | undefined>(initialScriptName);

  useEffect(() => {
    if (initialScriptName && initialScriptName !== lastInitialScriptRef.current) {
      lastInitialScriptRef.current = initialScriptName;
      setScriptInput(initialScriptName);
    } else if (initialScriptName && !scriptInput) {
      setScriptInput(initialScriptName);
    }
  }, [initialScriptName, scriptInput]);

  const teardownStream = useCallback((nextStatus: typeof streamStatus, message?: string | null) => {
    if (reconnectTimerRef.current) {
      clearTimeout(reconnectTimerRef.current);
      reconnectTimerRef.current = null;
    }
    if (eventSourceRef.current) {
      eventSourceRef.current.close();
      eventSourceRef.current = null;
    }
    setStreamStatus(nextStatus);
    if (message !== undefined) {
      setStreamNotice(message);
    }
  }, []);

  useEffect(() => {
    return () => {
      explicitStopRef.current = true;
      if (reconnectTimerRef.current) clearTimeout(reconnectTimerRef.current);
      if (eventSourceRef.current) eventSourceRef.current.close();
    };
  }, []);

  const connectToSessionStream = useCallback(
    (session: WorkerTailSession) => {
      if (typeof EventSource === 'undefined') {
        setStreamStatus('error');
        setStreamNotice('Server-Sent Events (EventSource) are not supported in this browser environment.');
        return;
      }

      explicitStopRef.current = false;
      setActiveSession(session);
      setStreamStatus('connecting');
      setStreamNotice(null);

      if (eventSourceRef.current) {
        eventSourceRef.current.close();
      }

      const streamUrl = session.stream_path || `/api/observability/tails/${encodeURIComponent(session.id)}/stream`;
      const es = new EventSource(streamUrl, { withCredentials: true });
      eventSourceRef.current = es;

      es.addEventListener('connected', (ev) => {
        reconnectAttemptsRef.current = 0;
        if (!pausedRef.current) {
          setStreamStatus('connected');
        }
        try {
          const payload = JSON.parse((ev as MessageEvent).data || '{}') as { scriptName?: string; upstreamReady?: boolean };
          setStreamNotice(
            payload.upstreamReady
              ? `Live Tail connected to Cloudflare edge stream for ${payload.scriptName || session.script_name}.`
              : `Connecting to Cloudflare Worker Live Tail stream for ${payload.scriptName || session.script_name}...`
          );
        } catch {
          setStreamNotice('Connected to Cloudflare Worker Live Tail stream.');
        }
      });

      es.addEventListener('tail', (ev) => {
        if (pausedRef.current) return;
        try {
          const entry = JSON.parse((ev as MessageEvent).data) as LiveTailStreamLog;
          setLogs((prev) => {
            const next = [...prev, entry];
            return next.length > MAX_TAIL_BUFFER ? next.slice(next.length - MAX_TAIL_BUFFER) : next;
          });
        } catch {
          // ignore malformed wire payload
        }
      });

      es.addEventListener('heartbeat', () => {
        if (!pausedRef.current) {
          setStreamStatus((prev) => (prev === 'connecting' ? 'connected' : prev));
        }
      });

      es.addEventListener('expired', (ev) => {
        explicitStopRef.current = true;
        let reason = 'Live tail session expired.';
        try {
          const data = JSON.parse((ev as MessageEvent).data || '{}') as { message?: string };
          if (data.message) reason = data.message;
        } catch {
          // ignore
        }
        teardownStream('expired', reason);
        onRefreshSessions().catch(() => undefined);
      });

      es.addEventListener('closed', (ev) => {
        explicitStopRef.current = true;
        let reason = 'Live tail session closed.';
        try {
          const data = JSON.parse((ev as MessageEvent).data || '{}') as { reason?: string; message?: string };
          reason = data.message || data.reason || reason;
        } catch {
          // ignore
        }
        teardownStream('closed', reason);
        onRefreshSessions().catch(() => undefined);
      });

      es.addEventListener('error', (ev) => {
        // SSE MessageEvent 'error' carries server payload data; native transport errors do not.
        if (ev instanceof MessageEvent && ev.data) {
          let message = 'Upstream Cloudflare tail stream encountered an error.';
          try {
            const data = JSON.parse(ev.data || '{}') as { message?: string };
            if (data.message) message = data.message;
          } catch {
            // ignore
          }
          explicitStopRef.current = true;
          teardownStream('error', message);
          onRefreshSessions().catch(() => undefined);
        }
      });

      es.onerror = () => {
        if (explicitStopRef.current) return;
        es.close();
        eventSourceRef.current = null;
        if (reconnectAttemptsRef.current < MAX_RECONNECT_ATTEMPTS) {
          reconnectAttemptsRef.current += 1;
          const attempt = reconnectAttemptsRef.current;
          setStreamStatus('disconnected');
          setStreamNotice(
            `Live tail SSE stream disconnected. Reconnecting (attempt ${attempt}/${MAX_RECONNECT_ATTEMPTS})...`
          );
          reconnectTimerRef.current = setTimeout(() => {
            connectToSessionStream(session);
          }, 1500 * attempt);
        } else {
          teardownStream(
            'error',
            `Live tail disconnected after ${MAX_RECONNECT_ATTEMPTS} reconnect attempts. Use Reconnect or start a new session.`
          );
        }
      };
    },
    [onRefreshSessions, teardownStream]
  );

  const handleStartTail = async (e: React.FormEvent) => {
    e.preventDefault();
    const acctId = selectedAccountId || connectedAccounts[0]?.id;
    if (!acctId || !scriptInput.trim()) return;
    setCreating(true);
    setStreamNotice(null);
    try {
      const res = await apiFetch<{ session: WorkerTailSession }>('/api/observability/tails', {
        method: 'POST',
        body: JSON.stringify({
          cloudflareAccountId: acctId,
          scriptName: scriptInput.trim(),
          projectId: projectIdInput || null,
          maxDurationSeconds: durationSeconds,
          filters: { status: statusFilter },
        }),
      });
      toast.success(`Live tail started for ${res.session.script_name}.`);
      setLogs([]);
      setExpandedEventId(null);
      pausedRef.current = false;
      reconnectAttemptsRef.current = 0;
      await onRefreshSessions();
      connectToSessionStream(res.session);
    } catch (err) {
      setStreamStatus('error');
      setStreamNotice(err instanceof Error ? err.message : 'Failed to start Live Tail session.');
    } finally {
      setCreating(false);
    }
  };

  const handleTogglePause = () => {
    pausedRef.current = !pausedRef.current;
    setStreamStatus(pausedRef.current ? 'paused' : 'connected');
  };

  const handleReconnect = () => {
    if (!activeSession || activeSession.status !== 'active') return;
    pausedRef.current = false;
    reconnectAttemptsRef.current = 0;
    connectToSessionStream(activeSession);
  };

  const handleDisconnectViewer = () => {
    explicitStopRef.current = true;
    teardownStream('disconnected', 'Detached live tail viewer (session remains active on server until closed or expired).');
  };

  const filteredLogs = useMemo(() => {
    const q = searchFilter.trim().toLowerCase();
    const cutoffMs = timeWindowSec > 0 ? Date.now() - timeWindowSec * 1000 : 0;
    return logs.filter((entry) => {
      if (cutoffMs > 0) {
        const tsMs = Date.parse(entry.timestamp);
        if (!Number.isNaN(tsMs) && tsMs < cutoffMs) return false;
      }
      if (levelFilter === 'error' && entry.level !== 'error' && entry.level !== 'exception') return false;
      if (levelFilter === 'warn' && entry.level !== 'warn') return false;
      if (levelFilter === 'info' && entry.level !== 'info' && entry.level !== 'log') return false;

      if (outcomeFilter === 'ok' && entry.outcome !== 'ok') return false;
      if (outcomeFilter === 'exception' && entry.outcome !== 'exception') return false;
      if (outcomeFilter === 'other' && (entry.outcome === 'ok' || entry.outcome === 'exception')) return false;

      if (!q) return true;
      const logLines = (entry.logs || []).map((l) => `${l.level} ${l.message}`).join(' ');
      const excLines = (entry.exceptions || []).map((e) => `${e.name} ${e.message}`).join(' ');
      return (
        entry.message.toLowerCase().includes(q) ||
        entry.outcome.toLowerCase().includes(q) ||
        entry.scriptName.toLowerCase().includes(q) ||
        (entry.requestMethod || '').toLowerCase().includes(q) ||
        (entry.requestUrl || '').toLowerCase().includes(q) ||
        String(entry.responseStatus ?? '').includes(q) ||
        logLines.toLowerCase().includes(q) ||
        excLines.toLowerCase().includes(q)
      );
    });
  }, [logs, levelFilter, outcomeFilter, timeWindowSec, searchFilter]);

  return (
    <div className="pt-5 border-t border-zinc-200 dark:border-zinc-800 space-y-4">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h3 className="text-sm font-semibold text-zinc-950 dark:text-zinc-50 flex items-center gap-2">
            <Terminal className="w-4 h-4 text-orange-600 dark:text-orange-400 shrink-0" aria-hidden="true" />
            <span>Cloudflare Workers Live Tail (Authenticated SSE Stream)</span>
          </h3>
          <p className="text-zinc-500 dark:text-zinc-400 mt-0.5">
            Streams real-time Worker console logs and uncaught exceptions through ClareOS server-side WSS-to-SSE proxy without exposing Cloudflare API credentials.
          </p>
        </div>

        {canWrite && (selectedAccountId || connectedAccounts.length > 0) && (
          <form onSubmit={handleStartTail} className="flex flex-wrap items-center gap-2">
            {projects.length > 0 && (
              <Select
                compact
                aria-label="Optional linked project"
                value={projectIdInput}
                onChange={(e) => {
                  const pid = e.target.value;
                  setProjectIdInput(pid);
                  const found = projects.find((p) => p.id === pid);
                  if (found) setScriptInput(found.slug);
                }}
              >
                <option value="">Any project</option>
                {projects.map((p) => (
                  <option key={p.id} value={p.id}>
                    {p.name}
                  </option>
                ))}
              </Select>
            )}
            <Input
              id={`${baseId}-script`}
              type="text"
              required
              compact
              mono
              aria-label="Worker script name to tail"
              value={scriptInput}
              onChange={(e) => setScriptInput(e.target.value)}
              placeholder="worker-script-name"
              className="w-full sm:w-44"
            />
            <Select
              compact
              aria-label="Tail event filter"
              value={statusFilter}
              onChange={(e) => setStatusFilter(e.target.value as 'all' | 'ok' | 'error')}
            >
              <option value="all">All outcomes</option>
              <option value="error">Errors only</option>
              <option value="ok">OK only</option>
            </Select>
            <Select
              compact
              aria-label="Tail duration cap"
              value={durationSeconds}
              onChange={(e) => setDurationSeconds(Number(e.target.value))}
            >
              <option value={300}>5 min cap</option>
              <option value={900}>15 min cap</option>
              <option value={1800}>30 min cap</option>
            </Select>
            <Button type="submit" variant="primary" size="sm" loading={creating}>
              <Play className="w-3.5 h-3.5" aria-hidden="true" />
              <span>Start Live Tail</span>
            </Button>
          </form>
        )}
      </div>

      {connectedAccounts.length === 0 && (
        <FeedbackBanner
          variant="warning"
          title="Live Tail unavailable — no connected Cloudflare account"
          message="Connect and verify a Cloudflare account with Workers Scripts permissions under Accounts before opening a Live Tail stream."
        />
      )}

      {connectedAccounts.length > 0 && !canWrite && (
        <FeedbackBanner
          variant="info"
          message="Read-only access: starting or closing Live Tail sessions requires monitoring.write permissions. You can still attach to active sessions below."
        />
      )}

      {streamNotice && (
        <FeedbackBanner
          variant={
            streamStatus === 'error'
              ? 'error'
              : streamStatus === 'expired' || streamStatus === 'disconnected'
                ? 'warning'
                : 'info'
          }
          message={streamNotice}
          onDismiss={() => setStreamNotice(null)}
        />
      )}

      {/* Live Stream Console */}
      {activeSession && (
        <div className="rounded-xl border border-zinc-200 dark:border-zinc-800 bg-zinc-950 text-zinc-100 overflow-hidden">
          <div className="px-4 py-2.5 bg-zinc-900 border-b border-zinc-800 flex flex-wrap items-center justify-between gap-2">
            <div className="flex flex-wrap items-center gap-2">
              <span className="font-mono font-semibold text-zinc-50">{activeSession.script_name}</span>
              <span
                className={`text-[11px] font-mono uppercase px-2 py-0.5 rounded ${
                  streamStatus === 'connected'
                    ? 'bg-emerald-500/20 text-emerald-300'
                    : streamStatus === 'paused'
                      ? 'bg-amber-500/20 text-amber-300'
                      : streamStatus === 'error'
                        ? 'bg-rose-500/20 text-rose-300'
                        : 'bg-zinc-800 text-zinc-300'
                }`}
              >
                {streamStatus}
              </span>
              <span className="text-[11px] text-zinc-400 tabular-nums">
                {filteredLogs.length} / {logs.length} buffered events
              </span>
            </div>

            <div className="flex flex-wrap items-center gap-2">
              <Input
                type="text"
                compact
                aria-label="Filter streamed logs"
                value={searchFilter}
                onChange={(e) => setSearchFilter(e.target.value)}
                placeholder="Search stream, URL, status..."
                className="w-40 bg-zinc-950 border-zinc-700 text-zinc-100"
              />
              <Select
                compact
                aria-label="Filter streamed log level"
                value={levelFilter}
                onChange={(e) => setLevelFilter(e.target.value as 'all' | 'error' | 'warn' | 'info')}
                className="bg-zinc-950 border-zinc-700 text-zinc-100"
              >
                <option value="all">All levels</option>
                <option value="error">Errors &amp; Exceptions</option>
                <option value="warn">Warnings</option>
                <option value="info">Logs / Info</option>
              </Select>
              <Select
                compact
                aria-label="Filter streamed outcome"
                value={outcomeFilter}
                onChange={(e) => setOutcomeFilter(e.target.value as 'all' | 'ok' | 'exception' | 'other')}
                className="bg-zinc-950 border-zinc-700 text-zinc-100"
              >
                <option value="all">All outcomes</option>
                <option value="ok">ok</option>
                <option value="exception">exception</option>
                <option value="other">exceededCpu / other</option>
              </Select>
              <Select
                compact
                aria-label="Filter buffered time window"
                value={timeWindowSec}
                onChange={(e) => setTimeWindowSec(Number(e.target.value))}
                className="bg-zinc-950 border-zinc-700 text-zinc-100"
              >
                <option value={0}>All buffered</option>
                <option value={60}>Last 1 min</option>
                <option value={300}>Last 5 min</option>
                <option value={900}>Last 15 min</option>
              </Select>
              {(streamStatus === 'disconnected' || streamStatus === 'error') && activeSession.status === 'active' && (
                <Button variant="primary" size="xs" onClick={handleReconnect}>
                  <RefreshCw className="w-3 h-3" aria-hidden="true" />
                  <span>Reconnect</span>
                </Button>
              )}
              {(streamStatus === 'connected' || streamStatus === 'paused') && (
                <Button variant="outline" size="xs" onClick={handleTogglePause}>
                  {streamStatus === 'paused' ? (
                    <>
                      <Play className="w-3 h-3" aria-hidden="true" />
                      <span>Resume</span>
                    </>
                  ) : (
                    <>
                      <Pause className="w-3 h-3" aria-hidden="true" />
                      <span>Pause</span>
                    </>
                  )}
                </Button>
              )}
              <Button variant="outline" size="xs" onClick={() => setLogs([])}>
                <Trash2 className="w-3 h-3" aria-hidden="true" />
                <span>Clear</span>
              </Button>
              {streamStatus !== 'closed' && streamStatus !== 'expired' && streamStatus !== 'disconnected' && (
                <Button variant="outline" size="xs" onClick={handleDisconnectViewer}>
                  <Square className="w-3 h-3" aria-hidden="true" />
                  <span>Detach</span>
                </Button>
              )}
            </div>
          </div>

          <div
            role="log"
            aria-live="polite"
            className="p-3 max-h-80 overflow-y-auto font-mono text-[11px] space-y-1"
          >
            {filteredLogs.length === 0 ? (
              <div className="py-8 text-center text-zinc-400">
                {streamStatus === 'connecting'
                  ? 'Opening SSE stream proxy to Cloudflare edge tail...'
                  : streamStatus === 'connected'
                    ? 'Connected. Waiting for incoming Worker invocations or console logs...'
                    : 'No log events buffered matching current filters.'}
              </div>
            ) : (
              filteredLogs.map((ev) => {
                const hasDetails =
                  Boolean(ev.requestUrl) ||
                  Boolean(ev.logs && ev.logs.length > 0) ||
                  Boolean(ev.exceptions && ev.exceptions.length > 0);
                const isExpanded = expandedEventId === ev.id;
                return (
                  <div
                    key={ev.id}
                    className={`rounded px-2 py-1 ${
                      ev.level === 'error' || ev.level === 'exception'
                        ? 'bg-rose-950/50 text-rose-200'
                        : ev.level === 'warn'
                          ? 'bg-amber-950/40 text-amber-200'
                          : 'text-zinc-200 hover:bg-zinc-900/70'
                    }`}
                  >
                    <div className="flex items-start gap-2">
                      {hasDetails ? (
                        <button
                          type="button"
                          onClick={() => setExpandedEventId(isExpanded ? null : ev.id)}
                          aria-label={isExpanded ? 'Collapse log metadata' : 'Expand log metadata'}
                          className="mt-0.5 text-zinc-400 hover:text-zinc-100 shrink-0"
                        >
                          {isExpanded ? <ChevronDown className="w-3 h-3" /> : <ChevronRight className="w-3 h-3" />}
                        </button>
                      ) : (
                        <span className="w-3 shrink-0" />
                      )}
                      <span className="text-zinc-500 shrink-0">{ev.timestamp.slice(11, 19)}</span>
                      <span className="uppercase text-[10px] px-1 rounded bg-zinc-800 text-zinc-300 shrink-0">
                        {ev.level}
                      </span>
                      <span className="text-[10px] px-1 rounded bg-zinc-800/70 text-zinc-400 shrink-0">
                        {ev.outcome}
                      </span>
                      {ev.requestMethod && (
                        <span className="text-cyan-300 shrink-0">
                          {ev.requestMethod} {ev.responseStatus ?? ''}
                        </span>
                      )}
                      <span className="break-all">{ev.message}</span>
                    </div>

                    {isExpanded && hasDetails && (
                      <div className="mt-1.5 ml-5 pl-2.5 border-l border-zinc-700 space-y-1 text-[10px] text-zinc-300">
                        <div>
                          Script: <span className="text-zinc-100">{ev.scriptName}</span> · Outcome:{' '}
                          <span className="text-zinc-100">{ev.outcome}</span> · Timestamp:{' '}
                          <span className="text-zinc-100">{ev.timestamp}</span>
                        </div>
                        {ev.requestUrl && (
                          <div className="break-all">
                            Request: <span className="text-cyan-300">{ev.requestMethod || 'REQ'} {ev.requestUrl}</span>
                            {ev.responseStatus !== undefined ? ` → HTTP ${ev.responseStatus}` : ''}
                          </div>
                        )}
                        {ev.logs && ev.logs.length > 0 && (
                          <div className="space-y-0.5">
                            {ev.logs.map((line, idx) => (
                              <div key={idx} className="break-all">
                                <span className="text-zinc-500">{line.timestamp.slice(11, 23)}</span>{' '}
                                <span className="uppercase text-zinc-400">[{line.level}]</span> {line.message}
                              </div>
                            ))}
                          </div>
                        )}
                        {ev.exceptions && ev.exceptions.length > 0 && (
                          <div className="space-y-0.5 text-rose-300">
                            {ev.exceptions.map((ex, idx) => (
                              <div key={idx} className="break-all">
                                <span className="font-semibold">{ex.name}:</span> {ex.message}
                              </div>
                            ))}
                          </div>
                        )}
                      </div>
                    )}
                  </div>
                );
              })
            )}
          </div>
        </div>
      )}

      {/* Sessions Table */}
      {tailSessions.length === 0 ? (
        <EmptyState
          icon={Terminal}
          title="No live tail sessions created"
          description="Start a live tail session above to stream real-time Cloudflare Worker console logs and uncaught exceptions in your browser."
        />
      ) : (
        <div className="overflow-x-auto border border-zinc-200 dark:border-zinc-800 rounded-xl">
          <table className="w-full text-left border-collapse">
            <thead>
              <tr className="border-b border-zinc-200 dark:border-zinc-800 bg-zinc-50/80 dark:bg-zinc-950/60 text-zinc-500 dark:text-zinc-400">
                <th className="py-2.5 px-3 font-medium">Script · Account</th>
                <th className="py-2.5 px-3 font-medium">Authenticated SSE Proxy</th>
                <th className="py-2.5 px-3 font-medium">Status / Expiry</th>
                <th className="py-2.5 px-3 font-medium text-right">Actions</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-zinc-100 dark:divide-zinc-800/80">
              {tailSessions.map((ts) => {
                const streamPath = ts.stream_path || `/api/observability/tails/${ts.id}/stream`;
                return (
                  <tr key={ts.id} className="hover:bg-zinc-50/90 dark:hover:bg-zinc-800/40 transition-colors">
                    <td className="py-2.5 px-3">
                      <span className="font-mono font-medium text-zinc-950 dark:text-zinc-50">{ts.script_name}</span> ·{' '}
                      {ts.account_name}
                      {typeof ts.events_streamed === 'number' && ts.events_streamed > 0 && (
                        <div className="text-[11px] text-zinc-500">{ts.events_streamed} events streamed</div>
                      )}
                    </td>
                    <td className="py-2.5 px-3 font-mono text-[11px] text-zinc-500 dark:text-zinc-400">
                      <div className="flex items-center gap-1.5">
                        <span className="truncate max-w-xs">{streamPath}</span>
                        <button
                          type="button"
                          onClick={() => {
                            navigator.clipboard?.writeText(streamPath);
                            toast.info('Copied authenticated SSE stream path.');
                          }}
                          aria-label={`Copy SSE stream path for ${ts.script_name}`}
                          className="p-1 hover:text-orange-600 dark:hover:text-orange-400 rounded"
                        >
                          <Copy className="w-3.5 h-3.5" />
                        </button>
                      </div>
                    </td>
                    <td className="py-2.5 px-3">
                      <StatusIndicator status={ts.status} />
                      <div className="text-[11px] font-mono tabular-nums text-zinc-500 dark:text-zinc-400 mt-0.5">
                        expires {formatDateTime(ts.expires_at)}
                      </div>
                      {ts.last_error && (
                        <div className="text-[11px] text-rose-600 dark:text-rose-400 flex items-center gap-1 mt-0.5">
                          <AlertTriangle className="w-3 h-3 shrink-0" aria-hidden="true" />
                          <span className="truncate max-w-[200px]">{ts.last_error}</span>
                        </div>
                      )}
                    </td>
                    <td className="py-2.5 px-3 text-right whitespace-nowrap">
                      <div className="inline-flex items-center gap-1.5">
                        {ts.status === 'active' && (
                          <Button
                            variant="primary"
                            size="xs"
                            onClick={() => {
                              setLogs([]);
                              setExpandedEventId(null);
                              pausedRef.current = false;
                              reconnectAttemptsRef.current = 0;
                              connectToSessionStream(ts);
                            }}
                          >
                            <Play className="w-3 h-3" aria-hidden="true" />
                            <span>Connect Stream</span>
                          </Button>
                        )}
                        {ts.status === 'active' && canWrite && (
                          <Button
                            variant="outline"
                            size="xs"
                            onClick={() => onRequestCloseTail(ts)}
                          >
                            Close
                          </Button>
                        )}
                      </div>
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      )}
    </div>
  );
}

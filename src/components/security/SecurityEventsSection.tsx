import { Activity, Search } from 'lucide-react';
import { formatDateTime } from '../../lib/api';
import type { SecurityEventEntry } from '../../types/api';
import { StatusIndicator } from '../StatusIndicator';
import { Card } from '../ui/Card';
import { EmptyState } from '../ui/EmptyState';
import { FeedbackBanner } from '../ui/FeedbackBanner';
import { FormField, Input, Select } from '../ui/FormControls';

interface ZoneOption {
  id: string;
  name: string;
  status: string;
}

interface SecurityEventsSectionProps {
  zones: ZoneOption[];
  selectedZoneId: string;
  onChangeZoneId: (zoneId: string) => void;
  hours: number;
  onChangeHours: (hours: number) => void;
  actionFilter: string;
  onChangeActionFilter: (val: string) => void;
  categoryFilter: string;
  onChangeCategoryFilter: (val: string) => void;
  searchQuery: string;
  onChangeSearchQuery: (val: string) => void;
  available: boolean;
  unavailableReason: string | null;
  events: SecurityEventEntry[];
  sinceIso: string | null;
  untilIso: string | null;
  loading: boolean;
}

export function SecurityEventsSection({
  zones,
  selectedZoneId,
  onChangeZoneId,
  hours,
  onChangeHours,
  actionFilter,
  onChangeActionFilter,
  categoryFilter,
  onChangeCategoryFilter,
  searchQuery,
  onChangeSearchQuery,
  available,
  unavailableReason,
  events,
  sinceIso,
  untilIso,
  loading,
}: SecurityEventsSectionProps) {
  return (
    <div className="space-y-4 text-xs">
      <Card padding="md" className="space-y-4">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div>
            <h2 className="text-sm font-semibold text-zinc-950 dark:text-zinc-50">
              Security Events Activity
            </h2>
            <p className="text-zinc-500 dark:text-zinc-400">
              Inspect live firewall, WAF, bot, and access actions recorded by Cloudflare GraphQL telemetry.
            </p>
          </div>
          <StatusIndicator status={available ? 'available' : 'unavailable'} />
        </div>

        <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-5 gap-2">
          <FormField label="Domain / Zone">
            <Select
              compact
              aria-label="Filter security events by zone"
              value={selectedZoneId}
              onChange={(e) => onChangeZoneId(e.target.value)}
            >
              <option value="">All accessible zones</option>
              {zones.map((z) => (
                <option key={z.id} value={z.id}>
                  {z.name}
                </option>
              ))}
            </Select>
          </FormField>

          <FormField label="Event Category">
            <Select
              compact
              aria-label="Filter security events by category"
              value={categoryFilter}
              onChange={(e) => onChangeCategoryFilter(e.target.value)}
            >
              <option value="">All categories</option>
              <option value="Custom WAF">Custom WAF Rule</option>
              <option value="Managed WAF">Managed WAF</option>
              <option value="IP & Country">IP & Country Access</option>
              <option value="Rate Limiting">Rate Limiting</option>
              <option value="Bot Protection">Bot Protection</option>
            </Select>
          </FormField>

          <FormField label="Action Taken">
            <Select
              compact
              aria-label="Filter security events by action"
              value={actionFilter}
              onChange={(e) => onChangeActionFilter(e.target.value)}
            >
              <option value="">All actions</option>
              <option value="block">Block</option>
              <option value="managed_challenge">Managed Challenge</option>
              <option value="jschallenge">JS Challenge</option>
              <option value="challenge">Challenge</option>
              <option value="log">Log</option>
              <option value="skip">Skip / Allow</option>
            </Select>
          </FormField>

          <FormField label="Time Window">
            <Select
              compact
              aria-label="Filter security events time window"
              value={String(hours)}
              onChange={(e) => onChangeHours(Number(e.target.value))}
            >
              <option value="1">Last 1 hour</option>
              <option value="24">Last 24 hours</option>
              <option value="72">Last 3 days</option>
              <option value="168">Last 7 days</option>
            </Select>
          </FormField>

          <FormField label="Search IP, Path, Rule, Ray">
            <div className="relative">
              <Search className="w-3.5 h-3.5 text-zinc-400 absolute left-2.5 top-1/2 -translate-y-1/2 pointer-events-none" aria-hidden="true" />
              <Input
                compact
                type="text"
                value={searchQuery}
                onChange={(e) => onChangeSearchQuery(e.target.value)}
                placeholder="Search IP or path..."
                className="pl-8"
              />
            </div>
          </FormField>
        </div>

        {!available ? (
          <FeedbackBanner
            variant="warning"
            title="Security Event Telemetry Unavailable"
            message={
              unavailableReason ||
              'Cloudflare did not return GraphQL firewall event telemetry for this scope. This indicates missing Analytics permissions or plan restrictions — not necessarily zero security activity.'
            }
          />
        ) : events.length === 0 ? (
          <EmptyState
            icon={Activity}
            title={loading ? 'Querying Cloudflare security events...' : 'No matching security events recorded'}
            description={
              sinceIso && untilIso
                ? `Cloudflare telemetry responded normally for ${formatDateTime(sinceIso)} to ${formatDateTime(untilIso)}, with 0 matching events.`
                : 'Cloudflare telemetry responded normally with 0 matching events in this time window.'
            }
          />
        ) : (
          <div className="overflow-x-auto border border-zinc-200 dark:border-zinc-800 rounded-xl">
            <table className="w-full text-left border-collapse">
              <thead>
                <tr className="border-b border-zinc-200 dark:border-zinc-800 bg-zinc-50/80 dark:bg-zinc-950/60 text-zinc-500 dark:text-zinc-400">
                  <th className="py-2 px-3 font-medium">Timestamp</th>
                  <th className="py-2 px-3 font-medium">Domain / Zone</th>
                  <th className="py-2 px-3 font-medium">Category</th>
                  <th className="py-2 px-3 font-medium">Action</th>
                  <th className="py-2 px-3 font-medium">Source / Client</th>
                  <th className="py-2 px-3 font-medium">Request</th>
                  <th className="py-2 px-3 font-medium">Rule / Ray ID</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-zinc-100 dark:divide-zinc-800/80">
                {events.map((ev, i) => (
                  <tr key={`${ev.rayName || 'ev'}-${i}`} className="hover:bg-zinc-50/90 dark:hover:bg-zinc-800/40 transition-colors">
                    <td className="py-2 px-3 font-mono tabular-nums text-zinc-500 dark:text-zinc-400 whitespace-nowrap">
                      {ev.datetime ? formatDateTime(ev.datetime) : '—'}
                    </td>
                    <td className="py-2 px-3 font-mono text-zinc-800 dark:text-zinc-200">
                      {ev.zoneName || ev.zoneId || '—'}
                    </td>
                    <td className="py-2 px-3 text-zinc-700 dark:text-zinc-300">{ev.category || ev.source || 'Firewall'}</td>
                    <td className="py-2 px-3">
                      <StatusIndicator status={ev.action || 'unknown'} compact />
                    </td>
                    <td className="py-2 px-3 font-mono text-zinc-700 dark:text-zinc-300">
                      {ev.clientIP || '—'} {ev.clientCountryName ? `(${ev.clientCountryName})` : ''}
                    </td>
                    <td className="py-2 px-3 font-mono text-zinc-600 dark:text-zinc-300 max-w-[240px] truncate" title={`${ev.clientRequestHTTPMethodName} ${ev.clientRequestPath}`}>
                      {ev.clientRequestHTTPMethodName} {ev.clientRequestPath || '/'}
                    </td>
                    <td className="py-2 px-3 font-mono text-[11px] text-zinc-500 dark:text-zinc-400">
                      <div>{ev.ruleId ? `Rule: ${ev.ruleId}` : 'Rule: —'}</div>
                      <div>{ev.rayName ? `Ray: ${ev.rayName}` : ''}</div>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </Card>
    </div>
  );
}

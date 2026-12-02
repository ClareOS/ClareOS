import type { LucideIcon } from 'lucide-react';
import { BarChart3 } from 'lucide-react';
import { useId, useState, type KeyboardEvent, type ReactNode } from 'react';
import { Card, ICON_BADGE_CLASSES, type CardVariant } from './Card';
import { EmptyState } from './EmptyState';
import { Skeleton } from './Skeleton';

export const CHART_COLORS = {
  sky: '#38bdf8',
  blue: '#3b82f6',
  indigo: '#6366f1',
  violet: '#8b5cf6',
  cyan: '#06b6d4',
  teal: '#14b8a6',
  emerald: '#10b981',
  orange: '#f97316',
  amber: '#f59e0b',
  pink: '#ec4899',
  rose: '#f43f5e',
  slate: '#64748b',
} as const;

interface ChartCardProps {
  title: string;
  subtitle?: string;
  icon?: LucideIcon;
  variant?: CardVariant;
  actions?: ReactNode;
  loading?: boolean;
  empty?: boolean;
  emptyTitle?: string;
  emptyDescription?: string;
  children: ReactNode;
  className?: string;
}

export function ChartCard({
  title,
  subtitle,
  icon: Icon = BarChart3,
  variant = 'neutral',
  actions,
  loading = false,
  empty = false,
  emptyTitle = 'No data recorded yet',
  emptyDescription = 'Real telemetry and inventory breakdowns appear here automatically once activity is present.',
  children,
  className = '',
}: ChartCardProps) {
  return (
    <Card variant={variant} padding="md" className={`flex flex-col gap-4 ${className}`}>
      <div className="flex flex-wrap items-start justify-between gap-2">
        <div className="flex items-center gap-2.5 min-w-0">
          <span
            className={`w-7 h-7 rounded-md flex items-center justify-center shrink-0 ${ICON_BADGE_CLASSES[variant]}`}
            aria-hidden="true"
          >
            <Icon className="w-3.5 h-3.5" />
          </span>
          <div className="min-w-0">
            <h3 className="text-sm font-semibold text-zinc-900 dark:text-zinc-100 leading-snug truncate">
              {title}
            </h3>
            {subtitle && (
              <p className="text-xs text-zinc-500 dark:text-zinc-400 truncate mt-0.5">{subtitle}</p>
            )}
          </div>
        </div>
        {actions && <div className="flex items-center gap-2 shrink-0">{actions}</div>}
      </div>

      {loading ? (
        <div className="space-y-3 py-4">
          <Skeleton className="h-4 w-1/3" />
          <Skeleton className="h-40 w-full" />
        </div>
      ) : empty ? (
        <div className="py-4 px-2">
          <EmptyState icon={Icon} title={emptyTitle} description={emptyDescription} />
        </div>
      ) : (
        <div className="min-w-0">{children}</div>
      )}
    </Card>
  );
}

export interface DonutSegment {
  label: string;
  value: number;
  color: string;
  detail?: string;
}

interface DonutChartProps {
  segments: DonutSegment[];
  centerLabel?: string;
  centerValue?: string | number;
  size?: number;
}

export function DonutChart({
  segments,
  centerLabel = 'Total',
  centerValue,
  size = 152,
}: DonutChartProps) {
  const chartId = useId().replace(/:/g, '');
  const [hoveredIdx, setHoveredIdx] = useState<number | null>(null);
  const [focusedIdx, setFocusedIdx] = useState<number | null>(null);
  const [selectedIdx, setSelectedIdx] = useState<number | null>(null);

  const activeSegments = segments.filter((s) => s.value > 0);
  const total = activeSegments.reduce((acc, s) => acc + s.value, 0);
  const strokeWidth = 18;
  const radius = (size - strokeWidth) / 2;
  const circumference = 2 * Math.PI * radius;

  const activeIdxForDisplay = hoveredIdx ?? focusedIdx ?? selectedIdx;
  const activeSegment =
    activeIdxForDisplay !== null ? activeSegments[activeIdxForDisplay] ?? null : null;

  let cumulativeFraction = 0;

  return (
    <div className="flex flex-col sm:flex-row items-center gap-5">
      <div className="relative shrink-0" style={{ width: size, height: size }}>
        <svg
          width={size}
          height={size}
          viewBox={`0 0 ${size} ${size}`}
          role="img"
          aria-labelledby={`${chartId}-title ${chartId}-desc`}
          className="-rotate-90 overflow-visible"
        >
          <title id={`${chartId}-title`}>{centerLabel} distribution chart</title>
          <desc id={`${chartId}-desc`}>
            Total {centerValue ?? total}. Breakdown:{' '}
            {segments
              .map((seg) => {
                const pct = total > 0 ? Math.round((seg.value / total) * 100) : 0;
                return `${seg.label} ${seg.value} (${pct}%)`;
              })
              .join(', ')}
            .
          </desc>
          <circle
            cx={size / 2}
            cy={size / 2}
            r={radius}
            fill="none"
            stroke="currentColor"
            strokeWidth={strokeWidth}
            className="text-zinc-100 dark:text-zinc-800"
          />
          {total > 0 &&
            activeSegments.map((seg, idx) => {
              const fraction = seg.value / total;
              const dashLength = Math.max(fraction * circumference - (activeSegments.length > 1 ? 2.5 : 0), 2);
              const dashOffset = -cumulativeFraction * circumference;
              cumulativeFraction += fraction;
              const isHighlighted = activeIdxForDisplay === idx;
              return (
                <circle
                  key={seg.label}
                  cx={size / 2}
                  cy={size / 2}
                  r={radius}
                  fill="none"
                  stroke={seg.color}
                  strokeWidth={isHighlighted ? strokeWidth + 3 : strokeWidth}
                  strokeDasharray={`${dashLength} ${circumference}`}
                  strokeDashoffset={dashOffset}
                  strokeLinecap="butt"
                  className="transition-all duration-150 cursor-pointer"
                  onMouseEnter={() => setHoveredIdx(idx)}
                  onMouseLeave={() => setHoveredIdx(null)}
                  onClick={() => setSelectedIdx((prev) => (prev === idx ? null : idx))}
                />
              );
            })}
        </svg>

        <div className="absolute inset-0 flex flex-col items-center justify-center text-center pointer-events-none px-4">
          <span className="text-[11px] font-medium text-zinc-500 dark:text-zinc-400 truncate max-w-full">
            {activeSegment ? activeSegment.label : centerLabel}
          </span>
          <span className="text-xl font-bold font-mono tabular-nums text-zinc-950 dark:text-zinc-50 leading-tight">
            {activeSegment ? activeSegment.value : centerValue ?? total}
          </span>
        </div>
      </div>

      <div className="flex-1 w-full space-y-1.5 min-w-0">
        {segments.map((seg) => {
          const pct = total > 0 ? Math.round((seg.value / total) * 100) : 0;
          const activeIdx = activeSegments.findIndex((a) => a.label === seg.label);
          const highlighted = activeIdx !== -1 && activeIdxForDisplay === activeIdx;
          const canHighlight = activeIdx !== -1;

          return (
            <button
              key={seg.label}
              type="button"
              disabled={!canHighlight}
              aria-pressed={canHighlight ? selectedIdx === activeIdx : undefined}
              onMouseEnter={() => canHighlight && setHoveredIdx(activeIdx)}
              onMouseLeave={() => setHoveredIdx(null)}
              onFocus={() => canHighlight && setFocusedIdx(activeIdx)}
              onBlur={() => setFocusedIdx(null)}
              onClick={() =>
                canHighlight && setSelectedIdx((prev) => (prev === activeIdx ? null : activeIdx))
              }
              className={`w-full text-left flex items-center justify-between gap-3 px-2.5 py-1.5 rounded-lg text-xs transition-colors ${
                highlighted
                  ? 'bg-zinc-100 dark:bg-zinc-800/90 ring-1 ring-zinc-300 dark:ring-zinc-700'
                  : canHighlight
                    ? 'hover:bg-zinc-50 dark:hover:bg-zinc-800/50'
                    : 'opacity-75 cursor-default'
              }`}
            >
              <div className="flex items-center gap-2 min-w-0">
                <span
                  className="w-2.5 h-2.5 rounded-sm shrink-0"
                  style={{ backgroundColor: seg.color }}
                  aria-hidden="true"
                />
                <span className="text-zinc-700 dark:text-zinc-200 font-medium truncate">
                  {seg.label}
                </span>
              </div>
              <div className="flex items-center gap-2 font-mono tabular-nums shrink-0">
                <span className="font-semibold text-zinc-950 dark:text-zinc-50">{seg.value}</span>
                <span className="text-[11px] text-zinc-500 dark:text-zinc-400 w-9 text-right">
                  {pct}%
                </span>
              </div>
            </button>
          );
        })}

        <div className="sr-only" aria-live="polite">
          {activeSegment
            ? `${activeSegment.label}: ${activeSegment.value} (${
                total > 0 ? Math.round((activeSegment.value / total) * 100) : 0
              }%)`
            : `${centerLabel}: ${centerValue ?? total}`}
        </div>

        <table className="sr-only">
          <caption>{centerLabel} breakdown</caption>
          <thead>
            <tr>
              <th scope="col">Segment</th>
              <th scope="col">Value</th>
              <th scope="col">Share</th>
            </tr>
          </thead>
          <tbody>
            {segments.map((seg) => {
              const pct = total > 0 ? Math.round((seg.value / total) * 100) : 0;
              return (
                <tr key={`sr-${seg.label}`}>
                  <td>{seg.label}</td>
                  <td>{seg.value}</td>
                  <td>{pct}%</td>
                </tr>
              );
            })}
          </tbody>
        </table>
      </div>
    </div>
  );
}

export interface BarDatum {
  label: string;
  value: number;
  secondaryValue?: number;
  color?: string;
  secondaryColor?: string;
  meta?: string;
}

interface HorizontalBarChartProps {
  items: BarDatum[];
  primaryLabel?: string;
  secondaryLabel?: string;
  unit?: string;
}

export function HorizontalBarChart({
  items,
  primaryLabel = 'Count',
  secondaryLabel,
  unit = '',
}: HorizontalBarChartProps) {
  const maxVal = Math.max(
    ...items.map((item) => item.value + (item.secondaryValue ?? 0)),
    1
  );

  return (
    <div className="space-y-3">
      {secondaryLabel && (
        <div className="flex flex-wrap items-center gap-4 text-[11px] text-zinc-500 dark:text-zinc-400">
          <span className="inline-flex items-center gap-1.5">
            <span
              className="w-2.5 h-2.5 rounded-sm"
              style={{ backgroundColor: items[0]?.color || CHART_COLORS.orange }}
              aria-hidden="true"
            />
            <span>{primaryLabel}</span>
          </span>
          <span className="inline-flex items-center gap-1.5">
            <span
              className="w-2.5 h-2.5 rounded-sm"
              style={{ backgroundColor: items[0]?.secondaryColor || CHART_COLORS.rose }}
              aria-hidden="true"
            />
            <span>{secondaryLabel}</span>
          </span>
        </div>
      )}

      <ul className="space-y-2.5" aria-label={`${primaryLabel} bar chart`}>
        {items.map((item) => {
          const total = item.value + (item.secondaryValue ?? 0);
          const primaryPct = Math.round((item.value / maxVal) * 100);
          const secondaryPct = item.secondaryValue ? Math.round((item.secondaryValue / maxVal) * 100) : 0;
          const secondarySummary =
            secondaryLabel && item.secondaryValue !== undefined
              ? `${primaryLabel}: ${item.value}${unit ? ` ${unit}` : ''}, ${secondaryLabel}: ${item.secondaryValue}${unit ? ` ${unit}` : ''}`
              : '';
          return (
            <li key={item.label} className="space-y-1 text-xs">
              <div className="flex items-center justify-between gap-2">
                <span className="font-medium text-zinc-700 dark:text-zinc-200 truncate" title={item.label}>
                  {item.label}
                </span>
                <span className="font-mono tabular-nums text-[11px] text-zinc-600 dark:text-zinc-300 shrink-0">
                  {total}
                  {unit ? ` ${unit}` : ''}
                  {item.meta ? ` · ${item.meta}` : ''}
                </span>
              </div>
              <div
                className="h-2 w-full rounded-md bg-zinc-100 dark:bg-zinc-800 overflow-hidden flex"
                role="img"
                aria-label={`${item.label}: ${total}${unit ? ` ${unit}` : ''}${secondarySummary ? ` (${secondarySummary})` : ''}`}
              >
                <div
                  className="h-full transition-all duration-300"
                  style={{
                    width: `${Math.max(primaryPct, item.value > 0 ? 3 : 0)}%`,
                    backgroundColor: item.color || CHART_COLORS.orange,
                  }}
                />
                {secondaryPct > 0 && (
                  <div
                    className="h-full transition-all duration-300"
                    style={{
                      width: `${Math.max(secondaryPct, 3)}%`,
                      backgroundColor: item.secondaryColor || CHART_COLORS.rose,
                    }}
                  />
                )}
              </div>
              {secondarySummary && (
                <div className="flex flex-wrap items-center gap-3 text-[11px] font-mono tabular-nums text-zinc-500 dark:text-zinc-400">
                  <span>
                    {primaryLabel}: {item.value}
                    {unit ? ` ${unit}` : ''}
                  </span>
                  <span>
                    {secondaryLabel}: {item.secondaryValue}
                    {unit ? ` ${unit}` : ''}
                  </span>
                </div>
              )}
            </li>
          );
        })}
      </ul>

      <table className="sr-only">
        <caption>{primaryLabel} comparison</caption>
        <thead>
          <tr>
            <th scope="col">Item</th>
            <th scope="col">{primaryLabel}</th>
            {secondaryLabel && <th scope="col">{secondaryLabel}</th>}
            <th scope="col">Total</th>
          </tr>
        </thead>
        <tbody>
          {items.map((item) => (
            <tr key={`sr-bar-${item.label}`}>
              <td>{item.label}</td>
              <td>
                {item.value}
                {unit ? ` ${unit}` : ''}
              </td>
              {secondaryLabel && (
                <td>
                  {item.secondaryValue ?? 0}
                  {unit ? ` ${unit}` : ''}
                </td>
              )}
              <td>
                {item.value + (item.secondaryValue ?? 0)}
                {unit ? ` ${unit}` : ''}
              </td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}

export interface TimeSeriesPoint {
  label: string;
  primary: number;
  secondary?: number;
}

interface AreaTrendChartProps {
  points: TimeSeriesPoint[];
  primaryLabel: string;
  secondaryLabel?: string;
  primaryColor?: string;
  secondaryColor?: string;
  unit?: string;
  height?: number;
}

export function AreaTrendChart({
  points,
  primaryLabel,
  secondaryLabel,
  primaryColor = CHART_COLORS.orange,
  secondaryColor = CHART_COLORS.rose,
  unit = '',
  height = 176,
}: AreaTrendChartProps) {
  const chartId = useId().replace(/:/g, '');
  const [hoverIdx, setHoverIdx] = useState<number | null>(null);
  const [focusIdx, setFocusIdx] = useState<number | null>(null);
  const width = 640;
  const padLeft = 10;
  const padRight = 10;
  const padTop = 14;
  const padBottom = 10;
  const innerW = width - padLeft - padRight;
  const innerH = height - padTop - padBottom;

  const maxPrimary = points.length > 0 ? Math.max(...points.map((p) => p.primary)) : 0;
  const maxSecondary =
    secondaryLabel && points.some((p) => p.secondary !== undefined)
      ? Math.max(...points.map((p) => p.secondary ?? 0))
      : null;
  const maxVal = Math.max(
    ...points.map((p) => Math.max(p.primary, p.secondary ?? 0)),
    1
  );
  const latestPoint = points.length > 0 ? points[points.length - 1] : null;

  const getCoords = (idx: number, val: number) => {
    const x = points.length <= 1 ? padLeft + innerW / 2 : padLeft + (idx / (points.length - 1)) * innerW;
    const y = padTop + innerH - (val / maxVal) * innerH;
    return { x, y };
  };

  const primaryLine = points
    .map((p, idx) => {
      const { x, y } = getCoords(idx, p.primary);
      return `${idx === 0 ? 'M' : 'L'} ${x.toFixed(1)} ${y.toFixed(1)}`;
    })
    .join(' ');

  const primaryArea =
    points.length > 0
      ? `${primaryLine} L ${getCoords(points.length - 1, 0).x.toFixed(1)} ${(padTop + innerH).toFixed(1)} L ${getCoords(0, 0).x.toFixed(1)} ${(padTop + innerH).toFixed(1)} Z`
      : '';

  const secondaryLine =
    secondaryLabel && points.some((p) => p.secondary !== undefined)
      ? points
          .map((p, idx) => {
            const { x, y } = getCoords(idx, p.secondary ?? 0);
            return `${idx === 0 ? 'M' : 'L'} ${x.toFixed(1)} ${y.toFixed(1)}`;
          })
          .join(' ')
      : '';

  const activeIdx = hoverIdx ?? focusIdx;
  const activePoint = activeIdx !== null ? points[activeIdx] ?? null : null;
  const gradId = `area-grad-${chartId}`;

  const handleSvgKeyDown = (e: KeyboardEvent<SVGSVGElement>) => {
    if (points.length === 0) return;
    if (e.key === 'ArrowRight') {
      e.preventDefault();
      setFocusIdx((prev) => (prev === null ? 0 : Math.min(points.length - 1, prev + 1)));
    } else if (e.key === 'ArrowLeft') {
      e.preventDefault();
      setFocusIdx((prev) => (prev === null ? points.length - 1 : Math.max(0, prev - 1)));
    } else if (e.key === 'Home') {
      e.preventDefault();
      setFocusIdx(0);
    } else if (e.key === 'End') {
      e.preventDefault();
      setFocusIdx(points.length - 1);
    } else if (e.key === 'Escape') {
      setFocusIdx(null);
    }
  };

  return (
    <div className="space-y-2.5">
      <div className="flex flex-wrap items-center justify-between gap-2 text-[11px]">
        <div className="flex flex-wrap items-center gap-4 text-zinc-500 dark:text-zinc-400">
          <span className="inline-flex items-center gap-1.5">
            <span
              className="w-2.5 h-2.5 rounded-sm"
              style={{ backgroundColor: primaryColor }}
              aria-hidden="true"
            />
            <span>{primaryLabel}</span>
          </span>
          {secondaryLabel && (
            <span className="inline-flex items-center gap-1.5">
              <span
                className="w-2.5 h-2.5 rounded-sm"
                style={{ backgroundColor: secondaryColor }}
                aria-hidden="true"
              />
              <span>{secondaryLabel}</span>
            </span>
          )}
        </div>

        <div className="font-mono tabular-nums text-zinc-600 dark:text-zinc-300 min-h-[18px]" aria-live="polite">
          {activePoint ? (
            <span>
              {activePoint.label} · <strong>{activePoint.primary}</strong>
              {unit ? ` ${unit}` : ''}
              {secondaryLabel && activePoint.secondary !== undefined
                ? ` · ${secondaryLabel}: ${activePoint.secondary}${unit ? ` ${unit}` : ''}`
                : ''}
            </span>
          ) : (
            <span className="text-zinc-500 dark:text-zinc-400">
              Latest: {latestPoint ? `${latestPoint.primary}${unit ? ` ${unit}` : ''}` : '—'} · Peak:{' '}
              {maxPrimary}
              {unit ? ` ${unit}` : ''}
              {maxSecondary !== null ? ` · ${secondaryLabel} Peak: ${maxSecondary}${unit ? ` ${unit}` : ''}` : ''}
            </span>
          )}
        </div>
      </div>

      <div className="relative w-full">
        <svg
          viewBox={`0 0 ${width} ${height}`}
          tabIndex={0}
          onKeyDown={handleSvgKeyDown}
          onBlur={() => setFocusIdx(null)}
          className="w-full h-44 overflow-visible rounded-lg focus:outline-none focus-visible:ring-2 focus-visible:ring-orange-500"
          role="img"
          aria-labelledby={`${chartId}-title ${chartId}-desc`}
        >
          <title id={`${chartId}-title`}>{primaryLabel} trend chart</title>
          <desc id={`${chartId}-desc`}>
            {points.length} data points from {points[0]?.label ?? 'start'} to{' '}
            {latestPoint?.label ?? 'end'}. Peak {primaryLabel}: {maxPrimary}
            {unit ? ` ${unit}` : ''}. Latest: {latestPoint?.primary ?? 0}
            {unit ? ` ${unit}` : ''}. Use Left and Right arrow keys to inspect individual points.
          </desc>
          <defs>
            <linearGradient id={gradId} x1="0" y1="0" x2="0" y2="1">
              <stop offset="0%" stopColor={primaryColor} stopOpacity="0.22" />
              <stop offset="100%" stopColor={primaryColor} stopOpacity="0.01" />
            </linearGradient>
          </defs>

          {[0.25, 0.5, 0.75, 1].map((frac) => {
            const y = padTop + innerH - frac * innerH;
            return (
              <line
                key={frac}
                x1={padLeft}
                x2={width - padRight}
                y1={y}
                y2={y}
                stroke="currentColor"
                strokeDasharray="3 4"
                className="text-zinc-200 dark:text-zinc-800"
              />
            );
          })}

          {primaryArea && <path d={primaryArea} fill={`url(#${gradId})`} />}
          {primaryLine && (
            <path d={primaryLine} fill="none" stroke={primaryColor} strokeWidth="2.5" strokeLinejoin="round" />
          )}
          {secondaryLine && (
            <path
              d={secondaryLine}
              fill="none"
              stroke={secondaryColor}
              strokeWidth="2"
              strokeDasharray="4 3"
              strokeLinejoin="round"
            />
          )}

          {points.map((p, idx) => {
            const { x, y } = getCoords(idx, p.primary);
            const active = activeIdx === idx;
            return (
              <g key={`${p.label}-${idx}`}>
                <rect
                  x={x - innerW / Math.max(points.length * 2, 2)}
                  y={0}
                  width={innerW / Math.max(points.length, 1)}
                  height={height}
                  fill="transparent"
                  className="cursor-pointer"
                  onMouseEnter={() => setHoverIdx(idx)}
                  onMouseLeave={() => setHoverIdx(null)}
                />
                {active && (
                  <line
                    x1={x}
                    x2={x}
                    y1={padTop}
                    y2={padTop + innerH}
                    stroke={primaryColor}
                    strokeOpacity="0.45"
                    strokeDasharray="3 3"
                  />
                )}
                <circle
                  cx={x}
                  cy={y}
                  r={active ? 4.5 : 2.5}
                  fill={primaryColor}
                  stroke="currentColor"
                  strokeWidth={active ? 1.5 : 0}
                  className="text-white dark:text-zinc-900"
                />
              </g>
            );
          })}
        </svg>

        {points.length > 1 && (
          <div className="flex items-center justify-between text-[10px] font-mono text-zinc-400 dark:text-zinc-500 pt-1">
            <span>{points[0].label}</span>
            {points.length > 2 && <span>{points[Math.floor(points.length / 2)].label}</span>}
            <span>{points[points.length - 1].label}</span>
          </div>
        )}

        <table className="sr-only">
          <caption>{primaryLabel} time series</caption>
          <thead>
            <tr>
              <th scope="col">Bucket</th>
              <th scope="col">{primaryLabel}</th>
              {secondaryLabel && <th scope="col">{secondaryLabel}</th>}
            </tr>
          </thead>
          <tbody>
            {points.map((pt, idx) => (
              <tr key={`sr-ts-${pt.label}-${idx}`}>
                <td>{pt.label}</td>
                <td>
                  {pt.primary}
                  {unit ? ` ${unit}` : ''}
                </td>
                {secondaryLabel && (
                  <td>
                    {pt.secondary ?? 0}
                    {unit ? ` ${unit}` : ''}
                  </td>
                )}
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </div>
  );
}


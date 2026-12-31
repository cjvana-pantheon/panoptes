import { useId, useState, type CSSProperties } from 'react';
import { ArrowRight, CaretDown, ChartBar, Table } from '@phosphor-icons/react';
import { navigate } from '../navigation.js';
import { Mark } from '../ui.js';
import { findingTrace } from './finding-trace.js';
import './pulse.css';

type Day = { day: string; opened: number; closed: number };
export type RangeDays = 7 | 14 | 30;
const levels = ['critical', 'high', 'medium', 'low', 'info'] as const;
const count = (n: number) => n.toLocaleString();
const shortDate = (iso: string, year = false) =>
  new Date(iso + 'T12:00:00Z').toLocaleDateString(undefined, {
    month: 'short',
    day: 'numeric',
    ...(year ? { year: 'numeric' } : {}),
    timeZone: 'UTC',
  });
const alt = (day: Day) =>
  shortDate(day.day, true) + ', ' + count(day.opened) + ' opened, ' + count(day.closed) + ' closed';
function scale(peak: number) {
  if (peak <= 4) return Array.from({ length: peak + 1 }, (_, i) => i);
  const base = 10 ** Math.floor(Math.log10(peak / 4));
  const step = Math.ceil(peak / (base * 4)) * base;
  return Array.from({ length: 1 + Math.ceil(peak / step) }, (_, i) => i * step);
}
const formatTick = new Intl.NumberFormat(undefined, {
  notation: 'compact',
  maximumFractionDigits: 1,
});
function ActivityFigure({ days, opened, closed }: { days: Day[]; opened: number; closed: number }) {
  const [index, inspect] = useState<number | null>(null);
  const [focus, setFocus] = useState(false);
  const n = days.length;
  const active = index === null ? n - 1 : Math.max(0, Math.min(index, n - 1));
  const point = days[active];
  if (!point) return null;
  const peak = Math.max(1, ...days.flatMap((day) => [day.opened, day.closed]));
  const ticks = scale(peak);
  const ceiling = ticks.at(-1) ?? 1;
  const percent = (v: number) => (100 * v) / ceiling + '%';
  const dates =
    n === 7
      ? [0, 1, 2, 3, 4, 5, 6]
      : [...new Set(Array.from({ length: 5 }, (_, i) => Math.round((i * (n - 1)) / 4)))];
  // The slider thumb spans one day. Anchor each sample at its center so
  // a tap on a marker and the keyboard select the same UTC observation.
  const openings = findingTrace(days, 'opened', ceiling);
  const show = index !== null || focus;
  return (
    <figure
      className="activity-figure"
      aria-label={count(opened) + ' opened and ' + count(closed) + ' closed over ' + n + ' days'}
    >
      <div className="history-plot" style={{ '--day-width': 100 / n + '%' } as CSSProperties}>
        <div className="history-axis" aria-hidden="true">
          {ticks.map((t) => (
            <div key={t} className="history-grid" style={{ bottom: percent(t) }}>
              <span>{formatTick.format(t)}</span>
            </div>
          ))}
        </div>
        <svg
          className="history-trace"
          aria-hidden="true"
          viewBox={'0 0 ' + n + ' ' + ceiling}
          preserveAspectRatio="none"
        >
          <path className="trace-open" vectorEffect="non-scaling-stroke" fill="none" d={openings} />
          <path
            className="trace-closed"
            vectorEffect="non-scaling-stroke"
            fill="none"
            d={findingTrace(days, 'closed', ceiling)}
          />
        </svg>
        <div className="history-series" aria-hidden="true">
          {days.map((d, i) => (
            <div
              className="history-day"
              key={d.day}
              data-active={i === active}
              data-equal={d.opened === d.closed}
            >
              <span className="sample-stem" style={{ height: percent(d.opened) }} />
              {(['opened', 'closed'] as const).map((key) => (
                <i
                  key={key}
                  data-series={key}
                  style={{ bottom: percent(d[key]) }}
                  hidden={d[key] === 0}
                />
              ))}
            </div>
          ))}
        </div>
        {dates.map((d, i) => {
          const t = days[d];
          return t ? (
            <time
              key={d}
              aria-hidden="true"
              dateTime={t.day}
              className="history-date"
              data-minor={n === 7 ? i !== 0 && i !== 3 && i !== 6 : i % 2 === 1}
              style={{
                left: 'clamp(21px, ' + (100 * (d + 0.5)) / n + '%, 100% - 21px)',
                transform: 'translateX(-50%)',
              }}
            >
              {shortDate(t.day)}
            </time>
          ) : null;
        })}
        <input
          type="range"
          className="history-slider"
          aria-label="Inspect daily activity"
          min={0}
          max={n - 1}
          step={1}
          value={active}
          aria-valuetext={alt(point)}
          onPointerMove={(e) => {
            if (e.pointerType !== 'mouse' || e.buttons) return;
            const rect = e.currentTarget.getBoundingClientRect();
            inspect(Math.floor((n * (e.clientX - rect.left)) / rect.width));
          }}
          onPointerDown={(e) => {
            // Touch and pen inputs can leave before the native range gains focus.
            if (e.pointerType !== 'mouse') e.currentTarget.focus({ preventScroll: true });
          }}
          onPointerLeave={(e) => {
            if (e.pointerType === 'mouse' && !e.currentTarget.matches(':focus')) inspect(null);
          }}
          onFocus={() => setFocus(true)}
          onBlur={() => {
            setFocus(false);
            inspect(null);
          }}
          onChange={(e) => inspect(e.currentTarget.valueAsNumber)}
          onKeyDown={(e) => {
            if (e.key === 'Escape') {
              e.currentTarget.blur();
              inspect(null);
            }
          }}
        />
      </div>
      <figcaption className="history-readout" aria-hidden="true">
        <span className={show ? 'history-tip' : 'history-latest'}>
          <time dateTime={point.day}>{shortDate(point.day, true)} UTC</time>
          <span>
            <b>{count(point.opened)}</b> opened
          </span>
          <span>
            <b>{count(point.closed)}</b> closed
          </span>
        </span>
      </figcaption>
    </figure>
  );
}
export function Trend({
  days,
  range,
  setRange,
  loading,
}: {
  days: Day[];
  range: RangeDays;
  setRange: (value: RangeDays) => void;
  loading: boolean;
}) {
  const [expanded, expand] = useState(false);
  const tableId = useId();
  const opened = days.reduce((total, d) => total + d.opened, 0);
  const closed = days.reduce((total, d) => total + d.closed, 0);
  return (
    <section className="desk-panel trend-panel" aria-label="Finding activity" aria-busy={loading}>
      <div className="trend-header">
        <div>
          <h2>Finding activity</h2>
          <div className="plot-key">
            <span>
              <i data-series="opened" aria-hidden="true" />
              <b>{count(opened)}</b> opened
            </span>
            <span>
              <i data-series="closed" aria-hidden="true" />
              <b>{count(closed)}</b> closed
            </span>
          </div>
        </div>
        <div role="group" aria-label="Activity period" className="option-track">
          {([7, 14, 30] as const).map((n) => (
            <button
              key={n}
              type="button"
              aria-label={n + 'd, ' + n + ' days'}
              aria-pressed={range === n}
              onClick={() => setRange(n)}
            >
              {n}d
            </button>
          ))}
        </div>
      </div>
      {opened + closed > 0 ? (
        <ActivityFigure key={days.length} days={days} opened={opened} closed={closed} />
      ) : (
        <div className="history-empty">
          <ChartBar size={26} aria-hidden="true" />
          <p>No findings opened or closed in this period.</p>
        </div>
      )}
      <div className="plot-controls">
        <span aria-live="polite">
          Last {days.length} days &middot; UTC
          {loading ? <> &middot; Updating {range} days...</> : null}
        </span>
        <button
          type="button"
          aria-expanded={expanded}
          aria-controls={tableId}
          onClick={() => expand(!expanded)}
        >
          <Table size={15} aria-hidden="true" />
          {expanded ? 'Hide daily totals' : 'View daily totals'}
          <CaretDown size={12} aria-hidden="true" />
        </button>
      </div>
      <div id={tableId} hidden={!expanded}>
        {expanded ? (
          <table className="history-table">
            <caption>
              Daily totals in UTC. Reopened findings count as openings. Closures include accepted
              risks, false positives and retired findings.
            </caption>
            <thead>
              <tr>
                <th scope="col">Date</th>
                <th scope="col">Opened</th>
                <th scope="col">Closed</th>
              </tr>
            </thead>
            <tbody>
              {days.map((d) => (
                <tr key={d.day}>
                  <th scope="row">
                    <time dateTime={d.day}>{shortDate(d.day, true)}</time>
                  </th>
                  <td>{count(d.opened)}</td>
                  <td>{count(d.closed)}</td>
                </tr>
              ))}
            </tbody>
          </table>
        ) : null}
      </div>
    </section>
  );
}

type Breakdown = Record<(typeof levels)[number], number> & { open: number };
export function SeverityBreakdown({ metrics }: { metrics: Breakdown }) {
  return (
    <section className="desk-panel severity-panel" aria-label="Work by severity">
      <div className="severity-heading">
        <h2>Work by severity</h2>
        <span>{count(metrics.open)} open</span>
      </div>
      <div className="severity-balance" aria-hidden="true">
        {metrics.open > 0
          ? levels.map((level) =>
              metrics[level] > 0 ? (
                <span
                  key={level}
                  style={{
                    background: 'var(--mark-' + level + ')',
                    width: (metrics[level] * 100) / metrics.open + '%',
                  }}
                />
              ) : null
            )
          : null}
      </div>
      <div className="severity-key">
        {levels.map((level) => (
          <button
            key={level}
            type="button"
            onClick={() =>
              navigate('/work', { state: { view: 'queue', queue: 'all', severity: level } })
            }
          >
            <Mark value={level} />
            <span className="level-scale" aria-hidden="true">
              <i
                style={{
                  backgroundColor: 'var(--mark-' + level + ')',
                  width: (metrics.open ? (metrics[level] * 100) / metrics.open : 0) + '%',
                }}
              />
            </span>
            <strong>{count(metrics[level])}</strong>
            <span className="sr-only">view work</span>
            <ArrowRight aria-hidden="true" size={15} />
          </button>
        ))}
      </div>
    </section>
  );
}

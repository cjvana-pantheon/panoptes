import { useEffect, useRef, type ReactNode } from 'react';
import { DEPENDABOT_STATES } from '@panoptes/core/providers';
import { ArrowUp, ArrowRight } from '@phosphor-icons/react';
import { formatTime } from '../format.js';
import { useLoad } from '../load.js';
import { navigate } from '../navigation.js';
import { Button, ErrorNotice, Link, Mark, Pager, Text, useApp } from '../ui.js';
import {
  alertHistory,
  alertsSchema,
  type AlertSelection,
  type SavedAlert,
} from './dependabot-schema.js';
import type { Feed } from './providers-schema.js';
import './dependabot.css';

const names = {
  all: 'All states',
  open: 'Open',
  fixed: 'Fixed',
  dismissed: 'Dismissed',
  auto_dismissed: 'Auto-dismissed',
};

export function useSavedAlerts(selection: AlertSelection | null) {
  const { api } = useApp();
  const cursor = selection?.pages.at(-1);
  const input = selection && {
    source: selection.source,
    ...(selection.state === 'all' ? {} : { state: selection.state }),
    ...(cursor ? { cursor } : {}),
    limit: 20,
  };
  return useLoad(
    async () => {
      if (!input) return null;
      const result = await api.call('dependabot.list', input, alertsSchema);
      return { ...result, readAt: new Date().toISOString() };
    },
    JSON.stringify(input),
    { keepOnReadFailure: true }
  );
}

function AlertRow({
  alert,
  selection,
}: {
  alert: SavedAlert;
  selection: AlertSelection;
}): ReactNode {
  return (
    <li className="saved-alert-row">
      <div className="min-w-0">
        <h3 className="flex flex-wrap items-baseline gap-x-2 text-sm font-semibold">
          <span className="data-type text-muted">#{alert.number}</span>
          <bdi>
            <Text value={alert.package_name} />
          </bdi>
        </h3>
        <p className="mt-1 text-xs text-muted">
          <bdi>
            <Text value={alert.ecosystem} />
          </bdi>{' '}
          &middot;{' '}
          <code>
            <bdi>
              <Text value={alert.manifest_path} />
            </bdi>
          </code>
        </p>
      </div>
      <span>
        <Mark value={alert.severity} />
      </span>
      <div>
        <p className="font-medium">{names[alert.state]}</p>
        <p className="text-xs text-muted">
          Updated <time dateTime={alert.updated_at}>{formatTime(alert.updated_at)}</time>
        </p>
        {alert.missing ? (
          <p className="mt-1 text-xs text-mark-high">
            Missing from latest import. Last seen{' '}
            <time dateTime={alert.last_seen_at}>{formatTime(alert.last_seen_at)}</time>
          </p>
        ) : null}
      </div>
      {alert.finding_id ? (
        <Link
          to={'/findings/' + alert.finding_id}
          state={alertHistory(selection)}
          className="inline-flex min-h-11 items-center gap-2 justify-self-start font-medium underline underline-offset-4 hover:text-muted"
        >
          Open finding<span className="sr-only"> for alert #{alert.number}</span>
          <ArrowRight size={16} aria-hidden="true" />
        </Link>
      ) : (
        <span className="text-xs text-muted">No linked finding</span>
      )}
    </li>
  );
}

export function DependabotAlerts({
  label,
  selection,
  page,
  refreshing,
  onRefresh,
}: {
  label: Feed['label'];
  refreshing: boolean;
  onRefresh: () => void;
  selection: AlertSelection;
  page: ReturnType<typeof useSavedAlerts>;
}): ReactNode {
  const { analytics } = useApp();
  const heading = useRef<HTMLHeadingElement>(null);
  const refresh = useRef<HTMLButtonElement>(null);
  const moving = useRef(false);
  const results = useRef<HTMLParagraphElement>(null);
  const { source, state, pages } = selection;
  const { data, loading, error } = page;
  // Coverage and this page load independently. The first successful import can
  // land between those reads, so only this page can distinguish waiting from zero.
  const counts = data?.last_ok_at ? data.counts : null;
  const next = data?.next_cursor;
  const opener = 'toggle-' + source;

  function pageSummary() {
    if (!data) return '';
    if (!counts)
      return 'Waiting for the first successful import. Check the feed status and refresh alerts after the next attempt.';
    if (!counts.total) return 'No alerts saved for this repository.';
    if (!data.items.length)
      return pages.length
        ? 'No alerts remain on this page. Return to the previous page.'
        : 'No alerts match this state. Choose All states to see the saved history.';
    const total = counts[state === 'all' ? 'total' : state];
    return `Page ${pages.length + 1} \u00b7 ${data.items.length} of ${total} matching ${total === 1 ? 'alert' : 'alerts'} \u00b7 Latest updates first`;
  }

  useEffect(() => {
    const active = document.activeElement;
    if (active === document.body || active?.id === 'main' || active?.id === opener) {
      heading.current?.focus({ preventScroll: true });
      heading.current?.scrollIntoView({ block: 'start' });
    }
  }, [opener]);

  // Paging removes the previous button. Respect a focus change made during the read.
  useEffect(() => {
    if (!moving.current || loading) return;
    moving.current = false;
    if (document.activeElement !== document.body) return;
    const target = error ? refresh.current : results.current;
    target?.focus({ preventScroll: true });
    target?.scrollIntoView({ block: 'start' });
  }, [loading, error]);

  function apply(filter: AlertSelection['state'], trail: string[], paging = false) {
    moving.current = paging;
    navigate('/providers', {
      state: alertHistory({ source, state: filter, pages: trail }),
      replace: true,
    });
  }
  return (
    <section
      id="saved-alerts"
      aria-labelledby="saved-title"
      className="saved-alerts ph-no-capture flex min-w-0 flex-col gap-3"
    >
      <div className="flex flex-wrap items-center justify-between gap-2">
        <h2 id="saved-title" ref={heading} tabIndex={-1} className="text-base font-semibold">
          Dependabot alerts{' '}
          <span className="ml-1 font-normal text-muted">
            <Text value={label} />
          </span>
        </h2>
        <div className="flex flex-wrap gap-2">
          <Button ref={refresh} busy={loading || refreshing} onClick={onRefresh}>
            {error ? 'Retry alerts' : 'Refresh alerts'}
          </Button>
          <Button
            variant="quiet"
            onClick={() => {
              navigate('/providers', { state: {}, replace: true });
              document.getElementById(opener)?.focus();
            }}
          >
            <ArrowUp size={16} aria-hidden="true" />
            Back to feeds
          </Button>
        </div>
      </div>
      <p className="text-sm text-muted">
        Saved GitHub states for this repository. Finding status is separate. These alerts do not
        verify a commit.
      </p>
      {data?.last_ok_at ? (
        <p className="text-sm text-muted">
          Last known import <time dateTime={data.last_ok_at}>{formatTime(data.last_ok_at)}</time>{' '}
          (local time).
        </p>
      ) : null}
      <div className="option-track" role="group" aria-label="GitHub alert state">
        {(['all', ...DEPENDABOT_STATES] as const).map((choice) => (
          <button
            key={choice}
            type="button"
            aria-pressed={choice === state}
            onClick={() => apply(choice, [])}
          >
            {names[choice]}{' '}
            <span className="font-mono">{counts?.[choice === 'all' ? 'total' : choice] ?? ''}</span>
          </button>
        ))}
      </div>
      {counts?.missing ? (
        <p className="text-sm text-mark-high">
          {counts.missing} {counts.missing === 1 ? 'alert was' : 'alerts were'} missing from the
          latest import. Counts include their last known states.
        </p>
      ) : null}
      {error ? (
        <ErrorNotice
          surface="page"
          capability="dependabot.list"
          analytics={analytics}
          code={error}
          internalMessage="The desk could not load saved alerts. Check the connection and retry."
        />
      ) : null}
      {loading ? (
        <p role="status" className="text-sm text-muted">
          Loading saved alerts...
        </p>
      ) : null}
      {data ? (
        <>
          {error || loading ? (
            <p className="text-sm text-muted">
              Showing saved results read at {formatTime(data.readAt)}.
            </p>
          ) : null}
          <p ref={results} role="status" tabIndex={-1} className="text-sm text-muted">
            {pageSummary()}
          </p>
          {data.items.length ? (
            <ol
              aria-label="Saved GitHub alerts"
              aria-busy={loading}
              className="divide-y divide-line rounded-[var(--radius-control)] border border-line bg-surface"
            >
              {data.items.map((alert) => (
                <AlertRow key={alert.number} alert={alert} selection={selection} />
              ))}
            </ol>
          ) : null}
        </>
      ) : null}
      <Pager
        busy={loading}
        canPrevious={pages.length > 0}
        canNext={!!next}
        onPrevious={() => apply(state, pages.slice(0, -1), true)}
        onNext={() => {
          if (next) apply(state, [...pages, next], true);
        }}
      />
    </section>
  );
}

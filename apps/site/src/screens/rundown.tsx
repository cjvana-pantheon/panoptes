// The security rundown: one ranked list of what to act on, read like a show rundown. Row 1 is
// what comes next. Every figure comes from rundown.list; the screen invents no text about a record.
import {
  type KeyboardEvent,
  type ReactNode,
  type RefObject,
  useLayoutEffect,
  useRef,
  useState,
} from 'react';
import {
  ArrowClockwise,
  ArrowSquareOut,
  CaretRight,
  FileArrowUp,
  Printer,
  UserPlus,
  X,
} from '@phosphor-icons/react';
import { flushSync } from 'react-dom';
import { z } from 'zod';
import { label } from '../enums.js';
import { formatTime } from '../format.js';
import { useLoad } from '../load.js';
import { INSPECTOR_QUERY, useMedia } from '../media.js';
import { navigate } from '../navigation.js';
import {
  Button,
  Dialog,
  ErrorNotice,
  Link,
  Mark,
  PrintBriefingHeader,
  ScreenHeader,
  Text,
  printCurrentBriefing,
  useApp,
} from '../ui.js';
import { OwnerConflict, inactiveOwnerLabel } from './ticket-owner.js';
import { ErrorLine, ack, outside as word, useAction, useListState } from './workflow-ui.js';
import { PathChips, StatusPill, SteppedAttackPath } from './parity-ui.js';
import './rundown.css';

const pathStepSchema = z.object({
  kind: z.string(),
  label: word,
  via: z.string().nullable(),
});

const itemSchema = z.object({
  kind: z.enum(['finding', 'alert', 'case', 'chain']),
  id: z.guid(),
  rank: z.int(),
  segment: z.enum(['act_now', 'this_week', 'watching']),
  title: word,
  why: z.array(z.string()),
  severity: z.string(),
  status: z.string(),
  source: z.string().nullable(),
  repository: word.nullable(),
  workspace: word.nullable(),
  owner_account_id: z.guid().nullable(),
  owner_name: word.nullable(),
  owner_inactive: z.boolean(),
  mine: z.boolean(),
  due_at: z.iso.datetime().nullable(),
  overdue: z.boolean(),
  opened_at: z.iso.datetime(),
  path: z.array(pathStepSchema).nullable().default(null),
  chain_id: z.guid().nullable().default(null),
  exploited: z.boolean().default(false),
  exploit_available: z.boolean().default(false),
  exposed: z.boolean().default(false),
});
const pageSchema = z.object({
  items: z.array(itemSchema),
  next_cursor: z.string().nullable(),
  at: z.iso.datetime(),
  totals: z.object({
    open: z.int(),
    act_now: z.int(),
    this_week: z.int(),
    watching: z.int(),
    overdue: z.int(),
    unassigned: z.int(),
  }),
  coverage: z.object({ workspaces: z.int(), feeds: z.int(), feeds_fresh: z.int() }),
});
type Item = z.infer<typeof itemSchema>;
type Page = z.infer<typeof pageSchema>;

const SEGMENTS = [
  ['act_now', 'Act now'],
  ['this_week', 'This week'],
  ['watching', 'Watching'],
] as const;
const keyOf = (item: Item) => item.kind + ':' + item.id;
const num = (n: number) => n.toLocaleString();
const DAY = new Intl.DateTimeFormat(undefined, { day: 'numeric', month: 'short' });
const UTC = new Intl.DateTimeFormat('en-GB', {
  day: 'numeric',
  month: 'short',
  year: 'numeric',
  hour: '2-digit',
  minute: '2-digit',
  hour12: false,
  timeZone: 'UTC',
});
/** Only a finding or a case can be owned. A suspended owner holds it until someone claims it. */
const unowned = (item: Item) =>
  (item.kind === 'finding' || item.kind === 'case') &&
  (item.owner_account_id === null || item.owner_inactive);
function ownerText(item: Item): ReactNode {
  if (item.kind === 'alert' || item.kind === 'chain') return null;
  if (item.owner_inactive) return inactiveOwnerLabel;
  if (item.mine) return 'You';
  return item.owner_name ? <Text value={item.owner_name} /> : 'Unassigned';
}
/** Where a record's own screen is, and what the link is called. */
function record(item: Item): {
  to: string;
  name: string;
  note: string;
  state?: Record<string, string>;
} {
  if (item.kind === 'finding')
    return {
      to: '/findings/' + item.id,
      name: 'Open finding',
      note: 'Triage, comments and exception requests are on the finding.',
    };
  if (item.kind === 'case')
    return {
      to: '/cases/' + item.id,
      name: 'Open case',
      note: 'Notes, the timeline and linked alerts are on the case.',
    };
  if (item.kind === 'chain')
    return {
      to: '/attack-paths',
      name: 'Open attack path',
      note: 'Steps, graph evidence and triage decisions are in Attack paths.',
      state: { chain: item.chain_id ?? item.id },
    };
  return {
    to: '/alerts',
    name: 'Open alerts',
    note: 'The alert, its events and any linked case are in Alerts.',
  };
}

/** The width of an element, kept current. Zero until it is first measured. */
function useWidth(target: RefObject<HTMLElement | null>): number {
  const [width, setWidth] = useState(0);
  useLayoutEffect(() => {
    const element = target.current;
    if (!element) return;
    const watch = new ResizeObserver(() => setWidth(element.getBoundingClientRect().width));
    watch.observe(element);
    setWidth(element.getBoundingClientRect().width);
    return () => watch.disconnect();
  }, [target]);
  return width;
}

function Place({ item }: { item: Item }): ReactNode {
  return (
    <>
      <span className="rundown-repo">
        {item.repository ? <Text value={item.repository} /> : label(item.kind)}
      </span>
      <span className="rundown-folder">
        {item.workspace ? (
          <Text value={item.workspace} />
        ) : item.repository ? null : (
          label(item.source ?? item.status)
        )}
      </span>
    </>
  );
}

function Due({ item }: { item: Item }): ReactNode {
  if (item.due_at === null) return <span className="rundown-none">No deadline</span>;
  return (
    <>
      {item.overdue ? <span className="rundown-late">Overdue</span> : null}
      <time dateTime={item.due_at} className="rundown-date">
        {DAY.format(new Date(item.due_at))}
      </time>
    </>
  );
}

function Details({
  item,
  assign,
  busy,
  feedback,
  heading,
}: {
  item: Item;
  /** Absent where the page header already offers the action beside the details. */
  assign?: (item: Item) => void;
  busy: boolean;
  feedback: ReactNode;
  heading: RefObject<HTMLHeadingElement | null>;
}): ReactNode {
  const link = record(item);
  return (
    <div className="insp-scroll">
      <div className="insp-meta">
        <span className="tag-type">Issue {num(item.rank)}</span>
        <Mark value={item.severity} />
        {item.rank === 1 ? <span className="next-tag">Next</span> : null}
        {item.exploited ? <StatusPill tone="stop">KEV</StatusPill> : null}
        {!item.exploited && item.exploit_available ? (
          <StatusPill tone="warn">Exploit</StatusPill>
        ) : null}
        {item.exposed ? <StatusPill tone="warn">Exposed</StatusPill> : null}
      </div>
      <h2 className="insp-title ph-no-capture" tabIndex={-1} ref={heading}>
        <Text value={item.title} />
      </h2>
      {item.path && item.path.length > 0 ? (
        <>
          <div className="insp-path-head">
            <h3 className="insp-h tag-type">Attack path</h3>
            {item.chain_id ? (
              <Link to="/attack-paths" state={{ chain: item.chain_id }} className="insp-path-open">
                Explore
                <ArrowSquareOut size={13} aria-hidden="true" />
              </Link>
            ) : null}
          </div>
          <SteppedAttackPath steps={item.path} />
        </>
      ) : null}
      <h3 className="insp-h tag-type">Why it is here</h3>
      <ul className="insp-why">
        {item.why.map((line) => (
          <li key={line}>
            <CaretRight size={14} aria-hidden="true" />
            {line}
          </li>
        ))}
      </ul>
      <h3 className="insp-h tag-type">Record</h3>
      <dl className="insp-facts">
        <div>
          <dt>Kind</dt>
          <dd>{label(item.kind)}</dd>
        </div>
        <div>
          <dt>Status</dt>
          <dd>{label(item.status)}</dd>
        </div>
        {item.source ? (
          <div>
            <dt>Source</dt>
            <dd>{label(item.source)}</dd>
          </div>
        ) : null}
        {item.repository ? (
          <div>
            <dt>Repository</dt>
            <dd className="font-mono ph-no-capture">
              <Text value={item.repository} />
            </dd>
          </div>
        ) : null}
        {item.workspace ? (
          <div>
            <dt>Workspace</dt>
            <dd className="font-mono ph-no-capture">
              <Text value={item.workspace} />
            </dd>
          </div>
        ) : null}
        <div>
          <dt>Opened</dt>
          <dd>
            <time dateTime={item.opened_at}>{formatTime(item.opened_at)}</time>
          </dd>
        </div>
        <div>
          <dt>Due</dt>
          <dd className={item.overdue ? 'text-danger' : undefined}>
            {item.due_at ? (
              <>
                {item.overdue ? 'Overdue since ' : null}
                <time dateTime={item.due_at}>{formatTime(item.due_at)}</time>
              </>
            ) : (
              'No deadline'
            )}
          </dd>
        </div>
        {item.kind === 'alert' || item.kind === 'chain' ? null : (
          <div>
            <dt>Owner</dt>
            <dd className="ph-no-capture">{ownerText(item)}</dd>
          </div>
        )}
      </dl>
      {assign && unowned(item) ? (
        <div className="insp-assign">
          <Button onClick={() => assign(item)} busy={busy}>
            <UserPlus size={16} aria-hidden="true" />
            Assign to me
          </Button>
        </div>
      ) : null}
      {feedback ? <div className="insp-answer">{feedback}</div> : null}
      <h3 className="insp-h tag-type">Evidence</h3>
      <p>
        <Link to={link.to} {...(link.state ? { state: link.state } : {})} className="insp-link">
          {link.name}
          <ArrowSquareOut size={14} aria-hidden="true" />
        </Link>
      </p>
      <p className="insp-note">{link.note}</p>
    </div>
  );
}

function Outline(): ReactNode {
  return (
    <div className="rundown-outline" role="status">
      <span className="sr-only">Loading the rundown...</span>
      {[0, 1, 2, 3, 4, 5].map((n) => (
        <span key={n} aria-hidden="true" />
      ))}
    </div>
  );
}

export function RundownScreen(): ReactNode {
  const { api, account, analytics } = useApp();
  const docked = useMedia(INSPECTOR_QUERY);
  const first = useLoad(
    () => api.call('rundown.list', {}, pageSchema),
    account.id + ':' + account.role,
    { keepPreviousData: true }
  );
  // Later pages belong to the first page they continued. A fresh first page drops them.
  const [more, setMore] = useState<{ base: Page; items: Item[]; next: string | null } | null>(null);
  const base = first.data;
  const extra = more && more.base === base ? more : null;
  const items = base ? [...base.items, ...(extra?.items ?? [])] : [];
  const next = extra ? extra.next : (base?.next_cursor ?? null);
  // The selected row rides in this history entry, so Back from a record returns to it.
  const saved = useListState().row ?? null;
  const [picked, setPicked] = useState<string | null>(saved);
  function pick(key: string): void {
    setPicked(key);
    navigate(window.location.pathname, { replace: true, state: { row: key } });
  }
  const selected = items.find((item) => keyOf(item) === picked) ?? items[0] ?? null;
  const [sheet, setSheet] = useState(false);
  const claim = useAction();
  const paging = useAction();
  const [claiming, setClaiming] = useState<string | null>(null);
  const body = useRef<HTMLTableElement>(null);
  // The table adapts to the room the document has, whatever the sidebar and inspector take.
  const doc = useRef<HTMLDivElement>(null);
  const width = useWidth(doc);
  const stacked = width > 0 && width < 560;
  const showWhere = width === 0 || width >= 760;
  const columns = 5 + (showWhere ? 1 : 0) + (docked ? 0 : 1);
  const heading = useRef<HTMLHeadingElement>(null);
  const rowOf = (key: string) =>
    Array.from(body.current?.querySelectorAll<HTMLElement>('tr[data-key]') ?? []).find(
      (element) => element.dataset.key === key
    );

  /** Where the keyboard goes when the control that was pressed leaves the page. */
  function keep(key: string | null): void {
    if (sheet && !docked) heading.current?.focus();
    else if (key !== null) rowOf(key)?.focus();
  }
  function refresh(): void {
    claim.reset();
    paging.reset();
    first.reload();
  }
  function assign(item: Item): void {
    if (claim.busy) return;
    setClaiming(keyOf(item));
    claim.run(async () => {
      await api.call(
        'workflow.claim',
        {
          kind: item.kind,
          id: item.id,
          ...(item.owner_inactive && item.owner_account_id
            ? { inactive_owner_id: item.owner_account_id }
            : {}),
        },
        ack
      );
      // The control that was pressed leaves with the owner change.
      keep(keyOf(item));
      // The list on screen is stale now. Read it again before anyone acts on it.
      first.reload();
      return 'Assigned to you.';
    });
  }
  function showMore(): void {
    if (!base || next === null) return;
    paging.run(async () => {
      const page = await api.call('rundown.list', { cursor: next }, pageSchema);
      // Draw the new rows now, then put the keyboard on the first of them: after the last
      // page the button that was pressed is gone.
      flushSync(() =>
        setMore({ base, items: [...(extra?.items ?? []), ...page.items], next: page.next_cursor })
      );
      const firstNew = page.items[0];
      if (!firstNew) return;
      pick(keyOf(firstNew));
      rowOf(keyOf(firstNew))?.focus();
    });
  }
  function open(item: Item): void {
    pick(keyOf(item));
    if (docked) heading.current?.focus();
    else setSheet(true);
  }
  function onRowKey(event: KeyboardEvent<HTMLTableRowElement>, item: Item): void {
    // Keys pressed on a control inside the row belong to that control.
    if (event.target !== event.currentTarget) return;
    if (event.key === 'Enter' || event.key === ' ') {
      event.preventDefault();
      open(item);
      return;
    }
    if (event.key !== 'ArrowDown' && event.key !== 'ArrowUp') return;
    event.preventDefault();
    const at = items.findIndex((entry) => keyOf(entry) === keyOf(item));
    const target = items[at + (event.key === 'ArrowDown' ? 1 : -1)];
    if (!target) return;
    pick(keyOf(target));
    rowOf(keyOf(target))?.focus();
  }

  const feedback =
    claim.error === 'conflict' ? (
      <OwnerConflict
        refresh={() => {
          keep(selected ? keyOf(selected) : null);
          refresh();
        }}
      />
    ) : claim.error ? (
      <ErrorLine error={claim.error} />
    ) : (
      claim.feedback
    );
  // The answer to an action belongs to the item it was taken on. With the inspector docked it
  // is drawn there, beside the list, so it stays in view however far the list is scrolled.
  const answer = selected !== null && claiming === keyOf(selected) ? feedback : null;
  const link = selected ? record(selected) : null;
  const busy = first.loading && base !== null;
  const shown = items.length;
  const hidden = base ? base.totals.open - shown : 0;

  return (
    <section className="rundown" aria-busy={first.loading || undefined}>
      <div className="rundown-doc" ref={doc}>
        <div className="rundown-head">
          <PrintBriefingHeader
            title="Security rundown"
            subtitle={
              base
                ? `${num(base.totals.open)} open items (${num(base.totals.act_now)} act now, ${num(base.totals.overdue)} overdue)`
                : 'Ranked open security work'
            }
            generatedAt={base?.at ?? null}
          />
          <ScreenHeader
            title="Rundown"
            chips={
              base && base.totals.open > 0 ? (
                <>
                  {base.totals.overdue > 0 ? (
                    <li>
                      <span className="status-dot" data-tone="stop" aria-hidden="true" />
                      {num(base.totals.overdue)} overdue
                    </li>
                  ) : null}
                  <li>{num(base.totals.unassigned)} unassigned</li>
                </>
              ) : undefined
            }
          >
            <Button onClick={refresh} busy={busy} title="Refresh the rundown">
              <ArrowClockwise size={16} aria-hidden="true" />
              Refresh
            </Button>
            <Button
              onClick={() => printCurrentBriefing()}
              title="Print or save executive briefing as PDF"
            >
              <Printer size={16} aria-hidden="true" />
              <span className="max-sm:sr-only">Print briefing</span>
            </Button>
            {selected && unowned(selected) ? (
              <Button
                variant="primary"
                onClick={() => assign(selected)}
                busy={claim.busy && claiming === keyOf(selected)}
              >
                <UserPlus size={16} aria-hidden="true" />
                Assign to me
              </Button>
            ) : selected && link ? (
              <Link
                to={link.to}
                {...(link.state ? { state: link.state } : {})}
                className="primary-action"
              >
                <ArrowSquareOut size={16} aria-hidden="true" />
                {link.name}
              </Link>
            ) : null}
          </ScreenHeader>
          {sheet || docked ? null : feedback}
        </div>
        {first.error ? (
          <div className="rundown-problem">
            <ErrorNotice
              code={first.error}
              surface="page"
              capability="rundown.list"
              analytics={analytics}
            />
            <Button
              onClick={() => {
                // Retry leaves with the error. The keyboard lands on the page.
                doc.current?.closest<HTMLElement>('main')?.focus();
                refresh();
              }}
            >
              Retry
            </Button>
          </div>
        ) : base === null ? (
          <Outline />
        ) : base.totals.open === 0 ? (
          <div className="rundown-empty">
            <h2 className="display-type">No open work</h2>
            <p>
              Open findings, cases and alerts appear here in ranked order. Import a CI report to add
              findings.
            </p>
            <Link to="/intake" className="primary-action">
              <FileArrowUp size={16} aria-hidden="true" />
              Import report
            </Link>
          </div>
        ) : (
          <table className="rundown-table" ref={body} data-layout={stacked ? 'stacked' : 'table'}>
            <caption className="sr-only">
              Security rundown. Open work ranked by risk in three segments: act now, this week and
              watching.
            </caption>
            <thead>
              <tr>
                <th scope="col" className="c-rank">
                  <span className="sr-only">Rank</span>
                  <span aria-hidden="true">#</span>
                </th>
                <th scope="col" className="c-issue">
                  Issue
                </th>
                {showWhere ? (
                  <th scope="col" className="c-where">
                    Where
                  </th>
                ) : null}
                <th scope="col" className="c-owner">
                  Owner
                </th>
                <th scope="col" className="c-due">
                  Due
                </th>
                <th scope="col" className="c-sev">
                  Severity
                </th>
                {docked ? null : (
                  <th scope="col" className="c-open">
                    <span className="sr-only">Details</span>
                  </th>
                )}
              </tr>
            </thead>
            {SEGMENTS.map(([segment, name]) => {
              const rows = items.filter((item) => item.segment === segment);
              if (rows.length === 0) return null;
              return (
                <tbody key={segment}>
                  <tr className="rundown-seg">
                    <th colSpan={columns} scope="rowgroup">
                      {name} <span className="rundown-count">{num(base.totals[segment])}</span>
                    </th>
                  </tr>
                  {rows.map((item) => {
                    const key = keyOf(item);
                    const current = selected !== null && keyOf(selected) === key;
                    return (
                      <tr
                        key={key}
                        data-key={key}
                        className="rundown-row"
                        data-next={item.rank === 1 || undefined}
                        aria-selected={current}
                        tabIndex={current ? 0 : -1}
                        onClick={(event) => {
                          if (event.target instanceof Element && event.target.closest('button'))
                            return;
                          pick(key);
                          if (!docked) setSheet(true);
                        }}
                        onKeyDown={(event) => onRowKey(event, item)}
                      >
                        <td className="c-rank">{num(item.rank)}</td>
                        <td className="c-issue">
                          <span className="rundown-line">
                            <span className="rundown-title ph-no-capture">
                              <Text value={item.title} />
                            </span>
                            {item.rank === 1 ? <span className="next-tag">Next</span> : null}
                            {item.exploited ? (
                              <span className="rundown-badge" data-tone="stop">
                                KEV
                              </span>
                            ) : item.exploit_available ? (
                              <span className="rundown-badge" data-tone="warn">
                                Exploit
                              </span>
                            ) : null}
                            {item.exposed ? (
                              <span className="rundown-badge" data-tone="warn">
                                Exposed
                              </span>
                            ) : null}
                          </span>
                          <span className="rundown-why">{item.why.join('. ') + '.'}</span>
                          {item.path && item.path.length > 0 ? (
                            <PathChips steps={item.path} />
                          ) : null}
                        </td>
                        {showWhere ? (
                          <td className="c-where ph-no-capture">
                            <Place item={item} />
                          </td>
                        ) : null}
                        <td className="c-owner ph-no-capture">
                          <span className="rundown-owner" data-open={unowned(item) || undefined}>
                            {ownerText(item)}
                          </span>
                          {docked && unowned(item) ? (
                            <button
                              type="button"
                              className="rundown-assign"
                              aria-label={'Assign to me: ' + item.title.text}
                              title="Assign to me"
                              tabIndex={current ? 0 : -1}
                              aria-busy={(claim.busy && claiming === key) || undefined}
                              onClick={() => {
                                pick(key);
                                assign(item);
                              }}
                            >
                              <UserPlus size={16} aria-hidden="true" />
                            </button>
                          ) : null}
                        </td>
                        <td className="c-due">
                          <Due item={item} />
                        </td>
                        <td className="c-sev">
                          <Mark value={item.severity} />
                        </td>
                        {docked ? null : (
                          <td className="c-open" aria-hidden="true">
                            <CaretRight size={16} />
                          </td>
                        )}
                      </tr>
                    );
                  })}
                </tbody>
              );
            })}
            {hidden > 0 ? (
              <tfoot>
                <tr>
                  <td colSpan={columns}>
                    <div className="rundown-more">
                      <span>
                        {num(shown)} of {num(base.totals.open)} shown. {num(hidden)} more in rank
                        order.
                      </span>
                      {next !== null ? (
                        <Button onClick={showMore} busy={paging.busy}>
                          Show more
                        </Button>
                      ) : null}
                      {paging.error ? <ErrorLine error={paging.error} /> : null}
                    </div>
                  </td>
                </tr>
              </tfoot>
            ) : null}
          </table>
        )}
        {base ? (
          <footer className="rundown-strip" aria-label="Rundown totals">
            <dl>
              <div>
                <dt>Open</dt>
                <dd>{num(base.totals.open)}</dd>
              </div>
              <div>
                <dt>Act now</dt>
                <dd>{num(base.totals.act_now)}</dd>
              </div>
              <div>
                <dt>Overdue</dt>
                <dd>{num(base.totals.overdue)}</dd>
              </div>
              <div>
                <dt>
                  Workspaces<span className="rundown-wide"> reporting</span>
                </dt>
                <dd>{num(base.coverage.workspaces)}</dd>
              </div>
              {base.coverage.feeds > 0 ? (
                <div>
                  <dt>Feeds current</dt>
                  <dd>
                    {num(base.coverage.feeds_fresh)} of {num(base.coverage.feeds)}
                  </dd>
                </div>
              ) : null}
              <div>
                <dt>Updated</dt>
                <dd>
                  <time dateTime={base.at}>{UTC.format(new Date(base.at))} UTC</time>
                </dd>
              </div>
            </dl>
          </footer>
        ) : null}
      </div>
      {docked && selected ? (
        <div className="rundown-side">
          <aside
            className="inspector"
            aria-label={'Issue ' + num(selected.rank) + ' details'}
            onKeyDown={(event) => {
              if (event.key === 'Escape') rowOf(keyOf(selected))?.focus();
            }}
          >
            <div className="sheet-bar">
              <p className="tag-type">Selected issue</p>
            </div>
            <Details item={selected} busy={false} feedback={answer} heading={heading} />
          </aside>
        </div>
      ) : null}
      <Dialog
        title="Issue details"
        side="right"
        open={sheet && !docked && selected !== null}
        onClose={() => setSheet(false)}
        dismissOnBackdrop
      >
        <div className="sheet-bar">
          <p className="tag-type">Selected issue</p>
          <button
            type="button"
            className="mast-button"
            aria-label="Close details"
            onClick={() => setSheet(false)}
          >
            <X size={18} aria-hidden="true" />
          </button>
        </div>
        {selected ? (
          <Details
            item={selected}
            assign={assign}
            busy={claim.busy && claiming === keyOf(selected)}
            feedback={answer}
            heading={heading}
          />
        ) : null}
      </Dialog>
    </section>
  );
}

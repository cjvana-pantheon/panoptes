import { CaretRight, WarningCircle } from '@phosphor-icons/react';
import { useState, type ReactNode } from 'react';
import {
  CASE_CONTEXT_LIMITS,
  type CaseContext,
  type CaseEvidence,
} from '@panoptes/core/investigator';
import { DataCell, Mark, TableFrame, Text, TH } from '../ui.js';
import { label } from '../enums.js';

export function count(value: number, noun: string) {
  return value + ' ' + noun + (value === 1 ? '' : 's');
}

const utc = new Intl.DateTimeFormat('en-GB', {
  timeZone: 'UTC',
  day: 'numeric',
  month: 'short',
  year: 'numeric',
  hour: '2-digit',
  minute: '2-digit',
  second: '2-digit',
});
export function RunTime({ at }: { at: string }) {
  return (
    <time dateTime={at} title={at}>
      {utc.format(new Date(at))} UTC
    </time>
  );
}

function kind(value: string) {
  return value === 'api_key' ? 'API key' : label(value);
}

function included(size: number, total: number) {
  return size === total ? String(size) : size + ' of ' + total;
}

const limit = CASE_CONTEXT_LIMITS;
function omissions(c: CaseContext) {
  const reasons: Record<CaseContext['omissions'][number], string> = {
    sensitive_text: 'The desk removed sensitive or unrecognized text.',
    nonhuman_notes: 'The desk skipped notes from automation or prior draft reviews.',
    uncited_events: 'Some alerts reported more events than the desk could match to saved activity.',
    unavailable_events:
      count(c.totals.missing_events, 'linked event') +
      (c.totals.missing_events === 1 ? ' was' : ' were') +
      ' unavailable.',
    unsupported_action: 'Some events used actions the desk could not include.',
    unrecognized_target: 'The desk left out unrecognized target types.',
    service_limit: 'Only the ' + limit.services + ' most recent services are shown.',
    actor_limit: 'The draft includes up to ' + limit.actors + ' actors.',
    alert_limit: 'Only the ' + limit.alerts + ' most recent alerts are shown.',
    timeline_limit:
      'The timeline includes up to ' +
      limit.timeline +
      ' entries and gives recent notes and conclusions priority.',
    event_limit: 'Only the ' + limit.events + ' most recent linked events are shown in detail.',
    text_limit: 'The desk shortened or withheld long text.',
    signal_limit: 'Only the first 50 signal groups were supplied.',
  };
  return c.omissions.map((key) => reasons[key]);
}

function CaseSnapshot({
  context: c,
  severity,
}: {
  context: CaseContext;
  severity: CaseEvidence['severity'];
}) {
  const limits = omissions(c);
  return (
    <>
      <div className="investigation-snapshot">
        <h4>Case at draft time</h4>
        <p>
          {c.title ? (
            <bdi>
              <Text value={c.title} />
            </bdi>
          ) : (
            'Title unavailable'
          )}
        </p>
        <dl>
          <div>
            <dt>Status</dt>
            <dd>
              {label(c.status)} &middot; {c.assigned ? 'Assigned' : 'Unassigned'}
            </dd>
          </div>
          <div>
            <dt>Severity</dt>
            <dd>
              <Mark value={severity} />
            </dd>
          </div>
          <div>
            <dt>Prior verdict</dt>
            <dd>{label(c.verdict)}</dd>
          </div>
          <div>
            <dt>Opened</dt>
            <dd>
              <RunTime at={c.opened_at} />
            </dd>
          </div>
          <div>
            <dt>Updated</dt>
            <dd>
              <RunTime at={c.updated_at} />
            </dd>
          </div>
          <div>
            <dt>Latest alert</dt>
            <dd>{c.totals.alerts ? <RunTime at={c.last_alert_at} /> : 'No linked alerts'}</dd>
          </div>
        </dl>
      </div>
      {limits.length ? (
        <div className="investigation-omissions">
          <h4>
            <WarningCircle size={16} aria-hidden="true" />
            Omissions
          </h4>
          <ul>
            {limits.map((item) => (
              <li key={item}>{item}</li>
            ))}
          </ul>
        </div>
      ) : null}
    </>
  );
}

function Details({
  title,
  measure,
  children,
}: {
  title: string;
  measure: string;
  children: ReactNode;
}) {
  return (
    <details className="investigation-section">
      <summary>
        <CaretRight size={16} aria-hidden="true" />
        <span>{title}</span>
        <span className="investigation-count">{measure}</span>
      </summary>
      <div>{children}</div>
    </details>
  );
}

function Entities({ context: c }: { context: CaseContext }) {
  return (
    <Details
      title="Services and actors"
      measure={
        included(c.services.length, c.totals.services) +
        ' ' +
        (c.totals.services === 1 ? 'service' : 'services') +
        ' \u00b7 ' +
        included(c.actors.length, c.totals.actors) +
        ' ' +
        (c.totals.actors === 1 ? 'actor' : 'actors')
      }
    >
      <p>Service, actor, target and alert numbers apply only to this draft.</p>
      <div className="investigation-entities">
        {c.services.length ? (
          <ul>
            {c.services.map((s) => (
              <li key={s.ref}>
                <strong>Service {s.ref}</strong>
                <div>
                  {s.name ? (
                    <bdi>
                      <Text value={s.name} />
                    </bdi>
                  ) : (
                    'Name unavailable'
                  )}
                  <p>{count(s.events, 'event')}</p>
                </div>
              </li>
            ))}
          </ul>
        ) : (
          <p>No services included.</p>
        )}
        {c.actors.length ? (
          <ul>
            {c.actors.map((a) => (
              <li key={a.ref}>
                <strong>Actor {a.ref}</strong>
                <div>
                  {a.name ? (
                    <bdi>
                      <Text value={a.name} />
                    </bdi>
                  ) : (
                    'Name unavailable'
                  )}
                  <p>
                    {kind(a.kind)}
                    {a.role ? (
                      <>
                        {' '}
                        &middot;{' '}
                        <bdi>
                          <Text value={a.role} />
                        </bdi>
                      </>
                    ) : null}
                  </p>
                </div>
              </li>
            ))}
          </ul>
        ) : (
          <p>No actors included.</p>
        )}
      </div>
    </Details>
  );
}

function Timeline({ context: c }: { context: CaseContext }) {
  const notes = c.timeline.filter((row) => row.category === 'note').length;
  const conclusions = c.timeline.filter((row) => row.category === 'conclusion').length;
  return (
    <Details
      title="Notes and timeline"
      measure={
        included(c.timeline.length, c.totals.timeline) +
        (c.totals.timeline === 1 ? ' entry' : ' entries')
      }
    >
      {c.timeline.length ? (
        <>
          <p>
            {included(notes, c.totals.notes)} {c.totals.notes === 1 ? 'human note' : 'human notes'}{' '}
            &middot; {included(conclusions, c.totals.conclusions)}{' '}
            {c.totals.conclusions === 1 ? 'signed conclusion' : 'signed conclusions'}
          </p>
          <ol className="investigation-records">
            {c.timeline.map((t, i) => (
              <li key={i}>
                <RunTime at={t.at} />
                <div>
                  <strong>
                    {t.category === 'opening'
                      ? 'Case'
                      : t.category === 'conclusion'
                        ? 'Signed conclusion'
                        : label(t.category)}{' '}
                    &middot;{' '}
                    {t.previous_state && t.previous_state !== t.state
                      ? label(t.previous_state) + ' to '
                      : ''}
                    {label(t.state)}
                  </strong>
                  <p>
                    {[
                      t.actor_kind ? label(t.actor_kind) : null,
                      t.severity ? label(t.severity) + ' severity' : null,
                      t.event_count === null ? null : count(t.event_count, 'event') + ' reported',
                      t.reconstructed ? 'Reconstructed' : null,
                    ]
                      .filter(Boolean)
                      .join(' \u00b7 ')}
                  </p>
                  {t.text ? (
                    <blockquote>
                      <bdi>
                        <Text value={t.text} />
                      </bdi>
                    </blockquote>
                  ) : t.category === 'note' || t.category === 'conclusion' ? (
                    <p>Text unavailable.</p>
                  ) : null}
                </div>
              </li>
            ))}
          </ol>
        </>
      ) : (
        <p>No timeline entries included.</p>
      )}
    </Details>
  );
}

function Alerts({ context: c }: { context: CaseContext }) {
  return (
    <Details title="Alerts" measure={included(c.alerts.length, c.totals.alerts)}>
      {c.alerts.length ? (
        <>
          <p>
            Alerts reported {count(c.totals.reported_events, 'event')} in total. Multiple alerts can
            refer to the same event.
          </p>
          <ol className="investigation-records">
            {c.alerts.map((a) => (
              <li key={a.ref}>
                <div>
                  <strong>Alert {a.ref}</strong>
                  <RunTime at={a.at} />
                </div>
                <div>
                  <strong>
                    {a.rule ? (
                      <bdi>
                        <Text value={a.rule} />
                      </bdi>
                    ) : (
                      'Rule unavailable'
                    )}
                    {a.rule_version !== null ? <> &middot; Version {a.rule_version}</> : null}
                  </strong>
                  <p>
                    {label(a.severity)} severity &middot; {label(a.state)}
                    {a.actor ? <> &middot; {kind(a.actor)}</> : null}
                    {a.actor_ref ? <> &middot; Actor {a.actor_ref}</> : null}
                  </p>
                  {a.summary ? (
                    <blockquote>
                      <bdi>
                        <Text value={a.summary} />
                      </bdi>
                    </blockquote>
                  ) : null}
                  <p>
                    {count(a.event_count, 'event')} reported &middot; {a.retained_events} retained
                  </p>
                  <p>
                    First event <RunTime at={a.first_event_at} /> &middot; Last event{' '}
                    <RunTime at={a.last_event_at} />
                  </p>
                </div>
              </li>
            ))}
          </ol>
        </>
      ) : (
        <p>No alerts included.</p>
      )}
    </Details>
  );
}

function Activity({ context: c }: { context: CaseContext }) {
  return (
    <Details title="Linked events" measure={included(c.events.length, c.totals.events)}>
      {c.events.length ? (
        <ol className="investigation-records">
          {c.events.map((e, i) => (
            <li key={i}>
              <RunTime at={e.at} />
              <div>
                <strong>
                  {label(e.action)} &middot; {label(e.outcome)}
                </strong>
                <p>
                  {[
                    kind(e.actor),
                    e.actor_ref ? 'Actor ' + e.actor_ref : null,
                    e.service_ref ? 'Service ' + e.service_ref : null,
                    e.provider === 'github' ? 'GitHub' : e.provider ? label(e.provider) : null,
                    e.target_kind
                      ? 'Target ' + kind(e.target_kind) + (e.target_ref ? ' ' + e.target_ref : '')
                      : null,
                  ]
                    .filter(Boolean)
                    .join(' \u00b7 ')}
                </p>
                <p>
                  {[
                    e.direct ? 'Linked directly to the case' : null,
                    ...e.alerts.map((ref) => 'Alert ' + ref),
                  ]
                    .filter(Boolean)
                    .join(' \u00b7 ') || 'Linked through an omitted alert'}
                </p>
              </div>
            </li>
          ))}
        </ol>
      ) : (
        <p>No event details included.</p>
      )}
    </Details>
  );
}

function Signals({ evidence: e, citations }: { evidence: CaseEvidence; citations: number[] }) {
  return (
    <div className="investigation-signals">
      <h4>Signal groups</h4>
      {e.truncated && !e.context?.omissions.includes('signal_limit') ? (
        <p>Only the first 50 signal groups were supplied.</p>
      ) : null}
      {e.signals.length === 0 ? (
        <p>No signal groups were supplied.</p>
      ) : (
        <>
          <p>
            Minutes start at the first event.{' '}
            {citations.length
              ? 'The draft cites ' +
                (citations.length === 1 ? 'row ' : 'rows ') +
                citations.join(', ') +
                '.'
              : 'The draft cites no rows.'}
          </p>
          <TableFrame layout="signals" label="Evidence rows">
            <thead role="rowgroup">
              <tr role="row">
                {['Row', 'Minute', 'Action', 'Actor', 'Outcome', 'Count'].map((h) => (
                  <th scope="col" key={h} className={TH}>
                    {h}
                  </th>
                ))}
              </tr>
            </thead>
            <tbody role="rowgroup">
              {e.signals.map((s, i) => (
                <tr role="row" key={i}>
                  <DataCell label="Row">
                    {i + 1}
                    {citations.includes(i + 1) ? ' (cited)' : ''}
                  </DataCell>
                  <DataCell label="Minute">+{s.minute}</DataCell>
                  <DataCell label="Action">{label(s.action)}</DataCell>
                  <DataCell label="Actor">{kind(s.actor)}</DataCell>
                  <DataCell label="Outcome">{label(s.outcome)}</DataCell>
                  <DataCell label="Count">{s.count}</DataCell>
                </tr>
              ))}
            </tbody>
          </TableFrame>
        </>
      )}
    </div>
  );
}

export function InvestigationEvidence({
  evidence: e,
  citations,
}: {
  evidence: CaseEvidence;
  citations: number[];
}) {
  // Avoid mounting a full timeline and signal table for every closed draft in the queue.
  const [open, setOpen] = useState(false);
  const c = e.context;
  return (
    <details
      className="investigation-evidence"
      onToggle={(event) => setOpen(event.currentTarget.open)}
    >
      <summary>
        <CaretRight size={16} aria-hidden="true" />
        <span>
          Evidence ({count(e.events, 'event')}, {count(e.alerts, 'alert')})
        </span>
        {c?.omissions.length || e.truncated ? (
          <span className="investigation-limited">
            <WarningCircle size={16} aria-hidden="true" />
            {c?.redacted ? 'Redacted' : 'Omissions'}
            {c?.truncated || e.truncated ? <> &middot; Limited</> : null}
          </span>
        ) : null}
      </summary>
      {open ? (
        <div>
          {c ? (
            <>
              <CaseSnapshot context={c} severity={e.severity} />
              <Entities context={c} />
              <Timeline context={c} />
              <Alerts context={c} />
              <Activity context={c} />
            </>
          ) : (
            <p>
              Only signal groups and totals were saved with this draft. The recorded severity was{' '}
              {e.severity}.
            </p>
          )}
          <Signals evidence={e} citations={citations} />
        </div>
      ) : null}
    </details>
  );
}

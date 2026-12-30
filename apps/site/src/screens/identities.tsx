import { useState } from 'react';
import { z } from 'zod';
import { identityDetailSchema, identityListItemSchema, pageOf } from '../api.js';
import { IdentityButton } from '../behaviour.js';
import { IDENTITY_KINDS, label } from '../enums.js';
import { formatTime } from '../format.js';
import { identityFromState, type IdentityRef } from '../identity.js';
import { useLoad } from '../load.js';
import { useHistoryState } from '../navigation.js';
import {
  Button,
  ErrorNotice,
  Field,
  INPUT,
  Link,
  Pager,
  ScreenHeader,
  Text,
  useApp,
} from '../ui.js';
import { IdentityBehavioralCard } from './behavioral-intelligence-panel.js';

const card = 'min-w-0 rounded-[var(--radius-control)] border border-line bg-surface text-sm';
const link = 'text-accent underline-offset-2 hover:underline';
const detailSchema = identityDetailSchema.extend({
  seen: z.boolean(),
  cases: z.array(
    z.object({ id: z.guid(), title: z.object({ untrusted: z.literal(true), text: z.string() }) })
  ),
});
const defaults = { q: '', kind: '', sort: 'updated', admin: '' };
function adminLabel(value: boolean | null) {
  return value === null ? 'Admin status unknown' : value ? 'Team admin' : 'Not a team admin';
}
export function IdentitiesScreen() {
  const { api, analytics } = useApp();
  const [draft, setDraft] = useState(defaults);
  const [filters, setFilters] = useState(defaults);
  const [pages, setPages] = useState<string[]>([]);
  const cursor = pages.at(-1);
  const input = {
    limit: 15,
    sort: filters.sort,
    ...(cursor ? { cursor } : {}),
    ...(filters.q.trim() ? { q: filters.q.trim() } : {}),
    ...(filters.kind ? { kind: filters.kind } : {}),
    ...(filters.admin ? { team_admin: filters.admin === 'yes' } : {}),
  };
  const state = useLoad(
    () => api.call('identities.search', input, pageOf(identityListItemSchema)),
    JSON.stringify(input)
  );
  const next = state.data?.next_cursor;
  function apply(value: typeof defaults) {
    setFilters(value);
    setPages([]);
    state.reload();
  }
  return (
    <div className="flex min-w-0 flex-col gap-5">
      <ScreenHeader title="Identities">
        <Button busy={state.loading} busyLabel="Refreshing..." onClick={() => apply(filters)}>
          Refresh
        </Button>
      </ScreenHeader>
      <p className="max-w-[70ch] text-sm text-muted">
        Browse application identities and review the open alerts behind each risk score. Team admin
        status comes from recorded metadata.
      </p>
      <form
        className="flex flex-wrap items-end gap-3"
        onSubmit={(e) => {
          e.preventDefault();
          apply(draft);
        }}
      >
        <div className="min-w-0 flex-[1_1_14rem]">
          <Field label="Name or external ID" htmlFor="identity-query">
            <input
              id="identity-query"
              className={INPUT + ' ph-no-capture'}
              type="search"
              autoComplete="off"
              value={draft.q}
              maxLength={200}
              onChange={(e) => setDraft({ ...draft, q: e.target.value })}
            />
          </Field>
        </div>
        <Field label="Identity type" htmlFor="identity-kind">
          <select
            className={INPUT}
            id="identity-kind"
            value={draft.kind}
            onChange={(e) => setDraft({ ...draft, kind: e.target.value })}
          >
            <option value="">All types</option>
            {IDENTITY_KINDS.map((k) => (
              <option key={k} value={k}>
                {label(k)}
              </option>
            ))}
          </select>
        </Field>
        <Field label="Team admin" htmlFor="identity-admin">
          <select
            className={INPUT}
            id="identity-admin"
            value={draft.admin}
            onChange={(e) => setDraft({ ...draft, admin: e.target.value })}
          >
            <option value="">Any</option>
            <option value="yes">Yes</option>
            <option value="no">No</option>
          </select>
        </Field>
        <Field label="Sort by" htmlFor="identity-order">
          <select
            className={INPUT}
            id="identity-order"
            value={draft.sort}
            onChange={(e) => setDraft({ ...draft, sort: e.target.value })}
          >
            <option value="updated">Latest update</option>
            <option value="risk">Highest risk</option>
          </select>
        </Field>
        <Button variant="primary" type="submit">
          Search
        </Button>
        <Button
          variant="quiet"
          onClick={() => {
            setDraft(defaults);
            apply(defaults);
          }}
        >
          Reset
        </Button>
      </form>
      {state.error ? (
        <ErrorNotice
          code={state.error}
          capability="identities.search"
          analytics={analytics}
          surface="page"
        />
      ) : state.loading ? (
        <p role="status" className="text-sm text-muted">
          Loading identities...
        </p>
      ) : state.data?.items.length ? (
        <ul aria-label="Identity results" className={card + ' ph-no-capture divide-y divide-line'}>
          {state.data.items.map((row) => (
            <li
              key={row.id}
              className="flex flex-wrap items-center justify-between gap-3 px-4 py-3"
            >
              <div className="min-w-0 [overflow-wrap:anywhere]">
                {row.display_name ? (
                  <p className="font-semibold">
                    <Text value={row.display_name} />
                  </p>
                ) : null}
                <IdentityButton identity={{ kind: row.kind, id: row.external_id.text }} />
                <p className="mt-1 text-xs text-muted">
                  {adminLabel(row.team_admin)} &middot; Updated {formatTime(row.updated_at)}
                </p>
              </div>
              <span className="font-medium tabular-nums">Risk score {row.risk_score}</span>
            </li>
          ))}
        </ul>
      ) : (
        <p className={card + ' p-4 text-muted'}>
          {filters.q || filters.kind || filters.admin
            ? 'No identities match these filters.'
            : 'No identities recorded yet.'}
        </p>
      )}
      <Pager
        busy={state.loading}
        canPrevious={pages.length > 0}
        canNext={!!next}
        onPrevious={() => setPages((p) => p.slice(0, -1))}
        onNext={() => {
          if (next) setPages((p) => [...p, next]);
        }}
      />
    </div>
  );
}

export function IdentityScreen() {
  const ref = identityFromState(useHistoryState());
  return ref ? (
    <Profile key={JSON.stringify(ref)} identity={ref} />
  ) : (
    <div className="space-y-3">
      <ScreenHeader title="Identity" />
      <p className="text-sm text-muted">Select an identity to see its history.</p>
      <Link className={link} to="/identities">
        Browse identities
      </Link>
    </div>
  );
}
function Profile({ identity }: { identity: IdentityRef }) {
  const { api, analytics } = useApp();
  const state = useLoad(
    () =>
      api.call('identities.get', { kind: identity.kind, external_id: identity.id }, detailSchema),
    JSON.stringify(identity)
  );
  const data = state.data,
    meta = data?.context,
    b = data?.baseline;
  return (
    <div className="flex min-w-0 flex-col gap-5">
      <ScreenHeader title="Identity">
        <Link className={link + ' mr-2 self-center text-sm'} to="/identities">
          All identities
        </Link>
        <Button busy={state.loading} busyLabel="Refreshing..." onClick={state.reload}>
          Refresh
        </Button>
      </ScreenHeader>
      {state.error ? (
        <ErrorNotice
          code={state.error}
          capability="identities.get"
          analytics={analytics}
          surface="page"
        />
      ) : !data ? (
        <p role="status" className="text-sm text-muted">
          Loading identity...
        </p>
      ) : (
        <div className="ph-no-capture grid min-w-0 grid-cols-1 items-start gap-4 [overflow-wrap:anywhere] lg:grid-cols-2">
          <section className={card + ' space-y-3 p-4'}>
            <div>
              <h2 className="text-base font-semibold">
                <Text value={meta?.display_name ?? data.external_id} />
              </h2>
              <p className="text-muted">
                {label(data.kind)} &middot; <Text value={data.external_id} />
              </p>
            </div>
            {meta ? (
              <dl className="space-y-3">
                <div>
                  <dt className="text-xs text-muted">Identity ID</dt>
                  <dd className="mt-1 select-all font-mono">{meta.id}</dd>
                </div>
                <div>
                  <dt className="text-xs text-muted">Application access</dt>
                  <dd>
                    {adminLabel(meta.team_admin)}
                    {meta.role ? (
                      <>
                        {' '}
                        &middot; <Text value={meta.role} />
                      </>
                    ) : null}
                  </dd>
                </div>
                <div>
                  <dt className="text-xs text-muted">Recorded memberships</dt>
                  <dd>
                    {meta.org_ids.length}{' '}
                    {meta.org_ids.length === 1 ? 'organisation' : 'organisations'} &middot;{' '}
                    {meta.project_ids.length}{' '}
                    {meta.project_ids.length === 1 ? 'project' : 'projects'}
                  </dd>
                </div>
                <div>
                  <dt className="text-xs text-muted">Last update</dt>
                  <dd>{formatTime(meta.updated_at)}</dd>
                </div>
              </dl>
            ) : (
              <p className="text-muted">No identity metadata on file.</p>
            )}
          </section>
          <section className={card + ' space-y-3 p-4'}>
            <h2 className="font-semibold">Risk score {data.risk.score}</h2>
            {data.risk.contributions.length ? (
              <ul className="divide-y divide-line">
                {data.risk.contributions.map((p, i) => (
                  <li key={i} className="flex items-baseline justify-between gap-2 py-2">
                    <span>
                      {p.kind === 'team_admin'
                        ? 'Team admin'
                        : p.kind === 'detections'
                          ? String(p.count) + ' different rules'
                          : label(p.detection ?? 'alert')}
                      {p.severity ? (
                        <span className="mt-1 block text-xs text-muted">
                          {label(p.severity)} &middot;{' '}
                          {p.age_days === 0
                            ? 'Today'
                            : p.age_days === 1
                              ? 'Yesterday'
                              : p.age_days + ' days ago'}
                        </span>
                      ) : null}
                    </span>
                    <span className="tabular-nums">+{p.points}</span>
                  </li>
                ))}
              </ul>
            ) : (
              <p className="text-muted">No contributing alerts.</p>
            )}
            <p className="text-xs text-muted">
              Open alerts lose half their weight every 14 days. Multiple rules and team admin status
              add points.
            </p>
            {data.risk.computed_at ? (
              <p className="text-xs text-muted">Calculated {formatTime(data.risk.computed_at)}</p>
            ) : null}
          </section>
          <section className={card + ' space-y-2 p-4'}>
            <h2 className="font-semibold">Activity over 90 days</h2>
            {b ? (
              <>
                <p>
                  {b.events} {b.events === 1 ? 'event' : 'events'} across {b.active_days} active{' '}
                  {b.active_days === 1 ? 'day' : 'days'}
                </p>
                <p className="text-muted">
                  {b.countries.length} {b.countries.length === 1 ? 'country' : 'countries'} &middot;{' '}
                  {b.networks} {b.networks === 1 ? 'network' : 'networks'}
                </p>
                {!b.enough_history ? (
                  <p className="text-muted">More activity is needed to establish a baseline.</p>
                ) : null}
                <p className="text-xs text-muted">Computed {formatTime(b.computed_at)}</p>
              </>
            ) : (
              <p className="text-muted">
                {data.seen ? 'No activity baseline calculated yet.' : 'No activity recorded.'}
              </p>
            )}
          </section>
          <section className={card + ' space-y-2 p-4'}>
            <h2 className="font-semibold">Recent open cases</h2>
            {data.cases.length ? (
              <ul className="space-y-2">
                {data.cases.map((c) => (
                  <li key={c.id}>
                    <Link className={link} to={'/cases/' + c.id}>
                      <Text value={c.title} />
                    </Link>
                  </li>
                ))}
              </ul>
            ) : (
              <p className="text-muted">No open cases.</p>
            )}
          </section>
          <IdentityBehavioralCard kind={data.kind} externalId={data.external_id.text} />
        </div>
      )}
    </div>
  );
}

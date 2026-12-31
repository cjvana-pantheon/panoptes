// Pull Requests security view (pulls.list, pulls.get).
// Lists scanned open and closed pull requests with finding counts, diff findings and review notes.
import { ArrowClockwise, ArrowSquareOut } from '@phosphor-icons/react';
import { type ReactNode, useId, useState } from 'react';
import { z } from 'zod';
import { pageOf } from '../api.js';
import { SEVERITIES, label } from '../enums.js';
import { formatTime, prettyJson, shortCommit } from '../format.js';
import { useLoad } from '../load.js';
import {
  Button,
  DataCell,
  ErrorNotice,
  Field,
  INPUT,
  Link,
  Mark,
  Pager,
  ScreenHeader,
  TD,
  TH,
  TableFrame,
  TableState,
  Text,
  useApp,
} from '../ui.js';
import { outside } from './workflow-ui.js';
import { KpiStrip, StatusPill, kpi, loadAllRepos, onSelectableRowKeyDown } from './parity-ui.js';
import { isRepoName } from './form-validation.js';
import './parity.css';

const pullSummarySchema = z.object({
  id: z.guid(),
  repo: z.string(),
  number: z.int(),
  title: outside,
  author: outside.nullable(),
  url: outside.nullable(),
  base_ref: outside,
  head_ref: outside,
  head_sha: z.string(),
  from_fork: z.boolean(),
  draft: z.boolean(),
  state: z.enum(['open', 'closed']),
  opened_at: z.string().nullable(),
  updated_at: z.string().nullable(),
  closed_at: z.string().nullable(),
  scanned_sha: z.string().nullable(),
  scanned_at: z.string().nullable(),
  scan: z.record(z.string(), z.unknown()),
  findings_open: z.int(),
  findings_by_severity: z.record(z.string(), z.unknown()),
  review_state: z.string(),
});

export const pullDetailSchema = z.object({
  pull: pullSummarySchema,
  findings: z.array(
    z.object({
      id: z.guid(),
      source: z.string(),
      rule_id: z.string(),
      severity: z.enum(SEVERITIES),
      status: z.string(),
      title: outside,
      location: outside.nullable(),
      first_seen_at: z.string(),
      last_seen_at: z.string(),
    })
  ),
  findings_truncated: z.boolean(),
  review: z.object({
    state: z.string(),
    read_at: z.string().nullable(),
    comments: outside,
  }),
});

const repoBriefSchema = z.object({ name: z.string() });

export function PullsScreen(): ReactNode {
  const { api, account, analytics } = useApp();
  const stateId = useId();
  const repoId = useId();
  const [stateFilter, setStateFilter] = useState<'open' | 'closed'>('open');
  const [repo, setRepo] = useState('');
  const [appliedRepo, setAppliedRepo] = useState('');
  const [repoError, setRepoError] = useState('');
  const [cursors, setCursors] = useState<string[]>([]);
  const [selected, setSelected] = useState<{ repo: string; number: number } | null>(null);

  const reposLoad = useLoad(() => loadAllRepos(api, repoBriefSchema), account.id);
  const watchedRepos = reposLoad.data ?? [];

  const cursor = cursors.at(-1);
  const safeRepo = appliedRepo && isRepoName(appliedRepo) ? appliedRepo : '';
  const query = {
    state: stateFilter,
    ...(safeRepo ? { repo: safeRepo } : {}),
    ...(cursor ? { cursor } : {}),
    limit: 25,
  };
  const list = useLoad(
    () => api.call('pulls.list', query, pageOf(pullSummarySchema)),
    JSON.stringify(query)
  );
  const items = list.data?.items ?? [];
  const active = selected ?? (items[0] ? { repo: items[0].repo, number: items[0].number } : null);

  const detail = useLoad(
    () => (active ? api.call('pulls.get', active, pullDetailSchema) : Promise.resolve(null)),
    active ? `${active.repo}#${active.number}` : '',
    { enabled: active !== null }
  );

  return (
    <div className="parity-page">
      <ScreenHeader title="Pull requests">
        <Button
          onClick={() => {
            list.reload();
            detail.reload();
          }}
          busy={list.loading}
        >
          <ArrowClockwise size={16} aria-hidden="true" />
          Refresh
        </Button>
      </ScreenHeader>

      <KpiStrip
        label="Pull request scan summary"
        items={[
          { term: 'Shown', ...kpi(list.data !== null, items.length) },
          {
            term: 'With open findings',
            ...kpi(
              list.data !== null,
              items.filter((p) => p.findings_open > 0).length,
              items.some((p) => p.findings_open > 0) ? 'warn' : 'go'
            ),
          },
          {
            term: 'From forks',
            ...kpi(list.data !== null, items.filter((p) => p.from_fork).length),
          },
          {
            term: 'Scanned',
            ...kpi(list.data !== null, items.filter((p) => p.scanned_sha !== null).length),
          },
        ]}
      />

      <div className="parity-split">
        <section className="parity-panel" aria-label="Pull requests list">
          <form
            className="flex flex-col gap-2"
            onSubmit={(e) => {
              e.preventDefault();
              const trimmed = repo.trim();
              if (trimmed && !isRepoName(trimmed)) {
                setRepoError('Enter a valid repository name such as demo/shop.');
                return;
              }
              setRepoError('');
              setCursors([]);
              setSelected(null);
              setAppliedRepo(trimmed);
            }}
          >
            <div className="parity-filters">
              <div className="parity-field">
                <Field label="State" htmlFor={stateId}>
                  <select
                    id={stateId}
                    className={INPUT}
                    value={stateFilter}
                    onChange={(e) => {
                      setStateFilter(e.target.value as 'open' | 'closed');
                      setCursors([]);
                      setSelected(null);
                    }}
                  >
                    <option value="open">Open</option>
                    <option value="closed">Closed</option>
                  </select>
                </Field>
              </div>
              <div className="parity-field-wide">
                <Field label="Repository" htmlFor={repoId}>
                  <select
                    id={repoId}
                    className={INPUT + ' ph-no-capture font-mono'}
                    value={repo}
                    onChange={(e) => {
                      const next = e.target.value;
                      setRepo(next);
                      setRepoError('');
                      setCursors([]);
                      setSelected(null);
                      setAppliedRepo(next);
                    }}
                  >
                    <option value="">All watched repositories</option>
                    {watchedRepos.map((r) => (
                      <option key={r.name} value={r.name}>
                        {r.name}
                      </option>
                    ))}
                  </select>
                </Field>
              </div>
              <Button type="submit" variant="primary">
                Filter
              </Button>
            </div>
            {repoError ? (
              <p role="alert" className="text-xs text-danger">
                {repoError}
              </p>
            ) : null}
          </form>

          <TableFrame label="Pull requests">
            <thead>
              <tr>
                <th scope="col" className={TH}>
                  Pull request
                </th>
                <th scope="col" className={TH}>
                  Branches
                </th>
                <th scope="col" className={TH}>
                  Findings
                </th>
                <th scope="col" className={TH}>
                  Updated
                </th>
              </tr>
            </thead>
            <tbody className="ph-no-capture">
              <TableState
                columns={4}
                loading={list.loading && list.data === null}
                error={
                  list.error ? (
                    <ErrorNotice
                      code={list.error}
                      surface="page"
                      capability="pulls.list"
                      analytics={analytics}
                    />
                  ) : null
                }
                empty={!list.loading && items.length === 0}
                emptyText="No pull requests recorded yet. Enable the pulls scanner engine to track open PR scans."
              />
              {items.map((pr) => {
                const isSelected = active?.repo === pr.repo && active.number === pr.number;
                return (
                  <tr
                    key={pr.id}
                    className="parity-row-clickable"
                    tabIndex={0}
                    aria-selected={isSelected}
                    onClick={() => setSelected({ repo: pr.repo, number: pr.number })}
                    onKeyDown={(e) =>
                      onSelectableRowKeyDown(e, () =>
                        setSelected({ repo: pr.repo, number: pr.number })
                      )
                    }
                  >
                    <DataCell label="Pull request" className={TD}>
                      <div className="font-medium text-ink">
                        <span className="font-mono text-xs text-muted">
                          {pr.repo}#{pr.number}{' '}
                        </span>
                        <Text value={pr.title} />
                      </div>
                      <div className="mt-0.5 flex flex-wrap gap-1.5 text-xs text-muted">
                        {pr.author ? (
                          <span>
                            by <Text value={pr.author} />
                          </span>
                        ) : null}
                        {pr.from_fork ? <StatusPill tone="warn">Fork</StatusPill> : null}
                        {pr.draft ? <StatusPill>Draft</StatusPill> : null}
                      </div>
                    </DataCell>
                    <DataCell label="Branches" className={TD + ' font-mono text-xs text-muted'}>
                      <Text value={pr.head_ref} /> -&gt; <Text value={pr.base_ref} />
                    </DataCell>
                    <DataCell label="Findings" className={TD}>
                      <StatusPill tone={pr.findings_open > 0 ? 'stop' : 'go'}>
                        {pr.findings_open} open
                      </StatusPill>
                    </DataCell>
                    <DataCell label="Updated" className={TD + ' whitespace-nowrap text-xs'}>
                      {formatTime(pr.updated_at ?? pr.opened_at)}
                    </DataCell>
                  </tr>
                );
              })}
            </tbody>
          </TableFrame>

          <Pager
            canPrevious={cursors.length > 0}
            canNext={list.data?.next_cursor !== null && list.data?.next_cursor !== undefined}
            busy={list.loading}
            onPrevious={() => setCursors((prev) => prev.slice(0, -1))}
            onNext={() => {
              const next = list.data?.next_cursor;
              if (next) setCursors((prev) => [...prev, next]);
            }}
          />
        </section>

        <aside className="parity-panel" aria-label="Pull request details">
          <h2>Pull request details</h2>
          {!active ? (
            <p className="text-sm text-muted">
              Select a pull request to inspect findings and review notes.
            </p>
          ) : detail.loading && !detail.data ? (
            <p className="text-sm text-muted" role="status">
              Loading pull request...
            </p>
          ) : detail.error ? (
            <ErrorNotice
              code={detail.error}
              surface="page"
              capability="pulls.get"
              analytics={analytics}
            />
          ) : detail.data ? (
            <div className="flex flex-col gap-4 ph-no-capture text-sm">
              <div>
                <p className="font-mono text-xs text-muted">
                  {detail.data.pull.repo}#{detail.data.pull.number} &middot; head{' '}
                  {shortCommit(detail.data.pull.head_sha)}
                  {detail.data.pull.scanned_sha ? (
                    <> &middot; scanned {shortCommit(detail.data.pull.scanned_sha)}</>
                  ) : (
                    <> &middot; not scanned</>
                  )}
                </p>
                <h3 className="mt-1 text-base font-medium text-ink">
                  <Text value={detail.data.pull.title} />
                </h3>
              </div>

              <div>
                <p className="tag-type mb-2 text-muted">
                  Findings on pull request ({detail.data.findings.length}
                  {detail.data.findings_truncated ? '+' : ''})
                </p>
                {detail.data.findings_truncated ? (
                  <p className="mb-2 text-xs text-muted">
                    Showing the first {detail.data.findings.length} findings on this pull request.
                  </p>
                ) : null}
                {detail.data.findings.length === 0 ? (
                  <p className="text-xs text-muted">No findings filed against this pull request.</p>
                ) : (
                  <ul className="divide-y divide-line rounded-[var(--radius-control)] border border-line">
                    {detail.data.findings.map((f) => (
                      <li key={f.id} className="flex items-start justify-between gap-2 px-3 py-2">
                        <div className="min-w-0">
                          <Link
                            to={'/findings/' + f.id}
                            className="inline-flex items-center gap-1 font-medium text-accent hover:underline"
                          >
                            <Text value={f.title} />
                            <ArrowSquareOut size={13} aria-hidden="true" />
                          </Link>
                          <div className="font-mono text-xs text-muted">
                            {f.rule_id} &middot; {label(f.status)}
                          </div>
                        </div>
                        <Mark value={f.severity} />
                      </li>
                    ))}
                  </ul>
                )}
              </div>

              <div>
                <p className="tag-type mb-1 text-muted">
                  Reviewer status: {label(detail.data.review.state)}
                </p>
                {detail.data.review.comments.text !== '[]' ? (
                  <pre className="parity-pre">{prettyJson(detail.data.review.comments.text)}</pre>
                ) : (
                  <p className="text-xs text-muted">No recorded reviewer comments.</p>
                )}
              </div>
            </div>
          ) : null}
        </aside>
      </div>
    </div>
  );
}

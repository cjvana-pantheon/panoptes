import type { ReportInput } from '@panoptes/core/intake';
import './intake-receipt.css';
import { useState, type ReactNode } from 'react';
import { formatTime } from '../format.js';
import { useLoad } from '../load.js';
import { Button, Dialog, ErrorNotice, Link, Mark, Pager, Text, useApp } from '../ui.js';
import {
  type Change,
  type Item,
  type Receipt,
  describe,
  differencesPage,
  formats,
  receiptPage,
} from './intake-model.js';

export function ReportItems({ items, changes }: { items: Item[]; changes?: Change[] }): ReactNode {
  if (!items.length) return null;
  return (
    <ul className="ph-no-capture intake-entries">
      {items.map((row, index) => {
        const change = changes?.[index];
        return (
          <li key={index}>
            {change && (
              <p className="intake-entry-change">
                {{ added: 'Added', changed: 'Changed', omitted: 'Omitted' }[change.change]}
              </p>
            )}
            <div className="intake-entry-title">
              {row.finding_id ? (
                <Link to={'/findings/' + row.finding_id} className="intake-entry-link">
                  <Text value={row.name} />
                </Link>
              ) : (
                <span>
                  <Text value={row.name} />
                </span>
              )}
              {row.severity && <Mark value={row.severity} />}
            </div>
            {row.path && (
              <p className="intake-entry-path">
                <Text value={row.path} />
                {row.line === null ? '' : ':' + row.line}
              </p>
            )}
            {change?.before && (
              <p className="intake-entry-before">
                Previously {change.before.severity ?? 'unrated'}
                {change.before.line === null ? '' : ', line ' + change.before.line}
              </p>
            )}
          </li>
        );
      })}
    </ul>
  );
}

function Retry({ code, method, onRetry }: { code: string; method: string; onRetry: () => void }) {
  const { analytics } = useApp();
  return (
    <div className="grid justify-items-start gap-3">
      <ErrorNotice analytics={analytics} surface="page" code={code} capability={method} />
      <Button onClick={onRetry}>Try again</Button>
    </div>
  );
}

export function useReportPages() {
  const [pages, setPages] = useState<string[]>([]);
  return {
    cursor: pages.at(-1),
    first: () => setPages([]),
    controls: (next: string | null, loading: boolean) => (
      <Pager
        canNext={next !== null}
        canPrevious={pages.length > 0}
        busy={loading}
        onNext={() => {
          if (next) setPages([...pages, next]);
        }}
        onPrevious={() => setPages(pages.slice(0, -1))}
      />
    ),
  };
}

function Compare({ id }: { id: string }) {
  const { api } = useApp();
  const page = useReportPages();
  const state = useLoad(
    () => api.call('intake.compare', { id, limit: 20, cursor: page.cursor }, differencesPage),
    id + (page.cursor ?? '')
  );
  if (state.error)
    return <Retry method="intake.compare" code={state.error} onRetry={state.reload} />;
  if (!state.data) return <p role="status">Comparing receipts...</p>;
  const { previous, added, changed, omitted, unchanged, items, next_cursor } = state.data;
  if (!previous) return <p>No earlier report exists for this series.</p>;
  return (
    <section aria-label="Report changes" aria-busy={state.loading} className="intake-comparison">
      <div className="ph-no-capture intake-baseline">
        <p>Compared with {formatTime(previous.created_at)}</p>
        <p className="intake-entry-path">
          <Text value={previous.commit_sha} />
        </p>
      </div>
      <p className="intake-result">
        {added} added / {changed} changed / {omitted} omitted / {unchanged} unchanged
      </p>
      {omitted > 0 && (
        <p className="text-xs text-muted">
          Omitted entries were absent from this file. They remain in the system.
        </p>
      )}
      {items.length === 0 ? (
        <p>No changes in the submitted records.</p>
      ) : (
        <ReportItems items={items.map((c) => c.entry)} changes={items} />
      )}
      {page.controls(next_cursor, state.loading)}
    </section>
  );
}

type Source = Pick<ReportInput, 'repository' | 'workspace' | 'branch' | 'commit_sha'>;

// Keep the commit and the resolved channel visible at each review point.
export function ReportSource({ source, channel }: { source: Source; channel: Receipt['channel'] }) {
  return (
    <dl className="intake-source ph-no-capture">
      <div>
        <dt>Repository</dt>
        <dd>
          <bdi>{source.repository}</bdi>
        </dd>
      </div>
      <div>
        <dt>Workspace</dt>
        <dd>
          <bdi>{source.workspace}</bdi>
        </dd>
      </div>
      <div>
        <dt>Branch</dt>
        <dd>
          <bdi>{source.branch}</bdi>
        </dd>
      </div>
      <div>
        <dt>Report channel</dt>
        <dd>
          <Text value={channel} />
        </dd>
      </div>
      <div>
        <dt>Full commit SHA</dt>
        <dd>
          <code>{source.commit_sha}</code>
        </dd>
      </div>
    </dl>
  );
}

function Origin({ report: r }: { report: Receipt }) {
  const source = {
    repository: r.repository.text,
    workspace: r.workspace.text,
    branch: r.branch.text,
    commit_sha: r.commit_sha.text,
  };
  return (
    <div className="intake-record ph-no-capture">
      <div className="intake-record-title">
        <strong>{formats[r.format]}</strong>
        <time dateTime={r.created_at}>{formatTime(r.created_at)}</time>
      </div>
      <p className="intake-result">{describe(r)}</p>
      <ReportSource source={source} channel={r.channel} />
    </div>
  );
}

function Details({ id }: { id: string }) {
  const { api } = useApp();
  const [compare, setCompare] = useState(false);
  const page = useReportPages();
  const state = useLoad(
    () => api.call('intake.get', { id, limit: 20, cursor: page.cursor }, receiptPage),
    id + (page.cursor ?? '')
  );
  if (state.error) return <Retry method="intake.get" code={state.error} onRetry={state.reload} />;
  if (!state.data) return <p role="status">Reading receipt...</p>;
  const { report, items, next_cursor } = state.data;
  return (
    <>
      <Origin report={report} />
      {report.previous_id ? (
        <div>
          <Button disabled={state.loading} onClick={() => setCompare(!compare)}>
            {compare ? 'Show entries' : 'Compare with previous'}
          </Button>
        </div>
      ) : (
        <p className="text-xs text-muted">
          First report for this workspace, branch, channel and format.
        </p>
      )}
      {compare ? (
        <Compare id={id} />
      ) : (
        <div aria-busy={state.loading}>
          {report.count === 0 ? (
            <p className="text-sm">No entries were saved. Existing findings are unchanged.</p>
          ) : (
            <ReportItems items={items} />
          )}
          {page.controls(next_cursor, state.loading)}
        </div>
      )}
    </>
  );
}

export function ReceiptDialog({ id, onClose }: { id: string | null; onClose: () => void }) {
  return (
    <Dialog title="Report receipt" open={id !== null} onClose={onClose}>
      {id && <Details key={id} id={id} />}
      <div className="intake-dialog-footer">
        <Button onClick={onClose}>Close</Button>
      </div>
    </Dialog>
  );
}

import { useEffect, useRef, useState, type FormEvent } from 'react';
import {
  releaseDetails,
  releaseEvaluation,
  releaseSummary,
  type ReleasePolicyView,
  type ReleaseSummary,
} from '@panoptes/core/releases';
import { errorCodeOf } from '../api.js';
import { formatTime } from '../format.js';
import { useLoad } from '../load.js';
import { Button, Dialog, Field, INPUT, Link, Text, useApp } from '../ui.js';
import { formats } from './intake-model.js';
import { ReceiptDialog, useReportPages } from './intake-receipt.js';
import { evidenceLabel, PolicyScope } from './releases-policy.js';

const reasonLabels = {
  new: 'New finding',
  existing: 'In baseline',
  omitted: 'Baseline only',
  below: 'Below threshold',
  fixed: 'Fixed',
  false_positive: 'False positive',
  review_required: 'Review this severity',
  exception: 'Approved exception',
  expired: 'Exception expired',
  unverified: 'No valid approval',
};
export function DecisionState({ result }: { result: ReleaseSummary }) {
  const tone = result.stale
    ? 'text-muted'
    : result.outcome === 'pass'
      ? 'text-success'
      : result.outcome === 'block'
        ? 'text-danger'
        : 'text-ink';
  return (
    <div className="flex flex-wrap items-center gap-2">
      <span className={'rounded-md bg-sunken px-2 py-1 text-xs font-semibold ' + tone}>
        {{ pass: 'Pass', block: 'Blocked', incomplete: 'Incomplete' }[result.outcome]}
      </span>
      {result.stale && (
        <span className="text-xs font-semibold text-danger">
          Stale /{' '}
          {
            {
              policy: 'Policy changed',
              reports: 'Reports changed',
              dispositions: 'Disposition changed',
            }[result.stale]
          }
        </span>
      )}
    </div>
  );
}
function Totals({ result }: { result: ReleaseSummary }) {
  return (
    <dl className="grid grid-cols-2 gap-2 rounded-lg bg-sunken p-3 text-sm sm:grid-cols-4">
      {Object.entries({
        Blocking: result.blocked,
        New: result.introduced,
        Existing: result.existing,
        Omitted: result.omitted,
      }).map(([name, count]) => (
        <div key={name}>
          <dt className="text-xs text-muted">{name}</dt>
          <dd className="mt-1 font-semibold tabular-nums">{count}</dd>
        </div>
      ))}
    </dl>
  );
}

function DecisionBody({ id, open }: { id: string; open: (report: string) => void }) {
  const { api } = useApp();
  const page = useReportPages();
  const state = useLoad(
    () => api.call('releases.get', { id, limit: 12, cursor: page.cursor }, releaseDetails),
    id + (page.cursor ?? '')
  );
  const status = useRef<HTMLDivElement>(null);
  useEffect(() => {
    if (!state.loading) status.current?.focus();
  }, [state.loading]);
  if (state.error)
    return (
      <div className="space-y-3">
        <p role="alert" className="text-sm text-danger">
          Could not read this decision.
        </p>
        <Button onClick={state.reload}>Try again</Button>
      </div>
    );
  if (!state.data)
    return (
      <p role="status" className="text-sm text-muted">
        Reading decision...
      </p>
    );
  const { decision: d, items, next_cursor } = state.data;
  const p = d.policy;
  return (
    <div aria-busy={state.loading} className="ph-no-capture grid min-w-0 gap-4 text-sm">
      <div role="status" ref={status} tabIndex={-1} className="space-y-2">
        <DecisionState result={d} />
        <PolicyScope rule={p} />
        <p className="text-xs text-muted">Checked {formatTime(d.checked_at)}</p>
        {d.stale && (
          <p className="text-sm text-danger">
            This is a historical result. Check the commit again before release.
          </p>
        )}
      </div>
      <Totals result={d} />
      {d.outcome === 'incomplete' && (
        <p className="text-sm">
          Required reports are incomplete. Counts reflect complete report pairs only.
        </p>
      )}
      <div className="space-y-1 text-xs [overflow-wrap:anywhere]">
        <p className="font-semibold">
          Candidate / <Text value={p.branch} />
        </p>
        <p className="font-mono text-muted">
          <Text value={d.commit_sha} />
        </p>
        <p className="pt-1 font-semibold">
          Baseline / <Text value={p.baseline_branch} />
        </p>
        <p className="font-mono text-muted">
          <Text value={p.baseline_sha} />
        </p>
      </div>
      <section aria-label="Compared reports" className="space-y-2">
        <h3 className="font-semibold">Report receipts</h3>
        {p.streams.map((stream, i) => {
          const evidence = d.evidence[i];
          const candidate = evidence?.id;
          return (
            <div key={stream.baseline_id} className="space-y-2 rounded-lg border border-line p-3">
              <p className="text-xs font-semibold [overflow-wrap:anywhere]">
                {formats[stream.format]} / <Text value={stream.channel} />
              </p>
              {evidence && (
                <p
                  className={
                    evidence.state === 'complete'
                      ? 'text-xs text-muted'
                      : 'text-xs font-semibold text-danger'
                  }
                >
                  {evidenceLabel(evidence)}
                </p>
              )}
              <div className="flex flex-wrap gap-2">
                {candidate && <Button onClick={() => open(candidate)}>Candidate receipt</Button>}
                <Button onClick={() => open(stream.baseline_id)}>Baseline receipt</Button>
              </div>
            </div>
          );
        })}
      </section>
      <section aria-label="Compared findings">
        <h3 className="mb-2 font-semibold">Finding comparison</h3>
        {!items.length ? (
          <p className="text-sm text-muted">No findings in complete report pairs.</p>
        ) : (
          <ul className="divide-y divide-line">
            {items.map((item) => (
              <li key={item.id} className="space-y-1 py-2 [overflow-wrap:anywhere]">
                <Link
                  className="font-medium text-accent underline underline-offset-2"
                  to={'/findings/' + item.id}
                >
                  <Text value={item.name} />
                </Link>
                <p className="text-xs text-muted">
                  {item.prior && 'Baseline ' + item.prior + ' / '}
                  {item.current ? 'Candidate ' + item.current : 'Absent from candidate'}
                </p>
                <p
                  className={
                    item.blocks ? 'text-xs font-semibold text-danger' : 'text-xs text-muted'
                  }
                >
                  {item.blocks && 'Blocking / '}
                  {reasonLabels[item.reason]}
                  {item.expires_at &&
                    (item.reason === 'exception' || item.reason === 'expired') &&
                    ' / ' + formatTime(item.expires_at)}
                </p>
              </li>
            ))}
          </ul>
        )}
        {page.controls(next_cursor, state.loading)}
      </section>
      <p className="text-xs text-muted [overflow-wrap:anywhere]">Decision {d.id}</p>
    </div>
  );
}

export type CheckPanel = { rule: ReleasePolicyView } | { id: string } | null;

export function ReleaseDecision({
  panel,
  onClose,
  onChecked,
}: {
  panel: CheckPanel;
  onClose: () => void;
  onChecked: (id: string) => void;
}) {
  const { api } = useApp();
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState('');
  const [receipt, setReceipt] = useState<string | null>(null);
  const rule = panel && 'rule' in panel ? panel.rule : null;
  function close() {
    if (!busy) {
      setError('');
      onClose();
    }
  }
  async function run(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (!rule || busy) return;
    const raw = new FormData(event.currentTarget);
    const input = releaseEvaluation.safeParse({
      repository: rule.repository.text,
      workspace: rule.workspace.text,
      branch: rule.branch.text,
      version: rule.version,
      commit_sha: raw.get('commit'),
    });
    if (!input.success) {
      setError('Enter the full 40 or 64 character commit hash.');
      return;
    }
    if (input.data.commit_sha === rule.baseline_sha.text) {
      setError('Choose a different commit from the baseline.');
      return;
    }
    setBusy(true);
    setError('');
    try {
      const result = await api.call('releases.evaluate', input.data, releaseSummary);
      onChecked(result.id);
    } catch (e) {
      const code = errorCodeOf(e);
      setError(
        code === 'conflict' || code === 'not_found'
          ? 'The active policy changed. Close this window and refresh policies.'
          : code === 'forbidden'
            ? 'This account cannot run a check.'
            : 'Could not confirm the check. Refresh history before trying again.'
      );
    } finally {
      setBusy(false);
    }
  }
  return (
    <>
      <Dialog title={rule ? 'Check a commit' : 'Release decision'} open={!!panel} onClose={close}>
        {rule && (
          <form className="ph-no-capture grid min-w-0 gap-4" onSubmit={(e) => void run(e)}>
            <PolicyScope rule={rule} />
            <p className="text-xs leading-5 text-muted [overflow-wrap:anywhere]">
              Baseline / <Text value={rule.baseline_branch} /> / <Text value={rule.baseline_sha} />
            </p>
            <Field label="Candidate commit SHA" htmlFor="release-commit">
              <input
                id="release-commit"
                className={INPUT}
                required
                name="commit"
                autoComplete="off"
                spellCheck={false}
                placeholder="Full 40 or 64 character hash"
                disabled={busy}
                onChange={() => setError('')}
              />
            </Field>
            <p className="text-sm leading-5 text-muted">
              Saves a decision from the latest matching reports. No deployment runs.
            </p>
            {error && (
              <p role="alert" className="text-sm text-danger">
                {error}
              </p>
            )}
            <div className="flex flex-wrap justify-end gap-2">
              <Button disabled={busy} onClick={close}>
                Cancel
              </Button>
              <Button type="submit" variant="primary" busy={busy} busyLabel="Checking...">
                Run check
              </Button>
            </div>
          </form>
        )}
        {panel && 'id' in panel && (
          <>
            <DecisionBody key={panel.id} id={panel.id} open={setReceipt} />
            <div className="sticky bottom-0 -mx-5 -mb-5 flex justify-end border-t border-line bg-surface px-5 py-3">
              <Button onClick={close}>Close</Button>
            </div>
          </>
        )}
      </Dialog>
      <ReceiptDialog id={receipt} onClose={() => setReceipt(null)} />
    </>
  );
}

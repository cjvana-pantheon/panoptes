import { useState } from 'react';
import { releasePolicyView, releaseSummary, type ReleasePolicyView } from '@panoptes/core/releases';
import { pageOf } from '../api.js';
import { formatTime, shortCommit } from '../format.js';
import { useLoad } from '../load.js';
import { Button, Link, ScreenHeader, Text, useApp } from '../ui.js';
import { formats } from './intake-model.js';
import { useReportPages } from './intake-receipt.js';
import { PolicyEditor, PolicyScope, RetirePolicy } from './releases-policy.js';
import { DecisionState, ReleaseDecision, type CheckPanel } from './releases-decision.js';

const section = 'min-w-0 space-y-3 rounded-xl border border-line bg-surface p-4 sm:p-5';
const row = 'ph-no-capture flex min-w-0 flex-wrap items-center justify-between gap-3 py-4';
const help = 'text-sm leading-5 text-muted';
const policyPage = pageOf(releasePolicyView);
const historyPage = pageOf(releaseSummary);

export function ReleasesScreen() {
  const { account, api } = useApp();
  const admin = account.role === 'admin';
  const [editing, setEditing] = useState<ReleasePolicyView | 'new' | null>(null);
  const [retiring, setRetiring] = useState<ReleasePolicyView | null>(null);
  const [panel, setPanel] = useState<CheckPanel>(null);
  const [notice, setNotice] = useState('');
  const rules = useReportPages();
  const runs = useReportPages();
  const policies = useLoad(
    () => api.call('releases.policies', { limit: 5, cursor: rules.cursor }, policyPage),
    rules.cursor ?? ''
  );
  const history = useLoad(
    () => api.call('releases.history', { limit: 6, cursor: runs.cursor }, historyPage),
    runs.cursor ?? ''
  );
  function reload() {
    rules.first();
    runs.first();
    policies.reload();
    history.reload();
  }
  function saved(rule: ReleasePolicyView) {
    setEditing(null);
    setRetiring(null);
    setNotice(
      rule.active
        ? 'Policy version ' + rule.version + ' is active. Pin this version in CI.'
        : 'Policy retired. New checks will stop until a new version is active.'
    );
    reload();
  }
  return (
    <div className="grid min-w-0 gap-5">
      <ScreenHeader title="Release checks">
        <div className="flex flex-wrap gap-2">
          <Button
            busy={history.loading || policies.loading}
            busyLabel="Refreshing..."
            onClick={() => {
              setNotice('');
              reload();
            }}
          >
            Refresh
          </Button>
          {admin && (
            <Button variant="primary" onClick={() => setEditing('new')}>
              New policy
            </Button>
          )}
        </div>
      </ScreenHeader>
      <p className={'max-w-3xl ' + help}>
        Compare an exact commit with pinned{' '}
        <Link className="font-medium text-accent underline underline-offset-2" to="/intake">
          CI reports
        </Link>
        . Only new findings count toward a block. Missing evidence prevents a pass.
      </p>
      {notice && (
        <p role="status" className="text-sm font-medium text-success">
          {notice}
        </p>
      )}
      <section aria-labelledby="release-rules" className={section}>
        <h2 id="release-rules" className="font-semibold">
          Workspace policies
        </h2>
        {policies.error ? (
          <p role="alert" className="text-sm text-danger">
            Could not load policies. Refresh to try again.
          </p>
        ) : !policies.data ? (
          <p role="status" className={help}>
            Loading policies...
          </p>
        ) : !policies.data.items.length ? (
          <p className={help}>
            {admin
              ? 'No policies yet. Import a baseline report, then create a policy for the release branch.'
              : 'No policies yet. Ask an administrator to pin a baseline for this workspace.'}
          </p>
        ) : (
          <ul className="divide-y divide-line" aria-busy={policies.loading}>
            {policies.data.items.map((rule) => (
              <li key={rule.id} className={row}>
                <div className="min-w-0 flex-1 basis-64 space-y-1 [overflow-wrap:anywhere]">
                  <PolicyScope rule={rule} />
                  <p className="text-xs text-muted">
                    Baseline / <Text value={rule.baseline_branch} /> @{' '}
                    {shortCommit(rule.baseline_sha.text)}
                  </p>
                  <p className="text-xs text-muted">
                    {rule.streams
                      .map((s) => formats[s.format] + ' / ' + s.channel.text)
                      .join('  +  ')}
                  </p>
                  {!rule.active && <p className="text-xs font-semibold text-danger">Retired</p>}
                </div>
                <div className="flex flex-wrap gap-2">
                  {rule.active && (
                    <Button
                      variant="primary"
                      disabled={policies.loading}
                      onClick={() => setPanel({ rule })}
                    >
                      Check commit
                    </Button>
                  )}
                  {admin && (
                    <Button disabled={policies.loading} onClick={() => setEditing(rule)}>
                      Revise
                    </Button>
                  )}
                  {admin && rule.active && (
                    <Button
                      variant="quiet"
                      disabled={policies.loading}
                      onClick={() => setRetiring(rule)}
                    >
                      Retire
                    </Button>
                  )}
                </div>
              </li>
            ))}
          </ul>
        )}
        {rules.controls(policies.data?.next_cursor ?? null, policies.loading)}
      </section>
      <section aria-labelledby="release-history" className={section}>
        <h2 id="release-history" className="font-semibold">
          Decision history
        </h2>
        {history.error ? (
          <p role="alert" className="text-sm text-danger">
            Could not load decisions. Refresh to try again.
          </p>
        ) : !history.data ? (
          <p role="status" className={help}>
            Loading decisions...
          </p>
        ) : !history.data.items.length ? (
          <p className={help}>
            No decisions yet. A commit check saves the reports and result used for that decision.
          </p>
        ) : (
          <ul className="divide-y divide-line" aria-busy={history.loading}>
            {history.data.items.map((d) => (
              <li key={d.id} className={row}>
                <div className="min-w-0 flex-1 basis-56 space-y-1">
                  <DecisionState result={d} />
                  <PolicyScope rule={d.policy} />
                  <p className="text-xs text-muted">
                    <span className="font-mono">{shortCommit(d.commit_sha.text)}</span> /{' '}
                    {formatTime(d.checked_at)}
                  </p>
                </div>
                <span className="text-xs text-muted">
                  {d.blocked} blocking / {d.introduced} new
                </span>
                <Button disabled={history.loading} onClick={() => setPanel({ id: d.id })}>
                  View decision
                </Button>
              </li>
            ))}
          </ul>
        )}
        {runs.controls(history.data?.next_cursor ?? null, history.loading)}
      </section>
      {admin && (
        <>
          <PolicyEditor editing={editing} onClose={() => setEditing(null)} onDone={saved} />
          <RetirePolicy rule={retiring} onClose={() => setRetiring(null)} onDone={saved} />
        </>
      )}
      <ReleaseDecision
        panel={panel}
        onClose={() => setPanel(null)}
        onChecked={(id) => {
          setNotice('');
          setPanel({ id });
          runs.first();
          history.reload();
        }}
      />
    </div>
  );
}

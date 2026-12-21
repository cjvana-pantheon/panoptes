import { Copy, Sparkle } from '@phosphor-icons/react';
import { Activity, type FormEvent, type ReactNode, useId, useState } from 'react';
import { z } from 'zod';
import { errorCodeOf } from '../api.js';
import { FINDING_SOURCES, FINDING_STATUSES, SEVERITIES, label } from '../enums.js';
import { formatTime, prettyJson, shortId } from '../format.js';
import { useLoad } from '../load.js';
import {
  expectedOwner,
  inactiveOwnerLabel,
  OwnerConflict,
  useTicketDetail,
} from './ticket-owner.js';
import { Sharing } from './sharing.js';
import { alertHistory, alertSelection } from './dependabot-schema.js';
import { DEPLOYMENT_STATUSES, deploymentPill } from './desktop-feeds-api.js';
import { FindingStatusBadge } from './finding-status.js';
import { StatusPill, formatMicros } from './parity-ui.js';
import {
  type RemediationBriefView,
  formatPrChecklistMarkdown,
  refusalBannerCopy,
  remediationBriefGetSchema,
  remediationBriefRunSchema,
} from './remediation-brief-api.js';
import { navigate } from '../navigation.js';
import { Button, Field, INPUT, Link, Mark, Text, useApp } from '../ui.js';
import {
  Days,
  Deadline,
  ErrorLine,
  TextArea,
  ack,
  actionLink,
  bar,
  card,
  column,
  field,
  form,
  hint,
  outside,
  useAction,
  useListState,
} from './workflow-ui.js';

export const decisions = [
  'open',
  'triaged',
  'awaiting_promotion',
  'false_positive',
  'fixed',
] as const;
const record = z.object({
  id: z.guid(),
  title: outside,
  severity: z.enum(SEVERITIES),
  source: z.enum(FINDING_SOURCES),
  status: z.enum(FINDING_STATUSES),
  deployment_status: z.enum(DEPLOYMENT_STATUSES).optional(),
  rule_id: z.string(),
  asset: z.object({ name: outside, key: z.string() }),
  labels: z.array(outside),
  first_seen_at: z.string(),
  last_seen_at: z.string(),
  owner_account_id: z.guid().nullable(),
  owner_inactive: z.boolean(),
  due_at: z.string().nullable(),
  overdue: z.boolean(),
  suppressed_reason: outside.nullable(),
  false_positive_severity: z.enum(SEVERITIES).nullable(),
  description: outside.nullable(),
  remediation: outside.nullable(),
  evidence: outside.nullable(),
  location: outside.nullable(),
  request_state: z.enum(['pending', 'approved']).nullable(),
  expires_at: z.string().nullable(),
  comments_total: z.int(),
  comments: z.array(
    z.object({ id: z.guid(), body: outside, author_kind: z.string(), created_at: z.string() })
  ),
});
type Item = z.output<typeof record>;

export function FindingDetail({ id }: { id: string }): ReactNode {
  const { api } = useApp();
  const info = useTicketDetail(id, () => api.call('findings.get', { id }, record));
  const item = info.editor;
  const previous = useListState();
  const alerts = alertSelection(previous);
  return (
    <section className={column + ' work-surface finding-detail ph-no-capture'}>
      <div className="finding-return">
        <nav aria-label="Return to list" className={bar + ' gap-4 text-sm'}>
          {alerts ? (
            <Link to="/providers" state={alertHistory(alerts)} className={actionLink}>
              Back to alerts
            </Link>
          ) : null}
          <Link
            to="/findings"
            state={previous.origin === 'findings' ? previous : {}}
            className={actionLink}
          >
            Back to findings
          </Link>
          <Link
            to="/work"
            state={previous.origin === 'work' ? previous : {}}
            className={actionLink}
          >
            Back to work
          </Link>
        </nav>
        {info.data ? <Sharing id={id} /> : null}
      </div>
      {info.loading ? (
        <p className={hint} role="status">
          Loading...
        </p>
      ) : null}
      <ErrorLine error={info.error} retry={info.reload} />
      {item ? (
        <Activity mode={info.data ? 'visible' : 'hidden'}>
          <header className="finding-heading">
            <h1>
              <Text value={item.title} />
            </h1>
            <div className={bar + ' text-sm'}>
              <Mark value={item.severity} />
              <FindingStatusBadge status={item.status} />
              {(() => {
                const pill = deploymentPill(item.deployment_status);
                return pill ? (
                  <span title={pill.title}>
                    <StatusPill tone={pill.tone}>{pill.label}</StatusPill>
                  </span>
                ) : null;
              })()}
              <code className="text-muted" title={item.id}>
                ID {shortId(item.id)}
              </code>
              <Deadline date={item.due_at} late={item.overdue} />
              {item.labels.map((tag) => (
                <span className="rounded bg-sunken px-2 py-1 text-xs" key={tag.text}>
                  <Text value={tag} />
                </span>
              ))}
            </div>
          </header>
          <div className="finding-body">
            <article className={card + ' finding-report text-sm'}>
              <h2 className="font-semibold">Report details</h2>
              <dl>
                <dt className="text-muted">Asset</dt>
                <dd>
                  {item.asset.key === `repo:${item.asset.name.text}` ? null : (
                    <>
                      <Text value={item.asset.name} />{' '}
                    </>
                  )}
                  <code>{item.asset.key}</code>
                </dd>
                <dt className="text-muted">Source</dt>
                <dd>{label(item.source)}</dd>
                <dt className="text-muted">Rule</dt>
                <dd>
                  <code>{item.rule_id}</code>
                </dd>
                <dt className="text-muted">First seen</dt>
                <dd>
                  <time dateTime={item.first_seen_at}>{formatTime(item.first_seen_at)}</time>
                </dd>
                <dt className="text-muted">Last seen</dt>
                <dd>
                  <time dateTime={item.last_seen_at}>{formatTime(item.last_seen_at)}</time>
                </dd>
                {item.suppressed_reason ? (
                  <>
                    <dt className="text-muted">Decision</dt>
                    <dd>
                      <Text value={item.suppressed_reason} />
                    </dd>
                  </>
                ) : null}
                {item.status === 'false_positive' ? (
                  <>
                    <dt className="text-muted">Reviewed severity</dt>
                    <dd>
                      {item.false_positive_severity
                        ? label(item.false_positive_severity)
                        : 'Not recorded'}
                    </dd>
                  </>
                ) : null}
                {item.expires_at ? (
                  <>
                    <dt className="text-muted">Expires</dt>
                    <dd>
                      <time dateTime={item.expires_at}>{formatTime(item.expires_at)}</time>
                    </dd>
                  </>
                ) : null}
              </dl>
              {(['description', 'remediation', 'location', 'evidence'] as const).map((key) => {
                const value = item[key];
                if (!value) return null;
                return key === 'location' || key === 'evidence' ? (
                  <details key={key}>
                    <summary className="cursor-pointer font-medium">{label(key)}</summary>
                    <pre className="mt-2 max-h-72 overflow-y-auto rounded bg-sunken p-3 text-xs whitespace-pre-wrap">
                      {prettyJson(value.text)}
                    </pre>
                  </details>
                ) : (
                  <div key={key} className="max-w-prose">
                    <h3 className="mb-1 font-medium">{label(key)}</h3>
                    <p className="whitespace-pre-wrap">
                      <Text value={value} />
                    </p>
                  </div>
                );
              })}
            </article>
            <Decide item={item} saved={info.reload} />
            <RemediationBriefCard key={item.id} item={item} />
            <Comments item={item} saved={info.reload} />
          </div>
        </Activity>
      ) : null}
    </section>
  );
}

function Comments({ item, saved }: { item: Item; saved: () => void }): ReactNode {
  const { api } = useApp();
  const write = useAction();
  const [problem, setProblem] = useState('');
  function submit(e: FormEvent<HTMLFormElement>): void {
    const node = e.currentTarget;
    const body = field(form(e), 'body');
    if (!body) {
      setProblem('Enter a comment.');
      e.currentTarget.querySelector('textarea')?.focus();
      return;
    }
    write.run(async () => {
      await api.call('findings.comment', { id: item.id, body }, ack);
      node.reset();
      saved();
      return 'Comment saved.';
    });
  }
  return (
    <section className={card + ' finding-comments text-sm'}>
      <h2 className="font-semibold">Comments ({item.comments_total})</h2>
      <form
        className={column}
        onSubmit={submit}
        onChange={() => {
          setProblem('');
          write.reset();
        }}
      >
        <fieldset disabled={write.busy}>
          <TextArea problem={problem} title="Comment" name="body" max={10000} />
        </fieldset>
        {write.feedback}
        <Button className="self-start" type="submit" busy={write.busy} busyLabel="Adding...">
          Add comment
        </Button>
      </form>
      {item.comments_total > item.comments.length ? (
        <p className={hint}>Showing the latest {item.comments.length} comments.</p>
      ) : null}
      {item.comments.map((entry) => (
        <article key={entry.id} className="border-t border-line pt-3">
          <p className="text-xs text-muted">
            {label(entry.author_kind)} / {formatTime(entry.created_at)}
          </p>
          <p className="mt-1 whitespace-pre-wrap">
            <Text value={entry.body} />
          </p>
        </article>
      ))}
    </section>
  );
}

function Decide({ item, saved }: { item: Item; saved: () => void }): ReactNode {
  const { api, account } = useApp();
  const write = useAction();
  const assignment = useAction();
  const [status, setStatus] = useState('');
  const [problem, setProblem] = useState('');
  const eligible =
    ['open', 'triaged', 'awaiting_promotion'].includes(item.status) &&
    item.severity !== 'critical' &&
    !item.request_state;
  const pending = status === 'request';
  const mine = item.owner_account_id === account.id && !item.owner_inactive;
  function assign(): void {
    assignment.run(async () => {
      await api.call(
        'findings.assign',
        {
          id: item.id,
          owner_account_id: mine ? null : account.id,
          expected_owner: expectedOwner(item.owner_account_id, item.owner_inactive),
        },
        ack
      );
      saved();
      return mine ? 'Owner cleared.' : 'Assigned to you.';
    });
  }
  function submit(e: FormEvent<HTMLFormElement>): void {
    const node = e.currentTarget;
    const fields = form(e);
    const reason = field(fields, 'reason');
    if (!reason || !status) {
      setProblem('Choose a status and enter a reason.');
      e.currentTarget.querySelector('textarea')?.focus();
      return;
    }
    write.run(async () => {
      if (pending)
        await api.call(
          'workflow.exceptions_request',
          { finding_id: item.id, days: Number(field(fields, 'days')), reason },
          ack
        );
      else
        await api.call(
          'findings.triage',
          { id: item.id, status, reason, expected_severity: item.severity },
          ack
        );
      setStatus('');
      node.reset();
      saved();
      return pending ? 'Request sent for review.' : 'Status saved.';
    });
  }
  return (
    <aside className={card + ' finding-review self-start text-sm'}>
      <h2 className="font-semibold">Owner</h2>
      <div className={bar + ' justify-between'}>
        <span>
          {item.owner_inactive
            ? inactiveOwnerLabel
            : mine
              ? 'You'
              : item.owner_account_id
                ? 'Account ' + shortId(item.owner_account_id)
                : 'Unassigned'}
        </span>
        <Button
          disabled={write.busy || assignment.error === 'conflict'}
          busy={assignment.busy}
          busyLabel="Saving..."
          onClick={assign}
        >
          {mine ? 'Clear owner' : 'Assign to me'}
        </Button>
      </div>
      {assignment.error === 'conflict' ? (
        <OwnerConflict
          refresh={() => {
            assignment.reset();
            saved();
          }}
        />
      ) : (
        assignment.feedback
      )}
      <form
        onSubmit={submit}
        className={column + ' border-t border-line pt-4'}
        onChange={() => {
          write.reset();
          setProblem('');
        }}
      >
        <h2 className="font-semibold">Triage</h2>
        {item.status === 'false_positive' && item.false_positive_severity !== item.severity ? (
          <p role="status" className={hint}>
            Release checks need a new review at {label(item.severity)}. Check the evidence before
            saving a decision.
          </p>
        ) : null}
        <fieldset className={column} disabled={write.busy || assignment.busy}>
          <Field label="New status" htmlFor="new-status">
            <select
              id="new-status"
              className={INPUT}
              value={status}
              required
              onChange={(e) => setStatus(e.target.value)}
            >
              <option value="">Select a status</option>
              {decisions.map((v) => (
                <option key={v} value={v}>
                  {label(v)}
                </option>
              ))}
              {eligible ? <option value="request">Request timed exception</option> : null}
            </select>
          </Field>
          {pending ? (
            <>
              <Days title="Days requested" name="days" initial={7} max={90} required />
              <p className={hint}>
                Request 1 to 90 days. The finding stays active until an administrator approves.
              </p>
            </>
          ) : null}
          <TextArea problem={problem} title="Reason" name="reason" />
        </fieldset>
        <Button
          type="submit"
          className="self-start"
          variant="primary"
          busy={write.busy}
          disabled={!status || assignment.busy || write.error === 'conflict'}
          busyLabel="Saving..."
        >
          {pending ? 'Request exception' : 'Save status'}
        </Button>
      </form>
      {write.error === 'conflict' && !pending ? (
        <div className={column}>
          <p role="alert" className="text-danger">
            The severity changed. Refresh the finding and review your decision.
          </p>
          <Button
            onClick={() => {
              write.reset();
              setStatus('');
              saved();
            }}
          >
            Refresh finding
          </Button>
        </div>
      ) : (
        write.feedback
      )}
      {item.request_state ? (
        <div className={bar}>
          <span>Exception {item.request_state}</span>
          <Button
            variant="quiet"
            onClick={() =>
              navigate('/work', { state: { view: 'exceptions', finding_id: item.id } })
            }
          >
            View requests
          </Button>
        </div>
      ) : null}
    </aside>
  );
}

function RemediationBriefCard({ item }: { item: Item }): ReactNode {
  const { api } = useApp();
  const headingId = useId();
  const loaded = useLoad(
    () =>
      api.call(
        'findings.remediation_brief_get',
        { finding_id: item.id },
        remediationBriefGetSchema
      ),
    item.id
  );
  const [drafting, setDrafting] = useState(false);
  const [generated, setGenerated] = useState<{
    brief: RemediationBriefView | null;
    cached: boolean;
    stale: boolean;
  } | null>(null);
  const [refusal, setRefusal] = useState<string | null>(null);
  const [draftError, setDraftError] = useState<string | null>(null);
  const [copyMessage, setCopyMessage] = useState<string | null>(null);
  const [copyFailed, setCopyFailed] = useState(false);

  const brief = generated !== null ? generated.brief : (loaded.data?.brief ?? null);
  const stale = generated !== null ? generated.stale : (loaded.data?.stale ?? false);
  const fromCache = generated !== null ? generated.cached : brief !== null;

  function draftBrief(): void {
    if (drafting) return;
    setDrafting(true);
    setRefusal(null);
    setDraftError(null);
    setCopyMessage(null);
    setCopyFailed(false);
    void api
      .call('findings.remediation_brief', { finding_id: item.id }, remediationBriefRunSchema)
      .then(
        (result) => {
          if (result.status === 'ok') {
            setGenerated({ brief: result.brief, cached: result.cached, stale: result.stale });
          } else {
            if (result.brief !== null) {
              setGenerated({ brief: result.brief, cached: true, stale: result.stale });
            }
            setRefusal(refusalBannerCopy(result.refusal_reason, result.refusal_message));
          }
        },
        (error: unknown) => {
          setDraftError(errorCodeOf(error));
        }
      )
      .finally(() => setDrafting(false));
  }

  function copyChecklist(): void {
    if (!brief) return;
    setCopyMessage(null);
    setCopyFailed(false);
    const markdown = formatPrChecklistMarkdown(brief.body, item.rule_id);
    if (!navigator.clipboard?.writeText) {
      setCopyFailed(true);
      setCopyMessage('Clipboard access is unavailable in this browser.');
      return;
    }
    void navigator.clipboard.writeText(markdown).then(
      () => {
        setCopyFailed(false);
        setCopyMessage('PR checklist copied as Markdown.');
      },
      () => {
        setCopyFailed(true);
        setCopyMessage('Could not copy to clipboard. Check browser permissions.');
      }
    );
  }

  return (
    <section
      aria-labelledby={headingId}
      className={card + ' finding-brief ph-no-capture col-start-1 text-sm'}
    >
      <div className={bar + ' justify-between'}>
        <div className={bar}>
          <h2 id={headingId} className="font-semibold">
            Advisory remediation brief
          </h2>
          <StatusPill tone="neutral">Advisory only</StatusPill>
          {brief ? (
            <StatusPill tone={fromCache ? 'go' : 'signal'}>
              {fromCache ? 'Cached ($0)' : 'Fresh draft'}
            </StatusPill>
          ) : null}
          {brief && stale ? <StatusPill tone="warn">Evidence changed</StatusPill> : null}
          {brief?.model_used ? <StatusPill tone="neutral">{brief.model_used}</StatusPill> : null}
          {brief && brief.cost_micros !== null ? (
            <StatusPill tone="neutral">{formatMicros(brief.cost_micros)}</StatusPill>
          ) : null}
        </div>
        <div className={bar}>
          {brief ? (
            <Button onClick={copyChecklist} disabled={drafting}>
              <Copy aria-hidden="true" size={15} />
              Copy PR checklist
            </Button>
          ) : null}
          {!brief || stale ? (
            <Button
              variant="primary"
              onClick={draftBrief}
              busy={drafting}
              disabled={drafting || loaded.loading}
              busyLabel="Drafting..."
            >
              <Sparkle aria-hidden="true" size={15} />
              Draft fix brief
            </Button>
          ) : null}
        </div>
      </div>

      <p className={hint}>
        Read-only advisory guidance for engineering review. Drafting never modifies repositories,
        opens pull requests, or changes finding status.
      </p>

      {loaded.loading ? (
        <p className={hint} role="status">
          Checking cached remediation brief...
        </p>
      ) : null}

      {drafting ? (
        <p className={bar + ' text-sm text-muted'} role="status">
          <span
            aria-hidden="true"
            className="inline-block size-2 shrink-0 rounded-full bg-[var(--signal)]"
          />
          <span>Drafting advisory remediation brief through the capped ZDR model profile...</span>
        </p>
      ) : null}

      {loaded.error ? <ErrorLine error={loaded.error} retry={loaded.reload} /> : null}
      {draftError ? <ErrorLine error={draftError} retry={draftBrief} /> : null}

      {refusal ? (
        <div
          role="alert"
          className="rounded-[var(--radius-control)] border border-danger/40 bg-sunken p-3 text-sm text-danger"
        >
          {refusal}
        </div>
      ) : null}

      {copyMessage ? (
        <p
          role={copyFailed ? 'alert' : 'status'}
          className={copyFailed ? 'text-danger' : 'text-success'}
        >
          {copyMessage}
        </p>
      ) : null}

      {brief ? (
        <div className={column + ' ph-no-capture border-t border-line pt-3'}>
          <p className="text-xs text-muted">
            Drafted <time dateTime={brief.created_at}>{formatTime(brief.created_at)}</time>
            {brief.tokens_in !== null && brief.tokens_out !== null
              ? ` | ${brief.tokens_in} in / ${brief.tokens_out} out tokens`
              : ''}
            {stale
              ? ' | Finding evidence changed after this draft; click Draft fix brief to refresh.'
              : ''}
          </p>

          <div className="max-w-prose space-y-1">
            <h3 className="font-medium">Root cause</h3>
            <p className="whitespace-pre-wrap">
              <Text value={brief.body.root_cause} />
            </p>
          </div>

          <div className="max-w-prose space-y-1">
            <h3 className="font-medium">Impact</h3>
            <p className="whitespace-pre-wrap">
              <Text value={brief.body.impact} />
            </p>
          </div>

          <div className="max-w-prose space-y-1">
            <h3 className="font-medium">Fix steps</h3>
            <ol className="list-decimal space-y-1 pl-5">
              {brief.body.fix_steps.map((step, index) => (
                <li key={index}>
                  <Text value={step} />
                </li>
              ))}
            </ol>
          </div>

          <div className="space-y-1">
            <h3 className="font-medium">Suggested diff guidance</h3>
            <pre className="max-h-72 overflow-x-auto overflow-y-auto rounded bg-sunken p-3 font-mono text-xs whitespace-pre-wrap">
              <Text value={brief.body.suggested_diff_guidance} />
            </pre>
          </div>

          {brief.body.verification_commands.length > 0 ? (
            <div className="space-y-1">
              <h3 className="font-medium">Verification commands</h3>
              <ul className="space-y-1">
                {brief.body.verification_commands.map((cmd, index) => (
                  <li key={index}>
                    <code className="block rounded bg-sunken px-2.5 py-1.5 font-mono text-xs [overflow-wrap:anywhere]">
                      <Text value={cmd} />
                    </code>
                  </li>
                ))}
              </ul>
            </div>
          ) : null}

          <div className="max-w-prose space-y-1">
            <h3 className="font-medium">PR checklist</h3>
            <ul className="list-disc space-y-1 pl-5">
              {brief.body.pr_checklist.map((entry, index) => (
                <li key={index}>
                  <Text value={entry} />
                </li>
              ))}
            </ul>
          </div>

          {brief.body.caveats.length > 0 ? (
            <div className="max-w-prose space-y-1">
              <h3 className="font-medium">Caveats</h3>
              <ul className="list-disc space-y-1 pl-5 text-muted">
                {brief.body.caveats.map((caveat, index) => (
                  <li key={index}>
                    <Text value={caveat} />
                  </li>
                ))}
              </ul>
            </div>
          ) : null}
        </div>
      ) : !loaded.loading && !loaded.error ? (
        <p className={hint}>
          No cached brief for this finding yet. Click Draft fix brief to generate a read-only
          remediation plan cached by evidence hash.
        </p>
      ) : null}
    </section>
  );
}
